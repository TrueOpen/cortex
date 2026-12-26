package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/modelmanifest"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/taskdataauth"
	"github.com/TrueOpen/cortex/internal/taskfacts"
	"github.com/TrueOpen/cortex/internal/tasktrace"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/internal/verifier"
	"github.com/TrueOpen/cortex/internal/worker"
)

// VerifierMemberReader is one window with two readings, and which one a caller
// wants depends entirely on the phase it is in. The handraise path is bounded by
// the interval it may act in; the verify path runs strictly after that interval
// closes and needs the frozen set. Keeping them as separate methods is what
// stopped the verify path from asking the handraise question and retrying a
// refusal that could never become an acceptance.
type VerifierMemberReader interface {
	VerifierCandidateMember(context.Context, string, uint32, string) (chainclient.VerifierCandidateMemberSnapshot, error)
	FrozenVerifierWindowMember(context.Context, string, uint32, string) (chainclient.VerifierCandidateMemberSnapshot, error)
}

type TaskRunnerConfig struct {
	Store           *store.Store
	Evidence        *evidence.Store
	Model           modelservice.Client
	Builder         builderclient.Client
	TaskData        builderclient.TaskDataClient
	TaskDataAuth    *taskdataauth.Authenticator
	OutputPackages  builderclient.OutputPackageStore
	OutputConfirmer OutputConfirmer
	// EvidenceConfirmer downloads the WORKER_VALUE_OPENING artifacts off the
	// task-data plane. Nil falls back to addressing them by model-service ref,
	// which only the fake model transport can serve.
	EvidenceConfirmer EvidenceConfirmer
	// GenerationReader serves the Worker the frozen generation parameters of
	// the order it executes. The order now arrives with the dispatch ticket,
	// which nothing records yet, so production leaves it nil and a non-fake
	// Worker refuses to generate.
	GenerationReader worker.GenerationReader
	// VerifyCommitRelay hands the signed verify commit to the receiving Builder
	// for relay. Optional: nil keeps the pre-relay behaviour (self-submit only).
	VerifyCommitRelay VerifyCommitRelay
	// VerifyResultRelay hands the signed result receipt to the same Builder.
	// Optional: nil leaves self-submission as the result's only exit.
	VerifyResultRelay VerifyResultRelay
	FakeOutput        bool
	// VerifierSender delivers signed VerifierHandraises to Builders. Nil means
	// this node has no delivery channel, and the Verifier refuses to sign.
	VerifierSender       verifier.FrameSender
	HandraiseEligibility HandraiseEligibility
	ReceivingBuilder     worker.ReceivingBuilderProvider
	// TaskFacts serves TaskCoreState.accepted_task_hash and
	// TaskAssignmentViewV1.generation_params_digest to the Worker receipt path
	// and the Verifier result path. Both are frozen signed fields with no local
	// derivation, so both paths refuse when it is absent.
	TaskFacts            taskfacts.Reader
	VerifierMemberReader VerifierMemberReader
	Tx                   txclient.Client
	// TxProvider returns the CURRENT workload tx client, and it is what the
	// verifier commit exit must use. The task runner is constructed before the
	// Keeper confirms this node's service key, so Tx above is nil at
	// construction time on every dynamic-readiness node -- the same reason
	// ServiceIdentity exists beside SignerAddress. Nil falls back to Tx.
	TxProvider func() txclient.Client
	TxGasPayer string
	TxFeeCap   txclient.Coin
	// CommitExitFeeCap bounds one verifier commit self-submission. Zero means
	// TxFeeCap.
	CommitExitFeeCap                                                  txclient.Coin
	LocalWorkerAddress, LocalVerifierAddress, ModelServiceID, ChainID string
	SignerAddress, SignerKeyRef, SignerPubkey                         string
	Signer                                                            signer.DigestSigner
	ServiceIdentity                                                   func() (address string, pubkey string)
	InferDeadlineDeltaHeights, VerifyDeadlineDeltaHeight              uint64
	// MaxOutputBytes bounds the verifier's output artifact fetch. Zero lets the
	// verifier apply its own default; it never means unbounded.
	MaxOutputBytes             uint64
	AttachBillingTokenMetadata bool
	InlineOutputMaxBytes       uint64
	InlineUploadMax            time.Duration
	InlineUploadStall          time.Duration
	SegmentParsers             SegmentParserReader
	// AsyncFramePersistence toggles asynchronous batched output-frame disk
	// persistence on the Worker (nil or *true: enabled; *false: synchronous
	// per-frame persistence before sending).
	AsyncFramePersistence    *bool
	BatchSize                int
	MaxConcurrency           uint32
	PollInterval, RetryDelay time.Duration
	// MaxRetryDelay caps the exponential backoff retryAt applies to RetryDelay.
	// Zero defaults; it is never below RetryDelay.
	MaxRetryDelay               time.Duration
	ChainStatus                 ChainStatusReader
	MaxRetryAttempts            int
	InputResolver               TaskInputResolver
	ProfileCapabilities         map[string]string
	ProfileReader               KeeperProfileReader
	TaskReader                  KeeperTaskReader
	OperatorAddress, LeaseOwner string
	Diagnostic                  func(TaskRunnerDiagnostic)
	// OnQuarantinedEffect reports a Keeper effect that was skipped because it
	// conflicted with a durable record. Nothing retries it and the poll cursor
	// advances past the event, so this callback is the only trace that one task
	// diverged from Keeper authority.
	OnQuarantinedEffect func(ReconcilerEffect, error)
	// DispatchRecords receives dispatch_recorded effects after the runner lock
	// is released (cortexd: the dispatch plane's link). Nil: the effects are
	// traced only.
	DispatchRecords DispatchRecordObserver
	// DispatchEvents receives the other dispatch event effects (compensation,
	// challenge opened/resolved) after the runner lock (cortexd:
	// DispatchEventObservers{Dispatcher, OmissionWatcher} through the link).
	// Nil: traced only.
	DispatchEvents DispatchEventObserver
	// ReleaseDispatchLease returns a recorded task's (task_id, WORKER) lease
	// (cortexd: Dispatcher.ReleaseTaskLease). It is called under the runner
	// lock, so it must not take it.
	ReleaseDispatchLease func(ctx context.Context, taskID layout.StoredHash) error
	// ReleaseFailedInferLease returns the lease of a dispatched inference
	// that failed for good, on the task key or still on its ticket key
	// (cortexd: Dispatcher.ReleaseFailedInferLease). Same locking rule. Nil:
	// ReleaseDispatchLease alone, which misses a lease not yet moved to the
	// task.
	ReleaseFailedInferLease func(ctx context.Context, taskID, ticket layout.StoredHash) error
	// StoreDispatchReceipt runs the write of a signed receipt onto its
	// dispatch record with room held for the task's audit material (cortexd:
	// Dispatcher.StoreReceipt through the link). It is never called under the
	// runner lock. Nil: the write alone.
	StoreDispatchReceipt func(ctx context.Context, ticket layout.StoredHash, store func() error) error
	// HeldDeliveries and MarkDispatchLeaseFinishing, both set, release a
	// diffusion order's dispatch lease and model slot once its output has
	// reached the dispatch Builder; the receipt path then finishes from the
	// held delivery without a model slot (task_runner_finishing.go). Either
	// nil keeps the slot until the receipt path ends, as before.
	// MarkDispatchLeaseFinishing is cortexd's Dispatcher.MarkLeaseFinishing
	// through the link; it is never called under the runner lock.
	HeldDeliveries             *worker.HeldDeliveries
	MarkDispatchLeaseFinishing func(ctx context.Context, taskID, ticket layout.StoredHash) (bool, error)
	// DispatchWaitInterval spaces re-runs of an infer waiting for its record
	// or paused by a REJECTED notice. Default 1s. It is the fallback: the
	// record reaching this node (RecordDispatchedInfer) re-runs the waiting
	// infer at once, whatever is left of the interval.
	DispatchWaitInterval time.Duration
	// Trace reports every protocol milestone a task passes through, digests
	// included. Nil is silent; cortexd supplies the sink that logs.
	Trace          *tasktrace.Trace
	InferExecutor  InferExecutor
	VerifyExecutor VerifyExecutor
	// VerifyCommitReader confirms this node's own commit row before the
	// reveal reads B-level evidence (CD §6.2 V13–V14a).
	VerifyCommitReader chainclient.VerifyCommitReader
	// VerifyNotices queues VerifyResultSubmittedNoticeV1 on every Builder
	// stream (V12, V15): cortexd's StreamFanout. Nil sends none.
	VerifyNotices verifier.NoticeSender
	// TaskBuilders is the frozen Task Builder order evidence is fetched from
	// and MsgReportDataUnavailable's bitmap follows. Nil falls back to the
	// task's receiving Builder alone.
	TaskBuilders chainclient.SelectedTaskBuildersReader
	// Diffusion works the tasks of an image or video profile (runtime class
	// DIFFUSION_STEP_SAMPLE_V1). Nil: such a task fails with a clear error,
	// and the Dispatcher never accepts one (it is not offered either).
	Diffusion *DiffusionWorker
	// CrashHook, if non-nil, is forwarded to worker.Config and invoked at
	// named durable-handoff points. Tests use it to simulate crashes between
	// commits.
	CrashHook func(point string) error
}
type KeeperProfileReader interface {
	CurrentModelProfile(context.Context, string, string) (chainclient.CurrentModelProfileSnapshot, error)
}

// SegmentParserReader reads the hash-verified reasoning_parsing and tool_calling blocks
// from a registered model profile's manifest for canonical 3-segment billing metadata.
type SegmentParserReader interface {
	SegmentParsers(context.Context, chainclient.CurrentProfileSnapshot) (modelmanifest.ReasoningParsing, modelmanifest.ToolCalling, error)
}

type TaskRunnerDiagnostic struct {
	Source, Record, Error string
	RetryAt               time.Time
	Count                 int64
	// Waiting marks the refusals that are the protocol working: a chain state
	// this node is required to wait for has not materialized yet. It is not a
	// severity knob -- every other field means the same thing on both -- it
	// exists so the sink can stop calling a wait a failure.
	Waiting bool
}

type ActiveTaskRecord struct {
	QueueID, TaskID, Role, Stage, Status, LastError string
	RetryCount                                      uint32
	RetryAtUnixMilli                                int64
	DueHeight                                       uint64
	// AutoHalted, HaltCode and HaltReason surface layout.AutoHalt on the admin
	// socket. Without them an operator reading a stopped node cannot tell a task
	// that exhausted its retries from one the scheduler deliberately stopped
	// calling the model for, and only the second has a remedy.
	AutoHalted bool
	HaltCode   string
	HaltReason string
}
type TaskInputRef struct {
	SessionID, TaskID, PayloadCID string
	TaskHash                      codec.Hash
	PayloadHash                   chainclient.HexHash
	BuilderOperatorAddress        string
	// InputSizeBytes is the user-signed size from the accepted TaskOrderV1.
	// Zero means unknown and requires a metadata round trip before fetching.
	InputSizeBytes uint64
}
type TaskInputResolver interface {
	ResolveTaskInput(context.Context, TaskInputRef) ([]byte, error)
}
type InferExecutor interface {
	RunInfer(context.Context, codec.Hash, store.InferTask) (store.InferTask, bool, error)
}
type VerifyExecutor interface {
	RunVerify(context.Context, codec.Hash, store.VerifyTask) (store.VerifyTask, bool, error)
}

type TaskRunner struct {
	cfg    TaskRunnerConfig
	wakeup chan struct{}
	mu     sync.Mutex
	infer  map[codec.Hash]store.InferTask
	verify map[codec.Hash]store.VerifyTask
	// slots is this node's entire model-execution budget, and it belongs to the
	// runner rather than to one scheduling pass. It used to be created fresh
	// inside every pass, which bounded the node only because passes could not
	// overlap; now that they do (see dispatch), a per-pass semaphore would bound
	// nothing at all -- MAX_CONCURRENCY executions per pass, times as many passes
	// as the poll interval allows.
	slots chan struct{}
	// inflightMu guards inflight, the responsibilities this process has an
	// executor goroutine for right now. See claimInflight.
	inflightMu sync.Mutex
	inflight   map[responsibilityKey]struct{}
	// cancels holds the cancel of each in-flight execution, so a stop reaches
	// work already in the model (S6). Guarded by inflightMu.
	cancels map[responsibilityKey]context.CancelFunc
	// execSlots holds each in-flight execution's execSlot, through which a
	// delivered infer gives its model slot back. Guarded by inflightMu.
	execSlots map[responsibilityKey]*execSlot
	// finishing holds the infer responsibilities released from their slot at
	// delivery, by task hash, with the ticket released. Guarded by inflightMu.
	finishing map[codec.Hash]codec.Hash

	// failedLeasesSwept is set once this process has returned the leases of
	// the infer records it found failed in the store (releaseFailedInferLeases).
	failedLeasesSwept atomic.Bool
	// executions counts every executor goroutine this runner has started, across
	// all passes. Run waits on it before returning so that a cancelled context
	// still drains in-flight work rather than leaving a task mid-commit while the
	// process tears its dependencies down.
	executions sync.WaitGroup
	// failureMu guards execFailure, the first durable-store write that an
	// asynchronously applied outcome could not complete. A pass no longer returns
	// such a failure directly -- the goroutine that hit it has no caller left to
	// return to -- so it is parked here and surfaced by the next Run iteration or
	// by the RunOnce whose batch it belonged to. Stopping the daemon on it is the
	// behaviour the batched write path had, and it is kept deliberately: a node
	// that cannot write its own task documents has no safe way to keep executing
	// against them.
	failureMu   sync.Mutex
	execFailure error
	// recoveryMu guards recoveryChecked, the set of task hashes whose committed
	// local objects this process has already audited. See
	// localObjectsRecoveryReason.
	recoveryMu      sync.Mutex
	recoveryChecked map[codec.Hash]struct{}
	// waitMu guards chainWaits, the per-task-round count of how many times this
	// process has been told to wait for a chain state. See traceChainWait.
	waitMu     sync.Mutex
	chainWaits map[string]uint64
	// recordWaits holds the dispatched infers whose last attempt ended waiting
	// for chain state the dispatch record settles (the record itself, or a
	// delivery paused by a REJECTED notice). The value turns true once the task
	// has been re-run early for its record, so that happens once per task. It
	// is guarded by mu. See RecordDispatchedInfer and recordInferRetry.
	recordWaits map[codec.Hash]bool
	// handraiseMu serializes Verifier handraise attempts. Two attempts at one
	// task-round must not overlap: the at-most-once claim only suppresses a
	// duplicate once the first attempt has *completed* it, so overlapping
	// attempts would both find the claim incomplete and both publish a
	// candidacy. On the direct stream only the poll loop's inbox drain reaches
	// here (the VerifierStream handler records the call and returns); the lock
	// still orders it against the legacy admitOpenVerify path tests drive and
	// against overlapping passes.
	//
	// handraiseMu also guards handraiseBlockWaits, the per-task-round record of
	// the block at which this round last refused with a chain-state wait. See
	// repeatedHandraiseBlockWait.
	handraiseMu         sync.Mutex
	handraiseBlockWaits map[string]handraiseBlockWait
	// dispatchClaimHook, when set (tests only), runs in dispatch right after
	// a responsibility's inflight claim succeeds and before the live record is
	// re-checked against the pass's snapshot.
	dispatchClaimHook func(responsibilityKey)
}

func NewTaskRunner(cfg TaskRunnerConfig) *TaskRunner {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = time.Second
	}
	if cfg.DispatchWaitInterval <= 0 {
		cfg.DispatchWaitInterval = time.Second
	}
	if cfg.VerifyDeadlineDeltaHeight == 0 {
		cfg.VerifyDeadlineDeltaHeight = 40
	}
	if cfg.MaxConcurrency == 0 {
		cfg.MaxConcurrency = 1
	}
	if cfg.RetryDelay <= 0 {
		cfg.RetryDelay = time.Minute
	}
	// Fifteen minutes is the ceiling an unattended node may put between two
	// attempts at one responsibility, not a target: the growth starts at
	// RetryDelay and most failures clear long before reaching it. The bound
	// exists because the alternative -- unbounded doubling -- would push a retry
	// past the task's own chain deadline and turn a recoverable outage into a
	// missed window.
	if cfg.MaxRetryDelay <= 0 {
		cfg.MaxRetryDelay = 15 * time.Minute
	}
	if cfg.MaxRetryDelay < cfg.RetryDelay {
		cfg.MaxRetryDelay = cfg.RetryDelay
	}
	if cfg.MaxRetryAttempts <= 0 {
		cfg.MaxRetryAttempts = 120
	}
	if cfg.VerifyExecutor == nil && cfg.Model != nil && cfg.LocalVerifierAddress != "" {
		cfg.VerifyExecutor = newProductionVerifyExecutor(cfg)
	}
	runner := &TaskRunner{
		cfg:             cfg,
		wakeup:          make(chan struct{}, 1),
		slots:           make(chan struct{}, int(cfg.MaxConcurrency)),
		inflight:        make(map[responsibilityKey]struct{}),
		cancels:         make(map[responsibilityKey]context.CancelFunc),
		recoveryChecked: make(map[codec.Hash]struct{}),
		chainWaits:      make(map[string]uint64),
		recordWaits:     make(map[codec.Hash]bool),
	}
	// A diffusion-only node has no model service and still works the tasks of
	// its image and video profiles, through the DiffusionWorker.
	if runner.cfg.InferExecutor == nil && (cfg.Model != nil || cfg.Diffusion != nil) && cfg.LocalWorkerAddress != "" {
		runner.cfg.InferExecutor = &productionInferExecutor{cfg: cfg, persist: runner.persistInferCheckpoint}
	}
	return runner
}

func (r *TaskRunner) Wake() {
	if r != nil {
		select {
		case r.wakeup <- struct{}{}:
		default:
		}
	}
}

func (r *TaskRunner) ActiveTasks() (map[codec.Hash]store.InferTask, map[codec.Hash]store.VerifyTask) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return copyInfer(r.infer), copyVerify(r.verify)
}

func (r *TaskRunner) ListActiveTasks(ctx context.Context) ([]ActiveTaskRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	inferHashes, inferRecords, err := layout.ListInferRecords(ctx, r.cfg.Store)
	if err != nil {
		return nil, err
	}
	verifyHashes, verifyRecords, err := layout.ListVerifyRecords(ctx, r.cfg.Store)
	if err != nil {
		return nil, err
	}
	rows := make([]ActiveTaskRecord, 0, len(inferRecords)+len(verifyRecords))
	for i, task := range inferRecords {
		rows = append(rows, ActiveTaskRecord{QueueID: "infer:" + hex.EncodeToString(inferHashes[i][:]), TaskID: task.TaskID, Role: "worker", Stage: "infer", Status: string(task.Stage), RetryCount: task.RetryCount, RetryAtUnixMilli: task.RetryAtUnixMilli, DueHeight: task.DeadlineHeight, LastError: task.LastError, AutoHalted: task.AutoHalted, HaltCode: task.HaltCode, HaltReason: task.HaltReason})
	}
	for i, task := range verifyRecords {
		rows = append(rows, ActiveTaskRecord{QueueID: "verify:" + hex.EncodeToString(verifyHashes[i][:]), TaskID: task.TaskID, Role: "verifier", Stage: "verify", Status: string(task.Stage), RetryCount: task.RetryCount, RetryAtUnixMilli: task.RetryAtUnixMilli, DueHeight: task.DeadlineHeight, LastError: task.LastError, AutoHalted: task.AutoHalted, HaltCode: task.HaltCode, HaltReason: task.HaltReason})
	}
	slices.SortFunc(rows, func(a, b ActiveTaskRecord) int { return strings.Compare(a.QueueID, b.QueueID) })
	return rows, nil
}

func (r *TaskRunner) RequeueActiveTask(ctx context.Context, queueID, reason string, retryAt time.Time) (ActiveTaskRecord, error) {
	parts := strings.SplitN(queueID, ":", 2)
	if len(parts) != 2 {
		return ActiveTaskRecord{}, fmt.Errorf("task queue %q does not exist", queueID)
	}
	raw, err := hex.DecodeString(parts[1])
	if err != nil || len(raw) != 32 {
		return ActiveTaskRecord{}, fmt.Errorf("task queue %q does not exist", queueID)
	}
	var hash codec.Hash
	copy(hash[:], raw)
	r.mu.Lock()
	defer r.mu.Unlock()
	switch parts[0] {
	case "infer":
		record, err := layout.GetInferRecord(ctx, r.cfg.Store, layout.StoredHash(hash))
		if err != nil {
			return ActiveTaskRecord{}, err
		}
		if record.Stage != layout.StageFailed {
			return ActiveTaskRecord{}, fmt.Errorf("task queue %q does not exist or is not failed", queueID)
		}
		// The operator asking for this responsibility to run again IS the act
		// that may release an auto-halt, and it is the only one. It happens
		// before the merge because mergeAutoHalt cannot express a clear -- that
		// is what stops a replayed Keeper assignment from doing it silently.
		if err := layout.ClearInferAutoHalt(ctx, r.cfg.Store, layout.StoredHash(hash)); err != nil {
			return ActiveTaskRecord{}, err
		}
		record.AutoHalt = layout.AutoHalt{}
		record.Stage = layout.StageQueued
		record.RetryCount = 0
		record.RetryAtUnixMilli = retryAt.UnixMilli()
		record.LastError = reason
		if err := layout.MergeInfer(ctx, r.cfg.Store, layout.StoredHash(hash), record); err != nil {
			return ActiveTaskRecord{}, err
		}
		r.Wake()
		return ActiveTaskRecord{QueueID: queueID, TaskID: record.TaskID, Role: "worker", Stage: "infer", Status: string(record.Stage), RetryAtUnixMilli: record.RetryAtUnixMilli, DueHeight: record.DeadlineHeight, LastError: record.LastError}, nil
	case "verify":
		record, err := layout.GetVerifyRecord(ctx, r.cfg.Store, layout.StoredHash(hash))
		if err != nil {
			return ActiveTaskRecord{}, err
		}
		if record.Stage != layout.StageFailed {
			return ActiveTaskRecord{}, fmt.Errorf("task queue %q does not exist or is not failed", queueID)
		}
		if err := layout.ClearVerifyAutoHalt(ctx, r.cfg.Store, layout.StoredHash(hash)); err != nil {
			return ActiveTaskRecord{}, err
		}
		record.AutoHalt = layout.AutoHalt{}
		record.Stage = layout.StageQueued
		record.RetryCount = 0
		record.RetryAtUnixMilli = retryAt.UnixMilli()
		record.LastError = reason
		if err := layout.MergeVerify(ctx, r.cfg.Store, layout.StoredHash(hash), record); err != nil {
			return ActiveTaskRecord{}, err
		}
		r.Wake()
		return ActiveTaskRecord{QueueID: queueID, TaskID: record.TaskID, Role: "verifier", Stage: "verify", Status: string(record.Stage), RetryAtUnixMilli: record.RetryAtUnixMilli, DueHeight: record.DeadlineHeight, LastError: record.LastError}, nil
	default:
		return ActiveTaskRecord{}, fmt.Errorf("task queue %q does not exist", queueID)
	}
}

// Run is the scheduling loop, and it deliberately does not call RunOnce.
//
// Every iteration starts the work that became due and returns immediately to the
// select below, so a wake-up published while earlier work is still in the model
// is consumed on the next tick instead of after that work drains. RunOnce still
// exists for the callers that need a pass to be complete when it returns; what
// it adds over dispatch -- waiting for the batch -- is precisely what must not
// happen here. See dispatch for the measurement.
//
// The context-cancelled path waits for the executors before returning, and that
// wait is load-bearing rather than tidy: cortexd's runner group blocks on this
// function and then tears the node's dependencies down, so returning while an
// execution is still between its model call and its durable write would pull the
// store out from under a task mid-commit. The batched waits this replaced gave
// the same guarantee as a side effect of their round structure.
func (r *TaskRunner) Run(ctx context.Context) error {
	// stop is the one exit. It drains the executors this loop started, then
	// decides whether the reason for stopping is worth reporting: a cancelled
	// context never is, because the store refuses every write on it and a clean
	// shutdown therefore manufactures its own errors -- out of the next load, and
	// out of the outcome writes still draining. Anything else is a node that
	// cannot read or write its own task documents, which must not keep executing
	// against them.
	stop := func(err error) error {
		r.executions.Wait()
		// The failure the drained executors parked is taken whatever the reason for stopping:
		// left behind, the next Run (the readiness gate reopening with a new context) would take
		// this generation's context.Canceled as its own fatal error and stop the daemon (D9
		// round-01 #1: GPU1's cx3 exited 9 ms after its gate reopened).
		pending := r.takeExecutionFailure()
		if err == nil {
			err = pending
		}
		if isContextShutdown(ctx, err) {
			return nil
		}
		return err
	}
	// A cancellation parked by a previous Run's executions belongs to that Run's context, not
	// this one: it is dropped. Any other parked failure is still this node's store refusing a
	// write and stops it below, as before.
	if err := r.takeExecutionFailure(); err != nil {
		if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			return stop(err)
		}
	}
	for {
		// Before dispatching, so a write failure parked by the previous
		// iteration's executors stops the node rather than being compounded by
		// another pass of work it also cannot record.
		if err := r.takeExecutionFailure(); err != nil {
			return stop(err)
		}
		if _, err := r.dispatch(ctx); err != nil {
			return stop(err)
		}
		timer := time.NewTimer(r.cfg.PollInterval)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return stop(nil)
		case <-r.wakeup:
			if !timer.Stop() {
				<-timer.C
			}
		case <-timer.C:
		}
	}
}
