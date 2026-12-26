package v1verify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/nodewire"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// Chain is the chain surface the engine reads. View is the task's
// V1AuditMaterial answer (panel, material lock with holder_builder, reference
// Verifiers), read on every step: deadlines move with outage extensions and a
// corrupt ruling freezes the panel, so none is cached.
type Chain interface {
	Height(ctx context.Context) (uint64, error)
	View(ctx context.Context, taskID [32]byte) (*taskv1.V1AuditMaterialViewV1, error)
	Facts(ctx context.Context, taskID [32]byte) (Facts, error)
}

// ErrTaskNotFound is the chain's answer for an unknown task.
var ErrTaskNotFound = errors.New("v1verify: the chain does not know the task")

// ErrLocalFault marks a failure of this node itself (reading the chain,
// signing, resolving an endpoint, its own configuration): it is never counted
// against the holder or reported (round 1, 问题 9).
var ErrLocalFault = errors.New("v1verify: this node's own fault")

// SeatRef is one task the chain names this node for (SeatLister).
type SeatRef struct {
	TaskID    string
	Reference bool
	// Standing: a substitute place not woken yet (no event names it until
	// its activation, so finding it here is expected, not an alarm).
	Standing bool
}

// SeatLister is the optional chain query of the V1 tasks a Verifier holds a
// seat or a substitute place in, or covers as a reference Verifier, that are
// not concluded. The reconcile pass tracks every task it names, so a missed or
// lagging event stream loses no seat (round 1, 问题 12).
//
// truncated is the chain's seats_truncated: the list stopped at the query's
// scan bound, so seats it does not list may exist. The event stream stays
// authoritative; nothing is concluded from a seat's absence (it never is).
type SeatLister interface {
	InFlightSeats(ctx context.Context, verifier string) (seats []SeatRef, truncated bool, err error)
}

// SeatCommitReader is the optional chain query of the commit the chain holds
// for this node's seat (nil, false when none).
type SeatCommitReader interface {
	SeatCommit(ctx context.Context, taskID [32]byte, verifier string) ([]byte, bool, error)
}

// NotHolderError is a Task Builder's NOT_HOLDER answer, naming the holder it
// knows. It is a re-route, never an unavailable material (第 3 节第 8 条).
type NotHolderError struct {
	Asked  string
	Holder string
}

func (e *NotHolderError) Error() string {
	return fmt.Sprintf("Task Builder %s does not hold the material (NOT_HOLDER, holder %q)", e.Asked, e.Holder)
}

// Fetcher downloads the locked envelope and its key from one Task Builder.
type Fetcher interface {
	Fetch(ctx context.Context, holder string, taskID [32]byte) (Download, error)
}

// BlockTimeReader is an optional Chain extension returning the committed block
// header timestamp at height (1-indexed), used to measure the real on-chain
// block interval for MM7 checker deadlines when Config.BlockInterval is 0 (F-4 / 中-4).
type BlockTimeReader interface {
	BlockTime(ctx context.Context, height uint64) (time.Time, error)
}

// ComputeInput is one checked material and its chain facts.
type ComputeInput struct {
	ChainID  string
	TaskID   [32]byte
	Verifier string
	Facts    Facts
	View     *taskv1.V1AuditMaterialViewV1
	Bundle   auditmaterial.Bundle
	// CurrentHeight and ComputeLimit record the chain height and attempt limit
	// height (seat deadline minus ReportMarginBlocks) at which Compute started.
	CurrentHeight uint64
	ComputeLimit  uint64
	// MM7DeadlineFunc and MM7UntilHeightFunc bound step-checker recomputation
	// strictly for MM7 image/speech step checkers ONLY, leaving TextComputer
	// and non-MM7 Video (ivcw) Compute calls un-cancelled by computeLimit
	// height or wall-clock, identical to 0ee8a0f (R6-C4).
	MM7DeadlineFunc    func(ctx context.Context) (time.Time, bool)
	MM7UntilHeightFunc func(ctx context.Context) (context.Context, context.CancelFunc)
}

// Computer recomputes the sample of a checked material. It returns an error
// wrapping ErrWorkerEvidenceInvalid for evidence that contradicts itself,
// and any other error for a failure of this node (never reported).
type Computer interface {
	Compute(ctx context.Context, in ComputeInput) (Sample, error)
}

// Identity signs with this node's current Cortex service key.
type Identity interface {
	ServiceNonce(ctx context.Context) (uint64, error)
	SignDigest(ctx context.Context, digest codec.Hash) ([]byte, error)
}

// TxOutcome is the chain's answer to one submission. Accepted includes the
// replay of an identical commit or reveal (the chain answers it as a no-op).
type TxOutcome struct {
	Accepted bool
	Reason   string
	// Skipped: nothing was sent, the caller's last check before signing
	// (ReferenceStillOpen) said the transaction is no longer wanted.
	Skipped bool
}

// ReferenceStillOpen is the last check of a reference verdict, made by the
// transaction layer once it holds the signer's lock, right before signing:
// false when the task is no longer with the reference group (I5 item 2).
type ReferenceStillOpen func(ctx context.Context) (bool, error)

// Tx submits this node's own transactions: commit, reveal and report under
// its current service address, the reference verdict under the reference
// Verifier's operator address. No Task Builder relays any of them.
type Tx interface {
	SubmitCommit(ctx context.Context, commit nodewire.VerifyCommitV1, deadline uint64) (TxOutcome, error)
	SubmitResult(ctx context.Context, receipt nodewire.ResultReceiptV3, deadline uint64) (TxOutcome, error)
	SubmitReport(ctx context.Context, taskID [32]byte, reason uint32, deadline uint64) (TxOutcome, error)
	SubmitReferenceVerdict(ctx context.Context, msg *taskv1.MsgSubmitReferenceVerdict, deadline uint64, open ReferenceStillOpen) (TxOutcome, error)
}

// Report reasons (task.v1.DataUnavailableReasonV1).
const (
	ReasonBuilderUnavailable    uint32 = 1
	ReasonWorkerEvidenceInvalid uint32 = 2
)

// Config tunes the engine.
type Config struct {
	ChainID  string
	Operator string
	// Reference: this node acts for the reference group it is registered in.
	Reference          bool
	MaxConcurrent      int
	FetchRetry         int
	ReportAfterBlocks  uint64
	ReportMarginBlocks uint64
	RevealWarnBlocks   uint64
	MaxBundleBytes     uint64
	PollEvery          time.Duration
	ReconcileEvery     time.Duration
	// BlockInterval optionally overrides the block time used to compute a
	// wall-clock deadline (CORTEX_CHECKER_DEADLINE_UNIX) strictly for MM7 step
	// checkers. Zero measures the real block interval from on-chain block
	// header timestamps (BlockTimeReader, h vs max(1, h-20)) or observed chain
	// heights, never cancelling Text or non-MM7 Video verification by wall clock
	// and never assuming 1s/block (F-4 / 中-4).
	BlockInterval time.Duration
	// Now optionally overrides time.Now for deterministic deadline unit tests.
	Now func() time.Time
	// ClosedRetentionBlocks keeps a closed record for diagnostics.
	ClosedRetentionBlocks uint64
	// MaxDownloads bounds the downloads running at once, and
	// MaxDownloadsPerHolder those from one holding Task Builder, so a holder
	// that stalls its downloads holds up only its own tasks. Downloads do not
	// take a MaxConcurrent slot: those bound the recomputes (round 2, N2).
	MaxDownloads          int
	MaxDownloadsPerHolder int
	// PollerCursor reads the Keeper event poller's processed height; a pass
	// alarms when it lags the chain by PollerLagAlarmBlocks or more.
	PollerCursor         func(ctx context.Context) (uint64, error)
	PollerLagAlarmBlocks uint64
	// LowBalance reports whether the service address can no longer pay for
	// this node's transactions (a description when it cannot).
	LowBalance func(ctx context.Context) (string, bool, error)
	// ReferenceStaggerBlocks is the gap between two covering reference
	// Verifiers' verdicts on one task after each one's own sample is ready,
	// and ReferenceTurnBlocks the gap between their turns counted from the
	// chain's reference request (ReferenceSubmitHeight); 0 is
	// DefaultReferenceStaggerBlocks / DefaultReferenceTurnBlocks.
	ReferenceStaggerBlocks, ReferenceTurnBlocks uint64
	// SourceHedgeAfter is how long the holder (then each further Task Builder
	// of the task) may take before the next one is asked as well; one that
	// fails is followed at once. 0 is DefaultSourceHedgeAfter.
	SourceHedgeAfter time.Duration
}

// Engine drives this node's V1 panel seats and reference tasks.
type Engine struct {
	cfg     Config
	chain   Chain
	fetch   Fetcher
	compute Computer
	id      Identity
	tx      Tx
	records *Records
	log     *slog.Logger
	sem     chan struct{}
	dl      chan struct{}
	// perHolder bounds the downloads from each holding Task Builder.
	perHolder map[string]chan struct{}
	wake      chan struct{}
	mu        sync.Mutex
	inflight  map[string]bool
	// taskLocks serialise the steps of one task.
	taskLocks sync.Map
	stats     Stats
	statsMu   sync.Mutex
	// stopped: the path was stopped (role lock switched away from VERIFIER);
	// chain events are no longer taken.
	stopped atomic.Bool

	blockClockMu   sync.Mutex
	blockTimes     map[uint64]time.Time
	firstObsHeight uint64
	firstObsAt     time.Time
	lastObsHeight  uint64
	lastObsAt      time.Time
}

// Stop makes the engine take no more chain events; Run is ended by its
// context.
func (e *Engine) Stop() { e.stopped.Store(true) }

// Resume makes a stopped engine take chain events again (the role lock came
// back to VERIFIER).
func (e *Engine) Resume() { e.stopped.Store(false) }

// Stats are the engine's counters.
type Stats struct {
	Commits, Reveals, Reports, ReferenceVerdicts, FetchFailures, NotHolderReroutes, RevealAlarms uint64
	LocalFaults, TxRefusals, ReconciledSeats, PollerLagAlarms, BalanceAlarms, SeatListTruncated  uint64
	// ReplicaDownloads: materials another Task Builder than the holder served.
	ReplicaDownloads uint64
}

// New builds an engine; it starts nothing.
func New(cfg Config, chain Chain, fetch Fetcher, compute Computer, id Identity, tx Tx, records *Records, log *slog.Logger) (*Engine, error) {
	if chain == nil || fetch == nil || compute == nil || id == nil || tx == nil || records == nil {
		return nil, fmt.Errorf("v1verify needs the chain, fetcher, computer, identity, transactions and record store")
	}
	if cfg.ChainID == "" || cfg.Operator == "" {
		return nil, fmt.Errorf("v1verify needs the chain id and this node's operator address")
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = 1
	}
	if cfg.FetchRetry <= 0 {
		cfg.FetchRetry = 1
	}
	if cfg.ReportMarginBlocks < 3 {
		cfg.ReportMarginBlocks = 3
	}
	if cfg.PollEvery <= 0 {
		cfg.PollEvery = 2 * time.Second
	}
	if cfg.ReconcileEvery <= 0 {
		cfg.ReconcileEvery = time.Minute
	}
	if cfg.ClosedRetentionBlocks == 0 {
		cfg.ClosedRetentionBlocks = 20_000
	}
	if cfg.MaxDownloads <= 0 {
		cfg.MaxDownloads = 16
	}
	if cfg.MaxDownloadsPerHolder <= 0 {
		cfg.MaxDownloadsPerHolder = 2
	}
	if cfg.SourceHedgeAfter <= 0 {
		cfg.SourceHedgeAfter = DefaultSourceHedgeAfter
	}
	if cfg.PollerLagAlarmBlocks == 0 {
		cfg.PollerLagAlarmBlocks = 30
	}
	if log == nil {
		log = slog.Default()
	}
	return &Engine{cfg: cfg, chain: chain, fetch: fetch, compute: compute, id: id, tx: tx, records: records,
		log: log.With("component", "v1verify"), sem: make(chan struct{}, cfg.MaxConcurrent), dl: make(chan struct{}, cfg.MaxDownloads), wake: make(chan struct{}, 1),
		inflight: map[string]bool{}}, nil
}

// Stats returns a copy of the counters.
func (e *Engine) Stats() Stats {
	e.statsMu.Lock()
	defer e.statsMu.Unlock()
	return e.stats
}

func (e *Engine) count(f func(*Stats)) {
	e.statsMu.Lock()
	f(&e.stats)
	e.statsMu.Unlock()
}

// Track writes a record for a task this node was named for (it never
// overwrites one) and wakes the loop. It is what the chain events call.
func (e *Engine) Track(ctx context.Context, taskID string, role Role, height uint64, backupDeadline uint64) error {
	if _, err := ParseTaskID(taskID); err != nil {
		return err
	}
	lock := e.taskLock(taskID)
	lock.Lock()
	defer lock.Unlock()
	rec, err := e.records.Get(ctx, taskID)
	switch {
	case errors.Is(err, ErrNotFound):
		rec = Record{TaskID: taskID, Role: role, Stage: StageAssigned, CreatedHeight: height, UpdatedHeight: height,
			BackupDeadline: backupDeadline}
		if err := e.records.Put(ctx, rec); err != nil {
			return err
		}
		e.log.Info("V1 task tracked", "task", taskID, "role", role, "height", height)
	case err != nil:
		return err
	default:
		changed := false
		if backupDeadline != 0 && rec.BackupDeadline != backupDeadline {
			rec.BackupDeadline, rec.BackupDeadlineLock, changed = backupDeadline, 0, true
		}
		if rec.Stage.Terminal() {
			// A closed record named again (a substitute seat, the reference
			// stage) is reopened: the view decides what is left to do.
			rec.Stage, rec.ClosedReason, changed = StageAssigned, "", true
		}
		if changed {
			if err := e.records.Put(ctx, rec); err != nil {
				return err
			}
		}
	}
	e.Wake()
	return nil
}

// Wake asks the loop for a pass now.
func (e *Engine) Wake() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// Known reports whether a record exists for the task.
func (e *Engine) Known(ctx context.Context, taskID string) bool {
	_, err := e.records.Get(ctx, taskID)
	return err == nil
}

func (e *Engine) taskLock(taskID string) *sync.Mutex {
	l, _ := e.taskLocks.LoadOrStore(taskID, &sync.Mutex{})
	return l.(*sync.Mutex)
}

// Run drives every open record until ctx ends: a pass on every poll and on
// every wake, and a full reconcile (closed-record pruning included) every
// ReconcileEvery. A restart resumes from the stored records.
func (e *Engine) Run(ctx context.Context) error {
	poll, reconcile := time.NewTicker(e.cfg.PollEvery), time.NewTicker(e.cfg.ReconcileEvery)
	defer poll.Stop()
	defer reconcile.Stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	e.pass(ctx, &wg, true)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-poll.C:
			e.pass(ctx, &wg, false)
		case <-e.wake:
			e.pass(ctx, &wg, false)
		case <-reconcile.C:
			e.pass(ctx, &wg, true)
		}
	}
}

func (e *Engine) pass(ctx context.Context, wg *sync.WaitGroup, full bool) {
	recs, err := e.records.List(ctx)
	if err != nil {
		e.log.Error("list V1 verify records", "error", err)
		return
	}
	height := uint64(0)
	if full {
		height, _ = e.chain.Height(ctx)
		if added := e.reconcile(ctx, height); added {
			if recs, err = e.records.List(ctx); err != nil {
				e.log.Error("list V1 verify records", "error", err)
				return
			}
		}
	}
	for _, rec := range recs {
		if rec.Stage.Terminal() {
			if full && height > 0 && height > rec.UpdatedHeight+e.cfg.ClosedRetentionBlocks {
				_ = e.records.Delete(ctx, rec.TaskID)
			}
			continue
		}
		e.mu.Lock()
		busy := e.inflight[rec.TaskID]
		if !busy {
			e.inflight[rec.TaskID] = true
		}
		e.mu.Unlock()
		if busy {
			continue
		}
		wg.Add(1)
		go func(taskID string) {
			defer wg.Done()
			defer func() {
				e.mu.Lock()
				delete(e.inflight, taskID)
				e.mu.Unlock()
			}()
			if err := e.Step(ctx, taskID); err != nil && ctx.Err() == nil {
				e.log.Warn("V1 verify step", "task", taskID, "error", err)
			}
		}(rec.TaskID)
	}
}

// reconcile is the full pass's check against the chain itself: it tracks
// every in-flight task the chain names this node for (when the chain serves
// the query), alarms when the event poller lags, and alarms on a service
// address that can no longer pay. It reports whether a record was added.
func (e *Engine) reconcile(ctx context.Context, height uint64) bool {
	added := false
	if l, ok := e.chain.(SeatLister); ok {
		seats, truncated, err := l.InFlightSeats(ctx, e.cfg.Operator)
		if err != nil {
			e.log.Warn("reconcile: list this node's in-flight V1 seats", "error", err)
		}
		if truncated {
			e.count(func(s *Stats) { s.SeatListTruncated++ })
			e.log.Warn("reconcile: the chain's seat list is truncated; seats past it are found from the event stream only", "listed", len(seats))
		}
		for _, seat := range seats {
			if e.Known(ctx, seat.TaskID) {
				continue
			}
			role := RoleSeat
			if seat.Reference {
				role = RoleReference
			}
			if err := e.Track(ctx, seat.TaskID, role, height, 0); err != nil {
				e.log.Error("reconcile: track a seat the event stream missed", "task", seat.TaskID, "error", err)
				continue
			}
			added = true
			if seat.Standing {
				e.log.Info("reconcile: tracking a standing substitute place", "task", seat.TaskID)
				continue
			}
			e.count(func(s *Stats) { s.ReconciledSeats++ })
			e.log.Warn("ALARM: reconcile found a V1 seat the event stream did not deliver", "task", seat.TaskID, "reference", seat.Reference)
		}
	}
	if e.cfg.PollerCursor != nil && height > 0 {
		cursor, err := e.cfg.PollerCursor(ctx)
		if err == nil && cursor+e.cfg.PollerLagAlarmBlocks <= height {
			e.count(func(s *Stats) { s.PollerLagAlarms++ })
			e.log.Error("ALARM: the Keeper event poller lags the chain; V1 seats may be noticed late", "cursor", cursor, "height", height)
		}
	}
	if e.cfg.LowBalance != nil {
		if what, low, err := e.cfg.LowBalance(ctx); err == nil && low {
			e.count(func(s *Stats) { s.BalanceAlarms++ })
			e.log.Error("ALARM: the service address cannot pay for V1 commits and reveals", "balance", what)
		}
	}
	return added
}

// Step advances one task against the chain's current view.
func (e *Engine) Step(ctx context.Context, taskID string) error {
	lock := e.taskLock(taskID)
	lock.Lock()
	defer lock.Unlock()
	rec, err := e.records.Get(ctx, taskID)
	if err != nil {
		return err
	}
	if rec.Stage.Terminal() {
		return nil
	}
	id, err := rec.TaskBytes()
	if err != nil {
		return err
	}
	height, err := e.chain.Height(ctx)
	if err != nil {
		return err
	}
	view, err := e.chain.View(ctx, id)
	if errors.Is(err, ErrTaskNotFound) {
		// A task the chain no longer knows was concluded and compacted.
		return e.close(ctx, &rec, height, "the chain no longer knows the task")
	}
	if err != nil {
		return err
	}
	panel := view.GetPanel()
	if view.GetConclusion() != taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED ||
		(panel != nil && panel.GetStage() == taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_CLOSED) {
		return e.close(ctx, &rec, height, "the audit concluded: "+view.GetConclusion().String())
	}
	if panel == nil {
		return nil // drawn in a later block
	}
	switch panel.GetStage() {
	case taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_AWAITING_ASSIGNMENT, taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_AWAITING_MATERIAL:
		// Before the lock, or frozen after a corrupt-material ruling until the
		// re-upload is locked (package B): no seat can commit or report.
		if rec.Stage != StageAwaitingMaterial {
			rec.Stage = StageAwaitingMaterial
			return e.save(ctx, &rec, height)
		}
		return nil
	case taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_VERIFYING:
		return e.stepSeat(ctx, &rec, id, view, height)
	case taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_REFERENCE:
		return e.stepReference(ctx, &rec, id, view, height)
	}
	return nil
}

func (e *Engine) save(ctx context.Context, rec *Record, height uint64) error {
	rec.UpdatedHeight = height
	return e.records.Put(ctx, *rec)
}

func (e *Engine) close(ctx context.Context, rec *Record, height uint64, why string) error {
	if rec.CommitConfirmed && !rec.RevealConfirmed && rec.Role == RoleSeat {
		e.log.Warn("V1 task closed with this node's commit unrevealed", "task", rec.TaskID, "why", why)
	}
	rec.Stage, rec.ClosedReason = StageClosed, why
	e.log.Info("V1 task closed", "task", rec.TaskID, "why", why, "height", height)
	return e.save(ctx, rec, height)
}

// AwaitingStepSeed reports a step-sampled panel whose material is locked but
// whose step_seed is not drawn yet (CHAINFIX1: drawn from the first proposer
// beacons from the lock + 2 on).
func AwaitingStepSeed(view *taskv1.V1AuditMaterialViewV1) bool {
	if !IsStepSampled(view) {
		return false
	}
	_, err := StepSeed(view)
	return err != nil
}

// awaitSeed records that the task waits for its step seed.
func (e *Engine) awaitSeed(ctx context.Context, rec *Record, height uint64) error {
	if rec.Stage == StageAwaitingSeed {
		return nil
	}
	rec.Stage = StageAwaitingSeed
	e.log.Info("V1 step-sampled panel waits for its step seed", "task", rec.TaskID, "height", height)
	return e.save(ctx, rec, height)
}

// seatOf returns this node's seat index, or -1.
func seatOf(panel *taskv1.V1PanelAssignmentState, me string) int {
	return slices.Index(panel.GetSeatOccupants(), me)
}

func isBackupOf(panel *taskv1.V1PanelAssignmentState, me string) bool {
	return panel.GetBackupReferenceVerifier() == me || slices.Contains(panel.GetBackupIndependentVerifiers(), me)
}

// SeatDeadline is the commit deadline of this node's seat, read from the
// panel (it moves with outage extensions, and a re-upload restarts every open
// seat on a full primary window). A substitute's deadline is the substitute
// window's, or the one its activation event named if that is earlier.
func SeatDeadline(panel *taskv1.V1PanelAssignmentState, rec Record, me string) uint64 {
	primary, backup := panel.GetPrimaryCommitDeadlineHeight(), panel.GetBackupCommitDeadlineHeight()
	if slices.Contains(panel.GetPrimaryVerifiers(), me) || !isBackupOf(panel, me) || backup == 0 {
		return primary
	}
	d := backup
	if rec.BackupDeadline != 0 && rec.BackupDeadlineLock == panel.GetMaterialLockedHeight() && rec.BackupDeadline < d {
		d = rec.BackupDeadline
	}
	return d
}

// resetForMaterial forgets what was derived from an earlier material: the
// chain cleared the commits made on it (a re-upload re-opens every open seat).
func resetForMaterial(rec *Record, lockHeight uint64, bundleHash string) {
	if rec.MaterialLockedHeight == lockHeight && rec.BundleHash == bundleHash {
		return
	}
	rec.MaterialLockedHeight, rec.BundleHash = lockHeight, bundleHash
	if rec.CommitHash != "" && !rec.RevealConfirmed {
		rec.PrevSample, rec.PrevSalt, rec.PrevCommitHash = rec.Sample, rec.Salt, rec.CommitHash
	}
	rec.Refusals, rec.NextTx, rec.LastRefusal, rec.CommitBlocked = nil, nil, "", false
	rec.Sample, rec.Salt, rec.ValueRoot, rec.CommitHash = nil, "", "", ""
	rec.CommitSentHeight, rec.CommitConfirmed, rec.RevealConfirmed = 0, false, false
	rec.ReferenceReadyHeight = 0
	rec.FetchFailures, rec.FirstFailHeight, rec.LastFailHeight, rec.LastFailure, rec.LastFailureKind = 0, 0, 0, "", ""
}

func (e *Engine) stepSeat(ctx context.Context, rec *Record, id [32]byte, view *taskv1.V1AuditMaterialViewV1, height uint64) error {
	panel := view.GetPanel()
	me := e.cfg.Operator
	seat := seatOf(panel, me)
	lockHeight := panel.GetMaterialLockedHeight()
	bundleHash := hex.EncodeToString(view.GetMaterial().GetBundleHash())
	if rec.BackupDeadline != 0 && rec.BackupDeadlineLock == 0 {
		rec.BackupDeadlineLock = lockHeight
	}
	if seat < 0 {
		if isBackupOf(panel, me) && !rec.CommitConfirmed {
			// A substitute not woken (yet): its activation event wakes this.
			return nil
		}
		return e.close(ctx, rec, height, "this node holds no seat of the panel")
	}
	rec.Role, rec.SeatIndex = RoleSeat, seat
	resetForMaterial(rec, lockHeight, bundleHash)
	if AwaitingStepSeed(view) {
		// CHAINFIX1 final: a step-sampled panel waits for its seed after the
		// lock; its windows run from the block that draws it. Nothing is
		// downloaded, committed or reported until then.
		return e.awaitSeed(ctx, rec, height)
	}

	verifyDeadline := panel.GetVerifyDeadlineHeight()
	if panel.GetEarlyRevealOpen() {
		if rec.CommitHash == "" || !rec.CommitConfirmed {
			if rec.CommitHash != "" {
				// Sent but never seen taken: re-send; a replay of an accepted
				// commit is taken, any other is refused and changes nothing.
				return e.reveal(ctx, rec, id, view, height)
			}
			return nil // no commit on this material: nothing to reveal
		}
		return e.reveal(ctx, rec, id, view, height)
	}
	deadline := SeatDeadline(panel, *rec, me)
	if rec.CommitHash != "" {
		if !rec.CommitConfirmed {
			return e.sendCommit(ctx, rec, id, height, verifyDeadline)
		}
		if verifyDeadline > height && verifyDeadline-height < e.cfg.RevealWarnBlocks {
			e.log.Warn("ALARM: committed, reveals not open yet, close to the verify deadline", "task", rec.TaskID, "verify_deadline", verifyDeadline, "height", height)
		}
		return nil
	}
	if deadline == 0 || height > deadline {
		if rec.Stage != StageClosed {
			e.log.Warn("seat commit window closed before this node committed", "task", rec.TaskID, "deadline", deadline, "height", height, "last_failure", rec.LastFailure)
		}
		return nil
	}
	if rec.ReportedLockHeight == lockHeight && rec.ReportedReason == ReasonWorkerEvidenceInvalid {
		return nil // the task went to the reference group
	}
	if rec.CommitBlocked {
		return nil // the chain holds a commit this node cannot open: an alarm was raised
	}
	if rec.Sample == nil {
		if err := e.obtainSample(ctx, rec, id, view, height, deadline, taskv1.V1DataUnavailableStageV1_V1_DATA_UNAVAILABLE_STAGE_V1_PANEL); err != nil {
			return err
		}
		if rec.Sample == nil {
			return nil
		}
	}
	return e.commit(ctx, rec, id, height, verifyDeadline)
}

// obtainSample downloads, checks and recomputes, recording failures and
// reporting them when due. It leaves rec.Sample set on success. A download
// holds a download slot (MaxDownloads, MaxDownloadsPerHolder) and a
// recompute holds one of MaxConcurrent slots; a report never waits for
// either. Every download attempt, and every wait for a recompute slot, ends
// when the chain reaches the seat's deadline less the report margin (问题 6,
// 22; round 2, N2).
func (e *Engine) obtainSample(ctx context.Context, rec *Record, id [32]byte, view *taskv1.V1AuditMaterialViewV1, height, deadline uint64, stage taskv1.V1DataUnavailableStageV1) error {
	lock := view.GetMaterial()
	if lock.GetPhase() != taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED {
		return nil
	}
	if height < rec.LocalRetryHeight {
		return nil // this node's own failure a few blocks ago: wait (LocalRetryBlocks)
	}
	facts, err := e.chain.Facts(ctx, id)
	if err != nil {
		return fmt.Errorf("chain facts: %w", err)
	}
	if deadline > 0 && height+e.cfg.ReportMarginBlocks >= deadline && rec.FetchFailures > 0 &&
		rec.LastFailureKind == FailureUnavailable && rec.ReportedLockHeight != rec.MaterialLockedHeight {
		// Inside the margin after earlier failures: the report goes first,
		// so a long last try cannot make it late; the try still follows (a
		// commit on a material that came back withdraws the report).
		if err := e.fetchFailed(ctx, rec, id, height, deadline, stage, FailureUnavailable, errors.New(rec.LastFailure)); err != nil {
			return err
		}
	}
	limit := attemptLimit(height, deadline, e.cfg.ReportMarginBlocks)
	attemptCtx, cancel := e.untilHeight(ctx, limit)
	download, err := e.downloadAny(attemptCtx, id, lock)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, ErrLocalFault) {
			e.localFault(ctx, rec, height)
			e.log.Error("ALARM: this node could not ask for the V1 material (its own fault, not reported)", "task", rec.TaskID, "error", err)
			return err
		}
		if now, herr := e.chain.Height(ctx); herr == nil && now > height {
			height = now
		}
		return e.fetchFailed(ctx, rec, id, height, deadline, stage, FailureUnavailable, err)
	}
	bundle, err := CheckMaterial(e.cfg.ChainID, id, lock, facts, download, e.cfg.MaxBundleBytes)
	download.Key.Zero()
	if err != nil {
		// Every byte has arrived here, so the holder can prove delivery
		// (package B nexus N6): only a content mismatch against the chain
		// is reported at once. A wrong key is the holder's answer, retried
		// like a transport failure; anything else is this node's own.
		var check *CheckError
		var key *KeyMismatchError
		switch {
		case errors.As(err, &check):
			return e.fetchFailed(ctx, rec, id, height, deadline, stage, FailureCorrupt, err)
		case errors.As(err, &key):
			return e.fetchFailed(ctx, rec, id, height, deadline, stage, FailureUnavailable, err)
		}
		e.localFault(ctx, rec, height)
		e.log.Error("ALARM: this node could not check a fully downloaded material (its own fault; not reported)", "task", rec.TaskID, "error", err)
		return err
	}
	defer bundle.Zero()
	rec.Stage = StageChecked
	slotCtx, slotCancel := e.untilHeight(ctx, limit)
	select {
	case e.sem <- struct{}{}:
		slotCancel()
	case <-slotCtx.Done():
		slotCancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Every recompute slot stayed busy until the deadline less the
		// margin: this node's own capacity, never reported.
		e.localFault(ctx, rec, height)
		e.log.Error("ALARM: no recompute slot before the seat's deadline (this node's capacity; not reported)", "task", rec.TaskID, "deadline", deadline)
		return fmt.Errorf("%w: no recompute slot before the deadline", ErrLocalFault)
	}
	defer func() { <-e.sem }()
	nowHeight := height
	if h, herr := e.chain.Height(ctx); herr == nil && h > 0 {
		e.observeHeight(h)
		if h > nowHeight {
			nowHeight = h
		}
	} else if nowHeight > 0 {
		e.observeHeight(nowHeight)
	}
	computeLimit := attemptLimit(nowHeight, deadline, e.cfg.ReportMarginBlocks)
	sample, err := e.compute.Compute(ctx, ComputeInput{
		ChainID:       e.cfg.ChainID,
		TaskID:        id,
		Verifier:      e.cfg.Operator,
		Facts:         facts,
		View:          view,
		Bundle:        bundle,
		CurrentHeight: nowHeight,
		ComputeLimit:  computeLimit,
		MM7DeadlineFunc: func(dctx context.Context) (time.Time, bool) {
			return e.MM7ComputeDeadline(dctx, nowHeight, computeLimit)
		},
		MM7UntilHeightFunc: func(dctx context.Context) (context.Context, context.CancelFunc) {
			return e.untilHeight(dctx, computeLimit)
		},
	})
	if err != nil {
		if (errors.Is(err, ErrWorkerEvidenceForged) || errors.Is(err, ErrInputNotRendered)) &&
			stage == taskv1.V1DataUnavailableStageV1_V1_DATA_UNAVAILABLE_STAGE_V1_REFERENCE {
			// The reference group judges: evidence provably forged by the
			// Worker's own signed commitments (LEAD_DECISIONS 第 3 条), or
			// input ids that are not input.bin as the pinned template renders
			// it (round 5 ruling 1), is a hard reject, submitted as the
			// reference verdict.
			s := HardRejectSample(view)
			rec.Sample, rec.Stage = &s, StageComputed
			e.log.Warn("reference Verifier: forged Worker evidence, concluding HARD_REJECT", "task", rec.TaskID, "error", err)
			return e.save(ctx, rec, height)
		}
		if errors.Is(err, ErrWorkerEvidenceInvalid) {
			return e.fetchFailed(ctx, rec, id, height, deadline, stage, FailureEvidence, err)
		}
		e.localFault(ctx, rec, height)
		e.log.Error("ALARM: this node could not recompute a checked material (not reported: the failure is this node's)", "task", rec.TaskID, "error", err)
		return err
	}
	if sample.BillingNote != "" {
		e.log.Warn("V1 billing check", "task", rec.TaskID, "billing_check_verdict", sample.BillingCheckVerdict, "why", sample.BillingNote)
	}
	rec.Sample = &sample
	rec.Stage = StageComputed
	rec.FetchFailures, rec.FirstFailHeight, rec.LastFailHeight, rec.LastFailure, rec.LastFailureKind = 0, 0, 0, "", ""
	return e.save(ctx, rec, height)
}

// attemptLimit is the height a download attempt ends at: the deadline less
// the report margin, but at least minAttemptBlocks after now (a seat first
// seen late still gets one real try before any report) and never past the
// deadline. 0: no deadline.
func attemptLimit(height, deadline, margin uint64) uint64 {
	if deadline == 0 {
		return 0
	}
	limit := deadline - min(deadline, margin)
	if limit < height+minAttemptBlocks {
		limit = height + minAttemptBlocks
	}
	return min(limit, deadline)
}

const minAttemptBlocks = 3

func (e *Engine) now() time.Time {
	if e != nil && e.cfg.Now != nil {
		return e.cfg.Now()
	}
	return time.Now()
}

func (e *Engine) observeHeight(height uint64) {
	if height == 0 {
		return
	}
	now := e.now()
	e.blockClockMu.Lock()
	defer e.blockClockMu.Unlock()
	if e.firstObsHeight == 0 || height < e.firstObsHeight {
		e.firstObsHeight = height
		e.firstObsAt = now
		e.lastObsHeight = height
		e.lastObsAt = now
		return
	}
	if height > e.lastObsHeight {
		e.lastObsHeight = height
		e.lastObsAt = now
	}
}

func (e *Engine) cachedBlockTime(ctx context.Context, bt BlockTimeReader, height uint64) (time.Time, error) {
	e.blockClockMu.Lock()
	if e.blockTimes != nil {
		if ts, ok := e.blockTimes[height]; ok {
			e.blockClockMu.Unlock()
			return ts, nil
		}
	}
	e.blockClockMu.Unlock()

	ts, err := bt.BlockTime(ctx, height)
	if err != nil {
		return time.Time{}, err
	}

	e.blockClockMu.Lock()
	if e.blockTimes == nil || len(e.blockTimes) >= 128 {
		e.blockTimes = make(map[uint64]time.Time, 32)
	}
	e.blockTimes[height] = ts
	e.blockClockMu.Unlock()
	return ts, nil
}

// measureMM7BlockInterval returns the configured BlockInterval when > 0, or
// measures the real block interval from on-chain block header timestamps
// (currentHeight vs max(1, currentHeight-20)) or observed chain height cadence
// when Config.BlockInterval == 0, falling back to Config.BlockInterval only
// when < 2 blocks exist on chain — never assuming 1s/block (F-4 / 中-4).
func (e *Engine) measureMM7BlockInterval(ctx context.Context, currentHeight uint64) time.Duration {
	if e.cfg.BlockInterval > 0 {
		return e.cfg.BlockInterval
	}
	if currentHeight >= 2 {
		if bt, ok := e.chain.(BlockTimeReader); ok {
			prevH := uint64(1)
			if currentHeight > 20 {
				prevH = currentHeight - 20
			}
			tCur, errCur := e.cachedBlockTime(ctx, bt, currentHeight)
			tPrev, errPrev := e.cachedBlockTime(ctx, bt, prevH)
			if errCur == nil && errPrev == nil && tCur.After(tPrev) {
				if measured := tCur.Sub(tPrev) / time.Duration(currentHeight-prevH); measured > 0 {
					return measured
				}
			}
		}
	}
	e.blockClockMu.Lock()
	firstH, firstAt, lastH, lastAt := e.firstObsHeight, e.firstObsAt, e.lastObsHeight, e.lastObsAt
	e.blockClockMu.Unlock()
	if lastH > firstH && lastAt.After(firstAt) {
		if measured := lastAt.Sub(firstAt) / time.Duration(lastH-firstH); measured > 0 {
			return measured
		}
	}
	return e.cfg.BlockInterval
}

// MM7ComputeDeadline computes the wall-clock deadline for MM7 step checkers
// from (limit - currentHeight) * measuredBlockInterval (F-4 / 中-4).
// It returns (_, false) when limit == 0 or no block interval is available
// (e.g., BlockInterval == 0 and < 2 blocks exist on chain).
func (e *Engine) MM7ComputeDeadline(ctx context.Context, currentHeight, limit uint64) (time.Time, bool) {
	if limit == 0 {
		return time.Time{}, false
	}
	interval := e.measureMM7BlockInterval(ctx, currentHeight)
	if interval <= 0 {
		return time.Time{}, false
	}
	blocksLeft := uint64(1)
	if limit > currentHeight {
		blocksLeft = limit - currentHeight
	}
	budget := time.Duration(math.MaxInt64)
	if blocksLeft <= uint64(math.MaxInt64/int64(interval)) {
		budget = max(time.Duration(blocksLeft)*interval, time.Second)
	}
	return e.now().Add(budget), true
}

// LocalRetryBlocks spaces the tries of a task after this node's own failure
// (a recompute or check it could not make): each try downloads the material
// again, so it is not repeated on every poll.
const LocalRetryBlocks = 3

// localFault counts a failure of this node itself and defers the task's next
// try by LocalRetryBlocks.
func (e *Engine) localFault(ctx context.Context, rec *Record, height uint64) {
	e.count(func(s *Stats) { s.LocalFaults++ })
	rec.LocalRetryHeight = height + LocalRetryBlocks
	if err := e.save(ctx, rec, height); err != nil {
		e.log.Error("store the retry height after a local failure", "task", rec.TaskID, "error", err)
	}
}

// untilHeight is ctx ended once the chain reaches limit (polled every
// PollEvery); limit 0 is ctx itself.
func (e *Engine) untilHeight(ctx context.Context, limit uint64) (context.Context, context.CancelFunc) {
	attempt, cancel := context.WithCancel(ctx)
	if limit == 0 {
		return attempt, cancel
	}
	go func() {
		t := time.NewTicker(e.cfg.PollEvery)
		defer t.Stop()
		for {
			if h, err := e.chain.Height(attempt); err == nil {
				e.observeHeight(h)
				if h >= limit {
					cancel()
					return
				}
			}
			select {
			case <-attempt.Done():
				return
			case <-t.C:
			}
		}
	}()
	return attempt, cancel
}

// errDownloadSlot: every download slot of the holder stayed busy until the
// attempt ended (that holder's own downloads are stalled).
var errDownloadSlot = errors.New("no download slot for this holder before the attempt ended")

// downloadInSlot is download within a per-holder and a global download
// slot. A holder whose slots stay busy (its own downloads stall) fails the
// attempt as a transport failure of that holder; a global slot that stays
// busy is this node's own capacity (ErrLocalFault).
func (e *Engine) downloadInSlot(ctx context.Context, id [32]byte, holder string) (Download, error) {
	return e.inSlot(ctx, holder, func() (Download, error) { return e.download(ctx, id, holder) })
}

// fetchInSlot asks one other Task Builder within the same slots, without the
// holder's re-route: NOT_HOLDER there means it keeps no copy.
func (e *Engine) fetchInSlot(ctx context.Context, id [32]byte, builder string) (Download, error) {
	return e.inSlot(ctx, builder, func() (Download, error) { return e.fetch.Fetch(ctx, builder, id) })
}

func (e *Engine) inSlot(ctx context.Context, holder string, fetch func() (Download, error)) (Download, error) {
	hs := e.holderSlots(holder)
	select {
	case hs <- struct{}{}:
	case <-ctx.Done():
		return Download{}, errDownloadSlot
	}
	defer func() { <-hs }()
	select {
	case e.dl <- struct{}{}:
	case <-ctx.Done():
		return Download{}, fmt.Errorf("%w: every download slot of this node stayed busy", ErrLocalFault)
	}
	defer func() { <-e.dl }()
	return fetch()
}

func (e *Engine) holderSlots(holder string) chan struct{} {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.perHolder == nil {
		e.perHolder = map[string]chan struct{}{}
	}
	c, ok := e.perHolder[holder]
	if !ok {
		c = make(chan struct{}, e.cfg.MaxDownloadsPerHolder)
		e.perHolder[holder] = c
	}
	return c
}

// download asks the holder the chain names; a NOT_HOLDER answer re-reads the
// chain's holder and asks again once (a re-route, never "unavailable").
func (e *Engine) download(ctx context.Context, id [32]byte, holder string) (Download, error) {
	if holder == "" {
		return Download{}, fmt.Errorf("the locked material names no holding Task Builder")
	}
	d, err := e.fetch.Fetch(ctx, holder, id)
	var nh *NotHolderError
	if !errors.As(err, &nh) {
		return d, err
	}
	e.count(func(s *Stats) { s.NotHolderReroutes++ })
	view, verr := e.chain.View(ctx, id)
	if verr != nil {
		return Download{}, fmt.Errorf("%w; re-read the holder: %v", err, verr)
	}
	fresh := view.GetMaterial().GetHolderBuilder()
	if fresh == "" || fresh == holder {
		// The chain still names the Builder that refused: its failure.
		return Download{}, err
	}
	e.log.Info("NOT_HOLDER: re-routed to the chain's holder", "task", hex.EncodeToString(id[:]), "asked", holder, "holder", fresh)
	return e.fetch.Fetch(ctx, fresh, id)
}

// failedLongEnough: the material could not be had from any Task Builder in
// FetchRetry tries over the longer of ReportAfterBlocks and a quarter of the
// time the seat had left at the first failure (the other Task Builders need
// some of it to copy the material).
func (e *Engine) failedLongEnough(rec *Record, height, deadline uint64) bool {
	if rec.FetchFailures < e.cfg.FetchRetry || rec.FirstFailHeight == 0 || deadline <= rec.FirstFailHeight || height < rec.FirstFailHeight {
		return false
	}
	return height-rec.FirstFailHeight >= max(e.cfg.ReportAfterBlocks, (deadline-rec.FirstFailHeight)/4)
}

// fetchFailed records a failed attempt (one per height) and reports when due:
// after FetchRetry failures over the longer of ReportAfterBlocks and a quarter
// of the seat's window, or once its deadline is within ReportMarginBlocks
// (第 3 节第 9 条). An evidence failure
// is deterministic in the locked bytes and is reported at once.
func (e *Engine) fetchFailed(ctx context.Context, rec *Record, id [32]byte, height, deadline uint64, stage taskv1.V1DataUnavailableStageV1, kind string, cause error) error {
	e.count(func(s *Stats) { s.FetchFailures++ })
	if rec.LastFailHeight != height || rec.FetchFailures == 0 {
		rec.FetchFailures++
		if rec.FirstFailHeight == 0 {
			rec.FirstFailHeight = height
		}
		rec.LastFailHeight = height
	}
	rec.LastFailure, rec.LastFailureKind = cause.Error(), kind
	e.log.Warn("V1 material unusable", "task", rec.TaskID, "kind", kind, "attempts", rec.FetchFailures, "deadline", deadline, "height", height, "error", cause)
	if err := e.save(ctx, rec, height); err != nil {
		return err
	}
	reason := ReasonBuilderUnavailable
	// A transport failure may be the network's or a passing overload, so it is
	// not reported on the first tries; but a seat whose report comes too late
	// is charged a miss for a material nobody served, so it does not wait for
	// the deadline either. Reporting early costs an honest seat nothing: the
	// holder rules a report false only when it delivered the whole object
	// before it, and a later commit withdraws the report. A material that
	// fails a check against the chain fails the same way on every try and is
	// reported at once.
	due := deadline > 0 && (height+e.cfg.ReportMarginBlocks >= deadline || e.failedLongEnough(rec, height, deadline))
	switch kind {
	case FailureCorrupt:
		due = true
	case FailureEvidence:
		reason, due = ReasonWorkerEvidenceInvalid, true
	}
	if !due {
		return nil
	}
	if rec.ReportedLockHeight == rec.MaterialLockedHeight && rec.ReportedReason == reason && rec.ReportedStage == stage.String() {
		return nil // already taken for this material and stage
	}
	if rec.ReportedLockHeight == rec.MaterialLockedHeight && rec.ReportedStage == stage.String() && rec.ReportedReason != 0 && rec.ReportedReason != reason {
		// The chain refuses another reason while the first is open.
		e.log.Warn("material failure of another kind after a report; the open report stands", "task", rec.TaskID, "reported", rec.ReportedReason, "now", reason)
		return nil
	}
	if deadline > 0 && height > deadline {
		return nil
	}
	if !e.txAllowed(rec, TxReport, height) {
		return nil
	}
	out, err := e.tx.SubmitReport(ctx, id, reason, deadline)
	if err != nil {
		return fmt.Errorf("report: %w", err)
	}
	if !out.Accepted {
		return e.refused(ctx, rec, height, TxReport, out.Reason)
	}
	e.accepted(rec, TxReport)
	e.count(func(s *Stats) { s.Reports++ })
	rec.ReportedReason, rec.ReportedLockHeight, rec.ReportedStage, rec.ReportedHeight = reason, rec.MaterialLockedHeight, stage.String(), height
	rec.Stage = StageReported
	e.log.Warn("V1 material reported unavailable", "task", rec.TaskID, "reason", reason, "stage", stage.String(), "height", height)
	return e.save(ctx, rec, height)
}

func randomSalt() (codec.Hash, error) {
	for {
		var s codec.Hash
		if _, err := rand.Read(s[:]); err != nil {
			return codec.Hash{}, err
		}
		if !s.IsZero() {
			return s, nil
		}
	}
}

func hash32Hex(text string) ([]byte, error) {
	id, err := ParseTaskID(text)
	if err != nil {
		return nil, err
	}
	return id[:], nil
}

// valueRoot is the V1 panel value root of the stored sample.
func (e *Engine) valueRoot(id [32]byte, s *Sample) (codec.Hash, error) {
	return nodewire.V1PanelValueRoot(nodewire.V1PanelResult{ChainID: e.cfg.ChainID, TaskID: id[:], VerifyRound: nodewire.V1PanelVerifyRound,
		VerifierOperatorAddress: e.cfg.Operator, MetricSummary: s.MetricSummary, PrimaryMetrics: s.PrimaryMetrics,
		IsolatedPositionBreach: s.IsolatedPositionBreach, BillingCheckVerdict: s.BillingCheckVerdict, VerifiedBillingUnits: s.VerifiedBillingUnits})
}

func (e *Engine) commitHashOf(id [32]byte, s *Sample, salt []byte) (codec.Hash, codec.Hash, error) {
	root, err := e.valueRoot(id, s)
	if err != nil {
		return codec.Hash{}, codec.Hash{}, err
	}
	taskHash, err := hash32Hex(s.AcceptedTaskHash)
	if err != nil {
		return codec.Hash{}, codec.Hash{}, fmt.Errorf("accepted_task_hash: %w", err)
	}
	commit, err := nodewire.ResultCommitmentHash(nodewire.ResultCommitmentV3{ChainID: e.cfg.ChainID, TaskID: id[:], TaskHash: taskHash,
		VerifyRound: nodewire.V1PanelVerifyRound, VerifierOperatorAddress: e.cfg.Operator, VerifierValueRoot: root[:], Salt: salt})
	return root, commit, err
}

// commit draws the salt, stores salt, root and commit hash durably, and only
// then sends the commit (第 3 节第 7 条).
func (e *Engine) commit(ctx context.Context, rec *Record, id [32]byte, height, verifyDeadline uint64) error {
	if handled, err := e.adoptChainCommit(ctx, rec, id, height); handled || err != nil {
		return err
	}
	salt, err := randomSalt()
	if err != nil {
		return err
	}
	root, commit, err := e.commitHashOf(id, rec.Sample, salt[:])
	if err != nil {
		return err
	}
	rec.Salt, rec.ValueRoot, rec.CommitHash = hex.EncodeToString(salt[:]), hex.EncodeToString(root[:]), hex.EncodeToString(commit[:])
	rec.Stage, rec.CommitSentHeight = StageCommitted, height
	if err := e.save(ctx, rec, height); err != nil {
		return fmt.Errorf("store the commit before it is sent: %w", err)
	}
	return e.sendCommit(ctx, rec, id, height, verifyDeadline)
}

// adoptChainCommit reads the commit the chain already holds for this seat
// before a fresh one is sent (round 1, 问题 20): a commit sent before a
// re-upload may have landed after it. If it is that earlier commit, it is
// restored (its stored sample and salt open it); a commit this node cannot
// open is an alarm and nothing is sent. Without the chain query it does
// nothing.
func (e *Engine) adoptChainCommit(ctx context.Context, rec *Record, id [32]byte, height uint64) (bool, error) {
	r, ok := e.chain.(SeatCommitReader)
	if !ok {
		return false, nil
	}
	onChain, found, err := r.SeatCommit(ctx, id, e.cfg.Operator)
	if err != nil {
		return false, fmt.Errorf("%w: read this seat's commit: %v", ErrLocalFault, err)
	}
	if !found {
		return false, nil
	}
	have := hex.EncodeToString(onChain)
	switch {
	case rec.PrevCommitHash != "" && have == rec.PrevCommitHash:
		rec.Sample, rec.Salt, rec.CommitHash = rec.PrevSample, rec.PrevSalt, rec.PrevCommitHash
		rec.PrevSample, rec.PrevSalt, rec.PrevCommitHash = nil, "", ""
		root, err := e.valueRoot(id, rec.Sample)
		if err != nil {
			return true, err
		}
		rec.ValueRoot, rec.CommitConfirmed, rec.Stage = hex.EncodeToString(root[:]), true, StageCommitted
		e.log.Warn("a commit sent before the re-upload landed after it; it is kept and will be revealed", "task", rec.TaskID)
		return true, e.save(ctx, rec, height)
	default:
		e.log.Error("ALARM: the chain holds a commit for this seat that this node cannot open", "task", rec.TaskID, "commit", have)
		rec.CommitBlocked, rec.LastRefusal = true, "the chain holds a commit this node cannot open"
		return true, e.save(ctx, rec, height)
	}
}

// txAllowed reports whether this node may send a transaction of kind now:
// not before the wait after a refusal of that kind ends.
func (e *Engine) txAllowed(rec *Record, kind string, height uint64) bool {
	next := rec.NextTx[kind]
	return next == 0 || height >= next
}

// refused records a refusal of this node's transaction of kind (round 2,
// N1): the next try of that kind waits 2^n blocks, at most
// MaxTxBackoffBlocks. Nothing is given up: the chain's own state (deadline
// passed, task concluded, reveal taken) ends the tries.
func (e *Engine) refused(ctx context.Context, rec *Record, height uint64, kind, reason string) error {
	e.count(func(s *Stats) { s.TxRefusals++ })
	if rec.Refusals == nil {
		rec.Refusals, rec.NextTx = map[string]int{}, map[string]uint64{}
	}
	if rec.NextTx == nil {
		rec.NextTx = map[string]uint64{}
	}
	rec.Refusals[kind]++
	wait := uint64(1) << min(rec.Refusals[kind], 3)
	rec.NextTx[kind] = height + min(wait, MaxTxBackoffBlocks)
	rec.LastRefusal = kind + ": " + reason
	e.log.Error("V1 transaction refused", "task", rec.TaskID, "kind", kind, "chain", reason, "refusals", rec.Refusals[kind], "retry_at", rec.NextTx[kind])
	return e.save(ctx, rec, height)
}

// accepted clears the refusals of kind.
func (e *Engine) accepted(rec *Record, kind string) {
	delete(rec.Refusals, kind)
	delete(rec.NextTx, kind)
}

// sendCommit signs and sends the stored commit; re-sending it after a
// restart is a replay the chain takes.
func (e *Engine) sendCommit(ctx context.Context, rec *Record, id [32]byte, height, verifyDeadline uint64) error {
	if !e.txAllowed(rec, TxCommit, height) {
		return nil
	}
	commitHash, err := hash32Hex(rec.CommitHash)
	if err != nil {
		return err
	}
	nonce, err := e.id.ServiceNonce(ctx)
	if err != nil {
		return err
	}
	expiry := verifyDeadline
	if expiry < height {
		expiry = height
	}
	c := nodewire.VerifyCommitV1{SchemaVersion: nodewire.VerifyCommitSchemaVersionV1, ChainID: e.cfg.ChainID, TaskID: id[:],
		VerifyRound: nodewire.V1PanelVerifyRound, VerifierOperatorAddress: e.cfg.Operator, ServiceAuthorizationNonce: nonce,
		CommitHash: commitHash, ExpiryHeight: expiry}
	digest, err := nodewire.VerifyCommitSigningDigest(c)
	if err != nil {
		return err
	}
	if c.ServiceSignature, err = e.id.SignDigest(ctx, digest); err != nil {
		return err
	}
	out, err := e.tx.SubmitCommit(ctx, c, expiry)
	if err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	if !out.Accepted {
		return e.refused(ctx, rec, height, TxCommit, out.Reason)
	}
	e.accepted(rec, TxCommit)
	e.count(func(s *Stats) { s.Commits++ })
	rec.CommitConfirmed = true
	e.log.Info("V1 commit taken", "task", rec.TaskID, "seat", rec.SeatIndex, "height", height)
	return e.save(ctx, rec, height)
}

// reveal opens the stored commit and nothing else: the stored sample and salt
// must recompute the stored commit hash.
func (e *Engine) reveal(ctx context.Context, rec *Record, id [32]byte, view *taskv1.V1AuditMaterialViewV1, height uint64) error {
	if rec.RevealConfirmed {
		return nil
	}
	panel := view.GetPanel()
	verifyDeadline := panel.GetVerifyDeadlineHeight()
	if height > verifyDeadline {
		e.log.Error("ALARM: the verify deadline passed with this node's commit unrevealed", "task", rec.TaskID, "deadline", verifyDeadline)
		return nil
	}
	if !e.txAllowed(rec, TxReveal, height) {
		return nil
	}
	if verifyDeadline-height < e.cfg.RevealWarnBlocks {
		e.count(func(s *Stats) { s.RevealAlarms++ })
		e.log.Warn("ALARM: committed, not revealed, close to the verify deadline", "task", rec.TaskID, "deadline", verifyDeadline, "height", height)
	}
	if rec.Sample == nil || rec.Salt == "" {
		return fmt.Errorf("the commit of task %s has no stored sample or salt", rec.TaskID)
	}
	salt, err := hash32Hex(rec.Salt)
	if err != nil {
		return err
	}
	root, commit, err := e.commitHashOf(id, rec.Sample, salt)
	if err != nil {
		return err
	}
	if hex.EncodeToString(commit[:]) != rec.CommitHash {
		return fmt.Errorf("the stored sample and salt of task %s do not open the stored commit: nothing is revealed", rec.TaskID)
	}
	if !rec.CommitConfirmed {
		// Reveals are open; a commit never seen taken is re-sent first (the
		// chain refuses a commit once reveals open, so this only confirms a
		// replay).
		if err := e.sendCommit(ctx, rec, id, height, verifyDeadline); err != nil || !rec.CommitConfirmed {
			return err
		}
	}
	nonce, err := e.id.ServiceNonce(ctx)
	if err != nil {
		return err
	}
	s := rec.Sample
	gp, err := hash32Hex(s.GenerationParamsDigest)
	if err != nil {
		return fmt.Errorf("generation_params_digest: %w", err)
	}
	zero := make([]byte, 32)
	metricRoot, aggregate := zero, zero
	if s.MetricRoot != "" {
		if metricRoot, err = hash32Hex(s.MetricRoot); err != nil {
			return err
		}
	}
	if s.AggregateProofHash != "" {
		if aggregate, err = hash32Hex(s.AggregateProofHash); err != nil {
			return err
		}
	}
	receipt := nodewire.ResultReceiptV3{SchemaVersion: nodewire.ResultReceiptSchemaVersionV1Panel, ChainID: e.cfg.ChainID, TaskID: id[:],
		VerifyRound: nodewire.V1PanelVerifyRound, VerifierOperatorAddress: e.cfg.Operator, ServiceAuthorizationNonce: nonce,
		GenerationParamsDigest: gp, MetricRoot: metricRoot, MetricSummary: s.MetricSummary, AggregateProofHash: aggregate,
		VerifierEvidenceBundleHash: make([]byte, 32), Salt: salt, ExpiryHeight: verifyDeadline, VerifierValueRoot: root[:],
		MetricLeafCount: s.MetricLeafCount, VerifierEvidenceKeyCommitment: make([]byte, 32),
		BillingCheckVerdict: s.BillingCheckVerdict, VerifiedBillingUnits: s.VerifiedBillingUnits,
		V1PrimaryMetrics: s.PrimaryMetrics, V1IsolatedPositionBreach: s.IsolatedPositionBreach}
	digest, err := nodewire.ResultReceiptSigningDigest(receipt)
	if err != nil {
		return err
	}
	if receipt.ServiceSignature, err = e.id.SignDigest(ctx, digest); err != nil {
		return err
	}
	rec.Stage = StageRevealReady
	out, err := e.tx.SubmitResult(ctx, receipt, verifyDeadline)
	if err != nil {
		return fmt.Errorf("reveal: %w", err)
	}
	if !out.Accepted {
		return e.refused(ctx, rec, height, TxReveal, out.Reason)
	}
	e.accepted(rec, TxReveal)
	e.count(func(s *Stats) { s.Reveals++ })
	rec.RevealConfirmed, rec.Stage = true, StageRevealed
	e.log.Info("V1 reveal taken", "task", rec.TaskID, "billing_check_verdict", s.BillingCheckVerdict, "units", s.VerifiedBillingUnits, "height", height)
	return e.save(ctx, rec, height)
}

// stepReference acts for the reference group: a covering reference Verifier
// recomputes and submits MsgSubmitReferenceVerdict before the reference
// deadline; the first valid one concludes the task.
func (e *Engine) stepReference(ctx context.Context, rec *Record, id [32]byte, view *taskv1.V1AuditMaterialViewV1, height uint64) error {
	panel := view.GetPanel()
	if !e.cfg.Reference || !slices.Contains(view.GetReferenceVerifiers(), e.cfg.Operator) {
		// A seat's commit on a panel that went to the reference group is
		// void; there is nothing left for this node.
		return e.close(ctx, rec, height, "the task is with the reference group")
	}
	if panel.GetMaterialLockedHeight() == 0 || view.GetMaterial().GetPhase() != taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED {
		return nil
	}
	deadline := panel.GetReferenceArbDeadlineHeight()
	if deadline == 0 || height > deadline {
		return nil
	}
	rec.Role = RoleReference
	resetForMaterial(rec, panel.GetMaterialLockedHeight(), hex.EncodeToString(view.GetMaterial().GetBundleHash()))
	if AwaitingStepSeed(view) {
		return e.awaitSeed(ctx, rec, height) // no reference verdict before the seed
	}
	if rec.Stage == StageReferenceSubmitted || !e.txAllowed(rec, TxReference, height) {
		return nil
	}
	if rec.ReportedLockHeight == rec.MaterialLockedHeight && rec.ReportedReason == ReasonWorkerEvidenceInvalid &&
		rec.ReportedStage == taskv1.V1DataUnavailableStageV1_V1_DATA_UNAVAILABLE_STAGE_V1_REFERENCE.String() {
		return nil // reported on this material: nothing is recomputed again (问题 10)
	}
	if rec.Sample == nil {
		if err := e.obtainSample(ctx, rec, id, view, height, deadline, taskv1.V1DataUnavailableStageV1_V1_DATA_UNAVAILABLE_STAGE_V1_REFERENCE); err != nil {
			return err
		}
		if rec.Sample == nil {
			return nil
		}
		// I5 item 2: the download and recompute may have taken blocks; the
		// verdict goes out only on a view read after them.
		fresh, now, done, err := e.freshReferenceView(ctx, rec, id, height)
		if err != nil || done {
			return err
		}
		view, height = fresh, now
		if deadline = view.GetPanel().GetReferenceArbDeadlineHeight(); deadline == 0 || height > deadline {
			return e.save(ctx, rec, height)
		}
		rec.ReferenceReadyHeight = height
		if err := e.save(ctx, rec, height); err != nil {
			return err
		}
	}
	if rec.ReferenceReadyHeight == 0 {
		// A sample stored before the stagger existed: ready now.
		rec.ReferenceReadyHeight = height
		if err := e.save(ctx, rec, height); err != nil {
			return err
		}
	}
	// I5 item 2: every covering reference Verifier recomputes, but they submit
	// one after another (ReferenceSubmitHeight), so the first verdict
	// concludes the task and the others see it closed on their next view
	// instead of paying for a verdict the chain refuses
	// (ERR_INVALID_REFERENCE_VERDICT: the task has no V1 panel any more).
	if height < e.referenceSubmitHeight(view, id, rec.ReferenceReadyHeight, deadline) {
		return nil
	}
	s := rec.Sample
	// A reference verdict decides: it never gives a clue (the chain refuses
	// verdict 3 from the reference group). A clue this node would give as a
	// seat becomes PASSED with digest_mismatch_confirmed (CHAINFIX1 F).
	verdict := s.BillingCheckVerdict
	if verdict == nodewire.BillingCheckVerdictDigestClueReferArb {
		verdict = nodewire.BillingCheckVerdictPassed
	}
	msg := &taskv1.MsgSubmitReferenceVerdict{TaskId: bytes.Clone(id[:]), ReferenceOperator: e.cfg.Operator,
		MetricSummary: MetricSummaryProto(s.MetricSummary), StepPrimaryMetricsFp_1E6: slices.Clone(s.PrimaryMetrics),
		IsolatedPositionBreach: s.IsolatedPositionBreach, BillingCheckVerdict: taskv1.BillingCheckVerdictV1(verdict),
		VerifiedBillingUnits: s.VerifiedBillingUnits, DigestMismatchFinding: digestFinding(s.DigestClue)}
	// This node's transactions wait for one another (the transaction layer
	// holds one lock per signing account and each Submit waits for
	// inclusion), so the verdict can leave many blocks after this step's
	// view: the task is read again once the lock is held, right before
	// signing, and a verdict on a task another reference Verifier concluded
	// meanwhile is not sent.
	open := func(ctx context.Context) (bool, error) {
		_, _, done, err := e.freshReferenceView(ctx, rec, id, height)
		return !done && err == nil, err
	}
	out, err := e.tx.SubmitReferenceVerdict(ctx, msg, deadline, open)
	if err != nil {
		return fmt.Errorf("reference verdict: %w", err)
	}
	if out.Skipped {
		return nil // freshReferenceView closed or saved the record
	}
	if !out.Accepted {
		// Another reference Verifier may have concluded first; the next view
		// closes the record. Otherwise the refusal waits and is retried.
		return e.refused(ctx, rec, height, TxReference, out.Reason)
	}
	e.accepted(rec, TxReference)
	e.count(func(s *Stats) { s.ReferenceVerdicts++ })
	rec.Stage = StageReferenceSubmitted
	e.log.Info("reference verdict taken", "task", rec.TaskID, "billing_check_verdict", s.BillingCheckVerdict, "height", height)
	return e.save(ctx, rec, height)
}

// freshReferenceView reads the task again after this node's recompute: done
// when the task is no longer with the reference group (the record is closed
// when the audit concluded, or left to the next step when the stage moved).
func (e *Engine) freshReferenceView(ctx context.Context, rec *Record, id [32]byte, height uint64) (*taskv1.V1AuditMaterialViewV1, uint64, bool, error) {
	now, err := e.chain.Height(ctx)
	if err != nil {
		return nil, 0, true, err
	}
	now = max(now, height)
	view, err := e.chain.View(ctx, id)
	if errors.Is(err, ErrTaskNotFound) {
		return nil, now, true, e.close(ctx, rec, now, "the chain no longer knows the task")
	}
	if err != nil {
		return nil, now, true, err
	}
	panel := view.GetPanel()
	if view.GetConclusion() != taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED ||
		(panel != nil && panel.GetStage() == taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_CLOSED) {
		return nil, now, true, e.close(ctx, rec, now, "the audit concluded: "+view.GetConclusion().String())
	}
	if panel.GetStage() != taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_REFERENCE || panel.GetMaterialLockedHeight() != rec.MaterialLockedHeight ||
		hex.EncodeToString(view.GetMaterial().GetBundleHash()) != rec.BundleHash {
		// Another stage or another material: the next step decides on it.
		return nil, now, true, e.save(ctx, rec, now)
	}
	return view, now, false, nil
}

// DefaultReferenceStaggerBlocks is the gap between two reference Verifiers'
// verdicts on one task after each one's sample is ready
// (Config.ReferenceStaggerBlocks 0): a verdict is in a block one or two
// blocks after it is sent, and the next Verifier reads the task on its next
// poll. DefaultReferenceTurnBlocks is the gap between their turns counted
// from the chain's reference request (Config.ReferenceTurnBlocks 0): room for
// the Verifier ahead to download and recompute.
const (
	DefaultReferenceStaggerBlocks = 3
	DefaultReferenceTurnBlocks    = 40
)

func (e *Engine) referenceSubmitHeight(view *taskv1.V1AuditMaterialViewV1, id [32]byte, ready, deadline uint64) uint64 {
	return ReferenceSubmitHeight(view.GetReferenceVerifiers(), id, e.cfg.Operator, ready, view.GetPanel().GetReferenceRequestedHeight(),
		deadline, e.cfg.ReferenceStaggerBlocks, e.cfg.ReferenceTurnBlocks, e.cfg.ReportMarginBlocks)
}

// ReferenceSubmitHeight is the height from which this reference Verifier
// (me) submits its verdict on task id (I5 item 2). The covering reference
// Verifiers the view names are ranked by SHA-256(task_id || operator), a
// per-task order every one of them derives alike and nobody can choose: rank
// r submits once both r x stagger blocks have passed since its own sample was
// ready and r x turn blocks since the chain asked the reference group
// (requested), so the first concludes and the others see the task closed
// before their turn; any that is down or slow is covered by the next one.
// Never later than the arbitration deadline less margin (and never before
// ready).
func ReferenceSubmitHeight(refs []string, id [32]byte, me string, ready, requested, deadline, stagger, turn, margin uint64) uint64 {
	if stagger == 0 {
		stagger = DefaultReferenceStaggerBlocks
	}
	if turn == 0 {
		turn = DefaultReferenceTurnBlocks
	}
	key := func(operator string) [32]byte {
		return sha256.Sum256(append(append([]byte(nil), id[:]...), operator...))
	}
	mine := key(me)
	rank, seen := uint64(0), map[string]bool{me: true}
	for _, operator := range refs {
		if seen[operator] {
			continue
		}
		seen[operator] = true
		if k := key(operator); bytes.Compare(k[:], mine[:]) < 0 {
			rank++
		}
	}
	at := max(ready+rank*stagger, requested+rank*turn)
	if deadline > margin && at > deadline-margin {
		at = max(deadline-margin, ready)
	}
	return at
}

// digestFinding maps the reference Verifier's digest clue finding onto the
// chain's three-valued field (CHAINFIX1 F): confirmed or not confirmed on a
// SUSPECTED_MISMATCH text task it recomputed, unspecified where it could not
// (a media task): only an explicit NOT_CONFIRMED charges the clue givers.
func digestFinding(clue uint8) taskv1.DigestMismatchFindingV1 {
	switch clue {
	case DigestClueConfirmed:
		return taskv1.DigestMismatchFindingV1_DIGEST_MISMATCH_FINDING_V1_CONFIRMED
	case DigestClueRefuted:
		return taskv1.DigestMismatchFindingV1_DIGEST_MISMATCH_FINDING_V1_NOT_CONFIRMED
	}
	return taskv1.DigestMismatchFindingV1_DIGEST_MISMATCH_FINDING_V1_UNSPECIFIED
}

// HardRejectSample is a reference verdict that judges HARD_REJECT whatever the
// model's thresholds: a MISMATCH billing check (JudgeV1Sample hard-rejects it
// before any metric), no measured units, an empty metric summary, and on a
// step-sampled panel every slot at the REJECT value (the shape the chain
// requires of that mode).
func HardRejectSample(view *taskv1.V1AuditMaterialViewV1) Sample {
	s := Sample{BillingCheckVerdict: nodewire.BillingCheckVerdictMismatch, Forged: true}
	if IsStepSampled(view) {
		s.PrimaryMetrics = make([]uint32, len(view.GetPanel().GetJudge().GetStepPassMaxFp_1E6()))
		for i := range s.PrimaryMetrics {
			s.PrimaryMetrics[i] = StepSlotReject
		}
	}
	return s
}

// MetricSummaryProto projects the summary onto the generated type.
func MetricSummaryProto(m nodewire.MetricSummaryV1) *taskv1.MetricSummaryV1 {
	out := &taskv1.MetricSummaryV1{FiniteCount: m.FiniteCount, MissingComparedCount: m.MissingComparedCount,
		MeanAbsLogprobDiffFp_1E6: m.MeanAbsLogprobDiffFP1e6, AbsLogprobDiffP95Fp_1E6: m.AbsLogprobDiffP95FP1e6,
		AbsLogprobDiffP99Fp_1E6: m.AbsLogprobDiffP99FP1e6, RankDeltaNonzeroRateFp_1E6: m.RankDeltaNonzeroRateFP1e6,
		ComparedTopkCount: m.ComparedTopkCount, ComparedRankCount: m.ComparedRankCount}
	if m.TopkJaccardMeanFP1e6.Present {
		v := m.TopkJaccardMeanFP1e6.Value
		out.TopkJaccardMeanFp_1E6 = &v
	}
	if m.UnionJSP99FP1e6.Present {
		v := m.UnionJSP99FP1e6.Value
		out.UnionJsP99Fp_1E6 = &v
	}
	return out
}
