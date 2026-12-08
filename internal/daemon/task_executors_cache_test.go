package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/worker"
)

type countingCachingProfileReader struct {
	mu           sync.Mutex
	err          error
	calls        atomic.Int32
	onCall       func()
	schemaHashes map[string]codec.Hash
}

func (r *countingCachingProfileReader) CurrentModelProfile(_ context.Context, modelID, profileVersion string) (chainclient.CurrentModelProfileSnapshot, error) {
	r.calls.Add(1)
	if r.onCall != nil {
		r.onCall()
	}
	r.mu.Lock()
	err := r.err
	r.mu.Unlock()
	if err != nil {
		return chainclient.CurrentModelProfileSnapshot{}, err
	}
	schemaHash := codec.HashWithDomain("TEST_LOCKED_PROFILE_SCHEMA", []byte(modelID), []byte(profileVersion))
	r.mu.Lock()
	if r.schemaHashes == nil {
		r.schemaHashes = make(map[string]codec.Hash)
	}
	r.schemaHashes[modelID+"@"+profileVersion] = schemaHash
	r.mu.Unlock()

	return chainclient.CurrentModelProfileSnapshot{
		Model: chainclient.CurrentModelSnapshot{
			ModelID:         modelID,
			ProposerAddress: hrCortex,
		},
		Profile: chainclient.CurrentProfileSnapshot{
			ModelID:         modelID,
			ProposerAddress: hrCortex,
			RuntimeClass:    chainclient.RuntimeClassCausalLMPrefillLogprobs,
			RequiredTopK:    fakeRequiredTopK,
			VerificationProfile: chainclient.CurrentVerificationProfileSnapshot{
				EvidenceSchemaHash: chainclient.ProtoBytes32(bytes.Clone(schemaHash[:])),
				EvidenceSchema: chainclient.CurrentEvidenceSchemaSnapshot{
					SchemaVersion: 1,
					RequiredInferEvidence: []chainclient.CurrentInferEvidenceRequirementSnapshot{
						{
							EvidenceKind:            int32(nodewire.EvidenceKindWorkerValueOpening),
							CommitmentSchemaVersion: 3,
							MaxEncodedSizeBytes:     chainclient.NewUint64String(1 << 20),
						},
						{
							EvidenceKind:            int32(nodewire.EvidenceKindWorkerTokenOpening),
							CommitmentSchemaVersion: 1,
							MaxEncodedSizeBytes:     chainclient.NewUint64String(1 << 20),
						},
					},
				},
			},
		},
	}, nil
}

type countingCachingStreamLimitsReader struct {
	staticKeeperTaskReader
	mu     sync.Mutex
	err    error
	calls  atomic.Int32
	onCall func()
	limits chainclient.OutputStreamLimitsSnapshot
}

func (r *countingCachingStreamLimitsReader) OutputStreamLimits(_ context.Context) (chainclient.OutputStreamLimitsSnapshot, error) {
	r.calls.Add(1)
	if r.onCall != nil {
		r.onCall()
	}
	r.mu.Lock()
	err := r.err
	limits := r.limits
	r.mu.Unlock()
	if err != nil {
		return chainclient.OutputStreamLimitsSnapshot{}, err
	}
	if limits.MinOutputStreamFrameBytes == 0 {
		limits = chainclient.OutputStreamLimitsSnapshot{
			MinOutputStreamFrameBytes: 64,
			MaxOutputMMRLeaves:        65536,
			SnapshotHeight:            100,
		}
	}
	return limits, nil
}

// cloneDispatchedTaskInto copies another harness's committed dispatch + input
// with a distinct input payload into (dstStore, dstEv) so back-to-back tasks run
// with distinct task/ticket hashes against one shared store and executor.
func cloneDispatchedTaskInto(t *testing.T, dstStore *store.Store, dstEv *evidence.Store, label string) (store.InferTask, codec.Hash) {
	t.Helper()
	ctx := context.Background()
	src := newDispatchHarness(t, 2, nil)
	src.fx.input = []byte("dispatch fixture input: " + label)
	sum := sha256.Sum256(src.fx.input)
	src.fx.order.Order.InputHash = sum[:]
	src.fx.order.Order.InputSizeBytes = uint64(len(src.fx.input))
	src.fx.seal()
	src.committed(t)
	src.chainRecords(t, src.fx.ticketHash(), hrCortex, 120, 150)
	if err := src.d.ObserveDispatchRecorded(ctx, src.fact(120, 150)); err != nil {
		t.Fatal(err)
	}
	rec := src.record(t)
	taskHash := codec.Hash(rec.TaskHash)
	task := store.InferTask{
		TaskID: hex.EncodeToString(rec.TaskID[:]), SessionID: hex.EncodeToString(rec.SessionID[:]), OrderSequence: rec.OrderSequence,
		ModelID: rec.ModelID, ProfileVersion: rec.ProfileVersion, InputDigest: codec.Hash(rec.InputHash), InputSizeBytes: rec.InputSizeBytes,
		WorkerAddress: hrCortex, BuilderOperatorAddress: rec.Builder, DeadlineHeight: 150, WinnerConfirmHeight: 120,
		DispatchTicketHash: codec.Hash(rec.TicketHash), Stage: string(layout.StageQueued),
		Capability: modelservice.CapabilityLLMTextV1,
	}
	input, err := src.ev.ReadTaskKind(ctx, taskHash, string(layout.ArtifactTaskInput))
	if err != nil {
		t.Fatal(err)
	}
	offered := rec
	offered.State = layout.DispatchOffered
	offered.Accept = nil
	offered.Reject = nil
	offered.Receipt = nil
	offered.InputCommitted = false
	offered.WinnerTicketHash = layout.StoredHash{}
	offered.RecordedHeight = 0
	offered.InferDeadlineHeight = 0
	if _, _, err := layout.PutDispatchOffer(ctx, dstStore, offered); err != nil {
		t.Fatal(err)
	}
	if _, err := layout.UpdateDispatch(ctx, dstStore, rec.TicketHash, func(r *layout.DispatchRecord) error {
		r.State = layout.DispatchAccepted
		r.Accept = rec.Accept
		r.InputCommitted = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := layout.UpdateDispatch(ctx, dstStore, rec.TicketHash, func(r *layout.DispatchRecord) error {
		r.State = layout.DispatchRecorded
		r.WinnerTicketHash = rec.TicketHash
		r.RecordedHeight = rec.RecordedHeight
		r.InferDeadlineHeight = rec.InferDeadlineHeight
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := dstEv.Write(ctx, evidence.WriteRequest{
		TaskHash:  taskHash,
		SessionID: hex.EncodeToString(rec.SessionID[:]),
		TaskID:    task.TaskID,
		Kind:      string(layout.ArtifactTaskInput),
		Data:      input,
	}); err != nil {
		t.Fatal(err)
	}
	if err := layout.InferAssignmentBatch(ctx, dstStore, layout.StoredHash(taskHash), layout.TaskRecord{
		SessionID:              task.SessionID,
		OrderSequence:          task.OrderSequence,
		ModelID:                task.ModelID,
		ProfileVersion:         task.ProfileVersion,
		InputDigest:            layout.StoredHash(task.InputDigest),
		AcceptedInputHash:      layout.StoredHash(task.InputDigest),
		InputSizeBytes:         task.InputSizeBytes,
		WorkerAddress:          task.WorkerAddress,
		BuilderOperatorAddress: task.BuilderOperatorAddress,
	}, layout.InferRecord{
		TaskID:              task.TaskID,
		DispatchTicketHash:  layout.StoredHash(task.DispatchTicketHash),
		Stage:               layout.StageQueued,
		DeadlineHeight:      task.DeadlineHeight,
		WinnerConfirmHeight: task.WinnerConfirmHeight,
		InferDeadlineHeight: task.DeadlineHeight,
	}); err != nil {
		t.Fatal(err)
	}
	return task, taskHash
}

func TestProductionInferExecutorCachesLockedProfileAndStreamLimits(t *testing.T) {
	ctx := context.Background()
	x, task1, hash1 := seedDispatchedInfer(t)
	rec := x.record(t)
	task2, hash2 := cloneDispatchedTaskInto(t, x.st, x.ev, "task-2")
	task3, hash3 := cloneDispatchedTaskInto(t, x.st, x.ev, "task-3")
	task4, hash4 := cloneDispatchedTaskInto(t, x.st, x.ev, "task-4")

	packages, err := builderclient.NewFixtureOutputPackageStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	auth, signing := evidenceAuth(t)
	_, binding := localInputServiceSigner(t)
	stopAtRelay := errors.New("stop at receipt relay")
	data := &fakeProfileReceiptRelay{FakeClient: builderclient.NewFakeClient(), err: stopAtRelay}

	profileReader := &countingCachingProfileReader{}
	limitsReader := &countingCachingStreamLimitsReader{}

	var clockMu sync.Mutex
	now := time.Unix(1_700_000_000, 0)
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	// Zero-value struct literal initialization (&productionInferExecutor{...})
	// must work directly with lazy internal map/ring setup.
	executor := &productionInferExecutor{
		cfg: TaskRunnerConfig{
			Store:              x.st,
			Evidence:           x.ev,
			FakeOutput:         true,
			LocalWorkerAddress: hrCortex,
			ModelServiceID:     "fake-model-service",
			Model:              modelservice.NewFakeService(),
			Builder:            builderclient.NewFakeClient(),
			TaskData:           data,
			TaskDataAuth:       auth,
			OutputPackages:     packages,
			ChainID:            outputTestChainID,
			Signer:             signing,
			SignerKeyRef:       inputTestKeyRef,
			SignerAddress:      binding.ServiceAddress,
			SignerPubkey:       binding.ServicePubkey,
			ProfileReader:      profileReader,
			TaskReader:         limitsReader,
			ReceivingBuilder: worker.ReceivingBuilderFunc(func(context.Context, worker.ReceivingBuilderRef) (worker.BuilderEndpoint, error) {
				return worker.BuilderEndpoint{
					OperatorAddress:    rec.Builder,
					Endpoint:           "https://builder.example",
					ServicePubkey:      binding.ServicePubkey,
					AuthorizationNonce: 1,
					CurrentHeight:      inputTestHeight,
				}, nil
			}),
		},
		persist: func(context.Context, codec.Hash, store.InferTask, layout.Evidence) error { return nil },
		now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		},
	}

	// 1. Failed ProfileReader and OutputStreamLimits reads must NOT be cached.
	transientProfileErr := errors.New("keeper profile query timeout")
	transientLimitsErr := errors.New("keeper task params unavailable")
	profileReader.err = transientProfileErr
	limitsReader.err = transientLimitsErr
	if _, _, err := executor.RunInfer(ctx, hash1, task1); err == nil || !builderclient.IsRetryable(err) || !strings.Contains(err.Error(), transientProfileErr.Error()) {
		t.Fatalf("failed ProfileReader error = %v, want retryable %v", err, transientProfileErr)
	}
	if got := profileReader.calls.Load(); got != 1 {
		t.Fatalf("profile calls after failure = %d, want 1", got)
	}
	if got := limitsReader.calls.Load(); got != 1 {
		t.Fatalf("limits calls after parallel cold failure = %d, want 1", got)
	}
	profileReader.err = nil

	// 2. ProfileReader now succeeds and is cached, while OutputStreamLimits still
	// fails and must propagate without being cached.
	if _, _, err := executor.RunInfer(ctx, hash1, task1); !errors.Is(err, transientLimitsErr) {
		t.Fatalf("failed OutputStreamLimits error = %v, want %v", err, transientLimitsErr)
	}
	if got := profileReader.calls.Load(); got != 2 {
		t.Fatalf("profile calls after retry = %d, want 2 (failed profile read was not cached)", got)
	}
	if got := limitsReader.calls.Load(); got != 2 {
		t.Fatalf("limits calls after second failure = %d, want 2", got)
	}
	limitsReader.err = nil

	// 3. Recovery + back-to-back tasks within the 2s TTL hit BOTH caches (0 extra RPCs).
	if _, _, err := executor.RunInfer(ctx, hash1, task1); !errors.Is(err, stopAtRelay) {
		t.Fatalf("task1 after limits recovery = %v, want %v", err, stopAtRelay)
	}
	if got := profileReader.calls.Load(); got != 2 {
		t.Fatalf("profile calls on cached task1 retry = %d, want 2 (0 new)", got)
	}
	if got := limitsReader.calls.Load(); got != 3 {
		t.Fatalf("limits calls on recovery = %d, want 3 (failed limits read was not cached)", got)
	}

	advanceClock(500 * time.Millisecond)
	for idx, item := range []struct {
		hash codec.Hash
		task store.InferTask
	}{
		{hash2, task2},
		{hash3, task3},
	} {
		if _, _, err := executor.RunInfer(ctx, item.hash, item.task); !errors.Is(err, stopAtRelay) {
			t.Fatalf("back-to-back task %d error = %v, want %v", idx+2, err, stopAtRelay)
		}
	}
	if got := profileReader.calls.Load(); got != 2 {
		t.Fatalf("profile calls across back-to-back tasks = %d, want 2 (locked profile cached)", got)
	}
	if got := limitsReader.calls.Load(); got != 3 {
		t.Fatalf("limits calls across back-to-back tasks within 2s TTL = %d, want 3 (TTL cached)", got)
	}

	// 4. Advancing past the 2s TTL refreshes OutputStreamLimits once, while
	// keeping the immutable locked (ModelID, ProfileVersion) cached.
	advanceClock(3 * time.Second)
	if _, _, err := executor.RunInfer(ctx, hash4, task4); !errors.Is(err, stopAtRelay) {
		t.Fatalf("task4 after TTL expiry error = %v, want %v", err, stopAtRelay)
	}
	if got := profileReader.calls.Load(); got != 2 {
		t.Fatalf("profile calls after stream-limits TTL expiry = %d, want still 2", got)
	}
	if got := limitsReader.calls.Load(); got != 4 {
		t.Fatalf("limits calls after 2s TTL expiry = %d, want 4 (1 refresh)", got)
	}

	// 5. Cold miss on a fresh zero-value executor issues CurrentModelProfile and
	// OutputStreamLimits concurrently rather than serially.
	profileEntered := make(chan struct{})
	limitsEntered := make(chan struct{})
	var profileOnce, limitsOnce sync.Once
	parallelProfiles := &countingCachingProfileReader{
		onCall: func() {
			profileOnce.Do(func() { close(profileEntered) })
			select {
			case <-limitsEntered:
			case <-time.After(2 * time.Second):
			}
		},
	}
	parallelLimits := &countingCachingStreamLimitsReader{
		onCall: func() {
			limitsOnce.Do(func() { close(limitsEntered) })
			select {
			case <-profileEntered:
			case <-time.After(2 * time.Second):
			}
		},
	}
	coldCfg := executor.cfg
	coldCfg.ProfileReader = parallelProfiles
	coldCfg.TaskReader = parallelLimits
	coldExecutor := &productionInferExecutor{cfg: coldCfg, persist: executor.persist}

	task5, hash5 := cloneDispatchedTaskInto(t, x.st, x.ev, "task-5")
	started := time.Now()
	if _, _, err := coldExecutor.RunInfer(ctx, hash5, task5); !errors.Is(err, stopAtRelay) {
		t.Fatalf("cold parallel RunInfer error = %v, want %v", err, stopAtRelay)
	}
	if elapsed := time.Since(started); elapsed >= 1500*time.Millisecond {
		t.Fatalf("cold RunInfer took %s; CurrentModelProfile and OutputStreamLimits ran serially instead of concurrently", elapsed)
	}
}
