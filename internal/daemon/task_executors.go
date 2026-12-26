package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/metric"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/evidencebundle"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/tasktrace"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/internal/verifier"
	"github.com/TrueOpen/cortex/internal/worker"
)

// fakeRequiredTopK is the required_top_k the fake-output deployment frames
// worker_values under when no locked Profile is read.
const fakeRequiredTopK = 16

const (
	maxCachedLockedProfiles = 256
	defaultStreamLimitsTTL  = 2 * time.Second
)

type lockedProfileCacheKey struct {
	modelID        string
	profileVersion uint32
}

type productionInferExecutor struct {
	cfg     TaskRunnerConfig
	persist func(context.Context, codec.Hash, store.InferTask, layout.Evidence) error

	now       func() time.Time
	limitsTTL time.Duration

	profileMu     sync.RWMutex
	profileLoadMu sync.Mutex
	profiles      map[lockedProfileCacheKey]chainclient.CurrentModelProfileSnapshot
	profileRing   []lockedProfileCacheKey
	profileCursor int

	limitsMu        sync.RWMutex
	limitsLoadMu    sync.Mutex
	limits          chainclient.OutputStreamLimitsSnapshot
	limitsExpiresAt time.Time
	hasLimits       bool
}

func (e *productionInferExecutor) clock() time.Time {
	if e.now != nil {
		return e.now()
	}
	return time.Now()
}

func (e *productionInferExecutor) streamLimitsTTL() time.Duration {
	if e.limitsTTL > 0 {
		return e.limitsTTL
	}
	return defaultStreamLimitsTTL
}

func (e *productionInferExecutor) cachedModelProfile(modelID string, profileVersion uint32) (chainclient.CurrentModelProfileSnapshot, bool) {
	e.profileMu.RLock()
	defer e.profileMu.RUnlock()
	if e.profiles == nil {
		return chainclient.CurrentModelProfileSnapshot{}, false
	}
	profile, ok := e.profiles[lockedProfileCacheKey{modelID: modelID, profileVersion: profileVersion}]
	return profile, ok
}

func (e *productionInferExecutor) queryLockedModelProfile(ctx context.Context, modelID string, profileVersion uint32) (chainclient.CurrentModelProfileSnapshot, error) {
	if profile, ok := e.cachedModelProfile(modelID, profileVersion); ok {
		return profile, nil
	}
	e.profileLoadMu.Lock()
	defer e.profileLoadMu.Unlock()
	if profile, ok := e.cachedModelProfile(modelID, profileVersion); ok {
		return profile, nil
	}
	profile, err := e.cfg.ProfileReader.CurrentModelProfile(ctx, modelID, fmt.Sprintf("%d", profileVersion))
	if err != nil {
		return chainclient.CurrentModelProfileSnapshot{}, err
	}
	key := lockedProfileCacheKey{modelID: modelID, profileVersion: profileVersion}
	e.profileMu.Lock()
	if e.profiles == nil {
		e.profiles = make(map[lockedProfileCacheKey]chainclient.CurrentModelProfileSnapshot, 16)
	}
	if _, exists := e.profiles[key]; exists {
		e.profiles[key] = profile
	} else if len(e.profileRing) < maxCachedLockedProfiles {
		e.profileRing = append(e.profileRing, key)
		e.profiles[key] = profile
	} else {
		evict := e.profileRing[e.profileCursor]
		delete(e.profiles, evict)
		e.profileRing[e.profileCursor] = key
		e.profileCursor = (e.profileCursor + 1) % maxCachedLockedProfiles
		e.profiles[key] = profile
	}
	e.profileMu.Unlock()
	return profile, nil
}

func (e *productionInferExecutor) cachedOutputStreamLimits() (chainclient.OutputStreamLimitsSnapshot, bool) {
	now := e.clock()
	e.limitsMu.RLock()
	defer e.limitsMu.RUnlock()
	if e.hasLimits && now.Before(e.limitsExpiresAt) {
		return e.limits, true
	}
	return chainclient.OutputStreamLimitsSnapshot{}, false
}

func (e *productionInferExecutor) queryOutputStreamLimits(ctx context.Context, reader chainclient.OutputStreamLimitsReader) (chainclient.OutputStreamLimitsSnapshot, error) {
	if limits, ok := e.cachedOutputStreamLimits(); ok {
		return limits, nil
	}
	e.limitsLoadMu.Lock()
	defer e.limitsLoadMu.Unlock()
	if limits, ok := e.cachedOutputStreamLimits(); ok {
		return limits, nil
	}
	limits, err := reader.OutputStreamLimits(ctx)
	if err != nil {
		return chainclient.OutputStreamLimitsSnapshot{}, err
	}
	expiresAt := e.clock().Add(e.streamLimitsTTL())
	e.limitsMu.Lock()
	e.limits = limits
	e.limitsExpiresAt = expiresAt
	e.hasLimits = true
	e.limitsMu.Unlock()
	return limits, nil
}

type productionVerifyExecutor struct{ cfg TaskRunnerConfig }

func newProductionVerifyExecutor(cfg TaskRunnerConfig) VerifyExecutor {
	return &productionVerifyExecutor{cfg: cfg}
}

func (e *productionInferExecutor) RunInfer(ctx context.Context, taskHash codec.Hash, task store.InferTask) (store.InferTask, bool, error) {
	if task.Stage == "succeeded" {
		return task, false, nil
	}
	runStartedAt := time.Now()
	var profileTime, inputResolveTime, inputPersistTime time.Duration
	var evidenceSchemaHash string
	var requirements []builderclient.InferEvidenceRequirement
	var requiredTopK uint32
	// diffusion is a locked Profile of runtime class DIFFUSION_STEP_SAMPLE_V1
	// (anchor commitment schema version 3): the task is generated by the step
	// checker and delivered as one file (worker.HandleDiffusionAssignment).
	var diffusion bool
	var diffusionRegistration string
	var segmentParserSpec dispatch.SegmentParserSpecV1
	var err error
	dispatched, err := loadDispatchedInfer(ctx, e.cfg.Store, task)
	if err != nil {
		return task, false, err
	}
	var (
		hasPrefetchedLimits bool
		prefetchedLimits    chainclient.OutputStreamLimitsSnapshot
		prefetchedLimitsErr error
	)
	if e.cfg.ProfileReader == nil {
		if !e.cfg.FakeOutput {
			return task, false, builderclient.Retryable(fmt.Errorf("Keeper profile reader is required"))
		}
		fakeHash := codec.HashWithDomain("CORTEX_FAKE_EVIDENCE_SCHEMA_V1", []byte(task.ModelID), codec.Uint64Bytes(uint64(task.ProfileVersion)))
		evidenceSchemaHash = hex.EncodeToString(fakeHash[:])
		requirements = builderclient.WorkerEvidenceRequirementsV3()
		requiredTopK = fakeRequiredTopK
	} else {
		var profile chainclient.CurrentModelProfileSnapshot
		var profileErr error
		_, profileCached := e.cachedModelProfile(task.ModelID, task.ProfileVersion)
		limitsReader, hasLimitsReader := e.cfg.TaskReader.(chainclient.OutputStreamLimitsReader)
		_, limitsCached := e.cachedOutputStreamLimits()
		if !profileCached && hasLimitsReader && !limitsCached && e.cfg.Model != nil && e.cfg.Diffusion == nil {
			var wg sync.WaitGroup
			wg.Go(func() {
				profileStartedAt := time.Now()
				profile, profileErr = e.queryLockedModelProfile(ctx, task.ModelID, task.ProfileVersion)
				profileTime = time.Since(profileStartedAt)
			})
			wg.Go(func() {
				prefetchedLimits, prefetchedLimitsErr = e.queryOutputStreamLimits(ctx, limitsReader)
				hasPrefetchedLimits = true
			})
			wg.Wait()
		} else {
			profileStartedAt := time.Now()
			profile, profileErr = e.queryLockedModelProfile(ctx, task.ModelID, task.ProfileVersion)
			profileTime = time.Since(profileStartedAt)
		}
		if profileErr != nil {
			return task, false, builderclient.Retryable(fmt.Errorf("query locked model profile: %w", profileErr))
		}
		evidenceSchemaHash = profile.Profile.VerificationProfile.EvidenceSchemaHash.Hex()
		requiredTopK = profile.Profile.RequiredTopK
		diffusion, diffusionRegistration = profile.Profile.IsDiffusion(), profile.Profile.DiffusionRegistrationHash()
		// Off (the default), no manifest is read and no segment spec header is sent: the baseline.
		if !diffusion && e.cfg.AttachBillingTokenMetadata && e.cfg.SegmentParsers != nil {
			if rp, tc, spErr := e.cfg.SegmentParsers.SegmentParsers(ctx, profile.Profile); spErr == nil {
				if rp.Parser != nil && rp.Parser.Name != "" {
					pName := fmt.Sprintf("%s@%d", rp.Parser.Name, rp.Parser.Version)
					segmentParserSpec.ReasoningParser = pName
					lower := strings.ToLower(strings.TrimSpace(rp.Parser.Name))
					if lower == "qwen3" || lower == "glm47" {
						segmentParserSpec.StartsInReasoningBlock = true
					}
				}
				if tc.Parser != nil && tc.Parser.Name != "" {
					segmentParserSpec.ToolCallParser = fmt.Sprintf("%s@%d", tc.Parser.Name, tc.Parser.Version)
				}
			}
		}
		requirements = make([]builderclient.InferEvidenceRequirement, len(profile.Profile.VerificationProfile.EvidenceSchema.RequiredInferEvidence))
		for index, requirement := range profile.Profile.VerificationProfile.EvidenceSchema.RequiredInferEvidence {
			requirements[index] = builderclient.InferEvidenceRequirement{
				EvidenceKind:            nodewire.EvidenceKind(requirement.EvidenceKind),
				CommitmentSchemaVersion: requirement.CommitmentSchemaVersion,
				MaxEncodedSizeBytes:     requirement.MaxEncodedSizeBytes.Uint64(),
			}
		}
	}
	persistence := &evidenceWorkerPersistence{taskHash: taskHash, task: &task, evidence: e.cfg.Evidence, store: e.cfg.Store, persist: e.persist,
		evidenceKey: codec.Hash(layout.DispatchEvidenceScope(layout.StoredHash(taskHash), layout.StoredHash(task.DispatchTicketHash)))}
	signerAddress, signerPubkey := resolveSigningIdentity(e.cfg, e.cfg.LocalWorkerAddress)
	wcfg := worker.Config{WorkerAddress: e.cfg.LocalWorkerAddress, ModelServiceID: e.cfg.ModelServiceID, Model: e.cfg.Model, Builder: e.cfg.Builder, TaskData: e.cfg.TaskData, TaskDataAuth: e.cfg.TaskDataAuth, Tx: e.cfg.Tx, Persistence: persistence, InferDeadlineDeltaHeights: e.cfg.InferDeadlineDeltaHeights, ChainID: e.cfg.ChainID, SignerAddress: signerAddress, SignerKeyRef: e.cfg.SignerKeyRef, SignerPubkey: signerPubkey, Signer: e.cfg.Signer, FakeOutput: e.cfg.FakeOutput, PackageStore: e.cfg.OutputPackages, ReceivingBuilder: e.cfg.ReceivingBuilder, TaskFacts: e.cfg.TaskFacts, EvidenceSchemaHash: evidenceSchemaHash, ProfileEvidenceRequirements: requirements, RequiredTopK: requiredTopK, CrashHook: e.cfg.CrashHook, Trace: e.cfg.Trace, DispatchTicketHash: task.DispatchTicketHash}
	// Phase 1: every pre-record fact comes from the accepted ticket and its
	// signed order (S4 Q12); the record is checked against the chain once, by
	// the Dispatcher. Delivery waits on the ticket's record (S5).
	wcfg.TaskFacts, wcfg.SnapshotReader, wcfg.Dispatch = dispatched, dispatched, dispatchGate{st: e.cfg.Store, storeReceipt: e.cfg.StoreDispatchReceipt}
	// The generation parameters come from the same signed order; an injected
	// reader only replaces it in tests.
	wcfg.GenerationReader = dispatched
	if e.cfg.GenerationReader != nil {
		wcfg.GenerationReader = e.cfg.GenerationReader
	}
	wcfg.MaxOutputBytes = e.cfg.MaxOutputBytes
	wcfg.AsyncFramePersistence = e.cfg.AsyncFramePersistence
	wcfg.AttachBillingTokenMetadata = e.cfg.AttachBillingTokenMetadata
	wcfg.InlineOutputMaxBytes = e.cfg.InlineOutputMaxBytes
	wcfg.InlineUploadMax, wcfg.InlineUploadStall = e.cfg.InlineUploadMax, e.cfg.InlineUploadStall
	// Release at delivery (task_runner_finishing.go): the delivery is held
	// for the re-entries, the runner is told when it reached the dispatch
	// Builder, and an attempt without a model slot must use the held one.
	if hooks, ok := inferSlotHooksFrom(ctx); ok {
		wcfg.HeldDeliveries = e.cfg.HeldDeliveries
		wcfg.OnDelivered = hooks.delivered
		wcfg.RequireHeldDelivery = hooks.withoutSlot
	}
	wcfg.SegmentParserSpec = segmentParserSpec
	if v1Reader, ok := e.cfg.TaskReader.(chainclient.TaskV1ProtocolReader); ok {
		wcfg.V1SpeechReceiptMilliseconds = v1Reader.TaskV1ProtocolEnabled
	}
	from, until := dispatched.localHeights(task)
	// OrderDigest is sha256 of the SignedOrderV2 bytes (S5 Q14): it only
	// feeds the local legacy envelope, as do the two heights.
	event := chainclient.AssignmentFinalized{TaskID: task.TaskID, SessionID: task.SessionID, OrderSequence: task.OrderSequence,
		OrderDigest: codec.Hash(sha256.Sum256(dispatched.rec.SignedOrder)), Winner: firstNonEmpty(task.WorkerAddress, e.cfg.LocalWorkerAddress),
		WinnerConfirmHeight: from, InferDeadlineHeight: until, ModelID: task.ModelID, ProfileVersion: task.ProfileVersion,
		Capability: task.Capability, BuilderOperatorAddress: dispatched.rec.Builder}
	// The Dispatcher's same-stream fetch is the only input source (TD §5.1):
	// it verified the input and committed it under the task hash before it
	// admitted this responsibility. The Worker never fetches it itself.
	inputSource := "local"
	input, readErr := persistence.ReadArtifact(ctx, task.TaskID, string(layout.ArtifactTaskInput))
	if readErr != nil || codec.HashBytes(input) != task.InputDigest {
		err = fmt.Errorf("dispatched input for ticket %s is not committed under the task hash (S4 commitInput): %v", task.DispatchTicketHash, readErr)
	} else {
		event.Input = input
	}
	traceInferStarted := e.cfg.Trace.Event
	if err != nil {
		traceInferStarted = e.cfg.Trace.ErrorEvent
	}
	traceInferStarted("infer_started",
		tasktrace.Str("task", task.TaskID), tasktrace.Hash("task_hash", taskHash),
		tasktrace.Str("session", task.SessionID), tasktrace.Str("model", task.ModelID),
		tasktrace.Uint("profile_version", uint64(task.ProfileVersion)),
		tasktrace.Hash("input_digest", task.InputDigest), tasktrace.Int("input_bytes", len(event.Input)),
		tasktrace.Millis("since_run_ms", time.Since(runStartedAt)),
		tasktrace.Millis("profile_ms", profileTime), tasktrace.Millis("input_resolve_ms", inputResolveTime),
		tasktrace.Millis("input_persist_ms", inputPersistTime),
		tasktrace.Str("input_source", inputSource),
		tasktrace.Hex("evidence_schema_hash", evidenceSchemaHash),
		tasktrace.Int("evidence_requirements", len(requirements)),
		tasktrace.Str("builder", task.BuilderOperatorAddress),
		tasktrace.Uint("infer_deadline_height", task.DeadlineHeight),
		tasktrace.Err("input_error", err))
	var result worker.InferResult
	var inferStartedAt time.Time
	if err == nil && diffusion {
		// No output stream, no Fin, no receipt relay and no FinalizeTaskResult:
		// the file goes whole to the Task Builders with its receipt.
		inferStartedAt = time.Now()
		if e.cfg.Diffusion == nil {
			err = fmt.Errorf("model %s@%d is a diffusion profile and this node is not configured for diffusion (diffusion.service_url)", task.ModelID, task.ProfileVersion)
		} else {
			result, err = worker.New(wcfg).HandleDiffusionAssignment(ctx, event, e.cfg.Diffusion.Generator(diffusionRegistration))
		}
	} else if err == nil {
		if reader, ok := e.cfg.TaskReader.(chainclient.OutputStreamLimitsReader); ok {
			var limits chainclient.OutputStreamLimitsSnapshot
			if hasPrefetchedLimits {
				limits, err = prefetchedLimits, prefetchedLimitsErr
			} else {
				limits, err = e.queryOutputStreamLimits(ctx, reader)
			}
			if err == nil {
				wcfg.StreamLimits = &limits
			}
		} else {
			err = fmt.Errorf("Keeper output stream limits reader is required")
		}
		if err == nil {
			inferStartedAt = time.Now()
			result, err = worker.New(wcfg).HandleAssignmentFinalized(ctx, event)
		}
	}
	if errors.Is(err, worker.ErrAwaitingDispatchRecord) || errors.Is(err, worker.ErrDeliveryPaused) || errors.Is(err, worker.ErrHeldDeliveryGone) ||
		errors.Is(err, worker.ErrReleasedDeliveryUnreadable) {
		// The protocol's clock, not a failure: no retry is spent (S5). An
		// attempt without a model slot whose held delivery is gone is not a
		// failure either: the next one takes a slot. Nor is a released task
		// whose file the step checker's store cannot give back yet (it is
		// starting): the next attempt reads again, still without a slot, and
		// the task's deadline bounds the wait.
		return task, false, builderclient.Retryable(fmt.Errorf("%w: %w", errChainStateWaiting, err))
	}
	if err != nil {
		return task, false, err
	}
	// Every digest this node just produced for the task, in one line: these are
	// the values the on-chain receipt and the Verifier's confirmation are checked
	// against, so a disagreement with Keeper or with Nexus is a diff between this
	// line and theirs rather than a re-derivation.
	e.cfg.Trace.Event("infer_completed",
		tasktrace.Str("task", task.TaskID), tasktrace.Hash("task_hash", taskHash),
		// The whole worker turn: generation plus receipt, upload and relay.
		// output_generation_completed carries the generation share of it.
		tasktrace.Millis("since_infer_started_ms", time.Since(inferStartedAt)),
		tasktrace.Hash("output_hash", result.Receipt.OutputHash),
		tasktrace.Hash("package_hash", result.PackageHash),
		tasktrace.Hash("receipt_package_hash", result.Receipt.PackageHash),
		tasktrace.Hash("receipt_result_hash", result.Receipt.ReceiptResultHash),
		tasktrace.Str("output_ref", result.Receipt.OutputRef), tasktrace.Str("output_cid", result.OutputCID),
		tasktrace.Hex("task_data_receipt_output_hash", result.TaskDataReceipt.OutputHash),
		tasktrace.Uint("task_data_receipt_output_size_bytes", result.TaskDataReceipt.OutputSizeBytes),
		tasktrace.Uint("infer_deadline_height", result.InferDeadlineHeight))
	task.Stage = "succeeded"
	task.LastError = ""
	task.RetryAtUnixMilli = 0
	// The same value the infer checkpoint writes. Writing result.OutputRef would
	// collide with the output package address the checkpoint writes, on a write-once
	// field, and the whole daemon would exit with it.
	task.OutputCID = result.OutputCID
	task.OutputDigest = result.Receipt.OutputHash
	task.ReceiptDigest = result.Receipt.ReceiptResultHash
	return task, false, nil
}

// workerEvidenceLimits reads the locked Profile's two Worker evidence
// requirements, refusing any other shape.
func workerEvidenceLimits(profile chainclient.CurrentModelProfileSnapshot) (map[nodewire.EvidenceKind]uint64, error) {
	raw := profile.Profile.VerificationProfile.EvidenceSchema.RequiredInferEvidence
	requirements := make([]builderclient.InferEvidenceRequirement, len(raw))
	for i, requirement := range raw {
		requirements[i] = builderclient.InferEvidenceRequirement{
			EvidenceKind: nodewire.EvidenceKind(requirement.EvidenceKind), CommitmentSchemaVersion: requirement.CommitmentSchemaVersion,
			MaxEncodedSizeBytes: requirement.MaxEncodedSizeBytes.Uint64(),
		}
	}
	if err := builderclient.ValidateWorkerEvidenceRequirementsV3(requirements); err != nil {
		return nil, err
	}
	limits := make(map[nodewire.EvidenceKind]uint64, len(requirements))
	for _, requirement := range requirements {
		limits[requirement.EvidenceKind] = requirement.MaxEncodedSizeBytes
	}
	return limits, nil
}

// RunVerify runs whichever of the verify responsibility's two halves is owed.
//
// They are two because the chain makes them two. The commit is signed and
// self-submitted as soon as the verification is done; the reveal may only be
// submitted after EventRevealPhaseStarted (Task-04-Verification-flow.md), which
// cannot have happened yet while the commit is being signed. StageCommitted is
// the durable boundary between them, so a process that restarts in between finds
// the reveal still owed rather than starting the whole verification again.
func (e *productionVerifyExecutor) RunVerify(ctx context.Context, taskHash codec.Hash, task store.VerifyTask) (store.VerifyTask, bool, error) {
	if task.Stage == "succeeded" {
		return task, false, nil
	}
	if task.Stage == string(layout.StageCommitted) {
		return e.runReveal(ctx, taskHash, task)
	}
	if e.cfg.OutputConfirmer == nil {
		return task, false, fmt.Errorf("verify requires a Nexus output confirmer: it is built only when the node uses real dependencies (mode real or integration) and carries a task-data client, a task-data authenticator and a Builder directory; the receiving Builder is resolved per task from its on-chain service descriptor, never from configuration")
	}
	commitments, err := verifyTaskCommitments(task)
	if err != nil {
		return task, false, err
	}
	commitments.TaskHash = taskHash
	e.cfg.Trace.Event("verify_started",
		tasktrace.Str("task", task.TaskID), tasktrace.Hash("task_hash", taskHash),
		tasktrace.Str("session", task.SessionID), tasktrace.Uint("verify_round", task.VerifyRound),
		tasktrace.Hash("committed_output_hash", commitments.OutputHash),
		tasktrace.Hash("committed_package_hash", commitments.PackageHash),
		tasktrace.Hash("infer_receipt_digest", task.InferReceiptDigest),
		tasktrace.Hash("verification_sample_seed", task.VerificationSampleSeed),
		tasktrace.Str("worker", task.WorkerAddress), tasktrace.Str("builder", task.BuilderOperatorAddress),
		tasktrace.Bool("keeper_receipt", commitments.KeeperReceipt != nil),
		tasktrace.Uint("open_verify_height", task.OpenVerifyHeight),
		tasktrace.Uint("commit_deadline_height", task.CommitDeadlineHeight),
		tasktrace.Uint("reveal_deadline_height", task.RevealDeadlineHeight),
		tasktrace.Uint("verify_deadline_height", task.DeadlineHeight))
	persistence := &evidenceVerifierPersistence{taskHash: taskHash, task: &task, evidence: e.cfg.Evidence}
	// A node that reported the A level unavailable does not commit, whatever
	// re-admits the round (a replayed VerifyReady, a restart).
	if stopped, done, err := e.stopAfterReport(ctx, task, persistence, levelA); err != nil || done {
		return stopped, false, err
	}
	builders, err := e.fixedTaskBuilders(ctx, task)
	if err != nil {
		return task, false, err
	}
	var servedBy string
	// The A level only (ADR-0023, CD §6.2 V7a): the output and the Worker's
	// token bundle, from the fixed Task Builders in order. The value bundle is
	// not requested before this node's commit is on chain and the round is
	// REVEALING (runReveal).
	//
	// The token bundle is a second download and not a detail of the first: the
	// OUTPUT object is the inference result, the WORKER_TOKEN_OPENING artifacts
	// are what local re-verification runs over, and they are separate objects
	// under separate signed selectors on the task-data plane.
	fetch := func() (builderclient.OutputPackage, WorkerEvidence, error) {
		var pkg builderclient.OutputPackage
		var tokens WorkerEvidence
		// The local half of every evidence request, read once before any
		// Builder is asked: a profile this node cannot read is not a Builder
		// being unavailable.
		var base EvidenceCommitments
		if e.cfg.EvidenceConfirmer != nil {
			var err error
			if base, err = e.evidenceBase(ctx, task); err != nil {
				return pkg, tokens, err
			}
		}
		served, err := tryBuilders(ctx, levelA, builders, func(ctx context.Context, builder string) error {
			c := commitments
			c.BuilderOperatorAddress = builder
			p, err := e.cfg.OutputConfirmer.ConfirmOutput(ctx, c)
			if err != nil {
				e.cfg.Trace.ErrorEvent("output_confirm_failed",
					tasktrace.Str("kind", "verify"), tasktrace.Str("task", task.TaskID),
					tasktrace.Hash("committed_output_hash", c.OutputHash),
					tasktrace.Hash("committed_package_hash", c.PackageHash),
					tasktrace.Str("builder", builder), tasktrace.Err("error", err))
				return fmt.Errorf("confirm output before verify: %w", err)
			}
			e.cfg.Trace.Event("output_confirmed", traceConfirmedPackage("verify", p)...)
			ev, err := e.confirmWorkerTokenEvidence(ctx, taskHash, task, base, builder, p)
			if err != nil {
				e.cfg.Trace.ErrorEvent("evidence_confirm_failed",
					tasktrace.Str("kind", "verify"), tasktrace.Str("task", task.TaskID),
					tasktrace.Str("builder", builder), tasktrace.Err("error", err))
				return fmt.Errorf("confirm Worker token evidence before verify: %w", err)
			}
			pkg, tokens = p, ev
			return nil
		})
		servedBy = served
		return pkg, tokens, err
	}
	// A commit this node already signed and persisted is re-delivered before
	// any Builder is asked for the output or the Worker evidence, so it can
	// still reach the chain while the Builders are unavailable. A fresh verify
	// fetches first, as before.
	resume, err := verifier.HasPersistedCommit(ctx, persistence)
	if err != nil {
		return task, false, err
	}
	var pkg builderclient.OutputPackage
	var workerEvidence WorkerEvidence
	if !resume {
		if pkg, workerEvidence, err = fetch(); err != nil {
			stopped, rerr := e.reportOrWait(ctx, task, persistence, builders, servedBy, err)
			return stopped, false, rerr
		}
	}
	identity, err := e.verifyRoundIdentity(ctx, taskHash, task)
	if err != nil {
		return task, false, err
	}
	signerAddress, authorizationNonce := identity.signerAddress, identity.authorizationNonce
	member, inferReceiptHash, expiryHeight := identity.member, identity.inferReceiptHash, identity.handraiseExpiryHeight
	// The commit exit. The relay is the receiving Builder's nexus
	// SubmitVerifyCommit (nexus#70, phase-one trusted Builder): asked first, and only a
	// deterministic refusal falls through to self-submission. The submitter is
	// built per verify rather than once, because the tx client and the service
	// address it must sign as are only known after the Keeper confirms this
	// node's service key.
	//
	// The relay is resolved before the submitter so that its presence can answer
	// the submitter's fail-closed question. A relay-only node is a legal
	// configuration -- deliverCommit already treats a nil submitter as "the relay
	// is the only route" -- and refusing one here meant the relay was never asked
	// at all.
	commitRelay := taskCommitRelayFor(e.cfg.VerifyCommitRelay, task)
	commitSubmitter, err := e.commitSubmitter(signerAddress, commitRelay != nil)
	if err != nil {
		return task, false, err
	}
	v := verifier.New(verifier.Config{VerifierAddress: e.cfg.LocalVerifierAddress, ModelServiceID: e.cfg.ModelServiceID, Model: e.cfg.Model, Persistence: persistence, ChainID: e.cfg.ChainID, SignerAddress: signerAddress, SignerKeyRef: e.cfg.SignerKeyRef, Signer: e.cfg.Signer, VerifyDeadlineDeltaHeight: e.cfg.VerifyDeadlineDeltaHeight, FakeOutput: e.cfg.FakeOutput, TaskFacts: e.cfg.TaskFacts, ServiceAuthorizationNonce: authorizationNonce, ProfileReader: e.cfg.ProfileReader, MaxOutputBytes: e.cfg.MaxOutputBytes, Trace: e.cfg.Trace, CommitSubmitter: commitSubmitter, CommitRelay: commitRelay, Notices: e.cfg.VerifyNotices})
	state := verifier.TaskState{TaskID: task.TaskID, SessionID: task.SessionID, OrderSequence: task.OrderSequence, OrderDigest: task.OrderDigest, VerifyRound: task.VerifyRound, InferReceiptHash: inferReceiptHash, Member: member, ModelID: task.ModelID, ProfileVersion: task.ProfileVersion, Capability: task.Capability, WorkerAddress: task.WorkerAddress, OpenVerifyAccepted: true, AssignedVerifiers: append([]string(nil), task.AssignedVerifiers...), OpenVerifyHeight: task.OpenVerifyHeight, HandraiseExpiryHeight: expiryHeight, CurrentHeight: task.CurrentHeight, CommitDeadlineHeight: task.CommitDeadlineHeight, WorkerRevealDeadlineHeight: task.WorkerRevealDeadlineHeight, RevealDeadlineHeight: task.RevealDeadlineHeight, VerifyDeadlineHeight: task.DeadlineHeight, VerificationSampleSeed: task.VerificationSampleSeed}
	if resume {
		if result, ok, err := v.ResumePersistedCommit(ctx, state); err != nil {
			return task, false, err
		} else if ok {
			return e.verifyCommitted(taskHash, task, result), false, nil
		}
		if pkg, workerEvidence, err = fetch(); err != nil {
			stopped, rerr := e.reportOrWait(ctx, task, persistence, builders, servedBy, err)
			return stopped, false, rerr
		}
	}
	state.OutputPackage, state.ConfirmedOutput, state.OutputConfirmed = outputPackageSummary(pkg), pkg.Output, true
	state.ConfirmedFinishReason = workerEvidence.FinishReason
	state.ConfirmedOutputChunkLengths = pkg.OutputChunkLengths
	state.ConfirmedInputTokenIDs = workerEvidence.InputTokenIDs
	state.ConfirmedGeneratedTokenIDs = workerEvidence.GeneratedTokenIDs
	state.ConfirmedGenerationParams = workerEvidence.GenerationParams
	state.ConfirmedInferReceipt = pkg.SignedInferReceipt
	result, err := v.HandleOpenVerifyAccepted(ctx, state)
	if errors.Is(err, metric.ErrVerifierValuesUnavailable) {
		stopped, retryErr := verifierValuesUnavailable(task, err)
		if retryErr == nil {
			e.cfg.Trace.Event("verify_stopped", tasktrace.Str("task", task.TaskID), tasktrace.Hash("task_hash", taskHash),
				tasktrace.Uint("verify_round", task.VerifyRound), tasktrace.Str("reason", "verifier_values_unavailable"))
		}
		return stopped, false, retryErr
	}
	if errors.Is(err, verifier.ErrWorkerEvidenceInvalid) {
		// S7 Q9: A-level content that matched its commitment but is illegal
		// (the output is not the decode of the committed tokens) is reported
		// at once against the Builder that served it; this node does not commit.
		stopped, rerr := e.reportOrWait(ctx, task, persistence, builders, servedBy, err)
		return stopped, false, rerr
	}
	if err != nil {
		return task, false, err
	}
	return e.verifyCommitted(taskHash, task, result), false, nil
}

// verifyRoundIdentity is the per-round identity both halves of the verify
// responsibility sign under: this node's current service binding, its frozen
// membership in the verifier window, and the handraise expiry that membership
// was granted with.
//
// It is read once per attempt rather than carried across the commit/reveal
// boundary on purpose. The service-key binding and its nonce are committed chain
// state that can be rotated between the two, and a reveal signed under a
// superseded nonce is a body the Keeper compares and rejects.
type verifyRoundIdentity struct {
	signerAddress         string
	authorizationNonce    uint64
	member                builderclient.CandidateMemberRefMessage
	inferReceiptHash      codec.Hash
	handraiseExpiryHeight uint64
}

func (e *productionVerifyExecutor) verifyRoundIdentity(ctx context.Context, taskHash codec.Hash, task store.VerifyTask) (verifyRoundIdentity, error) {
	signerAddress, _ := resolveSigningIdentity(e.cfg, e.cfg.LocalVerifierAddress)
	// Preimage field 6 of every frozen §5.14 verifier stage wire: one committed
	// read of this node's current ServiceKey binding.
	authorizationNonce, _, err := e.cfg.TaskDataAuth.CommittedServiceBinding(ctx)
	if err != nil {
		return verifyRoundIdentity{}, builderclient.Retryable(fmt.Errorf("read current Cortex service binding for the verifier envelopes: %w", err))
	}
	member := builderclient.CandidateMemberRefMessage{}
	// InferReceiptDigest is the Keeper-accepted Worker receipt. ReceiptDigest is
	// this Verifier's own result and is necessarily empty before verification.
	inferReceiptHash := task.InferReceiptDigest
	expiryHeight := task.OpenVerifyHeight + e.cfg.VerifyDeadlineDeltaHeight
	if e.cfg.VerifierMemberReader != nil {
		// The frozen-set read, not the handraise one. A selected Verifier only
		// starts here after handraise_close_height has passed, so the handraise
		// question is already answered "no" and asking it turned every verify into
		// a retry that re-downloaded the output and could never succeed.
		candidate, err := e.cfg.VerifierMemberReader.FrozenVerifierWindowMember(ctx, task.TaskID, uint32(task.VerifyRound), e.cfg.LocalVerifierAddress)
		if err != nil {
			return verifyRoundIdentity{}, builderclient.Retryable(fmt.Errorf("query frozen verifier window member: %w", err))
		}
		member = builderclient.CandidateMemberRefMessage{
			CandidatePoolSnapshotID: candidate.CandidatePoolSnapshotID.Hex(), Slot: candidate.Slot,
			SlotVersion: candidate.SlotVersion, OperatorAddress: candidate.OperatorAddress,
		}
		if inferReceiptHash == (codec.Hash{}) || inferReceiptHash != codec.Hash(candidate.InferReceiptHash) {
			return verifyRoundIdentity{}, fmt.Errorf("verifier candidate window infer_receipt_hash does not match responsibility")
		}
		inferReceiptHash = codec.Hash(candidate.InferReceiptHash)
		expiryHeight = candidate.ExpiryHeight
	} else {
		return verifyRoundIdentity{}, builderclient.Retryable(fmt.Errorf("verifier candidate member reader is required"))
	}
	if inferReceiptHash == (codec.Hash{}) || expiryHeight == 0 {
		return verifyRoundIdentity{}, fmt.Errorf("verifier responsibility lacks infer receipt hash or handraise expiry")
	}
	return verifyRoundIdentity{
		signerAddress: signerAddress, authorizationNonce: authorizationNonce,
		member: member, inferReceiptHash: inferReceiptHash, handraiseExpiryHeight: expiryHeight,
	}, nil
}

// runReveal is the second half of the verify responsibility: the frozen
// ResultReceiptV1 for a task whose commit is on chain and whose reveal phase the
// chain has opened.
//
// It confirms no output and runs no model: the verification happened in the
// commit half and its leaves are on disk. What it does download is the B
// level (ADR-0023), and only after revealGate has seen this node's own commit
// row on chain. The signed result leaves through the receiving Builder's relay
// or, failing that, the MsgSubmitVerifyResult self-submission (resultExit); the
// reveal half never submits a commit.
func (e *productionVerifyExecutor) runReveal(ctx context.Context, taskHash codec.Hash, task store.VerifyTask) (store.VerifyTask, bool, error) {
	if task.RevealDeadlineHeight == 0 {
		// The runner does not schedule this case (awaitingRevealPhase skips it),
		// so reaching it means a caller bypassed that gate. Refusing here keeps
		// the fail-closed reading of a zero reveal deadline true wherever the
		// reveal is entered from.
		return task, false, fmt.Errorf("%w: task %s", verifier.ErrRevealPhaseNotStarted, task.TaskID)
	}
	e.cfg.Trace.Event("verify_reveal_started",
		tasktrace.Str("task", task.TaskID), tasktrace.Hash("task_hash", taskHash),
		tasktrace.Str("session", task.SessionID), tasktrace.Uint("verify_round", task.VerifyRound),
		tasktrace.Uint("commit_deadline_height", task.CommitDeadlineHeight),
		tasktrace.Uint("reveal_deadline_height", task.RevealDeadlineHeight),
		tasktrace.Uint("verify_deadline_height", task.DeadlineHeight))
	identity, err := e.verifyRoundIdentity(ctx, taskHash, task)
	if err != nil {
		return task, false, err
	}
	persistence := &evidenceVerifierPersistence{taskHash: taskHash, task: &task, evidence: e.cfg.Evidence}
	// A node that reported the B level unavailable does not reveal.
	if stopped, done, err := e.stopAfterReport(ctx, task, persistence, levelB); err != nil || done {
		return stopped, false, err
	}
	// The reveal gate (S7 Q6): nothing of the B level is read unless this
	// node's own commit row is on chain with the commit_hash it persisted.
	if stop, err := e.revealGate(ctx, task, persistence); err != nil {
		return task, false, err
	} else if stop != "" {
		e.cfg.Trace.ErrorEvent("verify_reveal_stopped", tasktrace.Str("task", task.TaskID), tasktrace.Str("reason", stop))
		task.Stage, task.LastError, task.RetryAtUnixMilli = "failed", stop, 0
		return task, false, nil
	}
	builders, err := e.fixedTaskBuilders(ctx, task)
	if err != nil {
		return task, false, err
	}
	resultSubmitter, resultRelay, err := e.resultExit(identity.signerAddress, task)
	if err != nil {
		return task, false, err
	}
	workerValues, workerReceipt, servedBy, err := e.confirmWorkerValueEvidence(ctx, taskHash, task, persistence, builders)
	if err != nil {
		// Every fixed Task Builder failed the B level: inside the reveal
		// window's margin this becomes the V14b report and the round is not
		// revealed (S7 Q8).
		stopped, rerr := e.reportOrWait(ctx, task, persistence, builders, servedBy, err)
		return stopped, false, rerr
	}
	v := verifier.New(verifier.Config{VerifierAddress: e.cfg.LocalVerifierAddress, ModelServiceID: e.cfg.ModelServiceID, Model: e.cfg.Model, Persistence: persistence, ChainID: e.cfg.ChainID, SignerAddress: identity.signerAddress, SignerKeyRef: e.cfg.SignerKeyRef, Signer: e.cfg.Signer, VerifyDeadlineDeltaHeight: e.cfg.VerifyDeadlineDeltaHeight, FakeOutput: e.cfg.FakeOutput, TaskFacts: e.cfg.TaskFacts, ServiceAuthorizationNonce: identity.authorizationNonce, ProfileReader: e.cfg.ProfileReader, MaxOutputBytes: e.cfg.MaxOutputBytes, Trace: e.cfg.Trace, EvidencePublisher: nexusVerifierEvidencePublisher{cfg: e.cfg, builderOperator: task.BuilderOperatorAddress}, Notices: e.cfg.VerifyNotices, ResultSubmitter: resultSubmitter, ResultRelay: resultRelay})
	state := verifier.TaskState{TaskID: task.TaskID, SessionID: task.SessionID, OrderSequence: task.OrderSequence, OrderDigest: task.OrderDigest, VerifyRound: task.VerifyRound, InferReceiptHash: identity.inferReceiptHash, Member: identity.member, ModelID: task.ModelID, ProfileVersion: task.ProfileVersion, Capability: task.Capability, WorkerAddress: task.WorkerAddress, OpenVerifyAccepted: true, AssignedVerifiers: append([]string(nil), task.AssignedVerifiers...), OpenVerifyHeight: task.OpenVerifyHeight, HandraiseExpiryHeight: identity.handraiseExpiryHeight, CurrentHeight: task.CurrentHeight, CommitDeadlineHeight: task.CommitDeadlineHeight, WorkerRevealDeadlineHeight: task.WorkerRevealDeadlineHeight, RevealDeadlineHeight: task.RevealDeadlineHeight, VerifyDeadlineHeight: task.DeadlineHeight, VerificationSampleSeed: task.VerificationSampleSeed}
	state.ConfirmedWorkerValues = workerValues
	if workerReceipt != nil {
		state.ConfirmedInferReceipt = workerReceipt
	}
	reveal, err := v.HandleRevealPhaseStarted(ctx, state)
	if errors.Is(err, verifier.ErrWorkerEvidenceInvalid) {
		stopped, rerr := e.reportOrWait(ctx, task, persistence, builders, servedBy, err)
		return stopped, false, rerr
	}
	if err != nil {
		return task, false, err
	}
	e.cfg.Trace.Event("verify_reveal_completed",
		tasktrace.Str("task", task.TaskID), tasktrace.Hash("task_hash", taskHash),
		tasktrace.Uint("verify_round", task.VerifyRound),
		tasktrace.Hash("result_signing_digest", reveal.ResultSigningDigest),
		tasktrace.Uint("expiry_height", reveal.ExpiryHeight),
		tasktrace.Bool("signed", reveal.Signed),
		tasktrace.Bool("result_relayed", reveal.Delivery.Relayed),
		tasktrace.Bool("result_submitted", reveal.Delivery.Submitted),
		tasktrace.Str("result_tx", reveal.Delivery.TxHash))
	// Q15: the result digest exists only now, after the reveal succeeded.
	task.ReceiptDigest = reveal.ResultDigest
	task.Stage = "succeeded"
	task.LastError = ""
	task.RetryAtUnixMilli = 0
	return task, false, nil
}

// commitSubmitter builds the direct commit submitter for one verify round.
//
// serviceAddress is the Keeper-confirmed current Cortex service address, the
// only legal outer Cosmos Tx signer for a self-submitted MsgSubmitVerifyCommit
// (keeper §10.6 rule 6). It is passed in rather than re-read so that the
// submitter's identity and the identity the commit body names as its submitter
// are the same value: SettlementManager rejects the pair if they ever differ.
//
// relayWired says whether this round has a relay to ask first. When it does, a
// node with no direct transaction path is a complete configuration rather than a
// broken one: nexus#70 relays the commit, and the order -- relay first,
// self-submission only on a deterministic refusal -- belongs to
// verifier.deliverCommit, which already treats a nil submitter as "the relay is
// the only route" and fails closed with ErrCommitExitUnavailable if that route
// refuses. Returning an error here instead is what kept the relay from ever
// being asked: commitSubmitter runs before the Verifier is even constructed, so
// on devnet three selected Verifiers signed nothing and retried
// "verifier commit exit requires a workload tx client" every 30s until the
// commit deadline, with the relay wired and idle beside them.
//
// Both refusals below stay fail-closed for the relay-less case. A missing tx
// client or an inactive workload then means the commit this verify is about to
// sign has nowhere to go, and finding that out after signing would leave the
// signature in a local evidence file and the chain with no CommitState -- the
// exact silence this exit closes.
func (e *productionVerifyExecutor) commitSubmitter(serviceAddress string, relayWired bool) (verifier.CommitSubmitter, error) {
	manager, err := e.settlementManager(serviceAddress, relayWired, "commit")
	if err != nil || manager == nil {
		// A nil *SettlementManager must not become a non-nil interface.
		return nil, err
	}
	return manager, nil
}

// settlementManager is the direct submitter behind both verify exits; exit
// ("commit" / "result") only names the exit in the refusal. Nil with no error:
// a relay is wired and there is no tx client, so the relay is the only route.
func (e *productionVerifyExecutor) settlementManager(serviceAddress string, relayWired bool, exit string) (*verifier.SettlementManager, error) {
	tx := resolveWorkloadTx(e.cfg)
	if tx == nil {
		if relayWired {
			return nil, nil
		}
		return nil, builderclient.Retryable(fmt.Errorf("verifier %[1]s exit requires a workload tx client: the signed %[1]s has no relay to travel on, so a node without a direct transaction path cannot put a %[1]s on chain", exit))
	}
	if strings.TrimSpace(serviceAddress) == "" {
		return nil, builderclient.Retryable(fmt.Errorf("verifier %s exit requires the Keeper-confirmed current Cortex service address as the outer transaction signer", exit))
	}
	feeCap := e.cfg.CommitExitFeeCap
	if feeCap == (txclient.Coin{}) {
		feeCap = e.cfg.TxFeeCap
	}
	return verifier.NewSettlementManager(verifier.SettlementConfig{
		VerifierAddress: e.cfg.LocalVerifierAddress,
		WorkerAddress:   e.cfg.LocalWorkerAddress,
		// The submitter and the gas payer are the same current service address:
		// txclient.Broadcaster refuses a gas payer that is not the address its
		// signer resolves to, so naming anything else here fails closed.
		SubmitterAddress: serviceAddress,
		GasPayer:         serviceAddress,
		Tx:               tx,
		FeeCap:           e.cfg.TxFeeCap,
		CommitFeeCap:     feeCap,
	}), nil
}

// verifyTaskCommitments are the facts a verify responsibility carries into
// output confirmation. Every one of them was copied out of the Keeper snapshot
// when the chain admitted the responsibility; no inbound frame contributes to
// this set.
func verifyTaskCommitments(task store.VerifyTask) (OutputCommitments, error) {
	var keeperReceipt *chainclient.InferReceiptSnapshot
	if len(task.KeeperReceiptJSON) > 0 {
		var receipt chainclient.InferReceiptSnapshot
		if err := json.Unmarshal(task.KeeperReceiptJSON, &receipt); err != nil {
			return OutputCommitments{}, fmt.Errorf("decode Keeper infer receipt: %w", err)
		}
		keeperReceipt = &receipt
	}
	return OutputCommitments{
		SessionID: task.SessionID, TaskID: task.TaskID,
		BuilderOperatorAddress: task.BuilderOperatorAddress,
		WorkerOperatorAddress:  task.WorkerAddress,
		OutputHash:             task.OutputDigest, PackageHash: task.PackageDigest,
		KeeperReceipt: keeperReceipt,
	}, nil
}

// inferReceiptRef holds only the metadata of a persisted infer receipt; the
// actual signed receipt bytes live in the evidence store under
// worker-infer-receipt:<material_digest>.
type inferReceiptRef struct {
	TaskID         string    `json:"task_id"`
	MaterialDigest string    `json:"material_digest"`
	CreatedAt      time.Time `json:"created_at"`
}

// evidenceWorkerPersistence persists worker artifacts in the evidence store and
// commits their references through the provided persist callback. It keeps no
// phase field; presence of an artifact in the store is the state.
type evidenceWorkerPersistence struct {
	mu       sync.Mutex
	taskHash codec.Hash
	// evidenceKey is the ticket's evidence namespace (layout.
	// DispatchEvidenceScope, S4 Q13 / S5 Q8); zero: the task hash.
	evidenceKey codec.Hash
	task        *store.InferTask
	evidence    *evidence.Store
	store       *store.Store
	persist     func(context.Context, codec.Hash, store.InferTask, layout.Evidence) error
	evidenceRef map[string]layout.EvidenceArtifact
}

// key is the evidence-store namespace a kind lives in: the ticket's scope for
// everything the Worker signs or derives for one dispatch, the task hash for
// the verified input every round of the task shares.
func (p *evidenceWorkerPersistence) key(kind string) codec.Hash {
	if kind == string(layout.ArtifactTaskInput) || p.evidenceKey == (codec.Hash{}) {
		return p.taskHash
	}
	return p.evidenceKey
}

// ownEvidence is what the infer checkpoint merges under the task hash: only
// the artifacts that live there. A scoped namespace is indexed by the
// evidence store under its own key; its retention and cleanup are S6/S9's
// (S5 Q8).
func (p *evidenceWorkerPersistence) ownEvidence(ev layout.Evidence) layout.Evidence {
	if p.evidenceKey == (codec.Hash{}) || p.evidenceKey == p.taskHash {
		return ev
	}
	var own []layout.EvidenceArtifact
	for _, a := range ev.Artifacts {
		if a.Kind == layout.ArtifactTaskInput {
			own = append(own, a)
		}
	}
	ev.Artifacts = own
	return ev
}

func (p *evidenceWorkerPersistence) commitManifest(ctx context.Context) error {
	if p.persist == nil {
		return fmt.Errorf("infer checkpoint persistence is required")
	}
	artifacts := make([]layout.EvidenceArtifact, 0, len(p.evidenceRef))
	for _, a := range p.evidenceRef {
		artifacts = append(artifacts, a)
	}
	ev := layout.Evidence{TaskID: p.task.TaskID, SessionID: p.task.SessionID, Artifacts: artifacts}
	// An orphaned checkpoint is a success with nothing to write: the artifact
	// bytes are already durable in the evidence store, and the manifest they
	// would have been referenced from was deleted by a terminal Keeper effect.
	// Reporting it would abort the step the caller is in the middle of, which is
	// how a relayed-and-uploaded round used to lose its remaining steps.
	if err := p.persist(ctx, p.taskHash, *p.task, p.ownEvidence(ev)); err != nil && !errors.Is(err, errInferCheckpointOrphaned) {
		return err
	}
	return nil
}

func (p *evidenceWorkerPersistence) trackArtifact(kind string, data []byte) bool {
	var ak layout.ArtifactKind
	switch {
	case kind == "task-input":
		ak = layout.ArtifactTaskInput
	case kind == "worker-output":
		ak = layout.ArtifactWorkerOutput
	case kind == "worker-token-ids-material":
		ak = layout.ArtifactWorkerTokenIDsMaterial
	case kind == "worker-position-values-material":
		ak = layout.ArtifactWorkerPositionValuesMaterial
	case kind == "worker-batch-log":
		ak = layout.ArtifactWorkerBatchLog
	case kind == "worker-output-descriptor":
		ak = layout.ArtifactWorkerOutputDescriptor
	case kind == "worker-result":
		ak = layout.ArtifactWorkerResult
	case kind == "worker-infer-receipt", strings.HasPrefix(kind, "worker-infer-receipt:"):
		ak = layout.ArtifactInferReceipt
	default:
		// Operational artifacts such as output stream frames, storage confirmations
		// and their metadata are durable in the evidence store but are not part of
		// the evidence manifest.
		return false
	}
	if p.evidenceRef == nil {
		p.evidenceRef = make(map[string]layout.EvidenceArtifact)
	}
	p.evidenceRef[kind] = layout.EvidenceArtifact{Kind: ak, Digest: layout.StoredHash(codec.HashBytes(data)), Size: uint64(len(data))}
	return true
}

func (p *evidenceWorkerPersistence) WriteEvidence(ctx context.Context, r worker.EvidenceRecord) error {
	if err := writeTaskEvidence(ctx, p.evidence, p.key(r.Kind), p.task.SessionID, p.task.TaskID, r.Kind, r.Data); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.trackArtifact(r.Kind, r.Data)
	if strings.HasPrefix(r.Kind, worker.OutputStreamFramePrefix) {
		return nil
	}
	return p.commitManifest(ctx)
}

func (p *evidenceWorkerPersistence) WriteEvidenceBatch(ctx context.Context, records []worker.EvidenceRecord) error {
	if len(records) == 0 {
		return nil
	}
	if p.evidence == nil {
		return fmt.Errorf("task runner evidence store is required")
	}
	reqs := make([]evidence.WriteRequest, len(records))
	for i, r := range records {
		reqs[i] = evidence.WriteRequest{
			TaskHash:  p.key(r.Kind),
			SessionID: p.task.SessionID,
			TaskID:    p.task.TaskID,
			Kind:      r.Kind,
			Data:      r.Data,
		}
	}
	if _, err := p.evidence.WriteBatch(ctx, reqs); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	onlyOutputFrames := true
	for _, r := range records {
		p.trackArtifact(r.Kind, r.Data)
		if !strings.HasPrefix(r.Kind, worker.OutputStreamFramePrefix) {
			onlyOutputFrames = false
		}
	}
	if onlyOutputFrames {
		return nil
	}
	return p.commitManifest(ctx)
}

// CheckpointInferOutput writes the output, the token-id and position-value
// material and the output
// descriptor artifacts and commits their references, the InferRecord finish
// reason, and the output CID/digest in a single MergeInferWithEvidence batch.
func (p *evidenceWorkerPersistence) CheckpointInferOutput(ctx context.Context, taskID string, output, tokenIDs, positionValues []byte, cp worker.InferOutputCheckpoint) error {
	if p.store == nil {
		return fmt.Errorf("infer checkpoint store is required")
	}
	// Write the artifact bytes to the evidence store first. Their digests are
	// then included in the evidence manifest below.
	// A zero-token generation (max_output_duration before the first token; an
	// EOS-first generation is one EOS token) has an empty output and an empty
	// position-values artifact; both are legitimate and must be stored as such.
	artifacts := []struct {
		kind       string
		data       []byte
		allowEmpty bool
	}{
		{kind: "worker-output", data: output, allowEmpty: true},
		{kind: "worker-token-ids-material", data: tokenIDs},
		{kind: "worker-position-values-material", data: positionValues, allowEmpty: true},
		{kind: "worker-output-descriptor", data: cp.DescriptorJSON},
	}
	for _, a := range artifacts {
		if p.evidence == nil {
			return fmt.Errorf("task runner evidence store is required")
		}
		if _, err := p.evidence.Write(ctx, evidence.WriteRequest{TaskHash: p.key(a.kind), SessionID: p.task.SessionID, TaskID: taskID,
			Kind: a.kind, Data: a.data, AllowEmpty: a.allowEmpty}); err != nil {
			return err
		}
	}
	var evidenceArtifacts []layout.EvidenceArtifact
	for _, a := range artifacts {
		var ak layout.ArtifactKind
		switch a.kind {
		case "worker-output":
			ak = layout.ArtifactWorkerOutput
		case "worker-token-ids-material":
			ak = layout.ArtifactWorkerTokenIDsMaterial
		case "worker-position-values-material":
			ak = layout.ArtifactWorkerPositionValuesMaterial
		case "worker-output-descriptor":
			ak = layout.ArtifactWorkerOutputDescriptor
		}
		evidenceArtifacts = append(evidenceArtifacts, layout.EvidenceArtifact{
			Kind:   ak,
			Digest: layout.StoredHash(codec.HashBytes(a.data)),
			Size:   uint64(len(a.data)),
		})
	}
	rec, err := layout.GetInferRecord(ctx, p.store, layout.StoredHash(p.taskHash))
	if err != nil {
		// Same race, same answer as commitManifest: the artifacts above are
		// already durable and the record this would merge into is gone.
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	rec.FinishReason = toLayoutFinishReason(cp.FinishReason)
	if cp.OutputCID != "" {
		rec.OutputCID = cp.OutputCID
	}
	rec.OutputDigest = layout.StoredHash(cp.OutputHash)
	ev := layout.Evidence{
		TaskID:    p.task.TaskID,
		SessionID: p.task.SessionID,
		Artifacts: evidenceArtifacts,
	}
	return layout.MergeInferWithEvidence(ctx, p.store, layout.StoredHash(p.taskHash), rec, p.ownEvidence(ev))
}

// workerBundleID maps a Worker evidence kind to its bundle in the store.
func (p *evidenceWorkerPersistence) workerBundleID(taskID string, kind nodewire.EvidenceKind) (evidence.BundleID, error) {
	if p.evidence == nil || p.task.TaskID != taskID {
		return evidence.BundleID{}, fmt.Errorf("Worker bundle identity mismatch or evidence unavailable")
	}
	switch kind {
	case nodewire.EvidenceKindWorkerTokenOpening:
		return evidence.WorkerTokenBundle(p.key("")), nil
	case nodewire.EvidenceKindWorkerValueOpening:
		return evidence.WorkerValueBundle(p.key("")), nil
	case nodewire.EvidenceKindWorkerAnchorOpening:
		return evidence.WorkerAnchorBundle(p.key("")), nil
	default:
		return evidence.BundleID{}, fmt.Errorf("evidence kind %d is not a Worker bundle", kind)
	}
}

func (p *evidenceWorkerPersistence) PublishWorkerBundle(ctx context.Context, taskID string, kind nodewire.EvidenceKind, manifest []byte, artifacts [][]byte) error {
	id, err := p.workerBundleID(taskID, kind)
	if err != nil {
		return err
	}
	_, err = p.evidence.PublishBundle(ctx, evidence.BundleRequest{ID: id, Manifest: manifest, Artifacts: artifacts})
	return err
}

func (p *evidenceWorkerPersistence) WorkerBundle(_ context.Context, taskID string, kind nodewire.EvidenceKind) ([]byte, map[string][]byte, error) {
	id, err := p.workerBundleID(taskID, kind)
	if err != nil {
		return nil, nil, err
	}
	manifestBytes, _, err := p.evidence.ReadBundleManifest(id)
	if err != nil {
		return nil, nil, err
	}
	manifest, err := evidencebundle.Decode(manifestBytes)
	if err != nil {
		return nil, nil, err
	}
	artifacts := make(map[string][]byte, len(manifest.Artifacts))
	for _, artifact := range manifest.Artifacts {
		digest, err := decodeCanonicalHash(artifact.ContentHash, "content_hash")
		if err != nil {
			return nil, nil, err
		}
		size, err := artifact.SizeBytes()
		if err != nil || size > math.MaxInt64 {
			return nil, nil, fmt.Errorf("Worker artifact %s size is invalid", artifact.ID)
		}
		if artifacts[artifact.ID], err = p.evidence.ReadBundleArtifact(id, digest, int64(size)); err != nil {
			return nil, nil, err
		}
	}
	return manifestBytes, artifacts, nil
}

func (p *evidenceWorkerPersistence) ReadArtifact(ctx context.Context, taskID, kind string) ([]byte, error) {
	if p.evidence == nil {
		return nil, fmt.Errorf("evidence store is unavailable")
	}
	data, err := p.evidence.ReadTaskKind(ctx, p.key(kind), kind)
	if errors.Is(err, evidence.ErrArtifactNotFound) {
		return nil, fmt.Errorf("%w: %w", worker.ErrCheckpointNotFound, err)
	}
	return data, err
}

func (p *evidenceWorkerPersistence) OutputStreamFrames(ctx context.Context, taskID string) ([]builderclient.OutputChunk, error) {
	if p.evidence == nil || p.task.TaskID != taskID {
		return nil, fmt.Errorf("output stream journal identity mismatch or evidence unavailable")
	}
	artifacts, err := p.evidence.TaskArtifacts(ctx, p.key(""))
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var frames []builderclient.OutputChunk
	for _, artifact := range artifacts {
		kind := string(artifact.Kind)
		if !strings.HasPrefix(kind, worker.OutputStreamFramePrefix) {
			continue
		}
		data, err := p.evidence.ReadTaskKind(ctx, p.key(kind), kind)
		if err != nil {
			return nil, err
		}
		var frame builderclient.OutputChunk
		if err := json.Unmarshal(data, &frame); err != nil {
			return nil, err
		}
		if kind != worker.OutputStreamFrameKind(frame.Seq) {
			return nil, fmt.Errorf("output stream journal frame key mismatch")
		}
		frames = append(frames, frame)
	}
	sort.Slice(frames, func(i, j int) bool { return frames[i].Seq < frames[j].Seq })
	for i, frame := range frames {
		if frame.Seq != uint64(i) {
			return nil, fmt.Errorf("output stream journal has a gap or duplicate")
		}
	}
	return frames, nil
}

func (p *evidenceWorkerPersistence) CheckpointModelJob(context.Context, worker.ModelJobCheckpoint) error {
	return nil
}

func (p *evidenceWorkerPersistence) CheckpointInferReceipt(ctx context.Context, r worker.InferReceiptCheckpoint) error {
	if r.MaterialDigest == "" {
		return fmt.Errorf("infer receipt checkpoint for %s requires a material digest", r.TaskID)
	}
	if p.evidence == nil {
		return fmt.Errorf("evidence store is required to persist infer receipt payload")
	}
	if err := writeTaskEvidence(ctx, p.evidence, p.key("worker-infer-receipt:"+r.MaterialDigest), p.task.SessionID, r.TaskID, "worker-infer-receipt:"+r.MaterialDigest, r.Payload); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.trackArtifact("worker-infer-receipt:"+r.MaterialDigest, r.Payload)
	return p.commitManifest(ctx)
}

func (p *evidenceWorkerPersistence) InferReceipts(ctx context.Context, _ string) ([]worker.InferReceiptCheckpoint, error) {
	artifacts, err := p.evidence.TaskArtifacts(ctx, p.key(""))
	if err != nil {
		return nil, err
	}
	var out []worker.InferReceiptCheckpoint
	for _, a := range artifacts {
		kind := string(a.Kind)
		if !strings.HasPrefix(kind, "worker-infer-receipt:") {
			continue
		}
		digest := strings.TrimPrefix(kind, "worker-infer-receipt:")
		payload, err := p.evidence.ReadTaskKind(ctx, p.key(kind), kind)
		if err != nil {
			return nil, fmt.Errorf("infer receipt payload missing for %s: %w", digest, err)
		}
		out = append(out, worker.InferReceiptCheckpoint{TaskID: p.task.TaskID, MaterialDigest: digest, Payload: payload})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MaterialDigest < out[j].MaterialDigest })
	return out, nil
}

func (p *evidenceWorkerPersistence) CheckpointStorageConfirmation(ctx context.Context, r worker.StorageConfirmationCheckpoint) error {
	if p.evidence == nil {
		return fmt.Errorf("evidence store is required to persist storage confirmation")
	}
	key := storageConfirmationKey(r)
	meta := storageConfirmationMeta{
		TaskID: r.TaskID, DataKind: r.DataKind, EvidenceType: r.EvidenceType, EvidenceArtifactID: r.EvidenceArtifactID,
		BuilderOperator: r.BuilderOperator, MaterialDigest: r.MaterialDigest,
		SemanticHash: r.SemanticHash, SizeBytes: r.SizeBytes, RetentionUntilHeight: r.RetentionUntilHeight,
		BuilderServicePubkey: r.BuilderServicePubkey, VerifiedAt: r.VerifiedAt,
		Confirmation: r.Confirmation,
		Signature:    append([]byte(nil), r.Signature...),
	}
	kind := "worker-confirmation-meta:" + key
	artifacts, err := p.evidence.TaskArtifacts(ctx, p.key(kind))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	for _, artifact := range artifacts {
		if string(artifact.Kind) != kind {
			continue
		}
		previous, err := p.evidence.ReadTaskKind(ctx, p.key(kind), kind)
		if err != nil {
			return err
		}
		var saved storageConfirmationMeta
		if err := json.Unmarshal(previous, &saved); err != nil {
			return err
		}
		// Preserve the first verified timestamp when Nexus returns the same receipt.
		meta.VerifiedAt = saved.VerifiedAt
		current, err := json.Marshal(meta)
		if err != nil {
			return err
		}
		if !bytes.Equal(current, previous) {
			return fmt.Errorf("storage confirmation checkpoint conflicts with persisted material")
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.commitManifest(ctx)
	}
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("encode storage confirmation metadata: %w", err)
	}
	if err := writeTaskEvidence(ctx, p.evidence, p.key(kind), p.task.SessionID, r.TaskID, kind, metaBytes); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.commitManifest(ctx)
}

func storageConfirmationKey(r worker.StorageConfirmationCheckpoint) string {
	return r.DataKind + ":" + r.BuilderOperator + ":" + r.MaterialDigest
}

func (p *evidenceWorkerPersistence) StorageConfirmations(ctx context.Context, _ string) ([]worker.StorageConfirmationCheckpoint, error) {
	artifacts, err := p.evidence.TaskArtifacts(ctx, p.key(""))
	if err != nil {
		return nil, err
	}
	var records []worker.StorageConfirmationCheckpoint
	for _, a := range artifacts {
		kind := string(a.Kind)
		if !strings.HasPrefix(kind, "worker-confirmation-meta:") {
			continue
		}
		key := strings.TrimPrefix(kind, "worker-confirmation-meta:")
		metaBytes, err := p.evidence.ReadTaskKind(ctx, p.key(kind), kind)
		if err != nil {
			return nil, fmt.Errorf("storage confirmation metadata missing for %s: %w", key, err)
		}
		var meta storageConfirmationMeta
		if err := json.Unmarshal(metaBytes, &meta); err != nil {
			return nil, fmt.Errorf("decode storage confirmation metadata: %w", err)
		}
		sig := meta.Signature
		if len(sig) == 0 && meta.Confirmation != nil {
			sig = meta.Confirmation.Signature
		}
		if len(sig) == 0 {
			sig, err = p.evidence.ReadTaskKind(ctx, p.key("worker-confirmation:"+key), "worker-confirmation:"+key)
			if err != nil {
				return nil, fmt.Errorf("storage confirmation signature missing for %s: %w", key, err)
			}
		}
		records = append(records, worker.StorageConfirmationCheckpoint{
			TaskID: meta.TaskID, DataKind: meta.DataKind, EvidenceType: meta.EvidenceType,
			EvidenceArtifactID: meta.EvidenceArtifactID,
			BuilderOperator:    meta.BuilderOperator, MaterialDigest: meta.MaterialDigest,
			SemanticHash: meta.SemanticHash, SizeBytes: meta.SizeBytes, RetentionUntilHeight: meta.RetentionUntilHeight,
			BuilderServicePubkey: meta.BuilderServicePubkey, VerifiedAt: meta.VerifiedAt, Signature: sig,
			Confirmation: meta.Confirmation,
		})
	}
	sort.Slice(records, func(i, j int) bool { return storageConfirmationKey(records[i]) < storageConfirmationKey(records[j]) })
	return records, nil
}

func (p *evidenceWorkerPersistence) CheckpointInferInput(ctx context.Context, r worker.InferInputCheckpoint) error {
	if p.evidence == nil {
		return fmt.Errorf("evidence store is required to persist infer input")
	}
	if err := writeTaskEvidence(ctx, p.evidence, p.key("worker-input"), p.task.SessionID, p.task.TaskID, "worker-input", r.Payload); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.trackArtifact("worker-input", r.Payload)
	return p.commitManifest(ctx)
}

func (p *evidenceWorkerPersistence) InferInput(ctx context.Context, _ string) (worker.InferInputCheckpoint, error) {
	if p.evidence == nil {
		return worker.InferInputCheckpoint{}, worker.ErrCheckpointNotFound
	}
	data, err := p.evidence.ReadTaskKind(ctx, p.key("worker-input"), "worker-input")
	if err != nil {
		return worker.InferInputCheckpoint{}, worker.ErrCheckpointNotFound
	}
	return worker.InferInputCheckpoint{TaskID: p.task.TaskID, Payload: data}, nil
}

// storageConfirmationMeta is the durable metadata for a storage confirmation.
type storageConfirmationMeta struct {
	Signature            []byte                             `json:"signature"`
	Confirmation         *builderclient.StorageConfirmation `json:"confirmation,omitempty"`
	TaskID               string                             `json:"task_id"`
	DataKind             string                             `json:"data_kind"`
	EvidenceType         string                             `json:"evidence_type,omitempty"`
	EvidenceArtifactID   string                             `json:"evidence_artifact_id,omitempty"`
	BuilderOperator      string                             `json:"builder_operator"`
	MaterialDigest       string                             `json:"material_digest"`
	SemanticHash         string                             `json:"semantic_hash"`
	SizeBytes            uint64                             `json:"size_bytes"`
	RetentionUntilHeight uint64                             `json:"retention_until_height"`
	BuilderServicePubkey string                             `json:"builder_service_pubkey"`
	VerifiedAt           time.Time                          `json:"verified_at"`
}

func toLayoutFinishReason(r nodewire.FinishReasonV1) layout.FinishReasonV1 {
	switch r {
	case nodewire.FinishReasonV1EosToken:
		return layout.FinishReasonEOS
	case nodewire.FinishReasonV1StopSequence:
		return layout.FinishReasonStopSequence
	case nodewire.FinishReasonV1MaxOutputTokens:
		return layout.FinishReasonMaxOutputTokens
	case nodewire.FinishReasonV1MaxOutputDuration:
		return layout.FinishReasonMaxOutputDuration
	case nodewire.FinishReasonV1UserStop:
		return layout.FinishReasonUserStop
	case nodewire.FinishReasonV1StopToken:
		return layout.FinishReasonStopToken
	default:
		return layout.FinishReasonUnknown
	}
}

// evidenceVerifierPersistence persists verifier artifacts in the evidence store.
type evidenceVerifierPersistence struct {
	taskHash codec.Hash
	task     *store.VerifyTask
	evidence *evidence.Store
}

func (p *evidenceVerifierPersistence) WriteEvidence(ctx context.Context, r verifier.EvidenceRecord) error {
	return writeTaskEvidence(ctx, p.evidence, p.taskHash, p.task.SessionID, p.task.TaskID, r.Kind, r.Data)
}
func (p *evidenceVerifierPersistence) WriteSettleMaterial(ctx context.Context, r verifier.SettleMaterial) error {
	return writeTaskEvidence(ctx, p.evidence, p.taskHash, p.task.SessionID, p.task.TaskID, "settlement-"+r.Kind, r.Payload)
}
func (p *evidenceVerifierPersistence) ReadVerifierEvidence(ctx context.Context, kind string) ([]byte, error) {
	if p.evidence == nil {
		// Without an evidence store nothing was ever persisted.
		return nil, fmt.Errorf("%w: no evidence store", evidence.ErrArtifactNotFound)
	}
	return p.evidence.ReadTaskKind(ctx, p.taskHash, kind)
}
func (p *evidenceVerifierPersistence) CheckpointModelJob(context.Context, verifier.ModelJobCheckpoint) error {
	return nil
}
func writeTaskEvidence(ctx context.Context, s *evidence.Store, taskHash codec.Hash, sessionID, taskID, kind string, data []byte) error {
	if s == nil {
		return fmt.Errorf("task runner evidence store is required")
	}
	_, err := s.Write(ctx, evidence.WriteRequest{TaskHash: taskHash, SessionID: sessionID, TaskID: taskID, Kind: kind, Data: data})
	return err
}

var _ worker.Persistence = (*evidenceWorkerPersistence)(nil)
var _ worker.BatchEvidencePersistence = (*evidenceWorkerPersistence)(nil)
var _ verifier.Persistence = (*evidenceVerifierPersistence)(nil)

// verifierValuesUnavailable decides a round whose own prefill left nothing
// comparable where the Worker had values: the Verifier's own execution
// failure, with nothing committed. A transient model-service fault gets a
// bounded number of fresh prefills (returned as a retryable error, each still
// inside the commit window the runner enforces); after that the round stops as
// this Verifier's miss, with the reason kept on the record.
func verifierValuesUnavailable(task store.VerifyTask, err error) (store.VerifyTask, error) {
	if task.RetryCount+1 < maxVerifierValueAttempts {
		return task, err
	}
	task.Stage, task.LastError = "failed", err.Error()
	return task, nil
}

// maxVerifierValueAttempts bounds how many prefills a Verifier makes when its
// own values leave nothing comparable before it gives the round up.
const maxVerifierValueAttempts = 3

// verifyCommitted records a verify whose commit is signed and delivered:
// StageCommitted, not "succeeded", because the reveal is still owed.
func (e *productionVerifyExecutor) verifyCommitted(taskHash codec.Hash, task store.VerifyTask, result verifier.VerifyResult) store.VerifyTask {
	e.cfg.Trace.Event("verify_completed",
		tasktrace.Str("task", task.TaskID), tasktrace.Hash("task_hash", taskHash),
		tasktrace.Uint("verify_round", task.VerifyRound),
		tasktrace.Hash("output_hash", task.OutputDigest), tasktrace.Hash("package_hash", task.PackageDigest),
		tasktrace.Hash("infer_receipt_hash", task.InferReceiptDigest),
		tasktrace.Hash("result_digest", result.ResultDigest), tasktrace.Hash("commit_hash", result.CommitHash),
		tasktrace.Hash("verification_sample_seed", result.VerificationSampleSeed),
		// The reveal is framed bytes, so the trace prints its length and its
		// digest rather than the blob: result_digest above is what identifies it,
		// and result_reveal_bytes is what tells an operator it is non-empty.
		tasktrace.Int("result_reveal_bytes", len(result.ResultReveal)),
		tasktrace.Int("main_mismatch_count", result.MainMismatchCount),
		tasktrace.Str("sample_value_sequence_ref", result.SampleValueSequenceRef),
		tasktrace.Bool("started", result.Started))
	// StageCommitted, not "succeeded": the commit is on chain and the reveal is
	// still owed. Marking the responsibility finished here is what let the reveal
	// disappear -- the record would be dropped from the active set and the
	// EventRevealPhaseStarted that opens the reveal would have nothing to land on.
	task.Stage = string(layout.StageCommitted)
	task.LastError = ""
	task.RetryAtUnixMilli = 0
	task.ReceiptDigest = result.ResultDigest
	return task
}
