package v1verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/TrueOpen/cortex/internal/imgvid"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// The step-sampled recompute (image, video and speech generation) reuses the
// existing step checker (internal/imgvid, as the anchor-audit panel does in
// internal/auditduty/diffusion.go) on the checked bundle's three files. Its
// per-position PASS / REJECT becomes the panel's primary metric slots
// (proof_verdict field 6, metric_summary empty): 0 for PASS, 1_000_000 for
// REJECT, so a model's step_slot_thresholds with pass_max below 1_000_000 and
// hard_reject_min at most 1_000_000 judge it.

// StepPositionsDomain ("TRUEOPEN_V1_STEP_SAMPLE_POSITIONS_V1") prefixes the
// plain SHA-256 that draws the task's two raw step positions from the panel's
// step_seed (recorded on chain at the first material lock) and task_id, with no
// verifier address in the preimage, so every Verifier of the task checks the
// same positions (wire docs/V1_AUDIT_MATERIAL.md "Step-sampled recompute").
const StepPositionsDomain = dispatch.DomainV1StepSamplePositionsV1

// StepSlotReject and StepSlotPass are the slot values of one position.
const (
	StepSlotPass   uint32 = 0
	StepSlotReject uint32 = 1_000_000
)

// OpeningFileName is the bundle file holding the Worker's anchor opening
// (cortex daemon AuditMaterialOpeningName).
const OpeningFileName = "anchor-opening.ivo"

// Decider runs the step checker (imgvid.Decide in production).
type Decider func(ctx context.Context, task imgvid.PanelTask, m imgvid.Material) (imgvid.Vote, error)

// ErrStepSeedUnavailable: the panel carries no step_seed (a chain that does
// not record it yet). No step-sampled profile takes V1 audits on such a
// chain (package C round 1, ruling 2); a task reaching here is this node's
// failure to compute, never a report.
var ErrStepSeedUnavailable = errors.New("the panel carries no step_seed: step-sampled V1 audits need the chain to record it at the material lock")

// StepSeed reads the panel's step_seed (V1PanelAssignmentState field
// "step_seed", recorded by the chain at the material lock). It is read by
// name through protoreflect, so bindings regenerated from a wire that
// declares it are used without a code change.
func StepSeed(view *taskv1.V1AuditMaterialViewV1) ([]byte, error) {
	panel := view.GetPanel()
	if panel == nil {
		return nil, ErrStepSeedUnavailable
	}
	m := panel.ProtoReflect()
	fd := m.Descriptor().Fields().ByName("step_seed")
	if fd == nil || fd.Kind() != protoreflect.BytesKind || fd.IsList() {
		return nil, ErrStepSeedUnavailable
	}
	seed := m.Get(fd).Bytes()
	if len(seed) != 32 {
		return nil, ErrStepSeedUnavailable
	}
	return bytes.Clone(seed), nil
}

// ExtraMaterial supplies, for one task, what the bundle does not carry: the
// LoRA files and the MediaCAS assets an order names (imgvid.LoraMaterial,
// imgvid.CASMaterial), from the Task Builders' stores (daemon
// NewDiffusionPanelMaterial in production).
type ExtraMaterial func(taskID, worker string) imgvid.Material

// StepComputer recomputes a step-sampled task.
type StepComputer struct {
	Decide   Decider
	Profiles ProfileReader
	// Extra supplies LoRA and CAS assets; nil refuses orders that need them
	// (this node's failure, never a report).
	Extra ExtraMaterial
	// Seed reads the panel's step_seed; nil is StepSeed.
	Seed func(*taskv1.V1AuditMaterialViewV1) ([]byte, error)
	// WorkUnits reads the order's W. A V1 speech receipt counts milliseconds,
	// so a speech task is refused without it (no V1 speech before the chain
	// serves W).
	WorkUnits func(ctx context.Context, taskID [32]byte) (uint64, error)
}

// StepPositions draws the task's raw positions (shared wire code,
// dispatch.V1StepSamplePositions): the same for every Verifier of the task.
func StepPositions(stepSeed []byte, taskID [32]byte) ([2]uint64, error) {
	return dispatch.V1StepSamplePositions(stepSeed, taskID)
}

// bundleMaterial serves the three checked bundle files and delegates the LoRA
// files and CAS assets to the Task Builders' stores (extra).
type bundleMaterial struct {
	input, opening, delivered []byte
	extra                     imgvid.Material
}

func (m bundleMaterial) Input(context.Context) ([]byte, error)     { return m.input, nil }
func (m bundleMaterial) Opening(context.Context) ([]byte, error)   { return m.opening, nil }
func (m bundleMaterial) Delivered(context.Context) ([]byte, error) { return m.delivered, nil }

// ErrExtraMaterialUnavailable: this node has no source of LoRA files or CAS
// assets (its own configuration, never a report).
var ErrExtraMaterialUnavailable = errors.New("this node has no source of the order's LoRA files or MediaCAS assets")

// Lora implements imgvid.LoraMaterial.
func (m bundleMaterial) Lora(ctx context.Context, sha256Hex string, maxBytes int64, dir string) error {
	l, ok := m.extra.(imgvid.LoraMaterial)
	if !ok {
		return ErrExtraMaterialUnavailable
	}
	return l.Lora(ctx, sha256Hex, maxBytes, dir)
}

// PrepareTaskCAS implements imgvid.CASMaterial.
func (m bundleMaterial) PrepareTaskCAS(ctx context.Context, taskID string, registry imgvid.Registry, request imgvid.Request) (string, string, func() error, bool, error) {
	c, ok := m.extra.(imgvid.CASMaterial)
	if !ok {
		return "", "", nil, false, ErrExtraMaterialUnavailable
	}
	return c.PrepareTaskCAS(ctx, taskID, registry, request)
}

// ResolveLoraScaleMilli rejects unresolved 0 scale_milli: omitted LoRA weights
// are resolved exclusively from the registered Entry's lora_whitelist (中-3).
func (m bundleMaterial) ResolveLoraScaleMilli(sha256Hex string, scaleMilli int64) (int64, error) {
	if scaleMilli > 0 {
		return scaleMilli, nil
	}
	if r, ok := m.extra.(imgvid.LoraScaleResolver); ok {
		return r.ResolveLoraScaleMilli(sha256Hex, scaleMilli)
	}
	return 0, errors.New("omitted LoRA scale_milli must be resolved from registered entry lora_whitelist")
}

func imgvidTaskType(t sharedv1.TaskType) (imgvid.TaskType, error) {
	switch t {
	case sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION:
		return imgvid.ImageGeneration, nil
	case sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION:
		return imgvid.VideoGeneration, nil
	case sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION:
		return imgvid.SpeechGeneration, nil
	}
	return 0, fmt.Errorf("task type %s has no step checker", t)
}

// Compute implements Computer.
func (c StepComputer) Compute(ctx context.Context, in ComputeInput) (Sample, error) {
	if c.Decide == nil || c.Profiles == nil {
		return Sample{}, errors.New("the step recompute needs the checker and the profile reader")
	}
	f, r := in.Facts, in.Facts.Receipt
	judge := in.View.GetPanel().GetJudge()
	slots := len(judge.GetStepPassMaxFp_1E6())
	if slots == 0 || slots > dispatch.V1PanelMaxPrimaryMetrics {
		return Sample{}, fmt.Errorf("the panel's judge has %d step slots", slots)
	}
	taskType, err := imgvidTaskType(f.TaskType)
	if err != nil {
		return Sample{}, err
	}
	profile, err := c.Profiles.CurrentModelProfile(ctx, hex.EncodeToString(f.ModelID), strconv.FormatUint(uint64(f.ProfileVersion), 10))
	if err != nil {
		return Sample{}, fmt.Errorf("locked profile: %w", err)
	}
	registration := strings.TrimSpace(profile.Profile.DiffusionRegistrationHash())
	if registration == "" {
		return Sample{}, fmt.Errorf("the task's profile names no step checker registration")
	}
	cleanReg := strings.ToLower(strings.TrimPrefix(registration, "0x"))
	if len(cleanReg) != 64 {
		return Sample{}, fmt.Errorf("the task's profile has invalid registration_hash %q", registration)
	}
	if _, err := hex.DecodeString(cleanReg); err != nil {
		return Sample{}, fmt.Errorf("the task's profile has non-hex registration_hash %q: %w", registration, err)
	}
	registration = "0x" + cleanReg
	seedOf := c.Seed
	if seedOf == nil {
		seedOf = StepSeed
	}
	seed, err := seedOf(in.View)
	if err != nil {
		return Sample{}, err
	}
	positions, err := StepPositions(seed, in.TaskID)
	if err != nil {
		return Sample{}, err
	}
	input, hasInput := in.Bundle.Get("input.bin")
	if !hasInput {
		return Sample{}, errors.New("checked bundle carries no input.bin")
	}
	delivered, hasDelivered := in.Bundle.Get("output.bin")
	if IsMediaOutput(f.TaskType) && !hasDelivered {
		return Sample{}, errors.New("checked media bundle carries no output.bin")
	}
	opening, ok := in.Bundle.Get(OpeningFileName)
	if !ok {
		return Sample{}, fmt.Errorf("%w: the bundle carries no %s", ErrWorkerEvidenceInvalid, OpeningFileName)
	}
	var anchorRoot [32]byte
	for _, e := range r.GetRequiredEvidenceCommitments() {
		if e.GetEvidenceKind() == sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING && len(e.GetEvidenceHashOrRoot()) == 32 {
			copy(anchorRoot[:], e.GetEvidenceHashOrRoot())
		}
	}
	work := r.GetGeneratedTokenCount()
	switch {
	case c.WorkUnits != nil:
		if work, err = c.WorkUnits(ctx, in.TaskID); err != nil {
			return Sample{}, fmt.Errorf("order work units: %w", err)
		}
	case f.TaskType == sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION:
		// A V1 speech receipt counts milliseconds, not the order's W.
		return Sample{}, errors.New("a V1 speech task needs the order's W from the chain, which this node cannot read yet")
	}
	task := imgvid.PanelTask{TaskID: hex.EncodeToString(in.TaskID[:]), RegistrationHash: registration, WorkUnits: work,
		TaskType: taskType, Positions: positions, InputHash: sha256.Sum256(input), OpeningHash: sha256.Sum256(opening),
		OpeningSizeBytes: uint64(len(opening)), AnchorRoot: anchorRoot,
		MM7DeadlineFunc: in.MM7DeadlineFunc, MM7UntilHeightFunc: in.MM7UntilHeightFunc}
	copy(task.OutputHash[:], r.GetOutputHash())
	m := bundleMaterial{input: input, opening: opening, delivered: delivered}
	if c.Extra != nil {
		m.extra = c.Extra(task.TaskID, r.GetWinnerWorker())
	}
	vote, err := c.Decide(ctx, task, m)
	if err != nil {
		return Sample{}, err
	}
	values, err := StepSlots(vote, slots)
	if err != nil {
		return Sample{}, err
	}
	verdict, err := BillingVerdict(f, work, true, nil)
	if err != nil {
		return Sample{}, err
	}
	zero := hex.EncodeToString(make([]byte, 32))
	return Sample{PrimaryMetrics: values, BillingCheckVerdict: verdict, VerifiedBillingUnits: r.GetGeneratedTokenCount(),
		MetricRoot: zero, AggregateProofHash: zero,
		GenerationParamsDigest: hex.EncodeToString(r.GetGenerationParamsDigest()), AcceptedTaskHash: hex.EncodeToString(f.AcceptedTaskHash)}, nil
}

// StepSlots maps a checker vote onto the panel's slots: slot i takes the
// verdict of position i (the last position for any further slot), 0 for an
// explicit PASS. When the overall verdict is REJECT every slot without an
// explicit PASS is 1e6, and if that still leaves no slot at 1e6 (a REJECT the
// checker reached outside the replayed positions, such as a substituted
// delivered file, or a speech REJECT, whose positions carry no step verdict)
// every slot is 1e6: an overall REJECT is never revealed as a PASS (package C
// round 1, problem 1). A vote that is neither PASS nor REJECT judged nothing:
// an UNAVAILABLE opening in a checked bundle is the Worker's evidence
// contradicting itself; an abstention is this node's failure (not reported).
func StepSlots(vote imgvid.Vote, slots int) ([]uint32, error) {
	reject := false
	switch vote.Verdict {
	case imgvid.Passed:
	case imgvid.WorkerFailed:
		reject = true
	case imgvid.OpeningUnavailable:
		return nil, fmt.Errorf("%w: the step checker could not use the bundle's opening", ErrWorkerEvidenceInvalid)
	default:
		return nil, fmt.Errorf("the step checker did not judge the positions (verdict %v, %s)", vote.Verdict, vote.AbstainReason)
	}
	out := make([]uint32, slots)
	anyReject := false
	for i := range out {
		verdict := imgvid.Outcome(0)
		if len(vote.Positions) > 0 {
			verdict = vote.Positions[min(i, len(vote.Positions)-1)].Verdict
		}
		switch {
		case verdict == imgvid.WorkerFailed, reject && verdict != imgvid.Passed:
			out[i], anyReject = StepSlotReject, true
		}
	}
	if reject && !anyReject {
		for i := range out {
			out[i] = StepSlotReject
		}
	}
	return out, nil
}
