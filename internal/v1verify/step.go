package v1verify

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
)

// The step-sampled recompute (image, video and speech generation) reuses the
// existing step checker (internal/imgvid, as the anchor-audit panel does in
// internal/auditduty/diffusion.go) on the checked bundle's three files. Its
// per-position PASS / REJECT becomes the panel's primary metric slots
// (proof_verdict field 6, metric_summary empty): 0 for PASS, 1_000_000 for
// REJECT, so a model's step_slot_thresholds with pass_max below 1_000_000 and
// hard_reject_min at most 1_000_000 judge it.

// StepPositionsDomain prefixes the plain SHA-256 that draws this Verifier's two
// raw step positions from the task's draw seed. The seed is unknown when the
// Worker generates, and each Verifier draws its own positions.
const StepPositionsDomain = "TRUEOPEN_V1_STEP_SAMPLE_POSITIONS_V1"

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

// SeedReader reads the draw seed of an anchor height (QueryV1DrawHeightSeed
// height_seed).
type SeedReader interface {
	DrawHeightSeed(ctx context.Context, anchorHeight uint64) ([]byte, error)
}

// StepComputer recomputes a step-sampled task.
type StepComputer struct {
	Decide   Decider
	Seeds    SeedReader
	Profiles ProfileReader
	// WorkUnits reads the order's W (the receipt's count is milliseconds on a
	// V1 speech task, so W is read from the order facts).
	WorkUnits func(ctx context.Context, taskID [32]byte) (uint64, error)
}

// StepPositions draws the two raw positions.
func StepPositions(seed []byte, taskID [32]byte, verifier string) ([2]uint64, error) {
	raw, err := nodewire.CanonicalOperatorAddressBytes("verifier_operator_address", verifier)
	if err != nil {
		return [2]uint64{}, err
	}
	h := sha256.New()
	h.Write([]byte(StepPositionsDomain))
	h.Write(seed)
	h.Write(taskID[:])
	h.Write(raw)
	sum := h.Sum(nil)
	return [2]uint64{binary.BigEndian.Uint64(sum[0:8]), binary.BigEndian.Uint64(sum[8:16])}, nil
}

type bundleMaterial struct{ input, opening, delivered []byte }

func (m bundleMaterial) Input(context.Context) ([]byte, error)     { return m.input, nil }
func (m bundleMaterial) Opening(context.Context) ([]byte, error)   { return m.opening, nil }
func (m bundleMaterial) Delivered(context.Context) ([]byte, error) { return m.delivered, nil }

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
	if c.Decide == nil || c.Seeds == nil || c.Profiles == nil {
		return Sample{}, errors.New("the step recompute needs the checker, the draw seed and the profile reader")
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
	registration := profile.Profile.DiffusionRegistrationHash()
	if registration == "" {
		return Sample{}, fmt.Errorf("the task's profile names no step checker registration")
	}
	seed, err := c.Seeds.DrawHeightSeed(ctx, in.View.GetAnchorHeight())
	if err != nil || len(seed) != 32 {
		return Sample{}, fmt.Errorf("draw seed of anchor height %d: %v", in.View.GetAnchorHeight(), err)
	}
	positions, err := StepPositions(seed, in.TaskID, in.Verifier)
	if err != nil {
		return Sample{}, err
	}
	input, _ := in.Bundle.Get("input.bin")
	delivered, _ := in.Bundle.Get("output.bin")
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
	if c.WorkUnits != nil {
		if work, err = c.WorkUnits(ctx, in.TaskID); err != nil {
			return Sample{}, fmt.Errorf("order work units: %w", err)
		}
	}
	task := imgvid.PanelTask{TaskID: hex.EncodeToString(in.TaskID[:]), RegistrationHash: registration, WorkUnits: work,
		TaskType: taskType, Positions: positions, InputHash: sha256.Sum256(input), OpeningHash: sha256.Sum256(opening),
		OpeningSizeBytes: uint64(len(opening)), AnchorRoot: anchorRoot}
	copy(task.OutputHash[:], r.GetOutputHash())
	vote, err := c.Decide(ctx, task, bundleMaterial{input: input, opening: opening, delivered: delivered})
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
// verdict of position i (the last position for any further slot). A vote
// that is not PASS or REJECT judged nothing about the Worker's steps: the
// material held every file the chain binds, so an UNAVAILABLE opening is the
// Worker's evidence contradicting itself, and an abstention is this node's
// failure (not reported).
func StepSlots(vote imgvid.Vote, slots int) ([]uint32, error) {
	switch vote.Verdict {
	case imgvid.Passed, imgvid.WorkerFailed:
	case imgvid.OpeningUnavailable:
		return nil, fmt.Errorf("%w: the step checker could not use the bundle's opening", ErrWorkerEvidenceInvalid)
	default:
		return nil, fmt.Errorf("the step checker did not judge the positions (verdict %v, %s)", vote.Verdict, vote.AbstainReason)
	}
	if len(vote.Positions) == 0 {
		return nil, fmt.Errorf("the step checker judged no position")
	}
	out := make([]uint32, slots)
	for i := range out {
		p := vote.Positions[min(i, len(vote.Positions)-1)]
		if p.Verdict == imgvid.WorkerFailed {
			out[i] = StepSlotReject
		}
	}
	return out, nil
}
