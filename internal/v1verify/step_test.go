package v1verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	"github.com/TrueOpen/wire/auditmaterial"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/wirevectors"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type stepSeeds struct{ seed []byte }

func (s stepSeeds) DrawHeightSeed(context.Context, uint64) ([]byte, error) { return s.seed, nil }

type stepProfiles struct{}

func (stepProfiles) CurrentModelProfile(context.Context, string, string) (chainclient.CurrentModelProfileSnapshot, error) {
	var p chainclient.CurrentModelProfileSnapshot
	p.Profile.RuntimeClass = chainclient.RuntimeClassDiffusionStepSample
	p.Profile.VerificationProfile.EvidenceSchema.RequiredInferEvidence = []chainclient.CurrentInferEvidenceRequirementSnapshot{{RegistrationHash: "ab"}}
	return p, nil
}

// Plan 包 C 测试 5 (unit form): a step-sampled task runs the step checker on
// the bundle's three files, at positions drawn from the chain's draw seed
// and this Verifier, and reveals its per-position verdicts as slots with an
// empty metric summary.
func TestStepComputerUsesTheCheckerOnTheBundle(t *testing.T) {
	me := addr(t, 0xA1)
	taskID := sha256.Sum256([]byte("image task"))
	seed := bytes.Repeat([]byte{7}, 32)
	input, output, opening := []byte("prompt"), []byte("png"), []byte("opening")
	var got imgvid.PanelTask
	decide := func(_ context.Context, task imgvid.PanelTask, m imgvid.Material) (imgvid.Vote, error) {
		got = task
		in, _ := m.Input(context.Background())
		op, _ := m.Opening(context.Background())
		if !bytes.Equal(in, input) || !bytes.Equal(op, opening) {
			t.Fatal("the checker must read the bundle's files")
		}
		return imgvid.Vote{Verdict: imgvid.WorkerFailed, Positions: []imgvid.PositionVerdict{
			{Position: task.Positions[0], Verdict: imgvid.Passed}, {Position: task.Positions[1], Verdict: imgvid.WorkerFailed}}}, nil
	}
	c := StepComputer{Decide: decide, Seeds: stepSeeds{seed}, Profiles: stepProfiles{}}
	in := ComputeInput{ChainID: testChain, TaskID: taskID, Verifier: me,
		Facts: Facts{TaskType: sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, AcceptedTaskHash: bytes.Repeat([]byte{1}, 32), ModelID: bytes.Repeat([]byte{2}, 32),
			ProfileVersion: 1, Receipt: &taskv1.InferReceiptState{GeneratedTokenCount: 420, OutputHash: bytes.Repeat([]byte{3}, 32), GenerationParamsDigest: bytes.Repeat([]byte{4}, 32)}},
		View: &taskv1.V1AuditMaterialViewV1{AnchorHeight: 90, Panel: &taskv1.V1PanelAssignmentState{Judge: &taskv1.V1JudgeSnapshotV1{
			StepPassMaxFp_1E6: []uint32{500000, 500000}, StepHardRejectMinFp_1E6: []uint32{1000000, 1000000}}}},
		Bundle: auditmaterial.Bundle{Files: []auditmaterial.File{{Name: "input.bin", Data: input}, {Name: "output.bin", Data: output}, {Name: OpeningFileName, Data: opening}}}}
	s, err := c.Compute(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := StepPositions(seed, taskID, me)
	if got.Positions != want || got.RegistrationHash != "ab" || got.WorkUnits != 420 || got.OpeningHash != sha256.Sum256(opening) {
		t.Fatalf("task %+v", got)
	}
	if len(s.PrimaryMetrics) != 2 || s.PrimaryMetrics[0] != StepSlotPass || s.PrimaryMetrics[1] != StepSlotReject || s.BillingCheckVerdict != 1 || s.VerifiedBillingUnits != 420 {
		t.Fatalf("sample %+v", s)
	}
	// Another Verifier draws other positions.
	other, _ := StepPositions(seed, taskID, addr(t, 0xA2))
	if other == want {
		t.Fatal("positions must depend on the Verifier")
	}
	// No opening in the bundle: the Worker's evidence contradicts its receipt.
	in.Bundle = auditmaterial.Bundle{Files: in.Bundle.Files[:2]}
	if _, err := c.Compute(context.Background(), in); !errors.Is(err, ErrWorkerEvidenceInvalid) {
		t.Fatalf("missing opening: %v", err)
	}
}

func TestStepSlots(t *testing.T) {
	if _, err := StepSlots(imgvid.Vote{Verdict: imgvid.OpeningUnavailable}, 2); !errors.Is(err, ErrWorkerEvidenceInvalid) {
		t.Fatal("an unusable opening in a checked bundle is evidence invalid")
	}
	if _, err := StepSlots(imgvid.Vote{Verdict: imgvid.VerifierFailed}, 2); err == nil || errors.Is(err, ErrWorkerEvidenceInvalid) {
		t.Fatal("this node's own checker failure is never a report")
	}
	s, err := StepSlots(imgvid.Vote{Verdict: imgvid.Passed, Positions: []imgvid.PositionVerdict{{Verdict: imgvid.Passed}}}, 3)
	if err != nil || len(s) != 3 || s[2] != StepSlotPass {
		t.Fatalf("%v %v", s, err)
	}
}

func TestBillingVerdictRules(t *testing.T) {
	f := Facts{}
	if v, _ := BillingVerdict(f, 10, true, nil); v != 1 {
		t.Fatal("no attestation passes")
	}
	if v, _ := BillingVerdict(f, 10, false, nil); v != 2 {
		t.Fatal("material proving an inflated count is a mismatch")
	}
	f.Billing = &taskv1.QueryTaskBillingAttestationResponse{BillingAnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH,
		AttestedBillingDigest: bytes.Repeat([]byte{1}, 32)}
	if v, err := BillingVerdict(f, 10, true, nil); err != nil || v != 3 {
		t.Fatalf("a suspected mismatch this node cannot recompute goes to the reference group: %d %v", v, err)
	}
	f.Billing.BillingAnomalyClass = taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED
	if v, _ := BillingVerdict(f, 10, true, nil); v != 1 {
		t.Fatal("rule uncovered passes")
	}
}

// The position draw matches the wire vectors (computed independently).
func TestStepPositionsMatchTheWireVectors(t *testing.T) {
	raw, err := wirevectors.V1PCFile("task/v1_step_sample_positions_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Seed     string `json:"height_seed_hex"`
			Task     string `json:"task_id_hex"`
			Verifier string `json:"verifier_operator_address"`
			P0       uint64 `json:"p0,string"`
			P1       uint64 `json:"p1,string"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Vectors) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, v := range file.Vectors {
		seed, _ := hex.DecodeString(v.Seed)
		task, err := ParseTaskID(v.Task)
		if err != nil {
			t.Fatal(err)
		}
		got, err := StepPositions(seed, task, v.Verifier)
		if err != nil || got != [2]uint64{v.P0, v.P1} {
			t.Fatalf("%v %v, vector %d %d", got, err, v.P0, v.P1)
		}
	}
}
