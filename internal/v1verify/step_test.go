package v1verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/TrueOpen/wire/auditmaterial"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/wirevectors"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type stepProfiles struct {
	regHash string
}

func (s stepProfiles) CurrentModelProfile(context.Context, string, string) (chainclient.CurrentModelProfileSnapshot, error) {
	var p chainclient.CurrentModelProfileSnapshot
	p.Profile.RuntimeClass = chainclient.RuntimeClassDiffusionStepSample
	reg := s.regHash
	if reg == "" {
		reg = strings.Repeat("ab", 32)
	}
	p.Profile.VerificationProfile.EvidenceSchema.RequiredInferEvidence = []chainclient.CurrentInferEvidenceRequirementSnapshot{{RegistrationHash: reg}}
	return p, nil
}

func stepInput(t *testing.T, me string, taskType sharedv1.TaskType) ComputeInput {
	taskID := sha256.Sum256([]byte("image task"))
	return ComputeInput{ChainID: testChain, TaskID: taskID, Verifier: me,
		Facts: Facts{TaskType: taskType, AcceptedTaskHash: bytes.Repeat([]byte{1}, 32), ModelID: bytes.Repeat([]byte{2}, 32),
			ProfileVersion: 1, Receipt: &taskv1.InferReceiptState{GeneratedTokenCount: 420, OutputHash: bytes.Repeat([]byte{3}, 32),
				GenerationParamsDigest: bytes.Repeat([]byte{4}, 32), WinnerWorker: "trueopen1worker"}},
		View: &taskv1.V1AuditMaterialViewV1{AnchorHeight: 90, Panel: &taskv1.V1PanelAssignmentState{Judge: &taskv1.V1JudgeSnapshotV1{
			StepPassMaxFp_1E6: []uint32{500000, 500000}, StepHardRejectMinFp_1E6: []uint32{1000000, 1000000}}}},
		Bundle: auditmaterial.Bundle{Files: []auditmaterial.File{{Name: "input.bin", Data: []byte("prompt")},
			{Name: "output.bin", Data: []byte("png")}, {Name: OpeningFileName, Data: []byte("opening")}}}}
}

var testStepSeed = bytes.Repeat([]byte{7}, 32)

func seedFixed(*taskv1.V1AuditMaterialViewV1) ([]byte, error) { return testStepSeed, nil }

// Plan 包 C 测试 5 (unit form) and round 1 problem 2: a step-sampled task runs
// the step checker on the bundle's files at positions drawn from the panel's
// step_seed, the same for every Verifier, and reveals slot values with an
// empty metric summary.
func TestStepComputerUsesSharedPositions(t *testing.T) {
	var got []imgvid.PanelTask
	decide := func(_ context.Context, task imgvid.PanelTask, m imgvid.Material) (imgvid.Vote, error) {
		got = append(got, task)
		in, _ := m.Input(context.Background())
		if !bytes.Equal(in, []byte("prompt")) {
			t.Fatal("the checker must read the bundle's files")
		}
		return imgvid.Vote{Verdict: imgvid.WorkerFailed, Positions: []imgvid.PositionVerdict{
			{Position: task.Positions[0], Verdict: imgvid.Passed}, {Position: task.Positions[1], Verdict: imgvid.WorkerFailed}}}, nil
	}
	c := StepComputer{Decide: decide, Profiles: stepProfiles{}, Seed: seedFixed}
	a, err := c.Compute(context.Background(), stepInput(t, addr(t, 0xA1), sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Compute(context.Background(), stepInput(t, addr(t, 0xA2), sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION)); err != nil {
		t.Fatal(err)
	}
	want, _ := StepPositions(testStepSeed, sha256.Sum256([]byte("image task")))
	wantReg := "0x" + strings.Repeat("ab", 32)
	if got[0].Positions != want || got[1].Positions != want || got[0].RegistrationHash != wantReg || got[0].WorkUnits != 420 {
		t.Fatalf("every Verifier must check the same positions: %+v", got)
	}
	if len(a.PrimaryMetrics) != 2 || a.PrimaryMetrics[0] != StepSlotPass || a.PrimaryMetrics[1] != StepSlotReject {
		t.Fatalf("sample %+v", a)
	}
	// No step_seed on the panel (today's chain): this node's failure, never a report.
	c.Seed = nil
	if _, err := c.Compute(context.Background(), stepInput(t, addr(t, 0xA1), sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION)); !errors.Is(err, ErrStepSeedUnavailable) || errors.Is(err, ErrWorkerEvidenceInvalid) {
		t.Fatalf("missing step_seed: %v", err)
	}
	// A V1 speech task without the order's W is refused, not checked at the receipt's milliseconds.
	c.Seed = seedFixed
	if _, err := c.Compute(context.Background(), stepInput(t, addr(t, 0xA1), sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION)); err == nil || errors.Is(err, ErrWorkerEvidenceInvalid) {
		t.Fatalf("speech without W: %v", err)
	}
	c.WorkUnits = func(context.Context, [32]byte) (uint64, error) { return 77, nil }
	if _, err := c.Compute(context.Background(), stepInput(t, addr(t, 0xA1), sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION)); err != nil || got[len(got)-1].WorkUnits != 77 {
		t.Fatalf("speech with W: %v", err)
	}
	// No opening in the bundle: the Worker's evidence contradicts its receipt.
	in := stepInput(t, addr(t, 0xA1), sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION)
	in.Bundle.Files = in.Bundle.Files[:2]
	if _, err := c.Compute(context.Background(), in); !errors.Is(err, ErrWorkerEvidenceInvalid) {
		t.Fatalf("missing opening: %v", err)
	}
}

// Round 1 problem 1: an overall REJECT is never revealed as a PASS.
func TestStepSlotsNeverTurnARejectIntoAPass(t *testing.T) {
	cases := []struct {
		name string
		vote imgvid.Vote
		want []uint32
	}{
		{"speech reject, positions unjudged", imgvid.Vote{Verdict: imgvid.WorkerFailed, Positions: []imgvid.PositionVerdict{
			{Verdict: imgvid.NoConsensus}, {Verdict: imgvid.NoConsensus}}}, []uint32{StepSlotReject, StepSlotReject}},
		{"delivered file substituted, replay passed", imgvid.Vote{Verdict: imgvid.WorkerFailed, Positions: []imgvid.PositionVerdict{
			{Verdict: imgvid.Passed}, {Verdict: imgvid.Passed}}}, []uint32{StepSlotReject, StepSlotReject}},
		{"reject without positions", imgvid.Vote{Verdict: imgvid.WorkerFailed}, []uint32{StepSlotReject, StepSlotReject}},
		{"one position passed, one unjudged", imgvid.Vote{Verdict: imgvid.WorkerFailed, Positions: []imgvid.PositionVerdict{
			{Verdict: imgvid.Passed}, {Verdict: imgvid.NoConsensus}}}, []uint32{StepSlotPass, StepSlotReject}},
		{"pass", imgvid.Vote{Verdict: imgvid.Passed, Positions: []imgvid.PositionVerdict{{Verdict: imgvid.Passed}}}, []uint32{0, 0, 0}},
	}
	for _, c := range cases {
		got, err := StepSlots(c.vote, len(c.want))
		if err != nil || len(got) != len(c.want) {
			t.Fatalf("%s: %v %v", c.name, got, err)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("%s: %v, want %v", c.name, got, c.want)
			}
		}
	}
	if _, err := StepSlots(imgvid.Vote{Verdict: imgvid.OpeningUnavailable}, 2); !errors.Is(err, ErrWorkerEvidenceInvalid) {
		t.Fatal("an unusable opening in a checked bundle is evidence invalid")
	}
	if _, err := StepSlots(imgvid.Vote{Verdict: imgvid.VerifierFailed}, 2); err == nil || errors.Is(err, ErrWorkerEvidenceInvalid) {
		t.Fatal("this node's own checker failure is never a report")
	}
}

type fakeLora struct {
	imgvid.Material
	called string
}

func (f *fakeLora) Lora(_ context.Context, sha string, _ int64, _ string) error {
	f.called = sha
	return nil
}

// Round 1 problem 4: LoRA files and CAS assets come from the Task Builders'
// stores, not the bundle.
func TestBundleMaterialDelegatesLoraAndCAS(t *testing.T) {
	m := bundleMaterial{}
	if err := m.Lora(context.Background(), "aa", 1, "/tmp"); !errors.Is(err, ErrExtraMaterialUnavailable) {
		t.Fatal("no source: refused as this node's own")
	}
	if _, _, _, _, err := m.PrepareTaskCAS(context.Background(), "t", imgvid.Registry{}, imgvid.Request{}); !errors.Is(err, ErrExtraMaterialUnavailable) {
		t.Fatal("no CAS source: refused as this node's own")
	}
	f := &fakeLora{}
	m.extra = f
	if err := m.Lora(context.Background(), "bb", 1, "/tmp"); err != nil || f.called != "bb" {
		t.Fatalf("delegation: %v %q", err, f.called)
	}
	var _ imgvid.LoraMaterial = m
	var _ imgvid.CASMaterial = m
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
	if v, err := BillingVerdict(f, 10, true, nil); err != nil || v != 1 {
		t.Fatalf("a suspected mismatch this node cannot recompute gives no clue (CHAINFIX1 F): %d %v", v, err)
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
			Seed string `json:"step_seed_hex"`
			Task string `json:"task_id_hex"`
			P0   uint64 `json:"p0,string"`
			P1   uint64 `json:"p1,string"`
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
		got, err := StepPositions(seed, task)
		if err != nil || got != [2]uint64{v.P0, v.P1} {
			t.Fatalf("%v %v, vector %d %d", got, err, v.P0, v.P1)
		}
	}
	if _, err := StepSeed(&taskv1.V1AuditMaterialViewV1{Panel: &taskv1.V1PanelAssignmentState{}}); !errors.Is(err, ErrStepSeedUnavailable) {
		t.Fatal("a panel without step_seed reads as unavailable")
	}
	seed := bytes.Repeat([]byte{9}, 32)
	if got, err := StepSeed(&taskv1.V1AuditMaterialViewV1{Panel: &taskv1.V1PanelAssignmentState{StepSeed: seed}}); err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("the panel's step_seed (CHAINFIX1 A): %x %v", got, err)
	}
}

// TestStepComputerRegistrationHashMismatchFailsClosedLocally verifies F-3 / H-2:
// an invalid, empty, or unregistered on-chain registration_hash fails closed as a
// local verifier fault (err != nil && !errors.Is(err, ErrWorkerEvidenceInvalid)),
// never blaming the Worker.
func TestStepComputerRegistrationHashMismatchFailsClosedLocally(t *testing.T) {
	rawReg := []byte(`{
  "format": "ivc-registry-1",
  "env_class_id": "` + strings.Repeat("6e", 32) + `",
  "models": {
    "illustrious-xl": {
      "kind": "image",
      "calls_per_step": 2,
      "guidance_milli_min": 7000,
      "guidance_milli_max": 7000,
      "specs": [{"width": 1024, "height": 1024, "frames": null, "steps": 24, "batch_cap": 1, "work_units": 420}]
    }
  }
}`)
	registry, err := imgvid.ParseRegistry(rawReg)
	if err != nil {
		t.Fatal(err)
	}
	recomputedID, err := imgvid.ModelID(registry.EnvClassID, registry.Models["illustrious-xl"])
	if err != nil {
		t.Fatal(err)
	}

	var checkerCalled bool
	decide := func(ctx context.Context, task imgvid.PanelTask, m imgvid.Material) (imgvid.Vote, error) {
		if _, _, vErr := registry.VerifyRegistrationHash(task.RegistrationHash); vErr != nil {
			return imgvid.Vote{}, vErr
		}
		checkerCalled = true
		return imgvid.Vote{Verdict: imgvid.Passed, Positions: []imgvid.PositionVerdict{
			{Position: task.Positions[0], Verdict: imgvid.Passed},
			{Position: task.Positions[1], Verdict: imgvid.Passed},
		}}, nil
	}

	for name, badReg := range map[string]string{
		"short hex":          "0xab",
		"non-hex 64":         "0x" + strings.Repeat("zz", 32),
		"unregistered entry": "0x" + strings.Repeat("ff", 32),
	} {
		c := StepComputer{Decide: decide, Profiles: stepProfiles{regHash: badReg}, Seed: seedFixed}
		_, cErr := c.Compute(context.Background(), stepInput(t, addr(t, 0xB1), sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION))
		if cErr == nil || errors.Is(cErr, ErrWorkerEvidenceInvalid) {
			t.Fatalf("%s (%q): expected local verifier fault (never ErrWorkerEvidenceInvalid), got %v", name, badReg, cErr)
		}
	}
	if checkerCalled {
		t.Fatal("checker must never run when registration_hash mismatches local registry")
	}

	// Matching "0x" + recomputed_local_entry_model_id succeeds!
	cOK := StepComputer{Decide: decide, Profiles: stepProfiles{regHash: recomputedID}, Seed: seedFixed}
	sample, okErr := cOK.Compute(context.Background(), stepInput(t, addr(t, 0xB1), sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION))
	if okErr != nil || !checkerCalled || len(sample.PrimaryMetrics) != 2 || sample.PrimaryMetrics[0] != 0 {
		t.Fatalf("matching registration_hash failed: err=%v called=%v sample=%+v", okErr, checkerCalled, sample)
	}
}
