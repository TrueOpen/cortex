package imgvid

import (
	"encoding/json"
	"errors"
	"math"
	"testing"
)

func TestSampleFromRaw(t *testing.T) {
	for _, input := range []struct {
		raw   [2]uint64
		steps uint64
		want  [2]uint64
	}{
		{[2]uint64{0, 0}, 2, [2]uint64{0, 1}},
		{[2]uint64{14, 14}, 5, [2]uint64{0, 4}},
		{[2]uint64{math.MaxUint64, math.MaxUint64}, 30, [2]uint64{0, 15}},
		{[2]uint64{9, 1}, 6, [2]uint64{0, 4}},
	} {
		got, err := SampleFromRaw(input.raw, input.steps)
		if err != nil || got != input.want {
			t.Errorf("%+v: %v, %v", input, got, err)
		}
	}
	for _, steps := range []uint64{0, 1} {
		if _, err := SampleFromRaw([2]uint64{}, steps); err == nil {
			t.Errorf("accepted %d steps", steps)
		}
	}
}

func TestPassNullKind(t *testing.T) {
	var verdict struct {
		Vote string `json:"vote"`
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal([]byte(`{"vote":"PASS","kind":null}`), &verdict); err != nil {
		t.Fatal(err)
	}
	got, err := ClassifyVerdict(verdict.Vote, verdict.Kind)
	if err != nil || got != Passed {
		t.Fatalf("outcome = %v, %v", got, err)
	}
}

func TestSampleHalves(t *testing.T) {
	for steps := uint64(2); steps <= 101; steps++ {
		got, err := DeriveSample("00ff", "request", steps)
		if err != nil || got[0] >= steps/2 || got[1] < steps/2 || got[1] >= steps {
			t.Fatalf("steps=%d sample=%v error=%v", steps, got, err)
		}
	}
}

func TestDeriveSamplePythonVector(t *testing.T) {
	got, err := DeriveSample("0123456789abcdef", "测试-id", 30)
	if err != nil || got != [2]uint64{8, 23} {
		t.Fatalf("sample = %v, %v", got, err)
	}
}

func TestDeriveSampleRejectsInvalidInput(t *testing.T) {
	for _, input := range []struct {
		beacon, id string
		steps      uint64
	}{
		{"zz", "id", 30}, {"00", "", 30}, {"00", "id", 1},
	} {
		if _, err := DeriveSample(input.beacon, input.id, input.steps); err == nil {
			t.Fatalf("accepted invalid input: %+v", input)
		}
	}
}

func TestVerdictAttribution(t *testing.T) {
	for _, input := range []struct {
		vote, kind string
		want       Outcome
	}{
		{"PASS", "", Passed}, {"FAIL", "steps", WorkerFailed},
		{"FAIL", "opening", WorkerFailed}, {"FAIL", "structure", WorkerFailed},
		{"FAIL", "frames", WorkerFailed}, {"FAIL", "file", WorkerFailed},
		{"ABSTAIN", "gateway_file", NoConsensus}, {"ABSTAIN", "encoding_env", NoConsensus},
		{"ABSTAIN", "request_not_registered", NoConsensus},
		{"ABSTAIN", "opening_unavailable", OpeningUnavailable},
		{"VERIFIER_FAIL", "verifier", VerifierFailed},
	} {
		got, err := ClassifyVerdict(input.vote, input.kind)
		if err != nil || got != input.want {
			t.Errorf("%+v: %v, %v", input, got, err)
		}
	}
	for _, input := range [][2]string{{"FAIL", "verifier"}, {"FAIL", "unknown"}, {"PASS", "steps"}, {"ABSTAIN", "steps"}, {"", ""}} {
		if _, err := ClassifyVerdict(input[0], input[1]); err == nil {
			t.Errorf("accepted %v", input)
		}
	}
}

// The start-up vote is reported apart from the unsupported combinations, so a caller can stop taking tasks for the
// model instead of treating it as one more unknown verdict.
func TestEnvMismatchIsNotAVerdict(t *testing.T) {
	got, err := ClassifyVerdict("VERIFIER_FAIL", "env_mismatch")
	if !errors.Is(err, ErrEnvMismatch) || got != 0 {
		t.Fatalf("outcome = %v, %v", got, err)
	}
	if _, err := ClassifyVerdict("VERIFIER_FAIL", "unknown"); errors.Is(err, ErrEnvMismatch) {
		t.Error("unknown kind reported as an environment mismatch")
	}
}

// The panel reveal names each outcome, and ivc.order.panel_vote gives opening_unavailable its own verdict.
func TestOutcomeNames(t *testing.T) {
	for outcome, want := range map[Outcome]string{
		Passed: "PASS", WorkerFailed: "REJECT", OpeningUnavailable: "UNAVAILABLE",
		NoConsensus: "NO_VERDICT", VerifierFailed: "VERIFIER_FAIL", 0: "Outcome(0)",
	} {
		if got := outcome.String(); got != want {
			t.Errorf("Outcome(%d) = %q, want %q", uint8(outcome), got, want)
		}
	}
}
