package imgvid

import "testing"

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
		{"VERIFIER_FAIL", "verifier", VerifierFailed}, {"VERIFIER_FAIL", "env_mismatch", VerifierFailed},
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
