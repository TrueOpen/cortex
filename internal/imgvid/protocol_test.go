package imgvid

import (
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	"github.com/TrueOpen/cortex/internal/wirevectors"
)

const (
	beacon32  = "0000000000000000000000000000000000000000000000000000000000000000"
	requestID = "1111111111111111111111111111111111111111111111111111111111111111"
)

// The sampling sections of wire's anchor_diffusion_v1.json. They pin both halves of §5: the positions the chain
// records for a beacon and a request ID, and the steps a verifier maps them to.
type samplingVectors struct {
	SampleCases []struct {
		Name      string   `json:"name"`
		Beacon    string   `json:"sample_beacon_hex"`
		TaskID    string   `json:"task_id_hex"`
		Positions []string `json:"positions"`
		Steps     uint64   `json:"steps"`
		Sampled   []uint64 `json:"sampled_steps"`
	} `json:"sample_cases"`
	StepMappingCases []struct {
		Name      string   `json:"name"`
		Positions []string `json:"positions"`
		Steps     uint64   `json:"steps"`
		Sampled   []uint64 `json:"sampled_steps"`
	} `json:"step_mapping_cases"`
}

func loadVectors(t *testing.T) samplingVectors {
	t.Helper()
	raw, err := wirevectors.PrereleaseFile(diffusionVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var v samplingVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.SampleCases) == 0 || len(v.StepMappingCases) == 0 {
		t.Fatal("vector file has no sampling cases")
	}
	return v
}

// Positions above 2^53 are written as decimal strings so that a reader with double-precision numbers reads the
// vectors exactly; parsing them here keeps that guarantee in Go.
func positions(t *testing.T, decimal []string) [2]uint64 {
	t.Helper()
	var raw [2]uint64
	if len(decimal) != 2 {
		t.Fatalf("want two positions, got %v", decimal)
	}
	for i, d := range decimal {
		v, err := strconv.ParseUint(d, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		raw[i] = v
	}
	return raw
}

func TestWireSampleVectors(t *testing.T) {
	for _, c := range loadVectors(t).SampleCases {
		t.Run(c.Name, func(t *testing.T) {
			want := positions(t, c.Positions)
			got, err := DerivePositions(c.Beacon, c.TaskID)
			if err != nil || got != want {
				t.Fatalf("positions = %v, %v, want %v", got, err, want)
			}
			sample, err := DeriveSample(c.Beacon, c.TaskID, c.Steps)
			if err != nil || sample != [2]uint64{c.Sampled[0], c.Sampled[1]} {
				t.Fatalf("sample = %v, %v, want %v", sample, err, c.Sampled)
			}
		})
	}
}

// The chain records the raw values and does not reduce them, so a verifier maps what the chain stored, not a
// beacon. These cases pin the edges: equal values, a second value below the first, S = 2 and S = 3.
func TestWireStepMappingVectors(t *testing.T) {
	for _, c := range loadVectors(t).StepMappingCases {
		t.Run(c.Name, func(t *testing.T) {
			got, err := SampleFromRaw(positions(t, c.Positions), c.Steps)
			if err != nil || got != [2]uint64{c.Sampled[0], c.Sampled[1]} {
				t.Fatalf("sample = %v, %v, want %v", got, err, c.Sampled)
			}
		})
	}
}

// §5: the two steps always differ, one in each half of the run.
func TestSampleHalves(t *testing.T) {
	for steps := uint64(2); steps <= 101; steps++ {
		got, err := DeriveSample(beacon32, requestID, steps)
		if err != nil || got[0] >= steps/2 || got[1] < steps/2 || got[1] >= steps {
			t.Fatalf("steps=%d sample=%v error=%v", steps, got, err)
		}
	}
}

func TestSampleFromRawRejectsTooFewSteps(t *testing.T) {
	for _, steps := range []uint64{0, 1} {
		if _, err := SampleFromRaw([2]uint64{}, steps); err == nil {
			t.Errorf("accepted %d steps", steps)
		}
	}
}

// The beacon is hashed as 32 raw bytes and the request ID as the ASCII of 64 lowercase hex characters, both
// without a length prefix, so any other shape silently derives a sample no other party reproduces.
func TestDeriveSampleRejectsInvalidInput(t *testing.T) {
	for name, input := range map[string]struct {
		beacon, id string
		steps      uint64
	}{
		"beacon not hex":       {"zz" + beacon32[2:], requestID, 30},
		"beacon odd length":    {beacon32[1:], requestID, 30},
		"beacon too short":     {beacon32[2:], requestID, 30},
		"beacon too long":      {beacon32 + "00", requestID, 30},
		"request id empty":     {beacon32, "", 30},
		"request id short":     {beacon32, requestID[1:], 30},
		"request id 0x":        {beacon32, "0x" + requestID[2:], 30},
		"request id upper":     {beacon32, "A" + requestID[1:], 30},
		"request id not hex":   {beacon32, "z" + requestID[1:], 30},
		"request id non-ascii": {beacon32, "测试" + requestID[6:], 30},
		"one step":             {beacon32, requestID, 1},
	} {
		if _, err := DeriveSample(input.beacon, input.id, input.steps); err == nil {
			t.Errorf("accepted %s: %+v", name, input)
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

// The start-up vote is reported apart from the unsupported combinations, so a caller can stop raising its hand for
// the model instead of treating it as one more unknown verdict.
func TestEnvMismatchIsNotAVerdict(t *testing.T) {
	got, err := ClassifyVerdict("VERIFIER_FAIL", "env_mismatch")
	if !errors.Is(err, ErrEnvMismatch) || got != 0 {
		t.Fatalf("outcome = %v, %v", got, err)
	}
	if _, err := ClassifyVerdict("VERIFIER_FAIL", "unknown"); errors.Is(err, ErrEnvMismatch) {
		t.Error("unknown kind reported as an environment mismatch")
	}
}

// §7: only a NO_VERDICT reveal carries a reason, and it is one of exactly three.
func TestAbstainReason(t *testing.T) {
	for kind, want := range map[string]string{
		"encoding_env": "ENCODING_ENV", "gateway_file": "GATEWAY_FILE", "request_not_registered": "REQUEST_INVALID",
	} {
		outcome, err := ClassifyVerdict("ABSTAIN", kind)
		if err != nil || outcome != NoConsensus {
			t.Fatalf("%s: outcome = %v, %v", kind, outcome, err)
		}
		if got, err := AbstainReason(kind); err != nil || got != want {
			t.Errorf("%s: reason = %q, %v, want %q", kind, got, err, want)
		}
	}
	for _, kind := range []string{"opening_unavailable", "verifier", "steps", "file", ""} {
		if got, err := AbstainReason(kind); err == nil {
			t.Errorf("%q is not an abstention, got reason %q", kind, got)
		}
	}
}

// §7's verdict names, which the reveal carries.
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
