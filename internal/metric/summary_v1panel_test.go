package metric

import (
	"encoding/json"
	"testing"

	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/wirevectors"
)

type i7Vectors struct {
	Constants struct {
		AnomalyPBps        uint32 `json:"anomaly_p_bps"`
		AnomalyAlphaNum    uint64 `json:"anomaly_alpha_num"`
		AnomalyAlphaDen    uint64 `json:"anomaly_alpha_den"`
		AnomalyFractionBps uint32 `json:"anomaly_fraction_bps"`
		AnomalyBinomMaxN   uint32 `json:"anomaly_binom_max_n"`
		MeanCapFp1e6       uint64 `json:"mean_cap_fp_1e6"`
	} `json:"constants"`
	Budget []struct {
		N uint32 `json:"n"`
		T uint32 `json:"t"`
	} `json:"budget"`
	Cases []struct {
		Name    string            `json:"name"`
		Leaves  [][5]int64        `json:"leaves"`
		Summary map[string]uint32 `json:"summary"`
	} `json:"cases"`
}

func i7Load(t *testing.T) i7Vectors {
	t.Helper()
	raw, err := wirevectors.V1PCFile("task/v1_logprob_judge_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v i7Vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestI7AnomalyBudgetMatchesWire(t *testing.T) {
	v := i7Load(t)
	c := v.Constants
	if c.AnomalyPBps != V1LogprobAnomalyPBps || c.AnomalyAlphaNum != V1LogprobAnomalyAlphaNum || c.AnomalyAlphaDen != V1LogprobAnomalyAlphaDen ||
		c.AnomalyFractionBps != V1LogprobAnomalyFractionBps || c.AnomalyBinomMaxN != V1LogprobAnomalyBinomMaxN || c.MeanCapFp1e6 != V1LogprobMeanCapFp1e6 {
		t.Fatalf("constants differ from wire: %+v", c)
	}
	if len(v.Budget) == 0 {
		t.Fatal("no budget vectors")
	}
	for _, b := range v.Budget {
		if got := V1LogprobAnomalyBudget(b.N); got != b.T {
			t.Fatalf("t(%d) = %d, wire %d", b.N, got, b.T)
		}
	}
}

// Every published leaf list summarizes to the published V1 panel summary.
func TestI7SummaryV1PanelV3MatchesWire(t *testing.T) {
	v := i7Load(t)
	spec := Spec{CompareLogprobDiff: true, CompareRankDelta: true, CompareTopKJaccard: true, CompareUnionJS: true, ComparedTopK: 20}
	for _, tc := range v.Cases {
		samples := make([]SampleV3, len(tc.Leaves))
		for i, l := range tc.Leaves {
			s := SampleV3{OutputPosition: uint32(i), EmittedTokenID: 100 + uint32(i)}
			if l[4] == 1 {
				s.Missing = true
			} else {
				s.Finite = true
				s.VerifierLogprobFP1e6 = -250_000
				s.WorkerLogprobFP1e6 = -250_000 - l[0]
				s.WorkerRank, s.VerifierRank = 1, 1
				if l[1] == 1 {
					s.VerifierRank = 2
				}
				s.TopKJaccardFP1e6 = OptionalFP1e6{Value: uint32(l[2]), Present: true}
				s.UnionJSFP1e6 = OptionalFP1e6{Value: uint32(l[3]), Present: true}
			}
			samples[i] = s
		}
		got, err := SummaryV1PanelV3(spec, 20, samples)
		if err != nil {
			t.Fatalf("%s: %v", tc.Name, err)
		}
		want := nodewire.MetricSummaryV1{FiniteCount: tc.Summary["finite_count"], MissingComparedCount: tc.Summary["missing_compared_count"],
			MeanAbsLogprobDiffFP1e6: tc.Summary["mean_abs_logprob_diff_fp_1e6"], AbsLogprobDiffP95FP1e6: tc.Summary["abs_logprob_diff_p95_fp_1e6"],
			AbsLogprobDiffP99FP1e6: tc.Summary["abs_logprob_diff_p99_fp_1e6"], RankDeltaNonzeroRateFP1e6: tc.Summary["rank_delta_nonzero_rate_fp_1e6"],
			ComparedTopkCount: tc.Summary["compared_topk_count"], ComparedRankCount: tc.Summary["compared_rank_count"],
			TopkJaccardMeanFP1e6: nodewire.PresentUint32(tc.Summary["topk_jaccard_mean_fp_1e6"]),
			UnionJSP99FP1e6:      nodewire.PresentUint32(tc.Summary["union_js_p99_fp_1e6"])}
		if got != want {
			t.Fatalf("%s:\n got %+v\nwant %+v", tc.Name, got, want)
		}
	}
}

// The legacy round summary is untouched: uncapped mean, untrimmed tails.
func TestI7SummaryV3Unchanged(t *testing.T) {
	samples := []SampleV3{normalSample(0, -250_000, -24_250_000, 1, 2), normalSample(1, -250_000, -250_000, 1, 1)}
	spec := Spec{CompareLogprobDiff: true, CompareRankDelta: true}
	legacy, err := SummaryV3(spec, 20, samples)
	if err != nil {
		t.Fatal(err)
	}
	if legacy.MeanAbsLogprobDiffFP1e6 != 12_000_000 || legacy.AbsLogprobDiffP99FP1e6 != 24_000_000 {
		t.Fatalf("legacy summary changed: %+v", legacy)
	}
	panel, err := SummaryV1PanelV3(spec, 20, samples)
	if err != nil {
		t.Fatal(err)
	}
	if panel.MeanAbsLogprobDiffFP1e6 != 500_000 || panel.AbsLogprobDiffP99FP1e6 != 0 || panel.RankDeltaNonzeroRateFP1e6 != 500_000 {
		t.Fatalf("panel summary: %+v", panel)
	}
}
