package metric

import (
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/wirevectors"
)

type i8Vectors struct {
	Schema    string `json:"schema"`
	Constants struct {
		AnomalyPBps        uint32 `json:"anomaly_p_bps"`
		AnomalyAlphaNum    uint64 `json:"anomaly_alpha_num"`
		AnomalyAlphaDen    uint64 `json:"anomaly_alpha_den"`
		AnomalyFractionBps uint32 `json:"anomaly_fraction_bps"`
		AnomalyBinomMaxN   uint32 `json:"anomaly_binom_max_n"`
		MeanCapFp1e6       uint64 `json:"mean_cap_fp_1e6"`
	} `json:"constants"`
	Versions    map[string]string `json:"versions"`
	BudgetTable []uint32          `json:"budget_table"`
	Budget      []struct {
		N uint32 `json:"n"`
		T uint32 `json:"t"`
	} `json:"budget"`
	Cases []struct {
		Name          string            `json:"name"`
		Leaves        [][5]int64        `json:"leaves"`
		Summary       map[string]uint32 `json:"summary"`
		SummaryLegacy map[string]uint32 `json:"summary_legacy"`
	} `json:"cases"`
	CompareCases []struct {
		Name      string          `json:"name"`
		Positions []string        `json:"positions"`
		Outcome   json.RawMessage `json:"outcome"`
	} `json:"compare_cases"`
}

func i8Load(t *testing.T) i8Vectors {
	t.Helper()
	raw, err := wirevectors.V1PCFile("task/v1_logprob_judge_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v i8Vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if v.Schema != "trueopen-wire-v1-logprob-judge-v2" {
		t.Fatalf("schema %q", v.Schema)
	}
	return v
}

// binomTailExceeds is node x/shared/types.BinomTailExceeds, copied step for
// step (exact integers; errs towards a larger tail), to check the table.
func binomTailExceeds(n, pBps, kMin uint32, alphaNum, alphaDen uint64) bool {
	const scale = 10_000
	if alphaDen == 0 || kMin == 0 {
		return true
	}
	if kMin > n {
		return false
	}
	if pBps == 0 {
		return false
	}
	if pBps >= scale {
		return true
	}
	m := uint32((uint64(n) + 1) * uint64(pBps) / scale)
	if m > n {
		m = n
	}
	if kMin <= m {
		return true
	}
	p := big.NewInt(int64(pBps))
	q := big.NewInt(int64(scale - pBps))
	start := new(big.Int).Lsh(big.NewInt(1), 128)
	mass := new(big.Int).Set(start)
	weight := new(big.Int).Set(start)
	num, den := new(big.Int), new(big.Int)
	for k := m; k > 0 && weight.Sign() > 0; k-- {
		num.Mul(weight, big.NewInt(int64(k)))
		num.Mul(num, q)
		den.Mul(big.NewInt(int64(n-k+1)), p)
		weight.Quo(num, den)
		mass.Add(mass, weight)
	}
	weight.Set(start)
	for k := m; k < n && weight.Sign() > 0; k++ {
		num.Mul(weight, big.NewInt(int64(n-k)))
		num.Mul(num, p)
		den.Mul(big.NewInt(int64(k+1)), q)
		weight.Quo(num, den)
		mass.Add(mass, weight)
	}
	tail := new(big.Int)
	weight.Set(start)
	rem := new(big.Int)
	one := big.NewInt(1)
	for k := m; k < n; k++ {
		num.Mul(weight, big.NewInt(int64(n-k)))
		num.Mul(num, p)
		den.Mul(big.NewInt(int64(k+1)), q)
		weight.QuoRem(num, den, rem)
		if rem.Sign() != 0 {
			weight.Add(weight, one)
		}
		if weight.Sign() == 0 {
			weight.Set(one)
		}
		if k+1 >= kMin {
			tail.Add(tail, weight)
		}
	}
	left := new(big.Int).Mul(tail, new(big.Int).SetUint64(alphaDen))
	right := new(big.Int).Mul(mass, new(big.Int).SetUint64(alphaNum))
	return left.Cmp(right) > 0
}

func TestI7AnomalyBudgetMatchesWire(t *testing.T) {
	v := i8Load(t)
	c := v.Constants
	if c.AnomalyPBps != V1LogprobAnomalyPBps || c.AnomalyAlphaNum != V1LogprobAnomalyAlphaNum || c.AnomalyAlphaDen != V1LogprobAnomalyAlphaDen ||
		c.AnomalyFractionBps != V1LogprobAnomalyFractionBps || c.AnomalyBinomMaxN != V1LogprobAnomalyBinomMaxN || c.MeanCapFp1e6 != V1LogprobMeanCapFp1e6 {
		t.Fatalf("constants differ from wire: %+v", c)
	}
	if v.Versions["aggregation_v1"] != AggregateProofVersionV1 || v.Versions["aggregation_anomaly_budget"] != AggregateProofVersionAnomalyBudgetV1 ||
		v.Versions["judgment_v1"] != JudgmentFunctionVersionV1 || v.Versions["judgment_anomaly_budget"] != JudgmentFunctionVersionAnomalyBudgetV1 {
		t.Fatalf("selectors differ from wire: %v", v.Versions)
	}
	if len(v.BudgetTable) != 256 || len(v.Budget) == 0 {
		t.Fatal("no budget vectors")
	}
	for n, want := range v.BudgetTable {
		if uint32(v1LogprobAnomalyBudgetTable[n]) != want {
			t.Fatalf("table[%d] = %d, wire %d", n, v1LogprobAnomalyBudgetTable[n], want)
		}
	}
	for _, b := range v.Budget {
		if got := V1LogprobAnomalyBudget(b.N); got != b.T {
			t.Fatalf("t(%d) = %d, wire %d", b.N, got, b.T)
		}
	}
}

// L2: every table entry is the binary search over the binomial tail.
func TestV1LogprobAnomalyBudgetTable(t *testing.T) {
	for n := uint32(0); n <= V1LogprobAnomalyBinomMaxN; n++ {
		want := uint32(0)
		if n > 0 {
			lo, hi := uint32(1), n+1
			for lo < hi {
				mid := lo + (hi-lo)/2
				if binomTailExceeds(n, V1LogprobAnomalyPBps, mid, V1LogprobAnomalyAlphaNum, V1LogprobAnomalyAlphaDen) {
					lo = mid + 1
				} else {
					hi = mid
				}
			}
			frac := uint32(uint64(n) * uint64(V1LogprobAnomalyFractionBps) / 10_000)
			want = min(max(lo-1, frac), n)
		}
		if got := uint32(v1LogprobAnomalyBudgetTable[n]); got != want {
			t.Fatalf("t(%d) = %d, the binomial search gives %d", n, got, want)
		}
	}
	// floor(n * 2000 / 10000) = floor(n / 5), computed without overflow.
	for _, n := range []uint64{256, 4096, 1 << 32} {
		if got := v1LogprobAnomalyBudgetN(n); got != n*2000/10000 {
			t.Fatalf("t(%d) = %d", n, got)
		}
	}
	if got := v1LogprobAnomalyBudgetN(1<<64 - 1); got != (1<<64-1)/5 {
		t.Fatalf("t(max) = %d", got)
	}
}

func i8Samples(leaves [][5]int64) []SampleV3 {
	samples := make([]SampleV3, len(leaves))
	for i, l := range leaves {
		s := SampleV3{OutputPosition: uint32(i), EmittedTokenID: 100 + uint32(i)}
		switch l[4] {
		case 1:
			s.Missing = true
		case 2: // a non-finite Worker value: not missing, not finite
		default:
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
	return samples
}

func i8Summary(m map[string]uint32) nodewire.MetricSummaryV1 {
	return nodewire.MetricSummaryV1{FiniteCount: m["finite_count"], MissingComparedCount: m["missing_compared_count"],
		MeanAbsLogprobDiffFP1e6: m["mean_abs_logprob_diff_fp_1e6"], AbsLogprobDiffP95FP1e6: m["abs_logprob_diff_p95_fp_1e6"],
		AbsLogprobDiffP99FP1e6: m["abs_logprob_diff_p99_fp_1e6"], RankDeltaNonzeroRateFP1e6: m["rank_delta_nonzero_rate_fp_1e6"],
		ComparedTopkCount: m["compared_topk_count"], ComparedRankCount: m["compared_rank_count"],
		TopkJaccardMeanFP1e6: nodewire.PresentUint32(m["topk_jaccard_mean_fp_1e6"]),
		UnionJSP99FP1e6:      nodewire.PresentUint32(m["union_js_p99_fp_1e6"])}
}

// Every published leaf list summarizes to the published summary under each
// aggregation: SummaryV1PanelV3 for the anomaly budget, SummaryV3 (unchanged)
// for V1.
func TestI7SummaryV1PanelV3MatchesWire(t *testing.T) {
	v := i8Load(t)
	spec := Spec{CompareLogprobDiff: true, CompareRankDelta: true, CompareTopKJaccard: true, CompareUnionJS: true, ComparedTopK: 20}
	if len(v.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, tc := range v.Cases {
		samples := i8Samples(tc.Leaves)
		got, err := SummaryV1PanelV3(spec, 20, samples)
		if err != nil {
			t.Fatalf("%s: %v", tc.Name, err)
		}
		if want := i8Summary(tc.Summary); got != want {
			t.Fatalf("%s (anomaly budget):\n got %+v\nwant %+v", tc.Name, got, want)
		}
		legacy, err := SummaryV3(spec, 20, samples)
		if err != nil {
			t.Fatalf("%s: %v", tc.Name, err)
		}
		if want := i8Summary(tc.SummaryLegacy); legacy != want {
			t.Fatalf("%s (V1):\n got %+v\nwant %+v", tc.Name, legacy, want)
		}
	}
}

func i8Value(position uint32, state byte) nodewire.PositionValueV1 {
	v := nodewire.PositionValueV1{Position: position, TokenID: 100 + position, Rank: 1,
		TopK: []nodewire.TopKEntryV1{{TokenID: 100 + position, LogprobFP1e6: -250_000}}}
	switch state {
	case 'n':
		v.Finite, v.LogprobFP1e6 = true, -250_000
	case 'm':
		v.Missing, v.TopK, v.Rank = true, nil, 0
	case 'x':
	}
	return v
}

// H1 (2): under the anomaly-budget aggregation a position the Worker filled
// with a finite value and this Verifier did not is the Verifier's failure;
// CompareLeavesV3 (V1) keeps counting it missing unless no position is
// comparable.
func TestI8CompareLeavesVerifierGap(t *testing.T) {
	v := i8Load(t)
	spec := Spec{CompareLogprobDiff: true, CompareRankDelta: true, CompareTopKJaccard: true, CompareUnionJS: true, ComparedTopK: 20}
	if len(v.CompareCases) == 0 {
		t.Fatal("no compare cases")
	}
	for _, tc := range v.CompareCases {
		var worker, verifier []nodewire.PositionValueV1
		for i, p := range tc.Positions {
			worker = append(worker, i8Value(uint32(i), p[0]))
			verifier = append(verifier, i8Value(uint32(i), p[1]))
		}
		samples, err := CompareLeavesV1PanelV3(spec, 20, worker, verifier)
		var counts [2]int
		if string(tc.Outcome) == `"VERIFIER_FAILURE"` {
			if !errors.Is(err, ErrVerifierValuesUnavailable) {
				t.Fatalf("%s: got %v, want the Verifier's failure", tc.Name, err)
			}
			continue
		}
		if err := json.Unmarshal(tc.Outcome, &counts); err != nil {
			t.Fatalf("%s: outcome %s", tc.Name, tc.Outcome)
		}
		if err != nil {
			t.Fatalf("%s: %v", tc.Name, err)
		}
		summary, err := SummaryV1PanelV3(spec, 20, samples)
		if err != nil {
			t.Fatalf("%s: %v", tc.Name, err)
		}
		if int(summary.FiniteCount) != counts[0] || int(summary.MissingComparedCount) != counts[1] {
			t.Fatalf("%s: finite %d missing %d, want %v", tc.Name, summary.FiniteCount, summary.MissingComparedCount, counts)
		}
	}
	// V1 aggregation: one Verifier gap among comparable positions is still
	// counted missing (unchanged).
	worker := []nodewire.PositionValueV1{i8Value(0, 'n'), i8Value(1, 'n')}
	verifier := []nodewire.PositionValueV1{i8Value(0, 'n'), i8Value(1, 'm')}
	samples, err := CompareLeavesV3(spec, 20, worker, verifier)
	if err != nil || !samples[1].Missing {
		t.Fatalf("V1 compare changed: %v %+v", err, samples)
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

// M1: BindTask accepts the two selector pairs and no mixed pair; the
// aggregate proof names the binding's aggregation (the V1 bytes unchanged:
// TestAggregateProofMatchesWire).
func TestI8BindTaskSelectorsAndProofVersion(t *testing.T) {
	for _, tc := range []struct {
		judgment, aggregation string
		ok                    bool
	}{
		{JudgmentFunctionVersionV1, AggregateProofVersionV1, true},
		{JudgmentFunctionVersionAnomalyBudgetV1, AggregateProofVersionAnomalyBudgetV1, true},
		{JudgmentFunctionVersionV1, AggregateProofVersionAnomalyBudgetV1, false},
		{JudgmentFunctionVersionAnomalyBudgetV1, AggregateProofVersionV1, false},
	} {
		profile := fixtureProfileSnapshot()
		profile.VerificationProfile.JudgmentFunctionVersion = tc.judgment
		profile.VerificationProfile.MetricAggregateProofVersion = tc.aggregation
		binding, err := BindTask("chain-A", fill(0x11), fill(0x33), 1, profile, fill(0x22))
		if !tc.ok {
			if !errors.Is(err, ErrProfileUnsupported) {
				t.Fatalf("%s/%s: %v", tc.judgment, tc.aggregation, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s/%s: %v", tc.judgment, tc.aggregation, err)
		}
		if binding.IsAnomalyBudget() != (tc.aggregation == AggregateProofVersionAnomalyBudgetV1) {
			t.Fatalf("IsAnomalyBudget for %s", tc.aggregation)
		}
		proof, err := BuildAggregateProof(binding, fill(0x55), 1, nodewire.MetricSummaryV1{FiniteCount: 1})
		if err != nil {
			t.Fatal(err)
		}
		// FRAME_V1 begins with the first field's 8-byte length and bytes.
		head := proof.Bytes[8 : 8+len(tc.aggregation)]
		if string(head) != tc.aggregation {
			t.Fatalf("aggregate proof names %q, the binding %q", head, tc.aggregation)
		}
	}
}
