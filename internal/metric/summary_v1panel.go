package metric

import (
	"slices"

	"github.com/TrueOpen/cortex/internal/nodewire"
)

// I7 / I8: the V1 panel summary of a task whose profile names
// metric_aggregate_proof_version AggregateProofVersionAnomalyBudgetV1 (wire
// docs/V1_LOGPROB_JUDGE.md, vectors task/v1_logprob_judge_v1.json). A profile
// naming AggregateProofVersionV1 is summarized by SummaryV3, unchanged.
//
// It is SummaryV3 with two changes, so that a few honest "cliff" positions (on
// a real model the Worker's decode and the Verifier's prefill disagree by
// several nats at about 0.5% of positions) never decide a sample alone:
//
//   - mean_abs_logprob_diff caps every position's abs diff at
//     V1LogprobMeanCapFp1e6 (1 nat) before the half-up mean;
//   - abs_logprob_diff_p95, abs_logprob_diff_p99 and union_js_p99 are the
//     nearest-rank percentiles of the values left after dropping the b
//     largest, b = t(n_all) - missing with n_all = finite + missing (I8: the
//     missing positions use the budget first; none is dropped once
//     missing > t(n_all), where the chain hard-rejects); 0 when none is left.
//
// Every other field, and the cases without a finite position, are SummaryV3's.
// The chain (node JudgeV1Sample) applies the same budget to the averaged
// metrics on its reject side.
const (
	V1LogprobAnomalyPBps        = uint32(500)
	V1LogprobAnomalyAlphaNum    = uint64(1)
	V1LogprobAnomalyAlphaDen    = uint64(10_000_000_000)
	V1LogprobAnomalyFractionBps = uint32(2_000)
	V1LogprobAnomalyBinomMaxN   = uint32(255)
	V1LogprobMeanCapFp1e6       = uint64(1_000_000)
)

// v1LogprobAnomalyBudgetTable is t(n) for n = 0..255, node
// x/task/types/i7_anomaly_budget.go's table: min(n, max(c_B(n) - 1,
// floor(n * 2000 / 10000))), c_B(n) the least c in [1, n+1] with
// BinomTailExceeds(n, 500, c, 1, 1e10) false (TestV1LogprobAnomalyBudgetTable
// checks every entry against a step-for-step copy of that test).
var v1LogprobAnomalyBudgetTable = [256]uint8{
	0, 1, 2, 3, 4, 5, 6, 7, 7, 8, 8, 8, 9, 9, 9, 10,
	10, 10, 11, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 13,
	14, 14, 14, 14, 14, 14, 15, 15, 15, 15, 15, 16, 16, 16, 16, 16,
	16, 17, 17, 17, 17, 17, 17, 17, 18, 18, 18, 18, 18, 18, 19, 19,
	19, 19, 19, 19, 19, 20, 20, 20, 20, 20, 20, 20, 20, 21, 21, 21,
	21, 21, 21, 21, 22, 22, 22, 22, 22, 22, 22, 22, 23, 23, 23, 23,
	23, 23, 23, 23, 24, 24, 24, 24, 24, 24, 24, 24, 25, 25, 25, 25,
	25, 25, 25, 25, 26, 26, 26, 26, 26, 26, 26, 26, 26, 27, 27, 27,
	27, 27, 27, 27, 27, 27, 28, 28, 28, 28, 28, 28, 28, 28, 28, 29,
	29, 29, 29, 29, 29, 29, 30, 30, 30, 30, 30, 31, 31, 31, 31, 31,
	32, 32, 32, 32, 32, 33, 33, 33, 33, 33, 34, 34, 34, 34, 34, 35,
	35, 35, 35, 35, 36, 36, 36, 36, 36, 37, 37, 37, 37, 37, 38, 38,
	38, 38, 38, 39, 39, 39, 39, 39, 40, 40, 40, 40, 40, 41, 41, 41,
	41, 41, 42, 42, 42, 42, 42, 43, 43, 43, 43, 43, 44, 44, 44, 44,
	44, 45, 45, 45, 45, 45, 46, 46, 46, 46, 46, 47, 47, 47, 47, 47,
	48, 48, 48, 48, 48, 49, 49, 49, 49, 49, 50, 50, 50, 50, 50, 51,
}

// V1LogprobAnomalyBudget is t(n): the table for n <= 255, floor(n / 5) beyond.
func V1LogprobAnomalyBudget(n uint32) uint32 {
	return uint32(v1LogprobAnomalyBudgetN(uint64(n)))
}

func v1LogprobAnomalyBudgetN(n uint64) uint64 {
	if n < uint64(len(v1LogprobAnomalyBudgetTable)) {
		return uint64(v1LogprobAnomalyBudgetTable[n])
	}
	return n / 5
}

// V1LogprobEffectiveBudget is t(finite + missing) - missing, the number of
// finite values the summary drops from its tails; over is true (and nothing is
// dropped) when the missing positions alone exceed t(finite + missing).
func V1LogprobEffectiveBudget(finite, missing uint32) (budget uint64, over bool) {
	t := v1LogprobAnomalyBudgetN(uint64(finite) + uint64(missing))
	if uint64(missing) > t {
		return 0, true
	}
	return t - uint64(missing), false
}

// SummaryV1PanelV3 is the V1 panel summary (see the package comment above).
func SummaryV1PanelV3(spec Spec, requiredTopK uint32, samples []SampleV3) (nodewire.MetricSummaryV1, error) {
	summary, err := SummaryV3(spec, requiredTopK, samples)
	if err != nil || summary.FiniteCount == 0 {
		return summary, err
	}
	var absDiffs, unionJS []uint64
	for _, s := range samples {
		if s.Missing || !s.Finite {
			continue
		}
		diff, err := s.absLogprobDiffFP1e6()
		if err != nil {
			return nodewire.MetricSummaryV1{}, err
		}
		absDiffs = append(absDiffs, diff)
		if spec.CompareUnionJS {
			unionJS = append(unionJS, uint64(s.UnionJSFP1e6.Value))
		}
	}
	n := uint64(len(absDiffs))
	capped := make([]uint64, len(absDiffs))
	for i, d := range absDiffs {
		capped[i] = min(d, V1LogprobMeanCapFp1e6)
	}
	summary.MeanAbsLogprobDiffFP1e6 = saturateUint32(roundHalfUpSum(capped, n))
	budget, _ := V1LogprobEffectiveBudget(summary.FiniteCount, summary.MissingComparedCount)
	trim := int(budget)
	summary.AbsLogprobDiffP95FP1e6 = saturateUint32(trimmedNearestRank(95, absDiffs, trim))
	summary.AbsLogprobDiffP99FP1e6 = saturateUint32(trimmedNearestRank(99, absDiffs, trim))
	if spec.CompareUnionJS {
		summary.UnionJSP99FP1e6 = nodewire.PresentUint32(uint32(trimmedNearestRank(99, unionJS, trim)))
	}
	return summary, nil
}

// trimmedNearestRank is nearestRank over the values left after dropping the
// trim largest; 0 when none is left.
func trimmedNearestRank(percent uint64, values []uint64, trim int) uint64 {
	if trim >= len(values) {
		return 0
	}
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	return nearestRank(percent, sorted[:len(sorted)-trim])
}
