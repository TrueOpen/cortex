package metric

import (
	"math/big"
	"slices"

	"github.com/TrueOpen/cortex/internal/nodewire"
)

// I7: the V1 panel summary of a logprob-judged task (wire
// docs/V1_LOGPROB_JUDGE.md, vectors task/v1_logprob_judge_v1.json).
//
// It is SummaryV3 with two changes, so that a few honest "cliff" positions (on
// a real model the Worker's decode and the Verifier's prefill disagree by
// several nats at about 0.5% of positions) never decide a sample alone:
//
//   - mean_abs_logprob_diff caps every position's abs diff at
//     V1LogprobMeanCapFp1e6 (1 nat) before the half-up mean;
//   - abs_logprob_diff_p95, abs_logprob_diff_p99 and union_js_p99 are the
//     nearest-rank percentiles of the values left after dropping the
//     t(|F|) largest (V1LogprobAnomalyBudget); 0 when none is left.
//
// Every other field, and the cases without a finite position, are SummaryV3's.
// The chain (node JudgeV1Sample) applies the same budget to the averaged
// metrics on its reject side. The legacy round summary (BuildV3) is unchanged.
const (
	V1LogprobAnomalyPBps        = uint32(500)
	V1LogprobAnomalyAlphaNum    = uint64(1)
	V1LogprobAnomalyAlphaDen    = uint64(10_000_000_000)
	V1LogprobAnomalyFractionBps = uint32(2_000)
	V1LogprobAnomalyBinomMaxN   = uint32(255)
	V1LogprobMeanCapFp1e6       = uint64(1_000_000)
)

// V1LogprobAnomalyBudget is t(n) of node x/task/types/i7_anomaly_budget.go:
// 0 for n = 0; min(n, max(c_B(n) - 1, floor(n * 2000 / 10000))) for n <= 255,
// c_B(n) the least c in [1, n+1] with binomTailExceeds(n, 500, c, 1, 1e10)
// false; floor(n * 2000 / 10000) beyond.
func V1LogprobAnomalyBudget(n uint32) uint32 {
	if n == 0 {
		return 0
	}
	frac := uint32(uint64(n) * uint64(V1LogprobAnomalyFractionBps) / 10_000)
	if n > V1LogprobAnomalyBinomMaxN {
		return frac
	}
	lo, hi := uint32(1), n+1
	for lo < hi {
		mid := lo + (hi-lo)/2
		if binomTailExceeds(n, V1LogprobAnomalyPBps, mid, V1LogprobAnomalyAlphaNum, V1LogprobAnomalyAlphaDen) {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return min(max(lo-1, frac), n)
}

// binomTailExceeds is node x/shared/types.BinomTailExceeds, copied step for
// step (exact integers; errs towards a larger tail).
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
	trim := int(V1LogprobAnomalyBudget(summary.FiniteCount))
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
