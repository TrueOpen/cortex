package imgvid

import "time"

// How long a panel member's checker run takes, estimated from the order's W
// before the member raises its hand and again when it judges. A member must
// not raise its hand for a round it cannot judge inside the commit phase, and
// once drawn it splits that phase between fetching the material (which the
// Worker serves, and can serve slowly) and the checker run: the material gets
// what is left after the checker's estimate, so a Worker that stalls the
// fetch earns an UNAVAILABLE vote cast in time, not a silent member.
//
//	Base + W x WorkUnitDuration x WorkFactor
//
// An image or video member replays two sampled steps and decodes, a small
// share of the generation; a speech member recomputes the whole order, about
// the generation itself. A zero field takes its default.

// The defaults of CheckEstimate.
const (
	DefaultCheckTimeBase = 2 * time.Minute
	// DefaultStepCheckWorkFactor is the share of the registered generation
	// time an image or video check takes (two sampled steps and the frame
	// checks, with room to spare).
	DefaultStepCheckWorkFactor = 0.25
	// DefaultSpeechCheckWorkFactor: a speech check recomputes the order.
	DefaultSpeechCheckWorkFactor = 1.0
)

// MinFetchBudget is the least time a drawn member gives the fetch of the
// material, even when the checker's estimate leaves less.
const MinFetchBudget = time.Minute

// CheckEstimate estimates one checker run.
type CheckEstimate struct {
	Base       time.Duration
	WorkFactor float64
}

// For returns the estimate for an order of the task type and W.
func (e CheckEstimate) For(taskType TaskType, workUnits uint64) time.Duration {
	base := orDefault(e.Base, DefaultCheckTimeBase)
	factor := e.WorkFactor
	if factor <= 0 {
		factor = DefaultStepCheckWorkFactor
		if taskType == SpeechGeneration {
			factor = DefaultSpeechCheckWorkFactor
		}
	}
	work := float64(workUnits) * float64(WorkUnitDuration) * factor
	const maxWork = float64(30 * 24 * time.Hour)
	if work > maxWork {
		work = maxWork
	}
	return base + time.Duration(work)
}

// FetchDeadline is when a drawn member stops fetching the material of a round
// it must have judged by judgeDeadline, with check the checker's estimate: the
// checker's time is kept back from the fetch, but the fetch gets at least
// MinFetchBudget (or half the time left, when that is less).
func FetchDeadline(now, judgeDeadline time.Time, check time.Duration) time.Time {
	left := judgeDeadline.Sub(now)
	if left <= 0 {
		return judgeDeadline
	}
	fetch := left - check
	if floor := min(MinFetchBudget, left/2); fetch < floor {
		fetch = floor
	}
	return now.Add(fetch)
}
