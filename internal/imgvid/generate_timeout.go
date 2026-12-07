package imgvid

import "time"

// One generate call on a Worker is the wait for the service's batch and for
// the GPU (a shared host serialises its generations behind one lock), the
// generation itself and the encoding. The generation is proportional to the
// order's W: one work unit is WorkUnitDuration of the registered batch-1 time,
// so a Wan 720p video at W = 74000 is about 12.3 minutes of nominal GPU time,
// and a fixed bound that suits an image (DefaultGenerateTimeout) is too tight
// for it once it queues behind other work. GenerateTimeouts scales the bound
// with W; the Worker caps it further by the time left to the task's inference
// deadline, past which a delivery is worthless.

// WorkUnitDuration is the registered batch-1 generation time of one work
// unit (W).
const WorkUnitDuration = 10 * time.Millisecond

// The defaults of GenerateTimeouts. For a small W they give about
// DefaultGenerateTimeout, the bound every order had before; for a 720p video
// (W = 74000) 20 m + 3 x 12.3 m + 10 m = 67 minutes.
const (
	DefaultGenerateTimeoutBase       = 20 * time.Minute
	DefaultGenerateTimeoutWorkFactor = 3.0
	DefaultGenerateQueueWait         = 10 * time.Minute
)

// GenerateTimeouts bounds one generate call by the order's W:
//
//	Base + W x WorkUnitDuration x WorkFactor + QueueWait
//
// Fixed, when set, is the bound of every call whatever W (the older
// diffusion.generate_timeout_ms). A zero field takes its default.
type GenerateTimeouts struct {
	Fixed      time.Duration
	Base       time.Duration
	WorkFactor float64
	QueueWait  time.Duration
}

// For returns the bound of one generate call of an order of W work units.
func (t GenerateTimeouts) For(workUnits uint64) time.Duration {
	if t.Fixed > 0 {
		return t.Fixed
	}
	base := orDefault(t.Base, DefaultGenerateTimeoutBase)
	queue := orDefault(t.QueueWait, DefaultGenerateQueueWait)
	factor := t.WorkFactor
	if factor <= 0 {
		factor = DefaultGenerateTimeoutWorkFactor
	}
	work := float64(workUnits) * float64(WorkUnitDuration) * factor
	// A W the chain allows is far below this; the cap only keeps the sum from
	// overflowing on a nonsense value.
	const maxWork = float64(30 * 24 * time.Hour)
	if work > maxWork {
		work = maxWork
	}
	return base + queue + time.Duration(work)
}
