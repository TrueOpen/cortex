package worker

import (
	"context"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/tasktrace"
)

var (
	// inlineWarmInterval spaces the requests that keep the connection to the
	// dispatch Builder open during a long generation; the transport drops one
	// that was idle for 90 s.
	inlineWarmInterval = 30 * time.Second
	// inlineWarmTimeout bounds one resolve and connect.
	inlineWarmTimeout = 5 * time.Second
	// inlineReadMaxAge is how long an answer read ahead may have waited to be
	// used: the age the committed height behind these reads may have anyway
	// (chainclient's committed-height cache). Past it, it is read again.
	inlineReadMaxAge = 500 * time.Millisecond
)

// warmInlineDelivery resolves the dispatch Builder and opens a connection to it
// beside the generation, so the finished file does not wait for either. It
// decides nothing: the delivery resolves the Builder again under the resolver's
// own freshness rule and reads its service binding after the generation. The
// returned function ends it without waiting.
func (w *Worker) warmInlineDelivery(ctx context.Context, event chainclient.AssignmentFinalized) func() {
	if w.cfg.InlineOutputMaxBytes == 0 {
		return func() {}
	}
	warmer, ok := w.cfg.TaskData.(builderclient.ConnectionWarmer)
	if !ok {
		return func() {}
	}
	ctx, stop := context.WithCancel(ctx)
	w.inlineDeliveries.Add(1)
	go func() {
		defer w.inlineDeliveries.Done()
		tick := time.NewTicker(inlineWarmInterval)
		defer tick.Stop()
		for first := true; ; first = false {
			startedAt := time.Now()
			resolved, err := w.warmBuilder(ctx, warmer, event)
			if first && ctx.Err() == nil {
				w.cfg.Trace.Event("diffusion_inline_warmed", tasktrace.Str("task", event.TaskID),
					tasktrace.Millis("resolve_ms", resolved), tasktrace.Millis("total_ms", time.Since(startedAt)),
					tasktrace.Err("error", err))
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return stop
}

func (w *Worker) warmBuilder(ctx context.Context, warmer builderclient.ConnectionWarmer, event chainclient.AssignmentFinalized) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, inlineWarmTimeout)
	defer cancel()
	startedAt := time.Now()
	relay, err := w.receivingBuilder(ctx, receivingBuilderRef(event))
	resolved := time.Since(startedAt)
	if err != nil {
		return resolved, err
	}
	return resolved, warmer.WarmConnection(builderclient.WithTLSPubkeyHash(ctx, relay.TLSPubkeyHash), relay.Endpoint)
}

// aheadRead is one read started before its answer is needed.
type aheadRead[T any] struct {
	read      func(context.Context) (T, error)
	startedAt time.Time
	done      chan struct{}
	value     T
	err       error
	endedAt   time.Time
}

func startAhead[T any](ctx context.Context, read func(context.Context) (T, error)) *aheadRead[T] {
	r := &aheadRead[T]{read: read, startedAt: time.Now(), done: make(chan struct{})}
	go func() {
		defer close(r.done)
		r.value, r.err = read(ctx)
		r.endedAt = time.Now()
	}()
	return r
}

// get returns the answer. A read still under way is waited for and used as it
// arrives, however long it ran, like a read made here. One that ended before
// this call is used for inlineReadMaxAge after its end. Otherwise, and when the
// read failed, it reads again.
func (r *aheadRead[T]) get(ctx context.Context) (T, error) {
	var zero T
	fresh := true
	select {
	case <-r.done:
		fresh = time.Since(r.endedAt) <= inlineReadMaxAge
	default:
		select {
		case <-r.done:
		case <-ctx.Done():
			return zero, ctx.Err()
		}
	}
	if r.err == nil && fresh {
		return r.value, nil
	}
	return r.read(ctx)
}

// took is how long the read ahead ran; zero while it still does.
func (r *aheadRead[T]) took() time.Duration {
	select {
	case <-r.done:
		return r.endedAt.Sub(r.startedAt)
	default:
		return 0
	}
}

// inlineReads are the chain-backed reads of one inline delivery: the
// authorization nonce of this node's service key, which the proof signs and
// which refuses a revoked or replaced key, and the dispatch Builder's endpoint.
type inlineReads struct {
	nonce   *aheadRead[uint64]
	builder *aheadRead[BuilderEndpoint]
}

func (w *Worker) startInlineReads(ctx context.Context, event chainclient.AssignmentFinalized) *inlineReads {
	return &inlineReads{
		nonce: startAhead(ctx, func(ctx context.Context) (uint64, error) {
			nonce, _, err := w.cfg.TaskDataAuth.CommittedServiceBinding(ctx)
			return nonce, err
		}),
		builder: startAhead(ctx, func(ctx context.Context) (BuilderEndpoint, error) {
			return w.receivingBuilder(ctx, receivingBuilderRef(event))
		}),
	}
}

// inlineTiming is where one inline delivery spent its time. binding and resolve
// are how long the two reads ran, the *Wait fields how long the delivery had to
// wait for them.
type inlineTiming struct {
	record               time.Duration
	binding, bindingWait time.Duration
	sign                 time.Duration
	resolve, resolveWait time.Duration
	upload               builderclient.UploadTimer
	// total is the whole delivery beside the receipt path, end how it ended
	// (inlineEnd), measured whether the kernel told the acknowledged bytes.
	total    time.Duration
	end      string
	measured bool
}

func (w *Worker) traceInlineTiming(taskID string, size int, t *inlineTiming, err error) {
	u := t.upload.Timing()
	w.cfg.Trace.Event("diffusion_inline_timing",
		tasktrace.Str("task", taskID), tasktrace.Int("output_size_bytes", size), tasktrace.Bool("ok", err == nil),
		tasktrace.Millis("total_ms", t.total), tasktrace.Str("end", t.end), tasktrace.Bool("progress_measured", t.measured),
		tasktrace.Millis("record_ms", t.record),
		tasktrace.Millis("binding_ms", t.binding), tasktrace.Millis("binding_wait_ms", t.bindingWait),
		tasktrace.Millis("sign_ms", t.sign),
		tasktrace.Millis("resolve_ms", t.resolve), tasktrace.Millis("resolve_wait_ms", t.resolveWait),
		tasktrace.Int("attempts", u.Attempts), tasktrace.Bool("conn_reused", u.Reused),
		tasktrace.Millis("conn_idle_ms", u.ConnIdle), tasktrace.Millis("conn_wait_ms", u.ConnWait),
		tasktrace.Millis("dial_ms", u.Dial), tasktrace.Millis("tls_ms", u.TLS),
		tasktrace.Millis("write_ms", u.Write), tasktrace.Millis("answer_ms", u.Answer),
		tasktrace.Int("other_uploads", u.OtherUploads), tasktrace.Uint("other_upload_bytes", u.OtherBytes))
}
