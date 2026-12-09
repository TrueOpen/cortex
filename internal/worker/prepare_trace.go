package worker

import (
	"context"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/tasktrace"
)

// preparationTiming records how long each external step between an admitted
// assignment and the generation request took.
//
// The span exists because nothing in the preparation is local: it reads the
// task's immutable facts, the task snapshot, the input, the selected Task
// Builders and each of their endpoints, and then opens an output stream to
// every one of them -- all serially, all against services that may be nowhere
// near this node. Deployed away from the chain it has measured 6.7s, which is
// most of what a caller waits for before seeing any output, and until this
// existed none of it appeared in the log: it could only be recovered by
// subtracting the two different clocks that happen to bracket it.
//
// There is one timer per external call rather than per stage, because a stage
// that bundles two different calls cannot say which of them was slow. The first
// measurement on a node deployed away from the chain made that concrete: a
// single stage held 81% of the preparation, and it covered both the Builder
// handshakes and a chain read.
//
// Durations are summed rather than listed, because a call that runs more than
// once is itself the finding -- see taskFactsCalls. total is wall clock, so the
// difference between it and the sum of the parts is this node's own work.
type preparationTiming struct {
	mu        sync.Mutex
	startedAt time.Time
	// taskFacts is every read of the task's immutable facts, counted across all
	// of its callers: the value cannot change for a task, so a count above one
	// is a re-read of something already known.
	taskFacts      time.Duration
	taskFactsCalls int
	// generationParams is the separate chain read of the locked generation
	// parameters. It travels with taskFacts but is its own query.
	generationParams time.Duration
	taskSnapshot     time.Duration
	input            time.Duration
	// openStream is the Builder handshakes alone, which is the one cost that
	// scales with the Builder count -- each is a TLS handshake plus a round trip
	// for the header acknowledgement. It and resolveBuilders accumulate only
	// for a stream opened before the generation (a resumed task); see
	// streamConcurrent.
	openStream time.Duration
	builders   int
	// resolveBuilders is finding the Task Builders and their endpoints before
	// the streams open: the selected-Builder read plus one endpoint resolution
	// per Builder.
	resolveBuilders time.Duration
	// streamConcurrent says the output stream is opened beside the
	// generation (every fresh generation). The stream is then not open when
	// infer_prepare_completed is emitted: resolveBuilders and openStream stay
	// zero, builders is not counted yet, and output_stream_opened, emitted
	// when the open lands, carries resolve_builders_ms, open_stream_ms and
	// builders instead.
	streamConcurrent bool
}

func (p *preparationTiming) start(at time.Time) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.startedAt = at
	p.mu.Unlock()
}

func (p *preparationTiming) started() time.Time {
	if p == nil {
		return time.Time{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.startedAt
}

func (p *preparationTiming) markStreamConcurrent() time.Time {
	if p == nil {
		return time.Time{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.streamConcurrent = true
	return p.startedAt
}

func (p *preparationTiming) observeTaskFacts(startedAt time.Time) {
	if p == nil {
		return
	}
	elapsed := time.Since(startedAt)
	p.mu.Lock()
	p.taskFactsCalls++
	p.taskFacts += elapsed
	p.mu.Unlock()
}

func (p *preparationTiming) observeGenerationParams(startedAt time.Time) {
	if p == nil {
		return
	}
	elapsed := time.Since(startedAt)
	p.mu.Lock()
	p.generationParams += elapsed
	p.mu.Unlock()
}

func (p *preparationTiming) observeTaskSnapshot(startedAt time.Time) {
	if p == nil {
		return
	}
	elapsed := time.Since(startedAt)
	p.mu.Lock()
	p.taskSnapshot += elapsed
	p.mu.Unlock()
}

func (p *preparationTiming) observeInput(startedAt time.Time) {
	if p == nil {
		return
	}
	elapsed := time.Since(startedAt)
	p.mu.Lock()
	p.input += elapsed
	p.mu.Unlock()
}

func (p *preparationTiming) observeStreamOpen(timing streamOpenTiming) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.resolveBuilders += timing.resolveBuilders
	p.openStream += timing.openStream
	if timing.resolved {
		p.builders = timing.builders
	}
	p.mu.Unlock()
}

// sincePrepareStarted is the second baseline for a first-output milestone: how
// long the caller had been waiting on this node, rather than on the engine
// alone. It is absent when there was no preparation to measure from -- a
// resumed task, or a recorder a test drove directly -- rather than reported as
// a duration counted from the zero time.
func (r *outputStreamRecorder) sincePrepareStarted(at time.Time) tasktrace.Field {
	if r.prepareStartedAt.IsZero() {
		return tasktrace.Field{}
	}
	return tasktrace.Millis("since_prepare_started_ms", at.Sub(r.prepareStartedAt))
}

// tracePreparationCompleted reports the breakdown once, at the end of preparation. It is emitted for
// a resumed task too: the preparation ran either way, and a resume that was
// slow is worth seeing even though no generation follows it.
//
// Field semantics depend on output_stream_concurrent. When it is true (a
// fresh generation) the line is emitted before the output stream is open:
// resolve_builders_ms, open_stream_ms and builders are 0 and the real values
// are on output_stream_opened, and total_ms no longer includes the Builder
// handshakes. When it is false (a resumed task) the stream was opened before
// this line and the three fields keep their earlier meaning.
func (w *Worker) tracePreparationCompleted(ctx context.Context, taskID string) {
	p := prepareFromContext(ctx)
	if p == nil {
		return
	}
	p.mu.Lock()
	startedAt := p.startedAt
	taskFacts := p.taskFacts
	taskFactsCalls := p.taskFactsCalls
	generationParams := p.generationParams
	taskSnapshot := p.taskSnapshot
	input := p.input
	resolveBuilders := p.resolveBuilders
	openStream := p.openStream
	builders := p.builders
	streamConcurrent := p.streamConcurrent
	p.mu.Unlock()

	if startedAt.IsZero() {
		return
	}
	w.cfg.Trace.Event("infer_prepare_completed",
		tasktrace.Str("task", taskID),
		tasktrace.Millis("total_ms", time.Since(startedAt)),
		tasktrace.Millis("task_facts_ms", taskFacts),
		tasktrace.Int("task_facts_calls", taskFactsCalls),
		tasktrace.Millis("generation_params_ms", generationParams),
		tasktrace.Millis("task_snapshot_ms", taskSnapshot),
		tasktrace.Millis("input_ms", input),
		tasktrace.Millis("resolve_builders_ms", resolveBuilders),
		tasktrace.Millis("open_stream_ms", openStream),
		tasktrace.Int("builders", builders),
		tasktrace.Bool("output_stream_concurrent", streamConcurrent))
}
