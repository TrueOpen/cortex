package worker

import (
	"context"
	"sync"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/nodewire"
)

const (
	// maxRetainedWorkerResults bounds how many completed task results a shared
	// long-running Worker retains in memory for fast duplicate short-circuiting.
	maxRetainedWorkerResults = 1024
	// maxRetainedTaskFacts bounds how many per-task immutable fact snapshots a
	// shared long-running Worker retains in memory.
	maxRetainedTaskFacts = 1024
)

// boundedCache is a thread-safe, zero-value-safe FIFO ring cache bounded to cap
// entries. Once full, inserting a new key overwrites the oldest ring slot in O(1)
// without growing the backing slice or leaking evicted keys.
type boundedCache[V any] struct {
	mu     sync.RWMutex
	maxCap int
	items  map[string]V
	ring   []string
	cursor int
}

func newBoundedCache[V any](maxCap int) boundedCache[V] {
	return boundedCache[V]{maxCap: maxCap}
}

func (c *boundedCache[V]) capacityLocked() int {
	if c.maxCap <= 0 {
		return maxRetainedWorkerResults
	}
	return c.maxCap
}

func (c *boundedCache[V]) get(key string) (V, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.items == nil {
		var zero V
		return zero, false
	}
	val, ok := c.items[key]
	return val, ok
}

func (c *boundedCache[V]) set(key string, val V) {
	c.mu.Lock()
	defer c.mu.Unlock()
	maxCap := c.capacityLocked()
	if c.items == nil {
		c.items = make(map[string]V, min(maxCap, 16))
	}
	if _, exists := c.items[key]; exists {
		c.items[key] = val
		return
	}
	if len(c.ring) < maxCap {
		c.ring = append(c.ring, key)
		c.items[key] = val
		return
	}
	evict := c.ring[c.cursor]
	delete(c.items, evict)
	c.ring[c.cursor] = key
	c.cursor = (c.cursor + 1) % maxCap
	c.items[key] = val
}

func (c *boundedCache[V]) len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.items)
}

type handedOverStream struct {
	stream builderclient.TaskOutputStream
	cancel context.CancelFunc
}

func (h handedOverStream) close() {
	if h.stream != nil {
		_ = h.stream.Close()
	}
	if h.cancel != nil {
		h.cancel()
	}
}

type taskExecutionKey struct{}

// taskExecution holds all mutable state scoped to a single task execution on a
// Worker so concurrent HandleAssignmentFinalized calls and background stream
// openers never race or interfere with another task's stream, snapshot, or
// preparation trace.
type taskExecution struct {
	taskID string

	streamMu sync.Mutex
	handed   handedOverStream

	snapshotMu  sync.RWMutex
	snapshot    chainclient.TaskSnapshot
	hasSnapshot bool

	genMu            sync.RWMutex
	generation       *nodewire.GenerationContext
	generationDigest []byte
	genModelID       string
	genProfileVer    uint32
	hasGeneration    bool

	prepare preparationTiming
}

func newTaskExecution(taskID string) *taskExecution {
	return &taskExecution{taskID: taskID}
}

func withTaskExecution(ctx context.Context, exec *taskExecution) context.Context {
	return context.WithValue(ctx, taskExecutionKey{}, exec)
}

func taskExecutionFromContext(ctx context.Context) *taskExecution {
	if ctx == nil {
		return nil
	}
	exec, _ := ctx.Value(taskExecutionKey{}).(*taskExecution)
	return exec
}

func prepareFromContext(ctx context.Context) *preparationTiming {
	exec := taskExecutionFromContext(ctx)
	if exec == nil {
		return nil
	}
	return &exec.prepare
}

func (e *taskExecution) handOverStream(stream builderclient.TaskOutputStream, cancel context.CancelFunc) {
	e.streamMu.Lock()
	old := e.handed
	e.handed = handedOverStream{stream: stream, cancel: cancel}
	e.streamMu.Unlock()
	old.close()
}

func (e *taskExecution) takeStream() (builderclient.TaskOutputStream, func()) {
	e.streamMu.Lock()
	defer e.streamMu.Unlock()
	if e.handed.stream == nil {
		return nil, func() {}
	}
	stream := e.handed.stream
	cancel := e.handed.cancel
	e.handed = handedOverStream{}
	return stream, func() {
		_ = stream.Close()
		if cancel != nil {
			cancel()
		}
	}
}

func (e *taskExecution) closeOutputStream() {
	e.streamMu.Lock()
	old := e.handed
	e.handed = handedOverStream{}
	e.streamMu.Unlock()
	old.close()
}

func (e *taskExecution) setSnapshot(snapshot chainclient.TaskSnapshot) {
	e.snapshotMu.Lock()
	e.snapshot = snapshot
	e.hasSnapshot = true
	e.snapshotMu.Unlock()
}

func (e *taskExecution) getSnapshot() (chainclient.TaskSnapshot, bool) {
	e.snapshotMu.RLock()
	defer e.snapshotMu.RUnlock()
	return e.snapshot, e.hasSnapshot
}

func taskSnapshotFromContext(ctx context.Context) (chainclient.TaskSnapshot, bool) {
	exec := taskExecutionFromContext(ctx)
	if exec == nil {
		return chainclient.TaskSnapshot{}, false
	}
	return exec.getSnapshot()
}

func (e *taskExecution) cachedGeneration(modelID string, profileVer uint32) (*nodewire.GenerationContext, []byte, bool) {
	e.genMu.RLock()
	defer e.genMu.RUnlock()
	if !e.hasGeneration || e.genModelID != modelID || e.genProfileVer != profileVer {
		return nil, nil, false
	}
	if e.generation == nil {
		return nil, nil, true
	}
	cloned := e.generation.Clone()
	return &cloned, append([]byte(nil), e.generationDigest...), true
}

func (e *taskExecution) setCachedGeneration(modelID string, profileVer uint32, gen *nodewire.GenerationContext, digest []byte) {
	e.genMu.Lock()
	defer e.genMu.Unlock()
	if gen != nil {
		cloned := gen.Clone()
		e.generation = &cloned
	} else {
		e.generation = nil
	}
	e.generationDigest = append([]byte(nil), digest...)
	e.genModelID = modelID
	e.genProfileVer = profileVer
	e.hasGeneration = true
}
