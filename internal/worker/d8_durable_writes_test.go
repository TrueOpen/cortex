package worker

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/store"
)

// deferredSpy records, per evidence kind, whether a write came under store.WithDeferredSync.
type deferredSpy struct {
	Persistence
	mu       sync.Mutex
	deferred map[string]bool
}

func (p *deferredSpy) WriteEvidence(ctx context.Context, rec EvidenceRecord) error {
	p.mu.Lock()
	p.deferred[rec.Kind] = p.deferred[rec.Kind] || store.IsDeferredSync(ctx)
	p.mu.Unlock()
	return p.Persistence.WriteEvidence(ctx, rec)
}

// D8 audit item 4: the started marker and the frame journal must be durable before a frame is
// signed, so they are written synced even when the context that reached the recorder carries
// store.WithDeferredSync.
func TestSignBeforeDurableWritesIgnoreADeferredSyncContext(t *testing.T) {
	h := newHarness(t)
	event := finalizedTask()
	spy := &deferredSpy{Persistence: h.persistence, deferred: map[string]bool{}}
	h.worker.cfg.Persistence = spy
	ctx := store.WithDeferredSync(context.Background())
	recorder, err := h.worker.newOutputRecorder(ctx, event)
	if err != nil {
		t.Fatal(err)
	}
	defer recorder.release()
	recorder.awaitOpen()
	if err := recorder.ObserveInferFrame(ctx, textFrame(event, "first-frame-text")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		spy.mu.Lock()
		_, marker := spy.deferred[OutputStreamStartedKind(0)]
		spy.mu.Unlock()
		if marker {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	spy.mu.Lock()
	defer spy.mu.Unlock()
	seen, ok := spy.deferred[OutputStreamStartedKind(0)]
	if !ok {
		t.Fatal("the started marker was never written")
	}
	if seen {
		t.Fatal("the started marker was written under a deferred-sync context")
	}
	for kind, d := range spy.deferred {
		if d {
			t.Fatalf("%s was written under a deferred-sync context", kind)
		}
	}
}
