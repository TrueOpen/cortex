package dispatchstream

import (
	"context"
	"sync"
	"testing"

	"github.com/TrueOpen/cortex/internal/store"
)

// D8 audit item 4: a message enqueued under store.WithDeferredSync (its outbox entry not yet
// durable) is synced before any goroutine puts it on the stream.
func TestSendPendingSyncsDeferredWritesBeforeSending(t *testing.T) {
	var mu sync.Mutex
	var pendingAtSend []bool
	var st *store.Store
	h := startPrepared(t, nil, func(s *Session) {
		st = s.outbox.st
		s.sendFrame = func(c *conn, f *rawFrame) error {
			mu.Lock()
			pendingAtSend = append(pendingAtSend, st.SyncPending())
			mu.Unlock()
			return c.stream.Send(f)
		}
	})
	if _, err := h.current().Enqueue(store.WithDeferredSync(context.Background()), Outgoing{Message: reject(2), ExpiresAtUnixMilli: 2_000_000}); err != nil {
		t.Fatal(err)
	}
	if !st.SyncPending() {
		t.Fatal("the deferred enqueue left nothing pending; the test proves nothing")
	}
	c, _ := h.bind(t)
	if f := c.recvSkippingKeepalive(); f.GetReject() == nil {
		t.Fatalf("first business frame = %v, want the reject", f)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(pendingAtSend) == 0 {
		t.Fatal("nothing was sent")
	}
	for i, p := range pendingAtSend {
		if p {
			t.Fatalf("send %d went out with deferred writes not yet synced", i)
		}
	}
}
