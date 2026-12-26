package daemon

import (
	"context"
	"testing"

	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

func TestDispatchLeasesBoundCapacityAndAnswerFreeSlots(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	l, err := NewDispatchLeases(ctx, st, 2)
	if err != nil {
		t.Fatal(err)
	}
	lease := func(b byte) layout.WorkerLease {
		return layout.WorkerLease{TicketHash: layout.StoredHash{b}, TaskID: layout.StoredHash{b}, Builder: hrBuilderA, ExpiryHeight: 9}
	}
	free := func(l *DispatchLeases, want uint32) {
		t.Helper()
		if n, ok := l.FreeSlots(); !ok || n != want {
			t.Fatalf("free = %d %v, want %d", n, ok, want)
		}
	}
	free(l, 2)
	for _, b := range []byte{1, 1} {
		if ok, err := l.Acquire(ctx, lease(b)); err != nil || !ok {
			t.Fatalf("acquire %d = %v, %v", b, ok, err)
		}
	}
	free(l, 1)
	if ok, err := l.Acquire(ctx, lease(2)); err != nil || !ok {
		t.Fatal("second ticket fits")
	}
	free(l, 0)
	if ok, err := l.Acquire(ctx, lease(3)); err != nil || ok {
		t.Fatal("capacity is 2")
	}
	reopened, err := NewDispatchLeases(ctx, st, 2)
	if err != nil {
		t.Fatal(err)
	}
	free(reopened, 0)
	if released, err := reopened.Release(ctx, layout.StoredHash{1}); err != nil || !released {
		t.Fatal("release 1")
	}
	free(reopened, 1)
	if released, err := reopened.Release(ctx, layout.StoredHash{1}); err != nil || released {
		t.Fatal("a second release is a no-op")
	}
	local := &fakeHandraiseLocal{ready: true, free: 9, freeOK: true}
	wrapped := WithLeaseSlots(local, reopened)
	if n, ok := wrapped.FreeSlots(ctx); !ok || n != 1 {
		t.Fatalf("wrapped free = %d %v, want the ledger's 1", n, ok)
	}
	local.with(func(f *fakeHandraiseLocal) { f.freeOK = false })
	if _, ok := wrapped.FreeSlots(ctx); ok {
		t.Fatal("a runtime that is not ready offers no slot (H3)")
	}
	if _, err := NewDispatchLeases(ctx, st, 0); err == nil {
		t.Fatal("capacity 0 is refused")
	}
}

// The production base, not a fake: a ready runtime must let the ledger answer,
// or every standing handraise carries free_slot_count 0 and no order is ever
// admitted (#92). A runtime that is not ready still offers nothing (H3).
func TestRuntimeHandraiseLocalLetsTheLedgerAnswerFreeSlots(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	leases, err := NewDispatchLeases(ctx, st, 4)
	if err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{}
	local := WithLeaseSlots(rt.HandraiseLocal(), leases)
	if n, ok := local.FreeSlots(ctx); ok || n != 0 {
		t.Fatalf("not ready: free = %d %v, want 0 false", n, ok)
	}
	rt.lastReady.Store(true)
	if n, ok := local.FreeSlots(ctx); !ok || n != 4 {
		t.Fatalf("ready: free = %d %v, want the ledger's capacity 4", n, ok)
	}
	if ok, err := leases.Acquire(ctx, layout.WorkerLease{TicketHash: layout.StoredHash{1}, TaskID: layout.StoredHash{1}, Builder: hrBuilderA, ExpiryHeight: 9}); err != nil || !ok {
		t.Fatalf("acquire = %v, %v", ok, err)
	}
	if n, ok := local.FreeSlots(ctx); !ok || n != 3 {
		t.Fatalf("ready with one lease: free = %d %v, want 3", n, ok)
	}
}

// A finishing lease gives its slot back to FreeSlots, the finishing bound
// holds, and a reopened ledger (a restart) counts every lease against
// capacity again.
func TestDispatchLeasesFinishingFreesTheSlot(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	lease := func(b byte) layout.WorkerLease {
		return layout.WorkerLease{TicketHash: layout.StoredHash{b}, TaskID: layout.StoredHash{0xf0, b}, Builder: hrBuilderA, ExpiryHeight: 9}
	}
	free := func(l *DispatchLeases, want uint32) {
		t.Helper()
		if n, ok := l.FreeSlots(); !ok || n != want {
			t.Fatalf("free = %d %v, want %d", n, ok, want)
		}
	}
	off, err := NewDispatchLeases(ctx, st, 1)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := off.Acquire(ctx, lease(1)); err != nil || !ok {
		t.Fatal("acquire 1")
	}
	if marked, err := off.MarkFinishing(ctx, layout.StoredHash{1}, layout.StoredHash{0xf0, 1}); err != nil || marked {
		t.Fatalf("a ledger without a finishing bound marked: %v, %v", marked, err)
	}
	free(off, 0)

	l, err := NewDispatchLeasesWithFinishing(ctx, st, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	free(l, 0)
	if marked, err := l.MarkFinishing(ctx, layout.StoredHash{1}, layout.StoredHash{0xf0, 1}); err != nil || !marked {
		t.Fatalf("mark 1 = %v, %v", marked, err)
	}
	free(l, 1)
	if n, limit := l.Finishing(); n != 1 || limit != 1 {
		t.Fatalf("finishing = %d of %d", n, limit)
	}
	if ok, err := l.Acquire(ctx, lease(2)); err != nil || !ok {
		t.Fatal("the slot a finishing lease left takes the next order")
	}
	free(l, 0)
	if marked, err := l.MarkFinishing(ctx, layout.StoredHash{2}, layout.StoredHash{0xf0, 2}); err != nil || marked {
		t.Fatalf("mark over the finishing bound = %v, %v", marked, err)
	}
	free(l, 0)
	if ok, err := l.Acquire(ctx, lease(3)); err != nil || ok {
		t.Fatal("a full finishing bound must leave the order on its slot")
	}
	if released, err := l.Release(ctx, layout.StoredHash{1}); err != nil || !released {
		t.Fatal("release the finishing lease")
	}
	if n, _ := l.Finishing(); n != 0 {
		t.Fatalf("finishing after release = %d", n)
	}
	free(l, 0)
	if marked, err := l.MarkFinishing(ctx, layout.StoredHash{2}, layout.StoredHash{0xf0, 2}); err != nil || !marked {
		t.Fatalf("mark 2 once there is room = %v, %v", marked, err)
	}
	free(l, 1)
	// A restart: the held deliveries are gone, so lease 2 holds its slot again.
	reopened, err := NewDispatchLeasesWithFinishing(ctx, st, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	free(reopened, 0)
	if n, _ := reopened.Finishing(); n != 0 {
		t.Fatalf("finishing after a restart = %d", n)
	}
}
