package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

// Writes under WithDeferredSync behave like any other write (visible at once,
// atomic, read-your-writes) and only skip their own WAL sync; SyncWAL makes
// them durable and is a no-op when nothing is pending.
func TestDeferredSyncWritesAreVisibleAndSyncWALClearsThem(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "cortex.kv")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	dctx := WithDeferredSync(ctx)
	if err := s.PutRaw(dctx, []byte("a"), []byte("1")); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyBatch(dctx, func(b *Batch) error { return b.Set([]byte("b"), []byte("2")) }); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetRaw(ctx, []byte("b")); err != nil || string(got) != "2" {
		t.Fatalf("deferred batch not visible: %q %v", got, err)
	}
	if !s.unsynced {
		t.Fatal("a deferred write did not mark the WAL unsynced")
	}
	if err := s.SyncWAL(ctx); err != nil {
		t.Fatal(err)
	}
	if s.unsynced {
		t.Fatal("SyncWAL left the WAL marked unsynced")
	}
	if err := s.SyncWAL(ctx); err != nil {
		t.Fatalf("SyncWAL with nothing pending = %v", err)
	}
	// A synced write also clears the mark: it syncs the WAL up to itself.
	if err := s.PutRaw(dctx, []byte("c"), []byte("3")); err != nil {
		t.Fatal(err)
	}
	if err := s.PutRaw(ctx, []byte("d"), []byte("4")); err != nil {
		t.Fatal(err)
	}
	if s.unsynced {
		t.Fatal("a synced write left the WAL marked unsynced")
	}
	// WithoutDeferredSync restores synced writes under a deferred context.
	if err := s.PutRaw(WithoutDeferredSync(dctx), []byte("e"), []byte("5")); err != nil {
		t.Fatal(err)
	}
	if s.unsynced {
		t.Fatal("WithoutDeferredSync still deferred the sync")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	for _, k := range []string{"a", "b", "c", "d", "e"} {
		if _, err := reopened.GetRaw(ctx, []byte(k)); err != nil {
			t.Fatalf("key %s lost across reopen: %v", k, err)
		}
	}
	if err := reopened.SyncWAL(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestSyncWALOnAClosedStore(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "cortex.kv"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncWAL(ctx); !errors.Is(err, ErrClosed) {
		t.Fatalf("SyncWAL on a closed store = %v, want ErrClosed", err)
	}
}
