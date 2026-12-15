package evidence_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/store"
)

func TestStoreWriteBatchPersistsAndIndexesAtomically(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ev, err := evidence.NewStore(t.TempDir(), db)
	if err != nil {
		t.Fatal(err)
	}
	taskHash := codec.HashBytes([]byte("batch-task-hash"))
	const batchSize = 8
	reqs := make([]evidence.WriteRequest, batchSize)
	for i := 0; i < batchSize; i++ {
		reqs[i] = evidence.WriteRequest{
			TaskHash:  taskHash,
			SessionID: "sess-1",
			TaskID:    "task-1",
			Kind:      fmt.Sprintf("worker-output-frame:%020d", i),
			Data:      []byte(fmt.Sprintf(`{"seq":%d,"text":"frame-%d"}`, i, i)),
		}
	}

	refs, err := ev.WriteBatch(ctx, reqs)
	if err != nil {
		t.Fatalf("WriteBatch: %v", err)
	}
	if len(refs) != batchSize {
		t.Fatalf("len(refs) = %d, want %d", len(refs), batchSize)
	}
	for i, req := range reqs {
		got, err := ev.ReadTaskKind(ctx, taskHash, req.Kind)
		if err != nil {
			t.Fatalf("ReadTaskKind(%s): %v", req.Kind, err)
		}
		if !bytes.Equal(got, req.Data) {
			t.Fatalf("frame %d bytes = %q, want %q", i, got, req.Data)
		}
	}
	if err := ev.VerifyTaskObjects(ctx, taskHash); err != nil {
		t.Fatalf("VerifyTaskObjects: %v", err)
	}

	// Idempotent replay of identical bytes must succeed.
	if _, err := ev.WriteBatch(ctx, reqs); err != nil {
		t.Fatalf("idempotent WriteBatch: %v", err)
	}

	// Conflicting content under an already-bound kind must fail closed with ErrLocalArtifactConflict.
	conflict := append([]evidence.WriteRequest(nil), reqs[:2]...)
	conflict[1].Data = []byte(`{"seq":1,"text":"tampered"}`)
	if _, err := ev.WriteBatch(ctx, conflict); !errors.Is(err, evidence.ErrLocalArtifactConflict) {
		t.Fatalf("conflicting WriteBatch err = %v, want ErrLocalArtifactConflict", err)
	}
}
