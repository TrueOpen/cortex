package daemon

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/TrueOpen/wire/auditmaterial"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

// TestMeasureTextAuditMaterialPerToken builds the V1 audit material of every
// text task a stopped cortex recorded and logs its size against the task's
// generated token count (C4 code audit round 3 R2). It runs only with
// C4_MEASURE_TEXT_NODE=<cortex state dir holding store/ and evidence/>.
func TestMeasureTextAuditMaterialPerToken(t *testing.T) {
	dir := os.Getenv("C4_MEASURE_TEXT_NODE")
	if dir == "" {
		t.Skip("C4_MEASURE_TEXT_NODE not set")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ev, err := evidence.NewStore(filepath.Join(dir, "evidence"), &evidence.LayoutStoreIndex{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	src := auditMaterialSource{evidence: ev, store: st}
	_, records, err := layout.ListInferRecords(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range records {
		raw, err := hex.DecodeString(rec.TaskID)
		if err != nil || len(raw) != 32 {
			continue
		}
		var id [32]byte
		copy(id[:], raw)
		tokens := uint64(0)
		if recs, err := layout.DispatchRecordsForTask(ctx, st, layout.StoredHash(id)); err == nil {
			for _, d := range recs {
				var r builderclient.SignedInferReceipt
				if len(d.Receipt) > 0 && json.Unmarshal(d.Receipt, &r) == nil {
					tokens = r.GeneratedTokenCount
				}
			}
		}
		bundle, err := src.Bundle(ctx, auditmat.TaskRef{TaskID: id})
		if err != nil {
			t.Logf("C4_TEXT_MEASURE task=%s error=%v", rec.TaskID, err)
			continue
		}
		plain, input := 0, 0
		for _, f := range bundle.Files {
			plain += len(f.Data)
			if f.Name == auditmaterial.InputName {
				input = len(f.Data)
			}
		}
		packed, err := auditmaterial.Pack(bundle)
		if err != nil {
			t.Fatal(err)
		}
		perToken := 0.0
		if tokens > 0 {
			perToken = float64(plain-input) / float64(tokens)
		}
		t.Logf("C4_TEXT_MEASURE task=%s tokens=%d input=%d plain=%d packed=%d plain_per_token_excl_input=%.1f files=%d",
			rec.TaskID, tokens, input, plain, len(packed), perToken, len(bundle.Files))
	}
}
