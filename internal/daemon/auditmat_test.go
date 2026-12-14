package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"

	"github.com/TrueOpen/wire/auditmaterial"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/evidencebundle"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

// The bundle source reads exactly what the Worker kept for a text task and the
// result passes the Builder's five checks for the order input and the output.
func TestAuditMaterialSourceBuildsACheckableTextBundle(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ev, err := evidence.NewStore(filepath.Join(dir, "artifacts"), &evidence.LayoutStoreIndex{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	var taskID [32]byte
	for i := range taskID {
		taskID[i] = 0x5a
	}
	taskHash := layout.StoredHash(codec.HashBytes([]byte("task hash")))
	ticket := layout.StoredHash(codec.HashBytes([]byte("ticket")))
	input, output := []byte("the order input"), []byte("the generated text")
	if err := layout.InferAssignmentBatch(ctx, st, taskHash,
		layout.TaskRecord{AcceptedInputHash: layout.StoredHash(codec.HashBytes(input)), BuilderOperatorAddress: "trueopen1builder"},
		layout.InferRecord{TaskID: hex.EncodeToString(taskID[:]), DispatchTicketHash: ticket, Stage: layout.StageSucceeded, OutputDigest: layout.StoredHash(codec.HashBytes(output))},
	); err != nil {
		t.Fatal(err)
	}
	scope := codec.Hash(layout.DispatchEvidenceScope(taskHash, ticket))
	if _, err := ev.Write(ctx, evidence.WriteRequest{TaskHash: codec.Hash(taskHash), TaskID: hex.EncodeToString(taskID[:]), Kind: string(layout.ArtifactTaskInput), Data: input}); err != nil {
		t.Fatal(err)
	}
	if _, err := ev.Write(ctx, evidence.WriteRequest{TaskHash: scope, TaskID: hex.EncodeToString(taskID[:]), Kind: "worker-output", Data: output}); err != nil {
		t.Fatal(err)
	}
	hash := hex.EncodeToString(bytes.Repeat([]byte{7}, 32))
	operator := "trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz"
	publish := func(id evidence.BundleID, kind string, arts map[string][]byte, order []string) {
		m := evidencebundle.Manifest{ChainID: "c", EvidenceKind: kind, EvidenceSchemaHash: hash, Version: 1, ProducerKind: "WORKER",
			ProducerOperator: operator, TaskHash: hash, TaskID: hex.EncodeToString(taskID[:]), VerifyRound: 1}
		var data [][]byte
		for _, name := range order {
			m.Artifacts = append(m.Artifacts, evidencebundle.NewArtifact(name, arts[name]))
			data = append(data, arts[name])
		}
		raw, err := m.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ev.PublishBundle(ctx, evidence.BundleRequest{ID: id, Manifest: raw, Artifacts: data}); err != nil {
			t.Fatal(err)
		}
	}
	publish(evidence.WorkerTokenBundle(scope), evidencebundle.KindWorkerTokenOpening,
		map[string][]byte{"generated_token_ids": {1, 2}, "generation_params": []byte("{}"), "input_token_ids": {3}},
		[]string{"generated_token_ids", "generation_params", "input_token_ids"})
	publish(evidence.WorkerValueBundle(scope), evidencebundle.KindWorkerValueOpening,
		map[string][]byte{"worker_values": {9, 9, 9}}, []string{"worker_values"})

	src := auditMaterialSource{evidence: ev, store: st}
	bundle, err := src.Bundle(ctx, auditmat.TaskRef{TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"input.bin", "output.bin", "evidence-token.manifest", "evidence-token-generated_token_ids",
		"evidence-token-generation_params", "evidence-token-input_token_ids", "evidence-value.manifest", "evidence-value-worker_values"} {
		if _, ok := bundle.Get(name); !ok {
			t.Fatalf("bundle lacks %s", name)
		}
	}
	packed, err := auditmaterial.Pack(bundle)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := auditmaterial.NewKey()
	env, err := auditmaterial.Seal("c", taskID, key, packed)
	if err != nil {
		t.Fatal(err)
	}
	r := auditmaterial.CheckEnvelope(env, key, auditmaterial.Facts{ChainID: "c", TaskID: taskID, EnvelopeSize: uint64(len(env)), EnvelopeHash: sha256.Sum256(env),
		InputSize: uint64(len(input)), InputHash: sha256.Sum256(input), OutputSize: uint64(len(output)), OutputHash: sha256.Sum256(output), MaxPlainBytes: 1 << 20})
	if !r.Passed() {
		t.Fatalf("source bundle fails item %d: %v", r.Item, r.Err)
	}

	// A profile with the anchor opening is refused rather than half-built.
	publish(evidence.WorkerAnchorBundle(scope), evidencebundle.KindWorkerAnchorOpening, map[string][]byte{"anchor_commit": {5}}, []string{"anchor_commit"})
	if _, err := src.Bundle(ctx, auditmat.TaskRef{TaskID: taskID}); !errors.Is(err, auditmat.ErrUnsupportedProfile) {
		t.Fatalf("anchor profile: %v", err)
	}
}
