package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

// S2: the material of an image task is the order input, the delivered file
// whose SHA-256 is the receipt's output_hash, and the step checker's opening;
// the sealed bundle passes the five checks against the order input hash and
// the output hash.
func TestAuditMaterialSourceBuildsACheckableDiffusionBundle(t *testing.T) {
	ctx := context.Background()
	h := newDiffusionDaemonHarness(t)
	h.generate(t)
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
	raw, _ := hex.DecodeString(h.f.taskID)
	copy(taskID[:], raw)
	taskHash := layout.StoredHash(codec.HashBytes([]byte("diffusion task hash")))
	if err := layout.InferAssignmentBatch(ctx, st, taskHash,
		layout.TaskRecord{AcceptedInputHash: layout.StoredHash(codec.HashBytes(h.f.input)), BuilderOperatorAddress: "trueopen1builder"},
		layout.InferRecord{TaskID: h.f.taskID, Stage: layout.StageSucceeded, OutputDigest: layout.StoredHash(codec.HashBytes(h.f.file))},
	); err != nil {
		t.Fatal(err)
	}
	src := auditMaterialSource{evidence: ev, store: st, diffusion: h.worker}
	bundle, err := src.Bundle(ctx, auditmat.TaskRef{TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Files) != 3 {
		t.Fatalf("bundle has %d files", len(bundle.Files))
	}
	if got, _ := bundle.Get(AuditMaterialOpeningName); string(got) != string(h.service.opening) {
		t.Fatal("the bundle's opening is not the committed one")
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
		InputSize: uint64(len(h.f.input)), InputHash: sha256.Sum256(h.f.input), OutputSize: uint64(len(h.f.file)), OutputHash: sha256.Sum256(h.f.file),
		MaxPlainBytes: 1 << 30})
	if !r.Passed() {
		t.Fatalf("diffusion bundle fails item %d: %v", r.Item, r.Err)
	}
	r.Bundle.Zero()

	// The opening the anchor path keeps on disk is used without asking the
	// service again.
	if err := writeFileAtomic(filepath.Join(h.worker.cfg.StateDir, "openings", h.f.taskID+".ivo"), h.service.opening); err != nil {
		t.Fatal(err)
	}
	openings := h.service.openings
	if _, err := src.Bundle(ctx, auditmat.TaskRef{TaskID: taskID}); err != nil || h.service.openings != openings {
		t.Fatalf("second build: %v (service asked %d times)", err, h.service.openings-openings)
	}

	// A local record that disagrees with the delivered file is refused.
	st2, err := store.Open(ctx, filepath.Join(dir, "store2"))
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if err := layout.InferAssignmentBatch(ctx, st2, taskHash,
		layout.TaskRecord{AcceptedInputHash: layout.StoredHash(codec.HashBytes(h.f.input))},
		layout.InferRecord{TaskID: h.f.taskID, Stage: layout.StageSucceeded, OutputDigest: layout.StoredHash(codec.HashBytes([]byte("another file")))},
	); err != nil {
		t.Fatal(err)
	}
	if _, err := (auditMaterialSource{evidence: ev, store: st2, diffusion: h.worker}).Bundle(ctx, auditmat.TaskRef{TaskID: taskID}); err == nil {
		t.Fatal("a file that is not the recorded output was packaged")
	}

	// A task the diffusion worker never recorded is a text task.
	var other [32]byte
	other[0] = 9
	if _, err := src.Bundle(ctx, auditmat.TaskRef{TaskID: other}); err == nil || errors.Is(err, auditmat.ErrUnsupportedProfile) {
		t.Fatalf("unknown task: %v", err)
	}
}

// The ADR-0047 (MM7) entries stay unsupported; image, video and plain speech
// generation entries are supported.
func TestDiffusionAuditMaterialSupport(t *testing.T) {
	supported := []imgvid.Entry{
		{Kind: "image"},
		{Kind: "video"},
		{Kind: imgvid.KindSpeech, Speech: &imgvid.SpeechEntry{}},
	}
	for _, e := range supported {
		if err := diffusionAuditMaterialSupported(e); err != nil {
			t.Errorf("%+v: %v", e, err)
		}
	}
	unsupported := []imgvid.Entry{
		{Kind: "video", Profile: "ivc4"},
		{Kind: imgvid.KindSpeech, Transcribe: &imgvid.TranscribeEntry{}},
		{Kind: imgvid.KindSpeech, Speech: &imgvid.SpeechEntry{Input: imgvid.SpeechInputQwenCloneCAS}},
	}
	for _, e := range unsupported {
		if err := diffusionAuditMaterialSupported(e); !errors.Is(err, auditmat.ErrUnsupportedProfile) {
			t.Errorf("%+v: %v", e, err)
		}
	}
}

// N3: with the audit material plane on, a Profile whose material this node
// cannot build is left out of the handraise and refused at the offer, whatever
// the chain's per-model support flag says.
func TestAuditMaterialPackagingProblem(t *testing.T) {
	h := newDiffusionDaemonHarness(t)
	image := chainclient.CurrentModelProfileSnapshot{Profile: h.f.profile(h.f.registration)}
	if err := auditMaterialPackagingProblem(h.worker, image); err != nil {
		t.Fatalf("image profile of a configured entry: %v", err)
	}
	text := chainclient.CurrentModelProfileSnapshot{Profile: chainclient.CurrentProfileSnapshot{RuntimeClass: chainclient.RuntimeClassCausalLMPrefillLogprobs}}
	if err := auditMaterialPackagingProblem(nil, text); err != nil {
		t.Fatalf("plain text profile: %v", err)
	}
	anchored := text
	anchored.Profile.VerificationProfile.EvidenceSchema.RequiredInferEvidence = []chainclient.CurrentInferEvidenceRequirementSnapshot{{
		EvidenceKind: int32(nodewire.EvidenceKindWorkerAnchorOpening), CommitmentSchemaVersion: 1,
	}}
	transcribe := chainclient.CurrentModelProfileSnapshot{Profile: h.f.profile(h.f.registration)}
	transcribe.Profile.RuntimeClass = chainclient.RuntimeClassSpeechTranscribeV1
	unknown := chainclient.CurrentModelProfileSnapshot{Profile: h.f.profile(strings.Repeat("ab", 32))}
	for name, c := range map[string]struct {
		d *DiffusionWorker
		p chainclient.CurrentModelProfileSnapshot
	}{
		"text profile with the anchor opening":   {nil, anchored},
		"image profile without a diffusion side": {nil, image},
		"transcription profile":                  {h.worker, transcribe},
		"entry not in the pinned registry":       {h.worker, unknown},
	} {
		if err := auditMaterialPackagingProblem(c.d, c.p); !errors.Is(err, auditmat.ErrUnsupportedProfile) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// N3: the material of a sampled diffusion task is kept from its first build
// until the task's keys are destroyed, so that neither the step checker
// service's retention nor the diffusion record TTL can take it away before
// the audit ends.
func TestDiffusionAuditMaterialIsKeptUntilReleased(t *testing.T) {
	ctx := context.Background()
	h := newDiffusionDaemonHarness(t)
	h.generate(t)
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
	raw, _ := hex.DecodeString(h.f.taskID)
	copy(taskID[:], raw)
	src := auditMaterialSource{evidence: ev, store: st, diffusion: h.worker}
	first, err := src.Bundle(ctx, auditmat.TaskRef{TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	if !h.worker.hasV1Snapshot(h.f.taskID) {
		t.Fatal("the built material was not kept")
	}

	// The step checker service is gone and the record TTL has passed: the
	// record stays, and the material is still built, from the kept copy.
	original := h.worker.cfg.Service
	h.worker.cfg.Service = &imgvid.Service{BaseURL: "http://127.0.0.1:1"}
	h.worker.cfg.RecordTTL = time.Nanosecond
	record, err := h.worker.tasks.get(h.f.taskID)
	if err != nil {
		t.Fatal(err)
	}
	record.RecordedAt = record.RecordedAt.Add(-time.Hour)
	if err := h.worker.stepTask(ctx, record); err != nil {
		t.Fatal(err)
	}
	if _, err := h.worker.tasks.get(h.f.taskID); err != nil {
		t.Fatalf("record dropped while its V1 material is kept: %v", err)
	}
	if err := h.worker.tasks.remove(h.f.taskID); err != nil {
		t.Fatal(err)
	}
	again, err := src.Bundle(ctx, auditmat.TaskRef{TaskID: taskID})
	if err != nil {
		t.Fatalf("build from the kept copy: %v", err)
	}
	for i := range first.Files {
		if first.Files[i].Name != again.Files[i].Name || string(first.Files[i].Data) != string(again.Files[i].Data) {
			t.Fatalf("file %s differs", first.Files[i].Name)
		}
	}

	// A damaged copy is not used.
	snap, _ := h.worker.v1SnapshotDir(h.f.taskID)
	if err := os.WriteFile(filepath.Join(snap, "file"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := h.worker.v1Snapshot(h.f.taskID); ok {
		t.Fatal("a damaged copy was used")
	}
	if h.worker.hasV1Snapshot(h.f.taskID) {
		t.Fatal("a damaged copy was kept")
	}

	// Release drops it.
	h.worker.cfg.Service = original
	if _, err := h.worker.tasks.get(h.f.taskID); err == nil {
		t.Fatal("record unexpectedly back")
	}
	if err := src.Release(taskID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(snap); !os.IsNotExist(err) {
		t.Fatalf("kept material not released: %v", err)
	}
}

// N5: with the plane on, an accepted order holds room for its material in the
// key directory; an order whose room does not fit is refused NO_CAPACITY and
// its lease goes back.
func TestDispatchOfferHoldsRoomForTheAuditMaterial(t *testing.T) {
	ctx := context.Background()
	for _, fits := range []bool{true, false} {
		keys, err := auditmat.OpenKeyStoreWithLimits(t.TempDir(), true, auditmat.Limits{MaxBytes: 1 << 30, MaxTasks: 100})
		if err != nil {
			t.Fatal(err)
		}
		if !fits {
			if err := keys.Reserve([32]byte{9}, (1<<30)-(1<<10), 1<<40); err != nil {
				t.Fatal(err)
			}
		}
		room := &AuditMaterialRoom{}
		room.Bind(keys)
		x := newDispatchHarness(t, 4, func(c *DispatcherConfig) {
			c.AuditMaterial, c.MaterialRoom, c.MaterialReservationGraceBlocks = true, room, 100
		})
		if err := x.handle(ctx); err != nil {
			t.Fatal(err)
		}
		rec := x.record(t)
		u := keys.Usage()
		if fits {
			if rec.RejectClass != "" || u.Reservations != 1 || u.Reserved < materialFixedBytes {
				t.Fatalf("accepted order: reject %q, usage %+v", rec.RejectClass, u)
			}
			continue
		}
		if rec.RejectClass != classMaterialRoom || u.Reservations != 1 {
			t.Fatalf("order without room: reject %q, usage %+v", rec.RejectClass, u)
		}
		if free, _ := x.leases.FreeSlots(); free != 4 {
			t.Fatalf("lease kept by a refused order: %d free", free)
		}
	}
}

func TestAuditMaterialReservationBounds(t *testing.T) {
	if got := auditMaterialReservation(1000, 100, false); got != materialFixedBytes+1000+100*textMaterialBytesPerToken {
		t.Fatalf("text: %d", got)
	}
	if got := auditMaterialReservation(10, 1, true); got != auditMaterialEnvelopeCap {
		t.Fatalf("diffusion: %d", got)
	}
	if got := auditMaterialReservation(1<<40, 1<<40, false); got != auditMaterialEnvelopeCap {
		t.Fatalf("text cap: %d", got)
	}
	if got := auditMaterialEnvelopeBound(8 << 20); got != int64(8<<20)+3*16+materialFixedBytes {
		t.Fatalf("delivered bound: %d", got)
	}
	if got := auditMaterialEnvelopeBound(1 << 40); got != auditMaterialEnvelopeCap {
		t.Fatalf("delivered cap: %d", got)
	}
}
