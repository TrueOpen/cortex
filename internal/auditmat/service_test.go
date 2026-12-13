package auditmat

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/TrueOpen/wire/auditmaterial"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/cosmos/btcutil/bech32"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/dispatchwire"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	"github.com/TrueOpen/cortex/proto/nexus/v1/nexusv1connect"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

const testChain = "trueopen-test-1"

func addr(t *testing.T, fill byte) string {
	t.Helper()
	raw := make([]byte, 20)
	for i := range raw {
		raw[i] = fill
	}
	conv, err := bech32.ConvertBits(raw, 8, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	s, err := bech32.Encode("trueopen", conv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// ---- fake chain ----

type fakeChain struct {
	mu       sync.Mutex
	head     uint64
	views    map[[32]byte]*taskv1.V1AuditMaterialViewV1
	keys     map[string]ServiceKey
	builders map[[32]byte][]string
}

func (c *fakeChain) Height(context.Context) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.head, nil
}

func (c *fakeChain) AuditMaterial(_ context.Context, id [32]byte) (*taskv1.V1AuditMaterialViewV1, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.views[id]
	if !ok {
		return nil, ErrNotFound
	}
	return proto.Clone(v).(*taskv1.V1AuditMaterialViewV1), nil
}

func (c *fakeChain) ServiceKey(_ context.Context, role, op string) (ServiceKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k, ok := c.keys[role+"/"+op]
	if !ok {
		return ServiceKey{}, ErrNotFound
	}
	return k, nil
}

func (c *fakeChain) TaskBuilders(_ context.Context, id [32]byte) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.builders[id], nil
}

func (c *fakeChain) material(id [32]byte, f func(*taskv1.MaterialLockState)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f(c.views[id].Material)
}

// ---- fake source, rescuer ----

type fakeSource struct{ bundle auditmaterial.Bundle }

func (s fakeSource) Bundle(context.Context, TaskRef) (auditmaterial.Bundle, error) {
	files := make([]auditmaterial.File, len(s.bundle.Files))
	for i, f := range s.bundle.Files {
		files[i] = auditmaterial.File{Name: f.Name, Data: append([]byte(nil), f.Data...)}
	}
	return auditmaterial.Bundle{Files: files}, nil
}

type fakeRescuer struct {
	mu   sync.Mutex
	sent []*taskv1.MsgSubmitSignedMaterialReceipt
}

func (r *fakeRescuer) SubmitSignedMaterialReceipt(_ context.Context, _ [32]byte, m *taskv1.MsgSubmitSignedMaterialReceipt) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, m)
	return nil
}

func (r *fakeRescuer) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sent)
}

// ---- fake Builder: AuditMaterialService + a presigned-PUT stand-in ----

type fakeBuilder struct {
	t        *testing.T
	operator string
	priv     *secp256k1.PrivateKey
	nonce    uint64
	chain    *fakeChain
	facts    func([32]byte) auditmaterial.Facts
	srv      *httptest.Server
	workerPK []byte

	mu       sync.Mutex
	tickets  map[string]*nexusv1.AuditUploadTicketRequestV1
	objects  map[string][]byte
	puts     int
	confirms int
	// mutate lets a test tamper with the receipt before it is signed;
	// resign false leaves a bad signature.
	mutate    func(*taskv1.SignedMaterialReceiptV1)
	badSig    bool
	failItem  uint32
	hintDelta int64
}

func (b *fakeBuilder) verifyWorker(msg proto.Message, sig []byte) error {
	d, err := dispatchwire.Digest(msg)
	if err != nil {
		return err
	}
	return dispatch.VerifyDigestSignature(b.workerPK, d[:], sig)
}

func (b *fakeBuilder) IssueAuditUploadTicket(_ context.Context, req *connect.Request[nexusv1.AuditUploadTicketRequestV1]) (*connect.Response[nexusv1.AuditUploadTicketResponseV1], error) {
	if err := b.verifyWorker(req.Msg, req.Msg.GetServiceSignature()); err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	b.mu.Lock()
	b.tickets[fmt.Sprintf("%x", nonce)] = proto.Clone(req.Msg).(*nexusv1.AuditUploadTicketRequestV1)
	b.mu.Unlock()
	return connect.NewResponse(&nexusv1.AuditUploadTicketResponseV1{
		UploadNonce: nonce, PutUrl: b.srv.URL + "/put/" + fmt.Sprintf("%x", nonce),
		RequiredHeaders: []*nexusv1.AuditHeaderV1{{Name: "If-None-Match", Value: "*"}, {Name: "Content-Length", Value: fmt.Sprint(req.Msg.GetBundleSizeBytes())}},
		DcId:            "eu-ams-dc1",
	}), nil
}

func (b *fakeBuilder) ConfirmAuditMaterialUpload(_ context.Context, req *connect.Request[nexusv1.AuditUploadConfirmRequestV1]) (*connect.Response[nexusv1.AuditUploadConfirmResponseV1], error) {
	if err := b.verifyWorker(req.Msg, req.Msg.GetServiceSignature()); err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}
	b.mu.Lock()
	b.confirms++
	id := fmt.Sprintf("%x", req.Msg.GetUploadNonce())
	ticket, obj := b.tickets[id], b.objects[id]
	delete(b.tickets, id)
	b.mu.Unlock()
	if ticket == nil || obj == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no upload"))
	}
	key, err := auditmaterial.KeyFromBytes(req.Msg.GetAuditKey())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	var task [32]byte
	copy(task[:], ticket.GetTaskId())
	facts := b.facts(task)
	facts.EnvelopeSize = ticket.GetBundleSizeBytes()
	copy(facts.EnvelopeHash[:], ticket.GetBundleCipherSha256())
	if r := auditmaterial.CheckEnvelope(obj, key, facts); !r.Passed() {
		return connect.NewResponse(&nexusv1.AuditUploadConfirmResponseV1{FailedCheckItem: r.Item}), nil
	}
	if b.failItem != 0 {
		return connect.NewResponse(&nexusv1.AuditUploadConfirmResponseV1{FailedCheckItem: b.failItem}), nil
	}
	head, _ := b.chain.Height(context.Background())
	fp := auditmaterial.Fingerprint(testChain, task, key)
	r := &taskv1.SignedMaterialReceiptV1{
		SchemaVersion: 1, ChainId: testChain, TaskId: task[:], MaterialBundleHash: ticket.GetBundleCipherSha256(),
		MaterialSizeBytes: ticket.GetBundleSizeBytes(), DcId: "eu-ams-dc1", ReceivedHeightHint: uint64(int64(head) + b.hintDelta),
		BuilderUnixMs: 1, IsReupload: ticket.GetIsReupload(), BuilderOperatorAddress: b.operator,
		ServiceAuthorizationNonce: b.nonce, LockedVersionId: "v-1", AuditKeyFingerprint: fp[:],
	}
	if b.mutate != nil {
		b.mutate(r)
	}
	d, err := dispatchwire.Digest(r)
	if err != nil {
		return nil, err
	}
	r.BuilderServiceSignature = dispatch.SignDigest(b.priv, d)
	if b.badSig {
		r.BuilderServiceSignature[5] ^= 1
	}
	return connect.NewResponse(&nexusv1.AuditUploadConfirmResponseV1{Receipt: r}), nil
}

func (b *fakeBuilder) GetAuditDownloadURL(context.Context, *connect.Request[nexusv1.AuditDownloadRequestV1]) (*connect.Response[nexusv1.AuditDownloadResponseV1], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("not in this test"))
}

func (b *fakeBuilder) handlePut(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/put/")
	b.mu.Lock()
	defer b.mu.Unlock()
	ticket := b.tickets[id]
	if r.Method != http.MethodPut || ticket == nil || r.Header.Get("If-None-Match") != "*" || r.ContentLength != int64(ticket.GetBundleSizeBytes()) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if _, exists := b.objects[id]; exists {
		w.WriteHeader(http.StatusPreconditionFailed)
		return
	}
	body, _ := io.ReadAll(r.Body)
	if sum := sha256.Sum256(body); string(sum[:]) != string(ticket.GetBundleCipherSha256()) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	b.objects[id] = body
	b.puts++
	w.WriteHeader(http.StatusOK)
}

func (b *fakeBuilder) AuditMaterialClient(context.Context, string) (nexusv1connect.AuditMaterialServiceClient, error) {
	return nexusv1connect.NewAuditMaterialServiceClient(b.srv.Client(), b.srv.URL), nil
}

func (b *fakeBuilder) counts() (int, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.puts, b.confirms
}

// ---- fixture ----

type fixture struct {
	t       *testing.T
	svc     *Service
	chain   *fakeChain
	builder *fakeBuilder
	rescuer *fakeRescuer
	keys    *KeyStore
	task    TaskRef
	now     time.Time
	worker  string
}

func bundleFiles() auditmaterial.Bundle {
	return auditmaterial.Bundle{Files: []auditmaterial.File{
		{Name: auditmaterial.InputName, Data: []byte("prompt bytes")},
		{Name: auditmaterial.OutputName, Data: []byte("generated text")},
		{Name: "evidence-token.manifest", Data: []byte("{}")},
	}}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	workerPriv, _ := secp256k1.GeneratePrivateKey()
	builderPriv, _ := secp256k1.GeneratePrivateKey()
	worker, builder := addr(t, 0x11), addr(t, 0x22)
	task := testTask(0x33)
	chain := &fakeChain{head: 100, views: map[[32]byte]*taskv1.V1AuditMaterialViewV1{}, keys: map[string]ServiceKey{
		"CORTEX/" + worker:   {Current: workerPriv.PubKey().SerializeCompressed(), CurrentNonce: 3, CurrentActive: true},
		"BUILDER/" + builder: {Current: builderPriv.PubKey().SerializeCompressed(), CurrentNonce: 9, CurrentActive: true},
	}, builders: map[[32]byte][]string{task: {builder}}}
	chain.views[task] = &taskv1.V1AuditMaterialViewV1{
		TaskId: task[:], AuditKnown: true, Sampled: true, DrawHeight: 90, Worker: worker, MaterialKnown: true,
		Material: &taskv1.MaterialLockState{TaskId: task[:], Worker: worker, Phase: taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_UPLOAD, DueHeight: 315},
	}
	content := bundleFiles()
	facts := func([32]byte) auditmaterial.Facts {
		in, _ := content.Get(auditmaterial.InputName)
		out, _ := content.Get(auditmaterial.OutputName)
		return auditmaterial.Facts{ChainID: testChain, TaskID: task, InputSize: uint64(len(in)), InputHash: sha256.Sum256(in),
			OutputSize: uint64(len(out)), OutputHash: sha256.Sum256(out), MaxPlainBytes: 1 << 20}
	}
	fb := &fakeBuilder{t: t, operator: builder, priv: builderPriv, nonce: 9, chain: chain, facts: facts, workerPK: workerPriv.PubKey().SerializeCompressed(),
		tickets: map[string]*nexusv1.AuditUploadTicketRequestV1{}, objects: map[string][]byte{}}
	mux := http.NewServeMux()
	path, handler := nexusv1connect.NewAuditMaterialServiceHandler(fb)
	mux.Handle(path, handler)
	mux.HandleFunc("/put/", fb.handlePut)
	fb.srv = httptest.NewServer(mux)
	t.Cleanup(fb.srv.Close)
	keys, err := OpenKeyStore(filepath.Join(t.TempDir(), "keys"), true)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, chain: chain, builder: fb, rescuer: &fakeRescuer{}, keys: keys, task: TaskRef{TaskID: task, Builder: builder}, now: time.Unix(1_765_000_000, 0), worker: worker}
	svc, err := New(Config{
		ChainID: testChain, WorkerOperator: worker, WorkerServiceAddress: addr(t, 0x12), Keys: keys, HTTP: fb.srv.Client(),
		Sign:               func(_ context.Context, d [32]byte) ([]byte, error) { return dispatch.SignDigest(workerPriv, d), nil },
		KeyServiceEndpoint: "https://worker.example:8443", KeyServiceCertSHA256: sha256.Sum256([]byte("leaf")),
		Now: func() time.Time { return f.now },
	}, chain, fakeSource{bundle: content}, fb, f.rescuer)
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
	return f
}

func (f *fixture) step() error { return f.svc.Step(context.Background(), f.task) }

func (f *fixture) advance(d time.Duration) { f.now = f.now.Add(d) }

func (f *fixture) heldReceipts() int {
	fps, _ := f.keys.Fingerprints(f.task.TaskID)
	n := 0
	for _, fp := range fps {
		if _, ok, _ := f.keys.Receipt(f.task.TaskID, fp); ok {
			n++
		}
	}
	return n
}

func TestUploadConfirmAndReceiptAreAcceptedOnce(t *testing.T) {
	f := newFixture(t)
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	if puts, confirms := f.builder.counts(); puts != 1 || confirms != 1 || f.heldReceipts() != 1 {
		t.Fatalf("puts=%d confirms=%d receipts=%d", puts, confirms, f.heldReceipts())
	}
	// The key is retained under the fingerprint the receipt signed.
	fps, _ := f.keys.Fingerprints(f.task.TaskID)
	raw, _, _ := f.keys.Receipt(f.task.TaskID, fps[0])
	r := &taskv1.SignedMaterialReceiptV1{}
	if err := proto.Unmarshal(raw, r); err != nil || string(r.GetAuditKeyFingerprint()) != string(fps[0][:]) {
		t.Fatal("stored receipt does not name the retained key")
	}
	// Holding a receipt, the Worker never uploads the phase again.
	f.advance(time.Hour)
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	if puts, _ := f.builder.counts(); puts != 1 {
		t.Fatalf("uploaded again: %d", puts)
	}
}

func TestSelfRescueTriggersAtTheMarginOnlyAndOnce(t *testing.T) {
	f := newFixture(t)
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	// due 315: head 254 leaves 61 blocks -> no rescue.
	f.chain.head = 254
	if err := f.step(); err != nil || f.rescuer.count() != 0 {
		t.Fatalf("rescued before the margin: %d %v", f.rescuer.count(), err)
	}
	// head 255 leaves 60 -> rescue, exactly once.
	f.chain.head = 255
	for i := 0; i < 3; i++ {
		if err := f.step(); err != nil {
			t.Fatal(err)
		}
	}
	if f.rescuer.count() != 1 {
		t.Fatalf("rescues = %d, want 1", f.rescuer.count())
	}
	msg := f.rescuer.sent[0]
	if msg.GetSubmitterAddress() != addr(t, 0x12) || msg.GetReceipt().GetIsReupload() || len(msg.GetReceipt().GetBuilderServiceSignature()) != 64 {
		t.Fatal("rescue message")
	}
}

func TestSelfRescueInTheLateWindowIsImmediate(t *testing.T) {
	f := newFixture(t)
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	f.chain.material(f.task.TaskID, func(m *taskv1.MaterialLockState) {
		m.Phase, m.DueHeight, m.LateRecoveryUsed = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_LATE, 200_000, true
	})
	f.chain.head = 320
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	if f.rescuer.count() != 1 {
		t.Fatalf("late-window rescues = %d, want 1", f.rescuer.count())
	}
}

func TestNoRescueOnceTheChainLocked(t *testing.T) {
	f := newFixture(t)
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	f.chain.material(f.task.TaskID, func(m *taskv1.MaterialLockState) {
		m.Phase, m.DueHeight, m.LockedHeight = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, 0, 120
	})
	f.chain.head = 310
	if err := f.step(); err != nil || f.rescuer.count() != 0 {
		t.Fatal("rescued a locked task")
	}
}

func TestReceiptsThatDoNotNameTheUploadAreRefused(t *testing.T) {
	cases := map[string]func(*fakeBuilder){
		"fingerprint": func(b *fakeBuilder) {
			b.mutate = func(r *taskv1.SignedMaterialReceiptV1) { r.AuditKeyFingerprint[0] ^= 1 }
		},
		"bundle hash": func(b *fakeBuilder) {
			b.mutate = func(r *taskv1.SignedMaterialReceiptV1) { r.MaterialBundleHash[0] ^= 1 }
		},
		"size":        func(b *fakeBuilder) { b.mutate = func(r *taskv1.SignedMaterialReceiptV1) { r.MaterialSizeBytes++ } },
		"is_reupload": func(b *fakeBuilder) { b.mutate = func(r *taskv1.SignedMaterialReceiptV1) { r.IsReupload = true } },
		"chain":       func(b *fakeBuilder) { b.mutate = func(r *taskv1.SignedMaterialReceiptV1) { r.ChainId = "other" } },
		"version id":  func(b *fakeBuilder) { b.mutate = func(r *taskv1.SignedMaterialReceiptV1) { r.LockedVersionId = "" } },
		"signature":   func(b *fakeBuilder) { b.badSig = true },
		"stale nonce": func(b *fakeBuilder) { b.nonce = 8 },
		"other signer": func(b *fakeBuilder) {
			b.mutate = func(r *taskv1.SignedMaterialReceiptV1) { r.BuilderOperatorAddress = addr(b.t, 0x23) }
		},
	}
	for name, tamper := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			tamper(f.builder)
			if err := f.step(); err == nil || f.heldReceipts() != 0 {
				t.Fatalf("tampered receipt accepted (err %v)", err)
			}
			// Retried after the interval with a fresh upload, never storing it.
			f.advance(DefaultRetryInterval)
			_ = f.step()
			if puts, _ := f.builder.counts(); puts != 2 || f.heldReceipts() != 0 {
				t.Fatalf("puts=%d receipts=%d", puts, f.heldReceipts())
			}
			if f.rescuer.count() != 0 {
				t.Fatal("rescued with a refused receipt")
			}
		})
	}
}

func TestPreviousBuilderKeyIsAcceptedOnlyBeforeItsRetirement(t *testing.T) {
	f := newFixture(t)
	builder := f.task.Builder
	k := f.chain.keys["BUILDER/"+builder]
	newPriv, _ := secp256k1.GeneratePrivateKey()
	f.chain.keys["BUILDER/"+builder] = ServiceKey{Current: newPriv.PubKey().SerializeCompressed(), CurrentNonce: 10, CurrentActive: true,
		Previous: k.Current, PreviousNonce: 9, PreviousRetiredHeight: 101}
	if err := f.step(); err != nil || f.heldReceipts() != 1 { // hint 100 < 101
		t.Fatalf("previous key before retirement refused: %v", err)
	}
	g := newFixture(t)
	k = g.chain.keys["BUILDER/"+g.task.Builder]
	g.chain.keys["BUILDER/"+g.task.Builder] = ServiceKey{Current: newPriv.PubKey().SerializeCompressed(), CurrentNonce: 10, CurrentActive: true,
		Previous: k.Current, PreviousNonce: 9, PreviousRetiredHeight: 100}
	if err := g.step(); err == nil || g.heldReceipts() != 0 { // hint 100 not < 100
		t.Fatal("previous key after retirement accepted")
	}
}

func TestInvalidBundleIsNotUploadedAgain(t *testing.T) {
	f := newFixture(t)
	f.builder.failItem = 4
	if err := f.step(); err == nil {
		t.Fatal("refused bundle reported no error")
	}
	for i := 0; i < 3; i++ {
		f.advance(time.Hour)
		_ = f.step()
	}
	if puts, _ := f.builder.counts(); puts != 1 {
		t.Fatalf("invalid bundle uploaded %d times", puts)
	}
}

func TestReuploadPhaseUsesOnlyAReuploadReceiptSignedAfterTheRequest(t *testing.T) {
	f := newFixture(t)
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	// The chain asks for a re-upload at 140; the first receipt must not be used.
	f.chain.material(f.task.TaskID, func(m *taskv1.MaterialLockState) {
		m.Phase, m.ReuploadUsed, m.AwaitingReuploadReceipt = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_REUPLOAD, true, true
		m.ReuploadRequestedHeight, m.DueHeight = 140, 290
	})
	f.chain.head = 240 // within the margin: a held first-upload receipt must not be rescued
	// A Builder that signs with a height at the request is refused.
	f.builder.hintDelta = -100
	f.advance(time.Minute)
	if err := f.step(); err == nil {
		t.Fatal("re-upload receipt at the request height accepted")
	}
	if f.rescuer.count() != 0 {
		t.Fatal("first-upload receipt rescued in the re-upload phase")
	}
	f.builder.hintDelta = 0
	f.advance(time.Minute)
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	if f.heldReceipts() != 2 {
		t.Fatalf("receipts = %d", f.heldReceipts())
	}
	if err := f.step(); err != nil || f.rescuer.count() != 1 || !f.rescuer.sent[0].GetReceipt().GetIsReupload() {
		t.Fatalf("re-upload rescue: %d %v", f.rescuer.count(), err)
	}
}

func TestConclusionAndLifecycleCapDestroyEverything(t *testing.T) {
	f := newFixture(t)
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	f.chain.mu.Lock()
	f.chain.views[f.task.TaskID].Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS
	f.chain.mu.Unlock()
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	if tasks, _ := f.keys.Tasks(); len(tasks) != 0 || !f.svc.Done(f.task.TaskID) {
		t.Fatal("concluded task kept its key")
	}
	g := newFixture(t)
	if err := g.step(); err != nil {
		t.Fatal(err)
	}
	g.chain.head = 90 + DefaultLifecycleCapBlocks + 1
	if err := g.step(); err != nil {
		t.Fatal(err)
	}
	if tasks, _ := g.keys.Tasks(); len(tasks) != 0 {
		t.Fatal("key survived the lifecycle cap")
	}
}

func TestNotSampledAndNotDrawnTasks(t *testing.T) {
	f := newFixture(t)
	f.chain.mu.Lock()
	f.chain.views[f.task.TaskID].Sampled = false
	f.chain.views[f.task.TaskID].MaterialKnown = false
	f.chain.mu.Unlock()
	if err := f.step(); err != nil || !f.svc.Done(f.task.TaskID) {
		t.Fatal("unsampled task not finished")
	}
	if puts, _ := f.builder.counts(); puts != 0 {
		t.Fatal("unsampled task uploaded")
	}
	g := newFixture(t)
	g.chain.mu.Lock()
	g.chain.views[g.task.TaskID] = &taskv1.V1AuditMaterialViewV1{TaskId: g.task.TaskID[:]}
	g.chain.mu.Unlock()
	if err := g.step(); err != nil || g.svc.Done(g.task.TaskID) {
		t.Fatal("undrawn task finished early")
	}
}
