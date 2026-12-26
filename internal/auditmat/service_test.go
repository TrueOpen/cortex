package auditmat

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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
	// bodies and confirmed record every uploaded envelope and confirmation.
	bodies    [][]byte
	confirmed []*nexusv1.AuditUploadConfirmRequestV1
	// unavailable answers every RPC with CodeUnavailable; put5xx fails PUTs.
	unavailable bool
	put5xx      bool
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

// with changes the Builder's behaviour under its lock.
func (b *fakeBuilder) with(fn func(*fakeBuilder)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	fn(b)
}

func (b *fakeBuilder) down() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.unavailable
}

func (b *fakeBuilder) IssueAuditUploadTicket(_ context.Context, req *connect.Request[nexusv1.AuditUploadTicketRequestV1]) (*connect.Response[nexusv1.AuditUploadTicketResponseV1], error) {
	if b.down() {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("nexus down"))
	}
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
	if b.down() {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("nexus down"))
	}
	if err := b.verifyWorker(req.Msg, req.Msg.GetServiceSignature()); err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}
	b.mu.Lock()
	b.confirms++
	b.confirmed = append(b.confirmed, proto.Clone(req.Msg).(*nexusv1.AuditUploadConfirmRequestV1))
	id := fmt.Sprintf("%x", req.Msg.GetUploadNonce())
	ticket, obj := b.tickets[id], b.objects[id]
	delete(b.tickets, id)
	mutate, badSig, failItem, hintDelta, nonce := b.mutate, b.badSig, b.failItem, b.hintDelta, b.nonce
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
	if failItem != 0 {
		return connect.NewResponse(&nexusv1.AuditUploadConfirmResponseV1{FailedCheckItem: failItem}), nil
	}
	head, _ := b.chain.Height(context.Background())
	fp := auditmaterial.Fingerprint(testChain, task, key)
	r := &taskv1.SignedMaterialReceiptV1{
		SchemaVersion: 1, ChainId: testChain, TaskId: task[:], MaterialBundleHash: ticket.GetBundleCipherSha256(),
		MaterialSizeBytes: ticket.GetBundleSizeBytes(), DcId: "eu-ams-dc1", ReceivedHeightHint: uint64(int64(head) + hintDelta),
		BuilderUnixMs: 1, IsReupload: ticket.GetIsReupload(), BuilderOperatorAddress: b.operator,
		ServiceAuthorizationNonce: nonce, LockedVersionId: "v-1", AuditKeyFingerprint: fp[:],
	}
	if mutate != nil {
		mutate(r)
	}
	d, err := dispatchwire.Digest(r)
	if err != nil {
		return nil, err
	}
	r.BuilderServiceSignature = dispatch.SignDigest(b.priv, d)
	if badSig {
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
	if b.put5xx {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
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
	b.bodies = append(b.bodies, body)
	b.puts++
	w.WriteHeader(http.StatusOK)
}

// builderSet dials the fake Builders by operator and records the order.
type builderSet struct {
	mu          sync.Mutex
	by          map[string]*fakeBuilder
	unreachable map[string]bool
	dialed      []string
}

func (s *builderSet) AuditMaterialClient(_ context.Context, operator string) (nexusv1connect.AuditMaterialServiceClient, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dialed = append(s.dialed, operator)
	b := s.by[operator]
	if b == nil || s.unreachable[operator] {
		return nil, fmt.Errorf("no route to %s", operator)
	}
	return nexusv1connect.NewAuditMaterialServiceClient(b.srv.Client(), b.srv.URL), nil
}

func (b *fakeBuilder) counts() (int, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.puts, b.confirms
}

// ---- fixture ----

type fixture struct {
	t        *testing.T
	svc      *Service
	chain    *fakeChain
	builder  *fakeBuilder
	builders *builderSet
	rescuer  *fakeRescuer
	keys     *KeyStore
	task     TaskRef
	now      time.Time
	worker   string
	workerPK []byte
	facts    func([32]byte) auditmaterial.Facts
}

func bundleFiles() auditmaterial.Bundle {
	return auditmaterial.Bundle{Files: []auditmaterial.File{
		{Name: auditmaterial.InputName, Data: []byte("prompt bytes")},
		{Name: auditmaterial.OutputName, Data: []byte("generated text")},
		{Name: "evidence-token.manifest", Data: []byte("{}")},
	}}
}

// addBuilder starts another fake Task Builder with its own service key.
func (f *fixture) addBuilder(fill byte) *fakeBuilder {
	f.t.Helper()
	priv, _ := secp256k1.GeneratePrivateKey()
	operator := addr(f.t, fill)
	f.chain.mu.Lock()
	f.chain.keys["BUILDER/"+operator] = ServiceKey{Current: priv.PubKey().SerializeCompressed(), CurrentNonce: 9, CurrentActive: true}
	f.chain.mu.Unlock()
	fb := &fakeBuilder{t: f.t, operator: operator, priv: priv, nonce: 9, chain: f.chain, facts: f.facts, workerPK: f.workerPK,
		tickets: map[string]*nexusv1.AuditUploadTicketRequestV1{}, objects: map[string][]byte{}}
	mux := http.NewServeMux()
	path, handler := nexusv1connect.NewAuditMaterialServiceHandler(fb)
	mux.Handle(path, handler)
	mux.HandleFunc("/put/", fb.handlePut)
	fb.srv = httptest.NewServer(mux)
	f.t.Cleanup(fb.srv.Close)
	f.builders.mu.Lock()
	f.builders.by[operator] = fb
	f.builders.mu.Unlock()
	return fb
}

func newFixture(t *testing.T) *fixture {
	return newFixtureWithLimits(t, Limits{})
}

func newFixtureWithLimits(t *testing.T, limits Limits) *fixture {
	t.Helper()
	workerPriv, _ := secp256k1.GeneratePrivateKey()
	worker := addr(t, 0x11)
	task := testTask(0x33)
	chain := &fakeChain{head: 100, views: map[[32]byte]*taskv1.V1AuditMaterialViewV1{}, keys: map[string]ServiceKey{
		"CORTEX/" + worker: {Current: workerPriv.PubKey().SerializeCompressed(), CurrentNonce: 3, CurrentActive: true},
	}, builders: map[[32]byte][]string{}}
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
	keys, err := OpenKeyStoreWithLimits(filepath.Join(t.TempDir(), "keys"), true, limits)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, chain: chain, builders: &builderSet{by: map[string]*fakeBuilder{}, unreachable: map[string]bool{}},
		rescuer: &fakeRescuer{}, keys: keys, now: time.Unix(1_765_000_000, 0), worker: worker,
		workerPK: workerPriv.PubKey().SerializeCompressed(), facts: facts}
	f.builder = f.addBuilder(0x22)
	chain.builders[task] = []string{f.builder.operator}
	f.task = TaskRef{TaskID: task, Builder: f.builder.operator}
	svc, err := New(Config{
		ChainID: testChain, WorkerOperator: worker, WorkerServiceAddress: addr(t, 0x12), Keys: keys, HTTP: f.builder.srv.Client(),
		Sign:               func(_ context.Context, d [32]byte) ([]byte, error) { return dispatch.SignDigest(workerPriv, d), nil },
		KeyServiceEndpoint: "https://worker.example:8443", KeyServiceCertSHA256: sha256.Sum256([]byte("leaf")),
		Now: func() time.Time { return f.now },
	}, chain, fakeSource{bundle: content}, f.builders, f.rescuer)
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

// Every Task Builder refuses the bundle: the Worker cannot tell a lie from a
// bad bundle, so it keeps the upload open with a growing wait (a really bad
// bundle is not resent every retry interval), and a Task Builder that comes to
// its senses, or the late window, still gets a receipt out of it.
func TestBundleRefusedByEveryTaskBuilderIsRetriedWithBackoff(t *testing.T) {
	f := newFixture(t)
	second := f.addBuilder(0x24)
	f.chain.builders[f.task.TaskID] = []string{f.builder.operator, second.operator}
	for _, b := range []*fakeBuilder{f.builder, second} {
		b.with(func(b *fakeBuilder) { b.failItem = 4 })
	}
	status, err := f.svc.Advance(context.Background(), f.task)
	if !errors.Is(err, errAllRefused) || status != StatusPending {
		t.Fatalf("status %v, %v", status, err)
	}
	start := f.now
	for f.now.Sub(start) < time.Hour {
		f.advance(5 * time.Second)
		_ = f.step()
	}
	if puts, _ := second.counts(); puts < 5 || puts > 25 {
		t.Fatalf("refused bundle uploaded %d times in an hour", puts)
	}
	f.chain.material(f.task.TaskID, func(m *taskv1.MaterialLockState) {
		m.Phase, m.DueHeight = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_LATE, 5000
	})
	second.with(func(b *fakeBuilder) { b.failItem = 0 })
	f.advance(maxRefusedRetry)
	if err := f.step(); err != nil || f.heldReceipts() != 1 {
		t.Fatalf("no receipt once a Task Builder answers honestly: %v", err)
	}
}

// One lying Task Builder does not end the phase: the next one takes the same
// bytes in the same step, well inside the upload window.
func TestALyingTaskBuilderDoesNotStopTheUpload(t *testing.T) {
	f := newFixture(t)
	honest := f.addBuilder(0x26)
	f.chain.builders[f.task.TaskID] = []string{f.builder.operator, honest.operator}
	f.builder.with(func(b *fakeBuilder) { b.failItem = 3 })
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	if puts, confirms := honest.counts(); puts != 1 || confirms != 1 || f.heldReceipts() != 1 {
		t.Fatalf("honest Task Builder puts=%d confirms=%d receipts=%d", puts, confirms, f.heldReceipts())
	}
	if !bytes.Equal(f.builder.bodies[0], honest.bodies[0]) {
		t.Fatal("the Task Builders were sent different envelopes")
	}
	// The honest one is down for a moment: the liar neither ends the phase nor
	// takes the retry before it.
	g := newFixture(t)
	honest = g.addBuilder(0x26)
	g.chain.builders[g.task.TaskID] = []string{g.builder.operator, honest.operator}
	g.builder.with(func(b *fakeBuilder) { b.failItem = 3 })
	honest.with(func(b *fakeBuilder) { b.unavailable = true })
	if err := g.step(); err == nil || errors.Is(err, errAllRefused) {
		t.Fatalf("one refusal, one outage: %v", err)
	}
	honest.with(func(b *fakeBuilder) { b.unavailable = false })
	g.advance(time.Minute)
	if err := g.step(); err != nil || g.heldReceipts() != 1 {
		t.Fatalf("no receipt after the outage: %v", err)
	}
	if puts, _ := g.builder.counts(); puts != 1 {
		t.Fatalf("the refusing Task Builder was sent the bundle %d times", puts)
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

// H6: within one phase every attempt sends the same envelope under the same
// key (also after a restart over the same key directory); a new phase gets a
// new key and envelope.
func TestRetriesWithinAPhaseReuseTheSameEnvelopeAndKey(t *testing.T) {
	f := newFixture(t)
	f.builder.with(func(b *fakeBuilder) { b.mutate = func(r *taskv1.SignedMaterialReceiptV1) { r.LockedVersionId = "" } }) // refused receipt
	if err := f.step(); err == nil {
		t.Fatal("refused receipt reported no error")
	}
	f.advance(DefaultRetryInterval)
	_ = f.step()
	// A restarted Service over the same key directory continues the phase.
	restarted, err := New(f.svc.cfg, f.chain, fakeSource{bundle: bundleFiles()}, f.builders, f.rescuer)
	if err != nil {
		t.Fatal(err)
	}
	f.builder.with(func(b *fakeBuilder) { b.mutate = nil })
	f.advance(DefaultRetryInterval)
	if err := restarted.Step(context.Background(), f.task); err != nil {
		t.Fatal(err)
	}
	f.builder.mu.Lock()
	bodies, confirmed := f.builder.bodies, f.builder.confirmed
	f.builder.mu.Unlock()
	if len(bodies) != 3 || len(confirmed) != 3 {
		t.Fatalf("uploads=%d confirms=%d", len(bodies), len(confirmed))
	}
	for i := 1; i < 3; i++ {
		if string(bodies[i]) != string(bodies[0]) || string(confirmed[i].GetAuditKey()) != string(confirmed[0].GetAuditKey()) {
			t.Fatalf("attempt %d sent another envelope or key", i)
		}
	}
	if fps, _ := f.keys.Fingerprints(f.task.TaskID); len(fps) != 1 || f.heldReceipts() != 1 {
		t.Fatalf("keys=%d receipts=%d", len(fps), f.heldReceipts())
	}
	// Every confirmation names the key service and its certificate (signed).
	for _, c := range confirmed {
		if c.GetKeyServiceEndpoint() != "https://worker.example:8443" || len(c.GetKeyServiceTlsCertSha256()) != 32 {
			t.Fatalf("confirmation without the key service: %q %x", c.GetKeyServiceEndpoint(), c.GetKeyServiceTlsCertSha256())
		}
	}
	// A re-upload phase builds a new bundle under a new key.
	f.chain.material(f.task.TaskID, func(m *taskv1.MaterialLockState) {
		m.Phase, m.ReuploadUsed, m.AwaitingReuploadReceipt = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_REUPLOAD, true, true
		m.ReuploadRequestedHeight, m.DueHeight = 99, 290
	})
	f.advance(DefaultRetryInterval)
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	if fps, _ := f.keys.Fingerprints(f.task.TaskID); len(fps) != 2 {
		t.Fatalf("re-upload phase keys = %d, want 2", len(fps))
	}
	f.builder.mu.Lock()
	last := f.builder.bodies[len(f.builder.bodies)-1]
	f.builder.mu.Unlock()
	if string(last) == string(bodies[0]) {
		t.Fatal("re-upload phase sent the first phase's envelope")
	}
}

// M3: when the dispatching Task Builder's service fails, the same envelope
// goes to the task's other selected Task Builders in a fixed order: the
// dispatching one, then the chain's order.
func TestUploadFailsOverToTheOtherSelectedTaskBuilders(t *testing.T) {
	for name, breakFirst := range map[string]func(f *fixture){
		"unreachable": func(f *fixture) {
			f.builders.mu.Lock()
			f.builders.unreachable[f.builder.operator] = true
			f.builders.mu.Unlock()
		},
		"unavailable": func(f *fixture) { f.builder.with(func(b *fakeBuilder) { b.unavailable = true }) },
		"PUT 503":     func(f *fixture) { f.builder.with(func(b *fakeBuilder) { b.put5xx = true }) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			second, third := f.addBuilder(0x24), f.addBuilder(0x25)
			// The chain lists the selected Builders in its own order; the
			// dispatching one (the hint) is tried first regardless.
			f.chain.builders[f.task.TaskID] = []string{third.operator, f.builder.operator, second.operator}
			third.with(func(b *fakeBuilder) { b.unavailable = true })
			breakFirst(f)
			if err := f.step(); err != nil {
				t.Fatal(err)
			}
			if f.heldReceipts() != 1 {
				t.Fatal("no receipt after failing over")
			}
			if puts, confirms := second.counts(); puts != 1 || confirms != 1 {
				t.Fatalf("second Builder puts=%d confirms=%d", puts, confirms)
			}
			fps, _ := f.keys.Fingerprints(f.task.TaskID)
			raw, _, _ := f.keys.Receipt(f.task.TaskID, fps[0])
			r := &taskv1.SignedMaterialReceiptV1{}
			_ = proto.Unmarshal(raw, r)
			if r.GetBuilderOperatorAddress() != second.operator {
				t.Fatalf("receipt signed by %s", r.GetBuilderOperatorAddress())
			}
			f.builders.mu.Lock()
			dialed := append([]string(nil), f.builders.dialed...)
			f.builders.mu.Unlock()
			if len(dialed) != 3 || dialed[0] != f.builder.operator || dialed[1] != third.operator || dialed[2] != second.operator {
				t.Fatalf("order %v", dialed)
			}
		})
	}
	// Without a local hint the chain's order is used.
	g := newFixture(t)
	h := g.addBuilder(0x27)
	g.chain.builders[g.task.TaskID] = []string{h.operator, g.builder.operator}
	g.task.Builder = ""
	if err := g.step(); err != nil {
		t.Fatal(err)
	}
	if puts, _ := h.counts(); puts != 1 {
		t.Fatal("the chain's first Task Builder was not used")
	}
}

// L2: a task the chain no longer answers for is destroyed once the lifecycle
// cap passed, counted from the draw height kept locally.
func TestUnknownTaskIsDestroyedAfterTheLifecycleCap(t *testing.T) {
	f := newFixture(t)
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	if st, ok, _ := f.keys.TaskState(f.task.TaskID); !ok || st.DrawHeight != 90 || st.Builder != f.builder.operator {
		t.Fatalf("task state %+v %v", st, ok)
	}
	f.chain.mu.Lock()
	delete(f.chain.views, f.task.TaskID)
	f.chain.head = 90 + DefaultLifecycleCapBlocks
	f.chain.mu.Unlock()
	if status, err := f.svc.Advance(context.Background(), f.task); err != nil || status != StatusIdle || !f.keys.Has(f.task.TaskID) {
		t.Fatalf("destroyed at the cap: %v %v", status, err)
	}
	f.chain.mu.Lock()
	f.chain.head++
	f.chain.mu.Unlock()
	if status, err := f.svc.Advance(context.Background(), f.task); err != nil || status != StatusDone || f.keys.Has(f.task.TaskID) {
		t.Fatalf("kept past the cap: %v %v", status, err)
	}
	// Only the sampling height known (the chain never answered): it counts.
	g := newFixture(t)
	other := testTask(0x44)
	if err := g.keys.UpdateTaskState(other, func(s *TaskState) bool { s.SampledHeight = 50; return true }); err != nil {
		t.Fatal(err)
	}
	g.chain.head = 50 + DefaultLifecycleCapBlocks + 1
	if status, err := g.svc.Advance(context.Background(), TaskRef{TaskID: other}); err != nil || status != StatusDone || g.keys.Has(other) {
		t.Fatalf("sampled-only task: %v %v", status, err)
	}
	// Nothing retained and unknown: done at once.
	if status, err := g.svc.Advance(context.Background(), TaskRef{TaskID: testTask(0x45)}); err != nil || status != StatusDone {
		t.Fatalf("unknown task: %v %v", status, err)
	}
}

// H6: the key directory refuses to prepare material above its byte or task
// limit, never refuses a receipt or task state, never evicts, and reports the
// admission brake from 80% of a limit; it measures what it holds on reopen.
func TestKeyDirectoryCapacityLimit(t *testing.T) {
	f := newFixtureWithLimits(t, Limits{MaxBytes: 1 << 10, MaxTasks: 3})
	var events []bool
	f.keys.SetBrakeObserver(func(active bool, _ Usage) { events = append(events, active) })
	key, _ := auditmaterial.NewKey()
	if _, err := f.keys.PreparePhase(testChain, testTask(1), "upload", key, make([]byte, 2<<10)); !errors.Is(err, ErrCapacity) {
		t.Fatalf("oversized material prepared: %v", err)
	}
	if f.keys.Has(testTask(1)) {
		t.Fatal("refused material left a task directory")
	}
	if _, err := f.keys.PreparePhase(testChain, testTask(1), "upload", key, make([]byte, 850)); err != nil {
		t.Fatal(err)
	}
	if !f.keys.AdmissionBrakeActive() || len(events) != 1 || !events[0] {
		t.Fatalf("brake not engaged at %+v (events %v)", f.keys.Usage(), events)
	}
	// A receipt and task state are kept even above the limit.
	if err := f.keys.PutReceipt(testTask(1), testTask(9), make([]byte, 600)); err != nil {
		t.Fatalf("receipt refused: %v", err)
	}
	if err := f.keys.UpdateTaskState(testTask(2), func(s *TaskState) bool { s.SampledHeight = 7; return true }); err != nil {
		t.Fatal(err)
	}
	// The sampled task's upload is refused, not made by evicting anything.
	if err := f.step(); !errors.Is(err, ErrCapacity) {
		t.Fatalf("upload above the limit: %v", err)
	}
	if !f.keys.Has(testTask(1)) {
		t.Fatal("retained material evicted")
	}
	if puts, _ := f.builder.counts(); puts != 0 {
		t.Fatal("material uploaded without being retained")
	}
	// Reopened, the store measures what it holds.
	reopened, err := OpenKeyStoreWithLimits(f.keys.Dir(), true, Limits{MaxBytes: 1 << 10, MaxTasks: 3})
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Usage() != f.keys.Usage() || !reopened.AdmissionBrakeActive() {
		t.Fatalf("reopened usage %+v, held %+v", reopened.Usage(), f.keys.Usage())
	}
	// Released at the end of the audits, the brake lets go.
	for _, id := range [][32]byte{testTask(1), testTask(2), f.task.TaskID} {
		if err := f.keys.Destroy(id); err != nil {
			t.Fatal(err)
		}
	}
	if f.keys.AdmissionBrakeActive() || f.keys.Usage() != (Usage{}) || events[len(events)-1] {
		t.Fatalf("after release: %+v brake=%v events=%v", f.keys.Usage(), f.keys.AdmissionBrakeActive(), events)
	}

	// The task limit: material of a new task is refused at the limit, a task
	// already held still gets its material.
	ks, err := OpenKeyStoreWithLimits(filepath.Join(t.TempDir(), "k"), true, Limits{MaxTasks: 2})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range [][32]byte{testTask(1), testTask(2)} {
		if err := ks.UpdateTaskState(id, func(s *TaskState) bool { s.SampledHeight = 1; return true }); err != nil {
			t.Fatal(err)
		}
	}
	if !ks.AdmissionBrakeActive() {
		t.Fatal("brake not engaged at the task limit")
	}
	if _, err := ks.PreparePhase(testChain, testTask(3), "upload", key, []byte("x")); !errors.Is(err, ErrCapacity) {
		t.Fatalf("a new task above the limit: %v", err)
	}
	if _, err := ks.PreparePhase(testChain, testTask(1), "upload", key, []byte("x")); err != nil {
		t.Fatalf("a held task refused: %v", err)
	}
}

// The key service's TLS identity: a self-signed certificate kept 0600 in the
// key directory, stable across loads, renewed for another host; an operator
// certificate is used as given; only https endpoints are accepted.
func TestKeyServiceTLSIdentity(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadKeyServiceTLS(dir, "https://worker.example:8443", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if a.LeafSHA256 != sha256.Sum256(a.Certificate.Certificate[0]) {
		t.Fatal("leaf hash")
	}
	for _, p := range []string{"cert.pem", "key.pem"} {
		info, err := os.Stat(filepath.Join(dir, keyServiceTLSDir, p))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", p, info, err)
		}
	}
	if info, _ := os.Stat(filepath.Join(dir, keyServiceTLSDir)); info.Mode().Perm() != 0o700 {
		t.Fatal("tls directory mode")
	}
	b, err := LoadKeyServiceTLS(dir, "https://worker.example:9443/keys", "", "")
	if err != nil || b.LeafSHA256 != a.LeafSHA256 {
		t.Fatal("certificate not kept across loads")
	}
	c, err := LoadKeyServiceTLS(dir, "https://10.0.0.7:8443", "", "")
	if err != nil || c.LeafSHA256 == a.LeafSHA256 {
		t.Fatal("certificate not renewed for another host")
	}
	// The key store never lists the TLS directory as a task.
	ks, err := OpenKeyStore(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if tasks, _ := ks.Tasks(); len(tasks) != 0 || ks.Usage() != (Usage{}) {
		t.Fatal("tls directory counted as a task")
	}
	// An operator certificate.
	cert := filepath.Join(dir, keyServiceTLSDir, "cert.pem")
	keyFile := filepath.Join(dir, keyServiceTLSDir, "key.pem")
	d, err := LoadKeyServiceTLS(t.TempDir(), "https://10.0.0.7:8443", cert, keyFile)
	if err != nil || d.LeafSHA256 != c.LeafSHA256 {
		t.Fatalf("configured certificate: %v", err)
	}
	if _, err := LoadKeyServiceTLS(dir, "https://10.0.0.7:8443", cert, ""); err == nil {
		t.Fatal("certificate without key accepted")
	}
	for _, bad := range []string{"http://worker.example", "worker.example:8443", "https://", "https://u@worker.example", "https://worker.example/?a=1"} {
		if _, err := ParseKeyServiceEndpoint(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

type failingSource struct{}

func (failingSource) Bundle(context.Context, TaskRef) (auditmaterial.Bundle, error) {
	return auditmaterial.Bundle{}, errors.New("the sources are gone")
}

// R1: a re-upload re-seals the plaintext retained (as ciphertext) in the
// RAM-only key directory under a new key; it does not need the sources, and
// nothing is kept in plaintext anywhere.
func TestReuploadIsResealedFromTheRetainedEnvelope(t *testing.T) {
	f := newFixture(t)
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	_, key1, env1, ok, err := f.keys.PhaseMaterial(testChain, f.task.TaskID, PhaseKey(false, 0))
	if err != nil || !ok {
		t.Fatalf("first phase material: %v %v", ok, err)
	}
	f.svc.source = failingSource{}
	f.chain.material(f.task.TaskID, func(m *taskv1.MaterialLockState) {
		m.Phase, m.ReuploadUsed, m.AwaitingReuploadReceipt = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_REUPLOAD, true, true
		m.ReuploadRequestedHeight, m.DueHeight = 140, 290
	})
	f.chain.head = 150
	f.advance(time.Minute)
	if err := f.step(); err != nil {
		t.Fatalf("re-upload without sources: %v", err)
	}
	_, key2, env2, ok, err := f.keys.PhaseMaterial(testChain, f.task.TaskID, PhaseKey(true, 140))
	if err != nil || !ok {
		t.Fatalf("re-upload phase material: %v %v", ok, err)
	}
	if bytes.Equal(key1.Bytes(), key2.Bytes()) || bytes.Equal(env1, env2) {
		t.Fatal("the re-upload reuses the first key or envelope")
	}
	p1, err1 := auditmaterial.Open(testChain, f.task.TaskID, key1, env1)
	p2, err2 := auditmaterial.Open(testChain, f.task.TaskID, key2, env2)
	if err1 != nil || err2 != nil || !bytes.Equal(p1, p2) {
		t.Fatalf("re-sealed plaintext differs: %v %v", err1, err2)
	}
	if f.heldReceipts() != 2 {
		t.Fatalf("receipts = %d", f.heldReceipts())
	}
}

// A holder that rules an honest bundle bad does not get the next one while
// another selected Task Builder has not ruled: the re-upload goes elsewhere,
// and the late upload to the third.
func TestReuploadAvoidsTheHoldersThatRuled(t *testing.T) {
	f := newFixture(t)
	second, third := f.addBuilder(0x24), f.addBuilder(0x25)
	f.chain.builders[f.task.TaskID] = []string{f.builder.operator, second.operator, third.operator}
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	if puts, _ := f.builder.counts(); puts != 1 {
		t.Fatal("the dispatching Builder was not used first")
	}
	f.chain.material(f.task.TaskID, func(m *taskv1.MaterialLockState) {
		m.Phase, m.ReuploadUsed, m.AwaitingReuploadReceipt = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_REUPLOAD, true, true
		m.HolderBuilder, m.ReuploadRequestedHeight, m.DueHeight = f.builder.operator, 140, 290
	})
	f.chain.head = 150
	f.advance(time.Minute)
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	if puts, _ := second.counts(); puts != 1 {
		t.Fatal("the re-upload did not go to a Task Builder that has not ruled")
	}
	f.chain.material(f.task.TaskID, func(m *taskv1.MaterialLockState) {
		m.Phase, m.HolderBuilder = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_LATE, second.operator
		m.ReuploadRequestedHeight, m.DueHeight = 160, 9000
	})
	f.chain.head = 170
	f.advance(time.Minute)
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	if puts, _ := third.counts(); puts != 1 {
		t.Fatal("the late upload did not go to the remaining Task Builder")
	}
}
