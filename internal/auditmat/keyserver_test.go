package auditmat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/TrueOpen/wire/auditmaterial"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/TrueOpen/cortex/internal/dispatchwire"
	cortexv1 "github.com/TrueOpen/cortex/proto/cortex/v1"
	"github.com/TrueOpen/cortex/proto/cortex/v1/cortexv1connect"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type keyServerFixture struct {
	chain   *fakeChain
	keys    *KeyStore
	client  cortexv1connect.AuditKeyServiceClient
	priv    *secp256k1.PrivateKey
	builder string
	task    [32]byte
	key     auditmaterial.Key
	fp      [32]byte
	now     time.Time
}

func newKeyServerFixture(t *testing.T) *keyServerFixture {
	t.Helper()
	f := newFixture(t) // reuse the chain/keys/builder identities
	if err := f.step(); err != nil {
		t.Fatal(err)
	}
	fps, _ := f.keys.Fingerprints(f.task.TaskID)
	key, err := f.keys.Key(testChain, f.task.TaskID, fps[0])
	if err != nil {
		t.Fatal(err)
	}
	f.chain.material(f.task.TaskID, func(m *taskv1.MaterialLockState) {
		m.Phase, m.KeyFingerprint, m.DueHeight = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, fps[0][:], 0
	})
	ks := &KeyServer{ChainID: testChain, WorkerOperator: f.worker, Keys: f.keys, Chain: f.chain, Now: func() time.Time { return f.now }}
	mux := http.NewServeMux()
	path, h := cortexv1connect.NewAuditKeyServiceHandler(ks)
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &keyServerFixture{chain: f.chain, keys: f.keys, client: cortexv1connect.NewAuditKeyServiceClient(srv.Client(), srv.URL),
		priv: f.builder.priv, builder: f.builder.operator, task: f.task.TaskID, key: key, fp: fps[0], now: f.now}
}

func (k *keyServerFixture) request(nonce uint64, priv *secp256k1.PrivateKey, mutate func(*cortexv1.FetchAuditKeyRequestV1)) (*cortexv1.FetchAuditKeyResponseV1, error) {
	req := &cortexv1.FetchAuditKeyRequestV1{SchemaVersion: 1, ChainId: testChain, TaskId: k.task[:], BuilderOperatorAddress: k.builder,
		IssuedUnixMs: uint64(k.now.UnixMilli()), ServiceAuthorizationNonce: nonce}
	if mutate != nil {
		mutate(req)
	}
	d, err := dispatchwire.Digest(req)
	if err != nil {
		return nil, err
	}
	req.ServiceSignature = dispatch.SignDigest(priv, d)
	resp, err := k.client.FetchAuditKey(context.Background(), connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func TestFetchAuditKeyReturnsOnlyTheLockedKeyToATaskBuilder(t *testing.T) {
	k := newKeyServerFixture(t)
	resp, err := k.request(9, k.priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := auditmaterial.KeyFromBytes(resp.GetAuditKey())
	if err != nil || got != k.key || string(resp.GetAuditKeyFingerprint()) != string(k.fp[:]) {
		t.Fatal("wrong key returned")
	}
	other, _ := secp256k1.GeneratePrivateKey()
	refusals := map[string]func() error{
		"stale nonce": func() error { _, err := k.request(8, k.priv, nil); return err },
		"wrong key":   func() error { _, err := k.request(9, other, nil); return err },
		"not a builder": func() error {
			_, err := k.request(9, k.priv, func(r *cortexv1.FetchAuditKeyRequestV1) { r.BuilderOperatorAddress = addr(t, 0x44) })
			return err
		},
		"other chain": func() error {
			_, err := k.request(9, k.priv, func(r *cortexv1.FetchAuditKeyRequestV1) { r.ChainId = "x" })
			return err
		},
		"replayed": func() error {
			_, err := k.request(9, k.priv, func(r *cortexv1.FetchAuditKeyRequestV1) { r.IssuedUnixMs -= uint64(time.Hour.Milliseconds()) })
			return err
		},
	}
	for name, call := range refusals {
		if err := call(); err == nil {
			t.Fatalf("%s: key returned", name)
		}
	}
	// No lock yet, or concluded: no key.
	k.chain.material(k.task, func(m *taskv1.MaterialLockState) { m.KeyFingerprint = nil })
	if _, err := k.request(9, k.priv, nil); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("unlocked task: %v", err)
	}
	k.chain.material(k.task, func(m *taskv1.MaterialLockState) { m.KeyFingerprint = k.fp[:] })
	k.chain.mu.Lock()
	k.chain.views[k.task].Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS
	k.chain.mu.Unlock()
	if _, err := k.request(9, k.priv, nil); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("concluded task: %v", err)
	}
	// Destroyed key: NotFound.
	k.chain.mu.Lock()
	k.chain.views[k.task].Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED
	k.chain.mu.Unlock()
	if err := k.keys.Destroy(k.task); err != nil {
		t.Fatal(err)
	}
	if _, err := k.request(9, k.priv, nil); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("destroyed key: %v", err)
	}
}
