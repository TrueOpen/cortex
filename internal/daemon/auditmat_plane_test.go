package daemon

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/store"
	cortexv1 "github.com/TrueOpen/cortex/proto/cortex/v1"
	"github.com/TrueOpen/cortex/proto/cortex/v1/cortexv1connect"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// planeKeeper is a Keeper that knows no task.
type planeKeeper struct{ height uint64 }

func (k *planeKeeper) CommittedHeight(context.Context) (uint64, error) { return k.height, nil }
func (k *planeKeeper) V1AuditMaterial(context.Context, []byte) (*taskv1.V1AuditMaterialViewV1, error) {
	return nil, chainclient.ErrNotFound
}
func (k *planeKeeper) CommittedCurrentServiceKey(context.Context, string, string) (chainclient.ServiceKeySnapshot, uint64, error) {
	return chainclient.ServiceKeySnapshot{}, 0, chainclient.ErrNotFound
}
func (k *planeKeeper) SelectedTaskBuilders(context.Context, string) ([]string, error) {
	return nil, nil
}

type noBuilderEndpoints struct{}

func (noBuilderEndpoints) ResolveBuilderEndpoint(context.Context, string) (BuilderEndpoint, error) {
	return BuilderEndpoint{}, errors.New("no endpoints in this test")
}

func newTestAuditMaterialPlane(t *testing.T, cfg AuditMaterialPlaneConfig) *AuditMaterialPlane {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ev, err := evidence.NewStore(filepath.Join(dir, "artifacts"), &evidence.LayoutStoreIndex{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Keeper == nil {
		cfg.Keeper = &planeKeeper{height: 100}
	}
	cfg.ChainID, cfg.Operator = "c", "trueopen1worker"
	cfg.KeyDir, cfg.AllowNoRAMFS = filepath.Join(dir, "keys"), true
	cfg.Store, cfg.Evidence, cfg.Endpoints, cfg.Runtime = st, ev, noBuilderEndpoints{}, &Runtime{}
	if cfg.KeyEndpoint == "" {
		cfg.KeyEndpoint = "https://127.0.0.1:8443"
	}
	p, err := NewAuditMaterialPlane(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// H5: the key service answers only over TLS with the certificate whose leaf
// hash the plane signs into its confirmations; a client pinning that hash
// reaches it, a plaintext client does not.
func TestAuditKeyServiceIsServedOverTLSWithTheSignedLeaf(t *testing.T) {
	p := newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{KeyListen: "127.0.0.1:0"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.ServeKeys(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	var addr string
	for i := 0; i < 200 && addr == ""; i++ {
		time.Sleep(10 * time.Millisecond)
		addr = p.keyServiceAddr()
	}
	if addr == "" {
		t.Fatal("key service did not listen")
	}
	if p.tls.LeafSHA256 != sha256.Sum256(p.tls.Certificate.Certificate[0]) {
		t.Fatal("leaf hash")
	}
	pinned := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, // pinned below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 || sha256.Sum256(raw[0]) != p.tls.LeafSHA256 {
				return errors.New("not the pinned leaf")
			}
			return nil
		},
	}}}
	call := func(client *http.Client, base string) error {
		_, err := cortexv1connect.NewAuditKeyServiceClient(client, base).FetchAuditKey(context.Background(),
			connect.NewRequest(&cortexv1.FetchAuditKeyRequestV1{SchemaVersion: 1}))
		return err
	}
	// A malformed request reaches the handler over pinned TLS and is refused there.
	if err := call(pinned, "https://"+addr); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("pinned TLS call: %v", err)
	}
	if err := call(&http.Client{Timeout: 2 * time.Second}, "http://"+addr); connect.CodeOf(err) == connect.CodeInvalidArgument {
		t.Fatal("the key service answered plaintext HTTP")
	}
	// The same identity is kept across a restart of the plane over the same key directory.
	again, err := auditmat.LoadKeyServiceTLS(p.cfg.KeyDir, p.cfg.KeyEndpoint, "", "")
	if err != nil || again.LeafSHA256 != p.tls.LeafSHA256 {
		t.Fatalf("identity not kept: %v", err)
	}
}

// With an empty listen address nothing is served.
func TestAuditKeyServiceWithoutListenServesNothing(t *testing.T) {
	p := newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := p.ServeKeys(ctx); err != nil || p.keyServiceAddr() != "" {
		t.Fatalf("served: %v %q", err, p.keyServiceAddr())
	}
}
