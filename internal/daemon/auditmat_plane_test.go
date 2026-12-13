package daemon

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/store"
	cortexv1 "github.com/TrueOpen/cortex/proto/cortex/v1"
	"github.com/TrueOpen/cortex/proto/cortex/v1/cortexv1connect"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// planeKeeper answers V1AuditMaterial from its views and counts the reads.
type planeKeeper struct {
	mu     sync.Mutex
	height uint64
	views  map[[32]byte]*taskv1.V1AuditMaterialViewV1
	reads  int
}

func (k *planeKeeper) CommittedHeight(context.Context) (uint64, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.height, nil
}
func (k *planeKeeper) V1AuditMaterial(_ context.Context, id []byte) (*taskv1.V1AuditMaterialViewV1, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.reads++
	var key [32]byte
	copy(key[:], id)
	if v, ok := k.views[key]; ok {
		return proto.Clone(v).(*taskv1.V1AuditMaterialViewV1), nil
	}
	return nil, chainclient.ErrNotFound
}
func (k *planeKeeper) CommittedCurrentServiceKey(context.Context, string, string) (chainclient.ServiceKeySnapshot, uint64, error) {
	return chainclient.ServiceKeySnapshot{}, 0, chainclient.ErrNotFound
}
func (k *planeKeeper) SelectedTaskBuilders(context.Context, string) ([]string, error) {
	return nil, nil
}

func (k *planeKeeper) readCount() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.reads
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
	if cfg.KeyDir == "" {
		cfg.KeyDir = filepath.Join(dir, "keys")
	}
	cfg.AllowNoRAMFS = true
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

func auditEvent(raw string, id [32]byte, worker string, height uint64) chainclient.KeeperEvent {
	return chainclient.KeeperEvent{Type: chainclient.KeeperEventType(raw), RawType: raw, Height: height,
		TaskID: hex.EncodeToString(id[:]), Worker: worker, ContractVersion: chainclient.KeeperEventContractVersionV1}
}

func lockedView(id [32]byte, worker string) *taskv1.V1AuditMaterialViewV1 {
	return &taskv1.V1AuditMaterialViewV1{TaskId: id[:], AuditKnown: true, Sampled: true, DrawHeight: 90, Worker: worker, MaterialKnown: true,
		Material: &taskv1.MaterialLockState{TaskId: id[:], Worker: worker, Phase: taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED}}
}

// M5: the plane reads the chain only for the tasks the sampling and material
// events name (never by scanning local records), leaves a task with no work
// of its own alone until the next event, and forgets it once it concluded.
func TestAuditMaterialPlaneIsDrivenByEvents(t *testing.T) {
	ctx := context.Background()
	keeper := &planeKeeper{height: 100, views: map[[32]byte]*taskv1.V1AuditMaterialViewV1{}}
	p := newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{Keeper: keeper})
	var task [32]byte
	task[0] = 0xa1
	keeper.views[task] = lockedView(task, "trueopen1worker")

	// Another Worker's sampling and an unrelated event are ignored.
	_ = p.ObserveEvent(ctx, auditEvent(eventTaskSampledForAudit, task, "trueopen1other", 95))
	_ = p.ObserveEvent(ctx, auditEvent("task.v1.EventSomethingElse", task, "trueopen1worker", 95))
	p.drive(ctx)
	if keeper.readCount() != 0 || p.watch.size() != 0 || p.keys.Has(task) {
		t.Fatal("an event for another Worker started work")
	}
	// This Worker's sampling: kept in the key directory and driven.
	if err := p.ObserveEvent(ctx, auditEvent(eventTaskSampledForAudit, task, "trueopen1worker", 95)); err != nil {
		t.Fatal(err)
	}
	if st, ok, _ := p.keys.TaskState(task); !ok || st.SampledHeight != 95 {
		t.Fatalf("sampled task not kept: %+v %v", st, ok)
	}
	p.drive(ctx)
	if keeper.readCount() != 1 {
		t.Fatalf("reads after the sampling = %d", keeper.readCount())
	}
	// Locked: idle until the next event, whatever the number of polls.
	p.drive(ctx)
	p.drive(ctx)
	if keeper.readCount() != 1 {
		t.Fatalf("an idle task was read again: %d", keeper.readCount())
	}
	_ = p.ObserveEvent(ctx, auditEvent(eventV1MaterialDisputeResolve, task, "trueopen1worker", 120))
	p.drive(ctx)
	if keeper.readCount() != 2 {
		t.Fatalf("reads after the material event = %d", keeper.readCount())
	}
	// Concluded: destroyed and forgotten.
	keeper.mu.Lock()
	keeper.views[task].Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS
	keeper.mu.Unlock()
	_ = p.ObserveEvent(ctx, auditEvent(eventTaskAuditConcluded, task, "trueopen1worker", 130))
	p.drive(ctx)
	if p.keys.Has(task) || p.watch.size() != 0 || p.svc.Tracked() != 0 {
		t.Fatalf("concluded task kept: has=%v watched=%d tracked=%d", p.keys.Has(task), p.watch.size(), p.svc.Tracked())
	}
	// A conclusion for a task this node holds nothing of is ignored.
	var other [32]byte
	other[0] = 0xa2
	_ = p.ObserveEvent(ctx, auditEvent(eventTaskAuditConcluded, other, "trueopen1worker", 131))
	if p.watch.size() != 0 {
		t.Fatal("a conclusion for an unknown task was watched")
	}
}

// After a restart the sampled tasks are found in the key directory; tasks
// beyond the watch limit are still advanced by the reconcile pass.
func TestAuditMaterialPlaneRecoversFromTheKeyDirectoryAndBoundsItsWatchSet(t *testing.T) {
	ctx := context.Background()
	keeper := &planeKeeper{height: 100, views: map[[32]byte]*taskv1.V1AuditMaterialViewV1{}}
	p := newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{Keeper: keeper, WatchLimit: 1})
	var a, b [32]byte
	a[0], b[0] = 0xb1, 0xb2
	for _, id := range [][32]byte{a, b} {
		keeper.views[id] = lockedView(id, "trueopen1worker")
		_ = p.ObserveEvent(ctx, auditEvent(eventTaskSampledForAudit, id, "trueopen1worker", 95))
	}
	if p.watch.size() != 1 || !p.keys.Has(a) || !p.keys.Has(b) {
		t.Fatalf("watched=%d", p.watch.size())
	}
	p.drive(ctx)
	if keeper.readCount() != 1 {
		t.Fatalf("reads = %d", keeper.readCount())
	}
	p.reconcile(ctx) // a is woken, b does not fit and is advanced here
	if keeper.readCount() != 2 {
		t.Fatalf("reads after reconcile = %d", keeper.readCount())
	}
	// Both concluded; a restarted plane over the same key directory finds and destroys them.
	keeper.mu.Lock()
	for _, id := range [][32]byte{a, b} {
		keeper.views[id].Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS
	}
	keeper.mu.Unlock()
	restarted := newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{Keeper: keeper, KeyDir: p.cfg.KeyDir})
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- restarted.Run(runCtx) }()
	deadline := time.Now().Add(5 * time.Second)
	for (restarted.keys.Has(a) || restarted.keys.Has(b)) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if restarted.keys.Has(a) || restarted.keys.Has(b) {
		t.Fatal("restart did not resume the sampled tasks")
	}
}

// The Keeper poller hands the V1 audit events to the registered observer and
// handles them as before.
func TestReconcilerHandsAuditMaterialEventsToTheObserver(t *testing.T) {
	var seen []string
	r := NewReconciler(ReconcilerOptions{OnAuditMaterialEvent: func(_ context.Context, e chainclient.KeeperEvent) error {
		seen = append(seen, e.RawType)
		return nil
	}})
	var id [32]byte
	id[0] = 1
	events := []chainclient.KeeperEvent{
		auditEvent(eventTaskSampledForAudit, id, "w", 5), auditEvent(eventV1MaterialLocked, id, "w", 5),
		auditEvent("task.v1.EventNotAnAuditEvent", id, "w", 5),
	}
	for i := range events {
		events[i].TaskID = ""
		events[i].Attributes = map[string]string{"task_id": hex.EncodeToString(id[:])}
	}
	if _, err := r.Apply(context.Background(), events); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || seen[0] != eventTaskSampledForAudit || seen[1] != eventV1MaterialLocked {
		t.Fatalf("observer saw %v", seen)
	}
	// The runtime slot is a no-op until the plane registers.
	slot := &auditMaterialObserverSlot{}
	if err := slot.observe(context.Background(), events[0]); err != nil {
		t.Fatal(err)
	}
	if id, ok := eventTaskID(events[0]); !ok || id[0] != 1 {
		t.Fatal("task id from the attributes")
	}
}
