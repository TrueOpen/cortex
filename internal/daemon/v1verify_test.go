package daemon

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/internal/v1verify"
	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type v1Keeper struct {
	hubSchema uint32
	role      hubv1.ServiceRoleLockV1
	roleErr   error
	profiles  map[string]chainclient.CurrentModelProfileSnapshot
}

func (k v1Keeper) CommittedHeight(context.Context) (uint64, error) { return 10, nil }
func (k v1Keeper) V1AuditMaterial(context.Context, []byte) (*taskv1.V1AuditMaterialViewV1, error) {
	return nil, chainclient.ErrNotFound
}
func (k v1Keeper) V1TaskFacts(context.Context, []byte) (*taskv1.TaskCoreState, *taskv1.InferReceiptState, error) {
	return nil, nil, chainclient.ErrNotFound
}
func (k v1Keeper) TaskBillingAttestation(context.Context, []byte) (*taskv1.QueryTaskBillingAttestationResponse, error) {
	return nil, chainclient.ErrNotFound
}
func (k v1Keeper) V1DrawHeightSeed(context.Context, uint64) (*taskv1.DrawHeightSeedState, error) {
	return nil, chainclient.ErrNotFound
}
func (k v1Keeper) CommittedCurrentServiceKey(_ context.Context, _, op string) (chainclient.ServiceKeySnapshot, uint64, error) {
	return chainclient.ServiceKeySnapshot{OperatorAddress: op, Status: "ACTIVE", AuthorizationNonce: chainclient.Uint64String(4)}, 10, nil
}
func (k v1Keeper) CurrentModelProfile(_ context.Context, model, _ string) (chainclient.CurrentModelProfileSnapshot, error) {
	p, ok := k.profiles[model]
	if !ok {
		return p, chainclient.ErrNotFound
	}
	return p, nil
}
func (k v1Keeper) ServiceRoleLock(context.Context, string) (hubv1.ServiceRoleLockV1, error) {
	return k.role, k.roleErr
}
func (k v1Keeper) HubParamsSchemaVersion(context.Context) (uint32, error) {
	if k.hubSchema == 0 {
		return 3, nil
	}
	return k.hubSchema, nil
}

// Plan 包 C 测试 7: the path runs on a Verifier-locked node or a configured
// reference node only; a Worker-locked node never runs it.
func TestV1VerifyRunsOnlyOnVerifierOrReferenceNodes(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		role      hubv1.ServiceRoleLockV1
		reference bool
		want      bool
	}{
		{hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_VERIFIER, false, true},
		{hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_WORKER, false, false},
		{hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_WORKER, true, false},
		{hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_UNSPECIFIED, false, false},
		{hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_UNSPECIFIED, true, true},
	} {
		got, _, err := V1VerifyRoleAllowed(ctx, v1Keeper{role: c.role}, "op", c.reference)
		if err != nil || got != c.want {
			t.Fatalf("role %s reference %v: %v %v", c.role, c.reference, got, err)
		}
	}
	if ok, _, err := V1VerifyRoleAllowed(ctx, v1Keeper{roleErr: errors.New("down")}, "op", true); ok || err == nil {
		t.Fatal("an unreadable role lock must not start the path")
	}
	// A chain on Hub params schema 2 has no V1 panels: the path does not run.
	if ok, why, err := V1VerifyRoleAllowed(ctx, v1Keeper{hubSchema: 2, role: hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_VERIFIER}, "op", false); ok || err != nil || !strings.Contains(why, "schema 2") {
		t.Fatalf("schema 2: %v %q %v", ok, why, err)
	}
}

type fakeDownloadClient struct{ err error }

func (f fakeDownloadClient) GetAuditDownloadURL(context.Context, *connect.Request[nexusv1.AuditDownloadRequestV1]) (*connect.Response[nexusv1.AuditDownloadResponseV1], error) {
	return nil, f.err
}

type fakeDialer struct{ c AuditMaterialDownloadClient }

func (d fakeDialer) AuditMaterialClient(context.Context, string) (AuditMaterialDownloadClient, error) {
	return d.c, nil
}

// A NOT_HOLDER answer comes back as a re-route naming the holder; any other
// refusal is an ordinary failure.
func TestFetcherTurnsNotHolderIntoAReroute(t *testing.T) {
	holder := "trueopen1holderxyz"
	op, err := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{7}, 20))
	if err != nil {
		t.Fatal(err)
	}
	f := V1VerifyFetcher{ChainID: "c", Operator: op, Keeper: v1Keeper{},
		Sign: func(context.Context, [32]byte) ([]byte, error) { return make([]byte, 64), nil },
		Builders: fakeDialer{c: fakeDownloadClient{err: connect.NewError(connect.CodeFailedPrecondition,
			errors.New("NOT_HOLDER: the locked material is held by Task Builder "+holder))}}}
	_, err = f.Fetch(context.Background(), "trueopen1asked", [32]byte{1})
	var nh *v1verify.NotHolderError
	if !errors.As(err, &nh) || nh.Holder != holder || nh.Asked != "trueopen1asked" {
		t.Fatalf("not a re-route: %v", err)
	}
	f.Builders = fakeDialer{c: fakeDownloadClient{err: connect.NewError(connect.CodePermissionDenied, errors.New("UNAUTHORIZED: not a Verifier of the task"))}}
	_, err = f.Fetch(context.Background(), "trueopen1asked", [32]byte{1})
	if errors.As(err, &nh) || err == nil || !strings.Contains(err.Error(), "UNAUTHORIZED") {
		t.Fatalf("a denial is a failure, not a re-route: %v", err)
	}
}

// The mixed node fix: a diffusion profile is not bound to the local text engine.
func TestTextModelIDsSkipDiffusionProfiles(t *testing.T) {
	text, image := strings.Repeat("a", 64), strings.Repeat("b", 64)
	cfg := config.Config{LocalIdentity: config.LocalIdentityConfig{SupportedModelProfiles: []string{
		text + "@1=llm_text_v1", image + "@1=image_v1"}}}
	keeper := v1Keeper{profiles: map[string]chainclient.CurrentModelProfileSnapshot{
		text:  {},
		image: {Profile: chainclient.CurrentProfileSnapshot{RuntimeClass: chainclient.RuntimeClassDiffusionStepSample}},
	}}
	ids, err := textModelIDs(context.Background(), keeper, cfg)
	if err != nil || len(ids) != 1 || ids[0] != text {
		t.Fatalf("text ids %v %v", ids, err)
	}
	// Without a profile reader every id is kept, as before.
	ids, err = textModelIDs(context.Background(), struct{}{}, cfg)
	if err != nil || len(ids) != 2 {
		t.Fatalf("fallback ids %v %v", ids, err)
	}
	// A profile read failure keeps the node unready (never binds a guess).
	if _, err := textModelIDs(context.Background(), v1Keeper{}, cfg); err == nil {
		t.Fatal("an unreadable profile must surface")
	}
}

type captureTx struct{ reqs []txclient.Request }

func (c *captureTx) Submit(_ context.Context, r txclient.Request) (txclient.Observation, error) {
	c.reqs = append(c.reqs, r)
	return txclient.Observation{Accepted: true}, nil
}

// Every V1 transaction (and the C4 self-rescue) carries the fee cap: the
// broadcaster refuses a request without one (found in the real-chain run).
func TestV1TransactionsCarryTheFeeCap(t *testing.T) {
	rt := &Runtime{cfg: config.Config{Tx: config.TxConfig{MaxFeeAmount: 1000, FeeDenom: "uusdc"}}}
	ref := &captureTx{}
	op, err := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{8}, 20))
	if err != nil {
		t.Fatal(err)
	}
	tx := V1VerifyTx{Runtime: rt, Reference: ref, ReferenceAddress: op}
	out, err := tx.SubmitReferenceVerdict(context.Background(), &taskv1.MsgSubmitReferenceVerdict{TaskId: make([]byte, 32),
		BillingCheckVerdict: taskv1.BillingCheckVerdictV1_BILLING_CHECK_VERDICT_V1_PASSED, MetricSummary: &taskv1.MetricSummaryV1{}}, 99, nil)
	if err != nil || !out.Accepted || len(ref.reqs) != 1 {
		t.Fatalf("reference verdict: %v %+v", err, out)
	}
	if fc := ref.reqs[0].FeeCap; fc.Amount != 1000 || fc.Denom != "uusdc" || ref.reqs[0].DeadlineHeight != 99 {
		t.Fatalf("request %+v", ref.reqs[0])
	}
	work := &captureTx{}
	rt.WorkloadTx, rt.ServiceAddress = work, op
	if _, err := tx.SubmitReport(context.Background(), [32]byte{1}, v1verify.ReasonBuilderUnavailable, 50); err != nil {
		t.Fatal(err)
	}
	if len(work.reqs) != 1 || work.reqs[0].FeeCap.Amount != 1000 || work.reqs[0].Kind != txclient.MsgReportDataUnavailable {
		t.Fatalf("report %+v", work.reqs)
	}
	// I5 item 3: a V1 seat's commit is marked V1Panel (its reserve is the V1 commit one).
	if _, err := tx.SubmitCommit(context.Background(), nodewire.VerifyCommitV1{SchemaVersion: 1, ChainID: "c", TaskID: bytes.Repeat([]byte{2}, 32),
		VerifyRound: 1, VerifierOperatorAddress: op, ServiceAuthorizationNonce: 3, CommitHash: bytes.Repeat([]byte{3}, 32), ExpiryHeight: 9, ServiceSignature: bytes.Repeat([]byte{4}, 64)}, 50); err != nil {
		t.Fatal(err)
	}
	if last := work.reqs[len(work.reqs)-1]; last.Kind != txclient.MsgSubmitVerifyCommit || !last.V1Panel || last.FeeCap.Amount != 1000 {
		t.Fatalf("V1 commit request %+v", last)
	}
	rescue := auditMaterialRescuer{submitter: rt.WorkloadSubmitter, feeCap: rt.TxFeeCap()}
	if err := rescue.SubmitSignedMaterialReceipt(context.Background(), [32]byte{2}, &taskv1.MsgSubmitSignedMaterialReceipt{
		Receipt: &taskv1.SignedMaterialReceiptV1{TaskId: make([]byte, 32), MaterialBundleHash: make([]byte, 32), AuditKeyFingerprint: make([]byte, 32),
			BuilderServiceSignature: make([]byte, 64), BuilderOperatorAddress: op}}); err != nil {
		t.Fatal(err)
	}
	if last := work.reqs[len(work.reqs)-1]; last.FeeCap.Amount != 1000 {
		t.Fatalf("self-rescue without a fee cap: %+v", last)
	}
}

type roleKeeper struct {
	v1Keeper
	mu     sync.Mutex
	height uint64
	role   hubv1.ServiceRoleLockV1
}

func (k *roleKeeper) CommittedHeight(context.Context) (uint64, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.height++
	return k.height, nil
}
func (k *roleKeeper) ServiceRoleLock(context.Context, string) (hubv1.ServiceRoleLockV1, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.role, nil
}

// LEAD_DECISIONS 第 4 条: a role switched away from VERIFIER stops the V1 path
// at the next block.
func TestV1VerifyStopsWhenTheRoleLockSwitches(t *testing.T) {
	k := &roleKeeper{role: hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_VERIFIER}
	done := make(chan string, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() { done <- WatchV1VerifyRole(ctx, k, "op", false, 5*time.Millisecond) }()
	select {
	case r := <-done:
		t.Fatalf("stopped while still a Verifier: %s", r)
	case <-time.After(50 * time.Millisecond):
	}
	k.mu.Lock()
	k.role = hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_WORKER
	k.mu.Unlock()
	select {
	case r := <-done:
		if r != hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_WORKER.String() {
			t.Fatalf("role %s", r)
		}
	case <-ctx.Done():
		t.Fatal("the path kept running after the switch")
	}
}

type v1TaskReader struct {
	KeeperTaskReader
	v1 bool
}

func (r v1TaskReader) TaskV1ProtocolEnabled(context.Context, string) (bool, error) { return r.v1, nil }

// LEAD_DECISIONS 第 5 条: the legacy verifier-assignment and settlement events
// of a V1 task are skipped quietly, never quarantined; others are not.
func TestReconcilerSkipsV1LegacyEvents(t *testing.T) {
	ctx := context.Background()
	v1 := NewReconciler(ReconcilerOptions{TaskReader: v1TaskReader{v1: true}})
	for _, typ := range []chainclient.KeeperEventType{chainclient.KeeperEventOpenVerifyAccepted, chainclient.KeeperEventSettleAccepted} {
		if !v1.skipV1LegacyEvent(ctx, chainclient.KeeperEvent{Type: typ, TaskID: "aa"}) {
			t.Fatalf("%s of a V1 task must be skipped", typ)
		}
	}
	if v1.skipV1LegacyEvent(ctx, chainclient.KeeperEvent{Type: chainclient.KeeperEventCommitAccepted, TaskID: "aa"}) {
		t.Fatal("only the two legacy events are skipped")
	}
	legacy := NewReconciler(ReconcilerOptions{TaskReader: v1TaskReader{v1: false}})
	if legacy.skipV1LegacyEvent(ctx, chainclient.KeeperEvent{Type: chainclient.KeeperEventSettleAccepted, TaskID: "aa"}) {
		t.Fatal("a pre-V1 task's settlement is not skipped")
	}
}

// LEAD_DECISIONS 第 7 条: the reference operator key loads only from owner-only
// regular files of the configured operator.
func TestReferenceOperatorKeyFiles(t *testing.T) {
	dir := t.TempDir()
	doc, err := signer.EncryptKeystoreV3(strings.Repeat("11", 32), []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	key, pass := filepath.Join(dir, "operator.json"), filepath.Join(dir, "pass")
	if err := os.WriteFile(key, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pass, []byte("pw"), 0o600); err != nil {
		t.Fatal(err)
	}
	probe, err := signer.Open("file://"+dir, signer.OpenOptions{PasswordFile: pass, HRP: "trueopen", KeyRefs: []signer.KeyRef{{Ref: "operator.json"}}})
	if err != nil {
		t.Fatal(err)
	}
	operator, _ := probe.(*signer.LocalSigner).AddressFor("operator.json")
	if _, ref, err := LoadReferenceOperatorKey(key, pass, operator); err != nil || ref != "operator.json" {
		t.Fatalf("owner-only files of the operator refused: %v", err)
	}
	if _, _, err := LoadReferenceOperatorKey(key, pass, "trueopen1someoneelse"); err == nil {
		t.Fatal("another operator's key accepted")
	}
	if err := os.Chmod(key, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadReferenceOperatorKey(key, pass, operator); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("a group-readable key accepted: %v", err)
	}
	if err := os.Chmod(key, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pass, 0o604); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadReferenceOperatorKey(key, pass, operator); err == nil {
		t.Fatal("a world-readable password accepted")
	}
	if err := os.Chmod(pass, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(key, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadReferenceOperatorKey(link, pass, operator); err == nil {
		t.Fatal("a symbolic link accepted")
	}
}

func TestSubmitReferenceVerdictServiceKeyAndOperatorKeyModes(t *testing.T) {
	rt := &Runtime{cfg: config.Config{Tx: config.TxConfig{MaxFeeAmount: 1500, FeeDenom: "uusdc"}}}
	opAddr, err := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{0x18}, 20))
	if err != nil {
		t.Fatal(err)
	}
	svcAddr1, err := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{0x28}, 20))
	if err != nil {
		t.Fatal(err)
	}
	svcAddr2, err := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{0x38}, 20))
	if err != nil {
		t.Fatal(err)
	}
	if opAddr == svcAddr1 {
		t.Fatal("expected distinct operator and service addresses")
	}

	verdict := &taskv1.MsgSubmitReferenceVerdict{
		TaskId:              bytes.Repeat([]byte{0xaa}, 32),
		BillingCheckVerdict: taskv1.BillingCheckVerdictV1_BILLING_CHECK_VERDICT_V1_PASSED,
		MetricSummary:       &taskv1.MetricSummaryV1{},
	}

	// 1. Non-reference node (neither Reference client nor ReferenceUseServiceKey) rejects verdict submission.
	work := &captureTx{}
	rt.WorkloadTx, rt.ServiceAddress = work, svcAddr1
	nonRefTx := V1VerifyTx{Runtime: rt, WorkloadSerial: &sync.Mutex{}, ReferenceSerial: &sync.Mutex{}}
	if _, err := nonRefTx.SubmitReferenceVerdict(context.Background(), verdict, 120, nil); err == nil {
		t.Fatal("non-reference node must refuse SubmitReferenceVerdict")
	}

	// 2. Service-key mode signs and submits via WorkloadTx using the active hot service address,
	// shares WorkloadSerial, and tracks live service-key rotations.
	svcModeTx := V1VerifyTx{Runtime: rt, ReferenceUseServiceKey: true, WorkloadSerial: &sync.Mutex{}, ReferenceSerial: &sync.Mutex{}}
	if svcModeTx.referenceSerial() != svcModeTx.WorkloadSerial {
		t.Fatal("service-key reference verdicts must share WorkloadSerial")
	}
	out, err := svcModeTx.SubmitReferenceVerdict(context.Background(), verdict, 120, nil)
	if err != nil || !out.Accepted || len(work.reqs) != 1 {
		t.Fatalf("service-key reference verdict failed: %v %+v", err, out)
	}
	if !strings.Contains(string(work.reqs[0].Payload), svcAddr1) || strings.Contains(string(work.reqs[0].Payload), opAddr) {
		t.Fatalf("payload must carry hot service address %s, got %s", svcAddr1, string(work.reqs[0].Payload))
	}
	if work.reqs[0].FeeCap.Amount != 1500 || work.reqs[0].DeadlineHeight != 120 {
		t.Fatalf("unexpected request metadata: %+v", work.reqs[0])
	}

	// Rotate active service address on Runtime -> next verdict uses rotated service address automatically.
	rt.ServiceAddress = svcAddr2
	out, err = svcModeTx.SubmitReferenceVerdict(context.Background(), verdict, 125, nil)
	if err != nil || !out.Accepted || len(work.reqs) != 2 {
		t.Fatalf("rotated service-key reference verdict failed: %v %+v", err, out)
	}
	if !strings.Contains(string(work.reqs[1].Payload), svcAddr2) {
		t.Fatalf("rotated payload must carry new service address %s, got %s", svcAddr2, string(work.reqs[1].Payload))
	}

	// 3. Backward-compatible operator-key mode continues to submit via Reference client with opAddr.
	opCapture := &captureTx{}
	opModeTx := V1VerifyTx{
		Runtime:         rt,
		Reference:       opCapture,
		ReferenceAddress: opAddr,
		WorkloadSerial:  &sync.Mutex{},
		ReferenceSerial: &sync.Mutex{},
	}
	out, err = opModeTx.SubmitReferenceVerdict(context.Background(), verdict, 130, nil)
	if err != nil || !out.Accepted || len(opCapture.reqs) != 1 {
		t.Fatalf("operator-key reference verdict failed: %v %+v", err, out)
	}
	if !strings.Contains(string(opCapture.reqs[0].Payload), opAddr) {
		t.Fatalf("operator-key payload must carry operator address %s, got %s", opAddr, string(opCapture.reqs[0].Payload))
	}
}
