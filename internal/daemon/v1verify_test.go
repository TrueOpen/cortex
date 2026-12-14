package daemon

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/v1verify"
	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type v1Keeper struct {
	role     hubv1.ServiceRoleLockV1
	roleErr  error
	profiles map[string]chainclient.CurrentModelProfileSnapshot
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
