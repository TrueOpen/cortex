package daemon

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/taskdataauth"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

const dataReadChainID = "trueopen-test-1"

// dataReadMember is a panel member with a service key: it signs reads of a Worker's data endpoint, and the
// Worker reads its binding from the chain.
type dataReadMember struct {
	operator string
	auth     *taskdataauth.Authenticator
	binding  chainclient.ServiceKeySnapshot
}

type dataReadSigner struct {
	private *secp256k1.PrivateKey
	address string
}

func (s dataReadSigner) SignDigest(_ context.Context, request signer.DigestRequest) ([]byte, error) {
	signature := ecdsa.Sign(s.private, request.Digest[:])
	r, scalar := signature.R(), signature.S()
	out := make([]byte, 64)
	rBytes, sBytes := r.Bytes(), scalar.Bytes()
	copy(out[:32], rBytes[:])
	copy(out[32:], sBytes[:])
	return out, nil
}

func (dataReadSigner) SignCosmosTx(context.Context, signer.CosmosTxRequest) ([]byte, error) {
	return nil, errors.New("not supported")
}

func (dataReadSigner) CanSignCosmosTx() bool { return false }

// dataReadKeys is the chain's current service keys of the members.
type dataReadKeys map[string]chainclient.ServiceKeySnapshot

func (k dataReadKeys) CommittedCurrentServiceKey(_ context.Context, _ string, operator string) (chainclient.ServiceKeySnapshot, uint64, error) {
	binding, ok := k[operator]
	if !ok {
		return chainclient.ServiceKeySnapshot{}, 0, chainclient.ErrNotFound
	}
	return binding, 500, nil
}

func newDataReadMember(t *testing.T, seed byte, operator string, keys dataReadKeys) dataReadMember {
	t.Helper()
	private := secp256k1.PrivKeyFromBytes(bytes.Repeat([]byte{seed}, 32))
	public := private.PubKey().SerializeCompressed()
	address, err := signer.AddressFromCompressedPublicKey("trueopen", public)
	if err != nil {
		t.Fatal(err)
	}
	binding := chainclient.ServiceKeySnapshot{ParticipantType: chainclient.ParticipantTypeCortexNode, OperatorAddress: operator,
		ServiceAddress: address, ServicePubkey: hex.EncodeToString(public), AuthorizationNonce: chainclient.NewUint64String(3), Status: "ACTIVE"}
	keys[operator] = binding
	auth, err := taskdataauth.New(taskdataauth.Config{ServiceKeys: keys, Signer: dataReadSigner{private: private, address: address},
		ChainID: dataReadChainID, OperatorAddress: operator, ServiceAddress: address, ServicePubkey: binding.ServicePubkey,
		ServiceKeyRef: "service", ExpiryBlocks: 20})
	if err != nil {
		t.Fatal(err)
	}
	return dataReadMember{operator: operator, auth: auth, binding: binding}
}

func (m dataReadMember) read(t *testing.T, worker *DiffusionWorker, workerOperator, path, method, taskID, name string) int {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, path, nil)
	header, err := signedHeader(context.Background(), m.auth, workerOperator, method, builderclient.WorkerDataBodyDigest(method, taskID, name))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		request.Header[k] = v
	}
	request.Header.Set(builderclient.WorkerDataTaskHeader, taskID)
	recorder := httptest.NewRecorder()
	worker.Handler().ServeHTTP(recorder, request)
	return recorder.Code
}

// The order input is served only on a read signed by a member of a panel round of the task, addressed to this
// Worker and naming the task; the opening stays public.
func TestDiffusionDataEndpointReads(t *testing.T) {
	h := newDiffusionDaemonHarness(t)
	keys := dataReadKeys{}
	h.worker.cfg.ChainID, h.worker.cfg.ServiceKeys = dataReadChainID, keys
	h.generate(t)
	member := newDataReadMember(t, 0x41, "trueopen1j5me037hs26kmqz7xy6s5f0y224trsphlqjfd2", keys)
	outsider := newDataReadMember(t, 0x42, "trueopen1wltmkp6cpvulh9ya7z0hhw0cpgwsvsdccd5man", keys)
	h.chain.audits[h.f.taskID] = &taskv1.AnchorAuditState{WinnerWorker: hrCortex, Selected: true, SampleHeight: 400,
		Positions: []uint64{1, 2}, OpeningDeadlineHeight: 600,
		PanelRounds: []*taskv1.AnchorPanelRoundState{{PanelRound: 2, Members: []string{member.operator}}}}
	if err := h.worker.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	input := "/ivc/input/" + h.f.taskID
	method := builderclient.ServiceRequestWorkerInput
	if code := member.read(t, h.worker, hrCortex, input, method, h.f.taskID, h.f.taskID); code != http.StatusOK {
		t.Fatalf("a panel member's signed read: %d", code)
	}
	// A requester this node's chain view does not list as a member may be a
	// member drawn a block ago: it is told to come back (audit 3 finding 7).
	if code := outsider.read(t, h.worker, hrCortex, input, method, h.f.taskID, h.f.taskID); code != http.StatusServiceUnavailable {
		t.Fatalf("a read by a requester not (yet) listed as a member: %d, want 503", code)
	}
	// Once the view lists it, the same read is served.
	h.chain.audits[h.f.taskID].PanelRounds[0].Members = append(h.chain.audits[h.f.taskID].PanelRounds[0].Members, outsider.operator)
	if code := outsider.read(t, h.worker, hrCortex, input, method, h.f.taskID, h.f.taskID); code != http.StatusOK {
		t.Fatalf("a member's read once the view caught up: %d", code)
	}
	if code := member.read(t, h.worker, "trueopen1crqu9s7ychrv0jxfet9uenwwelgdr5knutsmxe", input, method, h.f.taskID, h.f.taskID); code != http.StatusForbidden {
		t.Fatalf("a read addressed to another Worker: %d", code)
	}
	if code := member.read(t, h.worker, hrCortex, input, builderclient.ServiceRequestWorkerLora, h.f.taskID, h.f.taskID); code != http.StatusForbidden {
		t.Fatalf("a read signed for another method: %d", code)
	}
	recorder := httptest.NewRecorder()
	h.worker.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, input, nil))
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("an unsigned read of the input: %d", recorder.Code)
	}
	recorder = httptest.NewRecorder()
	h.worker.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/ivc/opening/"+h.f.taskID, nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("the opening is public: %d", recorder.Code)
	}
	// A LoRA name the task's order did not name is not served, whoever asks.
	if code := member.read(t, h.worker, hrCortex, "/ivc/lora/"+h.f.taskID, builderclient.ServiceRequestWorkerLora, h.f.taskID, h.f.taskID); code != http.StatusNotFound {
		t.Fatalf("a LoRA the order did not name: %d", code)
	}
}

// A read this node's chain view is behind on (a requester not listed yet, a
// nonce newer than the view, no audit visible yet) is a 503 with Retry-After,
// which a member retries; a signature for another method stays a 403.
func TestDiffusionDataEndpointLagIsRetryable(t *testing.T) {
	h := newDiffusionDaemonHarness(t)
	keys := dataReadKeys{}
	h.worker.cfg.ChainID, h.worker.cfg.ServiceKeys = dataReadChainID, keys
	h.generate(t)
	member := newDataReadMember(t, 0x41, "trueopen1j5me037hs26kmqz7xy6s5f0y224trsphlqjfd2", keys)
	h.chain.audits[h.f.taskID] = &taskv1.AnchorAuditState{WinnerWorker: hrCortex, Selected: true, SampleHeight: 400,
		Positions: []uint64{1, 2}, OpeningDeadlineHeight: 600}
	if err := h.worker.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	input := "/ivc/input/" + h.f.taskID
	method := builderclient.ServiceRequestWorkerInput
	request := httptest.NewRequest(http.MethodGet, input, nil)
	header, err := signedHeader(context.Background(), member.auth, hrCortex, method, builderclient.WorkerDataBodyDigest(method, h.f.taskID, h.f.taskID))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		request.Header[k] = v
	}
	recorder := httptest.NewRecorder()
	h.worker.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusServiceUnavailable || recorder.Header().Get("Retry-After") == "" {
		t.Fatalf("a read before the draw is visible here: %d, Retry-After %q", recorder.Code, recorder.Header().Get("Retry-After"))
	}
	// The member rotated its key: it signs with nonce 3 (its own view) while
	// this node's view still holds nonce 2.
	h.chain.audits[h.f.taskID].PanelRounds = []*taskv1.AnchorPanelRoundState{{PanelRound: 2, Members: []string{member.operator}}}
	signerView := dataReadKeys{}
	rotated := newDataReadMember(t, 0x41, member.operator, signerView)
	stale := rotated.binding
	stale.AuthorizationNonce = chainclient.NewUint64String(2)
	keys[member.operator] = stale
	if code := rotated.read(t, h.worker, hrCortex, input, method, h.f.taskID, h.f.taskID); code != http.StatusServiceUnavailable {
		t.Fatalf("a nonce newer than this view: %d, want 503", code)
	}
	keys[member.operator] = member.binding
	if code := member.read(t, h.worker, hrCortex, input, builderclient.ServiceRequestWorkerLora, h.f.taskID, h.f.taskID); code != http.StatusForbidden {
		t.Fatalf("a read signed for another method: %d", code)
	}
}
