package worker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/modelservice"
)

// envXRepoNexusURL points at Nexus's TestCrossRepoHarnessServe (its real billing check handlers);
// scripts/d5_xrepo_billing_check.sh in the nexus repository starts both sides.
const envXRepoNexusURL = "CORTEX_D5_XREPO_NEXUS_URL"

// xrepoTaskData forwards the Worker's billing metadata delivery to the real ConnectTaskDataClient
// aimed at the real Nexus handler; everything else stays the harness's recording fake.
type xrepoTaskData struct {
	*d5RecordingTaskData
	real    *builderclient.ConnectTaskDataClient
	baseURL string
	sendErr error
}

func (x *xrepoTaskData) SubmitWorkerBillingMetadata(
	ctx context.Context,
	_ string,
	proof dispatch.WorkerBillingMetadataProofV1,
	ids []uint32,
	segments *dispatch.CanonicalTextSegmentsV1,
) error {
	_ = x.d5RecordingTaskData.SubmitWorkerBillingMetadata(ctx, "", proof, ids, segments)
	x.sendErr = x.real.SubmitWorkerBillingMetadata(ctx, x.baseURL, proof, ids, segments)
	return x.sendErr
}

type xrepoRecord struct {
	BillingStatus            uint32  `json:"billing_status"`
	BillingAnomalyClass      uint32  `json:"billing_anomaly_class"`
	VerifiedPromptTokens     *uint64 `json:"prompt_tokens"`
	VerifiedCompletionTokens *uint64 `json:"completion_tokens"`
	CanonicalContentHex      string  `json:"canonical_content_sha256"`
	Reason                   string  `json:"reason"`
}

// The Worker's real pre-chain billing metadata path (deliverPreChainWorkerBillingMeta: proof
// fields, session_id/task_id forms, signature, V2 body with three segments) through the real
// Cortex client into the real Nexus WorkerMetaHandler and check, with no mock on either side of
// the wire. The task's session id is the harness's unprefixed form, the case that broke round 1.
func TestD5CrossRepoWorkerMetaAgainstRealNexus(t *testing.T) {
	base := strings.TrimRight(strings.TrimSpace(os.Getenv(envXRepoNexusURL)), "/")
	if base == "" {
		t.Skipf("set %s (nexus scripts/d5_xrepo_billing_check.sh) to run against a real Nexus handler", envXRepoNexusURL)
	}
	ctx := context.Background()
	h := newHarness(t)
	event := finalizedTask()
	h.seedPreparedOutput(t, event)
	if strings.HasPrefix(event.SessionID, "0x") {
		t.Fatalf("fixture session id %q is expected without 0x", event.SessionID)
	}
	gate := &toggleDispatchGate{state: DeliveryState{InferDeadlineHeight: 0}}
	td := &xrepoTaskData{
		d5RecordingTaskData: &d5RecordingTaskData{diffusionTaskData: &diffusionTaskData{recordingTaskData: h.worker.cfg.TaskData.(*recordingTaskData)}},
		real:                builderclient.NewConnectTaskDataClient(&http.Client{Timeout: 10 * time.Second}, "", builderclient.TaskDataTransport{AllowInsecureEndpoint: true}),
		baseURL:             base,
	}
	h.worker.cfg.TaskData = td
	h.worker.cfg.Dispatch = gate
	h.worker.cfg.AttachBillingTokenMetadata = true

	output, err := h.persistence.ReadArtifact(ctx, event.TaskID, "worker-output")
	if err != nil {
		t.Fatal(err)
	}
	rawIDs, err := h.persistence.ReadArtifact(ctx, event.TaskID, "worker-token-ids-material")
	if err != nil {
		t.Fatal(err)
	}
	ids, err := modelservice.DecodeTokenIDsArtifact(rawIDs)
	if err != nil || len(ids.Generated) == 0 {
		t.Fatalf("token ids artifact: %v", err)
	}
	for i, id := range ids.Generated {
		if id != ids.Generated[0]+uint32(i) {
			t.Fatalf("fake engine ids are expected consecutive, got %v", ids.Generated)
		}
	}
	facts, err := h.worker.taskFacts(ctx, event.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	nonce, _, err := h.worker.cfg.TaskDataAuth.CommittedServiceBinding(ctx)
	if err != nil {
		t.Fatal(err)
	}
	setup, _ := json.Marshal(map[string]any{
		"session_id": event.SessionID, "task_id": event.TaskID, "task_hash": facts.AcceptedTaskHash.Hex(),
		"ticket_hash": h.worker.cfg.DispatchTicketHash.String(), "worker_operator": h.worker.cfg.WorkerAddress,
		"service_pubkey": h.worker.cfg.SignerPubkey, "service_address": h.worker.cfg.SignerAddress,
		"service_authorization_nonce": nonce, "output_b64": base64.StdEncoding.EncodeToString(output),
		"first_token_id": ids.Generated[0], "token_count": len(ids.Generated),
	})
	resp, err := http.Post(base+"/xrepo/setup", "application/json", bytes.NewReader(setup))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("harness setup answered %d", resp.StatusCode)
	}

	if _, err := h.worker.HandleAssignmentFinalized(ctx, event); !errors.Is(err, ErrAwaitingDispatchRecord) {
		t.Fatalf("HandleAssignmentFinalized before the record: %v", err)
	}
	if td.sendErr != nil {
		t.Fatalf("real Nexus refused the Worker's billing metadata: %v", td.sendErr)
	}

	sessionHex, taskHex := canonicalHash32Hex(event.SessionID), canonicalHash32Hex(event.TaskID)
	var rec xrepoRecord
	deadline := time.Now().Add(5 * time.Second)
	for {
		r, err := http.Get(base + "/xrepo/outcome/" + sessionHex + "/" + taskHex)
		if err != nil {
			t.Fatal(err)
		}
		ok := r.StatusCode == http.StatusOK
		if ok {
			_ = json.NewDecoder(r.Body).Decode(&rec)
		}
		_ = r.Body.Close()
		if ok || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if rec.BillingStatus != dispatch.BillingCheckStatusVerified || rec.VerifiedCompletionTokens == nil ||
		*rec.VerifiedCompletionTokens != uint64(len(ids.Generated)) || rec.VerifiedPromptTokens == nil ||
		*rec.VerifiedPromptTokens != uint64(len(ids.Input)) {
		t.Fatalf("Nexus outcome for the honest Worker: %+v", rec)
	}
	seg := h.worker.extractCanonicalSegments(output)
	want := dispatch.CanonicalTextContentSHA256(seg.VisibleUTF8, seg.ReasoningUTF8, seg.ToolCalls)
	if rec.CanonicalContentHex != "0x"+hex.EncodeToString(want[:]) {
		t.Fatalf("Nexus canonical content %s, Cortex computes 0x%x", rec.CanonicalContentHex, want)
	}

	// The same client with a forged signature is refused as a non-retryable 401 (no fallback loop).
	forged := td.workerMetaProofs[0]
	forged.ServiceSignature = strings.Repeat("22", 64)
	err = td.real.SubmitWorkerBillingMetadata(ctx, base, forged, ids.Generated, seg)
	if err == nil || builderclient.IsRetryable(err) || !strings.Contains(err.Error(), "401") {
		t.Fatalf("forged metadata: %v", err)
	}
}
