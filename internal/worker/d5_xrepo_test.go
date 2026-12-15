package worker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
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

// pcmWAV is a 16 kHz mono 16-bit PCM WAV of the given length in milliseconds.
func pcmWAV(ms int) []byte {
	samples := 16 * ms
	data := make([]byte, 2*samples)
	h := make([]byte, 44)
	copy(h[0:], "RIFF")
	binary.LittleEndian.PutUint32(h[4:], uint32(36+len(data)))
	copy(h[8:], "WAVEfmt ")
	binary.LittleEndian.PutUint32(h[16:], 16)
	binary.LittleEndian.PutUint16(h[20:], 1)
	binary.LittleEndian.PutUint16(h[22:], 1)
	binary.LittleEndian.PutUint32(h[24:], 16000)
	binary.LittleEndian.PutUint32(h[28:], 32000)
	binary.LittleEndian.PutUint16(h[32:], 2)
	binary.LittleEndian.PutUint16(h[34:], 16)
	copy(h[36:], "data")
	binary.LittleEndian.PutUint32(h[40:], uint32(len(data)))
	return append(h, data...)
}

// D5 round 3 (new 2): a V1 TTS receipt counts the measured milliseconds, the Worker's real billing
// metadata reports the same milliseconds to the real Nexus handler, the Builder scans the delivered
// WAV and verifies them, and the units it verified are exactly the receipt's number, which is what
// the Builder's receipt attestation requires before it may say VERIFIED.
func TestD5CrossRepoSpeechReceiptMillisecondsAgainstRealNexus(t *testing.T) {
	base := strings.TrimRight(strings.TrimSpace(os.Getenv(envXRepoNexusURL)), "/")
	if base == "" {
		t.Skipf("set %s (nexus scripts/d5_xrepo_billing_check.sh) to run against a real Nexus handler", envXRepoNexusURL)
	}
	ctx := context.Background()
	wav := pcmWAV(3_250)
	scan := dispatch.ScanAudioDurationBytes(wav)
	if !scan.Recognized || scan.DurationMS == 0 {
		t.Fatalf("test WAV not recognized: %+v", scan)
	}
	speech := diffusionTestGeneration()
	speech.TaskType = 8
	dh := newDiffusionHarnessFor(t, speech, wav, "audio/wav")
	dh.generator.delivery.MeasuredAudioDurationMS = scan.DurationMS
	gate := &toggleDispatchGate{state: DeliveryState{InferDeadlineHeight: 0}}
	td := &xrepoTaskData{
		d5RecordingTaskData: &d5RecordingTaskData{diffusionTaskData: dh.taskData},
		real:                builderclient.NewConnectTaskDataClient(&http.Client{Timeout: 10 * time.Second}, "", builderclient.TaskDataTransport{AllowInsecureEndpoint: true}),
		baseURL:             base,
	}
	dh.worker.cfg.TaskData = td
	dh.worker.cfg.Dispatch = gate
	dh.worker.cfg.AttachBillingTokenMetadata = true
	dh.worker.cfg.V1SpeechReceiptMilliseconds = func(context.Context, string) (bool, error) { return true, nil }
	event := finalizedTask()
	facts, err := dh.worker.taskFacts(ctx, event.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	nonce, _, err := dh.worker.cfg.TaskDataAuth.CommittedServiceBinding(ctx)
	if err != nil {
		t.Fatal(err)
	}
	setup, _ := json.Marshal(map[string]any{
		"session_id": event.SessionID, "task_id": event.TaskID, "task_hash": facts.AcceptedTaskHash.Hex(),
		"ticket_hash": dh.worker.cfg.DispatchTicketHash.String(), "worker_operator": dh.worker.cfg.WorkerAddress,
		"service_pubkey": dh.worker.cfg.SignerPubkey, "service_address": dh.worker.cfg.SignerAddress,
		"service_authorization_nonce": nonce,
	})
	if resp, err := http.Post(base+"/xrepo/setup", "application/json", bytes.NewReader(setup)); err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("harness setup: %v %v", resp, err)
	}

	// Pass 1, before the record: the audio billing metadata goes to the real Nexus.
	if _, err := dh.worker.HandleDiffusionAssignment(ctx, event, dh.generator); !errors.Is(err, ErrAwaitingDispatchRecord) {
		t.Fatalf("pass 1: %v", err)
	}
	if td.sendErr != nil {
		t.Fatalf("real Nexus refused the audio billing metadata: %v", td.sendErr)
	}
	sessionHex, taskHex := canonicalHash32Hex(event.SessionID), canonicalHash32Hex(event.TaskID)
	if resp, err := http.Post(base+"/xrepo/audio/"+sessionHex+"/"+taskHex, "audio/wav", bytes.NewReader(wav)); err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("deliver audio to harness: %v %v", resp, err)
	}
	// Pass 2, after the record: the V1 receipt.
	gate.mu.Lock()
	gate.state = DeliveryState{RecordedHeight: 200, InferDeadlineHeight: 240}
	gate.mu.Unlock()
	result, err := dh.worker.HandleDiffusionAssignment(ctx, event, dh.generator)
	if err != nil {
		t.Fatal(err)
	}
	receiptUnits := result.TaskDataReceipt.GeneratedTokenCount
	if receiptUnits != scan.DurationMS {
		t.Fatalf("V1 speech receipt counts %d, want the measured %d ms", receiptUnits, scan.DurationMS)
	}

	var rec struct {
		BillingStatus        uint32 `json:"billing_status"`
		AttestedBillingUnits uint64 `json:"attested_billing_units"`
		UnitKind             uint32 `json:"unit_kind"`
		Reason               string `json:"reason"`
	}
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
		if (ok && rec.UnitKind == dispatch.BillingUnitAudioDurationUnits) || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if rec.BillingStatus != dispatch.BillingCheckStatusVerified || rec.AttestedBillingUnits != receiptUnits {
		t.Fatalf("Nexus verified %d ms (status %d, %q); the receipt counts %d ms", rec.AttestedBillingUnits, rec.BillingStatus, rec.Reason, receiptUnits)
	}
}
