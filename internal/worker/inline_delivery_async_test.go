package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/signer"
)

func inlineHarness(t *testing.T, file []byte, mediaType string, taskType uint32) (diffusionHarness, *d5RecordingTaskData) {
	t.Helper()
	generation := diffusionTestGeneration()
	generation.TaskType = taskType
	dh := newDiffusionHarnessFor(t, generation, file, mediaType)
	rec := &d5RecordingTaskData{diffusionTaskData: dh.taskData}
	dh.worker.cfg.TaskData = rec
	dh.worker.cfg.InlineOutputMaxBytes = 8 << 20
	return dh, rec
}

func shortInlineDeadline(t *testing.T, timeout, backoff time.Duration) {
	t.Helper()
	oldTimeout, oldBackoff := inlineDeliveryTimeout, inlineRetryBackoff
	inlineDeliveryTimeout, inlineRetryBackoff = timeout, backoff
	t.Cleanup(func() { inlineDeliveryTimeout, inlineRetryBackoff = oldTimeout, oldBackoff })
}

// A Builder that never answers the inline upload must not delay the receipt: the task path
// returns with its receipt delivered while the inline upload is still hanging, and the upload
// is given up at its own deadline.
func TestInlineDeliveryNeverHoldsTheReceipt(t *testing.T) {
	shortInlineDeadline(t, 400*time.Millisecond, 10*time.Millisecond)
	for _, tc := range []struct {
		name      string
		mediaType string
		taskType  uint32
	}{{"image", "image/png", 5}, {"video", "video/mp4", 7}, {"speech", "audio/wav", 8}} {
		t.Run(tc.name, func(t *testing.T) {
			file := append([]byte("inline "+tc.name+" "), bytes.Repeat([]byte{0x5a}, 32<<10)...)
			dh, rec := inlineHarness(t, file, tc.mediaType, tc.taskType)
			var released atomic.Bool
			rec.inlineHook = func(ctx context.Context, _ int) error {
				<-ctx.Done() // the relay hangs until the Worker lets go
				released.Store(true)
				return builderclient.Retryable(ctx.Err())
			}
			startedAt := time.Now()
			res, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator)
			if err != nil {
				t.Fatalf("a hanging inline relay failed the task: %v", err)
			}
			if released.Load() {
				t.Fatal("the task path waited for the inline upload to end")
			}
			if elapsed := time.Since(startedAt); elapsed > 300*time.Millisecond {
				t.Fatalf("the receipt path took %s with a hanging inline relay", elapsed)
			}
			sum := sha256.Sum256(file)
			if res.TaskDataReceipt.OutputHash != hex.EncodeToString(sum[:]) {
				t.Fatalf("receipt output_hash = %s", res.TaskDataReceipt.OutputHash)
			}
			waited := time.Now()
			dh.worker.inlineDeliveries.Wait()
			if !released.Load() || time.Since(waited) > 2*time.Second {
				t.Fatalf("the inline upload was not given up at its deadline (released=%v, after %s)", released.Load(), time.Since(waited))
			}
			if n := len(rec.inlineCalls()); n != 1 {
				t.Fatalf("inline attempts = %d, want 1 (the deadline leaves no room for a retry)", n)
			}
		})
	}
}

// The inline delivery carries the output-chunk signature the chain's equivocation evidence
// verifies (seq 0, root = SHA-256 of the file), signed with the service key, over the same hash
// as the proof and as the receipt.
func TestInlineDeliverySignsTheOutputChunkStatement(t *testing.T) {
	file := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0x17}, 4096)...)
	dh, rec := inlineHarness(t, file, "image/png", 5)
	event := finalizedTask()
	res, err := dh.worker.HandleDiffusionAssignment(context.Background(), event, dh.generator)
	if err != nil {
		t.Fatal(err)
	}
	dh.worker.inlineDeliveries.Wait()
	if len(rec.inlineProofs) != 1 || len(rec.inlineChunkSigs) != 1 || len(rec.inlineChunkSigs[0]) != 64 {
		t.Fatalf("inline deliveries = %d, chunk signatures = %v", len(rec.inlineProofs), rec.inlineChunkSigs)
	}
	proof := rec.inlineProofs[0]
	sum := sha256.Sum256(file)
	taskHash, err := dispatch.ParseHexHash32(proof.TaskHash)
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := dispatch.ParseHexHash32(proof.DispatchTicketHash)
	if err != nil {
		t.Fatal(err)
	}
	if ticket != [32]byte(dh.worker.cfg.DispatchTicketHash) {
		t.Fatalf("proof dispatch_ticket_hash = %s", proof.DispatchTicketHash)
	}
	digest := dispatch.OutputChunkDigest(dh.worker.cfg.ChainID, taskHash, ticket, 0, sum)
	if err := signer.VerifyDigestSignature(dh.worker.cfg.SignerPubkey, codec.Hash(digest), rec.inlineChunkSigs[0]); err != nil {
		t.Fatalf("output chunk signature: %v", err)
	}
	other := dispatch.OutputChunkDigest(dh.worker.cfg.ChainID, taskHash, ticket, 0, sha256.Sum256([]byte("another file")))
	if signer.VerifyDigestSignature(dh.worker.cfg.SignerPubkey, codec.Hash(other), rec.inlineChunkSigs[0]) == nil {
		t.Fatal("the output chunk signature verifies for another file")
	}
	// One hash everywhere: the proof, the chunk statement and the receipt.
	if proof.OutputHash != "0x"+hex.EncodeToString(sum[:]) || res.TaskDataReceipt.OutputHash != hex.EncodeToString(sum[:]) ||
		res.TaskDataReceipt.TaskHash != strings.TrimPrefix(proof.TaskHash, "0x") ||
		res.TaskDataReceipt.DispatchTicketHash != strings.TrimPrefix(proof.DispatchTicketHash, "0x") {
		t.Fatalf("proof %+v and receipt %+v disagree", proof, res.TaskDataReceipt)
	}
	signed, err := dh.persistence.ReadArtifact(context.Background(), event.TaskID, inlineSignedOutputKind)
	if err != nil || string(signed) != hex.EncodeToString(sum[:]) {
		t.Fatalf("recorded inline output hash = %q, %v", signed, err)
	}
}

// A retryable failure (relay busy, key lookup timed out, upload aborted) is tried once more; a
// refusal is not; neither fails the task.
func TestInlineDeliveryRetriesOnceOnlyWhenRetryable(t *testing.T) {
	shortInlineDeadline(t, 2*time.Second, 5*time.Millisecond)
	file := bytes.Repeat([]byte{0x29}, 2048)
	for _, tc := range []struct {
		name     string
		outcomes []error
		attempts int
	}{
		{"busy_then_accepted", []error{builderclient.Retryable(errors.New("HTTP 503 INLINE_RELAY_BUSY")), nil}, 2},
		{"aborted_twice", []error{builderclient.Retryable(errors.New("HTTP 408 INLINE_MEDIA_UPLOAD_ABORTED")), builderclient.Retryable(errors.New("HTTP 408"))}, 2},
		{"refused", []error{errors.New("HTTP 401 invalid worker inline media service signature")}, 1},
		{"not_mounted", []error{errors.New("HTTP 404")}, 1},
		{"accepted", []error{nil}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dh, rec := inlineHarness(t, file, "audio/wav", 8)
			rec.inlineHook = func(_ context.Context, attempt int) error {
				if attempt > len(tc.outcomes) {
					t.Errorf("unexpected inline attempt %d", attempt)
					return errors.New("unexpected")
				}
				return tc.outcomes[attempt-1]
			}
			if _, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator); err != nil {
				t.Fatalf("the task failed: %v", err)
			}
			dh.worker.inlineDeliveries.Wait()
			if n := len(rec.inlineCalls()); n != tc.attempts {
				t.Fatalf("inline attempts = %d, want %d", n, tc.attempts)
			}
		})
	}
}

// One inline delivery per task: a re-entry by a fresh Worker over the same persistence (the
// receipt path waiting for its dispatch record, or a restart) does not sign or send again.
func TestInlineDeliveryIsAtMostOncePerTask(t *testing.T) {
	file := bytes.Repeat([]byte{0x61}, 1024)
	gate := &toggleDispatchGate{state: DeliveryState{InferDeadlineHeight: 0}}
	dh, rec := inlineHarness(t, file, "image/png", 5)
	dh.worker.cfg.Dispatch = gate
	if _, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator); !errors.Is(err, ErrAwaitingDispatchRecord) {
		t.Fatalf("first pass: %v", err)
	}
	dh.worker.inlineDeliveries.Wait()
	if n := len(rec.inlineCalls()); n != 1 {
		t.Fatalf("inline deliveries after the first pass = %d", n)
	}
	gate.mu.Lock()
	gate.state = DeliveryState{RecordedHeight: 200, InferDeadlineHeight: 240}
	gate.mu.Unlock()
	second := New(dh.worker.cfg) // what the runner does on every re-entry
	if _, err := second.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator); err != nil {
		t.Fatalf("second pass: %v", err)
	}
	second.inlineDeliveries.Wait()
	if n := len(rec.inlineCalls()); n != 1 {
		t.Fatalf("inline deliveries after the re-entry = %d, want still 1", n)
	}
}

// The receipt and the inline delivery are one file. If the generator ever answers a re-entry
// with other bytes than the ones this node signed for inline delivery, no receipt is signed:
// signing it would hand out equivocation evidence against this Worker.
func TestReceiptRefusesAnOutputOtherThanTheInlineOne(t *testing.T) {
	fileA := bytes.Repeat([]byte{0x41}, 1024)
	fileB := bytes.Repeat([]byte{0x42}, 1024)
	gate := &toggleDispatchGate{state: DeliveryState{InferDeadlineHeight: 0}}
	dh, rec := inlineHarness(t, fileA, "image/png", 5)
	dh.worker.cfg.Dispatch = gate
	if _, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator); !errors.Is(err, ErrAwaitingDispatchRecord) {
		t.Fatalf("first pass: %v", err)
	}
	dh.worker.inlineDeliveries.Wait()
	gate.mu.Lock()
	gate.state = DeliveryState{RecordedHeight: 200, InferDeadlineHeight: 240}
	gate.mu.Unlock()
	dh.generator.mu.Lock()
	dh.generator.delivery.File = fileB
	dh.generator.mu.Unlock()
	signedBefore := len(dh.signer.digests)
	second := New(dh.worker.cfg)
	_, err := second.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator)
	if err == nil || !strings.Contains(err.Error(), "inline delivery") {
		t.Fatalf("a receipt over another file than the inline one: err = %v", err)
	}
	second.inlineDeliveries.Wait()
	if len(dh.signer.digests) != signedBefore {
		t.Fatalf("%d more digests were signed for the contradicting file", len(dh.signer.digests)-signedBefore)
	}
	if n := len(rec.inlineCalls()); n != 1 {
		t.Fatalf("inline deliveries = %d, want 1", n)
	}
	if raw, rErr := dh.persistence.ReadArtifact(context.Background(), finalizedTask().TaskID, "worker-infer-receipt"); rErr == nil && len(raw) > 0 {
		t.Fatal("a receipt was retained for the contradicting file")
	}
}

// With the switch off nothing of the inline path runs: no marker, no signature, no upload.
func TestInlineDeliveryOffLeavesNoTrace(t *testing.T) {
	file := bytes.Repeat([]byte{0x33}, 1024)
	dh, rec := inlineHarness(t, file, "video/mp4", 7)
	dh.worker.cfg.InlineOutputMaxBytes = 0
	if _, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator); err != nil {
		t.Fatal(err)
	}
	dh.worker.inlineDeliveries.Wait()
	if n := len(rec.inlineCalls()); n != 0 {
		t.Fatalf("inline deliveries with the switch off = %d", n)
	}
	if raw, err := dh.persistence.ReadArtifact(context.Background(), finalizedTask().TaskID, inlineSignedOutputKind); err == nil && len(raw) > 0 {
		t.Fatal("the inline marker was written with the switch off")
	}
}

// The client puts the output-chunk signature in its own header, and reports 408 and 5xx as
// retryable and other refusals as final.
func TestConnectClientInlineChunkSignatureHeaderAndRetryClasses(t *testing.T) {
	var gotSig, gotProof string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig, gotProof = r.Header.Get(builderclient.InlineOutputChunkSignatureHeader), r.Header.Get(dispatch.InlineMediaProofHeader)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":"INLINE_MEDIA_UPLOAD_ABORTED"}`))
	}))
	defer srv.Close()
	client := builderclient.NewConnectTaskDataClient(srv.Client(), "", builderclient.TaskDataTransport{AllowInsecureEndpoint: true})
	dh := newDiffusionHarness(t)
	data := []byte("inline bytes")
	sum := sha256.Sum256(data)
	h32 := "0x" + strings.Repeat("11", 32)
	proof := dispatch.InlineMediaDeliveryProofV1{
		ChainID: "chain-A", SessionID: h32, TaskID: h32, TaskHash: h32, DispatchTicketHash: h32,
		WorkerOperatorAddress: dh.worker.cfg.WorkerAddress, MediaType: "video/mp4",
		OutputHash: "0x" + hex.EncodeToString(sum[:]), OutputSizeBytes: uint64(len(data)), WorkUnits: 1,
		AnchorRoot: h32, OpeningSizeBytes: 1, OutputFilePath: []string{h32}, ServiceSignature: strings.Repeat("22", 64),
	}
	sig := bytes.Repeat([]byte{0xab}, 64)
	if err := client.DeliverInlineMedia(context.Background(), srv.URL, builderclient.InlineMediaDelivery{Proof: proof, OutputChunkSignature: sig, Data: data}); err != nil {
		t.Fatal(err)
	}
	if gotSig != hex.EncodeToString(sig) || gotProof == "" {
		t.Fatalf("chunk signature header = %q, proof header set = %v", gotSig, gotProof != "")
	}
	if err := client.DeliverInlineMedia(context.Background(), srv.URL, builderclient.InlineMediaDelivery{Proof: proof, Data: data}); err != nil || gotSig != "" {
		t.Fatalf("without a signature: err = %v, header = %q", err, gotSig)
	}
	if err := client.DeliverInlineMedia(context.Background(), srv.URL, builderclient.InlineMediaDelivery{Proof: proof, OutputChunkSignature: sig[:10], Data: data}); err == nil {
		t.Fatal("a short chunk signature was sent")
	}
	for code, retryable := range map[int]bool{408: true, 500: true, 503: true, 400: false, 401: false, 403: false, 404: false, 409: false, 413: false, 422: false, 501: false} {
		status = code
		err := client.DeliverInlineMedia(context.Background(), srv.URL, builderclient.InlineMediaDelivery{Proof: proof, OutputChunkSignature: sig, Data: data})
		if err == nil || builderclient.IsRetryable(err) != retryable {
			t.Errorf("HTTP %d: err = %v, retryable = %v, want %v", code, err, builderclient.IsRetryable(err), retryable)
		}
	}
}

// inlineDeliveryVector is the fixed cross-repo vector of one inline delivery as this Worker
// signs it. The same file is checked by the Builder (nexus internal/inlinemedia) with its own
// verifier and by the API (src/sessions/inline-vector.spec.ts) with its TypeScript one.
type inlineDeliveryVector struct {
	Comment              string `json:"comment"`
	ChainID              string `json:"chain_id"`
	WorkerServicePubkey  string `json:"worker_service_pubkey_hex"`
	FileHex              string `json:"file_hex"`
	FileSHA256           string `json:"file_sha256_hex"`
	ProofHeader          string `json:"proof_header"`
	ProofSigningDigest   string `json:"proof_signing_digest_hex"`
	OutputChunkDigest    string `json:"output_chunk_digest_hex"`
	OutputChunkSignature string `json:"output_chunk_signature_hex"`
	ChunkSignatureHeader string `json:"output_chunk_signature_header_name"`
	ProofHeaderName      string `json:"proof_header_name"`
}

// TestInlineDeliveryCrossRepoVector runs the Worker's real inline path with the fixed test
// service key (RFC 6979 signatures, so the bytes are reproducible) and compares what it sent
// with testdata/inline_delivery_vector.json. UPDATE_INLINE_VECTOR=1 rewrites the file.
func TestInlineDeliveryCrossRepoVector(t *testing.T) {
	file := []byte("\x89PNG\r\n\x1a\n trueopen inline delivery vector v1")
	generation := diffusionTestGeneration()
	dh := newDiffusionHarnessFor(t, generation, file, "image/png")
	rec := &d5RecordingTaskData{diffusionTaskData: dh.taskData}
	dh.worker.cfg.TaskData = rec
	dh.worker.cfg.InlineOutputMaxBytes = 8 << 20
	if _, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator); err != nil {
		t.Fatal(err)
	}
	dh.worker.inlineDeliveries.Wait()
	if len(rec.inlineProofs) != 1 {
		t.Fatalf("inline deliveries = %d", len(rec.inlineProofs))
	}
	proof := rec.inlineProofs[0]
	header, err := dispatch.EncodeInlineMediaProofHeader(proof)
	if err != nil {
		t.Fatal(err)
	}
	proofDigest, err := proof.SigningDigest()
	if err != nil {
		t.Fatal(err)
	}
	taskHash, _ := dispatch.ParseHexHash32(proof.TaskHash)
	ticket, _ := dispatch.ParseHexHash32(proof.DispatchTicketHash)
	sum := sha256.Sum256(file)
	chunkDigest := dispatch.OutputChunkDigest(proof.ChainID, taskHash, ticket, 0, sum)
	got := inlineDeliveryVector{
		Comment:              "Generated by cortex internal/worker TestInlineDeliveryCrossRepoVector; do not edit by hand.",
		ChainID:              proof.ChainID,
		WorkerServicePubkey:  dh.worker.cfg.SignerPubkey,
		FileHex:              hex.EncodeToString(file),
		FileSHA256:           hex.EncodeToString(sum[:]),
		ProofHeader:          header,
		ProofSigningDigest:   hex.EncodeToString(proofDigest[:]),
		OutputChunkDigest:    hex.EncodeToString(chunkDigest[:]),
		OutputChunkSignature: hex.EncodeToString(rec.inlineChunkSigs[0]),
		ChunkSignatureHeader: builderclient.InlineOutputChunkSignatureHeader,
		ProofHeaderName:      dispatch.InlineMediaProofHeader,
	}
	path := filepath.Join("testdata", "inline_delivery_vector.json")
	if os.Getenv("UPDATE_INLINE_VECTOR") == "1" {
		raw, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the vector (UPDATE_INLINE_VECTOR=1 writes it): %v", err)
	}
	var want inlineDeliveryVector
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("the inline delivery bytes changed:\n got  %+v\n want %+v", got, want)
	}
}

// TestInlineDeliveryAgainstARealBuilder is the Worker end of the three-way integration run (Worker ->
// Builder -> API). It is skipped unless CORTEX_INLINE_INTEG_BUILDER names a Builder relay to upload
// to (nexus internal/inlinemedia TestServeRelayForCrossRepoIntegration serves one that knows this
// harness's task, Worker and service key). The Worker's real task path runs, and its inline delivery
// goes out through the real HTTP client. With CORTEX_INLINE_INTEG_EXPECT=hang the Builder is expected
// never to answer: the receipt must not wait for it and the upload must be given up at its deadline.
func TestInlineDeliveryAgainstARealBuilder(t *testing.T) {
	endpoint := os.Getenv("CORTEX_INLINE_INTEG_BUILDER")
	if endpoint == "" {
		t.Skip("set CORTEX_INLINE_INTEG_BUILDER to the base URL of a Builder inline relay")
	}
	expectHang := os.Getenv("CORTEX_INLINE_INTEG_EXPECT") == "hang"
	file := []byte("\x89PNG\r\n\x1a\n trueopen inline delivery vector v1") // the file of the cross-repo vector
	dh := newDiffusionHarnessFor(t, diffusionTestGeneration(), file, "image/png")
	client := builderclient.NewConnectTaskDataClientWithDefaults("", builderclient.TaskDataTransport{AllowInsecureEndpoint: true})
	rec := &d5RecordingTaskData{diffusionTaskData: dh.taskData}
	var forwardErrs []error
	var attempts atomic.Int32
	rec.inlineForward = func(ctx context.Context, delivery builderclient.InlineMediaDelivery) error {
		attempts.Add(1)
		err := client.DeliverInlineMedia(ctx, endpoint, delivery)
		rec.mu.Lock()
		forwardErrs = append(forwardErrs, err)
		rec.mu.Unlock()
		return err
	}
	dh.worker.cfg.TaskData = rec
	dh.worker.cfg.InlineOutputMaxBytes = 8 << 20
	startedAt := time.Now()
	res, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator)
	receiptAfter := time.Since(startedAt)
	if err != nil {
		t.Fatalf("the task failed: %v", err)
	}
	sum := sha256.Sum256(file)
	if res.TaskDataReceipt.OutputHash != hex.EncodeToString(sum[:]) {
		t.Fatalf("receipt output_hash = %s", res.TaskDataReceipt.OutputHash)
	}
	dh.worker.inlineDeliveries.Wait()
	uploadAfter := time.Since(startedAt)
	t.Logf("receipt path returned after %s; inline upload finished after %s; attempts=%d; errors=%v", receiptAfter, uploadAfter, attempts.Load(), forwardErrs)
	if expectHang {
		if receiptAfter > time.Second {
			t.Fatalf("the receipt path took %s against a Builder that does not answer", receiptAfter)
		}
		if uploadAfter < inlineDeliveryTimeout-time.Second || uploadAfter > inlineDeliveryTimeout+3*time.Second {
			t.Fatalf("the upload ended after %s, want about the %s deadline", uploadAfter, inlineDeliveryTimeout)
		}
		if len(forwardErrs) == 0 || forwardErrs[0] == nil {
			t.Fatalf("the hanging upload reported success: %v", forwardErrs)
		}
		return
	}
	if len(forwardErrs) != 1 || forwardErrs[0] != nil {
		t.Fatalf("the Builder did not accept the inline delivery: %v", forwardErrs)
	}
}

var _ = nodewire.IsDiffusionTaskType
