package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/signer"
)

type toggleDispatchGate struct {
	mu       sync.Mutex
	state    DeliveryState
	receipts []builderclient.SignedInferReceipt
}

func (g *toggleDispatchGate) DeliveryState(context.Context, codec.Hash) (DeliveryState, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.state, nil
}

func (g *toggleDispatchGate) ReceiptSigned(_ context.Context, _ codec.Hash, receipt builderclient.SignedInferReceipt) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.receipts = append(g.receipts, receipt)
	return nil
}

type d5RecordingTaskData struct {
	*diffusionTaskData
	mu              sync.Mutex
	inlineErr       error
	workerMetaErr   error
	inlineProofs    []dispatch.InlineMediaDeliveryProofV1
	inlinePayloads  [][]byte
	inlineChunkSigs [][]byte
	// inlineHook, when set, decides the outcome of each inline delivery (attempt counts from 1).
	inlineHook func(ctx context.Context, attempt int) error
	// inlineForward, when set, sends each inline delivery on (to a real Builder in the integration test).
	inlineForward      func(ctx context.Context, delivery builderclient.InlineMediaDelivery) error
	workerMetaProofs   []dispatch.WorkerBillingMetadataProofV1
	workerMetaTokens   [][]uint32
	workerMetaSegments []*dispatch.CanonicalTextSegmentsV1
	submitReqs         []builderclient.SubmitInferReceiptRequest
	uploadAudioDurMS   []uint64
}

func (d *d5RecordingTaskData) DeliverInlineMedia(ctx context.Context, _ string, delivery builderclient.InlineMediaDelivery) error {
	d.mu.Lock()
	d.inlineProofs = append(d.inlineProofs, delivery.Proof)
	d.inlinePayloads = append(d.inlinePayloads, append([]byte(nil), delivery.Data...))
	d.inlineChunkSigs = append(d.inlineChunkSigs, append([]byte(nil), delivery.OutputChunkSignature...))
	hook, err, forward := d.inlineHook, d.inlineErr, d.inlineForward
	d.mu.Unlock()
	if forward != nil {
		return forward(ctx, delivery)
	}
	if hook != nil {
		return hook(ctx, len(d.inlineCalls()))
	}
	return err
}

// inlineCalls returns the proofs of the inline deliveries attempted so far.
func (d *d5RecordingTaskData) inlineCalls() []dispatch.InlineMediaDeliveryProofV1 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]dispatch.InlineMediaDeliveryProofV1(nil), d.inlineProofs...)
}

func (d *d5RecordingTaskData) SubmitWorkerBillingMetadata(
	_ context.Context,
	_ string,
	proof dispatch.WorkerBillingMetadataProofV1,
	ids []uint32,
	segments *dispatch.CanonicalTextSegmentsV1,
) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.workerMetaProofs = append(d.workerMetaProofs, proof)
	d.workerMetaTokens = append(d.workerMetaTokens, append([]uint32(nil), ids...))
	if segments != nil {
		cp := *segments
		d.workerMetaSegments = append(d.workerMetaSegments, &cp)
	} else {
		d.workerMetaSegments = append(d.workerMetaSegments, nil)
	}
	return d.workerMetaErr
}

func (d *d5RecordingTaskData) SubmitInferReceipt(ctx context.Context, endpoint string, req builderclient.SubmitInferReceiptRequest) error {
	d.mu.Lock()
	d.submitReqs = append(d.submitReqs, req)
	d.mu.Unlock()
	return d.diffusionTaskData.SubmitInferReceipt(ctx, endpoint, req)
}

func (d *d5RecordingTaskData) UploadTaskResultObject(ctx context.Context, endpoint string, req builderclient.UploadTaskResultRequest) (builderclient.TaskDataMetadata, error) {
	d.mu.Lock()
	if req.InferReceipt != nil {
		d.uploadAudioDurMS = append(d.uploadAudioDurMS, req.MeasuredAudioDurationMS)
	}
	d.mu.Unlock()
	return d.diffusionTaskData.UploadTaskResultObject(ctx, endpoint, req)
}

func TestD5InlineMediaSwitchOffPreservesBaselineAndSwitchOnStreamsZeroChainWait(t *testing.T) {
	t.Run("SwitchOff_WaitsForDispatchRecordWithoutInlineDelivery", func(t *testing.T) {
		gate := &toggleDispatchGate{state: DeliveryState{InferDeadlineHeight: 0}}
		dh := newDiffusionHarness(t)
		rec := &d5RecordingTaskData{diffusionTaskData: dh.taskData}
		dh.worker.cfg.TaskData = rec
		dh.worker.cfg.Dispatch = gate
		dh.worker.cfg.InlineOutputMaxBytes = 0 // OFF

		_, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator)
		if !errors.Is(err, ErrAwaitingDispatchRecord) {
			t.Fatalf("expected ErrAwaitingDispatchRecord, got %v", err)
		}
		if len(rec.inlineProofs) != 0 {
			t.Fatalf("expected 0 inline deliveries when InlineOutputMaxBytes=0, got %d", len(rec.inlineProofs))
		}
	})

	t.Run("SwitchOn_SmallMediaDeliveredPreChain_CanonicalSessionID_And_LargeMediaFallsBack", func(t *testing.T) {
		smallPNG := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0x42}, 64*1024)...)
		gate := &toggleDispatchGate{state: DeliveryState{InferDeadlineHeight: 0}} // Paused chain!
		dh := newDiffusionHarnessFor(t, diffusionTestGeneration(), smallPNG, "image/png")
		dh.generator.delivery.MeasuredAudioDurationMS = 3250
		rec := &d5RecordingTaskData{diffusionTaskData: dh.taskData}
		dh.worker.cfg.TaskData = rec
		dh.worker.cfg.Dispatch = gate
		dh.worker.cfg.InlineOutputMaxBytes = dispatch.RecommendedInlineOutputMaxBytes // 2 MiB ON
		dh.worker.cfg.AttachBillingTokenMetadata = true

		// Pass 1: Chain block not produced yet (InferDeadlineHeight == 0).
		// Worker MUST deliver small PNG inline immediately with canonical 0x+64hex session_id and valid service signature!
		_, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator)
		if !errors.Is(err, ErrAwaitingDispatchRecord) {
			t.Fatalf("expected ErrAwaitingDispatchRecord while chain paused, got %v", err)
		}
		dh.worker.inlineDeliveries.Wait()
		if len(rec.inlineProofs) != 1 || !bytes.Equal(rec.inlinePayloads[0], smallPNG) {
			t.Fatalf("expected 1 pre-chain inline PNG delivery, got %d", len(rec.inlineProofs))
		}
		proof := rec.inlineProofs[0]
		if !dispatch.IsCanonicalHexHash32(proof.SessionID) || !dispatch.IsCanonicalHexHash32(proof.TaskID) {
			t.Fatalf("expected canonical 0x+64 lowercase hex session_id/task_id, got session=%q task=%q", proof.SessionID, proof.TaskID)
		}
		digest, err := proof.SigningDigest()
		if err != nil {
			t.Fatalf("SigningDigest: %v", err)
		}
		sigBytes, _ := hex.DecodeString(proof.ServiceSignature)
		if err := signer.VerifyDigestSignature(dh.worker.cfg.SignerPubkey, codec.Hash(digest), sigBytes); err != nil {
			t.Fatalf("inline proof service signature invalid: %v", err)
		}
		wantSum := sha256.Sum256(smallPNG)
		if proof.OutputHash != "0x"+hex.EncodeToString(wantSum[:]) || proof.MeasuredAudioDurationMS != 3250 {
			t.Fatalf("unexpected inline proof fields: %+v", proof)
		}
		if len(rec.workerMetaProofs) != 1 || rec.workerMetaProofs[0].MeasuredAudioDurationMS != 3250 ||
			!dispatch.IsCanonicalHexHash32(rec.workerMetaProofs[0].SessionID) {
			t.Fatalf("expected pre-chain audio WorkerBillingMetadataProofV1 with MeasuredAudioDurationMS=3250, got %+v", rec.workerMetaProofs)
		}

		// Pass 2: Chain block finally lands -> signs InferReceiptV3 & uploads to TaskData WITHOUT re-sending inline media!
		gate.mu.Lock()
		gate.state = DeliveryState{RecordedHeight: 200, InferDeadlineHeight: 240}
		gate.mu.Unlock()

		res, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator)
		if err != nil {
			t.Fatalf("post-record HandleDiffusionAssignment failed: %v", err)
		}
		dh.worker.inlineDeliveries.Wait()
		if len(rec.inlineProofs) != 1 {
			t.Fatalf("expected inline media not to be resent on post-record pass, got %d", len(rec.inlineProofs))
		}
		if res.TaskDataReceipt.OutputHash != hex.EncodeToString(wantSum[:]) {
			t.Fatalf("receipt output_hash mismatch: %s", res.TaskDataReceipt.OutputHash)
		}
		if len(rec.uploadAudioDurMS) == 0 || rec.uploadAudioDurMS[0] != 3250 {
			t.Fatalf("expected MeasuredAudioDurationMS=3250 attached to UploadTaskResultObject, got %v", rec.uploadAudioDurMS)
		}

		// Large file (> 2 MiB) skips inline delivery and falls back to normal TaskData upload.
		largeMP4 := bytes.Repeat([]byte{0x77}, int(dispatch.RecommendedInlineOutputMaxBytes)+1024)
		videoGen := diffusionTestGeneration()
		videoGen.TaskType = 7
		dhLarge := newDiffusionHarnessFor(t, videoGen, largeMP4, "video/mp4")
		recLarge := &d5RecordingTaskData{diffusionTaskData: dhLarge.taskData}
		dhLarge.worker.cfg.TaskData = recLarge
		dhLarge.worker.cfg.InlineOutputMaxBytes = dispatch.RecommendedInlineOutputMaxBytes
		if _, err := dhLarge.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dhLarge.generator); err != nil {
			t.Fatalf("large file fallback delivery failed: %v", err)
		}
		dhLarge.worker.inlineDeliveries.Wait()
		if len(recLarge.inlineProofs) != 0 {
			t.Fatalf("expected >2MiB file to skip inline delivery, got %d inline calls", len(recLarge.inlineProofs))
		}
	})

	t.Run("InlineRelayFailures_400_401_409_500_503_Timeout_FallBackCleanlyWithoutFailingOrder", func(t *testing.T) {
		smallPNG := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0x33}, 8*1024)...)
		failures := []struct {
			name string
			err  error
		}{
			{"HTTP_400", errors.New("deliver inline media refused HTTP 400: invalid session_id")},
			{"HTTP_401", errors.New("deliver inline media refused HTTP 401: unauthorized")},
			{"HTTP_409", errors.New("deliver inline media refused HTTP 409: conflict")},
			{"HTTP_500", builderclient.Retryable(errors.New("deliver inline media answered HTTP 500"))},
			{"HTTP_503", builderclient.Retryable(errors.New("deliver inline media answered HTTP 503: chain authority unavailable"))},
			{"NetworkTimeout", builderclient.Retryable(context.DeadlineExceeded)},
		}
		for _, tc := range failures {
			t.Run(tc.name, func(t *testing.T) {
				dh := newDiffusionHarnessFor(t, diffusionTestGeneration(), smallPNG, "image/png")
				rec := &d5RecordingTaskData{diffusionTaskData: dh.taskData, inlineErr: tc.err}
				dh.worker.cfg.TaskData = rec
				dh.worker.cfg.InlineOutputMaxBytes = dispatch.RecommendedInlineOutputMaxBytes

				res, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator)
				if err != nil {
					t.Fatalf("inline failure %s must NOT fail miner order, got err: %v", tc.name, err)
				}
				dh.worker.inlineDeliveries.Wait()
				wantSum := sha256.Sum256(smallPNG)
				if res.TaskDataReceipt.OutputHash != hex.EncodeToString(wantSum[:]) {
					t.Fatalf("baseline receipt/upload did not succeed on fallback: %+v", res)
				}
			})
		}
	})
}

func TestD5TextBillingMetadataSwitchOffAndOnAndThreeSegments(t *testing.T) {
	t.Run("SwitchOff_OmitsOffChainTokenMetadata", func(t *testing.T) {
		h := newHarness(t)
		event := finalizedTask()
		h.seedPreparedOutput(t, event)
		rec := &d5RecordingTaskData{diffusionTaskData: &diffusionTaskData{recordingTaskData: h.worker.cfg.TaskData.(*recordingTaskData)}}
		h.worker.cfg.TaskData = rec
		h.worker.cfg.AttachBillingTokenMetadata = false // OFF

		if _, err := h.worker.HandleAssignmentFinalized(context.Background(), event); err != nil {
			t.Fatalf("HandleAssignmentFinalized: %v", err)
		}
		if len(rec.workerMetaProofs) != 0 {
			t.Fatalf("expected 0 pre-chain worker meta calls when switch OFF, got %d", len(rec.workerMetaProofs))
		}
		if len(rec.submitReqs) != 1 || rec.submitReqs[0].PromptTokens != nil || len(rec.submitReqs[0].GeneratedTokenIDs) != 0 {
			t.Fatalf("expected bare SubmitInferReceiptRequest when switch OFF, got %+v", rec.submitReqs)
		}
	})

	t.Run("SwitchOn_DeliversSignedTokenMetadataAndThreeSegmentsPreChainAtFin", func(t *testing.T) {
		h := newHarness(t)
		event := finalizedTask()
		h.seedPreparedOutput(t, event)
		gate := &toggleDispatchGate{state: DeliveryState{InferDeadlineHeight: 0}}
		rec := &d5RecordingTaskData{diffusionTaskData: &diffusionTaskData{recordingTaskData: h.worker.cfg.TaskData.(*recordingTaskData)}}
		h.worker.cfg.TaskData = rec
		h.worker.cfg.Dispatch = gate
		h.worker.cfg.AttachBillingTokenMetadata = true // ON

		// Pass 1: Fin delivered pre-chain while chain block is delayed (InferDeadlineHeight == 0).
		_, err := h.worker.HandleAssignmentFinalized(context.Background(), event)
		if !errors.Is(err, ErrAwaitingDispatchRecord) {
			t.Fatalf("expected ErrAwaitingDispatchRecord, got %v", err)
		}
		if len(rec.workerMetaProofs) != 1 {
			t.Fatalf("expected 1 pre-chain worker billing metadata delivery at Fin, got %d", len(rec.workerMetaProofs))
		}
		rawTokens, err := h.persistence.ReadArtifact(context.Background(), event.TaskID, "worker-token-ids-material")
		if err != nil {
			t.Fatal(err)
		}
		wantIDs, err := modelservice.DecodeTokenIDsArtifact(rawTokens)
		if err != nil {
			t.Fatal(err)
		}
		metaProof := rec.workerMetaProofs[0]
		if !dispatch.IsCanonicalHexHash32(metaProof.SessionID) || !dispatch.IsCanonicalHexHash32(metaProof.TaskID) {
			t.Fatalf("expected canonical 0x+64 lowercase hex session_id/task_id, got %+v", metaProof)
		}
		if metaProof.PromptTokens != uint64(len(wantIDs.Input)) || metaProof.GeneratedTokenCount != uint64(len(wantIDs.Generated)) {
			t.Fatalf("unexpected token counts in proof: %+v vs input=%d gen=%d", metaProof, len(wantIDs.Input), len(wantIDs.Generated))
		}
		metaDigest, err := metaProof.SigningDigest()
		if err != nil {
			t.Fatal(err)
		}
		metaSig, _ := hex.DecodeString(metaProof.ServiceSignature)
		if err := signer.VerifyDigestSignature(h.worker.cfg.SignerPubkey, codec.Hash(metaDigest), metaSig); err != nil {
			t.Fatalf("worker billing meta proof signature invalid: %v", err)
		}
		if len(rec.workerMetaSegments) != 1 || rec.workerMetaSegments[0] == nil {
			t.Fatalf("expected 3-segment CanonicalTextSegmentsV1 payload on SubmitWorkerBillingMetadata")
		}

		// Verify 3-segment extraction with Qwen3 implicit reasoning + Hermes tool call.
		h.worker.cfg.SegmentParserSpec = dispatch.SegmentParserSpecV1{
			ReasoningParser:        "qwen3@1",
			StartsInReasoningBlock: true,
			ToolCallParser:         "hermes@1",
		}
		qwenRaw := []byte("User asked for Tokyo weather; call get_weather first.</think>\n\nHere is the weather query.<tool_call>\n{\"name\":\"get_weather\",\"arguments\":{\"city\":\"Tokyo\",\"unit\":\"celsius\"}}\n</tool_call><tool_call>\n{\"name\":\"get_time\",\"arguments\":{\"tz\":\"Asia/Tokyo\"}}\n</tool_call>")
		seg := h.worker.extractCanonicalSegments(qwenRaw)
		gotContentHash := dispatch.CanonicalTextContentSHA256(seg.VisibleUTF8, seg.ReasoningUTF8, seg.ToolCalls)
		if hex.EncodeToString(gotContentHash[:]) != dispatch.GoldenVector1CanonicalContentSHA256Hex {
			t.Fatalf("extracted 3-segment content hash = %x, want Golden Vector 1 %s (seg=%+v)",
				gotContentHash, dispatch.GoldenVector1CanonicalContentSHA256Hex, *seg)
		}

		// Pass 2: Chain block lands -> SubmitInferReceipt carries PromptTokens + GeneratedTokenIDs, no duplicate pre-chain call.
		gate.mu.Lock()
		gate.state = DeliveryState{RecordedHeight: 200, InferDeadlineHeight: 240}
		gate.mu.Unlock()
		if _, err := h.worker.HandleAssignmentFinalized(context.Background(), event); err != nil {
			t.Fatalf("post-record HandleAssignmentFinalized: %v", err)
		}
		if len(rec.workerMetaProofs) != 1 {
			t.Fatalf("expected no duplicate pre-chain meta call on re-entry, got %d", len(rec.workerMetaProofs))
		}
		if len(rec.submitReqs) != 1 || rec.submitReqs[0].PromptTokens == nil ||
			*rec.submitReqs[0].PromptTokens != uint64(len(wantIDs.Input)) ||
			len(rec.submitReqs[0].GeneratedTokenIDs) != len(wantIDs.Generated) ||
			rec.submitReqs[0].Segments == nil {
			t.Fatalf("expected SubmitInferReceiptRequest to carry prompt, generated token IDs & 3 segments, got %+v", rec.submitReqs)
		}
	})
}

func TestD5ConnectClientWireFormatAndCrossRepoGoldenVectors(t *testing.T) {
	// 1. Assert Cortex nodewire.GeneratedTokenIDsHash matches fixed Cross-Repo Golden Vector 0.
	vec0Hash, err := nodewire.GeneratedTokenIDsHash(dispatch.GoldenVector0TokenIDs())
	if err != nil {
		t.Fatalf("nodewire.GeneratedTokenIDsHash: %v", err)
	}
	if vec0Hash.String() != dispatch.GoldenVector0GeneratedTokenIDsHashHex {
		t.Fatalf("Vector 0 mismatch: got %s, want %s", vec0Hash.String(), dispatch.GoldenVector0GeneratedTokenIDsHashHex)
	}

	// 2. Assert fixed Cross-Repo Golden Vectors 1, 2, 3 independently in Cortex.
	for _, v := range dispatch.CrossRepoBillingGoldenVectors() {
		t.Run(v.Name, func(t *testing.T) {
			for idx, vis := range v.VisibleVariants {
				contentHash := dispatch.CanonicalTextContentSHA256(vis, v.Reasoning, v.ToolCalls)
				if got := hex.EncodeToString(contentHash[:]); got != v.CanonicalContentSHA256Hex {
					t.Fatalf("variant[%d] CanonicalContentSHA256 = %s, want %s", idx, got, v.CanonicalContentSHA256Hex)
				}
				attestDigest, err := dispatch.AttestedBillingDigest(
					dispatch.BillingCheckStatusPending,
					dispatch.BillingAnomalySuspectedMismatch,
					v.ChainID,
					v.TaskID,
					v.UnitKind,
					v.AttestedUnits,
					contentHash,
					v.RuleVersion,
				)
				if err != nil {
					t.Fatalf("AttestedBillingDigest: %v", err)
				}
				if got := hex.EncodeToString(attestDigest[:]); got != v.AttestedBillingDigestHex {
					t.Fatalf("variant[%d] AttestedBillingDigest = %s, want %s", idx, got, v.AttestedBillingDigestHex)
				}
			}
		})
	}

	// 3. Assert ConnectTaskDataClient sends canonical 0x+64hex URL paths and V2 3-segment body over HTTP.
	var (
		gotInlinePath string
		gotMetaPath   string
		gotMetaBody   []byte
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/media/inline/"):
			gotInlinePath = r.URL.Path
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"accepted":true}`))
		case strings.HasPrefix(r.URL.Path, "/v1/billing/worker-meta/"):
			gotMetaPath = r.URL.Path
			gotMetaBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"accepted":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := builderclient.NewConnectTaskDataClient(srv.Client(), "", builderclient.TaskDataTransport{AllowInsecureEndpoint: true})
	dhWire := newDiffusionHarness(t)
	rawSessionNo0x := strings.Repeat("AB", 32) // uppercase without 0x -> must be canonicalized to 0x + lowercase!
	rawTaskNo0x := strings.Repeat("CD", 32)
	zero32Hex := "0x" + strings.Repeat("11", 32)
	wantPathSuffix := fmt.Sprintf("/0x%s/0x%s", strings.Repeat("ab", 32), strings.Repeat("cd", 32))

	data := []byte("hello-inline")
	sum := sha256.Sum256(data)
	inlineProof := dispatch.InlineMediaDeliveryProofV1{
		ChainID:               "trueopen-devnet-1",
		SessionID:             canonicalHash32Hex(rawSessionNo0x),
		TaskID:                canonicalHash32Hex(rawTaskNo0x),
		TaskHash:              zero32Hex,
		DispatchTicketHash:    zero32Hex,
		WorkerOperatorAddress: dhWire.worker.cfg.WorkerAddress,
		MediaType:             "image/png",
		OutputHash:            "0x" + hex.EncodeToString(sum[:]),
		OutputSizeBytes:       uint64(len(data)),
		WorkUnits:             10,
		AnchorRoot:            zero32Hex,
		OpeningSizeBytes:      64,
		OutputFilePath:        []string{zero32Hex},
		ServiceSignature:      strings.Repeat("22", 64),
	}
	err = client.DeliverInlineMedia(context.Background(), srv.URL, builderclient.InlineMediaDelivery{Proof: inlineProof, Data: data})
	if err != nil {
		t.Fatalf("DeliverInlineMedia: %v", err)
	}
	if gotInlinePath != "/v1/media/inline"+wantPathSuffix {
		t.Fatalf("DeliverInlineMedia path = %q, want %q", gotInlinePath, "/v1/media/inline"+wantPathSuffix)
	}

	seg := &dispatch.CanonicalTextSegmentsV1{
		VisibleUTF8:   []byte("42"),
		ReasoningUTF8: []byte("6 * 7 = 42"),
	}
	err = client.SubmitWorkerBillingMetadata(context.Background(), srv.URL, dispatch.WorkerBillingMetadataProofV1{
		ChainID:               "trueopen-devnet-1",
		SessionID:             canonicalHash32Hex(rawSessionNo0x),
		TaskID:                canonicalHash32Hex(rawTaskNo0x),
		TaskHash:              zero32Hex,
		DispatchTicketHash:    zero32Hex,
		WorkerOperatorAddress: dhWire.worker.cfg.WorkerAddress,
		GeneratedTokenCount:   3,
		GeneratedTokenIDsHash: "0x" + dispatch.GoldenVector0GeneratedTokenIDsHashHex,
		ServiceSignature:      strings.Repeat("22", 64),
	}, dispatch.GoldenVector0TokenIDs(), seg)
	if err != nil {
		t.Fatalf("SubmitWorkerBillingMetadata: %v", err)
	}
	if gotMetaPath != "/v1/billing/worker-meta"+wantPathSuffix {
		t.Fatalf("SubmitWorkerBillingMetadata path = %q, want %q", gotMetaPath, "/v1/billing/worker-meta"+wantPathSuffix)
	}
	decIDs, decSeg, err := dispatch.DecodeWorkerBillingMetaBody(gotMetaBody)
	if err != nil || len(decIDs) != 3 || decSeg == nil || string(decSeg.VisibleUTF8) != "42" || string(decSeg.ReasoningUTF8) != "6 * 7 = 42" {
		t.Fatalf("decoded V2 worker meta body mismatch: ids=%v seg=%+v err=%v", decIDs, decSeg, err)
	}
}
