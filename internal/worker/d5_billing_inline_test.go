package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"testing"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/modelservice"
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
	mu                sync.Mutex
	inlineProofs      []dispatch.InlineMediaDeliveryProofV1
	inlinePayloads    [][]byte
	workerMetaProofs  []dispatch.WorkerBillingMetadataProofV1
	workerMetaTokens  [][]uint32
	submitReqs        []builderclient.SubmitInferReceiptRequest
	uploadAudioDurMS  []uint64
}

func (d *d5RecordingTaskData) DeliverInlineMedia(_ context.Context, _ string, proof dispatch.InlineMediaDeliveryProofV1, data []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.inlineProofs = append(d.inlineProofs, proof)
	d.inlinePayloads = append(d.inlinePayloads, append([]byte(nil), data...))
	return nil
}

func (d *d5RecordingTaskData) SubmitWorkerBillingMetadata(_ context.Context, _ string, proof dispatch.WorkerBillingMetadataProofV1, ids []uint32) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.workerMetaProofs = append(d.workerMetaProofs, proof)
	d.workerMetaTokens = append(d.workerMetaTokens, append([]uint32(nil), ids...))
	return nil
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

	t.Run("SwitchOn_SmallMediaDeliveredPreChain_And_LargeMediaFallsBack", func(t *testing.T) {
		smallPNG := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0x42}, 64*1024)...)
		gate := &toggleDispatchGate{state: DeliveryState{InferDeadlineHeight: 0}} // Paused chain!
		dh := newDiffusionHarnessFor(t, diffusionTestGeneration(), smallPNG, "image/png")
		dh.generator.delivery.MeasuredAudioDurationMS = 3250
		rec := &d5RecordingTaskData{diffusionTaskData: dh.taskData}
		dh.worker.cfg.TaskData = rec
		dh.worker.cfg.Dispatch = gate
		dh.worker.cfg.InlineOutputMaxBytes = dispatch.RecommendedInlineOutputMaxBytes // 2 MiB ON

		// Pass 1: Chain block not produced yet (InferDeadlineHeight == 0).
		// Worker MUST deliver small PNG inline immediately with valid service signature!
		_, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator)
		if !errors.Is(err, ErrAwaitingDispatchRecord) {
			t.Fatalf("expected ErrAwaitingDispatchRecord while chain paused, got %v", err)
		}
		if len(rec.inlineProofs) != 1 || !bytes.Equal(rec.inlinePayloads[0], smallPNG) {
			t.Fatalf("expected 1 pre-chain inline PNG delivery, got %d", len(rec.inlineProofs))
		}
		proof := rec.inlineProofs[0]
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

		// Pass 2: Chain block finally lands -> signs InferReceiptV3 & uploads to TaskData WITHOUT re-sending inline media!
		gate.mu.Lock()
		gate.state = DeliveryState{RecordedHeight: 200, InferDeadlineHeight: 240}
		gate.mu.Unlock()

		res, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator)
		if err != nil {
			t.Fatalf("post-record HandleDiffusionAssignment failed: %v", err)
		}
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
		if len(recLarge.inlineProofs) != 0 {
			t.Fatalf("expected >2MiB file to skip inline delivery, got %d inline calls", len(recLarge.inlineProofs))
		}
	})
}

func TestD5TextBillingMetadataSwitchOffAndOn(t *testing.T) {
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

	t.Run("SwitchOn_DeliversSignedTokenMetadataPreChainAtFinAndOnSubmitInferReceipt", func(t *testing.T) {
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
			len(rec.submitReqs[0].GeneratedTokenIDs) != len(wantIDs.Generated) {
			t.Fatalf("expected SubmitInferReceiptRequest to carry prompt & generated token IDs, got %+v", rec.submitReqs)
		}
	})
}
