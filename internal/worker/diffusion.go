package worker

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/tasktrace"
)

// The Worker's path for a task of a diffusion profile (runtime class
// DIFFUSION_STEP_SAMPLE_V1, anchor commitment schema version 3; wire
// ANCHOR_DIFFUSION_STEP_SAMPLING_V1 section 4.4):
//
//	generate through the step checker -> wait for the dispatch record
//	-> sign an ordinary InferReceiptV3 over the delivered file
//	-> upload the file whole, with the receipt and the file's audit path,
//	   to the dispatch Builder and then to every other Task Builder
//
// Nothing of the text path applies: there is no output stream, no Fin, no
// receipt relay (a Task Builder submits the receipt once it checked the file),
// no FinalizeTaskResult and no self-rescue, so the signed receipt is never
// handed to the dispatch record either.

// DiffusionTask is what the generator is handed: the order's identity, its
// exact input bytes and its frozen generation parameters (task type and W).
type DiffusionTask struct {
	TaskID     string
	SessionID  string
	Input      []byte
	Generation nodewire.GenerationContext
	// InferDeadlineHeight is the height the receipt must land by: the
	// dispatch record's infer_deadline_height once the record is known
	// (InferDeadlineRecorded), before that the task's current bound.
	InferDeadlineHeight uint64
	// InferDeadlineRecorded says InferDeadlineHeight is the recorded infer
	// deadline. Only then does it bound a generate call: before the record
	// lands the task's bound is the shorter wait for the record, which a
	// generation may outlast.
	InferDeadlineRecorded bool
}

// WorkUnits is the order's W: generation_params.max_output_tokens.
func (t DiffusionTask) WorkUnits() uint64 { return t.Generation.Params.MaxOutputTokens }

// DiffusionDelivery is what the step checker committed to for one task,
// already checked against its own commitment by the generator: the delivered
// file, the anchor root, the file's audit path and the opening the Worker
// keeps until the audit ends.
type DiffusionDelivery struct {
	File                    []byte
	MediaType               string
	AnchorRoot              [32]byte
	FilePath                [][32]byte
	OpeningHash             [32]byte
	OpeningSizeBytes        uint64
	MeasuredAudioDurationMS uint64
}

// DiffusionGenerator produces the delivery of one task. It must be idempotent
// for a task it already committed, because a Worker that restarts asks again
// rather than keeping its own copy of the file.
type DiffusionGenerator interface {
	GenerateDiffusion(ctx context.Context, task DiffusionTask) (DiffusionDelivery, error)
}

// diffusionMediaType is the media type a task type's delivered file is
// uploaded with (section 4.4).
func diffusionMediaType(taskType uint32) (string, error) {
	switch taskType {
	case 5:
		return "image/png", nil
	case 7:
		return "video/mp4", nil
	case 8:
		// wire ANCHOR_SPEECH_GENERATION_V1 section 5.
		return "audio/wav", nil
	case 10:
		// ADR-0047 SPEECH_TRANSCRIBE_V1 canonical .transcript.json delivery.
		return "application/json", nil
	}
	return "", fmt.Errorf("task type %d is not IMAGE_GENERATION, VIDEO_GENERATION, SPEECH_GENERATION or SPEECH_TRANSCRIPTION", taskType)
}

// HandleDiffusionAssignment runs one task of a diffusion profile through
// generation, receipt and delivery. It re-enters cleanly: the generator is
// idempotent, a receipt already signed is reused rather than signed again, and
// a Task Builder whose confirmation is already recorded is not uploaded to
// twice.
func (w *Worker) HandleDiffusionAssignment(ctx context.Context, event chainclient.AssignmentFinalized, generator DiffusionGenerator) (InferResult, error) {
	exec := newTaskExecution(event.TaskID)
	defer exec.closeOutputStream()
	return w.handleDiffusionAssignment(withTaskExecution(ctx, exec), event, generator)
}

func (w *Worker) handleDiffusionAssignment(ctx context.Context, event chainclient.AssignmentFinalized, generator DiffusionGenerator) (InferResult, error) {
	if event.Winner != w.cfg.WorkerAddress {
		return InferResult{}, nil
	}
	if err := validateAssignmentIdentity(event); err != nil {
		return InferResult{}, err
	}
	prepareFromContext(ctx).start(time.Now())
	switch {
	case generator == nil:
		return InferResult{}, errors.New("a diffusion task needs the step checker, and none is configured")
	case w.cfg.Persistence == nil:
		return InferResult{}, errors.New("worker output persistence is required")
	case w.cfg.TaskData == nil:
		return InferResult{}, errors.New("task data client is required")
	case w.cfg.TaskDataAuth == nil:
		return InferResult{}, errors.New("task data authenticator is required")
	case w.cfg.ReceivingBuilder == nil:
		return InferResult{}, errors.New("receiving Builder provider is required")
	case w.cfg.GenerationReader == nil:
		return InferResult{}, errors.New("frozen task generation parameter reader is required")
	}
	if err := builderclient.ValidateDiffusionEvidenceRequirements(w.cfg.ProfileEvidenceRequirements); err != nil {
		return InferResult{}, err
	}
	generation, _, err := w.taskGeneration(ctx, event)
	if err != nil {
		return InferResult{}, err
	}
	if generation == nil || !nodewire.IsDiffusionTaskType(generation.TaskType) {
		return InferResult{}, fmt.Errorf("a diffusion task must be IMAGE_GENERATION, VIDEO_GENERATION or SPEECH_GENERATION")
	}
	mediaType, err := diffusionMediaType(generation.TaskType)
	if err != nil {
		return InferResult{}, err
	}
	if len(event.Input) == 0 {
		return InferResult{}, errors.New("the order input is not committed for this task")
	}
	task := DiffusionTask{TaskID: event.TaskID, SessionID: event.SessionID, Input: event.Input, Generation: *generation,
		InferDeadlineHeight: event.InferDeadlineHeight}
	if state, err := w.deliveryState(ctx, event); err == nil && !state.Paused && state.InferDeadlineHeight != 0 {
		task.InferDeadlineHeight, task.InferDeadlineRecorded = state.InferDeadlineHeight, true
	}
	generatedAt := time.Now()
	delivery, err := generator.GenerateDiffusion(ctx, task)
	if err != nil {
		return InferResult{}, err
	}
	if err := w.checkDiffusionDelivery(delivery, mediaType); err != nil {
		return InferResult{}, err
	}
	outputHash := codec.HashBytes(delivery.File)
	w.cfg.Trace.Event("diffusion_generated",
		tasktrace.Str("task", event.TaskID), tasktrace.Uint("work_units", task.WorkUnits()),
		tasktrace.Uint("task_type", uint64(generation.TaskType)),
		tasktrace.Hash("output_hash", outputHash), tasktrace.Int("output_size_bytes", len(delivery.File)),
		tasktrace.Hash("anchor_root", codec.Hash(delivery.AnchorRoot)),
		tasktrace.Hash("opening_hash", codec.Hash(delivery.OpeningHash)), tasktrace.Uint("opening_size_bytes", delivery.OpeningSizeBytes),
		tasktrace.Millis("generate_ms", time.Since(generatedAt)))

	// Inline media relay is a best-effort zero-chain-wait acceleration path: ANY error
	// (4xx, 409, 5xx, timeout, connection failure) only traces and falls back cleanly
	// to the baseline object storage upload & receipt path without failing the task.
	if w.cfg.InlineOutputMaxBytes > 0 && uint64(len(delivery.File)) <= w.cfg.InlineOutputMaxBytes {
		if inlineErr := w.deliverInlineMediaPreChain(ctx, event, delivery, mediaType, task.WorkUnits()); inlineErr != nil {
			w.cfg.Trace.Event("diffusion_inline_delivery_fallback",
				tasktrace.Str("task", event.TaskID),
				tasktrace.Str("error", inlineErr.Error()))
		}
	}
	if w.cfg.AttachBillingTokenMetadata && delivery.MeasuredAudioDurationMS > 0 {
		if metaErr := w.deliverPreChainAudioBillingMeta(ctx, event, delivery.MeasuredAudioDurationMS); metaErr != nil {
			w.cfg.Trace.Event("worker_audio_billing_meta_fallback",
				tasktrace.Str("task", event.TaskID),
				tasktrace.Str("error", metaErr.Error()))
		}
	}

	// The receipt signs the record's infer_deadline_height as its expiry
	// height (S5 Q1), so it waits for the record as a text receipt does.
	state, err := w.deliveryState(ctx, event)
	if err != nil {
		return InferResult{}, fmt.Errorf("read dispatch delivery state: %w", err)
	}
	if state.Paused {
		return InferResult{}, fmt.Errorf("%w: %s", ErrDeliveryPaused, state.Reason)
	}
	if state.InferDeadlineHeight == 0 {
		return InferResult{}, ErrAwaitingDispatchRecord
	}
	event.WinnerConfirmHeight, event.InferDeadlineHeight = state.RecordedHeight, state.InferDeadlineHeight

	receiptUnits, err := w.diffusionReceiptUnits(ctx, event.TaskID, generation.TaskType, delivery, task.WorkUnits())
	if err != nil {
		return InferResult{}, err
	}
	receipt, digest, err := w.ensureDiffusionReceipt(ctx, event, delivery, receiptUnits)
	if err != nil {
		return InferResult{}, err
	}
	if err := w.deliverDiffusion(ctx, event, receipt, delivery, mediaType); err != nil {
		return InferResult{}, err
	}
	result := InferResult{
		Started: true, InferDeadlineHeight: event.InferDeadlineHeight,
		Receipt:         InferReceipt{TaskID: event.TaskID, OutputHash: outputHash, ReceiptResultHash: digest},
		TaskDataReceipt: receipt,
	}
	w.results.set(event.TaskID, result)
	return result, nil
}

// checkDiffusionDelivery refuses a delivery the Builders or the chain would
// refuse, before anything is signed.
func (w *Worker) checkDiffusionDelivery(delivery DiffusionDelivery, mediaType string) error {
	switch {
	case len(delivery.File) == 0:
		return errors.New("the step checker delivered an empty file")
	case delivery.MediaType != mediaType:
		return fmt.Errorf("the step checker delivered %q, the task type needs %q", delivery.MediaType, mediaType)
	case delivery.AnchorRoot == [32]byte{}:
		return errors.New("the anchor root is 32 zero bytes")
	case len(delivery.FilePath) == 0 || len(delivery.FilePath) > builderclient.MaxOutputFilePathLength:
		return fmt.Errorf("the file's audit path has %d siblings, want 1..%d", len(delivery.FilePath), builderclient.MaxOutputFilePathLength)
	case delivery.OpeningSizeBytes == 0:
		return errors.New("the opening is empty")
	}
	// The opening's size is the commitment's encoded_size_bytes, bounded by
	// the profile; an opening over the bound makes a receipt the chain
	// refuses, and the task then fails as a Worker timeout.
	if limit := w.cfg.ProfileEvidenceRequirements[0].MaxEncodedSizeBytes; delivery.OpeningSizeBytes > limit {
		return fmt.Errorf("the opening is %d bytes, above the profile's max_encoded_size_bytes %d", delivery.OpeningSizeBytes, limit)
	}
	return nil
}

// Speech task types (wire TaskType numbers) whose V1 receipts count milliseconds.
const (
	taskTypeSpeechGeneration    = 8
	taskTypeSpeechTranscription = 10
)

// diffusionReceiptUnits is the receipt's generated_token_count: the order's work units W, except
// that when the task runs under the V1 protocol (its frozen parameters, as the chain judges it) a
// speech receipt counts the measured audio duration in milliseconds
// (D5 round 3 new 2; node checks it against speech_max_billing_duration_ms). A V1 speech
// delivery without a measured duration cannot be receipted honestly and fails.
func (w *Worker) diffusionReceiptUnits(ctx context.Context, taskID string, taskType uint32, delivery DiffusionDelivery, workUnits uint64) (uint64, error) {
	if taskType != taskTypeSpeechGeneration && taskType != taskTypeSpeechTranscription || w.cfg.V1SpeechReceiptMilliseconds == nil {
		return workUnits, nil
	}
	v1, err := w.cfg.V1SpeechReceiptMilliseconds(ctx, taskID)
	if err != nil {
		return 0, builderclient.Retryable(fmt.Errorf("read whether the task runs under the V1 protocol: %w", err))
	}
	if !v1 {
		return workUnits, nil
	}
	if delivery.MeasuredAudioDurationMS == 0 {
		return 0, errors.New("a V1 speech receipt counts milliseconds, and this delivery has no measured audio duration")
	}
	return delivery.MeasuredAudioDurationMS, nil
}

// ensureDiffusionReceipt returns the receipt this node signed for the task,
// signing it only once. A Task Builder refuses another receipt for a task once
// one is accepted, so a restart must not sign a second one: the retained one
// is reused when it still describes this delivery, and a retained one that
// does not is an error rather than a reason to sign again.
func (w *Worker) ensureDiffusionReceipt(ctx context.Context, event chainclient.AssignmentFinalized, delivery DiffusionDelivery, workUnits uint64) (builderclient.SignedInferReceipt, codec.Hash, error) {
	facts, err := w.taskFacts(ctx, event.TaskID)
	if err != nil {
		return builderclient.SignedInferReceipt{}, codec.Hash{}, err
	}
	outputHash := codec.HashBytes(delivery.File)
	commitments := []builderclient.EvidenceCommitment{{
		EvidenceKind: nodewire.EvidenceKindWorkerAnchorOpening, EvidenceHashOrRoot: codec.Hash(delivery.AnchorRoot),
		EncodedSizeBytes: delivery.OpeningSizeBytes,
	}}
	matches := func(receipt builderclient.SignedInferReceipt) bool {
		return receipt.ChainID == w.cfg.ChainID && receipt.TaskID == event.TaskID &&
			receipt.TaskHash == facts.AcceptedTaskHash.Hex() && receipt.WorkerOperatorAddress == w.cfg.WorkerAddress &&
			receipt.GenerationParamsDigest == facts.GenerationParamsDigest.Hex() && receipt.OutputHash == outputHash.String() &&
			receipt.OutputSizeBytes == uint64(len(delivery.File)) && receipt.OutputLeafCount == 1 &&
			receipt.GeneratedTokenCount == workUnits && receipt.DispatchTicketHash == w.cfg.DispatchTicketHash.String() &&
			len(receipt.RequiredEvidenceCommitments) == 1 && receipt.RequiredEvidenceCommitments[0] == commitments[0]
	}
	if retained, err := w.cfg.Persistence.ReadArtifact(ctx, event.TaskID, "worker-infer-receipt"); err == nil && len(retained) > 0 {
		var receipt builderclient.SignedInferReceipt
		if err := json.Unmarshal(retained, &receipt); err != nil {
			return builderclient.SignedInferReceipt{}, codec.Hash{}, fmt.Errorf("decode the retained receipt: %w", err)
		}
		if err := w.verifyReceiptSignature(ctx, receipt); err != nil {
			return builderclient.SignedInferReceipt{}, codec.Hash{}, fmt.Errorf("the retained receipt: %w", err)
		}
		if !matches(receipt) {
			return builderclient.SignedInferReceipt{}, codec.Hash{}, errors.New("the retained receipt does not describe the step checker's delivery for this task; a second receipt is not signed")
		}
		digest, err := builderclient.InferReceiptSigningDigest(receipt)
		return receipt, digest, err
	}

	nonce, _, err := w.cfg.TaskDataAuth.CommittedServiceBinding(ctx)
	if err != nil {
		return builderclient.SignedInferReceipt{}, codec.Hash{}, err
	}
	receipt, digest, err := builderclient.BuildInferReceipt(builderclient.InferReceiptFacts{
		ChainID: w.cfg.ChainID, DispatchTicketHash: w.cfg.DispatchTicketHash.String(), TaskID: event.TaskID,
		TaskHash: facts.AcceptedTaskHash.Hex(), WorkerOperatorAddress: w.cfg.WorkerAddress,
		ServiceAuthorizationNonce: nonce, GenerationParamsDigest: facts.GenerationParamsDigest.Hex(),
		// output_hash is the SHA-256 of the delivered file's exact bytes, not
		// an MMR root; the file is one leaf; the count is W, which no
		// Verifier recounts.
		OutputHash: outputHash, OutputSizeBytes: uint64(len(delivery.File)), OutputLeafCount: 1,
		GeneratedTokenCount:         workUnits,
		RequiredEvidenceCommitments: commitments,
		ProfileEvidenceRequirements: w.cfg.ProfileEvidenceRequirements,
		ExpiryHeight:                event.InferDeadlineHeight,
	})
	if err != nil {
		return builderclient.SignedInferReceipt{}, codec.Hash{}, err
	}
	signature, err := w.signDigest(ctx, digest)
	if err != nil {
		return builderclient.SignedInferReceipt{}, codec.Hash{}, err
	}
	if err := signer.VerifyDigestSignature(w.cfg.SignerPubkey, digest, signature); err != nil {
		return builderclient.SignedInferReceipt{}, codec.Hash{}, fmt.Errorf("locally verify infer receipt service signature: %w", err)
	}
	receipt.ServiceSignature = hex.EncodeToString(signature)
	if err := w.crashAt(CrashPointReceiptSigned); err != nil {
		return builderclient.SignedInferReceipt{}, codec.Hash{}, err
	}
	payload, err := codec.CanonicalJSON(receipt)
	if err != nil {
		return builderclient.SignedInferReceipt{}, codec.Hash{}, fmt.Errorf("encode canonical infer receipt: %w", err)
	}
	if err := w.persistCanonicalReceipt(ctx, &producedOutput{event: event, canonicalReceiptPayload: payload,
		canonicalReceiptDigest: codec.HashBytes(payload)}); err != nil {
		return builderclient.SignedInferReceipt{}, codec.Hash{}, err
	}
	w.cfg.Trace.Event("infer_receipt_built",
		tasktrace.Str("task", event.TaskID), tasktrace.Str("session", event.SessionID),
		tasktrace.Hash("output_hash", outputHash), tasktrace.Hash("signing_digest", digest),
		tasktrace.Hex("receipt_task_hash", receipt.TaskHash), tasktrace.Hex("generation_params_digest", receipt.GenerationParamsDigest),
		tasktrace.Hash("anchor_root", codec.Hash(delivery.AnchorRoot)), tasktrace.Uint("opening_size_bytes", delivery.OpeningSizeBytes),
		tasktrace.Uint("generated_token_count", workUnits), tasktrace.Uint("output_size_bytes", receipt.OutputSizeBytes),
		tasktrace.Uint("service_authorization_nonce", nonce), tasktrace.Uint("expiry_height", receipt.ExpiryHeight))
	return receipt, digest, nil
}

// deliverDiffusion uploads the delivered file, its receipt and its audit path
// to the dispatch Builder first and then to every other Task Builder, and
// records each one's output confirmation. The dispatch Builder is the first
// Task Builder; it is uploaded to on its own before the others, so a node
// with a single Builder sees exactly one upload.
//
// One Builder failing does not stop the others, and the delivery succeeds once
// ceil(2/3) of the group confirmed, the floor the text evidence uses. A
// Builder already confirmed is skipped on a re-entry.
func (w *Worker) deliverDiffusion(ctx context.Context, event chainclient.AssignmentFinalized, receipt builderclient.SignedInferReceipt, delivery DiffusionDelivery, mediaType string) error {
	ref := receivingBuilderRef(event)
	builders, err := w.receivingBuilders(ctx, ref)
	if err != nil {
		return err
	}
	ordered := make([]BuilderEndpoint, 0, len(builders))
	for _, builder := range builders {
		if builder.OperatorAddress == ref.AssignedBuilderOperator {
			ordered = append([]BuilderEndpoint{builder}, ordered...)
		} else {
			ordered = append(ordered, builder)
		}
	}
	done, err := w.confirmedDiffusionBuilders(ctx, event, receipt)
	if err != nil {
		return err
	}
	errs := make([]error, len(ordered))
	upload := func(i int) {
		if !done[ordered[i].OperatorAddress] {
			errs[i] = w.uploadDiffusion(ctx, event, receipt, delivery, mediaType, ref, ordered[i])
		}
	}
	if len(ordered) > 0 && ordered[0].OperatorAddress == ref.AssignedBuilderOperator {
		upload(0)
	}
	var wg sync.WaitGroup
	for i := range ordered {
		if i == 0 && ordered[0].OperatorAddress == ref.AssignedBuilderOperator {
			continue
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			upload(i)
		}(i)
	}
	wg.Wait()
	var confirmed []string
	var failures []error
	for i, builder := range ordered {
		if errs[i] != nil {
			failures = append(failures, fmt.Errorf("deliver the file to Task Builder %s: %w", builder.OperatorAddress, errs[i]))
			continue
		}
		confirmed = append(confirmed, builder.OperatorAddress)
	}
	if err := evidenceFloorReached(len(confirmed), len(ordered), failures); err != nil {
		return err
	}
	for _, failure := range failures {
		w.cfg.Trace.Event("diffusion_delivery_refused", tasktrace.Str("task", event.TaskID), tasktrace.Str("error", failure.Error()))
	}
	w.cfg.Trace.Event("diffusion_delivered", tasktrace.Str("task", event.TaskID), tasktrace.Hex("output_hash", receipt.OutputHash),
		tasktrace.Uint("output_size_bytes", receipt.OutputSizeBytes), tasktrace.Str("task_builders", strings.Join(confirmed, ",")),
		tasktrace.Int("task_builders_confirmed", len(confirmed)), tasktrace.Int("task_builders_total", len(ordered)))
	return nil
}

// uploadDiffusion delivers to one Task Builder, retrying once past the
// descriptor cache when that Builder has rotated its certificate (ADR-0015).
func (w *Worker) uploadDiffusion(ctx context.Context, event chainclient.AssignmentFinalized, receipt builderclient.SignedInferReceipt, delivery DiffusionDelivery, mediaType string, ref ReceivingBuilderRef, builder BuilderEndpoint) error {
	err := w.uploadDiffusionAt(ctx, event, receipt, delivery, mediaType, ref, builder)
	if !errors.Is(err, builderclient.ErrTLSPubkeyMismatch) {
		return err
	}
	fresh, refreshErr := w.refreshReceivingBuilderFor(ctx, ref, builder.OperatorAddress)
	if refreshErr != nil || fresh.TLSPubkeyHash == builder.TLSPubkeyHash {
		return err
	}
	return w.uploadDiffusionAt(ctx, event, receipt, delivery, mediaType, ref, fresh)
}

func diffusionOutputKey(event chainclient.AssignmentFinalized, receipt builderclient.SignedInferReceipt) builderclient.TaskDataKey {
	return builderclient.TaskDataKey{TaskHash: receipt.TaskHash, SessionID: event.SessionID, TaskID: event.TaskID,
		Kind: builderclient.DataKindOutput, ContentHash: receipt.OutputHash}
}

func (w *Worker) uploadDiffusionAt(ctx context.Context, event chainclient.AssignmentFinalized, receipt builderclient.SignedInferReceipt, delivery DiffusionDelivery, mediaType string, ref ReceivingBuilderRef, endpoint BuilderEndpoint) error {
	dialCtx := builderclient.WithTLSPubkeyHash(ctx, endpoint.TLSPubkeyHash)
	key := diffusionOutputKey(event, receipt)
	size := uint64(len(delivery.File))
	digest, err := builderclient.TaskDataUploadBodyDigest(key, size, mediaType)
	if err != nil {
		return err
	}
	auth, err := w.cfg.TaskDataAuth.SignRequest(dialCtx, "UploadTaskResultObject", key, endpoint.OperatorAddress, digest)
	if err != nil {
		return err
	}
	signed := receipt
	metadata, err := w.cfg.TaskData.UploadTaskResultObject(dialCtx, endpoint.Endpoint, builderclient.UploadTaskResultRequest{
		Key: key, SizeBytes: size, MediaType: mediaType, Auth: auth, Data: delivery.File,
		InferReceipt: &signed, OutputFilePath: delivery.FilePath,
		MeasuredAudioDurationMS: delivery.MeasuredAudioDurationMS,
	})
	if err != nil {
		return err
	}
	if metadata.Key != key || metadata.SizeBytes != size {
		return errors.New("the upload answer does not describe the delivered file")
	}
	if metadata.OutputConfirmation == nil {
		return errors.New("the Builder accepted the delivered file without an output_confirmation")
	}
	// Verified against the identity the Builder holds now, by operator: the
	// confirmation was signed by the Builder this call went to.
	current, err := w.currentReceivingBuilder(ctx, ref, endpoint.OperatorAddress)
	if err != nil {
		return err
	}
	confirmation := *metadata.OutputConfirmation
	hash, err := verifyStorageConfirmation(confirmation, w.cfg.ChainID, key, key.ContentHash, size, current)
	if err != nil {
		return err
	}
	if confirmation.ArtifactTotalSizeBytes != 0 {
		return errors.New("an output confirmation carries no artifact total")
	}
	record := StorageConfirmationCheckpoint{TaskID: event.TaskID, DataKind: key.Kind.String(), BuilderOperator: confirmation.BuilderOperator,
		MaterialDigest: hash.String(), SemanticHash: key.ContentHash, SizeBytes: size, RetentionUntilHeight: confirmation.RetentionUntilHeight,
		Signature: append([]byte(nil), confirmation.Signature...), BuilderServicePubkey: current.ServicePubkey,
		VerifiedAt: time.Now().UTC(), Confirmation: &confirmation}
	w.confirmationsMu.Lock()
	defer w.confirmationsMu.Unlock()
	return w.cfg.Persistence.CheckpointStorageConfirmation(ctx, record)
}

// confirmedDiffusionBuilders reports the Task Builders whose recorded output
// confirmation of this delivered file still verifies under the identity it was
// recorded with.
func (w *Worker) confirmedDiffusionBuilders(ctx context.Context, event chainclient.AssignmentFinalized, receipt builderclient.SignedInferReceipt) (map[string]bool, error) {
	done := map[string]bool{}
	records, err := w.storageConfirmations(ctx, event.TaskID)
	if err != nil || len(records) == 0 {
		return done, err
	}
	_, currentHeight, err := w.cfg.TaskDataAuth.CommittedServiceBinding(ctx)
	if err != nil {
		return nil, fmt.Errorf("read committed height for retained storage confirmation: %w", err)
	}
	key := diffusionOutputKey(event, receipt)
	for _, record := range records {
		if record.Confirmation == nil || record.BuilderServicePubkey == "" || record.TaskID != event.TaskID ||
			record.DataKind != key.Kind.String() || record.SemanticHash != key.ContentHash {
			continue
		}
		c := *record.Confirmation
		endpoint := BuilderEndpoint{OperatorAddress: record.BuilderOperator, ServicePubkey: record.BuilderServicePubkey,
			AuthorizationNonce: c.ServiceAuthorizationNonce, CurrentHeight: currentHeight}
		hash, err := verifyStorageConfirmation(c, w.cfg.ChainID, key, key.ContentHash, receipt.OutputSizeBytes, endpoint)
		if err != nil || hash.String() != record.MaterialDigest || record.SizeBytes != receipt.OutputSizeBytes {
			continue
		}
		done[record.BuilderOperator] = true
	}
	return done, nil
}

func canonicalHash32Hex(v string) string {
	if norm, err := dispatch.CanonicalHexHash32(v); err == nil {
		return norm
	}
	return builderclient.ToIngressHash32(strings.ToLower(strings.TrimPrefix(strings.TrimSpace(v), "0x")))
}

func (w *Worker) deliverInlineMediaPreChain(
	ctx context.Context,
	event chainclient.AssignmentFinalized,
	delivery DiffusionDelivery,
	mediaType string,
	workUnits uint64,
) error {
	if existing, err := w.cfg.Persistence.ReadArtifact(ctx, event.TaskID, "worker-inline-media-delivered"); err == nil && len(existing) > 0 {
		return nil
	}
	deliverer, ok := w.cfg.TaskData.(builderclient.InlineMediaDeliverer)
	if !ok {
		return nil
	}
	facts, err := w.taskFacts(ctx, event.TaskID)
	if err != nil {
		return err
	}
	nonce, _, err := w.cfg.TaskDataAuth.CommittedServiceBinding(ctx)
	if err != nil {
		return err
	}
	outputHash := codec.HashBytes(delivery.File)
	pathHex := make([]string, 0, len(delivery.FilePath))
	for _, sib := range delivery.FilePath {
		pathHex = append(pathHex, "0x"+hex.EncodeToString(sib[:]))
	}
	proof := dispatch.InlineMediaDeliveryProofV1{
		ChainID:                   w.cfg.ChainID,
		SessionID:                 canonicalHash32Hex(event.SessionID),
		TaskID:                    canonicalHash32Hex(event.TaskID),
		TaskHash:                  canonicalHash32Hex(facts.AcceptedTaskHash.Hex()),
		DispatchTicketHash:        canonicalHash32Hex(w.cfg.DispatchTicketHash.String()),
		WorkerOperatorAddress:     w.cfg.WorkerAddress,
		ServiceAuthorizationNonce: nonce,
		MediaType:                 mediaType,
		OutputHash:                canonicalHash32Hex(outputHash.String()),
		OutputSizeBytes:           uint64(len(delivery.File)),
		WorkUnits:                 workUnits,
		AnchorRoot:                canonicalHash32Hex(hex.EncodeToString(delivery.AnchorRoot[:])),
		OpeningSizeBytes:          delivery.OpeningSizeBytes,
		OutputFilePath:            pathHex,
		MeasuredAudioDurationMS:   delivery.MeasuredAudioDurationMS,
	}
	digest, err := proof.SigningDigest()
	if err != nil {
		return err
	}
	sig, err := w.signDigest(ctx, codec.Hash(digest))
	if err != nil {
		return err
	}
	if err := signer.VerifyDigestSignature(w.cfg.SignerPubkey, codec.Hash(digest), sig); err != nil {
		return fmt.Errorf("locally verify inline media proof signature: %w", err)
	}
	proof.ServiceSignature = hex.EncodeToString(sig)

	ref := receivingBuilderRef(event)
	relay, err := w.receivingBuilder(ctx, ref)
	if err != nil {
		return err
	}
	send := func(endpoint BuilderEndpoint) error {
		return deliverer.DeliverInlineMedia(
			builderclient.WithTLSPubkeyHash(ctx, endpoint.TLSPubkeyHash),
			endpoint.Endpoint,
			proof,
			delivery.File,
		)
	}
	if err := send(relay); err != nil {
		if errors.Is(err, builderclient.ErrTLSPubkeyMismatch) {
			if fresh, rErr := w.refreshReceivingBuilder(ctx, ref); rErr == nil && fresh.TLSPubkeyHash != relay.TLSPubkeyHash {
				err = send(fresh)
			}
		}
		if err != nil {
			if !builderclient.IsRetryable(err) {
				_ = w.cfg.Persistence.WriteEvidence(ctx, EvidenceRecord{
					TaskID: event.TaskID,
					Kind:   "worker-inline-media-delivered",
					Data:   []byte("fallback"),
				})
			}
			return err
		}
	}
	if err := w.cfg.Persistence.WriteEvidence(ctx, EvidenceRecord{
		TaskID: event.TaskID,
		Kind:   "worker-inline-media-delivered",
		Data:   []byte(outputHash.String()),
	}); err != nil {
		return err
	}
	w.cfg.Trace.Event("diffusion_inline_delivered",
		tasktrace.Str("task", event.TaskID),
		tasktrace.Hash("output_hash", outputHash),
		tasktrace.Int("output_size_bytes", len(delivery.File)))
	return nil
}

func (w *Worker) deliverPreChainAudioBillingMeta(
	ctx context.Context,
	event chainclient.AssignmentFinalized,
	measuredAudioDurationMS uint64,
) error {
	if measuredAudioDurationMS == 0 || w.cfg.Persistence == nil || w.cfg.TaskDataAuth == nil {
		return nil
	}
	if existing, err := w.cfg.Persistence.ReadArtifact(ctx, event.TaskID, "worker-audio-billing-meta-sent"); err == nil && len(existing) > 0 {
		return nil
	}
	deliverer, ok := w.cfg.TaskData.(builderclient.WorkerBillingMetaDeliverer)
	if !ok {
		return nil
	}
	facts, err := w.taskFacts(ctx, event.TaskID)
	if err != nil {
		return err
	}
	nonce, _, err := w.cfg.TaskDataAuth.CommittedServiceBinding(ctx)
	if err != nil {
		return err
	}
	emptyHash, err := nodewire.GeneratedTokenIDsHash(nil)
	if err != nil {
		return err
	}
	proof := dispatch.WorkerBillingMetadataProofV1{
		ChainID:                   w.cfg.ChainID,
		SessionID:                 canonicalHash32Hex(event.SessionID),
		TaskID:                    canonicalHash32Hex(event.TaskID),
		TaskHash:                  canonicalHash32Hex(facts.AcceptedTaskHash.Hex()),
		DispatchTicketHash:        canonicalHash32Hex(w.cfg.DispatchTicketHash.String()),
		WorkerOperatorAddress:     w.cfg.WorkerAddress,
		ServiceAuthorizationNonce: nonce,
		GeneratedTokenCount:       0,
		GeneratedTokenIDsHash:     canonicalHash32Hex(emptyHash.String()),
		MeasuredAudioDurationMS:   measuredAudioDurationMS,
	}
	digest, err := proof.SigningDigest()
	if err != nil {
		return err
	}
	sig, err := w.signDigest(ctx, codec.Hash(digest))
	if err != nil {
		return err
	}
	proof.ServiceSignature = hex.EncodeToString(sig)

	ref := receivingBuilderRef(event)
	relay, err := w.receivingBuilder(ctx, ref)
	if err != nil {
		return err
	}
	send := func(endpoint BuilderEndpoint) error {
		return deliverer.SubmitWorkerBillingMetadata(
			builderclient.WithTLSPubkeyHash(ctx, endpoint.TLSPubkeyHash),
			endpoint.Endpoint,
			proof,
			nil,
			nil,
		)
	}
	if err := send(relay); err != nil {
		if errors.Is(err, builderclient.ErrTLSPubkeyMismatch) {
			if fresh, rErr := w.refreshReceivingBuilder(ctx, ref); rErr == nil && fresh.TLSPubkeyHash != relay.TLSPubkeyHash {
				err = send(fresh)
			}
		}
		if err != nil {
			if !builderclient.IsRetryable(err) {
				_ = w.cfg.Persistence.WriteEvidence(ctx, EvidenceRecord{
					TaskID: event.TaskID,
					Kind:   "worker-audio-billing-meta-sent",
					Data:   []byte("fallback"),
				})
			}
			return err
		}
	}
	_ = w.cfg.Persistence.WriteEvidence(ctx, EvidenceRecord{
		TaskID: event.TaskID,
		Kind:   "worker-audio-billing-meta-sent",
		Data:   []byte("1"),
	})
	return nil
}
