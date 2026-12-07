package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/taskfacts"
)

// diffusionTestGeneration is an image order of W = 420 for the harness model.
func diffusionTestGeneration() nodewire.GenerationContext {
	return nodewire.GenerationContext{
		ModelID: finalizedTask().ModelID, ProfileVersion: 1, TaskType: 5, OutputBudgetBucket: 1,
		Params: nodewire.GenerationParamsV1{SchemaVersion: 1, MaxOutputTokens: 420, MaxOutputDuration: 4200,
			DecodingParams: nodewire.DecodingParamsV1{TopPPPM: 1000000, RepetitionPenaltyPPM: 1000000}},
	}
}

func diffusionTestRequirements() []builderclient.InferEvidenceRequirement {
	return []builderclient.InferEvidenceRequirement{{
		EvidenceKind: nodewire.EvidenceKindWorkerAnchorOpening, CommitmentSchemaVersion: nodewire.WorkerAnchorCommitmentSchemaVersionV3,
		MaxEncodedSizeBytes: 1 << 20,
	}}
}

// fakeDiffusionGenerator stands in for the step checker service.
type fakeDiffusionGenerator struct {
	mu       sync.Mutex
	delivery DiffusionDelivery
	err      error
	tasks    []DiffusionTask
}

func (g *fakeDiffusionGenerator) GenerateDiffusion(_ context.Context, task DiffusionTask) (DiffusionDelivery, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.tasks = append(g.tasks, task)
	return g.delivery, g.err
}

// diffusionBuilders resolves a fixed Task Builder group, the dispatch Builder
// in the middle so that the Worker's own ordering is what puts it first.
type diffusionBuilders struct{ list []BuilderEndpoint }

func (b diffusionBuilders) ResolveReceivingBuilder(context.Context, ReceivingBuilderRef) (BuilderEndpoint, error) {
	return b.list[1], nil
}

func (b diffusionBuilders) ResolveReceivingBuilders(context.Context, ReceivingBuilderRef) ([]BuilderEndpoint, error) {
	return append([]BuilderEndpoint(nil), b.list...), nil
}

// diffusionTaskData signs the output confirmations the fake Builder returns
// with each Builder's own key, and fails the uploads aimed at failing.
type diffusionTaskData struct {
	*recordingTaskData
	keys    map[string]*secp256k1.PrivateKey
	failing map[string]error
}

func (d *diffusionTaskData) UploadTaskResultObject(ctx context.Context, endpoint string, request builderclient.UploadTaskResultRequest) (builderclient.TaskDataMetadata, error) {
	if err := d.failing[endpoint]; err != nil {
		taskDataFakeMu.Lock()
		d.endpoints = append(d.endpoints, endpoint)
		taskDataFakeMu.Unlock()
		return builderclient.TaskDataMetadata{}, err
	}
	metadata, err := d.recordingTaskData.UploadTaskResultObject(ctx, endpoint, request)
	if err != nil || metadata.OutputConfirmation == nil {
		return metadata, err
	}
	confirmation := *metadata.OutputConfirmation
	confirmation.RetentionUntilHeight = d.retention
	digest, err := builderclient.StorageConfirmationSigningHash(confirmation)
	if err != nil {
		return builderclient.TaskDataMetadata{}, err
	}
	confirmation.Signature = compactTestSignature(d.keys[endpoint], digest)
	metadata.OutputConfirmation = &confirmation
	return metadata, nil
}

type diffusionHarness struct {
	harness
	taskData  *diffusionTaskData
	generator *fakeDiffusionGenerator
	builders  []BuilderEndpoint
	delivery  DiffusionDelivery
}

func newDiffusionHarness(t *testing.T) diffusionHarness {
	t.Helper()
	return newDiffusionHarnessFor(t, diffusionTestGeneration(), []byte("\x89PNG\r\n\x1a\n the delivered image"), "image/png")
}

// newDiffusionHarnessFor is the harness for one order of a file-delivering
// profile: its generation context, and the file and media type the generator
// answers with.
func newDiffusionHarnessFor(t *testing.T, generation nodewire.GenerationContext, file []byte, mediaType string) diffusionHarness {
	t.Helper()
	keys := map[string]*secp256k1.PrivateKey{}
	var builders []BuilderEndpoint
	for i := range 3 {
		private := secp256k1.PrivKeyFromBytes(bytes.Repeat([]byte{byte(0x51 + i)}, 32))
		operator := finalizedTask().BuilderOperatorAddress
		if i != 1 {
			var err error
			if operator, err = signer.AddressFromCompressedPublicKey("trueopen", private.PubKey().SerializeCompressed()); err != nil {
				t.Fatal(err)
			}
		}
		endpoint := "https://builder-" + string(rune('a'+i)) + ".example"
		keys[endpoint] = private
		builders = append(builders, BuilderEndpoint{OperatorAddress: operator, Endpoint: endpoint,
			ServicePubkey: hex.EncodeToString(private.PubKey().SerializeCompressed()), CurrentHeight: 100, AuthorizationNonce: 1})
	}
	taskData := &diffusionTaskData{keys: keys, failing: map[string]error{}}
	delivery := DiffusionDelivery{
		File: file, MediaType: mediaType, AnchorRoot: sha256.Sum256([]byte("anchor root")),
		FilePath:    [][32]byte{sha256.Sum256([]byte("a")), sha256.Sum256([]byte("b"))},
		OpeningHash: sha256.Sum256([]byte("opening")), OpeningSizeBytes: 4096,
	}
	generator := &fakeDiffusionGenerator{delivery: delivery}
	h := newHarnessWithConfig(t, func(cfg *Config) {
		taskData.recordingTaskData = cfg.TaskData.(*recordingTaskData)
		cfg.TaskData = taskData
		cfg.FakeOutput = false
		cfg.ProfileEvidenceRequirements = diffusionTestRequirements()
		cfg.ReceivingBuilder = diffusionBuilders{list: builders}
		cfg.GenerationReader = generationReaderFunc(func(context.Context, string, codec.Hash) (nodewire.GenerationContext, error) {
			return generation, nil
		})
	})
	h.taskFacts.override = func(taskID string) (taskfacts.Facts, error) {
		facts := workerTestServedTaskFacts(taskID)
		digest, err := generation.Digest()
		if err != nil {
			return taskfacts.Facts{}, err
		}
		facts.GenerationParamsDigest = chainclient.ProtoBytes32(digest[:])
		return facts, nil
	}
	return diffusionHarness{harness: h, taskData: taskData, generator: generator, builders: builders, delivery: delivery}
}

// Section 4.4: an ordinary InferReceiptV3 whose output_hash is the file's
// SHA-256, one leaf, W as the count and exactly one commitment, the anchor
// root with the opening's size; signed with the node's service key; uploaded
// whole with the receipt and the audit path, dispatch Builder first, and each
// output confirmation recorded. No output stream, no Fin, no receipt relay,
// no FinalizeTaskResult.
func TestDiffusionAssignmentSignsAndDeliversTheFile(t *testing.T) {
	h := newDiffusionHarness(t)
	event := finalizedTask()
	result, err := h.worker.HandleDiffusionAssignment(context.Background(), event, h.generator)
	if err != nil {
		t.Fatal(err)
	}
	if len(h.generator.tasks) != 1 || h.generator.tasks[0].WorkUnits() != 420 || h.generator.tasks[0].Generation.TaskType != 5 ||
		!bytes.Equal(h.generator.tasks[0].Input, event.Input) || h.generator.tasks[0].TaskID != event.TaskID {
		t.Fatalf("generator tasks = %+v", h.generator.tasks)
	}
	receipt := result.TaskDataReceipt
	fileSum := sha256.Sum256(h.delivery.File)
	facts := workerTestServedTaskFacts(event.TaskID)
	generationDigest, _ := diffusionTestGeneration().Digest()
	switch {
	case receipt.OutputHash != hex.EncodeToString(fileSum[:]):
		t.Errorf("output_hash = %s, want the file's SHA-256", receipt.OutputHash)
	case receipt.OutputSizeBytes != uint64(len(h.delivery.File)) || receipt.OutputLeafCount != 1:
		t.Errorf("size/leaves = %d/%d", receipt.OutputSizeBytes, receipt.OutputLeafCount)
	case receipt.GeneratedTokenCount != 420:
		t.Errorf("generated_token_count = %d, want W", receipt.GeneratedTokenCount)
	case len(receipt.RequiredEvidenceCommitments) != 1:
		t.Errorf("commitments = %+v", receipt.RequiredEvidenceCommitments)
	case receipt.RequiredEvidenceCommitments[0].EvidenceKind != nodewire.EvidenceKindWorkerAnchorOpening ||
		receipt.RequiredEvidenceCommitments[0].EvidenceHashOrRoot != codec.Hash(h.delivery.AnchorRoot) ||
		receipt.RequiredEvidenceCommitments[0].EncodedSizeBytes != h.delivery.OpeningSizeBytes:
		t.Errorf("commitment = %+v", receipt.RequiredEvidenceCommitments[0])
	case receipt.TaskHash != facts.AcceptedTaskHash.Hex() || receipt.GenerationParamsDigest != generationDigest.String():
		t.Errorf("task facts = %s / %s", receipt.TaskHash, receipt.GenerationParamsDigest)
	case receipt.ExpiryHeight != event.InferDeadlineHeight || receipt.DispatchTicketHash != workerTestTicket.String():
		t.Errorf("expiry/ticket = %d / %s", receipt.ExpiryHeight, receipt.DispatchTicketHash)
	}
	if err := h.worker.verifyReceiptSignature(context.Background(), receipt); err != nil {
		t.Fatalf("receipt signature: %v", err)
	}
	digest, _ := builderclient.InferReceiptSigningDigest(receipt)
	if result.Receipt.ReceiptResultHash != digest || result.Receipt.OutputHash != codec.Hash(fileSum) {
		t.Errorf("result receipt = %+v", result.Receipt)
	}
	// The receipt is persisted before the upload, as text does.
	if _, err := h.persistence.ReadArtifact(context.Background(), event.TaskID, "worker-infer-receipt"); err != nil || len(h.persistence.receipts) != 1 {
		t.Fatalf("persisted receipt: %v (%d checkpoints)", err, len(h.persistence.receipts))
	}

	uploads := h.taskData.uploads
	if len(uploads) != 3 {
		t.Fatalf("uploads = %d, want one per Task Builder", len(uploads))
	}
	if h.taskData.endpoints[0] != h.builders[1].Endpoint {
		t.Errorf("first upload went to %s, want the dispatch Builder %s", h.taskData.endpoints[0], h.builders[1].Endpoint)
	}
	for _, upload := range uploads {
		if upload.Key.Kind != builderclient.DataKindOutput || upload.Key.ContentHash != receipt.OutputHash || upload.MediaType != "image/png" ||
			!bytes.Equal(upload.Data, h.delivery.File) || upload.InferReceipt == nil || upload.InferReceipt.ServiceSignature != receipt.ServiceSignature ||
			len(upload.OutputFilePath) != len(h.delivery.FilePath) || upload.OutputFilePath[0] != h.delivery.FilePath[0] {
			t.Errorf("upload = %+v", upload.Key)
		}
	}
	if len(h.persistence.confirmations) != 3 {
		t.Fatalf("confirmations = %d", len(h.persistence.confirmations))
	}
	for _, c := range h.persistence.confirmations {
		if c.DataKind != builderclient.DataKindOutput.String() || c.SemanticHash != receipt.OutputHash || c.Confirmation == nil {
			t.Errorf("confirmation = %+v", c)
		}
	}
	// None of the text delivery.
	if len(h.taskData.relays) != 0 || len(h.taskData.finalizeCalls) != 0 || len(h.taskData.FakeClient.UploadedOutputStreams) != 0 ||
		len(h.taskData.FakeClient.UploadedOutputFins) != 0 || h.model.InferCalls != 0 {
		t.Errorf("text delivery ran: relays=%d finalize=%v streams=%d fins=%d infer=%d", len(h.taskData.relays), h.taskData.finalizeCalls,
			len(h.taskData.FakeClient.UploadedOutputStreams), len(h.taskData.FakeClient.UploadedOutputFins), h.model.InferCalls)
	}
}

// A restart reuses the receipt it signed and skips the Builders already
// confirmed: a Task Builder refuses a second receipt for the task.
func TestDiffusionAssignmentReentersWithoutResigning(t *testing.T) {
	h := newDiffusionHarness(t)
	event := finalizedTask()
	h.taskData.failing[h.builders[2].Endpoint] = builderclient.Retryable(errors.New("unavailable"))
	first, err := h.worker.HandleDiffusionAssignment(context.Background(), event, h.generator)
	if err != nil {
		t.Fatalf("two of three Builders meet the floor: %v", err)
	}
	if len(h.persistence.confirmations) != 2 {
		t.Fatalf("confirmations = %d", len(h.persistence.confirmations))
	}
	delete(h.taskData.failing, h.builders[2].Endpoint)
	// A fresh Worker over the same persistence, as after a restart.
	restarted := New(h.worker.cfg)
	second, err := restarted.HandleDiffusionAssignment(context.Background(), event, h.generator)
	if err != nil {
		t.Fatal(err)
	}
	if second.TaskDataReceipt.ServiceSignature != first.TaskDataReceipt.ServiceSignature || len(h.persistence.receipts) != 1 {
		t.Fatal("the restart signed a second receipt")
	}
	if len(h.taskData.uploads) != 3 || h.taskData.uploads[2].Key.ContentHash != first.TaskDataReceipt.OutputHash {
		t.Fatalf("uploads = %d, want only the Builder that was missing", len(h.taskData.uploads))
	}
	if h.taskData.endpoints[len(h.taskData.endpoints)-1] != h.builders[2].Endpoint {
		t.Errorf("the re-entry uploaded to %s", h.taskData.endpoints[len(h.taskData.endpoints)-1])
	}

	// A delivery that is no longer the one the retained receipt describes is
	// refused rather than signed again.
	h.generator.delivery.File = append([]byte(nil), h.delivery.File...)
	h.generator.delivery.File[len(h.generator.delivery.File)-1] ^= 1
	if _, err := New(h.worker.cfg).HandleDiffusionAssignment(context.Background(), event, h.generator); err == nil ||
		!strings.Contains(err.Error(), "second receipt") {
		t.Fatalf("a changed delivery: %v", err)
	}
}

// Below ceil(2/3) of the Task Builders the delivery is retried.
func TestDiffusionAssignmentNeedsTheFloor(t *testing.T) {
	h := newDiffusionHarness(t)
	h.taskData.failing[h.builders[0].Endpoint] = builderclient.Retryable(errors.New("down"))
	h.taskData.failing[h.builders[2].Endpoint] = builderclient.Retryable(errors.New("down"))
	_, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator)
	if err == nil || !builderclient.IsRetryable(err) {
		t.Fatalf("one of three Builders: %v", err)
	}
}

// Before the record there is no expiry height to sign: the receipt waits, and
// nothing is uploaded; a paused ticket uploads nothing either.
func TestDiffusionAssignmentWaitsForTheRecord(t *testing.T) {
	for name, c := range map[string]struct {
		state DeliveryState
		want  error
	}{
		"before the record": {DeliveryState{}, ErrAwaitingDispatchRecord},
		"paused":            {DeliveryState{Paused: true, Reason: "REJECTED"}, ErrDeliveryPaused},
	} {
		t.Run(name, func(t *testing.T) {
			h := newDiffusionHarness(t)
			gate := &diffusionGate{state: c.state}
			h.worker.cfg.Dispatch = gate
			_, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if len(h.taskData.uploads) != 0 || len(h.persistence.receipts) != 0 || gate.receipts != 0 {
				t.Fatal("something left before the record")
			}
		})
	}

	// Once recorded, the receipt is signed with the record's deadline, and it
	// is never handed to the dispatch record: a version 3 receipt has no
	// self-rescue.
	h := newDiffusionHarness(t)
	gate := &diffusionGate{state: DeliveryState{RecordedHeight: 300, InferDeadlineHeight: 360}}
	h.worker.cfg.Dispatch = gate
	result, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator)
	if err != nil {
		t.Fatal(err)
	}
	if result.TaskDataReceipt.ExpiryHeight != 360 || gate.receipts != 0 {
		t.Fatalf("expiry %d, receipts handed to the record %d", result.TaskDataReceipt.ExpiryHeight, gate.receipts)
	}
}

type diffusionGate struct {
	state    DeliveryState
	receipts int
}

func (g *diffusionGate) DeliveryState(context.Context, codec.Hash) (DeliveryState, error) {
	return g.state, nil
}
func (g *diffusionGate) ReceiptSigned(context.Context, codec.Hash, builderclient.SignedInferReceipt) error {
	g.receipts++
	return nil
}

// What the chain or a Builder would refuse is refused before anything is
// signed.
func TestDiffusionAssignmentRefusesWhatTheChainWould(t *testing.T) {
	for name, mutate := range map[string]func(*diffusionHarness){
		"a text profile": func(h *diffusionHarness) {
			h.worker.cfg.ProfileEvidenceRequirements = builderclient.WorkerEvidenceRequirementsV3()
		},
		"a text order": func(h *diffusionHarness) {
			h.worker.cfg.GenerationReader = generationReaderFunc(func(context.Context, string, codec.Hash) (nodewire.GenerationContext, error) {
				return workerTestGeneration(), nil
			})
			h.taskFacts.override = nil
		},
		"an opening over the profile bound": func(h *diffusionHarness) { h.generator.delivery.OpeningSizeBytes = 1<<20 + 1 },
		"a video file for an image order":   func(h *diffusionHarness) { h.generator.delivery.MediaType = "video/mp4" },
		"an empty file":                     func(h *diffusionHarness) { h.generator.delivery.File = nil },
		"no audit path":                     func(h *diffusionHarness) { h.generator.delivery.FilePath = nil },
		"a zero root":                       func(h *diffusionHarness) { h.generator.delivery.AnchorRoot = [32]byte{} },
		"a generator failure":               func(h *diffusionHarness) { h.generator.err = errors.New("service down") },
		"no generator":                      func(h *diffusionHarness) { h.generator = nil },
	} {
		t.Run(name, func(t *testing.T) {
			h := newDiffusionHarness(t)
			mutate(&h)
			var generator DiffusionGenerator
			if h.generator != nil {
				generator = h.generator
			}
			if _, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), generator); err == nil {
				t.Fatal("accepted")
			}
			if len(h.persistence.receipts) != 0 || len(h.taskData.uploads) != 0 {
				t.Fatal("signed or uploaded")
			}
		})
	}
}

// A speech order (wire ANCHOR_SPEECH_GENERATION_V1 sections 4 and 5) takes
// the same path as an image order: task type 8 reaches the generator, the
// receipt counts W and commits the anchor root, and the WAV is uploaded whole
// to every Task Builder as audio/wav with its audit path.
func TestSpeechAssignmentSignsAndDeliversTheWAV(t *testing.T) {
	generation := diffusionTestGeneration()
	generation.TaskType, generation.Params.MaxOutputTokens, generation.Params.MaxOutputDuration = 8, 80, 800
	wav := append([]byte("RIFF\x2a\x00\x00\x00WAVEfmt "), bytes.Repeat([]byte{0x01}, 38)...)
	h := newDiffusionHarnessFor(t, generation, wav, "audio/wav")
	event := finalizedTask()
	result, err := h.worker.HandleDiffusionAssignment(context.Background(), event, h.generator)
	if err != nil {
		t.Fatal(err)
	}
	if len(h.generator.tasks) != 1 || h.generator.tasks[0].WorkUnits() != 80 || h.generator.tasks[0].Generation.TaskType != 8 ||
		!bytes.Equal(h.generator.tasks[0].Input, event.Input) {
		t.Fatalf("generator tasks = %+v", h.generator.tasks)
	}
	receipt := result.TaskDataReceipt
	fileSum := sha256.Sum256(wav)
	if receipt.OutputHash != hex.EncodeToString(fileSum[:]) || receipt.OutputSizeBytes != uint64(len(wav)) || receipt.OutputLeafCount != 1 ||
		receipt.GeneratedTokenCount != 80 || len(receipt.RequiredEvidenceCommitments) != 1 ||
		receipt.RequiredEvidenceCommitments[0].EvidenceHashOrRoot != codec.Hash(h.delivery.AnchorRoot) {
		t.Fatalf("receipt = %+v", receipt)
	}
	if err := h.worker.verifyReceiptSignature(context.Background(), receipt); err != nil {
		t.Fatalf("receipt signature: %v", err)
	}
	if len(h.taskData.uploads) != 3 {
		t.Fatalf("uploads = %d, want one per Task Builder", len(h.taskData.uploads))
	}
	for _, upload := range h.taskData.uploads {
		if upload.MediaType != "audio/wav" || !bytes.Equal(upload.Data, wav) || upload.Key.ContentHash != receipt.OutputHash ||
			len(upload.OutputFilePath) != len(h.delivery.FilePath) {
			t.Errorf("upload = %+v (%s)", upload.Key, upload.MediaType)
		}
	}

	// A generator that answers a speech order with another media type is
	// refused before anything is signed, and the reserved task type 9 is not
	// a file-delivering order.
	wrong := newDiffusionHarnessFor(t, generation, wav, "image/png")
	if _, err := wrong.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), wrong.generator); err == nil || len(wrong.taskData.uploads) != 0 {
		t.Errorf("a PNG media type for a speech order: %v (%d uploads)", err, len(wrong.taskData.uploads))
	}
	reserved := generation
	reserved.TaskType = 9
	none := newDiffusionHarnessFor(t, reserved, wav, "audio/wav")
	if _, err := none.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), none.generator); err == nil || len(none.taskData.uploads) != 0 {
		t.Errorf("task type 9: %v (%d uploads)", err, len(none.taskData.uploads))
	}
}
