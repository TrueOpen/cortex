package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/TrueOpen/wire/auditmaterial"
	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/v1verify"
	"github.com/TrueOpen/cortex/internal/worker"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// mm7OpeningEnvelopeReserveBytes bounds the KeyStore reservation headroom for an
// unconsumed staged .ivo.json / .avo.json commitment before sampled GET runs.
const mm7OpeningEnvelopeReserveBytes = 256 << 10

// v1AuditMaterialChainReader is implemented by Keeper clients that serve the V1
// audit material view (QueryV1AuditMaterial), letting DiffusionWorker detect
// unsampled V1 draws and concluded V1 audits to destroy staged commitments immediately.
type v1AuditMaterialChainReader interface {
	V1AuditMaterial(ctx context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, error)
}

// mm7TaskArtifacts holds a delivered MM7 task's RAM-only ZDR buffers until the
// chain's V1 lottery draw resolves unsampled or the sampled V1 audit concludes.
// No plaintext input, output, or opening is ever written to StateDir on disk.
type mm7TaskArtifacts struct {
	input         []byte
	file          []byte
	opening       []byte
	openingSHA256 [32]byte
	delivery      worker.DiffusionDelivery
	pinned        bool
	consumed      bool
}

func (a *mm7TaskArtifacts) zero() {
	if a == nil {
		return
	}
	auditmaterial.ZeroBytes(a.input)
	auditmaterial.ZeroBytes(a.file)
	auditmaterial.ZeroBytes(a.opening)
	auditmaterial.ZeroBytes(a.delivery.File)
	a.input, a.file, a.opening, a.delivery.File = nil, nil, nil, nil
}

func (d *DiffusionWorker) isMM7Loopback() bool {
	return d != nil && d.cfg.MM7Loopback != nil
}

func (d *DiffusionWorker) hasMM7LoraCatalog() bool {
	return d.isMM7Loopback() && d.cfg.MM7Loopback.LoraCatalog != nil
}

func (d *DiffusionWorker) checkMM7CatalogLoras(request imgvid.Request) error {
	if !d.hasMM7LoraCatalog() || len(request.Loras) == 0 {
		return nil
	}
	for _, l := range request.Loras {
		if _, ok := d.cfg.MM7Loopback.LoraCatalog.ResolveLoraID(l.SHA256); !ok {
			return &InputRefusal{Reason: "lora_not_whitelisted"}
		}
	}
	return nil
}

func (d *DiffusionWorker) stageMM7CatalogLorasIfNeeded(ctx context.Context, request imgvid.Request) error {
	if !d.hasMM7LoraCatalog() || len(request.Loras) == 0 || strings.TrimSpace(d.cfg.LoraDir) == "" {
		return nil
	}
	src, ok := d.cfg.MM7Loopback.LoraCatalog.LoraSource()
	if !ok {
		return nil
	}
	maxBytes, err := d.loraMaxBytes(request)
	if err != nil {
		return err
	}
	for _, l := range request.Loras {
		dest := filepath.Join(d.cfg.LoraDir, imgvid.LoraFileName(l.SHA256))
		if imgvid.LoraFileMatches(dest, l.SHA256, maxBytes) {
			continue
		}
		_, _ = imgvid.FetchLoraFile(ctx, d.cfg.LoraDir, l.SHA256, maxBytes, []imgvid.LoraSource{src})
	}
	return nil
}

func (g diffusionGenerator) generateMM7Loopback(
	ctx context.Context,
	task worker.DiffusionTask,
	request imgvid.Request,
	kind imgvid.TaskType,
	recorded uint64,
) (worker.DiffusionDelivery, error) {
	d := g.d
	inputHash := sha256.Sum256(task.Input)

	// Idempotent fast-path: llm-multimodal-worker rejects duplicate order_id
	// staging with 409 duplicate_ivc_order_id, so a delivery retry reuses the
	// already-committed task delivery when the input hash matches.
	d.mm7Mu.Lock()
	if existing, ok := d.mm7Cache[request.RequestID]; ok && sha256.Sum256(existing.input) == inputHash && len(existing.delivery.File) > 0 {
		cached := existing.delivery
		cached.File = bytes.Clone(existing.delivery.File)
		cached.FilePath = append([][32]byte(nil), existing.delivery.FilePath...)
		d.mm7Mu.Unlock()
		return cached, nil
	}
	d.mm7Mu.Unlock()

	timeout := d.generateTimeout(ctx, task.WorkUnits(), recorded)
	d.log.Info("generating an MM7 loopback order",
		"task_id", task.TaskID,
		"model", request.Model,
		"work_units", task.WorkUnits(),
		"infer_deadline_height", recorded,
		"timeout", timeout,
	)
	generated, err := d.cfg.MM7Loopback.Generate(ctx, d.cfg.Registry, request, kind, timeout)
	if err != nil {
		if errors.Is(err, imgvid.ErrMM7UntrustedEndpoint) || errors.Is(err, imgvid.ErrMM7RedirectRefused) || errors.Is(err, imgvid.ErrMM7SecretInvalid) {
			return worker.DiffusionDelivery{}, err
		}
		if imgvid.IsServiceRefusal(err) {
			return worker.DiffusionDelivery{}, err
		}
		return worker.DiffusionDelivery{}, builderclient.Retryable(err)
	}

	var measuredAudioDurationMS uint64
	if kind == imgvid.SpeechGeneration {
		if scan := dispatch.ScanAudioDurationBytes(generated.File); scan.Recognized && !scan.HeaderSpoof {
			measuredAudioDurationMS = scan.DurationMS
		}
	}

	delivery := worker.DiffusionDelivery{
		File:                    bytes.Clone(generated.File),
		MediaType:               generated.MediaType,
		AnchorRoot:              generated.AnchorRoot,
		FilePath:                append([][32]byte(nil), generated.FilePath...),
		OpeningHash:             generated.OpeningHash,
		OpeningSizeBytes:        generated.OpeningSizeBytes,
		MeasuredAudioDurationMS: measuredAudioDurationMS,
	}

	record := diffusionTaskRecord{
		TaskID:        request.RequestID,
		SessionID:     task.SessionID,
		Model:         request.Model,
		InputHash:     hex.EncodeToString(inputHash[:]),
		Root:          hex.EncodeToString(generated.AnchorRoot[:]),
		OpeningSHA256: hex.EncodeToString(generated.OpeningHash[:]),
		OpeningBytes:  generated.OpeningSizeBytes,
		OutputHash:    hex.EncodeToString(generated.OutputHash[:]),
		RecordedAt:    d.cfg.Now().UTC(),
		MM7Loopback:   true,
	}
	for _, lora := range request.Loras {
		record.Loras = append(record.Loras, lora.SHA256)
	}

	d.mm7Mu.Lock()
	if prev, ok := d.mm7Cache[request.RequestID]; ok {
		prev.zero()
	}
	d.mm7Cache[request.RequestID] = &mm7TaskArtifacts{
		input:         bytes.Clone(task.Input),
		file:          bytes.Clone(generated.File),
		openingSHA256: generated.OpeningHash,
		delivery: worker.DiffusionDelivery{
			File:                    bytes.Clone(generated.File),
			MediaType:               delivery.MediaType,
			AnchorRoot:              delivery.AnchorRoot,
			FilePath:                append([][32]byte(nil), delivery.FilePath...),
			OpeningHash:             delivery.OpeningHash,
			OpeningSizeBytes:        delivery.OpeningSizeBytes,
			MeasuredAudioDurationMS: delivery.MeasuredAudioDurationMS,
		},
	}
	d.mm7Mu.Unlock()

	if err := d.tasks.putIfAbsent(record); err != nil {
		d.mm7Mu.Lock()
		if cur, ok := d.mm7Cache[request.RequestID]; ok {
			cur.zero()
			delete(d.mm7Cache, request.RequestID)
		}
		d.mm7Mu.Unlock()
		return worker.DiffusionDelivery{}, builderclient.Retryable(fmt.Errorf("record the mm7 diffusion task: %w", err))
	}
	if room := d.materialRoom.Load(); room != nil {
		if id, err := decodeHexHash32(request.RequestID); err == nil {
			room.Resize(id, auditMaterialEnvelopeBound(uint64(len(task.Input))+uint64(len(generated.File))+mm7OpeningEnvelopeReserveBytes))
		}
	}
	return delivery, nil
}

// PinMM7Stage calls POST /internal/ivc/stage/{order_id}/pin on the local
// llm-multimodal-worker when a task is sampled for a V1 audit, preventing the
// 300s background TTL sweeper from evicting the staged commitment before fetch.
func (d *DiffusionWorker) PinMM7Stage(ctx context.Context, taskID string) error {
	if !d.isMM7Loopback() {
		return nil
	}
	norm := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(taskID), "0x"))
	if err := imgvid.ValidateMM7OrderID(norm); err != nil {
		return err
	}
	d.mm7Mu.Lock()
	art, hasArt := d.mm7Cache[norm]
	if hasArt && (art.consumed || art.pinned) {
		d.mm7Mu.Unlock()
		return nil
	}
	d.mm7Mu.Unlock()

	if !hasArt {
		rec, err := d.tasks.get(norm)
		if err != nil || !rec.MM7Loopback {
			return nil
		}
	}
	if err := d.cfg.MM7Loopback.PinStage(ctx, norm); err != nil {
		return err
	}
	d.mm7Mu.Lock()
	if cur, ok := d.mm7Cache[norm]; ok {
		cur.pinned = true
	}
	d.mm7Mu.Unlock()
	d.log.Info("pinned sampled MM7 staged commitment", "task_id", norm)
	return nil
}

func (d *DiffusionWorker) mm7AuditMaterialFiles(
	ctx context.Context,
	taskID string,
	record diffusionTaskRecord,
	inputHash, outputHash, openingHash [32]byte,
) (input, file, opening []byte, found bool, err error) {
	if !d.isMM7Loopback() {
		return nil, nil, nil, true, errors.New("task was recorded in mm7_loopback mode, but no mm7 loopback client is configured")
	}

	d.mm7Mu.Lock()
	art, ok := d.mm7Cache[taskID]
	if !ok {
		d.mm7Mu.Unlock()
		return nil, nil, nil, true, fmt.Errorf("mm7 RAM artifacts for task %s are no longer held", taskID)
	}
	inputCopy := bytes.Clone(art.input)
	fileCopy := bytes.Clone(art.file)
	var openingCopy []byte
	alreadyConsumed := art.consumed && len(art.opening) > 0
	if alreadyConsumed {
		openingCopy = bytes.Clone(art.opening)
	}
	d.mm7Mu.Unlock()

	if sha256.Sum256(inputCopy) != inputHash {
		auditmaterial.ZeroBytes(inputCopy)
		auditmaterial.ZeroBytes(fileCopy)
		auditmaterial.ZeroBytes(openingCopy)
		return nil, nil, nil, true, errors.New("held mm7 order input does not match the recorded input hash")
	}
	if sha256.Sum256(fileCopy) != outputHash {
		auditmaterial.ZeroBytes(inputCopy)
		auditmaterial.ZeroBytes(fileCopy)
		auditmaterial.ZeroBytes(openingCopy)
		return nil, nil, nil, true, errors.New("held mm7 output file does not match the recorded output hash")
	}
	if alreadyConsumed {
		if sha256.Sum256(openingCopy) != openingHash {
			auditmaterial.ZeroBytes(inputCopy)
			auditmaterial.ZeroBytes(fileCopy)
			auditmaterial.ZeroBytes(openingCopy)
			return nil, nil, nil, true, errors.New("cached mm7 opening does not match the recorded commitment hash")
		}
		return inputCopy, fileCopy, openingCopy, true, nil
	}

	// 1. Pin first so the worker's background TTL sweeper never evicts the
	//    commitment between lottery draw and consume-on-read GET.
	if pinErr := d.PinMM7Stage(ctx, taskID); pinErr != nil {
		d.log.Warn("mm7 stage pin before consume failed; attempting consume directly", "task_id", taskID, "error", pinErr)
	}

	// 2. Consume staged .ivo.json / .avo.json bytes via GET /internal/ivc/stage/{order_id}
	//    and verify SHA-256(body) == x-trueopen-ivc-commitment-sha256 == openingHash.
	fetched, cErr := d.cfg.MM7Loopback.ConsumeStage(ctx, taskID, openingHash)
	if cErr != nil {
		// Handle concurrent callers where another goroutine consumed just ahead of us.
		d.mm7Mu.Lock()
		if cur, ok := d.mm7Cache[taskID]; ok && cur.consumed && len(cur.opening) > 0 && sha256.Sum256(cur.opening) == openingHash {
			cached := bytes.Clone(cur.opening)
			d.mm7Mu.Unlock()
			return inputCopy, fileCopy, cached, true, nil
		}
		d.mm7Mu.Unlock()
		auditmaterial.ZeroBytes(inputCopy)
		auditmaterial.ZeroBytes(fileCopy)
		return nil, nil, nil, true, fmt.Errorf("consume mm7 staged commitment: %w", cErr)
	}

	d.mm7Mu.Lock()
	if cur, ok := d.mm7Cache[taskID]; ok {
		auditmaterial.ZeroBytes(cur.opening)
		cur.opening = bytes.Clone(fetched)
		cur.consumed = true
		cur.pinned = true
	}
	d.mm7Mu.Unlock()

	if room := d.materialRoom.Load(); room != nil {
		if id, dErr := decodeHexHash32(record.TaskID); dErr == nil {
			room.Resize(id, auditMaterialEnvelopeBound(uint64(len(inputCopy)+len(fileCopy)+len(fetched))))
		}
	}
	return inputCopy, fileCopy, fetched, true, nil
}

// DestroyMM7Stage best-effort deletes any unconsumed staged commitment on the
// local llm-multimodal-worker (DELETE /internal/ivc/stage/{order_id}) and
// zero-wipes the local RAM buffers for taskID.
func (d *DiffusionWorker) DestroyMM7Stage(ctx context.Context, taskID, why string) {
	if d == nil {
		return
	}
	norm := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(taskID), "0x"))
	alreadyConsumed := false
	d.mm7Mu.Lock()
	if art, ok := d.mm7Cache[norm]; ok {
		alreadyConsumed = art.consumed
		art.zero()
		delete(d.mm7Cache, norm)
	}
	d.mm7Mu.Unlock()

	if !d.isMM7Loopback() || alreadyConsumed {
		return
	}
	if err := imgvid.ValidateMM7OrderID(norm); err != nil {
		return
	}
	destroyed, err := d.cfg.MM7Loopback.DestroyStage(ctx, norm)
	if err != nil {
		d.log.Warn("best-effort MM7 stage DELETE failed (worker background TTL sweeper will clean up)",
			"task_id", norm, "why", why, "error", err)
		return
	}
	d.log.Info("cleaned up unselected/concluded MM7 staged commitment",
		"task_id", norm, "destroyed", destroyed, "why", why)
}

// OnV1AuditMaterialDone is notified by AuditMaterialPlane when a task reaches
// StatusDone (audit concluded, unsampled, or past lifecycle cap) and its
// KeyStore state has been destroyed.
func (d *DiffusionWorker) OnV1AuditMaterialDone(ctx context.Context, taskID string) {
	if d == nil {
		return
	}
	norm := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(taskID), "0x"))
	if d.holdsV1Material(norm) {
		return
	}
	record, err := d.tasks.get(norm)
	if errors.Is(err, os.ErrNotExist) {
		d.DestroyMM7Stage(ctx, norm, "v1 audit material settled")
		return
	}
	if err == nil && (record.MM7Loopback || d.isMM7Loopback()) {
		_ = d.forgetWithContext(ctx, record, "v1 audit material settled")
	}
}

// stepV1AuditTask checks QueryV1AuditMaterial for a recorded task when
// AnchorAudit returns ErrNotFound, immediately triggering DELETE on unsampled
// V1 draws and .pin on sampled V1 draws.
func (d *DiffusionWorker) stepV1AuditTask(ctx context.Context, record diffusionTaskRecord) (handled bool, err error) {
	reader, ok := d.cfg.Chain.(v1AuditMaterialChainReader)
	if !ok {
		return false, nil
	}
	taskIDBytes, err := decodeHexHash32(record.TaskID)
	if err != nil {
		return false, nil
	}
	view, err := reader.V1AuditMaterial(ctx, taskIDBytes[:])
	if errors.Is(err, chainclient.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	if !view.GetAuditKnown() {
		return true, nil // V1 receipt not yet drawn
	}
	if view.GetWorker() != "" && view.GetWorker() != d.cfg.Operator {
		return true, d.forgetWithContext(ctx, record, "the V1 audit names another Worker")
	}
	if view.GetDrawHeight() != 0 && !view.GetSampled() {
		return true, d.forgetWithContext(ctx, record, "the task was not sampled for a V1 audit")
	}
	if view.GetConclusion() != taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED {
		if !d.holdsV1Material(record.TaskID) {
			return true, d.forgetWithContext(ctx, record, "the V1 audit is concluded")
		}
		return true, nil
	}
	if view.GetSampled() && (record.MM7Loopback || d.isMM7Loopback()) {
		if pinErr := d.PinMM7Stage(ctx, record.TaskID); pinErr != nil {
			d.log.Debug("mm7 stage pin on V1 poll", "task_id", record.TaskID, "error", pinErr)
		}
	}
	return true, nil
}

// --- Package C Verifier local whitelisted LoRA material wrapper --------------

type localWhitelistedLoraMaterial struct {
	inner        imgvid.Material
	localSources []imgvid.LoraSource
}

func (m localWhitelistedLoraMaterial) Input(ctx context.Context) ([]byte, error) {
	if m.inner == nil {
		return nil, errors.New("no inner material source")
	}
	return m.inner.Input(ctx)
}

func (m localWhitelistedLoraMaterial) Opening(ctx context.Context) ([]byte, error) {
	if m.inner == nil {
		return nil, errors.New("no inner material source")
	}
	return m.inner.Opening(ctx)
}

func (m localWhitelistedLoraMaterial) Delivered(ctx context.Context) ([]byte, error) {
	if m.inner == nil {
		return nil, errors.New("no inner material source")
	}
	return m.inner.Delivered(ctx)
}

func (m localWhitelistedLoraMaterial) Lora(ctx context.Context, sha256Hex string, maxBytes int64, dir string) error {
	if len(m.localSources) > 0 {
		if _, err := imgvid.FetchLoraFile(ctx, dir, sha256Hex, maxBytes, m.localSources); err == nil {
			return nil
		}
	}
	if innerLora, ok := m.inner.(imgvid.LoraMaterial); ok {
		return innerLora.Lora(ctx, sha256Hex, maxBytes, dir)
	}
	return imgvid.ErrLoraUnavailable
}

func (m localWhitelistedLoraMaterial) PrepareTaskCAS(
	ctx context.Context,
	taskID string,
	registry imgvid.Registry,
	request imgvid.Request,
) (string, string, func() error, bool, error) {
	needsVoice := request.Speech != nil && request.Speech.VoicePromptSHA256 != ""
	needsAudio := request.Transcribe != nil && request.Transcribe.AudioSHA256 != ""
	if !needsVoice && !needsAudio && len(m.localSources) > 0 && len(request.Loras) > 0 {
		// Return loraDir="" when no voice/audio MediaCAS asset is needed and local
		// whitelisted LoRA sources exist so imgvid.Decide stages via m.Lora(...)
		// before dialing any remote MediaCAS or Builder LoRA store.
		if m.allLorasAvailableLocally(ctx, registry, request) {
			return "", "", nil, false, nil
		}
	}
	if innerCAS, ok := m.inner.(imgvid.CASMaterial); ok {
		return innerCAS.PrepareTaskCAS(ctx, taskID, registry, request)
	}
	return "", "", nil, false, nil
}

func (m localWhitelistedLoraMaterial) allLorasAvailableLocally(ctx context.Context, registry imgvid.Registry, request imgvid.Request) bool {
	entry, err := registry.Entry(request.Model)
	if err != nil || entry.OrderInput == nil || entry.OrderInput.Lora == nil {
		return false
	}
	maxBytes := entry.OrderInput.Lora.File.MaxBytes
	if maxBytes <= 0 {
		return false
	}
	for _, l := range request.Loras {
		matched := false
		for _, src := range m.localSources {
			rc, oErr := src.Open(ctx, l.SHA256)
			if oErr != nil {
				continue
			}
			digest := sha256.New()
			n, cErr := io.Copy(digest, io.LimitReader(rc, maxBytes+1))
			_ = rc.Close()
			if cErr == nil && n <= maxBytes && hex.EncodeToString(digest.Sum(nil)) == l.SHA256 {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// WrapWithLocalLoraMaterial wraps a Package C StepComputer.Extra provider so
// whitelisted local LoRA files (from lora_catalog.yaml and/or localLoraDir) are
// verified by SHA-256 and size locally before falling back to Task Builder stores.
func WrapWithLocalLoraMaterial(
	base v1verify.ExtraMaterial,
	localLoraDir string,
	catalog *imgvid.MM7LoraCatalog,
) v1verify.ExtraMaterial {
	var localSources []imgvid.LoraSource
	if src, ok := catalog.LoraSource(); ok {
		localSources = append(localSources, src)
	}
	if src, ok := imgvid.LocalDirLoraSource(localLoraDir); ok {
		localSources = append(localSources, src)
	}
	if len(localSources) == 0 {
		return base
	}
	return func(taskID, workerAddr string) imgvid.Material {
		var inner imgvid.Material
		if base != nil {
			inner = base(taskID, workerAddr)
		}
		return localWhitelistedLoraMaterial{
			inner:        inner,
			localSources: localSources,
		}
	}
}
