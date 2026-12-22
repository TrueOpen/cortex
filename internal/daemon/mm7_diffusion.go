package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"
	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/v1verify"
	"github.com/TrueOpen/cortex/internal/worker"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

const (
	// mm7OpeningEnvelopeReserveBytes bounds fallback KeyStore reservation headroom
	// if OpeningSizeBytes is unset.
	mm7OpeningEnvelopeReserveBytes = 256 << 10

	// Bounded single-copy RAM cache defaults (R3-7 & R3-13 M-4). Evicted tasks
	// remain recoverable from the worker's host-tmpfs stage via /bundle.
	defaultMM7CacheMaxEntries = 64
	defaultMM7CacheMaxBytes   = 256 << 20

	// AlarmMM7SampledMaterialMissing is emitted on level=ERROR whenever sampled
	// MM7 audit material is missing or unrecoverable from the worker stage (R3-7).
	AlarmMM7SampledMaterialMissing = "mm7_sampled_material_missing"

	// AlarmMM7VerifierLoraMissing is emitted on level=ERROR whenever a whitelisted
	// MM7 LoRA is missing or corrupt on a Verifier (R3-11 H-7: local error, no vote).
	AlarmMM7VerifierLoraMissing = "mm7_verifier_lora_missing"

	mm7PendingDeletesFilename = "mm7_pending_deletes.json"
	mm7DeleteRetryMin         = 2 * time.Second
	mm7DeleteRetryMax         = 60 * time.Second
)

// MM7PendingDeleteEntry persists one queued or failed stage DELETE across
// worker outages and cortexd restarts (D-9).
type MM7PendingDeleteEntry struct {
	OrderID       string `json:"order_id"`
	Model         string `json:"model"`
	EnqueuedUnix  int64  `json:"enqueued_unix"`
	Attempts      int    `json:"attempts"`
	NextRetryUnix int64  `json:"next_retry_unix"`
}

func mm7DeleteBackoff(attempts int) time.Duration {
	if attempts <= 1 {
		return mm7DeleteRetryMin
	}
	shift := attempts - 1
	if shift > 6 {
		shift = 6
	}
	d := mm7DeleteRetryMin << shift
	if d > mm7DeleteRetryMax {
		return mm7DeleteRetryMax
	}
	return d
}

// v1AuditMaterialChainReader is implemented by Keeper clients that serve the V1
// audit material view (QueryV1AuditMaterial), letting DiffusionWorker detect
// unsampled V1 draws and concluded V1 audits to destroy staged commitments immediately.
type v1AuditMaterialChainReader interface {
	V1AuditMaterial(ctx context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, error)
}

// v1ProtocolFlagReader is optionally implemented by Keeper clients that expose
// verification.v1_protocol_enabled from chain task params (R3-13 M-6).
type v1ProtocolFlagReader interface {
	BillingCheckDeclared(ctx context.Context) (enabled, declared bool, err error)
}

// mm7TaskArtifacts holds at most ONE in-memory copy of (input, file) plus
// delivery metadata in a bounded cache (R3-13 M-4). No plaintext input, output,
// or opening is ever written to StateDir on disk; the worker stage holds
// input + output + opening on host tmpfs across cortexd restarts (R3-7).
type mm7TaskArtifacts struct {
	model                   string
	input                   []byte
	file                    []byte
	openingSHA256           [32]byte
	mediaType               string
	anchorRoot              [32]byte
	filePath                [][32]byte
	openingSizeBytes        uint64
	measuredAudioDurationMS uint64
	pinned                  bool
	stageDestroyed          bool
}

func (a *mm7TaskArtifacts) sizeBytes() int64 {
	if a == nil {
		return 0
	}
	return int64(len(a.input) + len(a.file))
}

func (a *mm7TaskArtifacts) toDelivery() worker.DiffusionDelivery {
	return worker.DiffusionDelivery{
		File:                    bytes.Clone(a.file),
		MediaType:               a.mediaType,
		AnchorRoot:              a.anchorRoot,
		FilePath:                append([][32]byte(nil), a.filePath...),
		OpeningHash:             a.openingSHA256,
		OpeningSizeBytes:        a.openingSizeBytes,
		MeasuredAudioDurationMS: a.measuredAudioDurationMS,
	}
}

func (a *mm7TaskArtifacts) zero() {
	if a == nil {
		return
	}
	auditmaterial.ZeroBytes(a.input)
	auditmaterial.ZeroBytes(a.file)
	a.input, a.file = nil, nil
}

func (d *DiffusionWorker) isMM7Loopback() bool {
	return d != nil && d.cfg.MM7Loopback != nil
}

func (d *DiffusionWorker) registryHasP1V21() bool {
	if d == nil {
		return false
	}
	for name := range d.cfg.Registry.Models {
		if e, err := d.cfg.Registry.Entry(name); err == nil && e.IsP1V21() {
			return true
		}
	}
	return false
}

func (d *DiffusionWorker) hasMM7LoraCatalog() bool {
	return d.isMM7Loopback() && d.cfg.MM7Loopback.LoraCatalog != nil
}

func (d *DiffusionWorker) mm7CacheLimits() (int, int64) {
	maxEntries := d.cfg.MM7CacheMaxEntries
	if maxEntries <= 0 {
		maxEntries = defaultMM7CacheMaxEntries
	}
	maxBytes := d.cfg.MM7CacheMaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMM7CacheMaxBytes
	}
	return maxEntries, maxBytes
}

// reconcileMM7TasksOnStartup scans the on-disk hash-only diffusionTaskStore
// records at startup so in-flight MM7 orders survive a cortexd restart between
// generation and V1 lottery draw / upload (R3-7 S-1).
func (d *DiffusionWorker) reconcileMM7TasksOnStartup() {
	if !d.isMM7Loopback() {
		return
	}
	d.loadMM7PendingDeletesOnStartup()
	records, err := d.tasks.list()
	if err != nil {
		d.log.Warn("failed to scan diffusion task records on MM7 startup", "error", err)
		return
	}
	d.mm7Mu.Lock()
	recovered := 0
	for _, rec := range records {
		if rec.MM7Loopback {
			d.mm7KnownTasks[rec.TaskID] = rec.Model
			recovered++
		}
	}
	d.mm7Mu.Unlock()
	if recovered > 0 {
		d.log.Info("rebuilt in-flight MM7 task index from on-disk records", "recovered_tasks", recovered)
	}
}

func (d *DiffusionWorker) mm7PendingDeletesPath() string {
	return filepath.Join(d.cfg.StateDir, mm7PendingDeletesFilename)
}

func (d *DiffusionWorker) loadMM7PendingDeletesOnStartup() {
	if d == nil || strings.TrimSpace(d.cfg.StateDir) == "" {
		return
	}
	raw, err := os.ReadFile(d.mm7PendingDeletesPath())
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		d.log.Warn("failed to read mm7_pending_deletes.json on startup", "error", err)
		return
	}
	var entries []MM7PendingDeleteEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		d.log.Warn("failed to parse mm7_pending_deletes.json on startup", "error", err)
		return
	}
	d.mm7DeleteMu.Lock()
	for _, e := range entries {
		norm := strings.ToLower(strings.TrimSpace(e.OrderID))
		if imgvid.ValidateMM7OrderID(norm) == nil {
			e.OrderID = norm
			d.mm7PendingDeletes[norm] = e
		}
	}
	count := len(d.mm7PendingDeletes)
	d.mm7DeleteMu.Unlock()
	if count > 0 {
		d.log.Info("reloaded pending MM7 stage deletes from disk", "pending_deletes", count)
	}
}

func (d *DiffusionWorker) persistMM7PendingDeletesLocked() error {
	if d == nil || strings.TrimSpace(d.cfg.StateDir) == "" {
		return nil
	}
	entries := make([]MM7PendingDeleteEntry, 0, len(d.mm7PendingDeletes))
	for _, e := range d.mm7PendingDeletes {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].OrderID < entries[j].OrderID })
	raw, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(d.mm7PendingDeletesPath(), append(raw, '\n'))
}

// PendingMM7Deletes returns a sorted snapshot of currently persisted pending stage deletes.
func (d *DiffusionWorker) PendingMM7Deletes() []MM7PendingDeleteEntry {
	if d == nil {
		return nil
	}
	d.mm7DeleteMu.Lock()
	defer d.mm7DeleteMu.Unlock()
	entries := make([]MM7PendingDeleteEntry, 0, len(d.mm7PendingDeletes))
	for _, e := range d.mm7PendingDeletes {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].OrderID < entries[j].OrderID })
	return entries
}

func (d *DiffusionWorker) mm7ModelForTask(taskID string) string {
	if d == nil {
		return ""
	}
	d.mm7Mu.Lock()
	modelName := d.mm7KnownTasks[taskID]
	if modelName == "" {
		if art, ok := d.mm7Cache[taskID]; ok {
			modelName = art.model
		}
	}
	d.mm7Mu.Unlock()
	if modelName == "" {
		if rec, err := d.tasks.get(taskID); err == nil {
			modelName = rec.Model
		}
	}
	return modelName
}

func (d *DiffusionWorker) mm7ClientForModel(entryName string) *imgvid.MM7LoopbackClient {
	if !d.isMM7Loopback() {
		return nil
	}
	var workerModel string
	if entryName != "" {
		if e, err := d.cfg.Registry.Entry(entryName); err == nil {
			workerModel = e.WorkerModel
		}
	}
	return d.cfg.MM7Loopback.ForModel(entryName, workerModel)
}

func (d *DiffusionWorker) mm7ClientForTask(taskID string) *imgvid.MM7LoopbackClient {
	if !d.isMM7Loopback() {
		return nil
	}
	d.mm7Mu.Lock()
	modelName := d.mm7KnownTasks[taskID]
	if modelName == "" {
		if art, ok := d.mm7Cache[taskID]; ok {
			modelName = art.model
		}
	}
	d.mm7Mu.Unlock()
	if modelName == "" {
		if rec, err := d.tasks.get(taskID); err == nil {
			modelName = rec.Model
		}
	}
	return d.mm7ClientForModel(modelName)
}

func (d *DiffusionWorker) wasMM7Task(taskID string) bool {
	if d == nil {
		return false
	}
	d.mm7Mu.Lock()
	_, known := d.mm7KnownTasks[taskID]
	_, cached := d.mm7Cache[taskID]
	d.mm7Mu.Unlock()
	if known || cached {
		return true
	}
	if rec, err := d.tasks.get(taskID); err == nil && rec.MM7Loopback {
		return true
	}
	return false
}

func (d *DiffusionWorker) putMM7CacheLocked(taskID string, art *mm7TaskArtifacts) {
	maxEntries, maxBytes := d.mm7CacheLimits()
	if prev, ok := d.mm7Cache[taskID]; ok {
		d.mm7CacheBytes -= prev.sizeBytes()
		prev.zero()
		delete(d.mm7Cache, taskID)
		d.removeMM7CacheOrderLocked(taskID)
	}
	newBytes := art.sizeBytes()
	// If a single artifact exceeds the total cache byte cap, keep only its
	// hashes on disk and rely on the worker stage /bundle on demand (R3-13 M-4).
	if newBytes > maxBytes {
		art.zero()
		return
	}
	for len(d.mm7CacheOrder) > 0 && (len(d.mm7Cache) >= maxEntries || d.mm7CacheBytes+newBytes > maxBytes) {
		oldestID := d.mm7CacheOrder[0]
		d.mm7CacheOrder = d.mm7CacheOrder[1:]
		if oldest, ok := d.mm7Cache[oldestID]; ok {
			d.mm7CacheBytes -= oldest.sizeBytes()
			oldest.zero()
			delete(d.mm7Cache, oldestID)
		}
	}
	d.mm7Cache[taskID] = art
	d.mm7CacheOrder = append(d.mm7CacheOrder, taskID)
	d.mm7CacheBytes += newBytes
}

func (d *DiffusionWorker) removeMM7CacheOrderLocked(taskID string) {
	for i, id := range d.mm7CacheOrder {
		if id == taskID {
			d.mm7CacheOrder = append(d.mm7CacheOrder[:i], d.mm7CacheOrder[i+1:]...)
			return
		}
	}
}

func (d *DiffusionWorker) probeMM7Readyz(ctx context.Context) error {
	if !d.isMM7Loopback() {
		return errors.New("mm7 loopback client is not configured")
	}
	status, err := d.cfg.MM7Loopback.Readyz(ctx)
	d.mm7Mu.Lock()
	if err != nil {
		d.mm7Ready = imgvid.MM7ReadyzStatus{}
		d.mm7ReadyProbed = true
		d.mm7Mu.Unlock()
		return err
	}
	d.mm7Ready = status
	d.mm7ReadyProbed = true
	d.mm7Mu.Unlock()
	return nil
}

// VerifyOperatorEnvClassOnChain verifies via task.v1.Query/OperatorEnvClass (zero
// new chain RPCs or proto fields, E-8) that operatorAddress has declared
// wantEnvClassID on chain and that modelID allows it.
func VerifyOperatorEnvClassOnChain(ctx context.Context, reader chainclient.OperatorEnvClassReader, operatorAddress string, modelID []byte, wantEnvClassID string) error {
	return chainclient.VerifyOperatorEnvClassOnChain(ctx, reader, operatorAddress, modelID, wantEnvClassID)
}

// servesMM7Profile enforces R3-12 (H-8, M-1), R3-13 (M-6, M-8), and R4 (D-9, E-1, E-5, E-7, E-8) on ServesProfile:
//   - refuses non-V1 profiles (video, ivc4, speech transcription, MediaCAS, or
//     a chain whose v1_protocol_enabled flag is explicitly false);
//   - requires mm7_lora_catalog_path for any profile whose orders carry LoRAs;
//   - requires an authenticated /internal/ivc/readyz pass with non-empty models,
//     worker_model membership, recompute_backend == "production_gpu" (unless
//     AllowTestRecomputeBackend is set in unit tests), matching guidance_milli_by_model
//     (7000 on P1), lora_whitelist_sha256s covering the catalog, and
//     accepting_ivc_orders != false (backpressure on verify backlog / tmpfs space);
//   - verifies OperatorEnvClass on chain when Chain implements OperatorEnvClassReader.
func (d *DiffusionWorker) servesMM7Profile(profile chainclient.CurrentProfileSnapshot, name string, entry imgvid.Entry) error {
	if err := diffusionAuditMaterialSupported(entry); err != nil {
		return fmt.Errorf("mm7 loopback worker refuses non-V1 profile %q: %w", name, err)
	}
	if profileRequiresMediaCAS(profile, entry) {
		return fmt.Errorf("mm7 loopback worker refuses MediaCAS profile %q", name)
	}
	if !entry.IsSpeech() {
		if entry.Kind == "video" {
			return fmt.Errorf("mm7 loopback worker refuses video profile %q", name)
		}
		for _, spec := range entry.Specs {
			if spec.Frames != nil {
				return fmt.Errorf("mm7 loopback worker refuses video profile %q", name)
			}
		}
	}
	if flagReader, ok := d.cfg.Chain.(v1ProtocolFlagReader); ok {
		probeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		enabled, declared, fErr := flagReader.BillingCheckDeclared(probeCtx)
		cancel()
		if fErr == nil && declared && !enabled {
			return errors.New("mm7 loopback worker refuses non-V1 profiles because chain v1_protocol_enabled is false")
		}
	}
	if entry.OrderInput != nil && entry.OrderInput.Lora != nil && !d.hasMM7LoraCatalog() {
		return errors.New("the MM7 profile's orders name LoRA files and diffusion.mm7_lora_catalog_path is not configured")
	}

	d.mm7Mu.Lock()
	probed := d.mm7ReadyProbed
	d.mm7Mu.Unlock()
	if !probed {
		probeCtx, cancel := context.WithTimeout(context.Background(), diffusionProbeTimeout)
		_ = d.probeMM7Readyz(probeCtx)
		cancel()
	}

	workerModel := strings.TrimSpace(entry.WorkerModel)
	if workerModel == "" {
		workerModel = name
	}
	targetClient := d.cfg.MM7Loopback.ForModel(name, workerModel)
	targetURL := strings.TrimRight(strings.TrimSpace(targetClient.BaseURL), "/")
	if !entry.IsSpeech() && !entry.IsP1V21() && (!targetClient.AllowTestRecomputeBackend || d.registryHasP1V21()) {
		return fmt.Errorf("mm7 P1 loopback worker refuses non-P1 image profile %q", name)
	}

	d.mm7Mu.Lock()
	ready := d.mm7Ready
	d.mm7Mu.Unlock()
	if !ready.OK {
		return fmt.Errorf("local mm7 worker %s has not passed authenticated %s readiness", targetURL, imgvid.MM7ReadyzPath)
	}
	urlStatus, hasURL := ready.URLDetails[targetURL]
	if !hasURL {
		perURL := ready.ByURL[targetURL]
		urlStatus = imgvid.MM7URLReadyz{
			OK:                 len(perURL) > 0,
			Models:             perURL,
			AcceptingIVCOrders: true,
		}
	}
	if len(urlStatus.Models) == 0 {
		return fmt.Errorf("local mm7 worker %s reported empty readyz.models", targetURL)
	}
	if !urlStatus.Models[workerModel] && !urlStatus.Models[name] {
		return fmt.Errorf("local mm7 worker %s does not serve model %q (entry %q)", targetURL, workerModel, name)
	}
	if !urlStatus.AcceptingIVCOrders {
		return fmt.Errorf("local mm7 worker %s paused new IVC orders (accepting_ivc_orders=false, reason=%q)", targetURL, urlStatus.BackpressureReason)
	}
	if !targetClient.AllowTestRecomputeBackend {
		if urlStatus.RecomputeBackend != "production_gpu" {
			return fmt.Errorf("local mm7 worker %s recompute_backend %q != \"production_gpu\"", targetURL, urlStatus.RecomputeBackend)
		}
	} else if urlStatus.RecomputeBackend != "" && urlStatus.RecomputeBackend != "production_gpu" && urlStatus.RecomputeBackend != "deterministic_z64" && urlStatus.RecomputeBackend != "test" {
		return fmt.Errorf("local mm7 worker %s unsupported recompute_backend %q", targetURL, urlStatus.RecomputeBackend)
	}
	if !entry.IsSpeech() {
		wantGuidance := int64(7000)
		if entry.OrderInput != nil && entry.OrderInput.GuidanceMilliMin > 0 && entry.OrderInput.GuidanceMilliMin == entry.OrderInput.GuidanceMilliMax {
			wantGuidance = entry.OrderInput.GuidanceMilliMin
		} else if entry.GuidanceMilliMin > 0 && entry.GuidanceMilliMin == entry.GuidanceMilliMax {
			wantGuidance = int64(entry.GuidanceMilliMin)
		}
		if !targetClient.AllowTestRecomputeBackend || len(urlStatus.GuidanceMilliByModel) > 0 {
			gotG, okG := urlStatus.GuidanceMilliByModel[workerModel]
			if !okG {
				gotG, okG = urlStatus.GuidanceMilliByModel[name]
			}
			if !okG || gotG != wantGuidance {
				return fmt.Errorf("local mm7 worker %s guidance_milli_by_model[%q]=%d (present=%v), want %d", targetURL, workerModel, gotG, okG, wantGuidance)
			}
		}
	}
	if d.hasMM7LoraCatalog() && (!targetClient.AllowTestRecomputeBackend || urlStatus.HasLoraWhitelist) {
		if !urlStatus.HasLoraWhitelist {
			return fmt.Errorf("local mm7 worker %s readyz omitted lora_whitelist_sha256s", targetURL)
		}
		for _, sha := range d.cfg.MM7Loopback.LoraCatalog.SHA256sForModel(workerModel, name) {
			if !urlStatus.LoraWhitelistSHA256s[sha] {
				return fmt.Errorf("local mm7 worker %s lora_whitelist_sha256s does not cover catalog LoRA %s", targetURL, sha)
			}
		}
	}
	if entry.IsP1V21() {
		if err := d.verifyMM7P1ReadyzFields(targetURL, targetClient, name, entry, urlStatus); err != nil {
			return err
		}
	}
	if envReader, ok := d.cfg.Chain.(chainclient.OperatorEnvClassReader); ok {
		if op := strings.TrimSpace(d.cfg.Operator); op != "" && strings.TrimSpace(profile.ModelID) != "" {
			if modelIDBytes, mErr := decodeHexHash32(profile.ModelID); mErr == nil {
				probeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				vErr := VerifyOperatorEnvClassOnChain(probeCtx, envReader, op, modelIDBytes[:], d.cfg.Registry.EnvClassID)
				cancel()
				if vErr != nil {
					return fmt.Errorf("mm7 operator env_class on-chain check failed: %w", vErr)
				}
			}
		}
	}
	return nil
}

func (d *DiffusionWorker) verifyMM7P1ReadyzFields(
	targetURL string,
	targetClient *imgvid.MM7LoopbackClient,
	entryName string,
	_ imgvid.Entry,
	urlStatus imgvid.MM7URLReadyz,
) error {
	wantRegHex, err := imgvid.ModelID(d.cfg.Registry.EnvClassID, d.cfg.Registry.Models[entryName])
	if err != nil {
		return fmt.Errorf("recompute registered model_id for P1 entry %q: %w", entryName, err)
	}
	wantReg0x := "0x" + strings.ToLower(strings.TrimSpace(wantRegHex))
	if !targetClient.AllowTestRecomputeBackend || urlStatus.HasStartupLoraWarmupCompleted {
		if !urlStatus.HasStartupLoraWarmupCompleted || !urlStatus.StartupLoraWarmupCompleted {
			return fmt.Errorf("local mm7 worker %s has not completed P1 startup LoRA warmup (startup_lora_warmup_completed=%v, present=%v)",
				targetURL, urlStatus.StartupLoraWarmupCompleted, urlStatus.HasStartupLoraWarmupCompleted)
		}
	}
	if !targetClient.AllowTestRecomputeBackend || urlStatus.RegistrationHash != "" {
		if urlStatus.RegistrationHash != wantReg0x {
			return fmt.Errorf("local mm7 worker %s readyz registration_hash %q != expected %q",
				targetURL, urlStatus.RegistrationHash, wantReg0x)
		}
	}
	return nil
}

func (d *DiffusionWorker) checkMM7P1PreDispatchReadyz(
	ctx context.Context,
	targetClient *imgvid.MM7LoopbackClient,
	entryName string,
	entry imgvid.Entry,
) error {
	if !entry.IsP1V21() {
		return nil
	}
	targetURL := targetClient.BaseURL
	d.mm7Mu.Lock()
	ready := d.mm7Ready
	d.mm7Mu.Unlock()
	if !ready.OK {
		if err := d.Probe(ctx); err != nil {
			return fmt.Errorf("mm7 P1 pre-dispatch readyz probe failed: %w", err)
		}
		d.mm7Mu.Lock()
		ready = d.mm7Ready
		d.mm7Mu.Unlock()
	}
	urlStatus, hasURL := ready.URLDetails[targetURL]
	if !hasURL {
		return fmt.Errorf("local mm7 worker %s missing P1 readyz details before dispatch", targetURL)
	}
	if !urlStatus.AcceptingIVCOrders {
		return fmt.Errorf("local mm7 worker %s paused new IVC orders (accepting_ivc_orders=false, reason=%q)", targetURL, urlStatus.BackpressureReason)
	}
	return d.verifyMM7P1ReadyzFields(targetURL, targetClient, entryName, entry, urlStatus)
}

func (d *DiffusionWorker) checkMM7CatalogLoras(request imgvid.Request) error {
	if len(request.Loras) == 0 {
		return nil
	}
	if !d.hasMM7LoraCatalog() {
		return &InputRefusal{Reason: "lora_catalog_required"}
	}
	entry, err := d.cfg.Registry.Entry(request.Model)
	if err != nil {
		return &InputRefusal{Reason: "model_not_registered"}
	}
	workerModel := entry.WorkerModel
	for _, l := range request.Loras {
		scale, entryReason := entry.ResolveAndValidateOrderLora(l.SHA256, l.ScaleMilli, request.Model, workerModel)
		if entryReason != "" {
			return &InputRefusal{Reason: entryReason}
		}
		if _, reason := d.cfg.MM7Loopback.LoraCatalog.ValidateOrderLora(l.SHA256, scale, workerModel, request.Model); reason != "" {
			return &InputRefusal{Reason: reason}
		}
	}
	return nil
}

func (d *DiffusionWorker) stageMM7CatalogLorasIfNeeded(ctx context.Context, request imgvid.Request) error {
	if len(request.Loras) == 0 {
		return nil
	}
	if !d.hasMM7LoraCatalog() {
		return errors.New("mm7 LoRA order requires diffusion.mm7_lora_catalog_path")
	}
	if strings.TrimSpace(d.cfg.LoraDir) == "" {
		return nil
	}
	src, ok := d.cfg.MM7Loopback.LoraCatalog.LoraSource()
	if !ok {
		return errors.New("mm7 lora_catalog.yaml must declare lora_root when diffusion.lora_dir is configured")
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
		if _, err := imgvid.FetchLoraFile(ctx, d.cfg.LoraDir, l.SHA256, maxBytes, []imgvid.LoraSource{src}); err != nil {
			return fmt.Errorf("stage whitelisted MM7 LoRA %s into %s: %w", l.SHA256, d.cfg.LoraDir, err)
		}
	}
	return nil
}

func isMM7ConflictError(err error) bool {
	var svcErr *imgvid.ServiceError
	return errors.As(err, &svcErr) && svcErr.Status == http.StatusConflict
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
	entry, eErr := d.cfg.Registry.Entry(request.Model)
	if eErr != nil {
		return worker.DiffusionDelivery{}, eErr
	}
	client := d.cfg.MM7Loopback.ForModel(request.Model, entry.WorkerModel)

	// 1. Bounded single-copy RAM cache fast-path.
	d.mm7Mu.Lock()
	if existing, ok := d.mm7Cache[request.RequestID]; ok && !existing.stageDestroyed && sha256.Sum256(existing.input) == inputHash && len(existing.file) > 0 {
		cached := existing.toDelivery()
		d.mm7Mu.Unlock()
		return cached, nil
	}
	d.mm7Mu.Unlock()

	// 2. Restart / cache-eviction idempotent recovery when a commitment record
	//    was already written to disk before delivery completed (R3-7 & R3-8).
	existingRec, recErr := d.tasks.get(request.RequestID)
	hasExistingRecord := recErr == nil
	if hasExistingRecord && existingRec.MM7Loopback {
		recInHash, err1 := decodeHash32(existingRec.InputHash)
		recOutHash, err2 := decodeHash32(existingRec.OutputHash)
		recOpenHash, err3 := decodeHash32(existingRec.OpeningSHA256)
		if err1 == nil && err2 == nil && err3 == nil && recInHash == inputHash {
			if _, outBytes, openBytes, bErr := client.ReadStageBundle(ctx, request.RequestID, entry, recInHash, recOutHash, recOpenHash); bErr == nil {
				auditmaterial.ZeroBytes(openBytes)
				root, filePath, _, tErr := imgvid.MM7AnchorTree(entry, request, outBytes, recOpenHash, recInHash)
				if tErr == nil && hex.EncodeToString(root[:]) == existingRec.Root {
					mediaType, _ := imgvid.MediaTypeFor(kind)
					var measuredAudioMS uint64
					if kind == imgvid.SpeechGeneration {
						if scan := dispatch.ScanAudioDurationBytes(outBytes); scan.Recognized && !scan.HeaderSpoof {
							measuredAudioMS = scan.DurationMS
						}
					}
					return worker.DiffusionDelivery{
						File:                    outBytes,
						MediaType:               mediaType,
						AnchorRoot:              root,
						FilePath:                filePath,
						OpeningHash:             recOpenHash,
						OpeningSizeBytes:        existingRec.OpeningBytes,
						MeasuredAudioDurationMS: measuredAudioMS,
					}, nil
				}
				auditmaterial.ZeroBytes(outBytes)
			}
		}
	}

	if err := d.checkMM7P1PreDispatchReadyz(ctx, client, request.Model, entry); err != nil {
		return worker.DiffusionDelivery{}, err
	}

	timeout := d.generateTimeout(ctx, task.WorkUnits(), recorded)
	d.log.Info("generating an MM7 loopback order",
		"task_id", task.TaskID,
		"model", request.Model,
		"work_units", task.WorkUnits(),
		"infer_deadline_height", recorded,
		"timeout", timeout,
	)
	generated, err := client.GenerateWithInput(ctx, d.cfg.Registry, request, task.Input, kind, timeout)
	if err != nil && isMM7ConflictError(err) && errors.Is(recErr, os.ErrNotExist) {
		// R3-8 H-3: A 409 before any local commitment/receipt is recorded means a
		// stale uncommitted stage exists on the worker. Delete the stale stage and
		// retry once; a 409 is NEVER a permanent refusal.
		d.log.Warn("mm7 worker returned 409 before receipt signing; deleting stale stage and retrying once",
			"task_id", request.RequestID, "model", request.Model, "error", err)
		_, _ = client.DestroyStage(ctx, request.RequestID)
		generated, err = client.GenerateWithInput(ctx, d.cfg.Registry, request, task.Input, kind, timeout)
	}
	if err != nil {
		if errors.Is(err, imgvid.ErrMM7UntrustedEndpoint) || errors.Is(err, imgvid.ErrMM7RedirectRefused) || errors.Is(err, imgvid.ErrMM7SecretInvalid) {
			return worker.DiffusionDelivery{}, err
		}
		if isMM7ConflictError(err) {
			return worker.DiffusionDelivery{}, builderclient.Retryable(err)
		}
		if imgvid.IsServiceRefusal(err) || IsInputRefusal(err) {
			// E-16 & 中-2: HTTP 451 (prompt guard / output safety classifier interception)
			// and any permanent 4xx order refusal (non-409) before a receipt is recorded
			// must clean up any staged material immediately AND classify HTTP 451 as
			// deterministic fault CONTENT_POLICY_REFUSED so TaskRunner halts at once
			// (AutoHalted=true, RetryCount=0) instead of retrying 120 times.
			is451 := imgvid.IsContentPolicyRefusal(err)
			if errors.Is(recErr, os.ErrNotExist) {
				why := "order_refused"
				if is451 {
					why = "content_policy_451"
					d.log.Info("mm7 worker rejected order under content safety policy (HTTP 451); deleting staged material",
						"task_id", request.RequestID, "model", request.Model, "error", err)
				}
				d.DestroyMM7StageForModel(ctx, request.RequestID, request.Model, why)
			}
			if is451 {
				return worker.DiffusionDelivery{}, modelservice.Deterministic(
					"CONTENT_POLICY_REFUSED",
					fmt.Errorf("%w: %w", imgvid.ErrMM7ContentPolicyRefused, err),
				)
			}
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

	if err := d.tasks.putIfAbsent(record); err != nil {
		return worker.DiffusionDelivery{}, builderclient.Retryable(fmt.Errorf("record the mm7 diffusion task: %w", err))
	}

	art := &mm7TaskArtifacts{
		model:                   request.Model,
		input:                   bytes.Clone(task.Input),
		file:                    bytes.Clone(generated.File),
		openingSHA256:           generated.OpeningHash,
		mediaType:               generated.MediaType,
		anchorRoot:              generated.AnchorRoot,
		filePath:                append([][32]byte(nil), generated.FilePath...),
		openingSizeBytes:        generated.OpeningSizeBytes,
		measuredAudioDurationMS: measuredAudioDurationMS,
		pinned:                  true, // x-trueopen-ivc-pin: 1 was sent at generation (R3-7)
	}
	d.mm7Mu.Lock()
	d.mm7KnownTasks[request.RequestID] = request.Model
	d.putMM7CacheLocked(request.RequestID, art)
	d.mm7Mu.Unlock()

	if room := d.materialRoom.Load(); room != nil {
		if id, err := decodeHexHash32(request.RequestID); err == nil {
			openingReserve := generated.OpeningSizeBytes
			if openingReserve == 0 {
				openingReserve = mm7OpeningEnvelopeReserveBytes
			}
			room.Resize(id, auditMaterialEnvelopeBound(uint64(len(task.Input))+uint64(len(generated.File))+openingReserve))
		}
	}

	return worker.DiffusionDelivery{
		File:                    generated.File,
		MediaType:               generated.MediaType,
		AnchorRoot:              generated.AnchorRoot,
		FilePath:                append([][32]byte(nil), generated.FilePath...),
		OpeningHash:             generated.OpeningHash,
		OpeningSizeBytes:        generated.OpeningSizeBytes,
		MeasuredAudioDurationMS: measuredAudioDurationMS,
	}, nil
}

func (d *DiffusionWorker) holdsV1SealedMaterial(taskID string) bool {
	room := d.materialRoom.Load()
	if room == nil {
		return false
	}
	keys := room.keys.Load()
	id, err := decodeHexHash32(taskID)
	if keys == nil || err != nil {
		return false
	}
	fps, err := keys.Fingerprints(id)
	return err == nil && len(fps) > 0
}

// EnsureSampledMM7Pinned runs asynchronously on AuditMaterialPlane's background
// loop (never on the Keeper chain-event poller path, R3-13 M-5) to ensure any
// tracked MM7 task recovered across a restart is pinned before read.
func (d *DiffusionWorker) EnsureSampledMM7Pinned(ctx context.Context, taskID string) {
	if !d.isMM7Loopback() {
		return
	}
	norm := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(taskID), "0x"))
	if !d.wasMM7Task(norm) {
		return
	}
	if err := d.PinMM7Stage(ctx, norm); err != nil {
		d.log.Debug("async mm7 stage pin check", "task_id", norm, "error", err)
	}
}

// PinMM7Stage calls POST /internal/ivc/stage/{order_id}/pin on the local
// llm-multimodal-worker for a sampled task if it has not already been confirmed
// pinned during this process lifetime.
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
	if hasArt && (art.stageDestroyed || art.pinned) {
		d.mm7Mu.Unlock()
		return nil
	}
	d.mm7Mu.Unlock()

	if d.holdsV1SealedMaterial(norm) {
		return nil
	}
	if !hasArt && !d.wasMM7Task(norm) {
		return nil
	}
	client := d.mm7ClientForTask(norm)
	if err := client.PinStage(ctx, norm); err != nil {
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

func (d *DiffusionWorker) emitMissingSampledMaterialAlarm(taskID, model string, err error) {
	d.log.Error("ALARM: sampled MM7 audit material is missing or unrecoverable from local worker stage",
		"alarm", AlarmMM7SampledMaterialMissing,
		"task_id", taskID,
		"model", model,
		"error", err,
	)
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
	entry, eErr := d.cfg.Registry.Entry(record.Model)
	if eErr != nil {
		return nil, nil, nil, true, fmt.Errorf("mm7 task %s entry %q: %w", taskID, record.Model, eErr)
	}
	client := d.cfg.MM7Loopback.ForModel(record.Model, entry.WorkerModel)

	var (
		inputCopy []byte
		fileCopy  []byte
		fromCache bool
	)
	d.mm7Mu.Lock()
	if art, ok := d.mm7Cache[taskID]; ok && !art.stageDestroyed && len(art.input) > 0 && len(art.file) > 0 {
		inputCopy = bytes.Clone(art.input)
		fileCopy = bytes.Clone(art.file)
		fromCache = true
	}
	d.mm7Mu.Unlock()

	if fromCache {
		if sha256.Sum256(inputCopy) != inputHash || sha256.Sum256(fileCopy) != outputHash {
			auditmaterial.ZeroBytes(inputCopy)
			auditmaterial.ZeroBytes(fileCopy)
			inputCopy, fileCopy, fromCache = nil, nil, false
		}
	}

	if fromCache {
		fetched, rErr := client.ReadStage(ctx, taskID, openingHash)
		if rErr != nil {
			auditmaterial.ZeroBytes(inputCopy)
			auditmaterial.ZeroBytes(fileCopy)
			d.emitMissingSampledMaterialAlarm(taskID, record.Model, rErr)
			return nil, nil, nil, true, fmt.Errorf("read mm7 staged commitment: %w", rErr)
		}
		opening = fetched
	} else {
		// R3-7 S-1: Bounded RAM cache miss or cortexd restart between generation
		// and draw — recover (input, output, opening) from the worker's host-tmpfs
		// stage via GET /internal/ivc/stage/{order_id}/bundle!
		recIn, recOut, recOpen, bErr := client.ReadStageBundle(ctx, taskID, entry, inputHash, outputHash, openingHash)
		if bErr != nil {
			d.emitMissingSampledMaterialAlarm(taskID, record.Model, bErr)
			return nil, nil, nil, true, fmt.Errorf("recover mm7 staged bundle after restart/eviction: %w", bErr)
		}
		inputCopy, fileCopy, opening = recIn, recOut, recOpen
	}

	if record.OpeningBytes != 0 && record.OpeningBytes != imgvid.MM7DeferredOpeningSizeEstimate && uint64(len(opening)) != record.OpeningBytes {
		sizeErr := fmt.Errorf("mm7 staged commitment is %d bytes, recorded %d", len(opening), record.OpeningBytes)
		auditmaterial.ZeroBytes(inputCopy)
		auditmaterial.ZeroBytes(fileCopy)
		auditmaterial.ZeroBytes(opening)
		d.emitMissingSampledMaterialAlarm(taskID, record.Model, sizeErr)
		return nil, nil, nil, true, sizeErr
	}

	if room := d.materialRoom.Load(); room != nil {
		if id, dErr := decodeHexHash32(record.TaskID); dErr == nil {
			room.Resize(id, auditMaterialEnvelopeBound(uint64(len(inputCopy)+len(fileCopy)+len(opening))))
		}
	}
	return inputCopy, fileCopy, opening, true, nil
}

// OnV1AuditMaterialSealed is called once AuditMaterialPlane seals a sampled
// task's encrypted bundle into the ramfs KeyStore. Under R3-7 & M-4, cortexd
// immediately zero-wipes and drops its bounded Go RAM cache copy, while keeping
// the worker's host-tmpfs stage intact until the audit concludes (StatusDone)
// so a subsequent cortexd restart can still recover if needed.
func (d *DiffusionWorker) OnV1AuditMaterialSealed(_ context.Context, taskID string) {
	if d == nil {
		return
	}
	d.evictMM7Cache(taskID)
}

// DestroyMM7Stage persists {order_id, model, enqueued_unix, attempts, next_retry_unix}
// atomically to mm7_pending_deletes.json BEFORE calling DELETE /internal/ivc/stage/{order_id}
// (D-9), removes the pending entry ONLY on HTTP 200 or 404, and retries failed DELETEs
// in the background with exponential backoff (2s..60s) across worker outages and cortexd restarts.
func (d *DiffusionWorker) DestroyMM7Stage(ctx context.Context, taskID, why string) {
	d.DestroyMM7StageForModel(ctx, taskID, "", why)
}

// DestroyMM7StageForModel deletes the worker stage for taskID using explicitModel
// when known (e.g. an HTTP 451 order refusal before any task record is written, E-16),
// falling back to mm7ModelForTask(norm) otherwise.
func (d *DiffusionWorker) DestroyMM7StageForModel(ctx context.Context, taskID, explicitModel, why string) {
	if d == nil {
		return
	}
	norm := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(taskID), "0x"))
	modelName := strings.TrimSpace(explicitModel)
	if modelName == "" {
		modelName = d.mm7ModelForTask(norm)
	}
	alreadyDestroyed := false
	d.mm7Mu.Lock()
	if art, ok := d.mm7Cache[norm]; ok {
		alreadyDestroyed = art.stageDestroyed
		d.mm7CacheBytes -= art.sizeBytes()
		art.zero()
	}
	d.mm7Mu.Unlock()

	if !d.isMM7Loopback() {
		return
	}
	if err := imgvid.ValidateMM7OrderID(norm); err != nil {
		return
	}

	d.mm7DeleteMu.Lock()
	_, pending := d.mm7PendingDeletes[norm]
	if alreadyDestroyed && !pending {
		d.mm7DeleteMu.Unlock()
		return
	}
	nowUnix := d.cfg.Now().UTC().Unix()
	cur, exists := d.mm7PendingDeletes[norm]
	if !exists {
		cur = MM7PendingDeleteEntry{
			OrderID:       norm,
			Model:         modelName,
			EnqueuedUnix:  nowUnix,
			Attempts:      0,
			NextRetryUnix: nowUnix,
		}
		d.mm7PendingDeletes[norm] = cur
		if pErr := d.persistMM7PendingDeletesLocked(); pErr != nil {
			d.log.Warn("failed to persist mm7_pending_deletes.json before stage DELETE",
				"task_id", norm, "error", pErr)
		}
	} else if cur.Model == "" && modelName != "" {
		cur.Model = modelName
		d.mm7PendingDeletes[norm] = cur
		_ = d.persistMM7PendingDeletesLocked()
	}
	d.mm7DeleteMu.Unlock()

	d.attemptPendingMM7Delete(ctx, norm, cur.Model, why)
}

func (d *DiffusionWorker) attemptPendingMM7Delete(ctx context.Context, norm, modelName, why string) {
	var client *imgvid.MM7LoopbackClient
	if modelName != "" {
		client = d.mm7ClientForModel(modelName)
	} else {
		client = d.mm7ClientForTask(norm)
	}
	if client == nil {
		return
	}
	destroyed, err := client.DestroyStage(ctx, norm)
	now := d.cfg.Now().UTC()
	if err != nil {
		d.mm7DeleteMu.Lock()
		if entry, ok := d.mm7PendingDeletes[norm]; ok {
			entry.Attempts++
			backoff := mm7DeleteBackoff(entry.Attempts)
			entry.NextRetryUnix = now.Add(backoff).Unix()
			d.mm7PendingDeletes[norm] = entry
			_ = d.persistMM7PendingDeletesLocked()
			d.mm7DeleteMu.Unlock()
			d.log.Warn("MM7 stage DELETE failed; persisted for exponential backoff retry",
				"task_id", norm, "why", why, "attempts", entry.Attempts, "backoff", backoff, "error", err)
			return
		}
		d.mm7DeleteMu.Unlock()
		return
	}

	d.mm7DeleteMu.Lock()
	delete(d.mm7PendingDeletes, norm)
	_ = d.persistMM7PendingDeletesLocked()
	d.mm7DeleteMu.Unlock()

	d.mm7Mu.Lock()
	if cur, ok := d.mm7Cache[norm]; ok {
		cur.stageDestroyed = true
	}
	delete(d.mm7KnownTasks, norm)
	d.mm7Mu.Unlock()
	d.log.Info("confirmed and deleted MM7 staged commitment",
		"task_id", norm, "destroyed", destroyed, "why", why)
}

// RetryPendingMM7Deletes retries all persisted pending stage DELETEs whose
// NextRetryUnix <= now, clearing each entry on HTTP 200 or 404.
func (d *DiffusionWorker) RetryPendingMM7Deletes(ctx context.Context) {
	if !d.isMM7Loopback() {
		return
	}
	nowUnix := d.cfg.Now().UTC().Unix()
	var due []MM7PendingDeleteEntry
	d.mm7DeleteMu.Lock()
	for _, entry := range d.mm7PendingDeletes {
		if nowUnix >= entry.NextRetryUnix {
			due = append(due, entry)
		}
	}
	d.mm7DeleteMu.Unlock()
	sort.Slice(due, func(i, j int) bool { return due[i].OrderID < due[j].OrderID })
	for _, entry := range due {
		if ctx.Err() != nil {
			return
		}
		d.attemptPendingMM7Delete(ctx, entry.OrderID, entry.Model, "pending_delete_retry")
	}
}

func (d *DiffusionWorker) runMM7PendingDeleteLoop(ctx context.Context) {
	d.RetryPendingMM7Deletes(ctx)
	interval := mm7DeleteRetryMin
	if d.cfg.PollEvery > 0 && d.cfg.PollEvery < interval {
		interval = d.cfg.PollEvery
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.RetryPendingMM7Deletes(ctx)
		}
	}
}

func (d *DiffusionWorker) evictMM7Cache(taskID string) {
	if d == nil {
		return
	}
	norm := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(taskID), "0x"))
	d.mm7Mu.Lock()
	if art, ok := d.mm7Cache[norm]; ok {
		d.mm7CacheBytes -= art.sizeBytes()
		art.zero()
		delete(d.mm7Cache, norm)
		d.removeMM7CacheOrderLocked(norm)
	}
	d.mm7Mu.Unlock()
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
		if d.wasMM7Task(norm) {
			d.DestroyMM7Stage(ctx, norm, "v1 audit material settled")
			d.evictMM7Cache(norm)
		}
		return
	}
	if err == nil && (record.MM7Loopback || d.isMM7Loopback()) {
		_ = d.forgetWithContext(ctx, record, "v1 audit material settled")
	}
}

// stepV1AuditTask checks QueryV1AuditMaterial for a recorded task when
// AnchorAudit returns ErrNotFound, immediately triggering DELETE on unsampled
// V1 draws and concluded audits, and ensuring .pin on sampled V1 draws.
func (d *DiffusionWorker) stepV1AuditTask(ctx context.Context, record diffusionTaskRecord) (handled bool, err error) {
	// 低-7: Gate QueryV1AuditMaterial chain polling strictly to MM7 loopback tasks
	// so Video (ivcw/ivc4) nodes emit zero extra V1AuditMaterial queries per tick.
	if !record.MM7Loopback && !d.isMM7Loopback() {
		return false, nil
	}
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
		// 低-7: Return handled=false when AuditKnown is false so stepTask falls
		// through to the RecordTTL check and destroys any unpinned worker stage
		// once RecordTTL expires (e.g. if a receipt never landed on chain).
		return false, nil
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
	catalog      *imgvid.MM7LoraCatalog
	localSources []imgvid.LoraSource
	log          *slog.Logger
}

func (m localWhitelistedLoraMaterial) logger() *slog.Logger {
	if m.log != nil {
		return m.log
	}
	return slog.Default()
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

func (m localWhitelistedLoraMaterial) ResolveLoraScaleMilli(_ string, scaleMilli int64) (int64, error) {
	if scaleMilli > 0 {
		return scaleMilli, nil
	}
	return 0, errors.New("omitted LoRA scale_milli must be resolved from registered entry lora_whitelist, not local catalog")
}

func (m localWhitelistedLoraMaterial) Lora(ctx context.Context, sha256Hex string, maxBytes int64, dir string) error {
	// R3-11 H-7 & R3-13 M-8: When a local MM7 LoRA catalog is configured (or when
	// no inner Builder source exists), NEVER fall back to Builder LoRA stores and
	// NEVER return imgvid.ErrLoraUnavailable (which imgvid.Decide maps to
	// OpeningUnavailable -> FailureEvidence against an honest miner!). A missing
	// or corrupt whitelisted LoRA on the Verifier is strictly a LOCAL fault:
	// log an explicit ALARM and return a plain non-ErrLoraUnavailable error so the
	// Verifier submits NO vote and NO report.
	if m.catalog != nil {
		if _, inCatalog := m.catalog.Lookup(sha256Hex); !inCatalog {
			return fmt.Errorf("order LoRA %s is not in local MM7 whitelist catalog (verifier abstaining without report)", sha256Hex)
		}
		if _, err := imgvid.FetchLoraFile(ctx, dir, sha256Hex, maxBytes, m.localSources); err != nil {
			m.logger().Error("ALARM: whitelisted MM7 LoRA is missing or corrupt on verifier; abstaining with local error (no vote)",
				"alarm", AlarmMM7VerifierLoraMissing,
				"sha256", sha256Hex,
				"error", err.Error(),
			)
			// Format with %s (NOT %w) so errors.Is(err, imgvid.ErrLoraUnavailable) is false!
			return fmt.Errorf("ALARM: local whitelisted MM7 LoRA %s missing or corrupt on verifier: %s", sha256Hex, err.Error())
		}
		return nil
	}
	if len(m.localSources) > 0 {
		if _, err := imgvid.FetchLoraFile(ctx, dir, sha256Hex, maxBytes, m.localSources); err == nil {
			return nil
		} else if m.inner == nil {
			m.logger().Error("ALARM: local whitelisted MM7 LoRA is missing or corrupt on verifier; abstaining with local error (no vote)",
				"alarm", AlarmMM7VerifierLoraMissing,
				"sha256", sha256Hex,
				"error", err.Error(),
			)
			return fmt.Errorf("ALARM: local whitelisted MM7 LoRA %s missing or corrupt on verifier: %s", sha256Hex, err.Error())
		}
	}
	if innerLora, ok := m.inner.(imgvid.LoraMaterial); ok {
		return innerLora.Lora(ctx, sha256Hex, maxBytes, dir)
	}
	m.logger().Error("ALARM: local LoRA material unavailable on verifier; abstaining with local error (no vote)",
		"alarm", AlarmMM7VerifierLoraMissing,
		"sha256", sha256Hex,
	)
	return fmt.Errorf("ALARM: local LoRA %s unavailable on verifier", sha256Hex)
}

func (m localWhitelistedLoraMaterial) PrepareTaskCAS(
	ctx context.Context,
	taskID string,
	registry imgvid.Registry,
	request imgvid.Request,
) (string, string, func() error, bool, error) {
	needsVoice := request.Speech != nil && request.Speech.VoicePromptSHA256 != ""
	needsAudio := request.Transcribe != nil && request.Transcribe.AudioSHA256 != ""
	if !needsVoice && !needsAudio && len(request.Loras) > 0 {
		// In MM7 catalog mode, validate compatible_models & max_weight locally and
		// always stage via m.Lora(...) without dialing remote MediaCAS/Builder stores.
		if m.catalog != nil {
			entry, err := registry.Entry(request.Model)
			if err != nil {
				return "", "", nil, false, err
			}
			workerModel := entry.WorkerModel
			for _, l := range request.Loras {
				scale, entryReason := entry.ResolveAndValidateOrderLora(l.SHA256, l.ScaleMilli, request.Model, workerModel)
				if entryReason != "" {
					return "", "", nil, false, fmt.Errorf("order LoRA %s rejected by registered entry whitelist (%s)", l.SHA256, entryReason)
				}
				if _, reason := m.catalog.ValidateOrderLora(l.SHA256, scale, workerModel, request.Model); reason != "" {
					return "", "", nil, false, fmt.Errorf("order LoRA %s rejected by local MM7 catalog (%s)", l.SHA256, reason)
				}
			}
			return "", "", nil, false, nil
		}
		if len(m.localSources) > 0 && m.allLorasAvailableLocally(ctx, registry, request) {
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
// verified by SHA-256, compatible_models, and max_weight locally. When catalog
// is non-nil (MM7 mode), missing or corrupt local LoRAs raise an ALARM and abort
// with a local error (no vote), never blaming the miner via FailureEvidence (R3-11).
func WrapWithLocalLoraMaterial(
	base v1verify.ExtraMaterial,
	localLoraDir string,
	catalog *imgvid.MM7LoraCatalog,
) v1verify.ExtraMaterial {
	return WrapWithLocalLoraMaterialLogger(base, localLoraDir, catalog, slog.Default())
}

// WrapWithLocalLoraMaterialLogger is WrapWithLocalLoraMaterial with an explicit logger.
func WrapWithLocalLoraMaterialLogger(
	base v1verify.ExtraMaterial,
	localLoraDir string,
	catalog *imgvid.MM7LoraCatalog,
	logger *slog.Logger,
) v1verify.ExtraMaterial {
	var localSources []imgvid.LoraSource
	if src, ok := catalog.LoraSource(); ok {
		localSources = append(localSources, src)
	}
	if src, ok := imgvid.LocalDirLoraSource(localLoraDir); ok {
		localSources = append(localSources, src)
	}
	if catalog == nil && len(localSources) == 0 {
		return base
	}
	return func(taskID, workerAddr string) imgvid.Material {
		var inner imgvid.Material
		if base != nil {
			inner = base(taskID, workerAddr)
		}
		return localWhitelistedLoraMaterial{
			inner:        inner,
			catalog:      catalog,
			localSources: localSources,
			log:          logger,
		}
	}
}

// readMM7StageFile reads a committed MM7 task's delivered file back from the
// worker stage named by its record, without generating; the opening the
// bundle carries is wiped at once (diffusionGenerator.ReadDiffusionFile).
func (d *DiffusionWorker) readMM7StageFile(ctx context.Context, taskID string) ([]byte, error) {
	// Without a usable record nothing names the stage bundle: definitive.
	record, err := d.tasks.get(taskID)
	if err != nil {
		return nil, fmt.Errorf("%w: the task's diffusion record: %w", worker.ErrCommittedFileGone, err)
	}
	if !record.MM7Loopback {
		return nil, fmt.Errorf("%w: the task's diffusion record is not an MM7 one", worker.ErrCommittedFileGone)
	}
	inHash, err1 := decodeHash32(record.InputHash)
	outHash, err2 := decodeHash32(record.OutputHash)
	openHash, err3 := decodeHash32(record.OpeningSHA256)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, fmt.Errorf("%w: the task's diffusion record: %w", worker.ErrCommittedFileGone, err)
	}
	entry, err := d.cfg.Registry.Entry(record.Model)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", worker.ErrCommittedFileGone, err)
	}
	client := d.cfg.MM7Loopback.ForModel(record.Model, entry.WorkerModel)
	_, file, opening, err := client.ReadStageBundle(ctx, taskID, entry, inHash, outHash, openHash)
	auditmaterial.ZeroBytes(opening)
	if err != nil {
		return nil, err
	}
	return file, nil
}
