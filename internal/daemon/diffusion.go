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
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/casclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/taskdataauth"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/internal/worker"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// DiffusionWorker is this node's ability to work orders of an image or video
// profile (runtime class DIFFUSION_STEP_SAMPLE_V1, anchor commitment schema
// version 3; wire docs/ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md). It holds the
// step checker registry the operator pinned, talks to the ivc worker service,
// keeps one record per delivered task on disk, and owns the Worker's two
// remaining obligations once a task is delivered:
//
//   - when the chain samples the task, record the opening with
//     MsgSubmitAnchorOpening before opening_deadline_height (section 6);
//   - serve the opening file and the order input behind opening_uri and
//     anchor_commit_uri until the audit is final. No Builder serves either,
//     so a member that cannot fetch one votes UNAVAILABLE and the Worker is
//     timed out;
//   - serve every LoRA file it used at <base>/lora/<sha256> until the audit of
//     every task that used it is final (wire ANCHOR_DIFFUSION_LORA_V1 section
//     5.3). This version never deletes a file from the LoRA directory, which
//     keeps that promise for any audit length; an operator may prune files no
//     unfinished task names.
//
// The chain is polled for the audits of the recorded tasks (Run); nothing in
// the text flow watches anchor audits, since the text anchor sidecar records
// its own openings.
type DiffusionWorker struct {
	cfg   DiffusionWorkerConfig
	tasks diffusionTaskStore
	files *imgvid.FileServer
	log   *slog.Logger
	// prefetch holds the LoRA downloads in flight, by task: they run off the
	// model slot, so a slow store never holds the GPU's admission budget.
	prefetchMu sync.Mutex
	prefetch   map[string]*loraPrefetch
	// warned keeps one log line per task and reason for a condition that
	// repeats every poll.
	mu     sync.Mutex
	warned map[string]bool
	// protocols keeps which protocol each recorded task runs under, as far as
	// the chain has said. Only Step's goroutine touches it.
	protocols map[string]taskProtocol
	// clock measures the block interval from the heights the audit pass
	// reads, to turn the time left to an inference deadline into wall-clock
	// time when BlockInterval is not configured. Guarded by mu.
	clock blockClock

	// loraMu coordinates in-flight LoRA reference counts, per-SHA MediaCAS staging
	// locks, and post-finality / post-deadline zero-wipe garbage collection of
	// private CAS LoRAs staged in cfg.LoraDir (R2-CX-03, R4-CX-01).
	loraMu          sync.Mutex
	loraStageLocks  map[string]*sync.Mutex
	activeLoRARefs  map[string]int
	privateCASLoRAs map[string]privateCASLoRAState

	// casPauseUntilUnixNano pauses CAS profile handraises for defaultCASHandraisePauseTTL (5m)
	// when regional MediaCAS returns legacy TVP1 envelopes or consecutive HTTP 401 auth rejections
	// on voice/audio-in, auto-recovering once the TTL expires without requiring a restart (R3-CX-04).
	casPauseUntilUnixNano atomic.Int64
	consecutiveCAS401     atomic.Int64
	casProtocolLogged     atomic.Bool

	// engineGenerations counts the generation requests out to the engine now
	// (EngineGenerations): what a probe subtracts from the engine's own load
	// to tell network orders from the engine's other traffic.
	engineGenerations atomic.Int64

	// materialRoom, when the V1 audit material plane is on, is narrowed to
	// a delivered task's material size (C4 N5).
	materialRoom atomic.Pointer[AuditMaterialRoom]

	// mm7Mu guards mm7Cache (bounded single-copy RAM cache), mm7KnownTasks
	// (on-disk task record index rebuilt on restart), and mm7Ready (latest
	// authenticated /internal/ivc/readyz snapshot).
	mm7Mu             sync.Mutex
	mm7Cache          map[string]*mm7TaskArtifacts
	mm7CacheOrder     []string
	mm7CacheBytes     int64
	mm7KnownTasks     map[string]string
	mm7Ready          imgvid.MM7ReadyzStatus
	mm7ReadyProbed    bool
	mm7DeleteMu       sync.Mutex
	mm7PendingDeletes map[string]MM7PendingDeleteEntry
}

// DiffusionAuditChain is the chain read the opening watcher needs.
type DiffusionAuditChain interface {
	AnchorAudit(ctx context.Context, taskID string) (*taskv1.AnchorAuditState, error)
	CommittedHeight(ctx context.Context) (uint64, error)
}

// DiffusionWorkerConfig configures a DiffusionWorker.
type DiffusionWorkerConfig struct {
	Service     *imgvid.Service
	MM7Loopback *imgvid.MM7LoopbackClient
	Registry    imgvid.Registry
	// StateDir keeps the task records and the openings fetched for sampled
	// tasks. It must survive restarts.
	StateDir string
	// PublicBaseURL is where panel members reach the data endpoint.
	PublicBaseURL string
	// LoraDir is where the LoRA files of orders are kept as
	// <sha256>.safetensors: fetched here before the service is asked to
	// generate, read from here by the ivc worker service (it must be the
	// service's LoRA directory), and served at <base>/lora/<sha256>. Files are
	// never deleted by the node. Empty means the node takes no order of an
	// entry with LoRAs.
	LoraDir string
	// LoraSources lists the LoRA stores a task's files are fetched from, the
	// task's Task Builders first (BuilderLoraStores.Sources), for the task's
	// profile. Nil means none.
	LoraSources func(ctx context.Context, taskID, modelID string, profileVersion uint32) ([]imgvid.LoraSource, error)
	// ChainID and ServiceKeys check the signed reads of the data endpoint's
	// /input/ and /lora/ (only the task's panel members are served). Nil
	// ServiceKeys refuses every such read.
	ChainID     string
	ServiceKeys taskdataauth.CurrentServiceKeyReader
	// Operator is this Worker's operator address; an audit of another
	// Worker's task is not this node's to open.
	Operator string
	Chain    DiffusionAuditChain
	// Submitter returns the transaction client and the service address it
	// signs as; nil, or a nil client, means the node cannot record openings.
	Submitter func() (txclient.Client, string)
	// FeeCap is the most the node pays for one opening transaction (tx.max_fee_amount in
	// tx.fee_denom). The broadcaster refuses a request without one.
	FeeCap txclient.Coin
	// DiffusionOnly is a node with no text model service (config.DiffusionOnly):
	// a text profile is neither offered nor accepted.
	DiffusionOnly bool
	// PollEvery paces the audit reads; zero means 5 s.
	PollEvery time.Duration
	// RecordTTL drops the record of a task the chain never audited (its
	// receipt never landed, or the audit was cleaned up before this node read
	// it); zero means 14 days.
	RecordTTL time.Duration
	// GenerateTimeouts bounds one generate call by the order's W; it is
	// capped further by the time left to the task's inference deadline.
	GenerateTimeouts imgvid.GenerateTimeouts
	// BlockInterval converts the blocks left to an inference deadline into
	// time, together with the interval measured from the heights this worker
	// reads: the larger of the two is used. With neither known the deadline
	// does not shorten the bound (the task runner still stops the task at its
	// deadline).
	BlockInterval time.Duration
	// MediaCAS pulls encrypted TVP1 private LoRAs / voice_prompt_sha256 / audio_sha256 payloads in RAM.
	MediaCAS *casclient.Client
	// CASDir is the base spool directory under which per-execution 0700 isolated MediaCAS
	// subdirectories (task-<request_id>-*) are created for external ivc_audio worker services
	// (or a read-only static CAS root when MediaCAS is nil); when empty, falls back to
	// MediaCAS.SpoolDir(), <StateDir>/cas-spool, or os.TempDir().
	CASDir string
	// CASKey and CASCredential optionally override MediaCAS's configured default signer / decryption credential.
	CASKey        *[32]byte
	CASCredential *casclient.AuthCredential
	// EnforceASRPaidDurationCap enforces the order's paid duration budget cap
	// (max_chunks * chunk_seconds) before/during ASR decode and attaches
	// measured_audio_duration_ms to DiffusionDelivery. Off (false) by default.
	EnforceASRPaidDurationCap bool
	// MM7CacheMaxEntries and MM7CacheMaxBytes optionally override the bounded
	// single-copy MM7 RAM cache limits (defaults: 64 tasks, 256 MiB, R3-13 M-4).
	MM7CacheMaxEntries int
	MM7CacheMaxBytes   int64
	Now                func() time.Time
	Logger             *slog.Logger
}

// ErrASRPaidDurationCapExceeded marks an ASR input whose audio duration exceeds the
// maximum duration payable by the order's reserved budget (max_chunks * chunk_seconds).
var ErrASRPaidDurationCapExceeded = errors.New("asr audio input exceeds order paid duration cap")

const (
	defaultDiffusionPoll         = 5 * time.Second
	defaultDiffusionRecordTTL    = 14 * 24 * time.Hour
	defaultCASHandraisePauseTTL  = 5 * time.Minute
	casConsecutive401PauseThresh = 2
	privateCASLoRAMarkerPrefix   = ".private-cas-"
	privateCASLoRAMarkerSuffix   = ".marker"
	// diffusionResubmitBlocks is how long a submitted opening is given to be
	// included before it is sent again.
	diffusionResubmitBlocks = 20
)

type privateCASLoRAState struct {
	expireAt       time.Time
	deadlineHeight uint64
}

func privateCASLoRAMarkerPath(loraDir, sha string) string {
	return filepath.Join(loraDir, privateCASLoRAMarkerPrefix+strings.ToLower(strings.TrimSpace(sha))+privateCASLoRAMarkerSuffix)
}

func writePrivateCASLoRAMarker(loraDir, sha string, expireAt time.Time, deadlineHeight uint64) error {
	cleanDir := strings.TrimSpace(loraDir)
	if cleanDir == "" {
		return nil
	}
	var expUnix int64
	if !expireAt.IsZero() {
		expUnix = expireAt.UTC().Unix()
	}
	payload := fmt.Sprintf("%d,%d\n", expUnix, deadlineHeight)
	return writeFileAtomic(privateCASLoRAMarkerPath(cleanDir, sha), []byte(payload))
}

func parsePrivateCASLoRAMarker(raw []byte) privateCASLoRAState {
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return privateCASLoRAState{}
	}
	unixPart, heightPart, hasComma := strings.Cut(text, ",")
	var st privateCASLoRAState
	if sec, err := strconv.ParseInt(strings.TrimSpace(unixPart), 10, 64); err == nil && sec > 0 {
		st.expireAt = time.Unix(sec, 0).UTC()
	}
	if hasComma {
		if h, err := strconv.ParseUint(strings.TrimSpace(heightPart), 10, 64); err == nil {
			st.deadlineHeight = h
		}
	}
	return st
}

func removePrivateCASLoRAMarker(loraDir, sha string) {
	cleanDir := strings.TrimSpace(loraDir)
	if cleanDir == "" {
		return
	}
	_ = os.Remove(privateCASLoRAMarkerPath(cleanDir, sha))
}

func sweepStaleLoRAStreamTemps(loraDir string, log *slog.Logger) {
	cleanDir := strings.TrimSpace(loraDir)
	if cleanDir == "" {
		return
	}
	entries, err := os.ReadDir(cleanDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if (strings.HasPrefix(name, ".cas-stream-") && strings.HasSuffix(name, ".tmp")) ||
			(strings.HasPrefix(name, privateCASLoRAMarkerPrefix) && strings.HasSuffix(name, ".tmp")) {
			p := filepath.Join(cleanDir, name)
			if zErr := casclient.ZeroizeAndRemoveFile(p); zErr != nil && !errors.Is(zErr, os.ErrNotExist) && log != nil {
				log.Warn("failed to sweep stale LoRA stream temp file on startup", "path", p, "error", zErr)
			}
		}
	}
}

// LoadDiffusionRegistry reads the step checker registry the operator pinned
// and checks the SHA-256 of its exact bytes, the value the profile manifest's
// ivc_registry block names. An entry is used only when its recomputed model id
// is a profile's registration_hash (imgvid.AssembleRequest checks that on
// every use), so a registry with the right hash but the wrong entry cannot
// serve a profile it was not registered for.
func LoadDiffusionRegistry(path, wantSHA256 string) (imgvid.Registry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return imgvid.Registry{}, fmt.Errorf("read the step checker registry: %w", err)
	}
	sum := sha256.Sum256(raw)
	if got, want := hex.EncodeToString(sum[:]), strings.ToLower(strings.TrimPrefix(wantSHA256, "0x")); got != want {
		return imgvid.Registry{}, fmt.Errorf("the step checker registry %s hashes to %s, diffusion.registry_sha256 pins %s", path, got, want)
	}
	return imgvid.ParseRegistry(raw)
}

// NewDiffusionWorker builds the Worker's diffusion side.
func NewDiffusionWorker(cfg DiffusionWorkerConfig) (*DiffusionWorker, error) {
	if cfg.Service == nil && cfg.MM7Loopback == nil {
		return nil, errors.New("diffusion needs the ivc worker service")
	}
	if cfg.MM7Loopback != nil {
		if _, _, _, err := cfg.MM7Loopback.ValidateConfig(); err != nil {
			return nil, fmt.Errorf("mm7 loopback client: %w", err)
		}
	}
	if strings.TrimSpace(cfg.StateDir) == "" {
		return nil, errors.New("diffusion needs a state directory")
	}
	publicBaseURL := cfg.PublicBaseURL
	if cfg.MM7Loopback != nil && strings.TrimSpace(publicBaseURL) == "" {
		publicBaseURL = "http://127.0.0.1/mm7-v1-only"
	}
	files, err := imgvid.NewFileServer(publicBaseURL)
	if err != nil {
		return nil, err
	}
	for _, dir := range []string{cfg.StateDir, filepath.Join(cfg.StateDir, "tasks"), filepath.Join(cfg.StateDir, "openings")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("diffusion state directory: %w", err)
		}
	}
	if strings.TrimSpace(cfg.LoraDir) != "" {
		// Readable by the ivc worker service, which may run as another user.
		if err := os.MkdirAll(cfg.LoraDir, 0o755); err != nil {
			return nil, fmt.Errorf("diffusion LoRA directory: %w", err)
		}
	}
	if cfg.PollEvery <= 0 {
		cfg.PollEvery = defaultDiffusionPoll
	}
	if cfg.RecordTTL <= 0 {
		cfg.RecordTTL = defaultDiffusionRecordTTL
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	w := &DiffusionWorker{
		cfg:             cfg,
		tasks:           diffusionTaskStore{dir: filepath.Join(cfg.StateDir, "tasks")},
		files:           files,
		log:             cfg.Logger.With("component", "diffusion"),
		warned:          map[string]bool{},
		prefetch:        map[string]*loraPrefetch{},
		clock:           blockClock{maxAge: diffusionClockMaxAge},
		loraStageLocks:  map[string]*sync.Mutex{},
		activeLoRARefs:  map[string]int{},
		privateCASLoRAs:   map[string]privateCASLoRAState{},
		mm7Cache:          map[string]*mm7TaskArtifacts{},
		mm7KnownTasks:     map[string]string{},
		mm7PendingDeletes: map[string]MM7PendingDeleteEntry{},
	}
	if strings.TrimSpace(cfg.LoraDir) != "" {
		// R3-CX-06: Sweep any leftover .cas-stream-*.tmp files left by an interrupted download.
		sweepStaleLoRAStreamTemps(cfg.LoraDir, w.log)
	}
	w.reconcilePrivateCASLoRAsOnStartup()
	w.reconcileMM7TasksOnStartup()
	if cfg.MediaCAS != nil && cfg.MediaCAS.HasEndpoints() {
		spoolBase := w.casSpoolBaseDir()
		casSpool := cfg.MediaCAS.SpoolDir()
		if spoolBase != "" && (casSpool == "" || filepath.Clean(spoolBase) != filepath.Clean(casSpool)) {
			if sErr := casclient.CleanStaleSpool(spoolBase); sErr != nil {
				w.log.Warn("worker MediaCAS startup spool sweep encountered errors", "spool_dir", spoolBase, "error", sErr)
			}
		}
	}
	return w, nil
}

// diffusionClockMaxAge bounds the samples of the block interval estimate, so
// a chain halt does not inflate it for long.
const diffusionClockMaxAge = 15 * time.Minute

// minGenerateTimeout is the shortest bound a generate call gets, even with
// the inference deadline about to pass: the service answers a request it
// already committed at once, and that answer is still worth having.
const minGenerateTimeout = time.Minute

func (d *DiffusionWorker) observeHeight(height uint64) {
	d.mu.Lock()
	d.clock.observe(height, d.cfg.Now())
	d.mu.Unlock()
}

// blockInterval is the larger of the configured and the measured block
// interval, 0 when neither is known. It turns the blocks left to an inference
// deadline into the longest a generate call may run, so it errs long: a chain
// that slowed down after a short measurement, or below the configured
// interval, pushes the deadline later in wall-clock time, and a bound taken
// from the shorter figure would cancel a generation that could still be
// delivered in time.
func (d *DiffusionWorker) blockInterval() time.Duration {
	d.mu.Lock()
	measured, _ := d.clock.interval()
	d.mu.Unlock()
	return max(measured, d.cfg.BlockInterval)
}

// generateTimeout bounds one generate call: GenerateTimeouts for the order's
// W, never past the time left to the task's inference deadline when that
// deadline and the block interval are known.
func (d *DiffusionWorker) generateTimeout(ctx context.Context, workUnits, inferDeadline uint64) time.Duration {
	if inferDeadline == 0 || d.cfg.Chain == nil {
		return generateBound(d.cfg.GenerateTimeouts, workUnits, 0, 0, 0)
	}
	height, err := d.cfg.Chain.CommittedHeight(ctx)
	if err != nil {
		return generateBound(d.cfg.GenerateTimeouts, workUnits, 0, 0, 0)
	}
	d.observeHeight(height)
	return generateBound(d.cfg.GenerateTimeouts, workUnits, height, inferDeadline, d.blockInterval())
}

// generateBound is GenerateTimeouts.For(W) capped by the time from height to
// inferDeadline at interval per block. A zero inferDeadline, height or
// interval leaves the bound uncapped.
func generateBound(timeouts imgvid.GenerateTimeouts, workUnits, height, inferDeadline uint64, interval time.Duration) time.Duration {
	bound := timeouts.For(workUnits)
	if inferDeadline == 0 || height == 0 || interval <= 0 {
		return bound
	}
	left := time.Duration(0)
	if inferDeadline > height {
		blocks := inferDeadline - height
		if blocks > uint64(math.MaxInt64/int64(interval)) {
			return bound
		}
		left = time.Duration(blocks) * interval
	}
	return min(bound, max(left, minGenerateTimeout))
}

// --- offers -----------------------------------------------------------------

// EngineGenerations is the live count of generation requests this Worker has
// out to its engine.
func (d *DiffusionWorker) EngineGenerations() *atomic.Int64 { return &d.engineGenerations }

// ServesProfile is nil when this node can serve a diffusion profile: the
// pinned registry has exactly one entry whose model id is the profile's
// registration_hash, and for profiles requiring MediaCAS (SPEECH_TRANSCRIBE_V1,
// qwen-clone-cas, or qwen-clone with non-legacy CAS policy) MediaCAS endpoint,
// secp256k1 SignerPrivKey, and a writable SpoolDir are configured (CX-F2).
func (d *DiffusionWorker) ServesProfile(profile chainclient.CurrentProfileSnapshot) error {
	if d == nil {
		return errors.New("this node is not configured for diffusion profiles (diffusion.service_url)")
	}
	registration := profile.DiffusionRegistrationHash()
	if registration == "" {
		return errors.New("the diffusion profile's anchor requirement carries no registration_hash")
	}
	name, err := d.cfg.Registry.EntryForRegistration(registration)
	if err != nil {
		return fmt.Errorf("the pinned step checker registry cannot serve this profile: %w", err)
	}
	entry, err := d.cfg.Registry.Entry(name)
	if err != nil {
		return err
	}
	if d.isMM7Loopback() {
		return d.servesMM7Profile(profile, name, entry)
	}
	if entry.OrderInput != nil && entry.OrderInput.Lora != nil && strings.TrimSpace(d.cfg.LoraDir) == "" {
		return errors.New("the profile's orders name LoRA files and this node has no LoRA directory (diffusion.lora_dir)")
	}
	if profileRequiresMediaCAS(profile, entry) {
		if err := d.checkMediaCASOfferReadiness(); err != nil {
			return err
		}
	}
	return nil
}

func profileRequiresMediaCAS(profile chainclient.CurrentProfileSnapshot, entry imgvid.Entry) bool {
	if profile.RuntimeClass == chainclient.RuntimeClassSpeechTranscribeV1 || entry.IsTranscribe() {
		return true
	}
	if entry.Speech == nil {
		return false
	}
	if entry.Speech.Input == imgvid.SpeechInputQwenCloneCAS {
		return true
	}
	if entry.Speech.Input == imgvid.SpeechInputQwenClone && entry.Speech.VoicePromptPolicy != imgvid.VoicePromptPolicyLegacy {
		return true
	}
	return false
}

// CASProtocolIncompatible reports whether MediaCAS profile handraises are currently paused due to
// an upstream legacy TVP1 response or consecutive HTTP 401 auth rejections (R2-CX-05, R3-CX-04).
func (d *DiffusionWorker) CASProtocolIncompatible() bool {
	if d == nil {
		return false
	}
	until := d.casPauseUntilUnixNano.Load()
	return until > 0 && d.cfg.Now().UnixNano() < until
}

func (d *DiffusionWorker) observeWorkerCASOutcome(err error, track401 bool) {
	if d == nil {
		return
	}
	if err == nil {
		if track401 {
			d.consecutiveCAS401.Store(0)
		}
		d.casProtocolLogged.Store(false)
		return
	}
	if errors.Is(err, casclient.ErrCASLegacyTVP1Unsupported) {
		d.casPauseUntilUnixNano.Store(d.cfg.Now().Add(defaultCASHandraisePauseTTL).UnixNano())
		if d.casProtocolLogged.CompareAndSwap(false, true) {
			d.log.Error("regional MediaCAS returned legacy TVP1; cortex and nexus must be upgraded to TVP2 together — pausing CAS profile handraises",
				"regional_cas_endpoint", d.cfg.MediaCAS.RegionalEndpoint(), "pause_ttl", defaultCASHandraisePauseTTL, "error", err)
		}
		return
	}
	if track401 {
		if errors.Is(err, casclient.ErrCASAuthRejected) {
			if n := d.consecutiveCAS401.Add(1); n >= casConsecutive401PauseThresh {
				d.casPauseUntilUnixNano.Store(d.cfg.Now().Add(defaultCASHandraisePauseTTL).UnixNano())
				d.log.Error("consecutive MediaCAS HTTP 401 rejections on voice/audio-in — temporarily pausing CAS profile handraises",
					"regional_cas_endpoint", d.cfg.MediaCAS.RegionalEndpoint(), "consecutive_401", n, "pause_ttl", defaultCASHandraisePauseTTL, "error", err)
			}
		} else {
			d.consecutiveCAS401.Store(0)
		}
	}
}

func (d *DiffusionWorker) resolveWorkerAuthAndKey(taskIDBytes [32]byte) ([32]byte, casclient.AuthCredential, error) {
	casKey, cred, err := d.cfg.MediaCAS.ResolveAuthAndKey(casclient.RoleWinnerWorker, taskIDBytes, d.cfg.CASKey, d.cfg.CASCredential)
	if err != nil {
		return [32]byte{}, casclient.AuthCredential{}, err
	}
	if strings.TrimSpace(cred.ChainID) == "" && strings.TrimSpace(d.cfg.ChainID) != "" {
		cred.ChainID = strings.TrimSpace(d.cfg.ChainID)
	}
	if strings.TrimSpace(cred.ChainID) == "" {
		return [32]byte{}, casclient.AuthCredential{}, casclient.ErrCASMissingChainID
	}
	return casKey, cred, nil
}

func (d *DiffusionWorker) checkMediaCASOfferReadiness() error {
	if d.CASProtocolIncompatible() {
		return errors.New("MediaCAS protocol/auth incompatibility active — pausing CAS profile handraises until TTL recovery")
	}
	if d.cfg.MediaCAS == nil || !d.cfg.MediaCAS.HasEndpoints() {
		return errors.New("the profile requires MediaCAS and this node has no MediaCAS endpoint configured (adr0047.media_cas.regional_cas_endpoint)")
	}
	_, cred, err := d.resolveWorkerAuthAndKey([32]byte{1})
	if err != nil {
		return fmt.Errorf("the profile requires MediaCAS credentials: %w", err)
	}
	if cred.SignerPrivKey == nil && cred.DecryptionPrivKey == nil {
		return errors.New("the profile requires a configured MediaCAS secp256k1 SignerPrivKey for TVP2 decryption")
	}
	spoolDir := strings.TrimSpace(d.cfg.CASDir)
	if spoolDir == "" {
		spoolDir = d.cfg.MediaCAS.SpoolDir()
	}
	if spoolDir == "" {
		return errors.New("the profile requires a configured MediaCAS spool directory (adr0047.media_cas.spool_dir)")
	}
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		return fmt.Errorf("MediaCAS spool directory %q is not writable: %w", spoolDir, err)
	}
	probe, err := os.CreateTemp(spoolDir, ".cas-ready-*.probe")
	if err != nil {
		return fmt.Errorf("MediaCAS spool directory %q is not writable: %w", spoolDir, err)
	}
	probePath := probe.Name()
	_ = probe.Close()
	_ = os.Remove(probePath)
	return nil
}

// CheckOrder is the order half of section 4.1: W must name an open spec of
// the profile's entry that serves the task type. A *imgvid.RequestError means
// the order has no full request, which the Worker rejects INVALID_TICKET; any
// other error is the node's own inability to serve the profile.
func (d *DiffusionWorker) CheckOrder(profile chainclient.CurrentProfileSnapshot, workUnits uint64, taskType uint32) error {
	if err := d.ServesProfile(profile); err != nil {
		return err
	}
	kind, ok := diffusionTaskType(taskType)
	if !ok {
		return &imgvid.RequestError{Reason: imgvid.ReasonSpecTaskTypeMismatch}
	}
	name, _ := d.cfg.Registry.EntryForRegistration(profile.DiffusionRegistrationHash())
	entry, err := d.cfg.Registry.Entry(name)
	if err != nil {
		return err
	}
	_, err = entry.SpecForWorkUnits(workUnits, kind)
	return err
}

// InputRefusal is the step checker service refusing an order's input: its own
// input rules or request check give no full request. Like *imgvid.InputError
// and *imgvid.RequestError it is the dispatch Builder's fault.
type InputRefusal struct{ Reason string }

func (e *InputRefusal) Error() string { return "the ivc service refuses the order input: " + e.Reason }

// IsInputRefusal reports an error of CheckInput that refuses the input (an
// *imgvid.InputError, an *imgvid.RequestError or an *InputRefusal), as
// opposed to a check that could not run.
func IsInputRefusal(err error) bool {
	var input *imgvid.InputError
	var request *imgvid.RequestError
	var service *InputRefusal
	return errors.As(err, &input) || errors.As(err, &request) || errors.As(err, &service)
}

// CheckInput is sections 4.2-4.3 on an order's input before the accept (wire
// PHASE1_CONTRACT "Offer-stage input read"): the full request this node would
// build, then the step checker service's own rules on the same bytes (POST
// /v1/assemble), the rules generation will apply. An error IsInputRefusal
// accepts is a refusal; any other error means the service could not answer,
// which says nothing about the input.
func (d *DiffusionWorker) CheckInput(ctx context.Context, registration string, workUnits uint64, taskType uint32, taskID string, input []byte) error {
	kind, ok := diffusionTaskType(taskType)
	if !ok {
		return &imgvid.RequestError{Reason: imgvid.ReasonSpecTaskTypeMismatch}
	}
	req, err := imgvid.BuildRequest(d.cfg.Registry, registration, workUnits, kind, taskID, input)
	if err != nil {
		return err
	}
	if d.cfg.EnforceASRPaidDurationCap && kind == imgvid.SpeechTranscription && req.Transcribe != nil {
		if err := d.checkOfferASRAudioCap(ctx, req); err != nil {
			return err
		}
	}
	if d.isMM7Loopback() {
		return d.checkMM7CatalogLoras(req)
	}
	reason, err := d.cfg.Service.Assemble(ctx, registration, workUnits, taskType, taskID, input)
	if err != nil {
		return fmt.Errorf("the ivc service could not check the order input: %w", err)
	}
	if reason != "" {
		return &InputRefusal{Reason: reason}
	}
	return nil
}

// checkOfferASRAudioCap validates the order's ASR WAV input duration against the paid budget
// (max_chunks * chunk_seconds * 1000 ms) during offer-stage CheckInput so over-cap or spoofed
// WAV orders take the clean DispatchRejectV1 (INVALID_TICKET) order-rejection path.
func (d *DiffusionWorker) checkOfferASRAudioCap(ctx context.Context, req imgvid.Request) error {
	if req.Transcribe == nil {
		return &InputRefusal{Reason: "missing transcribe input"}
	}
	entry, err := d.cfg.Registry.Entry(req.Model)
	if err != nil || entry.Transcribe == nil || entry.Transcribe.ChunkSeconds == 0 {
		return fmt.Errorf("asr registry transcribe entry unavailable for paid duration cap: %v", err)
	}
	maxPaidDurationMS := req.Transcribe.MaxChunks * entry.Transcribe.ChunkSeconds * 1000
	if d.cfg.MediaCAS != nil && d.cfg.MediaCAS.HasEndpoints() {
		taskIDBytes, hErr := decodeHexHash32(req.RequestID)
		if hErr != nil {
			return &InputRefusal{Reason: "invalid transcribe request_id"}
		}
		audioSHA, aErr := decodeHexHash32(req.Transcribe.AudioSHA256)
		if aErr != nil {
			return &InputRefusal{Reason: "invalid transcribe audio_sha256"}
		}
		casKey, cred, rErr := d.resolveWorkerAuthAndKey(taskIDBytes)
		if rErr != nil {
			return rErr
		}
		secret, fErr := d.cfg.MediaCAS.FetchAudioInput(ctx, audioSHA, casKey, cred)
		d.observeWorkerCASOutcome(fErr, true)
		if fErr != nil {
			if errors.Is(fErr, casclient.ErrCASHashMismatch) || errors.Is(fErr, casclient.ErrCASDecryptFailed) {
				return &InputRefusal{Reason: fErr.Error()}
			}
			return fErr
		}
		defer func() { _ = secret.Close() }()
		wavBytes, bErr := secret.Bytes()
		if bErr != nil {
			return bErr
		}
		if _, capErr := validateDecodedASRWAVStream(bytes.NewReader(wavBytes), int64(len(wavBytes)), maxPaidDurationMS); capErr != nil {
			return &InputRefusal{Reason: capErr.Error()}
		}
		return nil
	}
	staticCAS := strings.TrimSpace(d.cfg.CASDir)
	if staticCAS == "" {
		return &InputRefusal{Reason: "asr cas root unavailable for wav paid duration cap"}
	}
	stagePath := filepath.Join(staticCAS, "cas", "audio-in", req.Transcribe.AudioSHA256)
	if _, capErr := enforceStagedASRAudioCap(stagePath, maxPaidDurationMS); capErr != nil {
		return &InputRefusal{Reason: capErr.Error()}
	}
	return nil
}

func diffusionTaskType(taskType uint32) (imgvid.TaskType, bool) {
	switch taskType {
	case 5:
		return imgvid.ImageGeneration, true
	case 7:
		return imgvid.VideoGeneration, true
	case 8:
		return imgvid.SpeechGeneration, true
	case 10:
		return imgvid.SpeechTranscription, true
	}
	return 0, false
}

// --- generation ---------------------------------------------------------------

// Generator returns the step checker generator for a profile pinned to
// registrationHash.
func (d *DiffusionWorker) Generator(registrationHash string) worker.DiffusionGenerator {
	return diffusionGenerator{d: d, registration: registrationHash}
}

type diffusionGenerator struct {
	d            *DiffusionWorker
	registration string
}

// GenerateDiffusion builds the full request (section 4.3) from the pinned
// registry entry and the order, hands it with the exact input bytes to the
// service, reads the delivered file back and checks the commitment, and
// records the task so its audit is watched. The service is idempotent for a
// committed request, so a restart asks again.
//
// An input that does not parse or an order that names no spec is the dispatch
// Builder's fault and permanent; a refusal by the service is permanent; a
// transport failure or a 5xx may pass and is retried.
func (g diffusionGenerator) GenerateDiffusion(ctx context.Context, task worker.DiffusionTask) (retDelivery worker.DiffusionDelivery, retErr error) {
	kind, ok := diffusionTaskType(task.Generation.TaskType)
	if !ok {
		return worker.DiffusionDelivery{}, fmt.Errorf("task type %d is not a diffusion task type", task.Generation.TaskType)
	}
	request, err := imgvid.BuildRequest(g.d.cfg.Registry, g.registration, task.WorkUnits(), kind, task.TaskID, task.Input)
	if err != nil {
		return worker.DiffusionDelivery{}, fmt.Errorf("the order has no full request: %w", err)
	}
	if len(request.Loras) > 0 {
		if g.d.isMM7Loopback() {
			if !g.d.hasMM7LoraCatalog() {
				return worker.DiffusionDelivery{}, errors.New("the MM7 order names LoRA files and diffusion.mm7_lora_catalog_path is not configured")
			}
		} else if strings.TrimSpace(g.d.cfg.LoraDir) == "" {
			return worker.DiffusionDelivery{}, errors.New("the order names LoRA files and this node has no LoRA directory (diffusion.lora_dir)")
		}
	}
	var recorded uint64
	if task.InferDeadlineRecorded {
		recorded = task.InferDeadlineHeight
	}
	preDownloadTimeout := g.d.generateTimeout(ctx, task.WorkUnits(), recorded)
	taskExpireAt := g.d.cfg.Now().UTC().Add(preDownloadTimeout)
	deadlineHeight := task.InferDeadlineHeight

	var stagedPrivateCASLoRAs []string
	var recordPersisted bool
	releaseActiveLoRAs := g.d.acquireActiveLoRAs(request.Loras)
	defer func() {
		// R3-CX-06 & R4-CX-01: Retain already-verified staged LoRA files ONLY across active
		// in-window retryable attempts (ctx.Err() == nil and task deadline not yet expired);
		// immediately zero-wipe unpersisted private CAS LoRAs on terminal error, cancelled/expired
		// task context, or passed inference deadline!
		var currentHeight uint64
		taskExpired := !g.d.cfg.Now().UTC().Before(taskExpireAt)
		if g.d.cfg.Chain != nil {
			if h, hErr := g.d.cfg.Chain.CommittedHeight(context.Background()); hErr == nil {
				currentHeight = h
				if deadlineHeight > 0 && h >= deadlineHeight {
					taskExpired = true
				}
			}
		}
		keepStaged := recordPersisted || (retErr != nil && builderclient.IsRetryable(retErr) && ctx.Err() == nil && !taskExpired)
		releaseActiveLoRAs(stagedPrivateCASLoRAs, keepStaged, currentHeight)
	}()

	casRoot, workerLoraReadDir, privateLoRAStaged, privateLoRASHAs, cleanupCAS, err := g.d.prepareWorkerTaskCAS(ctx, task, request, taskExpireAt, deadlineHeight)
	stagedPrivateCASLoRAs = privateLoRASHAs
	if cleanupCAS != nil {
		defer func() {
			if cErr := cleanupCAS(); cErr != nil && retErr == nil {
				retErr = cErr
			}
		}()
	}
	if err != nil {
		return worker.DiffusionDelivery{}, err
	}
	var (
		maxPaidDurationMS       uint64
		measuredAudioDurationMS uint64
	)
	if !g.d.cfg.EnforceASRPaidDurationCap && kind == imgvid.SpeechTranscription && request.Transcribe != nil && strings.TrimSpace(casRoot) != "" {
		// D5 round 3 (new 2): the duration is measured whatever the cap switch says; a V1 speech
		// receipt bills it in milliseconds. No cap is enforced here (maxPaidDurationMS 0).
		stagePath := filepath.Join(casRoot, "cas", "audio-in", request.Transcribe.AudioSHA256)
		if measured, mErr := measureStagedASRAudio(stagePath); mErr == nil {
			measuredAudioDurationMS = measured
		}
	}
	if g.d.cfg.EnforceASRPaidDurationCap && kind == imgvid.SpeechTranscription && request.Transcribe != nil {
		entry, eErr := g.d.cfg.Registry.Entry(request.Model)
		if eErr != nil || entry.Transcribe == nil || entry.Transcribe.ChunkSeconds == 0 {
			return worker.DiffusionDelivery{}, fmt.Errorf("asr registry transcribe entry unavailable for paid duration cap: %v", eErr)
		}
		maxPaidDurationMS = request.Transcribe.MaxChunks * entry.Transcribe.ChunkSeconds * 1000
		if strings.TrimSpace(casRoot) == "" {
			return worker.DiffusionDelivery{}, fmt.Errorf("%w: staged CAS root missing for ASR WAV input %s", ErrASRPaidDurationCapExceeded, request.Transcribe.AudioSHA256)
		}
		stagePath := filepath.Join(casRoot, "cas", "audio-in", request.Transcribe.AudioSHA256)
		measured, capErr := enforceStagedASRAudioCap(stagePath, maxPaidDurationMS)
		if capErr != nil {
			return worker.DiffusionDelivery{}, capErr
		}
		measuredAudioDurationMS = measured
		ctx = imgvid.WithMaxAudioDurationMS(ctx, maxPaidDurationMS)
	}
	if len(request.Loras) > 0 && !privateLoRAStaged {
		if g.d.isMM7Loopback() {
			// R3-13 M-8: Require the local MM7 LoRA catalog (checking compatible_models
			// and max_weight) and skip the Task Builder LoRA fetch completely.
			if err := g.d.checkMM7CatalogLoras(request); err != nil {
				return worker.DiffusionDelivery{}, err
			}
			if err := g.d.stageMM7CatalogLorasIfNeeded(ctx, request); err != nil {
				return worker.DiffusionDelivery{}, err
			}
			privateLoRAStaged = true
		}
	}
	if len(request.Loras) > 0 && !privateLoRAStaged {
		// The files are fetched off the model slot: until every one is in the
		// LoRA directory the attempt returns at once, retryable, and the slot
		// goes to other work.
		if err := g.d.lorasReady(task, request); err != nil {
			return worker.DiffusionDelivery{}, err
		}
		workerLoraReadDir = g.d.cfg.LoraDir
	}
	// From here the order is the engine's: its request is out until this
	// attempt returns.
	g.d.engineGenerations.Add(1)
	defer g.d.engineGenerations.Add(-1)
	if g.d.isMM7Loopback() {
		delivery, mErr := g.generateMM7Loopback(ctx, task, request, kind, recorded)
		if mErr == nil {
			recordPersisted = true
		}
		return delivery, mErr
	}
	// R5-CX-01: Recompute generation timeout AFTER CAS / LoRA downloads finish so GPU generation
	// is bounded by the true remaining time to `InferDeadlineHeight`, not pre-download wall time.
	timeout := g.d.generateTimeout(ctx, task.WorkUnits(), recorded)
	g.d.log.Info("generating a diffusion order", "task_id", task.TaskID, "work_units", task.WorkUnits(),
		"infer_deadline_height", recorded, "timeout", timeout)
	commitment, err := g.d.cfg.Service.GenerateWithDirectories(ctx, request, task.Input, casRoot, workerLoraReadDir, timeout)
	if err != nil {
		if len(request.Loras) > 0 && imgvid.IsLoraUnavailable(err) && g.d.lorasHeld(request) {
			// Every file is in diffusion.lora_dir with the right hash, yet the
			// service does not find it: it reads another directory. Asking again
			// cannot change that, so the task fails now rather than at its
			// deadline.
			return worker.DiffusionDelivery{}, fmt.Errorf("the ivc service does not see the LoRA files in diffusion.lora_dir %q "+
				"(they are there with the right hashes): its --lora-dir must be the same directory: %w", g.d.cfg.LoraDir, err)
		}
		if imgvid.IsServiceRefusal(err) {
			return worker.DiffusionDelivery{}, err
		}
		return worker.DiffusionDelivery{}, builderclient.Retryable(err)
	}
	file, err := g.d.cfg.Service.File(ctx, task.TaskID)
	if err != nil {
		return worker.DiffusionDelivery{}, builderclient.Retryable(err)
	}
	generated, err := commitment.Delivery(g.d.cfg.Registry, request, kind, file)
	if err != nil {
		return worker.DiffusionDelivery{}, fmt.Errorf("the step checker's commitment does not hold: %w", err)
	}
	if !g.d.cfg.EnforceASRPaidDurationCap && kind == imgvid.SpeechGeneration {
		if scan := dispatch.ScanAudioDurationBytes(generated.File); scan.Recognized && !scan.HeaderSpoof {
			measuredAudioDurationMS = scan.DurationMS
		}
	}
	if !g.d.cfg.EnforceASRPaidDurationCap && kind == imgvid.SpeechTranscription && measuredAudioDurationMS == 0 {
		if segEndMS := transcriptMaxSegmentEndMS(generated.File); segEndMS > 0 {
			measuredAudioDurationMS = segEndMS
		}
	}
	if g.d.cfg.EnforceASRPaidDurationCap {
		switch kind {
		case imgvid.SpeechTranscription:
			if segEndMS := transcriptMaxSegmentEndMS(generated.File); segEndMS > 0 {
				if maxPaidDurationMS > 0 && segEndMS > maxPaidDurationMS+dispatch.MinAudioDurationToleranceMS {
					return worker.DiffusionDelivery{}, fmt.Errorf("%w: transcript end %dms > paid cap %dms",
						ErrASRPaidDurationCapExceeded, segEndMS, maxPaidDurationMS)
				}
				if measuredAudioDurationMS == 0 {
					measuredAudioDurationMS = segEndMS
				}
			}
		case imgvid.SpeechGeneration:
			if scan := dispatch.ScanAudioDurationBytes(generated.File); scan.Recognized && !scan.HeaderSpoof {
				measuredAudioDurationMS = scan.DurationMS
			}
		}
	}
	inputHash := sha256.Sum256(task.Input)
	record := diffusionTaskRecord{
		TaskID: request.RequestID, SessionID: task.SessionID, Model: request.Model,
		InputHash: hex.EncodeToString(inputHash[:]), Root: hex.EncodeToString(generated.AnchorRoot[:]),
		OpeningSHA256: hex.EncodeToString(generated.OpeningHash[:]), OpeningBytes: generated.OpeningSizeBytes,
		OutputHash: hex.EncodeToString(generated.OutputHash[:]), RecordedAt: g.d.cfg.Now().UTC(),
	}
	// Record record.Loras unconditionally for ALL LoRA orders (public or private CAS) so the
	// Worker retains and serves every LoRA it used on its authenticated /lora/<sha256> endpoint
	// until chain audit finality (ANCHOR_DIFFUSION_LORA_V1 §5.3, R2-CX-03).
	for _, lora := range request.Loras {
		record.Loras = append(record.Loras, lora.SHA256)
	}
	record.PrivateCASLoras = append(record.PrivateCASLoras, stagedPrivateCASLoRAs...)
	if err := g.d.tasks.putIfAbsent(record); err != nil {
		return worker.DiffusionDelivery{}, builderclient.Retryable(fmt.Errorf("record the diffusion task: %w", err))
	}
	recordPersisted = true
	if room := g.d.materialRoom.Load(); room != nil {
		if id, err := decodeHexHash32(request.RequestID); err == nil {
			room.Resize(id, auditMaterialEnvelopeBound(uint64(len(task.Input))+uint64(len(file))+generated.OpeningSizeBytes))
		}
	}
	return worker.DiffusionDelivery{
		File: generated.File, MediaType: generated.MediaType, AnchorRoot: generated.AnchorRoot, FilePath: generated.FilePath,
		OpeningHash: generated.OpeningHash, OpeningSizeBytes: generated.OpeningSizeBytes,
		MeasuredAudioDurationMS: measuredAudioDurationMS,
	}, nil
}

var _ worker.DiffusionFileReader = diffusionGenerator{}

// ReadDiffusionFile reads the delivered file of a task the step checker
// already committed back from its store, without generating
// (worker.DiffusionFileReader): GET /v1/file of the ivc service, which is not
// queued behind a running generation, or the MM7 worker stage bundle named by
// the task's record. The caller checks the bytes against what it released.
//
// One read is bounded by restoreReadTimeout, not by the service's fetch
// bound (10 minutes by default): the task waits for it with its receipt
// deadline running. An answer that the store has no such task (a 4xx other
// than 408 or 429, or no MM7 record) wraps worker.ErrCommittedFileGone; every
// other failure is taken as passing.
func (g diffusionGenerator) ReadDiffusionFile(ctx context.Context, taskID string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, restoreReadTimeout)
	defer cancel()
	var (
		file []byte
		err  error
	)
	if !g.d.isMM7Loopback() {
		if g.d.cfg.Service == nil {
			return nil, fmt.Errorf("%w: no ivc service is configured", worker.ErrCommittedFileGone)
		}
		file, err = g.d.cfg.Service.File(ctx, taskID)
	} else {
		file, err = g.d.readMM7StageFile(ctx, taskID)
	}
	if err != nil && storeHasNoSuchFile(err) && !errors.Is(err, worker.ErrCommittedFileGone) {
		err = fmt.Errorf("%w: %w", worker.ErrCommittedFileGone, err)
	}
	return file, err
}

// restoreReadTimeout bounds one ReadDiffusionFile.
var restoreReadTimeout = 30 * time.Second

// storeHasNoSuchFile reports a service answer that the store definitively
// has no file for the task: a 4xx, except a timeout (408) or a throttle (429).
// A transport error, a 5xx or a cancelled read says nothing about the store.
func storeHasNoSuchFile(err error) bool {
	var service *imgvid.ServiceError
	if !errors.As(err, &service) {
		return false
	}
	return service.Status >= 400 && service.Status < 500 &&
		service.Status != http.StatusRequestTimeout && service.Status != http.StatusTooManyRequests
}

// measureStagedASRAudio is the staged ASR WAV input's duration in milliseconds, with no cap.
func measureStagedASRAudio(stagePath string) (uint64, error) {
	return enforceStagedASRAudioCap(stagePath, 0)
}

func enforceStagedASRAudioCap(stagePath string, maxPaidDurationMS uint64) (uint64, error) {
	f, err := os.Open(stagePath)
	if err != nil {
		return 0, fmt.Errorf("%w: open staged ASR WAV %q: %v", ErrASRPaidDurationCapExceeded, stagePath, err)
	}
	defer func() { _ = f.Close() }()
	stat, err := f.Stat()
	if err != nil {
		return 0, fmt.Errorf("%w: stat staged ASR WAV %q: %v", ErrASRPaidDurationCapExceeded, stagePath, err)
	}
	return validateDecodedASRWAVStream(f, stat.Size(), maxPaidDurationMS)
}

func validateDecodedASRWAVStream(r io.Reader, totalBytes int64, maxPaidDurationMS uint64) (uint64, error) {
	scan, scanErr := dispatch.ScanAudioStreamWithCap(r, totalBytes, maxPaidDurationMS)
	if errors.Is(scanErr, dispatch.ErrAudioDurationCapExceeded) {
		return scan.DurationMS, fmt.Errorf("%w: %v", ErrASRPaidDurationCapExceeded, scanErr)
	}
	if scanErr != nil {
		return 0, fmt.Errorf("%w: %v", ErrASRPaidDurationCapExceeded, scanErr)
	}
	if scan.HeaderSpoof {
		return scan.DurationMS, fmt.Errorf("%w: %s", ErrASRPaidDurationCapExceeded, scan.Reason)
	}
	if !scan.Recognized || scan.Format != dispatch.AudioFormatWAV {
		return 0, fmt.Errorf("%w: expected canonical WAV input, got format=%q recognized=%v (%s)",
			ErrASRPaidDurationCapExceeded, scan.Format, scan.Recognized, scan.Reason)
	}
	if maxPaidDurationMS > 0 && scan.DurationMS > maxPaidDurationMS {
		return scan.DurationMS, fmt.Errorf("%w: decoded WAV %dms > paid cap %dms",
			ErrASRPaidDurationCapExceeded, scan.DurationMS, maxPaidDurationMS)
	}
	return scan.DurationMS, nil
}

func transcriptMaxSegmentEndMS(rawJSON []byte) uint64 {
	var parsed struct {
		Segments []struct {
			End float64 `json:"end"`
		} `json:"segments"`
	}
	if err := json.Unmarshal(rawJSON, &parsed); err != nil {
		return 0
	}
	var maxEnd float64
	for _, seg := range parsed.Segments {
		if seg.End > maxEnd && !math.IsNaN(seg.End) && !math.IsInf(seg.End, 0) {
			maxEnd = seg.End
		}
	}
	if maxEnd <= 0 {
		return 0
	}
	return uint64(math.Round(maxEnd * 1000))
}

func decodeHexHash32(hexStr string) ([32]byte, error) {
	var out [32]byte
	trimmed := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(hexStr), "0x"))
	raw, err := hex.DecodeString(trimmed)
	if err != nil || len(raw) != 32 {
		return out, fmt.Errorf("invalid 32-byte hex digest %q", hexStr)
	}
	copy(out[:], raw)
	return out, nil
}

func classifyWorkerCASError(err error) error {
	if errors.Is(err, casclient.ErrCASUnauthorized) || errors.Is(err, casclient.ErrCASHashMismatch) || errors.Is(err, casclient.ErrCASDecryptFailed) {
		return err
	}
	return builderclient.Retryable(err)
}

func (d *DiffusionWorker) casSpoolBaseDir() string {
	if dir := strings.TrimSpace(d.cfg.CASDir); dir != "" {
		return dir
	}
	if d.cfg.MediaCAS != nil {
		if dir := strings.TrimSpace(d.cfg.MediaCAS.SpoolDir()); dir != "" {
			return dir
		}
	}
	if stateDir := strings.TrimSpace(d.cfg.StateDir); stateDir != "" {
		return filepath.Join(stateDir, "cas-spool")
	}
	return os.TempDir()
}

func (d *DiffusionWorker) acquireActiveLoRAs(loras []imgvid.LoraRef) func(privateSHAs []string, keepStaged bool, currentHeight uint64) {
	if len(loras) == 0 {
		return func([]string, bool, uint64) {}
	}
	d.loraMu.Lock()
	for _, l := range loras {
		norm := strings.ToLower(strings.TrimSpace(l.SHA256))
		d.activeLoRARefs[norm]++
	}
	d.loraMu.Unlock()

	var once sync.Once
	return func(privateSHAs []string, keepStaged bool, currentHeight uint64) {
		once.Do(func() {
			d.loraMu.Lock()
			for _, l := range loras {
				norm := strings.ToLower(strings.TrimSpace(l.SHA256))
				if cur := d.activeLoRARefs[norm]; cur <= 1 {
					delete(d.activeLoRARefs, norm)
				} else {
					d.activeLoRARefs[norm] = cur - 1
				}
			}
			d.loraMu.Unlock()
			if !keepStaged && len(privateSHAs) > 0 {
				d.pruneFinalizedPrivateCASLoRAs(privateSHAs)
			}
			d.SweepExpiredPrivateCASLoRAs(currentHeight)
		})
	}
}

func (d *DiffusionWorker) loraStageMutex(sha string) *sync.Mutex {
	norm := strings.ToLower(strings.TrimSpace(sha))
	d.loraMu.Lock()
	defer d.loraMu.Unlock()
	m, ok := d.loraStageLocks[norm]
	if !ok {
		m = &sync.Mutex{}
		d.loraStageLocks[norm] = m
	}
	return m
}

func (d *DiffusionWorker) markPrivateCASLoRA(sha string, expireAt time.Time, deadlineHeight uint64) privateCASLoRAState {
	norm := strings.ToLower(strings.TrimSpace(sha))
	d.loraMu.Lock()
	cur := d.privateCASLoRAs[norm]
	if expireAt.After(cur.expireAt) {
		cur.expireAt = expireAt
	}
	if deadlineHeight > cur.deadlineHeight {
		cur.deadlineHeight = deadlineHeight
	}
	d.privateCASLoRAs[norm] = cur
	d.loraMu.Unlock()
	return cur
}

func (d *DiffusionWorker) isPrivateCASLoRA(sha string) bool {
	norm := strings.ToLower(strings.TrimSpace(sha))
	d.loraMu.Lock()
	defer d.loraMu.Unlock()
	_, ok := d.privateCASLoRAs[norm]
	return ok
}

func (d *DiffusionWorker) reconcilePrivateCASLoRAsOnStartup() {
	if d == nil {
		return
	}
	records, rErr := d.tasks.list()
	referenced := make(map[string]bool, len(records)*2)
	if rErr == nil {
		for _, rec := range records {
			for _, sha := range rec.Loras {
				referenced[strings.ToLower(strings.TrimSpace(sha))] = true
			}
			for _, sha := range rec.PrivateCASLoras {
				norm := strings.ToLower(strings.TrimSpace(sha))
				if norm == "" {
					continue
				}
				referenced[norm] = true
				d.privateCASLoRAs[norm] = privateCASLoRAState{}
				if strings.TrimSpace(d.cfg.LoraDir) != "" {
					if _, sErr := os.Stat(privateCASLoRAMarkerPath(d.cfg.LoraDir, norm)); errors.Is(sErr, os.ErrNotExist) {
						_ = writePrivateCASLoRAMarker(d.cfg.LoraDir, norm, time.Time{}, 0)
					}
				}
			}
		}
	}
	cleanDir := strings.TrimSpace(d.cfg.LoraDir)
	if cleanDir == "" {
		return
	}
	entries, dErr := os.ReadDir(cleanDir)
	if dErr != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, privateCASLoRAMarkerPrefix) || !strings.HasSuffix(name, privateCASLoRAMarkerSuffix) {
			continue
		}
		sha := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(name, privateCASLoRAMarkerPrefix), privateCASLoRAMarkerSuffix)))
		if sha == "" {
			continue
		}
		if rErr != nil {
			raw, _ := os.ReadFile(filepath.Join(cleanDir, name))
			d.privateCASLoRAs[sha] = parsePrivateCASLoRAMarker(raw)
			continue
		}
		if referenced[sha] {
			if _, ok := d.privateCASLoRAs[sha]; !ok {
				d.privateCASLoRAs[sha] = privateCASLoRAState{}
			}
			continue
		}
		// Unreferenced private CAS LoRA orphan (e.g. crash before task record persistence or
		// unpersisted retryable-until-deadline task prior to restart) -> zero-wipe immediately (R4-CX-01).
		loraPath := filepath.Join(cleanDir, imgvid.LoraFileName(sha))
		if zErr := casclient.ZeroizeAndRemoveFile(loraPath); zErr != nil && !errors.Is(zErr, os.ErrNotExist) {
			d.log.Warn("failed to zeroize orphaned private CAS LoRA on startup", "sha256", sha, "path", loraPath, "error", zErr)
		}
		removePrivateCASLoRAMarker(cleanDir, sha)
	}
}

func (d *DiffusionWorker) collectReferencedTaskLoRAs() (map[string]bool, error) {
	records, err := d.tasks.list()
	if err != nil {
		return nil, err
	}
	referenced := make(map[string]bool, len(records)*2)
	for _, rec := range records {
		for _, sha := range rec.Loras {
			referenced[strings.ToLower(strings.TrimSpace(sha))] = true
		}
		for _, sha := range rec.PrivateCASLoras {
			referenced[strings.ToLower(strings.TrimSpace(sha))] = true
		}
	}
	return referenced, nil
}

func (d *DiffusionWorker) zeroizeUnreferencedPrivateCASLoRALocked(sha string) {
	delete(d.privateCASLoRAs, sha)
	delete(d.loraStageLocks, sha)
	path := filepath.Join(d.cfg.LoraDir, imgvid.LoraFileName(sha))
	if zErr := casclient.ZeroizeAndRemoveFile(path); zErr != nil && !errors.Is(zErr, os.ErrNotExist) {
		d.log.Warn("failed to zeroize finalized private CAS LoRA", "sha256", sha, "path", path, "error", zErr)
	}
	removePrivateCASLoRAMarker(d.cfg.LoraDir, sha)
}

func (d *DiffusionWorker) pruneFinalizedPrivateCASLoRAs(candidates []string) {
	if d == nil || len(candidates) == 0 || strings.TrimSpace(d.cfg.LoraDir) == "" {
		return
	}
	d.loraMu.Lock()
	defer d.loraMu.Unlock()

	referenced, err := d.collectReferencedTaskLoRAs()
	if err != nil {
		d.log.Warn("skipping private CAS LoRA GC because task records could not be listed", "error", err)
		return
	}
	seen := make(map[string]bool, len(candidates))
	for _, rawSHA := range candidates {
		sha := strings.ToLower(strings.TrimSpace(rawSHA))
		if sha == "" || seen[sha] {
			continue
		}
		seen[sha] = true
		if d.activeLoRARefs[sha] > 0 || referenced[sha] {
			continue
		}
		d.zeroizeUnreferencedPrivateCASLoRALocked(sha)
	}
}

// SweepExpiredPrivateCASLoRAs zero-wipes and unlinks any unpersisted private CAS LoRA in
// cfg.LoraDir that has zero in-flight references, is not referenced by any persisted task record,
// and whose task generation deadline (wall-clock expireAt or chain deadlineHeight) has passed (R4-CX-01).
func (d *DiffusionWorker) SweepExpiredPrivateCASLoRAs(currentHeight uint64) {
	if d == nil || strings.TrimSpace(d.cfg.LoraDir) == "" {
		return
	}
	d.loraMu.Lock()
	defer d.loraMu.Unlock()
	if len(d.privateCASLoRAs) == 0 {
		return
	}
	referenced, err := d.collectReferencedTaskLoRAs()
	if err != nil {
		d.log.Warn("skipping expired private CAS LoRA sweep because task records could not be listed", "error", err)
		return
	}
	now := d.cfg.Now().UTC()
	for sha, st := range d.privateCASLoRAs {
		if d.activeLoRARefs[sha] > 0 || referenced[sha] {
			continue
		}
		expiredByTime := !st.expireAt.IsZero() && !now.Before(st.expireAt)
		expiredByHeight := st.deadlineHeight > 0 && currentHeight > 0 && currentHeight >= st.deadlineHeight
		if expiredByTime || expiredByHeight {
			d.zeroizeUnreferencedPrivateCASLoRALocked(sha)
		}
	}
}

// prepareWorkerTaskCAS pulls and decrypts TVP2 MediaCAS assets as RoleWinnerWorker:
//   - voice_prompt_sha256 and audio_sha256 stage into per-execution 0700 marker-locked
//     temporary spool directories wiped on defer;
//   - MediaCAS LoRAs stream directly via OpenTVP2Stream into cfg.LoraDir/<sha256>.safetensors
//     (mode 0644 for ivc3 compatibility, R2-CX-03; falling back to public Builder LoRA stores
//     on HTTP 403 or 404, R2-CX-02) and remain retained until post-finality GC zero-wipes them.
func (d *DiffusionWorker) prepareWorkerTaskCAS(ctx context.Context, _ worker.DiffusionTask, request imgvid.Request, taskExpireAt time.Time, deadlineHeight uint64) (casRoot string, loraReadDir string, privateLoRAStaged bool, privateLoRASHAs []string, cleanup func() error, err error) {
	needsVoice := request.Speech != nil && request.Speech.VoicePromptSHA256 != ""
	needsAudio := request.Transcribe != nil && request.Transcribe.AudioSHA256 != ""
	needsLoRA := len(request.Loras) > 0
	if !needsVoice && !needsAudio && !needsLoRA {
		return "", "", false, nil, nil, nil
	}
	if d.cfg.MediaCAS == nil || !d.cfg.MediaCAS.HasEndpoints() {
		// Compatible read-only local static CAS directory mode without MediaCAS:
		// forward pre-staged static CASDir untouched without zeroizing on defer (R2-CX-04).
		if needsVoice || needsAudio {
			if staticCAS := strings.TrimSpace(d.cfg.CASDir); staticCAS != "" {
				return staticCAS, "", false, nil, nil, nil
			}
		}
		return "", "", false, nil, nil, nil
	}
	taskIDBytes, err := decodeHexHash32(request.RequestID)
	if err != nil {
		return "", "", false, nil, nil, err
	}

	baseSpool := d.casSpoolBaseDir()
	var taskSpoolDir string
	var unlockTaskSpool func()
	ensureTaskSpoolDir := func() (string, error) {
		if taskSpoolDir != "" {
			return taskSpoolDir, nil
		}
		dir, unlock, err := casclient.CreateManagedSpoolTempDir(baseSpool, "task-"+request.RequestID+"-")
		if err != nil {
			return "", err
		}
		taskSpoolDir = dir
		unlockTaskSpool = unlock
		return taskSpoolDir, nil
	}

	var cleanups []func() error
	var once sync.Once
	var cleanErr error
	releaseAll := func() error {
		once.Do(func() {
			var errs []error
			for i := len(cleanups) - 1; i >= 0; i-- {
				if cErr := cleanups[i](); cErr != nil {
					errs = append(errs, cErr)
				}
			}
			if unlockTaskSpool != nil {
				unlockTaskSpool()
			}
			if taskSpoolDir != "" {
				if rErr := os.RemoveAll(taskSpoolDir); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
					errs = append(errs, rErr)
				}
			}
			cleanErr = errors.Join(errs...)
		})
		return cleanErr
	}

	if needsVoice {
		casKey, cred, rErr := d.resolveWorkerAuthAndKey(taskIDBytes)
		if rErr != nil {
			return "", "", false, nil, releaseAll, rErr
		}
		voiceSHA, hErr := decodeHexHash32(request.Speech.VoicePromptSHA256)
		if hErr != nil {
			return "", "", false, nil, releaseAll, hErr
		}
		secret, fErr := d.cfg.MediaCAS.FetchVoicePrompt(ctx, voiceSHA, casKey, cred)
		d.observeWorkerCASOutcome(fErr, true)
		if fErr != nil {
			return "", "", false, nil, releaseAll, classifyWorkerCASError(fErr)
		}
		spoolDir, dErr := ensureTaskSpoolDir()
		if dErr != nil {
			_ = secret.Close()
			return "", "", false, nil, releaseAll, dErr
		}
		stagePath := filepath.Join(spoolDir, "cas", "voice", request.Speech.VoicePromptSHA256)
		stageClean, sErr := casclient.StageDecryptedFile(stagePath, secret)
		if sErr != nil {
			_ = secret.Close()
			return "", "", false, nil, releaseAll, sErr
		}
		cleanups = append(cleanups, stageClean)
		casRoot = spoolDir
	}

	if needsAudio {
		casKey, cred, rErr := d.resolveWorkerAuthAndKey(taskIDBytes)
		if rErr != nil {
			return "", "", false, nil, releaseAll, rErr
		}
		audioSHA, hErr := decodeHexHash32(request.Transcribe.AudioSHA256)
		if hErr != nil {
			return "", "", false, nil, releaseAll, hErr
		}
		secret, fErr := d.cfg.MediaCAS.FetchAudioInput(ctx, audioSHA, casKey, cred)
		d.observeWorkerCASOutcome(fErr, true)
		if fErr != nil {
			return "", "", false, nil, releaseAll, classifyWorkerCASError(fErr)
		}
		spoolDir, dErr := ensureTaskSpoolDir()
		if dErr != nil {
			_ = secret.Close()
			return "", "", false, nil, releaseAll, dErr
		}
		stagePath := filepath.Join(spoolDir, "cas", "audio-in", request.Transcribe.AudioSHA256)
		stageClean, sErr := casclient.StageDecryptedFile(stagePath, secret)
		if sErr != nil {
			_ = secret.Close()
			return "", "", false, nil, releaseAll, sErr
		}
		cleanups = append(cleanups, stageClean)
		casRoot = spoolDir
	}

	if needsLoRA {
		if strings.TrimSpace(d.cfg.LoraDir) == "" {
			return "", "", false, nil, releaseAll, errors.New("the order names LoRA files and this node has no LoRA directory (diffusion.lora_dir)")
		}
		maxBytes, mErr := d.loraMaxBytes(request)
		if mErr != nil {
			return "", "", false, nil, releaseAll, mErr
		}
		if maxBytes <= 0 {
			return "", "", false, nil, releaseAll, fmt.Errorf("entry %q registers non-positive lora max_bytes %d", request.Model, maxBytes)
		}
		_, _, keyErr := d.resolveWorkerAuthAndKey(taskIDBytes)
		if keyErr != nil {
			if d.cfg.LoraSources != nil {
				return casRoot, "", false, nil, releaseAll, nil
			}
			return "", "", false, nil, releaseAll, keyErr
		}
		casFetchedCount := 0
		allReadyInLoraDir := true
		for _, lora := range request.Loras {
			destPath := filepath.Join(d.cfg.LoraDir, imgvid.LoraFileName(lora.SHA256))
			shaMu := d.loraStageMutex(lora.SHA256)
			shaMu.Lock()
			if imgvid.LoraFileMatches(destPath, lora.SHA256, maxBytes) {
				isPriv := d.isPrivateCASLoRA(lora.SHA256)
				if isPriv {
					merged := d.markPrivateCASLoRA(lora.SHA256, taskExpireAt, deadlineHeight)
					_ = writePrivateCASLoRAMarker(d.cfg.LoraDir, lora.SHA256, merged.expireAt, merged.deadlineHeight)
				}
				shaMu.Unlock()
				if isPriv {
					privateLoRASHAs = append(privateLoRASHAs, lora.SHA256)
				}
				continue
			}
			casKey, cred, rErr := d.resolveWorkerAuthAndKey(taskIDBytes)
			if rErr != nil {
				shaMu.Unlock()
				return "", "", false, privateLoRASHAs, releaseAll, rErr
			}
			loraSHA, hErr := decodeHexHash32(lora.SHA256)
			if hErr != nil {
				shaMu.Unlock()
				return "", "", false, privateLoRASHAs, releaseAll, hErr
			}
			// R4-CX-01: Write the private CAS LoRA marker BEFORE staging <sha>.safetensors so a crash
			// between file write and task record persistence is detected and zero-wiped on startup;
			// remove the tentative marker immediately if MediaCAS fetch fails (e.g. public LoRA 403/404).
			hadPrivateMarker := d.isPrivateCASLoRA(lora.SHA256)
			if !hadPrivateMarker {
				if wErr := writePrivateCASLoRAMarker(d.cfg.LoraDir, lora.SHA256, taskExpireAt, deadlineHeight); wErr != nil {
					shaMu.Unlock()
					return "", "", false, privateLoRASHAs, releaseAll, wErr
				}
			}
			_, fErr := d.cfg.MediaCAS.FetchAndStageDecryptedFile(ctx, casclient.KindLoRA, loraSHA, casKey, cred, uint64(maxBytes), destPath, 0o644)
			if fErr != nil && !hadPrivateMarker {
				removePrivateCASLoRAMarker(d.cfg.LoraDir, lora.SHA256)
			}
			shaMu.Unlock()
			d.observeWorkerCASOutcome(fErr, false)
			if fErr != nil {
				// R3-CX-02 & R2-CX-02: Track casFetchedCount (not local cache hits!) and fall back per-LoRA
				// to public Builder LoRA stores (d.lorasReady) whenever MediaCAS does not serve a LoRA due to
				// 404, 403/401, 5xx/timeout/transport fault (ErrCASServerFault), or legacy TVP1 mismatch!
				if d.cfg.LoraSources != nil && (errors.Is(fErr, casclient.ErrCASNotFound) ||
					errors.Is(fErr, casclient.ErrCASUnauthorized) ||
					errors.Is(fErr, casclient.ErrCASServerFault) ||
					errors.Is(fErr, casclient.ErrCASLegacyTVP1Unsupported)) {
					allReadyInLoraDir = false
					continue
				}
				if errors.Is(fErr, casclient.ErrCASUnauthorized) || errors.Is(fErr, casclient.ErrCASHashMismatch) || errors.Is(fErr, casclient.ErrCASDecryptFailed) {
					return "", "", false, privateLoRASHAs, releaseAll, fErr
				}
				return "", "", false, privateLoRASHAs, releaseAll, builderclient.Retryable(fErr)
			}
			casFetchedCount++
			merged := d.markPrivateCASLoRA(lora.SHA256, taskExpireAt, deadlineHeight)
			_ = writePrivateCASLoRAMarker(d.cfg.LoraDir, lora.SHA256, merged.expireAt, merged.deadlineHeight)
			privateLoRASHAs = append(privateLoRASHAs, lora.SHA256)
		}
		_ = casFetchedCount
		if allReadyInLoraDir {
			privateLoRAStaged = true
			loraReadDir = d.cfg.LoraDir
		}
	}

	return casRoot, loraReadDir, privateLoRAStaged, privateLoRASHAs, releaseAll, nil
}

// loraPrefetchMarginBlocks is how many blocks before the inference deadline a
// LoRA download in flight is given up: the generation, the upload and the
// receipt still need the rest.
const loraPrefetchMarginBlocks = 10

// loraPrefetch is one task's LoRA download in flight, or its last outcome.
type loraPrefetch struct {
	done chan struct{}
	err  error
}

// errLoraPending is the retryable answer of an attempt whose LoRA files are
// still being fetched.
var errLoraPending = errors.New("the order's LoRA files are being fetched; the model slot is released until they are here")

// lorasReady reports whether every LoRA file the request names is in the LoRA
// directory. When one is not, it starts (or keeps) the task's download off the
// model slot and returns a retryable error, so the runner tries again later
// with the slot free in between (wire ANCHOR_DIFFUSION_LORA_V1 section 5.3).
func (d *DiffusionWorker) lorasReady(task worker.DiffusionTask, request imgvid.Request) error {
	if strings.TrimSpace(d.cfg.LoraDir) == "" {
		return errors.New("the order names LoRA files and this node has no LoRA directory (diffusion.lora_dir)")
	}
	if d.lorasHeld(request) {
		d.prefetchMu.Lock()
		delete(d.prefetch, task.TaskID)
		d.prefetchMu.Unlock()
		return nil
	}
	d.prefetchMu.Lock()
	defer d.prefetchMu.Unlock()
	if p, ok := d.prefetch[task.TaskID]; ok {
		select {
		case <-p.done:
			delete(d.prefetch, task.TaskID)
			if p.err == nil && d.lorasHeld(request) {
				return nil
			}
			err := p.err
			if err == nil {
				err = errors.New("fetched LoRA files are no longer in the LoRA directory")
			}
			// The last download failed; start another and report why.
			d.startPrefetchLocked(task, request)
			return builderclient.Retryable(fmt.Errorf("fetch the order's LoRA files: %w", err))
		default:
			return builderclient.Retryable(errLoraPending)
		}
	}
	d.startPrefetchLocked(task, request)
	return builderclient.Retryable(errLoraPending)
}

// lorasHeld reports whether the LoRA directory holds every file the request
// names, hashing to its name within the entry's file.max_bytes.
func (d *DiffusionWorker) lorasHeld(request imgvid.Request) bool {
	maxBytes, err := d.loraMaxBytes(request)
	if err != nil {
		return false
	}
	for _, lora := range request.Loras {
		if !imgvid.LoraFileMatches(filepath.Join(d.cfg.LoraDir, imgvid.LoraFileName(lora.SHA256)), lora.SHA256, maxBytes) {
			return false
		}
	}
	return true
}

func (d *DiffusionWorker) loraMaxBytes(request imgvid.Request) (int64, error) {
	entry, err := d.cfg.Registry.Entry(request.Model)
	if err != nil {
		return 0, err
	}
	if entry.OrderInput == nil || entry.OrderInput.Lora == nil {
		return 0, fmt.Errorf("entry %q registers no lora block", request.Model)
	}
	return entry.OrderInput.Lora.File.MaxBytes, nil
}

// startPrefetchLocked fetches the task's LoRA files in the background. The
// download is given up loraPrefetchMarginBlocks before the task's inference
// deadline (or after builderclient.LoraStoreTimeout when the deadline is not
// known yet), so it never runs past the point where the order could still be
// delivered. The caller holds prefetchMu.
func (d *DiffusionWorker) startPrefetchLocked(task worker.DiffusionTask, request imgvid.Request) {
	p := &loraPrefetch{done: make(chan struct{})}
	d.prefetch[task.TaskID] = p
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), builderclient.LoraStoreTimeout)
		defer cancel()
		if task.InferDeadlineHeight > loraPrefetchMarginBlocks && d.cfg.Chain != nil {
			go d.cancelAtHeight(ctx, cancel, task.InferDeadlineHeight-loraPrefetchMarginBlocks)
		}
		p.err = d.fetchLoras(ctx, task, request)
		if p.err == nil {
			d.log.Info("LoRA files of an order fetched", "task_id", task.TaskID, "files", len(request.Loras))
		} else {
			d.log.Warn("LoRA files of an order not fetched", "task_id", task.TaskID, "error", p.err)
		}
		close(p.done)
	}()
}

// cancelAtHeight cancels ctx once the committed height reaches height.
func (d *DiffusionWorker) cancelAtHeight(ctx context.Context, cancel context.CancelFunc, height uint64) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		if h, err := d.cfg.Chain.CommittedHeight(ctx); err == nil && h >= height {
			cancel()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// fetchLoras makes the LoRA directory hold every file the request names: each
// from the first store that serves bytes hashing to its name within the
// entry's file.max_bytes.
func (d *DiffusionWorker) fetchLoras(ctx context.Context, task worker.DiffusionTask, request imgvid.Request) error {
	maxBytes, err := d.loraMaxBytes(request)
	if err != nil {
		return err
	}
	var sources []imgvid.LoraSource
	listed := false
	for _, lora := range request.Loras {
		if imgvid.LoraFileMatches(filepath.Join(d.cfg.LoraDir, imgvid.LoraFileName(lora.SHA256)), lora.SHA256, maxBytes) {
			continue // already held, from this or an earlier order
		}
		if !listed && d.cfg.LoraSources != nil {
			var listErr error
			sources, listErr = d.cfg.LoraSources(WithLoraDownloadSessionID(ctx, task.SessionID), task.TaskID, task.Generation.ModelID, task.Generation.ProfileVersion)
			if listErr != nil {
				d.log.Warn("the task's Builders could not all be listed for its LoRA files", "task_id", task.TaskID, "error", listErr)
			}
		}
		listed = true
		if _, err := imgvid.FetchLoraFile(ctx, d.cfg.LoraDir, lora.SHA256, maxBytes, sources); err != nil {
			return fmt.Errorf("fetch LoRA file %s: %w", lora.SHA256, err)
		}
		d.log.Info("LoRA file fetched", "task_id", task.TaskID, "sha256", lora.SHA256)
	}
	return nil
}

// --- task records ---------------------------------------------------------------

// diffusionTaskRecord is what the Worker keeps for one delivered task until
// its audit is final: enough to fetch and check the opening and the input from
// the service and to record the opening on chain.
type diffusionTaskRecord struct {
	TaskID        string    `json:"task_id"`
	SessionID     string    `json:"session_id"`
	Model         string    `json:"model"`
	InputHash     string    `json:"input_hash"`
	Root          string    `json:"root"`
	OpeningSHA256 string    `json:"opening_sha256"`
	OpeningBytes  uint64    `json:"opening_bytes"`
	OutputHash    string    `json:"output_hash"`
	RecordedAt    time.Time `json:"recorded_at"`
	// Loras are the SHA-256 of the LoRA files the order named: the data
	// endpoint serves them to the task's panel members until its audit is final.
	Loras []string `json:"loras,omitempty"`
	// PrivateCASLoras tracks which Loras originated from encrypted MediaCAS so
	// forget() zero-overwrites and unlinks them once no active task references them.
	PrivateCASLoras []string `json:"private_cas_loras,omitempty"`
	// OpeningSubmittedHeight and OpeningTx are the last opening submission.
	OpeningSubmittedHeight uint64 `json:"opening_submitted_height,omitempty"`
	OpeningTx              string `json:"opening_tx,omitempty"`
	// MM7Loopback marks a task executed via local llm-multimodal-worker loopback
	// whose commitment is staged under /internal/ivc/stage/{order_id}.
	MM7Loopback bool `json:"mm7_loopback,omitempty"`
}

// diffusionTaskStore keeps one JSON file per task, written atomically.
type diffusionTaskStore struct {
	dir string
	mu  sync.Mutex
}

func (s *diffusionTaskStore) path(taskID string) (string, error) {
	if len(taskID) != imgvid.RequestIDSize || strings.Trim(taskID, "0123456789abcdef") != "" {
		return "", fmt.Errorf("task ID %q is not 64 lowercase hex characters", taskID)
	}
	return filepath.Join(s.dir, taskID+".json"), nil
}

// putIfAbsent writes a record unless one exists. A record already there
// carries the opening submission state, which a regeneration must not erase;
// one that names another commitment is an error, since the service is
// idempotent and two commitments for one task would be two receipts.
func (s *diffusionTaskStore) putIfAbsent(record diffusionTaskRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	path, err := s.path(record.TaskID)
	if err != nil {
		return err
	}
	if existing, err := readDiffusionRecord(path); err == nil {
		if existing.Root != record.Root || existing.OpeningSHA256 != record.OpeningSHA256 || existing.OutputHash != record.OutputHash {
			return fmt.Errorf("task %s is recorded with another commitment", record.TaskID)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeDiffusionRecord(path, record)
}

func (s *diffusionTaskStore) get(taskID string) (diffusionTaskRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path, err := s.path(taskID)
	if err != nil {
		return diffusionTaskRecord{}, err
	}
	return readDiffusionRecord(path)
}

func (s *diffusionTaskStore) update(record diffusionTaskRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	path, err := s.path(record.TaskID)
	if err != nil {
		return err
	}
	return writeDiffusionRecord(path, record)
}

func (s *diffusionTaskStore) remove(taskID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	path, err := s.path(taskID)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s *diffusionTaskStore) list() ([]diffusionTaskRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var records []diffusionTaskRecord
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		record, err := readDiffusionRecord(filepath.Join(s.dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool { return records[i].TaskID < records[j].TaskID })
	return records, nil
}

func readDiffusionRecord(path string) (diffusionTaskRecord, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return diffusionTaskRecord{}, err
	}
	var record diffusionTaskRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return diffusionTaskRecord{}, fmt.Errorf("decode %s: %w", path, err)
	}
	return record, nil
}

func writeDiffusionRecord(path string, record diffusionTaskRecord) error {
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, raw)
}

func writeFileAtomic(path string, raw []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// --- the data endpoint ---------------------------------------------------------

// Handler is the Worker's data endpoint: GET .../opening/<task id>,
// .../input/<task id> and .../lora/<sha256>, whatever path prefix the public
// address carries. The prefix is dropped rather than matched, so the endpoint
// answers under the configured base and under a frozen da_uri_prefix alike;
// the task id is still a map key and the LoRA name a checked hash, never a
// path element. The route is the one that appears last in the path.
func (d *DiffusionWorker) Handler() http.Handler {
	loras := imgvid.LoraFileHandler(d.cfg.LoraDir)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		at, matched := -1, ""
		for _, route := range []string{"/opening/", "/input/", imgvid.LoraRoute} {
			if i := strings.LastIndex(path, route); i > at {
				at, matched = i, route
			}
		}
		if at < 0 {
			http.NotFound(w, r)
			return
		}
		clone := r.Clone(r.Context())
		clone.URL.Path = path[at:]
		if matched != "/opening/" {
			// The order input (prompts, reference photos, voice profiles) and the
			// LoRA files are served only to the task's panel members, on a read
			// signed by their service key. The opening is public.
			name := strings.TrimPrefix(clone.URL.Path, matched)
			if status, err := d.authorizeDataRead(r, matched, name); err != nil {
				if status == http.StatusServiceUnavailable {
					// Retryable: the member reads again after this delay.
					w.Header().Set("Retry-After", strconv.Itoa(dataReadRetryAfterSeconds))
				}
				http.Error(w, err.Error(), status)
				return
			}
		}
		if matched == imgvid.LoraRoute {
			loras.ServeHTTP(w, clone)
			return
		}
		d.files.ServeHTTP(w, clone)
	})
}

// dataReadMaxExpiryBlocks bounds how far ahead a signed read of the data
// endpoint may expire.
const dataReadMaxExpiryBlocks = 200

// dataReadRetryAfterSeconds is the Retry-After of a read refused for now (503):
// this node's chain view does not list the requester as a member yet, or the
// chain could not be read.
const dataReadRetryAfterSeconds = 3

// authorizeDataRead admits a read of /input/<task> or /lora/<sha256> signed by
// the service key of a member of a panel round of the task (the audit row's
// panel_rounds), for a LoRA file the task's order named. It returns the HTTP
// status of a refusal.
//
// Membership is judged on this node's own chain view, which can be a few
// blocks behind the member's: a requester not (yet) listed, an audit not (yet)
// visible, a service key or nonce newer than the view, and a failed chain read
// are 503 with Retry-After, which a member retries until its fetch deadline,
// never a final 403 that would turn this Worker's lag into an UNAVAILABLE
// vote against it (audit 3 finding 7).
func (d *DiffusionWorker) authorizeDataRead(r *http.Request, route, name string) (int, error) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return http.StatusMethodNotAllowed, errors.New("method not allowed")
	}
	value := r.Header.Get(builderclient.ServiceRequestAuthHeader)
	if value == "" {
		return http.StatusUnauthorized, errors.New("the order input and LoRA files are served only to the task's panel members, on a signed read")
	}
	auth, err := builderclient.DecodeServiceRequestAuth(value)
	if err != nil {
		return http.StatusUnauthorized, err
	}
	taskID, method := name, builderclient.ServiceRequestWorkerInput
	if route == imgvid.LoraRoute {
		taskID, method = strings.ToLower(r.Header.Get(builderclient.WorkerDataTaskHeader)), builderclient.ServiceRequestWorkerLora
	}
	record, err := d.tasks.get(taskID)
	if err != nil {
		return http.StatusNotFound, errors.New("no such task")
	}
	if route == imgvid.LoraRoute && !slices.Contains(record.Loras, name) {
		return http.StatusNotFound, errors.New("the task's order names no such LoRA file")
	}
	if d.cfg.ServiceKeys == nil || d.cfg.Chain == nil {
		return http.StatusServiceUnavailable, errors.New("this node cannot check signed reads")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	requester, err := taskdataauth.VerifyServiceRequest(ctx, d.cfg.ServiceKeys, d.cfg.ChainID, d.cfg.Operator, method,
		builderclient.WorkerDataBodyDigest(method, taskID, name), auth, dataReadMaxExpiryBlocks)
	if errors.Is(err, taskdataauth.ErrServiceRequestAhead) {
		return http.StatusServiceUnavailable, err
	}
	if errors.Is(err, taskdataauth.ErrServiceRequestRefused) {
		return http.StatusForbidden, err
	}
	if err != nil {
		return http.StatusServiceUnavailable, fmt.Errorf("check the read: %w", err)
	}
	audit, err := d.cfg.Chain.AnchorAudit(ctx, taskID)
	if errors.Is(err, chainclient.ErrNotFound) {
		return http.StatusServiceUnavailable, errors.New("this node's chain view holds no audit of the task yet")
	}
	if err != nil {
		return http.StatusServiceUnavailable, fmt.Errorf("read the task's audit: %w", err)
	}
	for _, round := range audit.GetPanelRounds() {
		if slices.Contains(round.GetMembers(), requester) {
			return http.StatusOK, nil
		}
	}
	return http.StatusServiceUnavailable, fmt.Errorf("this node's chain view does not list %s as a panel member of the task (yet)", requester)
}

// ServeData runs the data endpoint on listen until ctx ends.
func (d *DiffusionWorker) ServeData(ctx context.Context, listen string) error {
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return fmt.Errorf("diffusion data endpoint: %w", err)
	}
	server := &http.Server{Handler: d.Handler(), ReadHeaderTimeout: 10 * time.Second}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	d.log.Info("diffusion data endpoint listening", "listen", listener.Addr().String(), "public_base_url", d.cfg.PublicBaseURL)
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
		<-done
		return nil
	case err := <-done:
		return fmt.Errorf("diffusion data endpoint stopped: %w", err)
	}
}

// --- openings ----------------------------------------------------------------

// Run watches the audits of the recorded tasks until ctx ends.
func (d *DiffusionWorker) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	if d.isMM7Loopback() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.runMM7PendingDeleteLoop(ctx)
		}()
	}
	defer wg.Wait()

	ticker := time.NewTicker(d.cfg.PollEvery)
	defer ticker.Stop()
	for {
		if err := d.Step(ctx); err != nil && ctx.Err() == nil {
			d.log.Warn("diffusion audit pass failed; retrying next pass", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// Step looks at every recorded task once: it reads the task's audit and acts on
// it. See stepTask for the tasks whose audit is not read.
func (d *DiffusionWorker) Step(ctx context.Context) error {
	if d.cfg.Chain == nil {
		return errors.New("diffusion needs a Keeper client that reads anchor audits")
	}
	// The pass reads the height anyway (an opening's deadline); reading it
	// here as well keeps the block interval estimate fresh for the generate
	// bound.
	var currentHeight uint64
	if height, err := d.cfg.Chain.CommittedHeight(ctx); err == nil {
		currentHeight = height
		d.observeHeight(height)
	}
	d.SweepExpiredPrivateCASLoRAs(currentHeight)
	if d.isMM7Loopback() {
		d.RetryPendingMM7Deletes(ctx)
	}
	records, err := d.tasks.list()
	if err != nil {
		return err
	}
	d.forgetProtocols(records)
	var errs []error
	for _, record := range records {
		if err := d.stepTask(ctx, record); err != nil {
			errs = append(errs, fmt.Errorf("task %s: %w", record.TaskID, err))
		}
	}
	return errors.Join(errs...)
}

// taskProtocol is what the chain said about a task's frozen parameters. An
// unknown task is asked about again at askAt.
type taskProtocol struct {
	known, v1 bool
	askAt     time.Time
}

// protocolRetry spaces the questions about a task the chain gave no answer for
// (it is not on chain yet, or the read failed).
const protocolRetry = time.Minute

// taskRunsV1 reports whether the chain said the task's frozen parameters run
// the V1 protocol. They never change, so either answer is kept. Without an
// answer the task counts as not V1.
func (d *DiffusionWorker) taskRunsV1(taskID string) bool {
	return d.protocols[taskID].v1
}

// learnProtocol asks the chain which protocol a task runs under, unless it has
// answered or was asked within protocolRetry.
func (d *DiffusionWorker) learnProtocol(ctx context.Context, taskID string) {
	reader, ok := d.cfg.Chain.(chainclient.TaskV1ProtocolReader)
	if !ok {
		return
	}
	now := d.cfg.Now()
	if p := d.protocols[taskID]; p.known || now.Before(p.askAt) {
		return
	}
	next := taskProtocol{askAt: now.Add(protocolRetry)}
	if v1, err := reader.TaskV1ProtocolEnabled(ctx, taskID); err == nil {
		next = taskProtocol{known: true, v1: v1}
	}
	if d.protocols == nil {
		d.protocols = map[string]taskProtocol{}
	}
	d.protocols[taskID] = next
}

// forgetProtocols drops the tasks that no longer have a record.
func (d *DiffusionWorker) forgetProtocols(records []diffusionTaskRecord) {
	if len(d.protocols) == 0 {
		return
	}
	held := make(map[string]bool, len(records))
	for _, record := range records {
		held[record.TaskID] = true
	}
	for taskID := range d.protocols {
		if !held[taskID] {
			delete(d.protocols, taskID)
		}
	}
}

func (d *DiffusionWorker) stepTask(ctx context.Context, record diffusionTaskRecord) error {
	// The chain draws anchor audits only for tasks outside the V1 protocol. A
	// task is asked about after a read found no audit, and skips the read only
	// once the chain has said it is V1; every other task is read on each pass,
	// since a missed audit is a fault of this Worker.
	var audit *taskv1.AnchorAuditState
	err := chainclient.ErrNotFound
	if !d.taskRunsV1(record.TaskID) {
		if audit, err = d.cfg.Chain.AnchorAudit(ctx, record.TaskID); errors.Is(err, chainclient.ErrNotFound) {
			d.learnProtocol(ctx, record.TaskID)
		}
	}
	if errors.Is(err, chainclient.ErrNotFound) {
		if handled, v1Err := d.stepV1AuditTask(ctx, record); handled || v1Err != nil {
			return v1Err
		}
		// No audit yet (the receipt is not accepted, or the coin is not
		// drawn), or none any more. A task whose receipt never landed keeps
		// its record until the TTL. A V1 audit has no anchor audit: the
		// record of a task whose V1 audit material is held in the key
		// directory stays until that is destroyed (C4 N3).
		if d.cfg.Now().Sub(record.RecordedAt) > d.cfg.RecordTTL && !d.holdsV1Material(record.TaskID) {
			return d.forgetWithContext(ctx, record, "no audit within the record TTL")
		}
		return nil
	}
	if err != nil {
		return err
	}
	switch {
	case audit.GetWinnerWorker() != "" && audit.GetWinnerWorker() != d.cfg.Operator:
		return d.forget(record, "the audit names another Worker")
	case audit.GetFinalHeight() != 0:
		return d.forget(record, "the audit is final")
	case !audit.GetSelected():
		if audit.GetSampleHeight() != 0 {
			return d.forget(record, "the task was not selected for an audit")
		}
		return nil
	}
	positions := audit.GetPositions()
	if len(positions) != 2 {
		return nil // selected, positions not drawn yet
	}
	if err := d.ensureServed(ctx, record); err != nil {
		return err
	}
	if audit.GetOpeningHeight() != 0 {
		if hex.EncodeToString(audit.GetOpeningHash()) != record.OpeningSHA256 {
			d.warnOnce(record.TaskID, "opening-hash", "the chain recorded an opening this node did not commit to",
				"recorded", hex.EncodeToString(audit.GetOpeningHash()), "committed", record.OpeningSHA256)
		}
		return nil // recorded; keep serving until final
	}
	return d.submitOpening(ctx, record, audit)
}

// ensureServed registers the task's opening and input with the data
// endpoint, fetching the opening from the service to the state directory once
// and checking both files against what the chain will check them against.
func (d *DiffusionWorker) ensureServed(ctx context.Context, record diffusionTaskRecord) error {
	if record.MM7Loopback || d.isMM7Loopback() || d.cfg.Service == nil {
		return errors.New("mm7 loopback worker serves V1 audit material bundles only and does not serve legacy anchor-audit openings")
	}
	if d.files.Registered(record.TaskID) {
		return nil
	}
	openingHash, err := decodeHash32(record.OpeningSHA256)
	if err != nil {
		return fmt.Errorf("recorded opening hash: %w", err)
	}
	inputHash, err := decodeHash32(record.InputHash)
	if err != nil {
		return fmt.Errorf("recorded input hash: %w", err)
	}
	path := filepath.Join(d.cfg.StateDir, "openings", record.TaskID+".ivo")
	if !fileMatches(path, openingHash, record.OpeningBytes) {
		opening, err := d.cfg.Service.Opening(ctx, record.TaskID)
		if err != nil {
			return fmt.Errorf("fetch the opening from the step checker service: %w", err)
		}
		if uint64(len(opening)) != record.OpeningBytes || sha256.Sum256(opening) != openingHash {
			return errors.New("the step checker service serves an opening other than the committed one")
		}
		if err := writeFileAtomic(path, opening); err != nil {
			return fmt.Errorf("keep the opening: %w", err)
		}
	}
	input, err := d.cfg.Service.Input(ctx, record.TaskID)
	if err != nil {
		return fmt.Errorf("fetch the order input from the step checker service: %w", err)
	}
	generated := imgvid.Generated{RequestID: record.TaskID, OpeningPath: path, OpeningHash: openingHash, OpeningSizeBytes: record.OpeningBytes}
	if _, _, err := d.files.Serve(record.TaskID, generated, input, inputHash); err != nil {
		return err
	}
	d.log.Info("serving the opening and input of a sampled diffusion task", "task_id", record.TaskID)
	return nil
}

func fileMatches(path string, want [32]byte, size uint64) bool {
	raw, err := os.ReadFile(path)
	return err == nil && uint64(len(raw)) == size && sha256.Sum256(raw) == want
}

func decodeHash32(text string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != 32 {
		return out, fmt.Errorf("%q is not 32 bytes of hex", text)
	}
	copy(out[:], raw)
	return out, nil
}

// submitOpening records the opening (section 6): the two positions as the
// chain recorded them, the opening's hash and size, and the two URIs under the
// audit's da_uri_prefix when one was frozen. A submission waiting for
// inclusion is not sent again for diffusionResubmitBlocks blocks.
func (d *DiffusionWorker) submitOpening(ctx context.Context, record diffusionTaskRecord, audit *taskv1.AnchorAuditState) error {
	height, err := d.cfg.Chain.CommittedHeight(ctx)
	if err != nil {
		return err
	}
	deadline := audit.GetOpeningDeadlineHeight()
	if audit.GetTimeoutRecordedHeight() != 0 && audit.GetLateDeadlineHeight() > deadline {
		// After a Worker timeout a Worker that never recorded an opening may
		// still record one within the late window, which opens the late round.
		deadline = audit.GetLateDeadlineHeight()
	}
	if deadline != 0 && height > deadline {
		d.warnOnce(record.TaskID, "deadline", "the opening deadline of a sampled diffusion task passed before it was recorded",
			"height", height, "deadline", deadline)
		return nil
	}
	if record.OpeningSubmittedHeight != 0 && height < record.OpeningSubmittedHeight+diffusionResubmitBlocks {
		return nil
	}
	if d.cfg.Submitter == nil {
		d.warnOnce(record.TaskID, "tx", "a sampled diffusion task cannot be opened: this node has no transaction path (tx.enabled)")
		return nil
	}
	tx, submitter := d.cfg.Submitter()
	if tx == nil || submitter == "" {
		return errors.New("the transaction client is not ready")
	}
	openingURI, inputURI, err := d.uris(record.TaskID, audit.GetDaUriPrefix())
	if err != nil {
		d.warnOnce(record.TaskID, "uri", "a sampled diffusion task cannot be opened", "error", err)
		return nil
	}
	positions := audit.GetPositions()
	message := txclient.SubmitAnchorOpeningMessage{
		TaskID:           txclient.ProtoBytes32(record.TaskID),
		Positions:        []txclient.ProtoUint64{txclient.ProtoUint64(positions[0]), txclient.ProtoUint64(positions[1])},
		OpeningHash:      txclient.ProtoBytes32(record.OpeningSHA256),
		OpeningSizeBytes: txclient.ProtoUint64(record.OpeningBytes),
		OpeningURI:       openingURI,
		SubmitterAddress: submitter,
		AnchorCommitURI:  inputURI,
	}
	payload, err := txclient.MarshalMessage(txclient.MsgSubmitAnchorOpening, message)
	if err != nil {
		return err
	}
	observation, err := tx.Submit(ctx, txclient.Request{
		TaskID: record.TaskID, SessionID: record.SessionID, Kind: txclient.MsgSubmitAnchorOpening, Payload: payload,
		GasPayer: submitter, FeeCap: d.cfg.FeeCap, DeadlineHeight: deadline,
		MaterialDigest: codec.HashWithDomain("TRUEOPEN_DIFFUSION_ANCHOR_OPENING_V1", []byte(record.TaskID), payload),
	})
	if txclient.IsDeadlinePassed(err) {
		// The window closed while the opening was being prepared: the
		// transaction was dropped, and sending it again cannot help.
		d.warnOnce(record.TaskID, "deadline", "the opening deadline of a sampled diffusion task passed before it was recorded",
			"deadline", deadline, "error", err)
		return nil
	}
	if err != nil {
		return fmt.Errorf("submit the anchor opening: %w", err)
	}
	if observation.Rejected {
		return fmt.Errorf("the anchor opening was refused: %s", observation.RejectReason)
	}
	record.OpeningSubmittedHeight, record.OpeningTx = height, observation.TxHash
	if record.OpeningTx == "" {
		record.OpeningTx = "submitted"
	}
	if err := d.tasks.update(record); err != nil {
		return err
	}
	d.log.Info("anchor opening submitted for a sampled diffusion task", "task_id", record.TaskID,
		"positions", fmt.Sprint(positions), "opening_uri", openingURI, "anchor_commit_uri", inputURI,
		"deadline", deadline, "tx", record.OpeningTx)
	return nil
}

// uris are the opening and input locations. With a frozen da_uri_prefix every
// location must start with it: the configured base is used when it does, and
// otherwise the prefix itself is the base (it is this Worker's own published
// data location, and the endpoint answers under any path prefix).
func (d *DiffusionWorker) uris(taskID, prefix string) (opening, input string, err error) {
	base := strings.TrimRight(d.cfg.PublicBaseURL, "/")
	if prefix != "" && !strings.HasPrefix(base+"/", prefix) && !strings.HasPrefix(base, prefix) {
		if !strings.HasPrefix(prefix, "http://") && !strings.HasPrefix(prefix, "https://") {
			return "", "", fmt.Errorf("the audit's da_uri_prefix %q is not an http or https address", prefix)
		}
		d.warnOnce(taskID, "prefix", "diffusion.data_public_base_url is not under the audit's da_uri_prefix; the prefix is used as the base",
			"public_base_url", d.cfg.PublicBaseURL, "da_uri_prefix", prefix)
		base = strings.TrimRight(prefix, "/")
	}
	return base + "/opening/" + taskID, base + "/input/" + taskID, nil
}

func (d *DiffusionWorker) forget(record diffusionTaskRecord, why string) error {
	return d.forgetWithContext(context.Background(), record, why)
}

func (d *DiffusionWorker) forgetWithContext(ctx context.Context, record diffusionTaskRecord, why string) error {
	if record.MM7Loopback || d.isMM7Loopback() {
		d.DestroyMM7Stage(ctx, record.TaskID, why)
		d.evictMM7Cache(record.TaskID)
	}
	d.files.Forget(record.TaskID)
	if err := os.Remove(filepath.Join(d.cfg.StateDir, "openings", record.TaskID+".ivo")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := d.tasks.remove(record.TaskID); err != nil {
		return err
	}
	d.pruneFinalizedPrivateCASLoRAs(record.PrivateCASLoras)
	d.SweepExpiredPrivateCASLoRAs(0)
	d.log.Info("diffusion task record dropped", "task_id", record.TaskID, "why", why)
	return nil
}

func (d *DiffusionWorker) warnOnce(taskID, reason, message string, args ...any) {
	d.mu.Lock()
	key := taskID + "\x00" + reason
	seen := d.warned[key]
	d.warned[key] = true
	d.mu.Unlock()
	if !seen {
		d.log.Error(message, append([]any{"task_id", taskID}, args...)...)
	}
}
