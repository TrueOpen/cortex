package daemon

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/auditduty"
	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/casclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/taskdataauth"
	"github.com/TrueOpen/wire/dispatch"
)

// The panel member's side of a diffusion audit (wire
// ANCHOR_DIFFUSION_STEP_SAMPLING_V1 section 7): the production
// auditduty.DiffusionOrderReader and DiffusionMaterialSource.

// DiffusionOrderChain reads a task's order and receipt facts.
type DiffusionOrderChain interface {
	DiffusionOrderFacts(ctx context.Context, taskID string) (chainclient.DiffusionOrderFacts, error)
}

// DiffusionPanelOrders reads every member of auditduty.DiffusionOrder from the
// chain: the task core's task type and input_hash, the accepted receipt's W,
// output_hash and anchor root, and the commitment schema version of the task's
// locked profile.
type DiffusionPanelOrders struct {
	Chain    DiffusionOrderChain
	Profiles KeeperProfileReader
}

var _ auditduty.DiffusionOrderReader = DiffusionPanelOrders{}

// DiffusionOrder reads one task. A task whose profile is not a diffusion
// profile answers with its own commitment schema version, so the judge leaves
// the round alone.
func (o DiffusionPanelOrders) DiffusionOrder(ctx context.Context, taskID string) (auditduty.DiffusionOrder, error) {
	if o.Chain == nil || o.Profiles == nil {
		return auditduty.DiffusionOrder{}, errors.New("the diffusion order reader needs the Keeper task and profile reads")
	}
	facts, err := o.Chain.DiffusionOrderFacts(ctx, taskID)
	if err != nil {
		return auditduty.DiffusionOrder{}, err
	}
	profile, err := o.Profiles.CurrentModelProfile(ctx, facts.ModelID, fmt.Sprint(facts.ProfileVersion))
	if err != nil {
		return auditduty.DiffusionOrder{}, fmt.Errorf("read the task's locked profile: %w", err)
	}
	requirements := profile.Profile.VerificationProfile.EvidenceSchema.RequiredInferEvidence
	if !profile.Profile.IsDiffusion() || len(requirements) != 1 {
		return auditduty.DiffusionOrder{}, nil
	}
	order := auditduty.DiffusionOrder{
		CommitmentSchemaVersion: requirements[0].CommitmentSchemaVersion, WorkUnits: facts.WorkUnits,
		InputHash: facts.InputHash, OutputHash: facts.OutputHash, AnchorRoot: facts.AnchorRoot,
	}
	switch facts.TaskType {
	case 5:
		order.TaskType = imgvid.ImageGeneration
	case 7:
		order.TaskType = imgvid.VideoGeneration
	case 8:
		order.TaskType = imgvid.SpeechGeneration
	case 10:
		order.TaskType = imgvid.SpeechTranscription
	}
	return order, nil
}

// DiffusionPanelMaterial fetches an audited task's files for a panel member:
// the opening from the Worker's opening_uri, the input from the Task Builders
// or the Worker's anchor_commit_uri, and the delivered file from the Task
// Builders, each Builder asked in the chain's frozen order and authenticated as
// this node's CORTEX service. Every byte is checked by the caller against the
// chain's hash; a Builder that serves nothing or other bytes is skipped.
//
// The LoRA files a request names (wire ANCHOR_DIFFUSION_LORA_V1 section 5.4)
// come from the Task Builders' LoRA stores, in the same frozen order over the
// same pinned TLS, and then from the Worker's <base>/lora/<sha256>.
// DiffusionPanelConfig configures the 3-Verifier panel material fetcher and
// MediaCAS TVP2 decryption (RolePanelVerifier) for diffusion / speech / ASR / ivc4 audits.
type DiffusionPanelConfig struct {
	Chain         DiffusionOrderChain
	Builders      chainclient.SelectedTaskBuildersReader
	Endpoints     BuilderEndpointResolver
	TaskData      builderclient.TaskDataClient
	Auth          *taskdataauth.Authenticator
	HTTP          *http.Client
	MaxFileBytes  uint64
	LoraHTTP      *http.Client
	Transport     builderclient.TaskDataTransport
	SpoolDir      string
	MediaCAS      *casclient.Client
	CASKey        *[32]byte
	CASCredential *casclient.AuthCredential
}

// NewDiffusionPanelMaterial constructs a DiffusionPanelMaterial wired with MediaCAS and sweeps
// stale marker-tagged spool subdirectories when MediaCAS endpoints are configured and cfg.SpoolDir
// differs from MediaCAS.SpoolDir() (R2-CX-04).
func NewDiffusionPanelMaterial(cfg DiffusionPanelConfig) DiffusionPanelMaterial {
	spoolDir := strings.TrimSpace(cfg.SpoolDir)
	if cfg.MediaCAS != nil && cfg.MediaCAS.HasEndpoints() && spoolDir != "" {
		casSpool := cfg.MediaCAS.SpoolDir()
		if casSpool == "" || filepath.Clean(spoolDir) != filepath.Clean(casSpool) {
			if err := casclient.CleanStaleSpool(spoolDir); err != nil {
				slog.Default().Warn("panel MediaCAS startup spool sweep encountered errors", "spool_dir", spoolDir, "error", err)
			}
		}
	}
	return DiffusionPanelMaterial{
		Chain:         cfg.Chain,
		Builders:      cfg.Builders,
		Endpoints:     cfg.Endpoints,
		TaskData:      cfg.TaskData,
		Auth:          cfg.Auth,
		HTTP:          cfg.HTTP,
		MaxFileBytes:  cfg.MaxFileBytes,
		LoraHTTP:      cfg.LoraHTTP,
		Transport:     cfg.Transport,
		SpoolDir:      cfg.SpoolDir,
		MediaCAS:      cfg.MediaCAS,
		CASKey:        cfg.CASKey,
		CASCredential: cfg.CASCredential,
	}
}

type DiffusionPanelMaterial struct {
	Chain     DiffusionOrderChain
	Builders  chainclient.SelectedTaskBuildersReader
	Endpoints BuilderEndpointResolver
	TaskData  builderclient.TaskDataClient
	Auth      *taskdataauth.Authenticator
	// HTTP fetches the Worker's URIs; nil uses a client with a 10 minute
	// timeout.
	HTTP *http.Client
	// MaxFileBytes bounds the input and the delivered file; zero means 256 MiB.
	MaxFileBytes uint64
	// LoraHTTP downloads LoRA files from the Builders' stores; nil uses
	// builderclient.NewLoraStoreHTTPClient. Transport is the task-data
	// transport decision, applied to the stores' addresses too.
	LoraHTTP  *http.Client
	Transport builderclient.TaskDataTransport
	// SpoolDir holds task-isolated decrypted MediaCAS blobs during panel verification,
	// overwritten with 0x00 bytes and deleted on defer.
	SpoolDir string
	// MediaCAS pulls and decrypts TVP2 voice_prompt_sha256, audio_sha256, and private LoRAs as RolePanelVerifier.
	MediaCAS      *casclient.Client
	CASKey        *[32]byte
	CASCredential *casclient.AuthCredential
}

var _ auditduty.DiffusionMaterialSource = DiffusionPanelMaterial{}

// Material builds the fetcher for one task.
func (m DiffusionPanelMaterial) Material(taskID, worker, openingURI, anchorCommitURI string) imgvid.Material {
	client := m.HTTP
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Minute}
	}
	material := imgvid.HTTPMaterial{Client: client, OpeningURI: openingURI, AnchorCommitURI: anchorCommitURI, TaskID: taskID}
	if m.Auth != nil && worker != "" {
		// The Worker serves the order input and its LoRA files only to the task's panel members.
		material.SignWorkerRead = func(ctx context.Context, method, name string) (http.Header, error) {
			header, err := signedHeader(ctx, m.Auth, worker, method, builderclient.WorkerDataBodyDigest(method, taskID, name))
			if err != nil || header == nil {
				return header, err
			}
			header.Set(builderclient.WorkerDataTaskHeader, taskID)
			return header, nil
		}
	}
	if m.Chain != nil && m.Builders != nil && m.Endpoints != nil && m.TaskData != nil && m.Auth != nil {
		material.BuilderInput = func(ctx context.Context) ([]byte, error) {
			return m.fromBuilders(ctx, taskID, builderclient.DataKindInput)
		}
		material.BuilderDelivered = func(ctx context.Context) ([]byte, error) {
			return m.fromBuilders(ctx, taskID, builderclient.DataKindOutput)
		}
	}
	if m.Builders != nil && m.Endpoints != nil {
		stores := BuilderLoraStores{Endpoints: m.Endpoints, Selected: m.Builders, HTTP: m.LoraHTTP, Transport: m.Transport}
		if m.Auth != nil {
			stores.Auth = m.Auth
		}
		material.BuilderLoras = func(ctx context.Context) ([]imgvid.LoraSource, error) {
			if m.Chain == nil {
				return nil, errors.New("no task fact reader for the LoRA download's profile")
			}
			facts, err := m.Chain.DiffusionOrderFacts(ctx, taskID)
			if err != nil {
				return nil, fmt.Errorf("read the task's profile for its LoRA downloads: %w", err)
			}
			return stores.SourcesForSession(ctx, facts.SessionID, taskID, facts.ModelID, facts.ProfileVersion)
		}
	}
	if m.MediaCAS != nil {
		return panelMaterial{
			HTTPMaterial: material,
			source:       m,
		}
	}
	return material
}

type panelMaterial struct {
	imgvid.HTTPMaterial
	source DiffusionPanelMaterial
}

var (
	_ imgvid.Material     = panelMaterial{}
	_ imgvid.LoraMaterial = panelMaterial{}
	_ imgvid.CASMaterial  = panelMaterial{}
)

func isPanelCASStorageFault(fErr error) bool {
	if fErr == nil {
		return false
	}
	if errors.Is(fErr, casclient.ErrCASAuthRejected) ||
		errors.Is(fErr, dispatch.ErrTVP2OutputWrite) ||
		errors.Is(fErr, casclient.ErrCASMissingChainID) ||
		(errors.Is(fErr, casclient.ErrCASDecryptFailed) && !errors.Is(fErr, casclient.ErrCASLegacyTVP1Unsupported)) {
		return false
	}
	return errors.Is(fErr, casclient.ErrCASLegacyTVP1Unsupported) ||
		errors.Is(fErr, casclient.ErrCASForbidden) ||
		errors.Is(fErr, casclient.ErrCASNotFound) ||
		errors.Is(fErr, casclient.ErrCASServerFault) ||
		errors.Is(fErr, casclient.ErrCASHashMismatch)
}

func classifyPanelVoiceOrAudioCASErr(fErr error) error {
	if fErr == nil {
		return nil
	}
	// HTTP 401 (after both V2 and V1 attempts) means this Verifier's own signature / timestamp /
	// ChainID was rejected by MediaCAS: local verifier auth misconfiguration -> log error and do NOT
	// cast GATEWAY_FILE abstention (round-03/FINDINGS.md L550).
	if errors.Is(fErr, casclient.ErrCASAuthRejected) {
		slog.Default().Error("panel MediaCAS rejected verifier authentication (HTTP 401); leaving round without vote", "error", fErr)
		return fErr
	}
	// Explicit Gateway / storage faults (403 unbound task on gateway, 404, 429/5xx, network/timeout/
	// transport fault, hash mismatch, or legacy TVP1) cast on-chain abstain("gateway_file") strictly
	// on schema-3 diffusion/multimodal panels. Do NOT match the outer casclient.ErrCASFetchFailed
	// wrapper so local signer errors and local disk ErrTVP2OutputWrite errors fall through as local
	// verifier errors without voting GATEWAY_FILE (R2-CX-01, R3-CX-01, R3-CX-04, R4-CX-02).
	if isPanelCASStorageFault(fErr) {
		return fmt.Errorf("%w: %w", imgvid.ErrCASGatewayFileUnavailable, fErr)
	}
	return fErr
}

func (p panelMaterial) PrepareTaskCAS(ctx context.Context, taskID string, registry imgvid.Registry, request imgvid.Request) (casDir string, loraDir string, release func() error, unavailable bool, err error) {
	needsVoice := request.Speech != nil && request.Speech.VoicePromptSHA256 != ""
	needsAudio := request.Transcribe != nil && request.Transcribe.AudioSHA256 != ""
	needsLoRA := len(request.Loras) > 0
	if !needsVoice && !needsAudio && !needsLoRA {
		return "", "", nil, false, nil
	}
	if p.source.MediaCAS == nil || !p.source.MediaCAS.HasEndpoints() {
		if needsVoice || needsAudio {
			// Local MediaCAS endpoint not configured on a voice/audio-in CAS task: Verifier's own local fault -> no vote.
			return "", "", nil, false, errors.New("panel member has no MediaCAS endpoint configured for voice/audio-in verification")
		}
		// For LoRA orders, returning loraDir="" lets imgvid.Decide invoke fetchLoras (Builders + Worker).
		return "", "", nil, false, nil
	}
	taskIDBytes, err := decodeHexHash32(request.RequestID)
	if err != nil {
		return "", "", nil, false, err
	}

	spoolBase := strings.TrimSpace(p.source.SpoolDir)
	if spoolBase == "" {
		spoolBase = p.source.MediaCAS.SpoolDir()
	}
	var taskRoot string
	var unlockTaskRoot func()
	ensureTaskRoot := func() (string, error) {
		if taskRoot != "" {
			return taskRoot, nil
		}
		dir, unlock, tErr := casclient.CreateManagedSpoolTempDir(spoolBase, "panel-"+request.RequestID+"-")
		if tErr != nil {
			return "", tErr
		}
		taskRoot = dir
		unlockTaskRoot = unlock
		return taskRoot, nil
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
			if unlockTaskRoot != nil {
				unlockTaskRoot()
			}
			if taskRoot != "" {
				if rErr := os.RemoveAll(taskRoot); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
					errs = append(errs, rErr)
				}
			}
			cleanErr = errors.Join(errs...)
		})
		return cleanErr
	}

	if needsVoice {
		casKey, cred, rErr := p.source.MediaCAS.ResolveAuthAndKey(casclient.RolePanelVerifier, taskIDBytes, p.source.CASKey, p.source.CASCredential)
		if rErr != nil {
			return "", "", releaseAll, false, rErr
		}
		voiceSHA, hErr := decodeHexHash32(request.Speech.VoicePromptSHA256)
		if hErr != nil {
			return "", "", releaseAll, false, hErr
		}
		secret, fErr := p.source.MediaCAS.FetchVoicePrompt(ctx, voiceSHA, casKey, cred)
		if fErr != nil {
			return "", "", releaseAll, false, classifyPanelVoiceOrAudioCASErr(fErr)
		}
		rootDir, dErr := ensureTaskRoot()
		if dErr != nil {
			_ = secret.Close()
			return "", "", releaseAll, false, dErr
		}
		stagePath := filepath.Join(rootDir, "cas", "voice", request.Speech.VoicePromptSHA256)
		stageClean, sErr := casclient.StageDecryptedFile(stagePath, secret)
		if sErr != nil {
			_ = secret.Close()
			return "", "", releaseAll, false, sErr
		}
		cleanups = append(cleanups, stageClean)
		casDir = rootDir
	}

	if needsAudio {
		casKey, cred, rErr := p.source.MediaCAS.ResolveAuthAndKey(casclient.RolePanelVerifier, taskIDBytes, p.source.CASKey, p.source.CASCredential)
		if rErr != nil {
			return "", "", releaseAll, false, rErr
		}
		audioSHA, hErr := decodeHexHash32(request.Transcribe.AudioSHA256)
		if hErr != nil {
			return "", "", releaseAll, false, hErr
		}
		secret, fErr := p.source.MediaCAS.FetchAudioInput(ctx, audioSHA, casKey, cred)
		if fErr != nil {
			return "", "", releaseAll, false, classifyPanelVoiceOrAudioCASErr(fErr)
		}
		rootDir, dErr := ensureTaskRoot()
		if dErr != nil {
			_ = secret.Close()
			return "", "", releaseAll, false, dErr
		}
		stagePath := filepath.Join(rootDir, "cas", "audio-in", request.Transcribe.AudioSHA256)
		stageClean, sErr := casclient.StageDecryptedFile(stagePath, secret)
		if sErr != nil {
			_ = secret.Close()
			return "", "", releaseAll, false, sErr
		}
		cleanups = append(cleanups, stageClean)
		casDir = rootDir
	}

	if needsLoRA {
		entry, eErr := registry.Entry(request.Model)
		if eErr != nil {
			return "", "", releaseAll, false, eErr
		}
		if entry.OrderInput == nil || entry.OrderInput.Lora == nil {
			return "", "", releaseAll, false, fmt.Errorf("entry %q registers no lora block", request.Model)
		}
		maxBytes := entry.OrderInput.Lora.File.MaxBytes
		if maxBytes <= 0 {
			return "", "", releaseAll, false, fmt.Errorf("entry %q registers non-positive lora max_bytes %d", request.Model, maxBytes)
		}
		_, _, keyErr := p.source.MediaCAS.ResolveAuthAndKey(casclient.RolePanelVerifier, taskIDBytes, p.source.CASKey, p.source.CASCredential)
		if keyErr != nil {
			// No local MediaCAS key configured: leave loraDir="" so imgvid.Decide falls back to
			// fetchLoras (Builders + Worker data endpoint), catching LoRA-withholding Workers (R2-CX-02).
			return casDir, "", releaseAll, false, nil
		}

		rootDir, dErr := ensureTaskRoot()
		if dErr != nil {
			return "", "", releaseAll, false, dErr
		}
		privateLoraDir := filepath.Join(rootDir, "lora")
		var loraCleanups []func() error
		wipePartialLoRAs := func() {
			for i := len(loraCleanups) - 1; i >= 0; i-- {
				_ = loraCleanups[i]()
			}
			_ = os.RemoveAll(privateLoraDir)
		}

		tryWorkerOrBuilderLoRAs := func() (string, bool) {
			fallbackDir := filepath.Join(rootDir, "fallback-lora")
			if err := os.MkdirAll(fallbackDir, 0o755); err != nil {
				return "", false
			}
			var fbFiles []string
			for _, l := range request.Loras {
				if lErr := p.Lora(ctx, l.SHA256, maxBytes, fallbackDir); lErr != nil {
					for _, fp := range fbFiles {
						_ = casclient.ZeroizeAndRemoveFile(fp)
					}
					_ = os.RemoveAll(fallbackDir)
					return "", false
				}
				fbFiles = append(fbFiles, filepath.Join(fallbackDir, imgvid.LoraFileName(l.SHA256)))
			}
			for _, fp := range fbFiles {
				pathCopy := fp
				cleanups = append(cleanups, func() error {
					return casclient.ZeroizeAndRemoveFile(pathCopy)
				})
			}
			return fallbackDir, true
		}

		stagedCount := 0
		for _, lora := range request.Loras {
			casKey, cred, rErr := p.source.MediaCAS.ResolveAuthAndKey(casclient.RolePanelVerifier, taskIDBytes, p.source.CASKey, p.source.CASCredential)
			if rErr != nil {
				wipePartialLoRAs()
				return "", "", releaseAll, false, rErr
			}
			loraSHA, hErr := decodeHexHash32(lora.SHA256)
			if hErr != nil {
				wipePartialLoRAs()
				return "", "", releaseAll, false, hErr
			}
			stagePath := filepath.Join(privateLoraDir, imgvid.LoraFileName(lora.SHA256))
			_, fErr := p.source.MediaCAS.FetchAndStageDecryptedFile(ctx, casclient.KindLoRA, loraSHA, casKey, cred, uint64(maxBytes), stagePath, 0o644)
			if fErr != nil {
				wipePartialLoRAs()
				// HTTP 401 (verifier's own CAS signature rejected) is local verifier auth misconfiguration -> no vote.
				if errors.Is(fErr, casclient.ErrCASAuthRejected) {
					slog.Default().Error("panel MediaCAS rejected verifier authentication on LoRA (HTTP 401); leaving round without vote", "error", fErr)
					return "", "", releaseAll, false, fErr
				}
				// On 404 or 403 when stagedCount == 0: treat as non-CAS / unbound LoRA and return
				// loraDir="" so imgvid.Decide runs fetchLoras (Builders + Worker task-data endpoint),
				// voting OpeningUnavailable if a dishonest Worker withholds the LoRA (R2-CX-02)!
				if stagedCount == 0 && (errors.Is(fErr, casclient.ErrCASNotFound) || errors.Is(fErr, casclient.ErrCASForbidden)) {
					return casDir, "", releaseAll, false, nil
				}
				// Local TVP2 ECDH/AEAD decryption failure, local disk write failure (ErrTVP2OutputWrite),
				// or local signer/ChainID failure: Verifier's own local fault -> no vote (R4-CX-02).
				if !isPanelCASStorageFault(fErr) {
					return "", "", releaseAll, false, fErr
				}
				// On CAS storage 5xx/timeout/transport/hash-mismatch/TVP1: first try obtaining the LoRA from
				// Builders or the honest Worker's /lora/<sha> endpoint (R2-CX-03); if served there,
				// proceed with verification; otherwise cast abstain("gateway_file") (R2-CX-01, R3-CX-01).
				if fbDir, ok := tryWorkerOrBuilderLoRAs(); ok {
					return casDir, fbDir, releaseAll, false, nil
				}
				return "", "", releaseAll, false, classifyPanelVoiceOrAudioCASErr(fErr)
			}
			pathCopy := stagePath
			loraCleanups = append(loraCleanups, func() error {
				return casclient.ZeroizeAndRemoveFile(pathCopy)
			})
			stagedCount++
		}
		if stagedCount == len(request.Loras) {
			cleanups = append(cleanups, loraCleanups...)
			loraDir = privateLoraDir
		}
	}

	return casDir, loraDir, releaseAll, false, nil
}

func (m DiffusionPanelMaterial) fromBuilders(ctx context.Context, taskID string, kind builderclient.DataKind) ([]byte, error) {
	facts, err := m.Chain.DiffusionOrderFacts(ctx, taskID)
	if err != nil {
		return nil, err
	}
	want := facts.InputHash
	if kind == builderclient.DataKindOutput {
		want = facts.OutputHash
	}
	key := builderclient.TaskDataKey{TaskHash: codec.Hash(facts.AcceptedTaskHash).String(), SessionID: facts.SessionID,
		TaskID: facts.TaskID, Kind: kind, ContentHash: codec.Hash(want).String()}
	builders, err := m.Builders.SelectedTaskBuilders(ctx, taskID)
	if err != nil {
		return nil, err
	}
	limit := m.MaxFileBytes
	if limit == 0 {
		limit = imgvid.DefaultMaxFileBytes
	}
	var failures []string
	for _, operator := range builders {
		var body []byte
		err := dialBuilder(ctx, m.Endpoints, operator, func(ctx context.Context, endpoint BuilderEndpoint) error {
			got, err := m.fetch(ctx, endpoint.Endpoint, operator, key, limit)
			body = got
			return err
		})
		if err == nil && sha256.Sum256(body) == want {
			return body, nil
		}
		if err == nil {
			err = errors.New("served bytes that are not the chain's hash")
		}
		failures = append(failures, operator+": "+err.Error())
	}
	return nil, fmt.Errorf("no Task Builder served the %s (%s)", kind, strings.Join(failures, "; "))
}

func (m DiffusionPanelMaterial) fetch(ctx context.Context, endpoint, operator string, key builderclient.TaskDataKey, limit uint64) ([]byte, error) {
	digest, err := builderclient.TaskDataMetadataBodyDigest(key)
	if err != nil {
		return nil, err
	}
	auth, err := m.Auth.SignRequest(ctx, "GetTaskDataMetadata", key, operator, digest)
	if err != nil {
		return nil, err
	}
	metadata, err := m.TaskData.GetTaskDataMetadata(ctx, endpoint, builderclient.GetTaskDataMetadataRequest{Key: key, Auth: auth})
	if err != nil {
		return nil, err
	}
	if metadata.Key != key || metadata.SizeBytes == 0 || metadata.SizeBytes > limit {
		return nil, fmt.Errorf("the Builder's metadata does not describe a servable object (%d bytes)", metadata.SizeBytes)
	}
	return fetchTaskDataRanges(ctx, m.TaskData, m.Auth, endpoint, operator, key, metadata.SizeBytes, defaultTaskDataRangeBytes,
		make([]byte, 0, int(metadata.SizeBytes)))
}

// DiffusionPanelStore writes the member's own copies for the checker. The
// LoRA files of every task go to one content-addressed cache,
// <Dir>/lora-cache, the checker's lora_dir: a file already there with the
// right hash is not fetched again, and the cache is pruned to LoraCacheBytes,
// least recently used first, whenever no round is using it (wire
// ANCHOR_DIFFUSION_LORA_V1 section 5.5: a member may delete after it voted).
type DiffusionPanelStore struct {
	Dir string
	// LoraCacheBytes bounds the LoRA cache; zero means DefaultPanelLoraCacheBytes.
	LoraCacheBytes int64
}

// DefaultPanelLoraCacheBytes is the LoRA cache bound of a panel member.
const DefaultPanelLoraCacheBytes = 8 << 30

var (
	_ imgvid.Store     = DiffusionPanelStore{}
	_ imgvid.LoraStore = DiffusionPanelStore{}
)

// panelLoraCaches counts the rounds using each cache directory.
var panelLoraCaches sync.Map // dir -> *panelLoraCache

type panelLoraCache struct {
	mu     sync.Mutex
	active int
}

func (s DiffusionPanelStore) cacheDir() string { return filepath.Join(s.Dir, "lora-cache") }

func (s DiffusionPanelStore) cache() *panelLoraCache {
	c, _ := panelLoraCaches.LoadOrStore(s.cacheDir(), &panelLoraCache{})
	return c.(*panelLoraCache)
}

// LoraDir is the shared LoRA cache; the round holds it until ReleaseLoraDir.
func (s DiffusionPanelStore) LoraDir(taskID string) (string, error) {
	if err := validPanelTaskID(taskID); err != nil {
		return "", err
	}
	dir := s.cacheDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	c := s.cache()
	c.mu.Lock()
	c.active++
	c.mu.Unlock()
	return dir, nil
}

// ReleaseLoraDir ends the round's use of the cache, and prunes it when no
// round uses it.
func (s DiffusionPanelStore) ReleaseLoraDir(taskID string) {
	c := s.cache()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active > 0 {
		c.active--
	}
	if c.active == 0 {
		s.pruneLoraCache()
	}
}

// pruneLoraCache deletes the least recently used files until the cache is
// within its bound, and any temporary file left by a download.
func (s DiffusionPanelStore) pruneLoraCache() {
	limit := s.LoraCacheBytes
	if limit <= 0 {
		limit = DefaultPanelLoraCacheBytes
	}
	entries, err := os.ReadDir(s.cacheDir())
	if err != nil {
		return
	}
	type file struct {
		path string
		size int64
		used time.Time
	}
	var files []file
	var total int64
	for _, e := range entries {
		path := filepath.Join(s.cacheDir(), e.Name())
		if strings.HasSuffix(e.Name(), ".tmp") {
			_ = os.Remove(path)
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || !strings.HasSuffix(e.Name(), ".safetensors") {
			continue
		}
		files = append(files, file{path, info.Size(), info.ModTime()})
		total += info.Size()
	}
	sort.Slice(files, func(i, j int) bool { return files[i].used.Before(files[j].used) })
	for _, f := range files {
		if total <= limit {
			return
		}
		if os.Remove(f.path) == nil {
			total -= f.size
		}
	}
}

func validPanelTaskID(taskID string) error {
	taskID = strings.ToLower(strings.TrimPrefix(taskID, "0x"))
	if len(taskID) != imgvid.RequestIDSize || strings.Trim(taskID, "0123456789abcdef") != "" {
		return fmt.Errorf("task ID %q is not 64 lowercase hex characters", taskID)
	}
	return nil
}

// Put writes one file under Dir; the name is the task id and a suffix.
func (s DiffusionPanelStore) Put(name string, content []byte) (string, error) {
	if name == "" || strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") {
		return "", fmt.Errorf("refusing to store %q", name)
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(s.Dir, name)
	return path, writeFileAtomic(path, content)
}
