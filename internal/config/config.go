package config

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/denom"
	"github.com/TrueOpen/cortex/internal/identity"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/tlstrust"
)

// The three deployment modes sit on two independent axes, which is why there
// are three values and not two. ModeFake wires nothing external. ModeReal and
// ModeIntegration wire everything external identically; they differ only at the
// security posture, where real mode is fail-closed and integration mode may
// opt into the dev-only Nexus flags.
//
// Integration mode exists because fake mode builds no task runner and reaches
// no chain, so it proves strictly less. configs/integration*.example.yaml are
// the canonical users.
//
// Ask UsesRealDependencies for the wiring question. Compare against ModeReal
// only for the security posture.
const (
	ModeFake        = "fake"
	ModeReal        = "real"
	ModeIntegration = "integration"
)

type Config struct {
	Mode            string                `yaml:"mode"`
	ChainID         string                `yaml:"chain_id"`
	Admin           AdminConfig           `yaml:"admin"`
	ModelManagement ModelManagementConfig `yaml:"model_management"`
	Node            NodeConfig            `yaml:"node"`
	Tx              TxConfig              `yaml:"tx"`
	Keeper          KeeperConfig          `yaml:"keeper"`
	TaskExecution   TaskExecutionConfig   `yaml:"task_execution"`
	Nexus           NexusConfig           `yaml:"nexus"`
	Artifacts       ArtifactsConfig       `yaml:"artifacts"`
	// Evidence is deprecated. Use artifacts instead.
	Evidence          ArtifactsConfig         `yaml:"evidence"`
	Store             StoreConfig             `yaml:"store"`
	Signer            SignerConfig            `yaml:"signer"`
	LocalIdentity     LocalIdentityConfig     `yaml:"local_identity"`
	SelfRescue        SelfRescueConfig        `yaml:"self_rescue"`
	ChallengeVerifier ChallengeVerifierConfig `yaml:"challenge_verifier"`
	Health            HealthConfig            `yaml:"health"`
	ModelManifest     ModelManifestConfig     `yaml:"model_manifest"`
	Dispatch          DispatchConfig          `yaml:"dispatch"`
	Verifier          VerifierConfig          `yaml:"verifier"`
	Inventory         InventoryConfig         `yaml:"inventory"`
	Diffusion         DiffusionConfig         `yaml:"diffusion"`
	ADR0047           ADR0047Config           `yaml:"adr0047"`
	AuditMaterial     AuditMaterialConfig     `yaml:"audit_material"`
	V1Verify          V1VerifyConfig          `yaml:"v1_verify"`
}

// ADR0047Config groups the ADR-0047 v4.0 streaming evidence ring, dual host KV mirror,
// private MediaCAS (TVP1 + TRUEOPEN_CAS_AUTH_V1), OpeningDA relay custody, and profile
// precision / capability gates wired into cortexd.
type ADR0047Config struct {
	SegmentRing ADR0047SegmentRingConfig   `yaml:"segment_ring"`
	KVMirror    ADR0047KVMirrorConfig      `yaml:"kv_mirror"`
	MediaCAS    ADR0047MediaCASConfig      `yaml:"media_cas"`
	OpeningDA   ADR0047OpeningDAConfig     `yaml:"opening_da"`
	Profiles    []ADR0047ProfileGateConfig `yaml:"profiles"`
}

type ADR0047SegmentRingConfig struct {
	MaxRAMBytes       uint64 `yaml:"max_ram_bytes"`
	MaxNVMeSpoolBytes uint64 `yaml:"max_nvme_spool_bytes"`
	SpoolDir          string `yaml:"spool_dir"`
	HighWatermarkBps  uint64 `yaml:"high_watermark_bps"`
	BrakeWatermarkBps uint64 `yaml:"brake_watermark_bps"`
	WindowFlushMS     uint64 `yaml:"window_flush_ms"`
}

type ADR0047KVMirrorConfig struct {
	InFlightMaxPayloadBytes uint64 `yaml:"inflight_max_payload_bytes"`
	KVBytesPerToken         uint64 `yaml:"kv_bytes_per_token"`
	InFlightMaxTokens       uint64 `yaml:"inflight_max_tokens"`
	SharedPrefixMaxBytes    uint64 `yaml:"shared_prefix_max_bytes"`
	MaxGDNSnapshots         int    `yaml:"max_gdn_snapshots"`
}

type ADR0047MediaCASConfig struct {
	P2PNeighborEndpoints []string `yaml:"p2p_neighbor_endpoints"`
	RegionalCASEndpoint  string   `yaml:"regional_cas_endpoint"`
	MaxLoRABytes         uint64   `yaml:"max_lora_bytes"`
	MaxVoicePromptBytes  uint64   `yaml:"max_voice_prompt_bytes"`
	MaxAudioInputBytes   uint64   `yaml:"max_audio_input_bytes"`
	DeprecatedCASKeyHex  string   `yaml:"cas_key_hex,omitempty"`
	ServicePrivKeyHex    string   `yaml:"service_privkey_hex"`
	SpoolDir             string   `yaml:"spool_dir"`
}

type ADR0047OpeningDAConfig struct {
	PartyIndex        *int     `yaml:"party_index"`
	ServicePrivKeyHex string   `yaml:"service_privkey_hex"`
	PanelEndpoints    []string `yaml:"panel_endpoints"`
	ProverEndpoints   []string `yaml:"prover_endpoints"`
	RelayChunkBytes   uint64   `yaml:"relay_chunk_bytes"`
}

type ADR0047ProfileGateConfig struct {
	ModelID            string `yaml:"model_id"`
	ModelName          string `yaml:"model_name"`
	ProfileVersion     uint32 `yaml:"profile_version"`
	FromHeight         uint64 `yaml:"from_height"`
	DeprecatedAtHeight uint64 `yaml:"deprecated_at_height"`
	QuantSphere        string `yaml:"quant_sphere"`
	Track              string `yaml:"track"`
	RequiredEnvClassID string `yaml:"required_env_class_id"`
	RequireBF16KVCache bool   `yaml:"require_bf16_kv_cache"`
}

// SegmentRingSpoolDir returns adr0047.segment_ring.spool_dir when configured,
// or "<store.path>/adr0047_segment_spool" when store.path is set.
func (c Config) SegmentRingSpoolDir() string {
	if dir := strings.TrimSpace(c.ADR0047.SegmentRing.SpoolDir); dir != "" {
		return dir
	}
	if strings.TrimSpace(c.Store.Path) == "" {
		return ""
	}
	return filepath.Join(filepath.Clean(c.Store.Path), "adr0047_segment_spool")
}

// DiffusionConfig lets the node work orders of an image or video profile
// (runtime class DIFFUSION_STEP_SAMPLE_V1, anchor commitment schema version 3;
// wire docs/ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md) through the step checker's
// long-running worker service (python -m ivc.service --role worker). Empty
// service_url leaves it off, and such a profile is then neither offered nor
// accepted. With model_management.transport left empty as well the node is
// diffusion-only (Config.DiffusionOnly), and model_management.max_concurrency
// is then the worker service's handraise capacity.
type DiffusionConfig struct {
	// ServiceURL is the ivc worker service, for example http://127.0.0.1:8090.
	ServiceURL string `yaml:"service_url"`
	// RegistryPath is the step checker's registry.json, the file whose SHA-256
	// the profile manifest's ivc_registry block pins, and RegistrySHA256 that
	// SHA-256 (64 hex). The node refuses a file with another hash, and uses an
	// entry only when its recomputed model id is the profile's
	// registration_hash.
	RegistryPath   string `yaml:"registry_path"`
	RegistrySHA256 string `yaml:"registry_sha256"`
	// StateDir keeps one record per delivered task and the openings fetched
	// from the service for sampled ones, until their audits are final. It must
	// survive restarts: the Worker serves the opening and the input itself.
	StateDir string `yaml:"state_dir"`
	// DataListen is the address the Worker's data endpoint listens on, and
	// DataPublicBaseURL the http or https address panel members reach it at.
	// opening_uri and anchor_commit_uri are <base>/opening/<task id> and
	// <base>/input/<task id>. When the chain froze a da_uri_prefix for the
	// audit (the ANCHOR_DA endpoint of the service descriptor), the base must
	// start with it.
	DataListen        string `yaml:"data_listen"`
	DataPublicBaseURL string `yaml:"data_public_base_url"`
	// One generate call to the service is bounded by the order's W (1 W is
	// 10 ms of the registered batch-1 generation time):
	//   generate_timeout_base_ms + W x 10 ms x generate_timeout_work_factor
	//   + generate_queue_wait_ms
	// and never past the time left to the task's inference deadline. The
	// defaults (20 min, 3, 10 min) give about 30 minutes for an image and 67
	// for a Wan 720p video (W = 74000). Raise generate_queue_wait_ms on a
	// host whose GPU is shared with other services: the wait for it counts.
	// GenerateTimeoutMS, when set, is instead the bound of every call
	// whatever W (the older fixed bound); 0 computes it from W.
	GenerateTimeoutMS         uint64  `yaml:"generate_timeout_ms"`
	GenerateTimeoutBaseMS     uint64  `yaml:"generate_timeout_base_ms"`
	GenerateTimeoutWorkFactor float64 `yaml:"generate_timeout_work_factor"`
	GenerateQueueWaitMS       uint64  `yaml:"generate_queue_wait_ms"`
	// BlockIntervalMS converts the blocks left to the inference deadline into
	// time for that cap; 0 measures it from the chain heights the node reads.
	BlockIntervalMS uint64 `yaml:"block_interval_ms"`
	// OpeningPollMS is how often the audits of delivered tasks are read for
	// sampled positions; 0 means 5000.
	OpeningPollMS uint64 `yaml:"opening_poll_ms"`
	// LoraDir keeps the LoRA files orders name (wire
	// ANCHOR_DIFFUSION_LORA_V1), each as <sha256>.safetensors. Before a
	// generation the node fetches every file of the order by its hash from
	// the task's Task Builders' LoRA stores (then dispatch.builders) into it;
	// the ivc worker service reads the files from it, so it must be the
	// service's LoRA directory; and the data endpoint serves them at
	// <data_public_base_url>/lora/<sha256> to panel members. The node never
	// deletes a file from it: the Worker must serve a file until the audit of
	// every task that used it is final. Empty means the node offers no
	// profile whose orders name LoRA files.
	LoraDir string `yaml:"lora_dir"`
	// InlineOutputMaxBytes is the largest multimedia output file (bytes) this
	// Worker streams inline to the dispatching Builder immediately upon step-checker
	// generation without waiting for the on-chain dispatch record or receipt block.
	// 0 (the default) turns inline multimedia delivery off; 2097152 (2 MiB) is the
	// recommended limit when enabled; MaxInlineOutputBytes (16 MiB) is the ceiling.
	InlineOutputMaxBytes uint64 `yaml:"inline_output_max_bytes"`
	// InlineUploadMaxMS bounds one inline delivery end to end. An upload that
	// still moves after 5 s goes on until then; 0 is 9000. It must stay below
	// the Builder's own limit (inline_media.upload_timeout there, 10 s unless
	// set) with room for the way there. 5000 ends every upload at 5 s.
	InlineUploadMaxMS uint64 `yaml:"inline_upload_max_ms"`
	// InlineUploadStallMS is how long an inline upload past its first 5 s may
	// go without the Builder's side receiving more of it; 0 is 2000.
	InlineUploadStallMS uint64 `yaml:"inline_upload_stall_ms"`
	// ReleaseSlotAtDelivery gives a dispatched order's slot back once its
	// output has reached the dispatch Builder (the inline relay accepted it,
	// or the upload to the dispatch Builder was confirmed) instead of when the
	// receipt path ends. The rest of the order (the wait for its dispatch
	// record, the receipt, the uploads to the other Task Builders) runs from
	// the delivery held in memory, without the GPU and without a model slot,
	// so the handraise offers the slot again and the next order starts while
	// it finishes. Off (the default): the slot is held until the receipt path
	// ends, as before. Generations never outnumber
	// model_management.max_concurrency either way.
	ReleaseSlotAtDelivery bool `yaml:"release_slot_at_delivery"`
	// FinishingPerSlot bounds the orders finishing off their slot at once to
	// this many per model slot (max_concurrency); 0 is
	// DefaultFinishingPerSlot. An order delivered while the bound is full
	// keeps its slot until its receipt path ends, so a finishing backlog
	// closes the handraise as a full engine does.
	FinishingPerSlot uint32 `yaml:"finishing_per_slot"`
	// FinishingMaxBytes bounds the memory the held deliveries take; 0 is
	// DefaultFinishingMaxBytes. A delivery that does not fit keeps its slot.
	FinishingMaxBytes uint64 `yaml:"finishing_max_bytes"`
	// EnforceASRPaidDurationCap enables the hard paid-duration decode/inference cap
	// (max_chunks * chunk_seconds) on SPEECH_TRANSCRIPTION audio inputs and attaches
	// actual measured_audio_duration_ms to receipt delivery metadata. Off by default.
	EnforceASRPaidDurationCap bool `yaml:"enforce_asr_paid_duration_cap"`
	// MM7Loopback switches the diffusion Worker from legacy ivc.service (/v1/generate)
	// to a local llm-multimodal-worker FastAPI process over strict loopback HTTP,
	// injecting x-trueopen-ivc-* headers (consume=defer) and driving post-lottery
	// /internal/ivc/stage/{order_id} pin, consume-on-read GET, and unselected DELETE.
	MM7Loopback bool `yaml:"mm7_loopback"`
	// MM7LoopbackSecretFile names a 0600 regular file holding TRUEOPEN_IVC_LOOPBACK_SECRET
	// (>= 16 chars); empty falls back to the TRUEOPEN_IVC_LOOPBACK_SECRET environment variable.
	MM7LoopbackSecretFile string `yaml:"mm7_loopback_secret_file"`
	// MM7BearerTokenFile names an optional 0600 regular file holding the Bearer token
	// when llm-multimodal-worker runs with WORKER_REQUIRE_AUTH=true.
	MM7BearerTokenFile string `yaml:"mm7_bearer_token_file"`
	// MM7AllowedCIDRs is an optional comma-separated CIDR whitelist (matching
	// TRUEOPEN_IVC_ALLOWED_CIDRS, e.g. "172.17.0.1/32" for an isolated Docker bridge);
	// empty restricts service_url strictly to literal IP loopback (127.0.0.0/8, ::1).
	MM7AllowedCIDRs string `yaml:"mm7_allowed_cidrs"`
	// MM7LoraCatalogPath is an optional absolute path to lora_catalog.yaml mapping
	// LoRA SHA-256 digests to whitelisted lora_id values and local .safetensors files.
	// Required in MM7 mode before any profile whose orders carry LoRAs is offered (R3-13 M-8).
	MM7LoraCatalogPath string `yaml:"mm7_lora_catalog_path"`
	// MM7ModelServiceURLs optionally maps registry entry names or worker_model IDs
	// (e.g. "flux-dev-fp8", "piper-zh-cn-huayan", "fish-speech-1.5") to dedicated
	// local worker loopback URLs (e.g. ports 8001..8003, 8010, 8020), falling back
	// to ServiceURL for unmapped models (R3-12 M-1).
	MM7ModelServiceURLs MM7ModelURLMap `yaml:"mm7_model_service_urls"`
	// MM7MTLSCAFile, MM7MTLSPubkeyHash, MM7MTLSClientCertFile, MM7MTLSClientKeyFile,
	// and MM7MTLSServerName configure mandatory TLS 1.3 mutual authentication with
	// pinned server SPKI SHA-256 to the local llm-multimodal-worker loopback/bridge
	// endpoint when mm7_loopback is true (D-9, F-2 / H-3).
	MM7MTLSCAFile         string `yaml:"mm7_mtls_ca_file"`
	MM7MTLSPubkeyHash     string `yaml:"mm7_mtls_pubkey_hash"`
	MM7MTLSClientCertFile string `yaml:"mm7_mtls_client_cert_file"`
	MM7MTLSClientKeyFile  string `yaml:"mm7_mtls_client_key_file"`
	MM7MTLSServerName     string `yaml:"mm7_mtls_server_name"`
	// MM7AllowInsecurePlainHTTPForTests permits plaintext http:// without mTLS on
	// mm7_loopback in non-real modes only. Hard-rejected when mode is real (F-2 / H-3).
	MM7AllowInsecurePlainHTTPForTests bool `yaml:"mm7_allow_insecure_plain_http_for_tests"`
	// MM7MaxOpeningBytes and MM7MaxStageBundleBytes optionally override the stage
	// opening (default 176 MiB for P1) and stage tar bundle (default 237 MiB for P1)
	// read bounds (E-2).
	MM7MaxOpeningBytes     int64 `yaml:"mm7_max_opening_bytes"`
	MM7MaxStageBundleBytes int64 `yaml:"mm7_max_stage_bundle_bytes"`
}

// MM7ModelURLMap stores a canonically sorted JSON map[string]string inside a
// comparable string type so DiffusionConfig stays == comparable while accepting
// a standard YAML mapping (`mm7_model_service_urls: {model: url}`).
type MM7ModelURLMap string

// NewMM7ModelURLMap encodes a model-to-URL map into a canonical MM7ModelURLMap.
func NewMM7ModelURLMap(m map[string]string) MM7ModelURLMap {
	if len(m) == 0 {
		return ""
	}
	clean := make(map[string]string, len(m))
	for k, v := range m {
		clean[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return ""
	}
	return MM7ModelURLMap(raw)
}

func (m *MM7ModelURLMap) UnmarshalYAML(value *yaml.Node) error {
	if value == nil || (value.Kind == yaml.ScalarNode && strings.TrimSpace(value.Value) == "") {
		*m = ""
		return nil
	}
	var decoded map[string]string
	if err := value.Decode(&decoded); err != nil {
		return fmt.Errorf("mm7_model_service_urls must be a mapping of model name to loopback URL: %w", err)
	}
	if len(decoded) == 0 {
		*m = ""
		return nil
	}
	raw, err := json.Marshal(decoded)
	if err != nil {
		return err
	}
	*m = MM7ModelURLMap(raw)
	return nil
}

func (m MM7ModelURLMap) MarshalYAML() (any, error) {
	entries, err := m.Entries()
	if err != nil || len(entries) == 0 {
		return nil, err
	}
	return entries, nil
}

// Entries decodes the configured model-to-URL mapping (nil when unset).
func (m MM7ModelURLMap) Entries() (map[string]string, error) {
	trimmed := strings.TrimSpace(string(m))
	if trimmed == "" {
		return nil, nil
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return nil, fmt.Errorf("decode mm7_model_service_urls: %w", err)
	}
	return out, nil
}

// Enabled reports whether the node is configured to work diffusion orders.
func (c DiffusionConfig) Enabled() bool { return strings.TrimSpace(c.ServiceURL) != "" }

// DefaultFinishingPerSlot and DefaultFinishingMaxBytes are the bounds of
// diffusion.release_slot_at_delivery when it sets none.
const (
	DefaultFinishingPerSlot  = 4
	DefaultFinishingMaxBytes = 512 << 20
	maxFinishingPerSlot      = 64
)

// FinishingCapacity is how many dispatch leases may finish off their slot at
// once for a node with slots model slots: 0 when release_slot_at_delivery is
// off.
func (c DiffusionConfig) FinishingCapacity(slots uint32) uint32 {
	if !c.ReleaseSlotAtDelivery || slots == 0 {
		return 0
	}
	per := c.FinishingPerSlot
	if per == 0 {
		per = DefaultFinishingPerSlot
	}
	return per * slots
}

// HeldDeliveryBytes is the memory bound of the held deliveries: 0 when
// release_slot_at_delivery is off.
func (c DiffusionConfig) HeldDeliveryBytes() uint64 {
	if !c.ReleaseSlotAtDelivery {
		return 0
	}
	if c.FinishingMaxBytes == 0 {
		return DefaultFinishingMaxBytes
	}
	return c.FinishingMaxBytes
}

// maxInlineUploadMS keeps a typing error from holding an upload for minutes.
const maxInlineUploadMS = 60_000

// Validate refuses a half-configured diffusion Worker: a node that offered an
// image profile and could not serve the opening of a sampled task would be
// timed out and slashed for it.
func (c DiffusionConfig) Validate() error {
	if c.InlineOutputMaxBytes > dispatch.MaxInlineOutputBytes {
		return fmt.Errorf("diffusion.inline_output_max_bytes must not exceed %d; 0 turns it off", dispatch.MaxInlineOutputBytes)
	}
	if c.InlineUploadMaxMS > maxInlineUploadMS || c.InlineUploadStallMS > maxInlineUploadMS {
		return fmt.Errorf("diffusion.inline_upload_max_ms and inline_upload_stall_ms must not exceed %d; 0 is the default", maxInlineUploadMS)
	}
	if c.FinishingPerSlot > maxFinishingPerSlot {
		return fmt.Errorf("diffusion.finishing_per_slot must not exceed %d; 0 is %d", maxFinishingPerSlot, DefaultFinishingPerSlot)
	}
	if !c.Enabled() {
		return nil
	}
	required := map[string]string{
		"registry_path": c.RegistryPath, "registry_sha256": c.RegistrySHA256, "state_dir": c.StateDir,
	}
	if !c.MM7Loopback {
		required["data_listen"] = c.DataListen
		required["data_public_base_url"] = c.DataPublicBaseURL
	}
	var missing []string
	for name, value := range required {
		if strings.TrimSpace(value) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("diffusion needs %s", strings.Join(missing, ", "))
	}
	if digest := strings.TrimPrefix(c.RegistrySHA256, "0x"); len(digest) != 64 || strings.Trim(strings.ToLower(digest), "0123456789abcdef") != "" {
		return fmt.Errorf("diffusion.registry_sha256 must be 64 hex characters")
	}
	for name, pathVal := range map[string]string{
		"lora_dir":                   c.LoraDir,
		"mm7_loopback_secret_file":   c.MM7LoopbackSecretFile,
		"mm7_bearer_token_file":      c.MM7BearerTokenFile,
		"mm7_lora_catalog_path":      c.MM7LoraCatalogPath,
		"mm7_mtls_ca_file":           c.MM7MTLSCAFile,
		"mm7_mtls_client_cert_file":  c.MM7MTLSClientCertFile,
		"mm7_mtls_client_key_file":   c.MM7MTLSClientKeyFile,
	} {
		if pathVal != "" && (strings.TrimSpace(pathVal) != pathVal || !filepath.IsAbs(pathVal)) {
			return fmt.Errorf("diffusion.%s must be an absolute path, got %q", name, pathVal)
		}
	}
	if c.MM7MaxOpeningBytes < 0 {
		return fmt.Errorf("diffusion.mm7_max_opening_bytes must be non-negative, got %d", c.MM7MaxOpeningBytes)
	}
	if c.MM7MaxStageBundleBytes < 0 {
		return fmt.Errorf("diffusion.mm7_max_stage_bundle_bytes must be non-negative, got %d", c.MM7MaxStageBundleBytes)
	}
	if c.MM7AllowInsecurePlainHTTPForTests && !c.MM7Loopback {
		return fmt.Errorf("diffusion.mm7_allow_insecure_plain_http_for_tests requires diffusion.mm7_loopback")
	}
	mtlsConfigured := strings.TrimSpace(c.MM7MTLSCAFile) != "" ||
		strings.TrimSpace(c.MM7MTLSPubkeyHash) != "" ||
		strings.TrimSpace(c.MM7MTLSClientCertFile) != "" ||
		strings.TrimSpace(c.MM7MTLSClientKeyFile) != "" ||
		strings.TrimSpace(c.MM7MTLSServerName) != ""
	mtlsRequired := c.MM7Loopback && !c.MM7AllowInsecurePlainHTTPForTests
	if mtlsConfigured && !c.MM7Loopback {
		return fmt.Errorf("diffusion.mm7_mtls_* requires diffusion.mm7_loopback")
	}
	if mtlsRequired || mtlsConfigured {
		if strings.TrimSpace(c.MM7MTLSCAFile) == "" ||
			strings.TrimSpace(c.MM7MTLSPubkeyHash) == "" ||
			strings.TrimSpace(c.MM7MTLSClientCertFile) == "" ||
			strings.TrimSpace(c.MM7MTLSClientKeyFile) == "" {
			return fmt.Errorf("diffusion mm7_loopback requires TLS 1.3 mTLS with mm7_mtls_ca_file, mm7_mtls_pubkey_hash, mm7_mtls_client_cert_file, and mm7_mtls_client_key_file")
		}
		normPin := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(c.MM7MTLSPubkeyHash), "sha256:"), "0x"))
		if !hex64.MatchString(normPin) {
			return fmt.Errorf("diffusion.mm7_mtls_pubkey_hash must be 64 hex characters")
		}
	}
	if c.GenerateTimeoutWorkFactor < 0 || c.GenerateTimeoutWorkFactor > 1000 {
		return fmt.Errorf("diffusion.generate_timeout_work_factor must be between 0 (the default, 3) and 1000, got %v", c.GenerateTimeoutWorkFactor)
	}
	urlChecks := map[string]string{"service_url": c.ServiceURL}
	if !c.MM7Loopback || strings.TrimSpace(c.DataPublicBaseURL) != "" {
		urlChecks["data_public_base_url"] = c.DataPublicBaseURL
	}
	for name, value := range urlChecks {
		parsed, err := url.Parse(value)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return fmt.Errorf("diffusion.%s must be an http or https address, got %q", name, value)
		}
	}
	modelURLs, err := c.MM7ModelServiceURLs.Entries()
	if err != nil {
		return fmt.Errorf("diffusion.mm7_model_service_urls: %w", err)
	}
	if !c.MM7Loopback && len(modelURLs) > 0 {
		return fmt.Errorf("diffusion.mm7_model_service_urls requires diffusion.mm7_loopback")
	}
	if c.MM7Loopback {
		svcParsed, _, err := imgvid.ValidateMM7LoopbackURL(c.ServiceURL, c.MM7AllowedCIDRs)
		if err != nil {
			return fmt.Errorf("diffusion.service_url: %w", err)
		}
		if (mtlsRequired || mtlsConfigured) && svcParsed.Scheme != "https" {
			return fmt.Errorf("diffusion.service_url must use https:// when mm7_loopback mTLS is active, got %q", c.ServiceURL)
		}
		keys := make([]string, 0, len(modelURLs))
		for k := range modelURLs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if strings.TrimSpace(k) == "" {
				return fmt.Errorf("diffusion.mm7_model_service_urls must not contain an empty model key")
			}
			mParsed, _, err := imgvid.ValidateMM7LoopbackURL(modelURLs[k], c.MM7AllowedCIDRs)
			if err != nil {
				return fmt.Errorf("diffusion.mm7_model_service_urls[%q]: %w", k, err)
			}
			if (mtlsRequired || mtlsConfigured) && mParsed.Scheme != "https" {
				return fmt.Errorf("diffusion.mm7_model_service_urls[%q] must use https:// when mm7_loopback mTLS is active, got %q", k, modelURLs[k])
			}
		}
	}
	return nil
}

// InventoryConfig is the display-only GPU inventory this node reports to its
// Builders (wire docs/NODE_INVENTORY_REPORT.md). Off by default.
type InventoryConfig struct {
	Enabled bool `yaml:"enabled"`
	// Source is where the GPUs are read from: nvidia_smi (the default) or none.
	Source        string `yaml:"source"`
	NvidiaSMIPath string `yaml:"nvidia_smi_path"`
	// Region is the operator's own ISO 3166-1 alpha-2 code, upper case; empty
	// reports none.
	Region string `yaml:"region"`
	// RefreshIntervalMS is how often the GPUs are read again; 0 means one hour.
	RefreshIntervalMS uint64 `yaml:"refresh_interval_ms"`
	// ValidityBlocks is how long one report is valid; 0 means 1800, the
	// validity a Builder accepts by default. At most 14400, the Builders' cap.
	ValidityBlocks uint64 `yaml:"validity_blocks"`
}

// Inventory sources.
const (
	InventorySourceNvidiaSMI = "nvidia_smi"
	InventorySourceNone      = "none"
)

// MaxInventoryValidityBlocks is the Builders' hard cap on a report's validity.
const MaxInventoryValidityBlocks = 14400

var inventoryRegion = regexp.MustCompile(`^[A-Z]{2}$`)

// AuditOnly reports a node that serves the audit capability and nothing else:
// no model service, no inference, no logprob verification.
func (c *Config) AuditOnly() bool { return c.Verifier.Audit.Enabled && c.Verifier.Audit.Only }

// DiffusionOnly reports a Worker of image and video profiles only: the
// diffusion block is on and no text model service is configured
// (model_management.transport is empty). Such a node builds no model service
// client and declares no logprob verification capability; the ivc worker
// service, not model_service, gates its workload, and a text profile is
// neither offered nor accepted. A node with both a diffusion block and a
// model_management transport is a mixed node and keeps the text node's
// readiness unchanged.
func (c *Config) DiffusionOnly() bool {
	return c.Diffusion.Enabled() && strings.TrimSpace(c.ModelManagement.Transport) == ""
}

// VerifierConfig groups the Verifier duties that need no model service.
type VerifierConfig struct {
	Audit AuditDutyConfig `yaml:"audit"`
}

// AuditDutyConfig is the audit capability: the node takes the anchor audit
// panel rounds the chain assigns to it, hands them to the local Verifier
// program through a spool directory, and commits to and then reveals the
// verdict the program writes there, signed with the node's service key (the
// logprob verification flow, with a verdict on the Worker's proof as the
// result). It needs no engine and no GPU. Off by default.
// CheckerConfig points at the image and video step checker, `ivc`. The
// checker owns the environment class, the weights and the arithmetic; this
// node owns what the chain sees, and the boundary between them is a child
// process. A node that cannot run the checker must not raise its hand for a
// diffusion profile, so leaving this empty is how a node says it does not
// check those models.
type CheckerConfig struct {
	// Program is the checker executable; Args are the arguments that come
	// before the subcommand, for example {"-m", "ivc"} with program python3.
	Program string   `yaml:"program"`
	Args    []string `yaml:"args"`
	// RegistryDir is the checker's registration directory, its --reg. The
	// registry file there is the one whose SHA-256 the manifest pins.
	RegistryDir string `yaml:"registry_dir"`
	// WorkDir holds the checker's command files and this node's own copies of
	// the material it checks. It is read during a round that may be open for
	// many blocks, so it must not be a directory the system clears.
	WorkDir string `yaml:"work_dir"`
	// RegistryFile is the registry file the profile manifest pins and
	// RegistrySHA256 its SHA-256. With both set the node judges a diffusion
	// round itself (it builds the request from this file); without them those
	// rounds are left to the spool program.
	RegistryFile   string `yaml:"registry_file"`
	RegistrySHA256 string `yaml:"registry_sha256"`
	// CheckTimeBaseMS and CheckTimeWorkFactor estimate one check of an order:
	// base + W x 10 ms x factor. A panel member raises its hand only for a
	// round whose estimated check, plus a minute for the material, fits the
	// commit phase, and once drawn it keeps the estimate back from the time it
	// gives the fetch of the material. 0 takes the defaults: 120000 ms, and a
	// factor of 0.25 for image and video (two sampled steps) or 1.0 for
	// speech (the whole order is recomputed). Set them from measured runs on
	// this machine, including any wait for a shared GPU.
	CheckTimeBaseMS     uint64  `yaml:"check_time_base_ms"`
	CheckTimeWorkFactor float64 `yaml:"check_time_work_factor"`
}

// Enabled reports whether the node is configured to run the step checker.
func (c CheckerConfig) Enabled() bool { return strings.TrimSpace(c.Program) != "" }

// Validate refuses a half-configured checker: a node that believed it could
// check a diffusion profile and then could not would raise its hand and miss
// every round it was drawn into.
func (c CheckerConfig) Validate() error {
	if !c.Enabled() {
		return nil
	}
	if strings.TrimSpace(c.RegistryDir) == "" || strings.TrimSpace(c.WorkDir) == "" {
		return fmt.Errorf("verifier.audit.checker needs registry_dir and work_dir")
	}
	if (strings.TrimSpace(c.RegistryFile) == "") != (strings.TrimSpace(c.RegistrySHA256) == "") {
		return fmt.Errorf("verifier.audit.checker needs registry_file and registry_sha256 together")
	}
	if digest := strings.TrimPrefix(c.RegistrySHA256, "0x"); digest != "" && (len(digest) != 64 || strings.Trim(strings.ToLower(digest), "0123456789abcdef") != "") {
		return fmt.Errorf("verifier.audit.checker.registry_sha256 must be 64 hex characters")
	}
	if f := c.CheckTimeWorkFactor; f < 0 || math.IsNaN(f) || math.IsInf(f, 0) || f > 1000 {
		return fmt.Errorf("verifier.audit.checker.check_time_work_factor must be between 0 and 1000")
	}
	return nil
}

type AuditDutyConfig struct {
	Enabled bool `yaml:"enabled"`
	// SpoolDir holds assignments/, votes/ and the ledger of committed rounds
	// (verdicts and their salts). The Verifier program reads the first and
	// writes the second.
	SpoolDir string `yaml:"spool_dir"`
	// PollMS paces the read of the chain's assignments and of the spool; 0 is
	// 10000. Keep it well below the reveal window of a panel round times the
	// block time.
	PollMS uint64 `yaml:"poll_ms"`
	// BlockIntervalMS is the expected block time. The node judges the rounds
	// it checks itself (checker, more_checkers) under a deadline a few blocks
	// before each round's commit deadline, and this turns those heights into
	// wall-clock time. 0 measures it from the chain heights the node reads.
	BlockIntervalMS uint64 `yaml:"block_interval_ms"`
	// LoraCacheBytes bounds the LoRA files a panel member keeps between rounds
	// (content-addressed, least recently used pruned first); 0 is 8 GiB.
	LoraCacheBytes int64 `yaml:"lora_cache_bytes"`
	// MaxOpenPanelDuties is how many panel duties this node holds open at
	// once: rounds the chain assigned to it that it has not committed to yet,
	// plus rounds it raised its hand for that are not drawn yet. At the limit
	// it raises its hand for no further round (a panel is drawn only from the
	// nodes that raised their hand, ADR-0046 decision 1), so it never takes on
	// a round it cannot judge and commit before the commit deadline; a round
	// held back is raised if a place frees before its hand-raise window
	// closes. Not raising a hand is no fault on chain, only a lower response
	// rate. 0 means 1: the node's judge runs one round at a time. Raise it
	// when the checker runs rounds side by side (several lanes or GPUs) and a
	// round is judged well inside its commit window.
	MaxOpenPanelDuties uint32 `yaml:"max_open_panel_duties"`
	// MaxEpochVerifyCapacityUnits bounds per-epoch verification work units so
	// PanelCapacity enforces ADR-0047's 60% in-flight hand-raise admission gate
	// (dispatch.ShouldVerifierHandraise). 0 takes auditduty.DefaultMaxEpochVerifyCapacityUnits (100,000).
	MaxEpochVerifyCapacityUnits uint64 `yaml:"max_epoch_verify_capacity_units"`
	// NodeHomes are additional chain node home directories to check for a
	// block producer's key material. The node refuses to start with the audit
	// capability on a machine where any is found.
	NodeHomes []string `yaml:"node_homes"`
	// Checker configures the image and video step checker. With it set the
	// node judges a diffusion audit itself instead of waiting for a program to
	// write the verdict; without it those rounds are left to the spool like
	// every other kind.
	Checker CheckerConfig `yaml:"checker"`
	// MoreCheckers are further checker programs, each with its own registry
	// (a speech checker next to the image and video one). Every one needs
	// program, registry_dir, work_dir, registry_file and registry_sha256, and
	// they are used only together with checker. A round is judged by the one
	// whose registry holds the profile's registration hash.
	MoreCheckers []CheckerConfig `yaml:"more_checkers"`
	// Only makes the node an audit-only Verifier: it has no model service, its
	// support declaration carries audit_capability alone, and it serves no
	// inference and no logprob verification. local_identity.model_service_id
	// and model_management are not needed.
	Only bool `yaml:"only"`
	// SubmitVotes is retired. It made the node broadcast the plain panel vote,
	// a message the chain now refuses in every case; a panel verdict is
	// committed and revealed by this node itself whenever the audit capability
	// is on. A configuration that still sets it is refused.
	SubmitVotes bool `yaml:"submit_votes"`
}

// DefaultHandraiseRootHistory bounds HeldRootDigests per Builder. It is a
// local value, not a protocol parameter.
const DefaultHandraiseRootHistory = 64

// DispatchConfig is the Phase 1 direct-dispatch configuration (CD §15.1).
// The 参数表 values (heartbeat_ms, ttl_ms, min_change_interval_ms,
// evidence_retention_blocks) and the stream liveness settings have no
// built-in default (CD §15.3); real mode requires the whole block.
type DispatchConfig struct {
	// Builders are the Builder operators this node keeps a standing
	// handraise and one DispatchStream with (dispatch_builders[]). Endpoint
	// and TLS pin come from each one's on-chain descriptor only (CD §4.2.2).
	Builders []string `yaml:"builders"`
	// RetiringBuilders are being removed (CD §15.3): one withdrawal (zero free
	// slots), offers refused NO_CAPACITY, the stream closed once none of
	// their accepted tickets holds a duty. Disjoint from Builders.
	RetiringBuilders []string `yaml:"retiring_builders"`
	// EvidenceRetentionBlocks is dispatch_evidence_retention_blocks: how long
	// handraise roots, inclusion proofs and the handraises they prove are kept.
	EvidenceRetentionBlocks uint64          `yaml:"evidence_retention_blocks"`
	Handraise               HandraiseConfig `yaml:"handraise"`
	// MinPriceBid is the local min_price_bid per profile, keyed
	// "<model_id hex>@<profile_version>" (CD §15.2, §5.1 H4). Real mode
	// requires one above zero for every supported profile (CD §15.3).
	MinPriceBid map[string]uint64 `yaml:"min_price_bid"`
	// MaxOutputTokens is the largest generation_params.max_output_tokens this
	// node takes an offer for; 0 sets no local limit. Set it below the context
	// length the model service actually runs with (vLLM --max-model-len) when
	// that is smaller than what the registered model allows: an order above
	// it is refused NO_CAPACITY at the offer instead of being accepted and
	// then failing at the engine.
	MaxOutputTokens uint64 `yaml:"max_output_tokens"`
	// MaxInputBytes is the largest input_size_bytes this node takes an offer
	// for; 0 leaves the built-in ceiling (64 MiB), and a larger value is
	// capped at it. Set it when the model service's context is shorter than
	// the registered model's: an order whose prompt does not fit is refused by
	// the engine after acceptance, which ends the task in a Worker timeout.
	// The order carries the size of the input in bytes, not in tokens, and
	// this node does not tokenize at the offer, so the bound is in bytes: a
	// prompt of N bytes is at most N tokens plus the chat template, and
	// usually three to four times fewer. A bound low enough to be certain
	// refuses prompts the engine could serve; one sized on the usual ratio
	// leaves the rare dense prompt to fail at the engine (stopped at once,
	// slot returned).
	MaxInputBytes uint64 `yaml:"max_input_bytes"`
	// OfferInputCheckOff answers image, video and speech offers without first
	// reading the order's input from the Builder and checking it against this
	// node's input rules and its step checker's (wire PHASE1_CONTRACT
	// "Offer-stage input read"). Off by default: the check lets the node
	// refuse such an input INVALID_TICKET, which no one counts, instead of
	// accepting it and timing out on it.
	OfferInputCheckOff bool `yaml:"offer_input_check_off"`
	// InlineInputMaxBytes is the largest order input this node takes inline
	// in a dispatch offer (wire DispatchOfferV1.inline_input), so that a text
	// order starts without a separate input read. 0, the default, takes
	// none: the node declares nothing and Builders send it offers as before.
	// A positive value is declared to every Builder on the dispatch stream
	// call; a Builder then sends inline input up to that many bytes, for
	// text orders (TEXT_GENERATION, CHAT) only. The recommended value is
	// 262144 (256 KiB); the protocol ceiling is 524288. It does not change
	// the size of the frames this node reads: an inline offer fits the one
	// frame bound of the stream (1 MiB). Inline input that is above this
	// bound, or that comes with another kind of order, is not used.
	InlineInputMaxBytes uint64 `yaml:"inline_input_max_bytes"`
	// AsyncInlineInputCommit commits an inline offer's input on its own
	// goroutine once the accept is on the stream, so the stream loop takes the
	// next offer without waiting for the input's file and WAL syncs. Off by
	// default: measured on the D8 test box it shortened the gap between the
	// accepts of a burst but started each inference later (the commit then
	// queues for the work lock), which costs the first token at concurrency 1,
	// and it did not fix the concurrency-16 accept timeouts. Kept for further
	// experiments.
	AsyncInlineInputCommit bool `yaml:"async_inline_input_commit"`
	// AnchorMaxSequenceTokens is, for a Profile that requires the anchor
	// commitment, the longest sequence (prompt plus generated tokens) of an
	// order this node takes; 0 sets no limit. An audit opening grows with the
	// sequence and is bounded by the chain and by the validators; an honest
	// task whose opening is above the bound cannot be opened and is slashed
	// for the timeout, so set this to the sequence length whose opening still
	// fits, as measured on this deployment's engine. The order is compared by
	// the largest sequence it allows: ceil(input_size_bytes /
	// anchor_input_bytes_per_token) + max_output_tokens. The anchor sidecar
	// may publish the same limit as "opening_max_rows" (rows = prompt + generated tokens - 1) in its admission signal; the
	// smaller of the two binds, and with neither known every order of such a
	// Profile is refused.
	AnchorMaxSequenceTokens uint64 `yaml:"anchor_max_sequence_tokens"`
	// AnchorInputBytesPerToken is the bytes one prompt token is assumed to
	// take in that comparison; 0 is 1, the bound that is certain.
	AnchorInputBytesPerToken uint64 `yaml:"anchor_input_bytes_per_token"`
	// HonourChainPause makes the node ask the chain whether dispatch to it is
	// paused (a late submission is pending, the bond is unbonding, the node
	// is jailed) and, while it is, withdraw the standing handraise and refuse
	// offers with the reason dispatch_paused; both resume when the chain
	// clears the pause. It also logs when the period's order quota is used
	// up. Off by default; on a chain without the query it changes nothing.
	HonourChainPause bool `yaml:"honour_chain_pause"`
	// ChainPauseRefreshMS is how old the chain's answer may be; 0 is 5000.
	ChainPauseRefreshMS uint64               `yaml:"chain_pause_refresh_ms"`
	Stream              DispatchStreamConfig `yaml:"stream"`
	// ReceiptRescueMarginBlocks: blocks before infer_deadline_height an
	// unaccepted receipt is self-submitted (CD §8.5, S5 Q11).
	ReceiptRescueMarginBlocks uint64                 `yaml:"receipt_rescue_margin_blocks"`
	Omission                  DispatchOmissionConfig `yaml:"omission"`
	AnchorAdmission           AnchorAdmissionConfig  `yaml:"anchor_admission"`
	IntakeGate                IntakeGateConfig       `yaml:"intake_gate"`
}

// DefaultIntakeGateMaxAgeS is how old the intake signal may be before it
// counts as absent. The reference probe (deploy/hybrid-gate) rewrites the
// signal every 2 s: seven late or lost writes are ridden out, and a probe
// that wrote "accept" and then died stops admitting within 15 s.
const DefaultIntakeGateMaxAgeS = 15

// IntakeGateConfig is the node-wide intake gate: an operator-side probe says
// in File whether this node may take new orders now (for a GPU shared with
// traffic that does not come through the network). While the signal says no,
// is missing, unreadable or older than MaxAgeS, the node drains: it withdraws
// its standing handraise and refuses offers NO_CAPACITY. Accepted orders,
// audit material and Verifier duty are not affected. Unset, there is no gate.
type IntakeGateConfig struct {
	// File is the probe's signal: a JSON object
	// {"accept": bool, "reason": string, "updated": unix seconds}. It is read
	// at every offer and handraise pass, so a change needs no restart.
	File string `yaml:"file"`
	// MaxAgeS bounds the age of "updated"; 0 takes DefaultIntakeGateMaxAgeS.
	// Keep it at three or more of the probe's write periods. Its upper bound
	// is what a dead probe may cost: for up to MaxAgeS the node goes on
	// admitting on the last "accept".
	MaxAgeS uint64 `yaml:"max_age_s"`
}

// Enabled reports whether the gate is configured.
func (g IntakeGateConfig) Enabled() bool { return strings.TrimSpace(g.File) != "" }

// MaxAge is the oldest signal the gate still trusts.
func (g IntakeGateConfig) MaxAge() time.Duration {
	if g.MaxAgeS == 0 {
		return DefaultIntakeGateMaxAgeS * time.Second
	}
	return time.Duration(g.MaxAgeS) * time.Second
}

// DefaultAnchorAdmissionMaxAgeS is how old the anchor sidecar's admission
// signal may be before it counts as absent. It is three write periods of the
// anchor sidecar, which rewrites the signal every 15 s from a thread of its
// own: two late or lost writes are ridden out without closing the gate, and
// a sidecar that wrote "accept" and then died stops admitting within 45 s,
// well inside the minutes one opening takes.
const DefaultAnchorAdmissionMaxAgeS = 45

// maxAnchorAdmissionMaxAgeS is one day: a signal older than that says nothing
// about a sidecar whose deadlines are counted in blocks.
const maxAnchorAdmissionMaxAgeS = 86400

// AnchorAdmissionConfig is the ADR-0040 audit admission gate. A Worker that
// serves a Profile requiring WORKER_ANCHOR_OPENING owes the chain an opening
// (and a proof) for every sampled task, by a deadline; its anchor sidecar
// knows how many such obligations it can still discharge and says so in File.
// While the signal says no, is missing, unreadable or older than MaxAgeS, the
// node takes no new task under such a Profile. Unset, there is no gate.
type AnchorAdmissionConfig struct {
	// File is the sidecar's signal: a JSON object
	// {"accept": bool, "reason": string, "updated": unix seconds}.
	File string `yaml:"file"`
	// MaxAgeS bounds the age of "updated"; 0 takes
	// DefaultAnchorAdmissionMaxAgeS. Keep it at three or more of the
	// sidecar's write periods: at one period every late write closes the
	// gate, and each closing withdraws the standing handraise. Its upper
	// bound is what a dead sidecar may cost: for up to MaxAgeS the node goes
	// on admitting on the last "accept".
	MaxAgeS uint64 `yaml:"max_age_s"`
	// ReserveTTLS bounds how long an audit slot is held for a ticket the
	// sidecar never lists as seen (slot signals only); 0 takes
	// DefaultAnchorAdmissionReserveTTLS. It must cover the longest time from
	// accepting an offer to the sidecar listing the task as seen (the claim,
	// the inference, the receipt, its commitment on chain, and one write of
	// the signal), or a task still in flight would stop being counted and the
	// node would take more tasks than the sidecar granted. It may not be
	// below max_age_s.
	ReserveTTLS uint64 `yaml:"reserve_ttl_s"`
}

// DefaultAnchorAdmissionReserveTTLS is the safety net under a slot that was
// never given back.
const DefaultAnchorAdmissionReserveTTLS = 1800

// ReserveTTL is how long a slot is held at most.
func (a AnchorAdmissionConfig) ReserveTTL() time.Duration {
	if a.ReserveTTLS == 0 {
		return DefaultAnchorAdmissionReserveTTLS * time.Second
	}
	return time.Duration(a.ReserveTTLS) * time.Second
}

// Enabled reports whether the gate is configured.
func (a AnchorAdmissionConfig) Enabled() bool { return strings.TrimSpace(a.File) != "" }

// MaxAge is the oldest signal the gate still trusts.
func (a AnchorAdmissionConfig) MaxAge() time.Duration {
	if a.MaxAgeS == 0 {
		return DefaultAnchorAdmissionMaxAgeS * time.Second
	}
	return time.Duration(a.MaxAgeS) * time.Second
}

// DispatchStreamConfig times every Builder's DispatchStream (CD §4.2.0
// "送达"). Keepalive period and tolerated misses are deployment settings with
// no built-in default; the handler timeout and reconnect backoff are local.
type DispatchStreamConfig struct {
	KeepaliveMS uint64 `yaml:"keepalive_ms"`
	MaxMissed   int    `yaml:"max_missed"`
	// HandlerTimeoutMS bounds one frame Handler; 0 is half the keepalive
	// period. It must stay below one keepalive period so a Builder probing
	// at the same period misses at most one answer while a Handler runs.
	HandlerTimeoutMS uint64 `yaml:"handler_timeout_ms"`
	// ReconnectMinMS / ReconnectMaxMS bound the exponential reconnect
	// backoff; 0 takes 200ms / 30s.
	ReconnectMinMS uint64 `yaml:"reconnect_min_ms"`
	ReconnectMaxMS uint64 `yaml:"reconnect_max_ms"`
}

// DispatchOmissionConfig paces omission challenges (CD §8.7, S8 Q6).
type DispatchOmissionConfig struct {
	RosterGraceBlocks     uint64 `yaml:"roster_grace_blocks"`
	ChallengeMarginBlocks uint64 `yaml:"challenge_margin_blocks"`
}

// Enabled reports whether this node runs Phase 1 dispatch at all.
func (d DispatchConfig) Enabled() bool { return len(d.Builders)+len(d.RetiringBuilders) > 0 }

// AllBuilders is Builders and RetiringBuilders, sorted.
func (d DispatchConfig) AllBuilders() []string {
	out := append(append([]string(nil), d.Builders...), d.RetiringBuilders...)
	sort.Strings(out)
	return out
}

// Keepalive is the keepalive probe period.
func (s DispatchStreamConfig) Keepalive() time.Duration {
	return time.Duration(s.KeepaliveMS) * time.Millisecond
}

// HandlerTimeout bounds one frame Handler; unset, half the keepalive period.
func (s DispatchStreamConfig) HandlerTimeout() time.Duration {
	if s.HandlerTimeoutMS != 0 {
		return time.Duration(s.HandlerTimeoutMS) * time.Millisecond
	}
	return s.Keepalive() / 2
}

// ReconnectMin is the configured lower reconnect backoff bound; 0 is unset.
func (s DispatchStreamConfig) ReconnectMin() time.Duration {
	return time.Duration(s.ReconnectMinMS) * time.Millisecond
}

// ReconnectMax is the configured upper reconnect backoff bound; 0 is unset.
func (s DispatchStreamConfig) ReconnectMax() time.Duration {
	return time.Duration(s.ReconnectMaxMS) * time.Millisecond
}

// HandraiseConfig times the standing handraise (CD §4.2.0).
type HandraiseConfig struct {
	HeartbeatMS         uint64 `yaml:"heartbeat_ms"`
	TTLMS               uint64 `yaml:"ttl_ms"`
	MinChangeIntervalMS uint64 `yaml:"min_change_interval_ms"`
	// RootHistory is how many of each Builder's newest roots HeldRootDigests
	// answers from. Retention on disk is EvidenceRetentionBlocks.
	RootHistory int `yaml:"root_history"`
	// ChainFactsMaxAgeBlocks lets a pass that only holds or shrinks the offer
	// reuse the gates' chain facts (service key, node, bond, member, support
	// scopes, Builder VRF keys) up to this many blocks old instead of reading
	// them at every new height. A pass that would offer more, re-offer after
	// a withdrawal, or keep an offer alive (heartbeat, expiring, resend) still
	// reads them at its height, and a handraise signed on reused facts keeps
	// the expiry of the one it replaces. Keep it below one heartbeat's worth
	// of blocks (heartbeat_ms / block interval): facts older than that are
	// older than any live offer was decided on. 0 or 1: read at every height,
	// as before; at most 64.
	ChainFactsMaxAgeBlocks uint64 `yaml:"chain_facts_max_age_blocks"`
}

// MinPriceBidKey is the dispatch.min_price_bid key of one profile.
func MinPriceBidKey(modelID string, profileVersion uint32) string {
	return modelID + "@" + strconv.FormatUint(uint64(profileVersion), 10)
}

func parseMinPriceBidKey(key string) error {
	modelID, version, ok := strings.Cut(key, "@")
	parsed, err := strconv.ParseUint(version, 10, 32)
	if !ok || !identity.ValidModelIDHex(modelID) || err != nil || parsed == 0 || strconv.FormatUint(parsed, 10) != version {
		return fmt.Errorf("must be <64 lowercase hex model_id>@<profile_version>")
	}
	return nil
}

// maxDurationMS is the largest millisecond count a time.Duration holds.
const maxDurationMS = uint64(math.MaxInt64 / int64(time.Millisecond))

// problems validates the block. It fills nothing: root_history's default
// comes from defaults(), and 0 (a Config built without it) means the
// consumer's default. The four shared timings are all-or-nothing.
func (d DispatchConfig) problems() []string {
	var problems []string
	if d.Handraise.RootHistory < 0 || d.Handraise.RootHistory > 4096 {
		problems = append(problems, "dispatch.handraise.root_history must be 0 (default) or 1–4096")
	}
	if d.Handraise.ChainFactsMaxAgeBlocks > 64 {
		problems = append(problems, "dispatch.handraise.chain_facts_max_age_blocks must be at most 64")
	}
	if d.AnchorAdmission.MaxAgeS > maxAnchorAdmissionMaxAgeS {
		problems = append(problems, fmt.Sprintf("dispatch.anchor_admission.max_age_s must be at most %d", maxAnchorAdmissionMaxAgeS))
	}
	if d.IntakeGate.MaxAgeS > maxAnchorAdmissionMaxAgeS {
		problems = append(problems, fmt.Sprintf("dispatch.intake_gate.max_age_s must be at most %d", maxAnchorAdmissionMaxAgeS))
	}
	if d.AnchorAdmission.ReserveTTLS > maxAnchorAdmissionMaxAgeS {
		problems = append(problems, fmt.Sprintf("dispatch.anchor_admission.reserve_ttl_s must be at most %d", maxAnchorAdmissionMaxAgeS))
	} else if ttl, age := d.AnchorAdmission.ReserveTTL(), d.AnchorAdmission.MaxAge(); ttl < age {
		problems = append(problems, fmt.Sprintf("dispatch.anchor_admission.reserve_ttl_s (%.0f) must be at least max_age_s (%.0f): a slot released before the sidecar can list its task lets the node take more tasks than the sidecar granted",
			ttl.Seconds(), age.Seconds()))
	}
	keys := make([]string, 0, len(d.MinPriceBid))
	for key := range d.MinPriceBid {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if err := parseMinPriceBidKey(key); err != nil {
			problems = append(problems, fmt.Sprintf("dispatch.min_price_bid key %q %v", key, err))
		}
		if d.MinPriceBid[key] == 0 {
			problems = append(problems, fmt.Sprintf("dispatch.min_price_bid[%q] must be greater than zero", key))
		}
	}
	h := d.Handraise
	timings := []struct {
		field string
		value uint64
	}{
		{"dispatch.evidence_retention_blocks", d.EvidenceRetentionBlocks},
		{"dispatch.handraise.heartbeat_ms", h.HeartbeatMS},
		{"dispatch.handraise.ttl_ms", h.TTLMS},
		{"dispatch.handraise.min_change_interval_ms", h.MinChangeIntervalMS},
	}
	configured := false
	for _, f := range timings {
		configured = configured || f.value != 0
	}
	if !configured {
		return problems
	}
	for _, f := range timings {
		if f.value == 0 {
			problems = append(problems, f.field+" is required once any dispatch handraise timing is set (参数表; no built-in default)")
		}
	}
	for _, f := range timings[1:] {
		if f.value > maxDurationMS {
			problems = append(problems, fmt.Sprintf("%s is too large (at most %d)", f.field, maxDurationMS))
		}
	}
	if h.HeartbeatMS != 0 && h.TTLMS != 0 && h.HeartbeatMS >= h.TTLMS {
		problems = append(problems, "dispatch.handraise.heartbeat_ms must be less than dispatch.handraise.ttl_ms (cortex 详细设计 §15.1)")
	}
	return problems
}

// dispatchProblems adds the S9 rules to DispatchConfig.problems: with any
// Builder configured every setting is required, and real mode requires the
// block and a price for every supported profile.
func (c *Config) dispatchProblems() []string {
	d := c.Dispatch
	problems := d.problems()
	if !d.Enabled() {
		if c.Mode == ModeReal {
			problems = append(problems, "dispatch.builders must list at least one Builder operator in real mode (cortex 详细设计 §15.1)")
		}
		return problems
	}
	seen := map[string]string{}
	for _, list := range []struct {
		field string
		addrs []string
	}{{"dispatch.builders", d.Builders}, {"dispatch.retiring_builders", d.RetiringBuilders}} {
		for _, a := range list.addrs {
			if _, err := dispatch.AddressBytes(a); err != nil {
				problems = append(problems, fmt.Sprintf("%s entry %q is not a bech32 operator address: %v", list.field, a, err))
			}
			if prev, dup := seen[a]; dup {
				problems = append(problems, fmt.Sprintf("%s lists %s, already in %s", list.field, a, prev))
			}
			seen[a] = list.field
		}
	}
	if len(d.Builders) == 0 {
		problems = append(problems, "dispatch.builders must keep at least one Builder that is not being retired")
	}
	if d.EvidenceRetentionBlocks == 0 {
		problems = append(problems, "dispatch.evidence_retention_blocks and dispatch.handraise.{heartbeat_ms,ttl_ms,min_change_interval_ms} are required when dispatch.builders is set (参数表; no built-in default)")
	}
	s := d.Stream
	switch {
	case s.KeepaliveMS == 0:
		problems = append(problems, "dispatch.stream.keepalive_ms is required when dispatch.builders is set (deployment setting; no built-in default)")
	case s.KeepaliveMS > maxDurationMS:
		problems = append(problems, fmt.Sprintf("dispatch.stream.keepalive_ms is too large (at most %d)", maxDurationMS))
	case s.HandlerTimeoutMS >= s.KeepaliveMS:
		problems = append(problems, "dispatch.stream.handler_timeout_ms must be below dispatch.stream.keepalive_ms: a Handler blocks the stream loop, and a Builder probing at that period must still be answered")
	}
	if s.MaxMissed < 1 {
		problems = append(problems, "dispatch.stream.max_missed must be at least 1 (deployment setting; no built-in default)")
	}
	if d.InlineInputMaxBytes > dispatch.MaxInlineInputBytes {
		problems = append(problems, fmt.Sprintf("dispatch.inline_input_max_bytes must not exceed %d (the protocol ceiling of inline offer input); 0 turns it off", dispatch.MaxInlineInputBytes))
	}
	if s.ReconnectMaxMS != 0 && s.ReconnectMinMS > s.ReconnectMaxMS {
		problems = append(problems, "dispatch.stream.reconnect_min_ms must not exceed dispatch.stream.reconnect_max_ms")
	}
	if s.ReconnectMinMS > maxDurationMS || s.ReconnectMaxMS > maxDurationMS {
		problems = append(problems, fmt.Sprintf("dispatch.stream reconnect bounds are too large (at most %d)", maxDurationMS))
	}
	if c.ModelManagement.MaxConcurrency == 0 && !c.AuditOnly() {
		problems = append(problems, "model_management.max_concurrency must be greater than zero when dispatch.builders is set: it is the standing handraise capacity")
	}
	// Without tx.enabled the node has no direct transaction path: claims,
	// receipt rescues and omission challenges are not submitted, and the rest
	// of dispatch still runs
	// (TestValidateAcceptsARealModeNodeWithoutADirectTransactionPath).
	if c.Tx.Enabled {
		if d.ReceiptRescueMarginBlocks == 0 {
			problems = append(problems, "dispatch.receipt_rescue_margin_blocks is required with tx.enabled (cortex 详细设计 §8.5; no built-in default)")
		}
		if d.Omission.RosterGraceBlocks == 0 || d.Omission.ChallengeMarginBlocks == 0 {
			problems = append(problems, "dispatch.omission.roster_grace_blocks and dispatch.omission.challenge_margin_blocks are required with tx.enabled (no built-in default)")
		}
	}
	if c.Mode == ModeReal {
		if profiles, err := c.LocalIdentity.ModelProfiles(); err == nil {
			for _, p := range profiles {
				if key := MinPriceBidKey(p.ModelID, p.ProfileVersion); d.MinPriceBid[key] == 0 {
					problems = append(problems, fmt.Sprintf("dispatch.min_price_bid[%q] is required in real mode: production prices every supported profile above zero (cortex 详细设计 §15.3)", key))
				}
			}
		}
	}
	return problems
}

// ModelManifestConfig says where a node obtains the full manifest of a model
// profile registered by another operator. Such a manifest is fetched and
// verified against the chain before the node serves the model.
type ModelManifestConfig struct {
	// CacheDir holds verified manifests so a restart does not fetch again.
	// Empty means a "manifests" directory beside store.path.
	CacheDir string `yaml:"cache_dir"`
	// IPFSGateway fetches ipfs:// manifest URIs: an https URL, or http on a
	// loopback host. Empty means ipfs:// URIs are not fetched; there is no
	// default public gateway.
	IPFSGateway string `yaml:"ipfs_gateway"`
	// Mirrors are https base URLs serving manifests at
	// <mirror>/<manifest_hash hex>, tried after the profile's manifest_uri.
	Mirrors []string `yaml:"mirrors"`
	// HFHubCache is the Hugging Face hub cache the local engine downloaded its
	// models into. A Worker reads each profile's pinned tokenizer.json from
	// the snapshot of the manifest's source revision there, accepting only
	// bytes that hash to the manifest's digest, and builds committed outputs
	// from its vocabulary. Empty means $HF_HUB_CACHE, else $HF_HOME/hub, else
	// ~/.cache/huggingface/hub. A copy placed in cache_dir as
	// <sha256 hex>.tokenizer.json is read first. Set it whenever cortexd and
	// vLLM run as different users or in different containers: the defaults
	// then point at cortexd's own home, the profile serves without its
	// vocabulary, and the readiness snapshot reports its tokenizer as
	// missing.
	HFHubCache string `yaml:"hf_hub_cache"`
}

// HFHubCacheDir is model_manifest.hf_hub_cache, or the directory
// huggingface_hub itself defaults to when it is empty: $HF_HUB_CACHE, then
// $HF_HOME/hub, then ~/.cache/huggingface/hub. It returns "" when none of
// those can be resolved.
func (c Config) HFHubCacheDir() string {
	if dir := strings.TrimSpace(c.ModelManifest.HFHubCache); dir != "" {
		return dir
	}
	if dir := strings.TrimSpace(os.Getenv("HF_HUB_CACHE")); dir != "" {
		return dir
	}
	if dir := strings.TrimSpace(os.Getenv("HF_HOME")); dir != "" {
		return filepath.Join(dir, "hub")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".cache", "huggingface", "hub")
	}
	return ""
}

// ManifestCacheDir is model_manifest.cache_dir, or a "manifests" directory beside the store
// when it is empty.
func (c Config) ManifestCacheDir() string {
	if dir := strings.TrimSpace(c.ModelManifest.CacheDir); dir != "" {
		return dir
	}
	if c.Store.Path == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(filepath.Clean(c.Store.Path)), "manifests")
}

type AdminConfig struct {
	UDSPath string `yaml:"uds_path"`
}

type ModelManagementConfig struct {
	Endpoint  string `yaml:"endpoint"`
	Transport string `yaml:"transport"`
	// TLS is the encryption setting for the grpc transport to the model service
	// (deployment security baseline): the model service uses a self-signed certificate,
	// and this names either the certificate / CA file or the public key fingerprint.
	// Real mode refuses to start when the service is on another host and neither is
	// given; a loopback address may be plaintext.
	TLS ModelServiceTLSConfig `yaml:"tls"`
	// MaxConcurrency is how many inference requests the backing model service
	// can hold at once. Handraise capacity is derived from it, so there is no
	// safe default: guessing high overcommits the node to tasks it cannot
	// serve. vLLM does not publish its scheduler limit (--max-num-seqs) on any
	// endpoint, so the operator has to state it. Required for transport local.
	MaxConcurrency uint32 `yaml:"max_concurrency"`
	// InferTimeoutMs bounds how long a single /v1/completions call may take for
	// Infer or Verify. vLLM time depends on model size, max_new_tokens, and
	// queue depth; operators should raise this only after load testing.
	InferTimeoutMs uint32 `yaml:"infer_timeout_ms"`
	// ProbeTimeoutMs bounds /health, /v1/models, and /metrics probes. It should
	// stay short so readiness decisions do not stall on a stuck vLLM.
	ProbeTimeoutMs uint32 `yaml:"probe_timeout_ms"`
	// IdleConnTimeoutMs bounds how long pooled HTTP keep-alive connections to
	// the local engine sit idle before being evicted. Zero uses the model
	// service default (4 s, strictly below uvicorn/vLLM's default 5 s keep-alive).
	IdleConnTimeoutMs uint32 `yaml:"idle_conn_timeout_ms"`
	// APIKeyFile names a file holding the bearer key the local transport sends
	// to the engine (vLLM --api-key), for an engine that is shared with other
	// clients and so requires one. The file is read once at startup and its
	// surrounding whitespace is dropped; empty means the engine needs no key
	// and the placeholder "EMPTY" is sent. The key itself never goes in this
	// file, so it can stay with whoever rotates it.
	APIKeyFile string `yaml:"api_key_file"`
	// AnchorCommitTimeoutMs bounds how long a Worker waits, after the
	// generation has ended, for the engine's anchor sidecar to serve the
	// ADR-0040 AnchorCommitV1 of a task whose Profile requires
	// WORKER_ANCHOR_OPENING. It is separate from InferTimeoutMs and from the
	// max_output_duration grace. Zero means the model service default (120 s).
	AnchorCommitTimeoutMs uint32 `yaml:"anchor_commit_timeout_ms"`
	// AnchorSeedRule binds the sampling seed of every generation under a
	// Profile requiring WORKER_ANCHOR_OPENING to the task: "" (the default)
	// leaves such a generation sampled like any other, with the order's seed;
	// AnchorSeedRuleV2 makes the engine derive the seed from (chain id, task
	// id, order seed). It belongs with the chain's content verdict track
	// (anchor_content_verdict_window_blocks > 0), which the node cannot read
	// where it generates, and a fleet cannot switch at the same instant as
	// the chain. Turn it on on every Worker before the change that turns the
	// track on takes effect. Early costs little: a user's seed stops
	// reproducing on such orders, nothing on chain changes. Late slashes:
	// with the track on, validators recompute the derived seed and reject a
	// sampled order generated with any other. On, the engine must declare
	// the rule or the Profile is not offered.
	AnchorSeedRule string `yaml:"anchor_seed_rule"`
	// RelaxedTailSelfCheck selects the comparison a Worker runs between its
	// committed output and the engine's /detokenize of the committed ids
	// before it publishes. Off (the default) it is the byte equality every
	// Verifier required before D5, so no Verifier, upgraded or not, can
	// fault what the Worker publishes. On it also accepts a generation cut
	// inside a character whose partial last character was withheld rather
	// than committed as U+FFFD -- the D5 truncation-tail rule Verifiers now
	// apply. A Verifier still on the old rule faults such an output
	// (WORKER_EVIDENCE_FAULT), so turn this on only after every Verifier has
	// been upgraded. Off costs: such an honest generation is refused by the
	// Worker itself (the task fails, nothing is published), which happens
	// only when the output was not built from the profile's tokenizer
	// vocabulary -- the raw-text path, or a chat output on a profile whose
	// tokenizer is not loaded -- and the generation stopped at
	// max_output_tokens or max_output_duration inside a multi-byte
	// character.
	RelaxedTailSelfCheck bool `yaml:"relaxed_tail_selfcheck"`
	// Local operator configuration sanity-check & capability settings for the backing engine (C-S2):
	// ModelName / BackendModelID / ServedModelWeights feed ValidateLocalModelAliasConfigSanityCheck
	// (catching accidental local YAML mapping of *-FP8 / BF16 / 27B labels to 4-bit or smaller checkpoints),
	// and QuantSphere / KVCacheDtype / EngineLaunchArgs feed CheckLocalBF16KVCacheConfig
	// (catching omitted/auto or fp8 KV cache flags in local YAML on lossless tiers).
	ModelName              string            `yaml:"model_name"`
	BackendModelID         string            `yaml:"backend_model_id"`
	QuantSphere            string            `yaml:"quant_sphere"`
	KVCacheDtype           string            `yaml:"kv_cache_dtype"`
	EngineLaunchArgs       []string          `yaml:"engine_launch_args"`
	EnvClassID             string            `yaml:"env_class_id"`
	TPSize                 int               `yaml:"tp_size"`
	FP32AllGatherReduction bool              `yaml:"fp32_all_gather_reduction"`
	ServedModelWeights     map[string]string `yaml:"served_model_weights"`
	QuantSpheres           []string          `yaml:"quant_spheres"`
	Tracks                 []string          `yaml:"tracks"`
}

// AnchorSeedRuleV2 is the one value of model_management.anchor_seed_rule
// besides "".
const AnchorSeedRuleV2 = "seed-v2"

// InferTimeout returns the inference timeout as a time.Duration. A value of
// zero means "use the model service default".
func (m ModelManagementConfig) InferTimeout() time.Duration {
	return time.Duration(m.InferTimeoutMs) * time.Millisecond
}

// AnchorCommitTimeout returns the anchor commitment window as a
// time.Duration. A value of zero means "use the model service default".
func (m ModelManagementConfig) AnchorCommitTimeout() time.Duration {
	return time.Duration(m.AnchorCommitTimeoutMs) * time.Millisecond
}

// ProbeTimeout returns the probe timeout as a time.Duration. A value of zero
// means "use the model service default".
func (m ModelManagementConfig) ProbeTimeout() time.Duration {
	return time.Duration(m.ProbeTimeoutMs) * time.Millisecond
}

// IdleConnTimeout returns the engine HTTP connection-pool idle timeout as a
// time.Duration. Zero means "use the model service default (4 s)".
func (m ModelManagementConfig) IdleConnTimeout() time.Duration {
	return time.Duration(m.IdleConnTimeoutMs) * time.Millisecond
}

type NodeConfig struct {
	RPCEndpoint  string `yaml:"rpc_endpoint"`
	RESTEndpoint string `yaml:"rest_endpoint"`
	// GRPCEndpoint, when set, is the node's Cosmos SDK gRPC server
	// (grpcs://host:port, or grpc://host:port on loopback). Keeper state
	// reads then go there instead of CometBFT /abci_query and /abci_info,
	// which share the ABCI lock with block execution on the node; a read that
	// gets no gRPC answer falls back to rpc_endpoint. Block and event reads
	// stay on rpc_endpoint. Empty keeps every read on rpc_endpoint.
	GRPCEndpoint string `yaml:"grpc_endpoint"`
	// TLS names the chain node's certificate for a node that serves a
	// self-signed one: either the certificate / CA file or the public key
	// fingerprint. It applies to every connection to rpc_endpoint,
	// rest_endpoint and grpc_endpoint, which must then all use TLS. Left
	// empty, those connections verify against the system root CAs.
	TLS NodeTLSConfig `yaml:"tls"`
	// Backups are other nodes of the same chain, in order of preference. With
	// any set, the node above is left when it stops answering or falls more
	// than SwitchLagBlocks behind the best of them, and used again once it has
	// kept up for ReturnAfterMS. One node serves everything at any moment.
	Backups         []NodeBackupConfig `yaml:"backups"`
	SwitchLagBlocks uint64             `yaml:"switch_lag_blocks"`
	ReturnAfterMS   uint64             `yaml:"return_after_ms"`
}

// NodeBackupConfig is one of node.backups.
type NodeBackupConfig struct {
	RPCEndpoint  string        `yaml:"rpc_endpoint"`
	RESTEndpoint string        `yaml:"rest_endpoint"`
	GRPCEndpoint string        `yaml:"grpc_endpoint"` // as node.grpc_endpoint; used only when that is set
	TLS          NodeTLSConfig `yaml:"tls"`
}

// DefaultSwitchLagBlocks is node.switch_lag_blocks when the file leaves it out.
// It is well below keeper.max_lag_blocks (20 by default), so that a node that
// falls behind is left before intake stops.
const DefaultSwitchLagBlocks = 8

// EffectiveSwitchLagBlocks is node.switch_lag_blocks or its default.
func (n NodeConfig) EffectiveSwitchLagBlocks() uint64 {
	if n.SwitchLagBlocks == 0 {
		return DefaultSwitchLagBlocks
	}
	return n.SwitchLagBlocks
}

// PeerTLSConfig names how cortex trusts a peer that serves a self-signed
// certificate. CAFile is the peer certificate (or the CA that issued it) in
// PEM, validated as a certificate chain including the hostname; PubkeyHash is
// sha256(certificate SubjectPublicKeyInfo DER) as 64 lowercase hex chars and
// accepts that one public key in place of chain and hostname verification.
// One or the other.
type PeerTLSConfig struct {
	CAFile     string `yaml:"ca_file"`
	PubkeyHash string `yaml:"pubkey_hash"`
}

// ModelServiceTLSConfig is model_management.tls.
type ModelServiceTLSConfig = PeerTLSConfig

// NodeTLSConfig is node.tls.
type NodeTLSConfig = PeerTLSConfig

// Enabled reports whether either TLS check is configured.
func (t PeerTLSConfig) Enabled() bool {
	return strings.TrimSpace(t.CAFile) != "" || strings.TrimSpace(t.PubkeyHash) != ""
}

// DefaultTxPollAttempts is tx.poll_attempts when the file leaves it out: five minutes at the
// default keeper.poll_interval_ms of one second. The value the example configurations carried
// before, 30, was half a minute: a public full node that ran 30 to 150 s behind the chain head
// made every wait of a Verifier seat run out on a commit that was already in a block.
const DefaultTxPollAttempts = 300

// MaxTxRebroadcastBlocks bounds tx.rebroadcast_blocks.
const MaxTxRebroadcastBlocks = 100

type TxConfig struct {
	Enabled      bool   `yaml:"enabled"`
	MaxFeeAmount uint64 `yaml:"max_fee_amount"`
	// FeeDenom must match the target chain's genesis business_denom.
	FeeDenom     string `yaml:"fee_denom"`
	MaxAttempts  int    `yaml:"max_attempts"`
	// PollAttempts is how many times a broadcast transaction is looked up before the wait for
	// its inclusion is given up, and again for its Keeper confirmation; one look per
	// keeper.poll_interval_ms. Left out, it is DefaultTxPollAttempts. The window it makes must
	// cover how far the configured node can run behind the chain head: the node shows an
	// included transaction only once it has executed its block.
	PollAttempts int    `yaml:"poll_attempts"`
	// RebroadcastBlocks is how many blocks a broadcast transaction that is in no block yet is
	// waited for before the same signed bytes are sent again. Left out or 0, it is 5.
	RebroadcastBlocks uint64 `yaml:"rebroadcast_blocks"`
	// SharedSequences lets every path of this process that signs as one account take its sequence
	// from one place, and have several transactions of the account in flight. Off (the default),
	// each path reads the account from the node and a seat's transactions go one at a time.
	// Another process that signs as the same account (cortexctl) is not covered: do not run one
	// next to the node.
	SharedSequences bool   `yaml:"shared_sequences"`
	GasLimit        uint64 `yaml:"gas_limit"`
	// GasPrice is fee_denom per unit of gas, a plain decimal (e.g. "0.005"): the least price a
	// transaction pays. Every transaction pays its gas limit (its simulated gas with margin) ×
	// max(gas_price, the node's minimum-gas-prices read from /cosmos/base/node/v1beta1/config),
	// rounded up; max_fee_amount is only a cap, and at a price of 0 the fee is 0 (I3 item 2).
	// Empty or 0 follows the node's price alone.
	GasPrice string `yaml:"gas_price"`
}

// txGasPricePattern is a plain non-negative decimal.
var txGasPricePattern = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)

// GasPriceRat is tx.gas_price, nil when it is unset, zero or malformed (Validate reports that).
func (t TxConfig) GasPriceRat() *big.Rat {
	price := strings.TrimSpace(t.GasPrice)
	if !txGasPricePattern.MatchString(price) {
		return nil
	}
	r, ok := new(big.Rat).SetString(price)
	if !ok || r.Sign() == 0 {
		return nil
	}
	return r
}

// MinFastJoinLookbackBlocks is the smallest keeper.fast_join_lookback_blocks
// accepted: the longest order lifetime wire publishes for a fresh network. It
// is a floor against a typo, not a recommendation: a task's deadlines
// (inference, evidence, verification, anchor audit, settlement) run on after
// its order, so the lookback should cover a task's whole life. The evidence
// retention window is the span the node already keeps a task's data for, and
// is the recommended value.
const MinFastJoinLookbackBlocks = 7200

// DefaultSupportCheckIntervalMS is keeper.support_check_interval_ms when the
// file leaves it out.
const DefaultSupportCheckIntervalMS = 60_000

// SupportCheckInterval is keeper.support_check_interval_ms with its default.
func (k KeeperConfig) SupportCheckInterval() time.Duration {
	if k.SupportCheckIntervalMS == 0 {
		return DefaultSupportCheckIntervalMS * time.Millisecond
	}
	return time.Duration(k.SupportCheckIntervalMS) * time.Millisecond
}

type KeeperConfig struct {
	// APIURL is deprecated. Keeper reads use node.rpc_endpoint via ABCI query.
	APIURL         string `yaml:"api_url"`
	PollIntervalMS uint64 `yaml:"poll_interval_ms"`
	// SupportCheckIntervalMS is how often the freshness of this node's declared
	// model support is read from the chain while its renewal is not near; close
	// to a renewal it is read every poll_interval_ms. Zero takes
	// DefaultSupportCheckIntervalMS, which is also the most accepted: a value
	// at or below poll_interval_ms reads on every poll.
	SupportCheckIntervalMS uint64 `yaml:"support_check_interval_ms"`
	MaxLagBlocks           uint64 `yaml:"max_lag_blocks"`
	// EventPageBlocks bounds how many blocks one event read covers while the
	// node catches up; EventFetchConcurrency is how many of them are read at
	// once. Zero takes the event client's default for either. Catch-up speed
	// against a remote chain is set by the round trip, so concurrency is the
	// knob that matters there.
	EventPageBlocks       uint64 `yaml:"event_page_blocks"`
	EventFetchConcurrency int    `yaml:"event_fetch_concurrency"`
	// ReadBehindBlocks keeps the event scan this many blocks below the tip
	// the node reports.
	//
	// CometBFT saves a block before it executes it and saves the execution
	// results after, so /status reports a height whose /block_results is not
	// readable yet for as long as that block takes to execute. Reading to the
	// tip walks into that window routinely, and more often when blocks are
	// heavy. One block is enough to step over it.
	//
	// Each block costs one block time of delay before this node sees a chain
	// event, so raise it only for a node that is slow to make results
	// readable. Zero reads to the tip. The lag the readiness gate measures is
	// counted from the height the scan may read, so this does not consume
	// keeper.max_lag_blocks.
	ReadBehindBlocks uint64 `yaml:"read_behind_blocks"`
	// FastJoinLookbackBlocks, when non-zero, lets a node whose store is empty
	// start reading chain events this many blocks behind the tip instead of
	// replaying the chain from genesis. A store that holds anything keeps its
	// cursor. Zero (the default) replays from genesis. At least
	// MinFastJoinLookbackBlocks; recommended: the evidence retention window
	// (artifacts.minimum_retention_blocks, 100800 by default).
	FastJoinLookbackBlocks uint64 `yaml:"fast_join_lookback_blocks"`
}

// Task input resolver modes. fixture reads plaintext input from a local
// directory for fake-transport integration; nexus fetches plaintext input from
// the Builder that received the Task.
const (
	InputResolverFixture = "fixture"
	InputResolverNexus   = "nexus"
)

type TaskExecutionConfig struct {
	RetryDelayMS uint64 `yaml:"retry_delay_ms"`
	// MaxRetryDelayMS caps the exponential backoff applied to RetryDelayMS. It
	// is a ceiling, not a target: the first retry always waits exactly
	// RetryDelayMS, and most failures clear long before reaching this. Zero
	// takes the built-in default and it is never below RetryDelayMS.
	MaxRetryDelayMS uint64 `yaml:"max_retry_delay_ms"`
	// MaxRetryAttempts bounds task queue rows that carry no protocol deadline.
	// Rows with a recorded due height terminate on that height instead, so this
	// only covers rows enqueued without one and passes where the chain tip is
	// unreadable.
	MaxRetryAttempts int    `yaml:"max_retry_attempts"`
	InputResolver    string `yaml:"input_resolver"`
	FixtureRoot      string `yaml:"fixture_root"`
	// MaxOutputBytes bounds the verifier's output artifact fetch. The output is
	// not evidence, so no locked profile field sizes it, and the fetch completes
	// before the output hash can reject anything. Zero takes the built-in
	// default; there is deliberately no way to express "unbounded".
	MaxOutputBytes uint64 `yaml:"max_output_bytes"`
	// AsyncOutputFramePersistence controls whether signed output stream frames
	// are persisted asynchronously in batches off the streaming hot path (with
	// a per-attempt started marker made durable before the first frame is
	// signed, and a full flush barrier before Fin/Receipt). Defaults to true
	// when omitted; set to false to revert to synchronous per-frame disk
	// persistence before each network send, which writes no marker.
	AsyncOutputFramePersistence *bool `yaml:"async_output_frame_persistence"`
	// AttachBillingTokenMetadata attaches engine-reported prompt_tokens and
	// generated_token_ids (uint32[]) to off-chain pre-chain Fin metadata and
	// receipt delivery for Nexus async token billing verification. Off by default.
	AttachBillingTokenMetadata bool `yaml:"attach_billing_token_metadata"`
}

// AsyncFramePersistenceEnabled reports whether asynchronous batched output
// frame persistence is enabled (default true when unset).
func (c TaskExecutionConfig) AsyncFramePersistenceEnabled() bool {
	if c.AsyncOutputFramePersistence == nil {
		return true
	}
	return *c.AsyncOutputFramePersistence
}

// InputResolverMode returns the canonical resolver mode.
func (c TaskExecutionConfig) InputResolverMode() string {
	return strings.ToLower(strings.TrimSpace(c.InputResolver))
}

type NexusConfig struct {
	IngressURL    string `yaml:"ingress_url"`
	AuthTokenFile string `yaml:"auth_token_file"`
	// BuilderOperatorAddress is an OPTIONAL narrowing filter naming the one
	// Builder operator this node deals with. It is not the authority over who
	// may address this node: the chain's current BuilderSet is, so a Builder the
	// chain has removed is refused no matter what this field says, and leaving it
	// empty admits every current BuilderSet member.
	//
	// When set, the daemon reads that Builder's on-chain service descriptor and
	// stays unready unless its NEXUS_GRPC endpoint is byte-for-byte the
	// configured ingress endpoint and the Builder is in the current BuilderSet.
	BuilderOperatorAddress string `yaml:"builder_operator_address"`
	// AllowInsecureDescriptor permits exactly one plaintext transport: an
	// http:// endpoint, both where the on-chain descriptor publishes it and in
	// the configured ingress_url. https:// is the only other scheme Cortex
	// dials. It does not relax a superseded descriptor version, a missing
	// NEXUS_GRPC endpoint, a duplicate endpoint kind, or a tls_pubkey_hash this
	// build cannot check. Devnet terminates no TLS yet; production must leave
	// this false.
	AllowInsecureDescriptor bool `yaml:"allow_insecure_descriptor"`
	// DowngradeDescriptorTLS dials an https:// or grpcs:// Builder endpoint at
	// its plaintext origin. It is the devnet compatibility switch for a
	// BuilderSet whose descriptor publishes a TLS scheme in front of an ingress
	// that terminates no TLS: the endpoint is consensus state, so the only local
	// remedy for `http: server gave HTTP response to HTTPS client` is to dial
	// what the server actually speaks. Fixing the descriptor is still the real
	// fix; this keeps a devnet node moving until the Builder republishes.
	//
	// It requires AllowInsecureDescriptor, because a downgraded endpoint IS a
	// plaintext one: the two switches together say "this deployment carries
	// prompts and outputs in the clear". Real mode must leave both false.
	DowngradeDescriptorTLS bool `yaml:"downgrade_descriptor_tls"`
}

// VerifiesBuilderDescriptor reports whether the daemon can cross-check the
// configured Nexus ingress endpoint against the authoritative chain view.
func (c NexusConfig) VerifiesBuilderDescriptor() bool {
	return strings.TrimSpace(c.BuilderOperatorAddress) != ""
}

type ArtifactsConfig struct {
	Root                   string        `yaml:"root"`
	RetentionPolicyVersion string        `yaml:"retention_policy_version"`
	MinimumRetentionBlocks uint64        `yaml:"minimum_retention_blocks"`
	SweepGracePeriod       time.Duration `yaml:"sweep_grace_period"`
}

type StoreConfig struct {
	Path string `yaml:"path"`
}

type SignerConfig struct {
	URI                      string `yaml:"uri"`
	ReadinessProofIntervalMS uint64 `yaml:"readiness_proof_interval_ms"`
	// PasswordEnv and PasswordFile locate the password for an encrypted local
	// key file. They are unused for an HTTP signing service.
	PasswordEnv   string `yaml:"password_env"`
	PasswordFile  string `yaml:"password_file"`
	PasswordStdin bool   `yaml:"password_stdin"`
}

// LocalKeys reports whether the signer URI loads key material into this
// process rather than delegating to an external signing service.
func (c SignerConfig) LocalKeys() bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.URI)), "file:")
}

type LocalIdentityConfig struct {
	OperatorAddress string `yaml:"operator_address"`
	ServiceKeyRef   string `yaml:"service_key_ref"`
	// Duties is retired. Every node holds both responsibilities: it may be
	// drawn as the Worker for one task and as a Verifier for another, and the
	// chain already prevents the two from colliding on the same task by
	// excluding the winning Worker from that task's Verifier candidates.
	//
	// The field survives only so that a config carrying the old key is refused
	// with a sentence an operator can act on instead of the yaml decoder's
	// "field duties not found". It is never read for a decision. Silently
	// accepting it would be worse than either: an operator reading
	// `duties: [WORKER]` would believe this node does not verify, while it now
	// subscribes to the Verifier subjects regardless.
	Duties                 []string `yaml:"duties"`
	SupportedModelProfiles []string `yaml:"supported_model_profiles"`
	ModelServiceID         string   `yaml:"model_service_id"`
}

type ModelProfileRef struct {
	ModelID        string
	ProfileVersion uint32
	Capability     string
}

func (c LocalIdentityConfig) ModelProfiles() ([]ModelProfileRef, error) {
	if len(c.SupportedModelProfiles) == 0 {
		return nil, fmt.Errorf("local_identity.supported_model_profiles is required")
	}
	profiles := make([]ModelProfileRef, 0, len(c.SupportedModelProfiles))
	seen := make(map[string]struct{}, len(c.SupportedModelProfiles))
	for _, raw := range c.SupportedModelProfiles {
		binding := strings.TrimSpace(raw)
		chainRef, capability, hasCapability := strings.Cut(binding, "=")
		modelID, profileVersionText, hasProfile := strings.Cut(chainRef, "@")
		parsedVersion, parseErr := strconv.ParseUint(profileVersionText, 10, 32)
		if !hasCapability || !hasProfile || strings.TrimSpace(modelID) == "" || strings.TrimSpace(capability) == "" ||
			strings.TrimSpace(modelID) != modelID || strings.TrimSpace(capability) != capability || parseErr != nil || parsedVersion == 0 ||
			strconv.FormatUint(parsedVersion, 10) != profileVersionText || strings.Contains(capability, "=") {
			return nil, fmt.Errorf("local_identity.supported_model_profiles entry %q must be model_id@uint32=capability", raw)
		}
		// model_id is the chain's Hash32 model id, written as 64 lowercase hex.
		// It is configured explicitly, never derived from a repository name.
		if !identity.ValidModelIDHex(modelID) {
			return nil, fmt.Errorf("local_identity.supported_model_profiles entry %q: model_id must be 64 lowercase hex characters", raw)
		}
		ref := ModelProfileRef{ModelID: modelID, ProfileVersion: uint32(parsedVersion), Capability: capability}
		key := modelProfileBindingKey(ref.ModelID, ref.ProfileVersion)
		if _, exists := seen[key]; exists {
			return nil, fmt.Errorf("local_identity.supported_model_profiles contains duplicate entry %q", raw)
		}
		seen[key] = struct{}{}
		profiles = append(profiles, ref)
	}
	return profiles, nil
}

func (c LocalIdentityConfig) CapabilityFor(modelID string, profileVersion uint32) (string, error) {
	profiles, err := c.ModelProfiles()
	if err != nil {
		return "", err
	}
	for _, profile := range profiles {
		if profile.ModelID == modelID && profile.ProfileVersion == profileVersion {
			return profile.Capability, nil
		}
	}
	return "", fmt.Errorf("no model-service capability binding for %s@%d", modelID, profileVersion)
}

func modelProfileBindingKey(modelID string, profileVersion uint32) string {
	return modelID + "\x00" + strconv.FormatUint(uint64(profileVersion), 10)
}

// SelfRescueConfig is the DEADLINE-RISK self-rescue policy and nothing else.
//
// It used to gate every direct verifier submission, which made a normal exit
// look like an opt-in feature. The two are different triggers:
//
//   - Deadline risk (this block): fire near a deadline. It needs to know when a
//     deadline is approaching across restarts, i.e. durable deadline
//     scheduling, which is issue #108. Still disabled in real mode.
//   - Relay unavailable: the commit exit. Known synchronously, the instant the
//     commit is signed, from a deterministic refusal or from the absence of any
//     relay channel. It needs no scheduler, it is the contract's first-class
//     route (keeper §10.6 rule 6), and it reads none of the fields here except
//     MaxFeeAmount as a fee bound.
//
// So Enabled means "run the deadline-risk trigger". Turning it off does not
// stop a Verifier's commit from reaching the chain.
type SelfRescueConfig struct {
	Enabled      bool   `yaml:"enabled"`
	MarginBlocks uint64 `yaml:"margin_blocks"`
	// MaxFeeAmount bounds one direct verifier submission. It applies to the
	// commit exit as well as to the deadline-risk trigger -- an exit that runs
	// on every round is exactly what a per-tx bound is for -- and it may only
	// narrow tx.max_fee_amount, never widen it.
	MaxFeeAmount uint64 `yaml:"max_fee_amount"`
	FeeDenom     string `yaml:"fee_denom"`
	// AllowedTxTypes remains a deadline-risk-only allowlist. It deliberately
	// does not gate the commit exit: the exit is a normal path the chain
	// requires of every selected Verifier, and letting a self_rescue field
	// switch it off would restore, under a new name, the whole-feature block
	// this configuration just stopped applying.
	AllowedTxTypes []string `yaml:"allowed_tx_types"`
}

// CommitExitFeeCap is the per-transaction fee ceiling for the verifier commit
// exit: the narrower of the general tx ceiling and the self-rescue bound. It can
// only ever reduce spending -- a self_rescue.max_fee_amount above
// tx.max_fee_amount is ignored rather than honoured, and the broadcaster checks
// the result against tx.max_fee_amount again anyway.
//
// The denom is deliberately not taken from self_rescue.fee_denom: the
// broadcaster requires every fee to carry tx.fee_denom, so a second denom
// setting could only produce a refused transaction.
func (c Config) CommitExitFeeCap() uint64 {
	if c.SelfRescue.MaxFeeAmount > 0 && c.SelfRescue.MaxFeeAmount < c.Tx.MaxFeeAmount {
		return c.SelfRescue.MaxFeeAmount
	}
	return c.Tx.MaxFeeAmount
}

type ChallengeVerifierConfig struct {
	Enabled bool `yaml:"enabled"`
}

// RequiresWorkloadTx reports whether an enabled daemon workload path *depends*
// on submitting Cosmos transactions directly -- i.e. whether the absence of a
// working broadcaster must hold the whole node down.
//
// Only the two scheduled direct paths do. The per-task protocol messages travel
// through the receiving Builder, which relays them as its own transaction:
// infer receipt (MsgSubmitInferReceipt), verifier handraise
// (MsgSubmitVerifierHandraises), and -- relay first, self-submission only as a
// fallback -- the Verifier's commit (MsgSubmitVerifyCommit) and result
// (MsgSubmitVerifyResult). A node whose signer cannot produce Cosmos
// transactions can still do all of that. What it cannot do is anything that
// has no relay: daily model support renewal (MsgBatchConfirmModelSupport),
// compensation claims, receipt self-rescue, omission challenges,
// data-unavailable reports and settlement. Those are not a whole-node gate;
// cortexd warns about them at startup instead.
//
// This condition used to include UsesRealDependencies(), because a selected
// Verifier's commit was self-submission or nothing
// (internal/verifier/commit_exit.go). It is the wrong scope for a whole-node
// gate either way, and it produced a node that did nothing at all: a file://
// keystore signer reports CanSignCosmosTx() == false
// (internal/signer/local.go), so tx_broadcaster could never become ready, the
// readyz workload gate never opened, and the node refused Worker work it needed
// no transaction for. Since nexus#70 such a node also has the Builder relay, and
// the commit exit resolves the routes per round -- relay first, self-submission
// on a deterministic refusal, ErrCommitExitUnavailable only when neither exists
// -- which costs at most one verify round instead of every duty.
func (c Config) RequiresWorkloadTx() bool {
	return c.SelfRescue.Enabled || c.ChallengeVerifier.Enabled
}

// UsesRealDependencies reports whether the daemon wires its external
// dependencies for real: Keeper, Nexus task-data client, signer, model
// service, chain events, reconciler, task runner and Keeper poller.
//
// This is the WIRING axis. It is true for both ModeReal and ModeIntegration,
// which are identical here and differ only in security posture.
// Every dependency-construction site must ask this rather than comparing
// against ModeReal, because a site that compares directly is a dependency
// integration mode silently does without — which is how ModeFake ended up
// building no task runner while still setting a FakeBus flag for one.
//
// Compare against ModeReal only where the question is genuinely the security
// posture, i.e. whether the dev-only Nexus flags are admissible.
func (c Config) UsesRealDependencies() bool {
	return c.Mode != ModeFake
}

type HealthConfig struct {
	Bind string `yaml:"bind"`
}

// LoadFileWithOverrides resolves defaults < YAML < environment < flags and
// validates only the final effective configuration.
func LoadFileWithOverrides(path string, overrides map[string]string) (Config, error) {
	cfg := defaults()

	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("open config: %w", err)
	}

	decoder := yaml.NewDecoder(strings.NewReader(string(data)))
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil && err != io.EOF {
		return Config{}, decodeConfigError(data, err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return Config{}, fmt.Errorf("decode config: multiple YAML documents are not supported")
		}
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	// A diffusion block with no model_management.transport written is a
	// diffusion-only node (DiffusionOnly): the built-in default transport
	// ("fake") belongs to text nodes and would otherwise turn such a node into
	// a mixed one with a fake text model service. An explicit transport, the
	// environment and flags still decide as before.
	if cfg.Diffusion.Enabled() && !transportWritten(data) {
		cfg.ModelManagement.Transport = ""
	}
	if err := applyEnv(&cfg); err != nil {
		return Config{}, err
	}
	for key, value := range overrides {
		if err := setDeploymentValue(&cfg, key, value); err != nil {
			return Config{}, fmt.Errorf("flag --%s: %w", strings.ReplaceAll(key, "_", "-"), err)
		}
	}
	// The canonical --artifacts-root wins over the deprecated --evidence-root
	// when both flags are supplied.
	if value, ok := overrides["artifacts_root"]; ok {
		if err := setDeploymentValue(&cfg, "artifacts_root", value); err != nil {
			return Config{}, fmt.Errorf("flag --artifacts-root: %w", err)
		}
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

var yamlErrorLine = regexp.MustCompile(`line ([0-9]+):`)

func decodeConfigError(data []byte, err error) error {
	match := yamlErrorLine.FindStringSubmatch(err.Error())
	if len(match) != 2 {
		return fmt.Errorf("decode config: %w", err)
	}
	lineNumber, parseErr := strconv.Atoi(match[1])
	lines := strings.Split(string(data), "\n")
	if parseErr != nil || lineNumber < 1 || lineNumber > len(lines) {
		return fmt.Errorf("decode config: %w", err)
	}
	line := lines[lineNumber-1]
	indent := len(line) - len(strings.TrimLeft(line, " "))
	key, _, ok := strings.Cut(strings.TrimSpace(line), ":")
	if !ok || key == "" {
		return fmt.Errorf("decode config: %w", err)
	}
	path := key
	for i := lineNumber - 2; i >= 0 && indent > 0; i-- {
		candidate := lines[i]
		candidateIndent := len(candidate) - len(strings.TrimLeft(candidate, " "))
		candidateKey, candidateValue, candidateOK := strings.Cut(strings.TrimSpace(candidate), ":")
		if candidateOK && strings.TrimSpace(candidateValue) == "" && candidateIndent < indent {
			path = candidateKey + "." + path
			break
		}
	}
	if strings.Contains(err.Error(), "not found in type") {
		if problem := retiredNATSFieldProblem(path); problem != "" {
			return fmt.Errorf("decode config: %s", problem)
		}
		section, field, nested := strings.Cut(path, ".")
		if nested {
			return fmt.Errorf("decode config: unknown %s field %q: %w", section, field, err)
		}
		return fmt.Errorf("decode config: unknown field %q: %w", section, err)
	}
	return fmt.Errorf("decode config %s: %w", path, err)
}

func applyEnv(cfg *Config) error {
	for _, name := range retiredNATSEnvironment {
		if value, ok := os.LookupEnv(name); ok && value != "" {
			return fmt.Errorf("environment %s was retired with the NATS bus (wire 916e393); unset it", name)
		}
	}
	for envName, key := range deploymentEnvironment {
		value, ok := os.LookupEnv(envName)
		if !ok || value == "" {
			continue
		}
		if err := setDeploymentValue(cfg, key, value); err != nil {
			return fmt.Errorf("environment %s: %w", envName, err)
		}
	}
	// The canonical CORTEX_ARTIFACTS_ROOT wins over the deprecated
	// CORTEX_EVIDENCE_ROOT alias when both are present.
	if value, ok := os.LookupEnv("CORTEX_ARTIFACTS_ROOT"); ok && value != "" {
		if err := setDeploymentValue(cfg, "artifacts_root", value); err != nil {
			return fmt.Errorf("environment CORTEX_ARTIFACTS_ROOT: %w", err)
		}
	}
	return nil
}

// DeploymentOverrideKeys lists every setting reachable through a deployment
// environment variable. Flag registration is asserted against this rather than
// a hand-maintained list, so a new override cannot silently ship without the
// higher-precedence flag the documented ordering promises.
func DeploymentOverrideKeys() []string {
	seen := make(map[string]struct{}, len(deploymentEnvironment))
	keys := make([]string, 0, len(deploymentEnvironment))
	for _, key := range deploymentEnvironment {
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

var deploymentEnvironment = map[string]string{
	"CORTEX_MODE":                               "mode",
	"CORTEX_CHAIN_ID":                           "chain_id",
	"CORTEX_ADMIN_SOCKET":                       "admin_socket",
	"CORTEX_MODEL_ENDPOINT":                     "model_endpoint",
	"CORTEX_MODEL_TRANSPORT":                    "model_transport",
	"CORTEX_MODEL_MAX_CONCURRENCY":                   "model_max_concurrency",
	"CORTEX_MODEL_IDLE_CONN_TIMEOUT_MS":              "model_idle_conn_timeout_ms",
	"CORTEX_NODE_RPC":                           "node_rpc",
	"CORTEX_NODE_REST":                          "node_rest",
	"CORTEX_NODE_GRPC":                          "node_grpc",
	"CORTEX_KEEPER_API":                         "keeper_api",
	"CORTEX_KEEPER_POLL_INTERVAL_MS":            "keeper_poll_interval_ms",
	"CORTEX_KEEPER_MAX_LAG_BLOCKS":              "keeper_max_lag_blocks",
	"CORTEX_KEEPER_READ_BEHIND_BLOCKS":          "keeper_read_behind_blocks",
	"CORTEX_KEEPER_FAST_JOIN_LOOKBACK_BLOCKS":   "keeper_fast_join_lookback_blocks",
	"CORTEX_INVENTORY_ENABLED":                  "inventory_enabled",
	"CORTEX_INVENTORY_SOURCE":                   "inventory_source",
	"CORTEX_INVENTORY_NVIDIA_SMI_PATH":          "inventory_nvidia_smi_path",
	"CORTEX_INVENTORY_REGION":                   "inventory_region",
	"CORTEX_INVENTORY_REFRESH_INTERVAL_MS":      "inventory_refresh_interval_ms",
	"CORTEX_INVENTORY_VALIDITY_BLOCKS":          "inventory_validity_blocks",
	"CORTEX_TASK_RETRY_DELAY_MS":                "task_retry_delay_ms",
	"CORTEX_TASK_MAX_RETRY_ATTEMPTS":            "task_max_retry_attempts",
	"CORTEX_TASK_INPUT_RESOLVER":                "task_input_resolver",
	"CORTEX_TASK_FIXTURE_ROOT":                  "task_fixture_root",
	"CORTEX_TASK_MAX_OUTPUT_BYTES":                   "task_max_output_bytes",
	"CORTEX_TASK_ASYNC_OUTPUT_FRAME_PERSISTENCE":     "task_async_output_frame_persistence",
	"CORTEX_NEXUS_INGRESS":                      "nexus_ingress",
	"CORTEX_NEXUS_AUTH_TOKEN_FILE":              "nexus_auth_token_file",
	"CORTEX_MODEL_API_KEY_FILE":                 "model_api_key_file",
	"CORTEX_MODEL_SERVICE_TLS_CA_FILE":          "model_service_tls_ca_file",
	"CORTEX_MODEL_SERVICE_TLS_PUBKEY_HASH":      "model_service_tls_pubkey_hash",
	"CORTEX_NODE_TLS_CA_FILE":                   "node_tls_ca_file",
	"CORTEX_NODE_TLS_PUBKEY_HASH":               "node_tls_pubkey_hash",
	"CORTEX_NEXUS_BUILDER_OPERATOR":             "nexus_builder_operator_address",
	"CORTEX_NEXUS_ALLOW_INSECURE_DESCRIPTOR":    "nexus_allow_insecure_descriptor",
	"CORTEX_NEXUS_DOWNGRADE_DESCRIPTOR_TLS":     "nexus_downgrade_descriptor_tls",
	"CORTEX_EVIDENCE_ROOT":                      "evidence_root",
	"CORTEX_ARTIFACTS_ROOT":                     "artifacts_root",
	"CORTEX_STORE_PATH":                         "store_path",
	"CORTEX_SIGNER_URI":                         "signer_uri",
	"CORTEX_SIGNER_READINESS_PROOF_INTERVAL_MS": "signer_readiness_proof_interval_ms",
	"CORTEX_SIGNER_PASSWORD_ENV":                "signer_password_env",
	"CORTEX_SIGNER_PASSWORD_FILE":               "signer_password_file",
	"CORTEX_SIGNER_PASSWORD_STDIN":              "signer_password_stdin",
	"CORTEX_OPERATOR_ADDRESS":                   "operator_address",
	"CORTEX_SERVICE_KEY_REF":                    "service_key_ref",
	"CORTEX_MODEL_PROFILES":                     "model_profiles",
	"CORTEX_MODEL_SERVICE_ID":                   "model_service_id",
	"CORTEX_HEALTH_BIND":                        "health_bind",
	"CORTEX_DISPATCH_BUILDERS":                  "dispatch_builders",
	"CORTEX_ANCHOR_ADMISSION_FILE":              "anchor_admission_file",
	"CORTEX_ANCHOR_ADMISSION_MAX_AGE_S":         "anchor_admission_max_age_s",
	"CORTEX_INTAKE_GATE_FILE":                   "intake_gate_file",
	"CORTEX_INTAKE_GATE_MAX_AGE_S":              "intake_gate_max_age_s",
	"CORTEX_BILLING_ATTACH_TOKEN_METADATA":      "billing_attach_token_metadata",
	"CORTEX_INLINE_OUTPUT_MAX_BYTES":            "inline_output_max_bytes",
	"CORTEX_INLINE_UPLOAD_MAX_MS":               "inline_upload_max_ms",
	"CORTEX_INLINE_UPLOAD_STALL_MS":             "inline_upload_stall_ms",
	"CORTEX_RELEASE_SLOT_AT_DELIVERY":           "release_slot_at_delivery",
	"CORTEX_FINISHING_PER_SLOT":                 "finishing_per_slot",
	"CORTEX_FINISHING_MAX_BYTES":                "finishing_max_bytes",
	"CORTEX_ASR_ENFORCE_PAID_DURATION_CAP":      "asr_enforce_paid_duration_cap",
}

func setDeploymentValue(cfg *Config, key, value string) error {
	switch key {
	case "mode":
		cfg.Mode = value
	case "chain_id":
		cfg.ChainID = value
	case "admin_socket":
		cfg.Admin.UDSPath = value
	case "model_endpoint":
		cfg.ModelManagement.Endpoint = value
	case "model_transport":
		cfg.ModelManagement.Transport = value
	case "model_max_concurrency":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		if parsed > math.MaxUint32 {
			return fmt.Errorf("model_max_concurrency %d exceeds uint32", parsed)
		}
		cfg.ModelManagement.MaxConcurrency = uint32(parsed)
	case "model_idle_conn_timeout_ms":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		if parsed > math.MaxUint32 {
			return fmt.Errorf("model_idle_conn_timeout_ms %d exceeds uint32", parsed)
		}
		cfg.ModelManagement.IdleConnTimeoutMs = uint32(parsed)
	case "node_rpc":
		cfg.Node.RPCEndpoint = value
	case "node_rest":
		cfg.Node.RESTEndpoint = value
	case "node_grpc":
		cfg.Node.GRPCEndpoint = value
	case "keeper_api":
		cfg.Keeper.APIURL = value
	case "keeper_poll_interval_ms":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		cfg.Keeper.PollIntervalMS = parsed
	case "keeper_max_lag_blocks":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		cfg.Keeper.MaxLagBlocks = parsed
	case "keeper_read_behind_blocks":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		cfg.Keeper.ReadBehindBlocks = parsed
	case "keeper_fast_join_lookback_blocks":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		cfg.Keeper.FastJoinLookbackBlocks = parsed
	case "task_input_resolver":
		cfg.TaskExecution.InputResolver = value
	case "task_fixture_root":
		cfg.TaskExecution.FixtureRoot = value
	case "task_max_output_bytes":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		cfg.TaskExecution.MaxOutputBytes = parsed
	case "task_async_output_frame_persistence":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("invalid task_async_output_frame_persistence %q: %w", value, err)
		}
		cfg.TaskExecution.AsyncOutputFramePersistence = &parsed
	case "inventory_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("invalid inventory_enabled %q: %w", value, err)
		}
		cfg.Inventory.Enabled = parsed
	case "inventory_source":
		cfg.Inventory.Source = value
	case "inventory_nvidia_smi_path":
		cfg.Inventory.NvidiaSMIPath = value
	case "inventory_region":
		cfg.Inventory.Region = value
	case "inventory_refresh_interval_ms":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		cfg.Inventory.RefreshIntervalMS = parsed
	case "inventory_validity_blocks":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		cfg.Inventory.ValidityBlocks = parsed
	case "nexus_builder_operator_address":
		cfg.Nexus.BuilderOperatorAddress = value
	case "nexus_allow_insecure_descriptor":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("invalid nexus_allow_insecure_descriptor %q: %w", value, err)
		}
		cfg.Nexus.AllowInsecureDescriptor = parsed
	case "nexus_downgrade_descriptor_tls":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("invalid nexus_downgrade_descriptor_tls %q: %w", value, err)
		}
		cfg.Nexus.DowngradeDescriptorTLS = parsed
	case "task_retry_delay_ms":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		cfg.TaskExecution.RetryDelayMS = parsed
	case "task_max_retry_attempts":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		if parsed > math.MaxInt32 {
			return fmt.Errorf("task_max_retry_attempts is out of range")
		}
		cfg.TaskExecution.MaxRetryAttempts = int(parsed)
	case "nexus_ingress":
		cfg.Nexus.IngressURL = value
	case "nexus_auth_token_file":
		cfg.Nexus.AuthTokenFile = value
	case "model_api_key_file":
		cfg.ModelManagement.APIKeyFile = value
	case "model_service_tls_ca_file":
		cfg.ModelManagement.TLS.CAFile = value
	case "model_service_tls_pubkey_hash":
		cfg.ModelManagement.TLS.PubkeyHash = value
	case "node_tls_ca_file":
		cfg.Node.TLS.CAFile = value
	case "node_tls_pubkey_hash":
		cfg.Node.TLS.PubkeyHash = value
	case "evidence_root":
		slog.Info("warning: CORTEX_EVIDENCE_ROOT / --evidence-root is deprecated; use CORTEX_ARTIFACTS_ROOT / --artifacts-root")
		cfg.Artifacts.Root = value
	case "artifacts_root":
		cfg.Artifacts.Root = value
	case "store_path":
		cfg.Store.Path = value
	case "signer_uri":
		cfg.Signer.URI = value
	case "signer_readiness_proof_interval_ms":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		cfg.Signer.ReadinessProofIntervalMS = parsed
	case "signer_password_env":
		cfg.Signer.PasswordEnv = value
	case "signer_password_file":
		cfg.Signer.PasswordFile = value
	case "signer_password_stdin":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("must be true or false")
		}
		cfg.Signer.PasswordStdin = parsed
	case "operator_address":
		cfg.LocalIdentity.OperatorAddress = value
	case "service_key_ref":
		cfg.LocalIdentity.ServiceKeyRef = value
	case "model_profiles":
		cfg.LocalIdentity.SupportedModelProfiles = splitCSV(value)
	case "model_service_id":
		cfg.LocalIdentity.ModelServiceID = value
	case "health_bind":
		cfg.Health.Bind = value
	case "dispatch_builders":
		cfg.Dispatch.Builders = splitCSV(value)
	case "anchor_admission_file":
		cfg.Dispatch.AnchorAdmission.File = value
	case "anchor_admission_max_age_s":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		cfg.Dispatch.AnchorAdmission.MaxAgeS = parsed
	case "intake_gate_file":
		cfg.Dispatch.IntakeGate.File = value
	case "intake_gate_max_age_s":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		cfg.Dispatch.IntakeGate.MaxAgeS = parsed
	case "billing_attach_token_metadata":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("invalid billing_attach_token_metadata %q: %w", value, err)
		}
		cfg.TaskExecution.AttachBillingTokenMetadata = parsed
	case "inline_output_max_bytes":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		cfg.Diffusion.InlineOutputMaxBytes = parsed
	case "inline_upload_max_ms":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		cfg.Diffusion.InlineUploadMaxMS = parsed
	case "inline_upload_stall_ms":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		cfg.Diffusion.InlineUploadStallMS = parsed
	case "release_slot_at_delivery":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("invalid release_slot_at_delivery %q: %w", value, err)
		}
		cfg.Diffusion.ReleaseSlotAtDelivery = parsed
	case "finishing_per_slot":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		if parsed > maxFinishingPerSlot {
			return fmt.Errorf("finishing_per_slot must not exceed %d", maxFinishingPerSlot)
		}
		cfg.Diffusion.FinishingPerSlot = uint32(parsed)
	case "finishing_max_bytes":
		parsed, err := parseEnvUint(value)
		if err != nil {
			return err
		}
		cfg.Diffusion.FinishingMaxBytes = parsed
	case "asr_enforce_paid_duration_cap":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("invalid asr_enforce_paid_duration_cap %q: %w", value, err)
		}
		cfg.Diffusion.EnforceASRPaidDurationCap = parsed
	default:
		return fmt.Errorf("unknown deployment override %q", key)
	}
	return nil
}

func parseEnvUint(value string) (uint64, error) {
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("must be an unsigned integer")
	}
	return parsed, nil
}

// requiredField names a field that must be non-empty and the logical subsystem
// that owns or consumes it outside internal/config. Keeping the consumer
// explicit makes it impossible to add a required field without identifying who
// cares about it.
type requiredField struct {
	field    string
	value    string
	consumer string
}

// collectRequiredFields returns the list of fields that must be non-empty for
// the current configuration. Each entry names the subsystem that consumes the
// field, so the required set cannot grow without a consumer. The caller must
// supply the already-derived modelTransport and inputResolver values so the
// required set stays in sync with the validation logic.
func (c *Config) collectRequiredFields(modelTransport, inputResolver string) []requiredField {
	required := []requiredField{
		{field: "chain_id", value: c.ChainID, consumer: "cmd/cortexd"},
		{field: "admin.uds_path", value: c.Admin.UDSPath, consumer: "adminapi"},
	}
	// A diffusion-only node has no text model service: an empty transport is
	// how it says so (DiffusionOnly), and it then needs no endpoint either.
	if !c.DiffusionOnly() {
		required = append(required, requiredField{field: "model_management.transport", value: c.ModelManagement.Transport, consumer: "modelservice"})
	}
	required = append(required,
		requiredField{field: "node.rpc_endpoint", value: c.Node.RPCEndpoint, consumer: "chainclient"},
		requiredField{field: "artifacts.root", value: c.Artifacts.Root, consumer: "evidence"},
		requiredField{field: "artifacts.retention_policy_version", value: c.Artifacts.RetentionPolicyVersion, consumer: "evidence"},
		requiredField{field: "store.path", value: c.Store.Path, consumer: "store"},
		requiredField{field: "signer.uri", value: c.Signer.URI, consumer: "signer"},
	)

	if modelTransport != "local" && modelTransport != "fake" && !c.DiffusionOnly() {
		required = append(required, requiredField{field: "model_management.endpoint", value: c.ModelManagement.Endpoint, consumer: "modelservice"})
	}
	if inputResolver == InputResolverFixture {
		required = append(required, requiredField{field: "task_execution.fixture_root", value: c.TaskExecution.FixtureRoot, consumer: "task_execution(fixture)"})
	}
	// Integration mode dials the same dependencies, so it needs the same fields.
	if c.UsesRealDependencies() {
		// nexus.ingress_url is deliberately absent from this list. No Nexus call
		// takes it as a target any more -- the dial address comes from the
		// Builder's on-chain service descriptor -- so its only remaining job is
		// the startup cross-check against that descriptor
		// (Runtime.checkBuilderDescriptorReadiness). Requiring a value whose sole
		// purpose is to be compared with the authoritative one made an operator
		// supply a fact the node can already read. Set it and the cross-check
		// runs; leave it out and it is skipped.
		required = append(required,
			requiredField{field: "local_identity.operator_address", value: c.LocalIdentity.OperatorAddress, consumer: "taskdataauth"},
			requiredField{field: "local_identity.service_key_ref", value: c.LocalIdentity.ServiceKeyRef, consumer: "signer"},
		)
		if !c.AuditOnly() {
			required = append(required,
				requiredField{field: "local_identity.model_service_id", value: c.LocalIdentity.ModelServiceID, consumer: "modelservice"})
		}
		if c.Tx.Enabled {
			required = append(required,
				requiredField{field: "node.rest_endpoint", value: c.Node.RESTEndpoint, consumer: "chainclient"},
				requiredField{field: "tx.fee_denom", value: c.Tx.FeeDenom, consumer: "txclient"},
			)
		}
	}
	return required
}

func (c *Config) Validate() error {
	var problems []string
	if c.Mode == "" {
		c.Mode = ModeFake
	}
	if (c.Tx.Enabled || c.Tx.FeeDenom != "") && !denom.Valid(c.Tx.FeeDenom) {
		problems = append(problems, "tx.fee_denom must be a valid bank denomination matching the chain business_denom")
	}
	if problem := retiredDutiesProblem(c.LocalIdentity.Duties); problem != "" {
		problems = append(problems, problem)
	}
	if c.Verifier.Audit.Enabled && strings.TrimSpace(c.Verifier.Audit.SpoolDir) == "" {
		problems = append(problems, "verifier.audit.spool_dir is required when verifier.audit.enabled is true")
	}
	if err := c.Verifier.Audit.Checker.Validate(); err != nil {
		problems = append(problems, err.Error())
	}
	for i, more := range c.Verifier.Audit.MoreCheckers {
		if err := more.Validate(); err != nil {
			problems = append(problems, fmt.Sprintf("verifier.audit.more_checkers[%d]: %v", i, err))
		}
		if !more.Enabled() || strings.TrimSpace(more.RegistryFile) == "" {
			problems = append(problems, fmt.Sprintf("verifier.audit.more_checkers[%d] needs program, registry_dir, work_dir, registry_file and registry_sha256", i))
		}
	}
	if len(c.Verifier.Audit.MoreCheckers) > 0 && (!c.Verifier.Audit.Checker.Enabled() || strings.TrimSpace(c.Verifier.Audit.Checker.RegistryFile) == "") {
		// Without checker.program the node builds no judge at all, and every
		// more_checkers entry would be ignored without a word.
		problems = append(problems, "verifier.audit.more_checkers needs verifier.audit.checker with its program and registry_file")
	}
	if !c.Verifier.Audit.Enabled && !c.V1Verify.Enabled && c.Verifier.Audit.Checker.Enabled() {
		// The V1 Verifier path judges step-sampled tasks with the same
		// checker (package C round 6), without the pre-V1 panel duty.
		problems = append(problems, "verifier.audit.checker needs verifier.audit.enabled or v1_verify.enabled: the step checker is only read when this node takes panel rounds")
	}
	if err := c.Diffusion.Validate(); err != nil {
		problems = append(problems, err.Error())
	}
	if err := c.AuditMaterial.Validate(c.Tx.Enabled); err != nil {
		problems = append(problems, err.Error())
	}
	if err := c.V1Verify.ValidateWithGas(c.Tx.Enabled, c.Tx.GasLimit); err != nil {
		problems = append(problems, err.Error())
	}
	if c.Diffusion.Enabled() && c.UsesRealDependencies() && !c.Tx.Enabled {
		problems = append(problems, "diffusion needs tx.enabled: this node records a sampled task's opening on chain itself")
	}
	if c.Diffusion.Enabled() && c.Verifier.Audit.Only {
		problems = append(problems, "diffusion configures a Worker and verifier.audit.only runs no Worker")
	}
	if !c.Verifier.Audit.Enabled && c.Verifier.Audit.Only {
		problems = append(problems, "verifier.audit.only needs verifier.audit.enabled")
	}
	switch c.Inventory.Source {
	case "", InventorySourceNvidiaSMI, InventorySourceNone:
	default:
		problems = append(problems, fmt.Sprintf("inventory.source %q must be %s or %s", c.Inventory.Source, InventorySourceNvidiaSMI, InventorySourceNone))
	}
	if region := c.Inventory.Region; region != "" && !inventoryRegion.MatchString(region) {
		problems = append(problems, fmt.Sprintf("inventory.region %q must be an upper-case ISO 3166-1 alpha-2 code or empty", region))
	}
	if v := c.Inventory.ValidityBlocks; v != 0 && (v < 2 || v > MaxInventoryValidityBlocks) {
		problems = append(problems, fmt.Sprintf("inventory.validity_blocks must be 0 (1800) or 2..%d", MaxInventoryValidityBlocks))
	}
	if c.Verifier.Audit.SubmitVotes {
		problems = append(problems, "verifier.audit.submit_votes is retired: the chain refuses the plain panel vote; with verifier.audit.enabled this node commits to and reveals the Verifier program's verdict itself. Remove the setting")
	}
	// Backward compatibility: the deprecated evidence.* keys are accepted for one
	// release. Any value set under evidence.* is copied into artifacts.* only
	// when the corresponding artifacts.* field is not already set.
	if c.Evidence.Root != "" || c.Evidence.RetentionPolicyVersion != "" || c.Evidence.MinimumRetentionBlocks != 0 {
		if c.Artifacts.Root == "" {
			c.Artifacts.Root = c.Evidence.Root
		}
		if c.Artifacts.RetentionPolicyVersion == "" {
			c.Artifacts.RetentionPolicyVersion = c.Evidence.RetentionPolicyVersion
		}
		if c.Artifacts.MinimumRetentionBlocks == 0 {
			c.Artifacts.MinimumRetentionBlocks = c.Evidence.MinimumRetentionBlocks
		}
		slog.Info("warning: evidence.* is deprecated; use artifacts.*")
	}
	if strings.TrimSpace(c.ADR0047.MediaCAS.DeprecatedCASKeyHex) != "" {
		slog.Warn("adr0047.media_cas.cas_key_hex is deprecated and ignored; MediaCAS uses per-recipient TVP2 asymmetric encryption")
		c.ADR0047.MediaCAS.DeprecatedCASKeyHex = ""
	}
	if strings.TrimSpace(c.Artifacts.RetentionPolicyVersion) == "" {
		c.Artifacts.RetentionPolicyVersion = "retention-v1"
	}
	if c.Artifacts.MinimumRetentionBlocks == 0 {
		c.Artifacts.MinimumRetentionBlocks = 100800
	}
	if c.Keeper.SupportCheckIntervalMS > DefaultSupportCheckIntervalMS {
		problems = append(problems, fmt.Sprintf("keeper.support_check_interval_ms must be at most %d", DefaultSupportCheckIntervalMS))
	}
	if c.Keeper.FastJoinLookbackBlocks != 0 && c.Keeper.FastJoinLookbackBlocks < MinFastJoinLookbackBlocks {
		problems = append(problems, fmt.Sprintf("keeper.fast_join_lookback_blocks must be 0 (replay from genesis) or at least %d; recommended %d (the evidence retention window)",
			MinFastJoinLookbackBlocks, c.Artifacts.MinimumRetentionBlocks))
	}
	if c.Artifacts.SweepGracePeriod == 0 {
		c.Artifacts.SweepGracePeriod = time.Hour
	}
	if c.Artifacts.SweepGracePeriod <= 0 {
		problems = append(problems, "artifacts.sweep_grace_period must be greater than zero")
	}
	if c.Mode != ModeFake && c.Mode != ModeReal && c.Mode != ModeIntegration {
		problems = append(problems, "mode must be fake, real or integration")
	}
	modelTransport := strings.ToLower(strings.TrimSpace(c.ModelManagement.Transport))
	inputResolver := c.TaskExecution.InputResolverMode()
	required := c.collectRequiredFields(modelTransport, inputResolver)
	if modelTransport != "fake" && modelTransport != "local" && modelTransport != "grpc" && modelTransport != "" {
		problems = append(problems, "model_management.transport must be fake, local, or grpc")
	}
	if c.DiffusionOnly() && strings.TrimSpace(c.ModelManagement.Endpoint) != "" {
		problems = append(problems, "model_management.endpoint is set without model_management.transport: set the transport for a text model service, or leave both empty for a diffusion-only node")
	}
	if err := c.ModelManagement.TLS.validate("model_management.tls"); err != nil {
		problems = append(problems, err.Error())
	}
	if rule := c.ModelManagement.AnchorSeedRule; rule != "" && rule != AnchorSeedRuleV2 {
		problems = append(problems, fmt.Sprintf("model_management.anchor_seed_rule must be empty or %q", AnchorSeedRuleV2))
	}
	problems = append(problems, c.nodeTLSProblems()...)
	problems = append(problems, c.nodeGRPCProblems()...)
	if modelTransport == "local" && c.ModelManagement.MaxConcurrency == 0 {
		problems = append(problems, "model_management.max_concurrency must be greater than zero for transport local")
	}
	switch inputResolver {
	case "", InputResolverFixture, InputResolverNexus:
	default:
		problems = append(problems, "task_execution.input_resolver must be fixture or nexus when configured")
	}
	if inputResolver == InputResolverFixture {
		if modelTransport != "fake" {
			problems = append(problems, "task_execution.input_resolver fixture requires model_management.transport fake")
		}
	}
	// Whether inference is real or fake has nothing to do with nexus input
	// resolution: the resolver uses only the task-data client, Builder endpoint
	// resolution and service-key authentication, none of which go through the model
	// service. "Real input + fake inference" is the most valuable integration
	// combination - a fully real data plane with only the GPU left out - and refusing
	// it forced fake-inference deployments onto fixture input, whose payload cid
	// stopped travelling after the V2 migration (TaskRecord.InputCID became a dead
	// field), which broke the whole input-fetch path.
	// Everything below applies to any deployment that wires real dependencies.
	// The dev-only Nexus flags are the sole exception: they are the security
	// posture, and only real mode is fail-closed about them. Integration mode
	// exists precisely so that opting into them is a named deployment rather
	// than an override smuggled past a real-mode config.
	if c.UsesRealDependencies() {
		if c.Mode == ModeReal {
			if c.Diffusion.MM7AllowInsecurePlainHTTPForTests {
				problems = append(problems, "diffusion.mm7_allow_insecure_plain_http_for_tests must be false in real mode")
			}
			if c.Nexus.AllowInsecureDescriptor {
				problems = append(problems, "nexus.allow_insecure_descriptor must be false in real mode")
			}
			// Dialling a TLS descriptor in the clear is the same security
			// decision as accepting a plaintext one, and real mode is
			// fail-closed about both.
			if c.Nexus.DowngradeDescriptorTLS {
				problems = append(problems, "nexus.downgrade_descriptor_tls must be false in real mode")
			}
			problems = append(problems, c.realModeTransportProblems(modelTransport)...)
		}
		// The downgrade produces a plaintext endpoint, so it cannot be the one
		// switch that opens the plaintext path: stating the coupling here means
		// a half-configured node is refused at startup instead of failing on
		// its first task-data call.
		if c.Nexus.DowngradeDescriptorTLS && !c.Nexus.AllowInsecureDescriptor {
			problems = append(problems, "nexus.downgrade_descriptor_tls requires nexus.allow_insecure_descriptor")
		}
		// Same reasoning as above: fake inference does not constrain the input source.
		// Both fixture and nexus are legal - fixture for fully offline cases, nexus for
		// integration with a real data plane.
		if modelTransport == "fake" && inputResolver == "" {
			problems = append(problems, "task_execution.input_resolver is required for real mode fake transport (fixture or nexus)")
		}
		// A Worker that cannot fetch its input would retry a task it can never
		// start until the deadline expires, so require a resolver up front.
		// Every real-mode node can be drawn as a Worker now, so this is no
		// longer conditional on a configured duty.
		if inputResolver == "" {
			problems = append(problems, "task_execution.input_resolver is required in real mode")
		}
		// grpcs:// is the same TLS transport as https:// spelled for a gRPC
		// endpoint, so gating on the https prefix alone refused a secure
		// configuration. The plaintext spellings, http:// and grpc://, stay
		// behind allow_insecure_descriptor.
		// An absent ingress_url is not an insecure one. The check below asks
		// whether a configured value names a secure transport; with no value
		// there is nothing to dial and nothing to cross-check, and the
		// descriptor's own endpoint still goes through the same scheme rules in
		// builderdirectory.
		if c.Nexus.IngressURL != "" && c.Nexus.VerifiesBuilderDescriptor() && !c.Nexus.AllowInsecureDescriptor &&
			!strings.HasPrefix(c.Nexus.IngressURL, "https://") && !strings.HasPrefix(c.Nexus.IngressURL, "grpcs://") {
			problems = append(problems, "nexus.ingress_url must use https or grpcs when nexus.builder_operator_address is set and nexus.allow_insecure_descriptor is false")
		}
		if operator := strings.TrimSpace(c.Nexus.BuilderOperatorAddress); operator != c.Nexus.BuilderOperatorAddress {
			problems = append(problems, "nexus.builder_operator_address must be canonical")
		}
		if c.ChallengeVerifier.Enabled {
			problems = append(problems, "challenge_verifier.enabled must be false in real mode: the feature is frozen (issue #21)")
		}
		if c.RequiresWorkloadTx() && !c.Tx.Enabled {
			problems = append(problems, "tx.enabled must be true when a direct workload transaction path is enabled: a scheduled direct submission has no relay to travel on")
		}
		if _, err := c.LocalIdentity.ModelProfiles(); err != nil {
			problems = append(problems, err.Error())
		}
		if c.TaskExecution.RetryDelayMS == 0 {
			problems = append(problems, "task_execution.retry_delay_ms is required")
		}
		if c.Tx.Enabled {
			if c.Tx.MaxFeeAmount == 0 {
				problems = append(problems, "tx.max_fee_amount is required")
			}
			if c.Tx.GasLimit == 0 {
				problems = append(problems, "tx.gas_limit is required")
			}
			if price := strings.TrimSpace(c.Tx.GasPrice); price != "" && !txGasPricePattern.MatchString(price) {
				problems = append(problems, fmt.Sprintf("tx.gas_price %q must be a plain non-negative decimal amount of fee_denom per gas", c.Tx.GasPrice))
			} else if r := c.Tx.GasPriceRat(); r != nil && c.Tx.MaxFeeAmount > 0 {
				// The configured gas limit must be payable; a simulated limit above it is checked
				// per transaction.
				if need := new(big.Rat).Mul(new(big.Rat).SetUint64(c.Tx.GasLimit), r); need.Cmp(new(big.Rat).SetUint64(c.Tx.MaxFeeAmount)) > 0 {
					problems = append(problems, fmt.Sprintf("tx.max_fee_amount %d is below tx.gas_limit %d × tx.gas_price %s", c.Tx.MaxFeeAmount, c.Tx.GasLimit, c.Tx.GasPrice))
				}
			}
			if c.Tx.PollAttempts <= 0 {
				problems = append(problems, "tx.poll_attempts must be above 0 (leave it out for the default)")
			}
			if c.Tx.RebroadcastBlocks > MaxTxRebroadcastBlocks {
				problems = append(problems, fmt.Sprintf("tx.rebroadcast_blocks must be at most %d: past that a lost transaction can miss its window", MaxTxRebroadcastBlocks))
			}
		}
		// Narrowed from "the whole feature is frozen" to "the deadline-risk
		// trigger is frozen". That trigger is what issue #108 blocks: it fires
		// only near a deadline, so it needs durable deadline scheduling to
		// survive a restart. The verifier commit exit does not read this flag at
		// all -- it is a normal exit, reached from a deterministic relay refusal
		// -- so leaving this false no longer stops a commit from reaching the
		// chain.
		if c.SelfRescue.Enabled {
			problems = append(problems, "self_rescue.enabled must be false in real mode: it enables only the deadline-risk trigger, which still needs durable deadline scheduling (issue #108); the verifier commit exit taken when the relay is unavailable is a normal path and does not read this flag")
		}
	}
	if c.UsesRealDependencies() && !validSignerURI(c.Signer.URI) {
		problems = append(problems, "signer.uri must be an HTTP(S) URL without credentials or a file:// path")
	}
	if c.UsesRealDependencies() && !c.Signer.LocalKeys() && (c.Signer.ReadinessProofIntervalMS < 1000 || c.Signer.ReadinessProofIntervalMS > 3600000) {
		problems = append(problems, "signer.readiness_proof_interval_ms must be between 1000 and 3600000 for an HTTP signer")
	}
	passwordSources := 0
	for _, set := range []bool{strings.TrimSpace(c.Signer.PasswordEnv) != "", strings.TrimSpace(c.Signer.PasswordFile) != "", c.Signer.PasswordStdin} {
		if set {
			passwordSources++
		}
	}
	if passwordSources > 1 {
		problems = append(problems, "signer.password_env, signer.password_file and signer.password_stdin are mutually exclusive")
	}

	problems = append(problems, c.dispatchProblems()...)

	for _, item := range required {
		if strings.TrimSpace(item.value) == "" {
			problems = append(problems, fmt.Sprintf("%s is required (consumer: %s)", item.field, item.consumer))
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return nil
}

func validHTTPURL(value string) bool {
	parsed, err := url.Parse(strings.TrimSpace(value))
	return err == nil && parsed.Host != "" && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.User == nil
}

// validSignerURI accepts an external signing service or a local key file.
// A file URI keeps private keys inside cortexd, which is weaker than an
// external signer but is supported for integration environments.
func validSignerURI(value string) bool {
	trimmed := strings.TrimSpace(value)
	if validHTTPURL(trimmed) {
		return true
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || strings.ToLower(parsed.Scheme) != "file" {
		return false
	}
	// Only the two well-formed shapes: file:///absolute/path with an empty
	// host, or file:relative/path as an opaque reference. A non-empty host
	// would name a remote machine and is not something we can open.
	if parsed.Host != "" {
		return false
	}
	return parsed.Path != "" || parsed.Opaque != ""
}

// transportWritten reports whether the YAML document sets
// model_management.transport, an empty string included.
func transportWritten(data []byte) bool {
	var probe struct {
		ModelManagement struct {
			Transport *string `yaml:"transport"`
		} `yaml:"model_management"`
	}
	if err := yaml.Unmarshal(data, &probe); err != nil {
		return true // the strict decode above already accepted it; keep the old behaviour
	}
	return probe.ModelManagement.Transport != nil
}

func defaults() Config {
	return Config{
		Mode: ModeFake,
		ModelManagement: ModelManagementConfig{
			Transport: "fake",
		},
		ChallengeVerifier: ChallengeVerifierConfig{
			Enabled: false,
		},
		Keeper: KeeperConfig{
			PollIntervalMS: 1000,
			MaxLagBlocks:   20,
			// One block, not zero: the newest block is routinely unreadable
			// while the node is still executing it, and a scan that reads to
			// the tip turns that into a failed poll.
			ReadBehindBlocks: 1,
		},
		TaskExecution: TaskExecutionConfig{
			RetryDelayMS: 30000,
			// Fifteen minutes: nine doublings above the 30 s base, so the first
			// handful of retries stay prompt and a responsibility that keeps
			// failing stops asking twice a minute forever.
			MaxRetryDelayMS: 900000,
			// Roughly an hour at the retry delay above. It only bounds queue
			// rows with no protocol deadline to compare against.
			MaxRetryAttempts:            120,
			AsyncOutputFramePersistence: boolPtr(true),
		},
		Artifacts: ArtifactsConfig{
			SweepGracePeriod: time.Hour,
		},
		Signer:     SignerConfig{ReadinessProofIntervalMS: 30000},
		Dispatch:   DispatchConfig{Handraise: HandraiseConfig{RootHistory: DefaultHandraiseRootHistory}},
		Tx:         TxConfig{FeeDenom: "uusdc", PollAttempts: DefaultTxPollAttempts},
		SelfRescue: SelfRescueConfig{Enabled: false},
		Health: HealthConfig{
			Bind: "127.0.0.1:8081",
		},
	}
}

func boolPtr(v bool) *bool {
	return &v
}

func splitCSV(value string) []string {
	var out []string
	for _, item := range strings.Split(value, ",") {
		trimmed := strings.TrimSpace(item)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// retiredDutiesProblem refuses a config that still selects duties. The key is
// gone in both modes -- a fake-mode config that keeps it describes a node
// topology that no longer exists just as much as a real-mode one does.
func retiredDutiesProblem(duties []string) string {
	if len(duties) == 0 {
		return ""
	}
	return "local_identity.duties has been removed: every node now holds both the WORKER and the VERIFIER responsibility, so delete the key"
}

// retiredNATSFields are the nexus keys that configured the NATS bus. They are
// named rather than left to the generic unknown-field error so an operator
// upgrading an old config is told why the key went and what to do.
var retiredNATSFields = map[string]bool{
	"nexus.nats_url": true, "nexus.nats_ca_file": true, "nexus.nats_creds_file": true,
	"nexus.nats_user_key_file": true, "nexus.jetstream_stream": true, "nexus.envelope_auth_mode": true,
	"nexus.envelope_ttl_ms": true, "nexus.envelope_clock_skew_ms": true,
	"nexus.subscribe_models": true, "nexus.subscribe_tasks": true,
}

// retiredNATSEnvironment are the CORTEX_* variables that configured the NATS
// bus. An old env file that still sets one is refused rather than ignored, so
// an operator learns the bus is gone instead of debugging a silent node.
var retiredNATSEnvironment = []string{
	"CORTEX_NEXUS_NATS", "CORTEX_NEXUS_NATS_CA_FILE", "CORTEX_NEXUS_NATS_CREDS_FILE", "CORTEX_NEXUS_NATS_USER_KEY_FILE",
	"CORTEX_NEXUS_JETSTREAM_STREAM", "CORTEX_NEXUS_ENVELOPE_AUTH_MODE", "CORTEX_NEXUS_ENVELOPE_TTL_MS",
	"CORTEX_NEXUS_ENVELOPE_CLOCK_SKEW_MS", "CORTEX_NEXUS_SUBSCRIBE_MODELS", "CORTEX_NEXUS_SUBSCRIBE_TASKS",
}

// retiredNATSFieldProblem refuses a config that still sets a NATS bus key,
// the same way retiredDutiesProblem refuses local_identity.duties.
func retiredNATSFieldProblem(path string) string {
	if !retiredNATSFields[path] {
		return ""
	}
	return path + " was retired with the NATS bus (wire 916e393); remove it"
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (t PeerTLSConfig) validate(field string) error {
	ca, hash := strings.TrimSpace(t.CAFile), strings.TrimSpace(t.PubkeyHash)
	if ca != "" && hash != "" {
		return fmt.Errorf("%s: set ca_file or pubkey_hash, not both", field)
	}
	if hash != "" && !hex64.MatchString(hash) {
		return fmt.Errorf("%s.pubkey_hash must be 64 lowercase hex (sha256 of the certificate SubjectPublicKeyInfo)", field)
	}
	return nil
}

// nodeTLSProblems checks node.tls in every mode: the field shape, and that a
// configured node.tls is never silently unused because an endpoint is
// plaintext.
func (c *Config) nodeTLSProblems() []string {
	problems := c.nodeBackupProblems()
	if !c.Node.TLS.Enabled() {
		return problems
	}
	if err := c.Node.TLS.validate("node.tls"); err != nil {
		problems = append(problems, err.Error())
	}
	for _, endpoint := range []struct{ field, value string }{
		{"node.rpc_endpoint", c.Node.RPCEndpoint}, {"node.rest_endpoint", c.Node.RESTEndpoint},
	} {
		value := strings.TrimSpace(endpoint.value)
		if value != "" && !strings.HasPrefix(strings.ToLower(value), "https://") {
			problems = append(problems, fmt.Sprintf("node.tls is set but %s %q is not https://: node.tls only applies to https endpoints", endpoint.field, value))
		}
	}
	return problems
}

// nodeGRPCProblems checks the shape of node.grpc_endpoint in every mode.
func (c *Config) nodeGRPCProblems() []string {
	return grpcEndpointProblems("node", c.Node.GRPCEndpoint, c.Node.TLS)
}

// grpcEndpointProblems checks field's grpc_endpoint and that its tls is used.
func grpcEndpointProblems(field, value string, tls NodeTLSConfig) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	useTLS, _, err := tlstrust.GRPCEndpoint(value)
	if err != nil {
		return []string{field + ".grpc_endpoint: " + err.Error()}
	}
	if tls.Enabled() && !useTLS {
		return []string{fmt.Sprintf("%s.tls is set but %s.grpc_endpoint %q is plaintext: use grpcs://", field, field, value)}
	}
	return nil
}

// nodeBackupProblems checks node.backups in every mode.
func (c *Config) nodeBackupProblems() []string {
	var problems []string
	seen := map[string]string{strings.TrimRight(strings.TrimSpace(c.Node.RPCEndpoint), "/"): "node.rpc_endpoint"}
	for i, b := range c.Node.Backups {
		field := fmt.Sprintf("node.backups[%d]", i)
		if b.TLS.Enabled() {
			if err := b.TLS.validate(field + ".tls"); err != nil {
				problems = append(problems, err.Error())
			}
		}
		for _, e := range []struct{ name, value string }{{".rpc_endpoint", b.RPCEndpoint}, {".rest_endpoint", b.RESTEndpoint}} {
			value := strings.TrimSpace(e.value)
			if value == "" {
				problems = append(problems, field+e.name+" is required")
			} else if b.TLS.Enabled() && !strings.HasPrefix(strings.ToLower(value), "https://") {
				problems = append(problems, fmt.Sprintf("%s.tls is set but %s%s %q is not https://", field, field, e.name, value))
			}
		}
		problems = append(problems, grpcEndpointProblems(field, b.GRPCEndpoint, b.TLS)...)
		if strings.TrimSpace(b.GRPCEndpoint) != "" && strings.TrimSpace(c.Node.GRPCEndpoint) == "" {
			problems = append(problems, field+".grpc_endpoint is set but node.grpc_endpoint is not")
		}
		rpc := strings.TrimRight(strings.TrimSpace(b.RPCEndpoint), "/")
		if other, ok := seen[rpc]; ok && rpc != "" {
			problems = append(problems, fmt.Sprintf("%s.rpc_endpoint repeats %s", field, other))
		}
		seen[rpc] = field + ".rpc_endpoint"
	}
	return problems
}

// realModeTransportProblems is the deployment security baseline's transport check
// in real mode:
//   - a non-loopback node.rpc_endpoint / rest_endpoint must be https://;
//   - a non-loopback grpc model service must configure model_management.tls, with no
//     plaintext exemption (baseline items 4 and 5).
//
// Reaching a peer on the same host over loopback plaintext is a deployment choice
// and is allowed.
func (c *Config) realModeTransportProblems(modelTransport string) []string {
	var problems []string
	endpoints := []struct{ field, value string }{
		{"node.rpc_endpoint", c.Node.RPCEndpoint}, {"node.rest_endpoint", c.Node.RESTEndpoint},
	}
	for i, b := range c.Node.Backups {
		endpoints = append(endpoints,
			struct{ field, value string }{fmt.Sprintf("node.backups[%d].rpc_endpoint", i), b.RPCEndpoint},
			struct{ field, value string }{fmt.Sprintf("node.backups[%d].rest_endpoint", i), b.RESTEndpoint})
	}
	for _, endpoint := range endpoints {
		if err := requireHTTPSUnlessLoopback(endpoint.field, endpoint.value); err != nil {
			problems = append(problems, err.Error())
		}
	}
	grpcEndpoints := []struct{ field, value string }{{"node.grpc_endpoint", c.Node.GRPCEndpoint}}
	for i, b := range c.Node.Backups {
		grpcEndpoints = append(grpcEndpoints, struct{ field, value string }{fmt.Sprintf("node.backups[%d].grpc_endpoint", i), b.GRPCEndpoint})
	}
	for _, e := range grpcEndpoints {
		value := strings.TrimSpace(e.value)
		if useTLS, _, err := tlstrust.GRPCEndpoint(value); value != "" && err == nil && !useTLS && !isLoopbackEndpoint(value) {
			problems = append(problems, fmt.Sprintf("%s %q must use grpcs:// in real mode unless it is a loopback address", e.field, value))
		}
	}
	if modelTransport == "grpc" && !c.ModelManagement.TLS.Enabled() && !isLoopbackEndpoint(c.ModelManagement.Endpoint) {
		problems = append(problems, fmt.Sprintf("model_management.tls is required in real mode for the remote model service %q (set ca_file or pubkey_hash); only a loopback endpoint may be plaintext", c.ModelManagement.Endpoint))
	}
	return problems
}

func requireHTTPSUnlessLoopback(field, value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if strings.HasPrefix(strings.ToLower(value), "https://") {
		return nil
	}
	if isLoopbackEndpoint(value) {
		return nil
	}
	return fmt.Errorf("%s %q must use https:// in real mode unless it is a loopback address", field, value)
}

// isLoopbackEndpoint reports whether the host of a host:port or a URL is loopback
// (127.0.0.0/8, ::1, localhost).
func isLoopbackEndpoint(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	host := value
	if parsed, err := url.Parse(value); err == nil && parsed.Host != "" {
		host = parsed.Host
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
