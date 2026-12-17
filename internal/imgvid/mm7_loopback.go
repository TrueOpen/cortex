package imgvid

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Loopback HTTP headers and stage IPC endpoints shared between cortexd and
// local llm-multimodal-worker (MM7 V1.4 §0.3, §1.1, R2 A7 & R3-7..R3-13).
const (
	HeaderMM7OrderID          = "x-trueopen-ivc-order-id"
	HeaderMM7Seed             = "x-trueopen-ivc-seed"
	HeaderMM7Token            = "x-trueopen-ivc-token"
	HeaderMM7Capture          = "x-trueopen-ivc-capture"
	HeaderMM7Consume          = "x-trueopen-ivc-consume"
	HeaderMM7Pin              = "x-trueopen-ivc-pin"
	HeaderMM7InputB64         = "x-trueopen-ivc-input-b64"
	HeaderMM7CommitmentSHA256 = "x-trueopen-ivc-commitment-sha256"
	HeaderMM7CommitmentBytes  = "x-trueopen-ivc-commitment-bytes"

	MM7StageRoutePrefix              = "/internal/ivc/stage"
	MM7ReadyzPath                    = "/internal/ivc/readyz"
	MM7SchemaIVOv1                   = "trueopen.mm7.ivo.v1"
	MM7SchemaAVOv1                   = "trueopen.mm7.avo.v1"
	MM7SchemaMultiPNGv1              = "trueopen.mm7.multi_png.v1"
	MM7MagicIVOP1V21                 = "IVOP1V21"
	MinMM7LoopbackSecretLen          = 16
	MaxMM7BatchImages                = 16
	MaxMM7HeaderInputBytes           = 16 << 10
	MaxMM7StageReadBytes             = 64 << 20
	DefaultMM7P1MaxOpeningBytes      = 176 << 20
	DefaultMM7P1MaxStageBundleBytes  = 237 << 20
	MaxMM7StageBundleFiles           = 3
	MM7DefaultFetchTimeout           = 10 * time.Second
	MM7DeferredOpeningSizeEstimate   = 4096

	// leafTypeMM7Commitment is the distinct RFC 6962 leaf type byte registered for
	// MM7 deferred commitment leaves (0x05: SHA-256(anchor-opening.ivo), E-9).
	leafTypeMM7Commitment = 0x05
	// leafTypeMM7InputDigest is the RFC 6962 leaf type byte approved for IVC1
	// MM7AnchorTree leaves[0] binding SHA-256(raw_order_input_bytes) (E-9).
	leafTypeMM7InputDigest = 0x06
)

var (
	mm7LoraIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

	// ErrMM7UntrustedEndpoint refuses any non-loopback / non-whitelisted upstream URL
	// before an HTTP request is built or a shared secret is attached.
	ErrMM7UntrustedEndpoint = errors.New("mm7 loopback client refuses non-loopback upstream endpoint")
	// ErrMM7RedirectRefused aborts any HTTP redirect so x-trueopen-ivc-token or
	// Bearer credentials can never leak across a 3xx Location header.
	ErrMM7RedirectRefused = errors.New("mm7 loopback client refuses HTTP redirects")
	// ErrMM7SecretInvalid refuses an empty or short loopback shared secret.
	ErrMM7SecretInvalid = errors.New("mm7 loopback shared secret must be at least 16 characters")
	// ErrMM7ContentPolicyRefused marks an HTTP 451 content safety policy refusal
	// from the local worker so TaskRunner halts immediately without retrying (中-2).
	ErrMM7ContentPolicyRefused = errors.New("mm7 content policy refused (HTTP 451)")
)

// ValidateMM7OrderID checks the canonical 64-lowercase-hex order ID rule
// enforced by cortexd and llm-multimodal-worker (R3-13 L-1: rejects ".", "..",
// uppercase hex, and any non-64-hex string).
func ValidateMM7OrderID(orderID string) error {
	if len(orderID) != RequestIDSize || !isLowerHex(orderID) {
		return fmt.Errorf("mm7 order_id %q must match ^[0-9a-f]{64}$", orderID)
	}
	return nil
}

// ParseMM7AllowedCIDRs parses an optional comma-separated CIDR whitelist (matching
// TRUEOPEN_IVC_ALLOWED_CIDRS, e.g. "172.17.0.1/32" for an isolated Docker bridge).
func ParseMM7AllowedCIDRs(raw string) ([]*net.IPNet, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	var nets []*net.IPNet
	for _, token := range strings.Split(trimmed, ",") {
		item := strings.TrimSpace(token)
		if item == "" {
			continue
		}
		_, network, err := net.ParseCIDR(item)
		if err != nil {
			return nil, fmt.Errorf("invalid mm7 allowed CIDR %q: %w", item, err)
		}
		nets = append(nets, network)
	}
	return nets, nil
}

func mm7IPAllowed(ip net.IP, allowed []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	for _, n := range allowed {
		if n != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

// ValidateMM7LoopbackURL verifies that rawURL is an http or https URL whose host is a
// literal loopback IP (127.0.0.0/8, ::1) or within allowedCIDRs. DNS hostnames (including
// "localhost" or external domains), userinfo, query parameters, and fragments are rejected
// so DNS rebinding or URL confusion can never exfiltrate TRUEOPEN_IVC_LOOPBACK_SECRET.
func ValidateMM7LoopbackURL(rawURL, allowedCIDRs string) (*url.URL, []*net.IPNet, error) {
	nets, err := ParseMM7AllowedCIDRs(allowedCIDRs)
	if err != nil {
		return nil, nil, err
	}
	clean := strings.TrimRight(strings.TrimSpace(rawURL), "/")
	parsed, err := url.Parse(clean)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, nil, fmt.Errorf("%w: %q is not a valid http or https URL", ErrMM7UntrustedEndpoint, rawURL)
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, nil, fmt.Errorf("%w: %q must not contain userinfo, query, or fragment", ErrMM7UntrustedEndpoint, rawURL)
	}
	host := parsed.Hostname()
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, nil, fmt.Errorf("%w: host %q must be a literal loopback IP (DNS hostnames are forbidden)", ErrMM7UntrustedEndpoint, host)
	}
	if !mm7IPAllowed(ip, nets) {
		return nil, nil, fmt.Errorf("%w: IP %s is neither loopback nor in mm7_allowed_cidrs", ErrMM7UntrustedEndpoint, ip.String())
	}
	return parsed, nets, nil
}

// MM7LoraCatalogEntry describes one whitelisted local LoRA entry from lora_catalog.yaml.
type MM7LoraCatalogEntry struct {
	LoraID           string   `yaml:"lora_id"`
	Filename         string   `yaml:"filename"`
	SHA256           string   `yaml:"sha256"`
	CompatibleModels []string `yaml:"compatible_models"`
	DefaultWeight    float64  `yaml:"default_weight"`
	MaxWeight        float64  `yaml:"max_weight"`
}

// MM7LoraCatalog maps on-chain LoRA SHA-256 digests to local whitelisted lora_id values
// and verified local .safetensors files under lora_root.
type MM7LoraCatalog struct {
	LoraRoot string
	bySHA256 map[string]MM7LoraCatalogEntry
}

// LoadMM7LoraCatalog parses a lora_catalog.yaml file compatible with llm-multimodal-worker.
func LoadMM7LoraCatalog(path string) (*MM7LoraCatalog, error) {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("read mm7 lora catalog %q: %w", cleanPath, err)
	}
	var doc struct {
		LoraRoot string                `yaml:"lora_root"`
		Loras    []MM7LoraCatalogEntry `yaml:"loras"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse mm7 lora catalog %q: %w", cleanPath, err)
	}
	root := strings.TrimSpace(doc.LoraRoot)
	if root != "" && !filepath.IsAbs(root) {
		return nil, fmt.Errorf("mm7 lora catalog %q lora_root %q must be an absolute path", cleanPath, root)
	}
	bySHA := make(map[string]MM7LoraCatalogEntry, len(doc.Loras))
	seenIDs := make(map[string]bool, len(doc.Loras))
	for _, entry := range doc.Loras {
		id := strings.TrimSpace(entry.LoraID)
		sha := strings.ToLower(strings.TrimSpace(entry.SHA256))
		if !mm7LoraIDPattern.MatchString(id) {
			return nil, fmt.Errorf("mm7 lora catalog %q has invalid lora_id %q", cleanPath, entry.LoraID)
		}
		if !IsLoraHash(sha) {
			return nil, fmt.Errorf("mm7 lora catalog %q entry %q has invalid sha256 %q", cleanPath, id, entry.SHA256)
		}
		if seenIDs[id] {
			return nil, fmt.Errorf("mm7 lora catalog %q duplicates lora_id %q", cleanPath, id)
		}
		if prev, dup := bySHA[sha]; dup {
			return nil, fmt.Errorf("mm7 lora catalog %q duplicates sha256 %s across lora_id %q and %q", cleanPath, sha, prev.LoraID, id)
		}
		if entry.DefaultWeight < 0 || math.IsNaN(entry.DefaultWeight) || math.IsInf(entry.DefaultWeight, 0) {
			return nil, fmt.Errorf("mm7 lora catalog %q entry %q has invalid default_weight %v", cleanPath, id, entry.DefaultWeight)
		}
		if entry.MaxWeight < 0 || math.IsNaN(entry.MaxWeight) || math.IsInf(entry.MaxWeight, 0) {
			return nil, fmt.Errorf("mm7 lora catalog %q entry %q has invalid max_weight %v", cleanPath, id, entry.MaxWeight)
		}
		if entry.MaxWeight > 0 && entry.DefaultWeight > entry.MaxWeight {
			return nil, fmt.Errorf("mm7 lora catalog %q entry %q default_weight %v exceeds max_weight %v", cleanPath, id, entry.DefaultWeight, entry.MaxWeight)
		}
		seenIDs[id] = true
		entry.LoraID = id
		entry.SHA256 = sha
		bySHA[sha] = entry
	}
	return &MM7LoraCatalog{LoraRoot: root, bySHA256: bySHA}, nil
}

// ResolveLoraID returns the whitelisted lora_id for sha256Hex from the catalog.
// Under R3-13 M-8, a nil catalog never falls back to sending raw sha256Hex as lora_id.
func (c *MM7LoraCatalog) ResolveLoraID(sha256Hex string) (string, bool) {
	if c == nil {
		return "", false
	}
	norm := strings.ToLower(strings.TrimSpace(sha256Hex))
	entry, ok := c.bySHA256[norm]
	if !ok {
		return "", false
	}
	return entry.LoraID, true
}

// ResolveLoraScaleMilli rejects an unresolved 0 scale_milli: omitted order LoRA
// weights MUST be resolved exclusively from the registered Entry's lora_whitelist,
// never from the local catalog or a hardcoded 1000 fallback (中-3).
func (c *MM7LoraCatalog) ResolveLoraScaleMilli(_ string, scaleMilli int64) (int64, error) {
	if scaleMilli > 0 {
		return scaleMilli, nil
	}
	return 0, errors.New("omitted LoRA scale_milli must be resolved from registered entry lora_whitelist, not local catalog")
}

// SHA256sForModel returns the sorted whitelisted LoRA SHA-256 digests in the catalog
// that are compatible with any of modelNames (or all catalog digests if modelNames is empty).
func (c *MM7LoraCatalog) SHA256sForModel(modelNames ...string) []string {
	if c == nil || len(c.bySHA256) == 0 {
		return nil
	}
	var candidates []string
	for _, m := range modelNames {
		if trimmed := strings.TrimSpace(m); trimmed != "" {
			candidates = append(candidates, trimmed)
		}
	}
	var out []string
	for sha, entry := range c.bySHA256 {
		if len(candidates) == 0 {
			out = append(out, sha)
			continue
		}
		for _, allowed := range entry.CompatibleModels {
			allowedTrim := strings.TrimSpace(allowed)
			matched := false
			for _, cand := range candidates {
				if allowedTrim == cand {
					matched = true
					break
				}
			}
			if matched {
				out = append(out, sha)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// ValidateOrderLora enforces whitelist membership, real compatible_models matching,
// default_weight resolution, and max_weight against the local MM7 LoRA catalog (D-10, R3-11 & R3-13 M-8).
// It returns ("") on pass or a deterministic refusal reason string when the order LoRA cannot be honoured.
func (c *MM7LoraCatalog) ValidateOrderLora(sha256Hex string, scaleMilli int64, modelNames ...string) (MM7LoraCatalogEntry, string) {
	if c == nil {
		return MM7LoraCatalogEntry{}, "lora_catalog_required"
	}
	entry, ok := c.Lookup(sha256Hex)
	if !ok {
		return MM7LoraCatalogEntry{}, "lora_not_whitelisted"
	}
	var candidateModels []string
	for _, m := range modelNames {
		if trimmed := strings.TrimSpace(m); trimmed != "" {
			candidateModels = append(candidateModels, trimmed)
		}
	}
	if len(entry.CompatibleModels) == 0 || len(candidateModels) == 0 {
		return MM7LoraCatalogEntry{}, "lora_model_incompatible"
	}
	compatible := false
	for _, allowed := range entry.CompatibleModels {
		allowedTrim := strings.TrimSpace(allowed)
		for _, cand := range candidateModels {
			if allowedTrim == cand {
				compatible = true
				break
			}
		}
		if compatible {
			break
		}
	}
	if !compatible {
		return MM7LoraCatalogEntry{}, "lora_model_incompatible"
	}
	if scaleMilli <= 0 {
		return MM7LoraCatalogEntry{}, "lora_default_scale_missing"
	}
	if entry.MaxWeight > 0 {
		maxScaleMilli := int64(math.Round(entry.MaxWeight * 1000.0))
		if scaleMilli > maxScaleMilli {
			return MM7LoraCatalogEntry{}, "lora_weight_exceeds_max"
		}
	}
	return entry, ""
}

// Lookup returns the catalog entry for sha256Hex when registered.
func (c *MM7LoraCatalog) Lookup(sha256Hex string) (MM7LoraCatalogEntry, bool) {
	if c == nil {
		return MM7LoraCatalogEntry{}, false
	}
	e, ok := c.bySHA256[strings.ToLower(strings.TrimSpace(sha256Hex))]
	return e, ok
}

// LoraSource returns an imgvid.LoraSource backed by the catalog's local lora_root,
// refusing path traversal and symlinks escaping lora_root.
func (c *MM7LoraCatalog) LoraSource() (LoraSource, bool) {
	if c == nil || strings.TrimSpace(c.LoraRoot) == "" {
		return LoraSource{}, false
	}
	return LoraSource{
		Name: "local-mm7-lora-catalog",
		Open: func(_ context.Context, sha256Hex string) (io.ReadCloser, error) {
			entry, ok := c.Lookup(sha256Hex)
			if !ok {
				return nil, finalRead("LoRA %s is not in local lora_catalog", sha256Hex)
			}
			rel := strings.TrimSpace(entry.Filename)
			if rel == "" || filepath.IsAbs(rel) || strings.Contains(rel, "..") || !strings.HasSuffix(rel, ".safetensors") {
				return nil, finalRead("catalog filename %q is unsafe", rel)
			}
			rootReal, err := filepath.EvalSymlinks(c.LoraRoot)
			if err != nil {
				return nil, finalRead("resolve lora_root: %v", err)
			}
			cand := filepath.Join(rootReal, rel)
			targetReal, err := filepath.EvalSymlinks(cand)
			if err != nil {
				return nil, finalRead("open catalog LoRA: %v", err)
			}
			relCheck, err := filepath.Rel(rootReal, targetReal)
			if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
				return nil, finalRead("catalog LoRA escapes lora_root")
			}
			f, err := os.Open(targetReal)
			if err != nil {
				return nil, finalRead("open catalog LoRA: %v", err)
			}
			info, sErr := f.Stat()
			if sErr != nil || !info.Mode().IsRegular() {
				_ = f.Close()
				return nil, finalRead("catalog LoRA is not a regular file")
			}
			return f, nil
		},
	}, true
}

// LocalDirLoraSource builds a LoraSource reading <dir>/<sha256>.safetensors from a local directory.
func LocalDirLoraSource(dir string) (LoraSource, bool) {
	clean := strings.TrimSpace(dir)
	if clean == "" {
		return LoraSource{}, false
	}
	return LoraSource{
		Name: "local-whitelisted-lora-dir",
		Open: func(_ context.Context, sha256Hex string) (io.ReadCloser, error) {
			if !IsLoraHash(sha256Hex) {
				return nil, finalRead("invalid LoRA hash")
			}
			f, err := os.Open(filepath.Join(clean, LoraFileName(sha256Hex)))
			if err != nil {
				return nil, finalRead("not in local LoRA directory: %v", err)
			}
			info, sErr := f.Stat()
			if sErr != nil || !info.Mode().IsRegular() {
				_ = f.Close()
				return nil, finalRead("local LoRA is not a regular file")
			}
			return f, nil
		},
	}, true
}

// MM7MTLSConfig configures strict TLS 1.3 mutual authentication between cortexd
// and local llm-multimodal-worker / stage endpoints (D-9).
type MM7MTLSConfig struct {
	CAFile         string
	PubkeyHash     string
	ClientCertFile string
	ClientKeyFile  string
	ServerName     string
}

// Enabled reports whether any mTLS file or pin is configured.
func (m *MM7MTLSConfig) Enabled() bool {
	if m == nil {
		return false
	}
	return strings.TrimSpace(m.CAFile) != "" ||
		strings.TrimSpace(m.PubkeyHash) != "" ||
		strings.TrimSpace(m.ClientCertFile) != "" ||
		strings.TrimSpace(m.ClientKeyFile) != "" ||
		strings.TrimSpace(m.ServerName) != ""
}

func readOwnerOnlyFile(path string, maxBytes int64) ([]byte, error) {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return nil, errors.New("empty file path")
	}
	linfo, err := os.Lstat(cleanPath)
	if err != nil {
		return nil, err
	}
	if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%q must be a regular file", cleanPath)
	}
	f, err := os.Open(cleanPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, fmt.Errorf("%q must be a regular file without symlink swap", cleanPath)
	}
	if finfo.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%q must have owner-only permissions (mode & 0077 == 0), got %04o", cleanPath, finfo.Mode().Perm())
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("%q exceeds %d bytes", cleanPath, maxBytes)
	}
	return raw, nil
}

// BuildTLSConfig loads the CA bundle, verifies ClientKeyFile has owner-only permissions
// (mode & 0077 == 0), loads the client X.509 keypair, enforces TLS 1.3, and pins the
// server's SubjectPublicKeyInfo SHA-256 digest (F-2 / H-3).
func (m *MM7MTLSConfig) BuildTLSConfig() (*tls.Config, error) {
	if !m.Enabled() {
		return nil, nil
	}
	caPath := strings.TrimSpace(m.CAFile)
	certPath := strings.TrimSpace(m.ClientCertFile)
	keyPath := strings.TrimSpace(m.ClientKeyFile)
	rawPin := strings.TrimSpace(m.PubkeyHash)
	if caPath == "" || certPath == "" || keyPath == "" || rawPin == "" {
		return nil, errors.New("mm7 mTLS requires ca_file, pubkey_hash, client_cert_file, and client_key_file")
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read mm7 mTLS ca_file %q: %w", caPath, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("mm7 mTLS ca_file %q contains no valid PEM certificate", caPath)
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read mm7 mTLS client_cert_file %q: %w", certPath, err)
	}
	keyPEM, err := readOwnerOnlyFile(keyPath, 64<<10)
	if err != nil {
		return nil, fmt.Errorf("read mm7 mTLS client_key_file: %w", err)
	}
	defer clear(keyPEM)
	clientCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load mm7 mTLS client keypair: %w", err)
	}

	var wantSPKI [32]byte
	norm := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(rawPin, "sha256:"), "0x"))
	decoded, hErr := hex.DecodeString(norm)
	if hErr != nil || len(decoded) != 32 {
		return nil, fmt.Errorf("mm7 mTLS pubkey_hash %q must be 64 hex characters", rawPin)
	}
	copy(wantSPKI[:], decoded)

	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		RootCAs:      pool,
		Certificates: []tls.Certificate{clientCert},
		ServerName:   strings.TrimSpace(m.ServerName),
	}
	pinCopy := wantSPKI
	tlsCfg.VerifyPeerCertificate = func(_ [][]byte, verifiedChains [][]*x509.Certificate) error {
		if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
			return errors.New("mm7 mTLS peer presented no verified certificate chain")
		}
		got := sha256.Sum256(verifiedChains[0][0].RawSubjectPublicKeyInfo)
		if got != pinCopy {
			return fmt.Errorf("mm7 mTLS server SPKI sha256 %x != pinned %x", got, pinCopy)
		}
		return nil
	}
	return tlsCfg, nil
}

// MM7LoopbackClient talks to a local llm-multimodal-worker FastAPI process over
// strict loopback HTTP/HTTPS (with optional TLS 1.3 mTLS), injecting x-trueopen-ivc-*
// headers with consume=defer during generation and driving post-lottery two-phase
// /internal/ivc/stage/{order_id} pin (POST), non-destructive idempotent read (GET),
// streaming tar bundle recovery (GET /bundle), and explicit confirm/destroy (DELETE) IPC.
type MM7LoopbackClient struct {
	BaseURL                   string
	ModelBaseURLs             map[string]string
	Secret                    string
	BearerToken               string
	AllowedCIDRs              string
	MTLS                      *MM7MTLSConfig
	LoraCatalog               *MM7LoraCatalog
	Transport                 http.RoundTripper
	GenerateTimeout           time.Duration
	FetchTimeout              time.Duration
	MaxFileBytes              int64
	MaxOpeningBytes                int64
	MaxStageBundleBytes            int64
	AllowTestRecomputeBackend      bool
	AllowInsecurePlainHTTPForTests bool
}

// ForModel returns a shallow copy of c routed to the per-model service URL when
// any non-empty model name in names matches ModelBaseURLs, or c itself otherwise (R3-12 M-1).
func (c *MM7LoopbackClient) ForModel(names ...string) *MM7LoopbackClient {
	if c == nil || len(c.ModelBaseURLs) == 0 {
		return c
	}
	for _, name := range names {
		key := strings.TrimSpace(name)
		if key == "" {
			continue
		}
		if mapped := strings.TrimSpace(c.ModelBaseURLs[key]); mapped != "" {
			clone := *c
			clone.BaseURL = mapped
			clone.ModelBaseURLs = nil
			return &clone
		}
	}
	return c
}

// AllBaseURLs returns the deduplicated sorted list of BaseURL and every mapped URL
// in ModelBaseURLs so readiness probes verify all configured MM7 worker processes.
func (c *MM7LoopbackClient) AllBaseURLs() []string {
	if c == nil {
		return nil
	}
	seen := map[string]bool{}
	var urls []string
	add := func(raw string) {
		clean := strings.TrimRight(strings.TrimSpace(raw), "/")
		if clean != "" && !seen[clean] {
			seen[clean] = true
			urls = append(urls, clean)
		}
	}
	add(c.BaseURL)
	for _, u := range c.ModelBaseURLs {
		add(u)
	}
	sort.Strings(urls)
	return urls
}

// ValidateConfig checks BaseURL, every entry in ModelBaseURLs, and the shared secret
// length before any request runs.
func (c *MM7LoopbackClient) ValidateConfig() (*url.URL, []*net.IPNet, string, error) {
	if c == nil {
		return nil, nil, "", errors.New("mm7 loopback client is nil")
	}
	parsed, nets, err := ValidateMM7LoopbackURL(c.BaseURL, c.AllowedCIDRs)
	if err != nil {
		return nil, nil, "", err
	}
	mtlsEnabled := c.MTLS != nil && c.MTLS.Enabled()
	if !c.AllowInsecurePlainHTTPForTests && !mtlsEnabled {
		return nil, nil, "", fmt.Errorf("%w: mm7 loopback requires TLS 1.3 mTLS + pinned pubkey_hash by default", ErrMM7UntrustedEndpoint)
	}
	requireHTTPS := mtlsEnabled || !c.AllowInsecurePlainHTTPForTests
	if requireHTTPS && parsed.Scheme != "https" {
		return nil, nil, "", fmt.Errorf("%w: mm7 mTLS requires https:// service_url, got %q", ErrMM7UntrustedEndpoint, c.BaseURL)
	}
	for modelKey, rawURL := range c.ModelBaseURLs {
		if strings.TrimSpace(modelKey) == "" {
			return nil, nil, "", errors.New("mm7 model_service_urls contains an empty model key")
		}
		mParsed, _, mErr := ValidateMM7LoopbackURL(rawURL, c.AllowedCIDRs)
		if mErr != nil {
			return nil, nil, "", fmt.Errorf("mm7 model_service_urls[%q]: %w", modelKey, mErr)
		}
		if requireHTTPS && mParsed.Scheme != "https" {
			return nil, nil, "", fmt.Errorf("%w: mm7 mTLS requires https:// model_service_urls[%q], got %q", ErrMM7UntrustedEndpoint, modelKey, rawURL)
		}
	}
	if mtlsEnabled {
		if _, tErr := c.MTLS.BuildTLSConfig(); tErr != nil {
			return nil, nil, "", tErr
		}
	}
	secret := strings.TrimSpace(c.Secret)
	if len(secret) < MinMM7LoopbackSecretLen {
		return nil, nil, "", ErrMM7SecretInvalid
	}
	return parsed, nets, secret, nil
}

func (c *MM7LoopbackClient) httpClient(nets []*net.IPNet) (*http.Client, error) {
	rt := c.Transport
	if rt == nil {
		var transport *http.Transport
		if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
			transport = base.Clone()
		} else {
			transport = &http.Transport{}
		}
		dialer := &net.Dialer{
			Timeout:   localIVCDialTimeout,
			KeepAlive: localIVCKeepAlive,
		}
		transport.Proxy = nil // Never route loopback secrets through HTTP_PROXY.
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid dial address %q", ErrMM7UntrustedEndpoint, addr)
			}
			ip := net.ParseIP(host)
			if !mm7IPAllowed(ip, nets) {
				return nil, fmt.Errorf("%w: dial target %q is not loopback", ErrMM7UntrustedEndpoint, host)
			}
			return dialer.DialContext(ctx, network, addr)
		}
		if c.MTLS != nil && c.MTLS.Enabled() {
			tlsCfg, err := c.MTLS.BuildTLSConfig()
			if err != nil {
				return nil, err
			}
			transport.TLSClientConfig = tlsCfg
		}
		transport.MaxIdleConns = localIVCMaxIdleConns
		transport.MaxIdleConnsPerHost = localIVCMaxIdleConnsPerHost
		transport.IdleConnTimeout = localIVCIdleConnTimeout
		rt = transport
	}
	return &http.Client{
		Transport: rt,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func (c *MM7LoopbackClient) doRequest(
	ctx context.Context,
	method, path string,
	headers map[string]string,
	body []byte,
	limit int64,
	attachSecret bool,
	attachBearer bool,
) ([]byte, http.Header, int, error) {
	return c.doRequestWithContentType(ctx, method, path, "application/json", headers, body, limit, attachSecret, attachBearer)
}

func (c *MM7LoopbackClient) doRequestWithContentType(
	ctx context.Context,
	method, path, contentType string,
	headers map[string]string,
	body []byte,
	limit int64,
	attachSecret bool,
	attachBearer bool,
) ([]byte, http.Header, int, error) {
	base, nets, secret, err := c.ValidateConfig()
	if err != nil {
		return nil, nil, 0, err
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, base.String()+path, reader)
	if err != nil {
		return nil, nil, 0, err
	}
	if body != nil && contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if attachSecret {
		req.Header.Set(HeaderMM7Token, secret)
	}
	if attachBearer {
		if bearer := strings.TrimSpace(c.BearerToken); bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	hc, err := c.httpClient(nets)
	if err != nil {
		return nil, nil, 0, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("mm7 worker %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, resp.Header, resp.StatusCode, fmt.Errorf("mm7 worker %s %s: %w (status %d)", method, path, ErrMM7RedirectRefused, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, maxServiceErrorBytes))
		msg := extractMM7ErrorMessage(rawErr)
		return nil, resp.Header, resp.StatusCode, &ServiceError{
			Path:    path,
			Status:  resp.StatusCode,
			Message: msg,
		}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, resp.Header, resp.StatusCode, fmt.Errorf("mm7 worker %s: read body: %w", path, err)
	}
	if int64(len(raw)) > limit {
		return nil, resp.Header, resp.StatusCode, fmt.Errorf("mm7 worker %s answered more than %d bytes", path, limit)
	}
	if resp.ContentLength >= 0 && int64(len(raw)) != resp.ContentLength {
		return nil, resp.Header, resp.StatusCode, fmt.Errorf("mm7 worker %s answered %d of %d bytes", path, len(raw), resp.ContentLength)
	}
	return raw, resp.Header, resp.StatusCode, nil
}

func extractMM7ErrorMessage(raw []byte) string {
	var envelope struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &envelope) == nil && (envelope.Error.Code != "" || envelope.Error.Message != "") {
		if envelope.Error.Code != "" && envelope.Error.Message != "" {
			return envelope.Error.Code + ": " + envelope.Error.Message
		}
		if envelope.Error.Code != "" {
			return envelope.Error.Code
		}
		return envelope.Error.Message
	}
	var simple struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &simple) == nil && simple.Error != "" {
		return simple.Error
	}
	return strings.TrimSpace(string(raw))
}

// Healthz probes GET /healthz across BaseURL and any mapped ModelBaseURLs.
func (c *MM7LoopbackClient) Healthz(ctx context.Context) error {
	if _, _, _, err := c.ValidateConfig(); err != nil {
		return err
	}
	for _, baseURL := range c.AllBaseURLs() {
		sub := *c
		sub.BaseURL = baseURL
		sub.ModelBaseURLs = nil
		reqCtx, cancel := context.WithTimeout(ctx, orDefault(c.FetchTimeout, MM7DefaultFetchTimeout))
		body, _, _, err := sub.doRequest(reqCtx, http.MethodGet, "/healthz", nil, nil, maxServiceJSONBytes, false, true)
		cancel()
		if err != nil {
			return err
		}
		var snap struct {
			Status string `json:"status"`
			Hung   bool   `json:"hung"`
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(body, &snap); err != nil {
			return fmt.Errorf("decode mm7 /healthz (%s): %w", baseURL, err)
		}
		if snap.Hung || (snap.Status != "" && snap.Status != "ok") {
			return fmt.Errorf("mm7 worker unhealthy (%s): status=%q hung=%v reason=%q", baseURL, snap.Status, snap.Hung, snap.Reason)
		}
	}
	return nil
}

// MM7URLReadyz holds the detailed readiness and capability state reported by one
// authenticated MM7 worker URL on GET /internal/ivc/readyz (D-9, E-1, E-5, E-8).
type MM7URLReadyz struct {
	OK                            bool
	Models                        map[string]bool
	RecomputeBackend              string
	GuidanceMilliByModel          map[string]int64
	LoraWhitelistSHA256s          map[string]bool
	HasLoraWhitelist              bool
	AcceptingIVCOrders            bool
	BackpressureReason            string
	StartupLoraWarmupCompleted    bool
	HasStartupLoraWarmupCompleted bool
	RegistrationHash              string
}

// MM7ReadyzStatus reports the authenticated readiness and served model set across
// all configured MM7 worker URLs (R3-12 H-8 & M-1, R4 D-9 & E-8).
type MM7ReadyzStatus struct {
	OK         bool
	Models     map[string]bool
	ByURL      map[string]map[string]bool
	URLDetails map[string]MM7URLReadyz
}

// Readyz probes GET /internal/ivc/readyz with x-trueopen-ivc-token attached on
// BaseURL and every URL in ModelBaseURLs (R3-12 H-8 & M-1). If the loopback secret
// or source CIDR is misconfigured (e.g. Docker bridge without secret/CIDR), the
// worker returns 401/403 and Readyz fails closed before any order is accepted.
func (c *MM7LoopbackClient) Readyz(ctx context.Context) (MM7ReadyzStatus, error) {
	if _, _, _, err := c.ValidateConfig(); err != nil {
		return MM7ReadyzStatus{}, err
	}
	out := MM7ReadyzStatus{
		OK:         true,
		Models:     map[string]bool{},
		ByURL:      map[string]map[string]bool{},
		URLDetails: map[string]MM7URLReadyz{},
	}
	for _, baseURL := range c.AllBaseURLs() {
		sub := *c
		sub.BaseURL = baseURL
		sub.ModelBaseURLs = nil
		reqCtx, cancel := context.WithTimeout(ctx, orDefault(c.FetchTimeout, MM7DefaultFetchTimeout))
		body, _, _, err := sub.doRequest(reqCtx, http.MethodGet, MM7ReadyzPath, nil, nil, maxServiceJSONBytes, true, true)
		cancel()
		if err != nil {
			return MM7ReadyzStatus{}, err
		}
		var snap struct {
			OK                         *bool             `json:"ok"`
			Status                     string            `json:"status"`
			Hung                       bool              `json:"hung"`
			Reason                     string            `json:"reason"`
			BackpressureReason         string            `json:"backpressure_reason"`
			Models                     []json.RawMessage `json:"models"`
			RecomputeBackend           string            `json:"recompute_backend"`
			GuidanceMilliByModel       map[string]int64  `json:"guidance_milli_by_model"`
			LoraWhitelistSHA256s       *[]string         `json:"lora_whitelist_sha256s"`
			AcceptingIVCOrders         *bool             `json:"accepting_ivc_orders"`
			StartupLoraWarmupCompleted *bool             `json:"startup_lora_warmup_completed"`
			RegistrationHash           string            `json:"registration_hash"`
		}
		if err := json.Unmarshal(body, &snap); err != nil {
			return MM7ReadyzStatus{}, fmt.Errorf("decode mm7 %s (%s): %w", MM7ReadyzPath, baseURL, err)
		}
		isOK := !snap.Hung && ((snap.OK != nil && *snap.OK) || (snap.OK == nil && snap.Status == "ok"))
		if !isOK {
			return MM7ReadyzStatus{}, fmt.Errorf("mm7 worker %s not ready: ok=%v status=%q hung=%v reason=%q", baseURL, snap.OK != nil && *snap.OK, snap.Status, snap.Hung, snap.Reason)
		}
		perURL := map[string]bool{}
		for _, item := range snap.Models {
			var asStr string
			if json.Unmarshal(item, &asStr) == nil {
				if trimmed := strings.TrimSpace(asStr); trimmed != "" {
					out.Models[trimmed] = true
					perURL[trimmed] = true
				}
				continue
			}
			var asObj struct {
				ID    string `json:"id"`
				Model string `json:"model"`
			}
			if json.Unmarshal(item, &asObj) == nil {
				if id := strings.TrimSpace(asObj.ID); id != "" {
					out.Models[id] = true
					perURL[id] = true
				} else if m := strings.TrimSpace(asObj.Model); m != "" {
					out.Models[m] = true
					perURL[m] = true
				}
			}
		}
		guidanceMap := make(map[string]int64, len(snap.GuidanceMilliByModel))
		for k, v := range snap.GuidanceMilliByModel {
			if trimmed := strings.TrimSpace(k); trimmed != "" {
				guidanceMap[trimmed] = v
			}
		}
		loraSet := map[string]bool{}
		hasLoraSet := snap.LoraWhitelistSHA256s != nil
		if snap.LoraWhitelistSHA256s != nil {
			for _, s := range *snap.LoraWhitelistSHA256s {
				if norm := strings.ToLower(strings.TrimSpace(s)); norm != "" {
					loraSet[norm] = true
				}
			}
		}
		accepting := true
		if snap.AcceptingIVCOrders != nil {
			accepting = *snap.AcceptingIVCOrders
		}
		bpReason := strings.TrimSpace(snap.BackpressureReason)
		if bpReason == "" {
			bpReason = strings.TrimSpace(snap.Reason)
		}
		warmupDone := false
		hasWarmupDone := snap.StartupLoraWarmupCompleted != nil
		if snap.StartupLoraWarmupCompleted != nil {
			warmupDone = *snap.StartupLoraWarmupCompleted
		}
		regHashNorm := strings.ToLower(strings.TrimSpace(snap.RegistrationHash))
		if regHashNorm != "" && !strings.HasPrefix(regHashNorm, "0x") {
			regHashNorm = "0x" + regHashNorm
		}
		out.ByURL[baseURL] = perURL
		out.URLDetails[baseURL] = MM7URLReadyz{
			OK:                            true,
			Models:                        perURL,
			RecomputeBackend:              strings.TrimSpace(snap.RecomputeBackend),
			GuidanceMilliByModel:          guidanceMap,
			LoraWhitelistSHA256s:          loraSet,
			HasLoraWhitelist:              hasLoraSet,
			AcceptingIVCOrders:            accepting,
			BackpressureReason:            bpReason,
			StartupLoraWarmupCompleted:    warmupDone,
			HasStartupLoraWarmupCompleted: hasWarmupDone,
			RegistrationHash:              regHashNorm,
		}
	}
	return out, nil
}

type mm7LoraItemJSON struct {
	LoraID string  `json:"lora_id"`
	SHA256 string  `json:"sha256"`
	Weight float64 `json:"weight"`
}

type mm7ImageRequestJSON struct {
	Model          string            `json:"model"`
	Prompt         string            `json:"prompt"`
	NegativePrompt *string           `json:"negative_prompt"`
	N              int               `json:"n"`
	Width          uint64            `json:"width"`
	Height         uint64            `json:"height"`
	Steps          uint64            `json:"steps"`
	GuidanceScale  float64           `json:"guidance_scale"`
	Seed           int64             `json:"seed"`
	ResponseFormat string            `json:"response_format"`
	FaceDetailer   bool              `json:"face_detailer,omitempty"`
	Strength       *float64          `json:"strength,omitempty"`
	Image          string            `json:"image,omitempty"`
	Mask           string            `json:"mask,omitempty"`
	Loras          []mm7LoraItemJSON `json:"loras,omitempty"`
}

type mm7SpeechRequestJSON struct {
	Model          string  `json:"model"`
	Input          string  `json:"input"`
	Voice          string  `json:"voice"`
	ResponseFormat string  `json:"response_format"`
	Speed          float64 `json:"speed"`
	Language       string  `json:"language,omitempty"`
	Instruct       *string `json:"instruct,omitempty"`
}

type mm7MultiPNGEnvelope struct {
	ImagesB64 []string `json:"images_b64"`
	N         int      `json:"n"`
	Schema    string   `json:"schema"`
}

// PackMM7MultiPNG encodes n >= 1 delivered PNG images into the canonical output.bin
// wire payload: raw PNG bytes when n == 1, or sorted-key compact JSON
// `{"images_b64":[...],"n":n,"schema":"trueopen.mm7.multi_png.v1"}\n` when n > 1.
func PackMM7MultiPNG(pngs [][]byte) ([]byte, error) {
	if len(pngs) == 0 || len(pngs) > MaxMM7BatchImages {
		return nil, fmt.Errorf("mm7 image batch count %d out of bounds (1..%d)", len(pngs), MaxMM7BatchImages)
	}
	for i, img := range pngs {
		if len(img) == 0 || !bytes.HasPrefix(img, pngSignature) {
			return nil, fmt.Errorf("mm7 image[%d] is not a valid PNG", i)
		}
	}
	if len(pngs) == 1 {
		return bytes.Clone(pngs[0]), nil
	}
	b64s := make([]string, len(pngs))
	for i, img := range pngs {
		b64s[i] = base64.StdEncoding.EncodeToString(img)
	}
	raw, err := json.Marshal(mm7MultiPNGEnvelope{
		ImagesB64: b64s,
		N:         len(pngs),
		Schema:    MM7SchemaMultiPNGv1,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal mm7 multi_png envelope: %w", err)
	}
	canonical, err := CanonicalJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("canonicalize mm7 multi_png envelope: %w", err)
	}
	return append(canonical, '\n'), nil
}

// UnpackMM7MultiPNG unpacks an output.bin payload into n >= 1 raw PNG byte slices,
// reading raw PNG bytes when wantN == 1 (or when wantN <= 0 and raw starts with
// the PNG signature) and trueopen.mm7.multi_png.v1 JSON when n > 1.
func UnpackMM7MultiPNG(raw []byte, wantN int) ([][]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty delivered image payload")
	}
	if wantN == 1 || (wantN <= 0 && bytes.HasPrefix(raw, pngSignature)) {
		if !bytes.HasPrefix(raw, pngSignature) {
			return nil, errors.New("delivered single-image payload is not a PNG")
		}
		return [][]byte{bytes.Clone(raw)}, nil
	}
	var env mm7MultiPNGEnvelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, fmt.Errorf("decode mm7 multi_png JSON: %w", err)
	}
	if env.Schema != MM7SchemaMultiPNGv1 {
		return nil, fmt.Errorf("unexpected multi_png schema %q, want %q", env.Schema, MM7SchemaMultiPNGv1)
	}
	if env.N <= 1 || env.N > MaxMM7BatchImages {
		return nil, fmt.Errorf("multi_png n=%d out of bounds (2..%d)", env.N, MaxMM7BatchImages)
	}
	if wantN > 0 && env.N != wantN {
		return nil, fmt.Errorf("multi_png n=%d != expected %d", env.N, wantN)
	}
	if len(env.ImagesB64) != env.N {
		return nil, fmt.Errorf("multi_png carries %d images_b64 entries for n=%d", len(env.ImagesB64), env.N)
	}
	out := make([][]byte, env.N)
	for i, b64 := range env.ImagesB64 {
		if b64 == "" {
			return nil, fmt.Errorf("multi_png images_b64[%d] is empty", i)
		}
		img, err := base64.StdEncoding.Strict().DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("decode multi_png images_b64[%d]: %w", i, err)
		}
		if !bytes.HasPrefix(img, pngSignature) {
			return nil, fmt.Errorf("multi_png images_b64[%d] is not a PNG", i)
		}
		out[i] = img
	}
	return out, nil
}

// Generate forwards a V1-auditable image or TTS speech order to local
// llm-multimodal-worker without additional raw input bytes. Callers holding the
// signed raw order input bytes should prefer GenerateWithInput so the worker
// stages input + output + opening together on host tmpfs (R3-7).
func (c *MM7LoopbackClient) Generate(
	ctx context.Context,
	registry Registry,
	request Request,
	taskType TaskType,
	timeout time.Duration,
) (Generated, error) {
	return c.GenerateWithInput(ctx, registry, request, nil, taskType, timeout)
}

// GenerateWithInput forwards a V1-auditable image or TTS speech order to local
// llm-multimodal-worker with x-trueopen-ivc-* headers (consume=defer, pin=1,
// plus x-trueopen-ivc-input-b64 or PUT /internal/ivc/stage/{order_id}/input),
// reads back the staged commitment non-destructively to obtain its real byte
// size and self-check its base JSON structure before any receipt is signed
// (R3-13 M-3), and builds the RFC 6962 AnchorRoot and OutputFilePath.
func (c *MM7LoopbackClient) GenerateWithInput(
	ctx context.Context,
	registry Registry,
	request Request,
	rawInput []byte,
	taskType TaskType,
	timeout time.Duration,
) (Generated, error) {
	if err := ValidateMM7OrderID(request.RequestID); err != nil {
		return Generated{}, err
	}
	if request.Seed > math.MaxInt64 {
		return Generated{}, &InputError{Reason: ReasonSeedRange}
	}
	entry, err := registry.Entry(request.Model)
	if err != nil {
		return Generated{}, err
	}
	if err := entry.checkRequestKind(request, taskType); err != nil {
		return Generated{}, err
	}
	mediaType, err := MediaTypeFor(taskType)
	if err != nil {
		return Generated{}, err
	}
	if timeout <= 0 {
		timeout = orDefault(c.GenerateTimeout, DefaultGenerateTimeout)
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	workerModel := strings.TrimSpace(entry.WorkerModel)
	if workerModel == "" {
		workerModel = request.Model
	}
	target := c.ForModel(request.Model, workerModel)
	if _, _, _, err := target.ValidateConfig(); err != nil {
		return Generated{}, err
	}

	ivcHeaders := map[string]string{
		HeaderMM7OrderID: request.RequestID,
		HeaderMM7Seed:    strconv.FormatUint(request.Seed, 10),
		HeaderMM7Capture: "1",
		HeaderMM7Consume: "defer",
		HeaderMM7Pin:     "1",
	}
	needsPostStageInputPut := false
	if len(rawInput) > 0 {
		if len(rawInput) <= MaxMM7HeaderInputBytes {
			ivcHeaders[HeaderMM7InputB64] = base64.StdEncoding.EncodeToString(rawInput)
		} else {
			if pErr := target.PutStageInput(reqCtx, request.RequestID, rawInput); pErr != nil {
				var svcErr *ServiceError
				if errors.As(pErr, &svcErr) && svcErr.Status == http.StatusNotFound {
					needsPostStageInputPut = true
				} else {
					return Generated{}, pErr
				}
			}
		}
	}
	maxBytes := orDefault64(target.MaxFileBytes, DefaultMaxFileBytes)

	var (
		file        []byte
		respHeaders http.Header
	)
	switch taskType {
	case ImageGeneration:
		wantN := 1
		if request.N > 1 {
			wantN = int(request.N)
		} else if entry.N > 1 {
			wantN = entry.N
		}
		if wantN < 1 || wantN > MaxMM7BatchImages {
			return Generated{}, fmt.Errorf("mm7 image count n=%d out of supported bounds (1..%d)", wantN, MaxMM7BatchImages)
		}
		guidanceScale := request.Guidance
		if guidanceScale <= 0 {
			if entry.OrderInput != nil && entry.OrderInput.GuidanceMilliMin > 0 {
				guidanceScale = float64(entry.OrderInput.GuidanceMilliMin) / 1000.0
			} else if entry.GuidanceMilliMin > 0 {
				guidanceScale = float64(entry.GuidanceMilliMin) / 1000.0
			} else {
				return Generated{}, &InputError{Reason: ReasonGuidanceRange}
			}
		}
		endpoint := "/images/generations"
		var strength *float64
		if len(request.ReferenceImages) >= 1 {
			if request.StrengthMilli > 0 {
				s := float64(request.StrengthMilli) / 1000.0
				strength = &s
			} else if entry.Strength != nil {
				strength = entry.Strength
			} else if entry.StrengthMilli > 0 {
				s := float64(entry.StrengthMilli) / 1000.0
				strength = &s
			} else if entry.OrderInput != nil && entry.OrderInput.DefaultStrengthMilli > 0 {
				s := float64(entry.OrderInput.DefaultStrengthMilli) / 1000.0
				strength = &s
			} else if entry.OrderInput != nil && entry.OrderInput.AllowStrengthMilli {
				s := float64(DefaultP1StrengthMilli) / 1000.0
				strength = &s
			}
		} else if entry.OrderInput == nil || !entry.OrderInput.isP1Mode() {
			strength = entry.Strength
			if strength == nil && entry.StrengthMilli > 0 {
				s := float64(entry.StrengthMilli) / 1000.0
				strength = &s
			}
		}
		payload := mm7ImageRequestJSON{
			Model:          workerModel,
			Prompt:         request.Prompt,
			N:              wantN,
			Width:          request.Width,
			Height:         request.Height,
			Steps:          request.Steps,
			GuidanceScale:  guidanceScale,
			Seed:           int64(request.Seed),
			ResponseFormat: "b64_json",
			FaceDetailer:   entry.FaceDetailer,
			Strength:       strength,
		}
		// D-10: Explicitly distinguish negative_prompt: null (nil pointer -> JSON null, worker uses
		// registered default_negative_prompt) from negative_prompt: "" (non-nil pointer to "", sent
		// verbatim to text encoders; fixes the old `if request.NegativePrompt != ""` bug).
		if !request.NegativePromptNil {
			neg := request.NegativePrompt
			payload.NegativePrompt = &neg
		}
		if len(request.ReferenceImages) > 2 {
			return Generated{}, &RequestError{Reason: ReasonReferenceCount}
		}
		if entry.OrderInput != nil && entry.OrderInput.isP1Mode() && len(request.ReferenceImages) > 1 {
			return Generated{}, &InputError{Reason: ReasonMaskNotSupported}
		}
		if entry.OrderInput != nil && len(entry.OrderInput.ReferenceRoles) > 0 {
			if len(request.ReferenceImages) > len(entry.OrderInput.ReferenceRoles) {
				return Generated{}, &RequestError{Reason: ReasonReferenceCount}
			}
			if len(request.ReferenceImages) == 2 && entry.OrderInput.ReferenceRoles[1] != "mask" {
				return Generated{}, &RequestError{Reason: ReasonReferenceCount}
			}
		}
		if len(request.ReferenceImages) >= 1 {
			endpoint = "/images/edits"
			payload.Image = request.ReferenceImages[0]
			if len(request.ReferenceImages) == 2 {
				payload.Mask = request.ReferenceImages[1]
			}
		}
		if len(request.Loras) > 0 {
			payload.Loras = make([]mm7LoraItemJSON, 0, len(request.Loras))
			for _, l := range request.Loras {
				scaleMilli, entryReason := entry.ResolveAndValidateOrderLora(l.SHA256, l.ScaleMilli, request.Model, workerModel)
				if entryReason != "" {
					return Generated{}, &RequestError{Reason: entryReason}
				}
				catEntry, reason := target.LoraCatalog.ValidateOrderLora(l.SHA256, scaleMilli, workerModel, request.Model)
				if reason != "" {
					return Generated{}, &RequestError{Reason: reason}
				}
				payload.Loras = append(payload.Loras, mm7LoraItemJSON{
					LoraID: catEntry.LoraID,
					SHA256: l.SHA256,
					Weight: float64(scaleMilli) / 1000.0,
				})
			}
		}
		encoded, mErr := json.Marshal(payload)
		if mErr != nil {
			return Generated{}, fmt.Errorf("encode mm7 image request: %w", mErr)
		}
		// JSON base64 response is ~4/3 of raw PNG bytes per image plus JSON wrapper.
		respLimit := maxBytes*int64(wantN)*2 + 4096
		body, hdr, _, dErr := target.doRequest(reqCtx, http.MethodPost, endpoint, ivcHeaders, encoded, respLimit, true, true)
		if dErr != nil {
			return Generated{}, dErr
		}
		respHeaders = hdr
		parsedFile, pErr := unpackMM7ImageResponseBody(body, wantN, maxBytes)
		if pErr != nil {
			return Generated{}, pErr
		}
		file = parsedFile

	case SpeechGeneration:
		if request.Speech == nil || entry.Speech == nil {
			return Generated{}, errors.New("mm7 speech request carries no speech parameters")
		}
		if request.Speech.Phonemes != "" || request.Speech.Form == "" {
			return Generated{}, &InputError{Reason: ReasonUnknownKey}
		}
		if request.Speech.VoicePrompt != nil || request.Speech.VoicePromptSHA256 != "" {
			return Generated{}, &InputError{Reason: ReasonUnknownKey}
		}
		inputText := request.Speech.Text
		if inputText == "" || strings.TrimSpace(inputText) == "" {
			return Generated{}, &InputError{Reason: ReasonTextEmpty}
		}
		voice := strings.TrimSpace(request.Speech.Voice)
		if voice == "" {
			return Generated{}, &InputError{Reason: ReasonVoiceEmpty}
		}
		if len(entry.Speech.Voices) > 0 && !slicesContains(entry.Speech.Voices, voice) {
			return Generated{}, &RequestError{Reason: ReasonVoiceNotRegistered}
		}
		if request.Speech.Language != "" {
			if len(entry.Speech.Languages) == 0 {
				return Generated{}, &InputError{Reason: ReasonUnknownKey}
			}
			if !slicesContains(entry.Speech.Languages, request.Speech.Language) {
				return Generated{}, &RequestError{Reason: ReasonLanguageNotRegistered}
			}
		} else if len(entry.Speech.Languages) > 0 {
			return Generated{}, &InputError{Reason: ReasonMissingKey}
		}
		if request.Speech.Instruct != nil {
			if entry.Speech.InstructMax == 0 {
				return Generated{}, &InputError{Reason: ReasonUnknownKey}
			}
			if *request.Speech.Instruct == "" {
				return Generated{}, &InputError{Reason: ReasonInstructEmpty}
			}
			if SpeechTextUnits(*request.Speech.Instruct) > entry.Speech.InstructMax {
				return Generated{}, &RequestError{Reason: ReasonInstructTooLong}
			}
		}
		speed := 1.0
		if request.Speech.SpeedMilli > 0 {
			minSpeed, maxSpeed := entry.Speech.SpeedMilliMin, entry.Speech.SpeedMilliMax
			if minSpeed == 0 && maxSpeed == 0 {
				minSpeed, maxSpeed = 250, 4000
			}
			if request.Speech.SpeedMilli < minSpeed || request.Speech.SpeedMilli > maxSpeed {
				return Generated{}, &InputError{Reason: ReasonSpeedRange}
			}
			speed = float64(request.Speech.SpeedMilli) / 1000.0
		} else if entry.Speech.Input == SpeechInputMM7TTS {
			return Generated{}, &InputError{Reason: ReasonSpeedRange}
		}
		encoded, mErr := json.Marshal(mm7SpeechRequestJSON{
			Model:          workerModel,
			Input:          inputText,
			Voice:          voice,
			ResponseFormat: "wav",
			Speed:          speed,
			Language:       request.Speech.Language,
			Instruct:       request.Speech.Instruct,
		})
		if mErr != nil {
			return Generated{}, fmt.Errorf("encode mm7 speech request: %w", mErr)
		}
		body, hdr, _, dErr := target.doRequest(reqCtx, http.MethodPost, "/audio/speech", ivcHeaders, encoded, maxBytes, true, true)
		if dErr != nil {
			return Generated{}, dErr
		}
		respHeaders = hdr
		body = canonicalizeMM7StreamingWAV(body, entry.Speech.Channels, entry.Speech.SampleRate)
		frames, wErr := CanonicalWAVFrames(body, entry.Speech.Channels, entry.Speech.SampleRate)
		if wErr != nil {
			return Generated{}, fmt.Errorf("mm7 speech worker WAV check: %w", wErr)
		}
		if err := entry.CheckSpeechSampleCount(request, frames); err != nil {
			return Generated{}, err
		}
		file = body

	default:
		return Generated{}, fmt.Errorf("mm7 loopback worker does not serve task type %s", taskType)
	}

	if needsPostStageInputPut {
		if pErr := target.PutStageInput(reqCtx, request.RequestID, rawInput); pErr != nil {
			return Generated{}, pErr
		}
	}

	commitHex := strings.ToLower(strings.TrimSpace(respHeaders.Get(HeaderMM7CommitmentSHA256)))
	commitmentSHA256, err := hash32(commitHex)
	if err != nil {
		return Generated{}, fmt.Errorf("mm7 worker missing valid %s header: %w", HeaderMM7CommitmentSHA256, err)
	}
	var declaredHeaderBytes uint64
	if bytesHdr := strings.TrimSpace(respHeaders.Get(HeaderMM7CommitmentBytes)); bytesHdr != "" {
		parsedBytes, pErr := strconv.ParseUint(bytesHdr, 10, 64)
		maxOpening := uint64(target.openingReadLimit())
		if pErr != nil || parsedBytes == 0 || parsedBytes > maxOpening {
			return Generated{}, fmt.Errorf("mm7 worker invalid %s header %q", HeaderMM7CommitmentBytes, bytesHdr)
		}
		declaredHeaderBytes = parsedBytes
	}

	// R3-13 M-3: Non-destructively read the staged commitment before signing any
	// receipt so OpeningSizeBytes is always the real byte length (never a 4096
	// placeholder) and the opening header structure (IVOP1V21 or JSON) is self-checked first.
	stagedOpening, rErr := target.ReadStage(reqCtx, request.RequestID, commitmentSHA256)
	if rErr != nil {
		return Generated{}, fmt.Errorf("mm7 pre-sign stage read check failed: %w", rErr)
	}
	openingSizeBytes := uint64(len(stagedOpening))
	if declaredHeaderBytes != 0 && openingSizeBytes != declaredHeaderBytes {
		clear(stagedOpening)
		return Generated{}, fmt.Errorf("mm7 staged commitment length %d != %s header %d", openingSizeBytes, HeaderMM7CommitmentBytes, declaredHeaderBytes)
	}
	if sErr := validateMM7OpeningBeforeSign(stagedOpening, taskType, request.RequestID, workerModel, request.Model, entry.Dtype, request.Seed); sErr != nil {
		clear(stagedOpening)
		return Generated{}, fmt.Errorf("mm7 pre-sign opening structure check failed: %w", sErr)
	}
	clear(stagedOpening)

	inputSHA256 := sha256.Sum256(rawInput)
	anchorRoot, filePath, _, err := MM7AnchorTree(entry, request, file, commitmentSHA256, inputSHA256)
	if err != nil {
		return Generated{}, fmt.Errorf("build mm7 anchor tree: %w", err)
	}
	return Generated{
		RequestID:        request.RequestID,
		AnchorRoot:       anchorRoot,
		File:             file,
		OutputHash:       sha256.Sum256(file),
		MediaType:        mediaType,
		FilePath:         filePath,
		OpeningHash:      commitmentSHA256,
		OpeningSizeBytes: openingSizeBytes,
	}, nil
}

func unpackMM7ImageResponseBody(body []byte, wantN int, maxBytes int64) ([]byte, error) {
	var imgResp struct {
		Data []struct {
			B64JSON string `json:"b64_json"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &imgResp); err != nil {
		return nil, fmt.Errorf("decode mm7 image response JSON: %w", err)
	}
	if wantN > 0 && len(imgResp.Data) != wantN {
		return nil, fmt.Errorf("mm7 image response returned %d items, want %d non-empty b64_json", len(imgResp.Data), wantN)
	}
	if len(imgResp.Data) == 0 || len(imgResp.Data) > MaxMM7BatchImages {
		return nil, fmt.Errorf("mm7 image response returned %d items", len(imgResp.Data))
	}
	pngs := make([][]byte, len(imgResp.Data))
	for i, item := range imgResp.Data {
		if item.B64JSON == "" {
			return nil, fmt.Errorf("mm7 image response item[%d] carries empty b64_json", i)
		}
		decoded, bErr := base64.StdEncoding.DecodeString(item.B64JSON)
		if bErr != nil {
			return nil, fmt.Errorf("decode mm7 image[%d] b64_json: %w", i, bErr)
		}
		if int64(len(decoded)) > maxBytes || len(decoded) == 0 {
			return nil, fmt.Errorf("mm7 image[%d] decoded size %d out of bounds (1..%d)", i, len(decoded), maxBytes)
		}
		if !bytes.HasPrefix(decoded, pngSignature) {
			return nil, errors.New("mm7 worker delivered non-PNG image bytes for an on-chain image order")
		}
		pngs[i] = decoded
	}
	packedFile, pErr := PackMM7MultiPNG(pngs)
	if pErr != nil {
		return nil, pErr
	}
	if int64(len(packedFile)) > maxBytes {
		return nil, fmt.Errorf("mm7 packed image delivery size %d exceeds max %d", len(packedFile), maxBytes)
	}
	return packedFile, nil
}

func validateMM7OpeningBeforeSign(raw []byte, taskType TaskType, orderID, workerModel, entryName, expectedDtype string, seed uint64) error {
	if seed > math.MaxInt64 {
		return fmt.Errorf("mm7 order seed %d exceeds 63-bit signed range", seed)
	}
	// V2.1 P1 single-file binary opening: b"IVOP1V21" (8B) || u32_be(header_len) (4B) || header_json || tensor bytes (E-2, 低-8).
	if bytes.HasPrefix(raw, []byte(MM7MagicIVOP1V21)) {
		if taskType != ImageGeneration {
			return errors.New("IVOP1V21 binary opening is valid for image generation only")
		}
		if len(raw) < 12 {
			return errors.New("IVOP1V21 binary opening truncated before header length")
		}
		hdrLen := binary.BigEndian.Uint32(raw[8:12])
		if hdrLen < 2 || uint64(12)+uint64(hdrLen) > uint64(len(raw)) {
			return fmt.Errorf("IVOP1V21 header_len %d out of bounds for opening size %d", hdrLen, len(raw))
		}
		var binHdr struct {
			OrderID     string  `json:"order_id"`
			RequestID   string  `json:"request_id"`
			ModelID     string  `json:"model_id"`
			Model       string  `json:"model"`
			TensorDtype string  `json:"tensor_dtype"`
			Seed        *uint64 `json:"seed"`
			Images      []struct {
				Seed *uint64 `json:"seed"`
			} `json:"images"`
		}
		if err := json.Unmarshal(raw[12:12+hdrLen], &binHdr); err != nil {
			return fmt.Errorf("invalid IVOP1V21 header_json: %w", err)
		}
		gotOID := strings.TrimSpace(binHdr.OrderID)
		if gotOID == "" {
			gotOID = strings.TrimSpace(binHdr.RequestID)
		}
		if gotOID == "" || gotOID != orderID {
			return fmt.Errorf("IVOP1V21 order_id %q != expected %q", gotOID, orderID)
		}
		gotModel := strings.TrimSpace(binHdr.ModelID)
		if gotModel == "" {
			gotModel = strings.TrimSpace(binHdr.Model)
		}
		if gotModel == "" || (gotModel != workerModel && gotModel != entryName) {
			return fmt.Errorf("IVOP1V21 model_id %q != expected %q", gotModel, workerModel)
		}
		gotDtype := strings.ToLower(strings.TrimSpace(binHdr.TensorDtype))
		if gotDtype != "fp32" && gotDtype != "bf16" {
			return fmt.Errorf("IVOP1V21 tensor_dtype %q must be \"fp32\" or \"bf16\"", binHdr.TensorDtype)
		}
		if wantDtype := strings.ToLower(strings.TrimSpace(expectedDtype)); wantDtype != "" && gotDtype != wantDtype {
			return fmt.Errorf("IVOP1V21 tensor_dtype %q != registered entry dtype %q", gotDtype, wantDtype)
		}
		if len(binHdr.Images) == 0 && binHdr.Seed == nil {
			return errors.New("IVOP1V21 header_json missing seed (images[].seed or seed)")
		}
		for i, img := range binHdr.Images {
			if img.Seed == nil {
				return fmt.Errorf("IVOP1V21 images[%d] missing seed", i)
			}
			wantImgSeed := (seed + uint64(i)) & math.MaxInt64
			if *img.Seed != wantImgSeed {
				return fmt.Errorf("IVOP1V21 images[%d].seed %d != expected %d", i, *img.Seed, wantImgSeed)
			}
		}
		if binHdr.Seed != nil && *binHdr.Seed != seed {
			return fmt.Errorf("IVOP1V21 seed %d != order seed %d", *binHdr.Seed, seed)
		}
		return nil
	}

	var hdr struct {
		Schema     string          `json:"schema"`
		OrderID    string          `json:"order_id"`
		ModelID    string          `json:"model_id"`
		Seed       *uint64         `json:"seed"`
		Meta       json.RawMessage `json:"meta"`
		SampleRate uint64          `json:"sample_rate"`
		MerkleRoot string          `json:"merkle_root"`
	}
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return fmt.Errorf("invalid opening JSON: %w", err)
	}
	if hdr.OrderID != orderID {
		return fmt.Errorf("opening order_id %q != expected %q", hdr.OrderID, orderID)
	}
	if strings.TrimSpace(hdr.ModelID) == "" || (hdr.ModelID != workerModel && hdr.ModelID != entryName) {
		return fmt.Errorf("opening model_id %q != expected %q", hdr.ModelID, workerModel)
	}
	if hdr.Seed == nil || *hdr.Seed != seed {
		return fmt.Errorf("opening seed missing or does not match order seed %d", seed)
	}
	switch taskType {
	case ImageGeneration:
		if hdr.Schema != MM7SchemaIVOv1 {
			return fmt.Errorf("image opening schema %q != %q", hdr.Schema, MM7SchemaIVOv1)
		}
		trimmedMeta := bytes.TrimSpace(hdr.Meta)
		if len(trimmedMeta) < 2 || trimmedMeta[0] != '{' {
			return errors.New("image opening meta must be a JSON object")
		}
	case SpeechGeneration:
		if hdr.Schema != MM7SchemaAVOv1 {
			return fmt.Errorf("speech opening schema %q != %q", hdr.Schema, MM7SchemaAVOv1)
		}
		if hdr.SampleRate == 0 {
			return errors.New("speech opening sample_rate must be positive")
		}
		if len(hdr.MerkleRoot) != RequestIDSize || !isLowerHex(hdr.MerkleRoot) {
			return fmt.Errorf("speech opening merkle_root %q must be 64 lowercase hex", hdr.MerkleRoot)
		}
	}
	return nil
}

// canonicalizeMM7StreamingWAV normalizes llm-multimodal-worker's streaming WAV header
// (which sets riff_chunk_size and data_chunk_size to 0xFFFFFFFF during chunked encoding)
// into the wire-canonical 44-byte RIFF/WAVE header when all other fmt fields match.
func canonicalizeMM7StreamingWAV(raw []byte, channels, sampleRate uint64) []byte {
	if len(raw) <= wavHeaderSize || channels == 0 || channels > 255 || sampleRate == 0 || sampleRate > 1<<31 {
		return raw
	}
	dataLen := uint64(len(raw) - wavHeaderSize)
	if dataLen > 1<<32-37 {
		return raw
	}
	riffSize := binary.LittleEndian.Uint32(raw[4:8])
	dataSize := binary.LittleEndian.Uint32(raw[40:44])
	if riffSize != 0xFFFFFFFF || dataSize != 0xFFFFFFFF {
		return raw
	}
	wantStreamHdr := make([]byte, 0, wavHeaderSize)
	wantStreamHdr = append(wantStreamHdr, "RIFF"...)
	wantStreamHdr = binary.LittleEndian.AppendUint32(wantStreamHdr, 0xFFFFFFFF)
	wantStreamHdr = append(wantStreamHdr, "WAVEfmt "...)
	wantStreamHdr = binary.LittleEndian.AppendUint32(wantStreamHdr, 16)
	wantStreamHdr = binary.LittleEndian.AppendUint16(wantStreamHdr, 1)
	wantStreamHdr = binary.LittleEndian.AppendUint16(wantStreamHdr, uint16(channels))
	wantStreamHdr = binary.LittleEndian.AppendUint32(wantStreamHdr, uint32(sampleRate))
	wantStreamHdr = binary.LittleEndian.AppendUint32(wantStreamHdr, uint32(sampleRate*channels*2))
	wantStreamHdr = binary.LittleEndian.AppendUint16(wantStreamHdr, uint16(channels*2))
	wantStreamHdr = binary.LittleEndian.AppendUint16(wantStreamHdr, 16)
	wantStreamHdr = append(wantStreamHdr, "data"...)
	wantStreamHdr = binary.LittleEndian.AppendUint32(wantStreamHdr, 0xFFFFFFFF)
	if !bytes.Equal(raw[:wavHeaderSize], wantStreamHdr) {
		return raw
	}
	out := bytes.Clone(raw)
	binary.LittleEndian.PutUint32(out[4:8], uint32(36+dataLen))
	binary.LittleEndian.PutUint32(out[40:44], uint32(dataLen))
	return out
}

func (c *MM7LoopbackClient) openingReadLimit() int64 {
	if c != nil && c.MaxOpeningBytes > 0 {
		return c.MaxOpeningBytes
	}
	return DefaultMM7P1MaxOpeningBytes
}

func (c *MM7LoopbackClient) stageBundleReadLimit() int64 {
	if c != nil && c.MaxStageBundleBytes > 0 {
		return c.MaxStageBundleBytes
	}
	if c != nil && c.MaxOpeningBytes > DefaultMM7P1MaxOpeningBytes {
		return c.MaxOpeningBytes * 2
	}
	return DefaultMM7P1MaxStageBundleBytes
}

func (c *MM7LoopbackClient) stageReadLimit() int64 {
	return c.openingReadLimit()
}

// PutStageInput calls PUT /internal/ivc/stage/{order_id}/input on llm-multimodal-worker
// to stage raw order_input bytes exceeding the 16 KiB HTTP header threshold (R3-7).
func (c *MM7LoopbackClient) PutStageInput(ctx context.Context, orderID string, rawInput []byte) error {
	if err := ValidateMM7OrderID(orderID); err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, orDefault(c.FetchTimeout, MM7DefaultFetchTimeout))
	defer cancel()
	path := MM7StageRoutePrefix + "/" + orderID + "/input"
	sum := sha256.Sum256(rawInput)
	hdrs := map[string]string{"x-trueopen-ivc-input-sha256": hex.EncodeToString(sum[:])}
	_, _, _, err := c.doRequestWithContentType(reqCtx, http.MethodPut, path, "application/octet-stream", hdrs, rawInput, maxServiceJSONBytes, true, false)
	return err
}

// PinStage calls POST /internal/ivc/stage/{order_id}/pin on llm-multimodal-worker
// so the background TTL sweeper never evicts a sampled task's staged commitment
// during the V1 upload / re-upload window.
func (c *MM7LoopbackClient) PinStage(ctx context.Context, orderID string) error {
	if err := ValidateMM7OrderID(orderID); err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, orDefault(c.FetchTimeout, MM7DefaultFetchTimeout))
	defer cancel()
	path := MM7StageRoutePrefix + "/" + orderID + "/pin"
	body, _, _, err := c.doRequest(reqCtx, http.MethodPost, path, nil, nil, maxServiceJSONBytes, true, false)
	if err != nil {
		return err
	}
	var resp struct {
		OrderID string `json:"order_id"`
		Pinned  bool   `json:"pinned"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return fmt.Errorf("decode mm7 pin answer: %w", err)
	}
	if !resp.Pinned || resp.OrderID != orderID {
		return fmt.Errorf("mm7 pin answer mismatch: order_id=%q pinned=%v", resp.OrderID, resp.Pinned)
	}
	return nil
}

// ReadStage calls GET /internal/ivc/stage/{order_id} on llm-multimodal-worker.
// Under the two-phase stage IPC contract (R2 A7 & R3-7), GET is non-destructive and
// idempotent, bounded by DefaultMM7P1MaxOpeningBytes (176 MiB, E-2) and
// MM7DefaultFetchTimeout (10s, R3-13 M-5). Both x-trueopen-ivc-commitment-sha256
// and SHA-256(body) == expectedSHA256 are verified.
func (c *MM7LoopbackClient) ReadStage(ctx context.Context, orderID string, expectedSHA256 [32]byte) ([]byte, error) {
	if err := ValidateMM7OrderID(orderID); err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, orDefault(c.FetchTimeout, MM7DefaultFetchTimeout))
	defer cancel()
	path := MM7StageRoutePrefix + "/" + orderID
	limit := c.stageReadLimit()
	body, hdr, _, err := c.doRequest(reqCtx, http.MethodGet, path, nil, nil, limit, true, false)
	if err != nil {
		return nil, err
	}
	if len(body) == 0 {
		return nil, errors.New("mm7 stage returned empty commitment payload")
	}
	if hdrHex := strings.ToLower(strings.TrimSpace(hdr.Get(HeaderMM7CommitmentSHA256))); hdrHex != "" {
		hdrHash, hErr := hash32(hdrHex)
		if hErr != nil || hdrHash != expectedSHA256 {
			return nil, fmt.Errorf("mm7 stage header %s=%q does not match expected %x", HeaderMM7CommitmentSHA256, hdrHex, expectedSHA256)
		}
	}
	if bytesHdr := strings.TrimSpace(hdr.Get(HeaderMM7CommitmentBytes)); bytesHdr != "" {
		hdrBytes, bErr := strconv.ParseUint(bytesHdr, 10, 64)
		if bErr != nil || hdrBytes != uint64(len(body)) {
			return nil, fmt.Errorf("mm7 stage header %s=%q does not match body length %d", HeaderMM7CommitmentBytes, bytesHdr, len(body))
		}
	}
	if got := sha256.Sum256(body); got != expectedSHA256 {
		return nil, fmt.Errorf("mm7 staged commitment body hashes to %x, expected %x", got, expectedSHA256)
	}
	return body, nil
}

// ReadStageBundle calls GET /internal/ivc/stage/{order_id}/bundle on
// llm-multimodal-worker to recover (input, output, opening) from the worker's
// host-tmpfs stage after a cortexd restart or bounded RAM cache eviction (R3-7, E-2).
// Prefers streaming application/x-tar (input.bin, output.bin, anchor-opening.ivo)
// with incremental SHA-256 verification bounded by MaxStageBundleBytes (default 237 MiB)
// and MaxOpeningBytes (default 176 MiB), keeping a JSON base64 fallback only when
// the server responds with Content-Type: application/json.
func (c *MM7LoopbackClient) ReadStageBundle(
	ctx context.Context,
	orderID string,
	entry Entry,
	wantInputHash, wantOutputHash, wantOpeningHash [32]byte,
) (input, output, opening []byte, err error) {
	if err := ValidateMM7OrderID(orderID); err != nil {
		return nil, nil, nil, err
	}
	base, nets, secret, err := c.ValidateConfig()
	if err != nil {
		return nil, nil, nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, orDefault(c.FetchTimeout, MM7DefaultFetchTimeout))
	defer cancel()
	path := MM7StageRoutePrefix + "/" + orderID + "/bundle"
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, base.String()+path, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	req.Header.Set("Accept", "application/x-tar, application/json;q=0.9")
	req.Header.Set(HeaderMM7Token, secret)
	hc, err := c.httpClient(nets)
	if err != nil {
		return nil, nil, nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("mm7 worker GET %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, nil, nil, fmt.Errorf("mm7 worker GET %s: %w (status %d)", path, ErrMM7RedirectRefused, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, maxServiceErrorBytes))
		return nil, nil, nil, &ServiceError{
			Path:    path,
			Status:  resp.StatusCode,
			Message: extractMM7ErrorMessage(rawErr),
		}
	}

	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	bundleLimit := c.stageBundleReadLimit()
	openingLimit := c.openingReadLimit()
	maxFile := orDefault64(c.MaxFileBytes, DefaultMaxFileBytes)

	if strings.EqualFold(mediaType, "application/json") {
		// Legacy / mock JSON fallback (bounded to 2x bundleLimit to account for 4/3 base64 expansion).
		jsonLimit := bundleLimit * 2
		rawJSON, rErr := io.ReadAll(io.LimitReader(resp.Body, jsonLimit+1))
		if rErr != nil {
			return nil, nil, nil, fmt.Errorf("mm7 worker %s: read JSON body: %w", path, rErr)
		}
		if int64(len(rawJSON)) > jsonLimit {
			return nil, nil, nil, fmt.Errorf("mm7 worker %s answered more than %d bytes", path, jsonLimit)
		}
		var env struct {
			OrderID    string `json:"order_id"`
			InputB64   string `json:"input_b64"`
			OutputB64  string `json:"output_b64"`
			OpeningB64 string `json:"opening_b64"`
		}
		if err := json.Unmarshal(rawJSON, &env); err != nil {
			return nil, nil, nil, fmt.Errorf("decode mm7 stage bundle JSON: %w", err)
		}
		if env.OrderID != "" && env.OrderID != orderID {
			return nil, nil, nil, fmt.Errorf("mm7 stage bundle order_id %q != expected %q", env.OrderID, orderID)
		}
		if env.InputB64 == "" || env.OutputB64 == "" || env.OpeningB64 == "" {
			return nil, nil, nil, errors.New("mm7 stage bundle missing input_b64, output_b64, or opening_b64")
		}
		input, err = base64.StdEncoding.DecodeString(env.InputB64)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("decode mm7 stage bundle input_b64: %w", err)
		}
		output, err = base64.StdEncoding.DecodeString(env.OutputB64)
		if err != nil {
			clear(input)
			return nil, nil, nil, fmt.Errorf("decode mm7 stage bundle output_b64: %w", err)
		}
		opening, err = base64.StdEncoding.DecodeString(env.OpeningB64)
		if err != nil {
			clear(input)
			clear(output)
			return nil, nil, nil, fmt.Errorf("decode mm7 stage bundle opening_b64: %w", err)
		}
	} else {
		// Streaming application/x-tar reader with incremental SHA-256 and strict size caps (E-2).
		limitedBody := &countingLimitReader{r: resp.Body, max: bundleLimit}
		tr := tar.NewReader(limitedBody)
		seen := map[string]bool{}
		var inSum, outSum, openSum [32]byte
		for {
			hdr, tErr := tr.Next()
			if errors.Is(tErr, io.EOF) {
				break
			}
			if tErr != nil {
				clear(input)
				clear(output)
				clear(opening)
				if limitedBody.exceeded {
					return nil, nil, nil, fmt.Errorf("mm7 stage tar bundle exceeded %d bytes", bundleLimit)
				}
				return nil, nil, nil, fmt.Errorf("read mm7 stage tar bundle: %w", tErr)
			}
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
				clear(input)
				clear(output)
				clear(opening)
				return nil, nil, nil, fmt.Errorf("mm7 stage tar bundle contains non-regular entry %q (type %d)", hdr.Name, hdr.Typeflag)
			}
			cleanName := strings.TrimPrefix(hdr.Name, "./")
			if seen[cleanName] {
				clear(input)
				clear(output)
				clear(opening)
				return nil, nil, nil, fmt.Errorf("mm7 stage tar bundle duplicates entry %q", cleanName)
			}
			if len(seen) >= MaxMM7StageBundleFiles {
				clear(input)
				clear(output)
				clear(opening)
				return nil, nil, nil, fmt.Errorf("mm7 stage tar bundle exceeds %d files", MaxMM7StageBundleFiles)
			}
			var entryLimit int64
			switch cleanName {
			case "input.bin", "output.bin":
				entryLimit = maxFile
			case "anchor-opening.ivo":
				entryLimit = openingLimit
			default:
				clear(input)
				clear(output)
				clear(opening)
				return nil, nil, nil, fmt.Errorf("mm7 stage tar bundle contains unexpected entry %q", hdr.Name)
			}
			if hdr.Size < 0 || hdr.Size > entryLimit {
				clear(input)
				clear(output)
				clear(opening)
				return nil, nil, nil, fmt.Errorf("mm7 stage tar entry %q size %d out of bounds (0..%d)", cleanName, hdr.Size, entryLimit)
			}
			buf, digest, cErr := readTarEntryIncrementalSHA256(tr, hdr.Size, entryLimit)
			if cErr != nil || limitedBody.exceeded {
				clear(buf)
				clear(input)
				clear(output)
				clear(opening)
				if limitedBody.exceeded {
					return nil, nil, nil, fmt.Errorf("mm7 stage tar bundle exceeded %d bytes", bundleLimit)
				}
				return nil, nil, nil, fmt.Errorf("mm7 stage tar entry %q: %w", cleanName, cErr)
			}
			seen[cleanName] = true
			switch cleanName {
			case "input.bin":
				input, inSum = buf, digest
			case "output.bin":
				output, outSum = buf, digest
			case "anchor-opening.ivo":
				opening, openSum = buf, digest
			}
		}
		if limitedBody.exceeded {
			clear(input)
			clear(output)
			clear(opening)
			return nil, nil, nil, fmt.Errorf("mm7 stage tar bundle exceeded %d bytes", bundleLimit)
		}
		if !seen["input.bin"] || !seen["output.bin"] || !seen["anchor-opening.ivo"] {
			clear(input)
			clear(output)
			clear(opening)
			return nil, nil, nil, errors.New("mm7 stage tar bundle must contain input.bin, output.bin, and anchor-opening.ivo")
		}
		if len(opening) == 0 || int64(len(opening)) > openingLimit {
			clear(input)
			clear(output)
			clear(opening)
			return nil, nil, nil, fmt.Errorf("mm7 stage bundle opening size %d out of bounds", len(opening))
		}
		if outSum != wantOutputHash {
			output = c.normalizeStagedBundleOutput(entry, output, wantOutputHash)
			outSum = sha256.Sum256(output)
		}
		if inSum != wantInputHash {
			clear(input)
			clear(output)
			clear(opening)
			return nil, nil, nil, fmt.Errorf("mm7 stage bundle input hashes to %x, expected %x", inSum, wantInputHash)
		}
		if outSum != wantOutputHash {
			clear(input)
			clear(output)
			clear(opening)
			return nil, nil, nil, fmt.Errorf("mm7 stage bundle output hashes to %x, expected %x", outSum, wantOutputHash)
		}
		if openSum != wantOpeningHash {
			clear(input)
			clear(output)
			clear(opening)
			return nil, nil, nil, fmt.Errorf("mm7 stage bundle opening hashes to %x, expected %x", openSum, wantOpeningHash)
		}
		return input, output, opening, nil
	}

	if int64(len(opening)) > openingLimit || len(opening) == 0 {
		clear(input)
		clear(output)
		clear(opening)
		return nil, nil, nil, fmt.Errorf("mm7 stage bundle opening size %d out of bounds", len(opening))
	}
	if int64(len(input)+len(output)+len(opening)) > bundleLimit {
		clear(input)
		clear(output)
		clear(opening)
		return nil, nil, nil, fmt.Errorf("mm7 stage bundle total size exceeds %d bytes", bundleLimit)
	}
	if sha256.Sum256(output) != wantOutputHash {
		output = c.normalizeStagedBundleOutput(entry, output, wantOutputHash)
	}
	if got := sha256.Sum256(input); got != wantInputHash {
		clear(input)
		clear(output)
		clear(opening)
		return nil, nil, nil, fmt.Errorf("mm7 stage bundle input hashes to %x, expected %x", got, wantInputHash)
	}
	if got := sha256.Sum256(output); got != wantOutputHash {
		clear(input)
		clear(output)
		clear(opening)
		return nil, nil, nil, fmt.Errorf("mm7 stage bundle output hashes to %x, expected %x", got, wantOutputHash)
	}
	if got := sha256.Sum256(opening); got != wantOpeningHash {
		clear(input)
		clear(output)
		clear(opening)
		return nil, nil, nil, fmt.Errorf("mm7 stage bundle opening hashes to %x, expected %x", got, wantOpeningHash)
	}
	return input, output, opening, nil
}

type countingLimitReader struct {
	r        io.Reader
	read     int64
	max      int64
	exceeded bool
}

func (c *countingLimitReader) Read(p []byte) (int, error) {
	if c.exceeded {
		return 0, io.EOF
	}
	rem := c.max + 1 - c.read
	if rem <= 0 {
		c.exceeded = true
		return 0, io.EOF
	}
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := c.r.Read(p)
	c.read += int64(n)
	if c.read > c.max {
		c.exceeded = true
		return 0, errors.New("stage bundle size limit exceeded")
	}
	return n, err
}

func readTarEntryIncrementalSHA256(r io.Reader, sizeHint, maxBytes int64) ([]byte, [32]byte, error) {
	capHint := sizeHint
	if capHint < 0 || capHint > 4<<20 {
		capHint = 64 << 10
	}
	buf := bytes.NewBuffer(make([]byte, 0, capHint))
	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(buf, hasher), io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, [32]byte{}, err
	}
	if n > maxBytes {
		return nil, [32]byte{}, fmt.Errorf("exceeded %d bytes", maxBytes)
	}
	var sum [32]byte
	copy(sum[:], hasher.Sum(nil))
	return buf.Bytes(), sum, nil
}

func (c *MM7LoopbackClient) normalizeStagedBundleOutput(entry Entry, output []byte, wantOutputHash [32]byte) []byte {
	if entry.IsSpeech() && entry.Speech != nil && bytes.HasPrefix(output, []byte("RIFF")) {
		cand := canonicalizeMM7StreamingWAV(output, entry.Speech.Channels, entry.Speech.SampleRate)
		if sha256.Sum256(cand) == wantOutputHash {
			return cand
		}
	} else if !entry.IsSpeech() && len(output) > 0 && output[0] == '{' {
		maxFile := orDefault64(c.MaxFileBytes, DefaultMaxFileBytes)
		if unpacked, uErr := unpackMM7ImageResponseBody(output, 0, maxFile); uErr == nil && sha256.Sum256(unpacked) == wantOutputHash {
			return unpacked
		}
	}
	return output
}

// ConsumeStage reads the staged commitment via non-destructive GET (ReadStage).
// Explicit deletion of the staged commitment and .pin lock on llm-multimodal-worker
// is performed separately via DestroyStage (DELETE /internal/ivc/stage/{order_id})
// on unsampled draw, audit conclusion, or record TTL expiry (R3-7).
func (c *MM7LoopbackClient) ConsumeStage(ctx context.Context, orderID string, expectedSHA256 [32]byte) ([]byte, error) {
	return c.ReadStage(ctx, orderID, expectedSHA256)
}

// DestroyStage calls DELETE /internal/ivc/stage/{order_id} on llm-multimodal-worker
// to explicitly confirm and unlink the staged bundle and its .pin lock (on
// unsampled V1 draw, audit conclusion, or record TTL expiry, R3-7). A 404 response
// is treated as idempotent success (destroyed=false, err=nil).
func (c *MM7LoopbackClient) DestroyStage(ctx context.Context, orderID string) (bool, error) {
	if err := ValidateMM7OrderID(orderID); err != nil {
		return false, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, orDefault(c.FetchTimeout, MM7DefaultFetchTimeout))
	defer cancel()
	path := MM7StageRoutePrefix + "/" + orderID
	body, _, status, err := c.doRequest(reqCtx, http.MethodDelete, path, nil, nil, maxServiceJSONBytes, true, false)
	if err != nil {
		if status == http.StatusNotFound {
			return false, nil
		}
		return false, err
	}
	var resp struct {
		OrderID   string `json:"order_id"`
		Destroyed bool   `json:"destroyed"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return false, fmt.Errorf("decode mm7 destroy answer: %w", err)
	}
	return resp.Destroyed, nil
}

// --- RFC 6962 commitment binding for MM7 deferred commitments ----------------

func mm7TypedTreeLeafHash(prefix string, leafType byte, requestID string, index uint32, payloadSHA256 [32]byte) [32]byte {
	hasher := sha256.New()
	hasher.Write([]byte{leafPrefix})
	hasher.Write([]byte(prefix))
	hasher.Write([]byte{leafType})
	hasher.Write(binary.BigEndian.AppendUint32(nil, uint32(len(requestID))))
	hasher.Write([]byte(requestID))
	hasher.Write(binary.BigEndian.AppendUint32(nil, index))
	hasher.Write(payloadSHA256[:])
	var leaf [32]byte
	copy(leaf[:], hasher.Sum(nil))
	return leaf
}

func mm7CommitmentLeafHash(prefix, requestID string, index uint32, commitmentSHA256 [32]byte) [32]byte {
	return mm7TypedTreeLeafHash(prefix, leafTypeMM7Commitment, requestID, index, commitmentSHA256)
}

func mm7InputDigestLeafHash(requestID string, inputSHA256 [32]byte) [32]byte {
	return mm7TypedTreeLeafHash("IVC1", leafTypeMM7InputDigest, requestID, 0, inputSHA256)
}

func rfc6962RootAndLastLeafPath(leaves [][32]byte) ([32]byte, [][32]byte) {
	n := len(leaves)
	if n == 0 {
		return [32]byte{}, nil
	}
	if n == 1 {
		return leaves[0], nil
	}
	k := 1 << (bits.Len(uint(n-1)) - 1)
	leftRoot := rfc6962SubtreeRoot(leaves[:k])
	rightRoot, rightPath := rfc6962RootAndLastLeafPath(leaves[k:])
	path := append(rightPath, leftRoot)
	return nodeHash(leftRoot, rightRoot), path
}

func rfc6962SubtreeRoot(leaves [][32]byte) [32]byte {
	n := len(leaves)
	if n == 0 {
		return [32]byte{}
	}
	if n == 1 {
		return leaves[0]
	}
	k := 1 << (bits.Len(uint(n-1)) - 1)
	left := rfc6962SubtreeRoot(leaves[:k])
	right := rfc6962SubtreeRoot(leaves[k:])
	return nodeHash(left, right)
}

// MM7AnchorTree builds the RFC 6962 tree binding:
//   - For IVC1 (!entry.IsSpeech(), E-9):
//     leaves[0]                = 0x06 (leafTypeMM7InputDigest, index 0, SHA-256(rawOrderInputBytes))
//     leaves[1..leafCount - 2] = 0x05 (leafTypeMM7Commitment, index i, SHA-256(anchor-opening.ivo))
//     leaves[leafCount - 1]    = 0x04 FileLeafHash(request_id, delivered_bytes)
//   - For AUD1 (entry.IsSpeech(), E-13 unchanged):
//     leaves[0..leafCount - 2] = 0x05 (leafTypeMM7Commitment, index i, commitmentSHA256)
//     leaves[leafCount - 1]    = 0x04 SpeechFileLeafHash(request_id, delivered_bytes)
//
// Task Builders verify OutputFilePath via Entry.FileRoot with zero wire changes.
func MM7AnchorTree(entry Entry, request Request, file []byte, commitmentSHA256 [32]byte, inputSHA256 ...[32]byte) (root [32]byte, filePath [][32]byte, leafCount uint64, err error) {
	if !isLowerHex(request.RequestID) || len(request.RequestID) != RequestIDSize {
		return [32]byte{}, nil, 0, fmt.Errorf("IVC request ID must be %d lowercase hex characters", RequestIDSize)
	}
	var (
		prefix   string
		fileLeaf [32]byte
	)
	switch {
	case entry.IsTranscribe() || entry.IsIVC4():
		return [32]byte{}, nil, 0, errors.New("MM7AnchorTree supports image and speech generation entries only")
	case entry.IsSpeech():
		if entry.Speech == nil {
			return [32]byte{}, nil, 0, errors.New("speech entry registers no speech block")
		}
		frames, fErr := CanonicalWAVFrames(file, entry.Speech.Channels, entry.Speech.SampleRate)
		if fErr != nil {
			return [32]byte{}, nil, 0, fErr
		}
		leafCount, err = SpeechLeafCount(frames, entry.Speech.ChunkSamples)
		if err != nil {
			return [32]byte{}, nil, 0, err
		}
		fileLeaf, err = SpeechFileLeafHash(request.RequestID, file)
		if err != nil {
			return [32]byte{}, nil, 0, err
		}
		prefix = "AUD1"
	default:
		leafCount, err = LeafCount(request.Steps, entry.CallsPerStep)
		if err != nil {
			return [32]byte{}, nil, 0, err
		}
		fileLeaf, err = FileLeafHash(request.RequestID, file)
		if err != nil {
			return [32]byte{}, nil, 0, err
		}
		prefix = "IVC1"
	}
	if leafCount < 2 || leafCount > 1<<20 {
		return [32]byte{}, nil, 0, fmt.Errorf("mm7 leaf count %d out of supported bounds", leafCount)
	}
	leaves := make([][32]byte, int(leafCount))
	if entry.IsP1V21() {
		inDigest := sha256.Sum256(nil)
		if len(inputSHA256) > 0 {
			inDigest = inputSHA256[0]
		}
		leaves[0] = mm7InputDigestLeafHash(request.RequestID, inDigest)
		for i := uint64(1); i+1 < leafCount; i++ {
			leaves[i] = mm7CommitmentLeafHash(prefix, request.RequestID, uint32(i), commitmentSHA256)
		}
	} else {
		for i := uint64(0); i+1 < leafCount; i++ {
			leaves[i] = mm7CommitmentLeafHash(prefix, request.RequestID, uint32(i), commitmentSHA256)
		}
	}
	leaves[leafCount-1] = fileLeaf
	root, filePath = rfc6962RootAndLastLeafPath(leaves)

	rebuilt, gotLeaves, err := entry.FileRoot(request, file, filePath)
	if err != nil {
		return [32]byte{}, nil, 0, fmt.Errorf("verify mm7 file path against entry: %w", err)
	}
	if gotLeaves != leafCount || rebuilt != root {
		return [32]byte{}, nil, 0, fmt.Errorf("mm7 anchor tree self-check failed: got (%x, %d), want (%x, %d)", rebuilt, gotLeaves, root, leafCount)
	}
	return root, filePath, leafCount, nil
}

// VerifyMM7AnchorRoot verifies on the Verifier side that SHA-256(rawInput) (for IVC1 0x06 leaves[0]),
// SHA-256(opening) (0x05 leaves[1..n-2]), and delivered (0x04 leaves[n-1]) rebuild the receipt's
// AnchorRoot under the registry entry's RFC 6962 shape.
func VerifyMM7AnchorRoot(entry Entry, request Request, delivered, opening []byte, wantRoot [32]byte, inputSHA256 ...[32]byte) error {
	openingSHA := sha256.Sum256(opening)
	gotRoot, _, _, err := MM7AnchorTree(entry, request, delivered, openingSHA, inputSHA256...)
	if err != nil {
		return err
	}
	if gotRoot != wantRoot {
		return fmt.Errorf("mm7 opening and delivered file rebuild root %x, receipt committed %x", gotRoot, wantRoot)
	}
	return nil
}
