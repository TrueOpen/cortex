package imgvid

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Loopback HTTP headers and stage IPC endpoints shared between cortexd and
// local llm-multimodal-worker (MM7 V1.4 §0.3, §1.1 & M-05).
const (
	HeaderMM7OrderID          = "x-trueopen-ivc-order-id"
	HeaderMM7Seed             = "x-trueopen-ivc-seed"
	HeaderMM7Token            = "x-trueopen-ivc-token"
	HeaderMM7Capture          = "x-trueopen-ivc-capture"
	HeaderMM7Consume          = "x-trueopen-ivc-consume"
	HeaderMM7Pin              = "x-trueopen-ivc-pin"
	HeaderMM7CommitmentSHA256 = "x-trueopen-ivc-commitment-sha256"

	MM7StageRoutePrefix            = "/internal/ivc/stage"
	MinMM7LoopbackSecretLen        = 16
	MM7DeferredOpeningSizeEstimate = 4096

	leafTypeMM7Commitment = 0x01
)

var (
	mm7OrderIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,96}$`)
	mm7LoraIDPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

	// ErrMM7UntrustedEndpoint refuses any non-loopback / non-whitelisted upstream URL
	// before an HTTP request is built or a shared secret is attached.
	ErrMM7UntrustedEndpoint = errors.New("mm7 loopback client refuses non-loopback upstream endpoint")
	// ErrMM7RedirectRefused aborts any HTTP redirect so x-trueopen-ivc-token or
	// Bearer credentials can never leak across a 3xx Location header.
	ErrMM7RedirectRefused = errors.New("mm7 loopback client refuses HTTP redirects")
	// ErrMM7SecretInvalid refuses an empty or short loopback shared secret.
	ErrMM7SecretInvalid = errors.New("mm7 loopback shared secret must be at least 16 characters")
)

// ValidateMM7OrderID checks the canonical order ID rule enforced by llm-multimodal-worker.
func ValidateMM7OrderID(orderID string) error {
	if !mm7OrderIDPattern.MatchString(orderID) {
		return fmt.Errorf("mm7 order_id %q must match ^[A-Za-z0-9._-]{1,96}$", orderID)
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
		seenIDs[id] = true
		entry.LoraID = id
		entry.SHA256 = sha
		bySHA[sha] = entry
	}
	return &MM7LoraCatalog{LoraRoot: root, bySHA256: bySHA}, nil
}

// ResolveLoraID returns the whitelisted lora_id for sha256Hex, or sha256Hex itself
// (which satisfies ^[a-z0-9][a-z0-9._-]{0,63}$) when no catalog or mapping is present.
func (c *MM7LoraCatalog) ResolveLoraID(sha256Hex string) (string, bool) {
	norm := strings.ToLower(strings.TrimSpace(sha256Hex))
	if c == nil {
		return norm, true
	}
	entry, ok := c.bySHA256[norm]
	if !ok {
		return "", false
	}
	return entry.LoraID, true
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

// MM7LoopbackClient talks to a local llm-multimodal-worker FastAPI process over
// strict loopback HTTP, injecting x-trueopen-ivc-* headers with consume=defer
// during generation and driving post-lottery /internal/ivc/stage/{order_id}
// pin, consume-on-read GET, and unselected DELETE IPC.
type MM7LoopbackClient struct {
	BaseURL         string
	Secret          string
	BearerToken     string
	AllowedCIDRs    string
	LoraCatalog     *MM7LoraCatalog
	Transport       http.RoundTripper
	GenerateTimeout time.Duration
	FetchTimeout    time.Duration
	MaxFileBytes    int64
	MaxOpeningBytes int64
}

// ValidateConfig checks the loopback URL and shared secret length before any request runs.
func (c *MM7LoopbackClient) ValidateConfig() (*url.URL, []*net.IPNet, string, error) {
	if c == nil {
		return nil, nil, "", errors.New("mm7 loopback client is nil")
	}
	parsed, nets, err := ValidateMM7LoopbackURL(c.BaseURL, c.AllowedCIDRs)
	if err != nil {
		return nil, nil, "", err
	}
	secret := strings.TrimSpace(c.Secret)
	if len(secret) < MinMM7LoopbackSecretLen {
		return nil, nil, "", ErrMM7SecretInvalid
	}
	return parsed, nets, secret, nil
}

func (c *MM7LoopbackClient) httpClient(nets []*net.IPNet) *http.Client {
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
		transport.MaxIdleConns = localIVCMaxIdleConns
		transport.MaxIdleConnsPerHost = localIVCMaxIdleConnsPerHost
		transport.IdleConnTimeout = localIVCIdleConnTimeout
		rt = transport
	}
	return &http.Client{
		Transport: rt,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return ErrMM7RedirectRefused
		},
	}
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
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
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
	resp, err := c.httpClient(nets).Do(req)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("mm7 worker %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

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

// Healthz probes GET /healthz on llm-multimodal-worker.
func (c *MM7LoopbackClient) Healthz(ctx context.Context) error {
	reqCtx, cancel := context.WithTimeout(ctx, orDefault(c.FetchTimeout, 5*time.Second))
	defer cancel()
	body, _, _, err := c.doRequest(reqCtx, http.MethodGet, "/healthz", nil, nil, maxServiceJSONBytes, false, true)
	if err != nil {
		return err
	}
	var snap struct {
		Status string `json:"status"`
		Hung   bool   `json:"hung"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(body, &snap); err != nil {
		return fmt.Errorf("decode mm7 /healthz: %w", err)
	}
	if snap.Hung || (snap.Status != "" && snap.Status != "ok") {
		return fmt.Errorf("mm7 worker unhealthy: status=%q hung=%v reason=%q", snap.Status, snap.Hung, snap.Reason)
	}
	return nil
}

type mm7LoraItemJSON struct {
	LoraID string  `json:"lora_id"`
	SHA256 string  `json:"sha256"`
	Weight float64 `json:"weight"`
}

type mm7ImageRequestJSON struct {
	Model          string            `json:"model"`
	Prompt         string            `json:"prompt"`
	NegativePrompt *string           `json:"negative_prompt,omitempty"`
	N              int               `json:"n"`
	Width          uint64            `json:"width"`
	Height         uint64            `json:"height"`
	Steps          uint64            `json:"steps"`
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
}

// Generate forwards a V1-auditable image or TTS speech order to local
// llm-multimodal-worker with x-trueopen-ivc-* headers (consume=defer), extracts
// x-trueopen-ivc-commitment-sha256, and binds the staged commitment digest and
// delivered media file into the RFC 6962 AnchorRoot and OutputFilePath.
func (c *MM7LoopbackClient) Generate(
	ctx context.Context,
	registry Registry,
	request Request,
	taskType TaskType,
	timeout time.Duration,
) (Generated, error) {
	if err := ValidateMM7OrderID(request.RequestID); err != nil {
		return Generated{}, err
	}
	if !isLowerHex(request.RequestID) || len(request.RequestID) != RequestIDSize {
		return Generated{}, fmt.Errorf("request_id must be %d lowercase hex characters", RequestIDSize)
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
	ivcHeaders := map[string]string{
		HeaderMM7OrderID: request.RequestID,
		HeaderMM7Seed:    strconv.FormatUint(request.Seed, 10),
		HeaderMM7Capture: "1",
		HeaderMM7Consume: "defer",
	}
	maxBytes := orDefault64(c.MaxFileBytes, DefaultMaxFileBytes)

	var (
		file          []byte
		respHeaders   http.Header
	)
	switch taskType {
	case ImageGeneration:
		endpoint := "/images/generations"
		payload := mm7ImageRequestJSON{
			Model:          workerModel,
			Prompt:         request.Prompt,
			N:              1,
			Width:          request.Width,
			Height:         request.Height,
			Steps:          request.Steps,
			Seed:           int64(request.Seed & 0x7FFFFFFFFFFFFFFF),
			ResponseFormat: "b64_json",
			FaceDetailer:   entry.FaceDetailer,
			Strength:       entry.Strength,
		}
		if request.NegativePrompt != "" {
			neg := request.NegativePrompt
			payload.NegativePrompt = &neg
		}
		if len(request.ReferenceImages) > 2 {
			return Generated{}, &ServiceError{Path: "/images/edits", Status: http.StatusBadRequest, Message: "at most 2 reference images (image + mask) are supported"}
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
				loraID, ok := c.LoraCatalog.ResolveLoraID(l.SHA256)
				if !ok {
					return Generated{}, &ServiceError{Path: endpoint, Status: http.StatusConflict, Message: ServiceLoraUnavailable}
				}
				payload.Loras = append(payload.Loras, mm7LoraItemJSON{
					LoraID: loraID,
					SHA256: l.SHA256,
					Weight: float64(l.ScaleMilli) / 1000.0,
				})
			}
		}
		encoded, mErr := json.Marshal(payload)
		if mErr != nil {
			return Generated{}, fmt.Errorf("encode mm7 image request: %w", mErr)
		}
		// JSON base64 response is ~4/3 of raw PNG bytes plus JSON wrapper.
		body, hdr, _, dErr := c.doRequest(reqCtx, http.MethodPost, endpoint, ivcHeaders, encoded, maxBytes*2+4096, true, true)
		if dErr != nil {
			return Generated{}, dErr
		}
		respHeaders = hdr
		var imgResp struct {
			Data []struct {
				B64JSON string `json:"b64_json"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &imgResp); err != nil {
			return Generated{}, fmt.Errorf("decode mm7 image response JSON: %w", err)
		}
		if len(imgResp.Data) != 1 || imgResp.Data[0].B64JSON == "" {
			return Generated{}, fmt.Errorf("mm7 image response returned %d items, want 1 non-empty b64_json", len(imgResp.Data))
		}
		decoded, bErr := base64.StdEncoding.DecodeString(imgResp.Data[0].B64JSON)
		if bErr != nil {
			return Generated{}, fmt.Errorf("decode mm7 image b64_json: %w", bErr)
		}
		if int64(len(decoded)) > maxBytes || len(decoded) == 0 {
			return Generated{}, fmt.Errorf("mm7 image decoded size %d out of bounds (1..%d)", len(decoded), maxBytes)
		}
		if !bytes.HasPrefix(decoded, pngSignature) {
			return Generated{}, errors.New("mm7 worker delivered non-PNG image bytes for an on-chain image order")
		}
		file = decoded

	case SpeechGeneration:
		if request.Speech == nil || entry.Speech == nil {
			return Generated{}, errors.New("mm7 speech request carries no speech parameters")
		}
		inputText := request.Speech.Text
		if inputText == "" {
			inputText = request.Speech.Phonemes
		}
		voice := request.Speech.Voice
		if voice == "" {
			voice = "default"
		}
		encoded, mErr := json.Marshal(mm7SpeechRequestJSON{
			Model:          workerModel,
			Input:          inputText,
			Voice:          voice,
			ResponseFormat: "wav",
			Speed:          1.0,
		})
		if mErr != nil {
			return Generated{}, fmt.Errorf("encode mm7 speech request: %w", mErr)
		}
		body, hdr, _, dErr := c.doRequest(reqCtx, http.MethodPost, "/audio/speech", ivcHeaders, encoded, maxBytes, true, true)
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

	commitHex := strings.ToLower(strings.TrimSpace(respHeaders.Get(HeaderMM7CommitmentSHA256)))
	commitmentSHA256, err := hash32(commitHex)
	if err != nil {
		return Generated{}, fmt.Errorf("mm7 worker missing valid %s header: %w", HeaderMM7CommitmentSHA256, err)
	}

	anchorRoot, filePath, _, err := MM7AnchorTree(entry, request, file, commitmentSHA256)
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
		OpeningSizeBytes: MM7DeferredOpeningSizeEstimate,
	}, nil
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

// PinStage calls POST /internal/ivc/stage/{order_id}/pin on llm-multimodal-worker
// so the 300s background TTL sweeper never evicts a sampled task's staged commitment
// during the V1 upload / re-upload window.
func (c *MM7LoopbackClient) PinStage(ctx context.Context, orderID string) error {
	if err := ValidateMM7OrderID(orderID); err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, orDefault(c.FetchTimeout, DefaultFetchTimeout))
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

// ConsumeStage calls GET /internal/ivc/stage/{order_id} on llm-multimodal-worker
// (which atomically reads and unlinks the staged commitment and .pin lock) and
// verifies both x-trueopen-ivc-commitment-sha256 and SHA-256(body) == expectedSHA256.
func (c *MM7LoopbackClient) ConsumeStage(ctx context.Context, orderID string, expectedSHA256 [32]byte) ([]byte, error) {
	if err := ValidateMM7OrderID(orderID); err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, orDefault(c.FetchTimeout, DefaultFetchTimeout))
	defer cancel()
	path := MM7StageRoutePrefix + "/" + orderID
	limit := orDefault64(c.MaxOpeningBytes, MaxOpeningBytes)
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
	if got := sha256.Sum256(body); got != expectedSHA256 {
		return nil, fmt.Errorf("mm7 staged commitment body hashes to %x, expected %x", got, expectedSHA256)
	}
	return body, nil
}

// DestroyStage calls DELETE /internal/ivc/stage/{order_id} on llm-multimodal-worker
// to destroy unselected staged commitments immediately after an unsampled V1 draw.
// A 404 response is treated as idempotent success (destroyed=false, err=nil).
func (c *MM7LoopbackClient) DestroyStage(ctx context.Context, orderID string) (bool, error) {
	if err := ValidateMM7OrderID(orderID); err != nil {
		return false, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, orDefault(c.FetchTimeout, DefaultFetchTimeout))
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

func mm7CommitmentLeafHash(prefix, requestID string, index uint32, commitmentSHA256 [32]byte) [32]byte {
	hasher := sha256.New()
	hasher.Write([]byte{leafPrefix})
	hasher.Write([]byte(prefix))
	hasher.Write([]byte{leafTypeMM7Commitment})
	hasher.Write(binary.BigEndian.AppendUint32(nil, uint32(len(requestID))))
	hasher.Write([]byte(requestID))
	hasher.Write(binary.BigEndian.AppendUint32(nil, index))
	hasher.Write(commitmentSHA256[:])
	var leaf [32]byte
	copy(leaf[:], hasher.Sum(nil))
	return leaf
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

// MM7AnchorTree builds the RFC 6962 tree binding both the staged MM7 commitment
// digest (x-trueopen-ivc-commitment-sha256) and the delivered file leaf (IVC1 / AUD1)
// so that Task Builders verify OutputFilePath via Entry.FileRoot with zero wire changes,
// while Verifiers verify SHA-256(anchor-opening.ivo) + delivered bytes against AnchorRoot.
func MM7AnchorTree(entry Entry, request Request, file []byte, commitmentSHA256 [32]byte) (root [32]byte, filePath [][32]byte, leafCount uint64, err error) {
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
	for i := uint64(0); i+1 < leafCount; i++ {
		leaves[i] = mm7CommitmentLeafHash(prefix, request.RequestID, uint32(i), commitmentSHA256)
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

// VerifyMM7AnchorRoot verifies on the Verifier side that SHA-256(opening) and
// delivered rebuild the receipt's AnchorRoot under the registry entry's RFC 6962 shape.
func VerifyMM7AnchorRoot(entry Entry, request Request, delivered, opening []byte, wantRoot [32]byte) error {
	openingSHA := sha256.Sum256(opening)
	gotRoot, _, _, err := MM7AnchorTree(entry, request, delivered, openingSHA)
	if err != nil {
		return err
	}
	if gotRoot != wantRoot {
		return fmt.Errorf("mm7 opening and delivered file rebuild root %x, receipt committed %x", gotRoot, wantRoot)
	}
	return nil
}
