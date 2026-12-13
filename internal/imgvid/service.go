package imgvid

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Service is a client of the long-running step checker service (`python -m
// ivc.service --role worker`), which keeps the model loaded, batches the
// requests of one spec itself and keeps every committed request's opening,
// delivered file and order input in its store:
//
//	GET  /v1/health                  {"ok", "role", "model", "env_class_id", "model_id", "specs"}
//	POST /v1/assemble                {"input_b64", "registration_hash", "work_units", "task_id", "task_type"} -> {"request"} | {"request": null, "reason"}
//	POST /v1/generate                {"request", "input_hex"} -> the commitment of that request
//	GET  /v1/file/<task id hex>      the delivered file (PNG / MP4)
//	GET  /v1/opening/<task id hex>   the opening file
//	GET  /v1/input/<task id hex>     the order's input bytes
//
// A request already committed returns its existing commitment, so a Worker that
// restarts in the middle of a task asks again rather than keeping its own copy.
// Every body is bounded and every answer is checked by the caller against the
// hashes the commitment names; the service is local, but a store it lost is
// the Worker's liability, and finding that out here is cheaper than at a panel.
type Service struct {
	// BaseURL is the service's address, for example http://127.0.0.1:8090.
	BaseURL string
	// Client is the HTTP client. Nil uses one without a client-wide timeout:
	// the per-call timeouts below bound every call instead, because a
	// generation and a small health read need very different bounds.
	Client *http.Client
	// GenerateTimeout bounds one Generate call: the batch wait, the
	// generation and the encoding. Zero means DefaultGenerateTimeout. A
	// Worker bounds each order by its W instead (GenerateTimeouts,
	// GenerateWithTimeout).
	GenerateTimeout time.Duration
	// FetchTimeout bounds one GET. Zero means DefaultFetchTimeout.
	FetchTimeout time.Duration
	// MaxFileBytes bounds a delivered file or an order input. Zero means
	// DefaultMaxFileBytes.
	MaxFileBytes int64
	// MaxOpeningBytes bounds an opening. Zero means MaxOpeningBytes.
	MaxOpeningBytes int64
}

const (
	// DefaultGenerateTimeout is the bound of a Generate call that names no
	// other; the inference deadline still bounds the task.
	DefaultGenerateTimeout = 30 * time.Minute
	// DefaultFetchTimeout bounds one read of a stored file.
	DefaultFetchTimeout = 10 * time.Minute
	// DefaultMaxFileBytes matches the service's own body bound.
	DefaultMaxFileBytes = 256 << 20
	// maxServiceErrorBytes bounds the part of an error body kept in an error.
	maxServiceErrorBytes = 4 << 10
	// maxServiceJSONBytes bounds a JSON answer; a commitment's audit path is
	// at most 64 siblings, so this is generous.
	maxServiceJSONBytes = 1 << 20

	localIVCMaxIdleConns        = 128
	localIVCMaxIdleConnsPerHost = 64
	localIVCIdleConnTimeout     = 4 * time.Second
	localIVCDialTimeout         = 10 * time.Second
	localIVCKeepAlive           = 30 * time.Second
)

var defaultServiceHTTPClient = newDefaultServiceHTTPClient()

func newDefaultServiceHTTPClient() *http.Client {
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
	transport.DialContext = dialer.DialContext
	transport.MaxIdleConns = localIVCMaxIdleConns
	transport.MaxIdleConnsPerHost = localIVCMaxIdleConnsPerHost
	transport.IdleConnTimeout = localIVCIdleConnTimeout
	return &http.Client{Transport: transport}
}

// ServiceError is a non-200 answer of the service. A 4xx is the service
// refusing what it was asked (an unregistered request, an input that does not
// match it, a task it never committed); a 5xx or a transport failure may pass.
type ServiceError struct {
	Path    string
	Status  int
	Message string
}

func (e *ServiceError) Error() string {
	return fmt.Sprintf("ivc service %s answered %d: %s", e.Path, e.Status, e.Message)
}

// Temporary reports whether asking again may succeed: a 5xx, or the 409
// lora_unavailable of a generate call whose LoRA file the service does not
// find in its directory yet (wire ANCHOR_DIFFUSION_LORA_V1 section 5.3).
func (e *ServiceError) Temporary() bool {
	return e.Status >= 500 || (e.Status == http.StatusConflict && e.Message == ServiceLoraUnavailable)
}

// ServiceLoraUnavailable is the service's error for a request whose LoRA file
// is not in its LoRA directory.
const ServiceLoraUnavailable = "lora_unavailable"

// IsLoraUnavailable reports whether err is the service's 409 lora_unavailable: a
// LoRA file the request names is not in the service's LoRA directory.
func IsLoraUnavailable(err error) bool {
	var service *ServiceError
	return errors.As(err, &service) && service.Status == http.StatusConflict && service.Message == ServiceLoraUnavailable
}

// IsServiceRefusal reports whether err is the service refusing the request
// itself (a 4xx), which asking again cannot change.
func IsServiceRefusal(err error) bool {
	var service *ServiceError
	return errors.As(err, &service) && !service.Temporary()
}

// ServiceCommitment is the service's answer to /v1/generate: what it committed
// to for one request.
type ServiceCommitment struct {
	RequestID string `json:"request_id"`
	// Root is the anchor root, 64 lowercase hex.
	Root          string `json:"root"`
	NLeaves       uint64 `json:"n_leaves"`
	OpeningSHA256 string `json:"opening_sha256"`
	OpeningBytes  uint64 `json:"opening_bytes"`
	FileSHA256    string `json:"file_sha256"`
	FileBytes     uint64 `json:"file_bytes"`
	MediaType     string `json:"media_type"`
	// OutputFilePath is the audit path of the file's leaf, sibling hashes
	// from the leaf up, each 64 lowercase hex.
	OutputFilePath []string `json:"output_file_path"`
	DeviceID       string   `json:"device_id"`
	SessionID      string   `json:"session_id"`
}

// ServiceHealth is the service's /v1/health answer.
type ServiceHealth struct {
	OK         bool            `json:"ok"`
	Role       string          `json:"role"`
	Model      string          `json:"model"`
	EnvClassID string          `json:"env_class_id"`
	ModelID    string          `json:"model_id"`
	Specs      json.RawMessage `json:"specs"`
}

// Health reads the service's health answer.
func (s *Service) Health(ctx context.Context) (ServiceHealth, error) {
	var health ServiceHealth
	body, err := s.get(ctx, "/v1/health", maxServiceJSONBytes)
	if err != nil {
		return health, err
	}
	if err := json.Unmarshal(body, &health); err != nil {
		return health, fmt.Errorf("decode the ivc service health answer: %w", err)
	}
	if !health.OK {
		return health, errors.New("the ivc service reports it is not ok")
	}
	return health, nil
}

// Generate hands one full request and the order's exact input bytes to the
// service and returns its commitment. The service checks the input against
// the request itself and keeps the input with the opening, so the Worker can
// serve it behind anchor_commit_uri for as long as the audit lasts.
func (s *Service) Generate(ctx context.Context, request Request, input []byte) (ServiceCommitment, error) {
	return s.GenerateWithTimeout(ctx, request, input, orDefault(s.GenerateTimeout, DefaultGenerateTimeout))
}

// GenerateWithTimeout is Generate bounded by timeout instead of the service's
// fixed bound: a Worker passes GenerateTimeouts.For(W), capped by the time left
// to the task's inference deadline.
func (s *Service) GenerateWithTimeout(ctx context.Context, request Request, input []byte, timeout time.Duration) (ServiceCommitment, error) {
	return s.GenerateWithOptions(ctx, request, input, "", timeout)
}

// GenerateWithOptions is GenerateWithTimeout with an optional task-isolated CAS directory path
// forwarded to local ivc_audio worker services when decrypted voice_prompt_sha256 / audio_sha256
// payloads have been staged locally.
func (s *Service) GenerateWithOptions(ctx context.Context, request Request, input []byte, casDir string, timeout time.Duration) (ServiceCommitment, error) {
	return s.GenerateWithDirectories(ctx, request, input, casDir, "", timeout)
}

// GenerateWithDirectories forwards optional per-execution task-isolated `cas_dir` and `lora_dir`
// paths to the local ivc / ivc4 / ivc_audio worker service so private MediaCAS assets never
// enter a shared unleased directory.
func (s *Service) GenerateWithDirectories(ctx context.Context, request Request, input []byte, casDir, loraDir string, timeout time.Duration) (ServiceCommitment, error) {
	if timeout <= 0 {
		timeout = orDefault(s.GenerateTimeout, DefaultGenerateTimeout)
	}
	if !isLowerHex(request.RequestID) || len(request.RequestID) != RequestIDSize {
		return ServiceCommitment{}, fmt.Errorf("request_id must be %d lowercase hex characters", RequestIDSize)
	}
	if len(input) == 0 {
		return ServiceCommitment{}, errors.New("the order input is empty")
	}
	payload, err := json.Marshal(struct {
		Request  Request `json:"request"`
		InputHex string  `json:"input_hex"`
		CASDir   string  `json:"cas_dir,omitempty"`
		LoraDir  string  `json:"lora_dir,omitempty"`
	}{request, hex.EncodeToString(input), casDir, loraDir})
	if err != nil {
		return ServiceCommitment{}, fmt.Errorf("encode the generate request: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	body, err := s.do(ctx, http.MethodPost, "/v1/generate", bytes.NewReader(payload), maxServiceJSONBytes)
	if err != nil {
		return ServiceCommitment{}, err
	}
	var commitment ServiceCommitment
	if err := json.Unmarshal(body, &commitment); err != nil {
		return ServiceCommitment{}, fmt.Errorf("decode the ivc service commitment: %w", err)
	}
	if commitment.RequestID != request.RequestID {
		return ServiceCommitment{}, fmt.Errorf("the ivc service committed to request %q, not %q", commitment.RequestID, request.RequestID)
	}
	return commitment, nil
}

// DefaultAssembleTimeout bounds one /v1/assemble call; the caller's context
// (the offer's accept window) is usually shorter.
const DefaultAssembleTimeout = 5 * time.Second

// Assemble asks the service's own order rules (POST /v1/assemble: the input
// rules, the request assembly and the checker's request check) whether the
// order's input gives a full request. It returns the service's reason when it
// does not, "" when it does, and an error when the service could not answer
// (which says nothing about the input).
func (s *Service) Assemble(ctx context.Context, registrationHash string, workUnits uint64, taskType uint32, taskID string, input []byte) (string, error) {
	payload, err := json.Marshal(struct {
		InputB64         string `json:"input_b64"`
		RegistrationHash string `json:"registration_hash"`
		WorkUnits        uint64 `json:"work_units"`
		TaskID           string `json:"task_id"`
		TaskType         uint32 `json:"task_type"`
	}{base64.StdEncoding.EncodeToString(input), strings.ToLower(strings.TrimPrefix(registrationHash, "0x")), workUnits,
		strings.ToLower(strings.TrimPrefix(taskID, "0x")), taskType})
	if err != nil {
		return "", fmt.Errorf("encode the assemble request: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, DefaultAssembleTimeout)
	defer cancel()
	body, err := s.do(ctx, http.MethodPost, "/v1/assemble", bytes.NewReader(payload), maxServiceJSONBytes)
	if err != nil {
		return "", err
	}
	var answer struct {
		Request json.RawMessage `json:"request"`
		Reason  *string         `json:"reason"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return "", fmt.Errorf("decode the ivc service assemble answer: %w", err)
	}
	if request := bytes.TrimSpace(answer.Request); len(request) != 0 && !bytes.Equal(request, []byte("null")) {
		return "", nil
	}
	if answer.Reason == nil || strings.TrimSpace(*answer.Reason) == "" {
		return "", errors.New("the ivc service assembled no request and gave no reason")
	}
	return *answer.Reason, nil
}

// ServiceVerifyRequest is the JSON payload sent to an ivc / ivc4 / ivc_audio
// HTTP verifier service's POST /v1/verify endpoint.
type ServiceVerifyRequest struct {
	Request       Request  `json:"request"`
	Root          string   `json:"root"`
	OpeningURI    string   `json:"opening_uri,omitempty"`
	OpeningPath   string   `json:"opening_path,omitempty"`
	OpeningSHA256 string   `json:"opening_sha256"`
	OpeningSize   uint64   `json:"opening_size"`
	DeliveredURI  string   `json:"delivered_uri,omitempty"`
	DeliveredPath string   `json:"delivered_path,omitempty"`
	OutputHash    string   `json:"output_hash,omitempty"`
	Steps         []uint64 `json:"steps,omitempty"`
	Positions     []uint64 `json:"positions,omitempty"`
	LoraDir       string   `json:"lora_dir,omitempty"`
	CASDir        string   `json:"cas_dir,omitempty"`
}

// ServiceVerifyAnswer is the JSON response from POST /v1/verify.
type ServiceVerifyAnswer struct {
	Vote json.RawMessage `json:"vote"`
	IVC  VerifyResult    `json:"ivc"`
}

// Verify posts a panel verification task (with both Steps and on-chain raw Positions)
// to an HTTP verifier service (/v1/verify) and returns its checker verdict.
func (s *Service) Verify(ctx context.Context, req ServiceVerifyRequest) (ServiceVerifyAnswer, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return ServiceVerifyAnswer{}, fmt.Errorf("encode the verify request: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, orDefault(s.GenerateTimeout, DefaultGenerateTimeout))
	defer cancel()
	body, err := s.do(ctx, http.MethodPost, "/v1/verify", bytes.NewReader(payload), maxServiceJSONBytes)
	if err != nil {
		return ServiceVerifyAnswer{}, err
	}
	var answer ServiceVerifyAnswer
	if err := json.Unmarshal(body, &answer); err != nil {
		return ServiceVerifyAnswer{}, fmt.Errorf("decode the ivc service verify answer: %w", err)
	}
	if answer.IVC.RequestID == "" {
		answer.IVC.RequestID = req.Request.RequestID
	}
	return answer, nil
}

// File reads the delivered file of a committed task.
func (s *Service) File(ctx context.Context, taskID string) ([]byte, error) {
	return s.stored(ctx, "file", taskID, orDefault64(s.MaxFileBytes, DefaultMaxFileBytes))
}

// Opening reads the opening file of a committed task.
func (s *Service) Opening(ctx context.Context, taskID string) ([]byte, error) {
	return s.stored(ctx, "opening", taskID, orDefault64(s.MaxOpeningBytes, MaxOpeningBytes))
}

// Input reads the order input bytes the service keeps with a committed task.
func (s *Service) Input(ctx context.Context, taskID string) ([]byte, error) {
	return s.stored(ctx, "input", taskID, orDefault64(s.MaxFileBytes, DefaultMaxFileBytes))
}

func (s *Service) stored(ctx context.Context, kind, taskID string, limit int64) ([]byte, error) {
	taskID = strings.ToLower(strings.TrimPrefix(taskID, "0x"))
	if !isLowerHex(taskID) || len(taskID) != RequestIDSize {
		return nil, fmt.Errorf("task ID must be %d hex characters, got %q", RequestIDSize, taskID)
	}
	return s.get(ctx, "/v1/"+kind+"/"+taskID, limit)
}

func (s *Service) get(ctx context.Context, path string, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, orDefault(s.FetchTimeout, DefaultFetchTimeout))
	defer cancel()
	return s.do(ctx, http.MethodGet, path, nil, limit)
}

func isStaleReusedIVCConnError(err error, reused, gotFirstRespByte bool) bool {
	if err == nil || gotFirstRespByte {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	msg := err.Error()
	if strings.Contains(msg, "server closed idle connection") {
		return true
	}
	if !reused {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, net.ErrClosed) {
		return true
	}
	return strings.Contains(msg, "EOF") ||
		strings.Contains(msg, "connection reset by peer") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "use of closed network connection")
}

func (s *Service) do(ctx context.Context, method, path string, body io.Reader, limit int64) ([]byte, error) {
	base, err := url.Parse(strings.TrimRight(s.BaseURL, "/"))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return nil, fmt.Errorf("ivc service base URL %q is not an http or https address", s.BaseURL)
	}
	var reusedConn, gotFirstRespByte atomic.Bool
	traceCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn:              func(info httptrace.GotConnInfo) { reusedConn.Store(info.Reused) },
		GotFirstResponseByte: func() { gotFirstRespByte.Store(true) },
	})
	request, err := http.NewRequestWithContext(traceCtx, method, base.String()+path, body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	client := s.Client
	if client == nil {
		client = defaultServiceHTTPClient
	}
	response, err := client.Do(request)
	if err != nil && ctx.Err() == nil && method == http.MethodPost &&
		(body == nil || request.GetBody != nil) &&
		isStaleReusedIVCConnError(err, reusedConn.Load(), gotFirstRespByte.Load()) {
		client.CloseIdleConnections()
		var retryBody io.Reader
		if request.GetBody != nil {
			rc, bodyErr := request.GetBody()
			if bodyErr == nil {
				retryBody = rc
			}
		}
		if body == nil || retryBody != nil {
			if retryReq, reqErr := http.NewRequestWithContext(ctx, method, base.String()+path, retryBody); reqErr == nil {
				if retryBody != nil {
					retryReq.Header.Set("Content-Type", "application/json")
				}
				response, err = client.Do(retryReq)
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("ivc service %s: %w", path, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(response.Body, maxServiceErrorBytes))
		message := strings.TrimSpace(string(raw))
		var answer struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &answer) == nil && answer.Error != "" {
			message = answer.Error
		}
		return nil, &ServiceError{Path: path, Status: response.StatusCode, Message: message}
	}
	// One byte past the limit, so a body that would have been truncated is an
	// error rather than a short file whose hash the caller then refuses.
	raw, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("ivc service %s: read the answer: %w", path, err)
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("ivc service %s answered more than the %d bytes accepted", path, limit)
	}
	if response.ContentLength >= 0 && int64(len(raw)) != response.ContentLength {
		return nil, fmt.Errorf("ivc service %s answered %d of %d bytes", path, len(raw), response.ContentLength)
	}
	return raw, nil
}

func orDefault(value, fallback time.Duration) time.Duration {
	if value <= 0 {
		return fallback
	}
	return value
}

func orDefault64(value, fallback int64) int64 {
	if value <= 0 {
		return fallback
	}
	return value
}

// Delivery checks a service commitment and the delivered file it names
// against the request and the registry, and returns what the Worker owes the
// Builders and the panel. Nothing the service said is trusted on its own: the
// file is hashed here, the audit path is folded back to the root (a Task
// Builder refuses a path that does not rebuild it, and the task then fails as
// a Worker timeout), and the media type and leaf count are derived from the
// task type and the registry rather than read.
//
// The returned Generated has no OpeningPath: the opening stays in the
// service's store until the task is sampled.
func (c ServiceCommitment) Delivery(registry Registry, request Request, taskType TaskType, file []byte) (Generated, error) {
	if c.RequestID != request.RequestID {
		return Generated{}, fmt.Errorf("the commitment is for request %q, not %q", c.RequestID, request.RequestID)
	}
	entry, err := registry.Entry(request.Model)
	if err != nil {
		return Generated{}, err
	}
	mediaType, err := MediaTypeFor(taskType)
	if err != nil {
		return Generated{}, err
	}
	if err := entry.checkRequestKind(request, taskType); err != nil {
		return Generated{}, err
	}
	if c.MediaType != mediaType {
		return Generated{}, fmt.Errorf("the service delivered %q for a %s task, want %q", c.MediaType, taskType, mediaType)
	}
	fileSum := sha256.Sum256(file)
	if uint64(len(file)) != c.FileBytes || hex.EncodeToString(fileSum[:]) != c.FileSHA256 {
		return Generated{}, fmt.Errorf("the delivered file read back (%d bytes, %x) is not the committed one (%d bytes, %s)",
			len(file), fileSum, c.FileBytes, c.FileSHA256)
	}
	if len(file) == 0 {
		return Generated{}, errors.New("the delivered file is empty")
	}
	root, err := hash32(c.Root)
	if err != nil {
		return Generated{}, fmt.Errorf("committed root: %w", err)
	}
	if root == ([32]byte{}) {
		return Generated{}, errors.New("the committed root is 32 zero bytes")
	}
	openingHash, err := hash32(c.OpeningSHA256)
	if err != nil {
		return Generated{}, fmt.Errorf("opening hash: %w", err)
	}
	if c.OpeningBytes == 0 {
		return Generated{}, errors.New("the commitment names an empty opening")
	}
	if len(c.OutputFilePath) > MaxFilePathLength {
		return Generated{}, fmt.Errorf("audit path has %d siblings, at most %d are carried", len(c.OutputFilePath), MaxFilePathLength)
	}
	path := make([][32]byte, 0, len(c.OutputFilePath))
	for _, sibling := range c.OutputFilePath {
		node, err := hash32(sibling)
		if err != nil {
			return Generated{}, fmt.Errorf("audit path sibling: %w", err)
		}
		path = append(path, node)
	}
	rebuilt, leaves, err := entry.FileRoot(request, file, path)
	if err != nil {
		return Generated{}, err
	}
	if entry.IsSpeech() && !entry.IsTranscribe() {
		// The Task Builder refuses a text-form WAV that is not whole frames within the spec's cap (§5); catching it
		// here keeps the Worker from signing a receipt for a file no Builder takes.
		frames, err := CanonicalWAVFrames(file, entry.Speech.Channels, entry.Speech.SampleRate)
		if err != nil {
			return Generated{}, err
		}
		if err := entry.CheckSpeechSampleCount(request, frames); err != nil {
			return Generated{}, err
		}
	}
	if c.NLeaves != leaves {
		return Generated{}, fmt.Errorf("the commitment has %d leaves, the registry places %d", c.NLeaves, leaves)
	}
	if rebuilt != root {
		return Generated{}, fmt.Errorf("the audit path rebuilds %x, not the committed root %s", rebuilt, c.Root)
	}
	return Generated{
		RequestID: request.RequestID, AnchorRoot: root,
		File: file, OutputHash: fileSum, MediaType: mediaType, FilePath: path,
		OpeningHash: openingHash, OpeningSizeBytes: c.OpeningBytes,
	}, nil
}
