package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/internal/wirevectors"
	"github.com/TrueOpen/cortex/internal/worker"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// diffusionFixture is wire's diffusion vector set: the registry file and its
// hash, the image entry's model id, a valid input and the file path case of
// the image entry, whose task id is the image request case's.
type diffusionFixture struct {
	registryRaw  []byte
	registrySHA  string
	registration string
	taskID       string
	input        []byte
	file         []byte
	root         string
	path         []string
	steps        uint64
}

func loadDiffusionFixture(t *testing.T) diffusionFixture {
	t.Helper()
	raw, err := wirevectors.File("task/anchor_diffusion_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		RegistryFileUTF8  string `json:"registry_file_utf8"`
		RegistrySHA256Hex string `json:"registry_sha256_hex"`
		ModelIDs          []struct {
			Entry      string `json:"entry"`
			ModelIDHex string `json:"model_id_hex"`
		} `json:"model_ids"`
		InputCases []struct {
			Name     string `json:"name"`
			InputHex string `json:"input_hex"`
		} `json:"input_cases"`
		FilePathCases []struct {
			TaskIDHex     string   `json:"task_id_hex"`
			Steps         uint64   `json:"steps"`
			CallsPerStep  uint64   `json:"calls_per_step"`
			FileHex       string   `json:"file_hex"`
			Path          []string `json:"output_file_path_hex"`
			AnchorRootHex string   `json:"anchor_root_hex"`
		} `json:"file_path_cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	f := diffusionFixture{registryRaw: []byte(v.RegistryFileUTF8), registrySHA: v.RegistrySHA256Hex}
	for _, m := range v.ModelIDs {
		if m.Entry == "image-a" {
			f.registration = m.ModelIDHex
		}
	}
	for _, c := range v.InputCases {
		if c.Name == "valid_compact" {
			f.input, _ = hex.DecodeString(c.InputHex)
		}
	}
	for _, c := range v.FilePathCases {
		if c.CallsPerStep == 1 {
			f.taskID, f.steps, f.root, f.path = c.TaskIDHex, c.Steps, c.AnchorRootHex, c.Path
			f.file, _ = hex.DecodeString(c.FileHex)
		}
	}
	if f.registration == "" || f.input == nil || f.taskID == "" {
		t.Fatal("the diffusion vectors lack a section")
	}
	return f
}

func (f diffusionFixture) registry(t *testing.T) imgvid.Registry {
	t.Helper()
	path := filepath.Join(t.TempDir(), "registry.json")
	if err := os.WriteFile(path, f.registryRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	registry, err := LoadDiffusionRegistry(path, f.registrySHA)
	if err != nil {
		t.Fatal(err)
	}
	return registry
}

func (f diffusionFixture) profile(registration string) chainclient.CurrentProfileSnapshot {
	return chainclient.CurrentProfileSnapshot{
		RuntimeClass: chainclient.RuntimeClassDiffusionStepSample, TaskTypes: []string{"IMAGE_GENERATION"},
		VerificationProfile: chainclient.CurrentVerificationProfileSnapshot{EvidenceSchema: chainclient.CurrentEvidenceSchemaSnapshot{
			SchemaVersion: 1, RequiredInferEvidence: []chainclient.CurrentInferEvidenceRequirementSnapshot{{
				EvidenceKind: int32(nodewire.EvidenceKindWorkerAnchorOpening), CommitmentSchemaVersion: 3,
				MaxEncodedSizeBytes: chainclient.NewUint64String(1 << 30), RegistrationHash: registration,
			}},
		}},
	}
}

// diffusionService answers like the ivc worker service for the fixture task.
type diffusionService struct {
	mu        sync.Mutex
	f         diffusionFixture
	opening   []byte
	generated int
	openings  int
	refuse    bool
	// assembleReason, when set, is the reason /v1/assemble refuses every
	// input with; assembleDown makes it answer 500; assembled counts calls.
	assembleReason string
	assembleDown   bool
	assembled      int
}

func (s *diffusionService) commitment() imgvid.ServiceCommitment {
	fileSum, openingSum := sha256.Sum256(s.f.file), sha256.Sum256(s.opening)
	leaves, _ := imgvid.LeafCount(s.f.steps, 1)
	return imgvid.ServiceCommitment{RequestID: s.f.taskID, Root: s.f.root, NLeaves: leaves,
		OpeningSHA256: hex.EncodeToString(openingSum[:]), OpeningBytes: uint64(len(s.opening)),
		FileSHA256: hex.EncodeToString(fileSum[:]), FileBytes: uint64(len(s.f.file)), MediaType: "image/png", OutputFilePath: s.f.path}
}

func (s *diffusionService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case r.URL.Path == "/v1/generate":
		s.generated++
		var body struct {
			Request  imgvid.Request `json:"request"`
			InputHex string         `json:"input_hex"`
		}
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &body); err != nil || s.refuse || body.InputHex != hex.EncodeToString(s.f.input) ||
			body.Request.Model != "image-a" || body.Request.Steps != 30 || body.Request.Width != 1024 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"request not registered"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(s.commitment())
	case r.URL.Path == "/v1/assemble":
		s.assembled++
		switch {
		case s.assembleDown:
			w.WriteHeader(http.StatusInternalServerError)
		case s.assembleReason != "":
			_ = json.NewEncoder(w).Encode(map[string]any{"request": nil, "reason": s.assembleReason})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"request": map[string]any{"model": "image-a"}})
		}
	case r.URL.Path == "/v1/file/"+s.f.taskID:
		_, _ = w.Write(s.f.file)
	case r.URL.Path == "/v1/opening/"+s.f.taskID:
		s.openings++
		_, _ = w.Write(s.opening)
	case r.URL.Path == "/v1/input/"+s.f.taskID:
		_, _ = w.Write(s.f.input)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

type diffusionChain struct {
	mu     sync.Mutex
	audits map[string]*taskv1.AnchorAuditState
	height uint64
}

func (c *diffusionChain) AnchorAudit(_ context.Context, taskID string) (*taskv1.AnchorAuditState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if audit, ok := c.audits[taskID]; ok {
		return audit, nil
	}
	return nil, chainclient.ErrNotFound
}

func (c *diffusionChain) CommittedHeight(context.Context) (uint64, error) { return c.height, nil }

type diffusionTx struct {
	requests []txclient.Request
}

func (t *diffusionTx) Submit(_ context.Context, request txclient.Request) (txclient.Observation, error) {
	t.requests = append(t.requests, request)
	return txclient.Observation{TxHash: "TX1"}, nil
}

type diffusionDaemonHarness struct {
	f       diffusionFixture
	service *diffusionService
	chain   *diffusionChain
	tx      *diffusionTx
	worker  *DiffusionWorker
	now     time.Time
}

func newDiffusionDaemonHarness(t *testing.T) *diffusionDaemonHarness {
	t.Helper()
	f := loadDiffusionFixture(t)
	h := &diffusionDaemonHarness{f: f, service: &diffusionService{f: f, opening: []byte("IVO1 the opening")},
		chain: &diffusionChain{audits: map[string]*taskv1.AnchorAuditState{}, height: 500}, tx: &diffusionTx{},
		now: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)}
	server := httptest.NewServer(h.service)
	t.Cleanup(server.Close)
	dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
		Service: &imgvid.Service{BaseURL: server.URL}, Registry: f.registry(t), StateDir: t.TempDir(),
		PublicBaseURL: "https://worker.example/ivc", Operator: hrCortex, Chain: h.chain,
		Submitter: func() (txclient.Client, string) { return h.tx, "trueopen1service" },
		Now:       func() time.Time { return h.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	h.worker = dw
	return h
}

func (h *diffusionDaemonHarness) generate(t *testing.T) worker.DiffusionDelivery {
	t.Helper()
	delivery, err := h.worker.Generator(h.f.registration).GenerateDiffusion(context.Background(), worker.DiffusionTask{
		TaskID: h.f.taskID, SessionID: strings.Repeat("22", 32), Input: h.f.input,
		Generation: nodewire.GenerationContext{TaskType: 5, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 420}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return delivery
}

// The registry is used only when its bytes are the pinned ones.
func TestLoadDiffusionRegistryChecksTheHash(t *testing.T) {
	f := loadDiffusionFixture(t)
	path := filepath.Join(t.TempDir(), "registry.json")
	if err := os.WriteFile(path, f.registryRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDiffusionRegistry(path, "0x"+strings.ToUpper(f.registrySHA)); err != nil {
		t.Fatalf("the pinned hash in another spelling: %v", err)
	}
	if _, err := LoadDiffusionRegistry(path, strings.Repeat("00", 32)); err == nil {
		t.Fatal("a registry of other bytes was loaded")
	}
}

// Section 4.1 at the offer: W names an open spec of the profile's entry for
// the task type, or the order has no request (INVALID_TICKET); a registration
// this registry cannot serve is PROFILE_UNAVAILABLE.
func TestDiffusionOfferChecks(t *testing.T) {
	h := newDiffusionDaemonHarness(t)
	profile := h.f.profile(h.f.registration)
	if err := h.worker.ServesProfile(profile); err != nil {
		t.Fatal(err)
	}
	if err := h.worker.CheckOrder(profile, 420, 5); err != nil {
		t.Fatalf("the image spec: %v", err)
	}
	var noRequest *imgvid.RequestError
	for name, c := range map[string]struct {
		w        uint64
		taskType uint32
	}{
		"an unopened spec":     {0, 5},
		"another entry's W":    {4300, 5},
		"the other task type":  {420, 7},
		"not a diffusion type": {420, 1},
	} {
		if err := h.worker.CheckOrder(profile, c.w, c.taskType); !errors.As(err, &noRequest) {
			t.Errorf("%s: %v, want a request error", name, err)
		}
	}
	other := h.f.profile(strings.Repeat("ab", 32))
	if err := h.worker.CheckOrder(other, 420, 5); err == nil || errors.As(err, &noRequest) {
		t.Errorf("an unknown registration: %v", err)
	}
	var unset *DiffusionWorker
	if err := unset.ServesProfile(profile); err == nil {
		t.Error("an unconfigured node serves a diffusion profile")
	}

	d := &Dispatcher{cfg: DispatcherConfig{Diffusion: h.worker, MaxInputBytes: 1 << 20, MaxOutputTokens: 100}}
	order := func(w uint64, taskType sharedv1.TaskType) *taskv1.TaskOrderV3 {
		return &taskv1.TaskOrderV3{TaskType: taskType, InputSizeBytes: 64, GenerationParams: &taskv1.GenerationParamsV1{MaxOutputTokens: w}}
	}
	snapshot := chainclient.CurrentModelProfileSnapshot{Profile: profile}
	if v := d.diffusionOrder(order(420, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION), snapshot); v != nil {
		t.Fatalf("a good order: %+v", v)
	}
	if v := d.diffusionOrder(order(4300, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION), snapshot); v == nil || v.reason != reasonInvalid || v.class != classDiffusionNoRequest {
		t.Errorf("no request: %+v", v)
	}
	if v := (&Dispatcher{cfg: DispatcherConfig{}}).diffusionOrder(order(420, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION), snapshot); v == nil || v.reason != reasonProfile {
		t.Errorf("an unconfigured node: %+v", v)
	}
	// max_output_tokens is W for an image order: the token budget does not
	// bound it, and it still bounds a text order.
	if v := d.localLimits(order(420, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION)); v != nil {
		t.Errorf("the token budget refused W: %+v", v)
	}
	if v := d.localLimits(order(420, sharedv1.TaskType_TASK_TYPE_CHAT)); v == nil || v.class != classOutputBudgetTooLarge {
		t.Errorf("a text order over the budget: %+v", v)
	}
	// The text anchor sidecar never serves a diffusion profile.
	if profileRequiresAnchorOpening(snapshot) {
		t.Error("a diffusion profile was routed to the anchor sidecar")
	}
	if err := diffusionCapabilityProblem(nil, snapshot); err == nil {
		t.Error("an unconfigured node can serve a diffusion profile")
	}
	text := chainclient.CurrentModelProfileSnapshot{Profile: chainclient.CurrentProfileSnapshot{RuntimeClass: chainclient.RuntimeClassCausalLMPrefillLogprobs}}
	text.Profile.VerificationProfile.EvidenceSchema.RequiredInferEvidence = []chainclient.CurrentInferEvidenceRequirementSnapshot{{EvidenceKind: 5, CommitmentSchemaVersion: 1}}
	if !profileRequiresAnchorOpening(text) || diffusionCapabilityProblem(nil, text) != nil {
		t.Error("a text anchor profile changed")
	}
}

// The generator builds the full request, checks the commitment against the
// wire file path vector and records the task; a second call is idempotent.
func TestDiffusionGeneratorRecordsTheTask(t *testing.T) {
	h := newDiffusionDaemonHarness(t)
	delivery := h.generate(t)
	if hex.EncodeToString(delivery.AnchorRoot[:]) != h.f.root || delivery.MediaType != "image/png" || string(delivery.File) != string(h.f.file) {
		t.Fatalf("delivery = %+v", delivery)
	}
	h.generate(t)
	records, err := h.worker.tasks.list()
	if err != nil || len(records) != 1 || records[0].TaskID != h.f.taskID || records[0].Root != h.f.root || records[0].OpeningBytes != uint64(len(h.service.opening)) {
		t.Fatalf("records = %+v, %v", records, err)
	}
	// A refusal by the service is permanent; an input that is not an order
	// input never reaches it.
	h.service.refuse = true
	_, err = h.worker.Generator(h.f.registration).GenerateDiffusion(context.Background(), worker.DiffusionTask{
		TaskID: h.f.taskID, Input: h.f.input, Generation: nodewire.GenerationContext{TaskType: 5, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 420}}})
	if err == nil || builderclient.IsRetryable(err) {
		t.Errorf("a service refusal: %v", err)
	}
	before := h.service.generated
	_, err = h.worker.Generator(h.f.registration).GenerateDiffusion(context.Background(), worker.DiffusionTask{
		TaskID: h.f.taskID, Input: []byte(`{"prompt":""}`), Generation: nodewire.GenerationContext{TaskType: 5, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 420}}})
	if err == nil || h.service.generated != before {
		t.Errorf("an invalid input: %v (service called %d times)", err, h.service.generated-before)
	}
}

// Section 6: a sampled task's opening is recorded once with the positions as
// the chain recorded them, the opening's hash and size, and the two URIs; the
// opening and the input are then served from the data endpoint and checked
// against the chain's hashes; a final audit drops the task.
func TestDiffusionOpeningIsSubmittedAndServed(t *testing.T) {
	h := newDiffusionDaemonHarness(t)
	h.generate(t)
	ctx := context.Background()

	// No audit yet, then an audit whose coin is not drawn: nothing happens.
	if err := h.worker.Step(ctx); err != nil || len(h.tx.requests) != 0 {
		t.Fatalf("before the audit: %v, %d submissions", err, len(h.tx.requests))
	}
	audit := &taskv1.AnchorAuditState{WinnerWorker: hrCortex, Selected: true, SampleHeight: 400,
		Positions: []uint64{0xfa0920fc525f5502, 0x174577600d9bf64d}, OpeningDeadlineHeight: 600}
	h.chain.audits[h.f.taskID] = audit
	if err := h.worker.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if len(h.tx.requests) != 1 {
		t.Fatalf("submissions = %d", len(h.tx.requests))
	}
	request := h.tx.requests[0]
	var message txclient.SubmitAnchorOpeningMessage
	if err := json.Unmarshal(request.Payload, &message); err != nil {
		t.Fatal(err)
	}
	openingSum := sha256.Sum256(h.service.opening)
	if request.Kind != txclient.MsgSubmitAnchorOpening || request.DeadlineHeight != 600 || request.TaskID != h.f.taskID ||
		len(message.Positions) != 2 || uint64(message.Positions[0]) != audit.Positions[0] || uint64(message.Positions[1]) != audit.Positions[1] ||
		string(message.OpeningHash) != hex.EncodeToString(openingSum[:]) || uint64(message.OpeningSizeBytes) != uint64(len(h.service.opening)) ||
		message.OpeningURI != "https://worker.example/ivc/opening/"+h.f.taskID || message.AnchorCommitURI != "https://worker.example/ivc/input/"+h.f.taskID ||
		message.SubmitterAddress != "trueopen1service" {
		t.Fatalf("submission = %+v / %+v", request, message)
	}

	// Served under the public path prefix, checked against the chain's hashes. The input is served only on a
	// signed read of a panel member (TestDiffusionDataEndpointReads).
	for path, want := range map[string][]byte{"/ivc/opening/" + h.f.taskID: h.service.opening} {
		recorder := httptest.NewRecorder()
		h.worker.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusOK || recorder.Body.String() != string(want) {
			t.Errorf("GET %s = %d %q", path, recorder.Code, recorder.Body.String())
		}
	}
	recorder := httptest.NewRecorder()
	h.worker.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/ivc/opening/"+strings.Repeat("cd", 32), nil))
	if recorder.Code != http.StatusNotFound {
		t.Errorf("an unregistered task was served: %d", recorder.Code)
	}

	// A submission waiting for inclusion is not sent again at once.
	if err := h.worker.Step(ctx); err != nil || len(h.tx.requests) != 1 {
		t.Fatalf("resubmitted at once: %v, %d", err, len(h.tx.requests))
	}
	// Once the chain recorded it, nothing more is sent; the files stay served.
	audit.OpeningHeight, audit.OpeningHash = 505, openingSum[:]
	h.chain.height += 2 * diffusionResubmitBlocks
	if err := h.worker.Step(ctx); err != nil || len(h.tx.requests) != 1 || !h.worker.files.Registered(h.f.taskID) {
		t.Fatalf("after the opening was recorded: %v, %d", err, len(h.tx.requests))
	}
	if h.service.openings != 1 {
		t.Errorf("the opening was fetched from the service %d times", h.service.openings)
	}

	// A restart (a new DiffusionWorker over the same state) serves again from
	// the kept opening without asking the service for it.
	restarted, err := NewDiffusionWorker(h.worker.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Step(ctx); err != nil || !restarted.files.Registered(h.f.taskID) || h.service.openings != 1 {
		t.Fatalf("after a restart: %v, registered=%v, fetched=%d", err, restarted.files.Registered(h.f.taskID), h.service.openings)
	}

	// A final audit drops the record and stops serving.
	audit.FinalHeight = 900
	if err := restarted.Step(ctx); err != nil || restarted.files.Registered(h.f.taskID) {
		t.Fatalf("after the audit was final: %v", err)
	}
	if records, _ := restarted.tasks.list(); len(records) != 0 {
		t.Fatalf("records = %+v", records)
	}
}

func TestDiffusionOpeningEdges(t *testing.T) {
	ctx := context.Background()
	t.Run("a frozen da_uri_prefix the base is not under", func(t *testing.T) {
		h := newDiffusionDaemonHarness(t)
		h.generate(t)
		h.chain.audits[h.f.taskID] = &taskv1.AnchorAuditState{WinnerWorker: hrCortex, Selected: true, SampleHeight: 400,
			Positions: []uint64{1, 1}, OpeningDeadlineHeight: 600, DaUriPrefix: "https://da.worker.example/"}
		if err := h.worker.Step(ctx); err != nil || len(h.tx.requests) != 1 {
			t.Fatalf("%v, %d", err, len(h.tx.requests))
		}
		var message txclient.SubmitAnchorOpeningMessage
		_ = json.Unmarshal(h.tx.requests[0].Payload, &message)
		if !strings.HasPrefix(message.OpeningURI, "https://da.worker.example/opening/") || !strings.HasPrefix(message.AnchorCommitURI, "https://da.worker.example/input/") {
			t.Fatalf("URIs %q %q", message.OpeningURI, message.AnchorCommitURI)
		}
		// Equal recorded values are submitted as two entries.
		if len(message.Positions) != 2 || message.Positions[0] != 1 || message.Positions[1] != 1 {
			t.Fatalf("positions %v", message.Positions)
		}
		recorder := httptest.NewRecorder()
		h.worker.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/opening/"+h.f.taskID, nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("served under the prefix: %d", recorder.Code)
		}
	})
	t.Run("a base under the prefix keeps the base", func(t *testing.T) {
		h := newDiffusionDaemonHarness(t)
		opening, _, err := h.worker.uris(h.f.taskID, "https://worker.example/")
		if err != nil || opening != "https://worker.example/ivc/opening/"+h.f.taskID {
			t.Fatalf("%q %v", opening, err)
		}
	})
	t.Run("past the deadline nothing is sent", func(t *testing.T) {
		h := newDiffusionDaemonHarness(t)
		h.generate(t)
		h.chain.audits[h.f.taskID] = &taskv1.AnchorAuditState{WinnerWorker: hrCortex, Selected: true, SampleHeight: 400,
			Positions: []uint64{1, 2}, OpeningDeadlineHeight: 499}
		if err := h.worker.Step(ctx); err != nil || len(h.tx.requests) != 0 {
			t.Fatalf("%v, %d", err, len(h.tx.requests))
		}
		// After a Worker timeout the late window still takes one.
		h.chain.audits[h.f.taskID].TimeoutRecordedHeight, h.chain.audits[h.f.taskID].LateDeadlineHeight = 499, 700
		if err := h.worker.Step(ctx); err != nil || len(h.tx.requests) != 1 || h.tx.requests[0].DeadlineHeight != 700 {
			t.Fatalf("late window: %v, %d", err, len(h.tx.requests))
		}
	})
	t.Run("an unselected task is dropped", func(t *testing.T) {
		h := newDiffusionDaemonHarness(t)
		h.generate(t)
		h.chain.audits[h.f.taskID] = &taskv1.AnchorAuditState{WinnerWorker: hrCortex, SampleHeight: 400}
		if err := h.worker.Step(ctx); err != nil {
			t.Fatal(err)
		}
		if records, _ := h.worker.tasks.list(); len(records) != 0 || len(h.tx.requests) != 0 {
			t.Fatalf("records %d, submissions %d", len(records), len(h.tx.requests))
		}
	})
	t.Run("a record never audited expires", func(t *testing.T) {
		h := newDiffusionDaemonHarness(t)
		h.generate(t)
		h.now = h.now.Add(defaultDiffusionRecordTTL + time.Hour)
		if err := h.worker.Step(ctx); err != nil {
			t.Fatal(err)
		}
		if records, _ := h.worker.tasks.list(); len(records) != 0 {
			t.Fatal("the record outlived its TTL")
		}
	})
	t.Run("an opening the service lost is not submitted", func(t *testing.T) {
		h := newDiffusionDaemonHarness(t)
		h.generate(t)
		h.service.opening = []byte("other bytes")
		h.chain.audits[h.f.taskID] = &taskv1.AnchorAuditState{WinnerWorker: hrCortex, Selected: true, SampleHeight: 400,
			Positions: []uint64{1, 2}, OpeningDeadlineHeight: 600}
		if err := h.worker.Step(ctx); err == nil || len(h.tx.requests) != 0 {
			t.Fatalf("%v, %d", err, len(h.tx.requests))
		}
	})
}

// staticDiffusionProfile serves one locked profile to the executor.
type staticDiffusionProfile struct {
	profile chainclient.CurrentProfileSnapshot
}

func (s staticDiffusionProfile) CurrentModelProfile(context.Context, string, string) (chainclient.CurrentModelProfileSnapshot, error) {
	return chainclient.CurrentModelProfileSnapshot{Profile: s.profile}, nil
}

// noStreamLimits fails the test if the text path's stream limits are read.
type noStreamLimits struct {
	staticKeeperTaskReader
	read *bool
}

func (r noStreamLimits) OutputStreamLimits(context.Context) (chainclient.OutputStreamLimitsSnapshot, error) {
	*r.read = true
	return chainclient.OutputStreamLimitsSnapshot{}, errors.New("the text output stream limits were read for a diffusion task")
}

// The executor sends a diffusion profile's task to the diffusion path and
// never to the text one: without a configured diffusion Worker it fails with
// a clear error; with one, the diffusion Worker's own checks run and refuse
// this bare executor (no Builder plane is wired), still without reading the
// text output stream limits.
func TestExecutorBranchesOnADiffusionProfile(t *testing.T) {
	f := loadDiffusionFixture(t)
	for _, configured := range []bool{false, true} {
		x, task, taskHash := seedDispatchedInfer(t)
		read := false
		cfg := TaskRunnerConfig{Store: x.st, Evidence: x.ev, LocalWorkerAddress: hrCortex,
			ProfileReader: staticDiffusionProfile{profile: f.profile(f.registration)}, TaskReader: noStreamLimits{read: &read}}
		if configured {
			cfg.Diffusion = newDiffusionDaemonHarness(t).worker
		}
		executor := newProductionInferExecutor(cfg, func(context.Context, codec.Hash, store.InferTask, layout.Evidence) error { return nil })
		_, _, err := executor.RunInfer(context.Background(), taskHash, task)
		if err == nil || read {
			t.Fatalf("configured=%v: err=%v, stream limits read=%v", configured, err, read)
		}
		if !configured && !strings.Contains(err.Error(), "not configured for diffusion") {
			t.Errorf("unconfigured: %v", err)
		}
		if configured && strings.Contains(err.Error(), "not configured for diffusion") {
			t.Errorf("configured: %v", err)
		}
	}
}
