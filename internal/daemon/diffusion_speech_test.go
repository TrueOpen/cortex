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
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/internal/wirevectors"
	"github.com/TrueOpen/cortex/internal/worker"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// speechDaemonFixture is one speech order of wire's candidate speech vectors
// (ANCHOR_SPEECH_GENERATION_V1): the registry with one speech and one image
// entry, the second-tier request case and the file path case of its task id.
type speechDaemonFixture struct {
	registry     imgvid.Registry
	speech       string
	image        string
	taskID       string
	input        []byte
	workUnits    uint64
	file         []byte
	root         string
	leaves       uint64
	path         []string
	requestExact map[string]any
}

func loadSpeechDaemonFixture(t *testing.T) speechDaemonFixture {
	t.Helper()
	raw, err := wirevectors.CandidateFile("task/anchor_speech_v1.json")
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
		RequestCases []struct {
			Name            string  `json:"name"`
			MaxOutputTokens uint64  `json:"max_output_tokens"`
			TaskIDHex       string  `json:"task_id_hex"`
			InputCase       string  `json:"input_case"`
			RequestJSON     *string `json:"request_json"`
		} `json:"request_cases"`
		FilePathCases []struct {
			Name          string   `json:"name"`
			TaskIDHex     string   `json:"task_id_hex"`
			LeafCount     uint64   `json:"leaf_count"`
			FileHex       string   `json:"file_hex"`
			Path          []string `json:"output_file_path_hex"`
			AnchorRootHex string   `json:"anchor_root_hex"`
		} `json:"file_path_cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "registry.json")
	if err := os.WriteFile(path, []byte(v.RegistryFileUTF8), 0o600); err != nil {
		t.Fatal(err)
	}
	registry, err := LoadDiffusionRegistry(path, v.RegistrySHA256Hex)
	if err != nil {
		t.Fatal(err)
	}
	f := speechDaemonFixture{registry: registry}
	for _, m := range v.ModelIDs {
		switch m.Entry {
		case "speech-k":
			f.speech = m.ModelIDHex
		case "image-a":
			f.image = m.ModelIDHex
		}
	}
	for _, c := range v.RequestCases {
		if c.Name != "escapes_decoded_second_tier" || c.RequestJSON == nil {
			continue
		}
		f.taskID, f.workUnits = c.TaskIDHex, c.MaxOutputTokens
		if err := json.Unmarshal([]byte(*c.RequestJSON), &f.requestExact); err != nil {
			t.Fatal(err)
		}
		for _, in := range v.InputCases {
			if in.Name == c.InputCase {
				f.input, _ = hex.DecodeString(in.InputHex)
			}
		}
	}
	for _, c := range v.FilePathCases {
		if c.Name == "three_chunks_last_partial" && c.TaskIDHex == f.taskID {
			f.file, _ = hex.DecodeString(c.FileHex)
			f.root, f.leaves, f.path = c.AnchorRootHex, c.LeafCount, c.Path
		}
	}
	if f.speech == "" || f.image == "" || f.input == nil || f.file == nil {
		t.Fatal("the speech vectors lack a case the fixture builds on")
	}
	return f
}

func (f speechDaemonFixture) profile(registration string) chainclient.CurrentProfileSnapshot {
	return chainclient.CurrentProfileSnapshot{
		RuntimeClass: chainclient.RuntimeClassDiffusionStepSample, TaskTypes: []string{"SPEECH_GENERATION"},
		VerificationProfile: chainclient.CurrentVerificationProfileSnapshot{EvidenceSchema: chainclient.CurrentEvidenceSchemaSnapshot{
			SchemaVersion: 1, RequiredInferEvidence: []chainclient.CurrentInferEvidenceRequirementSnapshot{{
				EvidenceKind: int32(nodewire.EvidenceKindWorkerAnchorOpening), CommitmentSchemaVersion: 3,
				MaxEncodedSizeBytes: chainclient.NewUint64String(1 << 30), RegistrationHash: registration,
			}},
		}},
	}
}

// speechService answers like the checker's worker service for the fixture
// order and records the request body it was sent.
type speechService struct {
	f         speechDaemonFixture
	opening   []byte
	mediaType string
	leaves    uint64
	requests  []map[string]any
}

func (s *speechService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v1/generate":
		var body struct {
			Request  map[string]any `json:"request"`
			InputHex string         `json:"input_hex"`
		}
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &body); err != nil || body.InputHex != hex.EncodeToString(s.f.input) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad request"}`))
			return
		}
		s.requests = append(s.requests, body.Request)
		fileSum, openingSum := sha256.Sum256(s.f.file), sha256.Sum256(s.opening)
		_ = json.NewEncoder(w).Encode(imgvid.ServiceCommitment{RequestID: s.f.taskID, Root: s.f.root, NLeaves: s.leaves,
			OpeningSHA256: hex.EncodeToString(openingSum[:]), OpeningBytes: uint64(len(s.opening)),
			FileSHA256: hex.EncodeToString(fileSum[:]), FileBytes: uint64(len(s.f.file)), MediaType: s.mediaType, OutputFilePath: s.f.path})
	case "/v1/file/" + s.f.taskID:
		_, _ = w.Write(s.f.file)
	case "/v1/opening/" + s.f.taskID:
		_, _ = w.Write(s.opening)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func newSpeechDaemonWorker(t *testing.T, service *speechService) *DiffusionWorker {
	t.Helper()
	server := httptest.NewServer(service)
	t.Cleanup(server.Close)
	dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
		Service: &imgvid.Service{BaseURL: server.URL}, Registry: service.f.registry, StateDir: t.TempDir(),
		PublicBaseURL: "https://worker.example/ivc", Operator: hrCortex,
		Chain:     &diffusionChain{audits: map[string]*taskv1.AnchorAuditState{}, height: 500},
		Submitter: func() (txclient.Client, string) { return &diffusionTx{}, "trueopen1service" },
		Now:       func() time.Time { return time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return dw
}

// Speech section 4: an offer for a speech profile is checked against the
// entry's kind and its open length tiers before any GPU work.
func TestSpeechOfferChecks(t *testing.T) {
	f := loadSpeechDaemonFixture(t)
	dw := newSpeechDaemonWorker(t, &speechService{f: f})
	if err := dw.ServesProfile(f.profile(f.speech)); err != nil {
		t.Fatalf("the speech profile is not served: %v", err)
	}
	reason := func(err error) string {
		var refusal *imgvid.RequestError
		if errors.As(err, &refusal) {
			return refusal.Reason
		}
		if err == nil {
			return ""
		}
		return "other: " + err.Error()
	}
	for name, c := range map[string]struct {
		registration string
		workUnits    uint64
		taskType     uint32
		want         string
	}{
		"an open tier":                   {f.speech, 80, 8, ""},
		"the largest open tier":          {f.speech, 200, 8, ""},
		"W of no spec":                   {f.speech, 999, 8, imgvid.ReasonWorkUnitsNotRegistered},
		"an image order on speech":       {f.speech, 80, 5, imgvid.ReasonSpecTaskTypeMismatch},
		"a video order on speech":        {f.speech, 80, 7, imgvid.ReasonSpecTaskTypeMismatch},
		"a speech order on an image":     {f.image, 420, 8, imgvid.ReasonSpecTaskTypeMismatch},
		"the reserved audio task type":   {f.speech, 80, 9, imgvid.ReasonSpecTaskTypeMismatch},
		"the image entry is not changed": {f.image, 420, 5, ""},
	} {
		if got := reason(dw.CheckOrder(f.profile(c.registration), c.workUnits, c.taskType)); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// The generator sends the checker the speech request of wire's vector (six
// members, the seed a JSON integer), accepts a commitment whose leaf count
// and file path match the delivered WAV, and delivers it as audio/wav.
func TestSpeechGeneratorDeliversTheWAV(t *testing.T) {
	f := loadSpeechDaemonFixture(t)
	service := &speechService{f: f, opening: []byte("AUD1 the opening"), mediaType: "audio/wav", leaves: f.leaves}
	dw := newSpeechDaemonWorker(t, service)
	task := worker.DiffusionTask{
		TaskID: f.taskID, SessionID: strings.Repeat("22", 32), Input: f.input,
		Generation: nodewire.GenerationContext{TaskType: 8, Params: nodewire.GenerationParamsV1{MaxOutputTokens: f.workUnits}},
	}
	delivery, err := dw.Generator(f.speech).GenerateDiffusion(context.Background(), task)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(delivery.AnchorRoot[:]) != f.root || delivery.MediaType != "audio/wav" || string(delivery.File) != string(f.file) {
		t.Fatalf("delivery = %+v", delivery)
	}
	if len(service.requests) != 1 {
		t.Fatalf("the service was asked %d times", len(service.requests))
	}
	got, _ := json.Marshal(service.requests[0])
	want, _ := json.Marshal(f.requestExact)
	if string(got) != string(want) {
		t.Fatalf("request = %s, want %s", got, want)
	}
	records, err := dw.tasks.list()
	if err != nil || len(records) != 1 || records[0].TaskID != f.taskID || records[0].Root != f.root {
		t.Fatalf("records = %+v, %v", records, err)
	}

	// An order with no request never reaches the service: a tier too large
	// for the input, an image order, an input that is not a speech input.
	for name, bad := range map[string]worker.DiffusionTask{
		"a larger tier than fits": {TaskID: f.taskID, Input: f.input, Generation: nodewire.GenerationContext{TaskType: 8, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 200}}},
		"an image order":          {TaskID: f.taskID, Input: f.input, Generation: nodewire.GenerationContext{TaskType: 5, Params: nodewire.GenerationParamsV1{MaxOutputTokens: f.workUnits}}},
		"an image input":          {TaskID: f.taskID, Input: []byte(`{"prompt":"a","negative_prompt":"","seed":"1","guidance":"5"}`), Generation: nodewire.GenerationContext{TaskType: 8, Params: nodewire.GenerationParamsV1{MaxOutputTokens: f.workUnits}}},
	} {
		fresh := newSpeechDaemonWorker(t, service)
		before := len(service.requests)
		if _, err := fresh.Generator(f.speech).GenerateDiffusion(context.Background(), bad); err == nil || len(service.requests) != before {
			t.Errorf("%s: %v (service called %d times)", name, err, len(service.requests)-before)
		}
	}
}

// A commitment that does not describe the delivered WAV is refused: the
// wrong media type, a leaf count that is not the file's, a file that is not
// a canonical WAV.
func TestSpeechGeneratorRefusesAMismatchedCommitment(t *testing.T) {
	f := loadSpeechDaemonFixture(t)
	task := worker.DiffusionTask{TaskID: f.taskID, Input: f.input,
		Generation: nodewire.GenerationContext{TaskType: 8, Params: nodewire.GenerationParamsV1{MaxOutputTokens: f.workUnits}}}
	truncated := f
	truncated.file = f.file[:len(f.file)-1]
	for name, service := range map[string]*speechService{
		"image/png for speech": {f: f, opening: []byte("o"), mediaType: "image/png", leaves: f.leaves},
		"one leaf too many":    {f: f, opening: []byte("o"), mediaType: "audio/wav", leaves: f.leaves + 1},
		"not a canonical WAV":  {f: truncated, opening: []byte("o"), mediaType: "audio/wav", leaves: f.leaves},
	} {
		dw := newSpeechDaemonWorker(t, service)
		if _, err := dw.Generator(f.speech).GenerateDiffusion(context.Background(), task); err == nil {
			t.Errorf("%s: the commitment was accepted", name)
		}
	}
}

// The panel judge's order for a speech task carries task type 8 as the
// speech kind, with every other member read as for an image.
func TestSpeechPanelOrder(t *testing.T) {
	f := loadSpeechDaemonFixture(t)
	facts := panelFacts(f.input, f.file)
	facts.TaskType, facts.WorkUnits = 8, f.workUnits
	orders := DiffusionPanelOrders{Chain: staticOrderChain{facts: facts}, Profiles: staticDiffusionProfile{profile: f.profile(f.speech)}}
	order, err := orders.DiffusionOrder(context.Background(), facts.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if order.CommitmentSchemaVersion != 3 || order.TaskType != imgvid.SpeechGeneration || order.WorkUnits != f.workUnits ||
		order.InputHash != facts.InputHash || order.OutputHash != facts.OutputHash {
		t.Fatalf("order = %+v", order)
	}
	facts.TaskType = 9
	reserved := DiffusionPanelOrders{Chain: staticOrderChain{facts: facts}, Profiles: orders.Profiles}
	if order, err := reserved.DiffusionOrder(context.Background(), facts.TaskID); err == nil && order.TaskType == imgvid.SpeechGeneration {
		t.Fatalf("the reserved task type 9 became a speech order: %+v", order)
	}
}
