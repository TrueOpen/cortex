package imgvid

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeIVCService answers like `python -m ivc.service --role worker` for one
// committed request.
type fakeIVCService struct {
	t          *testing.T
	commitment ServiceCommitment
	file       []byte
	opening    []byte
	input      []byte
	// generated records the bodies /v1/generate received.
	generated []map[string]json.RawMessage
}

func (f *fakeIVCService) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "role": "worker", "model": "image-a",
			"env_class_id": strings.Repeat("e", 64), "model_id": strings.Repeat("f", 64), "specs": []any{}})
	})
	mux.HandleFunc("/v1/generate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
			return
		}
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad body"}`))
			return
		}
		f.generated = append(f.generated, body)
		var request Request
		if err := json.Unmarshal(body["request"], &request); err != nil || request.RequestID != f.commitment.RequestID {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"request not registered","detail":["model"]}`))
			return
		}
		_ = json.NewEncoder(w).Encode(f.commitment)
	})
	serve := func(content func() []byte) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			if id != f.commitment.RequestID {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"not found"}`))
				return
			}
			_, _ = w.Write(content())
		}
	}
	mux.HandleFunc("/v1/file/", serve(func() []byte { return f.file }))
	mux.HandleFunc("/v1/opening/", serve(func() []byte { return f.opening }))
	mux.HandleFunc("/v1/input/", serve(func() []byte { return f.input }))
	return mux
}

// serviceFixture builds a commitment from wire's file path vector, so the
// audit path the client checks is the one a Task Builder checks.
func serviceFixture(t *testing.T) (*fakeIVCService, Registry, Request) {
	t.Helper()
	v := loadDiffusionVectors(t)
	registry, err := ParseRegistry([]byte(v.RegistryFileUTF8))
	if err != nil {
		t.Fatal(err)
	}
	c := v.FilePathCases[0]
	file, err := hex.DecodeString(c.FileHex)
	if err != nil {
		t.Fatal(err)
	}
	opening := []byte("IVO1 opening bytes")
	openingSum := sha256.Sum256(opening)
	input := []byte(`{"prompt":"a red bicycle","negative_prompt":"","seed":"42","guidance_milli":7500}`)
	service := &fakeIVCService{t: t, file: file, opening: opening, input: input, commitment: ServiceCommitment{
		RequestID: c.TaskIDHex, Root: c.AnchorRootHex, NLeaves: c.LeafCount,
		OpeningSHA256: hex.EncodeToString(openingSum[:]), OpeningBytes: uint64(len(opening)),
		FileSHA256: c.FileSHA256Hex, FileBytes: uint64(len(file)), MediaType: "image/png",
		OutputFilePath: c.OutputFilePathHx, DeviceID: "GPU-0", SessionID: "s1",
	}}
	request := Request{
		Model: "image-a", Width: 1024, Height: 1024, Steps: c.Steps, RequestID: c.TaskIDHex,
		Prompt: "a red bicycle", Seed: 42, Guidance: 7.5,
	}
	return service, registry, request
}

func TestServiceGenerateAndFetch(t *testing.T) {
	fake, registry, request := serviceFixture(t)
	server := httptest.NewServer(fake.handler())
	defer server.Close()
	service := &Service{BaseURL: server.URL + "/"}
	ctx := context.Background()

	health, err := service.Health(ctx)
	if err != nil || health.Model != "image-a" || health.Role != "worker" {
		t.Fatalf("health = %+v, %v", health, err)
	}
	commitment, err := service.Generate(ctx, request, fake.input)
	if err != nil {
		t.Fatal(err)
	}
	// The request travels as the checker reads it, and the input as hex of the
	// exact bytes the order hashed.
	if len(fake.generated) != 1 || string(fake.generated[0]["input_hex"]) != `"`+hex.EncodeToString(fake.input)+`"` {
		t.Fatalf("generate body = %v", fake.generated)
	}
	var sent map[string]any
	if err := json.Unmarshal(fake.generated[0]["request"], &sent); err != nil {
		t.Fatal(err)
	}
	if sent["seed"] != float64(42) || sent["guidance"] != 7.5 || sent["frames"] != nil || sent["request_id"] != request.RequestID {
		t.Errorf("request sent = %v", sent)
	}
	file, err := service.File(ctx, "0x"+request.RequestID)
	if err != nil || string(file) != string(fake.file) {
		t.Fatalf("file: %v", err)
	}
	if opening, err := service.Opening(ctx, request.RequestID); err != nil || string(opening) != string(fake.opening) {
		t.Fatalf("opening: %v", err)
	}
	if input, err := service.Input(ctx, request.RequestID); err != nil || string(input) != string(fake.input) {
		t.Fatalf("input: %v", err)
	}

	generated, err := commitment.Delivery(registry, request, ImageGeneration, file)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(generated.AnchorRoot[:]) != fake.commitment.Root || generated.MediaType != "image/png" ||
		generated.OpeningSizeBytes != uint64(len(fake.opening)) || len(generated.FilePath) != len(fake.commitment.OutputFilePath) ||
		generated.OutputHash != sha256.Sum256(fake.file) {
		t.Fatalf("generated = %+v", generated)
	}
}

func TestServiceErrors(t *testing.T) {
	fake, _, request := serviceFixture(t)
	server := httptest.NewServer(fake.handler())
	defer server.Close()
	service := &Service{BaseURL: server.URL}
	ctx := context.Background()

	// The service refusing the request is a refusal, not a transient failure.
	other := request
	other.RequestID = strings.Repeat("ab", 32)
	_, err := service.Generate(ctx, other, fake.input)
	var refused *ServiceError
	if !errors.As(err, &refused) || refused.Status != http.StatusBadRequest || refused.Message != "request not registered" || !IsServiceRefusal(err) {
		t.Fatalf("an unregistered request: %v", err)
	}
	if _, err := service.File(ctx, strings.Repeat("cd", 32)); !IsServiceRefusal(err) {
		t.Errorf("a task the service never committed: %v", err)
	}
	if _, err := service.File(ctx, "not-a-task"); err == nil {
		t.Error("a task id that is not 64 hex characters was sent")
	}
	if _, err := service.Generate(ctx, request, nil); err == nil {
		t.Error("an empty input was sent")
	}

	// A body past the bound is an error, never a truncated file.
	small := &Service{BaseURL: server.URL, MaxFileBytes: int64(len(fake.file) - 1)}
	if _, err := small.File(ctx, request.RequestID); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("an oversized file: %v", err)
	}

	// A commitment for another request is refused.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		c := fake.commitment
		c.RequestID = strings.Repeat("99", 32)
		_ = json.NewEncoder(w).Encode(c)
	}))
	defer srv2.Close()
	if _, err := (&Service{BaseURL: srv2.URL}).Generate(ctx, request, fake.input); err == nil {
		t.Error("a commitment for another request was accepted")
	}

	// A 5xx may pass.
	srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"RuntimeError: CUDA out of memory"}`))
	}))
	defer srv3.Close()
	_, err = (&Service{BaseURL: srv3.URL}).Generate(ctx, request, fake.input)
	if !errors.As(err, &refused) || !refused.Temporary() || IsServiceRefusal(err) {
		t.Errorf("a 500: %v", err)
	}

	// A call that does not answer in time fails rather than hangs.
	release := make(chan struct{})
	srv4 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv4.Close()
	defer close(release)
	if _, err := (&Service{BaseURL: srv4.URL, FetchTimeout: 50 * time.Millisecond}).Health(ctx); err == nil {
		t.Error("a health read that never answered succeeded")
	}

	if _, err := (&Service{BaseURL: "ftp://example"}).Health(ctx); err == nil {
		t.Error("a base URL that is not http was dialled")
	}
}

// Nothing in a commitment is trusted on its own: the file is hashed, the path
// is folded back to the root and the leaf count and media type are derived.
func TestServiceCommitmentDelivery(t *testing.T) {
	fake, registry, request := serviceFixture(t)
	good := fake.commitment
	if _, err := good.Delivery(registry, request, ImageGeneration, fake.file); err != nil {
		t.Fatalf("a good commitment was refused: %v", err)
	}
	for name, c := range map[string]struct {
		mutate   func(*ServiceCommitment)
		file     []byte
		taskType TaskType
	}{
		"another request":         {mutate: func(c *ServiceCommitment) { c.RequestID = strings.Repeat("ab", 32) }},
		"a file of other bytes":   {file: append([]byte("x"), fake.file[1:]...)},
		"a video media type":      {mutate: func(c *ServiceCommitment) { c.MediaType = "video/mp4" }},
		"a video task":            {taskType: VideoGeneration},
		"a leaf count off by one": {mutate: func(c *ServiceCommitment) { c.NLeaves++ }},
		"a path that misses root": {mutate: func(c *ServiceCommitment) {
			c.OutputFilePath = append([]string{hexRepeat("99")}, c.OutputFilePath[1:]...)
		}},
		"a short path":             {mutate: func(c *ServiceCommitment) { c.OutputFilePath = c.OutputFilePath[1:] }},
		"an empty opening":         {mutate: func(c *ServiceCommitment) { c.OpeningBytes = 0 }},
		"an opening hash not hex":  {mutate: func(c *ServiceCommitment) { c.OpeningSHA256 = "zz" }},
		"an uppercase root":        {mutate: func(c *ServiceCommitment) { c.Root = strings.ToUpper(c.Root) }},
		"the file size disagrees":  {mutate: func(c *ServiceCommitment) { c.FileBytes++ }},
		"the file hash disagrees":  {mutate: func(c *ServiceCommitment) { c.FileSHA256 = hexRepeat("00") }},
		"an unknown registry name": {mutate: func(c *ServiceCommitment) {}, taskType: ImageGeneration},
	} {
		t.Run(name, func(t *testing.T) {
			commitment := good
			commitment.OutputFilePath = append([]string(nil), good.OutputFilePath...)
			if c.mutate != nil {
				c.mutate(&commitment)
			}
			file := fake.file
			if c.file != nil {
				file = c.file
			}
			taskType := ImageGeneration
			if c.taskType != 0 {
				taskType = c.taskType
			}
			req := request
			if name == "an unknown registry name" {
				req.Model = "no-such-entry"
			}
			if _, err := commitment.Delivery(registry, req, taskType, file); err == nil {
				t.Error("accepted")
			}
		})
	}
}

// Assemble asks the service's own rules about an input: a request means none
// of them refuse it, a null request names the reason, and an answer that is
// neither, or no answer, says nothing about the input.
func TestServiceAssemble(t *testing.T) {
	var body map[string]any
	answer := `{"request": {"model": "image-a"}}`
	status := 200
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/assemble" || r.Method != http.MethodPost {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	defer server.Close()
	s := &Service{BaseURL: server.URL}
	ctx := context.Background()
	reason, err := s.Assemble(ctx, "0xAB", 420, 5, "0x"+strings.Repeat("Cd", 32), []byte("in"))
	if err != nil || reason != "" {
		t.Fatalf("accepted input: %q %v", reason, err)
	}
	if body["input_b64"] != "aW4=" || body["registration_hash"] != "ab" || body["work_units"] != float64(420) || body["task_type"] != float64(5) ||
		body["task_id"] != strings.Repeat("cd", 32) {
		t.Fatalf("body = %v", body)
	}
	answer = `{"request": null, "reason": "reference_png"}`
	if reason, err := s.Assemble(ctx, "ab", 420, 5, strings.Repeat("cd", 32), []byte("in")); err != nil || reason != "reference_png" {
		t.Fatalf("refused input: %q %v", reason, err)
	}
	for _, a := range []string{`{"request": null}`, `not json`} {
		answer = a
		if _, err := s.Assemble(ctx, "ab", 420, 5, strings.Repeat("cd", 32), []byte("in")); err == nil {
			t.Fatalf("answer %s: no error", a)
		}
	}
	answer, status = `{"error":"boom"}`, 500
	if _, err := s.Assemble(ctx, "ab", 420, 5, strings.Repeat("cd", 32), []byte("in")); err == nil {
		t.Fatal("a 500 is no answer")
	}
}
