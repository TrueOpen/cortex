package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/TrueOpen/cortex/internal/chainclient"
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
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/worker"
)

const (
	loraBuilderC = "trueopen1loraBuilderC"
	loraBuilderD = "trueopen1loraBuilderD"
)

// mapEndpoints resolves each operator to its own endpoint and pin.
type mapEndpoints map[string]BuilderEndpoint

func (m mapEndpoints) ResolveBuilderEndpoint(_ context.Context, operator string) (BuilderEndpoint, error) {
	endpoint, ok := m[operator]
	if !ok {
		return BuilderEndpoint{}, fmt.Errorf("no endpoint for %s", operator)
	}
	return endpoint, nil
}

// requestLog records which server answered, in order.
type requestLog struct {
	mu    sync.Mutex
	names []string
}

func (l *requestLog) add(name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.names = append(l.names, name)
}

func (l *requestLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.names, ",")
}

// loraStore is a Builder's LoRA store over TLS: GET /v1/loras/<sha256>.
func loraStore(t *testing.T, name string, log *requestLog, files map[string][]byte) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(name)
		sha, ok := strings.CutPrefix(r.URL.Path, "/v1/loras/")
		body, found := files[sha]
		if !ok || !found || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)
	return server
}

func pinnedEndpoint(operator string, server *httptest.Server) BuilderEndpoint {
	return BuilderEndpoint{OperatorAddress: operator, Endpoint: server.URL,
		TLSPubkeyHash: builderclient.TLSPubkeyHash(server.Certificate()), Source: BuilderEndpointSourceDescriptor}
}

// loraFixture is the LoRA vectors' entry as a pinned registry, and an order naming one LoRA.
type loraFixture struct {
	registry     imgvid.Registry
	registration string
	lora         []byte
	sha          string
	input        []byte
	taskID       string
}

func loadLoraFixture(t *testing.T) loraFixture {
	t.Helper()
	raw, err := os.ReadFile("../imgvid/testdata/anchor_diffusion_lora_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Entry map[string]json.RawMessage `json:"entry"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc.Entry["calls_per_step"] = json.RawMessage("1")
	doc.Entry["kind"] = json.RawMessage(`"image"`)
	envClassID := strings.Repeat("00", 32)
	file, _ := json.Marshal(map[string]any{"format": imgvid.RegistryFormat, "env_class_id": envClassID,
		"models": map[string]any{"lora-test": doc.Entry}})
	path := filepath.Join(t.TempDir(), "registry.json")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(file)
	registry, err := LoadDiffusionRegistry(path, hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	entryRaw, _ := json.Marshal(doc.Entry)
	registration, err := imgvid.ModelID(envClassID, entryRaw)
	if err != nil {
		t.Fatal(err)
	}
	f := loraFixture{registry: registry, registration: registration, lora: []byte("canonical LoRA bytes for the daemon test"),
		taskID: strings.Repeat("ab", 32)}
	loraSum := sha256.Sum256(f.lora)
	f.sha = hex.EncodeToString(loraSum[:])
	f.input = []byte(`{"prompt":"a knight","negative_prompt":"","seed":"42","guidance_milli":5000,"reference_images":[],` +
		`"loras":[{"sha256":"` + f.sha + `","scale_milli":800}]}`)
	return f
}

// loraService is the ivc worker service as far as a LoRA order goes: it reports whether the file was in the LoRA
// directory when /v1/generate was called, and answers 409 lora_unavailable (the commitment itself is not this
// test's subject).
type loraService struct {
	mu        sync.Mutex
	dir, sha  string
	generated int
	present   bool
	loras     []imgvid.LoraRef
}

func (s *loraService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.URL.Path != "/v1/generate" {
		http.NotFound(w, r)
		return
	}
	s.generated++
	var body struct {
		Request imgvid.Request `json:"request"`
	}
	raw, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(raw, &body)
	s.loras = body.Request.Loras
	_, err := os.Stat(filepath.Join(s.dir, s.sha+".safetensors"))
	s.present = err == nil
	w.WriteHeader(http.StatusConflict)
	_, _ = w.Write([]byte(`{"error":"lora_unavailable"}`))
}

// Contract section 5.3: the Worker fetches every LoRA of the order by hash from the Task Builders' stores over the
// pinned TLS dial, before the service generates; bytes count only if they hash to the name; the file is then served
// at <base>/lora/<sha256>. Section 5.4: a panel member takes it from the Task Builders first and from that endpoint
// after.
func TestDiffusionLoraFetchServeAndAudit(t *testing.T) {
	f := loadLoraFixture(t)
	log := &requestLog{}
	wrongPin := loraStore(t, "wrong-pin", log, map[string][]byte{f.sha: f.lora})
	empty := loraStore(t, "empty", log, map[string][]byte{})
	otherBytes := loraStore(t, "other-bytes", log, map[string][]byte{f.sha: []byte("not the LoRA")})
	holding := loraStore(t, "holding", log, map[string][]byte{f.sha: f.lora})
	endpoints := mapEndpoints{
		hrBuilderA:   pinnedEndpoint(hrBuilderA, wrongPin),
		hrBuilderB:   pinnedEndpoint(hrBuilderB, empty),
		loraBuilderC: pinnedEndpoint(loraBuilderC, otherBytes),
		loraBuilderD: pinnedEndpoint(loraBuilderD, holding),
	}
	// The descriptor commits another key: the dial is refused before any request reaches the server.
	misPinned := endpoints[hrBuilderA]
	misPinned.TLSPubkeyHash = strings.Repeat("ab", 32)
	endpoints[hrBuilderA] = misPinned

	loraDir := t.TempDir()
	service := &loraService{dir: loraDir, sha: f.sha}
	serviceServer := httptest.NewServer(service)
	t.Cleanup(serviceServer.Close)
	stores := BuilderLoraStores{Endpoints: endpoints, Selected: staticTaskBuilders{hrBuilderA, hrBuilderB, loraBuilderC},
		Extra: []string{hrBuilderB, loraBuilderD}}
	newWorker := func(t *testing.T, dir string, sources func(context.Context, string, string, uint32) ([]imgvid.LoraSource, error)) *DiffusionWorker {
		dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
			Service: &imgvid.Service{BaseURL: serviceServer.URL}, Registry: f.registry, StateDir: t.TempDir(),
			PublicBaseURL: "https://worker.example/ivc", Operator: hrCortex, Chain: &diffusionChain{}, LoraDir: dir,
			LoraSources: sources,
		})
		if err != nil {
			t.Fatal(err)
		}
		return dw
	}
	task := worker.DiffusionTask{TaskID: f.taskID, SessionID: strings.Repeat("22", 32), Input: f.input,
		Generation: nodewire.GenerationContext{TaskType: 5, Params: nodewire.GenerationParamsV1{MaxOutputTokens: 10}}}

	dw := newWorker(t, loraDir, stores.Sources)
	// The first attempt starts the download off the model slot and returns at once, retryably, without asking
	// the service.
	_, err := dw.Generator(f.registration).GenerateDiffusion(context.Background(), task)
	if err == nil || !builderclient.IsRetryable(err) || !errors.Is(err, errLoraPending) || service.generated != 0 {
		t.Fatalf("first attempt: %v (service asked %d times)", err, service.generated)
	}
	dw.waitLoraPrefetch(f.taskID)
	if got := log.String(); got != "empty,other-bytes,holding" {
		t.Fatalf("stores asked: %s", got)
	}
	// With the file held the service is asked. It answers 409 lora_unavailable although the file is in
	// diffusion.lora_dir with the right hash: the service reads another directory, which asking again cannot
	// change, so the attempt fails at once and says so.
	_, err = dw.Generator(f.registration).GenerateDiffusion(context.Background(), task)
	if err == nil || builderclient.IsRetryable(err) || !strings.Contains(err.Error(), "lora_dir") {
		t.Fatalf("generate: %v", err)
	}
	if service.generated != 1 || !service.present || len(service.loras) != 1 ||
		service.loras[0] != (imgvid.LoraRef{SHA256: f.sha, ScaleMilli: 800}) {
		t.Fatalf("service: generated %d, file present %v, loras %+v", service.generated, service.present, service.loras)
	}
	if got, _ := os.ReadFile(filepath.Join(loraDir, f.sha+".safetensors")); !bytes.Equal(got, f.lora) {
		t.Fatal("the LoRA directory does not hold the file")
	}
	// A file already held is not fetched again.
	before := log.String()
	_, _ = dw.Generator(f.registration).GenerateDiffusion(context.Background(), task)
	if log.String() != before || service.generated != 2 {
		t.Fatalf("refetched a held file: %s", log.String())
	}

	// No store serves it: the attempt fails, retryably, before the service is asked.
	t.Run("no store serves it", func(t *testing.T) {
		service.mu.Lock()
		generated := service.generated
		service.mu.Unlock()
		none := BuilderLoraStores{Endpoints: endpoints, Selected: staticTaskBuilders{hrBuilderA, hrBuilderB, loraBuilderC}}
		nobody := newWorker(t, t.TempDir(), none.Sources)
		if _, err := nobody.Generator(f.registration).GenerateDiffusion(context.Background(), task); !errors.Is(err, errLoraPending) {
			t.Fatalf("first attempt: %v", err)
		}
		nobody.waitLoraPrefetch(f.taskID)
		_, err := nobody.Generator(f.registration).GenerateDiffusion(context.Background(), task)
		if err == nil || !builderclient.IsRetryable(err) || !errors.Is(err, imgvid.ErrLoraUnavailable) {
			t.Fatalf("generate: %v", err)
		}
		nobody.waitLoraPrefetch(f.taskID) // the retry it started
		if service.generated != generated {
			t.Fatal("the service was asked without the file")
		}
	})

	// A node without a LoRA directory offers no LoRA profile and takes no LoRA order.
	t.Run("no LoRA directory", func(t *testing.T) {
		bare := newWorker(t, "", nil)
		profile := loadDiffusionFixture(t).profile(f.registration)
		if err := bare.ServesProfile(profile); err == nil || !strings.Contains(err.Error(), "lora_dir") {
			t.Fatalf("serves: %v", err)
		}
		if _, err := bare.Generator(f.registration).GenerateDiffusion(context.Background(), task); err == nil || builderclient.IsRetryable(err) {
			t.Fatalf("generate: %v", err)
		}
		if err := dw.ServesProfile(profile); err != nil {
			t.Fatalf("a node with a LoRA directory: %v", err)
		}
	})

	// The data endpoint serves the file under the public base, only on a read signed by a panel member of a
	// task whose order named it, and nothing else. (Signed reads are tested in TestDiffusionDataEndpointReads.)
	if err := dw.tasks.putIfAbsent(diffusionTaskRecord{TaskID: f.taskID, Root: "r", OpeningSHA256: "o", OutputHash: "h",
		Loras: []string{f.sha}, RecordedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	data := httptest.NewServer(dw.Handler())
	t.Cleanup(data.Close)
	for path, want := range map[string]int{
		"/ivc/lora/" + f.sha:                     http.StatusUnauthorized,
		"/ivc/lora/" + strings.Repeat("cd", 32):  http.StatusUnauthorized,
		"/ivc/opening/" + f.taskID + "/lora/x":   http.StatusUnauthorized,
		"/ivc/input/" + strings.Repeat("cd", 32): http.StatusUnauthorized,
	} {
		response, err := http.Get(data.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != want {
			t.Errorf("%s: %d", path, response.StatusCode)
		}
	}
	// The member side: a member reads the Worker's endpoint with its signed read; this test's stand-in for
	// the Worker serves the LoRA directory as the endpoint used to, to exercise the order of sources.
	public := httptest.NewServer(http.StripPrefix("/ivc", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		imgvid.LoraFileHandler(loraDir).ServeHTTP(w, r)
	})))
	t.Cleanup(public.Close)

	// The panel member: the Task Builders in the chain's order (pinned), then the Worker's endpoint.
	openingURI := public.URL + "/ivc/opening/" + f.taskID
	panel := func(builders ...string) imgvid.LoraMaterial {
		return DiffusionPanelMaterial{Builders: staticTaskBuilders(builders), Endpoints: endpoints, Chain: loraFactsChain{}}.
			Material(f.taskID, hrCortex, openingURI, "").(imgvid.LoraMaterial)
	}
	maxBytes := int64(4096)
	t.Run("panel: Task Builders first", func(t *testing.T) {
		log.mu.Lock()
		log.names = nil
		log.mu.Unlock()
		dir := t.TempDir()
		if err := panel(hrBuilderA, hrBuilderB, loraBuilderD).Lora(context.Background(), f.sha, maxBytes, dir); err != nil {
			t.Fatal(err)
		}
		if got := log.String(); got != "empty,holding" {
			t.Fatalf("stores asked: %s", got)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, f.sha+".safetensors")); !bytes.Equal(got, f.lora) {
			t.Fatal("the member's LoRA directory does not hold the file")
		}
	})
	t.Run("panel: then the Worker", func(t *testing.T) {
		dir := t.TempDir()
		if err := panel(hrBuilderB, loraBuilderC).Lora(context.Background(), f.sha, maxBytes, dir); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, f.sha+".safetensors")); !bytes.Equal(got, f.lora) {
			t.Fatal("the member's LoRA directory does not hold the Worker's file")
		}
	})
	t.Run("panel: nobody serves it", func(t *testing.T) {
		missing := sha256.Sum256([]byte("missing"))
		err := panel(hrBuilderB, loraBuilderC).Lora(context.Background(), hex.EncodeToString(missing[:]), maxBytes, t.TempDir())
		if !errors.Is(err, imgvid.ErrLoraUnavailable) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("panel store is a cache", func(t *testing.T) {
		store := DiffusionPanelStore{Dir: t.TempDir(), LoraCacheBytes: int64(len(f.lora))}
		dir, err := store.LoraDir(f.taskID)
		if err != nil || !strings.HasPrefix(dir, store.Dir) {
			t.Fatalf("dir %q %v", dir, err)
		}
		_ = os.WriteFile(filepath.Join(dir, f.sha+".safetensors"), f.lora, 0o644)
		// A second round uses the same files while the first still runs.
		again, _ := store.LoraDir(strings.Repeat("ab", 32))
		if again != dir {
			t.Fatalf("a second round got %q, not the shared cache %q", again, dir)
		}
		store.ReleaseLoraDir(f.taskID)
		store.ReleaseLoraDir(strings.Repeat("ab", 32))
		// Within the bound the file is kept for the next round, which does not fetch it again.
		if _, err := os.Stat(filepath.Join(dir, f.sha+".safetensors")); err != nil {
			t.Fatalf("a cached file within the bound was pruned: %v", err)
		}
		before := log.String()
		if err := panel(hrBuilderA).Lora(context.Background(), f.sha, maxBytes, dir); err != nil || log.String() != before {
			t.Fatalf("a cached file was fetched again: %v (%s)", err, log.String())
		}
		// Past the bound the least recently used file goes once no round uses the cache.
		other := []byte("another lora file")
		older := filepath.Join(dir, hex.EncodeToString(sha256Sum(other))+".safetensors")
		_ = os.WriteFile(older, other, 0o644)
		past := time.Now().Add(-time.Hour)
		_ = os.Chtimes(older, past, past)
		if _, err := store.LoraDir(f.taskID); err != nil {
			t.Fatal(err)
		}
		store.ReleaseLoraDir(f.taskID)
		if _, err := os.Stat(older); !os.IsNotExist(err) {
			t.Fatalf("the least recently used file past the bound remains: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, f.sha+".safetensors")); err != nil {
			t.Fatalf("the recently used file was pruned: %v", err)
		}
		if _, err := store.LoraDir("../x"); err == nil {
			t.Fatal("a round with a bad task id")
		}
	})
}

func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

// loraFactsChain answers a task's profile for its LoRA downloads.
type loraFactsChain struct{}

func (loraFactsChain) DiffusionOrderFacts(context.Context, string) (chainclient.DiffusionOrderFacts, error) {
	return chainclient.DiffusionOrderFacts{ModelID: strings.Repeat("ab", 32), ProfileVersion: 1}, nil
}

// waitLoraPrefetch waits for the task's LoRA download in flight, if any.
func (d *DiffusionWorker) waitLoraPrefetch(taskID string) {
	d.prefetchMu.Lock()
	p := d.prefetch[taskID]
	d.prefetchMu.Unlock()
	if p != nil {
		<-p.done
	}
}
