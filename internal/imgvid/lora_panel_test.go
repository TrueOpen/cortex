package imgvid

import (
	"context"
	"crypto/sha256"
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
)

// loraTestRegistry is the LoRA vectors' entry, with calls_per_step, and its registration hash.
func loraTestRegistry(t *testing.T) (Registry, string) {
	t.Helper()
	raw, err := os.ReadFile("testdata/anchor_diffusion_lora_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc loraVectors
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc.Entry["calls_per_step"] = json.RawMessage("1")
	doc.Entry["kind"] = json.RawMessage(`"image"`)
	entryRaw, _ := json.Marshal(doc.Entry)
	envClassID := strings.Repeat("00", 32)
	registration, err := ModelID(envClassID, entryRaw)
	if err != nil {
		t.Fatal(err)
	}
	return Registry{Format: RegistryFormat, EnvClassID: envClassID, Models: map[string]json.RawMessage{"lora-test": entryRaw}}, registration
}

// loraFileStore is fileStore with a per-task LoRA directory.
type loraFileStore struct {
	fileStore
	released []string
}

func (s *loraFileStore) LoraDir(taskID string) (string, error) {
	dir := filepath.Join(s.dir, "loras", taskID)
	return dir, os.MkdirAll(dir, 0o755)
}

func (s *loraFileStore) ReleaseLoraDir(taskID string) {
	s.released = append(s.released, taskID)
	_ = os.RemoveAll(filepath.Join(s.dir, "loras", taskID))
}

// newLoraServer serves files at <prefix><sha256> (404 otherwise) and logs its name for every request.
func newLoraServer(t *testing.T, name, prefix string, files map[string][]byte, log *[]string, logMu *sync.Mutex) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logMu.Lock()
		*log = append(*log, name)
		logMu.Unlock()
		sha, ok := strings.CutPrefix(r.URL.Path, prefix)
		body, found := files[sha]
		if !ok || !found {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(s.Close)
	return s
}

// Contract section 5.4: the Task Builders' stores first, in the chain's order, then the Worker; only bytes that
// hash to the name count; no source serving a file is UNAVAILABLE without running the checker.
func TestDecideFetchesLorasBeforeTheChecker(t *testing.T) {
	registry, registration := loraTestRegistry(t)
	loraBody := []byte("lora file bytes for the panel test")
	sum := sha256.Sum256(loraBody)
	sha := hexOf(sum[:])
	input := []byte(`{"prompt":"a knight","negative_prompt":"","seed":"42","guidance_milli":5000,"reference_images":[],` +
		`"loras":[{"sha256":"` + sha + `","scale_milli":800}]}`)
	opening := []byte("IVO1 opening bytes")
	delivered := []byte("\x89PNG delivered")
	task := PanelTask{
		TaskID: validRequestID, RegistrationHash: registration, WorkUnits: 10, TaskType: ImageGeneration,
		Positions: [2]uint64{1, 2}, InputHash: sha256.Sum256(input),
		OpeningHash: sha256.Sum256(opening), OpeningSizeBytes: uint64(len(opening)),
		OutputHash: sha256.Sum256(delivered), AnchorRoot: mustHash32(t, hexRepeat("11")),
	}
	never := fakeChecker(t, `echo 'the checker must not have been reached'; exit 3`)

	run := func(t *testing.T, builderFiles []map[string][]byte, workerFiles map[string][]byte, checker *Checker) (Vote, error, []string, *loraFileStore) {
		var log []string
		var mu sync.Mutex
		var sources []LoraSource
		for i, files := range builderFiles {
			name := "builder" + string(rune('A'+i))
			server := newLoraServer(t, name, "/v1/loras/", files, &log, &mu)
			sources = append(sources, LoraSource{Name: name, Open: func(ctx context.Context, sha string) (io.ReadCloser, error) {
				return HTTPMaterial{}.open(ctx, server.URL+"/v1/loras/"+sha, nil)
			}})
		}
		worker := newLoraServer(t, "worker", "/data/lora/", workerFiles, &log, &mu)
		m := loraTestMaterial{
			fakeMaterial: fakeMaterial{input: input, opening: opening, delivered: delivered},
			http: HTTPMaterial{OpeningURI: worker.URL + "/data/opening/" + validRequestID,
				BuilderLoras: func(context.Context) ([]LoraSource, error) { return sources, nil }},
		}
		store := &loraFileStore{fileStore: fileStore{t.TempDir()}}
		vote, err := Decide(context.Background(), task, registry, m, store, checker)
		return vote, err, log, store
	}

	t.Run("builders in order, then the worker", func(t *testing.T) {
		seenDir := t.TempDir()
		checker := fakeChecker(t, `
tasks=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--tasks" ]; then tasks="$arg"; fi
  prev="$arg"
done
cp "$tasks" `+filepath.Join(seenDir, "seen.json")+`
dir=$(sed -n 's/.*"lora_dir":"\([^"]*\)".*/\1/p' "$tasks")
ls "$dir" > `+filepath.Join(seenDir, "ls.txt")+`
echo '{"request_id":"`+validRequestID+`","vote":"PASS","kind":null,"sampled":[1,2],"replay":{"1":true,"2":true}}'
`)
		other := []byte("not the lora")
		vote, err, log, store := run(t, []map[string][]byte{{}, {sha: other}}, map[string][]byte{sha: loraBody}, checker)
		if err != nil || vote.Verdict != Passed {
			t.Fatalf("vote %+v %v", vote, err)
		}
		if strings.Join(log, ",") != "builderA,builderB,worker" {
			t.Fatalf("asked %v", log)
		}
		listed, _ := os.ReadFile(filepath.Join(seenDir, "ls.txt"))
		if strings.TrimSpace(string(listed)) != sha+".safetensors" {
			t.Fatalf("the checker's lora_dir held %q", listed)
		}
		raw, _ := os.ReadFile(filepath.Join(seenDir, "seen.json"))
		var seen []VerifyTask
		if err := json.Unmarshal(raw, &seen); err != nil || len(seen) != 1 || len(seen[0].Request.Loras) != 1 ||
			seen[0].Request.Loras[0] != (LoraRef{SHA256: sha, ScaleMilli: 800}) || seen[0].LoraDir == "" {
			t.Fatalf("the checker was handed %s", raw)
		}
		if len(store.released) != 1 {
			t.Fatalf("the LoRA directory was not released: %v", store.released)
		}
		if _, err := os.Stat(seen[0].LoraDir); !os.IsNotExist(err) {
			t.Fatalf("the LoRA directory is still there: %v", err)
		}
	})

	t.Run("a builder serving it stops the search", func(t *testing.T) {
		checker := fakeChecker(t, `echo '{"request_id":"`+validRequestID+`","vote":"PASS","kind":null,"sampled":[1,2],"replay":{"1":true,"2":true}}'`)
		vote, err, log, _ := run(t, []map[string][]byte{{sha: loraBody}, {sha: loraBody}}, map[string][]byte{sha: loraBody}, checker)
		if err != nil || vote.Verdict != Passed || strings.Join(log, ",") != "builderA" {
			t.Fatalf("vote %+v %v asked %v", vote, err, log)
		}
	})

	t.Run("no source serves it: UNAVAILABLE without the checker", func(t *testing.T) {
		vote, err, log, _ := run(t, []map[string][]byte{{}, {sha: []byte("x")}}, map[string][]byte{sha: append(loraBody, 'x')}, never)
		if err != nil || vote.Verdict != OpeningUnavailable {
			t.Fatalf("vote %+v %v", vote, err)
		}
		if strings.Join(log, ",") != "builderA,builderB,worker" {
			t.Fatalf("asked %v", log)
		}
	})

	t.Run("above file.max_bytes is not the file", func(t *testing.T) {
		big := make([]byte, 4097)
		bigSum := sha256.Sum256(big)
		bigSHA := hexOf(bigSum[:])
		bigInput := []byte(strings.ReplaceAll(string(input), sha, bigSHA))
		bigTask := task
		bigTask.InputHash = sha256.Sum256(bigInput)
		var log []string
		var mu sync.Mutex
		worker := newLoraServer(t, "worker", "/lora/", map[string][]byte{bigSHA: big}, &log, &mu)
		m := loraTestMaterial{fakeMaterial: fakeMaterial{input: bigInput, opening: opening, delivered: delivered},
			http: HTTPMaterial{OpeningURI: worker.URL + "/opening/" + validRequestID}}
		vote, err := Decide(context.Background(), bigTask, registry, m, &loraFileStore{fileStore: fileStore{t.TempDir()}}, never)
		if err != nil || vote.Verdict != OpeningUnavailable || len(log) != 1 {
			t.Fatalf("vote %+v %v asked %v", vote, err, log)
		}
	})

	t.Run("a member that cannot fetch LoRAs does not vote", func(t *testing.T) {
		vote, err := Decide(context.Background(), task, registry, fakeMaterial{input: input, opening: opening, delivered: delivered},
			&loraFileStore{fileStore: fileStore{t.TempDir()}}, never)
		if err == nil {
			t.Fatalf("voted %+v", vote)
		}
	})

	t.Run("a Worker refusing at first is asked again", func(t *testing.T) {
		fastRetries(t)
		var calls int
		var mu sync.Mutex
		worker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			calls++
			n := calls
			mu.Unlock()
			if n < 3 {
				http.Error(w, "not a panel member yet", http.StatusForbidden)
				return
			}
			_, _ = w.Write(loraBody)
		}))
		defer worker.Close()
		checker := fakeChecker(t, `echo '{"request_id":"`+validRequestID+`","vote":"PASS","kind":null,"sampled":[1,2],"replay":{"1":true,"2":true}}'`)
		m := loraTestMaterial{fakeMaterial: fakeMaterial{input: input, opening: opening, delivered: delivered},
			http: HTTPMaterial{OpeningURI: worker.URL + "/opening/" + validRequestID}}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		bounded := task
		bounded.FetchDeadline = time.Now().Add(10 * time.Second)
		vote, err := Decide(ctx, bounded, registry, m, &loraFileStore{fileStore: fileStore{t.TempDir()}}, checker)
		if err != nil || vote.Verdict != Passed || calls != 3 {
			t.Fatalf("vote %+v %v after %d reads", vote, err, calls)
		}
	})

	t.Run("a Worker stalling its LoRA past the fetch deadline is UNAVAILABLE in time", func(t *testing.T) {
		stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
		defer stall.Close()
		m := loraTestMaterial{fakeMaterial: fakeMaterial{input: input, opening: opening, delivered: delivered},
			http: HTTPMaterial{OpeningURI: stall.URL + "/opening/" + validRequestID}}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		bounded := task
		bounded.FetchDeadline = time.Now().Add(300 * time.Millisecond)
		store := &loraFileStore{fileStore: fileStore{t.TempDir()}}
		started := time.Now()
		vote, err := Decide(ctx, bounded, registry, m, store, never)
		if err != nil || vote.Verdict != OpeningUnavailable {
			t.Fatalf("vote %+v %v, want UNAVAILABLE", vote, err)
		}
		if took := time.Since(started); took > 10*time.Second {
			t.Fatalf("took %v", took)
		}
		if len(store.released) != 1 {
			t.Fatalf("the LoRA directory was not released: %v", store.released)
		}
	})

	t.Run("a failed fetch still releases the LoRA directory", func(t *testing.T) {
		store := &loraFileStore{fileStore: fileStore{t.TempDir()}}
		m := failingLoraMaterial{fakeMaterial: fakeMaterial{input: input, opening: opening, delivered: delivered}}
		vote, err := Decide(context.Background(), task, registry, m, store, never)
		if err == nil {
			t.Fatalf("a member whose own disk failed voted %+v", vote)
		}
		if len(store.released) != 1 {
			t.Fatalf("the LoRA directory reference leaked on an error: released %v", store.released)
		}
	})
}

// failingLoraMaterial fails every LoRA fetch with the member's own disk error.
type failingLoraMaterial struct{ fakeMaterial }

func (failingLoraMaterial) Lora(context.Context, string, int64, string) error {
	return &localIOError{errors.New("disk full")}
}

// loraTestMaterial is the fake's three files plus HTTPMaterial's LoRA fetch.
type loraTestMaterial struct {
	fakeMaterial
	http HTTPMaterial
}

func (m loraTestMaterial) Lora(ctx context.Context, sha256Hex string, maxBytes int64, dir string) error {
	return m.http.Lora(ctx, sha256Hex, maxBytes, dir)
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}
