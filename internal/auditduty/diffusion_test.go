package auditduty

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/wirevectors"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
	"google.golang.org/protobuf/proto"
)

// The whole verifier side end to end, with nothing stubbed between the parts:
// the Worker's real file server answers over real HTTP, the member fetches
// from it, a real child process stands in for `ivc`, and the verdict lands in
// the spool as a file the existing commit and reveal path reads. The pieces
// are only worth as much as their seams, and these are the seams.
func TestDiffusionJudgeEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the step checker is run as a POSIX child process")
	}
	const taskID = "1111111111111111111111111111111111111111111111111111111111111111"
	operator := testOperator(t)
	registry, input, registrationHash := diffusionFixture(t)

	// The Worker's side: an opening on disk, served at its own address.
	workerDir := t.TempDir()
	opening := []byte("IVO1 the opening the Worker keeps until the audit ends")
	openingPath := filepath.Join(workerDir, "opening.ivo")
	if err := os.WriteFile(openingPath, opening, 0o600); err != nil {
		t.Fatal(err)
	}
	delivered := []byte("\x89PNG the delivered image")
	generated := imgvid.Generated{
		RequestID: taskID, OpeningPath: openingPath,
		OpeningHash: sha256.Sum256(opening), OpeningSizeBytes: uint64(len(opening)),
	}
	// The file server publishes URIs under its own address, which is only
	// known once it is listening, so the listener delegates to a holder the
	// server is put into afterwards.
	var holder handlerHolder
	serving := httptest.NewServer(&holder)
	t.Cleanup(serving.Close)
	files, err := imgvid.NewFileServer(serving.URL)
	if err != nil {
		t.Fatal(err)
	}
	holder.set(files)
	openingURI, anchorCommitURI, err := files.Serve(taskID, generated, input, sha256.Sum256(input))
	if err != nil {
		t.Fatal(err)
	}

	audit := &taskv1.AnchorAuditState{
		TaskId:           mustHex(t, taskID),
		Positions:        []uint64{3, 12},
		OpeningHash:      generated.OpeningHash[:],
		OpeningSizeBytes: generated.OpeningSizeBytes,
		OpeningUri:       openingURI,
		AnchorCommitUri:  anchorCommitURI,
	}
	raw, err := proto.Marshal(audit)
	if err != nil {
		t.Fatal(err)
	}
	assignment := AssignmentFile{
		Version: ProtocolVersion, ChainID: "trueopen-test-1", VerifierOperator: operator,
		TaskID: taskID, PanelRound: 2, RegistrationHash: registrationHash,
		AuditB64: EncodeAudit(raw),
	}

	checkerDir := t.TempDir()
	judge := &DiffusionJudge{
		Order: staticOrder{order: DiffusionOrder{
			CommitmentSchemaVersion: DiffusionCommitmentSchemaVersion,
			TaskType:                imgvid.ImageGeneration, WorkUnits: 420,
			InputHash: sha256.Sum256(input), OutputHash: sha256.Sum256(delivered),
			AnchorRoot: sha256.Sum256([]byte("root")),
		}},
		Registry: registry,
		Material: httpMaterialSource{delivered: delivered},
		Store:    dirStore{t.TempDir()},
		Checker: imgvid.NewChecker(fakeIVC(t, `echo '{"request_id":"`+taskID+`","vote":"PASS","kind":null,"sampled":[3,27],"replay":{"3":true,"27":true}}'`),
			nil, filepath.Join(checkerDir, "reg"), filepath.Join(checkerDir, "work")),
	}

	verdict, ok, err := judge.Judge(context.Background(), assignment)
	if err != nil || !ok {
		t.Fatalf("Judge = %v, %v", ok, err)
	}
	if verdict.Vote != VotePass || verdict.CommitmentSchemaVersion != DiffusionCommitmentSchemaVersion {
		t.Fatalf("verdict = %+v", verdict)
	}
	if len(verdict.Positions) != 2 || verdict.Positions[0].Position != 3 || verdict.Positions[1].Position != 12 {
		t.Fatalf("positions = %+v", verdict.Positions)
	}
	// The file this node judged has to survive the reading the spool gives a
	// program's file, and name the audit's own opening and positions.
	if err := verdict.Validate(assignment.ChainID, operator); err != nil {
		t.Fatalf("the verdict this node wrote is one it would refuse: %v", err)
	}
	if err := verdict.MatchesAudit(generated.OpeningHash[:], generated.OpeningHash[:], audit.GetPositions()); err != nil {
		t.Fatal(err)
	}

	// An audit that is not a diffusion one is left to whatever program judges
	// it, and is not an error.
	plain := &DiffusionJudge{Order: staticOrder{order: DiffusionOrder{CommitmentSchemaVersion: 2}}}
	if _, ok, err := plain.Judge(context.Background(), assignment); ok || err != nil {
		t.Fatalf("a version 2 audit was judged: %v, %v", ok, err)
	}

	// A Worker that does not serve its opening is voted UNAVAILABLE, not a
	// REJECT: the opening is its own material.
	serving.Close()
	unavailable, ok, err := judge.Judge(context.Background(), assignment)
	if err != nil || !ok {
		t.Fatalf("Judge = %v, %v", ok, err)
	}
	if unavailable.Vote != VoteUnavailable || len(unavailable.Positions) != 0 {
		t.Fatalf("verdict = %+v, want UNAVAILABLE with no positions", unavailable)
	}
}

// The round loop writes the verdict this node judged into the spool itself, so
// a diffusion audit needs no second program, and never replaces a verdict
// already there.
func TestRunnerWritesTheVerdictItJudged(t *testing.T) {
	dir := t.TempDir()
	spool, err := OpenSpool(dir)
	if err != nil {
		t.Fatal(err)
	}
	operator := testOperator(t)
	const taskID = "11111111111111111111111111111111111111111111111111111111111111aa"
	judged, err := NewVerdictFile("trueopen-test-1", taskID, 2, operator,
		mustHex(t, strings.Repeat("33", 32)),
		imgvid.Vote{Verdict: imgvid.NoConsensus, AbstainReason: "GATEWAY_FILE"})
	if err != nil {
		t.Fatal(err)
	}
	written, err := spool.PutVerdict(judged)
	if err != nil || !written {
		t.Fatalf("PutVerdict = %v, %v", written, err)
	}
	read, _, found, err := spool.Verdict(roundKey(taskID, 2))
	if err != nil || !found {
		t.Fatalf("Verdict = %v, %v", found, err)
	}
	if read.Vote != VoteNoVerdict || read.AbstainReason != "GATEWAY_FILE" {
		t.Fatalf("read back %+v", read)
	}
	if err := read.Validate("trueopen-test-1", operator); err != nil {
		t.Fatal(err)
	}
	// A verdict is decided once per round: a second one is not written.
	other := judged
	other.Vote = VotePass
	if written, err := spool.PutVerdict(other); err != nil || written {
		t.Fatalf("a second verdict for the round was written: %v, %v", written, err)
	}
}

func diffusionFixture(t *testing.T) (imgvid.Registry, []byte, string) {
	t.Helper()
	raw, err := wirevectors.PrereleaseFile("task/anchor_diffusion_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		RegistryFileUTF8 string `json:"registry_file_utf8"`
		InputCases       []struct {
			Name     string `json:"name"`
			InputHex string `json:"input_hex"`
			Valid    bool   `json:"valid"`
		} `json:"input_cases"`
		RequestCases []struct {
			RegistrationHashHex string  `json:"registration_hash_hex"`
			TaskType            string  `json:"task_type"`
			InputCase           string  `json:"input_case"`
			RequestJSON         *string `json:"request_json"`
		} `json:"request_cases"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	registry, err := imgvid.ParseRegistry([]byte(vectors.RegistryFileUTF8))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range vectors.RequestCases {
		if c.RequestJSON == nil || c.TaskType != "IMAGE_GENERATION" {
			continue
		}
		for _, in := range vectors.InputCases {
			if in.Name != c.InputCase || !in.Valid {
				continue
			}
			input, err := hex.DecodeString(in.InputHex)
			if err != nil {
				t.Fatal(err)
			}
			return registry, input, c.RegistrationHashHex
		}
	}
	t.Fatal("the vectors have no image request case")
	return imgvid.Registry{}, nil, ""
}

type staticOrder struct{ order DiffusionOrder }

func (s staticOrder) DiffusionOrder(context.Context, string) (DiffusionOrder, error) {
	return s.order, nil
}

type httpMaterialSource struct{ delivered []byte }

func (s httpMaterialSource) Material(_, openingURI, anchorCommitURI string) imgvid.Material {
	return imgvid.HTTPMaterial{
		OpeningURI: openingURI, AnchorCommitURI: anchorCommitURI,
		BuilderDelivered: func(context.Context) ([]byte, error) {
			if s.delivered == nil {
				return nil, errors.New("no Task Builder serves the delivered file")
			}
			return s.delivered, nil
		},
	}
}

type dirStore struct{ dir string }

func (d dirStore) Put(name string, content []byte) (string, error) {
	path := filepath.Join(d.dir, name)
	return path, os.WriteFile(path, content, 0o600)
}

func fakeIVC(t *testing.T, script string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ivc")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func mustHex(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// handlerHolder lets a listener be started before the handler exists.
type handlerHolder struct {
	mu sync.RWMutex
	h  http.Handler
}

func (h *handlerHolder) set(inner http.Handler) {
	h.mu.Lock()
	h.h = inner
	h.mu.Unlock()
}

func (h *handlerHolder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.RLock()
	inner := h.h
	h.mu.RUnlock()
	if inner == nil {
		http.NotFound(w, r)
		return
	}
	inner.ServeHTTP(w, r)
}
