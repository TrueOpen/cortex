package auditduty

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/wirevectors"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
	"google.golang.org/protobuf/proto"
)

// speechFixture is the second-tier speech order of wire's candidate speech
// vectors: the registry, the speech entry's model id, the order's input and
// W, and the WAV of the file path case with the same task id.
func speechFixture(t *testing.T) (registry imgvid.Registry, registration, taskID string, input []byte, workUnits uint64, wav []byte) {
	t.Helper()
	raw, err := wirevectors.CandidateFile("task/anchor_speech_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		RegistryFileUTF8 string `json:"registry_file_utf8"`
		InputCases       []struct {
			Name     string `json:"name"`
			InputHex string `json:"input_hex"`
		} `json:"input_cases"`
		RequestCases []struct {
			Name                string `json:"name"`
			RegistrationHashHex string `json:"registration_hash_hex"`
			MaxOutputTokens     uint64 `json:"max_output_tokens"`
			TaskIDHex           string `json:"task_id_hex"`
			InputCase           string `json:"input_case"`
		} `json:"request_cases"`
		FilePathCases []struct {
			Name      string `json:"name"`
			TaskIDHex string `json:"task_id_hex"`
			FileHex   string `json:"file_hex"`
		} `json:"file_path_cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	registry, err = imgvid.ParseRegistry([]byte(v.RegistryFileUTF8))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.RequestCases {
		if c.Name != "escapes_decoded_second_tier" {
			continue
		}
		registration, taskID, workUnits = c.RegistrationHashHex, c.TaskIDHex, c.MaxOutputTokens
		for _, in := range v.InputCases {
			if in.Name == c.InputCase {
				input = mustHex(t, in.InputHex)
			}
		}
	}
	for _, c := range v.FilePathCases {
		if c.Name == "three_chunks_last_partial" && c.TaskIDHex == taskID {
			wav = mustHex(t, c.FileHex)
		}
	}
	if registration == "" || input == nil || wav == nil {
		t.Fatal("the speech vectors lack a case the fixture builds on")
	}
	return registry, registration, taskID, input, workUnits, wav
}

// A panel member judges a speech order through the same seams as an image
// order: real HTTP material, a child process standing in for the checker, a
// verdict file the commit and reveal path reads. The checker is handed the
// speech request and no steps, and wire ANCHOR_SPEECH_GENERATION_V1 section 7
// fixes the position verdicts: PASS marks both recorded positions PASS, a
// REJECT marks both NO_VERDICT.
func TestSpeechJudgeEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the checker is run as a POSIX child process")
	}
	operator := testOperator(t)
	registry, registration, taskID, input, workUnits, wav := speechFixture(t)

	opening := []byte("AUD1 the opening the Worker keeps until the audit ends")
	openingPath := filepath.Join(t.TempDir(), "opening.ivo")
	if err := os.WriteFile(openingPath, opening, 0o600); err != nil {
		t.Fatal(err)
	}
	generated := imgvid.Generated{RequestID: taskID, OpeningPath: openingPath,
		OpeningHash: sha256.Sum256(opening), OpeningSizeBytes: uint64(len(opening))}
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
		TaskId: mustHex(t, taskID), Positions: []uint64{3, 12},
		OpeningHash: generated.OpeningHash[:], OpeningSizeBytes: generated.OpeningSizeBytes,
		OpeningUri: openingURI, AnchorCommitUri: anchorCommitURI,
	}
	raw, err := proto.Marshal(audit)
	if err != nil {
		t.Fatal(err)
	}
	assignment := AssignmentFile{
		Version: ProtocolVersion, ChainID: "trueopen-test-1", VerifierOperator: operator,
		TaskID: taskID, PanelRound: 2, RegistrationHash: registration, AuditB64: EncodeAudit(raw),
	}
	order := DiffusionOrder{
		CommitmentSchemaVersion: DiffusionCommitmentSchemaVersion,
		TaskType:                imgvid.SpeechGeneration, WorkUnits: workUnits,
		InputHash: sha256.Sum256(input), OutputHash: sha256.Sum256(wav),
		AnchorRoot: sha256.Sum256([]byte("root")),
	}
	judgeWith := func(script string, order DiffusionOrder) (*DiffusionJudge, string) {
		checkerDir := t.TempDir()
		return &DiffusionJudge{
			Order: staticOrder{order: order}, Registry: registry,
			Material: httpMaterialSource{delivered: wav}, Store: dirStore{t.TempDir()},
			Checker: imgvid.NewChecker(fakeIVC(t, script), nil, filepath.Join(checkerDir, "reg"), filepath.Join(checkerDir, "work")),
		}, checkerDir
	}

	// PASS: the checker names no sampled step and no replay, and both recorded
	// positions pass. The fake keeps the tasks file it was handed.
	kept := filepath.Join(t.TempDir(), "tasks.json")
	script := `for a in "$@"; do case "$a" in *.json) cp "$a" ` + kept + ` 2>/dev/null;; esac; done
echo '{"request_id":"` + taskID + `","vote":"PASS","kind":null}'`
	judge, _ := judgeWith(script, order)
	verdict, ok, err := judge.Judge(context.Background(), assignment)
	if err != nil || !ok {
		t.Fatalf("Judge = %v, %v", ok, err)
	}
	if verdict.Vote != VotePass || len(verdict.Positions) != 2 ||
		verdict.Positions[0] != (PositionVerdict{Position: 3, Verdict: VotePass}) ||
		verdict.Positions[1] != (PositionVerdict{Position: 12, Verdict: VotePass}) {
		t.Fatalf("verdict = %+v", verdict)
	}
	if err := verdict.Validate(assignment.ChainID, operator); err != nil {
		t.Fatalf("the verdict this node wrote is one it would refuse: %v", err)
	}
	if err := verdict.MatchesAudit(generated.OpeningHash[:], generated.OpeningHash[:], audit.GetPositions()); err != nil {
		t.Fatal(err)
	}
	tasks, err := os.ReadFile(kept)
	if err != nil {
		t.Fatalf("the checker was handed no tasks file: %v", err)
	}
	var rows []struct {
		Request map[string]any `json:"request"`
		Steps   []uint64       `json:"steps"`
	}
	if err := json.Unmarshal(tasks, &rows); err != nil || len(rows) != 1 {
		t.Fatalf("tasks file %s: %v", tasks, err)
	}
	if rows[0].Request["model"] != "speech-k" || rows[0].Request["voice"] != "bm_george" || len(rows[0].Request) != 6 || len(rows[0].Steps) != 0 {
		t.Fatalf("the checker was handed %s", tasks)
	}

	// A node that holds the speech registration as a second one (its first is
	// some other registry) judges the round with the second checker.
	other := imgvid.Registry{EnvClassID: registry.EnvClassID, Models: map[string]json.RawMessage{}}
	second, _ := judgeWith(script, order)
	second.More = []DiffusionChecker{{Registry: second.Registry, Checker: second.Checker}}
	second.Registry, second.Checker = other, imgvid.NewChecker(fakeIVC(t, "exit 3"), nil, t.TempDir(), t.TempDir())
	if verdict, ok, err := second.Judge(context.Background(), assignment); err != nil || !ok || verdict.Vote != VotePass {
		t.Fatalf("Judge with the speech registration second = %+v, %v, %v", verdict, ok, err)
	}

	// A node none of whose registrations holds the profile's (a stale registry
	// file, more_checkers pointed at the wrong one) casts no vote: neither a
	// REQUEST_INVALID abstention nor anything else, and no checker runs.
	unheld, _ := judgeWith(`echo "the checker must not run" >&2; exit 3`, order)
	unheld.Registry = other
	unheld.More = []DiffusionChecker{{Registry: other, Checker: imgvid.NewChecker(fakeIVC(t, "exit 3"), nil, t.TempDir(), t.TempDir())}}
	if verdict, ok, err := unheld.Judge(context.Background(), assignment); err == nil || ok {
		t.Fatalf("Judge with no registration holding the profile = %+v, %v, %v; want an error and no vote", verdict, ok, err)
	}

	// REJECT, whichever check decided it: both positions NO_VERDICT.
	for _, kind := range []string{"audio", "codes", "structure", "file"} {
		judge, _ := judgeWith(`echo '{"request_id":"`+taskID+`","vote":"FAIL","kind":"`+kind+`"}'`, order)
		verdict, ok, err := judge.Judge(context.Background(), assignment)
		if err != nil || !ok {
			t.Fatalf("%s: Judge = %v, %v", kind, ok, err)
		}
		if verdict.Vote != VoteReject || len(verdict.Positions) != 2 ||
			verdict.Positions[0].Verdict != VoteNoVerdict || verdict.Positions[1].Verdict != VoteNoVerdict {
			t.Fatalf("%s: verdict = %+v", kind, verdict)
		}
		if err := verdict.Validate(assignment.ChainID, operator); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if err := verdict.MatchesAudit(generated.OpeningHash[:], generated.OpeningHash[:], audit.GetPositions()); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
	}

	// An order with no request is an abstention and never reaches the
	// checker: here W names a tier larger than the smallest that fits.
	wrongTier := order
	wrongTier.WorkUnits = 200
	judge, _ = judgeWith(`echo "the checker must not run" >&2; exit 3`, wrongTier)
	abstained, ok, err := judge.Judge(context.Background(), assignment)
	if err != nil || !ok {
		t.Fatalf("Judge = %v, %v", ok, err)
	}
	if abstained.Vote != VoteNoVerdict || abstained.AbstainReason != "REQUEST_INVALID" || len(abstained.Positions) != 0 {
		t.Fatalf("verdict = %+v, want a REQUEST_INVALID abstention", abstained)
	}
}
