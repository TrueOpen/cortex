package imgvid

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// speechFixture is one speech order built from wire's vectors: the registry, a valid input of the smallest tier,
// and the file path case whose task id is the request's.
type speechFixture struct {
	registry     Registry
	registration string
	input        []byte
	taskID       string
	file         []byte
	root         string
	leaves       uint64
	path         []string
}

func loadSpeechFixture(t *testing.T) speechFixture {
	t.Helper()
	v, registry := loadSpeechVectors(t)
	f := speechFixture{registry: registry}
	for _, c := range v.RequestCases {
		if c.Name == "smallest_tier" {
			f.registration, f.taskID = c.RegistrationHashHex, c.TaskIDHex
			for _, in := range v.InputCases {
				if in.Name == c.InputCase {
					f.input, _ = hex.DecodeString(in.InputHex)
				}
			}
		}
	}
	for _, c := range v.FilePathCases {
		if c.Name == "three_chunks_last_partial" {
			// The file path cases are synthetic per task id; the fixture reuses the tree under the request's own
			// id only when they agree, and otherwise takes the case's id as the task.
			f.taskID = c.TaskIDHex
			f.file, _ = hex.DecodeString(c.FileHex)
			f.root, f.leaves, f.path = c.AnchorRootHex, c.LeafCount, c.OutputFilePathHx
		}
	}
	if f.registration == "" || f.input == nil || f.file == nil {
		t.Fatal("the speech vectors lack the cases the fixture builds on")
	}
	return f
}

func (f speechFixture) request(t *testing.T) Request {
	t.Helper()
	request, err := BuildRequest(f.registry, f.registration, 50, SpeechGeneration, f.taskID, f.input)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

// wire ANCHOR_SPEECH_GENERATION_V1 §7: position verdicts carry no step. A PASS marks both recorded positions PASS
// and a REJECT marks both NO_VERDICT, whichever check decided it and whatever a replay map says.
func TestSpeechPanelVoteFollowsTheRevealTable(t *testing.T) {
	positions := [2]uint64{17, 17}
	for name, c := range map[string]struct {
		result    VerifyResult
		verdict   Outcome
		reason    string
		positions []Outcome
	}{
		"pass":                            {VerifyResult{Vote: "PASS"}, Passed, "", []Outcome{Passed, Passed}},
		"reject, a PCM chunk differs":     {VerifyResult{Vote: "FAIL", Kind: "audio"}, WorkerFailed, "", []Outcome{NoConsensus, NoConsensus}},
		"reject, a committed code":        {VerifyResult{Vote: "FAIL", Kind: "codes"}, WorkerFailed, "", []Outcome{NoConsensus, NoConsensus}},
		"reject, the opening's structure": {VerifyResult{Vote: "FAIL", Kind: "structure", Replay: map[string]bool{"0": false}}, WorkerFailed, "", []Outcome{NoConsensus, NoConsensus}},
		"reject, the delivered file":      {VerifyResult{Vote: "FAIL", Kind: "file"}, WorkerFailed, "", []Outcome{NoConsensus, NoConsensus}},
		"opening unavailable":             {VerifyResult{Vote: "ABSTAIN", Kind: "opening_unavailable"}, OpeningUnavailable, "", nil},
		"abstain, the gateway's copy":     {VerifyResult{Vote: "ABSTAIN", Kind: "gateway_file"}, NoConsensus, "GATEWAY_FILE", nil},
		"abstain, request not registered": {VerifyResult{Vote: "ABSTAIN", Kind: "request_not_registered"}, NoConsensus, "REQUEST_INVALID", nil},
		"the member's own failure":        {VerifyResult{Vote: "VERIFIER_FAIL", Kind: "verifier"}, VerifierFailed, "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			vote, err := SpeechPanelVote(c.result, positions)
			if err != nil {
				t.Fatal(err)
			}
			if vote.Verdict != c.verdict || vote.AbstainReason != c.reason || len(vote.Positions) != len(c.positions) {
				t.Fatalf("vote = %+v, want %v/%q with %d positions", vote, c.verdict, c.reason, len(c.positions))
			}
			for i, want := range c.positions {
				if vote.Positions[i].Position != positions[i] || vote.Positions[i].Verdict != want {
					t.Errorf("position %d = %+v, want %v", i, vote.Positions[i], want)
				}
			}
		})
	}
	if _, err := SpeechPanelVote(VerifyResult{Vote: "FAIL", Kind: "something new"}, positions); err == nil {
		t.Error("an unknown checker kind became a vote")
	}
}

// The panel member's path for a speech order: the first three checks decide without the checker, an order with no
// request is the dispatch Builder's (REQUEST_INVALID), and a task that reaches the checker is handed the speech
// request and no steps.
func TestDecideSpeechOrder(t *testing.T) {
	f := loadSpeechFixture(t)
	opening := []byte("speech opening bytes")
	base := PanelTask{
		TaskID: f.taskID, RegistrationHash: f.registration, WorkUnits: 50, TaskType: SpeechGeneration,
		Positions: [2]uint64{1 << 63, 5}, InputHash: sha256.Sum256(f.input),
		OpeningHash: sha256.Sum256(opening), OpeningSizeBytes: uint64(len(opening)),
		OutputHash: sha256.Sum256(f.file), AnchorRoot: mustHash32(t, f.root),
	}
	material := fakeMaterial{input: f.input, opening: opening, delivered: f.file}
	withInput := func(input string) (PanelTask, fakeMaterial) {
		task := base
		task.InputHash = sha256.Sum256([]byte(input))
		return task, fakeMaterial{input: []byte(input), opening: opening, delivered: f.file}
	}
	never := fakeChecker(t, `echo 'the checker must not have been reached'; exit 3`)
	type row struct {
		task     PanelTask
		material fakeMaterial
		verdict  Outcome
		reason   string
	}
	rows := map[string]row{
		"no input served":   {base, fakeMaterial{opening: opening, delivered: f.file}, OpeningUnavailable, ""},
		"no opening served": {base, fakeMaterial{input: f.input, delivered: f.file}, OpeningUnavailable, ""},
		"the work units name no spec": {func() PanelTask { t := base; t.WorkUnits = 7; return t }(),
			material, NoConsensus, "REQUEST_INVALID"},
		"a larger tier than the input needs": {func() PanelTask { t := base; t.WorkUnits = 80; return t }(),
			material, NoConsensus, "REQUEST_INVALID"},
		"an image order on the speech entry": {func() PanelTask { t := base; t.TaskType = ImageGeneration; return t }(),
			material, NoConsensus, "REQUEST_INVALID"},
	}
	for name, input := range map[string]string{
		"an image input":                `{"prompt":"a","negative_prompt":"","seed":"1","guidance_milli":7500}`,
		"a voice outside the entry":     `{"phonemes":"h","voice":"zz_nobody","seed":"1"}`,
		"a phoneme outside the entry":   `{"phonemes":"x","voice":"af_heart","seed":"1"}`,
		"an input longer than the spec": `{"phonemes":"` + strings.Repeat("h", 9) + `","voice":"af_heart","seed":"1"}`,
	} {
		task, served := withInput(input)
		rows[name] = row{task, served, NoConsensus, "REQUEST_INVALID"}
	}
	// A registry that does not hold the profile's registration is the member's own configuration: no vote, and
	// in particular no REQUEST_INVALID abstention blaming the dispatch Builder.
	unheld := base
	unheld.RegistrationHash = strings.Repeat("ab", 32)
	if vote, err := Decide(context.Background(), unheld, f.registry, material, fileStore{t.TempDir()}, never); !errors.Is(err, ErrRegistrationNotHeld) {
		t.Fatalf("Decide with an unheld registration = %+v, %v; want ErrRegistrationNotHeld", vote, err)
	}
	for name, c := range rows {
		t.Run(name, func(t *testing.T) {
			vote, err := Decide(context.Background(), c.task, f.registry, c.material, fileStore{t.TempDir()}, never)
			if err != nil {
				t.Fatal(err)
			}
			if vote.Verdict != c.verdict || vote.AbstainReason != c.reason {
				t.Fatalf("verdict = %v/%q, want %v/%q", vote.Verdict, vote.AbstainReason, c.verdict, c.reason)
			}
		})
	}

	for name, c := range map[string]struct {
		answer   string
		verdict  Outcome
		position Outcome
	}{
		"pass":   {`"vote":"PASS","kind":null`, Passed, Passed},
		"reject": {`"vote":"FAIL","kind":"audio"`, WorkerFailed, NoConsensus},
	} {
		t.Run("reaches the checker: "+name, func(t *testing.T) {
			dir := t.TempDir()
			checker := fakeChecker(t, `
tasks=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--tasks" ]; then tasks="$arg"; fi
  prev="$arg"
done
cp "$tasks" `+filepath.Join(dir, "seen.json")+`
echo '{"request_id":"`+f.taskID+`",`+c.answer+`}'
`)
			vote, err := Decide(context.Background(), base, f.registry, material, fileStore{dir}, checker)
			if err != nil {
				t.Fatal(err)
			}
			if vote.Verdict != c.verdict || len(vote.Positions) != 2 ||
				vote.Positions[0] != (PositionVerdict{1 << 63, c.position}) || vote.Positions[1] != (PositionVerdict{5, c.position}) {
				t.Fatalf("vote = %+v", vote)
			}
			raw, err := os.ReadFile(filepath.Join(dir, "seen.json"))
			if err != nil {
				t.Fatal(err)
			}
			// The row is read as plain JSON: this is what the checker sees.
			var seen []struct {
				Request   map[string]json.RawMessage `json:"request"`
				Steps     []uint64                   `json:"steps"`
				Delivered string                     `json:"delivered"`
				Receipt   string                     `json:"receipt_file_sha"`
			}
			if err := json.Unmarshal(raw, &seen); err != nil {
				t.Fatal(err)
			}
			if len(seen) != 1 || seen[0].Steps == nil || len(seen[0].Steps) != 0 {
				t.Fatalf("a speech task names no steps, the checker was given %s", raw)
			}
			if len(seen[0].Request) != 6 || string(seen[0].Request["model"]) != `"speech-k"` || string(seen[0].Request["max_units"]) != "8" ||
				string(seen[0].Request["voice"]) != `"af_heart"` || string(seen[0].Request["seed"]) != "42" ||
				string(seen[0].Request["request_id"]) != `"`+f.taskID+`"` || seen[0].Request["phonemes"] == nil {
				t.Errorf("request = %s", raw)
			}
			if seen[0].Delivered == "" || seen[0].Receipt != hex.EncodeToString(base.OutputHash[:]) {
				t.Errorf("the delivered file or the receipt hash was not handed to the checker: %s", raw)
			}
		})
	}
}

// The Worker's path through the checker's command line: the audit path the checker prints is folded back to the
// committed root in the tree the WAV's own sample count fixes, before anything is uploaded.
func TestGenerateSpeechBuildsTheDeliveredFilePath(t *testing.T) {
	f := loadSpeechFixture(t)
	dir := t.TempDir()
	deliveredPath, openingPath := filepath.Join(dir, "delivered.wav"), filepath.Join(dir, "opening.ivo")
	opening := []byte("speech opening bytes")
	for path, content := range map[string][]byte{deliveredPath: f.file, openingPath: opening} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	commitment, _ := json.Marshal([]map[string]any{{
		"request_id": f.taskID, "root": f.root, "commit": filepath.Join(dir, "c.json"),
		"opening": openingPath, "delivered": deliveredPath,
		"opening_bytes": len(opening), "opening_sha256": hex.EncodeToString(hashOf(opening)),
	}})
	if err := os.WriteFile(filepath.Join(dir, "commitment.json"), commitment, 0o600); err != nil {
		t.Fatal(err)
	}
	checkerWith := func(leaves, index uint64, path []string) *Checker {
		proof, _ := json.Marshal(map[string]any{"request_id": f.taskID, "root": f.root, "n_leaves": leaves, "index": index, "path": path})
		return fakeChecker(t, `
sub="$1"
if [ "$sub" = "proof" ]; then
  echo '`+string(proof)+`'
  exit 0
fi
out=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--out" ]; then out="$arg"; fi
  prev="$arg"
done
cat `+filepath.Join(dir, "commitment.json")+` > "$out"
`)
	}
	request := f.request(t)
	generated, err := Generate(context.Background(), checkerWith(f.leaves, f.leaves-1, f.path), f.registry, request, SpeechGeneration)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(generated.AnchorRoot[:]) != f.root || generated.MediaType != "audio/wav" ||
		len(generated.FilePath) != len(f.path) || generated.OutputHash != sha256.Sum256(f.file) {
		t.Fatalf("generated = root %x media %q path %d", generated.AnchorRoot, generated.MediaType, len(generated.FilePath))
	}
	// A proof that places the file leaf elsewhere than the contract does is refused even if its path is right.
	if _, err := Generate(context.Background(), checkerWith(f.leaves+1, f.leaves, f.path), f.registry, request, SpeechGeneration); err == nil {
		t.Error("a file proof with another leaf count was accepted")
	}
	bad := append([]string(nil), f.path...)
	bad[0] = hexRepeat("99")
	if _, err := Generate(context.Background(), checkerWith(f.leaves, f.leaves-1, bad), f.registry, request, SpeechGeneration); err == nil {
		t.Error("a file path that does not rebuild the committed root was accepted")
	}
	// The task type and the request's kind must agree with the entry.
	if _, err := Generate(context.Background(), checkerWith(f.leaves, f.leaves-1, f.path), f.registry, request, ImageGeneration); err == nil {
		t.Error("a speech request was generated as an image task")
	}
}

// The Worker's path through the long-running service: the commitment is checked against the registry and the file.
func TestServiceCommitmentDeliverySpeech(t *testing.T) {
	f := loadSpeechFixture(t)
	request := f.request(t)
	opening := []byte("speech opening bytes")
	fileSum := sha256.Sum256(f.file)
	good := ServiceCommitment{
		RequestID: f.taskID, Root: f.root, NLeaves: f.leaves,
		OpeningSHA256: hex.EncodeToString(hashOf(opening)), OpeningBytes: uint64(len(opening)),
		FileSHA256: hex.EncodeToString(fileSum[:]), FileBytes: uint64(len(f.file)), MediaType: "audio/wav",
		OutputFilePath: f.path,
	}
	generated, err := good.Delivery(f.registry, request, SpeechGeneration, f.file)
	if err != nil {
		t.Fatal(err)
	}
	if generated.MediaType != "audio/wav" || hex.EncodeToString(generated.AnchorRoot[:]) != f.root || len(generated.FilePath) != len(f.path) {
		t.Fatalf("generated = %+v", generated)
	}
	for name, change := range map[string]func(*ServiceCommitment, *[]byte){
		"another media type": func(c *ServiceCommitment, _ *[]byte) { c.MediaType = "audio/mpeg" },
		"another leaf count": func(c *ServiceCommitment, _ *[]byte) { c.NLeaves++ },
		"a tampered sibling": func(c *ServiceCommitment, _ *[]byte) {
			c.OutputFilePath = append([]string{hexRepeat("99")}, c.OutputFilePath[1:]...)
		},
		"a file that is not a canonical WAV": func(c *ServiceCommitment, file *[]byte) {
			*file = append(append([]byte(nil), *file...), 0)
			sum := sha256.Sum256(*file)
			c.FileSHA256, c.FileBytes = hex.EncodeToString(sum[:]), uint64(len(*file))
		},
	} {
		t.Run(name, func(t *testing.T) {
			commitment, file := good, f.file
			change(&commitment, &file)
			if _, err := commitment.Delivery(f.registry, request, SpeechGeneration, file); err == nil {
				t.Error("the commitment was accepted")
			}
		})
	}
	if _, err := good.Delivery(f.registry, request, VideoGeneration, f.file); err == nil {
		t.Error("a speech commitment was accepted for a video task")
	}
}

// An image request keeps its ten members and a speech request has exactly its six, and each reads back as itself.
func TestRequestJSONShapes(t *testing.T) {
	frames := uint64(33)
	for name, request := range map[string]Request{
		"image":  {Model: "image-a", Width: 1024, Height: 1024, Steps: 30, RequestID: validRequestID, Prompt: "p", Seed: 1 << 62, Guidance: 7.5},
		"video":  {Model: "video-b", Width: 832, Height: 480, Frames: &frames, Steps: 30, RequestID: validRequestID, Prompt: "p", NegativePrompt: "n", Seed: 2, Guidance: 5},
		"speech": {Model: "speech-k", RequestID: validRequestID, Seed: 1<<63 - 1, Speech: &SpeechRequest{MaxUnits: 8, Phonemes: "hə", Voice: "af_heart"}},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			var members map[string]json.RawMessage
			if err := json.Unmarshal(raw, &members); err != nil {
				t.Fatal(err)
			}
			want := 10
			if request.Speech != nil {
				want = 6
			}
			if len(members) != want {
				t.Fatalf("%s has %d members, want %d", raw, len(members), want)
			}
			if name == "image" && string(members["frames"]) != "null" {
				t.Errorf("an image request writes frames as null, got %s", members["frames"])
			}
			var back Request
			if err := json.Unmarshal(raw, &back); err != nil {
				t.Fatal(err)
			}
			again, _ := json.Marshal(back)
			if string(again) != string(raw) {
				t.Errorf("read back as %s, want %s", again, raw)
			}
		})
	}
}

// The member fetched and checked the opening (and any LoRA file) itself before the checker ran, so a checker that
// cannot read them reports the member's own failure: no vote, never UNAVAILABLE against the Worker.
func TestDecideOwnMaterialUnreadableIsNoVote(t *testing.T) {
	f := loadSpeechFixture(t)
	opening := []byte("speech opening bytes")
	task := PanelTask{
		TaskID: f.taskID, RegistrationHash: f.registration, WorkUnits: 50, TaskType: SpeechGeneration,
		Positions: [2]uint64{1 << 63, 5}, InputHash: sha256.Sum256(f.input),
		OpeningHash: sha256.Sum256(opening), OpeningSizeBytes: uint64(len(opening)),
		OutputHash: sha256.Sum256(f.file), AnchorRoot: mustHash32(t, f.root),
	}
	material := fakeMaterial{input: f.input, opening: opening, delivered: f.file}
	checker := fakeChecker(t, `echo '{"request_id":"`+f.taskID+`","vote":"ABSTAIN","kind":"opening_unavailable","reason":"no such file"}'`)
	vote, err := Decide(context.Background(), task, f.registry, material, fileStore{t.TempDir()}, checker)
	if !errors.Is(err, ErrOwnMaterial) {
		t.Fatalf("Decide = %+v, %v; want ErrOwnMaterial and no vote", vote, err)
	}
}
