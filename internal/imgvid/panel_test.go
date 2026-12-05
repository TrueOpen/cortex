package imgvid

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// §7's reveal table. A PASS names both positions PASS; a REJECT from the
// replay names the differing position REJECT, a checked equal one PASS and an
// unchecked one NO_VERDICT; a REJECT from any other check names both
// NO_VERDICT. Getting a position wrong is not cosmetic: the chain matches the
// entries one by one, and a position claimed REJECT that the member never
// replayed is a claim it cannot back.
func TestPanelVoteFollowsTheRevealTable(t *testing.T) {
	// steps 30 -> half 15; positions map to steps 3 and 27.
	positions := [2]uint64{3, 12}
	const steps = 30
	for name, c := range map[string]struct {
		result    VerifyResult
		verdict   Outcome
		reason    string
		positions []Outcome
	}{
		"pass": {
			VerifyResult{Vote: "PASS", Replay: map[string]bool{"3": true, "27": true}},
			Passed, "", []Outcome{Passed, Passed},
		},
		"reject from the replay, second step differs": {
			VerifyResult{Vote: "FAIL", Kind: "steps", Replay: map[string]bool{"3": true, "27": false}},
			WorkerFailed, "", []Outcome{Passed, WorkerFailed},
		},
		"reject from the replay, first step differs and the second was never reached": {
			VerifyResult{Vote: "FAIL", Kind: "steps", Replay: map[string]bool{"3": false}},
			WorkerFailed, "", []Outcome{WorkerFailed, NoConsensus},
		},
		"reject from the opening, before any replay": {
			VerifyResult{Vote: "FAIL", Kind: "opening"},
			WorkerFailed, "", []Outcome{NoConsensus, NoConsensus},
		},
		// Only a REJECT from the replay judges positions: a REJECT of any
		// other kind marks both NO_VERDICT even though the replay map says
		// both steps matched before the failing check.
		"reject from the frames, after both steps passed": {
			VerifyResult{Vote: "FAIL", Kind: "frames", Replay: map[string]bool{"3": true, "27": true}},
			WorkerFailed, "", []Outcome{NoConsensus, NoConsensus},
		},
		"reject from the delivered file": {
			VerifyResult{Vote: "FAIL", Kind: "file", Replay: map[string]bool{"3": true, "27": true}},
			WorkerFailed, "", []Outcome{NoConsensus, NoConsensus},
		},
		"reject from the structure, with a replay map present": {
			VerifyResult{Vote: "FAIL", Kind: "structure", Replay: map[string]bool{"3": true, "27": false}},
			WorkerFailed, "", []Outcome{NoConsensus, NoConsensus},
		},
		"reject from the opening, with a replay map present": {
			VerifyResult{Vote: "FAIL", Kind: "opening", Replay: map[string]bool{"3": false, "27": true}},
			WorkerFailed, "", []Outcome{NoConsensus, NoConsensus},
		},
		"opening unavailable": {
			VerifyResult{Vote: "ABSTAIN", Kind: "opening_unavailable"},
			OpeningUnavailable, "", nil,
		},
		"abstain, the gateway's copy": {
			VerifyResult{Vote: "ABSTAIN", Kind: "gateway_file"},
			NoConsensus, "GATEWAY_FILE", nil,
		},
		"abstain, the encoding environment": {
			VerifyResult{Vote: "ABSTAIN", Kind: "encoding_env"},
			NoConsensus, "ENCODING_ENV", nil,
		},
		"abstain, the request was not registered": {
			VerifyResult{Vote: "ABSTAIN", Kind: "request_not_registered"},
			NoConsensus, "REQUEST_INVALID", nil,
		},
		"the member's own failure": {
			VerifyResult{Vote: "VERIFIER_FAIL", Kind: "verifier"},
			VerifierFailed, "", nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			vote, err := PanelVote(c.result, positions, steps)
			if err != nil {
				t.Fatal(err)
			}
			if vote.Verdict != c.verdict || vote.AbstainReason != c.reason {
				t.Fatalf("verdict = %v/%q, want %v/%q", vote.Verdict, vote.AbstainReason, c.verdict, c.reason)
			}
			if len(vote.Positions) != len(c.positions) {
				t.Fatalf("positions = %+v, want %d entries", vote.Positions, len(c.positions))
			}
			for i, want := range c.positions {
				if vote.Positions[i].Position != positions[i] || vote.Positions[i].Verdict != want {
					t.Errorf("position %d = %+v, want %d/%v", i, vote.Positions[i], positions[i], want)
				}
			}
		})
	}
}

// Equal recorded values are legal and are revealed as two entries, matched one
// by one. Collapsing them would leave the reveal with one position where the
// chain expects two.
func TestPanelVoteKeepsEqualPositionsAsTwoEntries(t *testing.T) {
	vote, err := PanelVote(VerifyResult{Vote: "PASS", Replay: map[string]bool{"0": true, "15": true}}, [2]uint64{12345, 12345}, 30)
	if err != nil {
		t.Fatal(err)
	}
	if len(vote.Positions) != 2 || vote.Positions[0].Position != 12345 || vote.Positions[1].Position != 12345 {
		t.Fatalf("positions = %+v", vote.Positions)
	}
}

// fakeMaterial serves the three files, or fails for the ones set to fail.
type fakeMaterial struct{ input, opening, delivered []byte }

func (f fakeMaterial) Input(context.Context) ([]byte, error) {
	return bytesOrErr(f.input, "no Task Builder and no anchor_commit_uri served the input")
}
func (f fakeMaterial) Opening(context.Context) ([]byte, error) {
	return bytesOrErr(f.opening, "the Worker did not serve the opening")
}
func (f fakeMaterial) Delivered(context.Context) ([]byte, error) {
	return bytesOrErr(f.delivered, "no Task Builder served the delivered file")
}
func bytesOrErr(content []byte, reason string) ([]byte, error) {
	if content == nil {
		return nil, errors.New(reason)
	}
	return content, nil
}

type fileStore struct{ dir string }

func (s fileStore) Put(name string, content []byte) (string, error) {
	path := filepath.Join(s.dir, name)
	return path, os.WriteFile(path, content, 0o600)
}

// The order of §7 is what assigns fault, so each early check is exercised on
// its own: the member must not reach the checker at all for the first three,
// and must not blame the Worker for a Builder's or its own problem.
func TestDecideFollowsTheCheckOrder(t *testing.T) {
	v := loadDiffusionVectors(t)
	registry, err := ParseRegistry([]byte(v.RegistryFileUTF8))
	if err != nil {
		t.Fatal(err)
	}
	var imageCase, inputCase string
	for _, c := range v.RequestCases {
		if c.RequestJSON != nil && c.TaskType == "IMAGE_GENERATION" {
			imageCase, inputCase = c.RegistrationHashHex, c.InputCase
			break
		}
	}
	var input []byte
	for _, c := range v.InputCases {
		if c.Name == inputCase {
			input, _ = hex.DecodeString(c.InputHex)
		}
	}
	if imageCase == "" || input == nil {
		t.Fatal("the vectors have no image request case to build on")
	}
	opening := []byte("IVO1 opening bytes")
	delivered := []byte("\x89PNG delivered")
	base := PanelTask{
		TaskID: validRequestID, RegistrationHash: imageCase, WorkUnits: 420, TaskType: ImageGeneration,
		Positions: [2]uint64{3, 12}, InputHash: sha256.Sum256(input),
		OpeningHash: sha256.Sum256(opening), OpeningSizeBytes: uint64(len(opening)),
		OutputHash: sha256.Sum256(delivered), AnchorRoot: mustHash32(t, hexRepeat("11")),
	}
	material := fakeMaterial{input: input, opening: opening, delivered: delivered}

	// A checker that fails the test if it is reached: the first three checks
	// must decide without it.
	never := fakeChecker(t, `echo 'the checker must not have been reached'; exit 3`)
	for name, c := range map[string]struct {
		task     PanelTask
		material fakeMaterial
		verdict  Outcome
		reason   string
	}{
		"no input served": {
			base, fakeMaterial{opening: opening, delivered: delivered}, OpeningUnavailable, "",
		},
		"the input served is not the one the order hashed": {
			func() PanelTask { t := base; t.InputHash = sha256.Sum256([]byte("other")); return t }(),
			material, OpeningUnavailable, "",
		},
		"the input is not a diffusion request": {
			func() PanelTask {
				task := base
				task.InputHash = sha256.Sum256([]byte(`{"prompt":""}`))
				return task
			}(),
			fakeMaterial{input: []byte(`{"prompt":""}`), opening: opening, delivered: delivered},
			NoConsensus, "REQUEST_INVALID",
		},
		"the work units name no spec": {
			func() PanelTask { t := base; t.WorkUnits = 7; return t }(),
			material, NoConsensus, "REQUEST_INVALID",
		},
		"the spec is of the other task type": {
			func() PanelTask { t := base; t.TaskType = VideoGeneration; return t }(),
			material, NoConsensus, "REQUEST_INVALID",
		},
		"no opening served": {
			base, fakeMaterial{input: input, delivered: delivered}, OpeningUnavailable, "",
		},
		"the opening served is not the one recorded": {
			base, fakeMaterial{input: input, opening: []byte("other opening"), delivered: delivered},
			OpeningUnavailable, "",
		},
		"the opening is the recorded size but other bytes": {
			func() PanelTask { t := base; t.OpeningHash = sha256.Sum256([]byte("x")); return t }(),
			material, OpeningUnavailable, "",
		},
	} {
		t.Run(name, func(t *testing.T) {
			vote, err := Decide(context.Background(), c.task, registry, c.material, fileStore{t.TempDir()}, never)
			if err != nil {
				t.Fatal(err)
			}
			if vote.Verdict != c.verdict || vote.AbstainReason != c.reason {
				t.Fatalf("verdict = %v/%q, want %v/%q", vote.Verdict, vote.AbstainReason, c.verdict, c.reason)
			}
		})
	}

	// With every check passed the task reaches the checker, which is handed
	// the sampled steps the chain's raw values map to and the member's own
	// copies of the files.
	t.Run("reaches the checker with the mapped steps", func(t *testing.T) {
		dir := t.TempDir()
		checker := fakeChecker(t, `
tasks=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--tasks" ]; then tasks="$arg"; fi
  prev="$arg"
done
cp "$tasks" `+filepath.Join(dir, "seen.json")+`
echo '{"request_id":"`+validRequestID+`","vote":"PASS","kind":null,"sampled":[3,27],"replay":{"3":true,"27":true}}'
`)
		vote, err := Decide(context.Background(), base, registry, material, fileStore{dir}, checker)
		if err != nil {
			t.Fatal(err)
		}
		if vote.Verdict != Passed || len(vote.Positions) != 2 {
			t.Fatalf("vote = %+v", vote)
		}
		raw, err := os.ReadFile(filepath.Join(dir, "seen.json"))
		if err != nil {
			t.Fatal(err)
		}
		var seen []VerifyTask
		if err := json.Unmarshal(raw, &seen); err != nil {
			t.Fatal(err)
		}
		// positions {3, 12} with S = 30: half 15, so steps 3 and 15 + 12 = 27.
		if len(seen) != 1 || fmt.Sprint(seen[0].Steps) != "[3 27]" {
			t.Fatalf("the checker was given steps %v", seen[0].Steps)
		}
		if seen[0].Delivered == "" || seen[0].ReceiptFileSHA != hex.EncodeToString(base.OutputHash[:]) {
			t.Errorf("the delivered file was not handed to the checker: %+v", seen[0])
		}
		if seen[0].Request.Model != "image-a" || seen[0].Request.RequestID != validRequestID {
			t.Errorf("request = %+v", seen[0].Request)
		}
	})

	// A delivered file the Builders do not serve must not stop the opening and
	// step checks: the checker runs without it and decides GATEWAY_FILE only
	// after they have passed, so the Worker is still judged.
	t.Run("a missing delivered file still reaches the checker", func(t *testing.T) {
		checker := fakeChecker(t, `echo '{"request_id":"`+validRequestID+`","vote":"ABSTAIN","kind":"gateway_file"}'`)
		vote, err := Decide(context.Background(), base, registry, fakeMaterial{input: input, opening: opening}, fileStore{t.TempDir()}, checker)
		if err != nil {
			t.Fatal(err)
		}
		if vote.Verdict != NoConsensus || vote.AbstainReason != "GATEWAY_FILE" {
			t.Fatalf("vote = %+v", vote)
		}
	})

	// Check 7 compares the receipt's output_hash with the file hash the
	// opening commits. It must run even when no Task Builder serves a
	// matching delivered file, so the receipt hash is handed to the checker
	// in every case and the delivered path only with a matching file.
	for name, served := range map[string][]byte{
		"no delivered file":                  nil,
		"a delivered file of other bytes":    []byte("not the delivered file"),
		"the delivered file matching output": delivered,
	} {
		t.Run("the receipt hash reaches the checker with "+name, func(t *testing.T) {
			dir := t.TempDir()
			checker := fakeChecker(t, `
tasks=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--tasks" ]; then tasks="$arg"; fi
  prev="$arg"
done
cp "$tasks" `+filepath.Join(dir, "seen.json")+`
echo '{"request_id":"`+validRequestID+`","vote":"FAIL","kind":"file"}'
`)
			vote, err := Decide(context.Background(), base, registry,
				fakeMaterial{input: input, opening: opening, delivered: served}, fileStore{dir}, checker)
			if err != nil {
				t.Fatal(err)
			}
			if vote.Verdict != WorkerFailed {
				t.Fatalf("vote = %+v", vote)
			}
			raw, err := os.ReadFile(filepath.Join(dir, "seen.json"))
			if err != nil {
				t.Fatal(err)
			}
			var seen []VerifyTask
			if err := json.Unmarshal(raw, &seen); err != nil {
				t.Fatal(err)
			}
			if len(seen) != 1 || seen[0].ReceiptFileSHA != hex.EncodeToString(base.OutputHash[:]) {
				t.Fatalf("the receipt hash was not handed to the checker: %+v", seen)
			}
			if wantDelivered := string(served) == string(delivered); (seen[0].Delivered != "") != wantDelivered {
				t.Errorf("delivered = %q, want a path only for a file matching output_hash", seen[0].Delivered)
			}
		})
	}
}

// Generate is pinned to wire's file path vector: the Worker's upload carries
// the path a Task Builder checks against the receipt's anchor root, and a
// Builder that refuses it fails the whole delivery.
func TestGenerateBuildsTheDeliveredFilePath(t *testing.T) {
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
	dir := t.TempDir()
	deliveredPath := filepath.Join(dir, "delivered.png")
	openingPath := filepath.Join(dir, "opening.ivo")
	opening := []byte("IVO1 opening bytes")
	if err := os.WriteFile(deliveredPath, file, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(openingPath, opening, 0o600); err != nil {
		t.Fatal(err)
	}
	proof, err := json.Marshal(map[string]any{
		"request_id": c.TaskIDHex, "root": c.AnchorRootHex,
		"n_leaves": c.LeafCount, "index": c.FileLeafIndex, "path": c.OutputFilePathHx,
	})
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := json.Marshal([]map[string]any{{
		"request_id": c.TaskIDHex, "root": c.AnchorRootHex, "commit": filepath.Join(dir, "c.json"),
		"opening": openingPath, "delivered": deliveredPath,
		"opening_bytes": len(opening), "opening_sha256": hex.EncodeToString(hashOf(opening)),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "commitment.json"), commitment, 0o600); err != nil {
		t.Fatal(err)
	}
	checker := fakeChecker(t, `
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
	request := Request{
		Model: "image-a", Width: 1024, Height: 1024, Steps: c.Steps, RequestID: c.TaskIDHex,
		Prompt: "a red bicycle", Seed: 42, Guidance: 7.5,
	}
	generated, err := Generate(context.Background(), checker, registry, request, ImageGeneration)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(generated.AnchorRoot[:]) != c.AnchorRootHex {
		t.Fatalf("anchor root = %x, want %s", generated.AnchorRoot, c.AnchorRootHex)
	}
	if len(generated.FilePath) != len(c.OutputFilePathHx) {
		t.Fatalf("file path has %d siblings, want %d", len(generated.FilePath), len(c.OutputFilePathHx))
	}
	if hex.EncodeToString(generated.OutputHash[:]) != c.FileSHA256Hex {
		t.Errorf("output hash = %x, want %s", generated.OutputHash, c.FileSHA256Hex)
	}
	if generated.MediaType != "image/png" {
		t.Errorf("media type = %q", generated.MediaType)
	}

	// The opening is the Worker's own material: it is served back and checked
	// against what the submission records, so a corrupted store is found here
	// rather than by a panel that votes UNAVAILABLE and times the Worker out.
	served, err := generated.ServeOpening()
	if err != nil || string(served) != string(opening) {
		t.Fatalf("serve opening: %v", err)
	}
	submission, err := generated.SubmitOpening([2]uint64{3, 12}, "https://worker.example/o", "https://worker.example/i")
	if err != nil {
		t.Fatal(err)
	}
	if submission.OpeningHash != generated.OpeningHash || submission.OpeningSizeBytes != uint64(len(opening)) {
		t.Errorf("submission = %+v", submission)
	}
	if err := os.WriteFile(openingPath, append(opening, 'x'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := generated.ServeOpening(); err == nil {
		t.Error("an opening that is no longer the recorded one was served")
	}

	// A path that does not rebuild the committed root must be refused before
	// the upload, not after a Builder rejects the delivery.
	bad := append([]string(nil), c.OutputFilePathHx...)
	bad[0] = hexRepeat("99")
	badProof, _ := json.Marshal(map[string]any{
		"request_id": c.TaskIDHex, "root": c.AnchorRootHex,
		"n_leaves": c.LeafCount, "index": c.FileLeafIndex, "path": bad,
	})
	broken := fakeChecker(t, `
sub="$1"
if [ "$sub" = "proof" ]; then
  echo '`+string(badProof)+`'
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
	if err := os.WriteFile(openingPath, opening, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Generate(context.Background(), broken, registry, request, ImageGeneration); err == nil {
		t.Error("a file path that does not rebuild the committed root was accepted")
	}
}

func hashOf(content []byte) []byte {
	sum := sha256.Sum256(content)
	return sum[:]
}
