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
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeChecker writes a shell script that answers like `ivc` and returns a
// Checker that runs it as a real child process. The exit codes and the
// one-JSON-line-per-task output are the parts of the contract Cortex depends
// on, and a stub inside the process would not exercise either.
func fakeChecker(t *testing.T, script string) *Checker {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the checker is run as a POSIX child process")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "ivc")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	return NewChecker(path, nil, filepath.Join(dir, "registry"), filepath.Join(dir, "work"))
}

// Exit code 2 is the checker refusing at start-up because the local
// environment is not the registered one. It is not a verdict on any task: the
// node must stop raising its hand for the model, so it has to be told apart
// from a vote and from a crash.
func TestCheckerReportsTheEnvironmentMismatchApart(t *testing.T) {
	checker := fakeChecker(t, `echo '{"vote":"VERIFIER_FAIL","kind":"env_mismatch","reason":"torch 2.6 != 2.5.1"}'; exit 2`)
	_, err := checker.Verify(context.Background(), "image-a", VerifyTask{Request: Request{RequestID: validRequestID}})
	if !errors.Is(err, ErrEnvMismatch) {
		t.Fatalf("err = %v, want ErrEnvMismatch", err)
	}
}

// Exit 1 is a failed check, which is still a verdict and must be read; exit 3
// is a usage error, which is this node's own bug and must not be read as one.
func TestCheckerSeparatesAFailedCheckFromAUsageError(t *testing.T) {
	verdict := fmt.Sprintf(`{"label":"t","request_id":"%s","vote":"FAIL","kind":"steps","sampled":[3,27],"replay":{"3":true,"27":false}}`, validRequestID)
	checker := fakeChecker(t, `echo 'loading weights'
echo '`+verdict+`'
exit 1`)
	result, err := checker.Verify(context.Background(), "image-a", VerifyTask{Request: Request{RequestID: validRequestID}})
	if err != nil {
		t.Fatalf("a failed check is still a verdict: %v", err)
	}
	if result.Vote != "FAIL" || result.Kind != "steps" {
		t.Fatalf("verdict = %+v", result)
	}

	usage := fakeChecker(t, `echo 'usage: ivc verify'; exit 3`)
	if _, err := usage.Verify(context.Background(), "image-a", VerifyTask{Request: Request{RequestID: validRequestID}}); err == nil || errors.Is(err, ErrEnvMismatch) {
		t.Fatalf("a usage error must not be read as a verdict or an environment mismatch, got %v", err)
	}
}

// The checker answers per task; a verdict for another request would make this
// node reveal a vote it never computed.
func TestCheckerRefusesAVerdictForAnotherRequest(t *testing.T) {
	other := "ab" + validRequestID[2:]
	checker := fakeChecker(t, `echo '{"request_id":"`+other+`","vote":"PASS","kind":null}'`)
	if _, err := checker.Verify(context.Background(), "image-a", VerifyTask{Request: Request{RequestID: validRequestID}}); err == nil {
		t.Fatal("a verdict for another request was accepted")
	}
}

// A PASS carries a null kind, which has to decode to the empty string the
// verdict table expects.
func TestCheckerReadsAPassWithANullKind(t *testing.T) {
	checker := fakeChecker(t, `echo '{"request_id":"`+validRequestID+`","vote":"PASS","kind":null,"sampled":[3,27],"replay":{"3":true,"27":true}}'`)
	result, err := checker.Verify(context.Background(), "image-a", VerifyTask{Request: Request{RequestID: validRequestID}})
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := ClassifyVerdict(result.Vote, result.Kind)
	if err != nil || outcome != Passed {
		t.Fatalf("outcome = %v, %v", outcome, err)
	}
}

// Generate writes the batch file the checker reads and takes the commitment
// from the --out file, not from stdout, because stdout carries progress.
func TestCheckerGenerateReadsTheCommitmentFile(t *testing.T) {
	checker := fakeChecker(t, `
out=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--out" ]; then out="$arg"; fi
  prev="$arg"
done
echo 'generating'
cat > "$out" <<JSON
[{"request_id":"`+validRequestID+`","root":"`+hexRepeat("11")+`","commit":"/tmp/c.json","opening":"/tmp/c.ivo","delivered":"/tmp/c.png","opening_bytes":4096,"opening_sha256":"`+hexRepeat("22")+`"}]
JSON
`)
	got, err := checker.Generate(context.Background(), "image-a", []Request{{RequestID: validRequestID}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Root != hexRepeat("11") || got[0].OpeningBytes != 4096 {
		t.Fatalf("commitment = %+v", got)
	}
	// The batch file is what the checker is actually given; a request that did
	// not reach it would be generated with other parameters than the order's.
	batch, err := os.ReadFile(filepath.Join(checker.WorkDir, "batches-"+validRequestID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var batches [][]Request
	if err := json.Unmarshal(batch, &batches); err != nil {
		t.Fatal(err)
	}
	if len(batches) != 1 || len(batches[0]) != 1 || batches[0][0].RequestID != validRequestID {
		t.Fatalf("batch file = %s", batch)
	}
}

// A commitment without a usable root or opening cannot be delivered: the
// receipt would name a root nothing opens, and the Worker would be timed out
// once the task was sampled.
func TestCheckerRefusesAnUnusableCommitment(t *testing.T) {
	for name, row := range map[string]string{
		"short root":     `{"request_id":"` + validRequestID + `","root":"11","opening_bytes":1,"opening_sha256":"` + hexRepeat("22") + `"}`,
		"no opening":     `{"request_id":"` + validRequestID + `","root":"` + hexRepeat("11") + `","opening_bytes":0,"opening_sha256":"` + hexRepeat("22") + `"}`,
		"upper root":     `{"request_id":"` + validRequestID + `","root":"` + hexRepeat("AB") + `","opening_bytes":1,"opening_sha256":"` + hexRepeat("22") + `"}`,
		"no opening sha": `{"request_id":"` + validRequestID + `","root":"` + hexRepeat("11") + `","opening_bytes":1,"opening_sha256":""}`,
	} {
		checker := fakeChecker(t, `
out=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--out" ]; then out="$arg"; fi
  prev="$arg"
done
echo '[`+row+`]' > "$out"
`)
		if _, err := checker.Generate(context.Background(), "image-a", []Request{{RequestID: validRequestID}}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

const validRequestID = "1111111111111111111111111111111111111111111111111111111111111111"

func hexRepeat(pair string) string {
	out := ""
	for i := 0; i < 32; i++ {
		out += pair
	}
	return out
}

func mustHash32(t *testing.T, text string) [32]byte {
	t.Helper()
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != 32 {
		t.Fatalf("%q is not 32 bytes of hex: %v", text, err)
	}
	var out [32]byte
	copy(out[:], raw)
	return out
}

func TestDecodeVerdictReadsALineOrAnArray(t *testing.T) {
	line := []byte("loading\n{\"request_id\":\"ab\",\"vote\":\"PASS\",\"kind\":null}\n")
	array := []byte("loading\n[\n {\n  \"label\": null,\n  \"request_id\": \"ab\",\n  \"vote\": \"FAIL\",\n  \"kind\": \"audio\",\n  \"reason\": \"x\"\n }\n]\n")
	oneLine := []byte("[{\"request_id\":\"ab\",\"vote\":\"PASS\",\"kind\":null}]\n")
	for name, c := range map[string]struct {
		out  []byte
		vote string
	}{"line": {line, "PASS"}, "array": {array, "FAIL"}, "one-line array": {oneLine, "PASS"}} {
		got, err := decodeVerdict(c.out)
		if err != nil || got.RequestID != "ab" || got.Vote != c.vote {
			t.Fatalf("%s: %+v, %v", name, got, err)
		}
	}
	for _, bad := range []string{"", "nothing\n", "[]\n", "[{\"request_id\":\"a\"},{\"request_id\":\"b\"}]\n"} {
		if got, err := decodeVerdict([]byte(bad)); err == nil && got.RequestID != "" {
			t.Fatalf("%q decoded to %+v", bad, got)
		}
	}
}

// A checker run under a deadline is told the deadline (CORTEX_CHECKER_DEADLINE_UNIX) and, when it passes, killed
// with its whole process group: a wrapper waiting on a GPU lock, or the checker it started, must not outlive the
// round, keep the lock or hold Cortex in Wait on its output pipe. A killed run is an error, never a verdict.
func TestCheckerDeadlineKillsTheProcessGroup(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	envFile := filepath.Join(t.TempDir(), "deadline")
	checker := fakeChecker(t, `echo "$CORTEX_CHECKER_DEADLINE_UNIX" > `+envFile+`
sleep 60 &
echo $! > `+pidFile+`
wait
echo '{"request_id":"`+validRequestID+`","vote":"PASS","kind":null}'`)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	started := time.Now()
	_, err := checker.Verify(ctx, "image-a", VerifyTask{Request: Request{RequestID: validRequestID}})
	if err == nil {
		t.Fatal("a killed checker run returned a verdict")
	}
	if took := time.Since(started); took > 12*time.Second {
		t.Fatalf("the run outlived its deadline by %v: the process group was not killed", took)
	}
	deadline, _ := ctx.Deadline()
	if raw, rerr := os.ReadFile(envFile); rerr != nil || strings.TrimSpace(string(raw)) != strconv.FormatInt(deadline.Unix(), 10) {
		t.Fatalf("the checker saw deadline %q (%v), want %d", raw, rerr, deadline.Unix())
	}
	raw, rerr := os.ReadFile(pidFile)
	if rerr != nil {
		t.Fatal(rerr)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	for i := 0; i < 50; i++ {
		if !processAlive(pid) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("the checker's child %d survived the deadline", pid)
}

// TestDecideVerifiesRegistrationHashAndExportsCLIEnvPins verifies F-3 / H-2:
// Decide verifies on-chain registration_hash == "0x" + recomputed_local_entry_model_id,
// fails closed with ErrRegistrationNotHeld on mismatch, and passes
// CORTEX_EXPECTED_REGISTRATION_HASH and CORTEX_EXPECTED_REGISTRY_SHA256 to the checker CLI.
func TestDecideVerifiesRegistrationHashAndExportsCLIEnvPins(t *testing.T) {
	rawReg := []byte(`{
  "format": "ivc-registry-1",
  "env_class_id": "` + strings.Repeat("12", 32) + `",
  "models": {
    "image-a": {
      "kind": "image",
      "calls_per_step": 2,
      "guidance_milli_min": 5000,
      "guidance_milli_max": 10000,
      "specs": [{"width": 1024, "height": 1024, "frames": null, "steps": 30, "batch_cap": 1, "work_units": 100}]
    }
  }
}`)
	registry, err := ParseRegistry(rawReg)
	if err != nil {
		t.Fatal(err)
	}
	entryModelID, err := ModelID(registry.EnvClassID, registry.Models["image-a"])
	if err != nil {
		t.Fatal(err)
	}

	envDump := filepath.Join(t.TempDir(), "pinned.env")
	checker := fakeChecker(t, `printf '%s|%s\n' "$CORTEX_EXPECTED_REGISTRATION_HASH" "$CORTEX_EXPECTED_REGISTRY_SHA256" > `+envDump+`
echo '{"request_id":"`+validRequestID+`","vote":"PASS","kind":null,"sampled":[3,27],"replay":{"3":true,"27":true}}'`)
	checker.RegistrySHA256 = registry.SHA256

	inBytes := []byte(`{"prompt":"a cat","negative_prompt":"","seed":"42","guidance_milli":7500}`)
	opBytes := []byte("verified-opening")
	outBytes := []byte("verified-output")
	task := PanelTask{
		TaskID:           validRequestID,
		RegistrationHash: entryModelID,
		WorkUnits:        100,
		TaskType:         ImageGeneration,
		Positions:        [2]uint64{3, 12},
		InputHash:        sha256.Sum256(inBytes),
		OpeningHash:      sha256.Sum256(opBytes),
		OpeningSizeBytes: uint64(len(opBytes)),
		OutputHash:       sha256.Sum256(outBytes),
	}

	// 1. Mismatched registration_hash fails closed with ErrRegistrationNotHeld without running checker!
	badTask := task
	badTask.RegistrationHash = "0x" + strings.Repeat("ee", 32)
	if _, err := Decide(context.Background(), badTask, registry, fakeMaterial{input: inBytes, opening: opBytes, delivered: outBytes}, fileStore{t.TempDir()}, checker); !errors.Is(err, ErrRegistrationNotHeld) {
		t.Fatalf("expected ErrRegistrationNotHeld on mismatched registration_hash, got %v", err)
	}
	if _, statErr := os.Stat(envDump); !os.IsNotExist(statErr) {
		t.Fatal("checker subprocess must not run when registration_hash mismatches")
	}

	// 2. Valid registration_hash passes and exports CORTEX_EXPECTED_REGISTRATION_HASH=0x<entry_model_id>
	// and CORTEX_EXPECTED_REGISTRY_SHA256=<reg_sha256> to the subprocess!
	vote, err := Decide(context.Background(), task, registry, fakeMaterial{input: inBytes, opening: opBytes, delivered: outBytes}, fileStore{t.TempDir()}, checker)
	if err != nil || vote.Verdict != Passed {
		t.Fatalf("Decide valid registration_hash: vote=%+v err=%v", vote, err)
	}
	gotEnvRaw, err := os.ReadFile(envDump)
	if err != nil {
		t.Fatal(err)
	}
	wantEnv := "0x" + entryModelID + "|" + registry.SHA256
	if strings.TrimSpace(string(gotEnvRaw)) != wantEnv {
		t.Fatalf("subprocess pinning env = %q, want %q", strings.TrimSpace(string(gotEnvRaw)), wantEnv)
	}
}
