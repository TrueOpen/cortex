package imgvid

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Checker runs the step checker, `ivc`, as a child process. Cortex never
// replays a denoiser itself: the checker owns the environment class, the
// weights and the arithmetic, and Cortex owns what the chain sees. Keeping the
// boundary at the process means a checker upgrade does not rebuild the node,
// and that the node cannot accidentally vote on a model it does not run.
//
//	ivc worker --reg R --model M --batches B.json --store DIR --out O.json
//	ivc proof  --commit C.json
//	ivc verify --reg R --model M --tasks T.json --out V.json
//
// Exit codes: 0 ok, 1 a check failed (still a verdict), 2 environment
// mismatch, 3 usage.
type Checker struct {
	// Program and Prefix name the checker: typically "ivc", or "python3" with
	// Prefix {"-m", "ivc"} when it is run from a source tree.
	Program string
	Prefix  []string
	// RegistryDir is the checker's registration directory, the --reg argument.
	RegistryDir string
	// WorkDir holds the per-request stores and the command files. It is the
	// Worker's durable evidence until an audit ends, so it is never a temp dir
	// the operating system may clear.
	WorkDir string
	// VoiceRefDir, when set, is forwarded to the checker subprocess as
	// TRUEOPEN_VOICE_REF_DIR so MM7 speech verifiers locate preset voice references.
	VoiceRefDir string
	// RegistrySHA256, when set, is forwarded to the checker subprocess as
	// CORTEX_EXPECTED_REGISTRY_SHA256 so the CLI enforces end-to-end registry pinning (F-3 / H-2).
	RegistrySHA256 string
	// Estimate is how long one run takes for an order's W, which a panel
	// member keeps back from the fetch of the material and checks against the
	// commit phase before it raises its hand. Zero fields take the defaults.
	Estimate CheckEstimate
	// Run executes the checker. Tests replace it; it is never nil in
	// production because New fills it in.
	Run func(ctx context.Context, program string, args []string) (stdout []byte, exitCode int, err error)
}

// NewChecker returns a Checker that runs the program as a child process.
func NewChecker(program string, prefix []string, registryDir, workDir string) *Checker {
	return &Checker{Program: program, Prefix: prefix, RegistryDir: registryDir, WorkDir: workDir, Run: runProcess}
}

// IsMM7 reports whether the checker command invokes an MM7 or embedded P1 CLI
// (rather than Video ivcw or legacy ivc).
func (c *Checker) IsMM7() bool {
	if c == nil {
		return false
	}
	for _, s := range append([]string{c.Program}, c.Prefix...) {
		lower := strings.ToLower(s)
		if strings.Contains(lower, "mm7_v1_cli") ||
			strings.Contains(lower, "ivc_audio.mm7") ||
			strings.Contains(lower, "embedded_verify_cli") {
			return true
		}
	}
	return false
}

// DeadlineEnv is the environment variable a checker run is given when its
// context has a deadline: the Unix time in seconds by which it is killed. A
// wrapper that waits for a shared GPU lock can bound its wait with it (flock
// -w) and exit instead of starting work that cannot finish in time.
const DeadlineEnv = "CORTEX_CHECKER_DEADLINE_UNIX"

// CASDirEnv is the environment variable pointing ivc_audio CLI/Verify at a
// task-isolated decrypted MediaCAS spool directory.
const CASDirEnv = "TRUEOPEN_CAS_DIR"

// VoiceRefDirEnv is the environment variable pointing MM7 speech verifiers at
// the local preset voice reference directory.
const VoiceRefDirEnv = "TRUEOPEN_VOICE_REF_DIR"

// ExpectedRegistrationHashEnv and ExpectedRegistrySHA256Env pin the on-chain
// registration_hash (0x<entry_model_id>) and pinned registry.json SHA-256 across
// the checker subprocess boundary (F-3 / H-2).
const (
	ExpectedRegistrationHashEnv = "CORTEX_EXPECTED_REGISTRATION_HASH"
	ExpectedRegistrySHA256Env   = "CORTEX_EXPECTED_REGISTRY_SHA256"
)

type checkerEnvKey struct{}

func withCheckerEnv(ctx context.Context, kv ...string) context.Context {
	if len(kv) == 0 {
		return ctx
	}
	prev, _ := ctx.Value(checkerEnvKey{}).([]string)
	merged := append(append([]string(nil), prev...), kv...)
	return context.WithValue(ctx, checkerEnvKey{}, merged)
}

// checkerWaitDelay bounds how long Wait keeps reading the output of a
// checker whose process group was killed.
const checkerWaitDelay = 10 * time.Second

func runProcess(ctx context.Context, program string, args []string) ([]byte, int, error) {
	cmd := exec.CommandContext(ctx, program, args...)
	killProcessGroup(cmd)
	cmd.WaitDelay = checkerWaitDelay
	extraEnv, _ := ctx.Value(checkerEnvKey{}).([]string)
	deadline, hasDeadline := ctx.Deadline()
	if hasDeadline || len(extraEnv) > 0 {
		env := append([]string(nil), os.Environ()...)
		if hasDeadline {
			env = append(env, DeadlineEnv+"="+strconv.FormatInt(deadline.Unix(), 10))
		}
		env = append(env, extraEnv...)
		cmd.Env = env
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctxErr := ctx.Err(); err != nil && ctxErr != nil {
		// Killed for the deadline or a shutdown: whatever it printed is not a
		// verdict, whatever its exit status.
		return nil, -1, fmt.Errorf("run %s: %w (stderr: %s)", program, ctxErr, trim(stderr.String()))
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		// A non-zero exit is part of the protocol, not a failure to run: the
		// output still carries the verdict.
		return stdout.Bytes(), exit.ExitCode(), nil
	}
	if err != nil {
		return stdout.Bytes(), -1, fmt.Errorf("run %s: %w (stderr: %s)", program, err, trim(stderr.String()))
	}
	return stdout.Bytes(), 0, nil
}

func trim(s string) string {
	if len(s) > 500 {
		return s[:500] + "..."
	}
	return s
}

// Commitment is what the checker produced for one generated request.
type Commitment struct {
	RequestID string `json:"request_id"`
	// Root is the anchor root the receipt commits to, 64 lowercase hex.
	Root string `json:"root"`
	// Commit, Opening and Delivered are paths in the store. The opening is
	// uploaded only if the task is sampled; the delivered file goes to the
	// Builders at once.
	Commit    string `json:"commit"`
	Opening   string `json:"opening"`
	Delivered string `json:"delivered"`

	OpeningBytes  uint64 `json:"opening_bytes"`
	OpeningSHA256 string `json:"opening_sha256"`
}

// Generate runs one batch of requests of one registered spec and returns the
// commitment of each. The requests must share a spec: the checker commits to a
// batch position, and a request generated at another batch size has another
// root.
func (c *Checker) Generate(ctx context.Context, model string, requests []Request) ([]Commitment, error) {
	if len(requests) == 0 {
		return nil, errors.New("no requests to generate")
	}
	store := filepath.Join(c.WorkDir, "store")
	if err := os.MkdirAll(store, 0o755); err != nil {
		return nil, err
	}
	batches, err := c.writeJSON("batches-"+requests[0].RequestID+".json", [][]Request{requests})
	if err != nil {
		return nil, err
	}
	out := filepath.Join(c.WorkDir, "commit-"+requests[0].RequestID+".json")
	if _, err := c.run(ctx, "worker", "--reg", c.RegistryDir, "--model", model,
		"--batches", batches, "--store", store, "--out", out); err != nil {
		return nil, err
	}
	var commitments []Commitment
	if err := readJSON(out, &commitments); err != nil {
		return nil, err
	}
	if len(commitments) != len(requests) {
		return nil, fmt.Errorf("the checker committed to %d of %d requests", len(commitments), len(requests))
	}
	for _, commitment := range commitments {
		if !isLowerHex(commitment.Root) || len(commitment.Root) != 64 {
			return nil, fmt.Errorf("request %s has root %q, want 64 lowercase hex characters", commitment.RequestID, commitment.Root)
		}
		if !isLowerHex(commitment.OpeningSHA256) || len(commitment.OpeningSHA256) != 64 || commitment.OpeningBytes == 0 {
			return nil, fmt.Errorf("request %s has no usable opening", commitment.RequestID)
		}
	}
	return commitments, nil
}

// FilePath is the audit path of the delivered file's leaf, which the Worker
// sends with the file so a Task Builder can link it to the receipt's anchor
// root (§4.4). The path is checked against the root here rather than trusted:
// a Builder that refuses it fails the whole delivery, so it is better caught
// before the upload.
func (c *Checker) FilePath(ctx context.Context, commitment Commitment, file []byte, entry Entry, request Request) ([][32]byte, error) {
	stdout, err := c.run(ctx, "proof", "--commit", commitment.Commit)
	if err != nil {
		return nil, err
	}
	var answer struct {
		RequestID string   `json:"request_id"`
		Root      string   `json:"root"`
		NLeaves   uint64   `json:"n_leaves"`
		Index     uint64   `json:"index"`
		Path      []string `json:"path"`
	}
	if err := json.Unmarshal(lastJSONLine(stdout), &answer); err != nil {
		return nil, fmt.Errorf("decode the checker's file proof: %w", err)
	}
	if answer.Root != commitment.Root || answer.RequestID != commitment.RequestID {
		return nil, fmt.Errorf("the file proof is for request %s root %s, not %s %s",
			answer.RequestID, answer.Root, commitment.RequestID, commitment.Root)
	}
	path := make([][32]byte, 0, len(answer.Path))
	for _, sibling := range answer.Path {
		raw, err := hex.DecodeString(sibling)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("file proof sibling %q is not 32 bytes of hex", sibling)
		}
		var node [32]byte
		copy(node[:], raw)
		path = append(path, node)
	}
	if request.RequestID != commitment.RequestID {
		return nil, fmt.Errorf("the commitment is for request %s, not %s", commitment.RequestID, request.RequestID)
	}
	root, leaves, err := entry.FileRoot(request, file, path)
	if err != nil {
		return nil, err
	}
	if answer.NLeaves != leaves || answer.Index != leaves-1 {
		return nil, fmt.Errorf("the file proof places leaf %d of %d, the contract places %d of %d", answer.Index, answer.NLeaves, leaves-1, leaves)
	}
	if hex.EncodeToString(root[:]) != commitment.Root {
		return nil, fmt.Errorf("the file proof rebuilds %x, not the committed root %s", root, commitment.Root)
	}
	return path, nil
}

// VerifyTask is one row of the checker's --tasks file. The paths are the
// member's own copies, already checked against the chain's hashes; an opening
// the member could not fetch is left empty, which the checker reads as
// ABSTAIN/opening_unavailable rather than as a Worker failure.
type VerifyTask struct {
	Request        Request   `json:"request"`
	Root           string    `json:"root"`
	InputFile      string    `json:"input_file,omitempty"`
	InputSHA       string    `json:"input_sha,omitempty"`
	OrderLoras     []LoraRef `json:"order_loras"`
	Opening        string    `json:"opening,omitempty"`
	OpeningSHA     string    `json:"opening_sha,omitempty"`
	Delivered      string    `json:"delivered,omitempty"`
	ReceiptFileSHA string    `json:"receipt_file_sha,omitempty"`
	Steps          []uint64  `json:"steps"`
	Positions      []uint64  `json:"positions,omitempty"`
	Label          string    `json:"label,omitempty"`
	// LoraDir is the member's directory holding every LoRA file the request
	// names as <sha256>.safetensors, each already checked against its name
	// (wire ANCHOR_DIFFUSION_LORA_V1 section 5.4); empty for a request without
	// LoRAs. A file missing there is the checker's ABSTAIN
	// opening_unavailable, a file breaking the format its
	// request_not_registered.
	LoraDir string `json:"lora_dir,omitempty"`
	// CASDir is the task-isolated local MediaCAS spool directory holding
	// decrypted cas/voice/<sha256> or cas/audio-in/<sha256> payloads for
	// ivc_audio verification, wiped and unlinked once Verify completes.
	CASDir string `json:"cas_dir,omitempty"`
	// ExpectedRegistrationHash ("0x" + 64-hex recomputed entry model id) and
	// ExpectedRegistrySHA256 (64-hex SHA-256 of registry.json) are forwarded via
	// subprocess environment variables to enforce end-to-end registry pinning (F-3 / H-2).
	ExpectedRegistrationHash string `json:"-"`
	ExpectedRegistrySHA256   string `json:"-"`
}

// VerifyResult is one row of the checker's verdict output.
type VerifyResult struct {
	Label     string `json:"label"`
	RequestID string `json:"request_id"`
	Vote      string `json:"vote"`
	// Kind is null for a PASS, which decodes to the empty string.
	Kind    string   `json:"kind"`
	Reason  string   `json:"reason"`
	Sampled []uint64 `json:"sampled"`
	// Replay maps a sampled step, as a decimal string, to whether the member's
	// own recomputation matched the commitment. A step the member never
	// reached is absent, which is not the same as false.
	Replay map[string]bool `json:"replay"`
}

// Verify runs the checker over one task and returns its verdict. An
// environment mismatch is reported as ErrEnvMismatch: the checker refuses at
// start-up, before it looks at any task, and the node must stop raising its
// hand for the model rather than treat it as a verdict.
func (c *Checker) Verify(ctx context.Context, model string, task VerifyTask) (VerifyResult, error) {
	if task.OrderLoras == nil {
		if len(task.Request.Loras) > 0 {
			task.OrderLoras = append([]LoraRef{}, task.Request.Loras...)
		} else {
			task.OrderLoras = []LoraRef{}
		}
	}
	if task.CASDir != "" {
		ctx = withCheckerEnv(ctx, CASDirEnv+"="+task.CASDir)
	}
	if c.VoiceRefDir != "" {
		ctx = withCheckerEnv(ctx, VoiceRefDirEnv+"="+c.VoiceRefDir)
	}
	if expReg := strings.TrimSpace(task.ExpectedRegistrationHash); expReg != "" {
		if !strings.HasPrefix(expReg, "0x") && !strings.HasPrefix(expReg, "0X") {
			expReg = "0x" + strings.ToLower(expReg)
		} else {
			expReg = "0x" + strings.ToLower(expReg[2:])
		}
		ctx = withCheckerEnv(ctx, ExpectedRegistrationHashEnv+"="+expReg)
	}
	regSHA := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(c.RegistrySHA256), "0x"))
	if regSHA == "" {
		regSHA = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(task.ExpectedRegistrySHA256), "0x"))
	}
	if regSHA != "" {
		ctx = withCheckerEnv(ctx, ExpectedRegistrySHA256Env+"="+regSHA)
	}
	tasks, err := c.writeJSON("tasks-"+task.Request.RequestID+".json", []VerifyTask{task})
	if err != nil {
		return VerifyResult{}, err
	}
	out := filepath.Join(c.WorkDir, "verdict-"+task.Request.RequestID+".json")
	stdout, err := c.run(ctx, "verify", "--reg", c.RegistryDir, "--model", model, "--tasks", tasks, "--out", out)
	if err != nil {
		return VerifyResult{}, err
	}
	result, err := decodeVerdict(stdout)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("decode the checker's verdict: %w", err)
	}
	if result.RequestID != task.Request.RequestID {
		return VerifyResult{}, fmt.Errorf("the checker answered for request %q, not %q", result.RequestID, task.Request.RequestID)
	}
	return result, nil
}

// decodeVerdict reads the verdict of the one task a verify run was given. The
// image and video checker prints one JSON object per task on its own line, so
// the last line is the answer; a checker that prints its rows as one JSON
// array instead (over several lines or one) is read as that array's only row.
func decodeVerdict(stdout []byte) (VerifyResult, error) {
	var result VerifyResult
	lineErr := json.Unmarshal(lastJSONLine(stdout), &result)
	if lineErr == nil {
		return result, nil
	}
	if start := bytes.LastIndex(stdout, []byte("\n[")); start >= 0 || bytes.HasPrefix(bytes.TrimSpace(stdout), []byte("[")) {
		var rows []VerifyResult
		if json.Unmarshal(bytes.TrimSpace(stdout[start+1:]), &rows) == nil && len(rows) == 1 {
			return rows[0], nil
		}
	}
	return VerifyResult{}, lineErr
}

// run invokes one subcommand. Exit code 2 is the start-up environment
// mismatch; 3 is a usage error, which is this node's own bug rather than a
// verdict.
func (c *Checker) run(ctx context.Context, subcommand string, args ...string) ([]byte, error) {
	full := append(append([]string{}, c.Prefix...), subcommand)
	full = append(full, args...)
	stdout, code, err := c.Run(ctx, c.Program, full)
	if err != nil {
		return nil, err
	}
	switch code {
	case 0, 1: // 1 is a failed check, which is still a verdict
		return stdout, nil
	case 2:
		return nil, ErrEnvMismatch
	default:
		return nil, fmt.Errorf("the checker exited %d for %s: %s", code, subcommand, trim(string(lastJSONLine(stdout))))
	}
}

func (c *Checker) writeJSON(name string, value any) (string, error) {
	if err := os.MkdirAll(c.WorkDir, 0o755); err != nil {
		return "", err
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	path := filepath.Join(c.WorkDir, name)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func readJSON(path string, into any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}

// lastJSONLine takes the final non-empty line of the checker's stdout. The
// checker prints one line per task as it goes and may print progress before
// them, so the last line is the answer.
func lastJSONLine(stdout []byte) []byte {
	var last []byte
	scanner := bufio.NewScanner(bytes.NewReader(stdout))
	scanner.Buffer(make([]byte, 0, 64*1024), 8<<20)
	for scanner.Scan() {
		if line := bytes.TrimSpace(scanner.Bytes()); len(line) > 0 {
			last = append(last[:0], line...)
		}
	}
	if last == nil {
		return []byte("null")
	}
	return last
}

// decimal renders a raw position the way the checker and the chain write one.
func decimal(value uint64) string { return strconv.FormatUint(value, 10) }
