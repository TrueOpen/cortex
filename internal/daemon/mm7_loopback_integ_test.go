package daemon

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/v1verify"
	"github.com/TrueOpen/cortex/internal/worker"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

const testMM7LoopbackSecret = "mm7-loopback-shared-secret-2026-md"

type mm7FakeV1Chain struct {
	mu     sync.Mutex
	height uint64
	views  map[string]*taskv1.V1AuditMaterialViewV1
}

func newMM7FakeV1Chain() *mm7FakeV1Chain {
	return &mm7FakeV1Chain{
		height: 100,
		views:  map[string]*taskv1.V1AuditMaterialViewV1{},
	}
}

func (c *mm7FakeV1Chain) AnchorAudit(context.Context, string) (*taskv1.AnchorAuditState, error) {
	return nil, chainclient.ErrNotFound
}

func (c *mm7FakeV1Chain) CommittedHeight(context.Context) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.height, nil
}

func (c *mm7FakeV1Chain) V1AuditMaterial(_ context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.views[hex.EncodeToString(taskID)]
	if !ok {
		return nil, chainclient.ErrNotFound
	}
	return v, nil
}

func (c *mm7FakeV1Chain) setView(taskIDHex string, view *taskv1.V1AuditMaterialViewV1) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.views[strings.ToLower(taskIDHex)] = view
}

type mm7StaticProfileReader struct {
	profiles map[string]chainclient.CurrentModelProfileSnapshot
}

func (r mm7StaticProfileReader) CurrentModelProfile(_ context.Context, modelID, _ string) (chainclient.CurrentModelProfileSnapshot, error) {
	p, ok := r.profiles[strings.ToLower(modelID)]
	if !ok {
		return chainclient.CurrentModelProfileSnapshot{}, fmt.Errorf("unknown model %s", modelID)
	}
	return p, nil
}

func locateMM7PythonAndSrc(t *testing.T) (pythonBin, workerSrc string) {
	t.Helper()
	requireReal := os.Getenv("MM7_REQUIRE_REAL_WORKER") == "1"

	pyCandidates := []string{
		os.Getenv("MM7_WORKER_PYTHON"),
		"/root/work/mm7_r3_worker/venv/bin/python",
		"python3",
	}
	srcCandidates := []string{
		os.Getenv("MM7_WORKER_SRC"),
		"/root/work/mm7_r3_md/v1-mm7-worker-ro/src",
		"/root/work/mm7_r3_worker/src",
	}
	for _, s := range srcCandidates {
		if s == "" {
			continue
		}
		if info, err := os.Stat(filepath.Join(s, "common", "ivc_stage_api.py")); err == nil && info.Mode().IsRegular() {
			workerSrc = s
			break
		}
	}
	for _, p := range pyCandidates {
		if p == "" {
			continue
		}
		path, err := exec.LookPath(p)
		if err != nil {
			continue
		}
		cmd := exec.Command(path, "-c", "import fastapi, uvicorn, PIL, yaml; print('OK')")
		if out, err := cmd.CombinedOutput(); err == nil && strings.Contains(string(out), "OK") {
			pythonBin = path
			break
		}
	}
	if pythonBin == "" || workerSrc == "" {
		if requireReal {
			t.Fatalf("MM7_REQUIRE_REAL_WORKER=1 but pythonBin=%q workerSrc=%q not available", pythonBin, workerSrc)
		}
		t.Skipf("skipping cross-process Python FastAPI loopback test (python=%q workerSrc=%q)", pythonBin, workerSrc)
	}
	return pythonBin, workerSrc
}

func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// buildCanonicalRGB8PNG constructs a minimal valid canonical 8-bit RGB PNG (IHDR, IDAT, IEND only)
// accepted by both imgvid.CheckReferencePNG and PIL.Image.open.
func buildCanonicalRGB8PNG(width, height uint32) []byte {
	var out bytes.Buffer
	out.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	writeChunk := func(typ string, data []byte) {
		_ = binary.Write(&out, binary.BigEndian, uint32(len(data)))
		out.WriteString(typ)
		out.Write(data)
		crc := crc32.NewIEEE()
		crc.Write([]byte(typ))
		crc.Write(data)
		_ = binary.Write(&out, binary.BigEndian, crc.Sum32())
	}
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:4], width)
	binary.BigEndian.PutUint32(ihdr[4:8], height)
	ihdr[8] = 8 // bit depth
	ihdr[9] = 2 // RGB8
	writeChunk("IHDR", ihdr)

	rowLen := 1 + int(width)*3
	raw := make([]byte, int(height)*rowLen)
	for y := 0; y < int(height); y++ {
		for x := 0; x < int(width); x++ {
			off := y*rowLen + 1 + x*3
			raw[off] = byte((x * 7) & 0xff)
			raw[off+1] = byte((y * 11) & 0xff)
			raw[off+2] = 0x5a
		}
	}
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	writeChunk("IDAT", zbuf.Bytes())
	writeChunk("IEND", nil)
	return out.Bytes()
}

func buildValidSafetensorsLoRA() ([]byte, string) {
	header := []byte(`{"lora_unet.down.weight":{"dtype":"F32","shape":[2,2],"data_offsets":[0,16]}}`)
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint64(len(header)))
	buf.Write(header)
	buf.Write(make([]byte, 16))
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

const mm7WorkerRunnerPy = `import hashlib
import os
import sys
import threading
from pathlib import Path
from typing import Iterator

import uvicorn
from PIL import Image

from common.audio_stream import AudioChunk
from common.auth import BearerAuthVerifier
from common.config import CardConfig, ModelEntry, WorkerConfig
from common.ivc_loopback import current_ivc_order_context
from common.logging import configure_logging
from common.lora_registry import LoraRegistry
from common.supervisor import WorkerSupervisor
from image_worker.app import create_image_app
from image_worker.contracts import ImageGenerationParams
from image_worker.ivc_hooks import DenoiserStepRecord, ImageCommitmentTrace, attach_image_trace_to_order_context
from tts_cpu_worker.server import TtsEngineRegistry, create_tts_app


def deterministic_step_sha(model_id: str, prompt: str, seed: int, call_idx: int, tamper_step: int) -> str:
    tag = f"mm7-step:{model_id}:{prompt}:{seed}:{call_idx}"
    if tamper_step >= 0 and call_idx == tamper_step:
        tag += ":TAMPERED"
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


class DeterministicIVCImagePipeline:
    def __init__(self, model_id: str, tamper_prompt_token: str = "TAMPER_STEP_1") -> None:
        self.model_id = model_id
        self.supports_edits = True
        self.supports_face_detailer = True
        self.supports_loras = True
        self.default_steps = 4
        self.max_steps = 50
        self.default_width = 256
        self.default_height = 256
        self._tamper_token = tamper_prompt_token

    def generate(self, params: ImageGenerationParams, cancel_event: threading.Event) -> list[Image.Image]:
        seed_val = 0 if params.seed is None else int(params.seed)
        order_ctx = current_ivc_order_context()
        tamper_step = 1 if self._tamper_token in params.prompt else -1
        if order_ctx is not None and order_ctx.capture_commitment:
            trace = ImageCommitmentTrace(model_id=self.model_id, seed=order_ctx.seed)
            for idx in range(params.steps):
                step_sha = deterministic_step_sha(
                    self.model_id,
                    params.prompt,
                    order_ctx.seed,
                    idx,
                    tamper_step,
                )
                trace.steps.append(
                    DenoiserStepRecord(
                        call_idx=idx,
                        batch_size=1,
                        shape=(1, 4, params.height // 8, params.width // 8),
                        dtype="torch.bfloat16",
                        output_sha256=step_sha,
                        stage="main_den",
                    )
                )
            attach_image_trace_to_order_context(order_ctx, trace)

        digest = hashlib.sha256(
            f"{self.model_id}:{params.mode}:{params.prompt}:{seed_val}:{params.width}x{params.height}:{len(params.resolved_loras)}".encode("utf-8")
        ).digest()
        img = Image.new("RGB", (params.width, params.height), (digest[0], digest[1], digest[2]))
        return [img]

    def close(self) -> None:
        return None


class DeterministicIVCTtsEngine:
    def __init__(self, model_id: str = "fish-speech-1.5") -> None:
        self.model_id = model_id
        self.sample_rate = 24000

    def synthesize_stream(
        self,
        text: str,
        voice: str,
        speed: float,
        cancel_event: threading.Event,
    ) -> Iterator[AudioChunk]:
        order_ctx = current_ivc_order_context()
        seed_val = order_ctx.seed if order_ctx is not None else 0
        # 0.25s = 6000 mono PCM16 samples at 24 kHz.
        n_samples = 6000
        h = hashlib.sha256(f"fish-speech-1.5:{text}:{voice}:{seed_val}".encode("utf-8")).digest()
        frame = bytearray(n_samples * 2)
        for i in range(n_samples):
            val = ((h[i % 32] << 5) - 4096 + (i % 97)) & 0xFFFF
            frame[2 * i] = val & 0xFF
            frame[2 * i + 1] = (val >> 8) & 0xFF
        pcm = bytes(frame)
        clause_tok_sha = hashlib.sha256(f"clause:{text}:{voice}:{seed_val}".encode("utf-8")).hexdigest()
        if "TAMPER_AUDIO_CLAUSE" in text:
            clause_tok_sha = hashlib.sha256(b"forged-semantic-tokens").hexdigest()
        if order_ctx is not None and order_ctx.capture_commitment:
            order_ctx.record_pcm_chunk(pcm)
            order_ctx.clauses.append(
                {
                    "clause_idx": 0,
                    "semantic_tokens_sha256": clause_tok_sha,
                    "pcm_samples": n_samples,
                }
            )
        yield AudioChunk(samples=pcm, sample_rate=self.sample_rate)

    def close(self) -> None:
        return None


def main() -> None:
    mode = sys.argv[1]
    port = int(sys.argv[2])
    lora_cat_path = sys.argv[3]
    sweep_sec = float(sys.argv[4])
    log = configure_logging("WARNING", logger_name=f"mm7.test.{mode}")
    sup = WorkerSupervisor(max_concurrency=4, max_queue_depth=8, hang_timeout_sec=60.0, logger=log)

    if mode == "image":
        from common.config import load_lora_catalog
        lora_reg = LoraRegistry.from_catalog(load_lora_catalog(Path(lora_cat_path)))
        app = create_image_app(
            pipelines={
                "flux-dev-fp8": DeterministicIVCImagePipeline("flux-dev-fp8"),
            },
            supervisor=sup,
            lora_registry=lora_reg,
            auth_verifier=BearerAuthVerifier(keys=None),
            require_auth=False,
            healthz_require_auth=False,
            output_format="png",
            ivc_stage_sweep_interval_sec=sweep_sec,
            logger=log,
        )
    elif mode == "tts":
        cfg = WorkerConfig(
            worker_name="tts-gpu-test",
            host="127.0.0.1",
            port=port,
            log_level="WARNING",
            healthz_require_auth=False,
            zdr_tmpfs_dir="/tmp",
            zdr_require_tmpfs=False,
            request_timeout_sec=30.0,
            hang_timeout_sec=60.0,
            card=CardConfig(card_id="gpu-0", device="cpu", max_concurrency=4, max_queue_depth=8),
            models=[
                ModelEntry(
                    model_id="fish-speech-1.5",
                    modality="audio_tts",
                    backend="synthetic_test",
                    voices={"default": "default.wav", "narrator": "narrator.wav"},
                ),
                ModelEntry(
                    model_id="kokoro-82m",
                    modality="audio_tts",
                    backend="synthetic_test",
                    voices={"af_heart": "af_heart.bin"},
                ),
            ],
        )
        reg = TtsEngineRegistry(
            {
                "fish-speech-1.5": DeterministicIVCTtsEngine("fish-speech-1.5"),
                "kokoro-82m": DeterministicIVCTtsEngine("kokoro-82m"),
            }
        )
        app = create_tts_app(
            config=cfg,
            supervisor=sup,
            registry=reg,
            auth_verifier=BearerAuthVerifier(keys="mm7-test-bearer"),
            logger=log,
            manage_lifecycle=True,
            ivc_stage_sweep_interval_sec=sweep_sec,
        )
    else:
        raise SystemExit(f"unknown mode {mode}")

    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
`

// mm7CheckerPy implements the real `ivc verify --reg ... --model ... --tasks ... --out ...`
// subprocess CLI on the Verifier side, checking the unpacked anchor-opening.ivo,
// delivered PNG/WAV, RFC 6962 AnchorRoot, whitelisted LoRA file in lora_dir,
// TRUEOPEN_VOICE_REF_DIR environment propagation, and sampled step / clause hashes!
const mm7CheckerPy = `import hashlib
import json
import os
import struct
import sys
from pathlib import Path


def rfc6962_subroot(leaves: list[bytes]) -> bytes:
    n = len(leaves)
    if n == 1:
        return leaves[0]
    k = 1 << ((n - 1).bit_length() - 1)
    left = rfc6962_subroot(leaves[:k])
    right = rfc6962_subroot(leaves[k:])
    return hashlib.sha256(b"\x01" + left + right).digest()


def typed_leaf(prefix: bytes, typ: int, req_id: str, idx: int, payload: bytes) -> bytes:
    rid = req_id.encode("ascii")
    return hashlib.sha256(
        b"\x00"
        + prefix
        + bytes([typ])
        + struct.pack(">I", len(rid))
        + rid
        + struct.pack(">I", idx)
        + payload
    ).digest()


def verify_one(reg: dict, model: str, task: dict) -> dict:
    req = task["request"]
    req_id = req["request_id"]
    label = task.get("label", req_id)
    entry = reg["models"][model]
    opening_path = task.get("opening", "")
    delivered_path = task.get("delivered", "")
    if not opening_path or not Path(opening_path).is_file():
        return {"label": label, "request_id": req_id, "vote": "ABSTAIN", "kind": "opening_unavailable", "reason": "missing opening"}

    opening_raw = Path(opening_path).read_bytes()
    opening_sha = hashlib.sha256(opening_raw).digest()
    if opening_sha.hex() != task.get("opening_sha", ""):
        return {"label": label, "request_id": req_id, "vote": "ABSTAIN", "kind": "opening_unavailable", "reason": "opening sha mismatch"}

    loras = req.get("loras") or []
    if loras:
        lora_dir = task.get("lora_dir", "")
        if not lora_dir:
            return {"label": label, "request_id": req_id, "vote": "ABSTAIN", "kind": "opening_unavailable", "reason": "missing lora_dir"}
        for item in loras:
            lpath = Path(lora_dir) / f"{item['sha256']}.safetensors"
            if not lpath.is_file() or hashlib.sha256(lpath.read_bytes()).hexdigest() != item["sha256"]:
                return {"label": label, "request_id": req_id, "vote": "ABSTAIN", "kind": "opening_unavailable", "reason": "lora hash mismatch"}

    doc = json.loads(opening_raw.decode("utf-8"))
    if doc.get("order_id") != req_id or int(doc.get("seed", -1)) != int(req["seed"]):
        return {"label": label, "request_id": req_id, "vote": "FAIL", "kind": "opening", "reason": "order_id or seed mismatch"}

    delivered = Path(delivered_path).read_bytes()
    file_sha = hashlib.sha256(delivered).digest()
    if file_sha.hex() != task.get("receipt_file_sha", ""):
        return {"label": label, "request_id": req_id, "vote": "FAIL", "kind": "file", "reason": "delivered file sha mismatch"}

    if entry.get("kind") == "speech":
        voice_ref_dir = os.environ.get("TRUEOPEN_VOICE_REF_DIR", "")
        if not voice_ref_dir or not Path(voice_ref_dir).is_dir():
            return {"label": label, "request_id": req_id, "vote": "VERIFIER_FAIL", "kind": "verifier", "reason": "missing TRUEOPEN_VOICE_REF_DIR"}
        if doc.get("schema") != "trueopen.mm7.avo.v1":
            return {"label": label, "request_id": req_id, "vote": "FAIL", "kind": "opening", "reason": "wrong speech schema"}
        sp = entry["speech"]
        pcm = delivered[44:]
        frames = len(pcm) // (int(sp["channels"]) * 2)
        n_leaves = (frames - 1) // int(sp["chunk_samples"]) + 3
        leaves = [typed_leaf(b"AUD1", 1, req_id, i, opening_sha) for i in range(n_leaves - 1)]
        leaves.append(typed_leaf(b"AUD1", 4, req_id, 0, file_sha))
        if rfc6962_subroot(leaves).hex() != task["root"]:
            return {"label": label, "request_id": req_id, "vote": "FAIL", "kind": "opening", "reason": "speech anchor root mismatch"}
        if hashlib.sha256(pcm).hexdigest() != doc.get("pcm_sha256"):
            return {"label": label, "request_id": req_id, "vote": "FAIL", "kind": "file", "reason": "pcm_sha256 mismatch"}
        text = req.get("text") or req.get("phonemes") or ""
        voice = req.get("voice") or "default"
        want_clause = hashlib.sha256(f"clause:{text}:{voice}:{req['seed']}".encode("utf-8")).hexdigest()
        clauses = doc.get("clauses") or []
        if not clauses or clauses[0].get("semantic_tokens_sha256") != want_clause:
            return {"label": label, "request_id": req_id, "vote": "FAIL", "kind": "codes", "reason": "speech semantic clause mismatch"}
        return {"label": label, "request_id": req_id, "vote": "PASS"}

    # Image check
    if doc.get("schema") != "trueopen.mm7.ivo.v1":
        return {"label": label, "request_id": req_id, "vote": "FAIL", "kind": "opening", "reason": "wrong image schema"}
    steps_cnt = int(req["steps"])
    calls = int(entry["calls_per_step"])
    n_leaves = steps_cnt * calls + steps_cnt + 2
    leaves = [typed_leaf(b"IVC1", 1, req_id, i, opening_sha) for i in range(n_leaves - 1)]
    leaves.append(typed_leaf(b"IVC1", 4, req_id, 0, file_sha))
    if rfc6962_subroot(leaves).hex() != task["root"]:
        return {"label": label, "request_id": req_id, "vote": "FAIL", "kind": "opening", "reason": "image anchor root mismatch"}

    meta = doc.get("meta") or {}
    out_pngs = meta.get("output_png_sha256") or []
    if len(out_pngs) != 1 or out_pngs[0] != file_sha.hex():
        return {"label": label, "request_id": req_id, "vote": "FAIL", "kind": "file", "reason": "output_png_sha256 mismatch"}

    by_idx = {int(s["call_idx"]): s["sha256"] for s in (meta.get("steps") or [])}
    sampled = [int(x) for x in (task.get("steps") or [])]
    replay = {}
    any_bad = False
    worker_model = entry.get("worker_model") or model
    for s_idx in sampled:
        want = hashlib.sha256(f"mm7-step:{worker_model}:{req['prompt']}:{req['seed']}:{s_idx}".encode("utf-8")).hexdigest()
        ok = by_idx.get(s_idx) == want
        replay[str(s_idx)] = ok
        if not ok:
            any_bad = True
    if any_bad:
        return {"label": label, "request_id": req_id, "vote": "FAIL", "kind": "steps", "reason": "sampled denoiser step mismatch", "sampled": sampled, "replay": replay}
    return {"label": label, "request_id": req_id, "vote": "PASS", "sampled": sampled, "replay": replay}


def main() -> None:
    args = sys.argv[1:]
    if not args or args[0] != "verify":
        sys.exit(3)
    kv = {args[i]: args[i + 1] for i in range(1, len(args) - 1, 2)}
    reg = json.loads((Path(kv["--reg"]) / "registry.json").read_text(encoding="utf-8"))
    tasks = json.loads(Path(kv["--tasks"]).read_text(encoding="utf-8"))
    res = verify_one(reg, kv["--model"], tasks[0])
    if "--out" in kv:
        Path(kv["--out"]).write_text(json.dumps([res]), encoding="utf-8")
    print(json.dumps(res))
    sys.exit(1 if res["vote"] == "FAIL" else 0)


if __name__ == "__main__":
    main()
`

func startRealMM7UvicornProcess(
	t *testing.T,
	pythonBin, workerSrc, scriptPath, mode string,
	port int,
	stageDir, loraCatalogPath string,
	ttlSec, sweepSec float64,
	bearerToken string,
) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(
		ctx,
		pythonBin,
		scriptPath,
		mode,
		strconv.Itoa(port),
		loraCatalogPath,
		fmt.Sprintf("%.3f", sweepSec),
	)
	env := append([]string(nil), os.Environ()...)
	env = append(env,
		"PYTHONPATH="+workerSrc,
		"TRUEOPEN_IVC_STAGE_DIR="+stageDir,
		"TRUEOPEN_IVC_LOOPBACK_SECRET="+testMM7LoopbackSecret,
		fmt.Sprintf("TRUEOPEN_IVC_STAGE_TTL_SEC=%.3f", ttlSec),
	)
	cmd.Env = env
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start uvicorn (%s): %v", mode, err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() {
		cancel()
		<-exited
	})

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	probeClient := &imgvid.MM7LoopbackClient{
		BaseURL:     baseURL,
		Secret:      testMM7LoopbackSecret,
		BearerToken: bearerToken,
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case wErr := <-exited:
			exited <- wErr
			t.Fatalf("uvicorn (%s) exited prematurely (%v); logs:\n%s", mode, wErr, outBuf.String())
		default:
		}
		if err := probeClient.Healthz(context.Background()); err == nil {
			return baseURL
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("uvicorn (%s) on %s failed to become ready within 15s; logs:\n%s", mode, baseURL, outBuf.String())
	return ""
}

func TestMM7LoopbackCrossProcessIntegration(t *testing.T) {
	pythonBin, workerSrc := locateMM7PythonAndSrc(t)
	ctx := context.Background()
	rootDir := t.TempDir()

	// 1. Prepare whitelisted LoRA .safetensors + lora_catalog.yaml + voice_ref_dir.
	loraRoot := filepath.Join(rootDir, "whitelisted-loras")
	if err := os.MkdirAll(loraRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	loraBytes, loraSHA := buildValidSafetensorsLoRA()
	if err := os.WriteFile(filepath.Join(loraRoot, "flux-style.safetensors"), loraBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	loraCatPath := filepath.Join(rootDir, "lora_catalog.yaml")
	loraCatYAML := fmt.Sprintf("lora_root: %s\nloras:\n  - lora_id: flux-style\n    filename: flux-style.safetensors\n    sha256: %s\n    compatible_models: [\"flux-dev-fp8\"]\n", loraRoot, loraSHA)
	if err := os.WriteFile(loraCatPath, []byte(loraCatYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	loraCatalog, err := imgvid.LoadMM7LoraCatalog(loraCatPath)
	if err != nil {
		t.Fatal(err)
	}
	voiceRefDir := filepath.Join(rootDir, "voice-refs")
	if err := os.MkdirAll(voiceRefDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(voiceRefDir, "narrator.wav"), []byte("preset-ref"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Write the Python worker launcher and real Verifier checker CLI script.
	runnerScript := filepath.Join(rootDir, "run_mm7_worker.py")
	if err := os.WriteFile(runnerScript, []byte(mm7WorkerRunnerPy), 0o600); err != nil {
		t.Fatal(err)
	}
	checkerScript := filepath.Join(rootDir, "mm7_checker_cli.py")
	if err := os.WriteFile(checkerScript, []byte(mm7CheckerPy), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Build a pinned IVC registry covering M13 flux-dev-fp8 (generations + edits+LoRA),
	//    M17 fish-speech-1.5 (24 kHz WAV), and rejected kokoro-82m (for negative test).
	regDir := filepath.Join(rootDir, "reg")
	if err := os.MkdirAll(regDir, 0o755); err != nil {
		t.Fatal(err)
	}
	regJSON := `{
  "format": "ivc-registry-1",
  "env_class_id": "` + strings.Repeat("22", 32) + `",
  "models": {
    "flux-dev-fp8": {
      "kind": "image",
      "calls_per_step": 1,
      "guidance_milli_min": 1000,
      "guidance_milli_max": 20000,
      "specs": [
        {"width": 256, "height": 256, "frames": null, "steps": 4, "batch_cap": 1, "work_units": 100, "references": 0, "loras": 0},
        {"width": 256, "height": 256, "frames": null, "steps": 4, "batch_cap": 1, "work_units": 150, "references": 1, "loras": 1}
      ],
      "order_input": {
        "form": "imgvid-ref-v1",
        "guidance_milli_min": 1000,
        "guidance_milli_max": 20000,
        "negative_prompt": "any",
        "reference": {"format": "png-rgb8", "width": 64, "height": 64, "max_bytes": 262144},
        "lora": {
          "form": "imgvid-lora-v1",
          "max_loras": 4,
          "scale_milli_min": 0,
          "scale_milli_max": 2000,
          "apply": "peft",
          "file": {"format": "safetensors-lora-v1", "max_bytes": 10485760}
        }
      }
    },
    "fish-speech-1.5": {
      "kind": "speech",
      "samples_per_frame": 1,
      "speech": {
        "input": "qwen-custom",
        "units": "weighted-v1",
        "languages": ["en", "zh"],
        "instruct_max_units": 128,
        "sample_rate": 24000,
        "channels": 1,
        "chunk_samples": 2000,
        "voices": ["default", "narrator"]
      },
      "specs": [
        {"max_units": 128, "max_frames": 240000, "work_units": 80}
      ]
    },
    "kokoro-82m": {
      "kind": "speech",
      "samples_per_frame": 1,
      "speech": {
        "input": "qwen-custom",
        "units": "weighted-v1",
        "languages": ["en"],
        "instruct_max_units": 128,
        "sample_rate": 24000,
        "channels": 1,
        "chunk_samples": 2000,
        "voices": ["af_heart"]
      },
      "specs": [
        {"max_units": 128, "max_frames": 240000, "work_units": 50}
      ]
    }
  }
}`
	regPath := filepath.Join(regDir, "registry.json")
	if err := os.WriteFile(regPath, []byte(regJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	regSum := sha256.Sum256([]byte(regJSON))
	registry, err := LoadDiffusionRegistry(regPath, hex.EncodeToString(regSum[:]))
	if err != nil {
		t.Fatal(err)
	}
	regHashOf := func(entryName string) string {
		id, err := imgvid.ModelID(registry.EnvClassID, registry.Models[entryName])
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	fluxRegHash := regHashOf("flux-dev-fp8")
	fishRegHash := regHashOf("fish-speech-1.5")
	kokoroRegHash := regHashOf("kokoro-82m")

	// 4. Launch real Python uvicorn FastAPI processes for Image (TTL=0.6s, sweep=0.05s to prove .pin vs TTL!)
	//    and TTS (Bearer auth enabled!).
	imgStageDir := filepath.Join(rootDir, "stage-img")
	ttsStageDir := filepath.Join(rootDir, "stage-tts")
	if err := os.MkdirAll(imgStageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(ttsStageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	imgURL := startRealMM7UvicornProcess(t, pythonBin, workerSrc, runnerScript, "image", freeLoopbackPort(t), imgStageDir, loraCatPath, 1.50, 0.05, "")
	ttsURL := startRealMM7UvicornProcess(t, pythonBin, workerSrc, runnerScript, "tts", freeLoopbackPort(t), ttsStageDir, loraCatPath, 30.0, 0.10, "mm7-test-bearer")

	// 5. Build Miner DiffusionWorkers + Verifier StepComputer wired to the real Python checker CLI.
	chain := newMM7FakeV1Chain()
	imgStateDir := filepath.Join(rootDir, "miner-img-state")
	imgClient := &imgvid.MM7LoopbackClient{
		BaseURL:      imgURL,
		Secret:       testMM7LoopbackSecret,
		LoraCatalog:  loraCatalog,
	}
	imgWorker, err := NewDiffusionWorker(DiffusionWorkerConfig{
		MM7Loopback: imgClient,
		Registry:    registry,
		StateDir:    imgStateDir,
		Operator:    "trueopen1worker",
		Chain:       chain,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := imgWorker.Probe(ctx); err != nil {
		t.Fatalf("live image worker Probe: %v", err)
	}

	ttsStateDir := filepath.Join(rootDir, "miner-tts-state")
	ttsClient := &imgvid.MM7LoopbackClient{
		BaseURL:     ttsURL,
		Secret:      testMM7LoopbackSecret,
		BearerToken: "mm7-test-bearer",
	}
	ttsWorker, err := NewDiffusionWorker(DiffusionWorkerConfig{
		MM7Loopback: ttsClient,
		Registry:    registry,
		StateDir:    ttsStateDir,
		Operator:    "trueopen1worker",
		Chain:       chain,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ttsWorker.Probe(ctx); err != nil {
		t.Fatalf("live tts worker Probe: %v", err)
	}

	// Build Package C Verifier StepComputer backed by imgvid.NewChecker -> Python mm7_checker_cli.py!
	checkerWorkDir := filepath.Join(rootDir, "verifier-work")
	realChecker := imgvid.NewChecker(pythonBin, []string{checkerScript}, regDir, checkerWorkDir)
	realChecker.VoiceRefDir = voiceRefDir
	panelStore := DiffusionPanelStore{Dir: filepath.Join(checkerWorkDir, "v1-material")}

	fluxModelIDHex := strings.Repeat("f1", 32)
	fishModelIDHex := strings.Repeat("f2", 32)
	fluxModelIDBytes, _ := hex.DecodeString(fluxModelIDHex)
	fishModelIDBytes, _ := hex.DecodeString(fishModelIDHex)

	makeProfileSnap := func(regHash, taskTypeStr string) chainclient.CurrentModelProfileSnapshot {
		var s chainclient.CurrentModelProfileSnapshot
		s.Profile.RuntimeClass = chainclient.RuntimeClassDiffusionStepSample
		s.Profile.TaskTypes = []string{taskTypeStr}
		s.Profile.VerificationProfile.EvidenceSchema.SchemaVersion = 1
		s.Profile.VerificationProfile.EvidenceSchema.RequiredInferEvidence = []chainclient.CurrentInferEvidenceRequirementSnapshot{{
			EvidenceKind:            int32(nodewire.EvidenceKindWorkerAnchorOpening),
			CommitmentSchemaVersion: 3,
			MaxEncodedSizeBytes:     chainclient.NewUint64String(1 << 20),
			RegistrationHash:        regHash,
		}}
		return s
	}
	profileReader := mm7StaticProfileReader{
		profiles: map[string]chainclient.CurrentModelProfileSnapshot{
			fluxModelIDHex: makeProfileSnap(fluxRegHash, "IMAGE_GENERATION"),
			fishModelIDHex: makeProfileSnap(fishRegHash, "SPEECH_GENERATION"),
		},
	}
	workUnitsByTask := map[[32]byte]uint64{}
	stepComputer := v1verify.StepComputer{
		Decide: func(ctx context.Context, task imgvid.PanelTask, m imgvid.Material) (imgvid.Vote, error) {
			return imgvid.Decide(ctx, task, registry, m, panelStore, realChecker)
		},
		Profiles: profileReader,
		Extra:    WrapWithLocalLoraMaterial(nil, "", loraCatalog),
		WorkUnits: func(_ context.Context, id [32]byte) (uint64, error) {
			w, ok := workUnitsByTask[id]
			if !ok {
				return 0, fmt.Errorf("missing work units for %x", id)
			}
			return w, nil
		},
	}

	// Choose a deterministic step_seed so we know which denoiser steps StepPositions selects.
	stepSeed := sha256.Sum256([]byte("mm7-round-03-md-step-seed"))

	// Helper running the full C4 Pack + Seal -> Package C CheckMaterial + StepComputer pipeline.
	verifySampledBundle := func(
		t *testing.T,
		srcWorker *DiffusionWorker,
		taskID [32]byte,
		inputBytes []byte,
		delivery worker.DiffusionDelivery,
		taskType sharedv1.TaskType,
		modelIDBytes []byte,
		orderWorkUnits uint64,
		receiptUnits uint64,
	) v1verify.Sample {
		t.Helper()
		workUnitsByTask[taskID] = orderWorkUnits
		taskIDHex := hex.EncodeToString(taskID[:])
		// Mirror AuditMaterialPlane.ObserveEvent(EventTaskSampledForAudit): pin immediately on sampling.
		if err := srcWorker.PinMM7Stage(ctx, taskIDHex); err != nil {
			t.Fatalf("PinMM7Stage on sampling: %v", err)
		}

		st, sErr := store.Open(ctx, filepath.Join(t.TempDir(), "store"))
		if sErr != nil {
			t.Fatal(sErr)
		}
		defer st.Close()
		ev, eErr := evidence.NewStore(filepath.Join(t.TempDir(), "artifacts"), &evidence.LayoutStoreIndex{Store: st})
		if eErr != nil {
			t.Fatal(eErr)
		}
		taskHash := layout.StoredHash(codec.HashBytes([]byte("task-hash-" + taskIDHex)))
		if err := layout.InferAssignmentBatch(ctx, st, taskHash,
			layout.TaskRecord{AcceptedInputHash: layout.StoredHash(codec.HashBytes(inputBytes)), BuilderOperatorAddress: "trueopen1builder"},
			layout.InferRecord{TaskID: taskIDHex, Stage: layout.StageSucceeded, OutputDigest: layout.StoredHash(codec.HashBytes(delivery.File))},
		); err != nil {
			t.Fatal(err)
		}

		src := auditMaterialSource{evidence: ev, store: st, diffusion: srcWorker}
		beforeStateFiles := listFiles(t, srcWorker.cfg.StateDir)
		bundle, bErr := src.Bundle(ctx, auditmat.TaskRef{TaskID: taskID})
		if bErr != nil {
			t.Fatalf("auditMaterialSource.Bundle first call: %v", bErr)
		}
		afterStateFiles := listFiles(t, srcWorker.cfg.StateDir)
		if strings.Join(beforeStateFiles, ",") != strings.Join(afterStateFiles, ",") {
			t.Fatalf("MM7 bundle build wrote plaintext to StateDir: %v -> %v", beforeStateFiles, afterStateFiles)
		}

		// Re-upload idempotency check: even though GET /internal/ivc/stage/{order_id}
		// already unlinked the file in stageDir (consume-on-read), a second Bundle()
		// call before task conclusion succeeds cleanly from RAM retention!
		bundle2, bErr2 := src.Bundle(ctx, auditmat.TaskRef{TaskID: taskID})
		if bErr2 != nil {
			t.Fatalf("auditMaterialSource.Bundle re-upload call failed after consume-on-read: %v", bErr2)
		}
		open1, _ := bundle.Get(AuditMaterialOpeningName)
		open2, _ := bundle2.Get(AuditMaterialOpeningName)
		if !bytes.Equal(open1, open2) {
			t.Fatal("re-upload opening bytes differed from first fetch")
		}
		bundle2.Zero()

		packed, pErr := auditmaterial.Pack(bundle)
		bundle.Zero()
		if pErr != nil {
			t.Fatalf("auditmaterial.Pack: %v", pErr)
		}
		key, kErr := auditmaterial.NewKey()
		if kErr != nil {
			t.Fatal(kErr)
		}
		defer key.Zero()
		envelope, eErr := auditmaterial.Seal("trueopen-devnet-1", taskID, key, packed)
		auditmaterial.ZeroBytes(packed)
		if eErr != nil {
			t.Fatalf("auditmaterial.Seal: %v", eErr)
		}
		envHash := sha256.Sum256(envelope)
		fp := auditmaterial.Fingerprint("trueopen-devnet-1", taskID, key)
		inHash := sha256.Sum256(inputBytes)
		outHash := sha256.Sum256(delivery.File)

		lock := &taskv1.MaterialLockState{
			SizeBytes:      uint64(len(envelope)),
			BundleHash:     envHash[:],
			KeyFingerprint: fp[:],
		}
		facts := v1verify.Facts{
			TaskType:          taskType,
			AcceptedTaskHash:  taskHash[:],
			AcceptedInputHash: inHash[:],
			ModelID:           modelIDBytes,
			ProfileVersion:    1,
			Receipt: &taskv1.InferReceiptState{
				WinnerWorker:           "trueopen1worker",
				OutputHash:             outHash[:],
				OutputSizeBytes:        uint64(len(delivery.File)),
				GeneratedTokenCount:    receiptUnits,
				GenerationParamsDigest: bytes.Repeat([]byte{0x44}, 32),
				RequiredEvidenceCommitments: []*taskv1.EvidenceCommitmentV1{{
					EvidenceKind:       sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING,
					EvidenceHashOrRoot: delivery.AnchorRoot[:],
					EncodedSizeBytes:   delivery.OpeningSizeBytes,
				}},
			},
		}
		checkedBundle, cErr := v1verify.CheckMaterial("trueopen-devnet-1", taskID, lock, facts, v1verify.Download{
			Envelope: envelope,
			Key:      key,
		}, 1<<28)
		if cErr != nil {
			t.Fatalf("v1verify.CheckMaterial: %v", cErr)
		}
		defer checkedBundle.Zero()

		view := &taskv1.V1AuditMaterialViewV1{
			TaskId:       taskID[:],
			AuditKnown:   true,
			Sampled:      true,
			DrawHeight:   105,
			AnchorHeight: 100,
			Worker:       "trueopen1worker",
			Panel: &taskv1.V1PanelAssignmentState{
				StepSeed: stepSeed[:],
				Judge: &taskv1.V1JudgeSnapshotV1{
					StepPassMaxFp_1E6:       []uint32{500_000, 500_000},
					StepHardRejectMinFp_1E6: []uint32{1_000_000, 1_000_000},
				},
			},
		}
		sample, compErr := stepComputer.Compute(ctx, v1verify.ComputeInput{
			ChainID:  "trueopen-devnet-1",
			TaskID:   taskID,
			Verifier: "trueopen1verifier",
			Facts:    facts,
			View:     view,
			Bundle:   checkedBundle,
		})
		if compErr != nil {
			t.Fatalf("v1verify.StepComputer.Compute: %v", compErr)
		}
		return sample
	}

	// =========================================================================
	// CASE A: Sampled Image Edits + Whitelisted LoRA -> .pin survives TTL sweep ->
	//         GET consume-on-read -> C4 Pack/Seal -> Package C StepSlots [0, 0] PASS
	// =========================================================================
	t.Run("SampledImageEditsWithLora_PinSurvivesTTLSweep_PackageCPass", func(t *testing.T) {
		taskID := sha256.Sum256([]byte("mm7-image-edits-lora-sampled"))
		taskIDHex := hex.EncodeToString(taskID[:])
		refB64 := base64.StdEncoding.EncodeToString(buildCanonicalRGB8PNG(64, 64))
		orderInput := []byte(fmt.Sprintf(
			`{"prompt":"cyberpunk city skyline","negative_prompt":"blur","seed":"20261215","guidance_milli":3500,"reference_images":[%q],"loras":[{"sha256":%q,"scale_milli":850}]}`,
			refB64, loraSHA,
		))
		if err := imgWorker.CheckInput(ctx, fluxRegHash, 150, 5, taskIDHex, orderInput); err != nil {
			t.Fatalf("CheckInput (edits+LoRA): %v", err)
		}
		dTask := worker.DiffusionTask{
			TaskID:    taskIDHex,
			SessionID: strings.Repeat("12", 32),
			Input:     orderInput,
			Generation: nodewire.GenerationContext{
				TaskType: 5,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 150},
			},
		}
		delivery, err := imgWorker.Generator(fluxRegHash).GenerateDiffusion(ctx, dTask)
		if err != nil {
			t.Fatalf("GenerateDiffusion: %v", err)
		}
		// Idempotent retry must succeed without hitting HTTP 409 duplicate_ivc_order_id!
		retryDelivery, err := imgWorker.Generator(fluxRegHash).GenerateDiffusion(ctx, dTask)
		if err != nil || retryDelivery.AnchorRoot != delivery.AnchorRoot {
			t.Fatalf("idempotent GenerateDiffusion retry failed: %v", err)
		}

		stagedPath := filepath.Join(imgStageDir, taskIDHex+".ivo.json")
		pinPath := stagedPath + ".pin"
		if _, err := os.Stat(stagedPath); err != nil {
			t.Fatalf("expected deferred .ivo.json staged in %s: %v", stagedPath, err)
		}

		// Pin immediately on sampling, then sleep past the 1.50s worker TTL to prove
		// .pin protects the sampled commitment from the background sweeper (M-05)!
		if err := imgWorker.PinMM7Stage(ctx, taskIDHex); err != nil {
			t.Fatalf("PinMM7Stage: %v", err)
		}
		if _, err := os.Stat(pinPath); err != nil {
			t.Fatalf("expected .pin file at %s: %v", pinPath, err)
		}
		time.Sleep(1850 * time.Millisecond)
		if _, err := os.Stat(stagedPath); err != nil {
			t.Fatalf("pinned .ivo.json was evicted by background TTL sweeper: %v", err)
		}

		sample := verifySampledBundle(
			t, imgWorker, taskID, orderInput, delivery,
			sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, fluxModelIDBytes, 150, 150,
		)
		if len(sample.PrimaryMetrics) != 2 || sample.PrimaryMetrics[0] != v1verify.StepSlotPass || sample.PrimaryMetrics[1] != v1verify.StepSlotPass {
			t.Fatalf("expected StepSlots [0, 0] PASS, got %+v", sample.PrimaryMetrics)
		}
		if sample.BillingCheckVerdict != 1 {
			t.Fatalf("expected BillingCheckVerdict=1 (PASS), got %d", sample.BillingCheckVerdict)
		}

		// Confirm consume-on-read unlinked both .ivo.json and .pin on the Python worker.
		if _, err := os.Stat(stagedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected .ivo.json unlinked after GET consume, stat err=%v", err)
		}
		if _, err := os.Stat(pinPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected .pin unlinked after GET consume, stat err=%v", err)
		}
		if _, err := imgClient.ConsumeStage(ctx, taskIDHex, delivery.OpeningHash); err == nil {
			t.Fatal("second GET /internal/ivc/stage/{order_id} should return 404")
		}

		imgWorker.OnV1AuditMaterialDone(ctx, taskIDHex)
	})

	// =========================================================================
	// CASE B: Tampered Image Step Commitment -> Package C StepSlots HARD_REJECT (1_000_000)
	// =========================================================================
	t.Run("SampledImageGenerations_TamperedStep_PackageCHardReject", func(t *testing.T) {
		// Find a taskID whose drawn StepPositions include step 1 (0-indexed out of 4 steps).
		var taskID [32]byte
		for nonce := 0; nonce < 256; nonce++ {
			cand := sha256.Sum256([]byte(fmt.Sprintf("mm7-tampered-image-%d", nonce)))
			pos, pErr := v1verify.StepPositions(stepSeed[:], cand)
			if pErr != nil {
				t.Fatal(pErr)
			}
			sampled, sErr := imgvid.SampleFromRaw(pos, 4)
			if sErr != nil {
				t.Fatal(sErr)
			}
			if sampled[0] == 1 || sampled[1] == 1 {
				taskID = cand
				break
			}
		}
		if taskID == ([32]byte{}) {
			t.Fatal("failed to find taskID sampling step 1")
		}
		taskIDHex := hex.EncodeToString(taskID[:])
		orderInput := []byte(`{"prompt":"sunset beach TAMPER_STEP_1","negative_prompt":"","seed":"777","guidance_milli":1000,"reference_images":[],"loras":[]}`)
		dTask := worker.DiffusionTask{
			TaskID:    taskIDHex,
			SessionID: strings.Repeat("34", 32),
			Input:     orderInput,
			Generation: nodewire.GenerationContext{
				TaskType: 5,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 100},
			},
		}
		delivery, err := imgWorker.Generator(fluxRegHash).GenerateDiffusion(ctx, dTask)
		if err != nil {
			t.Fatalf("GenerateDiffusion: %v", err)
		}
		sample := verifySampledBundle(
			t, imgWorker, taskID, orderInput, delivery,
			sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, fluxModelIDBytes, 100, 100,
		)
		if len(sample.PrimaryMetrics) != 2 || (sample.PrimaryMetrics[0] != v1verify.StepSlotReject && sample.PrimaryMetrics[1] != v1verify.StepSlotReject) {
			t.Fatalf("expected StepSlotReject (1_000_000) on tampered step, got %+v", sample.PrimaryMetrics)
		}
		imgWorker.OnV1AuditMaterialDone(ctx, taskIDHex)
	})

	// =========================================================================
	// CASE C: Sampled GPU TTS (/audio/speech, fish-speech-1.5) with V1 Millisecond
	//         Receipt + Order WorkUnits -> Package C PASS (0) & Tampered HARD_REJECT (1_000_000)
	// =========================================================================
	t.Run("SampledSpeechGeneration_WorkUnitsAndPackageCVerdicts", func(t *testing.T) {
		taskID := sha256.Sum256([]byte("mm7-speech-fish-sampled-pass"))
		taskIDHex := hex.EncodeToString(taskID[:])
		orderInput := []byte(`{"text":"TrueOpen verifiable multimodal speech synthesis.","language":"en","voice":"narrator","seed":"9001"}`)
		if err := ttsWorker.CheckInput(ctx, fishRegHash, 80, 8, taskIDHex, orderInput); err != nil {
			t.Fatalf("TTS CheckInput: %v", err)
		}
		dTask := worker.DiffusionTask{
			TaskID:    taskIDHex,
			SessionID: strings.Repeat("56", 32),
			Input:     orderInput,
			Generation: nodewire.GenerationContext{
				TaskType: 8,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 80},
			},
		}
		delivery, err := ttsWorker.Generator(fishRegHash).GenerateDiffusion(ctx, dTask)
		if err != nil {
			t.Fatalf("TTS GenerateDiffusion: %v", err)
		}
		if delivery.MeasuredAudioDurationMS == 0 {
			t.Fatal("expected positive MeasuredAudioDurationMS on V1 speech WAV delivery")
		}
		// Notice receiptUnits is delivery.MeasuredAudioDurationMS (250ms) while orderWorkUnits is 80!
		// StepComputer uses WorkUnits (80) to assemble the request and verifies VerifiedBillingUnits = 250!
		sample := verifySampledBundle(
			t, ttsWorker, taskID, orderInput, delivery,
			sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION, fishModelIDBytes, 80, delivery.MeasuredAudioDurationMS,
		)
		if len(sample.PrimaryMetrics) != 2 || sample.PrimaryMetrics[0] != v1verify.StepSlotPass || sample.PrimaryMetrics[1] != v1verify.StepSlotPass {
			t.Fatalf("expected speech StepSlots [0, 0] PASS, got %+v", sample.PrimaryMetrics)
		}
		if sample.VerifiedBillingUnits != delivery.MeasuredAudioDurationMS {
			t.Fatalf("VerifiedBillingUnits=%d, want %d", sample.VerifiedBillingUnits, delivery.MeasuredAudioDurationMS)
		}
		ttsWorker.OnV1AuditMaterialDone(ctx, taskIDHex)

		// Now test tampered speech semantic clause -> StepSlots [1_000_000, 1_000_000] HARD_REJECT!
		badTaskID := sha256.Sum256([]byte("mm7-speech-fish-sampled-reject"))
		badTaskIDHex := hex.EncodeToString(badTaskID[:])
		badInput := []byte(`{"text":"Hello world TAMPER_AUDIO_CLAUSE","language":"en","voice":"narrator","seed":"9002"}`)
		badDelivery, err := ttsWorker.Generator(fishRegHash).GenerateDiffusion(ctx, worker.DiffusionTask{
			TaskID:    badTaskIDHex,
			SessionID: strings.Repeat("78", 32),
			Input:     badInput,
			Generation: nodewire.GenerationContext{
				TaskType: 8,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 80},
			},
		})
		if err != nil {
			t.Fatalf("tampered TTS GenerateDiffusion: %v", err)
		}
		badSample := verifySampledBundle(
			t, ttsWorker, badTaskID, badInput, badDelivery,
			sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION, fishModelIDBytes, 80, badDelivery.MeasuredAudioDurationMS,
		)
		if len(badSample.PrimaryMetrics) != 2 || badSample.PrimaryMetrics[0] != v1verify.StepSlotReject || badSample.PrimaryMetrics[1] != v1verify.StepSlotReject {
			t.Fatalf("expected speech StepSlots [1000000, 1000000] HARD_REJECT, got %+v", badSample.PrimaryMetrics)
		}
		ttsWorker.OnV1AuditMaterialDone(ctx, badTaskIDHex)
	})

	// =========================================================================
	// CASE D: Unsampled V1 Draw -> Immediate DELETE /internal/ivc/stage/{order_id} -> 404
	//         + Background TTL Sweeper fallback on unpinned orphan
	// =========================================================================
	t.Run("UnsampledDraw_ImmediateDeleteAnd404_PlusBackgroundSweeper", func(t *testing.T) {
		taskID := sha256.Sum256([]byte("mm7-unsampled-immediate-delete"))
		taskIDHex := hex.EncodeToString(taskID[:])
		orderInput := []byte(`{"prompt":"quiet forest stream","negative_prompt":"","seed":"1234","guidance_milli":2500,"reference_images":[],"loras":[]}`)
		delivery, err := imgWorker.Generator(fluxRegHash).GenerateDiffusion(ctx, worker.DiffusionTask{
			TaskID:    taskIDHex,
			SessionID: strings.Repeat("9a", 32),
			Input:     orderInput,
			Generation: nodewire.GenerationContext{
				TaskType: 5,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 100},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		stagedPath := filepath.Join(imgStageDir, taskIDHex+".ivo.json")
		if _, err := os.Stat(stagedPath); err != nil {
			t.Fatalf("expected staged .ivo.json before draw: %v", err)
		}

		// Chain settles the V1 draw as NOT sampled (Sampled: false, DrawHeight: 112).
		chain.setView(taskIDHex, &taskv1.V1AuditMaterialViewV1{
			TaskId:     taskID[:],
			AuditKnown: true,
			Sampled:    false,
			DrawHeight: 112,
			Worker:     "trueopen1worker",
		})
		if err := imgWorker.Step(ctx); err != nil {
			t.Fatalf("imgWorker.Step on unsampled draw: %v", err)
		}

		// Staged file must be immediately gone (<50ms, well before 600ms TTL),
		// subsequent GET returns 404, and local task record is dropped!
		if _, err := os.Stat(stagedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected staged .ivo.json deleted immediately on unsampled draw, err=%v", err)
		}
		_, getErr := imgClient.ConsumeStage(ctx, taskIDHex, delivery.OpeningHash)
		var svcErr *imgvid.ServiceError
		if !errors.As(getErr, &svcErr) || svcErr.Status != http.StatusNotFound {
			t.Fatalf("expected HTTP 404 after DELETE, got %v", getErr)
		}
		if _, err := imgWorker.tasks.get(taskIDHex); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected diffusion task record removed on unsampled draw, got %v", err)
		}

		// Also verify worker background TTL sweeper cleans up an unpinned orphan if cortexd never called DELETE.
		orphanID := sha256.Sum256([]byte("mm7-orphan-ttl-sweep"))
		orphanHex := hex.EncodeToString(orphanID[:])
		if _, err := imgClient.Generate(ctx, registry, imgvid.Request{
			Model: "flux-dev-fp8", Width: 256, Height: 256, Steps: 4, RequestID: orphanHex, Prompt: "orphan", Seed: 55, Guidance: 2.0,
		}, imgvid.ImageGeneration, 10*time.Second); err != nil {
			t.Fatal(err)
		}
		orphanPath := filepath.Join(imgStageDir, orphanHex+".ivo.json")
		if _, err := os.Stat(orphanPath); err != nil {
			t.Fatalf("expected orphan staged: %v", err)
		}
		time.Sleep(1850 * time.Millisecond)
		if _, err := os.Stat(orphanPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected background sweeper to clean unpinned orphan after TTL, err=%v", err)
		}
	})

	// =========================================================================
	// CASE E: Negative Security Tests (403 wrong secret, non-loopback refusal,
	//         302 redirect refusal, 400 kokoro-82m CPU ONNX rejection)
	// =========================================================================
	t.Run("NegativeSecurity_WrongSecret_NonLoopback_Redirect_RejectedModel", func(t *testing.T) {
		reqID := strings.Repeat("ef", 32)
		req := imgvid.Request{
			Model: "flux-dev-fp8", Width: 256, Height: 256, Steps: 4, RequestID: reqID, Prompt: "sec-test", Seed: 11, Guidance: 2.0,
		}

		// 1. Wrong loopback secret -> live Python FastAPI returns HTTP 403 ivc_loopback_unauthorized.
		badSecretClient := &imgvid.MM7LoopbackClient{
			BaseURL: imgURL,
			Secret:  "wrong-loopback-secret-0123456789",
		}
		_, err := badSecretClient.Generate(ctx, registry, req, imgvid.ImageGeneration, 5*time.Second)
		var svcErr *imgvid.ServiceError
		if !errors.As(err, &svcErr) || svcErr.Status != http.StatusForbidden || !strings.Contains(svcErr.Message, "ivc_loopback_unauthorized") {
			t.Fatalf("expected HTTP 403 ivc_loopback_unauthorized on wrong secret, got %v", err)
		}

		// 2. Non-loopback upstream URL -> NewDiffusionWorker & MM7LoopbackClient refuse locally before dialing!
		for _, untrusted := range []string{
			"http://203.0.113.99:8000",
			"http://10.20.30.40:8000",
			"http://worker.example.com:8000",
			"http://localhost:8000",
		} {
			_, wErr := NewDiffusionWorker(DiffusionWorkerConfig{
				MM7Loopback: &imgvid.MM7LoopbackClient{BaseURL: untrusted, Secret: testMM7LoopbackSecret},
				Registry:    registry,
				StateDir:    t.TempDir(),
			})
			if !errors.Is(wErr, imgvid.ErrMM7UntrustedEndpoint) {
				t.Fatalf("expected ErrMM7UntrustedEndpoint for %q, got %v", untrusted, wErr)
			}
		}

		// 3. Loopback HTTP 302 redirect -> refused without leaking x-trueopen-ivc-token.
		leaked := false
		extSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get(imgvid.HeaderMM7Token) != "" {
				leaked = true
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer extSrv.Close()
		redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, extSrv.URL, http.StatusTemporaryRedirect)
		}))
		defer redirSrv.Close()
		redirClient := &imgvid.MM7LoopbackClient{BaseURL: redirSrv.URL, Secret: testMM7LoopbackSecret}
		if _, rErr := redirClient.Generate(ctx, registry, req, imgvid.ImageGeneration, 5*time.Second); !errors.Is(rErr, imgvid.ErrMM7RedirectRefused) {
			t.Fatalf("expected ErrMM7RedirectRefused, got %v", rErr)
		}
		if leaked {
			t.Fatal("x-trueopen-ivc-token leaked across HTTP redirect")
		}

		// 4. Rejected CPU ONNX kokoro-82m model -> live Python worker returns HTTP 400 onchain_model_unsupported.
		kokoroTaskID := hex.EncodeToString(bytes.Repeat([]byte{0xde}, 32))
		kokoroInput := []byte(`{"text":"hello","language":"en","voice":"af_heart","seed":"1"}`)
		_, kErr := ttsWorker.Generator(kokoroRegHash).GenerateDiffusion(ctx, worker.DiffusionTask{
			TaskID:    kokoroTaskID,
			SessionID: strings.Repeat("ab", 32),
			Input:     kokoroInput,
			Generation: nodewire.GenerationContext{
				TaskType: 8,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 50},
			},
		})
		if !errors.As(kErr, &svcErr) || svcErr.Status != http.StatusBadRequest || !strings.Contains(svcErr.Message, "onchain_model_unsupported") {
			t.Fatalf("expected HTTP 400 onchain_model_unsupported for kokoro-82m, got %v", kErr)
		}
		if builderclient.IsRetryable(kErr) {
			t.Fatal("400 onchain_model_unsupported must be a non-retryable permanent refusal")
		}
	})
}
