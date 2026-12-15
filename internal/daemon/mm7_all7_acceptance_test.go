package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/v1verify"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type mm7ModelAcceptanceRecord struct {
	ModelNumber         string   `json:"model_number"`
	EntryName           string   `json:"entry_name"`
	OrderID             string   `json:"order_id"`
	Variant             string   `json:"variant"`
	ColdStartupMS       int64    `json:"cold_startup_ms"`
	HonestVerifyMS      int64    `json:"honest_verify_ms"`
	HonestVote          string   `json:"honest_vote"`
	HonestSlots         []uint32 `json:"honest_slots"`
	FakeRootVerifyMS    int64    `json:"fake_root_verify_ms"`
	FakeRootVote        string   `json:"fake_root_vote"`
	FakeRootSlots       []uint32 `json:"fake_root_slots"`
	LoraMismatchTested  bool     `json:"lora_mismatch_tested,omitempty"`
	LoraMismatchSlots   []uint32 `json:"lora_mismatch_slots,omitempty"`
}

type mm7All7AcceptanceReport struct {
	Schema          string                     `json:"schema"`
	Mode            string                     `json:"mode"`
	TimestampUTC    string                     `json:"timestamp_utc"`
	CortexGitCommit string                     `json:"cortex_git_commit"`
	IVCGitCommit    string                     `json:"ivc_git_commit"`
	WorkerGitCommit string                     `json:"worker_git_commit,omitempty"`
	ModelsCovered   []string                   `json:"models_covered"`
	AllPassed       bool                       `json:"all_passed"`
	Records         []mm7ModelAcceptanceRecord `json:"records"`
}

const mm7All7BundleBuilderPy = `import base64
import hashlib
import io
import json
import math
import sys
from pathlib import Path

import numpy as np
from PIL import Image

from common.ivc_loopback import (
    AUDIO_COSY2_LEAF_LAYOUT,
    AUDIO_F5_LEAF_LAYOUT,
    AUDIO_FISH_LEAF_LAYOUT,
    AUDIO_PIPER_LEAF_LAYOUT,
    IvcOrderContext,
    canonical_wav_44b_header,
    encode_canonical_multi_png_v1,
    encode_z64,
    write_staged_commitment,
)
from common.lora_registry import VerifiedLora
from image_worker.ivc_hooks import (
    ImageCommitmentTrace,
    attach_image_trace_to_order_context,
    build_image_request_params,
    canonical_loras_commitment_sha256,
    record_output_image_payloads,
)
from ivc_audio.mm7_verifier_service import deterministic_test_reference_step_bytes


def make_png_bytes(tag: str, width: int, height: int) -> bytes:
    digest = hashlib.sha256(tag.encode("utf-8")).digest()
    arr = np.zeros((height, width, 3), dtype=np.uint8)
    arr[:, :, 0] = digest[0]
    arr[:, :, 1] = digest[1]
    arr[:, :, 2] = digest[2]
    buf = io.BytesIO()
    Image.fromarray(arr, mode="RGB").save(buf, format="PNG")
    return buf.getvalue()


def synthesize_speech_pcm(sample_rate: int, total_samples: int, voiced_ratio_target: float = 0.88) -> bytes:
    frame_w = max(1, sample_rate // 50)
    n_frames = max(1, total_samples // frame_w)
    voiced_frames = max(1, min(n_frames - 1 if n_frames > 2 else n_frames, int(round(n_frames * voiced_ratio_target))))
    voiced_samples = min(total_samples, voiced_frames * frame_w)
    sig = np.zeros(total_samples, dtype=np.float64)
    t = np.arange(voiced_samples, dtype=np.float64) / float(sample_rate)
    # 440 Hz fundamental + 5.2 kHz harmonic tuned to R_HF ~= -19.6 dB across 22.05/24/44.1 kHz
    # so C3 (RMS & voiced ratio), C4 (clip/jump), and C5 (R_HF) pass M16, M17, M18, and M19 calibrated bounds.
    voiced = (
        0.105 * math.sqrt(2.0) * np.sin(2.0 * math.pi * 440.0 * t)
        + 0.014 * math.sqrt(2.0) * np.sin(2.0 * math.pi * 5200.0 * t)
    )
    fade = min(128, voiced_samples // 4)
    if fade > 0:
        ramp = np.linspace(0.0, 1.0, fade, dtype=np.float64)
        voiced[:fade] *= ramp
        voiced[-fade:] *= ramp[::-1]
    sig[:voiced_samples] = voiced
    pcm_i16 = np.clip(np.round(sig * 32767.0), -32767, 32767).astype("<i2")
    return pcm_i16.tobytes()


def build_image_bundle(
    stage_dir: Path,
    *,
    m_key: str,
    worker_model: str,
    order_id: str,
    seed: int,
    n: int,
    width: int,
    height: int,
    req_steps: int,
    mode: str,
    req_strength: float | None,
    guidance_scale: float,
    face_detailer: bool,
    lora_spec: dict | None,
    omit_committed_loras: bool,
) -> tuple[bytes, bytes]:
    is_flux = m_key == "M13"
    dtype = "bfloat16" if is_flux else "float16"
    req_params = build_image_request_params(
        mode=mode,
        n=n,
        width=width,
        height=height,
        req_steps=req_steps,
        req_strength=req_strength,
        max_steps=50,
        guidance_scale=guidance_scale,
        is_flux=is_flux,
        face_detailer=face_detailer,
        face_max_steps=20 if face_detailer else 0,
        face_strength=0.35 if face_detailer else 0.0,
    )
    eff_steps = int(req_params["effective_steps"])
    face_eff_steps = int(req_params["face_effective_steps"])

    resolved_loras = ()
    order_loras = []
    if lora_spec is not None:
        vl = VerifiedLora(
            lora_id=lora_spec["lora_id"],
            sha256=lora_spec["sha256"],
            path=Path(lora_spec["path"]),
            weight=float(lora_spec["scale_milli"]) / 1000.0,
        )
        resolved_loras = (vl,)
        order_loras = [{"sha256": lora_spec["sha256"], "scale_milli": int(lora_spec["scale_milli"])}]

    trace = ImageCommitmentTrace(
        model_id=worker_model,
        seed=seed,
        num_images=n,
        request_params=req_params,
    )
    if resolved_loras and not omit_committed_loras:
        trace.record_resolved_loras(resolved_loras)

    main_shape = (1, 4, height // 8, width // 8)
    final_pngs: list[bytes] = []
    for img_i in range(n):
        for s_idx in range(eff_steps):
            raw = deterministic_test_reference_step_bytes(
                seed=seed & 0x7FFFFFFFFFFFFFFF,
                model_number=m_key,
                image_or_clause_idx=img_i,
                step_idx=s_idx,
                shape=main_shape,
                dtype_name=dtype,
                order_loras=order_loras,
                stage_tag="main",
            )
            trace.record_main_step_bytes(
                image_idx=img_i,
                shape=main_shape,
                dtype=dtype,
                raw_bytes=raw,
            )
        png_b = make_png_bytes(f"final:{m_key}:{order_id}:{img_i}", width, height)
        if face_detailer:
            base_png = make_png_bytes(f"base:{m_key}:{order_id}:{img_i}", width, height)
            crop_png = make_png_bytes(f"crop:{m_key}:{order_id}:{img_i}:0", 128, 128)
            trace.record_image_base_png(img_i, base_png)
            trace.record_image_face_boxes(
                img_i,
                [{"x1": 32, "y1": 32, "x2": 160, "y2": 160, "score": 0.93, "face_order_idx": 0, "refined": True}],
            )
            f_idx = trace.begin_face_refinement(image_idx=img_i, face_order_idx=0, crop_png_bytes=crop_png)
            face_shape = (1, 4, 32, 32)
            for fs_idx in range(face_eff_steps):
                f_raw = deterministic_test_reference_step_bytes(
                    seed=seed & 0x7FFFFFFFFFFFFFFF,
                    model_number=m_key,
                    image_or_clause_idx=img_i * 1000 + f_idx,
                    step_idx=fs_idx,
                    shape=face_shape,
                    dtype_name=dtype,
                    order_loras=order_loras,
                    stage_tag="face",
                )
                trace.record_face_step_bytes(
                    image_idx=img_i,
                    face_idx=f_idx,
                    shape=face_shape,
                    dtype=dtype,
                    raw_bytes=f_raw,
                )
            trace.end_face_refinement()
        final_pngs.append(png_b)

    ctx = IvcOrderContext(
        order_id=order_id,
        model_id=worker_model,
        seed=seed,
        capture_commitment=True,
        consume_immediately=False,
        pin_on_stage=False,
    )
    attach_image_trace_to_order_context(ctx, trace)
    record_output_image_payloads(ctx, final_pngs)
    if omit_committed_loras:
        ctx.extra_meta["loras"] = []
        ctx.extra_meta["loras_commitment_sha256"] = canonical_loras_commitment_sha256([])
    delivered = encode_canonical_multi_png_v1(final_pngs)
    ctx.output_bytes = delivered
    ivo_path, _ = write_staged_commitment(ctx, sample_rate=0, stage_dir=stage_dir, suffix=".ivo.json")
    return delivered, ivo_path.read_bytes()


def build_audio_bundle(
    stage_dir: Path,
    *,
    m_key: str,
    worker_model: str,
    order_id: str,
    seed: int,
    voice: str,
    speed: float,
) -> tuple[bytes, bytes]:
    ctx = IvcOrderContext(
        order_id=order_id,
        model_id=worker_model,
        seed=seed,
        capture_commitment=True,
        consume_immediately=False,
        pin_on_stage=False,
    )
    req_params: dict[str, object] = {"voice": voice, "speed": float(speed)}

    if m_key == "M16":
        sr = 22050
        committed_units = 44
        n_samples = committed_units * 256
        pcm = synthesize_speech_pcm(sr, n_samples, voiced_ratio_target=0.90)
        phoneme_ids = [1, 14, 27, 39, 2]
        dur_list = [9, 9, 9, 9, 8]
        lw_raw = deterministic_test_reference_step_bytes(
            seed=seed & 0x7FFFFFFFFFFFFFFF,
            model_number="M16",
            image_or_clause_idx=0,
            step_idx=0,
            shape=[len(phoneme_ids)],
            dtype_name="float32",
            stage_tag="piper_logw",
        )
        ctx.audio_leaf_layout = AUDIO_PIPER_LEAF_LAYOUT
        ctx.committed_units = committed_units
        ctx.record_pcm_chunk(pcm)
        ctx.add_audio_typed_leaf("piper_logw", lw_raw)
        ctx.add_audio_typed_leaf("piper_clause_pcm", pcm)
        ctx.clauses.append(
            {
                "clause_idx": 0,
                "phoneme_ids": phoneme_ids,
                "phoneme_len": len(phoneme_ids),
                "committed_dur": dur_list,
                "committed_frames": committed_units,
                "log_w_sha256": hashlib.sha256(lw_raw).hexdigest(),
                "log_w_f32_z64": encode_z64(lw_raw),
                "pcm_offset_bytes": 0,
                "pcm_len_bytes": len(pcm),
                "pcm_samples": n_samples,
                "pcm_sha256": hashlib.sha256(pcm).hexdigest(),
            }
        )
    elif m_key == "M17":
        sr = 44100
        emitted_frames = 10
        n_samples = emitted_frames * 2048
        pcm = synthesize_speech_pcm(sr, n_samples, voiced_ratio_target=0.88)
        prompt_bytes = np.array([[11, 22, 33, 44]], dtype="<i8").tobytes()
        raw_step = deterministic_test_reference_step_bytes(
            seed=seed & 0x7FFFFFFFFFFFFFFF,
            model_number="M17",
            image_or_clause_idx=0,
            step_idx=0,
            shape=[emitted_frames, 9],
            dtype_name="int64",
            stage_tag="fish_raw",
        )
        raw_arr = np.frombuffer(raw_step, dtype="<i8").reshape(emitted_frames, 9)
        comm_bytes = (raw_arr[:, 1:].T & 0x3FF).copy().tobytes()
        ctx.audio_leaf_layout = AUDIO_FISH_LEAF_LAYOUT
        ctx.committed_units = emitted_frames
        ctx.record_pcm_chunk(pcm)
        ctx.add_audio_typed_leaf("fish_raw_tokens", raw_step)
        ctx.clauses.append(
            {
                "subchunk_idx": 0,
                "prompt_len": 4,
                "prompt_sha256": hashlib.sha256(prompt_bytes).hexdigest(),
                "prompt_tokens_shape": [1, 4],
                "prompt_tokens_dtype": "int64",
                "prompt_tokens_z64": encode_z64(prompt_bytes),
                "emitted_frames": emitted_frames,
                "codes_sha256": hashlib.sha256(comm_bytes).hexdigest(),
                "committed_tokens_shape": [8, emitted_frames],
                "committed_tokens_dtype": "int64",
                "committed_tokens_z64": encode_z64(comm_bytes),
                "steps_executed": emitted_frames,
                "raw_step_tokens_sha256": hashlib.sha256(raw_step).hexdigest(),
                "raw_step_tokens_shape": [emitted_frames, 9],
                "raw_step_tokens_dtype": "int64",
                "raw_step_tokens_z64": encode_z64(raw_step),
                "top_p": 0.7,
                "temperature": 0.7,
                "repetition_penalty": 1.2,
            }
        )
    elif m_key == "M18":
        sr = 24000
        nfe_steps = 8
        req_params["nfe_step"] = nfe_steps
        committed_units = 64
        n_samples = committed_units * 256
        pcm = synthesize_speech_pcm(sr, n_samples, voiced_ratio_target=0.88)
        ctx.audio_leaf_layout = AUDIO_F5_LEAF_LAYOUT
        ctx.committed_units = committed_units
        ctx.record_pcm_chunk(pcm)
        per_step_shape = [2, 16, 100]
        # Multi-segment M18 (2 subchunks, explicit philox_c0 = 0 per R2 A1)
        for cl_i in range(2):
            step_bufs: list[bytes] = []
            step_shas: list[str] = []
            for s_idx in range(nfe_steps):
                sb = deterministic_test_reference_step_bytes(
                    seed=seed & 0x7FFFFFFFFFFFFFFF,
                    model_number="M18",
                    image_or_clause_idx=cl_i,
                    step_idx=s_idx,
                    shape=per_step_shape,
                    dtype_name="float16",
                    stage_tag="f5_vel",
                )
                step_bufs.append(sb)
                step_shas.append(hashlib.sha256(sb).hexdigest())
                ctx.add_audio_typed_leaf("f5_vel_step", sb)
            vel_stack = b"".join(step_bufs)
            ctx.clauses.append(
                {
                    "outer_idx": 0,
                    "inner_idx": cl_i,
                    "subchunk_idx": cl_i,
                    "philox_c0": 0,
                    "nfe_steps": nfe_steps,
                    "vel_stack_shape": [nfe_steps, *per_step_shape],
                    "vel_stack_fp16_z64": encode_z64(vel_stack),
                    "vel_fp16_sha256_list": step_shas,
                    "total_duration": 32,
                }
            )
    elif m_key == "M19":
        sr = 24000
        emitted_tokens = [100 + i for i in range(18)]
        all_steps = [[tok] for tok in emitted_tokens]
        committed_units = len(emitted_tokens)
        n_samples = committed_units * 960
        pcm = synthesize_speech_pcm(sr, n_samples, voiced_ratio_target=0.85)
        steps_json_b = json.dumps(all_steps, separators=(",", ":")).encode("ascii")
        emb_shape = [1, 16, 32]
        emb_raw = deterministic_test_reference_step_bytes(
            seed=seed & 0x7FFFFFFFFFFFFFFF,
            model_number="M19",
            image_or_clause_idx=0,
            step_idx=0,
            shape=emb_shape,
            dtype_name="float16",
            stage_tag="cosy2_emb",
        )
        ctx.audio_leaf_layout = AUDIO_COSY2_LEAF_LAYOUT
        ctx.committed_units = committed_units
        ctx.record_pcm_chunk(pcm)
        ctx.add_audio_typed_leaf("cosy2_sampled_steps", steps_json_b)
        ctx.clauses.append(
            {
                "chunk_idx": 0,
                "emitted_tokens": emitted_tokens,
                "all_sampled_steps": all_steps,
                "lm_input_shape": emb_shape,
                "lm_input_dtype": "float16",
                "lm_input_fp16_sha256": hashlib.sha256(emb_raw).hexdigest(),
                "lm_input_embeds_z64": encode_z64(emb_raw),
            }
        )
    else:
        raise ValueError(f"unknown audio model {m_key}")

    ctx.merge_request_params(req_params)
    wav = canonical_wav_44b_header(len(pcm), sr) + pcm
    ctx.output_bytes = wav
    avo_path, _ = write_staged_commitment(ctx, sample_rate=sr, stage_dir=stage_dir, suffix=".avo.json")
    return wav, avo_path.read_bytes()


def main() -> None:
    spec = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    out_dir = Path(spec["out_dir"])
    results = {}
    for item in spec["items"]:
        stage_dir = out_dir / "stage" / item["key"]
        stage_dir.mkdir(parents=True, exist_ok=True)
        if item["kind"] == "image":
            deliv, op = build_image_bundle(
                stage_dir,
                m_key=item["m_key"],
                worker_model=item["worker_model"],
                order_id=item["order_id"],
                seed=int(item["seed"]),
                n=int(item["n"]),
                width=int(item["width"]),
                height=int(item["height"]),
                req_steps=int(item["steps"]),
                mode=item["mode"],
                req_strength=item.get("req_strength"),
                guidance_scale=float(item["guidance_scale"]),
                face_detailer=bool(item["face_detailer"]),
                lora_spec=item.get("lora_spec"),
                omit_committed_loras=bool(item.get("omit_committed_loras", False)),
            )
        else:
            deliv, op = build_audio_bundle(
                stage_dir,
                m_key=item["m_key"],
                worker_model=item["worker_model"],
                order_id=item["order_id"],
                seed=int(item["seed"]),
                voice=item["voice"],
                speed=float(item["speed"]),
            )
        item_dir = out_dir / item["key"]
        item_dir.mkdir(parents=True, exist_ok=True)
        (item_dir / "delivered.bin").write_bytes(deliv)
        (item_dir / "opening.json").write_bytes(op)
        results[item["key"]] = {
            "delivered_path": str(item_dir / "delivered.bin"),
            "opening_path": str(item_dir / "opening.json"),
        }
    (out_dir / "index.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
`

func gitHeadCommitOrUnknown(dir, envKey string) string {
	if envKey != "" {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			return v
		}
	}
	if strings.TrimSpace(dir) == "" {
		return "unknown"
	}
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

func startManagedMM7VerifierService(
	t *testing.T,
	ivcPy, ivcRoot, workerSrc, hubCfgPath, regDir, modelName string,
	port int,
	loraCatPath, voiceRefDir, modelRoot, device string,
	realGPU bool,
) (baseURL string, coldStartupMS int64, stopFn func()) {
	t.Helper()
	t0 := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	args := []string{
		"-m", "ivc_audio.mm7_verifier_service",
		"--reg", regDir,
		"--model", modelName,
		"--hub-audit-config", hubCfgPath,
		"--host", "127.0.0.1",
		"--port", strconv.Itoa(port),
	}
	if strings.TrimSpace(loraCatPath) != "" {
		args = append(args, "--lora-catalog", loraCatPath)
	}
	if strings.TrimSpace(modelRoot) != "" {
		args = append(args, "--model-root", modelRoot)
	}
	if strings.TrimSpace(device) != "" {
		args = append(args, "--device", device)
	}
	if !realGPU {
		args = append(args, "--test-recompute-backend", "deterministic_z64", "--skip-env-class-check-in-test")
	}
	cmd := exec.CommandContext(ctx, ivcPy, args...)
	pyPath := ivcRoot
	if strings.TrimSpace(workerSrc) != "" {
		pyPath = ivcRoot + string(os.PathListSeparator) + workerSrc
	}
	extraEnv := []string{
		"TRUEOPEN_IVC_LOOPBACK_SECRET=" + testMM7LoopbackSecret,
	}
	if strings.TrimSpace(voiceRefDir) != "" {
		extraEnv = append(extraEnv, "TRUEOPEN_VOICE_REF_DIR="+voiceRefDir)
	}
	if realGPU {
		extraEnv = append(extraEnv, "MM7_ALLOW_COHOSTED_M16_TORCH=1")
	}
	cmd.Env = envWithPythonPath(os.Environ(), pyPath, extraEnv...)

	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start mm7_verifier_service (%s): %v", modelName, err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	stopped := false
	stopFn = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		<-exited
	}
	t.Cleanup(stopFn)

	baseURL = fmt.Sprintf("http://127.0.0.1:%d", port)
	waitLimit := 20 * time.Second
	if realGPU {
		waitLimit = 240 * time.Second
	}
	deadline := time.Now().Add(waitLimit)
	for time.Now().Before(deadline) {
		select {
		case wErr := <-exited:
			exited <- wErr
			t.Fatalf("mm7_verifier_service (%s) exited prematurely (%v); logs:\n%s", modelName, wErr, outBuf.String())
		default:
		}
		req, _ := http.NewRequest(http.MethodGet, baseURL+"/healthz", nil)
		req.Header.Set(imgvid.HeaderMM7Token, testMM7LoopbackSecret)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return baseURL, time.Since(t0).Milliseconds(), stopFn
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("mm7_verifier_service (%s) on %s failed to become ready within %s; logs:\n%s", modelName, baseURL, waitLimit, outBuf.String())
	return "", 0, stopFn
}

func writeAll7AcceptanceReport(t *testing.T, outPath string, report mm7All7AcceptanceReport) {
	t.Helper()
	if strings.TrimSpace(outPath) == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		t.Fatalf("mkdir report dir: %v", err)
	}
	raw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatalf("marshal acceptance report: %v", err)
	}
	if err := os.WriteFile(outPath, append(raw, '\n'), 0o644); err != nil {
		t.Fatalf("write acceptance report %s: %v", outPath, err)
	}
}

// TestMM7All7ModelsCheckerToResidentServiceAcceptance exercises ALL 7 registered MM7
// models (M13..M19) end-to-end through Go cortex (imgvid.Checker / v1verify.StepComputer)
// -> thin client `python -m ivc_audio.mm7_v1_cli verify` -> warm single-model resident
// `python -m ivc_audio.mm7_verifier_service` (R3-1 Acceptance & R3-10):
//   - When MM7_REAL_4090_BUNDLE_DIR is set, runs sequentially against real stock 24 GB
//     RTX 4090 GPU/ORT weights & bundles (no --test-recompute-backend) and writes a
//     provenance-locked JSON report to MM7_REAL_4090_ACCEPTANCE_OUT.
//   - Otherwise runs all 7 models (M13 n=1 & n=2, M14 face+LoRA, M15 source+mask+face+LoRA,
//     M16 Piper mm7-tts-v1, M17 Fish mm7-speech-v1, M18 F5 multi-segment, M19 CosyVoice2)
//     against real mm7_v1_cli + real mm7_verifier_service (--test-recompute-backend deterministic_z64),
//     verifying honest PASS, fake-root HARD_REJECT (R3-10), and LoRA-mismatch HARD_REJECT (R3-4.1).
func TestMM7All7ModelsCheckerToResidentServiceAcceptance(t *testing.T) {
	realBundleDir := strings.TrimSpace(os.Getenv("MM7_REAL_4090_BUNDLE_DIR"))
	if realBundleDir != "" {
		runMM7All7Real4090BundleAcceptance(t, realBundleDir)
		return
	}

	_, workerSrc, ivcPy, ivcRoot := locateMM7WorkerAndIVC(t)
	t.Setenv("PYTHONPATH", ivcRoot)
	t.Setenv("TRUEOPEN_IVC_LOOPBACK_SECRET", testMM7LoopbackSecret)

	ctx := context.Background()
	rootDir := t.TempDir()

	// 1. Build distinct whitelisted Flux (M13) and SDXL (M14, M15) LoRAs + lora_catalog.yaml.
	loraRoot := filepath.Join(rootDir, "whitelisted-loras")
	if err := os.MkdirAll(loraRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	fluxLoraBytes, fluxLoraSHA := buildValidSafetensorsLoRA()
	sdxlLoraBytes := bytes.Clone(fluxLoraBytes)
	sdxlLoraBytes[len(sdxlLoraBytes)-13] = 0x3f // finite F32 0.5 in element 0
	sdxlSum := sha256.Sum256(sdxlLoraBytes)
	sdxlLoraSHA := hex.EncodeToString(sdxlSum[:])

	fluxLoraPath := filepath.Join(loraRoot, "flux-style.safetensors")
	sdxlLoraPath := filepath.Join(loraRoot, "sdxl-style.safetensors")
	if err := os.WriteFile(fluxLoraPath, fluxLoraBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sdxlLoraPath, sdxlLoraBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	loraCatPath := filepath.Join(rootDir, "lora_catalog.yaml")
	loraCatYAML := fmt.Sprintf(
		"lora_root: %s\nloras:\n"+
			"  - lora_id: flux-style\n    filename: flux-style.safetensors\n    sha256: %s\n    compatible_models: [\"flux-dev-fp8\"]\n    default_weight: 0.85\n    max_weight: 1.5\n"+
			"  - lora_id: sdxl-style\n    filename: sdxl-style.safetensors\n    sha256: %s\n    compatible_models: [\"illustrious-xl\", \"outfit-swap-xl\"]\n    default_weight: 0.80\n    max_weight: 1.5\n",
		loraRoot, fluxLoraSHA, sdxlLoraSHA,
	)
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
	for _, vf := range []string{"fish_female_01.wav", "f5_en_female_01.wav", "cosy2_female_01.wav"} {
		if err := os.WriteFile(filepath.Join(voiceRefDir, vf), []byte("preset-ref"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// 2. Load real calibrated thresholds for M13..M19 from mm7_v1_hub_model_audit_configs.json
	//    and construct a single wire-§3 integer-only ivc-registry-1 document for ALL 7 models.
	srcHubBytes, err := os.ReadFile(filepath.Join(ivcRoot, "configs", "mm7_v1_hub_model_audit_configs.json"))
	if err != nil {
		t.Fatalf("read mm7_v1_hub_model_audit_configs.json: %v", err)
	}
	var hubDoc map[string]any
	if err := json.Unmarshal(srcHubBytes, &hubDoc); err != nil {
		t.Fatalf("parse mm7_v1_hub_model_audit_configs.json: %v", err)
	}
	hubModels := hubDoc["models"].(map[string]any)
	fluxWL := []map[string]any{{"lora_id": "flux-style", "sha256": fluxLoraSHA, "max_scale_milli": 1500}}
	sdxlWL := []map[string]any{{"lora_id": "sdxl-style", "sha256": sdxlLoraSHA, "max_scale_milli": 1500}}
	hubModels["M13"].(map[string]any)["registered_lora_whitelist"] = fluxWL
	hubModels["M14"].(map[string]any)["registered_lora_whitelist"] = sdxlWL
	hubModels["M15"].(map[string]any)["registered_lora_whitelist"] = sdxlWL
	for _, mk := range []string{"M16", "M17", "M18", "M19"} {
		hubModels[mk].(map[string]any)["registered_lora_whitelist"] = []any{}
	}
	hubCfgPath := filepath.Join(rootDir, "hub_audit_config.json")
	hubCfgRaw, err := json.MarshalIndent(hubDoc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hubCfgPath, hubCfgRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	topThresholds := map[string]any{}
	for _, mk := range []string{"M13", "M14", "M15", "M16", "M17", "M18", "M19"} {
		topThresholds[mk] = hubModels[mk].(map[string]any)["verifier_internal_thresholds"]
	}

	envClassRaw := queryHostHardwareClassJSON(t, ivcPy, ivcRoot)
	envClassID, err := imgvid.EnvClassID(envClassRaw)
	if err != nil {
		t.Fatal(err)
	}
	loraOrderSpec := map[string]any{
		"form":            "imgvid-lora-v1",
		"max_loras":       4,
		"scale_milli_min": 0,
		"scale_milli_max": 1500,
		"apply":           "peft",
		"file":            map[string]any{"format": "safetensors-lora-v1", "max_bytes": 10485760},
	}
	refSpec256 := map[string]any{"format": "png-rgb8", "width": 256, "height": 256, "max_bytes": 524288}

	regDoc := map[string]any{
		"format":                       "ivc-registry-1",
		"env_class_id":                 envClassID,
		"env_class":                    json.RawMessage(envClassRaw),
		"verifier_internal_thresholds": topThresholds,
		"models": map[string]any{
			"flux-dev-fp8": map[string]any{
				"kind":                      "image",
				"worker_model":              "flux-dev-fp8",
				"model_number":              "M13",
				"calls_per_step":            1,
				"face_detailer":             false,
				"guidance_milli_min":        3500,
				"guidance_milli_max":        3500,
				"reference_roles":           []string{"image"},
				"registered_lora_whitelist": fluxWL,
				"specs": []map[string]any{
					{"width": 256, "height": 256, "frames": nil, "steps": 4, "batch_cap": 1, "work_units": 150, "references": 1, "loras": 1},
					{"width": 256, "height": 256, "frames": nil, "steps": 4, "batch_cap": 1, "n": 2, "work_units": 200, "references": 0, "loras": 0},
				},
				"order_input": map[string]any{
					"form":               "imgvid-ref-v1",
					"guidance_milli_min": 3500,
					"guidance_milli_max": 3500,
					"negative_prompt":    "any",
					"reference_roles":    []string{"image"},
					"reference":          refSpec256,
					"lora":               loraOrderSpec,
				},
			},
			"illustrious-xl": map[string]any{
				"kind":                      "image",
				"worker_model":              "illustrious-xl",
				"model_number":              "M14",
				"calls_per_step":            1,
				"face_detailer":             true,
				"face_strength_milli":       350,
				"guidance_milli_min":        7000,
				"guidance_milli_max":        7000,
				"reference_roles":           []string{"image"},
				"registered_lora_whitelist": sdxlWL,
				"specs": []map[string]any{
					{"width": 256, "height": 256, "frames": nil, "steps": 8, "batch_cap": 1, "work_units": 160, "references": 0, "loras": 1},
				},
				"order_input": map[string]any{
					"form":               "imgvid-ref-v1",
					"guidance_milli_min": 7000,
					"guidance_milli_max": 7000,
					"negative_prompt":    "any",
					"reference_roles":    []string{"image"},
					"reference":          refSpec256,
					"lora":               loraOrderSpec,
				},
			},
			"outfit-swap-xl": map[string]any{
				"kind":                      "image",
				"worker_model":              "outfit-swap-xl",
				"model_number":              "M15",
				"calls_per_step":            1,
				"face_detailer":             true,
				"face_strength_milli":       350,
				"strength_milli":            850,
				"guidance_milli_min":        7500,
				"guidance_milli_max":        7500,
				"reference_roles":           []string{"image", "mask"},
				"registered_lora_whitelist": sdxlWL,
				"specs": []map[string]any{
					{"width": 256, "height": 256, "frames": nil, "steps": 8, "batch_cap": 1, "work_units": 180, "references": 2, "loras": 1},
				},
				"order_input": map[string]any{
					"form":               "imgvid-ref-v1",
					"guidance_milli_min": 7500,
					"guidance_milli_max": 7500,
					"negative_prompt":    "any",
					"reference_roles":    []string{"image", "mask"},
					"reference":          refSpec256,
					"lora":               loraOrderSpec,
				},
			},
			"piper-en-lessac": map[string]any{
				"kind":                      "speech",
				"worker_model":              "piper-en-lessac",
				"model_number":              "M16",
				"samples_per_frame":         256,
				"registered_lora_whitelist": []any{},
				"speech": map[string]any{
					"input":           "mm7-tts-v1",
					"units":           "weighted-v1",
					"speed_milli_min": 500,
					"speed_milli_max": 2000,
					"sample_rate":     22050,
					"channels":        1,
					"chunk_samples":   256,
					"voices":          []string{"en_US-lessac-medium"},
				},
				"specs": []map[string]any{
					{"max_units": 128, "max_frames": 4000, "work_units": 40},
				},
			},
			"fish-speech-1.5": map[string]any{
				"kind":                      "speech",
				"worker_model":              "fish-speech-1.5",
				"model_number":              "M17",
				"samples_per_frame":         2048,
				"registered_lora_whitelist": []any{},
				"speech": map[string]any{
					"input":           "mm7-speech-v1",
					"speed_milli_min": 1000,
					"speed_milli_max": 1000,
					"sample_rate":     44100,
					"channels":        1,
					"chunk_samples":   2048,
					"voices":          []string{"fish_female_01"},
				},
				"order_input": map[string]any{
					"form":            "mm7-speech-v1",
					"voices":          []string{"fish_female_01"},
					"speed_milli_min": 1000,
					"speed_milli_max": 1000,
					"allow_phonemes":  false,
					"allow_instruct":  false,
				},
				"specs": []map[string]any{
					{"max_units": 128, "max_frames": 512, "work_units": 80},
				},
			},
			"f5-tts": map[string]any{
				"kind":                      "speech",
				"worker_model":              "f5-tts",
				"model_number":              "M18",
				"samples_per_frame":         256,
				"nfe_steps":                 8,
				"registered_lora_whitelist": []any{},
				"speech": map[string]any{
					"input":           "mm7-speech-v1",
					"speed_milli_min": 500,
					"speed_milli_max": 2000,
					"sample_rate":     24000,
					"channels":        1,
					"chunk_samples":   256,
					"voices":          []string{"f5_en_female_01"},
				},
				"order_input": map[string]any{
					"form":            "mm7-speech-v1",
					"voices":          []string{"f5_en_female_01"},
					"speed_milli_min": 500,
					"speed_milli_max": 2000,
					"allow_phonemes":  false,
					"allow_instruct":  false,
				},
				"specs": []map[string]any{
					{"max_units": 256, "max_frames": 4000, "work_units": 100},
				},
			},
			"cosyvoice2-0.5b": map[string]any{
				"kind":                      "speech",
				"worker_model":              "cosyvoice2-0.5b",
				"model_number":              "M19",
				"samples_per_frame":         960,
				"registered_lora_whitelist": []any{},
				"speech": map[string]any{
					"input":           "mm7-speech-v1",
					"speed_milli_min": 500,
					"speed_milli_max": 2000,
					"sample_rate":     24000,
					"channels":        1,
					"chunk_samples":   960,
					"voices":          []string{"cosy2_female_01"},
				},
				"order_input": map[string]any{
					"form":            "mm7-speech-v1",
					"voices":          []string{"cosy2_female_01"},
					"speed_milli_min": 500,
					"speed_milli_max": 2000,
					"allow_phonemes":  false,
					"allow_instruct":  false,
				},
				"specs": []map[string]any{
					{"max_units": 256, "max_frames": 2000, "work_units": 90},
				},
			},
		},
	}

	regRawBytes, err := json.MarshalIndent(regDoc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	regSum := sha256.Sum256(regRawBytes)
	regSHA := hex.EncodeToString(regSum[:])

	baseRegDir := filepath.Join(rootDir, "reg-base")
	if err := os.MkdirAll(baseRegDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseRegDir, "registry.json"), regRawBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseRegDir, "registry.sha256"), []byte(regSHA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	registry, err := LoadDiffusionRegistry(filepath.Join(baseRegDir, "registry.json"), regSHA)
	if err != nil {
		t.Fatalf("LoadDiffusionRegistry all-7 models: %v", err)
	}

	// 3. Generate authentic worker-format openings + delivered files for ALL 7 models.
	refImgB64 := base64.StdEncoding.EncodeToString(buildCanonicalRGB8PNG(256, 256))
	maskImgB64 := base64.StdEncoding.EncodeToString(buildCanonicalRGB8PNG(256, 256))

	type modelCaseSpec struct {
		key                string
		mKey               string
		entryName          string
		variant            string
		isSpeech           bool
		workUnits          uint64
		seed               uint64
		orderID            [32]byte
		orderInput         []byte
		passMaxSlots       []uint32
		builderItem        map[string]any
		loraMismatchKey    string
		loraMismatchItem   map[string]any
	}

	detID := func(tag string) ([32]byte, string) {
		sum := sha256.Sum256([]byte("mm7-all7-acceptance|" + tag))
		return sum, hex.EncodeToString(sum[:])
	}

	fluxLoraSpec := map[string]any{"lora_id": "flux-style", "sha256": fluxLoraSHA, "path": fluxLoraPath, "scale_milli": 850}
	sdxlLoraSpec := map[string]any{"lora_id": "sdxl-style", "sha256": sdxlLoraSHA, "path": sdxlLoraPath, "scale_milli": 800}

	m13ID, m13Hex := detID("M13-n1-edits-lora")
	m13N2ID, m13N2Hex := detID("M13-n2-multipng")
	m14ID, m14Hex := detID("M14-face-lora")
	m15ID, m15Hex := detID("M15-inpaint-mask-face-lora")
	m16ID, m16Hex := detID("M16-piper-tts")
	m17ID, m17Hex := detID("M17-fish-speech")
	m18ID, m18Hex := detID("M18-f5-multiseg")
	m19ID, m19Hex := detID("M19-cosyvoice2")

	cases := []modelCaseSpec{
		{
			key:          "m13_n1",
			mKey:         "M13",
			entryName:    "flux-dev-fp8",
			variant:      "n=1_edits_lora",
			workUnits:    150,
			seed:         13001,
			orderID:      m13ID,
			orderInput:   []byte(fmt.Sprintf(`{"prompt":"neon observatory","negative_prompt":"","seed":"13001","guidance_milli":3500,"reference_images":[%q],"loras":[{"sha256":%q,"scale_milli":850}]}`, refImgB64, fluxLoraSHA)),
			passMaxSlots: []uint32{10_000, 10_000},
			builderItem: map[string]any{
				"key": "m13_n1", "kind": "image", "m_key": "M13", "worker_model": "flux-dev-fp8",
				"order_id": m13Hex, "seed": 13001, "n": 1, "width": 256, "height": 256, "steps": 4,
				"mode": "img2img", "req_strength": 0.75, "guidance_scale": 3.5, "face_detailer": false,
				"lora_spec": fluxLoraSpec,
			},
			loraMismatchKey: "m13_omit_lora",
			loraMismatchItem: map[string]any{
				"key": "m13_omit_lora", "kind": "image", "m_key": "M13", "worker_model": "flux-dev-fp8",
				"order_id": m13Hex, "seed": 13001, "n": 1, "width": 256, "height": 256, "steps": 4,
				"mode": "img2img", "req_strength": 0.75, "guidance_scale": 3.5, "face_detailer": false,
				"lora_spec": fluxLoraSpec, "omit_committed_loras": true,
			},
		},
		{
			key:          "m13_n2",
			mKey:         "M13",
			entryName:    "flux-dev-fp8",
			variant:      "n=2_multi_png_v1",
			workUnits:    200,
			seed:         13002,
			orderID:      m13N2ID,
			orderInput:   []byte(`{"prompt":"twin coastal lighthouses","negative_prompt":"","seed":"13002","guidance_milli":3500,"reference_images":[],"loras":[]}`),
			passMaxSlots: []uint32{10_000, 10_000},
			builderItem: map[string]any{
				"key": "m13_n2", "kind": "image", "m_key": "M13", "worker_model": "flux-dev-fp8",
				"order_id": m13N2Hex, "seed": 13002, "n": 2, "width": 256, "height": 256, "steps": 4,
				"mode": "txt2img", "guidance_scale": 3.5, "face_detailer": false,
			},
		},
		{
			key:          "m14_face_lora",
			mKey:         "M14",
			entryName:    "illustrious-xl",
			variant:      "face_detailer_whitelisted_lora",
			workUnits:    160,
			seed:         14001,
			orderID:      m14ID,
			orderInput:   []byte(fmt.Sprintf(`{"prompt":"anime astronomer portrait","negative_prompt":"lowres","seed":"14001","guidance_milli":7000,"reference_images":[],"loras":[{"sha256":%q,"scale_milli":800}]}`, sdxlLoraSHA)),
			passMaxSlots: []uint32{7_765, 5_070},
			builderItem: map[string]any{
				"key": "m14_face_lora", "kind": "image", "m_key": "M14", "worker_model": "illustrious-xl",
				"order_id": m14Hex, "seed": 14001, "n": 1, "width": 256, "height": 256, "steps": 8,
				"mode": "txt2img", "guidance_scale": 7.0, "face_detailer": true,
				"lora_spec": sdxlLoraSpec,
			},
			loraMismatchKey: "m14_omit_lora",
			loraMismatchItem: map[string]any{
				"key": "m14_omit_lora", "kind": "image", "m_key": "M14", "worker_model": "illustrious-xl",
				"order_id": m14Hex, "seed": 14001, "n": 1, "width": 256, "height": 256, "steps": 8,
				"mode": "txt2img", "guidance_scale": 7.0, "face_detailer": true,
				"lora_spec": sdxlLoraSpec, "omit_committed_loras": true,
			},
		},
		{
			key:          "m15_inpaint_mask_face_lora",
			mKey:         "M15",
			entryName:    "outfit-swap-xl",
			variant:      "source_plus_mask_face_detailer_lora",
			workUnits:    180,
			seed:         15001,
			orderID:      m15ID,
			orderInput:   []byte(fmt.Sprintf(`{"prompt":"tailored winter coat","negative_prompt":"blurry","seed":"15001","guidance_milli":7500,"reference_images":[%q,%q],"loras":[{"sha256":%q,"scale_milli":800}]}`, refImgB64, maskImgB64, sdxlLoraSHA)),
			passMaxSlots: []uint32{3_110, 2_500},
			builderItem: map[string]any{
				"key": "m15_inpaint_mask_face_lora", "kind": "image", "m_key": "M15", "worker_model": "outfit-swap-xl",
				"order_id": m15Hex, "seed": 15001, "n": 1, "width": 256, "height": 256, "steps": 8,
				"mode": "inpaint", "req_strength": 0.85, "guidance_scale": 7.5, "face_detailer": true,
				"lora_spec": sdxlLoraSpec,
			},
			loraMismatchKey: "m15_omit_lora",
			loraMismatchItem: map[string]any{
				"key": "m15_omit_lora", "kind": "image", "m_key": "M15", "worker_model": "outfit-swap-xl",
				"order_id": m15Hex, "seed": 15001, "n": 1, "width": 256, "height": 256, "steps": 8,
				"mode": "inpaint", "req_strength": 0.85, "guidance_scale": 7.5, "face_detailer": true,
				"lora_spec": sdxlLoraSpec, "omit_committed_loras": true,
			},
		},
		{
			key:          "m16_piper",
			mKey:         "M16",
			entryName:    "piper-en-lessac",
			variant:      "speech_mm7_tts_v1",
			isSpeech:     true,
			workUnits:    40,
			seed:         16001,
			orderID:      m16ID,
			orderInput:   []byte(`{"text":"Verifiable CPU ONNX speech check.","voice":"en_US-lessac-medium","speed_milli":1000,"seed":"16001"}`),
			passMaxSlots: []uint32{2_000, 3_906},
			builderItem: map[string]any{
				"key": "m16_piper", "kind": "speech", "m_key": "M16", "worker_model": "piper-en-lessac",
				"order_id": m16Hex, "seed": 16001, "voice": "en_US-lessac-medium", "speed": 1.0,
			},
		},
		{
			key:          "m17_fish",
			mKey:         "M17",
			entryName:    "fish-speech-1.5",
			variant:      "speech_mm7_speech_v1",
			isSpeech:     true,
			workUnits:    80,
			seed:         17001,
			orderID:      m17ID,
			orderInput:   []byte(`{"text":"Fish Speech parallel DualAR prefill verification.","voice":"fish_female_01","speed_milli":1000,"seed":"17001"}`),
			passMaxSlots: []uint32{15_000},
			builderItem: map[string]any{
				"key": "m17_fish", "kind": "speech", "m_key": "M17", "worker_model": "fish-speech-1.5",
				"order_id": m17Hex, "seed": 17001, "voice": "fish_female_01", "speed": 1.0,
			},
		},
		{
			key:          "m18_f5_multiseg",
			mKey:         "M18",
			entryName:    "f5-tts",
			variant:      "multiseg_speech_philox_c0",
			isSpeech:     true,
			workUnits:    100,
			seed:         18001,
			orderID:      m18ID,
			orderInput:   []byte(`{"text":"First clause of F5 speech. Second cross-faded clause.","voice":"f5_en_female_01","speed_milli":1000,"seed":"18001"}`),
			passMaxSlots: []uint32{5_000, 5_000},
			builderItem: map[string]any{
				"key": "m18_f5_multiseg", "kind": "speech", "m_key": "M18", "worker_model": "f5-tts",
				"order_id": m18Hex, "seed": 18001, "voice": "f5_en_female_01", "speed": 1.0,
			},
		},
		{
			key:          "m19_cosyvoice2",
			mKey:         "M19",
			entryName:    "cosyvoice2-0.5b",
			variant:      "speech_qwen2lm_prefill",
			isSpeech:     true,
			workUnits:    90,
			seed:         19001,
			orderID:      m19ID,
			orderInput:   []byte(`{"text":"CosyVoice two-branch nucleus RAS verification.","voice":"cosy2_female_01","speed_milli":1000,"seed":"19001"}`),
			passMaxSlots: []uint32{8_000},
			builderItem: map[string]any{
				"key": "m19_cosyvoice2", "kind": "speech", "m_key": "M19", "worker_model": "cosyvoice2-0.5b",
				"order_id": m19Hex, "seed": 19001, "voice": "cosy2_female_01", "speed": 1.0,
			},
		},
	}

	var allBuilderItems []map[string]any
	for _, tc := range cases {
		allBuilderItems = append(allBuilderItems, tc.builderItem)
		if tc.loraMismatchItem != nil {
			allBuilderItems = append(allBuilderItems, tc.loraMismatchItem)
		}
	}
	bundlesDir := filepath.Join(rootDir, "generated-bundles")
	builderScript := filepath.Join(rootDir, "build_all7_bundles.py")
	if err := os.WriteFile(builderScript, []byte(mm7All7BundleBuilderPy), 0o600); err != nil {
		t.Fatal(err)
	}
	specPath := filepath.Join(rootDir, "build_spec.json")
	specBytes, err := json.Marshal(map[string]any{"out_dir": bundlesDir, "items": allBuilderItems})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(specPath, specBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	buildCmd := exec.Command(ivcPy, builderScript, specPath)
	buildCmd.Env = envWithPythonPath(os.Environ(), workerSrc+string(os.PathListSeparator)+ivcRoot)
	if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("build all-7 worker bundles failed: %v\n%s", bErr, string(out))
	}
	var builtIndex map[string]struct {
		DeliveredPath string `json:"delivered_path"`
		OpeningPath   string `json:"opening_path"`
	}
	idxRaw, err := os.ReadFile(filepath.Join(bundlesDir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(idxRaw, &builtIndex); err != nil {
		t.Fatal(err)
	}

	// 4. Launch one real resident mm7_verifier_service per model (M13..M19) and wire
	//    real Go v1verify.StepComputer -> imgvid.Decide -> imgvid.Checker -> mm7_v1_cli!
	entryNames := []string{
		"flux-dev-fp8",
		"illustrious-xl",
		"outfit-swap-xl",
		"piper-en-lessac",
		"fish-speech-1.5",
		"f5-tts",
		"cosyvoice2-0.5b",
	}
	regHashByEntry := map[string]string{}
	modelIDByEntry := map[string][]byte{}
	checkerByRegHash := map[string]*imgvid.Checker{}
	coldStartupByEntry := map[string]int64{}
	profiles := map[string]chainclient.CurrentModelProfileSnapshot{}

	checkerWorkDir := filepath.Join(rootDir, "verifier-work")
	panelStore := DiffusionPanelStore{Dir: filepath.Join(checkerWorkDir, "v1-material")}

	for idx, entryName := range entryNames {
		regHash, mErr := imgvid.ModelID(registry.EnvClassID, registry.Models[entryName])
		if mErr != nil {
			t.Fatalf("ModelID(%s): %v", entryName, mErr)
		}
		regHashByEntry[entryName] = regHash

		mRegDir := filepath.Join(rootDir, "reg-"+entryName)
		if err := os.MkdirAll(mRegDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(mRegDir, "registry.json"), regRawBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(mRegDir, "registry.sha256"), []byte(regSHA+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		svcURL, coldMS, _ := startManagedMM7VerifierService(
			t, ivcPy, ivcRoot, workerSrc, hubCfgPath, mRegDir, entryName,
			freeLoopbackPort(t), loraCatPath, voiceRefDir, "", "", false,
		)
		coldStartupByEntry[entryName] = coldMS
		writeVerifierServiceConfig(t, mRegDir, svcURL)

		chk := imgvid.NewChecker(ivcPy, []string{"-m", "ivc_audio.mm7_v1_cli"}, mRegDir, filepath.Join(checkerWorkDir, entryName))
		chk.VoiceRefDir = voiceRefDir
		checkerByRegHash[regHash] = chk

		midBytes := bytes.Repeat([]byte{byte(0xa1 + idx)}, 32)
		midHex := hex.EncodeToString(midBytes)
		modelIDByEntry[entryName] = midBytes

		entryObj, eErr := registry.Entry(entryName)
		if eErr != nil {
			t.Fatal(eErr)
		}
		taskTypeStr := "IMAGE_GENERATION"
		if entryObj.IsSpeech() {
			taskTypeStr = "SPEECH_GENERATION"
		}
		var snap chainclient.CurrentModelProfileSnapshot
		snap.Profile.RuntimeClass = chainclient.RuntimeClassDiffusionStepSample
		snap.Profile.TaskTypes = []string{taskTypeStr}
		snap.Profile.VerificationProfile.EvidenceSchema.SchemaVersion = 1
		snap.Profile.VerificationProfile.EvidenceSchema.RequiredInferEvidence = []chainclient.CurrentInferEvidenceRequirementSnapshot{{
			EvidenceKind:            int32(nodewire.EvidenceKindWorkerAnchorOpening),
			CommitmentSchemaVersion: 3,
			MaxEncodedSizeBytes:     chainclient.NewUint64String(64 << 20),
			RegistrationHash:        regHash,
		}}
		profiles[midHex] = snap
	}

	workUnitsByTask := map[[32]byte]uint64{}
	stepComputer := v1verify.StepComputer{
		Decide: func(ctx context.Context, task imgvid.PanelTask, m imgvid.Material) (imgvid.Vote, error) {
			chk := checkerByRegHash[task.RegistrationHash]
			if chk == nil {
				return imgvid.Vote{}, fmt.Errorf("missing checker for registration %s", task.RegistrationHash)
			}
			return imgvid.Decide(ctx, task, registry, m, panelStore, chk)
		},
		Profiles: mm7StaticProfileReader{profiles: profiles},
		Extra:    WrapWithLocalLoraMaterial(nil, "", loraCatalog),
		WorkUnits: func(_ context.Context, id [32]byte) (uint64, error) {
			w, ok := workUnitsByTask[id]
			if !ok {
				return 0, fmt.Errorf("missing work units for %x", id)
			}
			return w, nil
		},
	}

	stepSeed := sha256.Sum256([]byte("mm7-all7-acceptance-step-seed"))

	runStepCompute := func(
		t *testing.T,
		tc modelCaseSpec,
		deliveredBytes, openingBytes []byte,
		anchorRoot [32]byte,
	) (v1verify.Sample, int64) {
		t.Helper()
		workUnitsByTask[tc.orderID] = tc.workUnits
		bundle := auditmaterial.Bundle{Files: []auditmaterial.File{
			{Name: auditmaterial.InputName, Data: bytes.Clone(tc.orderInput)},
			{Name: auditmaterial.OutputName, Data: bytes.Clone(deliveredBytes)},
			{Name: AuditMaterialOpeningName, Data: bytes.Clone(openingBytes)},
		}}
		packed, err := auditmaterial.Pack(bundle)
		bundle.Zero()
		if err != nil {
			t.Fatalf("auditmaterial.Pack: %v", err)
		}
		key, err := auditmaterial.NewKey()
		if err != nil {
			t.Fatal(err)
		}
		defer key.Zero()
		envelope, err := auditmaterial.Seal("trueopen-devnet-1", tc.orderID, key, packed)
		auditmaterial.ZeroBytes(packed)
		if err != nil {
			t.Fatalf("auditmaterial.Seal: %v", err)
		}
		envHash := sha256.Sum256(envelope)
		fp := auditmaterial.Fingerprint("trueopen-devnet-1", tc.orderID, key)
		inHash := sha256.Sum256(tc.orderInput)
		outHash := sha256.Sum256(deliveredBytes)
		taskHash := codec.HashBytes([]byte("all7-task-hash-" + tc.key))

		receiptUnits := tc.workUnits
		protoTaskType := sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION
		if tc.isSpeech {
			protoTaskType = sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION
			entryObj, _ := registry.Entry(tc.entryName)
			frames, fErr := imgvid.CanonicalWAVFrames(deliveredBytes, entryObj.Speech.Channels, entryObj.Speech.SampleRate)
			if fErr != nil {
				t.Fatalf("%s CanonicalWAVFrames: %v", tc.mKey, fErr)
			}
			receiptUnits = (frames * 1000) / entryObj.Speech.SampleRate
		}

		lock := &taskv1.MaterialLockState{
			SizeBytes:      uint64(len(envelope)),
			BundleHash:     envHash[:],
			KeyFingerprint: fp[:],
		}
		facts := v1verify.Facts{
			TaskType:          protoTaskType,
			AcceptedTaskHash:  taskHash[:],
			AcceptedInputHash: inHash[:],
			ModelID:           modelIDByEntry[tc.entryName],
			ProfileVersion:    1,
			Receipt: &taskv1.InferReceiptState{
				WinnerWorker:           "trueopen1worker",
				OutputHash:             outHash[:],
				OutputSizeBytes:        uint64(len(deliveredBytes)),
				GeneratedTokenCount:    receiptUnits,
				GenerationParamsDigest: bytes.Repeat([]byte{0x44}, 32),
				RequiredEvidenceCommitments: []*taskv1.EvidenceCommitmentV1{{
					EvidenceKind:       sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING,
					EvidenceHashOrRoot: anchorRoot[:],
					EncodedSizeBytes:   uint64(len(openingBytes)),
				}},
			},
		}
		checked, err := v1verify.CheckMaterial("trueopen-devnet-1", tc.orderID, lock, facts, v1verify.Download{
			Envelope: envelope,
			Key:      key,
		}, 1<<28)
		if err != nil {
			t.Fatalf("%s CheckMaterial: %v", tc.mKey, err)
		}
		defer checked.Zero()

		hardSlots := make([]uint32, len(tc.passMaxSlots))
		for i := range hardSlots {
			hardSlots[i] = v1verify.StepSlotReject
		}
		view := &taskv1.V1AuditMaterialViewV1{
			TaskId:       tc.orderID[:],
			AuditKnown:   true,
			Sampled:      true,
			DrawHeight:   105,
			AnchorHeight: 100,
			Worker:       "trueopen1worker",
			Panel: &taskv1.V1PanelAssignmentState{
				StepSeed: stepSeed[:],
				Judge: &taskv1.V1JudgeSnapshotV1{
					StepPassMaxFp_1E6:       tc.passMaxSlots,
					StepHardRejectMinFp_1E6: hardSlots,
				},
			},
		}
		t0 := time.Now()
		sample, err := stepComputer.Compute(ctx, v1verify.ComputeInput{
			ChainID:  "trueopen-devnet-1",
			TaskID:   tc.orderID,
			Verifier: "trueopen1verifier",
			Facts:    facts,
			View:     view,
			Bundle:   checked,
		})
		if err != nil {
			t.Fatalf("%s (%s) StepComputer.Compute failed: %v", tc.mKey, tc.variant, err)
		}
		return sample, time.Since(t0).Milliseconds()
	}

	var records []mm7ModelAcceptanceRecord
	seenModels := map[string]bool{}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.mKey+"_"+tc.variant, func(t *testing.T) {
			bPaths, ok := builtIndex[tc.key]
			if !ok {
				t.Fatalf("missing generated bundle for %s", tc.key)
			}
			deliveredBytes, err := os.ReadFile(bPaths.DeliveredPath)
			if err != nil {
				t.Fatal(err)
			}
			openingBytes, err := os.ReadFile(bPaths.OpeningPath)
			if err != nil {
				t.Fatal(err)
			}
			regHash := regHashByEntry[tc.entryName]
			entryObj, err := registry.Entry(tc.entryName)
			if err != nil {
				t.Fatal(err)
			}
			ivcTaskType := imgvid.ImageGeneration
			if tc.isSpeech {
				ivcTaskType = imgvid.SpeechGeneration
			}
			req, err := imgvid.BuildRequest(registry, regHash, tc.workUnits, ivcTaskType, hex.EncodeToString(tc.orderID[:]), tc.orderInput)
			if err != nil {
				t.Fatalf("%s BuildRequest: %v", tc.mKey, err)
			}
			opSum := sha256.Sum256(openingBytes)
			inSum := sha256.Sum256(tc.orderInput)
			anchorRoot, _, _, err := imgvid.MM7AnchorTree(entryObj, req, deliveredBytes, opSum, inSum)
			if err != nil {
				t.Fatalf("%s MM7AnchorTree: %v", tc.mKey, err)
			}

			// 1. Honest bundle -> PASS ([0] or [0, 0])
			honestSample, honestMS := runStepCompute(t, tc, deliveredBytes, openingBytes, anchorRoot)
			if len(honestSample.PrimaryMetrics) != len(tc.passMaxSlots) {
				t.Fatalf("%s honest slot len=%d, want %d", tc.mKey, len(honestSample.PrimaryMetrics), len(tc.passMaxSlots))
			}
			for idx, v := range honestSample.PrimaryMetrics {
				if v != v1verify.StepSlotPass {
					t.Fatalf("%s (%s) honest slot[%d]=%d, want PASS (0)", tc.mKey, tc.variant, idx, v)
				}
			}

			// 2. Fake AnchorRoot (R3-10) -> HARD_REJECT ([1_000_000, ...], never VERIFIER_FAIL / PASS)
			fakeRoot := anchorRoot
			fakeRoot[0] ^= 0xff
			fakeRoot[31] ^= 0x55
			fakeSample, fakeMS := runStepCompute(t, tc, deliveredBytes, openingBytes, fakeRoot)
			if len(fakeSample.PrimaryMetrics) != len(tc.passMaxSlots) {
				t.Fatalf("%s fake-root slot len=%d, want %d", tc.mKey, len(fakeSample.PrimaryMetrics), len(tc.passMaxSlots))
			}
			for idx, v := range fakeSample.PrimaryMetrics {
				if v != v1verify.StepSlotReject {
					t.Fatalf("R3-10 %s (%s) fake-root slot[%d]=%d, want HARD_REJECT (%d)", tc.mKey, tc.variant, idx, v, v1verify.StepSlotReject)
				}
			}

			rec := mm7ModelAcceptanceRecord{
				ModelNumber:      tc.mKey,
				EntryName:        tc.entryName,
				OrderID:          hex.EncodeToString(tc.orderID[:]),
				Variant:          tc.variant,
				ColdStartupMS:    coldStartupByEntry[tc.entryName],
				HonestVerifyMS:   honestMS,
				HonestVote:       "PASS",
				HonestSlots:      honestSample.PrimaryMetrics,
				FakeRootVerifyMS: fakeMS,
				FakeRootVote:     "FAIL",
				FakeRootSlots:    fakeSample.PrimaryMetrics,
			}

			// 3. Order-vs-committed LoRA mismatch (R3-4.1) -> HARD_REJECT ([1_000_000, 1_000_000])
			if tc.loraMismatchKey != "" {
				mmPaths, ok := builtIndex[tc.loraMismatchKey]
				if !ok {
					t.Fatalf("missing lora-mismatch bundle %s", tc.loraMismatchKey)
				}
				mmDeliv, err := os.ReadFile(mmPaths.DeliveredPath)
				if err != nil {
					t.Fatal(err)
				}
				mmOp, err := os.ReadFile(mmPaths.OpeningPath)
				if err != nil {
					t.Fatal(err)
				}
				mmOpSum := sha256.Sum256(mmOp)
				mmRoot, _, _, err := imgvid.MM7AnchorTree(entryObj, req, mmDeliv, mmOpSum, inSum)
				if err != nil {
					t.Fatalf("%s MM7AnchorTree (lora mismatch): %v", tc.mKey, err)
				}
				mmSample, _ := runStepCompute(t, tc, mmDeliv, mmOp, mmRoot)
				for idx, v := range mmSample.PrimaryMetrics {
					if v != v1verify.StepSlotReject {
						t.Fatalf("R3-4.1 %s omitted-LoRA slot[%d]=%d, want HARD_REJECT (%d)", tc.mKey, idx, v, v1verify.StepSlotReject)
					}
				}
				rec.LoraMismatchTested = true
				rec.LoraMismatchSlots = mmSample.PrimaryMetrics
			}

			seenModels[tc.mKey] = true
			records = append(records, rec)
		})
	}

	for _, wantM := range []string{"M13", "M14", "M15", "M16", "M17", "M18", "M19"} {
		if !seenModels[wantM] {
			t.Fatalf("missing acceptance coverage for %s", wantM)
		}
	}

	if outPath := strings.TrimSpace(os.Getenv("MM7_REAL_4090_ACCEPTANCE_OUT")); outPath != "" {
		cwd, _ := os.Getwd()
		writeAll7AcceptanceReport(t, outPath, mm7All7AcceptanceReport{
			Schema:          "trueopen.mm7.cortex_all7_acceptance.v1",
			Mode:            "deterministic_z64_ci",
			TimestampUTC:    time.Now().UTC().Format(time.RFC3339),
			CortexGitCommit: gitHeadCommitOrUnknown(cwd, "MM7_CORTEX_GIT_COMMIT"),
			IVCGitCommit:    gitHeadCommitOrUnknown(ivcRoot, "MM7_IVC_GIT_COMMIT"),
			WorkerGitCommit: gitHeadCommitOrUnknown(filepath.Dir(workerSrc), "MM7_WORKER_GIT_COMMIT"),
			ModelsCovered:   []string{"M13", "M14", "M15", "M16", "M17", "M18", "M19"},
			AllPassed:       true,
			Records:         records,
		})
	}
}

func runMM7All7Real4090BundleAcceptance(t *testing.T, bundleRoot string) {
	t.Helper()
	_, workerSrc, ivcPy, ivcRoot := locateMM7WorkerAndIVC(t)
	t.Setenv("PYTHONPATH", ivcRoot)
	if strings.TrimSpace(os.Getenv("TRUEOPEN_IVC_LOOPBACK_SECRET")) == "" {
		t.Setenv("TRUEOPEN_IVC_LOOPBACK_SECRET", testMM7LoopbackSecret)
	}
	secret := os.Getenv("TRUEOPEN_IVC_LOOPBACK_SECRET")
	_ = secret

	ctx := context.Background()
	workRoot := t.TempDir()

	hubCfgPath := strings.TrimSpace(os.Getenv("MM7_HUB_AUDIT_CONFIG"))
	if hubCfgPath == "" {
		cand := filepath.Join(bundleRoot, "hub_audit_config.json")
		if _, err := os.Stat(cand); err == nil {
			hubCfgPath = cand
		} else {
			hubCfgPath = filepath.Join(ivcRoot, "configs", "mm7_v1_hub_model_audit_configs.json")
		}
	}
	modelRoot := strings.TrimSpace(os.Getenv("MM7_MODEL_ROOT"))
	if modelRoot == "" {
		modelRoot = "/models"
	}
	device := strings.TrimSpace(os.Getenv("MM7_VERIFIER_DEVICE"))
	if device == "" {
		device = "cuda:0"
	}
	loraCatPath := strings.TrimSpace(os.Getenv("MM7_LORA_CATALOG"))
	if loraCatPath == "" {
		for _, cand := range []string{
			filepath.Join(bundleRoot, "lora_catalog.yaml"),
			filepath.Join(modelRoot, "loras", "lora_catalog.yaml"),
			filepath.Join(modelRoot, "lora_catalog.yaml"),
		} {
			if _, err := os.Stat(cand); err == nil {
				loraCatPath = cand
				break
			}
		}
	}
	voiceRefDir := strings.TrimSpace(os.Getenv("TRUEOPEN_VOICE_REF_DIR"))
	if voiceRefDir == "" {
		for _, cand := range []string{
			filepath.Join(bundleRoot, "voice_refs"),
			filepath.Join(modelRoot, "voice_refs"),
			filepath.Join(modelRoot, "tts", "voices"),
		} {
			if info, err := os.Stat(cand); err == nil && info.IsDir() {
				voiceRefDir = cand
				break
			}
		}
	}

	// Build or load canonical wire-§3 integer-only ivc-registry-1 directory.
	srcRegDir := strings.TrimSpace(os.Getenv("MM7_REG_DIR"))
	var regRawBytes []byte
	if srcRegDir != "" {
		raw, err := os.ReadFile(filepath.Join(srcRegDir, "registry.json"))
		if err != nil {
			t.Fatalf("read MM7_REG_DIR registry.json: %v", err)
		}
		regRawBytes = raw
	} else if raw, err := os.ReadFile(filepath.Join(bundleRoot, "reg", "registry.json")); err == nil {
		regRawBytes = raw
	} else {
		genCmd := exec.Command(
			ivcPy,
			"-c",
			"import json, sys; from pathlib import Path; from ivc_audio import mm7_verifiers; "+
				"hub = json.loads(Path(sys.argv[1]).read_text()); "+
				"reg = mm7_verifiers.build_mm7_ivc_registry_from_hub_configs(hub); "+
				"print(json.dumps(reg, indent=2, sort_keys=True))",
			hubCfgPath,
		)
		genCmd.Env = envWithPythonPath(os.Environ(), ivcRoot+string(os.PathListSeparator)+workerSrc)
		out, gErr := genCmd.CombinedOutput()
		if gErr != nil {
			t.Fatalf("build_mm7_ivc_registry_from_hub_configs: %v\n%s", gErr, string(out))
		}
		regRawBytes = append(bytes.TrimSpace(out), '\n')
	}
	regSum := sha256.Sum256(regRawBytes)
	regSHA := hex.EncodeToString(regSum[:])
	baseRegDir := filepath.Join(workRoot, "reg")
	if err := os.MkdirAll(baseRegDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseRegDir, "registry.json"), regRawBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(baseRegDir, "registry.sha256"), []byte(regSHA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	registry, err := LoadDiffusionRegistry(filepath.Join(baseRegDir, "registry.json"), regSHA)
	if err != nil {
		t.Fatalf("LoadDiffusionRegistry real 4090: %v", err)
	}

	modelOrder := []struct {
		mKey      string
		entryName string
		numSlots  int
	}{
		{"M13", "flux-dev-fp8", 2},
		{"M14", "illustrious-xl", 2},
		{"M15", "outfit-swap-xl", 2},
		{"M16", "piper-en-lessac", 2},
		{"M17", "fish-speech-1.5", 1},
		{"M18", "f5-tts", 2},
		{"M19", "cosyvoice2-0.5b", 1},
	}

	stepSeed := sha256.Sum256([]byte("mm7-real-4090-step-seed"))
	var records []mm7ModelAcceptanceRecord

	for _, mSpec := range modelOrder {
		mDir := filepath.Join(bundleRoot, mSpec.mKey)
		entries, err := os.ReadDir(mDir)
		if err != nil {
			t.Fatalf("missing real 4090 bundle directory %s: %v", mDir, err)
		}
		var orderDirs []string
		for _, e := range entries {
			if e.IsDir() {
				orderDirs = append(orderDirs, filepath.Join(mDir, e.Name()))
			}
		}
		sort.Strings(orderDirs)
		if len(orderDirs) == 0 {
			t.Fatalf("real 4090 bundle directory %s contains 0 order subdirectories", mDir)
		}

		// Launch warm single-model real-GPU resident verifier service for this model ONLY,
		// verify all bundles, then shut it down cleanly to release 24 GB VRAM before next model!
		mRegDir := filepath.Join(workRoot, "reg-"+mSpec.mKey)
		if err := os.MkdirAll(mRegDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(mRegDir, "registry.json"), regRawBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(mRegDir, "registry.sha256"), []byte(regSHA+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		svcURL, coldMS, stopSvc := startManagedMM7VerifierService(
			t, ivcPy, ivcRoot, workerSrc, hubCfgPath, mRegDir, mSpec.entryName,
			freeLoopbackPort(t), loraCatPath, voiceRefDir, modelRoot, device, true,
		)
		writeVerifierServiceConfig(t, mRegDir, svcURL)
		chk := imgvid.NewChecker(ivcPy, []string{"-m", "ivc_audio.mm7_v1_cli"}, mRegDir, filepath.Join(workRoot, "chk-"+mSpec.mKey))
		chk.VoiceRefDir = voiceRefDir

		entryObj, err := registry.Entry(mSpec.entryName)
		if err != nil {
			stopSvc()
			t.Fatalf("registry.Entry(%s): %v", mSpec.entryName, err)
		}
		regHash, err := imgvid.ModelID(registry.EnvClassID, registry.Models[mSpec.entryName])
		if err != nil {
			stopSvc()
			t.Fatalf("ModelID(%s): %v", mSpec.entryName, err)
		}
		var loraCat *imgvid.MM7LoraCatalog
		if loraCatPath != "" {
			lc, lcErr := imgvid.LoadMM7LoraCatalog(loraCatPath)
			if lcErr != nil {
				stopSvc()
				t.Fatalf("LoadMM7LoraCatalog(%s): %v", loraCatPath, lcErr)
			}
			loraCat = lc
		}
		taskTypeStr := "IMAGE_GENERATION"
		if entryObj.IsSpeech() {
			taskTypeStr = "SPEECH_GENERATION"
		}
		midBytes := sha256.Sum256([]byte("mm7-real-4090-model-id|" + mSpec.entryName))
		midHex := hex.EncodeToString(midBytes[:])
		var snap chainclient.CurrentModelProfileSnapshot
		snap.Profile.RuntimeClass = chainclient.RuntimeClassDiffusionStepSample
		snap.Profile.TaskTypes = []string{taskTypeStr}
		snap.Profile.VerificationProfile.EvidenceSchema.SchemaVersion = 1
		snap.Profile.VerificationProfile.EvidenceSchema.RequiredInferEvidence = []chainclient.CurrentInferEvidenceRequirementSnapshot{{
			EvidenceKind:            int32(nodewire.EvidenceKindWorkerAnchorOpening),
			CommitmentSchemaVersion: 3,
			MaxEncodedSizeBytes:     chainclient.NewUint64String(64 << 20),
			RegistrationHash:        regHash,
		}}
		panelStore := DiffusionPanelStore{Dir: filepath.Join(workRoot, "v1-mat-"+mSpec.mKey)}
		workUnitsByTask := map[[32]byte]uint64{}
		stepComputer := v1verify.StepComputer{
			Decide: func(ctx context.Context, task imgvid.PanelTask, m imgvid.Material) (imgvid.Vote, error) {
				return imgvid.Decide(ctx, task, registry, m, panelStore, chk)
			},
			Profiles: mm7StaticProfileReader{profiles: map[string]chainclient.CurrentModelProfileSnapshot{midHex: snap}},
			Extra:    WrapWithLocalLoraMaterial(nil, "", loraCat),
			WorkUnits: func(_ context.Context, id [32]byte) (uint64, error) {
				w, ok := workUnitsByTask[id]
				if !ok {
					return 0, fmt.Errorf("missing work units for %x", id)
				}
				return w, nil
			},
		}

		for _, oDir := range orderDirs {
			orderHex := filepath.Base(oDir)
			var taskID [32]byte
			decID, dErr := hex.DecodeString(orderHex)
			if dErr != nil || len(decID) != 32 {
				stopSvc()
				t.Fatalf("order dir %s is not 64-hex order_id", oDir)
			}
			copy(taskID[:], decID)

			delivPath := filepath.Join(oDir, "delivered.bin")
			if _, sErr := os.Stat(delivPath); sErr != nil {
				delivPath = filepath.Join(oDir, "output.bin")
			}
			delivBytes, err := os.ReadFile(delivPath)
			if err != nil {
				stopSvc()
				t.Fatalf("read delivered file in %s: %v", oDir, err)
			}

			opPath := filepath.Join(oDir, "opening.json")
			if _, sErr := os.Stat(opPath); sErr != nil {
				candIVO := filepath.Join(oDir, orderHex+".ivo.json")
				if _, cErr := os.Stat(candIVO); cErr == nil {
					opPath = candIVO
				} else {
					opPath = filepath.Join(oDir, orderHex+".avo.json")
				}
			}
			opBytes, err := os.ReadFile(opPath)
			if err != nil {
				stopSvc()
				t.Fatalf("read opening file in %s: %v", oDir, err)
			}

			var (
				req           imgvid.Request
				rawOrderInput []byte
				workUnits     uint64
			)
			if oiBytes, oiErr := os.ReadFile(filepath.Join(oDir, "order_input.json")); oiErr == nil {
				rawOrderInput = oiBytes
			}
			if metaBytes, mErr := os.ReadFile(filepath.Join(oDir, "meta.json")); mErr == nil {
				var metaDoc struct {
					WorkUnits uint64 `json:"work_units"`
				}
				_ = json.Unmarshal(metaBytes, &metaDoc)
				workUnits = metaDoc.WorkUnits
			}
			if len(rawOrderInput) == 0 {
				reqBytes, rErr := os.ReadFile(filepath.Join(oDir, "request.json"))
				if rErr != nil {
					stopSvc()
					t.Fatalf("read %s/request.json (or order_input.json): %v", oDir, rErr)
				}
				var probe map[string]json.RawMessage
				if pErr := json.Unmarshal(reqBytes, &probe); pErr != nil {
					stopSvc()
					t.Fatalf("parse %s/request.json: %v", oDir, pErr)
				}
				_, hasModel := probe["model"]
				_, hasReqID := probe["request_id"]
				if hasModel && hasReqID {
					if uErr := json.Unmarshal(reqBytes, &req); uErr != nil {
						stopSvc()
						t.Fatalf("unmarshal imgvid.Request %s/request.json: %v", oDir, uErr)
					}
				} else {
					rawOrderInput = reqBytes
				}
			}

			ivcTaskType := imgvid.ImageGeneration
			protoTaskType := sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION
			if entryObj.IsSpeech() {
				ivcTaskType = imgvid.SpeechGeneration
				protoTaskType = sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION
			}
			if len(rawOrderInput) > 0 {
				var candWU []uint64
				if workUnits > 0 {
					candWU = append(candWU, workUnits)
				}
				for _, sp := range entryObj.Specs {
					if sp.WorkUnits != nil && *sp.WorkUnits > 0 {
						candWU = append(candWU, *sp.WorkUnits)
					}
				}
				var lastErr error
				matched := false
				for _, wu := range candWU {
					built, bErr := imgvid.BuildRequest(registry, regHash, wu, ivcTaskType, orderHex, rawOrderInput)
					if bErr == nil {
						req = built
						workUnits = wu
						matched = true
						break
					}
					lastErr = bErr
				}
				if !matched {
					stopSvc()
					t.Fatalf("%s (%s) BuildRequest from order_input failed: %v", mSpec.mKey, orderHex, lastErr)
				}
			}

			opSum := sha256.Sum256(opBytes)
			delivSum := sha256.Sum256(delivBytes)
			var rawInOpt [][32]byte
			if len(rawOrderInput) > 0 {
				rawInOpt = append(rawInOpt, sha256.Sum256(rawOrderInput))
			}
			anchorRoot, _, _, err := imgvid.MM7AnchorTree(entryObj, req, delivBytes, opSum, rawInOpt...)
			if err != nil {
				stopSvc()
				t.Fatalf("%s (%s) MM7AnchorTree: %v", mSpec.mKey, orderHex, err)
			}

			evalWithRoot := func(root [32]byte) (string, []uint32, int64) {
				if len(rawOrderInput) > 0 {
					workUnitsByTask[taskID] = workUnits
					bundle := auditmaterial.Bundle{Files: []auditmaterial.File{
						{Name: auditmaterial.InputName, Data: bytes.Clone(rawOrderInput)},
						{Name: auditmaterial.OutputName, Data: bytes.Clone(delivBytes)},
						{Name: AuditMaterialOpeningName, Data: bytes.Clone(opBytes)},
					}}
					packed, bErr := auditmaterial.Pack(bundle)
					bundle.Zero()
					if bErr != nil {
						stopSvc()
						t.Fatal(bErr)
					}
					key, kErr := auditmaterial.NewKey()
					if kErr != nil {
						stopSvc()
						t.Fatal(kErr)
					}
					defer key.Zero()
					envelope, eErr := auditmaterial.Seal("trueopen-devnet-1", taskID, key, packed)
					auditmaterial.ZeroBytes(packed)
					if eErr != nil {
						stopSvc()
						t.Fatal(eErr)
					}
					envHash := sha256.Sum256(envelope)
					fp := auditmaterial.Fingerprint("trueopen-devnet-1", taskID, key)
					inHash := sha256.Sum256(rawOrderInput)
					taskHash := codec.HashBytes([]byte("real4090-task-hash-" + orderHex))
					receiptUnits := workUnits
					if entryObj.IsSpeech() {
						frames, fErr := imgvid.CanonicalWAVFrames(delivBytes, entryObj.Speech.Channels, entryObj.Speech.SampleRate)
						if fErr != nil {
							stopSvc()
							t.Fatalf("%s CanonicalWAVFrames: %v", mSpec.mKey, fErr)
						}
						receiptUnits = (frames * 1000) / entryObj.Speech.SampleRate
					}
					lock := &taskv1.MaterialLockState{
						SizeBytes:      uint64(len(envelope)),
						BundleHash:     envHash[:],
						KeyFingerprint: fp[:],
					}
					facts := v1verify.Facts{
						TaskType:          protoTaskType,
						AcceptedTaskHash:  taskHash[:],
						AcceptedInputHash: inHash[:],
						ModelID:           midBytes[:],
						ProfileVersion:    1,
						Receipt: &taskv1.InferReceiptState{
							WinnerWorker:           "trueopen1worker",
							OutputHash:             delivSum[:],
							OutputSizeBytes:        uint64(len(delivBytes)),
							GeneratedTokenCount:    receiptUnits,
							GenerationParamsDigest: bytes.Repeat([]byte{0x44}, 32),
							RequiredEvidenceCommitments: []*taskv1.EvidenceCommitmentV1{{
								EvidenceKind:       sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING,
								EvidenceHashOrRoot: root[:],
								EncodedSizeBytes:   uint64(len(opBytes)),
							}},
						},
					}
					checked, cErr := v1verify.CheckMaterial("trueopen-devnet-1", taskID, lock, facts, v1verify.Download{
						Envelope: envelope,
						Key:      key,
					}, 1<<28)
					if cErr != nil {
						stopSvc()
						t.Fatalf("%s (%s) CheckMaterial: %v", mSpec.mKey, orderHex, cErr)
					}
					defer checked.Zero()
					passSlots := make([]uint32, mSpec.numSlots)
					hardSlots := make([]uint32, mSpec.numSlots)
					for i := range hardSlots {
						passSlots[i] = 10_000
						hardSlots[i] = v1verify.StepSlotReject
					}
					view := &taskv1.V1AuditMaterialViewV1{
						TaskId:       taskID[:],
						AuditKnown:   true,
						Sampled:      true,
						DrawHeight:   105,
						AnchorHeight: 100,
						Worker:       "trueopen1worker",
						Panel: &taskv1.V1PanelAssignmentState{
							StepSeed: append([]byte(nil), stepSeed[:]...),
							Judge: &taskv1.V1JudgeSnapshotV1{
								StepPassMaxFp_1E6:       passSlots,
								StepHardRejectMinFp_1E6: hardSlots,
							},
						},
					}
					t0 := time.Now()
					sample, sErr := stepComputer.Compute(ctx, v1verify.ComputeInput{
						ChainID:  "trueopen-devnet-1",
						TaskID:   taskID,
						Verifier: "trueopen1verifier",
						Facts:    facts,
						View:     view,
						Bundle:   checked,
					})
					if sErr != nil {
						stopSvc()
						t.Fatalf("%s (%s) StepComputer.Compute error: %v", mSpec.mKey, orderHex, sErr)
					}
					voteStr := "PASS"
					for _, sv := range sample.PrimaryMetrics {
						if sv >= v1verify.StepSlotReject {
							voteStr = "FAIL"
							break
						}
					}
					return voteStr, sample.PrimaryMetrics, time.Since(t0).Milliseconds()
				}

				pos, pErr := v1verify.StepPositions(stepSeed[:], taskID)
				if pErr != nil {
					stopSvc()
					t.Fatal(pErr)
				}
				var steps []uint64
				if !entryObj.IsSpeech() {
					sampled, sErr := imgvid.SampleFromRaw(pos, req.Steps)
					if sErr != nil {
						stopSvc()
						t.Fatal(sErr)
					}
					steps = []uint64{sampled[0], sampled[1]}
				}
				t0 := time.Now()
				res, vErr := chk.Verify(ctx, mSpec.entryName, imgvid.VerifyTask{
					Request:        req,
					Root:           hex.EncodeToString(root[:]),
					Opening:        opPath,
					OpeningSHA:     hex.EncodeToString(opSum[:]),
					Delivered:      delivPath,
					ReceiptFileSHA: hex.EncodeToString(delivSum[:]),
					Steps:          steps,
					Positions:      []uint64{pos[0], pos[1]},
					Label:          orderHex,
				})
				if vErr != nil {
					stopSvc()
					t.Fatalf("%s (%s) Checker.Verify error: %v", mSpec.mKey, orderHex, vErr)
				}
				elapsed := time.Since(t0).Milliseconds()
				var (
					vote  imgvid.Vote
					slots []uint32
				)
				if entryObj.IsSpeech() {
					vote, pErr = imgvid.SpeechPanelVote(res, pos)
				} else {
					vote, pErr = imgvid.PanelVote(res, pos, req.Steps)
				}
				if pErr == nil {
					slots, pErr = v1verify.StepSlots(vote, mSpec.numSlots)
				}
				if pErr != nil {
					stopSvc()
					t.Fatalf("%s (%s) slot mapping failed on verdict %+v: %v", mSpec.mKey, orderHex, res, pErr)
				}
				return res.Vote, slots, elapsed
			}

			honestVote, honestSlots, honestMS := evalWithRoot(anchorRoot)
			if honestVote != "PASS" {
				stopSvc()
				t.Fatalf("%s (%s) expected honest PASS on real 4090, got vote=%s slots=%v", mSpec.mKey, orderHex, honestVote, honestSlots)
			}
			for idx, sVal := range honestSlots {
				if sVal != v1verify.StepSlotPass {
					stopSvc()
					t.Fatalf("%s (%s) expected honest slot[%d]=0, got %d", mSpec.mKey, orderHex, idx, sVal)
				}
			}

			fakeRoot := anchorRoot
			fakeRoot[0] ^= 0xff
			fakeVote, fakeSlots, fakeMS := evalWithRoot(fakeRoot)
			if fakeVote != "FAIL" {
				stopSvc()
				t.Fatalf("R3-10 %s (%s) expected fake-root FAIL on real 4090, got vote=%s slots=%v", mSpec.mKey, orderHex, fakeVote, fakeSlots)
			}
			for idx, sVal := range fakeSlots {
				if sVal != v1verify.StepSlotReject {
					stopSvc()
					t.Fatalf("R3-10 %s (%s) expected fake-root slot[%d]=%d, got %d", mSpec.mKey, orderHex, idx, v1verify.StepSlotReject, sVal)
				}
			}

			records = append(records, mm7ModelAcceptanceRecord{
				ModelNumber:      mSpec.mKey,
				EntryName:        mSpec.entryName,
				OrderID:          orderHex,
				Variant:          "real_4090_bundle",
				ColdStartupMS:    coldMS,
				HonestVerifyMS:   honestMS,
				HonestVote:       honestVote,
				HonestSlots:      honestSlots,
				FakeRootVerifyMS: fakeMS,
				FakeRootVote:     fakeVote,
				FakeRootSlots:    fakeSlots,
			})
		}

		stopSvc()
	}

	outPath := strings.TrimSpace(os.Getenv("MM7_REAL_4090_ACCEPTANCE_OUT"))
	if outPath == "" {
		outPath = filepath.Join(bundleRoot, "cortex_all7_4090_acceptance_report.json")
	}
	cwd, _ := os.Getwd()
	writeAll7AcceptanceReport(t, outPath, mm7All7AcceptanceReport{
		Schema:          "trueopen.mm7.cortex_all7_acceptance.v1",
		Mode:            "real_4090",
		TimestampUTC:    time.Now().UTC().Format(time.RFC3339),
		CortexGitCommit: gitHeadCommitOrUnknown(cwd, "MM7_CORTEX_GIT_COMMIT"),
		IVCGitCommit:    gitHeadCommitOrUnknown(ivcRoot, "MM7_IVC_GIT_COMMIT"),
		WorkerGitCommit: gitHeadCommitOrUnknown(filepath.Dir(workerSrc), "MM7_WORKER_GIT_COMMIT"),
		ModelsCovered:   []string{"M13", "M14", "M15", "M16", "M17", "M18", "M19"},
		AllPassed:       true,
		Records:         records,
	})
}
