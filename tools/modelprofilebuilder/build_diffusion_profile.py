#!/usr/bin/env python3
"""Build an image, video or speech model's DiffusionModelProfileManifestV1 and registration profile.

Inputs: the step checker's registry (`registry.json` from TrueOpen/imgvid-check) and one of its entries, the
model's local Hugging Face snapshot (for model_index.json and parameter counts), the target chain and the
registrant. Outputs, as build_model_profile.py does for text models: manifest.canonical.json (the exact bytes to
host at manifest_uri), the chain projection and the registration digest, plus a summary of the values to review.

Rules: wire v0.6.3 docs/ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md sections 2, 3 and 8 and monorepo
03-模型/03 section 13. Framing (model id, evidence schema with the registration_hash field, manifest digest under
TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1, chain projection V3, registration digest V3) is checked byte for byte
against wire's testdata/v1/hub/model_profile_diffusion_v1.json by --selftest.

From the registry entry (never edited here): the file list (path, size, sha256), the model id that becomes
registration_hash, env_class_id, the task types (frames null: IMAGE_GENERATION, otherwise VIDEO_GENERATION) and
calls_per_step. Artifact hashes follow build_model_profile.py (TRUEOPEN_MODEL_FILE_MANIFEST_V1 etc.).

A speech entry (`kind` `speech`, wire docs/ANCHOR_SPEECH_GENERATION_V1.md sections 1 and 2) declares
SPEECH_GENERATION alone and modality AUDIO. It has no model_index.json: --config-file names the model's config
(default config.json) and --tokenizer-file the vocabulary file whose bundle hash is tokenizer_hash (default: the
config file, which is where a Kokoro model keeps its vocabulary). Its schema_hash covers one JSON input component
and one AUDIO/WAV output component. --selftest-speech builds a profile from a synthetic speech entry and checks
those rules; wire publishes no speech profile vector, so framing stays pinned by --selftest alone.

A ComfyUI entry (imgvid-check `ivcw`, e.g. Wan 2.2 I2V A14B: members `weights` {role: {file, bytes, sha256}} and
`source` {repo, revision} instead of `files`, `repo`, `revision`) has no diffusers snapshot and no model_index.json.
Its file list is the registered weight files (all WEIGHT_SHARD, paths relative to ComfyUI's models directory), its
model_config_hash covers the entry's checker canonical JSON (the graph template, sampler and sparse-attention
settings live there), and its tokenizer_hash is the bundle hash of an empty TOKENIZER list: the text encoder's
tokenizer is ComfyUI code, pinned by env_class.comfyui_commit. --snapshot is optional for it and names ComfyUI's
models directory (for --verify-files and parameter counts). --selftest-comfy checks these rules.

Every entry is refused when it holds a floating-point number or a kind other than image, video or speech: cortex,
nexus and the SDK refuse both, so the model id this tool writes would name an entry no other reader can use.

Placeholders that must be finalized before a real registration (each prints a warning): schema_hash (the merged
component schema hash has no published producer yet, as for text), manifest_uri on the first pass, and the
economic values (prices, stake, resource tier, timeouts, registration fee) when left at their defaults.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_model_profile as bmp  # noqa: E402

DIFFUSION_MANIFEST_DOMAIN = "TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1"
DIFFUSION_COMPONENT_SCHEMA_DOMAIN = "TRUEOPEN_DIFFUSION_COMPONENT_SCHEMA_V1"
RUNTIME_CLASS = "DIFFUSION_STEP_SAMPLE_V1"
EVIDENCE_KIND_WORKER_ANCHOR_OPENING = 5
TASK_TYPE_NUM = {"IMAGE_GENERATION": 5, "VIDEO_GENERATION": 7, "SPEECH_GENERATION": 8}
MODALITY = {"IMAGE_GENERATION": "IMAGE", "VIDEO_GENERATION": "VIDEO", "SPEECH_GENERATION": "AUDIO"}
OUTPUT_FORMAT = {"IMAGE_GENERATION": "PNG", "VIDEO_GENERATION": "MP4", "SPEECH_GENERATION": "WAV"}
SPEECH_OUTPUT_COMPONENT = "AUDIO/WAV"
REQUIRED_CAPABILITIES = ["IVC_ENV_CLASS_MATCH", "IVC_CHALLENGE_ALL_OPEN_SPECS"]


def compute_diffusion_component_schema_hash(task_types: list[str]) -> str:
    """Compute ProfileState.schema_hash per wire docs/ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md section 2.1."""
    ordered = sorted(task_types, key=TASK_TYPE_NUM.__getitem__)
    is_speech = ordered == ["SPEECH_GENERATION"]
    input_spec = "ANCHOR_SPEECH_GENERATION_V1_S3" if is_speech else "ANCHOR_DIFFUSION_STEP_SAMPLING_V1_S4_2"
    component_schema = {
        "input": {
            "encoding": "UTF-8",
            "format": "JSON",
            "required": True,
            "spec": input_spec,
        },
        "outputs": [
            {
                "format": OUTPUT_FORMAT[t],
                "modality": MODALITY[t],
                "task_type": t,
            }
            for t in ordered
        ],
    }
    return bmp.h_v1(DIFFUSION_COMPONENT_SCHEMA_DOMAIN, bmp.canonical_json_bytes(component_schema))
TOKENIZER_NAMES = {"tokenizer.json", "tokenizer.model", "vocab.json", "merges.txt", "spiece.model", "sentencepiece.bpe.model"}
TOKENIZER_CONFIG_NAMES = {"tokenizer_config.json", "special_tokens_map.json", "added_tokens.json"}
DEFAULTS = dict(initial_output_price=2000, min_order_value=100000, verify_ratio_bps=1000, min_stake_amount=1000000,
                denom="uusdc", resource_tier=3, challenge_open_window_blocks=100, bootstrap_valid_until_epoch=1000,
                commit_timeout_bootstrap_blocks=20, infer_timeout_bootstrap_blocks=200, verify_timeout_bootstrap_blocks=50,
                registration_fee_amount=0)


def checker_canonical(value: Any) -> bytes:
    """The step checker's canonical JSON (imgvid-check registry.canon): sorted keys, no whitespace, raw UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def speech_role(path: str, config_file: str, tokenizer_files: set[str]) -> str:
    """Roles of a speech entry's files: the vocabulary file is the TOKENIZER even when it is also the config."""
    name = Path(path).name.lower()
    if path in tokenizer_files:
        return "TOKENIZER"
    if path == config_file:
        return "MODEL_CONFIG"
    if name in TOKENIZER_CONFIG_NAMES:
        return "TOKENIZER_CONFIG"
    if "/" not in path and name.endswith((".safetensors", ".bin", ".pth")):
        return "WEIGHT_SHARD"
    return "OTHER_REQUIRED"   # voice packs, auxiliary configs


def diffusion_role(path: str) -> str:
    name = Path(path).name.lower()
    if path == "model_index.json" or name == "config.json":
        return "MODEL_CONFIG"
    if name in TOKENIZER_NAMES:
        return "TOKENIZER"
    if name in TOKENIZER_CONFIG_NAMES:
        return "TOKENIZER_CONFIG"
    if name.endswith((".safetensors", ".bin")):
        return "WEIGHT_SHARD"
    return "OTHER_REQUIRED"   # scheduler config, shard index files, a text encoder's generation_config


def float_paths(x: Any, where: str):
    """Where an entry holds a floating-point number (the checker canonical JSON of cortex, nexus and the SDK has none)."""
    if isinstance(x, float):
        yield where
    elif isinstance(x, dict):
        for k, v in x.items():
            yield from float_paths(v, f"{where}.{k}")
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield from float_paths(v, f"{where}[{i}]")


def is_comfy(sec: dict[str, Any]) -> bool:
    """A ComfyUI entry (imgvid-check ivcw) names its weight files under `weights` and its source under `source`."""
    return "weights" in sec and "files" not in sec


def load_entry(registry_path: Path, entry: str) -> tuple[bytes, dict[str, Any], dict[str, Any], str]:
    raw = registry_path.read_bytes()
    reg = json.loads(raw)
    if reg.get("format") != "ivc-registry-1":
        raise SystemExit("not an ivc registry")
    env_id = reg["env_class_id"]
    if hashlib.sha256(checker_canonical(reg["env_class"])).hexdigest() != env_id:
        raise SystemExit("env_class_id is not the hash of env_class")
    sec = reg["models"][entry]
    floats = list(float_paths(sec, entry))
    if floats:
        raise SystemExit(f"{floats[0]} is a floating-point number: cortex, nexus and the SDK refuse it in a registry entry")
    if sec.get("kind") not in (None, "image", "video", "speech"):
        raise SystemExit(f"entry kind {sec.get('kind')!r} is not image, video or speech")
    model_id = hashlib.sha256(checker_canonical([env_id, sec])).hexdigest()
    if reg["model_ids"].get(entry) != model_id:
        raise SystemExit("the registry's model_ids table does not match the recomputed model id")
    return raw, reg, sec, model_id


def evidence_schema_hash(*, model_id: str, profile_version: int, schema_hash: str, tokenizer_hash: str,
                         verification_profile: dict[str, Any], batch_verification: dict[str, Any]) -> str:
    """TRUEOPEN_EVIDENCE_SCHEMA_V1 with the version-3 requirement frame (kind, version, size, registration_hash)."""
    vp, m = verification_profile, verification_profile["metrics"]
    reqs = vp["evidence_schema"]["required_infer_evidence"]
    if len(reqs) != 1 or reqs[0]["evidence_kind"] != "WORKER_ANCHOR_OPENING" or reqs[0]["commitment_schema_version"] != 3:
        raise ValueError("a diffusion evidence schema has exactly one WORKER_ANCHOR_OPENING version-3 requirement")
    r = reqs[0]
    req_frame = bmp.frame_v1(bmp._u32(EVIDENCE_KIND_WORKER_ANCHOR_OPENING), bmp._u32(3), bmp._u64(int(r["max_encoded_size_bytes"])),
                             bmp._hash32_bytes(r["registration_hash"]))
    fields = [
        bmp._u32(vp["evidence_schema"]["schema_version"]), bmp._hash32_bytes(model_id), bmp._u32(profile_version),
        bmp._hash32_bytes(schema_hash), bmp._hash32_bytes(tokenizer_hash), bmp._u32(2), bmp._u32(0),   # SAMPLED, top_k 0
        bmp.frame_v1(bmp._bool_byte(batch_verification["enabled"]), bmp._u32(batch_verification["min_sample_count"]),
                     bmp._u32(batch_verification["min_valid_sample_count"]),
                     bmp._u32(batch_verification["pass_min_sample_pass_ratio_bps"]),
                     bmp._u32(batch_verification["reject_min_sample_reject_ratio_bps"])),
        bmp._u32(vp["verification_profile_id"]), vp["judgment_function_version"].encode(), vp["canonical_encoding_version"].encode(),
        vp["metric_aggregate_proof_version"].encode(), bmp._u32(1), bmp._u32(0),   # SINGLE_SAMPLE, token scope UNSPECIFIED
        bmp._bool_byte(vp["include_generated_special_tokens"]), bmp._bool_byte(vp["include_prompt_tokens"]),
        bmp._bool_byte(vp["include_padding_tokens"]), bmp._bool_byte(vp["require_output_token_ids"]),
        bmp._bool_byte(vp["require_finish_reason"]),
        bmp.frame_v1(bmp._bool_byte(m["compare_logprob_diff"]), bmp._bool_byte(m["compare_rank_delta"]),
                     bmp._bool_byte(m["compare_topk_jaccard"]), bmp._bool_byte(m["compare_union_js"]),
                     bmp._u32(m["compared_top_k"]), bmp._u32(0)),
        bmp._u32(1),
        bmp.frame_v1(bmp._u32(1), req_frame),
    ]
    return bmp.h_fields_v1(bmp.EVIDENCE_SCHEMA_DOMAIN, *fields)


def verification_blocks(registration_hash: str, max_opening_bytes: int) -> tuple[dict, dict, dict]:
    vp = {
        "canonical_encoding_version": "RAW_FILE_SHA256_V1",
        "evidence_schema": {"required_infer_evidence": [{"commitment_schema_version": 3, "evidence_kind": "WORKER_ANCHOR_OPENING",
                                                         "max_encoded_size_bytes": max_opening_bytes,
                                                         "registration_hash": registration_hash}], "schema_version": 1},
        "include_generated_special_tokens": False, "include_padding_tokens": False, "include_prompt_tokens": False,
        "judgment_function_version": "IVC_STEP_SAMPLE_V1", "metric_aggregate_proof_version": "",
        "metrics": {"compare_logprob_diff": False, "compare_rank_delta": False, "compare_topk_jaccard": False,
                    "compare_union_js": False, "compared_top_k": 0, "numeric_scale": "UNSPECIFIED"},
        "require_finish_reason": False, "require_output_token_ids": False, "token_scope": "UNSPECIFIED",
        "verification_mode": "SINGLE_SAMPLE", "verification_profile_id": 1,
    }
    thresholds = {k: 0 for k in ("pass_abs_logprob_diff_p95_max", "pass_abs_logprob_diff_p99_max", "pass_max_missing_compared_count",
                                 "pass_mean_abs_logprob_diff_max", "pass_min_finite_count", "pass_rank_delta_nonzero_rate_max",
                                 "pass_topk_jaccard_mean_min", "pass_union_js_p99_max", "reject_abs_logprob_diff_p95_min",
                                 "reject_abs_logprob_diff_p99_min", "reject_mean_abs_logprob_diff_min",
                                 "reject_rank_delta_nonzero_rate_min", "reject_topk_jaccard_mean_max", "reject_union_js_p99_min")}
    batch = {"enabled": False, "min_sample_count": 0, "min_valid_sample_count": 0, "pass_min_sample_pass_ratio_bps": 0,
             "reject_min_sample_reject_ratio_bps": 0}
    return vp, thresholds, batch


def projection(manifest: dict, manifest_hash: str, manifest_uri: str, registration_fee: dict) -> dict:
    ps, rt, idn = manifest["profile_spec"], manifest["runtime_requirements"], manifest["identity"]
    return {
        "batch_verification": manifest["batch_verification"], "challenge_open_window_blocks": ps["challenge_open_window_blocks"],
        "generation_type": ps["generation_type"], "manifest_hash": manifest_hash, "manifest_uri": manifest_uri,
        "min_stake": ps["min_stake"], "model_id": idn["model_id"], "previous_profile_version": idn["previous_profile_version"],
        "pricing_profile": manifest["pricing_profile"], "profile_version": idn["profile_version"], "reasoning_parser": {},
        "registration_fee": registration_fee, "required_top_k": rt["required_top_k"], "resource_tier": ps["resource_tier"],
        "runtime_class": rt["runtime_class"], "schema_hash": ps["schema_hash"], "source": manifest["source"],
        "task_types": ps["task_types"], "timeout_bootstrap_profile": manifest["timeout_bootstrap_profile"],
        "tokenizer_hash": manifest["artifacts"]["tokenizer_hash"], "tool_call_parser": {},
        "verification_profile": manifest["verification_profile"], "verification_thresholds": manifest["verification_thresholds"],
    }


def registration(manifest: dict, chain_id: str, proposer: str, manifest_uri: str, registration_fee: dict) -> dict:
    canonical = bmp.canonical_json_bytes(manifest)
    manifest_hash = bmp.h_v1(DIFFUSION_MANIFEST_DOMAIN, canonical)
    proj = projection(manifest, manifest_hash, manifest_uri, registration_fee)
    proj_hash = bmp.h_v1("TRUEOPEN_MODEL_CHAIN_PROJECTION_V3", bmp.canonical_json_bytes(proj))
    payload = {"chain_id": chain_id, "chain_projection_hash": proj_hash, "manifest_hash": manifest_hash,
               "profile_version": manifest["identity"]["profile_version"], "proposer_address": proposer}
    digest = bmp.h_v1("TRUEOPEN_MODEL_REGISTRATION_DIGEST_V3", bmp.canonical_json_bytes(payload))
    return dict(manifest_hash=manifest_hash, chain_projection=proj, chain_projection_hash=proj_hash,
                registration_payload=payload, registration_digest=digest, canonical_manifest=canonical)


def build(args: argparse.Namespace) -> tuple[dict, dict, list[str]]:
    warnings: list[str] = []
    raw, reg, sec, entry_model_id = load_entry(Path(args.registry), args.entry)
    speech = sec.get("kind") == "speech"
    comfy = is_comfy(sec)
    snap = Path(args.snapshot) if args.snapshot else None
    if comfy:
        if speech or getattr(args, "config_file", "") or getattr(args, "tokenizer_file", None):
            raise SystemExit("a ComfyUI entry is an image or video entry and takes no --config-file or --tokenizer-file")
        files = [{"digest": "sha256:" + w["sha256"], "path": w["file"], "role": "WEIGHT_SHARD", "size_bytes": w["bytes"]}
                 for w in sorted(sec["weights"].values(), key=lambda w: w["file"].encode())]
        if len({f["path"] for f in files}) != len(files):
            raise SystemExit("two weight roles of the entry name the same file")
        if args.verify_files:
            if snap is None:
                raise SystemExit("--verify-files needs --snapshot (ComfyUI's models directory) for a ComfyUI entry")
            for f in files:
                if bmp.sha256_file(snap / f["path"]) != f["digest"]:
                    raise SystemExit(f"{f['path']}: not the registered file")
        repo, revision = sec["source"]["repo"], sec["source"]["revision"]
        # the tokenizer is ComfyUI code (pinned by env_class.comfyui_commit): an empty TOKENIZER bundle
        tokenizer_hash = bmp.h_v1("TRUEOPEN_MODEL_TOKENIZER_BUNDLE_V1", bmp.canonical_json_bytes([]))
        # no model_index.json: the configuration is the entry itself (template, sampler, sparse attention, specs)
        model_config_hash = bmp.h_v1("TRUEOPEN_MODEL_CONFIG_V1", checker_canonical(sec))
    else:
        if snap is None:
            raise SystemExit("--snapshot is required for a diffusers or speech entry")
        config_file = getattr(args, "config_file", "") or ("config.json" if speech else "model_index.json")
        tokenizer_files = {t for t in (getattr(args, "tokenizer_file", None) or ([config_file] if speech else []))}
        if not speech and (config_file != "model_index.json" or tokenizer_files):
            raise SystemExit("--config-file and --tokenizer-file apply to a speech entry only")
        for name in {config_file} | tokenizer_files:
            if name not in sec["files"]:
                raise SystemExit(f"{name}: not a file of the entry")
        files = []
        for rel, (size, sha) in sorted(sec["files"].items(), key=lambda kv: kv[0].encode()):
            role = speech_role(rel, config_file, tokenizer_files) if speech else diffusion_role(rel)
            files.append({"digest": "sha256:" + sha, "path": rel, "role": role, "size_bytes": size})
        index_bytes = (snap / config_file).read_bytes()
        if hashlib.sha256(index_bytes).hexdigest() != sec["files"][config_file][1]:
            raise SystemExit(f"the snapshot's {config_file} is not the registered one")
        if args.verify_files:
            for f in files:
                if bmp.sha256_file(snap / f["path"]) != f["digest"]:
                    raise SystemExit(f"{f['path']}: not the registered file")
        repo, revision = sec["repo"], sec["revision"]
        tok = sorted(({k: f[k] for k in ("digest", "path", "role", "size_bytes")} for f in files if f["role"] == "TOKENIZER"),
                     key=lambda f: f["path"].encode())
        if not tok:
            raise SystemExit("no TOKENIZER files in the entry")
        tokenizer_hash = bmp.h_v1("TRUEOPEN_MODEL_TOKENIZER_BUNDLE_V1", bmp.canonical_json_bytes(tok))
        model_config_hash = bmp.h_v1("TRUEOPEN_MODEL_CONFIG_V1", index_bytes)
    file_manifest_hash = bmp.h_v1("TRUEOPEN_MODEL_FILE_MANIFEST_V1", bmp.canonical_json_bytes(files))
    weight_digest, _ = bmp.weight_bundle_hash(files)

    open_specs = [s for s in sec["specs"] if s.get("work_units") is not None]
    if not open_specs:
        raise SystemExit("the entry has no open spec (no work_units)")
    if speech:
        block = sec.get("speech") or {}
        form = block.get("input")
        if form == "phonemes":
            if not block.get("voices") or not block.get("alphabet"):
                raise SystemExit("the speech entry lacks its speech block (input, voices, alphabet)")
        elif form in ("qwen-custom", "qwen-design", "qwen-clone"):
            if not block.get("languages") or (form == "qwen-custom" and not block.get("voices")):
                raise SystemExit(f"the {form} speech entry lacks its languages (and, for qwen-custom, voices)")
        else:
            raise SystemExit(f"the speech entry's input form {form!r} is not one of phonemes, qwen-custom, qwen-design, qwen-clone")
        if any("max_units" not in s for s in sec["specs"]) or "calls_per_step" in sec:
            raise SystemExit("a speech entry's specs carry max_units and the entry no calls_per_step")
        task_types = ["SPEECH_GENERATION"]
    else:
        task_types = sorted({"VIDEO_GENERATION" if s.get("frames") else "IMAGE_GENERATION" for s in open_specs}, key=TASK_TYPE_NUM.get)
    registration_hash = "0x" + entry_model_id
    vp, thresholds, batch = verification_blocks(registration_hash, args.max_opening_bytes)

    model_id = bmp.compute_model_id(args.chain_id, "HUGGINGFACE", repo, args.proposer_address) \
        if hasattr(bmp, "compute_model_id") else None
    if isinstance(model_id, tuple):
        model_id = model_id[0]
    raw_schema_hash = (getattr(args, "schema_hash", None) or "").strip()
    if not raw_schema_hash:
        raise SystemExit(
            "--schema-hash is required (no implicit default schema_hash; pass 0x030219a8... for IMAGE_GENERATION or 0x9999... for legacy video)"
        )
    if not re.fullmatch(r"0x[0-9a-f]{64}", raw_schema_hash) or raw_schema_hash == bmp.EMPTY_BYTES32:
        raise SystemExit(f"--schema-hash must be non-zero 0x + 64 lowercase hex characters, got {raw_schema_hash!r}")
    schema_hash = raw_schema_hash
    if schema_hash == bmp.PLACEHOLDER_SCHEMA_HASH:
        warnings.append(f"schema_hash is the placeholder {bmp.PLACEHOLDER_SCHEMA_HASH}: use only when reproducing legacy video v1")
    for k, v in DEFAULTS.items():
        if getattr(args, k) == v:
            warnings.append(f"{k} is the default {v}: review before registering")
    if not args.manifest_uri:
        warnings.append("manifest_uri is empty: host manifest.canonical.json, then run again with its URI")

    params = 0
    if snap is None:
        warnings.append("parameter count not computed: no --snapshot (ComfyUI models directory)")
    else:
        try:
            params = sum(bmp.tensor_count_from_safetensors(snap / f["path"]) for f in files
                         if f["role"] == "WEIGHT_SHARD" and f["path"].endswith(".safetensors"))
        except Exception as e:  # parameter counts are display only
            warnings.append(f"parameter count not computed: {e}")
    dtype = sec.get("dtype", "fp8_scaled" if comfy else "bf16")
    bits = 32 if speech and dtype.lower() in ("fp32", "float32") else 8 if "fp8" in dtype.lower() else 16
    manifest = {
        "artifacts": {"file_manifest_hash": file_manifest_hash, "files": files, "model_config_hash": model_config_hash,
                      "model_weight_digest": weight_digest, "tokenizer_hash": tokenizer_hash},
        "batch_verification": batch,
        "identity": {"display_name": args.display_name or args.entry, "model_id": model_id,
                     "previous_profile_version": args.previous_profile_version, "profile_version": args.profile_version},
        "ivc_registry": {"entry": args.entry, "env_class_id": reg["env_class_id"], "model_id": registration_hash,
                         "registry_sha256": "0x" + hashlib.sha256(raw).hexdigest(), "registry_uri": args.registry_uri},
        "manifest_version": 1,
        "metadata": {"display_tag_hash": bmp.EMPTY_BYTES32, "license_ref": args.license_ref, "metadata_uri": ""},
        "model_config_summary": {"active_params": params, "architecture": "speech" if speech else "diffusion", "context_length": 0,
                                 "modality": [MODALITY[t] for t in task_types],
                                 "model_type": sec.get("pipeline", ""),
                                 "moe": {"enabled": False, "num_experts": 0, "num_experts_per_tok": 0},
                                 "quantization": {"bits": bits, "method": dtype.upper()}, "total_params": params},
        "pricing_profile": {"initial_output_price": args.initial_output_price, "min_order_value": args.min_order_value,
                            "verify_ratio_bps": args.verify_ratio_bps},
        "profile_spec": {"challenge_open_window_blocks": args.challenge_open_window_blocks, "generation_type": "SAMPLED",
                         "min_stake": {"amount": args.min_stake_amount, "denom": args.denom}, "require_encrypted": False,
                         "resource_tier": args.resource_tier, "schema_hash": schema_hash, "task_types": task_types},
        "runtime_requirements": {"recommended_engine": "ivcw" if comfy else "ivc", "recommended_engine_version": args.engine_version,
                                 "required_capabilities": REQUIRED_CAPABILITIES, "required_top_k": 0, "runtime_class": RUNTIME_CLASS},
        "source": {"provider": "HUGGINGFACE", "repo_id": repo, "repo_type": "model", "resolver_version": "HF_RESOLVER_V1",
                   "revision": revision, "source_uri": f"hf://{repo}@{revision}"},
        "timeout_bootstrap_profile": {"bootstrap_valid_until_epoch": args.bootstrap_valid_until_epoch,
                                      "commit_timeout_bootstrap_blocks": args.commit_timeout_bootstrap_blocks,
                                      "infer_timeout_bootstrap_blocks": args.infer_timeout_bootstrap_blocks,
                                      "verify_timeout_bootstrap_blocks": args.verify_timeout_bootstrap_blocks},
        "verification_profile": vp,
        "verification_thresholds": thresholds,
    }
    vp["evidence_schema_hash"] = evidence_schema_hash(model_id=model_id, profile_version=args.profile_version,
                                                      schema_hash=schema_hash, tokenizer_hash=tokenizer_hash,
                                                      verification_profile=vp, batch_verification=batch)
    summary = dict(entry=args.entry, registration_hash=registration_hash, env_class_id=reg["env_class_id"],
                   task_types=task_types,
                   open_specs=[{k: s.get(k) for k in (("max_units", "work_units") if speech else ("width", "height", "frames", "steps", "work_units"))}
                               for s in open_specs],
                   max_work_units=max(s["work_units"] for s in open_specs), max_opening_bytes=args.max_opening_bytes)
    return manifest, summary, warnings


def selftest(vector_path: Path) -> int:
    """Recompute every digest of wire's diffusion profile vector from its manifest."""
    doc = json.loads(vector_path.read_text())
    man = doc["manifest"]
    vec = {v["domain"]: v for v in doc["vectors"]}
    vp = man["verification_profile"]
    ok = True
    mid = bmp.compute_model_id(doc["chain_id"], man["source"]["provider"], man["source"]["repo_id"], doc["proposer_address"])
    mid = mid[0] if isinstance(mid, tuple) else mid
    ok &= mid == "0x" + vec["TRUEOPEN_MODEL_ID_V1"]["digest_hex"] == man["identity"]["model_id"]
    esh = evidence_schema_hash(model_id=mid, profile_version=man["identity"]["profile_version"], schema_hash=man["profile_spec"]["schema_hash"],
                               tokenizer_hash=man["artifacts"]["tokenizer_hash"], verification_profile=vp,
                               batch_verification=man["batch_verification"])
    ok &= esh == "0x" + vec["TRUEOPEN_EVIDENCE_SCHEMA_V1"]["digest_hex"] == vp["evidence_schema_hash"]
    out = registration(man, doc["chain_id"], doc["proposer_address"], doc["projection"]["manifest_uri"], doc["projection"]["registration_fee"])
    ok &= out["canonical_manifest"].decode() == vec[DIFFUSION_MANIFEST_DOMAIN]["payload_utf8"]
    ok &= out["manifest_hash"] == "0x" + vec[DIFFUSION_MANIFEST_DOMAIN]["digest_hex"]
    ok &= bmp.canonical_json_bytes(out["chain_projection"]) == bmp.canonical_json_bytes(doc["projection"])
    ok &= out["chain_projection_hash"] == "0x" + vec["TRUEOPEN_MODEL_CHAIN_PROJECTION_V3"]["digest_hex"]
    ok &= out["registration_digest"] == "0x" + vec["TRUEOPEN_MODEL_REGISTRATION_DIGEST_V3"]["digest_hex"]
    ok &= compute_diffusion_component_schema_hash(["IMAGE_GENERATION"]) == "0x030219a8b91b26197f17fda5f49a89aeb2a5822da15e08131b2d208f3f2b1b53"
    ok &= compute_diffusion_component_schema_hash(["VIDEO_GENERATION"]) == "0xfe68d88c2291d818a924e104a35590716cd46e92adc67fbbc2d38b39f68d8de7"
    ok &= compute_diffusion_component_schema_hash(["SPEECH_GENERATION"]) == "0x8cb814c2cac993b3d77f9edb9bb6e30cd5eab093b27aef2f01a7e9f26811af9a"
    print("selftest against", vector_path.name, "PASS" if ok else "FAIL")
    return 0 if ok else 1


def selftest_speech() -> int:
    """Build a profile from a synthetic speech entry and check the rules a speech profile adds."""
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        snap = Path(tmp) / "snap"
        (snap / "voices").mkdir(parents=True)
        contents = {"config.json": b'{"vocab":{"a":1,"b":2}}', "model.pth": b"weights", "voices/v1.pt": b"voice"}
        for rel, data in contents.items():
            (snap / rel).write_bytes(data)
        env = {"gpu": {"name": "test"}}
        env_id = hashlib.sha256(checker_canonical(env)).hexdigest()
        sec = {"kind": "speech", "dtype": "fp32", "repo": "example/speech", "revision": "0" * 40,
               "files": {rel: [len(data), hashlib.sha256(data).hexdigest()] for rel, data in contents.items()},
               "speech": {"input": "phonemes", "sample_rate": 24000, "channels": 1, "chunk_samples": 24000,
                          "voices": ["v1"], "alphabet": "ab "},
               "specs": [{"max_units": 64, "batch_cap": 1, "work_units": 50}, {"max_units": 128, "batch_cap": 1},
                         {"max_units": 510, "batch_cap": 1, "work_units": 300}]}
        reg = {"format": "ivc-registry-1", "env_class": env, "env_class_id": env_id, "models": {"speech": sec},
               "model_ids": {"speech": hashlib.sha256(checker_canonical([env_id, sec])).hexdigest()}}
        (Path(tmp) / "registry.json").write_bytes(checker_canonical(reg))
        args = argparse.Namespace(registry=str(Path(tmp) / "registry.json"), entry="speech", snapshot=str(snap), verify_files=True,
                                  chain_id="trueopen-test-1", proposer_address="trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz",
                                  schema_hash=compute_diffusion_component_schema_hash(["SPEECH_GENERATION"]),
                                  manifest_uri="", registry_uri="", display_name="", license_ref="",
                                  engine_version="imgvid-check", max_opening_bytes=1 << 20, profile_version=1,
                                  previous_profile_version=0, config_file="", tokenizer_file=None, **DEFAULTS)
        manifest, summary, _ = build(args)
        roles = {f["path"]: f["role"] for f in manifest["artifacts"]["files"]}
        tok = [{k: f[k] for k in ("digest", "path", "role", "size_bytes")} for f in manifest["artifacts"]["files"] if f["path"] == "config.json"]
        ok = manifest["profile_spec"]["task_types"] == ["SPEECH_GENERATION"]
        ok &= manifest["model_config_summary"]["modality"] == ["AUDIO"]
        ok &= roles == {"config.json": "TOKENIZER", "model.pth": "WEIGHT_SHARD", "voices/v1.pt": "OTHER_REQUIRED"}
        ok &= manifest["artifacts"]["tokenizer_hash"] == bmp.h_v1("TRUEOPEN_MODEL_TOKENIZER_BUNDLE_V1", bmp.canonical_json_bytes(tok))
        ok &= manifest["verification_profile"]["evidence_schema"]["required_infer_evidence"][0]["registration_hash"] == "0x" + reg["model_ids"]["speech"]
        ok &= manifest["runtime_requirements"]["runtime_class"] == RUNTIME_CLASS
        ok &= summary["open_specs"] == [{"max_units": 64, "work_units": 50}, {"max_units": 510, "work_units": 300}] and summary["max_work_units"] == 300
        out = registration(manifest, args.chain_id, args.proposer_address, "", {"amount": 0, "denom": "uusdc"})
        ok &= out["chain_projection"]["tokenizer_hash"] == manifest["artifacts"]["tokenizer_hash"]
        # An image entry is refused the speech-only flags, and a speech entry needs its speech block.
        for mutate in (lambda a, s: setattr(a, "tokenizer_file", ["missing.json"]), lambda a, s: s.pop("speech")):
            bad_sec = json.loads(json.dumps(sec)); bad_args = argparse.Namespace(**vars(args))
            mutate(bad_args, bad_sec)
            bad = dict(reg, models={"speech": bad_sec}, model_ids={"speech": hashlib.sha256(checker_canonical([env_id, bad_sec])).hexdigest()})
            (Path(tmp) / "bad.json").write_bytes(checker_canonical(bad)); bad_args.registry = str(Path(tmp) / "bad.json")
            try:
                build(bad_args)
                ok = False
            except SystemExit:
                pass
    print("speech selftest", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def selftest_comfy() -> int:
    """Build a profile from a synthetic ComfyUI video entry (ivcw form) and check the rules of that branch."""
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        models = Path(tmp) / "models"
        contents = {"diffusion_models/high.safetensors": b"high", "diffusion_models/low.safetensors": b"low",
                    "text_encoders/umt5.safetensors": b"te", "vae/vae.safetensors": b"vae"}
        for rel, data in contents.items():
            (models / rel).parent.mkdir(parents=True, exist_ok=True)
            (models / rel).write_bytes(data)
        roles = {"unet_high": "diffusion_models/high.safetensors", "unet_low": "diffusion_models/low.safetensors",
                 "text_encoder": "text_encoders/umt5.safetensors", "vae": "vae/vae.safetensors"}
        env = {"gpu": {"name": "test"}, "comfyui_commit": "0" * 40}
        env_id = hashlib.sha256(checker_canonical(env)).hexdigest()
        sec = {"kind": "video", "calls_per_step": 1, "pipeline": "wan22-i2v-a14b-comfyui-v1",
               "source": {"repo": "Comfy-Org/Wan_2.2_ComfyUI_Repackaged", "revision": "1" * 40},
               "weights": {r: {"file": f, "bytes": len(contents[f]), "sha256": hashlib.sha256(contents[f]).hexdigest()}
                           for r, f in roles.items()},
               "file_check": {"min_psnr_db": 25, "bytes_reproducible": False},
               "order_input": {"form": "imgvid-ref-v1", "guidance_milli_min": 1000, "guidance_milli_max": 1000, "negative_prompt": "empty",
                               "reference": {"format": "png-rgb8", "width": 832, "height": 480, "max_bytes": 2900000}},
               "specs": [{"width": 832, "height": 480, "frames": 81, "fps": 16, "steps": 4, "batch_cap": 1, "references": 1, "loras": 0,
                          "work_units": 2493},
                         {"width": 832, "height": 480, "frames": 81, "fps": 16, "steps": 6, "batch_cap": 1, "references": 1, "loras": 0,
                          "work_units": 3428}]}

        def write(entry: dict, name: str) -> str:
            reg = {"format": "ivc-registry-1", "env_class": env, "env_class_id": env_id, "models": {"wan": entry},
                   "model_ids": {"wan": hashlib.sha256(checker_canonical([env_id, entry])).hexdigest()}}
            (Path(tmp) / name).write_bytes(json.dumps(reg).encode())
            return str(Path(tmp) / name)

        args = argparse.Namespace(registry=write(sec, "registry.json"), entry="wan", snapshot=str(models), verify_files=True,
                                  chain_id="trueopen-test-1", proposer_address="trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz",
                                  schema_hash=bmp.PLACEHOLDER_SCHEMA_HASH, manifest_uri="",
                                  registry_uri="https://example.com/registry.json", display_name="",
                                  license_ref="", engine_version="imgvid-check", max_opening_bytes=52428800, profile_version=1,
                                  previous_profile_version=0, config_file="", tokenizer_file=None, **DEFAULTS)
        manifest, summary, _ = build(args)
        art = manifest["artifacts"]
        ok = manifest["profile_spec"]["task_types"] == ["VIDEO_GENERATION"]
        ok &= manifest["model_config_summary"]["modality"] == ["VIDEO"]
        ok &= [f["path"] for f in art["files"]] == sorted(contents) and {f["role"] for f in art["files"]} == {"WEIGHT_SHARD"}
        ok &= art["tokenizer_hash"] == bmp.h_v1("TRUEOPEN_MODEL_TOKENIZER_BUNDLE_V1", bmp.canonical_json_bytes([]))
        ok &= art["model_config_hash"] == bmp.h_v1("TRUEOPEN_MODEL_CONFIG_V1", checker_canonical(sec))
        ok &= manifest["source"]["repo_id"] == sec["source"]["repo"] and manifest["source"]["revision"] == sec["source"]["revision"]
        mid = bmp.compute_model_id(args.chain_id, "HUGGINGFACE", sec["source"]["repo"], args.proposer_address)
        ok &= manifest["identity"]["model_id"] == (mid[0] if isinstance(mid, tuple) else mid)
        reg_hash = "0x" + hashlib.sha256(checker_canonical([env_id, sec])).hexdigest()
        ok &= manifest["ivc_registry"]["model_id"] == reg_hash
        ok &= manifest["verification_profile"]["evidence_schema"]["required_infer_evidence"][0]["registration_hash"] == reg_hash
        ok &= manifest["model_config_summary"]["quantization"] == {"bits": 8, "method": "FP8_SCALED"}
        ok &= summary["max_work_units"] == 3428
        # without a models directory the profile is the same (parameter counts are display only)
        args2 = argparse.Namespace(**vars(args)); args2.snapshot = None; args2.verify_files = False
        m2, _, _ = build(args2)
        m2["model_config_summary"]["active_params"] = m2["model_config_summary"]["total_params"] = manifest["model_config_summary"]["total_params"]
        ok &= bmp.canonical_json_bytes(m2) == bmp.canonical_json_bytes(manifest)
        # refused: a float anywhere in the entry, a kind no reader takes, a file that is not the registered one
        bad_float = json.loads(json.dumps(sec)); bad_float["file_check"]["min_psnr_db"] = 25.0
        bad_kind = dict(sec, kind="video-comfy")
        for bad in (bad_float, bad_kind):
            a = argparse.Namespace(**vars(args)); a.registry = write(bad, "bad.json")
            try:
                build(a)
                ok = False
            except SystemExit:
                pass
        # refused: missing/empty/zero schema_hash (H-2 / R7-M5: no implicit default schema_hash)
        for bad_sh in ("", bmp.EMPTY_BYTES32, "not-a-hash"):
            a_sh = argparse.Namespace(**vars(args)); a_sh.schema_hash = bad_sh
            try:
                build(a_sh)
                ok = False
            except SystemExit:
                pass
        (models / "vae/vae.safetensors").write_bytes(b"other")
        try:
            build(args)
            ok = False
        except SystemExit:
            pass
    print("comfy selftest", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--selftest", metavar="WIRE_VECTOR", help="check framing against wire testdata/v1/hub/model_profile_diffusion_v1.json")
    ap.add_argument("--selftest-speech", action="store_true", help="build a profile from a synthetic speech entry and check the speech rules")
    ap.add_argument("--selftest-comfy", action="store_true", help="build a profile from a synthetic ComfyUI video entry and check its rules")
    ap.add_argument("--config-file", default="", help="speech entry: the model config file (default config.json)")
    ap.add_argument("--tokenizer-file", action="append", help="speech entry: the vocabulary file(s) hashed into tokenizer_hash (default: the config file)")
    ap.add_argument("--registry"); ap.add_argument("--entry")
    ap.add_argument("--snapshot", help="local HF snapshot of the entry's repo@revision; for a ComfyUI entry (optional): ComfyUI's models directory")
    ap.add_argument("--registry-uri", default=""); ap.add_argument("--manifest-uri", default="")
    ap.add_argument("--chain-id"); ap.add_argument("--proposer-address")
    ap.add_argument("--profile-version", type=int, default=1); ap.add_argument("--previous-profile-version", type=int, default=0)
    ap.add_argument("--display-name", default=""); ap.add_argument("--license-ref", default="")
    ap.add_argument("--engine-version", default="imgvid-check")
    ap.add_argument("--max-opening-bytes", type=int, help="at least the largest opening file of the entry's open specs")
    ap.add_argument("--schema-hash", default="", help="required 0x + 64 lowercase hex schema_hash (no implicit default; e.g. 0x030219a8... for IMAGE_GENERATION or 0x9999... for legacy video)")
    ap.add_argument("--verify-files", action="store_true", help="hash every file of the snapshot against the registry")
    for k, v in DEFAULTS.items():
        ap.add_argument("--" + k.replace("_", "-"), type=type(v), default=v)
    ap.add_argument("--output-dir")
    a = ap.parse_args()
    if a.selftest:
        return selftest(Path(a.selftest))
    if a.selftest_speech:
        return selftest_speech()
    if a.selftest_comfy:
        return selftest_comfy()
    for need in ("registry", "entry", "chain_id", "proposer_address", "max_opening_bytes", "schema_hash", "output_dir"):
        if getattr(a, need) in (None, ""):
            ap.error(f"--{need.replace('_', '-')} is required")
    manifest, summary, warnings = build(a)
    fee = {"amount": a.registration_fee_amount, "denom": a.denom}
    out = registration(manifest, a.chain_id, a.proposer_address, a.manifest_uri, fee)
    d = Path(a.output_dir); d.mkdir(parents=True, exist_ok=True)
    (d / "manifest.canonical.json").write_bytes(out["canonical_manifest"])
    (d / "registration.json").write_text(json.dumps(dict(
        summary=summary, warnings=warnings, manifest_hash=out["manifest_hash"], chain_projection=out["chain_projection"],
        chain_projection_hash=out["chain_projection_hash"], registration_payload=out["registration_payload"],
        registration_digest=out["registration_digest"]), indent=2, ensure_ascii=False) + "\n")
    print(json.dumps(dict(manifest_hash=out["manifest_hash"], registration_digest=out["registration_digest"], **summary), indent=1))
    for w in warnings:
        print("WARNING:", w, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
