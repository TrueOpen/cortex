#!/usr/bin/env python3
"""Build an image/video model's DiffusionModelProfileManifestV1 and registration profile.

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

Placeholders that must be finalized before a real registration (each prints a warning): schema_hash (the merged
component schema hash has no published producer yet, as for text), manifest_uri on the first pass, and the
economic values (prices, stake, resource tier, timeouts, registration fee) when left at their defaults.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_model_profile as bmp  # noqa: E402

DIFFUSION_MANIFEST_DOMAIN = "TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1"
RUNTIME_CLASS = "DIFFUSION_STEP_SAMPLE_V1"
EVIDENCE_KIND_WORKER_ANCHOR_OPENING = 5
TASK_TYPE_NUM = {"IMAGE_GENERATION": 5, "VIDEO_GENERATION": 7}
REQUIRED_CAPABILITIES = ["IVC_ENV_CLASS_MATCH", "IVC_CHALLENGE_ALL_OPEN_SPECS"]
TOKENIZER_NAMES = {"tokenizer.json", "tokenizer.model", "vocab.json", "merges.txt", "spiece.model", "sentencepiece.bpe.model"}
TOKENIZER_CONFIG_NAMES = {"tokenizer_config.json", "special_tokens_map.json", "added_tokens.json"}
DEFAULTS = dict(initial_output_price=2000, min_order_value=100000, verify_ratio_bps=1000, min_stake_amount=1000000,
                denom="uusdc", resource_tier=3, challenge_open_window_blocks=100, bootstrap_valid_until_epoch=1000,
                commit_timeout_bootstrap_blocks=20, infer_timeout_bootstrap_blocks=200, verify_timeout_bootstrap_blocks=50,
                registration_fee_amount=0)


def checker_canonical(value: Any) -> bytes:
    """The step checker's canonical JSON (imgvid-check registry.canon): sorted keys, no whitespace, raw UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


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


def load_entry(registry_path: Path, entry: str) -> tuple[bytes, dict[str, Any], dict[str, Any], str]:
    raw = registry_path.read_bytes()
    reg = json.loads(raw)
    if reg.get("format") != "ivc-registry-1":
        raise SystemExit("not an ivc registry")
    env_id = reg["env_class_id"]
    if hashlib.sha256(checker_canonical(reg["env_class"])).hexdigest() != env_id:
        raise SystemExit("env_class_id is not the hash of env_class")
    sec = reg["models"][entry]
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
    snap = Path(args.snapshot)
    files = []
    for rel, (size, sha) in sorted(sec["files"].items(), key=lambda kv: kv[0].encode()):
        files.append({"digest": "sha256:" + sha, "path": rel, "role": diffusion_role(rel), "size_bytes": size})
    index_bytes = (snap / "model_index.json").read_bytes()
    if hashlib.sha256(index_bytes).hexdigest() != sec["files"]["model_index.json"][1]:
        raise SystemExit("the snapshot's model_index.json is not the registered one")
    if args.verify_files:
        for f in files:
            if bmp.sha256_file(snap / f["path"]) != f["digest"]:
                raise SystemExit(f"{f['path']}: not the registered file")
    file_manifest_hash = bmp.h_v1("TRUEOPEN_MODEL_FILE_MANIFEST_V1", bmp.canonical_json_bytes(files))
    weight_digest, _ = bmp.weight_bundle_hash(files)
    tok = sorted(({k: f[k] for k in ("digest", "path", "role", "size_bytes")} for f in files if f["role"] == "TOKENIZER"),
                 key=lambda f: f["path"].encode())
    if not tok:
        raise SystemExit("no TOKENIZER files in the entry")
    tokenizer_hash = bmp.h_v1("TRUEOPEN_MODEL_TOKENIZER_BUNDLE_V1", bmp.canonical_json_bytes(tok))
    model_config_hash = bmp.h_v1("TRUEOPEN_MODEL_CONFIG_V1", index_bytes)

    open_specs = [s for s in sec["specs"] if s.get("work_units") is not None]
    if not open_specs:
        raise SystemExit("the entry has no open spec (no work_units)")
    task_types = sorted({"VIDEO_GENERATION" if s.get("frames") else "IMAGE_GENERATION" for s in open_specs}, key=TASK_TYPE_NUM.get)
    registration_hash = "0x" + entry_model_id
    vp, thresholds, batch = verification_blocks(registration_hash, args.max_opening_bytes)

    model_id = bmp.compute_model_id(args.chain_id, "HUGGINGFACE", sec["repo"], args.proposer_address) \
        if hasattr(bmp, "compute_model_id") else None
    if isinstance(model_id, tuple):
        model_id = model_id[0]
    schema_hash = args.schema_hash or bmp.PLACEHOLDER_SCHEMA_HASH
    if not args.schema_hash:
        warnings.append("schema_hash is a placeholder: the merged input/output component schema hash has no published producer")
    for k, v in DEFAULTS.items():
        if getattr(args, k) == v:
            warnings.append(f"{k} is the default {v}: review before registering")
    if not args.manifest_uri:
        warnings.append("manifest_uri is empty: host manifest.canonical.json, then run again with its URI")

    params = 0
    try:
        params = sum(bmp.tensor_count_from_safetensors(snap / f["path"]) for f in files
                     if f["role"] == "WEIGHT_SHARD" and f["path"].endswith(".safetensors"))
    except Exception as e:  # parameter counts are display only
        warnings.append(f"parameter count not computed: {e}")
    dtype = sec.get("dtype", "bf16")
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
        "model_config_summary": {"active_params": params, "architecture": "diffusion", "context_length": 0,
                                 "modality": ["VIDEO" if t == "VIDEO_GENERATION" else "IMAGE" for t in task_types],
                                 "model_type": sec.get("pipeline", ""),
                                 "moe": {"enabled": False, "num_experts": 0, "num_experts_per_tok": 0},
                                 "quantization": {"bits": 16, "method": dtype.upper()}, "total_params": params},
        "pricing_profile": {"initial_output_price": args.initial_output_price, "min_order_value": args.min_order_value,
                            "verify_ratio_bps": args.verify_ratio_bps},
        "profile_spec": {"challenge_open_window_blocks": args.challenge_open_window_blocks, "generation_type": "SAMPLED",
                         "min_stake": {"amount": args.min_stake_amount, "denom": args.denom}, "require_encrypted": False,
                         "resource_tier": args.resource_tier, "schema_hash": schema_hash, "task_types": task_types},
        "runtime_requirements": {"recommended_engine": "ivc", "recommended_engine_version": args.engine_version,
                                 "required_capabilities": REQUIRED_CAPABILITIES, "required_top_k": 0, "runtime_class": RUNTIME_CLASS},
        "source": {"provider": "HUGGINGFACE", "repo_id": sec["repo"], "repo_type": "model", "resolver_version": "HF_RESOLVER_V1",
                   "revision": sec["revision"], "source_uri": f"hf://{sec['repo']}@{sec['revision']}"},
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
                   task_types=task_types, open_specs=[{k: s.get(k) for k in ("width", "height", "frames", "steps", "work_units")}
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
    print("selftest against", vector_path.name, "PASS" if ok else "FAIL")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--selftest", metavar="WIRE_VECTOR", help="check framing against wire testdata/v1/hub/model_profile_diffusion_v1.json")
    ap.add_argument("--registry"); ap.add_argument("--entry"); ap.add_argument("--snapshot", help="local HF snapshot of the entry's repo@revision")
    ap.add_argument("--registry-uri", default=""); ap.add_argument("--manifest-uri", default="")
    ap.add_argument("--chain-id"); ap.add_argument("--proposer-address")
    ap.add_argument("--profile-version", type=int, default=1); ap.add_argument("--previous-profile-version", type=int, default=0)
    ap.add_argument("--display-name", default=""); ap.add_argument("--license-ref", default="")
    ap.add_argument("--engine-version", default="imgvid-check")
    ap.add_argument("--max-opening-bytes", type=int, help="at least the largest opening file of the entry's open specs")
    ap.add_argument("--schema-hash", default="")
    ap.add_argument("--verify-files", action="store_true", help="hash every file of the snapshot against the registry")
    for k, v in DEFAULTS.items():
        ap.add_argument("--" + k.replace("_", "-"), type=type(v), default=v)
    ap.add_argument("--output-dir")
    a = ap.parse_args()
    if a.selftest:
        return selftest(Path(a.selftest))
    for need in ("registry", "entry", "snapshot", "chain_id", "proposer_address", "max_opening_bytes", "output_dir"):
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
