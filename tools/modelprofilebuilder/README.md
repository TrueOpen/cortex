# Model Profile Builder

Builds everything a model registration needs from a model in the local
Hugging Face cache:

1. the full V4 model manifest (`manifest.canonical.json`), whose bytes the
   registrant hosts at `manifest_uri`;
2. the `ModelProfileProjection` ProtoJSON profile (`profile.json`) that
   `cortexctl model manifest generate --profile` accepts;
3. the chain projection and registration digest the chain re-derives.

Hashes follow the wire hub vectors (`model_id_v1`, `model_manifest_v4`,
`model_registration_chain_v1`, `model_profile_canonical_v3`): Manifest V4,
chain projection V3, registration digest V3.

## Inputs

| Input | Flag | Notes |
|---|---|---|
| Model | `--model` | HF repo id, local HF cache repo root, or `snapshots/<commit>` directory. Read from the local cache only, never downloaded. |
| Thresholds | `--thresholds` + `--min-finite-count` | The calibration `recommended_thresholds.json` from `tools/workerverifycalibration`. |
| | or `--verification-thresholds-json` | A ready 14-field `verification_thresholds` object, used as is. |
| Chain | `--chain-id` | Target chain, e.g. `trueopen-testnet-1`. |
| Registrant | `--proposer-address` | The account that will sign the registration (bech32, HRP `trueopen`). |
| Manifest location | `--manifest-uri` | `https://` or `ipfs://`; pass `""` on the first run (see below). |

`model_id = H_FIELDS_V1("TRUEOPEN_MODEL_ID_V1", chain_id, provider, repo_id,
proposer_address)`. It goes into the manifest, `evidence_schema_hash` and
`manifest_hash`, so a different chain or a different registrant means
regenerating everything. The chain rejects a registration whose signer is not
the `--proposer-address` used here.

## Usage

`manifest_uri` is not inside the manifest and does not enter `manifest_hash`;
it only enters the chain projection. So generate the manifest first, host it,
then generate again with its URI:

```bash
# 1. manifest
./tools/modelprofilebuilder/build_model_profile.py \
  --model Qwen/Qwen3-8B \
  --thresholds calibration/recommended_thresholds.json --min-finite-count 6 \
  --chain-id trueopen-testnet-1 \
  --proposer-address trueopen1... \
  --tool-call-parser-name hermes --reasoning-parser-name qwen3 \
  --license-ref apache-2.0 \
  --decode-vectors-path decode_vectors.json \
  --manifest-uri "" \
  --output-dir out/qwen3-8b-0

# 2. host out/qwen3-8b-0/manifest.canonical.json byte for byte at <manifest-uri>

# 3. final profile: same flags, only --manifest-uri / --output-dir change
./tools/modelprofilebuilder/build_model_profile.py \
  ...same flags... \
  --manifest-uri "<manifest-uri>" \
  --output-dir out/qwen3-8b-1

bin/cortexctl model manifest generate \
  --profile out/qwen3-8b-1/profile.json \
  --version 1.0.0 \
  --tokenizer qwen-tokenizer-v1 \
  --model-service model-service-main \
  --format json > model.json
```

Check that both runs print the same `manifest_hash`, and that the hosted bytes
match:

```bash
curl -sL "<manifest-uri>" | cmp - out/qwen3-8b-0/manifest.canonical.json && echo OK
```

Host `manifest.canonical.json`, never `manifest.pretty.json`: retrievers hash
the exact bytes they download.

## Registering vs updating a model

There is one registration Msg, `MsgRegisterModelProfile`; a new model and a
new version of an existing model go through the same flow. Only two flags
differ:

| Flag | Default | New model | Update (new version) |
|---|---|---|---|
| `--profile-version` | `1` | `1` | latest on-chain version + 1 |
| `--previous-profile-version` | `0` | `0` | latest on-chain version |

The chain enforces:

- A continuous version chain: `profile_version = latest + 1` and
  `previous_profile_version = latest`. Gaps or reuse are rejected; the same
  version with different content is `ERR_PROFILE_ALREADY_EXISTS`. Resubmitting
  identical content is an idempotent replay and is not charged again.
- The update must be signed by the original registrant, so keep the same
  `--proposer-address` (registrant transfer is not supported). Keep
  `--chain-id` and the model repo too, so `model_id` stays the same.
- Old versions are never overwritten; versions coexist, and existing model
  support carries over.

When updating:

- `evidence_schema_hash` is bound to `profile_version`, so a new version always
  has a new manifest and `manifest_hash`. Run the full two-pass flow again.
- Host the new manifest at a new path and pass that as `--manifest-uri`; never
  change the bytes hosted for an earlier version.
- A new version is required for any change that affects inference or
  verification: weights, tokenizer / chat template, quantization,
  `verification_thresholds`, `verification_profile`, `schema_hash`, pricing,
  `output_decoding` / decode vectors, tool-call or reasoning parser. Display-only
  fields such as `license_ref` do not need one.
- Each version pays its non-refundable `registration_fee`.

```bash
# final pass for version 2 of an existing model
./tools/modelprofilebuilder/build_model_profile.py \
  ...same flags as version 1... \
  --profile-version 2 --previous-profile-version 1 \
  --manifest-uri "<new manifest-uri>" \
  --output-dir out/qwen3-8b-v2-1
```

## Outputs

| File | Use |
|---|---|
| `manifest.canonical.json` | The canonical manifest bytes `manifest_hash` is computed over; host this file. No trailing newline. |
| `manifest.pretty.json` | Human-readable view only. |
| `profile.json` | ProtoJSON `ModelProfileProjection` for `cortexctl model manifest generate --profile`. Only valid from the run with the final `--manifest-uri`. |
| `chain_projection.canonical.json` | Canonical chain projection. |
| `registration_data.json` | `manifest_hash`, `chain_projection_hash`, `registration_digest`, the expected Msg and states. |

The run also prints warnings, placeholder fields and a `REVIEW` list of flags
still on their built-in defaults (denom, fees, pricing, timeouts, ...).

## Thresholds

`--thresholds` converts the calibration output:

- FP_1E6 fields use `pass_fp_1e6` / `reject_fp_1e6` when present, else
  `round(float * 1e6)` of `pass` / `reject`.
- The reject group takes the protocol direction:

  | calibration key | profile field |
  |---|---|
  | `pass.mean_abs_logprob_diff_max` | `pass_mean_abs_logprob_diff_max` |
  | `pass.abs_logprob_diff_p95_max` | `pass_abs_logprob_diff_p95_max` |
  | `pass.abs_logprob_diff_p99_max` | `pass_abs_logprob_diff_p99_max` |
  | `pass.rank_delta_nonzero_rate_max` | `pass_rank_delta_nonzero_rate_max` |
  | `pass.topk_jaccard_mean_min` | `pass_topk_jaccard_mean_min` |
  | `pass.union_js_p99_max` | `pass_union_js_p99_max` |
  | `pass.missing_compared_count_max` | `pass_max_missing_compared_count` (raw count) |
  | `reject.mean_abs_logprob_diff_max` | `reject_mean_abs_logprob_diff_min` |
  | `reject.abs_logprob_diff_p95_max` | `reject_abs_logprob_diff_p95_min` |
  | `reject.abs_logprob_diff_p99_max` | `reject_abs_logprob_diff_p99_min` |
  | `reject.rank_delta_nonzero_rate_max` | `reject_rank_delta_nonzero_rate_min` |
  | `reject.topk_jaccard_mean_min` | `reject_topk_jaccard_mean_max` |
  | `reject.union_js_p99_max` | `reject_union_js_p99_min` |

- `pass_min_finite_count` is not produced by calibration: give it with
  `--min-finite-count` (a report rule `finite_count > 5` means `6`).
  `--max-missing-compared-count` overrides the calibration count.

Either way the 14 fields must all be present, fit uint32, and every PASS
bound must be strictly tighter than its REJECT bound, or the script stops.

`recommended_thresholds.example.json` is an example calibration file; its
values equal the built-in defaults and are not calibrated for any model.

## Other inputs

- `--schema-hash` defaults to the placeholder `0x99…99` and is reported under
  `placeholder_fields`; set the real value before registering.
- `--decode-vectors-path` adds a `DECODE_VECTORS` file (see
  `tools/decodevectors`) as `trueopen/decode_vectors.json`; without it
  `output_decoding.decode_vectors_path` is empty and nodes skip the check.
- `evidence_schema_hash` is derived, not an input. Shape the evidence schema
  with `--evidence-schema-json` if needed.
- Pricing, timeouts and batch verification take JSON files
  (`--pricing-profile-json`, `--timeout-bootstrap-profile-json`,
  `--batch-verification-json`); run with `--help` for every flag.

## Image and video models (`build_diffusion_profile.py`)

Builds a `DiffusionModelProfileManifestV1` (wire v0.6.3
`docs/ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md` §8) from the step checker's
registry (`registry.json` of TrueOpen/imgvid-check) and one of its entries.
The file list, `registration_hash` (the entry's model id), `env_class_id` and
the task types come from the registry entry; artifact hashes use the same
rules as the text builder; the evidence schema carries the version-3
requirement with `registration_hash`.

```bash
# framing check against wire's diffusion profile vector
./tools/modelprofilebuilder/build_diffusion_profile.py \
  --selftest tools/modelprofilebuilder/testdata/model_profile_diffusion_v1.json

./tools/modelprofilebuilder/build_diffusion_profile.py \
  --registry registry-l40s/registry.json --entry sdxl \
  --snapshot ~/.cache/huggingface/hub/models--stabilityai--stable-diffusion-xl-base-1.0/snapshots/<revision> \
  --verify-files \
  --chain-id trueopen-testnet-1 --proposer-address trueopen1... \
  --registry-uri https://.../registry.json \
  --max-opening-bytes 16777216 \
  --schema-hash 0x030219a8b91b26197f17fda5f49a89aeb2a5822da15e08131b2d208f3f2b1b53 \
  --manifest-uri "" --output-dir out/sdxl
```

`--schema-hash` is **required** (there is no implicit default `schema_hash`, preventing silent profile drift when regenerating existing models): pass `0x030219a8b91b26197f17fda5f49a89aeb2a5822da15e08131b2d208f3f2b1b53` for `IMAGE_GENERATION` (`wire/docs/ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md` §2.1), or `0x9999999999999999999999999999999999999999999999999999999999999999` when reproducing the legacy `trueopen-testnet-1` Wan 2.2 Video v1 profile (documented legacy exception). `--max-opening-bytes` must cover the largest opening file of the entry's open
specs (imgvid-check docs: SDXL ~7.9 MB, Illustrious-XL 1024p n=4 fp32 ~26.1 MB, Sana ~2.6 MB, Wan 1.3B 480p ~108 MB,
720p ~580 MB). Values that print a warning: placeholder `schema_hash` (`0x99…99`), `manifest_uri` on the first pass, and every economic
value left at its default (prices, stake, resource tier, timeouts,
registration fee).

A speech entry (`kind` `speech`, wire `docs/ANCHOR_SPEECH_GENERATION_V1.md`
§1–2) is built by the same command. The profile declares `SPEECH_GENERATION`
alone with modality `AUDIO`; `--config-file` names the model's config
(default `config.json`) and `--tokenizer-file` the vocabulary file whose
bundle hash becomes `tokenizer_hash` (default: the config file, where a
Kokoro model keeps its vocabulary). The `schema_hash` to supply covers one
JSON input component and one AUDIO/WAV output component. The opening file of
a speech order is small; `--max-opening-bytes` of 1048576 is ample.

```bash
./tools/modelprofilebuilder/build_diffusion_profile.py --selftest-speech
```

A ComfyUI entry (imgvid-check `ivcw`, e.g. Wan 2.2 I2V A14B on the RTX PRO 6000
Server) names its weights under `weights` (`{role: {file, bytes, sha256}}`,
paths relative to ComfyUI's `models/`) and its source under `source`
(`{repo, revision}`); it has no diffusers snapshot. The profile lists those
files as `WEIGHT_SHARD`, `model_config_hash` covers the entry's checker
canonical JSON, and `tokenizer_hash` is the bundle hash of an empty
TOKENIZER list (the text encoder's tokenizer is ComfyUI code, pinned by
`env_class.comfyui_commit`). `--snapshot` is optional and names ComfyUI's
`models/` directory (for `--verify-files` and parameter counts). The opening
of a 480p 6-step Wan 2.2 order is about 50.3 MB.

```bash
./tools/modelprofilebuilder/build_diffusion_profile.py --selftest-comfy

./tools/modelprofilebuilder/build_diffusion_profile.py \
  --registry registry-pro6000s-wan/registry.json --entry wan22-i2v-a14b \
  --chain-id <chain-id> --proposer-address trueopen1... \
  --registry-uri https://.../registry.json \
  --max-opening-bytes 52428800 --registration-fee-amount 1000000 \
  --schema-hash 0x9999999999999999999999999999999999999999999999999999999999999999 \
  --manifest-uri "" --output-dir out/wan22-i2v-a14b
```

Every entry is refused when it holds a floating-point number or a `kind`
other than `image`, `video` or `speech`: the GPU node (formerly cortex), the gateway (formerly nexus) and the SDK refuse
both, so the model id would name an entry no other reader can use. The chain
refuses a `registration_fee` other than the hub's
`treasury.model_profile_registration_fee` (1,000,000 uusdc by default), so the
default `--registration-fee-amount 0` must be overridden for a real
registration.
