# TrueOpen GPU node

The TrueOpen GPU node (formerly cortex) runs inference for orders and, as a
checker, re-checks sampled orders.

> This repository was previously named `TrueOpen/cortex`. Only the name has
> changed so far: the programs are still `cortexd` and `cortexctl`, and the Go
> module path, configuration keys and `CORTEX_*` environment variables are the
> same as before. The gateway was previously called nexus and the validator
> repository was previously `TrueOpen/node`; their program and setting names are
> unchanged too.

It is an integration-ready control plane for TrueOpen model execution. It wires
model registration, Worker inference, Verifier commit/reveal, settlement
material, evidence retention, challenge verifier state, and operator diagnostics
around explicit local or real infrastructure boundaries.

The repository is useful in two modes:

- **Developer mode** uses fake boundaries so the end-to-end control-plane path
  can run without live Keeper, gateway, node RPC, signer, or model-management
  services.
- **Real mode** connects to configured Keeper, gateway, tx broadcaster, signer,
  model-management, evidence, store, and admin socket boundaries. Readiness is
  fail-closed: missing dependencies are reported through diagnostics instead of
  being silently replaced by fake services.

## Architecture At A Glance

- `cortexd` is the long-running daemon. It loads config, opens the Pebble store,
  starts the admin Unix socket, exposes HTTP health checks, and runs the
  Keeper poller, task runner, outbox/inbox runners, and observability projector
  when their dependencies are ready.
- `cortexctl` is the local operator CLI. It talks to the `cortexd` admin socket
  for diagnostics, capability checks, model registry operations, treasury state,
  and read-only earnings views.
- Keeper is the chain-facing event/query boundary. The daemon reads finalized
  CometBFT blocks, applies each block idempotently, then advances one durable
  last-processed height after every relevant effect succeeds.
- The gateway (formerly nexus) is the Builder boundary. Phase 1 dispatch runs one direct
  `IngressAPI.DispatchStream` per Builder in `dispatch.builders`, dialled only
  at the Builder's on-chain service descriptor (endpoint and TLS pin), with
  persisted cursors, acks, keepalive and reconnect. Task data and receipts use
  the same ingress over unary calls.
- The model-management service is the LLM execution boundary. The GPU node supports
  fake, gRPC, and local in-process adapter modes.
- Pebble stores only restart-critical local state: signed handraise candidates,
  active infer and verify responsibility documents, the last processed Keeper
  height, and one evidence metadata record per task hash. It is not an audit or
  protocol-history database.
- Evidence bytes live under the configured evidence root. The Pebble record holds
  the digest, size, finality/cleanup heights, and cleanup state needed to manage
  the corresponding content-addressed package.

## Quick Start

Prerequisites:

- Go 1.23 or newer, matching the `go` directive in `go.mod`
- `make`

The store is pure Go; a CGO toolchain or SQLite development package is not
required.

Build both binaries:

```sh
make build
```

Start the daemon in fake mode:

```sh
bin/cortexd -config configs/dev.yaml
```

In another shell, query diagnostics through the default development admin
socket:

```sh
bin/cortexctl --admin-socket /tmp/cortexd.sock diagnostics --format json
```

Fake mode uses local fake Keeper, Builder/gateway, tx, and model-service
boundaries. It is the default path for local development and integration-ready
tests.

## Build

The Makefile is the preferred local build entry point:

```sh
make build
make cortexd
make cortexctl
make install
make clean
make help
```

`make build` writes:

- `bin/cortexd`
- `bin/cortexctl`

The direct Go equivalents are:

```sh
go build -o bin/cortexd ./cmd/cortexd
go build -o bin/cortexctl ./cmd/cortexctl
```

The Makefile uses plain `go` by default. If your local environment wraps commands
with another launcher, use that outside `make`; the project build itself does
not require one.

`make install` installs only the two command binaries to `$(PREFIX)/bin`
(`PREFIX=/usr/local` by default). For a Linux systemd service install, use the
runbook in `docs/operations/installation.md`.

## Test

Run the full suite:

```sh
make test
```

Focused package checks:

```sh
make test-fast
```

Integration readiness smoke check:

```sh
make test-integration-readiness
```

Raw Go commands:

```sh
go test ./... -count=1
go test ./internal/evidence ./test/fakes
go test ./test/integration_readiness -count=1
```

Some current developer environments run commands through `rtk`; the equivalent
full check is:

```sh
rtk go test ./...
```

Before committing, run:

```sh
go test ./... -count=1
```

## Configuration

GPU node config files are strict YAML decoded with `yaml.v3`; unknown fields fail
startup and lists use normal YAML sequence syntax. Deployment configuration is
resolved in this order: built-in defaults, YAML, `CORTEX_*` environment
variables, then explicitly set `cortexd` flags. Environment values and flags
override only deployment-varying endpoints, identity, ports, and paths. Secret
values are never printed; configure paths or environment-variable names that
point to secret material instead. An environment variable that is present but
empty is treated as unset, while an explicitly supplied empty flag value is an
override and is validated normally.

Run `bin/cortexd --help` and `bin/cortexctl --help` for the generated command
and flag reference. The complete deployment environment allowlist is below;
the corresponding flag always has higher precedence.

| Environment variable | `cortexd` flag | Config target |
| --- | --- | --- |
| `CORTEX_MODE` | `--mode` | `mode` |
| `CORTEX_CHAIN_ID` | `--chain-id` | `chain_id` |
| `CORTEX_ADMIN_SOCKET` | `--admin-socket` | `admin.uds_path` |
| `CORTEX_MODEL_ENDPOINT` | `--model-endpoint` | `model_management.endpoint` |
| `CORTEX_MODEL_TRANSPORT` | `--model-transport` | `model_management.transport` |
| `CORTEX_MODEL_MAX_CONCURRENCY` | `--model-max-concurrency` | `model_management.max_concurrency` |
| `CORTEX_NODE_RPC` | `--node-rpc` | `node.rpc_endpoint` |
| `CORTEX_NODE_REST` | `--node-rest` | `node.rest_endpoint` |
| `CORTEX_NODE_GRPC` | `--node-grpc` | `node.grpc_endpoint` (optional; Keeper state reads over the node's gRPC server) |
| `CORTEX_NODE_TLS_CA_FILE` | `--node-tls-ca-file` | `node.tls.ca_file` |
| `CORTEX_NODE_TLS_PUBKEY_HASH` | `--node-tls-pubkey-hash` | `node.tls.pubkey_hash` |
| `CORTEX_KEEPER_API` | `--keeper-api` | deprecated compatibility setting; Keeper reads use `node.rpc_endpoint` |
| `CORTEX_KEEPER_POLL_INTERVAL_MS` | `--keeper-poll-interval-ms` | `keeper.poll_interval_ms` |
| `CORTEX_KEEPER_MAX_LAG_BLOCKS` | `--keeper-max-lag-blocks` | `keeper.max_lag_blocks` |
| `CORTEX_KEEPER_FAST_JOIN_LOOKBACK_BLOCKS` | `--keeper-fast-join-lookback-blocks` | `keeper.fast_join_lookback_blocks` |
| `CORTEX_INVENTORY_ENABLED` | `--inventory-enabled` | `inventory.enabled` |
| `CORTEX_INVENTORY_SOURCE` | `--inventory-source` | `inventory.source` |
| `CORTEX_INVENTORY_NVIDIA_SMI_PATH` | `--inventory-nvidia-smi-path` | `inventory.nvidia_smi_path` |
| `CORTEX_INVENTORY_REGION` | `--inventory-region` | `inventory.region` |
| `CORTEX_INVENTORY_REFRESH_INTERVAL_MS` | `--inventory-refresh-interval-ms` | `inventory.refresh_interval_ms` |
| `CORTEX_INVENTORY_VALIDITY_BLOCKS` | `--inventory-validity-blocks` | `inventory.validity_blocks` |
| `CORTEX_TASK_RETRY_DELAY_MS` | `--task-retry-delay-ms` | `task_execution.retry_delay_ms` |
| `CORTEX_TASK_MAX_RETRY_ATTEMPTS` | `--task-max-retry-attempts` | `task_execution.max_retry_attempts` |
| `CORTEX_TASK_INPUT_RESOLVER` | `--task-input-resolver` | `task_execution.input_resolver` |
| `CORTEX_TASK_FIXTURE_ROOT` | `--task-fixture-root` | `task_execution.fixture_root` |
| `CORTEX_NEXUS_INGRESS` | `--nexus-ingress` | `nexus.ingress_url` |
| `CORTEX_NEXUS_AUTH_TOKEN_FILE` | `--nexus-auth-token-file` | `nexus.auth_token_file` |
| `CORTEX_ARTIFACTS_ROOT` | `--artifacts-root` | `artifacts.root` |
| `CORTEX_EVIDENCE_ROOT` | `--evidence-root` | deprecated compatibility setting; use `artifacts.root` |
| `CORTEX_STORE_PATH` | `--store-path` | `store.path` |
| `CORTEX_SIGNER_URI` | `--signer-uri` | `signer.uri` |
| `CORTEX_SIGNER_READINESS_PROOF_INTERVAL_MS` | `--signer-readiness-proof-interval-ms` | `signer.readiness_proof_interval_ms` |
| `CORTEX_SIGNER_PASSWORD_ENV` | `--signer-password-env` | `signer.password_env` |
| `CORTEX_SIGNER_PASSWORD_FILE` | `--signer-password-file` | `signer.password_file` |
| `CORTEX_SIGNER_PASSWORD_STDIN` | `--signer-password-stdin` | `signer.password_stdin` |
| `CORTEX_OPERATOR_ADDRESS` | `--operator-address` | `local_identity.operator_address` |
| `CORTEX_SERVICE_KEY_REF` | `--service-key-ref` | `local_identity.service_key_ref` |
| `CORTEX_MODEL_PROFILES` | `--model-profiles` | `local_identity.supported_model_profiles` |
| `CORTEX_MODEL_SERVICE_ID` | `--model-service-id` | `local_identity.model_service_id` |
| `CORTEX_NEXUS_BUILDER_OPERATOR` | `--nexus-builder-operator` | `nexus.builder_operator_address` |
| `CORTEX_NEXUS_ALLOW_INSECURE_DESCRIPTOR` | `--nexus-allow-insecure-descriptor` | `nexus.allow_insecure_descriptor` |
| `CORTEX_NEXUS_DOWNGRADE_DESCRIPTOR_TLS` | `--nexus-downgrade-descriptor-tls` | `nexus.downgrade_descriptor_tls` |
| `CORTEX_HEALTH_BIND` | `--health-bind` | `health.bind` |
| `CORTEX_DISPATCH_BUILDERS` | `--dispatch-builders` | `dispatch.builders` |
| `CORTEX_ANCHOR_ADMISSION_FILE` | `--anchor-admission-file` | `dispatch.anchor_admission.file` |
| `CORTEX_ANCHOR_ADMISSION_MAX_AGE_S` | `--anchor-admission-max-age-s` | `dispatch.anchor_admission.max_age_s` |
| `CORTEX_INTAKE_GATE_FILE` | `--intake-gate-file` | `dispatch.intake_gate.file` |
| `CORTEX_INTAKE_GATE_MAX_AGE_S` | `--intake-gate-max-age-s` | `dispatch.intake_gate.max_age_s` |

### Model ids

A `model_id` is the chain's Hash32 model id, written as 64 lowercase hex
characters, in `local_identity.supported_model_profiles`
(`<model_id>@<profile_version>=<capability>`), `nexus.subscribe_models`,
`CORTEX_MODEL_ID` and `CORTEX_MODEL_PROFILES`. A name such as `llama-main` is
refused. Look the id up from the model's source on chain:

```sh
bin/cortexctl model find --rpc <keeper-rpc> --provider HUGGINGFACE --repo <owner/name> --format json
```

`cortexctl model available` lists every model registered on chain with one
operator's support row for each: `supported` is the operator's
`declared_support`, `support_active` whether the chain has activated it. A model
the operator never declared reads `false` in both. On a node it asks cortexd,
which answers for its own operator; with `--rpc` it reads the chain directly
from any machine, and `--operator` picks whose support to show (without it the
two columns print `-`).

```sh
bin/cortexctl model available [--format json]
bin/cortexctl model available --rpc <keeper-rpc> [--operator <operator-address>] [--format json]
```

At startup, and on every readiness check, each configured model id is read
from its chain ModelState and bound to that model's `repo_id`. The local vLLM
adapter serves only `HUGGINGFACE` sources, and the vLLM served model name
(`--served-model-name`, or the model path vLLM reports under `/v1/models`)
must equal the chain `repo_id` exactly. Until it does, `model_service` stays red
with one of these reasons:

- `query ModelState <id>`: the id is not registered on this chain;
- `has source provider "<p>"; the local adapter serves only HUGGINGFACE`;
- `model <id> is registered for <repo>, but vLLM serves [...]`: the served
  model name differs from the chain `repo_id`;
- a vLLM health or `/v1/models` error: vLLM is not answering.

### Fetching a registered model's manifest

The chain holds a profile's projection and the hash of its full manifest
(`manifest_hash`); the manifest itself, with the artifact file list and output
decoding rules, lives off chain. Fetch it for any registered profile, including
one registered by another operator:

```sh
bin/cortexctl model manifest fetch <model_id> --rpc <keeper-rpc> --profile-version <n> \
  --cache-dir ~/.cortex/manifests --mirror https://<mirror>/manifests
```

Sources are tried in order: `--cache-dir`, the profile's registered
`manifest_uri`, then each `--mirror` (served at
`<mirror>/<manifest_hash hex>`). Whatever the source, the bytes are accepted
only if they hash to the chain's `manifest_hash`, parse strictly as a
`manifest_version` 4 manifest, are exactly their own canonical encoding, and
agree field by field with the chain profile; the chain wins any disagreement.
Downloads are https only, never reach loopback, private, link-local or cloud
metadata addresses, follow at most three redirects and stop at 4 MiB.
`ipfs://` URIs are fetched only through `--ipfs-gateway`; there is no default
public gateway.

cortexd applies the same fetch and verification before it serves a profile
that another operator registered: until that profile's manifest is verified,
`model_service` readiness stays red with the reason. Profiles you registered
yourself are exempt. Verified manifests are cached in
`model_manifest.cache_dir` (default: `manifests` beside `store.path`), so a
restart does not fetch them again; `model_manifest.mirrors` and
`model_manifest.ipfs_gateway` configure the other sources.

### Committed output and the trailing EOS

The committed output of a generation, the bytes `output_hash` and the signed
output stream cover, is built from the generated token ids T: each token's
bytes in order, with special tokens rendered and no clean-up of tokenization
spaces, leaving out exactly one trailing token if and only if it is in the
profile manifest's `output_decoding.eos_token_ids`. An EOS token anywhere else
stays, and so does a configured stop token that is not an EOS token. T itself,
EOS included, stays in the evidence and in the generated token count.

With `model_management.transport: local`, cortexd reads `output_decoding` from
the profile manifest through the same cache, `manifest_uri` and mirrors as
above, for your own profiles too, and accepts it only from bytes that hash to
the chain's `manifest_hash`. Only that block has to be valid, so a manifest
that fails the full check above still serves. If it cannot be obtained, every
Infer on that profile is refused with the reason; you can place a copy in the
cache as `<manifest_hash hex>.json`. Streamed output frames follow the same
rule: the last token is held back until the next one arrives or the stream
ends, so a trailing EOS is never signed or sent.

On the chat path a token's bytes are its bytes in the profile's own
tokenizer: the `tokenizer.json` that the manifest's `artifacts.files` lists
with role `TOKENIZER`, accepted only when it hashes to the listed digest.
cortexd reads it from the manifest cache as `<sha256 hex>.tokenizer.json`, or
from the Hugging Face hub cache vLLM downloaded the model into, at
`models--<owner>--<name>/snapshots/<revision>/tokenizer.json` for the
manifest's `source` (`model_manifest.hf_hub_cache`, default `$HF_HUB_CACHE`,
else `$HF_HOME/hub`, else `~/.cache/huggingface/hub`), and caches a copy. The
`added_tokens_decoder` of the same snapshot's `tokenizer_config.json` is
merged in as transformers merges it (ids `tokenizer.json` already defines keep
its bytes; special flags are the union): hash-checked when the manifest pins
it with role `TOKENIZER_CONFIG`, otherwise read from the snapshot directory of
the manifest's source revision, beside the verified `tokenizer.json`. The
committed output is then exactly the tokenizer's decode, ill-formed UTF-8 as
U+FFFD, and the streamed frames carry the same text. vLLM's per-token
logprob bytes are used when no tokenizer can be obtained, while it is still
loading, and for a whole output that contains a committed id the vocabulary
does not define; they lose or mangle a character split across tokens, which
the decode check below then refuses, as before.

Vocabularies are loaded in the background, never on an order: the readiness
pass loads each configured `llm_text_v1` profile's as soon as its model is
bound, and an order on a profile without one is served from per-token bytes
and starts its load. Loads run once per manifest and in parallel across
profiles. A failure is retried after a minute when it may clear by itself
(`missing`: no cache copy and no snapshot of the source revision in the hub
cache; `error`: the manifest or a file could not be read), and with a backoff
from one minute doubling to one hour when only an operator can change it
(`hash_mismatch`, `unsupported` decoder, `invalid` file, `not_pinned`). Each
configured profile's state is reported, without ever holding the node down:

- `/readyz` prints a `degraded profile_tokenizer:<model_id>@<version>: <state>: <reason>`
  line while the profile is not `ok`;
- `cortexctl diagnostics` lists the same row (optional, with the reason);
- `/metrics` has `cortex_profile_tokenizer_state{model_id,profile_version,state}`
  (1 on the current state), `cortex_dependency_ready{dependency="profile_tokenizer:..."}`,
  `cortex_profile_tokenizer_load_seconds`, and
  `cortex_vocabulary_unknown_id_fallbacks_total`;
- the readiness log states each change of state once.

Alert on any registered profile whose state is not `ok`: its Chinese and other
multi-byte outputs are then the ones the decode check refuses.

Until a text profile's first tokenizer load has ended, the Worker raises no
hand for it and refuses its Builder-pushed orders (503 with the admission
brake header, so the Builder fails over at once): `handraise:
profile tokenizer vocabulary is still loading`, counted in
`cortex_profile_tokenizer_warmup_refusals_total`. That is about half a second
after the model is bound. Any end of the load lifts it -- `ok`, and also every
failure (the profile is then served from per-token bytes and reported
degraded, as above) -- and so does a 30 s cap, with a warning. Verifier
duties are never held.

Before it commits, a Worker compares the output with vLLM's `/detokenize` of
the committed ids, and a Verifier runs the same comparison on the confirmed
output. The Verifier compares byte-equal after folding ill-formed UTF-8 to
U+FFFD and normalizing the end by the network's truncation rule, under which a
generation cut inside a character matches whether its tail was committed as
U+FFFD or withheld. The Worker's own check is
`model_management.relaxed_tail_selfcheck`:

- `false` (default): plain byte equality after the fold, the rule every
  Verifier ran before this release. Nothing the Worker publishes can then be
  faulted by any Verifier, upgraded or not. The cost: an honest generation
  that stopped at `max_output_tokens` or `max_output_duration` inside a
  multi-byte character, and whose output was not built from the profile
  tokenizer (the raw-text `/v1/completions` path, or a chat profile whose
  tokenizer is not `ok`), is refused by the Worker itself: the task fails and
  nothing is published, as before this release. Chat outputs built from the
  vocabulary end in the same U+FFFD the decode does and pass either way.
- `true`: the Verifier's truncation-tail rule.

Release order: upgrade every Verifier first, then turn
`relaxed_tail_selfcheck` on for Workers. A Verifier still on the old rule
faults (`WORKER_EVIDENCE_FAULT`) a withheld tail that a relaxed Worker
published.

The raw-text path (`/v1/completions`) gets no per-token bytes from vLLM, so it
commits the engine's text, requested with `skip_special_tokens` and
`spaces_between_special_tokens` false, and only when the token the engine left
out of it is the one the rule leaves out. A generation that stopped on a stop
token outside `eos_token_ids`, or that ended on an EOS token without stopping
on it, is refused rather than committed with the wrong bytes.

vLLM reports a stop on the model's primary EOS with a null `stop_reason`, and
a stop on any other EOS id from `generation_config.json`, or on an order's stop
token, with that token id. On both paths, an id in `eos_token_ids` is an EOS
finish and is stripped, even if the order also lists it as a stop token; an id
only in the order's `stop_token_ids` is a stop-token finish and is kept; an id
in neither set is refused.

With `transport: grpc`, the model service builds the output artifact, and it
must apply the same rule: the `output_ref` artifact is the committed output
above, `token_ids_ref` carries all of T, and an `EOS_TOKEN` finish means the
last token of T is in `eos_token_ids`. Workers and Verifiers on one network,
and their model services, must run versions that agree on this rule.

### Upgrading to v0.3

v0.3 changes the Worker evidence (two bundles of token ids and per-position
values instead of a trace and a checkpoint) and the receipts (InferReceiptV3,
ResultReceiptV3). A task started by an older node cannot be finished or
verified under v0.3, so `cortexd` refuses to start while the store holds
pre-v0.3 data (trace or checkpoint evidence, or an infer receipt that is not a
readable V3 receipt) of a task whose local record is not yet terminal or
settled. Drain those tasks on the previous release first, or start v0.3 from
an empty `store.path` and `artifacts.root`. The check reads only the local
store: v0.3 starts from a fresh genesis, so the new chain knows nothing about
these tasks.

### GPU inventory report

With `inventory.enabled`, the node reads its GPUs with `nvidia-smi -q -x` and
keeps a report of them, signed with its current service key, at every Builder
in `dispatch.builders` (IngressAPI `ReportNodeInventory`, wire
docs/NODE_INVENTORY_REPORT.md). It is display data for explorers: it never
enters dispatch or settlement, and a failure to report is logged and retried
without touching readiness. The report carries each card's driver-reported
name and memory and a hash of its UUID (so a card several nodes on one host
share is counted once), the driver and CUDA versions, the GPU node version and
the optional `inventory.region` (upper-case ISO 3166-1 alpha-2).

A report is valid for `inventory.validity_blocks` (default 1800, the validity
a Builder accepts by default; at most 14400) and is signed again at half of
it, when the GPUs change (read every `inventory.refresh_interval_ms`, one hour
by default) and when the service key rotates. It runs with the workload, once
the service key is confirmed. It stays off with the fake model transport, on
an audit-only node and when the model service is not on this host (its GPUs
are not the ones this node can read). A Builder without the feature answers
Unimplemented and is asked again an hour later.

### Joining a long-running chain with an empty store

An empty store reads chain events from genesis, one block read per block, so
on a chain of a few million blocks the node is not ready for hours. Set
`keeper.fast_join_lookback_blocks` to start the first scan that many blocks
behind the committed tip instead. It applies only to an empty store (no event
cursor, no evidence, no infer or verify record); a store that holds anything
keeps its cursor, so leaving it set is harmless on restarts. Events inside the
lookback are applied as usual, each against the chain's own snapshot of its
task, so the lookback must cover a task's whole life: use at least the
evidence retention window (`artifacts.minimum_retention_blocks`, 100800 by
default). Values below 7200 are refused. The node logs the first block it
reads and how many it skipped.

Pre-v0.3 evidence of finished tasks does not block startup: it is logged as a
warning and removed by the normal retention cleanup (`cortexctl evidence
cleanup`) once its retention has passed.

### Config migration from the legacy parser

The old parser accepted comma-separated scalars for list fields. Strict YAML
requires sequences, so migrate, for example,
`supported_model_profiles: a@1=llm_text_v1,b@1=llm_text_v1` to
`supported_model_profiles: [a@1=llm_text_v1, b@1=llm_text_v1]`. Apply the same
conversion to `nexus.subscribe_models`, `nexus.subscribe_tasks`,
`local_identity.supported_model_profiles`, and `self_rescue.allowed_tx_types`.

`local_identity.duties` is gone. Every node holds both the WORKER and the
VERIFIER responsibility and is drawn for either by the chain, so a config that
still carries the key is refused at startup with a message naming it. Delete the
line; there is nothing to replace it with. `CORTEX_DUTIES` and `--duties` are
gone with it.

Important examples:

- `configs/dev.yaml`: fake-mode local development.
- `configs/integration.example.yaml`: real-mode shape for integration
  environments.
- `configs/real.example.yaml`: production boundary checklist.

Core sections:

- `mode`: `fake` or `real`.
- `chain_id`: chain binding used in signed and hashed material.
- `admin.uds_path`: Unix socket consumed by `cortexctl`.
- `model_management`: LLM service transport and endpoint.
- `node`: CometBFT RPC and Cosmos REST endpoints.
- `keeper`: poll interval and max lag policy; state reads use `node.rpc_endpoint`
  via ABCI (`api_url` remains a deprecated compatibility setting).
- `task_execution`: retry delay plus `input_resolver`, which selects where a
  Worker reads task input. `nexus` resolves the receiving Builder's verified
  descriptor, authenticates with the current GPU node service key, reads metadata,
  streams ranged `FetchTaskData`, and verifies the complete size and
  Keeper-accepted payload hash. It requires `model_management.transport` `grpc`
  or `local` and is the production Worker shape. `fixture` reads from a local
  `task_execution.fixture_root`, requires `model_management.transport: fake`,
  and is only for fake-transport integration. V1 task data is plaintext
  protected in transit by verified TLS and end to end by semantic hashes and
  signatures; there is no application-layer encryption or payload key-store
  setting.
- `nexus`: Builder ingress and the shared HTTP bearer-token file. Task-data
  endpoints come from per-task Builder descriptors rather than a static
  credential or endpoint fallback. The NATS bus settings are retired: a config
  or environment that still sets one is refused at startup.
- `dispatch`: Phase 1 direct dispatch, required in real mode. `builders` lists
  the Builder operators this node keeps a standing handraise and one
  DispatchStream with (`retiring_builders` removes one on restart). The
  handraise timings, `evidence_retention_blocks`, a `min_price_bid` above zero
  per supported profile, and the stream's `keepalive_ms` and `max_missed` have
  no built-in default; with `tx.enabled`, `receipt_rescue_margin_blocks` and
  `omission.*` are required too. Without `tx.enabled` the node submits no
  compensation claim, receipt rescue or omission challenge. Each stream is a
  `dispatch_stream:<builder>` readiness row; `/readyz` needs at least one bound.
- `tx`: fee, gas, retry, inclusion, and Keeper-confirmation settings.
- `evidence` and `store`: durable local evidence root and Pebble `path`.
- `signer`: HTTP signer endpoint exposing only the current online service key.
- `local_identity`: stable operator address (the GPU node identity), duty
  set, service key reference, supported model/profile pairs, and model service ID.
- `nexus.builder_operator_address` and `nexus.allow_insecure_descriptor`: the
  operator address is an optional narrowing filter, not the authority over who
  may address this node. Bus senders are authorized against the chain's current
  BuilderSet, so an empty setting admits every current member and a Builder the
  chain has removed is refused even when the setting still names it. When it is
  set, cortexd additionally reads that Builder's on-chain service descriptor at a
  pinned height and stays unready unless the descriptor's `NEXUS_GRPC` endpoint is
  byte-for-byte the configured `nexus.ingress_url` and the Builder is in the
  current BuilderSet.
  The endpoint list lives in consensus state, so there is no descriptor document
  to fetch and nothing to dereference. V1 task data is plaintext over
  authenticated TLS, so the explicit insecure opt-in is what admits an `http://`
  endpoint; `https://` is the only other scheme cortexd will dial. It is devnet
  only; production leaves it false. It never relaxes anything else — a
  superseded descriptor version, a missing `NEXUS_GRPC` endpoint, a duplicate
  endpoint kind, and a `tls_pubkey_hash` this build cannot check all stay
  refused with the flag set.
- `self_rescue`: the **deadline-risk** direct tx policy, and only that. Real mode
  requires `enabled` to remain false until the durable scheduler in issue #108
  lands. It does not gate the verifier commit exit — a signed verify commit has
  no relay to travel on, so every real-mode node submits its own
  `MsgSubmitVerifyCommit` regardless of this flag, which is why `tx.enabled` is
  required in real mode. `max_fee_amount` does apply to that exit, as a bound
  that may only narrow `tx.max_fee_amount`.
- `challenge_verifier`: opt-in challenge verifier mode.
- `health`: HTTP health bind address.

## Runtime Modes

### Fake Mode

Fake mode is for local development and deterministic tests. It uses fake
boundaries while still exercising the same control-plane packages, store schema,
evidence root, model registry commands, Worker infer path, Verifier path, and
operator diagnostics.

Run it with:

```sh
bin/cortexd -config configs/dev.yaml
```

### Real Mode

Real mode is configured through `configs/real.example.yaml` and keeps the same
package interfaces while using explicit Keeper, gateway, tx broadcaster, signer,
model-management gRPC, evidence, store, and admin socket boundaries.

Run it with:

```sh
bin/cortexd -config configs/real.example.yaml
bin/cortexctl --admin-socket /var/run/cortex/cortexd.sock diagnostics --format json
```

Real mode starts workload runners only when the required external boundaries are
ready. Otherwise no Builder stream runs (unacknowledged stream frames are
replayed from their cursors on reconnect), active local responsibilities
remain in Pebble, and diagnostics report the configuration error.

Keeper accepted events remain authoritative. Gateway delivery alone does not
start Worker or Verifier jobs without accepted Keeper effects.

## Model-Service Integration

`model_management.transport` selects how the GPU node calls the LLM execution
boundary:

- `fake`: in-memory fake service for local tests and fake mode.
- `grpc`: production transport backed by the checked-in protobuf service.
- `local`: in-process adapter for a model service implemented inside this
  repository.

Model-management now has a concrete gRPC transport backed by the checked-in
protobuf service, request/response mapping for health, capabilities, model
artifact, provenance, derivation, and configuration details; load, estimate,
infer and verify, streaming artifact fetch, and artifact ref/digest/size
validation; retryable/deadline error classification; and real-mode readiness
diagnostics through `Health`.

`ListCapabilities.resource_snapshot` must report `queue_depth` and
`max_concurrency` in real mode. Queue depth counts admitted jobs currently
consuming that concurrency budget. The GPU node computes free handraise capacity
from those values and fails closed when they are missing, inconsistent, or
exhausted; `loaded_models` alone is not capacity authority.

`model_management.max_concurrency` is also the GPU node's local TaskRunner dispatch
ceiling. The configuration default is zero ("unset"). For `local`, validation
rejects zero; for `grpc` and `fake`, the TaskRunner conservatively normalizes
zero to one concurrent row. Start at one unless the exact model, profile, GPU,
and request-size mix has been load-tested. Increase it stepwise and select the
highest value whose end-to-end p95 inference latency, including task data
transfer and result publication margin, remains below the profile's protocol
deadline without sustained queue growth or GPU out-of-memory failures.
`resource_snapshot.max_concurrency` and vLLM `--max-num-seqs` are hard ceilings,
not recommended operating values. Keep the configured value at or below the
applicable ceiling. The TaskRunner waits for every dispatched row before
recovering failed lifecycle writes, so one row's retryable or terminal error
does not cancel its siblings or release rows that are still running.

The `local` adapter is intentionally a stub today. It implements the same
client-facing surface, including `Health`, `ListCapabilities`,
`GetModelDetails`, `LoadModel`, `Estimate`, `Infer`, `Verify`, and
`FetchArtifact`, but currently returns:

```text
modelservice local adapter not implemented
```

Use `local` when another engineer will implement the LLM `infer`, `verify`, and
artifact behavior inside the GPU node process instead of exposing it over gRPC.
`model_management.endpoint` is not required for `local`.

## Operator CLI

All commands talk to the daemon admin socket. Use `--admin-socket` when the
socket is not the default for your environment.

Diagnostics and capabilities:

```sh
bin/cortexctl diagnostics --format json
bin/cortexctl capability --format json
```

Model registry:

```sh
cp configs/model-profile.current.example.json profile.json
bin/cortexctl model manifest generate --profile profile.json --version 1.0.0 \
  --tokenizer tokenizer-v1 --model-service model-service-main \
  --manifest-uri https://<your-host>/manifests/<model>.json --format json > model.json
bin/cortexctl model manifest validate --manifest model.json
bin/cortexctl model self-test --manifest model.json --format json
bin/cortexctl model list
bin/cortexctl model status <model_id> --format json
bin/cortexctl model show <model_id> --format json
bin/cortexctl model support <model_id> --dry-run
bin/cortexctl model daily-support <model_id> --dry-run
```

Every profile needs a `manifest_uri`: where you host the full model manifest
so other operators can fetch it. Put it in the profile file or pass
`--manifest-uri`. It is part of the registered projection and its digests,
kept exactly as given, and must be `https://` + a lowercase host (DNS name of
at least two labels, or an IP literal) + optional `:port`, path and query, or
`ipfs://` + a CIDv0 or lowercase base32 CIDv1 + optional path; printable ASCII
only, no userinfo or fragment. Registration also checks its length against the
chain parameter `max_manifest_uri_bytes`.

Model/profile registration is an offline operator action and is intentionally
not signed by cortexd. The V3 projection format and its digests are
implemented in `internal/keepercontract/model_registration.go` and checked
byte for byte against wire's `hub/model_profile_canonical_v3.json` vector; see
also [Fetching a registered model's manifest](#fetching-a-registered-models-manifest).
Current Node registration is atomic through `MsgRegisterModelProfile`, the only
model/profile creation message in the frozen `hub` contract.

Treasury and earnings:

```sh
bin/cortexctl treasury status --format json
bin/cortexctl earnings status --format json
```

The compact store has no durable generic task queue or failed-row requeue
surface. Operators should use diagnostics, structured task logs, Keeper state,
and the `dispatch_stream:<builder>` rows; active infer/verify responsibilities are restored
automatically and terminal responsibilities are deleted.

Evidence retention:

```sh
bin/cortexctl evidence cleanup --format json
```

Default operator tables for `model status` and `model list` expose support
state/P30, MarkGate/top10, reward state, failure risk, TreasuryState,
hardware-tier proof, Builder fault observations, EmergencyFreeze, read-only
pending/claimable earnings, and task finality/claim height fields.

## Worker, Verifier, Settlement, And Challenge Flow

The Worker hot path evaluates and signs WorkerHandraise material only after
precheck acceptance, persists one stable candidate before Builder publish,
treats assignment-finalized events as the authority for starting local
inference, recomputes output hashes from fetched artifacts, and has validated
receipt-only and WorkerRevealReceipt rescue handlers through `txclient`.
Automatic deadline-driven invocation of those handlers is not yet wired and is
tracked by issue #108.

Production task output uses the same runtime-owned task-data client and current
service-key authenticator as input. After inference the GPU node waits for the
`SubmitInferReceipt` relay ack, sends `UploadTaskResultData` through FIN, verifies
and persists the receiving Builder's signed storage confirmation, and only then
publishes `OUTPUT_AVAILABLE`. Input and output currently use the single receiving
Builder named by the assignment; three-Builder fan-out and 2-of-3 confirmation
tracking require an immutable task Builder list from the validator node. Real integration
also remains gated on the gateway merging current GPU node service-key authorization,
including the generic method/body/nonce/height-bound auth path for
`SubmitInferReceipt`; the GPU node does not fall back to an operator key.

Builder control messages travel on the per-Builder DispatchStream (wire
b30fba8, `proto/CHAIN_BINDINGS.md` "Phase 1 dispatch"). The first frame binds
the stream with this node's current service key; every Builder frame is
checked against the Builder's on-chain service-key binding, read once per
committed height, by the generation its own signed nonce names (current, or
the one previous generation the chain retains), and only while the Builder's
current key is ACTIVE, with no older-key or unsigned fallback. Stream messages
are hints: the dispatch record, compensation and challenges are read from the
chain.

The Verifier hot path persists VerifierHandraise material before Builder
publish, requires OpenVerify accepted plus formal verifier assignment before
starting model-service verification, derives the verification sample seed with
chain/task/package bindings, stores local `V_i` and reveal skeleton evidence,
publishes commit material, and validates verifier self-rescue tx submissions
against deadline height and material digest. Automatic scheduling remains
disabled pending issue #108.

Settlement/evidence support includes a deterministic task evidence root builder
with fixed leaf ordering, `leaf_count_by_type`, manifest hash binding,
worker/verifier opening leaves, and full-result reveal references. Mismatch,
double-sign, and verdict-fraud observations are retained as local evidence
under `fault_id`. Their former proof type URLs are audit labels only: the
current Keeper does not register those messages, so the GPU node has no encoder,
adapter, or broadcast path for them.

Challenge verifier mode is disabled by default and alert-only when not enabled.
When enabled, the challenge FSM uses a separate challenge state domain,
persists observations under independent `challenge_id`, validates the original
Worker evidence bundles and verifier-set bindings before compute, verifies
against the original committed material, submits challenge commit/result txs through
`txclient`, and mirrors final challenge outcome only from accepted Keeper
events.

## Storage, Evidence, And Observability

The Pebble store is intentionally compact. It groups keys by lifetime across the
prefixes `meta/`, `runtime/`, `candidate-current/`, `candidate/`,
`verify-candidate/`, `task/`, `infer/`, `verify/`, `delivery/`, `evidence/`,
and `challenge/`. Large evidence and result material stays in the
content-addressed evidence filesystem.

### SQLite/bbolt-to-Pebble cutover and rollback

`store.path`, `CORTEX_STORE_PATH`, and `--store-path` replace the old
legacy settings with no aliases. An existing SQLite or bbolt file is rejected
with migration/drain guidance; the GPU node does not import it.
Before upgrading, stop the old daemon at a finalized Keeper boundary, drain or
explicitly account for active task responsibilities, and make a backup copy of
the old SQLite or bbolt file for rollback. Configure a new Pebble sibling
directory for the cutover.

For an operator backup, stop `cortexd`, copy the entire configured Pebble
`store.path` directory and `artifacts.root` into the same generation directory,
then restart the daemon. This is a sibling-directory swap, not an in-place
upgrade. Restore both directories from that generation while the daemon is
stopped. `Store.Checkpoint` is an internal Go/API option for integrations that
need an online Pebble snapshot; it is not a `cortexctl` or `cortexd` operator
command, and its output still must be paired with the evidence root as one
generation. To return to a legacy release, preserve the new Pebble/evidence
directories, restore the old database and configuration, then start the old
binary; the new binary never opens a legacy SQLite or bbolt file. See
[Real-mode operations](docs/operations/cortexd-real-mode.md) for the full
cutover checklist.

Rollback boundary: a plain paired-backup restore is safe only before delivery
resumes; afterwards the admission barrier must be repeated and the target
admission and role prefixes drained to zero.

Observability derives runtime and Keeper-facing gauges without treating Pebble as
an analytics database. The registry is served in Prometheus text format on the
health bind:

```sh
curl -fsS http://127.0.0.1:8081/metrics
```

Declared metrics render at zero when unobserved, so a missing series means a
broken exporter rather than an uninteresting value. Fake mode runs no projector
and serves an empty body rather than a different status code, so a scrape target
stays valid across modes.

Operator JSON views keep protocol `chain_state`, index/display
`display_visibility`, `verification_label`, and `reward_state` as distinct
fields. Readiness remains fail-closed when real dependencies are unavailable.

## Real-Mode Operations

Use `configs/real.example.yaml` as the production boundary checklist.

Required real-mode boundaries include:

- CometBFT RPC (ABCI state queries plus finalized block results)
- gateway ingress and one DispatchStream per configured Builder
- model-management gRPC or local model service
- tx broadcaster configuration
- signer URI
- stable GPU node/operator identity, ServiceKey, and model service ID
- durable evidence root and Pebble KV path
- admin socket and health endpoint
- `model_manifest.hf_hub_cache` for a Worker on `transport: local`: the
  Hugging Face hub cache vLLM downloaded its models into. Required whenever
  cortexd and vLLM run as different users or in different containers (mount
  vLLM's hub cache read-only into cortexd and point this at it); the default
  is cortexd's own `$HF_HUB_CACHE` / `$HF_HOME/hub` / `~/.cache/huggingface/hub`.
  Without it each profile's tokenizer is reported `missing` (see "Committed
  output and the trailing EOS"); a copy placed in `model_manifest.cache_dir`
  as `<sha256>.tokenizer.json` works too.
- `model_management.relaxed_tail_selfcheck` stays `false` until every Verifier
  on the network runs this release.

Operator runbooks live in `docs/operations/`:

- `devnet-deployment.md`: Docker/Compose deployment, single-node identity
  bootstrap, readiness checks, and model support commands.
- `installation.md`: binary installation, systemd service setup, runtime user,
  config paths, and verification commands.
- `cortexd-real-mode.md`: startup, dependency matrix, diagnostics, and
  fail-closed readiness checks.
- `model-registry.md`: registration, support/daily-support, display/trust, and
  `reward_state` behavior.
- `evidence-retention.md`: cleanup, task finality, preserved settlement
  material, non-destructive cleanup planning, and earnings view expectations.
- `troubleshooting.md`: common fail-closed diagnostics for gRPC, Builder
  streams, Keeper, tx, and admin socket issues.
- `signer.md`: signer URI schemes, keystore v3 key directories, password
  sources, and which signing paths work in each mode.

### Chain node TLS

Every connection cortexd makes to the chain node (Keeper ABCI queries, CometBFT
status and block results, and Cosmos REST for transaction broadcast) verifies
the node against the system root CAs by default. For a node that serves a
self-signed certificate, trust it directly with `node.tls` instead of setting
`SSL_CERT_FILE`:

```yaml
node:
  rpc_endpoint: https://node.example:26657
  rest_endpoint: https://node.example:1317
  tls:
    pubkey_hash: "<64 lowercase hex>"
    # or, instead of pubkey_hash:
    # ca_file: /etc/cortex/node-ca.pem
```

- `pubkey_hash` is the sha256 of the node certificate's SubjectPublicKeyInfo
  (DER), 64 lowercase hex characters, the same fingerprint used for
  `model_management.tls.pubkey_hash` and the Builder `tls_pubkey_hash`. The node
  is accepted when its certificate carries exactly that public key; issuer,
  expiry and hostname are not checked. Compute it from the node's PEM
  certificate:

  ```sh
  openssl x509 -in node.pem -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d" " -f1
  ```

  Take `node.pem` from the node operator rather than from the connection you
  are about to pin.
- `ca_file` is the node certificate, or the CA that issued it, in PEM. The node
  is verified as a normal certificate chain against this file only, so the
  certificate must name the endpoint's host name or IP address.
- Set one or the other, never both. `node.tls` applies to both
  `node.rpc_endpoint` and `node.rest_endpoint`, and cortexd refuses to start if
  it is set while either endpoint is not `https://`. Without `node.tls`, real
  mode still requires `https://` for any node endpoint that is not loopback.
- Environment: `CORTEX_NODE_TLS_CA_FILE`, `CORTEX_NODE_TLS_PUBKEY_HASH`; flags:
  `--node-tls-ca-file`, `--node-tls-pubkey-hash`.

`cortexctl` commands that read the chain directly (`--rpc`) do not read
`node.tls`; point them at a node the system roots trust, or set `SSL_CERT_FILE`.

### Keeper state reads over gRPC (optional)

By default every Keeper state read goes through CometBFT `/abci_query`, and the
committed height through `/abci_info`. On the node both reach the application
through CometBFT's local ABCI client, whose single mutex also serializes
`FinalizeBlock` and `Commit`: on a validator, every read holds up block
execution while it runs and waits behind it while a block executes.

Setting `node.grpc_endpoint` sends those reads to the node's Cosmos SDK gRPC
server instead, which reads the committed state without that lock:

```yaml
node:
  rpc_endpoint: https://node.example:26667
  rest_endpoint: https://node.example:1443
  grpc_endpoint: grpcs://node.example:9443
  tls:
    pubkey_hash: "<64 lowercase hex>"
```

- Same answers: both paths dispatch to the same query router and build the
  query context the same way. A read pinned to a height sends it in the
  `x-cosmos-block-height` header; the height the node reports serving is
  checked exactly as on the ABCI path.
- `grpcs://` (or `https://`) is TLS with the same `node.tls` trust as the other
  node endpoints; `grpc://` is plaintext and, in real mode, only accepted on
  loopback. With `node.tls` set the endpoint must be TLS.
- Fallback: an answer from the application (found, not found, not yet, invalid
  request, unknown query) is final. A read that gets no answer -- endpoint
  unreachable, timeout, internal error, or the SDK's transient invalid-height
  refusal while a block commits -- is repeated once over `node.rpc_endpoint`,
  and logged (`keeper gRPC read fell back to CometBFT RPC`, at most every 30 s).
- Block, block-result and status reads stay on `node.rpc_endpoint`; they read
  CometBFT's block store, not the application.
- Environment: `CORTEX_NODE_GRPC`; flag: `--node-grpc`. Empty keeps the old
  behaviour.

Start troubleshooting with:

```sh
bin/cortexctl diagnostics --format json
```

Useful follow-up commands:

```sh
bin/cortexctl capability --format json
bin/cortexctl model list
bin/cortexctl model status <model_id> --format json
bin/cortexctl treasury status --format json
```

## Repository Layout

```text
cmd/
  cortexd/       daemon entry point
  cortexctl/     operator CLI
configs/         fake, integration, and real-mode examples
docs/
  operations/    operator runbooks
  specs/         current implementation designs
  reviews/       upstream contract reconciliation
internal/        daemon, boundaries, store, model service, registry, policies
proto/           vendored chain bindings (hub/, task/, shared/,
                 cosmos/), the vendored Nexus contract (nexus/), and the
                 model-management bindings (cortex/); provenance and
                 regeneration policy in proto/CHAIN_BINDINGS.md
test/
  fakes/         fake-backed end-to-end tests
  integration/   adapter-backed integration loop tests
  integration_readiness/
```

Important internal packages:

- `internal/daemon`: runtime wiring, task runner, Keeper poller, reconciler.
- `internal/modelservice`: fake, gRPC, local, and remote model-service clients.
- `internal/modelregistry`: manifest, registration, support, projections.
- `internal/store`: compact Pebble restart state keyed by task hash.
- `internal/evidence`: evidence storage, cleanup, roots, and proof material.
- `internal/txclient`: tx broadcaster abstraction and fake tx client.
- `internal/observability`: health checks, projector, and metrics.

## Integration Status

The implemented slice covers local and real-mode config, identity and protocol
hashes, model manifest registration, support confirmations, Worker infer,
Verifier commit/reveal, settlement/self-rescue material, evidence storage and
cleanup, challenge verifier state, observability projections, and operator
diagnostics.

`./test/fakes` exercises the end-to-end `llm_text_v1` control-plane path using
fake Keeper/Builder/gateway/tx/model-service boundaries, Pebble store, and a local
evidence root.

`./test/integration` exercises the adapter-backed final loop: registration and
support, Keeper polling, scheduler queues, Worker infer, Verifier canonical
package fetch/verify, settlement, challenge full reveal, projector status,
cleanup, and restart recovery.

`./test/integration_readiness` covers adapter-level readiness for configured
real-mode boundaries without requiring live TrueOpen services.

Model registry support and daily-support generate exact signed Keeper messages,
submit Cosmos transactions, persist confirmed support rows, and reconcile
accepted Keeper model profile/support events into local projections.

The txclient uses Cosmos Auth and Tx REST, a signer returning signed `TxRaw`
(the external HTTP service, or the in-process `file://` keystore signer, which
assembles the same SIGN_MODE_DIRECT transaction), and message-specific Keeper queries. It persists `BROADCAST`,
`INCLUDED`, `KEEPER_CONFIRMED`, and `REJECTED` separately, and never treats a
successful mempool response as protocol completion. Operator lifecycle actions
are offline; cortexd uses the current service key for task material and for
every direct Cosmos transaction it sends, including the verifier commit exit —
whose outer Tx signer must be this operator's current GPU node service address.
Real-mode automatic **deadline-risk** self-rescue remains disabled until issue
#108 supplies the durable deadline scheduler; the commit exit is not part of
that, because relay unavailability is known synchronously and needs no
scheduler.

Remaining deployment-specific integrations are live infrastructure concerns:
external Keeper and gateway availability, signer/HSM policy, node RPC
credentials/rate limits, Builder discovery policy, TLS/auth policy, and
deployment policy for long-running Worker/Verifier capacity. The durable,
restart-safe deadline scheduling tracked by issue #108 is also required before
operators may enable `self_rescue` in real mode.

Phase 1 dispatch is pinned to wire `e365a48`, the contract the devnet Node and
Builder run (`b30fba8`) plus the model support confirmation relay; the changes
since `916e393` are listed in `proto/CHAIN_BINDINGS.md`. The `FetchTaskData(INPUT)` fallback authorized by a
`DispatchAcceptV1` is not implemented: input is re-requested on the same
stream.
