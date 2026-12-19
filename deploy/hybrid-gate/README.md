# hybrid-gate

A GPU host that serves a direct API (image / video / TTS workers, a vLLM
server) can also run a network Worker while the API is idle. `hybrid-gate` is
the probe that decides when: it polls the local engines and writes cortexd's
intake signal, `dispatch.intake_gate.file`.

```
direct API traffic ──► engines ◄── cortexd (network orders)
                          ▲               ▲
                          │ /healthz      │ reads /run/hybrid-gate/intake.json
                          │ /metrics      │ at every offer and handraise pass
                      hybrid-gate ────────┘ writes it every 2 s
```

## What happens when the gate closes

1. hybrid-gate writes `{"accept": false, ...}`.
2. cortexd drains: at its next handraise pass it withdraws its standing
   handraise from every Builder (a handraise that keeps its profiles and
   advertises no free slot, which a Builder accepts and drops from its rosters
   at the next root, within 0.5 s), and refuses any offer already on its way
   with `NO_CAPACITY` ("draining").
3. The withdrawal is not re-signed, so it lapses at the Builder's handraise
   TTL (30 s). A Builder publishes a Worker as dispatchable only while it
   holds a live handraise, so gateways stop listing the model about 30–50 s
   after the gate closed.

Not affected: orders already accepted run to their receipt; audit material is
sealed, uploaded and served; Verifier duty goes on; the dispatch streams stay
up. When the gate opens, cortexd re-signs its handraise at once.

No part of this is penalised: `NO_CAPACITY` at the offer stage and an absent
handraise create no fault, jail or slash.

## Rule

- any direct signal busy, or unreadable (unless its `on_error` is `"idle"`)
  → `accept=false` at once;
- every signal idle for `idle_resume_s` in a row (default 120) → `accept=true`.

The probe starts closed and opens after one full idle window. On SIGTERM it
leaves `accept=false` behind. If it dies without that, cortexd stops trusting
the file after `dispatch.intake_gate.max_age_s` (default 15 s) and drains.
`touch` the configured `pause_file` to hold the gate closed by hand.

Every switch is one log line: time, new state, reason, the signal values.

## Signals

| type | reads | busy when |
|---|---|---|
| `worker_healthz` | llm-multimodal-worker `GET /healthz` (`busy`, `queue_depth`) | direct load > 0 |
| `vllm_metrics` | vLLM `GET /metrics` | `vllm:num_requests_running` > `max_running` or `vllm:num_requests_waiting` > `max_waiting` (both default 0) |
| `vram_floor` | `nvidia-smi` | free memory < `min_free_mib` |

Set `"enabled": false` on a signal to leave it out (for example to stop
counting the text vLLM as busy).

`worker_healthz` and network orders. A worker's `/healthz` counts every job it
runs. Where the direct API and the network share **one worker process** (the
on-chain `image_worker`, which serves `/images/generations` for both), the
probe needs to know which jobs are the network's. Point `network_orders.url`
at the Worker cortexd's `/metrics`: the gauge
`cortex_diffusion_engine_generations_in_flight` is subtracted
(`direct = busy + queue_depth − in flight`). cortexd is read before and after
the worker and the larger value is used, so an order that starts or ends
between the reads is never taken for direct load.

The same process also runs verification jobs (the embedded verifier), which
set `busy` too. With `verifier_readyz` set, a single running job that is not a
network generation is read as verification while the verifier reports pending
tasks. Set `verify_is_busy: true` there to count it as busy instead.

The on-chain TTS engine is the same case as the image worker: one process
serves direct `/audio/speech` requests, network orders and the embedded
verifier. Give its signal both `network_orders` and `verifier_readyz`
(`config.tts-onchain.example.json`). With `network_orders` alone the gate
closes on the Worker's own work: once a sampled order is delivered, the
re-computation for the Verifiers sets `busy` while cortexd has nothing in
flight, the probe reads it as a direct request, and the model is delisted for
`idle_resume_s` with no direct traffic at all (seen on testnet with the
reference Verifiers on the Worker's host).

Where the direct worker is its **own process** (the video worker next to
`ivcw`, both submitting to one ComfyUI; a TTS worker that takes no network
orders), its `/healthz` counts direct requests only: leave `network_orders`
out.

URLs are `http://…`, `https://…` or `unix:<socket path>:<request path>`.
`bearer_file` and `header_files` read credentials from files (never put a
secret in the config).

## Install

```
install -d /opt/hybrid-gate /etc/hybrid-gate
install -m 0755 hybrid_gate.py /opt/hybrid-gate/
install -m 0644 config.image-tts-vllm.example.json /etc/hybrid-gate/config.json   # then edit
install -m 0644 hybrid-gate.service /etc/systemd/system/
python3 /opt/hybrid-gate/hybrid_gate.py --config /etc/hybrid-gate/config.json --once   # what does each signal say?
systemctl daemon-reload && systemctl enable --now hybrid-gate
```

and in the Worker's cortexd config (a restart is needed once, to set the file;
after that the signal takes effect without one):

```yaml
dispatch:
  intake_gate:
    file: /run/hybrid-gate/intake.json
    max_age_s: 15
```

Check: `journalctl -u hybrid-gate -f`, `cat /run/hybrid-gate/intake.json`, and
cortexd's `/metrics`: `cortex_intake_gate_accepting`,
`cortex_intake_gate_changes_total`.

## Tests

`python3 -m unittest -v test_hybrid_gate` (standard library only).

## Limits

- The probe sees a direct request only once the engine has it: a network
  order accepted in the two seconds before is not stopped and runs alongside
  (the image worker serves direct requests first; ComfyUI is first in, first
  out).
- `busy + queue_depth − in flight` is exact only for a worker with
  `max_concurrency: 1`, which is what the production workers run.
- A direct request that starts in the instant a network generation ends can
  be missed for one poll.
