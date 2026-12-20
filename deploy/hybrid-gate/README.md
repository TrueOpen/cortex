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
3. A Builder publishes a Worker as dispatchable while it holds a live
   handraise of it, and the withdrawal is one for a whole handraise TTL
   (30 s). So cortexd follows it, `min_change_interval_ms` later, with the
   same handraise signed to expire about 2 s ahead (at least one block): the
   Builder drops it at the first root past that height, and gateways stop
   listing the model a few seconds after the gate closed, plus their own
   catalog refresh. A Builder whose chain view is further ahead of the node
   than that refuses the copy and keeps the withdrawal until its TTL, as
   before.

Not affected: orders already accepted run to their receipt; audit material is
sealed, uploaded and served; Verifier duty goes on; the dispatch streams stay
up. When the gate opens, cortexd re-signs its handraise at once.

No part of this is penalised: `NO_CAPACITY` at the offer stage and an absent
handraise create no fault, jail or slash.

## Rule

- any direct signal busy, or unreadable (unless its `on_error` is `"idle"`)
  → `accept=false` at once;
- every signal idle for `idle_resume_s` in a row (default 120) → `accept=true`;
- optional: a hold signal (`verify_backlog`) holding → `accept=false` while it
  holds, without restarting the idle window (see "Verification first").

The probe starts closed and opens after one full idle window. On SIGTERM it
leaves `accept=false` behind. If it dies without that, cortexd stops trusting
the file after `dispatch.intake_gate.max_age_s` (default 15 s) and drains.
`touch` the configured `pause_file` to hold the gate closed by hand.

Every switch is one log line: time, new state, reason, the signal values.

`http_timeout_s` (default 6) bounds one read of one engine. Keep it above the
slowest answer a healthy engine gives under load: an image engine that is
generating while its embedded verifier re-computes can hold `/healthz` for
seconds, and a read that times out counts as unreadable, which closes the gate
for a full `idle_resume_s` (at 1.5 s this delisted an idle testnet Worker for
120 s). Two bounds from the other side: a direct request is noticed at most
one read later than with a fast engine, and one poll round (every read of
every signal, in sequence) should stay inside cortexd's
`dispatch.intake_gate.max_age_s`, or cortexd takes the file for stale and
drains until the next write.

## Signals

| type | reads | busy when |
|---|---|---|
| `worker_healthz` | llm-multimodal-worker `GET /healthz` (`busy`, `queue_depth`) | direct load > 0 |
| `vllm_metrics` | vLLM `GET /metrics` | `vllm:num_requests_running` > `max_running` or `vllm:num_requests_waiting` > `max_waiting` (both default 0) |
| `vram_floor` | `nvidia-smi` | free memory < `min_free_mib` |
| `verify_backlog` | an engine's verifier `readyz` (`pending_verify_tasks`) | never busy: a **hold** signal, see "Verification first" |
| `json_flag` | any `GET` that answers a JSON object | `busy_field` (default `hold`) is `true`. Anything but a boolean, or with `max_age_s` an `updated` time older than that, is an error (gate closed). `report_fields` copies fields into the signal's values. Used for comfy-guard's `/guard/state`. |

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

### Verification first (`verify_backlog`, optional)

The image and TTS engines run generation before verification: a verification
task waits while orders or direct requests are queued and is forced in only
160 s before its deadline, in front of whatever waits then. Under a stream of
orders the tasks pile up to that point and are then replayed one after the
other, three seats each, in front of direct requests (measured on TTS: direct
p50 4.6 s → 23 s, 504s). The engine itself refuses new orders only from four
pending tasks, and that refusal comes after the Worker accepted the order.

A `verify_backlog` signal reads the count the engine's verifier already
publishes (`pending_verify_tasks` of `/internal/ivc/verifier/readyz`: tasks
queued or running, the three seats of one task counted once) and **holds**
the gate closed from `hold_at` pending tasks (default 1) until the count has
been at or under `release_at` (default 0) for `release_after_s` (default 0;
a few seconds bridge the gap between two seats handing in the same task).
With the gate closed no further order arrives, the engine goes idle and runs
the verification at once instead of at its deadline.

A hold is not direct load:

- it closes the gate at once, like a busy signal, and cortexd drains in the
  same way (no fault: nothing accepted is dropped, and offers are answered
  `NO_CAPACITY`);
- it does not restart the idle window. When the hold ends the gate opens at
  the next poll if the direct API has been idle for `idle_resume_s` all
  along; a direct request during the hold restarts the window as always;
- a hold signal that cannot be read holds too (unless `on_error` is
  `"idle"`), and opens again at the first good read;
- it cannot lock the gate shut: verification does not depend on the gate
  (Verifier duty goes on while cortexd drains), the engine runs a pending
  task as soon as it is idle and at the latest 160 s before its deadline, and
  a task leaves the count when it ends, passed or failed.

Cost: the model is delisted while a sampled order is verified (seconds for an
image, about the length of the audio for speech), which with a single Worker
means no Worker for that model during that time. `hold_at: 2` or `3` trades
some of the protection for that (it must stay under the engine's own
threshold of 4 to matter). The count starts when a Verifier seat hands the
task to the engine; the seconds between the delivery of an order and that
moment are not covered, and one more order can slip in there.

Not covered: video. `ivcw` waits for an idle ComfyUI before it submits a
replay and publishes no count of waiting verifications (`/v1/health` has
none); comfy-guard only sees a replay once it is in ComfyUI's queue.

At least one enabled signal must read direct load: a configuration with hold
signals only is refused.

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

## comfy-guard (video: one ComfyUI shared with a multi-family direct worker)

`comfy_guard.py` is a second, optional service for machines where the direct
video worker serves several model families from the ComfyUI that `ivcw` also
submits to. The direct worker frees the card itself when it changes family and
waits 30 s for the memory; a network graph that is running at that moment makes
the customer's request fail (measured), and a network graph leaves the direct
worker with a wrong idea of what is loaded.

The guard is a loopback proxy in front of ComfyUI for the **network path only**
(`ivcw worker` and every `ivcw` reference seat: `--comfy-url http://127.0.0.1:8189`
or `IVCW_COMFY_URL`). The direct worker's path is not touched. It forwards
everything as is, and around `POST /prompt` it frees the card before and after
when the direct worker holds another family, never submits into the direct
worker's swap wait, and interrupts its own running graph when the direct worker
starts waiting for memory (`preempt_after_s`, 0 = never). Its `hold` flag keeps
the Worker's intake closed for `hold_s` after the direct worker last used
another family (`config.video-guard.example.json`).

Its `foreign` flag is true while ComfyUI's queue holds a graph that did not
come through the guard: the direct worker's own graphs, and anything posted
straight to ComfyUI's port by something else (a test script, another tool),
which no `/healthz` shows. Read by the gate as a second `json_flag` signal
(`comfy_foreign` in `config.video-guard.example.json`), it closes the intake
like any direct load and the Worker resumes after the same `idle_resume_s`
without such a graph. The guard does not interrupt a graph of its own for it:
the foreign graph is already queued behind ours and runs when ours ends, at
most one graph later, while an interrupted graph is a failed network job. When
ComfyUI's queue cannot be read `foreign_unreadable_polls` times in a row
(default 3), `foreign` is published true.

### Direct jobs first, within one family (`preempt_same_family`)

By default a direct job of the network's own family is queued behind whatever
ComfyUI is running: first in, first out. Behind a network video order that is
40–70 s more for the customer (measured: 480p 41 s → 84–131 s), and a burst of
direct jobs with an order in front of it runs into the direct worker's
timeout. With `"preempt_same_family": true` the guard puts the direct API
first:

- while the direct worker is busy and a graph that did not come through the
  guard has waited in ComfyUI's queue for `preempt_after_s` behind graphs of
  ours, the running **generation** graph of ours is interrupted (`POST
  /interrupt`, as in step 5). ivcw answers the order with an error, which
  cortexd counts as one failed attempt and retries with exponential backoff
  (see "What an interrupted order costs" below);
- until the direct worker is idle again, the guard holds every generation
  graph back (503 after `submit_budget_s`, like a graph of another family)
  instead of queueing it behind the direct job. So the retried order is not
  slipped in between two direct jobs of a burst and interrupted again: one
  order is interrupted once per burst. The held-back graph waits without the
  guard's submit lock, so a replay that arrives meanwhile is forwarded at
  once. Each refusal is another failed attempt for cortexd;
- a **verification** graph (a reference Verifier's replay) is neither
  interrupted nor held back by this. A replay that is interrupted makes its
  seat try again a few blocks later and never yields a wrong verdict, but the
  seat has a deadline the guard does not know and a replay started close to
  it (ivcw forces it in 90 s before) would not get a second chance. A direct
  job can therefore still wait for one replay (seconds to tens of seconds;
  less than an order);
- graphs of ours that are only queued are not withdrawn: one queued behind
  the direct job is in nobody's way, and a queued generation graph ahead of
  it is interrupted the moment it starts, if the direct job still waits;
- a graph posted straight to ComfyUI by a script while the direct worker is
  idle changes nothing, as before (`foreign` closes the intake; a running
  order is not interrupted for it): it is not a customer of the direct API.
  While the direct worker is busy the guard cannot tell its graphs from a
  script's, and gives way to whichever is waiting.

The guard reads which kind a graph is from the file its trace nodes name
(`trace_node_class`, default `IVCTrace`; input `conf`, a JSON file whose
`mode` is `record` for a generation and `replay` for a verification). The
guard's user must be able to read ivcw's work directories (with the shipped
unit: not under `/tmp`, `PrivateTmp` hides it). A graph whose kind it cannot
read is treated as a verification, so a guard that cannot read the files
behaves as with the switch off; each forwarded graph is logged with its kind
(`graph prompt=… kind=generation`), and `/guard/state` counts
`preempted_same_family`.

**What an interrupted order costs.** cortexd does not ask again at a fixed
pace. Every failed attempt (the interrupted generation, then every 503 while
the graph is held back) increments the task's retry count, and the next
attempt is due `task_execution.retry_delay_ms` later, doubled per failure up
to `max_retry_delay_ms` (built-in defaults: 30 s, doubling to a ceiling of
900 s; the task is given up after `max_retry_attempts`, default 120). With
the defaults, an order interrupted by direct traffic that lasts a few minutes
is next tried up to several minutes, at worst 15 minutes, after the direct
worker went idle; the customer of that order waits that long. An operator
who turns the switch on should set a short ceiling (the testnet production
Workers run 2 s doubling to 15 s). An order that is not delivered by its
inference deadline is a `worker_infer_timeout` for the Worker.

**Precondition for turning it on:** the model's on-chain inference deadline
must be far longer than a round of direct traffic plus the retry ceiling. On
the current testnet it is (video orders: 100,000 blocks, more than a day, and
`worker_infer_timeout_slash_bps` is 0). Re-evaluate before the deadline is
tightened to the order of ten minutes: then a busy direct API can push an
accepted order past it.

The switch is off by default and changes nothing then. Given the
precondition, recommended on for production machines where the direct API
has priority, together with the `comfy_foreign` signal in the gate (the
intake is closed two seconds after the direct job arrived, so the only orders
it can meet are those already accepted).

For this every component of the network path must submit through the guard:
a graph that `ivcw` posts to ComfyUI directly is a foreign graph and closes
the Worker's own intake. A guard that is restarted while a network graph is
in ComfyUI no longer knows it as its own, and the gate closes for one idle
window. Install the new guard before adding the `comfy_foreign` signal to the
gate: an older guard publishes no `foreign`, which the gate reads as
unreadable and stays closed.

```
install -m 0755 comfy_guard.py /opt/hybrid-gate/
install -m 0644 comfy-guard.video.example.json /etc/hybrid-gate/comfy-guard.json   # then edit
install -m 0644 comfy-guard.service /etc/systemd/system/
python3 /opt/hybrid-gate/comfy_guard.py --config /etc/hybrid-gate/comfy-guard.json --once   # belief, hold, free memory
systemctl daemon-reload && systemctl enable --now comfy-guard
curl -s 127.0.0.1:8189/guard/state
```

| key | meaning |
|---|---|
| `resident_family`, `resident_markers` | the family the network path submits, as the direct worker logs it (`to=wan`), and the substrings of its diffusion model file names (`unet_name`) |
| `swap_log` | where the direct worker logs `comfy_model_swap`: `{"type":"journal","unit":"video-worker"}` or `{"type":"file","path":…}` |
| `direct_worker.healthz_url` | the direct worker's `/healthz` (`busy`, `queue_depth`) |
| `free_floor_mib`, `free_timeout_s` | same meaning and values as the direct worker's `WORKER_COMFY_SWAP_FREE_MIB` and its 30 s |
| `submit_budget_s` | longest the guard holds a `POST /prompt` before answering 503; below the caller's HTTP timeout (ivcw: 60 s) |
| `hold_s` | how long after the direct worker last used another family the Worker takes no orders |
| `preempt_after_s` | direct worker busy this long with no graph of its own while ours runs = it waits for memory; ours is interrupted. Also the wait of `preempt_same_family`. 0 = never, both |
| `preempt_same_family` | `true`: a running generation graph of ours is interrupted for a direct job of the same family that waits behind it, and generation graphs are held back while the direct worker is busy (default `false`; see above) |
| `trace_node_class` | node class whose `conf` input names the trace configuration the guard reads a graph's kind from (default `IVCTrace`) |
| `foreign_unreadable_polls` | polls in a row ComfyUI's queue may be unreadable before `foreign` is published true (default 3; 0 = never) |

What it costs the network side: a graph that runs while another family is the
direct worker's pays one cold load (the card is emptied before and after); a
preempted or refused graph is a failed network job (with
`preempt_same_family`: a failed generation attempt, retried by cortexd with
backoff until the inference deadline). With the `hold` signal in
the gate both are limited to orders already accepted and to reference seats.

A graph of ours that the guard withdrew from ComfyUI's queue (step 5 deletes
the queued ones when the direct worker waits for memory) never ran, and
ComfyUI keeps no history entry of a graph that never ran. `ivcw` waits for
that entry until its own timeout (1800 s) with its lock held, and then sends
an interrupt that names no graph, which stops whatever is running, a direct
job included. Two rules of the proxy keep that from happening, without a
change to `ivcw` (its `comfy.py` is registered code: a change there is a new
environment class):

- `GET /history/<prompt id>` of a withdrawn graph is answered by the guard
  with a failed entry (`status_str: "error"`, one `execution_error` of node
  type `comfy-guard`, exception type `withdrawn`) once ComfyUI has the graph
  in neither its history nor its queue. `ivcw` fails the job at its next poll
  (`ComfyError: execution error: comfy-guard:withdrawn:…`), which cortexd
  retries like an interrupted one;
- `POST /interrupt` without a `prompt_id` is forwarded as an interrupt of the
  running graph of ours, and not forwarded when the running graph is not ours
  or the queue cannot be read. An interrupt that names its graph is passed on
  unchanged (ComfyUI ignores one whose graph is not running).

For a withdrawn graph the guard reads ComfyUI's queue first and its history
after, so a graph that was not deleted in time and completes meanwhile is
found in one of the two and its real entry is passed on.

Not covered: a ComfyUI that restarts loses its queue and history, and `ivcw`
then waits out its timeout for a graph nobody withdrew (the guard only
answers for graphs it deleted itself). And the guard keeps the set of graphs
it withdrew in memory: a guard that is restarted forgets it, and for a graph
withdrawn before the restart `ivcw` is back to waiting out its 1800 s. The
interrupt without a `prompt_id` it sends at the end is still not forwarded
(the restarted guard knows no graph as its own), so a direct job is not
stopped.

Guard down = the network path cannot reach ComfyUI (jobs fail) and the gate
closes (`json_flag` unreadable); the direct path does not notice.

## Tests

`python3 -m unittest -v test_hybrid_gate test_comfy_guard` (standard library only).

## Limits

- The probe sees a direct request only once the engine has it: a network
  order accepted in the two seconds before is not stopped and runs alongside
  (the image worker serves direct requests first; ComfyUI is first in, first
  out).
- `busy + queue_depth − in flight` is exact only for a worker with
  `max_concurrency: 1`, which is what the production workers run.
- A direct request that starts in the instant a network generation ends can
  be missed for one poll.
- comfy-guard cannot tell the direct worker's graphs from graphs posted
  straight to ComfyUI: while the latter are queued it does not see a direct
  job waiting for memory, so it does not give way to it (step 5). And it
  takes what the card holds from the direct worker's log only: after foreign
  graphs of another family the next network graph is loaded on top of what
  they left, as it would be without a guard.
