#!/usr/bin/env python3
"""comfy-guard: let the network path share one ComfyUI with a direct, multi-family video worker without failing it.

Where a direct video worker and the network path (ivcw: the Worker and the reference Verifiers) submit to the same
ComfyUI, the direct worker serves several model families and makes room for each itself: it remembers which family
it loaded last and, when the next request needs another one, asks ComfyUI to drop everything (`POST /free`) and
waits -- 30 s at most -- for the memory. ComfyUI acts on `/free` only between graphs.

The network path knows none of that. It always submits one family (`resident_family`). Without a guard:

  * a direct request that changes family while a network graph is running FAILS: the memory does not come back
    within the direct worker's 30 s (measured: 2 of 2, HTTP 502 to the customer after 30 s);
  * a network graph is loaded on top of whatever family the direct worker left on the card, and afterwards the
    direct worker, still believing its own family is resident, loads that one on top of the network's. ComfyUI
    then has to evict under pressure instead of starting from the empty card the direct worker's own swap gives
    it. (With ComfyUI 0.47 and the two Wan 2.2 families this went well every time it was tried; it is not what the
    direct worker was built and sized for.)

comfy-guard is a pass-through HTTP proxy that the network path uses as its ComfyUI URL (`--comfy-url` /
`IVCW_COMFY_URL`). The direct worker keeps talking to ComfyUI itself; nothing in its path changes. Every request is
forwarded untouched except `POST /prompt`, around which the guard does the direct worker's housekeeping for it:

  1. while the direct worker is busy, wait -- unless what it is running in ComfyUI is `resident_family` too, in
     which case the graph queues behind it as it would without a guard. A graph is never slipped into the direct
     worker's swap wait;
  2. BEFORE: unless the card is known to hold only `resident_family`, and ComfyUI is not already empty, `POST /free`
     and wait until ComfyUI reports `free_floor_mib` free;
  3. forward the graph;
  4. AFTER: when the direct worker believes another family is resident, `POST /free` as soon as the graph is
     running. ComfyUI acts on the flag when that graph ends and before the next queued one, so the direct worker's
     next request loads onto an empty card, exactly as it assumes;
  5. GIVE WAY: while a graph of ours is in ComfyUI and the direct worker has been busy for `preempt_after_s` with no
     graph of its own there, it is waiting for memory: our graph is interrupted (pending ones withdrawn). The
     network job fails; the customer's request goes through.

What the direct worker believes is read from its own log: the last `comfy_model_swap` line since it started
(`to=<family>`). No line since the start means it will free the card itself on its first job.

The guard also publishes `hold`: true while the direct worker's family is another one and it was active in the last
`hold_s` seconds. hybrid-gate reads it (signal type `json_flag`) and keeps the Worker from taking orders meanwhile:
customers who are using another family are not made to reload it between requests, and step 5 stays rare.

And it publishes `foreign`: true while ComfyUI's queue holds a graph that was not submitted through the guard. The
direct worker's own graphs are such graphs, and so is anything a script posts straight to ComfyUI's port, which the
direct worker's /healthz never shows. hybrid-gate reads `foreign` as a second `json_flag` signal: somebody is using
the card directly, so the Worker takes no orders until the queue has been free of such graphs for the gate's idle
window. A graph of ours that is already in ComfyUI is left alone: the foreign graph is queued behind it and runs
when it ends, as a direct job of our own family does (step 5 is only for a direct job that would fail).

With `preempt_same_family` (off by default) the direct worker's customers do not wait behind a network order of
their own family either:

  6. DIRECT FIRST: while the direct worker is busy and a graph that did not come through the guard has been waiting
     in ComfyUI's queue for `preempt_after_s` with graphs of ours in it, a running GENERATION graph of ours is
     interrupted. The attempt fails at ivcw; cortexd retries it with exponential backoff until the task's
     inference deadline (README: what that costs, and the precondition for the switch). Until the direct worker
     is idle the guard holds that retry (and any other generation graph) back instead of queueing it behind the
     direct job, so one order is interrupted once per direct burst, not once per direct job. A held-back graph
     waits without the submit lock: a replay that arrives meanwhile is not delayed by it. A VERIFICATION graph (a reference Verifier's
     replay) is never interrupted and never held back by this step: its seat has a deadline the guard does not
     know, and it keeps today's first in, first out. Graphs of ours that are only queued are left where they are.

Which of the two a graph is, is read from the file its trace node names (`trace_node_class`, ivcw's IVCTrace:
`conf` is a JSON file whose `mode` is "record" for a generation and "replay" for a verification). Anything the guard
cannot read that way is treated as a verification: left alone.

A graph of ours that step 5 withdrew from ComfyUI's queue never ran, so ComfyUI keeps no history entry of it, and
its submitter (ivcw polls `GET /history/<prompt id>`) would wait for one until its own timeout, half an hour with
its lock held. The guard therefore answers that poll itself, with a history entry that says the graph failed
(`status_str: "error"`, an `execution_error` of node type `comfy-guard`), once the graph is in neither ComfyUI's
history nor its queue. And an interrupt that names no graph (`POST /interrupt` without `prompt_id`, what ivcw sends
when it gives up on a graph) is narrowed to the running graph of ours; when what is running is not ours, it is not
forwarded at all: the network path never stops a direct job.

If the guard cannot make the card safe within `submit_budget_s` (it must answer before the caller's own HTTP
timeout, 60 s in ivcw) it answers the graph with 503 and forwards nothing: a network job fails rather than a
direct one. Standard library only. Configuration is one JSON file; see README.md.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple

DEFAULTS: Dict[str, Any] = {
    "listen": "127.0.0.1:8189",
    "comfy_url": "http://127.0.0.1:8188",
    "resident_family": "wan",
    "free_floor_mib": 72000,
    "free_timeout_s": 30.0,
    "submit_budget_s": 45.0,
    "resident_markers": ["wan2.2_i2v_"],
    "poll_interval_s": 1.0,
    "hold_s": 1800.0,
    "preempt_after_s": 4.0,
    "http_timeout_s": 120.0,
    "state_file": "",
    # polls in a row ComfyUI's queue may be unreadable before `foreign` is published true
    "foreign_unreadable_polls": 3,
    # step 6: a running generation graph of ours gives way to a direct job of the same family waiting behind it
    "preempt_same_family": False,
    "trace_node_class": "IVCTrace",
}

SWAP_EVENT = "comfy_model_swap"
HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
              "transfer-encoding", "upgrade", "host", "content-length"}

BELIEF_NONE = "none"        # the direct worker has not loaded anything since it started: it frees the card itself
BELIEF_UNKNOWN = "unknown"  # its log could not be read: assume the worst on both sides

KIND_GENERATION = "generation"      # an order's graph (ivcw Worker, trace mode "record")
KIND_VERIFICATION = "verification"  # a reference Verifier's replay (trace mode "replay")
KIND_UNKNOWN = "unknown"            # could not tell: handled as a verification (never interrupted by step 6)
TRACE_MODE_KIND = {"record": KIND_GENERATION, "replay": KIND_VERIFICATION}

# How long a withdrawn graph is remembered for its submitter's history poll (ivcw gives up after 1800 s).
HELD_BACK_POLL_S = 0.5      # how often a held-back graph asks the direct worker again
WITHDRAWN_KEEP_S = 3600.0
WITHDRAWN_REASON = "withdrawn from ComfyUI's queue by comfy-guard: the direct worker needed the card"


def log(msg: str) -> None:
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"
    print(f"{stamp} comfy-guard {msg}", flush=True)


# --------------------------------------------------------------------------
# What the direct worker believes is resident
# --------------------------------------------------------------------------

def parse_swap_line(line: str) -> Optional[str]:
    """`to` of a comfy_model_swap log line (JSON or key=value); None if the line is not one."""
    if SWAP_EVENT not in line:
        return None
    start = line.find("{")
    if start >= 0:
        try:
            doc = json.loads(line[start:])
            if doc.get("event") == SWAP_EVENT and isinstance(doc.get("to"), str):
                return doc["to"]
        except ValueError:
            pass
    m = re.search(r"\bto=['\"]?([A-Za-z0-9_.-]+)", line)
    return m.group(1) if m else None


def belief_from_lines(lines: List[str], start_marker: Optional[str] = None) -> str:
    """Last swap target in `lines` (oldest first). With `start_marker`, only lines after its last occurrence count:
    a worker that restarted has forgotten what it loaded."""
    belief = BELIEF_NONE
    for line in lines:
        if start_marker and start_marker in line:
            belief = BELIEF_NONE
            continue
        to = parse_swap_line(line)
        if to is not None:
            belief = to
    return belief


def _run(cmd: List[str], timeout: float = 5.0) -> str:
    return subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=timeout).stdout


def belief_from_journal(cfg: Dict[str, Any], run: Callable[[List[str]], str] = _run) -> str:
    """systemd: the last swap line logged by the unit's current main process."""
    unit = cfg["unit"]
    try:
        pid = run(["systemctl", "show", "-p", "MainPID", "--value", unit]).strip()
        if not pid.isdigit():
            return BELIEF_UNKNOWN
        if pid == "0":
            return BELIEF_NONE  # no direct worker is running: nobody holds a belief
        base = ["journalctl", "-u", unit, f"_PID={pid}", "-o", "cat", "--no-pager"]
        # the process logged at least its own start: an empty answer means the journal is not readable to us
        if not run(base + ["-n", "1"]).strip():
            return BELIEF_UNKNOWN
    except Exception:
        return BELIEF_UNKNOWN
    try:
        # Exactly one line: with -g, journalctl -n N prints the last N matches newest first on some systemd
        # versions (255) and oldest first on others; the single newest match is the same either way.
        out = run(base + ["-g", SWAP_EVENT, "-n", "1"])
    except subprocess.CalledProcessError as exc:
        # journalctl -g exits 1 when nothing matches; the journal itself was just read above
        return BELIEF_NONE if exc.returncode == 1 else BELIEF_UNKNOWN
    except Exception:
        return BELIEF_UNKNOWN
    return belief_from_lines(out.splitlines())


def belief_from_file(cfg: Dict[str, Any]) -> str:
    """A plain log file (no systemd): the last swap line after the last start marker, read from the tail."""
    try:
        with open(cfg["path"], "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - int(cfg.get("tail_bytes", 4 << 20))))
            lines = fh.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return BELIEF_UNKNOWN
    return belief_from_lines(lines, cfg.get("start_marker") or "Application startup complete")


def read_belief(cfg: Dict[str, Any]) -> str:
    src = cfg.get("swap_log") or {}
    if src.get("type") == "journal":
        return belief_from_journal(src)
    if src.get("type") == "file":
        return belief_from_file(src)
    return BELIEF_UNKNOWN


# --------------------------------------------------------------------------
# HTTP to ComfyUI and to the direct worker
# --------------------------------------------------------------------------

def http_call(method: str, url: str, body: Optional[bytes] = None, headers: Optional[Dict[str, str]] = None,
              timeout: float = 120.0) -> Tuple[int, Dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - operator-configured loopback URL
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read()


def read_trace_mode(path: str) -> Optional[str]:
    """`mode` of the trace configuration file a graph names; None when it cannot be read."""
    try:
        with open(path, "rb") as fh:
            doc = json.loads(fh.read(1 << 20).decode("utf-8", "replace"))
        mode = doc.get("mode")
        return mode if isinstance(mode, str) else None
    except (OSError, ValueError, AttributeError):
        return None


class GuardError(Exception):
    """The card could not be made safe for the graph."""


class _DirectBusy(Exception):
    """before_prompt, for a graph that is held back while the direct worker is busy: it is busy (again). The
    caller lets go of prompt_lock and waits outside it."""


class Guard:
    """Decisions and bookkeeping. HTTP and the belief reader are injected so the rules can be tested alone."""

    def __init__(self, cfg: Dict[str, Any], call=http_call, belief: Callable[[], str] = None,
                 now: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep,
                 trace_mode: Callable[[str], Optional[str]] = read_trace_mode):
        self.cfg = cfg
        self.call = call
        self.belief_fn = belief or (lambda: read_belief(cfg))
        self.now = now
        self.sleep = sleep
        self.comfy = cfg["comfy_url"].rstrip("/")
        self.family = cfg["resident_family"]
        self.floor = int(cfg["free_floor_mib"])
        self.prompt_lock = threading.Lock()
        self.state_lock = threading.Lock()
        self.owned = False              # the card holds only what our own graphs loaded
        self.last_direct_activity = now()   # start as if the direct worker had just been busy
        self.direct_busy: Optional[bool] = None
        self.last_belief = BELIEF_UNKNOWN
        self.counters = {"prompts": 0, "free_before": 0, "free_after": 0, "refused": 0, "free_after_failed": 0,
                         "preempted": 0, "preempted_same_family": 0}
        self.same_family = bool(cfg.get("preempt_same_family"))
        self.trace_mode = trace_mode
        self.kinds: Dict[str, str] = {}  # step 6 only: prompt id of ours -> KIND_*
        self.foreign_waiting = 0        # graphs not ours that are pending (not running) in ComfyUI's queue
        self.yield_since: Optional[float] = None
        self.ours: set = set()          # prompt ids we forwarded and that may still be in ComfyUI's queue
        self.ours_since: Dict[str, float] = {}  # when each of them was forwarded
        self.forwards = 0               # odd while a graph is being forwarded and its prompt id is not in `ours` yet
        self.swap_wait_since: Optional[float] = None
        self.foreign = False            # ComfyUI's queue holds a graph that did not come through the guard
        self.foreign_graphs: Optional[int] = 0
        self.queue_unreadable = 0       # polls in a row
        self.withdrawn: Dict[str, float] = {}  # prompt ids step 5 deleted from ComfyUI's queue, and when

    # -- probes ----------------------------------------------------------
    def comfy_free_mib(self) -> int:
        status, _, body = self.call("GET", self.comfy + "/system_stats", timeout=5.0)
        if status != 200:
            raise GuardError(f"ComfyUI /system_stats returned {status}")
        devices = json.loads(body).get("devices") or [{}]
        return int(devices[0].get("vram_free", 0)) // (1024 * 1024)

    def direct_is_busy(self) -> Optional[bool]:
        """True/False from the direct worker's /healthz; None when there is no worker configured."""
        url = (self.cfg.get("direct_worker") or {}).get("healthz_url")
        if not url:
            return None
        status, _, body = self.call("GET", url, timeout=3.0)
        doc = json.loads(body)
        return bool(doc.get("busy")) or int(doc.get("queue_depth") or 0) > 0

    def poll(self) -> Dict[str, Any]:
        """One background poll: direct activity, belief, published state."""
        try:
            busy = self.direct_is_busy()
        except Exception:
            busy = True  # unreadable: assume a job is running
        belief = self.belief_fn()
        with self.state_lock:
            if busy or belief != self.last_belief:
                # the direct worker ran something (or forgot what it loaded): the card is no longer ours alone
                self.owned = False
            if busy:
                self.last_direct_activity = self.now()
            self.direct_busy = busy
            self.last_belief = belief
        split = self.note_queue()
        try:
            self.maybe_preempt(bool(busy), split)
        except Exception as exc:
            log(f"ERROR preempt check: {type(exc).__name__}: {exc}")
        return self.state()

    def split_queue(self) -> Optional[Tuple[List[Tuple[str, str]], List[str]]]:
        """ComfyUI's queue as (graphs of ours as (prompt_id, 'running'|'pending'), prompt ids of the other graphs).
        None when a graph was being forwarded meanwhile: ComfyUI may list it before its prompt id is known here, and
        it must not be taken for somebody else's. Prompt ids of ours that left the queue are forgotten, but only
        those forwarded before the queue was asked for: the answer cannot show a later one."""
        with self.state_lock:
            forwards = self.forwards
        asked = self.now()
        queue = self.queue()
        ids = {pid for pid, _, _ in queue}
        with self.state_lock:
            if forwards % 2 or forwards != self.forwards:
                return None
            for pid in list(self.ours):
                if pid not in ids and self.ours_since.get(pid, asked) < asked:
                    self.ours.discard(pid)
                    self.ours_since.pop(pid, None)
                    self.kinds.pop(pid, None)
            mine = [(pid, name) for pid, name, _ in queue if pid in self.ours]
            foreign = [pid for pid, _, _ in queue if pid not in self.ours]
            self.foreign_waiting = sum(1 for pid, name, _ in queue if name == "pending" and pid not in self.ours)
        return mine, foreign

    def note_queue(self) -> Optional[Tuple[List[Tuple[str, str]], List[str]]]:
        """Reads the queue for one poll and keeps `foreign`. A poll that cannot tell (a graph being forwarded, or
        ComfyUI not answering) leaves `foreign` as it was; after foreign_unreadable_polls of the latter in a row
        it is true: a ComfyUI that does not answer cannot be said to be free."""
        try:
            split = self.split_queue()
        except Exception as exc:
            with self.state_lock:
                self.queue_unreadable += 1
                limit = int(self.cfg.get("foreign_unreadable_polls") or 0)
                if limit > 0 and self.queue_unreadable == limit:
                    self.foreign, self.foreign_graphs = True, None
                    log(f"ERROR ComfyUI queue unreadable {limit} polls in a row ({type(exc).__name__}): foreign=true")
            return None
        with self.state_lock:
            self.queue_unreadable = 0
            if split is None:
                return None
            n = len(split[1])
            if bool(n) != self.foreign:
                log(f"foreign={str(bool(n)).lower()} graphs={n} (in ComfyUI's queue, not submitted through the guard)")
            self.foreign, self.foreign_graphs = bool(n), n
            if n:
                self.owned = False  # somebody else is loading onto the card
        return split

    def maybe_preempt(self, busy: bool, split: Optional[Tuple[List[Tuple[str, str]], List[str]]]) -> None:
        """The direct worker waits at most 30 s for memory when it changes family, and ComfyUI frees nothing while a
        graph runs. So a direct job that is busy with no graph of its own in ComfyUI, while one of ours runs, is
        about to fail for a customer: stop ours. (A direct job of our own family queues its graph within a second
        and is never mistaken for this.) `split` is this poll's split_queue; without one nothing is decided.

        A foreign graph alone is no reason to stop ours: it is in ComfyUI's queue already and runs when ours ends
        (unless preempt_same_family says otherwise: yield_same_family, which acts only where this rule does not)."""
        self.yield_same_family(busy, split)
        after = float(self.cfg.get("preempt_after_s") or 0)
        if after <= 0 or not busy:
            self.swap_wait_since = None
            return
        if split is None:
            return
        mine, foreign = split
        if not mine or foreign:
            self.swap_wait_since = None
            return
        if self.swap_wait_since is None:
            self.swap_wait_since = self.now()
            return
        if self.now() - self.swap_wait_since < after:
            return
        pending = [pid for pid, name in mine if name == "pending"]
        running = [pid for pid, name in mine if name == "running"]
        hdr = {"Content-Type": "application/json"}
        if pending:
            self.call("POST", self.comfy + "/queue", json.dumps({"delete": pending}).encode(), hdr, 10.0)
            with self.state_lock:
                horizon = self.now() - WITHDRAWN_KEEP_S
                self.withdrawn = {pid: at for pid, at in self.withdrawn.items() if at >= horizon}
                for pid in pending:
                    self.withdrawn[pid] = self.now()
        for pid in running:
            self.call("POST", self.comfy + "/interrupt", json.dumps({"prompt_id": pid}).encode(), hdr, 10.0)
        with self.state_lock:
            for pid, _ in mine:
                self.ours.discard(pid)
                self.ours_since.pop(pid, None)
                self.kinds.pop(pid, None)
        self.counters["preempted"] += len(mine)
        self.swap_wait_since = None
        log(f"PREEMPTED {len(running)} running, {len(pending)} pending graph(s): the direct worker is waiting for memory")

    def yield_same_family(self, busy: bool, split: Optional[Tuple[List[Tuple[str, str]], List[str]]]) -> None:
        """Step 6 (preempt_same_family). The direct worker is busy, a graph that is not ours waits in ComfyUI's
        queue and graphs of ours are in it: a customer is waiting behind the network. Once that has lasted
        preempt_after_s, a running generation graph of ours is interrupted, at once if it only starts then.

        Never touched: verification graphs and graphs of unknown kind (a Verifier seat's deadline), graphs of ours
        that are only queued (one behind the direct job is in nobody's way; one ahead of it is interrupted when
        it starts, if the direct job still waits), and everything while the direct
        worker is idle (a graph posted straight to ComfyUI by a script is no customer of the direct API)."""
        after = float(self.cfg.get("preempt_after_s") or 0)
        if not self.same_family or after <= 0 or not busy:
            self.yield_since = None
            return
        if split is None:
            return
        mine, _ = split
        with self.state_lock:
            waiting = self.foreign_waiting
            kinds = dict(self.kinds)
        if not mine or not waiting:
            self.yield_since = None
            return
        if self.yield_since is None:
            self.yield_since = self.now()
            return
        if self.now() - self.yield_since < after:
            return
        running = [pid for pid, name in mine if name == "running" and kinds.get(pid) == KIND_GENERATION]
        if not running:
            return
        hdr = {"Content-Type": "application/json"}
        for pid in running:
            self.call("POST", self.comfy + "/interrupt", json.dumps({"prompt_id": pid}).encode(), hdr, 10.0)
        with self.state_lock:
            for pid in running:
                self.ours.discard(pid)
                self.ours_since.pop(pid, None)
                self.kinds.pop(pid, None)
        self.counters["preempted"] += len(running)
        self.counters["preempted_same_family"] += len(running)
        log(f"PREEMPTED {len(running)} running generation graph(s): a direct job of the same family is waiting "
            f"behind it ({waiting} graph(s) not ours pending)")

    def graph_kind(self, body: bytes) -> str:
        """Generation or verification, from the trace configuration the graph's trace nodes name. Unknown when the
        graph has no such node, names more than one file, or the file cannot be read."""
        try:
            graph = json.loads(body).get("prompt")
        except (ValueError, AttributeError):
            return KIND_UNKNOWN
        confs = set()
        if isinstance(graph, dict):
            for node in graph.values():
                if isinstance(node, dict) and node.get("class_type") == self.cfg["trace_node_class"]:
                    inputs = node.get("inputs")
                    conf = inputs.get("conf") if isinstance(inputs, dict) else None
                    confs.add(conf if isinstance(conf, str) and conf else None)
        if len(confs) != 1 or None in confs:
            return KIND_UNKNOWN
        return TRACE_MODE_KIND.get(self.trace_mode(confs.pop()) or "", KIND_UNKNOWN)

    def withdrawn_history(self, prompt_id: str, fetch: Callable[[], Tuple[int, Dict[str, str], bytes]]
                          ) -> Tuple[int, Dict[str, str], bytes]:
        """The answer to `GET /history/<prompt_id>`; `fetch` asks ComfyUI. For a graph step 5 did not withdraw it
        is ComfyUI's answer. For one it withdrew, ComfyUI's QUEUE is read first and its history after: a graph
        that was not deleted in time and finishes between the two reads is then found in one of them (read the
        other way round it would be in neither, and a completed graph would be reported as failed). ComfyUI's
        answer stands while it lists the graph in its queue or has a history entry of it, or when its queue cannot
        be read (the submitter asks again). Only a graph in neither is answered for by the guard, as failed."""
        with self.state_lock:
            withdrawn = prompt_id in self.withdrawn
        if not withdrawn:
            return fetch()
        try:
            queued = any(pid == prompt_id for pid, _, _ in self.queue())
        except Exception:
            return fetch()
        status, headers, body = fetch()
        if queued:
            return status, headers, body
        if status == 200:
            try:
                known = prompt_id in json.loads(body)
            except (ValueError, TypeError):
                return status, headers, body
            if known:
                with self.state_lock:
                    self.withdrawn.pop(prompt_id, None)
                return status, headers, body
        entry = {"prompt": [], "outputs": {},
                 "status": {"status_str": "error", "completed": False, "messages": [
                     ["execution_error", {"prompt_id": prompt_id, "node_type": "comfy-guard",
                                          "exception_type": "withdrawn", "exception_message": WITHDRAWN_REASON}]]}}
        return 200, {"Content-Type": "application/json"}, json.dumps({prompt_id: entry}).encode()

    def scoped_interrupt(self, body: bytes) -> Optional[Tuple[int, Dict[str, str], bytes]]:
        """`POST /interrupt` from the network path. One that names its graph is ComfyUI's to judge (None: pass it
        on; ComfyUI ignores a prompt_id that is not running). One that names none would stop whatever runs, which
        may be a direct job: it is sent on for the running graph of ours only, and not at all when there is none
        or the queue cannot be read."""
        try:
            doc = json.loads(body) if body else {}
        except ValueError:
            doc = {}
        if isinstance(doc, dict) and doc.get("prompt_id"):
            return None
        try:
            running = [pid for pid, name, _ in self.queue() if name == "running"]
        except Exception as exc:
            log(f"interrupt without prompt_id not forwarded: ComfyUI queue unreadable ({type(exc).__name__})")
            running, mine = [], []
        else:
            with self.state_lock:
                mine = [pid for pid in running if pid in self.ours]
            if not mine:
                log(f"interrupt without prompt_id not forwarded: {len(running)} graph(s) running, none of ours")
        hdr = {"Content-Type": "application/json"}
        for pid in mine:
            self.call("POST", self.comfy + "/interrupt", json.dumps({"prompt_id": pid}).encode(), hdr, 10.0)
            log(f"interrupt without prompt_id narrowed to our running graph prompt={pid}")
        return 200, {"Content-Type": "application/json"}, json.dumps({"comfy_guard_interrupted": mine}).encode()

    def state(self) -> Dict[str, Any]:
        with self.state_lock:
            belief, since = self.last_belief, self.now() - self.last_direct_activity
            other = belief not in (self.family, BELIEF_NONE)
            hold = other and since < float(self.cfg["hold_s"])
            return {"belief": belief, "resident_family": self.family, "direct_busy": self.direct_busy,
                    "direct_idle_s": round(since, 1), "hold": bool(hold), "owned": self.owned,
                    "foreign": self.foreign, "foreign_graphs": self.foreign_graphs,
                    "preempt_same_family": self.same_family,
                    "updated": round(self.now(), 3), "counters": dict(self.counters)}

    # -- /free -------------------------------------------------------------
    def post_free(self) -> None:
        status, _, _ = self.call("POST", self.comfy + "/free",
                                 json.dumps({"unload_models": True, "free_memory": True}).encode(),
                                 {"Content-Type": "application/json"}, 10.0)
        if status != 200:
            raise GuardError(f"ComfyUI refused /free: http {status}")

    def wait_free(self, timeout_s: float) -> int:
        """Poll until ComfyUI reports the floor free. Returns the reading; raises GuardError on timeout."""
        deadline = self.now() + timeout_s
        while True:
            self.sleep(1.0)  # like the direct worker: the first reading must come after ComfyUI acted
            free = self.comfy_free_mib()
            if free >= self.floor:
                return free
            if self.now() >= deadline:
                raise GuardError(f"ComfyUI did not free memory: {free} MiB free, need {self.floor}")

    # -- the guarded submit --------------------------------------------------
    def held_back(self, kind: Optional[str]) -> bool:
        """With preempt_same_family a generation graph is not queued behind a direct job of its own family: it
        waits for the direct worker to be idle, like a graph of another family."""
        return self.same_family and kind == KIND_GENERATION

    def direct_busy_error(self) -> GuardError:
        """Why a held-back graph is refused once its budget is spent."""
        try:
            queued = self.queue()
        except Exception:
            queued = []
        if queued and all(resident for _, _, resident in queued):
            return GuardError("direct worker busy: direct jobs first (preempt_same_family)")
        return GuardError("direct worker busy with another family (or swapping)")

    def wait_direct_idle(self, deadline: float) -> None:
        """A held-back graph's wait for the direct worker, made WITHOUT prompt_lock: a graph that is not held
        back (a Verifier's replay, whose seat has a deadline) must not wait behind it. Returns once the direct
        worker is idle; raises GuardError at `deadline`."""
        while True:
            try:
                busy = self.direct_is_busy()
            except Exception as exc:
                raise GuardError(f"direct worker /healthz unreadable: {type(exc).__name__}") from None
            if not busy:
                return
            with self.state_lock:
                self.owned = False
                self.last_direct_activity = self.now()
            if self.now() >= deadline:
                raise self.direct_busy_error()
            self.sleep(HELD_BACK_POLL_S)

    def before_prompt(self, kind: Optional[str] = None, deadline: Optional[float] = None) -> str:
        """Steps 1 and 2, under prompt_lock. Returns the belief the decision was made on. Raises GuardError to
        refuse the graph. For a held-back graph (held_back) it never waits for the direct worker here: it raises
        _DirectBusy and the caller waits outside the lock (wait_direct_idle), then comes back."""
        if deadline is None:
            deadline = self.now() + float(self.cfg["submit_budget_s"])
        hold_back = self.held_back(kind)
        while True:
            try:
                busy = self.direct_is_busy()
            except Exception as exc:
                raise GuardError(f"direct worker /healthz unreadable: {type(exc).__name__}") from None
            if not busy:
                break
            if hold_back:
                raise _DirectBusy()
            with self.state_lock:
                self.owned = False
                self.last_direct_activity = self.now()
            queued = self.queue()
            if queued and all(resident for _, _, resident in queued):
                break  # the direct job is our family and already in ComfyUI: first in, first out
            if self.now() >= deadline:
                raise GuardError("direct worker busy with another family (or swapping)")
            self.sleep(0.5)
        belief = self.belief_fn()
        with self.state_lock:
            if belief != self.last_belief:
                self.owned = False
            self.last_belief = belief
            owned = self.owned
        if belief == self.family or owned:
            return belief
        free = self.comfy_free_mib()
        if free >= self.floor:
            return belief
        log(f"free-before belief={belief} vram_free_mib={free}")
        self.counters["free_before"] += 1
        self.post_free()
        left = max(1.0, min(float(self.cfg["free_timeout_s"]), deadline - self.now()))
        free = self.wait_free(left)
        log(f"freed vram_free_mib={free}")
        return belief

    def needs_free_after(self, belief: str) -> bool:
        return belief not in (self.family, BELIEF_NONE)

    def queue(self) -> List[Tuple[str, str, bool]]:
        """ComfyUI's queue as (prompt_id, 'running'|'pending', graph is resident_family)."""
        status, _, body = self.call("GET", self.comfy + "/queue", timeout=5.0)
        if status != 200:
            raise GuardError(f"ComfyUI /queue returned {status}")
        doc = json.loads(body)
        out = []
        for key, name in (("queue_running", "running"), ("queue_pending", "pending")):
            for item in doc.get(key) or []:
                if len(item) > 2:
                    out.append((str(item[1]), name, self.graph_is_resident(item[2])))
        return out

    def graph_is_resident(self, graph: Any) -> bool:
        """True when every diffusion model the graph loads is one of resident_family's files."""
        names = []
        if isinstance(graph, dict):
            for node in graph.values():
                inputs = node.get("inputs") if isinstance(node, dict) else None
                if isinstance(inputs, dict) and isinstance(inputs.get("unet_name"), str):
                    names.append(inputs["unet_name"])
        markers = self.cfg["resident_markers"]
        return bool(names) and all(any(m in n for m in markers) for n in names)

    def queue_position(self, prompt_id: str) -> str:
        """'pending', 'running' or 'gone' (finished, failed or deleted)."""
        for pid, name, _ in self.queue():
            if pid == prompt_id:
                return name
        return "gone"

    def free_after(self, prompt_id: str, run_timeout_s: float = 1800.0) -> bool:
        """Step 4. Raise the flag once the graph is running, then see the memory come back after it ends."""
        deadline = self.now() + run_timeout_s
        flagged = False
        try:
            while self.now() < deadline:
                pos = self.queue_position(prompt_id)
                if pos != "pending" and not flagged:
                    self.post_free()
                    flagged = True
                if pos == "gone":
                    break
                self.sleep(0.5)
            if not flagged:
                self.post_free()
            confirm_until = self.now() + float(self.cfg["free_timeout_s"])
            while True:
                self.sleep(1.0)
                free = self.comfy_free_mib()
                if free >= self.floor:
                    log(f"free-after done prompt={prompt_id} vram_free_mib={free}")
                    return True
                if self.queue() or self.direct_is_busy():
                    # somebody loaded after ComfyUI honoured the flag (it does so before the next graph starts).
                    # Asking again now would throw away the direct worker's model.
                    log(f"free-after done prompt={prompt_id} (card in use again)")
                    return True
                if self.now() >= confirm_until:
                    break
            # idle, and the memory is still held: the flag was lost. Once more.
            self.post_free()
            free = self.wait_free(float(self.cfg["free_timeout_s"]))
            log(f"free-after done on second request prompt={prompt_id} vram_free_mib={free}")
            return True
        except Exception as exc:
            log(f"ERROR free-after prompt={prompt_id}: {type(exc).__name__}: {exc}")
        self.counters["free_after_failed"] += 1
        return False

    def refuse(self, exc: GuardError) -> Tuple[int, Dict[str, str], bytes]:
        self.counters["refused"] += 1
        log(f"REFUSED graph: {exc}")
        msg = json.dumps({"error": {"type": "comfy_guard_refused", "message": str(exc)}}).encode()
        return 503, {"Content-Type": "application/json", "Retry-After": "30"}, msg

    def submit(self, body: bytes, headers: Dict[str, str]) -> Tuple[int, Dict[str, str], bytes]:
        """POST /prompt with the guard around it. Steps 1 to 3 are done for one graph at a time (prompt_lock).
        A held-back graph waits for the direct worker before it takes the lock, and lets go of it again if the
        direct worker got busy meanwhile: nothing waits behind a graph that is only being held back."""
        with self.state_lock:
            self.counters["prompts"] += 1
        kind = self.graph_kind(body) if self.same_family else None
        held = self.held_back(kind)
        # a held-back graph's budget runs from now; any other graph's from the moment it has the lock, as ever
        deadline = self.now() + float(self.cfg["submit_budget_s"]) if held else None
        while True:
            if held:
                try:
                    self.wait_direct_idle(deadline)
                except GuardError as exc:
                    return self.refuse(exc)
            with self.prompt_lock:
                try:
                    return self.forward_locked(body, headers, kind, deadline)
                except _DirectBusy:
                    pass  # a direct job arrived between the wait and the lock: wait again, outside the lock
            # The budget holds here too, and every turn of this loop sleeps: a direct worker that reads idle
            # outside the lock and busy under it, time after time, neither outlasts the budget nor is polled
            # without a pause.
            if self.now() >= deadline:
                return self.refuse(self.direct_busy_error())
            self.sleep(HELD_BACK_POLL_S)

    def forward_locked(self, body: bytes, headers: Dict[str, str], kind: Optional[str],
                       deadline: Optional[float]) -> Tuple[int, Dict[str, str], bytes]:
        """Steps 1 to 3 for one graph. The caller holds prompt_lock. Raises _DirectBusy for a held-back graph
        that must go back to waiting."""
        try:
            belief = self.before_prompt(kind, deadline)
        except GuardError as exc:
            return self.refuse(exc)
        with self.state_lock:
            self.forwards += 1  # odd: ComfyUI may list the graph before we know its prompt id
        prompt_id = None
        try:
            status, rhdr, rbody = self.call("POST", self.comfy + "/prompt", body, headers,
                                            float(self.cfg["http_timeout_s"]))
            if status == 200:
                try:
                    prompt_id = json.loads(rbody).get("prompt_id")
                except (ValueError, AttributeError):
                    prompt_id = None
        finally:
            with self.state_lock:
                if prompt_id is not None:
                    self.ours.add(str(prompt_id))
                    self.ours_since[str(prompt_id)] = self.now()
                    if kind is not None:
                        self.kinds[str(prompt_id)] = kind
                self.forwards += 1
        if kind is not None and prompt_id is not None:
            log(f"graph prompt={prompt_id} kind={kind}")
        after = self.needs_free_after(belief) and prompt_id is not None
        with self.state_lock:
            # after our graph the card holds our family only -- unless we are about to empty it again
            self.owned = status == 200 and not after
        if after:
            self.counters["free_after"] += 1
            log(f"free-after armed belief={belief} prompt={prompt_id}")
            threading.Thread(target=self.free_after, args=(prompt_id,), daemon=True).start()
        return status, rhdr, rbody


# --------------------------------------------------------------------------
# Proxy
# --------------------------------------------------------------------------

def make_handler(guard: Guard):
    comfy = guard.comfy
    timeout = float(guard.cfg["http_timeout_s"])

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # quiet: ComfyUI polling is one request a second per job
            return

        def _reply(self, status: int, headers: Dict[str, str], body: bytes) -> None:
            self.send_response(status)
            for key, value in headers.items():
                if key.lower() not in HOP_BY_HOP:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True

        def _handle(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else None
            fwd = {k: v for k, v in self.headers.items() if k.lower() not in HOP_BY_HOP}
            path = self.path.split("?", 1)[0]
            try:
                if self.command == "GET" and path == "/guard/state":
                    self._reply(200, {"Content-Type": "application/json", "Cache-Control": "no-store"},
                                json.dumps(guard.state(), separators=(",", ":")).encode())
                elif self.command == "POST" and path == "/prompt":
                    self._reply(*guard.submit(body or b"", fwd))
                elif self.command == "POST" and path == "/interrupt":
                    scoped = guard.scoped_interrupt(body or b"")
                    self._reply(*(scoped or http_call(self.command, comfy + self.path, body, fwd, timeout)))
                elif self.command == "GET" and path.startswith("/history/") and guard.withdrawn:
                    self._reply(*guard.withdrawn_history(
                        path[len("/history/"):], lambda: http_call(self.command, comfy + self.path, body, fwd, timeout)))
                else:
                    self._reply(*http_call(self.command, comfy + self.path, body, fwd, timeout))
            except Exception as exc:  # ComfyUI down, timeout: the caller sees a gateway error, not a hang
                msg = json.dumps({"error": {"type": "comfy_guard_upstream", "message": type(exc).__name__}}).encode()
                try:
                    self._reply(502, {"Content-Type": "application/json"}, msg)
                except OSError:
                    pass

        do_GET = do_POST = do_DELETE = do_PUT = _handle

    return Handler


def write_state(path: str, doc: Dict[str, Any]) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".guard.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, separators=(",", ":"))
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load_config(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    for key, value in DEFAULTS.items():
        cfg.setdefault(key, value)
    src = cfg.get("swap_log") or {}
    if src.get("type") not in ("journal", "file"):
        raise SystemExit('config: swap_log.type is "journal" (with unit) or "file" (with path)')
    if src["type"] == "journal" and not src.get("unit"):
        raise SystemExit("config: swap_log.unit is required")
    if src["type"] == "file" and not src.get("path"):
        raise SystemExit("config: swap_log.path is required")
    if not (cfg.get("direct_worker") or {}).get("healthz_url"):
        raise SystemExit("config: direct_worker.healthz_url is required (the guard must see a direct job running)")
    if int(cfg["free_floor_mib"]) <= 0:
        raise SystemExit("config: free_floor_mib must be > 0")
    return cfg


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--config", required=True, help="JSON configuration file")
    parser.add_argument("--once", action="store_true", help="print the state the guard would act on and exit")
    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    guard = Guard(cfg)
    if args.once:
        doc = guard.poll()
        try:
            doc["comfy_vram_free_mib"] = guard.comfy_free_mib()
        except Exception as exc:
            doc["comfy_vram_free_mib"] = f"unreadable ({type(exc).__name__})"
        print(json.dumps(doc, indent=1, sort_keys=True))
        return 0
    host, port = cfg["listen"].rsplit(":", 1)
    server = ThreadingHTTPServer((host, int(port)), make_handler(guard))
    server.daemon_threads = True
    stop = threading.Event()

    def _stop(_signum, _frame):
        stop.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    def _poller():
        last = None
        while not stop.is_set():
            doc = guard.poll()
            if cfg.get("state_file"):
                try:
                    write_state(cfg["state_file"], doc)
                except OSError as exc:
                    log(f"ERROR cannot write {cfg['state_file']}: {exc}")
            key = (doc["belief"], doc["hold"], doc["foreign"])
            if key != last:
                log(f"state belief={doc['belief']} hold={str(doc['hold']).lower()} direct_busy={doc['direct_busy']} "
                    f"foreign={str(doc['foreign']).lower()}")
                last = key
            stop.wait(float(cfg["poll_interval_s"]))

    threading.Thread(target=_poller, daemon=True).start()
    log(f"start listen={cfg['listen']} comfy={guard.comfy} family={guard.family} floor={guard.floor}MiB "
        f"swap_log={cfg['swap_log']['type']} preempt_same_family={str(guard.same_family).lower()}")
    server.serve_forever()
    log("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
