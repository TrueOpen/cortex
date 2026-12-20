#!/usr/bin/env python3
"""hybrid-gate: tell cortexd when a GPU shared with a direct API is free.

A GPU host that serves a direct API (image / video / TTS workers, a vLLM
server) may also run a network Worker while the API is idle. This probe polls
the local engines every few seconds and writes cortexd's intake signal
(dispatch.intake_gate.file):

    {"accept": bool, "reason": "...", "updated": unix seconds, ...}

Rule, with hysteresis:
  * any direct signal busy (or unreadable, unless on_error is "idle")
        -> accept=false at once;
  * every signal idle for idle_resume_s in a row (default 120)
        -> accept=true.
The probe starts closed and opens only after a full idle window. If it dies,
cortexd stops trusting the file after max_age_s and drains: the API is
protected whenever the probe is not sure.

Optional hold signals (type "verify_backlog") keep the gate closed while an
engine has verification work pending, so that the verification runs in the
first idle moment instead of behind further network orders. A hold is not
direct load: it does not restart the idle window, and the gate opens again as
soon as the hold ends if the direct API has been idle all along.

Standard library only. Configuration is one JSON file; see README.md.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

DEFAULTS: Dict[str, Any] = {
    "poll_interval_s": 2.0,
    "idle_resume_s": 120.0,
    # One read of one engine. An engine that is generating and verifying at
    # once can take seconds to answer /healthz; a timeout below that reads
    # "unreadable" and closes the gate for a whole idle_resume_s (seen on
    # testnet at 1.5 s: 120 s closed, nine orders refused, no direct traffic).
    "http_timeout_s": 6.0,
    "pause_file": "",
    "status_log_every_s": 0,
}


class ProbeError(Exception):
    """A signal could not be read."""


# --------------------------------------------------------------------------
# HTTP helpers
# --------------------------------------------------------------------------

def _read_secret(path: str) -> str:
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read().strip()


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


def _unix_get(url: str, timeout: float, headers: Dict[str, str], ok_statuses: Tuple[int, ...]) -> Tuple[int, bytes]:
    """GET unix:<socket path>:<request path>, e.g. unix:/run/x.sock:/readyz."""
    try:
        _, sock_path, req_path = url.split(":", 2)
    except ValueError:
        raise ProbeError(f"bad unix URL {url!r}; want unix:<socket>:<path>") from None
    conn = _UnixHTTPConnection(sock_path, timeout)
    try:
        conn.request("GET", req_path, headers=headers)
        resp = conn.getresponse()
        body = resp.read(4 << 20)
        if resp.status not in ok_statuses:
            raise ProbeError(f"HTTP {resp.status}")
        return resp.status, body
    except ProbeError:
        raise
    except Exception as exc:
        raise ProbeError(f"{type(exc).__name__}: {exc}") from None
    finally:
        conn.close()


def http_get(url: str, timeout: float, headers: Optional[Dict[str, str]] = None,
             ok_statuses: Tuple[int, ...] = (200,)) -> Tuple[int, bytes]:
    """GET url; returns (status, body). Raises ProbeError on anything else.
    url is http(s)://... or unix:<socket path>:<request path>."""
    if url.startswith("unix:"):
        return _unix_get(url, timeout, headers or {}, ok_statuses)
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - operator-configured loopback URL
            return resp.status, resp.read(4 << 20)
    except urllib.error.HTTPError as exc:
        body = exc.read(1 << 20)
        if exc.code in ok_statuses:
            return exc.code, body
        raise ProbeError(f"HTTP {exc.code}") from None
    except Exception as exc:  # timeouts, refused connections, TLS errors
        raise ProbeError(f"{type(exc).__name__}: {exc}") from None


def _headers(cfg: Dict[str, Any]) -> Dict[str, str]:
    headers = dict(cfg.get("headers") or {})
    if cfg.get("bearer_file"):
        headers["Authorization"] = "Bearer " + _read_secret(cfg["bearer_file"])
    for name, path in (cfg.get("header_files") or {}).items():
        headers[name] = _read_secret(path)
    return headers


# --------------------------------------------------------------------------
# Prometheus text parsing (just enough for gauges)
# --------------------------------------------------------------------------

_METRIC_LINE = re.compile(r"^([A-Za-z_:][A-Za-z0-9_:]*)(\{[^}]*\})?\s+([-+0-9.eE]+|NaN|[-+]?Inf)\s*(\d+)?$")


def prom_sum(text: str, name: str) -> Optional[float]:
    """Sum of every sample of metric `name` (all label sets); None if absent."""
    total, seen = 0.0, False
    for line in text.splitlines():
        if not line or line[0] == "#":
            continue
        m = _METRIC_LINE.match(line.strip())
        if m is None or m.group(1) != name:
            continue
        try:
            value = float(m.group(3))
        except ValueError:
            continue
        if value != value:  # NaN
            continue
        total += value
        seen = True
    return total if seen else None


# --------------------------------------------------------------------------
# Signals. Each returns (busy, values) or raises ProbeError.
# --------------------------------------------------------------------------

def _cortexd_in_flight(cfg: Dict[str, Any], timeout: float, get=http_get) -> int:
    """Network generations cortexd has out to the engine now."""
    _, body = get(cfg["url"], timeout, _headers(cfg))
    metric = cfg.get("metric", "cortex_diffusion_engine_generations_in_flight")
    value = prom_sum(body.decode("utf-8", "replace"), metric)
    if value is None:
        raise ProbeError(f"{metric} not in {cfg['url']}")
    return int(value)


def probe_worker_healthz(cfg: Dict[str, Any], timeout: float, get=http_get) -> Tuple[bool, Dict[str, Any]]:
    """llm-multimodal-worker /healthz: {"busy": bool, "queue_depth": int, ...}.

    The worker counts every job it runs. When the same worker process also
    runs network orders (the on-chain image_worker), `network_orders` names
    cortexd's /metrics: the generations cortexd has out to the engine are
    subtracted, so only direct load closes the gate. cortexd is read before
    and after the worker and the larger count is subtracted: an order that
    starts or ends between the reads is never mistaken for direct load.

    A job of the worker's embedded verifier also sets `busy`. With
    `verifier_readyz` set, a lone busy job while verify tasks are pending is
    read as verification (not direct) unless verify_is_busy is true.
    """
    net_cfg = cfg.get("network_orders")
    before = _cortexd_in_flight(net_cfg, timeout, get) if net_cfg else 0
    status, body = get(cfg["url"], timeout, _headers(cfg), ok_statuses=(200, 503))
    try:
        doc = json.loads(body.decode("utf-8", "replace"))
        busy = bool(doc["busy"])
        queue_depth = int(doc.get("queue_depth") or 0)
    except Exception as exc:
        raise ProbeError(f"healthz HTTP {status}: unparseable body ({type(exc).__name__})") from None
    after = _cortexd_in_flight(net_cfg, timeout, get) if net_cfg else 0
    network = max(before, after)
    load = (1 if busy else 0) + queue_depth
    direct = max(0, load - network)
    values: Dict[str, Any] = {"busy": busy, "queue_depth": queue_depth, "status": doc.get("status"),
                              "vram_free_mb": doc.get("vram_free_mb")}
    if net_cfg:
        values["network_in_flight"] = network
        values["direct_load"] = direct
    ver_cfg = cfg.get("verifier_readyz")
    if ver_cfg and direct > 0 and queue_depth == 0 and network == 0 and not ver_cfg.get("verify_is_busy", False):
        # One job, not a network generation, nothing queued: verification?
        try:
            _, vbody = get(ver_cfg["url"], timeout, _headers(ver_cfg), ok_statuses=(200, 503))
            vdoc = json.loads(vbody.decode("utf-8", "replace"))
            pending = int(vdoc.get("pending_verify_tasks") or 0) + int(vdoc.get("verify_queue_depth") or 0)
        except ProbeError:
            raise
        except Exception as exc:
            raise ProbeError(f"verifier readyz unparseable ({type(exc).__name__})") from None
        values["pending_verify"] = pending
        if pending > 0:
            direct = 0
            values["direct_load"] = 0
    return direct > 0, values


def probe_vllm_metrics(cfg: Dict[str, Any], timeout: float, get=http_get) -> Tuple[bool, Dict[str, Any]]:
    """vLLM /metrics: vllm:num_requests_running / vllm:num_requests_waiting."""
    _, body = get(cfg["url"], timeout, _headers(cfg))
    text = body.decode("utf-8", "replace")
    running = prom_sum(text, cfg.get("running_metric", "vllm:num_requests_running"))
    waiting = prom_sum(text, cfg.get("waiting_metric", "vllm:num_requests_waiting"))
    if running is None or waiting is None:
        raise ProbeError("vLLM request gauges not in /metrics")
    busy = running > float(cfg.get("max_running", 0)) or waiting > float(cfg.get("max_waiting", 0))
    return busy, {"running": running, "waiting": waiting}


def _nvidia_smi_free_mib(gpu_index: int, timeout: float) -> int:
    try:
        out = subprocess.run(
            ["nvidia-smi", "--query-gpu=memory.free", "--format=csv,noheader,nounits", "-i", str(gpu_index)],
            check=True, capture_output=True, text=True, timeout=max(timeout, 5.0)).stdout
        return int(out.strip().splitlines()[0])
    except Exception as exc:
        raise ProbeError(f"nvidia-smi: {type(exc).__name__}: {exc}") from None


def probe_vram_floor(cfg: Dict[str, Any], timeout: float, get=http_get,
                     free_mib: Callable[[int, float], int] = _nvidia_smi_free_mib) -> Tuple[bool, Dict[str, Any]]:
    """Busy while the card's free memory is under min_free_mib."""
    free = free_mib(int(cfg.get("gpu_index", 0)), timeout)
    return free < int(cfg["min_free_mib"]), {"free_mib": free, "min_free_mib": int(cfg["min_free_mib"])}


def probe_json_flag(cfg: Dict[str, Any], timeout: float, get=http_get,
                    now: Callable[[], float] = time.time) -> Tuple[bool, Dict[str, Any]]:
    """A JSON document published by another local component (comfy-guard's /guard/state): busy while
    doc[busy_field] is true. With max_age_s, a document whose `updated` is older is unreadable (the publisher
    is stuck), which closes the gate unless on_error is "idle"."""
    _, body = get(cfg["url"], timeout, _headers(cfg))
    field = cfg.get("busy_field", "hold")
    try:
        doc = json.loads(body.decode("utf-8", "replace"))
        flag = doc[field]
    except Exception as exc:
        raise ProbeError(f"no {field!r} in {cfg['url']} ({type(exc).__name__})") from None
    if not isinstance(flag, bool):
        raise ProbeError(f"{field!r} is not a boolean")
    values: Dict[str, Any] = {field: flag}
    for key in cfg.get("report_fields") or []:
        values[key] = doc.get(key)
    max_age = cfg.get("max_age_s")
    if max_age is not None:
        updated = doc.get("updated")
        if isinstance(updated, bool) or not isinstance(updated, (int, float)):
            raise ProbeError("no numeric 'updated' to check max_age_s against")
        age = now() - float(updated)
        if age > float(max_age):
            raise ProbeError(f"stale: updated {int(age)}s ago")
    return flag, values


def probe_verify_backlog(cfg: Dict[str, Any], timeout: float, get=http_get) -> Tuple[bool, Dict[str, Any]]:
    """Verification tasks an engine's embedded verifier has not finished (queued or running), from a JSON
    document it already publishes: `field` (default pending_verify_tasks) of the verifier's readyz. Never busy:
    it is a hold signal, see poll_signals. A 503 body is read like a 200 one (a verifier that is not ready still
    counts its tasks)."""
    field = cfg.get("field", "pending_verify_tasks")
    _, body = get(cfg["url"], timeout, _headers(cfg), ok_statuses=(200, 503))
    try:
        pending = json.loads(body.decode("utf-8", "replace"))[field]
    except Exception as exc:
        raise ProbeError(f"no {field!r} in {cfg['url']} ({type(exc).__name__})") from None
    if isinstance(pending, bool) or not isinstance(pending, int) or pending < 0:
        raise ProbeError(f"{field!r} is not a count")
    return False, {"pending": pending}


PROBES: Dict[str, Callable[..., Tuple[bool, Dict[str, Any]]]] = {
    "worker_healthz": probe_worker_healthz,
    "vllm_metrics": probe_vllm_metrics,
    "vram_floor": probe_vram_floor,
    "json_flag": probe_json_flag,
    "verify_backlog": probe_verify_backlog,
}

# Signals that hold the gate closed without counting as direct load.
HOLD_TYPES = frozenset({"verify_backlog"})


# --------------------------------------------------------------------------
# Decision with hysteresis
# --------------------------------------------------------------------------

class Gate:
    """accept=false at once on any busy signal; accept=true after
    idle_resume_s of uninterrupted idle. Starts closed."""

    def __init__(self, idle_resume_s: float, now: float):
        self.idle_resume_s = float(idle_resume_s)
        self.last_busy = now  # start closed: a full idle window is owed first
        self.accept = False
        self.reason = "starting: waiting for a full idle window"

    def update(self, busy_reasons: List[str], now: float, hold_reasons: Optional[List[str]] = None) -> bool:
        """Feeds one poll. Returns True when accept changed.

        hold_reasons close the gate like busy ones but are not direct load: the idle window keeps running
        under them, so the gate opens at the first poll without a hold once the window is complete."""
        before = self.accept
        if busy_reasons:
            self.last_busy = now
            self.accept = False
            self.reason = "; ".join(busy_reasons)
        elif hold_reasons:
            self.accept = False
            self.reason = "hold: " + "; ".join(hold_reasons) + f" (direct idle {int(now - self.last_busy)}s)"
        else:
            idle_for = now - self.last_busy
            if idle_for >= self.idle_resume_s:
                self.accept = True
                self.reason = f"idle {int(idle_for)}s"
            elif self.accept is False:
                self.reason = f"idle {int(idle_for)}s of {int(self.idle_resume_s)}s before resuming"
        return self.accept != before


def _hold_step(sig: Dict[str, Any], pending: int, state: Dict[str, Any], now: float) -> bool:
    """Hysteresis of one hold signal: holding from `hold_at` pending tasks (default 1) until the count has been
    at or under `release_at` (default 0) for `release_after_s` (default 0). `state` is the signal's own."""
    held = bool(state.get("held"))
    if pending >= int(sig.get("hold_at", 1)):
        held, state["clear_since"] = True, None
    elif held:
        if pending > int(sig.get("release_at", 0)):
            state["clear_since"] = None
        else:
            if state.get("clear_since") is None:
                state["clear_since"] = now
            if now - state["clear_since"] >= float(sig.get("release_after_s", 0)):
                held = False
    state["held"] = held
    return held


def poll_signals(cfg: Dict[str, Any], get=http_get, latch: Optional[Dict[str, Dict[str, Any]]] = None,
                 now: Callable[[], float] = time.time) -> Tuple[List[str], List[str], Dict[str, Any]]:
    """Reads every enabled signal. Returns (busy reasons, hold reasons, values by name).

    `latch` carries the hold signals' hysteresis from one poll to the next (the caller keeps the dict). A hold
    signal that cannot be read holds (unless its on_error is "idle") and leaves its latch as it was: closed while
    unsure, and open again at the first good read, with no idle window to serve."""
    reasons: List[str] = []
    holds: List[str] = []
    values: Dict[str, Any] = {}
    latch = {} if latch is None else latch
    timeout = float(cfg.get("http_timeout_s", DEFAULTS["http_timeout_s"]))
    pause_file = cfg.get("pause_file") or ""
    if pause_file and os.path.exists(pause_file):
        reasons.append(f"operator pause ({pause_file} exists)")
    for sig in cfg.get("signals", []):
        if not sig.get("enabled", True):
            continue
        name = sig.get("name") or sig["type"]
        probe = PROBES[sig["type"]]
        if sig["type"] in HOLD_TYPES:
            try:
                _, vals = probe(sig, timeout, get)
                vals["holding"] = _hold_step(sig, vals["pending"], latch.setdefault(name, {}), now())
                values[name] = vals
                if vals["holding"]:
                    holds.append(f"{name}: verification pending {json.dumps(vals, sort_keys=True, separators=(',', ':'))}")
            except ProbeError as exc:
                values[name] = {"error": str(exc)}
                if sig.get("on_error", "busy") != "idle":
                    holds.append(f"{name}: unreadable ({exc})")
            continue
        try:
            busy, vals = probe(sig, timeout, get)
            values[name] = vals
            if busy:
                reasons.append(f"{name}: busy {json.dumps(vals, sort_keys=True, separators=(',', ':'))}")
        except ProbeError as exc:
            values[name] = {"error": str(exc)}
            if sig.get("on_error", "busy") != "idle":
                reasons.append(f"{name}: unreadable ({exc})")
    return reasons, holds, values


def poll_once(cfg: Dict[str, Any], get=http_get) -> Tuple[List[str], Dict[str, Any]]:
    """Reads every enabled signal. Returns (busy reasons, values by name); hold signals are read and reported in
    the values but give no busy reason (poll_signals returns theirs)."""
    reasons, _, values = poll_signals(cfg, get)
    return reasons, values


def write_signal(path: str, accept: bool, reason: str, now: float, values: Dict[str, Any]) -> None:
    """Atomic replace, so cortexd never reads a torn file."""
    doc = {"accept": accept, "reason": reason, "updated": round(now, 3), "signals": values}
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".intake.", dir=directory)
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
    if not cfg.get("out_file"):
        raise SystemExit("config: out_file is required")
    if not cfg.get("signals"):
        raise SystemExit("config: at least one signal is required (a probe with nothing to read would always say idle)")
    for sig in cfg["signals"]:
        if sig.get("type") not in PROBES:
            raise SystemExit(f"config: unknown signal type {sig.get('type')!r}; known: {sorted(PROBES)}")
        if sig["type"] != "vram_floor" and not sig.get("url"):
            raise SystemExit(f"config: signal {sig.get('name') or sig['type']} needs a url")
        if sig["type"] == "vram_floor" and "min_free_mib" not in sig:
            raise SystemExit("config: vram_floor needs min_free_mib")
        if sig.get("on_error", "busy") not in ("busy", "idle"):
            raise SystemExit("config: on_error is \"busy\" or \"idle\"")
        if sig["type"] in HOLD_TYPES:
            label = sig.get("name") or sig["type"]
            hold_at, release_at = sig.get("hold_at", 1), sig.get("release_at", 0)
            if any(isinstance(v, bool) or not isinstance(v, int) for v in (hold_at, release_at)):
                raise SystemExit(f"config: signal {label}: hold_at and release_at are whole numbers")
            if hold_at < 1 or not 0 <= release_at < hold_at:
                raise SystemExit(f"config: signal {label}: need hold_at >= 1 and 0 <= release_at < hold_at")
            after = sig.get("release_after_s", 0)
            if isinstance(after, bool) or not isinstance(after, (int, float)) or after < 0:
                raise SystemExit(f"config: signal {label}: release_after_s must be >= 0")
    enabled = [sig for sig in cfg["signals"] if sig.get("enabled", True)]
    if enabled and all(sig["type"] in HOLD_TYPES for sig in enabled):
        raise SystemExit("config: at least one enabled signal must read direct load (a hold signal alone never closes "
                         "the gate for a direct request)")
    if float(cfg["poll_interval_s"]) <= 0 or float(cfg["idle_resume_s"]) < 0:
        raise SystemExit("config: poll_interval_s must be > 0 and idle_resume_s >= 0")
    if float(cfg["http_timeout_s"]) <= 0:
        raise SystemExit("config: http_timeout_s must be > 0")
    return cfg


def log(msg: str) -> None:
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"
    print(f"{stamp} hybrid-gate {msg}", flush=True)


def run(cfg: Dict[str, Any], once: bool = False) -> int:
    stop = {"flag": False}

    def _stop(_signum, _frame):
        stop["flag"] = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    interval = float(cfg["poll_interval_s"])
    gate = Gate(cfg["idle_resume_s"], time.time())
    log(f"start out_file={cfg['out_file']} poll={interval}s idle_resume={gate.idle_resume_s}s "
        f"signals={[s.get('name') or s['type'] for s in cfg['signals'] if s.get('enabled', True)]}")
    last_status = 0.0
    latch: Dict[str, Dict[str, Any]] = {}
    while not stop["flag"]:
        started = time.monotonic()
        reasons, holds, values = poll_signals(cfg, latch=latch)
        now = time.time()
        changed = gate.update(reasons, now, holds)
        try:
            write_signal(cfg["out_file"], gate.accept, gate.reason, now, values)
        except OSError as exc:
            log(f"ERROR cannot write {cfg['out_file']}: {exc} (cortexd drains once the file is stale)")
        if changed:
            log(f"switch accept={str(gate.accept).lower()} reason={gate.reason!r} "
                f"signals={json.dumps(values, sort_keys=True, separators=(',', ':'))}")
        every = float(cfg.get("status_log_every_s") or 0)
        if every > 0 and now - last_status >= every:
            last_status = now
            log(f"status accept={str(gate.accept).lower()} reason={gate.reason!r}")
        if once:
            break
        delay = interval - (time.monotonic() - started)
        end = time.monotonic() + max(0.0, delay)
        while not stop["flag"] and time.monotonic() < end:
            time.sleep(min(0.2, max(0.0, end - time.monotonic())))
    if not once:
        # Leave a closed signal behind: a stopped probe protects the API at
        # once, not only after cortexd's max_age_s.
        try:
            write_signal(cfg["out_file"], False, "hybrid-gate stopped", time.time(), {})
        except OSError:
            pass
        log("stopped; wrote accept=false")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--config", required=True, help="JSON configuration file")
    parser.add_argument("--once", action="store_true", help="poll once, print what every signal says and exit; writes nothing")
    args = parser.parse_args(argv)
    cfg = load_config(args.config)
    if args.once:
        reasons, holds, values = poll_signals(cfg)
        print(json.dumps({"busy_reasons": reasons, "hold_reasons": holds, "signals": values}, indent=1, sort_keys=True))
        return 0
    return run(cfg)


if __name__ == "__main__":
    sys.exit(main())
