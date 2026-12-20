#!/usr/bin/env python3
"""Unit tests for hybrid_gate.py (standard library only):  python3 -m unittest -v test_hybrid_gate"""
import http.server
import json
import os
import tempfile
import threading
import time
import unittest

import hybrid_gate as hg

VLLM_IDLE = """# HELP vllm:num_requests_running Number of requests in model execution batches.
# TYPE vllm:num_requests_running gauge
vllm:num_requests_running{engine="0",model_name="m"} 0.0
# TYPE vllm:num_requests_waiting gauge
vllm:num_requests_waiting{engine="0",model_name="m"} 0.0
vllm:prompt_tokens_total{engine="0",model_name="m"} 12345.0
"""
VLLM_BUSY = VLLM_IDLE.replace('num_requests_running{engine="0",model_name="m"} 0.0',
                              'num_requests_running{engine="0",model_name="m"} 2.0')
VLLM_WAITING = VLLM_IDLE.replace('num_requests_waiting{engine="0",model_name="m"} 0.0',
                                 'num_requests_waiting{engine="0",model_name="m"} 1.0')


def cortexd(n):
    return ("# TYPE cortex_diffusion_engine_generations_in_flight gauge\n"
            f"cortex_diffusion_engine_generations_in_flight {n}\ncortex_ready 1\n")


class FakeHTTP:
    """Serves scripted bodies per URL; a list is consumed one per call."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def __call__(self, url, timeout, headers=None, ok_statuses=(200,)):
        self.calls.append(url)
        if url not in self.routes:
            raise hg.ProbeError("ConnectionRefusedError: refused")
        body = self.routes[url]
        if isinstance(body, list):
            body = body.pop(0) if len(body) > 1 else body[0]
        if isinstance(body, Exception):
            raise body
        status = 200
        if isinstance(body, tuple):
            status, body = body
        if isinstance(body, (dict, list)):
            body = json.dumps(body)
        return status, body.encode()


IMG = "http://127.0.0.1:8002/healthz"
CTX = "http://127.0.0.1:18311/metrics"
VER = "http://127.0.0.1:8002/internal/ivc/verifier/readyz"
VLLM = "http://127.0.0.1:8000/metrics"


def image_signal(**extra):
    sig = {"name": "image", "type": "worker_healthz", "url": IMG, "network_orders": {"url": CTX}}
    sig.update(extra)
    return sig


class PromTest(unittest.TestCase):
    def test_sum_over_label_sets_and_absent(self):
        text = 'a{x="1"} 1\na{x="2"} 2.5\nb 7\n# a 100\na_total 9\n'
        self.assertEqual(hg.prom_sum(text, "a"), 3.5)
        self.assertEqual(hg.prom_sum(text, "b"), 7)
        self.assertIsNone(hg.prom_sum(text, "c"))

    def test_nan_is_not_a_sample(self):
        self.assertIsNone(hg.prom_sum("a NaN\n", "a"))


class WorkerHealthzTest(unittest.TestCase):
    def probe(self, health, net, sig=None, verifier=None):
        routes = {IMG: health, CTX: net}
        if verifier is not None:
            routes[VER] = verifier
        return hg.probe_worker_healthz(sig or image_signal(), 1.0, FakeHTTP(routes))

    def test_idle(self):
        busy, vals = self.probe({"status": "ok", "busy": False, "queue_depth": 0}, cortexd(0))
        self.assertFalse(busy)
        self.assertEqual(vals["direct_load"], 0)

    def test_direct_request_running(self):
        busy, vals = self.probe({"busy": True, "queue_depth": 0}, cortexd(0))
        self.assertTrue(busy)
        self.assertEqual(vals["direct_load"], 1)

    def test_network_order_running_is_not_direct(self):
        busy, vals = self.probe({"busy": True, "queue_depth": 0}, cortexd(1))
        self.assertFalse(busy)
        self.assertEqual((vals["network_in_flight"], vals["direct_load"]), (1, 0))

    def test_direct_request_queued_with_a_network_order(self):
        busy, vals = self.probe({"busy": True, "queue_depth": 1}, cortexd(1))
        self.assertTrue(busy)
        self.assertEqual(vals["direct_load"], 1)

    def test_network_order_that_starts_between_the_reads(self):
        # cortexd said 0, then the engine shows the order, then cortexd says 1.
        busy, _ = self.probe({"busy": True, "queue_depth": 0}, [cortexd(0), cortexd(1)])
        self.assertFalse(busy)

    def test_network_order_that_ends_between_the_reads(self):
        busy, _ = self.probe({"busy": True, "queue_depth": 0}, [cortexd(1), cortexd(0)])
        self.assertFalse(busy)

    def test_without_network_orders_every_job_is_direct(self):
        sig = {"name": "video", "type": "worker_healthz", "url": IMG}
        busy, vals = hg.probe_worker_healthz(sig, 1.0, FakeHTTP({IMG: {"busy": True, "queue_depth": 0}}))
        self.assertTrue(busy)
        self.assertNotIn("direct_load", vals)

    def test_hung_worker_503_body_is_still_read(self):
        busy, vals = self.probe((503, {"status": "hung", "busy": True, "queue_depth": 2, "reason": "x"}), cortexd(0))
        self.assertTrue(busy)
        self.assertEqual(vals["status"], "hung")

    def test_unreadable_worker_or_cortexd_raises(self):
        with self.assertRaises(hg.ProbeError):
            self.probe(hg.ProbeError("timeout"), cortexd(0))
        with self.assertRaises(hg.ProbeError):
            self.probe({"busy": False, "queue_depth": 0}, "cortex_ready 1\n")  # gauge absent
        with self.assertRaises(hg.ProbeError):
            self.probe("not json", cortexd(0))

    def test_lone_job_with_pending_verification_is_not_direct(self):
        sig = image_signal(verifier_readyz={"url": VER})
        busy, vals = self.probe({"busy": True, "queue_depth": 0}, cortexd(0), sig,
                                {"ok": True, "pending_verify_tasks": 1, "verify_queue_depth": 0})
        self.assertFalse(busy)
        self.assertEqual(vals["pending_verify"], 1)

    def test_lone_job_without_pending_verification_is_direct(self):
        sig = image_signal(verifier_readyz={"url": VER})
        busy, _ = self.probe({"busy": True, "queue_depth": 0}, cortexd(0), sig,
                             {"ok": True, "pending_verify_tasks": 0, "verify_queue_depth": 0})
        self.assertTrue(busy)

    def test_queued_direct_request_is_direct_whatever_the_verifier_does(self):
        sig = image_signal(verifier_readyz={"url": VER})
        busy, _ = self.probe({"busy": True, "queue_depth": 1}, cortexd(0), sig, {"pending_verify_tasks": 3})
        self.assertTrue(busy)

    def test_verify_is_busy_switch(self):
        sig = image_signal(verifier_readyz={"url": VER, "verify_is_busy": True})
        busy, _ = self.probe({"busy": True, "queue_depth": 0}, cortexd(0), sig, {"pending_verify_tasks": 1})
        self.assertTrue(busy)


class VllmTest(unittest.TestCase):
    def probe(self, body, **extra):
        sig = {"name": "vllm", "type": "vllm_metrics", "url": VLLM}
        sig.update(extra)
        return hg.probe_vllm_metrics(sig, 1.0, FakeHTTP({VLLM: body}))

    def test_idle_running_waiting(self):
        self.assertFalse(self.probe(VLLM_IDLE)[0])
        self.assertTrue(self.probe(VLLM_BUSY)[0])
        self.assertTrue(self.probe(VLLM_WAITING)[0])

    def test_thresholds(self):
        self.assertFalse(self.probe(VLLM_BUSY, max_running=2)[0])
        self.assertTrue(self.probe(VLLM_BUSY, max_running=1)[0])

    def test_missing_gauges_are_an_error_not_idle(self):
        with self.assertRaises(hg.ProbeError):
            self.probe("something_else 1\n")


class VramTest(unittest.TestCase):
    def test_floor(self):
        sig = {"type": "vram_floor", "min_free_mib": 8000}
        self.assertTrue(hg.probe_vram_floor(sig, 1.0, None, lambda i, t: 7999)[0])
        self.assertFalse(hg.probe_vram_floor(sig, 1.0, None, lambda i, t: 8000)[0])


class GateTest(unittest.TestCase):
    def test_starts_closed_and_opens_after_a_full_idle_window(self):
        g = hg.Gate(120, now=1000)
        self.assertFalse(g.accept)
        self.assertFalse(g.update([], 1000))
        self.assertFalse(g.update([], 1119.9))
        self.assertFalse(g.accept)
        self.assertTrue(g.update([], 1120))
        self.assertTrue(g.accept)

    def test_busy_closes_at_once_and_restarts_the_window(self):
        g = hg.Gate(120, now=0)
        g.update([], 200)
        self.assertTrue(g.accept)
        self.assertTrue(g.update(["image: busy"], 202))
        self.assertFalse(g.accept)
        self.assertEqual(g.reason, "image: busy")
        g.update([], 300)
        self.assertFalse(g.accept)
        g.update(["vllm: busy"], 320)   # a blip inside the window restarts it
        g.update([], 439)
        self.assertFalse(g.accept)
        self.assertTrue(g.update([], 440))
        self.assertTrue(g.accept)

    def test_no_flapping_under_intermittent_load(self):
        g = hg.Gate(120, now=0)
        switches = 0
        for t in range(0, 3600, 2):
            busy = ["x"] if t % 60 == 0 else []   # a 2 s request every minute
            switches += g.update(busy, t)
        self.assertEqual(switches, 0)
        self.assertFalse(g.accept)


class PollTest(unittest.TestCase):
    def cfg(self, **extra):
        cfg = {"http_timeout_s": 1.0, "signals": [image_signal(), {"name": "vllm", "type": "vllm_metrics", "url": VLLM}]}
        cfg.update(extra)
        return cfg

    def test_all_idle(self):
        http = FakeHTTP({IMG: {"busy": False, "queue_depth": 0}, CTX: cortexd(0), VLLM: VLLM_IDLE})
        reasons, values = hg.poll_once(self.cfg(), http)
        self.assertEqual(reasons, [])
        self.assertEqual(set(values), {"image", "vllm"})

    def test_any_busy_signal_is_a_reason(self):
        http = FakeHTTP({IMG: {"busy": False, "queue_depth": 0}, CTX: cortexd(0), VLLM: VLLM_BUSY})
        reasons, _ = hg.poll_once(self.cfg(), http)
        self.assertEqual(len(reasons), 1)
        self.assertTrue(reasons[0].startswith("vllm: busy"))

    def test_unreadable_signal_is_busy_by_default(self):
        http = FakeHTTP({IMG: {"busy": False, "queue_depth": 0}, CTX: cortexd(0)})  # vLLM refuses
        reasons, values = hg.poll_once(self.cfg(), http)
        self.assertEqual(len(reasons), 1)
        self.assertIn("vllm: unreadable", reasons[0])
        self.assertIn("error", values["vllm"])

    def test_on_error_idle_and_disabled_signals(self):
        cfg = self.cfg()
        cfg["signals"][1]["on_error"] = "idle"
        http = FakeHTTP({IMG: {"busy": False, "queue_depth": 0}, CTX: cortexd(0)})
        self.assertEqual(hg.poll_once(cfg, http)[0], [])
        cfg = self.cfg()
        cfg["signals"][1]["enabled"] = False   # "text vLLM counts as busy" switched off
        http = FakeHTTP({IMG: {"busy": False, "queue_depth": 0}, CTX: cortexd(0), VLLM: VLLM_BUSY})
        reasons, values = hg.poll_once(cfg, http)
        self.assertEqual(reasons, [])
        self.assertNotIn("vllm", values)

    def test_pause_file(self):
        with tempfile.TemporaryDirectory() as d:
            pause = os.path.join(d, "pause")
            http = FakeHTTP({IMG: {"busy": False, "queue_depth": 0}, CTX: cortexd(0), VLLM: VLLM_IDLE})
            self.assertEqual(hg.poll_once(self.cfg(pause_file=pause), http)[0], [])
            open(pause, "w").close()
            reasons, _ = hg.poll_once(self.cfg(pause_file=pause), http)
            self.assertIn("operator pause", reasons[0])


class FileTest(unittest.TestCase):
    def test_signal_file_is_what_cortexd_reads(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "intake.json")
            hg.write_signal(path, False, "image: busy", 1800000000.25, {"image": {"busy": True}})
            doc = json.load(open(path))
            self.assertIs(doc["accept"], False)
            self.assertEqual(doc["reason"], "image: busy")
            self.assertEqual(doc["updated"], 1800000000.25)
            hg.write_signal(path, True, "idle 120s", 1800000002, {})
            self.assertIs(json.load(open(path))["accept"], True)
            self.assertEqual(os.listdir(d), ["intake.json"])  # no temp file left behind

    def test_config_validation(self):
        with tempfile.TemporaryDirectory() as d:
            def load(doc):
                path = os.path.join(d, "c.json")
                json.dump(doc, open(path, "w"))
                return hg.load_config(path)
            ok = load({"out_file": "/run/x.json", "signals": [{"type": "vllm_metrics", "url": VLLM}]})
            self.assertEqual(ok["idle_resume_s"], 120.0)
            self.assertEqual(ok["poll_interval_s"], 2.0)
            self.assertEqual(ok["http_timeout_s"], 6.0)
            kept = load({"out_file": "/run/x.json", "http_timeout_s": 2.5,
                         "signals": [{"type": "vllm_metrics", "url": VLLM}]})
            self.assertEqual(kept["http_timeout_s"], 2.5)
            for bad in ({"signals": [{"type": "vllm_metrics", "url": VLLM}]},
                        {"out_file": "/x", "signals": []},
                        {"out_file": "/x", "signals": [{"type": "nope", "url": "u"}]},
                        {"out_file": "/x", "signals": [{"type": "worker_healthz"}]},
                        {"out_file": "/x", "signals": [{"type": "vram_floor"}]},
                        {"out_file": "/x", "http_timeout_s": 0, "signals": [{"type": "vllm_metrics", "url": VLLM}]},
                        {"out_file": "/x", "signals": [{"type": "vllm_metrics", "url": VLLM, "on_error": "maybe"}]}):
                with self.assertRaises(SystemExit):
                    load(bad)

    def test_shipped_example_configs_load(self):
        here = os.path.dirname(os.path.abspath(__file__))
        names = sorted(n for n in os.listdir(here) if n.startswith("config.") and n.endswith(".example.json"))
        self.assertIn("config.tts-onchain.example.json", names)
        for name in names:
            cfg = hg.load_config(os.path.join(here, name))
            self.assertTrue(cfg["signals"], name)
            # no shipped example may go back under the default read timeout
            self.assertGreaterEqual(float(cfg["http_timeout_s"]), hg.DEFAULTS["http_timeout_s"], name)
        # a worker that serves direct requests, network orders and its verifier in one process needs both
        tts = hg.load_config(os.path.join(here, "config.tts-onchain.example.json"))["signals"][0]
        self.assertIn("network_orders", tts)
        self.assertIn("verifier_readyz", tts)


class _SlowHealthz(http.server.BaseHTTPRequestHandler):
    delay_s = 0.0

    def do_GET(self):  # noqa: N802
        time.sleep(self.delay_s)
        body = json.dumps({"busy": False, "queue_depth": 0}).encode()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass  # the client gave up first

    def log_message(self, *_args):
        pass


class HttpTimeoutTest(unittest.TestCase):
    """An engine that answers /healthz late is slow, not gone."""

    def test_default_is_six_seconds_and_reaches_every_read(self):
        self.assertEqual(hg.DEFAULTS["http_timeout_s"], 6.0)
        seen = []

        def get(url, timeout, headers=None, ok_statuses=(200,)):
            seen.append((url, timeout))
            body = cortexd(0) if url == CTX else json.dumps({"busy": False, "queue_depth": 0})
            return 200, body.encode()

        reasons, _ = hg.poll_once({"signals": [image_signal(verifier_readyz={"url": VER})]}, get)
        self.assertEqual(reasons, [])
        self.assertTrue(seen)
        self.assertEqual({t for _, t in seen}, {6.0})
        seen.clear()
        hg.poll_once({"http_timeout_s": 2.5, "signals": [image_signal()]}, get)
        self.assertEqual({t for _, t in seen}, {2.5})

    def test_slow_healthz_is_read_inside_the_timeout_and_unreadable_past_it(self):
        handler = type("H", (_SlowHealthz,), {"delay_s": 0.5})
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/healthz"
            signals = [{"name": "image", "type": "worker_healthz", "url": url}]
            # the shipped default: the late answer is read, the gate stays open
            reasons, values = hg.poll_once({"signals": signals})
            self.assertEqual(reasons, [])
            self.assertIs(values["image"]["busy"], False)
            self.assertNotIn("error", values["image"])
            # a timeout under the engine's answer time is the false close
            reasons, values = hg.poll_once({"http_timeout_s": 0.1, "signals": signals})
            self.assertEqual(len(reasons), 1)
            self.assertIn("image: unreadable", reasons[0])
        finally:
            server.shutdown()
            server.server_close()


GUARD = "http://127.0.0.1:8189/guard/state"


class JsonFlagTest(unittest.TestCase):
    def probe(self, body, now=1000.0, **extra):
        sig = {"name": "comfy_family", "type": "json_flag", "url": GUARD}
        sig.update(extra)
        return hg.probe_json_flag(sig, 1.0, FakeHTTP({GUARD: body}), now=lambda: now)

    def test_flag_decides(self):
        self.assertEqual(self.probe({"hold": True, "belief": "ltx"}), (True, {"hold": True}))
        self.assertEqual(self.probe({"hold": False, "belief": "wan"}, report_fields=["belief"]),
                         (False, {"hold": False, "belief": "wan"}))
        self.assertEqual(self.probe({"closed": True}, busy_field="closed"), (True, {"closed": True}))

    def test_unreadable_is_an_error_not_idle(self):
        for body in ({"belief": "ltx"}, {"hold": "yes"}, {"hold": 1}, "not json", (503, "down")):
            with self.assertRaises(hg.ProbeError):
                self.probe(body)

    def test_stale_document_is_an_error(self):
        fresh = {"hold": False, "updated": 995.0}
        self.assertEqual(self.probe(fresh, max_age_s=10)[0], False)
        with self.assertRaises(hg.ProbeError):
            self.probe({"hold": False, "updated": 900.0}, max_age_s=10)
        with self.assertRaises(hg.ProbeError):
            self.probe({"hold": False}, max_age_s=10)

    def test_gate_closes_while_guard_holds_or_is_down(self):
        cfg = {"http_timeout_s": 1.0, "signals": [
            {"name": "video", "type": "worker_healthz", "url": IMG},
            {"name": "comfy_family", "type": "json_flag", "url": GUARD}]}
        idle = {"status": "ok", "busy": False, "queue_depth": 0}
        reasons, _ = hg.poll_once(cfg, FakeHTTP({IMG: idle, GUARD: {"hold": False}}))
        self.assertEqual(reasons, [])
        reasons, _ = hg.poll_once(cfg, FakeHTTP({IMG: idle, GUARD: {"hold": True}}))
        self.assertEqual(len(reasons), 1)
        self.assertIn("comfy_family: busy", reasons[0])
        reasons, values = hg.poll_once(cfg, FakeHTTP({IMG: idle}))  # guard not running
        self.assertIn("comfy_family: unreadable", reasons[0])
        self.assertIn("error", values["comfy_family"])

    def test_gate_closes_on_graphs_that_bypass_the_direct_worker(self):
        """comfy-guard's `foreign`: a graph in ComfyUI that the guard did not forward. The direct worker's /healthz
        is idle throughout (a script posted to ComfyUI itself), and the gate still closes, then resumes after the
        same idle window as for any direct load."""
        cfg = {"http_timeout_s": 1.0, "signals": [
            {"name": "video", "type": "worker_healthz", "url": IMG},
            {"name": "comfy_family", "type": "json_flag", "url": GUARD},
            {"name": "comfy_foreign", "type": "json_flag", "url": GUARD, "busy_field": "foreign",
             "report_fields": ["foreign_graphs"]}]}
        idle = {"status": "ok", "busy": False, "queue_depth": 0}

        def poll(foreign, graphs):
            state = {"hold": False, "foreign": foreign, "foreign_graphs": graphs}
            return hg.poll_once(cfg, FakeHTTP({IMG: idle, GUARD: state}))

        gate = hg.Gate(idle_resume_s=120, now=0.0)
        gate.update([], 200.0)
        self.assertTrue(gate.accept)
        reasons, values = poll(True, 2)
        self.assertEqual(len(reasons), 1)
        self.assertIn("comfy_foreign: busy", reasons[0])
        self.assertEqual(values["comfy_foreign"], {"foreign": True, "foreign_graphs": 2})
        self.assertTrue(gate.update(reasons, 300.0))
        self.assertFalse(gate.accept)
        reasons, _ = poll(True, 1)              # the script is still posting
        gate.update(reasons, 330.0)
        reasons, _ = poll(False, 0)
        self.assertEqual(reasons, [])
        gate.update(reasons, 332.0)
        gate.update([], 449.0)
        self.assertFalse(gate.accept, "idle window counted from the last foreign graph, not from the first")
        self.assertTrue(gate.update([], 451.0))
        self.assertTrue(gate.accept)
        # the direct worker's own graphs are foreign to the guard too: two reasons, one closed gate, same resume
        busy = {"status": "ok", "busy": True, "queue_depth": 0}
        state = {"hold": False, "foreign": True, "foreign_graphs": 1}
        reasons, _ = hg.poll_once(cfg, FakeHTTP({IMG: busy, GUARD: state}))
        self.assertEqual(len(reasons), 2)
        gate.update(reasons, 500.0)
        gate.update([], 619.0)
        self.assertFalse(gate.accept)
        gate.update([], 620.0)
        self.assertTrue(gate.accept)

    def test_guard_without_the_foreign_flag_keeps_the_gate_closed(self):
        """An older guard publishes no `foreign`: unreadable, not idle."""
        cfg = {"http_timeout_s": 1.0, "signals": [
            {"name": "comfy_foreign", "type": "json_flag", "url": GUARD, "busy_field": "foreign"}]}
        reasons, _ = hg.poll_once(cfg, FakeHTTP({GUARD: {"hold": False}}))
        self.assertIn("comfy_foreign: unreadable", reasons[0])
        reasons, _ = hg.poll_once(cfg, FakeHTTP({GUARD: {"hold": False, "foreign": True, "foreign_graphs": None}}))
        self.assertIn("comfy_foreign: busy", reasons[0])


TTS = "http://127.0.0.1:8020/healthz"
TTS_VER = "http://127.0.0.1:8020/internal/ivc/verifier/readyz"


def backlog_signal(**extra):
    sig = {"name": "tts_verify", "type": "verify_backlog", "url": TTS_VER}
    sig.update(extra)
    return sig


class VerifyBacklogTest(unittest.TestCase):
    """verify_backlog: hold the gate closed while an engine has verification pending, without counting it as
    direct load."""

    def cfg(self, **extra):
        return {"http_timeout_s": 1.0, "signals": [
            {"name": "tts", "type": "worker_healthz", "url": TTS, "network_orders": {"url": CTX},
             "verifier_readyz": {"url": TTS_VER}},
            backlog_signal(**extra)]}

    def routes(self, pending, busy=False, queue_depth=0, in_flight=0):
        return {TTS: {"status": "ok", "busy": busy, "queue_depth": queue_depth}, CTX: cortexd(in_flight),
                TTS_VER: {"ok": True, "pending_verify_tasks": pending}}

    def test_probe_reads_the_count_and_is_never_busy(self):
        busy, vals = hg.probe_verify_backlog(backlog_signal(), 1.0, FakeHTTP({TTS_VER: {"pending_verify_tasks": 3}}))
        self.assertEqual((busy, vals), (False, {"pending": 3}))
        # a verifier that is not ready (503) still counts its tasks
        _, vals = hg.probe_verify_backlog(backlog_signal(), 1.0,
                                          FakeHTTP({TTS_VER: (503, {"ok": False, "pending_verify_tasks": 1})}))
        self.assertEqual(vals["pending"], 1)
        _, vals = hg.probe_verify_backlog(backlog_signal(field="verify_queue_depth"), 1.0,
                                          FakeHTTP({TTS_VER: {"pending_verify_tasks": 1, "verify_queue_depth": 2}}))
        self.assertEqual(vals["pending"], 2)
        for body in ({"ok": True}, {"pending_verify_tasks": "1"}, {"pending_verify_tasks": True},
                     {"pending_verify_tasks": -1}, {"pending_verify_tasks": 1.5}, "not json", "[1]"):
            with self.assertRaises(hg.ProbeError):
                hg.probe_verify_backlog(backlog_signal(), 1.0, FakeHTTP({TTS_VER: body}))
        with self.assertRaises(hg.ProbeError):
            hg.probe_verify_backlog(backlog_signal(), 1.0, FakeHTTP({}))

    def test_pending_verification_is_a_hold_not_a_busy_reason(self):
        busy, holds, values = hg.poll_signals(self.cfg(), FakeHTTP(self.routes(1)))
        self.assertEqual(busy, [])
        self.assertEqual(len(holds), 1)
        self.assertIn("tts_verify: verification pending", holds[0])
        self.assertEqual(values["tts_verify"], {"pending": 1, "holding": True})
        busy, holds, values = hg.poll_signals(self.cfg(), FakeHTTP(self.routes(0)))
        self.assertEqual((busy, holds), ([], []))
        self.assertEqual(values["tts_verify"], {"pending": 0, "holding": False})
        # poll_once keeps its two values and its meaning: busy reasons only
        reasons, values = hg.poll_once(self.cfg(), FakeHTTP(self.routes(2)))
        self.assertEqual(reasons, [])
        self.assertEqual(values["tts_verify"]["pending"], 2)

    def test_a_running_verification_holds_while_the_direct_probe_reads_it_as_idle(self):
        # the engine is busy with the replay: worker_healthz reads "verification, not direct", the hold closes the gate
        busy, holds, _ = hg.poll_signals(self.cfg(), FakeHTTP(self.routes(1, busy=True)))
        self.assertEqual(busy, [])
        self.assertEqual(len(holds), 1)

    def test_hold_closes_at_once_and_does_not_restart_the_idle_window(self):
        g = hg.Gate(120, now=0)
        g.update([], 200)
        self.assertTrue(g.accept)
        self.assertTrue(g.update([], 202, ["tts_verify: verification pending"]))
        self.assertFalse(g.accept)
        self.assertTrue(g.reason.startswith("hold: tts_verify: verification pending"))
        self.assertFalse(g.update([], 230, ["tts_verify: verification pending"]))
        self.assertTrue(g.update([], 232, []), "open at the first poll without the hold: direct was idle all along")
        self.assertTrue(g.accept)

    def test_direct_load_during_a_hold_restarts_the_window(self):
        g = hg.Gate(120, now=0)
        g.update([], 200)
        g.update([], 202, ["h"])
        g.update(["tts: busy"], 210, ["h"])
        self.assertEqual(g.reason, "tts: busy", "direct load is the reason shown")
        g.update([], 212, ["h"])
        g.update([], 220, [])
        self.assertFalse(g.accept, "the hold ended, the window after the direct request did not")
        g.update([], 329, [])
        self.assertFalse(g.accept)
        g.update([], 330, [])
        self.assertTrue(g.accept)

    def test_hold_does_not_shorten_the_first_idle_window(self):
        g = hg.Gate(120, now=1000)
        g.update([], 1010, ["h"])
        g.update([], 1020, [])
        self.assertFalse(g.accept)
        g.update([], 1120, [])
        self.assertTrue(g.accept)

    def test_gate_without_hold_reasons_is_unchanged(self):
        a, b = hg.Gate(120, now=0), hg.Gate(120, now=0)
        for t in range(0, 600, 2):
            busy = ["x"] if 300 <= t < 310 else []
            self.assertEqual(a.update(busy, t), b.update(busy, t, []))
            self.assertEqual((a.accept, a.reason), (b.accept, b.reason))

    def test_hysteresis_holds_from_hold_at_down_to_release_at(self):
        cfg, latch = self.cfg(hold_at=2), {}
        seen = []
        for pending in (0, 1, 2, 1, 1, 0, 1, 0):
            _, holds, _ = hg.poll_signals(cfg, FakeHTTP(self.routes(pending)), latch)
            seen.append(bool(holds))
        self.assertEqual(seen, [False, False, True, True, True, False, False, False])
        cfg, latch = self.cfg(hold_at=3, release_at=1), {}
        seen = []
        for pending in (2, 3, 2, 1, 2):
            _, holds, _ = hg.poll_signals(cfg, FakeHTTP(self.routes(pending)), latch)
            seen.append(bool(holds))
        self.assertEqual(seen, [False, True, True, False, False])

    def test_release_after_s_bridges_the_gap_between_two_seats(self):
        cfg, latch, clock = self.cfg(release_after_s=6), {}, {"t": 0.0}
        seen = []
        for t, pending in ((0, 1), (2, 0), (4, 0), (6, 1), (8, 0), (10, 0), (12, 0), (14, 0), (16, 0)):
            clock["t"] = float(t)
            _, holds, _ = hg.poll_signals(cfg, FakeHTTP(self.routes(pending)), latch, now=lambda: clock["t"])
            seen.append(bool(holds))
        #        t=0   2     4     6     8     10    12    14     16
        self.assertEqual(seen, [True, True, True, True, True, True, True, False, False])

    def test_unreadable_backlog_holds_and_opens_at_the_first_good_read(self):
        cfg, latch = self.cfg(), {}
        g = hg.Gate(120, now=0)
        g.update([], 200)
        routes = self.routes(0)
        del routes[TTS_VER]
        busy, holds, values = hg.poll_signals(cfg, FakeHTTP(routes), latch)
        self.assertEqual(busy, [], "not direct load: no idle window to serve afterwards")
        self.assertIn("tts_verify: unreadable", holds[0])
        self.assertIn("error", values["tts_verify"])
        g.update(busy, 202, holds)
        self.assertFalse(g.accept)
        busy, holds, _ = hg.poll_signals(cfg, FakeHTTP(self.routes(0)), latch)
        g.update(busy, 204, holds)
        self.assertTrue(g.accept)
        # on_error "idle": an unreadable count is ignored
        _, holds, _ = hg.poll_signals(self.cfg(on_error="idle"), FakeHTTP(routes), {})
        self.assertEqual(holds, [])

    def test_disabled_signal_is_not_read(self):
        http = FakeHTTP(self.routes(5))
        busy, holds, values = hg.poll_signals(self.cfg(enabled=False), http)
        self.assertEqual((busy, holds), ([], []))
        self.assertNotIn("tts_verify", values)
        self.assertNotIn(TTS_VER, http.calls)

    def test_no_deadlock_the_backlog_drains_with_the_gate_closed_and_the_gate_reopens(self):
        """An engine as the TTS one: generation first, a verification runs only when nothing else does. Orders
        come only while the gate is open, every one is sampled. The hold must end by itself: verification does
        not need the gate, and with the gate closed nothing is in its way."""
        cfg, latch = self.cfg(), {}
        g = hg.Gate(10, now=0)
        orders_left, order_s, verify_s = 0.0, 6.0, 8.0     # an order in flight, seconds of work left
        verify_queue = []                                   # seconds left per pending task
        opened, closed_for_verify, taken, verified, max_pending = 0, 0, 0, 0, 0
        for t in range(0, 600, 2):
            # the engine, two seconds of work
            if orders_left > 0:
                orders_left -= 2
                if orders_left <= 0:
                    verify_queue.append(verify_s)           # delivered and sampled: the seats hand in a task
            elif verify_queue:
                verify_queue[0] -= 2
                if verify_queue[0] <= 0:
                    verify_queue.pop(0)
                    verified += 1
            # the network: an order whenever the gate is open and the Worker is free
            if g.accept and orders_left <= 0:
                orders_left, taken = order_s, taken + 1
            in_flight = 1 if orders_left > 0 else 0
            engine_busy = orders_left > 0 or bool(verify_queue)
            busy, holds, _ = hg.poll_signals(cfg, FakeHTTP(self.routes(len(verify_queue), engine_busy, 0, in_flight)), latch)
            self.assertEqual(busy, [], "no direct request anywhere in this run")
            before = g.accept
            g.update(busy, t, holds)
            opened += (g.accept and not before)
            closed_for_verify += (before and not g.accept)
            max_pending = max(max_pending, len(verify_queue))
        self.assertGreater(opened, 10, "the gate reopened after every verification")
        self.assertGreater(closed_for_verify, 10)
        self.assertGreaterEqual(verified, taken - 2, "every sampled order was verified, bar the ones still in flight")
        self.assertLessEqual(max_pending, 2, "the backlog never builds up: at most the order that slipped in")
        # and without the hold the same run piles them up
        cfg2 = {"http_timeout_s": 1.0, "signals": [cfg["signals"][0]]}
        g2, orders_left, verify_queue, max_pending = hg.Gate(10, now=0), 0.0, [], 0
        for t in range(0, 600, 2):
            if orders_left > 0:
                orders_left -= 2
                if orders_left <= 0:
                    verify_queue.append(verify_s)
            elif verify_queue:
                verify_queue[0] -= 2
                if verify_queue[0] <= 0:
                    verify_queue.pop(0)
            if g2.accept and orders_left <= 0:
                orders_left = order_s
            busy, holds, _ = hg.poll_signals(cfg2, FakeHTTP(self.routes(len(verify_queue), orders_left > 0 or bool(verify_queue),
                                                                        0, 1 if orders_left > 0 else 0)), {})
            g2.update(busy, t, holds)
            max_pending = max(max_pending, len(verify_queue))
        self.assertGreater(max_pending, 20, "generation first, order after order: nothing is verified")

    def test_config_validation(self):
        with tempfile.TemporaryDirectory() as d:
            def load(signals):
                path = os.path.join(d, "c.json")
                json.dump({"out_file": "/run/x.json", "signals": signals}, open(path, "w"))
                return hg.load_config(path)
            direct = {"type": "vllm_metrics", "url": VLLM}
            load([direct, backlog_signal()])
            load([direct, backlog_signal(hold_at=3, release_at=2, release_after_s=4.5)])
            for bad in (backlog_signal(url=""), backlog_signal(hold_at=0), backlog_signal(hold_at=1, release_at=1),
                        backlog_signal(hold_at="2"), backlog_signal(hold_at=True), backlog_signal(release_at=-1),
                        backlog_signal(release_after_s=-1), backlog_signal(release_after_s="x")):
                with self.assertRaises(SystemExit):
                    load([direct, bad])
            # a hold signal alone never closes the gate for a direct request
            with self.assertRaises(SystemExit):
                load([backlog_signal()])
            with self.assertRaises(SystemExit):
                load([dict(direct, enabled=False), backlog_signal()])

    def test_shipped_examples_carry_the_hold_switched_off(self):
        here = os.path.dirname(os.path.abspath(__file__))
        for name, sig_name in (("config.tts-onchain.example.json", "tts_verify"),
                               ("config.image-tts-vllm.example.json", "image_verify")):
            cfg = hg.load_config(os.path.join(here, name))
            sig = [s for s in cfg["signals"] if s.get("name") == sig_name][0]
            self.assertEqual(sig["type"], "verify_backlog")
            self.assertIs(sig["enabled"], False, "off as shipped: the examples keep today's behaviour")

    def test_run_once_prints_hold_reasons(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "c.json")
            json.dump({"out_file": os.path.join(d, "o.json"), "http_timeout_s": 0.5, "signals": [
                {"type": "vllm_metrics", "url": "http://127.0.0.1:9/metrics", "on_error": "idle"},
                backlog_signal(url="http://127.0.0.1:9/readyz")]}, open(path, "w"))
            import contextlib, io
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(hg.main(["--config", path, "--once"]), 0)
            doc = json.loads(out.getvalue())
            self.assertEqual(doc["busy_reasons"], [])
            self.assertIn("tts_verify: unreadable", doc["hold_reasons"][0])


if __name__ == "__main__":
    unittest.main()
