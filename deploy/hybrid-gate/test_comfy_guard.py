#!/usr/bin/env python3
"""Unit tests for comfy_guard.py (standard library only):  python3 -m unittest -v test_comfy_guard"""
import json
import os
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import comfy_guard as cg

COMFY = "http://comfy"
HEALTHZ = "http://direct/healthz"
WAN_GRAPH = {"1": {"class_type": "UNETLoader", "inputs": {"unet_name": "wan2.2_i2v_high_noise_14B_fp8_scaled.safetensors"}},
             "2": {"class_type": "UNETLoader", "inputs": {"unet_name": "wan2.2_i2v_low_noise_14B_fp8_scaled.safetensors"}},
             "3": {"class_type": "CLIPLoader", "inputs": {"clip_name": "umt5_xxl_fp8_e4m3fn_scaled.safetensors"}}}
LTX_GRAPH = {"1": {"class_type": "UNETLoader", "inputs": {"unet_name": "ltx25_uncensored_v1.1-int8.safetensors"}}}
TI2V_GRAPH = {"1": {"class_type": "UNETLoader", "inputs": {"unet_name": "wan2.2_ti2v_5B_fp16.safetensors"}}}
SIZE_MIB = {"wan": 34000, "ltx": 35000, "ti2v5b": 17000}


def family_of(graph):
    name = graph["1"]["inputs"]["unet_name"]
    return "wan" if "wan2.2_i2v_" in name else "ltx" if "ltx" in name else "ti2v5b"


class FakeWorld:
    """ComfyUI as the guard sees it (queue, /free flag acted on between graphs only, weights that stay on the card
    until freed) plus the direct worker's /healthz. Time moves only when the guard sleeps; one tick = one second."""

    def __init__(self, loaded=(), free_works=True):
        self.t = 1000.0
        self.loaded = set(loaded)
        self.pending = []      # [prompt_id, graph, seconds to run]
        self.running = None
        self.flag = False
        self.free_works = free_works
        self.direct = {"busy": False, "queue_depth": 0}
        self.stacked = []      # every time a family was loaded on top of another one
        self.freed_at = []
        self.posts = []
        self.n = 0
        self.script = {}       # time -> callable, to make the direct worker do things mid-wait

    def now(self):
        return self.t

    def sleep(self, s):
        steps = max(1, int(round(s / 0.5)))
        for _ in range(steps):
            self.t += 0.5
            for at in sorted(k for k in self.script if k <= self.t):
                self.script.pop(at)()
            self.tick(0.5)

    def tick(self, dt):
        if self.running is not None:
            self.running[2] -= dt
            if self.running[2] <= 0:
                self.running = None
        if self.running is None:
            if self.flag:  # ComfyUI acts on /free between graphs, before the next queued one
                self.flag = False
                if self.free_works:
                    self.loaded.clear()
                    self.freed_at.append(self.t)
            if self.pending:
                self.running = self.pending.pop(0)
                fam = family_of(self.running[1])
                if self.loaded - {fam}:
                    self.stacked.append((fam, sorted(self.loaded)))
                self.loaded.add(fam)

    def enqueue(self, graph, seconds=10.0):
        self.n += 1
        pid = f"p{self.n}"
        self.pending.append([pid, graph, seconds])
        return pid

    def call(self, method, url, body=None, headers=None, timeout=0):
        if url == HEALTHZ:
            return 200, {}, json.dumps(dict(self.direct, status="ok")).encode()
        path = url[len(COMFY):]
        if method == "GET" and path == "/system_stats":
            free = 81000 - sum(SIZE_MIB[f] for f in self.loaded)
            return 200, {}, json.dumps({"devices": [{"vram_free": free * 1024 * 1024}]}).encode()
        if method == "GET" and path == "/queue":
            run = [[0, self.running[0], self.running[1]]] if self.running else []
            return 200, {}, json.dumps({"queue_running": run,
                                        "queue_pending": [[0, p[0], p[1]] for p in self.pending]}).encode()
        if method == "POST" and path == "/free":
            self.posts.append(("free", self.t))
            self.flag = True
            return 200, {}, b""
        if method == "POST" and path == "/interrupt":
            pid = json.loads(body).get("prompt_id")
            self.posts.append(("interrupt", self.t, pid))
            if self.running is not None and self.running[0] == pid:
                self.running = None
            return 200, {}, b""
        if method == "POST" and path == "/queue":
            gone = set(json.loads(body).get("delete") or [])
            self.posts.append(("delete", self.t, sorted(gone)))
            self.pending = [p for p in self.pending if p[0] not in gone]
            return 200, {}, b""
        if method == "POST" and path == "/prompt":
            graph = json.loads(body)["prompt"]
            pid = self.enqueue(graph)
            self.posts.append(("prompt", self.t))
            return 200, {"Content-Type": "application/json"}, json.dumps({"prompt_id": pid, "number": self.n}).encode()
        return 404, {}, b"{}"


def make_guard(world, belief, **over):
    cfg = dict(cg.DEFAULTS)
    cfg.update({"comfy_url": COMFY, "direct_worker": {"healthz_url": HEALTHZ}, "swap_log": {"type": "file", "path": "/x"}})
    cfg.update(over)
    holder = {"belief": belief}
    guard = cg.Guard(cfg, call=world.call, belief=lambda: holder["belief"], now=world.now, sleep=world.sleep)
    guard.holder = holder
    return guard


def submit(guard, graph=WAN_GRAPH):
    status, _, body = guard.submit(json.dumps({"prompt": graph, "client_id": "ivcw"}).encode(), {})
    return status, json.loads(body)


class inline_threads:
    """Run the guard's free-after on the caller's thread, so that it moves on the fake clock."""

    def __enter__(self):
        self.real = threading.Thread
        threading.Thread = lambda target, args=(), daemon=None: type("T", (), {"start": lambda s: target(*args)})()

    def __exit__(self, *exc):
        threading.Thread = self.real


def settle(guard, world, seconds=60):
    """Let the graph run and the free-after thread (if any) finish."""
    for _ in range(int(seconds * 2)):
        world.sleep(0.5)
    for th in threading.enumerate():
        if th is not threading.current_thread() and th.daemon and th.name.startswith("Thread"):
            th.join(timeout=0.01)


class DecisionTest(unittest.TestCase):
    def test_same_family_resident_is_left_alone(self):
        world = FakeWorld(loaded={"wan"})
        guard = make_guard(world, "wan")
        status, doc = submit(guard)
        self.assertEqual(status, 200)
        self.assertEqual([p[0] for p in world.posts], ["prompt"])
        self.assertFalse(guard.needs_free_after("wan"))
        self.assertEqual(guard.counters["free_before"], 0)

    def test_other_family_resident_is_freed_before(self):
        world = FakeWorld(loaded={"ltx"})
        guard = make_guard(world, "ltx")
        with inline_threads():
            status, _ = submit(guard)
        self.assertEqual(status, 200)
        self.assertEqual([p[0] for p in world.posts][:2], ["free", "prompt"])
        self.assertEqual(world.stacked, [], "our family must never be loaded on top of the direct worker's")
        self.assertEqual(guard.counters["free_before"], 1)
        self.assertEqual(world.loaded, set(), "and the card is handed back empty")

    def test_other_family_believed_resident_is_freed_after_before_next_graph(self):
        world = FakeWorld(loaded={"ltx"})
        guard = make_guard(world, "ltx")
        cg_free_after = guard.free_after
        done = []
        guard.free_after = lambda pid: done.append(cg_free_after(pid))
        # the direct worker, still believing ltx is resident, queues an ltx graph right behind ours
        world.script[world.t + 4.0] = lambda: world.enqueue(LTX_GRAPH, 5.0)
        with inline_threads():
            status, _ = submit(guard)
        self.assertEqual(status, 200)
        self.assertEqual(done, [True])
        world.sleep(10.0)
        self.assertEqual(world.stacked, [], "the direct worker's graph must find an empty card")
        self.assertEqual(world.loaded, {"ltx"}, "and its model is not thrown away by a second /free")
        frees = [t for kind, t in world.posts if kind == "free"]
        prompt_t = [t for kind, t in world.posts if kind == "prompt"][0]
        self.assertEqual(len(frees), 2)
        self.assertLess(frees[0], prompt_t)
        self.assertGreater(frees[1], prompt_t, "the after-flag is raised once our graph is running, not before")
        self.assertEqual(guard.counters["free_after"], 1)
        self.assertFalse(guard.state()["owned"])

    def test_lost_flag_is_raised_again(self):
        world = FakeWorld(loaded={"ltx"})
        guard = make_guard(world, "ltx")
        guard.before_prompt()
        pid = world.enqueue(WAN_GRAPH, 5.0)
        real_tick, dropped = world.tick, []

        def tick(dt):  # ComfyUI forgets the first flag raised while our graph runs
            if world.flag and world.running is not None and not dropped:
                world.flag = False
                dropped.append(world.t)
            real_tick(dt)
        world.tick = tick
        self.assertTrue(guard.free_after(pid))
        self.assertEqual(len(dropped), 1)
        self.assertEqual(world.loaded, set())
        self.assertEqual(guard.counters["free_after_failed"], 0)

    def test_fresh_direct_worker_frees_leftovers_once_and_keeps_our_model(self):
        world = FakeWorld(loaded={"ltx"})  # left from before the direct worker restarted
        guard = make_guard(world, cg.BELIEF_NONE)
        self.assertEqual(submit(guard)[0], 200)
        settle(guard, world, 15)
        self.assertEqual(submit(guard)[0], 200)
        settle(guard, world, 15)
        self.assertEqual([p[0] for p in world.posts], ["free", "prompt", "prompt"])
        self.assertEqual(world.stacked, [])
        self.assertEqual(world.loaded, {"wan"}, "no reload between our own graphs")

    def test_direct_activity_ends_ownership(self):
        world = FakeWorld()
        guard = make_guard(world, cg.BELIEF_NONE)
        self.assertEqual(submit(guard)[0], 200)
        self.assertTrue(guard.state()["owned"])
        world.direct["busy"] = True
        guard.poll()
        self.assertFalse(guard.state()["owned"])
        world.direct["busy"] = False
        guard.holder["belief"] = "ltx"
        guard.poll()
        self.assertFalse(guard.state()["owned"])

    def test_unreadable_log_is_treated_as_another_family(self):
        world = FakeWorld(loaded={"ti2v5b"})
        guard = make_guard(world, cg.BELIEF_UNKNOWN)
        self.assertTrue(guard.needs_free_after(cg.BELIEF_UNKNOWN))
        self.assertEqual(guard.before_prompt(), cg.BELIEF_UNKNOWN)
        self.assertEqual(guard.counters["free_before"], 1)

    def test_empty_card_needs_no_free(self):
        world = FakeWorld()
        guard = make_guard(world, "ltx")
        guard.before_prompt()
        self.assertEqual(world.posts, [])

    def test_never_slips_into_the_direct_workers_swap_wait(self):
        world = FakeWorld(loaded={"wan"})
        world.direct["busy"] = True   # busy, nothing in ComfyUI yet: it posted /free and is waiting for memory
        guard = make_guard(world, "wan")
        status, doc = submit(guard)
        self.assertEqual(status, 503)
        self.assertEqual(doc["error"]["type"], "comfy_guard_refused")
        self.assertEqual([p for p in world.posts if p[0] == "prompt"], [])
        self.assertGreaterEqual(world.t - 1000.0, 45.0)
        self.assertLess(world.t - 1000.0, 60.0, "must answer before the caller's own 60 s timeout")
        self.assertEqual(guard.counters["refused"], 1)

    def test_queues_behind_a_direct_job_of_the_same_family(self):
        world = FakeWorld(loaded={"wan"})
        world.direct["busy"] = True
        world.enqueue(WAN_GRAPH, 20.0)
        world.tick(0.0)
        guard = make_guard(world, "wan")
        t0 = world.t
        self.assertEqual(submit(guard)[0], 200)
        self.assertEqual(world.t, t0, "no wait: first in, first out as without a guard")

    def test_waits_for_a_direct_job_of_another_family_then_frees(self):
        world = FakeWorld(loaded={"ltx"})
        world.direct["busy"] = True
        world.enqueue(LTX_GRAPH, 10.0)
        world.tick(0.0)
        world.script[world.t + 11.0] = lambda: world.direct.update(busy=False)
        guard = make_guard(world, "ltx")
        self.assertEqual(guard.before_prompt(), "ltx")
        self.assertGreaterEqual(world.t - 1000.0, 11.0)
        self.assertEqual(world.loaded, set())
        self.assertEqual(guard.counters["free_before"], 1)

    def test_refuses_when_memory_does_not_come_back(self):
        world = FakeWorld(loaded={"ltx"}, free_works=False)
        guard = make_guard(world, "ltx")
        status, _ = submit(guard)
        self.assertEqual(status, 503)
        self.assertEqual([p for p in world.posts if p[0] == "prompt"], [])

    def test_refuses_when_direct_worker_is_unreadable(self):
        world = FakeWorld()
        guard = make_guard(world, "wan")

        def broken(method, url, body=None, headers=None, timeout=0):
            if url == HEALTHZ:
                raise OSError("refused")
            return world.call(method, url, body, headers, timeout)
        guard.call = broken
        self.assertEqual(submit(guard)[0], 503)

    def test_graph_classification(self):
        guard = make_guard(FakeWorld(), "wan")
        self.assertTrue(guard.graph_is_resident(WAN_GRAPH))
        self.assertFalse(guard.graph_is_resident(LTX_GRAPH))
        self.assertFalse(guard.graph_is_resident(TI2V_GRAPH), "TI2V-5B is a Wan 2.2 model but another family")
        self.assertFalse(guard.graph_is_resident({}), "a graph that names no diffusion model is not ours")
        mixed = dict(WAN_GRAPH, **{"9": {"inputs": {"unet_name": "ltx25.safetensors"}}})
        self.assertFalse(guard.graph_is_resident(mixed))


class PreemptTest(unittest.TestCase):
    def start_ours(self, world, guard, seconds=60.0):
        status, doc = submit(guard)
        self.assertEqual(status, 200)
        world.pending[-1][2] = seconds
        world.tick(0.0)
        return doc["prompt_id"]

    def test_direct_swap_wait_stops_our_graph(self):
        world = FakeWorld(loaded={"wan"})
        guard = make_guard(world, "wan")
        pid = self.start_ours(world, guard)
        guard.poll()
        self.assertEqual(guard.counters["preempted"], 0)
        world.direct["busy"] = True          # a direct LTX job: /free posted, waiting for memory, no graph yet
        world.flag = True
        for _ in range(3):
            guard.poll(); world.sleep(1.0)
        self.assertEqual(guard.counters["preempted"], 0, "not before preempt_after_s")
        for _ in range(3):
            guard.poll(); world.sleep(1.0)
        self.assertEqual(guard.counters["preempted"], 1)
        self.assertIn(("interrupt", pid), [(p[0], p[2]) for p in world.posts if p[0] == "interrupt"])
        self.assertEqual(world.loaded, set(), "ComfyUI honours the direct worker's /free as soon as ours stops")
        self.assertLess(world.t - 1000.0, 15.0, "well inside the direct worker's 30 s")
        guard.poll(); world.sleep(5.0); guard.poll()
        self.assertEqual(guard.counters["preempted"], 1, "once")

    def test_direct_job_of_our_family_queues_behind_ours(self):
        world = FakeWorld(loaded={"wan"})
        guard = make_guard(world, "wan")
        self.start_ours(world, guard)
        world.direct["busy"] = True
        world.enqueue(WAN_GRAPH, 20.0)       # the direct worker's own graph is in ComfyUI's queue
        for _ in range(10):
            guard.poll(); world.sleep(1.0)
        self.assertEqual(guard.counters["preempted"], 0)
        self.assertEqual([p for p in world.posts if p[0] in ("interrupt", "delete")], [])

    def test_short_gap_before_the_direct_graph_arrives_is_tolerated(self):
        world = FakeWorld(loaded={"wan"})
        guard = make_guard(world, "wan")
        self.start_ours(world, guard)
        world.direct["busy"] = True
        guard.poll(); world.sleep(1.0); guard.poll(); world.sleep(1.0)
        world.enqueue(WAN_GRAPH, 20.0)
        for _ in range(8):
            guard.poll(); world.sleep(1.0)
        self.assertEqual(guard.counters["preempted"], 0)

    def test_pending_graphs_of_ours_are_withdrawn_too_and_foreign_ones_never_touched(self):
        world = FakeWorld(loaded={"wan"})
        guard = make_guard(world, "wan")
        first = self.start_ours(world, guard)
        second = submit(guard)[1]["prompt_id"]
        world.direct["busy"] = True
        for _ in range(6):
            guard.poll(); world.sleep(1.0)
        self.assertEqual(guard.counters["preempted"], 2)
        self.assertEqual([p[2] for p in world.posts if p[0] == "delete"], [[second]])
        self.assertEqual([p[2] for p in world.posts if p[0] == "interrupt"], [first])

    def test_nothing_of_ours_running_nothing_happens(self):
        world = FakeWorld(loaded={"ltx"})
        guard = make_guard(world, "ltx")
        world.direct["busy"] = True
        world.enqueue(LTX_GRAPH, 30.0); world.tick(0.0)
        for _ in range(8):
            guard.poll(); world.sleep(1.0)
        self.assertEqual(guard.counters["preempted"], 0)

    def test_can_be_switched_off(self):
        world = FakeWorld(loaded={"wan"})
        guard = make_guard(world, "wan", preempt_after_s=0)
        self.start_ours(world, guard)
        world.direct["busy"] = True
        for _ in range(8):
            guard.poll(); world.sleep(1.0)
        self.assertEqual(guard.counters["preempted"], 0)


class ForeignTest(unittest.TestCase):
    """`foreign`: ComfyUI's queue holds a graph the guard did not forward. hybrid-gate closes the intake on it."""

    def test_graphs_posted_straight_to_comfyui_are_foreign(self):
        world = FakeWorld(loaded={"wan"})
        guard = make_guard(world, "wan")
        doc = guard.poll()
        self.assertEqual((doc["foreign"], doc["foreign_graphs"]), (False, 0))
        world.enqueue(LTX_GRAPH, 5.0); world.enqueue(LTX_GRAPH, 5.0); world.tick(0.0)   # a script, not the direct worker
        doc = guard.poll()
        self.assertEqual((doc["foreign"], doc["foreign_graphs"], doc["direct_busy"]), (True, 2, False))
        world.sleep(6.0)
        self.assertEqual(guard.poll()["foreign_graphs"], 1)
        world.sleep(6.0)
        doc = guard.poll()
        self.assertEqual((doc["foreign"], doc["foreign_graphs"]), (False, 0), "over as soon as the queue is free of them")

    def test_our_own_graphs_are_not_foreign(self):
        world = FakeWorld(loaded={"wan"})
        guard = make_guard(world, "wan")
        first = submit(guard)[1]["prompt_id"]
        second = submit(guard)[1]["prompt_id"]
        world.tick(0.0)
        for _ in range(30):
            doc = guard.poll()
            self.assertEqual((doc["foreign"], doc["foreign_graphs"]), (False, 0))
            world.sleep(1.0)
        self.assertEqual(world.running, None)
        self.assertEqual(guard.ours, set(), "prompt ids that left the queue are forgotten")
        self.assertEqual(guard.ours_since, {})
        self.assertNotEqual(first, second)

    def test_the_direct_workers_graphs_are_foreign_too_and_end_with_them(self):
        world = FakeWorld(loaded={"wan"})
        guard = make_guard(world, "wan")
        world.direct["busy"] = True
        world.enqueue(WAN_GRAPH, 4.0); world.tick(0.0)
        doc = guard.poll()
        self.assertEqual((doc["foreign"], doc["direct_busy"]), (True, True))
        world.sleep(5.0)
        world.direct["busy"] = False
        doc = guard.poll()
        self.assertEqual((doc["foreign"], doc["direct_busy"]), (False, False), "no flag left behind: the gate can resume")

    def test_a_graph_being_forwarded_is_never_taken_for_a_foreign_one(self):
        world = FakeWorld(loaded={"wan"})
        guard = make_guard(world, "wan")
        seen = []
        real = world.call

        def call(method, url, body=None, headers=None, timeout=0):
            out = real(method, url, body, headers, timeout)
            if method == "POST" and url.endswith("/prompt"):
                # ComfyUI has queued the graph; the guard does not know its prompt id yet
                seen.append(guard.poll())
            return out

        guard.call = call
        self.assertEqual(submit(guard)[0], 200)
        self.assertEqual(len(seen), 1)
        self.assertEqual((seen[0]["foreign"], seen[0]["foreign_graphs"]), (False, 0))
        guard.call = real
        self.assertFalse(guard.poll()["foreign"])

    def test_a_poll_that_started_before_the_forward_does_not_forget_the_new_graph(self):
        world = FakeWorld(loaded={"wan"})
        guard = make_guard(world, "wan")
        real = world.call
        state = {"armed": True}

        def call(method, url, body=None, headers=None, timeout=0):
            if state["armed"] and method == "GET" and url.endswith("/queue"):
                state["armed"] = False
                out = real(method, url, body, headers, timeout)   # the queue as it was: empty
                guard.call = real
                self_status = submit(guard)[0]                    # forwarded while the poll holds the old answer
                guard.call = call
                assert self_status == 200
                return out
            return real(method, url, body, headers, timeout)

        guard.call = call
        guard.poll()
        self.assertEqual(len(guard.ours), 1, "the stale queue answer must not drop the graph just forwarded")
        world.tick(0.0)
        self.assertFalse(guard.poll()["foreign"])

    def test_foreign_graphs_end_ownership_of_the_card(self):
        world = FakeWorld()
        guard = make_guard(world, cg.BELIEF_NONE)
        self.assertEqual(submit(guard)[0], 200)
        settle(guard, world, 15)
        guard.poll()
        self.assertTrue(guard.state()["owned"])
        world.enqueue(LTX_GRAPH, 3.0); world.tick(0.0)
        guard.poll()
        self.assertFalse(guard.state()["owned"], "somebody else loaded onto the card")

    def test_unreadable_queue_keeps_the_last_answer_then_counts_as_foreign(self):
        world = FakeWorld(loaded={"wan"})
        guard = make_guard(world, "wan")
        guard.poll()
        real = world.call

        def call(method, url, body=None, headers=None, timeout=0):
            if url.endswith("/queue"):
                raise OSError("timed out")
            return real(method, url, body, headers, timeout)

        guard.call = call
        self.assertFalse(guard.poll()["foreign"])
        self.assertFalse(guard.poll()["foreign"], "one slow answer does not close the gate")
        doc = guard.poll()
        self.assertEqual((doc["foreign"], doc["foreign_graphs"]), (True, None), "a ComfyUI that does not answer is not free")
        guard.call = real
        doc = guard.poll()
        self.assertEqual((doc["foreign"], doc["foreign_graphs"]), (False, 0))
        never = make_guard(world, "wan", foreign_unreadable_polls=0)
        never.call = call
        for _ in range(6):
            self.assertFalse(never.poll()["foreign"])

    def test_a_foreign_graph_behind_ours_does_not_stop_ours(self):
        world = FakeWorld(loaded={"wan"})
        guard = make_guard(world, "wan")
        status, doc = submit(guard)
        world.pending[-1][2] = 30.0
        world.tick(0.0)
        world.enqueue(LTX_GRAPH, 5.0)        # posted straight to ComfyUI while ours runs; the direct worker is idle
        for _ in range(12):
            self.assertTrue(guard.poll()["foreign"])
            world.sleep(1.0)
        self.assertEqual(guard.counters["preempted"], 0)
        self.assertEqual([p for p in world.posts if p[0] in ("interrupt", "delete")], [])
        self.assertEqual(world.running[0], doc["prompt_id"], "ours runs to its end; the foreign graph is next")


def traced(conf, base=None):
    """A graph as ivcw submits it: the production graph plus trace nodes naming one configuration file."""
    graph = dict(base or WAN_GRAPH)
    for expert in ("high", "low"):
        graph[f"ivc_{expert}"] = {"class_type": "IVCTrace", "inputs": {"model": ["1", 0], "conf": conf, "expert": expert}}
    return graph


GEN_GRAPH = traced("/work/conf-gen.json")        # an order (trace mode "record")
VER_GRAPH = traced("/verify/conf-ver.json")      # a reference Verifier's replay (trace mode "replay")
TRACE_MODES = {"/work/conf-gen.json": "record", "/verify/conf-ver.json": "replay", "/work/conf-odd.json": "reuse"}


class SameFamilyTest(unittest.TestCase):
    """preempt_same_family (step 6): a running generation graph of ours gives way to a direct job of its own family."""

    def guard(self, world, **over):
        cfg = dict(cg.DEFAULTS)
        cfg.update({"comfy_url": COMFY, "direct_worker": {"healthz_url": HEALTHZ},
                    "swap_log": {"type": "file", "path": "/x"}, "preempt_same_family": True})
        cfg.update(over)
        return cg.Guard(cfg, call=world.call, belief=lambda: "wan", now=world.now, sleep=world.sleep,
                        trace_mode=TRACE_MODES.get)

    def start(self, world, guard, graph, seconds=60.0):
        status, doc = submit(guard, graph)
        self.assertEqual(status, 200)
        world.pending[-1][2] = seconds
        world.tick(0.0)
        return doc["prompt_id"]

    def direct_job(self, world, seconds=20.0):
        world.direct["busy"] = True
        return world.enqueue(WAN_GRAPH, seconds)   # the direct worker's own graph, straight into ComfyUI

    def polls(self, world, guard, n):
        for _ in range(n):
            guard.poll(); world.sleep(1.0)

    def stops(self, world):
        return [p for p in world.posts if p[0] in ("interrupt", "delete")]

    def test_off_by_default_and_the_direct_job_queues_behind_ours(self):
        self.assertIs(cg.DEFAULTS["preempt_same_family"], False)
        world = FakeWorld(loaded={"wan"})
        guard = self.guard(world, preempt_same_family=False)
        self.start(world, guard, GEN_GRAPH)
        self.direct_job(world)
        self.polls(world, guard, 12)
        self.assertEqual(self.stops(world), [])
        self.assertEqual(guard.kinds, {}, "no trace file is read while the switch is off")
        self.assertIs(guard.state()["preempt_same_family"], False)
        # and a generation graph is still queued behind a direct job of its family
        self.assertEqual(submit(guard, GEN_GRAPH)[0], 200)

    def test_running_generation_gives_way_after_preempt_after_s(self):
        world = FakeWorld(loaded={"wan"})
        guard = self.guard(world)
        ours = self.start(world, guard, GEN_GRAPH)
        self.polls(world, guard, 2)
        direct = self.direct_job(world)
        self.polls(world, guard, 4)
        self.assertEqual(self.stops(world), [], "not before preempt_after_s")
        self.polls(world, guard, 2)
        self.assertEqual([(p[0], p[2]) for p in self.stops(world)], [("interrupt", ours)], "interrupted, nothing withdrawn")
        self.assertEqual(world.running[0], direct, "the direct job runs next")
        self.assertEqual((guard.counters["preempted"], guard.counters["preempted_same_family"]), (1, 1))
        self.assertLess(world.t - 1000.0, 12.0)
        self.polls(world, guard, 8)
        self.assertEqual(guard.counters["preempted"], 1, "once")
        self.assertIs(guard.state()["preempt_same_family"], True)

    def test_verification_is_never_interrupted(self):
        world = FakeWorld(loaded={"wan"})
        guard = self.guard(world)
        ours = self.start(world, guard, VER_GRAPH, 40.0)
        self.direct_job(world)
        self.polls(world, guard, 15)
        self.assertEqual(self.stops(world), [])
        self.assertEqual(world.running[0], ours, "the replay runs to its end; the direct job is next, as before")
        self.assertEqual(guard.counters["preempted"], 0)

    def test_a_graph_of_unknown_kind_is_never_interrupted(self):
        for graph in (WAN_GRAPH, traced("/work/conf-odd.json"), traced("/work/unreadable.json")):
            world = FakeWorld(loaded={"wan"})
            guard = self.guard(world)
            self.start(world, guard, graph)
            self.direct_job(world)
            self.polls(world, guard, 12)
            self.assertEqual(self.stops(world), [])

    def test_a_script_graph_while_the_direct_worker_is_idle_changes_nothing(self):
        world = FakeWorld(loaded={"wan"})
        guard = self.guard(world)
        self.start(world, guard, GEN_GRAPH)
        world.enqueue(WAN_GRAPH, 5.0)        # posted straight to ComfyUI; /healthz of the direct worker says idle
        for _ in range(12):
            self.assertTrue(guard.poll()["foreign"]); world.sleep(1.0)
        self.assertEqual(self.stops(world), [])

    def test_a_direct_job_behind_other_direct_jobs_changes_nothing(self):
        world = FakeWorld(loaded={"wan"})
        guard = self.guard(world)
        self.direct_job(world, 30.0); world.tick(0.0)     # a direct graph is running
        self.assertEqual(submit(guard, VER_GRAPH)[0], 200)  # a replay of ours queued behind it
        world.enqueue(WAN_GRAPH, 30.0)                      # a second graph that is not ours, behind the replay
        self.polls(world, guard, 12)
        self.assertEqual(self.stops(world), [], "nothing of ours is running")

    def test_queued_generation_is_not_withdrawn_and_gives_way_when_it_starts(self):
        world = FakeWorld(loaded={"wan"})
        guard = self.guard(world)
        replay = self.start(world, guard, VER_GRAPH, 8.0)
        order = submit(guard, GEN_GRAPH)[1]["prompt_id"]   # accepted while the replay runs: pending, ahead of the direct job
        world.pending[-1][2] = 60.0
        direct = self.direct_job(world)
        self.polls(world, guard, 7)
        self.assertEqual(self.stops(world), [], "the replay is left alone and the queued order is not withdrawn")
        self.assertEqual(world.running[0], replay)
        self.polls(world, guard, 3)                          # the replay ended, the order started
        self.assertEqual([(p[0], p[2]) for p in self.stops(world)], [("interrupt", order)])
        started = [p[1] for p in world.posts if p[0] == "interrupt"][0]
        self.assertLessEqual(started - 1008.0, 1.5, "interrupted as soon as it starts: the direct job waited long enough")
        self.assertEqual(world.running[0], direct)

    def test_generation_is_held_back_while_the_direct_worker_is_busy(self):
        world = FakeWorld(loaded={"wan"})
        guard = self.guard(world)
        self.direct_job(world, 100.0); world.tick(0.0)
        status, doc = submit(guard, GEN_GRAPH)
        self.assertEqual(status, 503)
        self.assertIn("direct jobs first", doc["error"]["message"])
        self.assertEqual([p for p in world.posts if p[0] == "prompt"], [])
        self.assertEqual(guard.counters["refused"], 1)
        # a Verifier's replay keeps first in, first out: its seat has a deadline
        self.assertEqual(submit(guard, VER_GRAPH)[0], 200)
        self.assertEqual(len(world.pending), 1)

    def test_held_generation_goes_through_once_the_direct_worker_is_idle(self):
        world = FakeWorld(loaded={"wan"})
        guard = self.guard(world)
        self.direct_job(world, 10.0); world.tick(0.0)
        world.script[world.t + 12.0] = lambda: world.direct.update(busy=False)
        status, _ = submit(guard, GEN_GRAPH)
        self.assertEqual(status, 200)
        self.assertGreaterEqual(world.t - 1000.0, 12.0)
        self.assertEqual(guard.counters["refused"], 0)

    def test_one_order_is_interrupted_once_per_direct_burst(self):
        world = FakeWorld(loaded={"wan"})
        guard = self.guard(world)
        self.start(world, guard, GEN_GRAPH)
        self.direct_job(world, 10.0)                       # first direct job of a burst of three
        self.polls(world, guard, 6)
        self.assertEqual(guard.counters["preempted_same_family"], 1)
        # the direct worker hands ComfyUI one graph at a time and stays busy in between
        world.script[world.t + 11.0] = lambda: world.enqueue(WAN_GRAPH, 10.0)
        world.script[world.t + 22.0] = lambda: world.enqueue(WAN_GRAPH, 10.0)
        world.script[world.t + 33.0] = lambda: world.direct.update(busy=False)
        t0 = world.t
        status, _ = submit(guard, GEN_GRAPH)               # cortexd's retry of the interrupted order
        self.assertEqual(status, 200)
        self.assertGreaterEqual(world.t - t0, 33.0, "held until the burst is over, not slipped in between two direct jobs")
        self.polls(world, guard, 8)
        self.assertEqual(guard.counters["preempted_same_family"], 1)
        self.assertEqual(len([p for p in world.posts if p[0] == "interrupt"]), 1)

    def test_a_replay_is_forwarded_at_once_while_a_generation_is_held_back(self):
        # the held-back graph must not wait with the submit lock in its hand: a Verifier seat has a deadline
        world = FakeWorld(loaded={"wan"})
        guard = self.guard(world)
        self.direct_job(world, 100.0); world.tick(0.0)
        seen = {}

        def replay_arrives():
            seen["locked"] = guard.prompt_lock.locked()
            if not seen["locked"]:              # (with the lock held this call would never return)
                seen["at"] = world.t
                seen["status"] = submit(guard, VER_GRAPH)[0]
                seen["done"] = world.t
        world.script[world.t + 5.0] = replay_arrives
        t0 = world.t
        status, _ = submit(guard, GEN_GRAPH)
        self.assertEqual(status, 503)
        self.assertGreaterEqual(world.t - t0, 45.0, "the generation waited its whole budget")
        self.assertIs(seen["locked"], False, "nobody holds the submit lock while a graph is only held back")
        self.assertEqual(seen["status"], 200)
        self.assertEqual((seen["at"] - t0, seen["done"] - seen["at"]), (5.0, 0.0), "forwarded the moment it arrived")
        self.assertEqual([p[1] - t0 for p in world.posts if p[0] == "prompt"], [5.0])

    def test_a_replay_is_not_blocked_by_a_held_generation_on_real_threads(self):
        calls = []
        lock = threading.Lock()

        def call(method, url, body=None, headers=None, timeout=0):
            with lock:
                calls.append((method, url))
            if url == HEALTHZ:
                return 200, {}, json.dumps({"busy": True, "queue_depth": 0}).encode()
            if url.endswith("/queue"):
                return 200, {}, json.dumps({"queue_running": [[0, "direct", WAN_GRAPH]], "queue_pending": []}).encode()
            if url.endswith("/prompt"):
                return 200, {}, json.dumps({"prompt_id": "v1"}).encode()
            return 200, {}, json.dumps({"devices": [{"vram_free": 0}]}).encode()
        cfg = dict(cg.DEFAULTS)
        cfg.update({"comfy_url": COMFY, "direct_worker": {"healthz_url": HEALTHZ}, "swap_log": {"type": "file", "path": "/x"},
                    "preempt_same_family": True, "submit_budget_s": 3.0})
        guard = cg.Guard(cfg, call=call, belief=lambda: "wan", trace_mode=TRACE_MODES.get)
        held = {}
        th = threading.Thread(target=lambda: held.update(status=guard.submit(
            json.dumps({"prompt": GEN_GRAPH}).encode(), {})[0]), name="held-generation")
        th.start()
        try:
            deadline = time.time() + 2.0
            while not any(u == HEALTHZ for _, u in calls) and time.time() < deadline:
                time.sleep(0.01)                # the generation is in its wait
            t0 = time.time()
            status, _, _ = guard.submit(json.dumps({"prompt": VER_GRAPH}).encode(), {})
            took = time.time() - t0
        finally:
            th.join(timeout=10)
        self.assertEqual(status, 200)
        self.assertLess(took, 1.0, "the replay did not wait for the held-back generation (3 s budget)")
        self.assertEqual(held["status"], 503)

    def test_direct_job_arriving_between_the_wait_and_the_lock_sends_the_generation_back_to_wait(self):
        world = FakeWorld(loaded={"wan"})
        guard = self.guard(world)
        answers = [False, True, True, True, False, False]     # outside: idle; under the lock: busy; outside: busy, busy, idle
        asked, slept_locked = [], []

        def direct_is_busy():
            asked.append(guard.prompt_lock.locked())
            return answers.pop(0) if answers else False
        guard.direct_is_busy = direct_is_busy
        real_sleep = guard.sleep
        guard.sleep = lambda s: (slept_locked.append(guard.prompt_lock.locked()), real_sleep(s))
        status, _ = submit(guard, GEN_GRAPH)
        self.assertEqual(status, 200)
        self.assertEqual(asked, [False, True, False, False, False, True], "asked again under the lock before forwarding")
        self.assertEqual(slept_locked, [False, False, False], "every wait for the direct worker is made without the "
                                                              "lock, one of them after the lock was let go")
        self.assertEqual(len([p for p in world.posts if p[0] == "prompt"]), 1)

    def test_idle_outside_the_lock_and_busy_under_it_every_time_ends_at_the_budget_without_spinning(self):
        # The direct worker's /healthz reads idle whenever the generation waits and busy whenever it holds the
        # lock. Without a deadline check and a sleep on that path the guard went round for ever, with no pause.
        world = FakeWorld(loaded={"wan"})
        guard = self.guard(world)
        asked, slept = [], []

        def direct_is_busy():
            asked.append(world.t)
            if len(asked) > 2000:
                raise AssertionError("busy loop: /healthz asked 2000 times")
            return guard.prompt_lock.locked()
        guard.direct_is_busy = direct_is_busy
        real_sleep = guard.sleep
        guard.sleep = lambda s: (slept.append((s, guard.prompt_lock.locked())), real_sleep(s))
        t0 = world.t
        status, doc = submit(guard, GEN_GRAPH)
        self.assertEqual(status, 503)
        self.assertIn("direct worker busy", doc["error"]["message"])
        self.assertEqual(world.t - t0, 45.0, "refused when submit_budget_s is spent, not later")
        self.assertEqual(len(slept), 90, "one sleep of the polling interval per turn")
        self.assertEqual(set(slept), {(cg.HELD_BACK_POLL_S, False)}, "and never under the lock")
        self.assertLessEqual(len(asked), 2 * len(slept) + 2, "/healthz asked at most twice per turn")
        self.assertEqual([p for p in world.posts if p[0] == "prompt"], [], "nothing was forwarded")
        self.assertFalse(guard.prompt_lock.locked())

    def test_switch_off_keeps_the_budget_from_the_moment_the_lock_is_held(self):
        world = FakeWorld(loaded={"ltx"})
        guard = self.guard(world, preempt_same_family=False)
        world.direct["busy"] = True          # another family or swapping: nothing of ours' family in the queue
        t0 = world.t
        status, doc = submit(guard, GEN_GRAPH)
        self.assertEqual(status, 503)
        self.assertIn("another family", doc["error"]["message"])
        self.assertEqual(world.t - t0, 45.0)

    def test_preempt_after_s_zero_switches_it_off_too(self):
        world = FakeWorld(loaded={"wan"})
        guard = self.guard(world, preempt_after_s=0)
        self.start(world, guard, GEN_GRAPH)
        self.direct_job(world)
        self.polls(world, guard, 12)
        self.assertEqual(self.stops(world), [])

    def test_a_direct_job_waiting_for_memory_still_stops_every_graph_of_ours(self):
        # step 5 is unchanged by the switch: a direct job of another family would fail, so a replay stops too
        world = FakeWorld(loaded={"wan"})
        guard = self.guard(world)
        replay = self.start(world, guard, VER_GRAPH)
        world.direct["busy"] = True
        world.flag = True
        self.polls(world, guard, 6)
        self.assertEqual([(p[0], p[2]) for p in self.stops(world)], [("interrupt", replay)])
        self.assertEqual((guard.counters["preempted"], guard.counters["preempted_same_family"]), (1, 0))

    def test_graph_kind(self):
        guard = self.guard(FakeWorld())
        kind = lambda graph: guard.graph_kind(json.dumps({"prompt": graph}).encode())
        self.assertEqual(kind(GEN_GRAPH), cg.KIND_GENERATION)
        self.assertEqual(kind(VER_GRAPH), cg.KIND_VERIFICATION)
        self.assertEqual(kind(traced("/work/conf-odd.json")), cg.KIND_UNKNOWN, "a mode that is neither")
        self.assertEqual(kind(traced("/work/unreadable.json")), cg.KIND_UNKNOWN)
        self.assertEqual(kind(WAN_GRAPH), cg.KIND_UNKNOWN, "no trace node")
        two = dict(GEN_GRAPH, ivc_low={"class_type": "IVCTrace", "inputs": {"conf": "/verify/conf-ver.json"}})
        self.assertEqual(kind(two), cg.KIND_UNKNOWN, "two configuration files")
        self.assertEqual(kind(dict(GEN_GRAPH, ivc_low={"class_type": "IVCTrace", "inputs": {}})), cg.KIND_UNKNOWN)
        self.assertEqual(guard.graph_kind(b"not json"), cg.KIND_UNKNOWN)
        self.assertEqual(guard.graph_kind(b"[1]"), cg.KIND_UNKNOWN)

    def test_read_trace_mode(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "conf.json")
            json.dump({"mode": "record", "dir": "/x"}, open(path, "w"))
            self.assertEqual(cg.read_trace_mode(path), "record")
            json.dump({"mode": 3}, open(path, "w"))
            self.assertIsNone(cg.read_trace_mode(path))
            open(path, "w").write("[]")
            self.assertIsNone(cg.read_trace_mode(path))
            open(path, "w").write("{")
            self.assertIsNone(cg.read_trace_mode(path))
            self.assertIsNone(cg.read_trace_mode(os.path.join(d, "missing.json")))

    def test_forgotten_graphs_drop_their_kind(self):
        world = FakeWorld(loaded={"wan"})
        guard = self.guard(world)
        pid = self.start(world, guard, GEN_GRAPH, 3.0)
        self.assertEqual(guard.kinds, {pid: cg.KIND_GENERATION})
        self.polls(world, guard, 5)
        self.assertEqual(guard.kinds, {})


def ivcw_history_poll(history, pid):
    """What ivcw's Comfy.run does with one answer to GET /history/<pid> (imgvid-check ivcw/comfy.py): None while
    there is no entry, the entry when the graph completed, ComfyError (a RuntimeError) when it failed."""
    h = history.get(pid)
    if h:
        st = h.get("status", {})
        if st.get("status_str") == "error":
            msgs = [m[1] for m in st.get("messages", []) if isinstance(m, list) and m[0] == "execution_error"]
            detail = "; ".join(f"{d.get('node_type')}:{d.get('exception_type')}:{str(d.get('exception_message'))[:200]}"
                               for d in msgs)
            raise RuntimeError(f"execution error: {detail}")
        if st.get("completed"):
            return h
    return None


class WithdrawnTest(unittest.TestCase):
    """A graph of ours that step 5 deleted from ComfyUI's queue: its submitter is told, and an interrupt that names
    no graph never stops one that is not ours."""

    def withdraw_one(self):
        world = FakeWorld(loaded={"wan"})
        guard = make_guard(world, "wan")
        first = submit(guard)[1]["prompt_id"]
        world.pending[-1][2] = 60.0
        world.tick(0.0)
        second = submit(guard)[1]["prompt_id"]
        world.direct["busy"] = True          # a direct job of another family waits for memory
        for _ in range(6):
            guard.poll(); world.sleep(1.0)
        self.assertEqual([p[2] for p in world.posts if p[0] == "delete"], [[second]])
        return world, guard, first, second

    EMPTY = (200, {"Content-Type": "application/json"}, b"{}")   # ComfyUI's history of a graph that never ran

    def test_the_submitter_of_a_withdrawn_graph_is_told_at_its_next_poll(self):
        world, guard, first, second = self.withdraw_one()
        self.assertEqual(set(guard.withdrawn), {second}, "only the graph deleted from the queue; the interrupted one "
                                                         "has ComfyUI's own history entry")
        self.assertIsNone(ivcw_history_poll({}, second), "ComfyUI's own answer: no entry, ever (ivcw would wait 1800 s)")
        status, _, answer = guard.withdrawn_history(second, lambda: self.EMPTY)
        self.assertEqual(status, 200)
        with self.assertRaises(RuntimeError) as failed:
            ivcw_history_poll(json.loads(answer), second)
        self.assertEqual(str(failed.exception), "execution error: comfy-guard:withdrawn:" + cg.WITHDRAWN_REASON)
        self.assertEqual(guard.withdrawn_history(first, lambda: self.EMPTY), self.EMPTY, "not withdrawn: ComfyUI's answer")
        self.assertEqual(guard.withdrawn_history("p99", lambda: self.EMPTY), self.EMPTY)

    def test_comfyuis_answer_stands_while_it_knows_the_graph(self):
        world, guard, first, second = self.withdraw_one()
        world.pending.append([second, WAN_GRAPH, 10.0])      # the delete came too late: ComfyUI still has it queued
        self.assertEqual(guard.withdrawn_history(second, lambda: self.EMPTY), self.EMPTY)
        world.pending.clear()
        real = (200, {}, json.dumps({second: {"status": {"status_str": "success", "completed": True}}}).encode())
        self.assertEqual(guard.withdrawn_history(second, lambda: real), real, "it ran after all: ComfyUI's entry")
        self.assertEqual(guard.withdrawn, {}, "and the graph is no longer taken for withdrawn")

    def test_a_graph_that_finishes_between_the_two_reads_is_not_reported_as_failed(self):
        # The delete came too late and the graph runs. It completes right after the guard's first request to
        # ComfyUI, whichever that is: the queue must be read first, so that the history read after it has the entry.
        world, guard, first, second = self.withdraw_one()
        world.running = [second, WAN_GRAPH, 10.0]
        done = (200, {}, json.dumps({second: {"status": {"status_str": "success", "completed": True}}}).encode())
        state = {"finished": False}
        order = []
        real_call = world.call

        def finish():
            if not state["finished"]:
                state["finished"] = True
                world.running = None             # out of the queue, into the history

        def call(method, url, body=None, headers=None, timeout=0):
            if url.endswith("/queue"):
                order.append("queue")
                answer = real_call(method, url, body, headers, timeout)
                finish()
                return answer
            return real_call(method, url, body, headers, timeout)

        def fetch():
            order.append("history")
            answer = done if state["finished"] else self.EMPTY
            finish()
            return answer
        guard.call = call
        status, _, answer = guard.withdrawn_history(second, fetch)
        self.assertEqual(order, ["queue", "history"])
        self.assertEqual((status, answer), (200, done[2]), "ComfyUI's entry of the completed graph, not a failure")
        self.assertEqual(ivcw_history_poll(json.loads(answer), second)["status"]["completed"], True)

    def test_unreadable_queue_or_history_passes_comfyuis_answer_on(self):
        world, guard, first, second = self.withdraw_one()
        real_call = world.call

        def call(method, url, body=None, headers=None, timeout=0):
            if url.endswith("/queue"):
                raise OSError("down")
            return real_call(method, url, body, headers, timeout)
        guard.call = call
        self.assertEqual(guard.withdrawn_history(second, lambda: self.EMPTY), self.EMPTY)
        guard.call = real_call
        garbled = (200, {}, b"not json")
        self.assertEqual(guard.withdrawn_history(second, lambda: garbled), garbled)
        status, _, answer = guard.withdrawn_history(second, lambda: (500, {}, b"boom"))
        self.assertEqual(json.loads(answer)[second]["status"]["status_str"], "error", "no entry and not queued: told")

    def test_withdrawn_graphs_are_forgotten_after_an_hour(self):
        world, guard, first, second = self.withdraw_one()
        world.direct["busy"] = False
        guard.poll()
        world.t += cg.WITHDRAWN_KEEP_S + 1
        third = submit(guard)[1]["prompt_id"]
        world.pending[-1][2] = 60.0
        world.tick(0.0)
        fourth = submit(guard)[1]["prompt_id"]
        world.direct["busy"] = True
        for _ in range(6):
            guard.poll(); world.sleep(1.0)
        self.assertEqual(set(guard.withdrawn), {fourth})

    def test_interrupt_without_prompt_id_is_narrowed_to_our_running_graph(self):
        world = FakeWorld(loaded={"wan"})
        guard = make_guard(world, "wan")
        ours = submit(guard)[1]["prompt_id"]
        world.pending[-1][2] = 60.0
        world.tick(0.0)
        for body in (b"", b"{}", b"not json", b"[]", b'{"prompt_id": ""}'):
            world.posts.clear()
            status, _, answer = guard.scoped_interrupt(body)
            self.assertEqual((status, json.loads(answer)), (200, {"comfy_guard_interrupted": [ours]}))
            self.assertEqual([(p[0], p[2]) for p in world.posts], [("interrupt", ours)])
            world.running = [ours, WAN_GRAPH, 60.0]      # the fake stopped it; run it again for the next form

    def test_interrupt_without_prompt_id_does_not_stop_a_graph_that_is_not_ours(self):
        world = FakeWorld(loaded={"wan"})
        guard = make_guard(world, "wan")
        direct = world.enqueue(WAN_GRAPH, 60.0)
        world.tick(0.0)
        submit(guard)                                    # ours is queued behind the direct job
        status, _, answer = guard.scoped_interrupt(b"")
        self.assertEqual((status, json.loads(answer)), (200, {"comfy_guard_interrupted": []}))
        self.assertEqual([p for p in world.posts if p[0] == "interrupt"], [])
        self.assertEqual(world.running[0], direct)

    def test_interrupt_that_names_its_graph_is_comfyuis_to_judge(self):
        guard = make_guard(FakeWorld(), "wan")
        self.assertIsNone(guard.scoped_interrupt(b'{"prompt_id": "p7"}'))

    def test_interrupt_without_prompt_id_is_dropped_when_the_queue_is_unreadable(self):
        world = FakeWorld(loaded={"wan"})
        guard = make_guard(world, "wan")

        def call(method, url, body=None, headers=None, timeout=0):
            if url.endswith("/queue"):
                raise OSError("down")
            return world.call(method, url, body, headers, timeout)
        guard.call = call
        status, _, answer = guard.scoped_interrupt(b"")
        self.assertEqual((status, json.loads(answer)), (200, {"comfy_guard_interrupted": []}))
        self.assertEqual(world.posts, [])


class HoldTest(unittest.TestCase):
    def test_hold_while_another_family_was_used_recently(self):
        world = FakeWorld(loaded={"ltx"})
        guard = make_guard(world, "ltx", hold_s=600)
        self.assertTrue(guard.poll()["hold"], "starts as if the direct worker had just been busy")
        world.t += 601
        self.assertFalse(guard.poll()["hold"])
        world.direct["busy"] = True
        self.assertTrue(guard.poll()["hold"])
        world.direct["busy"] = False
        world.t += 300
        self.assertTrue(guard.poll()["hold"])

    def test_no_hold_for_our_family_or_a_fresh_worker(self):
        for belief in ("wan", cg.BELIEF_NONE):
            guard = make_guard(FakeWorld(), belief)
            self.assertFalse(guard.poll()["hold"], belief)
        self.assertTrue(make_guard(FakeWorld(), cg.BELIEF_UNKNOWN).poll()["hold"])

    def test_unreadable_healthz_counts_as_activity(self):
        world = FakeWorld()
        guard = make_guard(world, "ltx", hold_s=10)
        world.t += 100
        guard.call = lambda *a, **k: (_ for _ in ()).throw(OSError("down"))
        doc = guard.poll()
        self.assertTrue(doc["hold"])
        self.assertTrue(doc["direct_busy"])


JSON_SWAP = ('{"event": "comfy_model_swap", "previous": "wan", "to": "ltx", "wait_ms": 2014, "vram_free_mib": 81021, '
             '"level": "info", "ts": "2026-12-17T09:30:48Z"}')


class BeliefTest(unittest.TestCase):
    def test_parse_swap_line(self):
        self.assertEqual(cg.parse_swap_line(JSON_SWAP), "ltx")
        self.assertEqual(cg.parse_swap_line("Dec 17 host uvicorn[1]: " + JSON_SWAP), "ltx")
        self.assertEqual(cg.parse_swap_line("2026-12-17 [info] comfy_model_swap previous=ltx to=wan wait_ms=8045"), "wan")
        self.assertIsNone(cg.parse_swap_line('{"event": "video_generated", "model": "lightricks/ltx-2.5"}'))
        self.assertIsNone(cg.parse_swap_line('{"event": "comfy_swap_failed", "to": "ltx"}'))

    def test_last_swap_wins_and_a_restart_forgets(self):
        to_wan = JSON_SWAP.replace('"to": "ltx"', '"to": "wan"')
        self.assertEqual(cg.belief_from_lines([]), cg.BELIEF_NONE)
        self.assertEqual(cg.belief_from_lines([JSON_SWAP, "x", to_wan]), "wan")
        self.assertEqual(cg.belief_from_lines([to_wan, JSON_SWAP]), "ltx")
        marker = "INFO:     Application startup complete."
        self.assertEqual(cg.belief_from_lines([JSON_SWAP, marker], marker), cg.BELIEF_NONE)
        self.assertEqual(cg.belief_from_lines([JSON_SWAP, marker, to_wan], marker), "wan")

    def test_file_source(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "worker.log")
            cfg = {"type": "file", "path": path}
            self.assertEqual(cg.belief_from_file(cfg), cg.BELIEF_UNKNOWN, "no log, no knowledge")
            with open(path, "w") as fh:
                fh.write("INFO:     Application startup complete.\n")
            self.assertEqual(cg.belief_from_file(cfg), cg.BELIEF_NONE)
            with open(path, "a") as fh:
                fh.write(JSON_SWAP + "\n")
            self.assertEqual(cg.belief_from_file(cfg), "ltx")
            with open(path, "a") as fh:
                fh.write("INFO:     Application startup complete.\n")
            self.assertEqual(cg.belief_from_file(cfg), cg.BELIEF_NONE)

    def test_journal_source(self):
        cfg = {"type": "journal", "unit": "video-worker"}

        def runner(pid, first, swaps, rc=0):
            def run(cmd):
                if cmd[0] == "systemctl":
                    return pid + "\n"
                self.assertIn(f"_PID={pid}", cmd)
                if "-g" not in cmd:
                    return first
                self.assertEqual(cmd[cmd.index("-n") + 1], "1", "one match only: the order of several is not portable")
                if rc:
                    raise subprocess.CalledProcessError(rc, cmd, output="")
                return swaps
            return run
        self.assertEqual(cg.belief_from_journal(cfg, runner("4242", "started\n", JSON_SWAP + "\n")), "ltx")
        self.assertEqual(cg.belief_from_journal(cfg, runner("4242", "started\n", "", rc=1)), cg.BELIEF_NONE,
                         "the worker started and has not swapped yet")
        self.assertEqual(cg.belief_from_journal(cfg, runner("0", "", "")), cg.BELIEF_NONE, "no direct worker running")
        self.assertEqual(cg.belief_from_journal(cfg, runner("4242", "", JSON_SWAP)), cg.BELIEF_UNKNOWN,
                         "journal not readable")
        self.assertEqual(cg.belief_from_journal(cfg, runner("4242", "started\n", "", rc=2)), cg.BELIEF_UNKNOWN)
        self.assertEqual(cg.belief_from_journal(cfg, runner("", "", "")), cg.BELIEF_UNKNOWN)

        def boom(cmd):
            raise FileNotFoundError("systemctl")
        self.assertEqual(cg.belief_from_journal(cfg, boom), cg.BELIEF_UNKNOWN)


class ConfigTest(unittest.TestCase):
    def test_shipped_example_loads(self):
        here = os.path.dirname(os.path.abspath(__file__))
        cfg = cg.load_config(os.path.join(here, "comfy-guard.video.example.json"))
        self.assertEqual(cfg["resident_family"], "wan")
        self.assertLess(cfg["submit_budget_s"], 60, "ivcw gives POST /prompt 60 s")
        self.assertIs(cfg["preempt_same_family"], False, "the shipped example keeps today's behaviour")

    def test_rejects_incomplete_config(self):
        with tempfile.TemporaryDirectory() as d:
            def load(doc):
                path = os.path.join(d, "c.json")
                json.dump(doc, open(path, "w"))
                return cg.load_config(path)
            good = {"direct_worker": {"healthz_url": HEALTHZ}, "swap_log": {"type": "journal", "unit": "video-worker"}}
            self.assertEqual(load(good)["free_floor_mib"], 72000)
            for bad in ({"swap_log": {"type": "journal", "unit": "u"}},
                        {"direct_worker": {"healthz_url": HEALTHZ}},
                        {"direct_worker": {"healthz_url": HEALTHZ}, "swap_log": {"type": "journal"}},
                        {"direct_worker": {"healthz_url": HEALTHZ}, "swap_log": {"type": "file"}},
                        dict(good, free_floor_mib=0)):
                with self.assertRaises(SystemExit):
                    load(bad)


class ProxyTest(unittest.TestCase):
    """The real proxy against a real (fake) ComfyUI over loopback."""

    def setUp(self):
        seen = self.seen = []
        test = self
        self.queue_doc = {"queue_running": [], "queue_pending": []}

        class Comfy(BaseHTTPRequestHandler):
            def log_message(self, *a):
                return

            def _do(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                seen.append((self.command, self.path, body, self.headers.get("Content-Type")))
                path = self.path.split("?")[0]
                if path == "/system_stats":
                    out, code = json.dumps({"devices": [{"vram_free": 81000 * 1024 * 1024}]}).encode(), 200
                elif path == "/queue":
                    out, code = json.dumps(test.queue_doc).encode(), 200
                elif path == "/prompt":
                    out, code = b'{"prompt_id": "abc", "number": 7}', 200
                elif path == "/missing":
                    out, code = b'{"error": "nope"}', 404
                else:
                    out, code = json.dumps({"echo": self.path, "len": len(body)}).encode(), 200
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
            do_GET = do_POST = do_DELETE = _do

        self.comfy = ThreadingHTTPServer(("127.0.0.1", 0), Comfy)
        threading.Thread(target=self.comfy.serve_forever, daemon=True).start()
        cfg = dict(cg.DEFAULTS)
        cfg.update({"comfy_url": f"http://127.0.0.1:{self.comfy.server_address[1]}",
                    "direct_worker": {"healthz_url": f"http://127.0.0.1:{self.comfy.server_address[1]}/healthz"},
                    "swap_log": {"type": "file", "path": "/nonexistent"}})
        self.guard = cg.Guard(cfg, belief=lambda: "wan")
        self.proxy = ThreadingHTTPServer(("127.0.0.1", 0), cg.make_handler(self.guard))
        threading.Thread(target=self.proxy.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.proxy.server_address[1]}"

    def tearDown(self):
        self.proxy.shutdown()
        self.comfy.shutdown()

    def req(self, method, path, body=None, ctype=None):
        r = urllib.request.Request(self.base + path, data=body, method=method,
                                   headers={"Content-Type": ctype} if ctype else {})
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def test_everything_but_prompt_passes_through_untouched(self):
        self.assertEqual(self.req("GET", "/history/abc?max_items=3"),
                         (200, json.dumps({"echo": "/history/abc?max_items=3", "len": 0}).encode()))
        blob = os.urandom(70000)
        status, body = self.req("POST", "/upload/image", blob, "multipart/form-data; boundary=xyz")
        self.assertEqual((status, json.loads(body)["len"]), (200, 70000))
        self.assertEqual(self.seen[-1][2], blob)
        self.assertEqual(self.seen[-1][3], "multipart/form-data; boundary=xyz")
        self.assertEqual(self.req("GET", "/missing")[0], 404)
        self.assertEqual(self.req("POST", "/free", b'{"unload_models": true}', "application/json")[0], 200)

    def test_prompt_is_forwarded_byte_for_byte(self):
        graph = json.dumps({"prompt": WAN_GRAPH, "client_id": "ivcw/x"}).encode()
        status, body = self.req("POST", "/prompt", graph, "application/json")
        self.assertEqual((status, json.loads(body)), (200, {"prompt_id": "abc", "number": 7}))
        sent = [s for s in self.seen if s[1] == "/prompt"]
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0][2], graph)

    def test_state_endpoint(self):
        self.guard.poll()
        status, body = self.req("GET", "/guard/state")
        doc = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual((doc["belief"], doc["hold"]), ("wan", False))
        self.assertIn("updated", doc)
        self.assertIs(doc["foreign"], False)
        self.assertIn("foreign_graphs", doc)

    def test_history_of_a_withdrawn_graph_is_answered_as_failed(self):
        self.guard.withdrawn["gone"] = self.guard.now()
        status, body = self.req("GET", "/history/gone")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["gone"]["status"]["status_str"], "error")
        with self.assertRaises(RuntimeError) as failed:
            ivcw_history_poll(json.loads(body), "gone")
        self.assertIn("comfy-guard:withdrawn:", str(failed.exception))
        # any other graph's history is ComfyUI's own answer
        self.assertEqual(self.req("GET", "/history/abc"), (200, json.dumps({"echo": "/history/abc", "len": 0}).encode()))
        # and so is the withdrawn one's while ComfyUI still lists it (the delete came too late)
        self.queue_doc = {"queue_running": [[0, "gone", WAN_GRAPH]], "queue_pending": []}
        self.assertEqual(self.req("GET", "/history/gone"), (200, json.dumps({"echo": "/history/gone", "len": 0}).encode()))

    def test_interrupt_without_prompt_id_never_reaches_a_graph_that_is_not_ours(self):
        interrupts = lambda: [json.loads(s[2] or b"{}") for s in self.seen if s[1] == "/interrupt"]
        self.queue_doc = {"queue_running": [[0, "direct-1", WAN_GRAPH]], "queue_pending": []}
        status, body = self.req("POST", "/interrupt")            # what ivcw sends when it gives up on a graph
        self.assertEqual((status, json.loads(body)), (200, {"comfy_guard_interrupted": []}))
        self.assertEqual(interrupts(), [], "a direct job is running: nothing is forwarded")
        self.guard.ours.add("abc")
        self.queue_doc = {"queue_running": [[0, "abc", WAN_GRAPH]], "queue_pending": []}
        status, body = self.req("POST", "/interrupt", b"{}", "application/json")
        self.assertEqual(json.loads(body), {"comfy_guard_interrupted": ["abc"]})
        self.assertEqual(interrupts(), [{"prompt_id": "abc"}], "narrowed to the running graph of ours")
        # an interrupt that names its graph is passed on as it is
        self.req("POST", "/interrupt", b'{"prompt_id": "zzz"}', "application/json")
        self.assertEqual(interrupts()[-1], {"prompt_id": "zzz"})

    def test_upstream_down_is_a_502(self):
        self.comfy.shutdown()
        self.comfy.server_close()
        self.assertEqual(self.req("GET", "/system_stats")[0], 502)


if __name__ == "__main__":
    unittest.main()
