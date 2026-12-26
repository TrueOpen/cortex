"""Unit tests without a GPU, root or network: python3 -m unittest discover -s deploy/onboarding/tests"""
import datetime
import email.utils
import hashlib
import http.server
import io
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from onboard import chain, doctor, fetch, gate, hostinfo, install, journal, services, table as tables  # noqa: E402
from onboard.ui import Refused  # noqa: E402

PRO = {"index": 0, "name": "NVIDIA RTX PRO 6000 Blackwell Server Edition", "vram_mib": 97887, "free_mib": 97000, "driver": "595.112.07", "cuda": "13.0"}
VIDEO = "wan2.2-i2v-480p-video"
IMAGE = "illustrious-xl-2.0-image"
OPERATOR = "trueopen1" + "q" * 38
SERVICE = "trueopen1" + "p" * 38


def levels(rows, name):
    return [r.level for r in rows if r.name == name]


class FakeChain(http.server.BaseHTTPRequestHandler):
    """Answers like a chain node; the class attributes are the scenario."""
    height, age, clock, bond, support, env = 1000, 1.0, 0.0, None, None, {}
    account = 404
    files = {}

    def log_message(self, *_):
        pass

    def date_time_string(self, timestamp=None):
        return email.utils.formatdate(time.time() + self.clock, usegmt=True)

    def do_GET(self):
        path, ranged = self.path, self.headers.get("Range")
        if path in self.files:
            body = self.files[path]
            start = int(ranged[6:-1]) if ranged else 0
            self.send_response(206 if ranged else 200)
            self.send_header("Content-Length", str(len(body) - start))
            self.end_headers()
            self.wfile.write(body[start:])
            return
        stamp = datetime.datetime.fromtimestamp(time.time() + self.clock - self.age, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.123456789Z")
        answer = None
        if path == "/status":
            answer = {"result": {"node_info": {"network": "trueopen-testnet-1"}, "sync_info": {"latest_block_height": str(self.height), "latest_block_time": stamp, "catching_up": False}}}
        elif path.endswith("/builders"):
            answer = {"builders": [{"builder_address": OPERATOR}]}
        elif "/service_descriptor/" in path:
            answer = {"descriptor": {"endpoints": [{"endpoint_kind": "SERVICE_ENDPOINT_KIND_NEXUS_GRPC", "uri": f"https://127.0.0.1:{self.server.server_port}"}]}}
        elif "/service_bond/" in path:
            answer = self.bond and {"bond": self.bond}
        elif "/model_support/" in path:
            answer = self.support and {"support": self.support}
        elif "/operator_env_class/" in path:
            answer = self.env
        body = json.dumps(answer or {}).encode()
        self.send_response(self.account if "/accounts/" in path else 404 if answer is None else 200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.table = tables.load_table()

        class Handler(FakeChain):
            pass

        Handler.files = {}
        self.handler = Handler
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.net = {"chain_id": "trueopen-testnet-1", "rpc_endpoint": self.url, "rest_endpoint": self.url}

    def target(self, **kw):
        return doctor.Target(**{"table": self.table, "root": self.tmp, "models": [], "net": self.net, **kw})

    def gpu(self, rows, cpu="Some CPU"):
        for name, value in (("gpus", rows), ("cpu_model", cpu)):
            p = mock.patch.object(hostinfo, name, return_value=value)
            p.start()
            self.addCleanup(p.stop)


class TableTest(Case):
    def test_table_is_consistent(self):
        cards, models = {c["id"] for c in self.table["cards"]}, {m["id"] for m in self.table["models"]}
        for r in self.table["support"]:
            self.assertIn(r["card"], cards)
            self.assertIn(r["model"], models)
            self.assertIn(r["onboarding"], ("open", "ask_first"))
            self.assertEqual("ask_first" == r["onboarding"], "ask_first_reason" in r)
            for key in ("chain_model_id", "env_class_id", "registry_sha256"):
                self.assertRegex(r[key], r"^[0-9a-f]{64}$")

    def test_name_must_match_exactly(self):
        self.assertIsNotNone(tables.card_for(self.table, PRO["name"], 97887))
        for name in ("NVIDIA RTX PRO 6000 Blackwell Workstation Edition", "NVIDIA RTX PRO 6000 Blackwell Max-Q Workstation Edition", "NVIDIA GeForce RTX 4090 D"):
            self.assertIsNone(tables.card_for(self.table, name, 97887))
        self.assertIsNone(tables.card_for(self.table, "NVIDIA GeForce RTX 4090", 48000))

    def test_example_network_file_is_refused(self):
        with self.assertRaises(Refused) as got:
            tables.load_network(str(HERE.parent / "networks" / "testnet.example.json"))
        self.assertIn("rpc_endpoint", got.exception.en)


class DoctorTest(Case):
    def test_no_gpu_fails(self):
        self.gpu([])
        self.assertEqual(levels(doctor.check_gpu(self.target()), "gpu"), ["fail"])

    def test_unsupported_card_fails(self):
        self.gpu([{**PRO, "name": "NVIDIA GeForce RTX 3090", "vram_mib": 24576}])
        self.assertEqual(levels(doctor.check_gpu(self.target()), "gpu-support"), ["fail"])

    def test_video_on_server_edition_passes(self):
        self.gpu([PRO])
        rows = doctor.check_gpu(self.target(models=[VIDEO]))
        self.assertEqual({r.level for r in rows}, {"pass"})

    def test_old_driver_and_used_memory_fail(self):
        self.gpu([{**PRO, "driver": "575.57.08", "free_mib": 40000}])
        rows = doctor.check_gpu(self.target(models=[VIDEO]))
        self.assertEqual(levels(rows, "driver") + levels(rows, "vram"), ["fail", "fail"])

    def test_image_needs_the_registered_cpu_and_confirmation(self):
        card = {**PRO, "name": "NVIDIA GeForce RTX 4090", "vram_mib": 24564, "free_mib": 24000}
        self.gpu([card], cpu="AMD EPYC 9654 96-Core Processor")
        self.assertEqual(levels(doctor.check_gpu(self.target(models=[IMAGE])), "cpu-model"), ["fail"])
        self.gpu([card], cpu="AMD EPYC 7443P 24-Core Processor")
        self.assertEqual(levels(doctor.check_gpu(self.target(models=[IMAGE])), "ask-first"), ["fail"])
        self.assertEqual(levels(doctor.check_gpu(self.target(models=[IMAGE], accept_ask_first=True)), "ask-first"), ["warn"])

    def test_network_rows(self):
        rows = doctor.check_network(self.target())
        self.assertEqual({r.level for r in rows}, {"pass"}, rows)
        self.handler.age = 120
        self.assertEqual(levels(doctor.check_network(self.target()), "chain-fresh"), ["fail"])

    def test_wrong_local_clock_is_not_blamed_on_the_node(self):
        self.handler.clock = -300
        rows = doctor.check_network(self.target())
        self.assertEqual((levels(rows, "clock"), levels(rows, "chain-fresh")), (["fail"], ["pass"]))

    def test_registration(self):
        row = {"model": VIDEO, "chain_model_id": "a" * 64, "env_class_id": "b" * 64}
        self.assertEqual(levels(doctor.check_registration(self.net, OPERATOR, SERVICE, [row]), "bond"), ["fail"])
        self.assertEqual(levels(doctor.check_registration(self.net, OPERATOR, SERVICE, [row]), "service-account"), ["fail"])
        self.handler.account = 200
        self.handler.bond = {"active_bond": "5000000000", "dispatch_paused": False}
        self.handler.support = {"declared_support": True, "support_active": True}
        self.handler.env = {"declared": True, "allowed_for_model": True, "state": {"env_class_id": "b" * 64}}
        self.assertEqual({r.level for r in doctor.check_registration(self.net, OPERATOR, SERVICE, [row])}, {"pass"})
        self.handler.env = {"declared": True, "allowed_for_model": True, "state": {"env_class_id": "c" * 64}}
        self.assertEqual(levels(doctor.check_registration(self.net, OPERATOR, SERVICE, [row]), "env-class"), ["fail"])

    def test_a_failed_account_query_is_not_a_missing_account(self):
        self.handler.account = 503
        rows = doctor.check_registration(self.net, OPERATOR, SERVICE, [])
        self.assertEqual((levels(rows, "service-account"), levels(rows, "registration")), ([], ["fail"]))


class FetchTest(Case):
    def test_resume_and_hash(self):
        body = os.urandom(300000)
        self.handler.files["/f"] = body
        dest, sha = os.path.join(self.tmp, "f"), hashlib.sha256(body).hexdigest()
        pathlib.Path(dest + ".part").write_bytes(body[:1000])
        with redirect_stdout(io.StringIO()):
            self.assertTrue(fetch.download(self.url + "/f", dest, sha))
            self.assertFalse(fetch.download(self.url + "/f", dest, sha))
        self.assertEqual(pathlib.Path(dest).read_bytes(), body)

    def test_wrong_hash_is_never_kept(self):
        self.handler.files["/f"] = b"other"
        dest = os.path.join(self.tmp, "f")
        with redirect_stdout(io.StringIO()), self.assertRaises(Refused):
            fetch.download(self.url + "/f", dest, "0" * 64)
        self.assertEqual(os.listdir(self.tmp), [])

    def test_unsafe_archive(self):
        archive = os.path.join(self.tmp, "a.tgz")
        with tarfile.open(archive, "w:gz") as tar:
            info = tarfile.TarInfo("../outside")
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
        with self.assertRaises(Refused):
            fetch.unpack(archive, os.path.join(self.tmp, "out"))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "outside")))

    def test_weight_sources(self):
        sha = "1" * 64
        items = fetch.weight_items(tables.model(self.table, IMAGE), {"files": {"Illustrious-XL-v2.0.safetensors": [1, sha], "unet/config.json": [1, sha]}})
        self.assertEqual([i.repo.split("/")[0] for i in items[:2]], ["OnomaAIResearch", "stabilityai"])
        self.assertEqual(len(items), 11)


class GateTest(Case):
    def test_hysteresis(self):
        g = gate.Hysteresis()
        self.assertEqual([g.feed(x) for x in (True, True, True, True, False, True, False, False, True)], [False, False, False, True, True, True, True, False, False])

    def test_lag_against_second_node(self):
        self.assertEqual(gate.look(self.net)[0], True)

        class Ahead(self.handler):
            height = 1000 + doctor.NODE_LAG_BLOCKS

        other = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Ahead)
        self.addCleanup(other.server_close)
        self.addCleanup(other.shutdown)
        threading.Thread(target=other.serve_forever, daemon=True).start()
        self.assertEqual(gate.look({**self.net, "second_rpc_endpoint": f"http://127.0.0.1:{other.server_port}"})[0], False)


class JournalTest(Case):
    def test_rollback_restores_and_keeps_keys(self):
        old, new, keys = (os.path.join(self.tmp, n) for n in ("old", "new", "keys"))
        pathlib.Path(old).write_text("before")
        os.mkdir(keys)
        j = journal.Journal(self.tmp)
        j.add("keys", path=keys)
        j.write(old, "after 1")
        j.write(old, "after 2")
        j.write(new, "x")
        with redirect_stdout(io.StringIO()):
            journal.Journal(self.tmp).rollback(None)
        self.assertEqual(pathlib.Path(old).read_text(), "before")
        self.assertFalse(os.path.exists(new))
        self.assertTrue(os.path.isdir(keys))


class UnitTest(Case):
    def test_unit_text(self):
        cfg = {"instance": "x", "user": "trueopen", "root": "/opt/x"}
        text = services.unit_text(cfg, {"name": "node", "argv": ["/opt/x/bin/cortexd", "-config", "/opt/x/etc/a"], "env": {"A": "1"}, "after": ["gate"], "writable": ["/opt/x/data"]})
        for line in ("User=trueopen", 'ExecStart="/opt/x/bin/cortexd" "-config" "/opt/x/etc/a"', "Requires=trueopen-x-ram.service", 'Environment="A=1"'):
            self.assertIn(line, text)


if __name__ == "__main__":
    unittest.main()
