"""Command line: install, doctor, models, next-steps, start, stop, status, pause, resume, rollback."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from typing import List, Optional

from . import doctor, gate, hostinfo, install, services, table as tables, ui
from .journal import Journal
from .ui import Refused, fail, say

DEFAULT_ROOT = "/opt/trueopen-gpu"


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="node.sh", description="TrueOpen GPU node: install, check and run")
    p.add_argument("--lang", choices=("zh", "en", "both"), default=None, help="output language (default both)")
    sub = p.add_subparsers(dest="command", required=True)

    def add(name: str, help_text: str) -> argparse.ArgumentParser:
        s = sub.add_parser(name, help=help_text)
        s.add_argument("--root", default=DEFAULT_ROOT, help=f"install directory, one per node (default {DEFAULT_ROOT})")
        return s

    for name, help_text in (("install", "check the machine, then install"), ("doctor", "check the machine only")):
        s = add(name, help_text)
        s.add_argument("--network", help="network file (see networks/testnet.example.json)")
        s.add_argument("--models", default="", help="comma separated model ids; see the models command")
        s.add_argument("--gpu", type=int, default=0, help="GPU index")
        s.add_argument("--table", help="another support table")
        s.add_argument("--accept-ask-first", action="store_true", help="TrueOpen has confirmed a pair marked ask_first")
        s.add_argument("--public-host", default="", help="address of this machine as seen from outside")
        s.add_argument("--public-port", type=int, default=0, help="port outside that reaches the audit key service (default: the same port)")
        s.add_argument("--port-base", type=int, default=18460, help="first of five consecutive local ports")
        if name == "install":
            s.add_argument("--bin-dir", default="", help="directory with cortexd and cortexctl you built, instead of the network file's programs")
            s.add_argument("--operator", required=True, help="your operator address; its private key is not needed here")
        else:
            s.add_argument("--json", action="store_true", help="machine readable output")
    s = add("models", "show the support table")
    s.add_argument("--table")
    for name, help_text in (("next-steps", "show the transactions to sign"), ("status", "state of the services"), ("pause", "take no new orders"), ("resume", "take orders again"),
                            ("prepare-ram", argparse.SUPPRESS), ("gate", argparse.SUPPRESS), ("supervise", argparse.SUPPRESS)):
        add(name, help_text)
    s = add("stop", "stop the node; pause it first")
    s.add_argument("--force", action="store_true", help="stop without a pause, even if orders are open")
    s = add("start", "check, then start the node")
    s.add_argument("--foreground", action="store_true", help="stay attached (container entrypoint)")
    s = add("rollback", "undo the install; keys are kept")
    s.add_argument("--purge-weights", action="store_true", help="also delete the model files")
    return p


def make_target(a: argparse.Namespace) -> doctor.Target:
    table = tables.load_table(a.table)
    models = [m.strip() for m in a.models.split(",") if m.strip()]
    for m in models:
        tables.model(table, m)
    ports = tuple(a.port_base + i for i in range(5))
    installed = os.path.exists(os.path.join(a.root, "state", "install.json"))
    return doctor.Target(table=table, root=a.root, models=models, net=tables.load_network(a.network) if a.network else None, gpu_index=a.gpu, accept_ask_first=a.accept_ask_first,
                         public_host=a.public_host, public_port=a.public_port or ports[install.PORTS["keys"]], ports=ports, installed=installed)


def target_of(cfg: dict) -> doctor.Target:
    """The checks for an installed node, with what the install was told. Its ask_first rows were accepted then."""
    return doctor.Target(table=tables.load_table(os.path.join(cfg["root"], "lib", "support-table.json")), root=cfg["root"], models=[r["model"] for r in cfg["rows"]], net=cfg["net"], gpu_index=cfg["gpu"], accept_ask_first=True,
                         public_host=cfg["public_host"], public_port=cfg["public_port"], ports=tuple(cfg["ports"].values()), installed=True)


def show_models(path: Optional[str]) -> int:
    table = tables.load_table(path)
    names = {c["id"]: c["gpu_name"] for c in table["cards"]}
    here = {tables.card_for(table, g["name"], g["vram_mib"])["id"] for g in hostinfo.gpus() if tables.card_for(table, g["name"], g["vram_mib"])}
    for r in table["support"]:
        state = {"open": ui.text("可以加入", "open", " / "), "ask_first": ui.text("要先联系 TrueOpen", "ask TrueOpen first", " / ")}[r["onboarding"]]
        mine = "  ← " + ui.text("本机", "this machine", " / ") if r["card"] in here and tables.cpu_ok(r, hostinfo.cpu_model()) else ""
        cpu = f" + CPU {r['cpu_model']}" if r.get("cpu_model") else ""
        print(f"{r['model']}\n    {names[r['card']]}{cpu}: {state}{mine}")
    for r in table["known_unsupported_examples"]:
        print(f"{r['gpu_name']}: " + ui.text("未支持", "unsupported", " / "))
    say("没列出的卡都是未支持。", "Every card not listed is unsupported.")
    return 0


def start(cfg: dict, foreground: bool) -> int:
    mgr = services.manager(cfg)
    if "active" in mgr.status().values():
        say("已经在运行。", "Already running.")
        return 0
    rows = doctor.examine(target_of(cfg)) + doctor.check_registration(cfg["net"], cfg["operator"], doctor.service_address(cfg["root"]), cfg["rows"])
    if not doctor.show(rows):
        raise Refused("有不合格项，没有启动。", "A check failed; nothing was started.")
    if foreground:
        return services.supervise(cfg)
    mgr.start()
    say("已启动。同步链上记录要几分钟，用 ./node.sh status 看状态。", "Started. Catching up with the chain takes a few minutes; watch ./node.sh status.", "✓")
    return 0


def status(cfg: dict) -> int:
    for name, state in services.manager(cfg).status().items():
        print(f"{name}: {state}")
    row = doctor.check_ready(f"http://127.0.0.1:{cfg['ports']['health']}")
    print(f"{doctor.MARK[row.level]}  {ui.text(row.zh, row.en)}")
    try:
        with open(os.path.join(cfg["root"], "run", "intake.json")) as fh:
            sig = json.load(fh)
        say(f"接单闸门：{'开' if sig['accept'] else '关'}（{sig['reason']}）", f"Intake gate: {'open' if sig['accept'] else 'closed'} ({sig['reason']})")
    except (OSError, ValueError, KeyError):
        say("接单闸门：没有信号，节点不接单。", "Intake gate: no signal, the node takes no orders.")
    return 0 if row.level == doctor.PASS else 1


def run(a: argparse.Namespace) -> int:
    if a.command == "models":
        return show_models(a.table)
    if a.command == "install":
        return install.install(make_target(a), a.operator, a.port_base, a.bin_dir)
    if a.command == "doctor":
        target = make_target(a)
        if target.installed:
            # What was installed decides what is checked, unless told otherwise.
            known = target_of(services.load(a.root))
            target.net, target.models = target.net or known.net, target.models or known.models
            target.public_host, target.public_port, target.accept_ask_first = known.public_host, known.public_port, True
        rows = doctor.examine(target)
        if target.installed:
            cfg = services.load(a.root)
            rows += doctor.check_registration(cfg["net"], cfg["operator"], doctor.service_address(a.root), cfg["rows"])
        if a.json:
            print(json.dumps(doctor.as_json(rows), ensure_ascii=False, indent=1))
            return 1 if any(r.level == doctor.FAIL for r in rows) else 0
        return 0 if doctor.show(rows) else 1
    if a.command == "rollback":
        path = os.path.join(a.root, "state", "install.json")
        cfg = services.load(a.root) if os.path.exists(path) else {"root": a.root, "instance": os.path.basename(a.root), "services": [], "systemd": hostinfo.has_systemd()}
        mgr = services.manager(cfg)
        if "active" in mgr.status().values():
            raise Refused("节点还在运行。先 ./node.sh pause，等订单做完，再 ./node.sh stop。", "The node is running. ./node.sh pause first, let its orders finish, then ./node.sh stop.")
        Journal(a.root).rollback(mgr, a.purge_weights)
        say("已回退。", "Rolled back.", "✓")
        return 0
    cfg = services.load(a.root)
    pause = os.path.join(a.root, "state", "pause")
    if a.command == "next-steps":
        install.next_steps(cfg)
    elif a.command == "start":
        return start(cfg, a.foreground)
    elif a.command == "stop":
        mgr = services.manager(cfg)
        if "active" in mgr.status().values() and not os.path.exists(pause) and not a.force:
            raise Refused("节点还在接单。先 ./node.sh pause，等订单做完、抽查材料交完再停；否则可能被罚保证金。确定没有订单时可加 --force。",
                          "The node still takes orders. ./node.sh pause first and let its orders and audits finish, or the bond may be cut. Add --force if you are sure none are open.")
        mgr.stop()
        say("已停止。", "Stopped.", "✓")
    elif a.command == "status":
        return status(cfg)
    elif a.command == "pause":
        open(pause, "w").close()
        say("几秒内停止接新订单；已接的订单会做完。", "New orders stop within seconds; accepted ones are finished.", "✓")
    elif a.command == "resume":
        if os.path.exists(pause):
            os.unlink(pause)
        say("恢复接单。", "Orders are taken again.", "✓")
    elif a.command == "prepare-ram":
        services.prepare_ram(cfg)
    elif a.command == "gate":
        return gate.serve(cfg)
    elif a.command == "supervise":
        return services.supervise(cfg)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    a = parser().parse_args(argv)
    if a.lang:
        ui.LANG = a.lang
    a.root = os.path.abspath(a.root)
    try:
        return run(a)
    except Refused as err:
        fail(err.zh, err.en)
        return 2
    except subprocess.CalledProcessError as err:
        fail(f"命令失败：{err.cmd[0]}", f"Command failed: {err.cmd[0]}")
        return 2
    except KeyboardInterrupt:
        fail("已中断，可以重新运行。", "Interrupted; it can be run again.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
