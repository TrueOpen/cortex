"""Runs the node's processes: systemd units on a normal host, a small supervisor in a container."""
from __future__ import annotations

import fcntl
import json
import os
import pathlib
import pwd
import shlex
import signal
import subprocess
import sys
import time
from typing import Any, Dict, List

from . import hostinfo
from .ui import Refused, say

UNIT_DIR = "/etc/systemd/system"
STOP_WAIT_S = 90


def load(root: str) -> Dict[str, Any]:
    path = pathlib.Path(root) / "state" / "install.json"
    if not path.exists():
        raise Refused(f"{root} 下没有安装记录，请先运行 ./install.sh。", f"No installation under {root}; run ./install.sh first.")
    return json.loads(path.read_text())


def prepare_ram(cfg: Dict[str, Any]) -> None:
    """Mounts the RAM disk (gone after every reboot) and makes the key directory on it."""
    ram = os.path.join(cfg["root"], "ram")
    os.makedirs(ram, exist_ok=True)
    if hostinfo.mount_type(ram) != "ramfs":
        rc, out = hostinfo.run(["mount", "-t", "ramfs", "-o", "mode=0711", "ramfs", ram])
        if rc != 0 or hostinfo.mount_type(ram) != "ramfs":
            raise Refused(f"挂 ramfs 失败：{out}", f"Mounting ramfs failed: {out}")
    user = pwd.getpwnam(cfg["user"])
    audit = os.path.join(ram, "audit-keys")
    os.makedirs(audit, mode=0o700, exist_ok=True)
    os.chown(audit, user.pw_uid, user.pw_gid)
    os.chmod(audit, 0o700)


def _systemd_quote(arg: str) -> str:
    return '"' + arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"'


def unit_text(cfg: Dict[str, Any], svc: Dict[str, Any]) -> str:
    prefix = f"trueopen-{cfg['instance']}-"
    after = " ".join([prefix + "ram.service"] + [prefix + a + ".service" for a in svc["after"]])
    env = "\n".join("Environment=" + _systemd_quote(f"{k}={v}") for k, v in sorted(svc["env"].items()))
    writable = " ".join(_systemd_quote(p) for p in svc["writable"])
    return f"""[Unit]
Description=TrueOpen GPU node ({cfg['instance']}): {svc['name']}
After=network-online.target {after}
Wants=network-online.target {after}
Requires={prefix}ram.service
StartLimitIntervalSec=0

[Service]
User={cfg['user']}
Group={cfg['user']}
ExecStart={' '.join(_systemd_quote(a) for a in svc['argv'])}
{env}
Restart=always
RestartSec=5
TimeoutStopSec={STOP_WAIT_S}
LimitNOFILE=65536
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths={writable}

[Install]
WantedBy=multi-user.target
"""


def ram_unit_text(cfg: Dict[str, Any]) -> str:
    argv = " ".join(_systemd_quote(a) for a in [sys.executable, "-m", "onboard", "prepare-ram", "--root", cfg["root"]])
    return f"""[Unit]
Description=TrueOpen GPU node ({cfg['instance']}): RAM disk for audit keys

[Service]
Type=oneshot
RemainAfterExit=true
Environment={_systemd_quote('PYTHONPATH=' + os.path.join(cfg['root'], 'lib'))}
ExecStart={argv}

[Install]
WantedBy=multi-user.target
"""


class Systemd:
    def __init__(self, cfg: Dict[str, Any]):
        self.cfg, self.prefix = cfg, f"trueopen-{cfg['instance']}-"

    def units(self) -> Dict[str, str]:
        out = {self.prefix + "ram.service": ram_unit_text(self.cfg)}
        out.update({f"{self.prefix}{s['name']}.service": unit_text(self.cfg, s) for s in self.cfg["services"]})
        return out

    def ctl(self, *args: str) -> str:
        rc, out = hostinfo.run(["systemctl", *args], timeout=STOP_WAIT_S + 60)
        if rc != 0 and args[0] not in ("is-active",):
            raise Refused(f"systemctl {' '.join(args)} 失败：{out}", f"systemctl {' '.join(args)} failed: {out}")
        return out.strip()

    def install(self, journal: Any) -> None:
        for name, body in self.units().items():
            journal.add("unit", name=name)
            journal.write(f"{UNIT_DIR}/{name}", body)
        self.ctl("daemon-reload")

    def start(self) -> None:
        self.ctl("enable", "--now", *self.units())

    def stop(self) -> None:
        self.ctl("disable", "--now", *[n for n in reversed(list(self.units())) if not n.endswith("-ram.service")])

    def status(self) -> Dict[str, str]:
        return {s["name"]: self.ctl("is-active", f"{self.prefix}{s['name']}.service") for s in self.cfg["services"]}

    def remove(self, name: str) -> None:
        hostinfo.run(["systemctl", "disable", "--now", name], timeout=STOP_WAIT_S + 60)
        path = pathlib.Path(UNIT_DIR, name)
        if path.exists():
            path.unlink()
        hostinfo.run(["systemctl", "daemon-reload"])

    def unmount(self, path: str) -> None:
        if hostinfo.mount_type(path) == "ramfs":
            hostinfo.run(["umount", path])


class Supervisor(Systemd):
    """For containers: one parent process that starts the services in order and restarts them."""

    @property
    def lock_path(self) -> str:
        return os.path.join(self.cfg["root"], "state", "supervisor.lock")

    def running_pid(self) -> int:
        """The supervisor's PID, or 0. The lock, not the number, says whether it is alive."""
        try:
            with open(self.lock_path, "r+") as fh:
                try:
                    fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    return int(fh.read().strip() or 0)
        except OSError:
            pass
        return 0

    def install(self, journal: Any) -> None:
        pass

    def start(self) -> None:
        if self.running_pid():
            say("已经在运行。", "Already running.")
            return
        log = os.path.join(self.cfg["root"], "log", "supervisor.log")
        with open(log, "ab") as fh:
            subprocess.Popen([sys.executable, "-m", "onboard", "supervise", "--root", self.cfg["root"]], stdin=subprocess.DEVNULL, stdout=fh, stderr=fh,
                             start_new_session=True, env={**os.environ, "PYTHONPATH": os.path.join(self.cfg["root"], "lib")})
        for _ in range(50):
            if self.running_pid():
                return
            time.sleep(0.2)
        raise Refused(f"没有启动起来，看 {log}", f"It did not start; see {log}")

    def stop(self) -> None:
        pid = self.running_pid()
        if not pid:
            return
        os.kill(pid, signal.SIGTERM)
        for _ in range((STOP_WAIT_S + 30) * 2):
            if not self.running_pid():
                return
            time.sleep(0.5)
        raise Refused("还没停下来，请稍后再看 ./node.sh status。", "It has not stopped yet; look at ./node.sh status later.")

    def status(self) -> Dict[str, str]:
        if not self.running_pid():
            return {s["name"]: "inactive" for s in self.cfg["services"]}
        try:
            return json.loads(pathlib.Path(self.cfg["root"], "state", "supervisor.json").read_text())
        except (OSError, ValueError):
            return {s["name"]: "unknown" for s in self.cfg["services"]}

    def remove(self, name: str) -> None:
        pass


def manager(cfg: Dict[str, Any]) -> Systemd:
    return Systemd(cfg) if cfg["systemd"] else Supervisor(cfg)


def supervise(cfg: Dict[str, Any]) -> int:
    """Foreground parent process. SIGTERM stops the services, last started first."""
    root = cfg["root"]
    lock = open(os.path.join(root, "state", "supervisor.lock"), "a+")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        say("另一个守护进程在运行。", "Another supervisor is running.")
        return 1
    lock.seek(0)
    lock.truncate()
    lock.write(str(os.getpid()))
    lock.flush()
    prepare_ram(cfg)
    user, stopping = pwd.getpwnam(cfg["user"]), []
    signal.signal(signal.SIGTERM, lambda *_: stopping.append(1))
    signal.signal(signal.SIGINT, lambda *_: stopping.append(1))
    procs: Dict[str, subprocess.Popen] = {}
    delay = {s["name"]: 1.0 for s in cfg["services"]}
    due = {s["name"]: 0.0 for s in cfg["services"]}
    began: Dict[str, float] = {}

    def spawn(svc: Dict[str, Any]) -> None:
        name = svc["name"]
        with open(os.path.join(root, "log", name + ".log"), "ab") as log:
            print(f"{time.strftime('%FT%T')} start {name}: {shlex.join(svc['argv'][:3])}", flush=True)
            procs[name] = subprocess.Popen(svc["argv"], stdin=subprocess.DEVNULL, stdout=log, stderr=log, cwd=root, start_new_session=True,
                                           user=user.pw_uid, group=user.pw_gid, extra_groups=[],
                                           env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME": os.path.join(root, "data"), "LANG": "C.UTF-8", **svc["env"]})
        began[name] = time.time()

    while not stopping:
        state = {}
        for svc in cfg["services"]:
            name, proc = svc["name"], procs.get(svc["name"])
            if proc is not None and proc.poll() is None:
                if time.time() - began[name] > 60:
                    delay[name] = 1.0
                state[name] = "active"
                continue
            if proc is not None:
                print(f"{time.strftime('%FT%T')} {name} exited with {proc.returncode}, again in {delay[name]:.0f} s", flush=True)
                due[name], delay[name] = time.time() + delay[name], min(60.0, delay[name] * 2)
                procs.pop(name)
            if time.time() >= due[name]:
                try:
                    spawn(svc)
                except OSError as err:
                    print(f"{time.strftime('%FT%T')} {name} cannot start: {err}", flush=True)
                    due[name], delay[name] = time.time() + delay[name], min(60.0, delay[name] * 2)
            state[name] = "active" if name in procs else "restarting"
        tmp = os.path.join(root, "state", "supervisor.json.tmp")
        with open(tmp, "w") as fh:
            json.dump(state, fh)
        os.replace(tmp, tmp[:-4])
        time.sleep(1)
    for svc in reversed(cfg["services"]):
        proc = procs.get(svc["name"])
        if proc is None or proc.poll() is not None:
            continue
        os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(STOP_WAIT_S)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
    return 0
