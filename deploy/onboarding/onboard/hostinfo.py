"""Read-only facts about this machine. Tests replace RUN and ROOT."""
from __future__ import annotations

import os
import pathlib
import re
import shutil
import socket
import statistics
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

ROOT = pathlib.Path("/")


def run(args: List[str], timeout: float = 20) -> Tuple[int, str]:
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout
    except (OSError, subprocess.TimeoutExpired) as err:
        return 127, str(err)


def gpus() -> List[Dict[str, Any]]:
    """One row per GPU nvidia-smi lists; empty when there is no driver or no GPU."""
    fields = "index,name,memory.total,memory.free,driver_version"
    rc, out = run(["nvidia-smi", f"--query-gpu={fields}", "--format=csv,noheader,nounits"])
    if rc != 0:
        return []
    rows = []
    for line in out.splitlines():
        cells = [c.strip() for c in line.split(",")]
        if len(cells) == 5 and cells[0].isdigit() and cells[2].isdigit():
            rows.append({"index": int(cells[0]), "name": cells[1], "vram_mib": int(cells[2]),
                         "free_mib": int(cells[3]) if cells[3].isdigit() else 0, "driver": cells[4]})
    if rows:
        _, banner = run(["nvidia-smi"])
        found = re.search(r"CUDA\s+(?:UMD\s+)?Version:\s*([\d.]+)", banner)
        for row in rows:
            row["cuda"] = found.group(1) if found else ""
    return rows


def cpu_model() -> str:
    try:
        text = (ROOT / "proc/cpuinfo").read_text(errors="replace")
    except OSError:
        return ""
    found = re.search(r"^model name\s*:\s*(.+)$", text, re.M)
    return found.group(1).strip() if found else ""


def cpu_quota() -> Tuple[int, float]:
    """(visible CPUs, CPUs the container may use)."""
    visible = os.cpu_count() or 1
    try:
        quota, period = (ROOT / "sys/fs/cgroup/cpu.max").read_text().split()[:2]
        if quota != "max":
            return visible, min(float(visible), int(quota) / int(period))
    except (OSError, ValueError):
        pass
    try:
        quota = int((ROOT / "sys/fs/cgroup/cpu/cpu.cfs_quota_us").read_text())
        period = int((ROOT / "sys/fs/cgroup/cpu/cpu.cfs_period_us").read_text())
        if quota > 0:
            return visible, min(float(visible), quota / period)
    except (OSError, ValueError):
        pass
    return visible, float(visible)


def ram_gb() -> float:
    """Memory this process may use: the smaller of the host's and the container's."""
    total = 0
    try:
        found = re.search(r"^MemTotal:\s+(\d+) kB", (ROOT / "proc/meminfo").read_text(), re.M)
        total = int(found.group(1)) * 1024 if found else 0
    except OSError:
        pass
    for name in ("sys/fs/cgroup/memory.max", "sys/fs/cgroup/memory/memory.limit_in_bytes"):
        try:
            limit = (ROOT / name).read_text().strip()
        except OSError:
            continue
        if limit.isdigit():
            total = min(total, int(limit)) if total else int(limit)
        break
    return total / 1e9


def existing_parent(path: str) -> str:
    p = pathlib.Path(path).absolute()
    while not p.exists():
        p = p.parent
    return str(p)


def disk_free_gb(path: str) -> float:
    return shutil.disk_usage(existing_parent(path)).free / 1e9


def fsync_latency_ms(path: str, count: int = 60, size: int = 4096) -> Dict[str, float]:
    """Latency of small synced writes, the pattern of the node's own store."""
    data, took = os.urandom(size), []
    with tempfile.TemporaryFile(dir=existing_parent(path)) as fh:
        for _ in range(count):
            t = time.perf_counter()
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
            took.append((time.perf_counter() - t) * 1000)
    took.sort()
    return {"p50": statistics.median(took), "p99": took[min(len(took) - 1, int(len(took) * 0.99))], "max": took[-1]}


def tcp_probe(host: str, port: int, count: int = 10, timeout: float = 3.0) -> Dict[str, Any]:
    """TCP connects one after another: how many failed, and the median time."""
    took, failed = [], 0
    for _ in range(count):
        t = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                took.append((time.perf_counter() - t) * 1000)
        except OSError:
            failed += 1
            if failed >= 3 and not took:
                return {"median_ms": None, "failed": count, "count": count}
        time.sleep(0.05)
    return {"median_ms": statistics.median(took) if took else None, "failed": failed, "count": count}


def port_free(port: int, host: str = "0.0.0.0") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def mount_type(path: str) -> str:
    """Filesystem type of the mount path lies on, from /proc/mounts."""
    target = os.path.realpath(path)
    best, kind = "", ""
    try:
        lines = (ROOT / "proc/mounts").read_text().splitlines()
    except OSError:
        return ""
    for line in lines:
        cells = line.split()
        if len(cells) < 3:
            continue
        mount = cells[1].replace("\\040", " ")
        if (mount == "/" or target == mount or target.startswith(mount.rstrip("/") + "/")) and len(mount) >= len(best):
            best, kind = mount, cells[2]
    return kind


def can_mount_ramfs() -> bool:
    """Mounts and unmounts a ramfs on a temporary directory. Needs root."""
    if os.geteuid() != 0:
        return False
    with tempfile.TemporaryDirectory() as tmp:
        rc, _ = run(["mount", "-t", "ramfs", "ramfs", tmp])
        if rc != 0:
            return False
        run(["umount", tmp])
        return True


def has_systemd() -> bool:
    return (ROOT / "run/systemd/system").is_dir()


def version_tuple(text: str) -> Tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", text)[:3])
