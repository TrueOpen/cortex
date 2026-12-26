"""The pre-launch check: each row is pass, warn or fail, with how to fix it.

A fail stops the install or the start. The aim is to find here what would
otherwise show up as a refused order or a slashed bond.
"""
from __future__ import annotations

import json
import os
import platform
import stat
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from typing import Any, Callable, Dict, List, Optional

from . import hostinfo, table as tables
from .chain import Chain, ChainError, host_port
from .ui import text

PASS, WARN, FAIL = "pass", "warn", "fail"

# Limits this check chose. Only NODE_LAG_BLOCKS comes from operation (nodes
# more than 20 blocks behind led to late submissions); the others are planning
# values, set well away from what working nodes showed (25-35 ms to the nodes).
FSYNC_WARN_MS, FSYNC_FAIL_MS = 20.0, 200.0
RTT_WARN_MS, RTT_FAIL_MS = 150.0, 500.0
CLOCK_WARN_S, CLOCK_FAIL_S = 2.0, 10.0
BLOCK_AGE_WARN_S, BLOCK_AGE_FAIL_S = 10.0, 60.0
NODE_LAG_BLOCKS = 20
MIN_CPUS = 4


@dataclass
class Row:
    level: str
    name: str
    zh: str
    en: str
    fix_zh: str = ""
    fix_en: str = ""


@dataclass
class Target:
    """What the machine is checked for. models empty: whatever the card can run."""
    table: Dict[str, Any]
    root: str
    models: List[str]
    net: Optional[Dict[str, Any]] = None
    gpu_index: int = 0
    accept_ask_first: bool = False
    public_host: str = ""
    public_port: int = 18463
    ports: tuple = ()
    installed: bool = False


def choose_models(target: Target, rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [r for r in rows if not target.models or r["model"] in target.models]


def check_system(t: Target) -> List[Row]:
    out = []
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        out.append(Row(FAIL, "system", f"系统是 {platform.system()} {platform.machine()}，只支持 Linux x86_64。",
                       f"This is {platform.system()} {platform.machine()}; only Linux x86_64 is supported.",
                       "换一台 Linux x86_64 机器。", "Use a Linux x86_64 machine."))
    else:
        out.append(Row(PASS, "system", "Linux x86_64", "Linux x86_64"))
    if os.geteuid() != 0:
        out.append(Row(FAIL, "root", "没有 root 权限，不能挂内存盘和写服务。", "Not root: cannot mount the RAM disk or write services.",
                       "用 sudo 重新运行。", "Run again with sudo."))
    elif t.installed and hostinfo.mount_type(os.path.join(t.root, "ram")) == "ramfs":
        out.append(Row(PASS, "ramfs", "内存盘已挂好。", "The RAM disk is mounted."))
    elif hostinfo.can_mount_ramfs():
        out.append(Row(PASS, "ramfs", "可以挂 ramfs 内存盘。", "A ramfs RAM disk can be mounted."))
    else:
        out.append(Row(FAIL, "ramfs", "这台机器不允许挂 ramfs。节点必须把核验材料的密钥放在 ramfs 里，否则拒绝启动。",
                       "This machine does not allow mounting ramfs. The node must keep audit material keys on ramfs and refuses to start without it.",
                       "普通容器不行：换成虚拟机，或用有挂载权限的容器（--cap-add SYS_ADMIN；Ubuntu 主机上还要 --security-opt apparmor=unconfined）。",
                       "A plain container will not do: use a virtual machine, or a container allowed to mount (--cap-add SYS_ADMIN, and on Ubuntu hosts also --security-opt apparmor=unconfined)."))
    return out


def check_gpu(t: Target) -> List[Row]:
    out: List[Row] = []
    found = hostinfo.gpus()
    if not found:
        return [Row(FAIL, "gpu", "没有检测到 NVIDIA 显卡（nvidia-smi 不存在、报错或没有列出显卡）。",
                    "No NVIDIA GPU detected (nvidia-smi is missing, failed, or lists none).",
                    "确认机器有显卡并装好驱动；容器要带 --gpus all 启动。",
                    "Check that the machine has a GPU and a driver; start a container with --gpus all.")]
    gpu = next((g for g in found if g["index"] == t.gpu_index), None)
    if gpu is None:
        return [Row(FAIL, "gpu", f"没有编号 {t.gpu_index} 的显卡。", f"There is no GPU with index {t.gpu_index}.",
                    "用 --gpu 指定存在的编号。", "Pass an existing index with --gpu.")]
    if len(found) > 1:
        out.append(Row(WARN, "gpu-count", f"有 {len(found)} 张卡，本次只检查和使用第 {t.gpu_index} 张。",
                       f"{len(found)} GPUs; only index {t.gpu_index} is checked and used.",
                       "一张卡一个节点；其他卡用另一个 --root 和 --gpu 安装。",
                       "One node per GPU; install the others with another --root and --gpu."))
    label = f"{gpu['name']}, {gpu['vram_mib']} MiB"
    card = tables.card_for(t.table, gpu["name"], gpu["vram_mib"])
    chain_id = (t.net or {}).get("chain_id")
    rows = choose_models(t, tables.rows_for(t.table, card, chain_id))
    if not rows:
        what_zh = "这些模型" if t.models else "任何模型"
        out.append(Row(FAIL, "gpu-support", f"未支持：{label} 没有对{what_zh}做过标定和链上登记，接单会被拒绝，或把诚实的结果判为不合格。",
                       f"Unsupported: {label} has not been calibrated and registered for {'the chosen models' if t.models else 'any model'}. Orders would be refused, or honest results could fail their check.",
                       "用 ./node.sh models 看支持的卡和模型。卡名必须完全一致，工作站版和 Max-Q 版不算。",
                       "See ./node.sh models for supported cards and models. The name must match exactly; Workstation and Max-Q editions do not count."))
        return out
    cpu = hostinfo.cpu_model()
    fit = [r for r in rows if tables.cpu_ok(r, cpu)]
    for model_id in sorted({r["model"] for r in rows}):
        mine = [r for r in fit if r["model"] == model_id]
        spec = tables.model(t.table, model_id)
        level = PASS if mine else (FAIL if t.models else WARN)
        if mine:
            out.append(Row(level, "gpu-support", f"{label} 支持：{spec['label']['zh']}", f"{label} is supported: {spec['label']['en']}"))
        else:
            want = ", ".join(sorted({r["cpu_model"] for r in rows if r["model"] == model_id}))
            out.append(Row(level, "cpu-model", f"{spec['label']['zh']}：登记绑定了 CPU 型号 {want}，这台是 {cpu or '未知'}，诚实的结果也可能核验不过。",
                           f"{spec['label']['en']}: the registration is bound to CPU {want}; this machine has {cpu or 'an unknown one'}, so an honest result may fail its check.",
                           "换登记过的 CPU，或改跑别的模型。", "Use a registered CPU, or run another model."))
    ask = [r for r in fit if r["onboarding"] != "open"]
    for r in ask:
        out.append(Row(WARN if t.accept_ask_first or not t.models else FAIL, "ask-first", r["ask_first_reason"]["zh"], r["ask_first_reason"]["en"],
                       "确认 TrueOpen 已答复后，加 --accept-ask-first。", "Once TrueOpen has confirmed, add --accept-ask-first."))
    chosen = [tables.model(t.table, r["model"]) for r in fit]
    if chosen:
        need = (max if t.models else min)((m["needs"]["driver_min"] for m in chosen), key=hostinfo.version_tuple)
        ok = hostinfo.version_tuple(gpu["driver"]) >= hostinfo.version_tuple(need)
        out.append(Row(PASS if ok else FAIL, "driver", f"驱动 {gpu['driver']}（CUDA {gpu.get('cuda') or '?'}），要求 ≥ {need}",
                       f"Driver {gpu['driver']} (CUDA {gpu.get('cuda') or '?'}), needs >= {need}",
                       "" if ok else "升级 NVIDIA 驱动后重启。", "" if ok else "Upgrade the NVIDIA driver and reboot."))
        want = (max if t.models else min)(m["needs"]["free_vram_mib"] for m in chosen)
        if t.installed and gpu["free_mib"] < want:
            out.append(Row(WARN, "vram", f"空闲显存 {gpu['free_mib']} MiB，低于 {want} MiB；如果引擎正在运行，这是正常的。",
                           f"{gpu['free_mib']} MiB of GPU memory free, below {want} MiB; normal while the engine is running.",
                           "引擎没在跑时，用 nvidia-smi 找出占用显存的程序并停掉。", "If the engine is not running, find what holds the memory with nvidia-smi and stop it."))
        else:
            ok = gpu["free_mib"] >= want
            out.append(Row(PASS if ok else FAIL, "vram", f"空闲显存 {gpu['free_mib']} MiB，需要 {want} MiB",
                           f"{gpu['free_mib']} MiB of GPU memory free, needs {want} MiB",
                           "" if ok else "停掉占用显存的程序（nvidia-smi 可查）。", "" if ok else "Stop what is using the GPU (see nvidia-smi)."))
    return out


def needs(t: Target) -> Dict[str, float]:
    specs = [tables.model(t.table, m) for m in t.models] or t.table["models"]
    pick = max if t.models else min
    return {k: pick(s["needs"][k] for s in specs) for k in ("disk_gb", "ram_gb")}


def check_resources(t: Target) -> List[Row]:
    out, need = [], needs(t)
    visible, usable = hostinfo.cpu_quota()
    if usable < MIN_CPUS:
        out.append(Row(FAIL, "cpu", f"只能用 {usable:.1f} 个 CPU 核，至少要 {MIN_CPUS} 个。", f"Only {usable:.1f} CPUs usable, at least {MIN_CPUS} needed.",
                       "提高容器的 CPU 配额。", "Raise the container's CPU quota."))
    elif usable < visible * 0.9:
        out.append(Row(WARN, "cpu", f"看得到 {visible} 核，但配额只有 {usable:.1f} 核。程序按看到的核数开线程，会互相抢，视频编码会慢很多。",
                       f"{visible} CPUs visible but the quota is {usable:.1f}. Programs start threads for what they see and then compete; video encoding gets much slower.",
                       "提高配额；安装脚本也会把线程数限制在配额内。", "Raise the quota; the installer also limits thread counts to it."))
    else:
        out.append(Row(PASS, "cpu", f"{usable:.0f} 个 CPU 核", f"{usable:.0f} CPUs"))
    ram = hostinfo.ram_gb()
    ok = ram >= need["ram_gb"] * 0.95
    out.append(Row(PASS if ok else FAIL, "ram", f"内存 {ram:.0f} GB，需要 {need['ram_gb']} GB", f"{ram:.0f} GB of memory, needs {need['ram_gb']} GB",
                   "" if ok else "换内存更大的机器。", "" if ok else "Use a machine with more memory."))
    free = hostinfo.disk_free_gb(t.root)
    want = 10 if t.installed else need["disk_gb"]
    ok = free >= want
    out.append(Row(PASS if ok else FAIL, "disk", f"{t.root} 所在磁盘空闲 {free:.0f} GB，需要 {want} GB", f"{free:.0f} GB free for {t.root}, needs {want} GB",
                   "" if ok else "清理磁盘，或用 --root 换到更大的盘。", "" if ok else "Free some space, or choose a larger disk with --root."))
    try:
        lat = hostinfo.fsync_latency_ms(t.root)
    except OSError as err:
        out.append(Row(FAIL, "disk-latency", f"不能写磁盘：{err}", f"Cannot write to the disk: {err}", "检查磁盘和权限。", "Check the disk and permissions."))
    else:
        level = FAIL if lat["p50"] > FSYNC_FAIL_MS else WARN if lat["p99"] > FSYNC_WARN_MS else PASS
        out.append(Row(level, "disk-latency", f"同步写延迟：中位 {lat['p50']:.1f} ms，p99 {lat['p99']:.1f} ms",
                       f"Synced write latency: median {lat['p50']:.1f} ms, p99 {lat['p99']:.1f} ms",
                       "" if level == PASS else "用本地 SSD/NVMe，不要用网络盘；磁盘慢会让收据和核验材料交晚。",
                       "" if level == PASS else "Use a local SSD or NVMe, not a network disk; a slow disk delays receipts and audit material."))
    return out


def check_ports(t: Target) -> List[Row]:
    out = []
    for port in () if t.installed else t.ports:
        free = hostinfo.port_free(port)
        out.append(Row(PASS if free else FAIL, "port", f"端口 {port} {'空闲' if free else '已被占用'}", f"Port {port} is {'free' if free else 'in use'}",
                       "" if free else "停掉占用它的程序，或用 --port-base 换一组端口。", "" if free else "Stop what uses it, or choose other ports with --port-base."))
    if not t.public_host:
        out.append(Row(WARN, "public-port", "没有给出对外地址，没检查入站端口。节点需要一个外部能连到的端口，用来交还核验材料的密钥。",
                       "No public address given, so the inbound port was not checked. The node needs one port reachable from outside, to hand back audit material keys.",
                       "加 --public-host 和 --public-port。", "Add --public-host and --public-port."))
    else:
        out.append(Row(WARN, "public-port", f"从本机无法证明外部能连到 {t.public_host}:{t.public_port}。",
                       f"This machine cannot prove that {t.public_host}:{t.public_port} is reachable from outside.",
                       "节点启动后，在另一台机器上运行：openssl s_client -connect " + f"{t.public_host}:{t.public_port}",
                       "Once the node runs, try from another machine: openssl s_client -connect " + f"{t.public_host}:{t.public_port}"))
    return out


def link_row(name: str, label_zh: str, label_en: str, url: str) -> Row:
    host, port = host_port(url)
    probe = hostinfo.tcp_probe(host, port)
    if probe["median_ms"] is None:
        return Row(FAIL, name, f"{label_zh}：连不上 {host}:{port}", f"{label_en}: cannot connect to {host}:{port}",
                   "检查防火墙和 DNS；有些网络会把域名解析到错误的地址。", "Check the firewall and DNS; some networks resolve names to a wrong address.")
    rtt, lost = probe["median_ms"], probe["failed"]
    level = FAIL if rtt > RTT_FAIL_MS or lost > probe["count"] // 3 else WARN if rtt > RTT_WARN_MS or lost else PASS
    return Row(level, name, f"{label_zh}：建连 {rtt:.0f} ms，{probe['count']} 次失败 {lost} 次", f"{label_en}: connects in {rtt:.0f} ms, {lost} of {probe['count']} failed",
               "" if level == PASS else "换离得更近、线路更稳的机器；延迟和丢包会让交付超时。",
               "" if level == PASS else "Use a machine that is closer or better connected; latency and loss make deliveries late.")


def check_network(t: Target) -> List[Row]:
    if t.net is None:
        return [Row(WARN, "network", "没有给网络文件，没检查链节点、网关和时钟。", "No network file given: chain nodes, gateways and the clock were not checked.",
                    "加 --network <文件>。", "Add --network <file>.")]
    out, net, chain = [], t.net, Chain(t.net)
    out += [link_row("chain-" + k, f"链节点 {k}", f"Chain node {k}", net[f"{k}_endpoint"]) for k in ("rpc", "rest")]
    try:
        st = chain.status()
        if st["chain_id"] != net["chain_id"]:
            out.append(Row(FAIL, "chain-id", f"链 ID 是 {st['chain_id']}，网络文件写的是 {net['chain_id']}。", f"The node is on {st['chain_id']}, the network file says {net['chain_id']}.",
                           "改网络文件。", "Correct the network file."))
        # The age is measured with the server's clock, so a wrong local clock is not blamed on the node.
        try:
            offset = chain.server_time_offset()
        except ChainError:
            offset = None
        age = st["block_age_s"] - (offset or 0.0)
        level = FAIL if age > BLOCK_AGE_FAIL_S or st["catching_up"] else WARN if age > BLOCK_AGE_WARN_S else PASS
        out.append(Row(level, "chain-fresh", f"链节点高度 {st['height']}，最新块在 {max(age, 0):.0f} 秒前", f"Chain node at height {st['height']}, latest block {max(age, 0):.0f} s ago",
                       "" if level == PASS else "这个链节点落后了，换一个节点地址。", "" if level == PASS else "This chain node is behind; use another one."))
        if offset is None:
            out.append(Row(WARN, "clock", "没能比较时钟。", "The clock could not be compared.", "运行 timedatectl 确认已同步。", "Run timedatectl and confirm it is synchronised."))
        else:
            level = FAIL if abs(offset) > CLOCK_FAIL_S else WARN if abs(offset) > CLOCK_WARN_S else PASS
            out.append(Row(level, "clock", f"本机时钟与链节点相差 {offset:+.1f} 秒", f"This clock differs from the chain node's by {offset:+.1f} s",
                           "" if level == PASS else "打开时间同步：timedatectl set-ntp true。", "" if level == PASS else "Turn on time synchronisation: timedatectl set-ntp true."))
        second = net.get("second_rpc_endpoint")
        if second:
            lag = Chain({**net, "rpc_endpoint": second, "node_tls_pubkey_hash": ""}).status()["height"] - chain.status()["height"]
            level = FAIL if lag >= NODE_LAG_BLOCKS else PASS
            out.append(Row(level, "chain-lag", f"比第二个链节点落后 {max(lag, 0)} 块", f"{max(lag, 0)} blocks behind the second chain node",
                           "" if level == PASS else "换一个链节点地址。", "" if level == PASS else "Use another chain node."))
        builders = chain.builders()
        if not builders:
            out.append(Row(FAIL, "gateway", "链上没有查到网关。", "The chain lists no gateway.", "检查网络文件里的 rest_endpoint。", "Check rest_endpoint in the network file."))
        for i, b in enumerate(builders, 1):
            if b["uri"]:
                out.append(link_row("gateway", f"网关 {i}", f"Gateway {i}", b["uri"]))
            else:
                out.append(Row(WARN, "gateway", f"网关 {i} 没有公布地址", f"Gateway {i} published no address"))
    except (ChainError, OSError, KeyError, ValueError) as err:
        out.append(Row(FAIL, "chain", f"读链失败：{err}", f"Reading the chain failed: {err}", "检查网络文件和防火墙。", "Check the network file and the firewall."))
    return out


def check_install(t: Target) -> List[Row]:
    """After the install: private files, the running node and the chain's view of it."""
    out, loose, count = [], [], 0
    for folder in ("keys", "secrets"):
        for base, _, names in os.walk(os.path.join(t.root, folder)):
            for name in names:
                count += 1
                path = os.path.join(base, name)
                if stat.S_IMODE(os.lstat(path).st_mode) & 0o077 and not name.endswith((".crt", ".pem", ".json.public")):
                    loose.append(path)
    ok = count > 0 and not loose
    out.append(Row(PASS if ok else FAIL, "key-files", f"{count} 个密钥文件只有所有者可读" if ok else f"密钥文件缺失或权限太松：{', '.join(loose) or '没有密钥'}",
                   f"{count} key files readable by their owner only" if ok else f"Key files missing or too open: {', '.join(loose) or 'no keys'}",
                   "" if ok else "chmod 600 这些文件；没有密钥就重新安装。", "" if ok else "chmod 600 those files; if there are no keys, install again."))
    return out


def check_ready(health_url: str) -> Row:
    try:
        with urllib.request.urlopen(health_url + "/readyz", timeout=5) as resp:
            body, code = resp.read(2000).decode(errors="replace").strip(), resp.status
    except urllib.error.HTTPError as err:
        body, code = err.read(2000).decode(errors="replace").strip(), err.code
    except OSError as err:
        return Row(WARN, "node", f"节点没有在运行：{err}", f"The node is not running: {err}", "./node.sh start", "./node.sh start")
    ok = code == 200
    return Row(PASS if ok else FAIL, "node", f"节点状态：{body}", f"Node state: {body}",
               "" if ok else "chain_sync 未就绪就再等几分钟；其他项看日志。", "" if ok else "If chain_sync is not ready, wait a few minutes; for the rest see the log.")


def service_address(root: str) -> str:
    with open(os.path.join(root, "keys", "registration.json"), encoding="utf-8") as fh:
        return json.load(fh)["service_address"]


def check_registration(net: Dict[str, Any], operator: str, service: str, rows: List[Dict[str, Any]]) -> List[Row]:
    """What the chain knows about this node. A failure here means it gets no orders or cannot answer them."""
    out, chain = [], Chain(net)
    try:
        # An address has no account until it receives coins, and without one nothing it signs is accepted.
        ok = chain.has_account(service)
        out.append(Row(PASS if ok else FAIL, "service-account", f"服务地址 {service} {'在链上有账户' if ok else '在链上还没有账户，节点发不出任何交易'}",
                       f"Service address {service} {'has an account on chain' if ok else 'has no account on chain yet, so the node cannot send any transaction'}",
                       "" if ok else "给这个地址转一小笔 USDC，例如 1 USDC，到账后重试。", "" if ok else "Send it a small amount of USDC, for example 1 USDC, and try again once it has arrived."))
        bond = chain.bond(operator)
        if not bond or int(bond.get("active_bond", 0)) == 0:
            return out + [Row(FAIL, "bond", "链上没有这个节点的保证金，还没注册。", "The chain has no bond for this node; it is not registered.",
                        "按 ./node.sh next-steps 操作。", "Follow ./node.sh next-steps.")]
        paused = bond.get("dispatch_paused")
        out.append(Row(FAIL if paused else PASS, "bond", f"保证金 {int(bond['active_bond']) / 1e6:,.2f} USDC" + ("，但派单已暂停" if paused else ""),
                       f"Bond {int(bond['active_bond']) / 1e6:,.2f} USDC" + (", but dispatch is paused" if paused else ""),
                       "有待执行的处罚、停机或正在解押，先处理。" if paused else "", "A penalty, a jail or an unbonding is pending; resolve it first." if paused else ""))
        for r in rows:
            name = r["model"]
            support = chain.model_support(operator, r["chain_model_id"])
            ok = bool(support and support.get("declared_support"))
            fresh = ok and bool(support.get("support_active"))
            out.append(Row(PASS if fresh else WARN if ok else FAIL, "model-support", f"{name}：{'支持声明有效' if fresh else '已声明，还没生效或已过期' if ok else '没有声明支持'}",
                           f"{name}: {'support is active' if fresh else 'declared, not active yet or expired' if ok else 'support is not declared'}",
                           "" if fresh else "刚声明的等下一个周期；过期的重新声明一次（./node.sh next-steps）。",
                           "" if fresh else "If just declared, wait for the next epoch; if expired, declare it again (./node.sh next-steps)."))
            env = chain.env_class(operator, r["chain_model_id"])
            state = env.get("state") or {}
            ok = bool(env.get("declared")) and state.get("env_class_id") == r["env_class_id"] and bool(env.get("allowed_for_model"))
            out.append(Row(PASS if ok else FAIL, "env-class", f"{name}：硬件环境类{'一致' if ok else '没有声明或不一致；节点会一直不接单，而且不报错'}",
                           f"{name}: environment class {'matches' if ok else 'not declared or different; the node would never take orders and would not say why'}",
                           "" if ok else "按 ./node.sh next-steps 声明环境类。", "" if ok else "Declare it as shown by ./node.sh next-steps."))
    except (ChainError, KeyError, ValueError) as err:
        out.append(Row(FAIL, "registration", f"查询注册状态失败：{err}", f"Could not read the registration: {err}"))
    return out


CHECKS: List[Callable[[Target], List[Row]]] = [check_system, check_gpu, check_resources, check_ports, check_network]


def examine(target: Target) -> List[Row]:
    rows: List[Row] = []
    for check in CHECKS:
        rows += check(target)
    if target.installed:
        rows += check_install(target)
    return rows


MARK = {PASS: "✓ 通过/pass", WARN: "! 警告/warn", FAIL: "✗ 不合格/fail"}


def show(rows: List[Row]) -> bool:
    """Prints the rows; true when none failed."""
    for r in rows:
        print(f"{MARK[r.level]}  [{r.name}] {text(r.zh, r.en)}")
        if r.level != PASS and (r.fix_zh or r.fix_en):
            print("   → " + text(r.fix_zh, r.fix_en, "\n   → "))
    count = {lv: sum(r.level == lv for r in rows) for lv in (PASS, WARN, FAIL)}
    print("\n" + text(f"通过 {count[PASS]}，警告 {count[WARN]}，不合格 {count[FAIL]}", f"{count[PASS]} passed, {count[WARN]} warnings, {count[FAIL]} failed", " / "))
    return count[FAIL] == 0


def as_json(rows: List[Row]) -> List[Dict[str, str]]:
    return [asdict(r) for r in rows]
