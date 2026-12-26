"""The install itself. Every step checks what is already done, so it can be run again."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import pathlib
import pwd
import re
import secrets
import shutil
import subprocess
from typing import Any, Dict, List

from . import fetch, hostinfo, services, table as tables
from .chain import Chain, ChainError
from .doctor import Target, examine, show
from .journal import Journal
from .ui import Refused, say, step

SERVICE_USER = "trueopen"
PORTS = {"engine": 0, "tunnel": 1, "health": 2, "data": 3, "keys": 4}
SERVER_NAME, CLIENT_NAME = "engine.trueopen.internal", "node.trueopen.internal"
PACKAGES = {"openssl": "openssl", "stunnel": "stunnel4"}
ADDRESS = re.compile(r"^[a-z]+1[02-9ac-hj-np-z]{38,58}$")


def sh(args: List[str], **kw: Any) -> str:
    r = subprocess.run(args, capture_output=True, text=True, **kw)
    if r.returncode != 0:
        raise Refused(f"命令失败：{args[0]} {args[1] if len(args) > 1 else ''}：{(r.stderr or r.stdout)[-600:]}",
                      f"Command failed: {args[0]} {args[1] if len(args) > 1 else ''}: {(r.stderr or r.stdout)[-600:]}")
    return r.stdout


def pick_rows(target: Target) -> List[Dict[str, Any]]:
    """The support rows to install: the chosen models, or the only possible choice."""
    gpu = next(g for g in hostinfo.gpus() if g["index"] == target.gpu_index)
    card = tables.card_for(target.table, gpu["name"], gpu["vram_mib"])
    cpu = hostinfo.cpu_model()
    fit = [r for r in tables.rows_for(target.table, card, target.net["chain_id"]) if tables.cpu_ok(r, cpu)]
    rows = [r for r in fit if (r["model"] in target.models if target.models else r["onboarding"] == "open")]
    engines = sorted({tables.model(target.table, r["model"])["engine"] for r in rows})
    if not rows or len(engines) != 1:
        ids = ", ".join(sorted({r["model"] for r in fit}))
        raise Refused(f"请用 --models 指定要跑的模型，一次只能装一种引擎。这台机器可选：{ids}",
                      f"Choose what to run with --models, one engine per install. Possible here: {ids}")
    return rows


def source_of(net: Dict[str, Any], group: str, name: str) -> Dict[str, str]:
    source = net.get(group, {}).get(name) or {}
    if not source.get("url") or not re.fullmatch(r"[0-9a-f]{64}", source.get("sha256", "")):
        raise Refused(f"网络文件里没有 {name} 的安装包（{group}.{name} 要有 url 和 sha256）。这个程序包还没有公开发布时，请向 TrueOpen 索取。什么都没有安装。",
                      f"The network file names no package for {name} ({group}.{name} needs url and sha256). If it is not published yet, ask TrueOpen for it. Nothing was installed.")
    return source


def os_packages() -> None:
    missing = [pkg for cmd, pkg in PACKAGES.items() if not shutil.which(cmd) and not shutil.which(cmd + "4")]
    if not missing:
        say("系统软件已齐。", "System packages are present.", "✓")
        return
    if not shutil.which("apt-get"):
        raise Refused(f"请先安装：{', '.join(missing)}", f"Install these first: {', '.join(missing)}")
    env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
    sh(["apt-get", "update", "-qq"], env=env)
    sh(["apt-get", "install", "-y", "-qq", "--no-install-recommends", *missing], env=env)
    say(f"已安装：{', '.join(missing)}（回退时不会卸载）", f"Installed: {', '.join(missing)} (a rollback leaves them)", "✓")


def ensure_user() -> pwd.struct_passwd:
    try:
        return pwd.getpwnam(SERVICE_USER)
    except KeyError:
        sh(["useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", SERVICE_USER])
        return pwd.getpwnam(SERVICE_USER)


def write_secret(path: str, value: str, user: pwd.struct_passwd) -> None:
    """Creates a 0600 file once; an existing one is left as it is."""
    if os.path.exists(path):
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(value)
    os.chown(path, user.pw_uid, user.pw_gid)


def make_keys(cfg: Dict[str, Any], user: pwd.struct_passwd, journal: Journal) -> Dict[str, Any]:
    """The service key: made here, encrypted, 0600, never printed. The operator key never comes to this machine."""
    keys = os.path.join(cfg["root"], "keys")
    record, keystore = os.path.join(keys, "registration.json"), os.path.join(keys, "service.json")
    if os.path.exists(record):
        reg = json.loads(pathlib.Path(record).read_text())
        if reg["operator_address"] != cfg["operator"] or reg["chain_id"] != cfg["net"]["chain_id"]:
            raise Refused(f"{keys} 里的密钥属于另一个操作者或另一条链。请换一个 --root。", f"The keys in {keys} belong to another operator or chain. Use another --root.")
        say("服务密钥已存在，继续使用。", "The service key exists and is kept.", "✓")
        return reg
    if os.path.exists(keystore):
        raise Refused(f"{keystore} 存在但没有登记资料，不会覆盖它。请先备份并移走。", f"{keystore} exists without its registration record and will not be overwritten. Back it up and move it away first.")
    journal.add("keys", path=keys)
    write_secret(os.path.join(keys, "password"), secrets.token_urlsafe(32), user)
    out = sh([os.path.join(cfg["root"], "bin", "cortexctl"), "onboard", "--chain-id", cfg["net"]["chain_id"], "--operator", cfg["operator"],
              "--keystore", keystore, "--password-file", os.path.join(keys, "password"), "--format", "json"])
    reg = json.loads(out)
    fd = os.open(record, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(reg, fh, indent=1)
    for path in (record, keystore):
        os.chmod(path, 0o600)
        os.chown(path, user.pw_uid, user.pw_gid)
    say(f"服务密钥已生成，加密保存在 {keystore}（权限 600）。请备份整个 {keys} 目录。",
        f"Service key made and stored encrypted in {keystore} (mode 600). Back up the whole {keys} directory.", "✓")
    return reg


def make_certificates(folder: str, user: pwd.struct_passwd) -> str:
    """A private CA with one server and one client certificate for the engine link. Returns the server key pin."""
    def f(name: str) -> str:
        return os.path.join(folder, name)

    if not all(os.path.exists(f(n)) for n in ("ca.pem", "server.crt", "server.key", "client.crt", "client.key")):
        sh(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "825", "-subj", "/CN=TrueOpen node local CA",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", f("ca.key"), "-out", f("ca.pem")])
        for who, name, use, extra in (("server", SERVER_NAME, "serverAuth", ",IP:127.0.0.1"), ("client", CLIENT_NAME, "clientAuth", "")):
            sh(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", f"/CN={name}", "-keyout", f(who + ".key"), "-out", f(who + ".csr")])
            pathlib.Path(f(who + ".ext")).write_text(
                f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={use}\nsubjectAltName=DNS:{name}{extra}\n")
            sh(["openssl", "x509", "-req", "-days", "825", "-in", f(who + ".csr"), "-CA", f("ca.pem"), "-CAkey", f("ca.key"), "-CAcreateserial", "-extfile", f(who + ".ext"), "-out", f(who + ".crt")])
            os.unlink(f(who + ".csr"))
            os.unlink(f(who + ".ext"))
        os.unlink(f("ca.key"))  # no further certificate is ever signed with it
    for name in os.listdir(folder):
        os.chmod(f(name), 0o600)
        os.chown(f(name), user.pw_uid, user.pw_gid)
    pub = subprocess.run(["openssl", "x509", "-in", f("server.crt"), "-pubkey", "-noout"], capture_output=True, check=True).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub, capture_output=True, check=True).stdout
    return hashlib.sha256(der).hexdigest()


def node_config(cfg: Dict[str, Any], pin: str) -> Dict[str, Any]:
    """cortexd's configuration. Written as JSON, which is valid YAML."""
    root, net, port, rows = cfg["root"], cfg["net"], cfg["ports"], cfg["rows"]
    ref = [f"{r['chain_model_id']}@{r['profile_version']}" for r in rows]
    data = os.path.join(root, "data")
    node: Dict[str, Any] = {"rpc_endpoint": net["rpc_endpoint"], "rest_endpoint": net["rest_endpoint"]}
    if net.get("node_tls_pubkey_hash"):
        node["tls"] = {"pubkey_hash": net["node_tls_pubkey_hash"]}
    diffusion: Dict[str, Any] = {
        "registry_path": f"{root}/registry/registry.json", "registry_sha256": rows[0]["registry_sha256"], "state_dir": f"{data}/diffusion",
        "generate_queue_wait_ms": 120000, "opening_poll_ms": 3000}
    if cfg["engine"] == "video":
        diffusion.update({"service_url": f"http://127.0.0.1:{port['engine']}", "data_listen": f"127.0.0.1:{port['data']}", "data_public_base_url": f"http://127.0.0.1:{port['data']}"})
    else:
        tls = f"{root}/secrets/tls"
        diffusion.update({
            "service_url": f"https://127.0.0.1:{port['tunnel']}", "mm7_loopback": True, "mm7_loopback_secret_file": f"{root}/secrets/loopback", "mm7_bearer_token_file": f"{root}/secrets/api_key",
            "mm7_mtls_ca_file": f"{tls}/ca.pem", "mm7_mtls_pubkey_hash": pin, "mm7_mtls_client_cert_file": f"{tls}/client.crt", "mm7_mtls_client_key_file": f"{tls}/client.key",
            "mm7_mtls_server_name": SERVER_NAME, "mm7_max_opening_bytes": cfg["max_opening_bytes"], "mm7_max_stage_bundle_bytes": 75497472})
    return {
        "mode": "real", "chain_id": net["chain_id"], "admin": {"uds_path": f"{root}/run/cortexd.sock"}, "node": node,
        "keeper": {"poll_interval_ms": 500, "event_fetch_concurrency": 4, "max_lag_blocks": 40, "read_behind_blocks": 1, "fast_join_lookback_blocks": 7200},
        "task_execution": {"retry_delay_ms": 2000, "max_retry_delay_ms": 15000, "max_retry_attempts": 1000, "max_output_bytes": 67108864, "input_resolver": "nexus"},
        "nexus": {"allow_insecure_descriptor": False},
        "tx": {"enabled": True, "max_fee_amount": 2000000, "fee_denom": net.get("fee_denom", "uusdc"), "max_attempts": 5, "poll_attempts": 450, "gas_limit": 2000000},
        "artifacts": {"root": f"{data}/evidence"}, "store": {"path": f"{data}/store"}, "model_manifest": {"cache_dir": f"{data}/manifests"},
        "signer": {"uri": f"file://{root}/keys", "password_file": f"{root}/keys/password", "readiness_proof_interval_ms": 30000},
        "self_rescue": {"enabled": False}, "challenge_verifier": {"enabled": False}, "health": {"bind": f"127.0.0.1:{port['health']}"},
        "local_identity": {"operator_address": cfg["operator"], "service_key_ref": "service.json", "model_service_id": f"onboarding-{cfg['engine']}",
                           "supported_model_profiles": [f"{x}={r['profile_kind']}" for x, r in zip(ref, rows)]},
        "model_management": {"max_concurrency": 1},
        "dispatch": {
            "builders": cfg["builders"], "retiring_builders": [], "evidence_retention_blocks": 201600,
            "handraise": {"heartbeat_ms": 10000, "ttl_ms": 30000, "min_change_interval_ms": 500}, "min_price_bid": {x: r["min_price_bid"] for x, r in zip(ref, rows)},
            "stream": {"keepalive_ms": 15000, "max_missed": 3}, "receipt_rescue_margin_blocks": 5, "omission": {"roster_grace_blocks": 20, "challenge_margin_blocks": 5},
            "honour_chain_pause": True, "intake_gate": {"file": f"{root}/run/intake.json", "max_age_s": 15}},
        "diffusion": diffusion,
        "audit_material": {"enabled": True, "key_dir": f"{root}/ram/audit-keys", "key_service_listen": f"0.0.0.0:{port['keys']}",
                           "key_service_endpoint": f"https://{cfg['public_host']}:{cfg['public_port']}"}}


def stunnel_config(cfg: Dict[str, Any]) -> str:
    tls = f"{cfg['root']}/secrets/tls"
    return f"""foreground = yes
pid =
socket = l:TCP_NODELAY=1
socket = r:TCP_NODELAY=1
[engine]
client = no
accept = 127.0.0.1:{cfg['ports']['tunnel']}
connect = 127.0.0.1:{cfg['ports']['engine']}
sslVersionMin = TLSv1.3
CAfile = {tls}/ca.pem
cert = {tls}/server.crt
key = {tls}/server.key
verifyChain = yes
checkHost = {CLIENT_NAME}
TIMEOUTbusy = 720
TIMEOUTidle = 720
"""


def service_specs(cfg: Dict[str, Any]) -> List[Dict[str, Any]]:
    root, usable = cfg["root"], max(1, int(hostinfo.cpu_quota()[1]))
    threads = str(min(4, usable))
    engine_env = {
        "TRUEOPEN_ENGINE_WEIGHTS": f"{root}/weights", "TRUEOPEN_ENGINE_REGISTRY": f"{root}/registry", "TRUEOPEN_ENGINE_ENTRIES": ",".join(r["registry_entry"] for r in cfg["rows"]),
        "TRUEOPEN_ENGINE_CHAIN_MODEL_IDS": ",".join("0x" + r["chain_model_id"] for r in cfg["rows"]), "TRUEOPEN_ENGINE_LISTEN": f"127.0.0.1:{cfg['ports']['engine']}",
        "TRUEOPEN_ENGINE_SECRETS": f"{root}/secrets", "TRUEOPEN_ENGINE_DATA": f"{root}/data/engine", "TRUEOPEN_ENGINE_CHAIN_REST": cfg["net"]["rest_endpoint"],
        "CUDA_VISIBLE_DEVICES": str(cfg["gpu"]), "OMP_NUM_THREADS": threads, "MKL_NUM_THREADS": threads, "OPENBLAS_NUM_THREADS": threads, "HOME": f"{root}/data/engine"}
    out = [{"name": "engine", "argv": [f"{root}/engine/bin/start"], "env": engine_env, "after": [], "writable": [f"{root}/data", "/dev/shm"]}]
    if cfg["engine"] != "video":
        out.append({"name": "tunnel", "argv": [shutil.which("stunnel4") or shutil.which("stunnel") or "stunnel", f"{root}/etc/stunnel.conf"], "env": {}, "after": ["engine"], "writable": [f"{root}/run"]})
    out.append({"name": "gate", "argv": [shutil.which("python3") or "python3", "-m", "onboard", "gate", "--root", root],
                "env": {"PYTHONPATH": f"{root}/lib", "PYTHONDONTWRITEBYTECODE": "1"}, "after": [], "writable": [f"{root}/run"]})
    out.append({"name": "node", "argv": [f"{root}/bin/cortexd", "-config", f"{root}/etc/cortexd.yaml"], "env": {"CORTEX_RELEASE_SLOT_AT_DELIVERY": "true", "HOME": f"{root}/data"},
                "after": ["gate"] + (["tunnel"] if cfg["engine"] != "video" else ["engine"]), "writable": [f"{root}/data", f"{root}/run", f"{root}/ram"]})
    return out


def unsigned_tx(message: Dict[str, Any]) -> Dict[str, Any]:
    """For messages noded has no subcommand for: signed with `noded tx sign`, sent with `noded tx broadcast`."""
    return {"body": {"messages": [message], "memo": "", "timeout_height": "0", "extension_options": [], "non_critical_extension_options": []},
            "auth_info": {"signer_infos": [], "fee": {"amount": [], "gas_limit": "2000000", "payer": "", "granter": ""}}, "signatures": []}


def write_transactions(cfg: Dict[str, Any], journal: Journal) -> None:
    folder = os.path.join(cfg["root"], "transactions")
    messages = {"role-lock": {"@type": "/hub.v1.MsgSwitchServiceRoleLock", "operator_address": cfg["operator"], "new_role": "SERVICE_ROLE_LOCK_V1_WORKER"}}
    for r in cfg["rows"]:
        messages["env-class-" + r["model"]] = {"@type": "/task.v1.MsgDeclareOperatorEnvClass", "operator_address": cfg["operator"], "env_class_id": r["env_class_id"],
                                               "model_id": base64.b64encode(bytes.fromhex(r["chain_model_id"])).decode()}
    for name, message in messages.items():
        journal.write(f"{folder}/{name}.json", json.dumps(unsigned_tx(message), indent=1) + "\n")


def next_steps(cfg: Dict[str, Any]) -> None:
    root, net, op = cfg["root"], cfg["net"], cfg["operator"]
    reg = json.loads(pathlib.Path(root, "keys", "registration.json").read_text())
    flags = f"--chain-id {net['chain_id']} --node {net['rpc_endpoint']} --from <operator-key>"
    folder = os.path.join(root, "transactions")
    step("接下来由你完成", "What you do next")
    say("以下交易用你自己的钱包，在保管操作者私钥的那台机器上签名；不要把私钥拷到这台 GPU 机器。noded 来自 github.com/TrueOpen/validator。",
        "Sign these with your own wallet, on the machine that holds the operator key; do not copy that key to this GPU machine. noded comes from github.com/TrueOpen/validator.")
    say(f"1. 给操作者地址 {op} 转入保证金。单笔订单的上限是保证金的 1/400；测试网现有节点交 5,000 USDC（5000000000）。",
        f"1. Fund the operator address {op} with the bond. One order can be worth at most 1/400 of it; nodes now on testnet bond 5,000 USDC (5000000000).")
    say("2. 注册并交保证金，把 <ATOMIC_UNITS> 换成金额：", "2. Register and bond; replace <ATOMIC_UNITS> with the amount:")
    action = reg["stake_service_action"].replace("\\u003c", "<").replace("\\u003e", ">")
    print(f"\n   noded tx hub stake-service {op} --action '{action}' {flags}\n")
    say(f"3. 锁定为推理角色：把 {folder}/role-lock.json 拷过去，签名并广播：", f"3. Lock the role to inference: copy {folder}/role-lock.json over, sign and broadcast it:")
    print(f"\n   noded tx sign role-lock.json {flags} --output-document signed.json && noded tx broadcast signed.json --node {net['rpc_endpoint']}\n")
    say("4. 声明支持的模型：", "4. Declare the models:")
    for r in cfg["rows"]:
        print(f"   noded tx hub declare-model-support {op} {r['chain_model_id']} true false {flags}")
    print()
    say("5. 声明硬件环境类，签名和广播方法同第 3 步。漏了这步节点会一直没有订单，而且不报错：", "5. Declare the environment class, signed and sent as in step 3. Without it the node never gets an order and does not say why:")
    for r in cfg["rows"]:
        print(f"   {folder}/env-class-{r['model']}.json")
    service = reg["service_address"]
    say(f"6. 给服务地址 {service} 转一小笔 USDC，例如 1 USDC（不是操作者地址）。地址没收过币就没有链上账户，节点发不出任何交易：",
        f"6. Send a small amount of USDC, for example 1 USDC, to the service address {service} (not the operator address). An address that never received coins has no account on chain, and the node could not send any transaction:")
    print(f"\n   noded tx bank send <operator-key> {service} 1000000{net.get('fee_denom', 'uusdc')} --chain-id {net['chain_id']} --node {net['rpc_endpoint']}\n")
    say(f"到账后 {net['rest_endpoint'].rstrip('/')}/cosmos/auth/v1beta1/accounts/{service} 返回 200；返回 404 就是还没到账。以后换服务密钥时，也要先给新地址转币，再提交换钥交易。",
        f"Once it has arrived, {net['rest_endpoint'].rstrip('/')}/cosmos/auth/v1beta1/accounts/{service} answers 200; 404 means it has not. When you replace the service key later, fund the new address the same way before you send the rotation.")
    say(f"7. 确认 {cfg['public_host']}:{cfg['public_port']} 从外网能连到本机端口 {cfg['ports']['keys']}。",
        f"7. Make sure {cfg['public_host']}:{cfg['public_port']} reaches this machine's port {cfg['ports']['keys']} from outside.")
    say(f"8. 启动：./node.sh start --root {root}。它会先体检并核对链上注册，不合格就不启动。",
        f"8. Start: ./node.sh start --root {root}. It checks the machine and the registration first and does not start if either fails.")
    say("注意：抽查的订单没按时交核验材料，第一次就罚保证金的 50%。不要在有订单时断电或强制关机；停机前先运行 ./node.sh pause，等订单做完再 stop。",
        "Note: a sampled order whose audit material is late costs 50% of the bond the first time. Do not cut the power while orders are open; run ./node.sh pause first, let them finish, then stop.", "!")


def reachable_by_service_user(root: str) -> bool:
    """The services do not run as root, so every directory above must be open to them."""
    parents = [p for p in pathlib.Path(root).parents if p.exists()]
    return all(p.stat().st_mode & 0o001 for p in parents)


def install(target: Target, operator: str, port_base: int, bin_dir: str = "") -> int:
    if target.net is None:
        raise Refused("请用 --network 给出网络文件。", "Give the network file with --network.")
    prefix = target.net.get("address_prefix", "trueopen")
    if not ADDRESS.match(operator) or not operator.startswith(prefix + "1"):
        raise Refused(f"--operator 要是 {prefix}1 开头的地址。", f"--operator must be an address starting with {prefix}1.")
    if not target.public_host:
        raise Refused("请用 --public-host 给出外网能连到的 IP 或域名。", "Give the address reachable from outside with --public-host.")
    if not re.fullmatch(r"[A-Za-z0-9.-]+", target.public_host):
        raise Refused("--public-host 只能是 IPv4 或域名。", "--public-host must be an IPv4 address or a host name.")
    root = target.root
    if not re.fullmatch(r"/[A-Za-z0-9._/-]+", root):
        raise Refused("--root 要是不含空格的绝对路径。", "--root must be an absolute path without spaces.")
    if not reachable_by_service_user(root) or (hostinfo.has_systemd() and root.startswith(("/home/", "/root/", "/run/user/"))):
        raise Refused(f"服务用普通用户运行，进不了 {root}。请把 --root 放到 /opt 或单独挂载的数据盘。", f"The services run as an ordinary user that cannot enter {root}. Put --root under /opt or on a data volume of its own.")
    if target.installed and "active" in services.manager(services.load(root)).status().values():
        raise Refused("节点正在运行。先 ./node.sh pause，等订单做完，再 stop，然后重新安装。", "The node is running. ./node.sh pause, let its orders finish, stop, then install again.")

    step("1/8 检查这台机器（还没有做任何改动）", "1/8 Checking this machine (nothing is changed yet)")
    if not show(examine(target)):
        raise Refused("体检没有通过，没有安装任何东西。按上面的提示修好后重新运行。", "The check failed and nothing was installed. Fix the points above and run this again.")
    rows = pick_rows(target)
    specs = [tables.model(target.table, r["model"]) for r in rows]
    engine = specs[0]["engine"]
    rows = [{**r, "profile_kind": s["profile_kind"]} for r, s in zip(rows, specs)]
    if bin_dir:
        programs = {}
        for name in ("cortexd", "cortexctl"):
            path = os.path.join(bin_dir, name)
            if not os.path.isfile(path):
                raise Refused(f"--bin-dir 里没有 {name}。什么都没有安装。", f"--bin-dir holds no {name}. Nothing was installed.")
            programs[name] = {"url": path, "sha256": fetch.sha256_file(path)}
    else:
        programs = {name: source_of(target.net, "programs", name) for name in ("cortexd", "cortexctl")}
    package = source_of(target.net, "engines", engine)
    try:
        builders = [b["address"] for b in Chain(target.net).builders()]
    except ChainError as err:
        raise Refused(f"读网关名单失败：{err}", f"Could not read the gateway list: {err}") from None
    cfg: Dict[str, Any] = {
        "format": 1, "root": root, "instance": pathlib.Path(root).name, "engine": engine, "operator": operator, "net": target.net, "rows": rows, "gpu": target.gpu_index,
        "builders": builders, "ports": {k: port_base + v for k, v in PORTS.items()}, "public_host": target.public_host, "public_port": target.public_port,
        "max_opening_bytes": max(s["max_opening_bytes"] for s in specs), "user": SERVICE_USER, "systemd": hostinfo.has_systemd()}

    step("2/8 系统软件、用户和目录", "2/8 System packages, user and directories")
    os_packages()
    user = ensure_user()
    os.makedirs(root, exist_ok=True)
    journal = Journal(root)
    for name, mode, owned in (("bin", 0o755, False), ("etc", 0o755, False), ("lib", 0o755, False), ("registry", 0o755, False), ("engine", 0o755, False), ("state", 0o755, False), ("transactions", 0o755, False),
                              ("weights", 0o755, False), ("data", 0o750, True), ("data/engine", 0o750, True), ("log", 0o755, True), ("run", 0o755, True), ("keys", 0o700, True), ("secrets", 0o700, True), ("secrets/tls", 0o700, True)):
        path = os.path.join(root, name)
        os.makedirs(path, exist_ok=True)
        os.chmod(path, mode)
        if owned:
            # All of it: a new container may give the user another number.
            for base, folders, names in os.walk(path):
                for item in [base] + [os.path.join(base, n) for n in folders + names]:
                    os.lchown(item, user.pw_uid, user.pw_gid)
        if name == "data":
            journal.add("data", path=path)
        elif "/" not in name and name not in ("keys", "weights", "state"):
            journal.add("tree", path=path)
    shutil.copytree(pathlib.Path(__file__).parent, os.path.join(root, "lib", "onboard"), dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__"))
    pathlib.Path(root, "lib", "support-table.json").write_text(json.dumps(target.table, ensure_ascii=False, indent=1) + "\n")

    step("3/8 节点程序", "3/8 Node programs")
    for name, source in programs.items():
        dest = os.path.join(root, "bin", name)
        fetch.fetch_or_copy(source, dest, name)
        os.chmod(dest, 0o755)

    step("4/8 登记文件和模型文件（可能要很久，断了可以重跑）", "4/8 Registration file and model files (may take long; run again if interrupted)")
    registry = os.path.join(root, "registry", "registry.json")
    fetch.download(rows[0]["registry_url"], registry, rows[0]["registry_sha256"], "registry.json")
    entries = json.loads(pathlib.Path(registry).read_text())["models"]
    journal.add("weights", path=os.path.join(root, "weights"))
    items = list(dict.fromkeys(i for r, s in zip(rows, specs) for i in fetch.weight_items(s, entries[r["registry_entry"]])))
    fetch.fetch_weights(items, os.path.join(root, "weights"))

    step("5/8 推理引擎", "5/8 Inference engine")
    archive, mark = os.path.join(root, "state", "engine.tar.gz"), os.path.join(root, "engine", ".installed")
    if os.path.exists(mark) and pathlib.Path(mark).read_text() == package["sha256"]:
        say("引擎已安装。", "The engine is installed.", "✓")
    else:
        fetch.fetch_or_copy(package, archive, f"engine-{engine}")
        shutil.rmtree(os.path.join(root, "engine"), ignore_errors=True)
        fetch.unpack(archive, os.path.join(root, "engine"))
        for part in ("bin/install", "bin/start"):
            if not os.access(os.path.join(root, "engine", part), os.X_OK):
                raise Refused(f"引擎包里没有可执行的 {part}。", f"The engine package has no executable {part}.")
        sh([os.path.join(root, "engine", "bin", "install"), os.path.join(root, "engine")])
        pathlib.Path(mark).write_text(package["sha256"])
        os.unlink(archive)
        say("引擎安装完成。", "Engine installed.", "✓")

    step("6/8 密钥和证书（只写在本机，不会显示）", "6/8 Keys and certificates (written on this machine only, never shown)")
    make_keys(cfg, user, journal)
    for name in ("loopback", "verifier_token", "api_key"):
        write_secret(os.path.join(root, "secrets", name), secrets.token_hex(32), user)
    pin = make_certificates(os.path.join(root, "secrets", "tls"), user)

    step("7/8 配置和服务", "7/8 Configuration and services")
    cfg["services"] = service_specs(cfg)
    journal.write(f"{root}/etc/cortexd.yaml", "# Written by deploy/onboarding. JSON is valid YAML.\n" + json.dumps(node_config(cfg, pin), indent=1) + "\n")
    if engine != "video":
        journal.write(f"{root}/etc/stunnel.conf", stunnel_config(cfg))
    journal.write(f"{root}/state/install.json", json.dumps(cfg, indent=1) + "\n")
    write_transactions(cfg, journal)
    journal.add("mount", path=os.path.join(root, "ram"))
    services.manager(cfg).install(journal)
    say("服务已写好，还没有启动。" if cfg["systemd"] else "这里没有 systemd，将由自带的守护进程管理；还没有启动。",
        "Services are written and not started." if cfg["systemd"] else "There is no systemd here; the built-in supervisor will run the services. Nothing is started yet.", "✓")

    step("8/8 完成", "8/8 Done")
    next_steps(cfg)
    return 0
