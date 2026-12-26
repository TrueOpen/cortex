"""Downloads with resume; nothing is used before its SHA-256 matches."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import tarfile
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, NamedTuple, Optional

from .ui import Refused, say

AGENT = {"User-Agent": "gpu-node-onboarding"}
CHUNK = 1 << 20
ATTEMPTS = 6


class Item(NamedTuple):
    repo: str
    revision: str
    repo_path: str   # path inside the repository
    dest: str        # path under the weights directory
    size: Optional[int]
    sha256: str


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(16 * CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def download(url: str, dest: str, sha256: str, label: str = "") -> bool:
    """Fetches url to dest unless dest already has that hash. True when it downloaded."""
    label = label or os.path.basename(dest)
    path = pathlib.Path(dest)
    if path.exists():
        if sha256_file(dest) == sha256:
            say(f"已有且哈希一致：{label}", f"Present, hash matches: {label}", "✓")
            return False
        say(f"已有文件哈希不一致，重新下载：{label}", f"Present but the hash differs, downloading again: {label}", "!")
        path.unlink()
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(path.name + ".part")
    last = ""
    for attempt in range(ATTEMPTS):
        have = part.stat().st_size if part.exists() else 0
        req = urllib.request.Request(url, headers={**AGENT, **({"Range": f"bytes={have}-"} if have else {})})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                mode = "ab" if have and resp.status == 206 else "wb"
                with open(part, mode) as fh:
                    shutil.copyfileobj(resp, fh, CHUNK)
        except urllib.error.HTTPError as err:
            if err.code == 404:
                raise FileNotFoundError(url) from None
            last = f"HTTP {err.code}"
            if err.code == 416:  # the part is already complete, or too long
                pass
            elif err.code in (401, 403):
                raise Refused(f"没有权限下载 {label}（{last}）。", f"Not allowed to download {label} ({last}).") from None
            else:
                time.sleep(min(30, 2 ** attempt))
                continue
        except (OSError, urllib.error.URLError) as err:
            last = str(err)
            time.sleep(min(30, 2 ** attempt))
            continue
        got = sha256_file(str(part))
        if got == sha256:
            os.replace(part, path)
            say(f"下载完成，哈希一致：{label}", f"Downloaded, hash matches: {label}", "✓")
            return True
        last = f"sha256 {got}, expected {sha256}"
        part.unlink()
    raise Refused(f"下载失败：{label}（{last}）。换个网络，或用 HF_ENDPOINT 指定镜像后重试；已下载的部分会接着用。",
                  f"Download failed: {label} ({last}). Try another network, or a mirror in HF_ENDPOINT; the part already fetched is reused.")


def fetch_or_copy(source: Dict[str, str], dest: str, label: str) -> None:
    """source is {"url", "sha256"}; a url may also be a local path."""
    url = source["url"]
    if "://" in url:
        if not url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            raise Refused(f"{label} 的下载地址必须是 https。", f"The address of {label} must be https.")
        download(url, dest, source["sha256"], label)
        return
    if not os.path.isfile(url):
        raise Refused(f"找不到 {label}：{url}", f"{label} not found: {url}")
    if sha256_file(url) != source["sha256"]:
        raise Refused(f"{label} 的哈希和网络文件不一致。", f"The hash of {label} differs from the network file.")
    pathlib.Path(dest).parent.mkdir(parents=True, exist_ok=True)
    if not os.path.exists(dest) or sha256_file(dest) != source["sha256"]:
        shutil.copyfile(url, dest)


def weight_items(model: Dict[str, Any], entry: Dict[str, Any]) -> List[Item]:
    """The files the registration pins (path, size, hash) and where each comes from."""
    src, items = model["weights"], []
    other = src.get("other_repo")
    if "weights" in entry:
        rows = [(w["file"], w["bytes"], w["sha256"]) for w in entry["weights"].values()]
    else:
        rows = [(path, size, sha) for path, (size, sha) in entry["files"].items()]
    for path, size, sha in rows:
        origin = other if other and path.endswith(tuple(other["suffixes"])) else src
        items.append(Item(origin["repo"], origin["revision"], src.get("path_prefix", "") + path, path, size, sha))
    for repo, revision, path, sha in src.get("extra", []):
        items.append(Item(repo, revision, path, "extra/" + repo.split("/")[1] + "/" + path, None, sha))
    return items


def hf_url(item: Item, path: Optional[str] = None) -> str:
    base = os.environ.get("HF_ENDPOINT", "https://huggingface.co").rstrip("/")
    return f"{base}/{item.repo}/resolve/{item.revision}/{path or item.repo_path}"


def find_moved(item: Item) -> str:
    """Repositories move files between folders; the hash, not the path, is registered."""
    base = os.environ.get("HF_ENDPOINT", "https://huggingface.co").rstrip("/")
    with urllib.request.urlopen(urllib.request.Request(f"{base}/api/models/{item.repo}/revision/{item.revision}", headers=AGENT), timeout=60) as resp:
        names = [s["rfilename"] for s in json.loads(resp.read()).get("siblings", [])]
    tail = "/" + os.path.basename(item.repo_path)
    hits = [n for n in names if ("/" + n).endswith(tail)]
    if not hits:
        raise Refused(f"{item.repo} 里找不到 {item.repo_path}", f"{item.repo_path} not found in {item.repo}")
    return hits[0]


def fetch_weights(items: List[Item], folder: str) -> None:
    for i, item in enumerate(items, 1):
        dest, label = os.path.join(folder, item.dest), f"[{i}/{len(items)}] {item.dest}"
        try:
            download(hf_url(item), dest, item.sha256, label)
        except FileNotFoundError:
            download(hf_url(item, find_moved(item)), dest, item.sha256, label)


def unpack(archive: str, folder: str) -> None:
    """Extracts a tar.gz, refusing entries that would leave the folder."""
    os.makedirs(folder, exist_ok=True)
    base = os.path.realpath(folder)
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar.getmembers():
            target = os.path.realpath(os.path.join(base, member.name))
            link = os.path.realpath(os.path.join(os.path.dirname(target), member.linkname)) if member.issym() else \
                os.path.realpath(os.path.join(base, member.linkname)) if member.islnk() else target
            inside = all(p == base or p.startswith(base + os.sep) for p in (target, link))
            if not inside or not (member.isfile() or member.isdir() or member.issym() or member.islnk()):
                raise Refused(f"安装包里有越界的文件：{member.name}", f"The package holds an unsafe entry: {member.name}")
        tar.extractall(base)
