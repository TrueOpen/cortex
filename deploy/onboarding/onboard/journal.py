"""Records what an install changed, so that it can be undone and run again."""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import time
from typing import Any, Dict, List

from .ui import say


class Journal:
    """state/journal.json under the install root: one entry per change, oldest first."""

    def __init__(self, root: str):
        self.root = pathlib.Path(root)
        self.path = self.root / "state" / "journal.json"
        self.entries: List[Dict[str, Any]] = json.loads(self.path.read_text()) if self.path.exists() else []

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.entries, indent=1))
        os.replace(tmp, self.path)

    def add(self, kind: str, **fields: Any) -> None:
        entry = {"kind": kind, **fields}
        if not any({k: v for k, v in e.items() if k != "at"} == entry for e in self.entries):
            self.entries.append({**entry, "at": int(time.time())})
            self._save()

    def write(self, path: str, content: str, mode: int = 0o644) -> bool:
        """Writes a file unless it already has this content. The first version found is kept for rollback."""
        p = pathlib.Path(path)
        if p.exists() and p.read_text() == content:
            os.chmod(p, mode)
            return False
        known = any(e["kind"] == "file" and e["path"] == str(p) for e in self.entries)
        backup = ""
        if p.exists() and not known:
            backup = str(self.root / "state" / "backup" / str(p).strip("/").replace("/", "__"))
            pathlib.Path(backup).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, backup)
        if not known:
            self.add("file", path=str(p), backup=backup)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + ".new")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w") as fh:
            fh.write(content)
        os.chmod(tmp, mode)
        os.replace(tmp, p)
        return True

    def rollback(self, services: Any, purge_weights: bool = False) -> None:
        """Undoes the entries, newest first. Keys are never deleted: a bond may depend on them."""
        kept = []
        for entry in reversed(self.entries):
            kind = entry["kind"]
            if kind == "unit":
                services.remove(entry["name"])
            elif kind == "file":
                p = pathlib.Path(entry["path"])
                if entry["backup"] and os.path.exists(entry["backup"]):
                    shutil.copy2(entry["backup"], p)
                elif p.exists():
                    p.unlink()
            elif kind == "mount":
                services.unmount(entry["path"])
            elif kind == "tree":
                shutil.rmtree(entry["path"], ignore_errors=True)
            elif kind == "weights":
                if purge_weights:
                    shutil.rmtree(entry["path"], ignore_errors=True)
                else:
                    kept.append(entry)
            elif kind in ("keys", "data"):
                kept.append(entry)
        self.entries = list(reversed(kept))
        self._save()
        for entry in self.entries:
            if entry["kind"] == "keys":
                say(f"密钥保留在 {entry['path']}。保证金退出前不要删除。", f"Keys kept in {entry['path']}. Do not delete them before the bond is withdrawn.")
            elif entry["kind"] == "data":
                say(f"订单记录保留在 {entry['path']}。还有未结清的订单时删除它会被处罚。", f"Order records kept in {entry['path']}. Deleting them while orders are open can be penalised.")
            else:
                say(f"模型文件保留在 {entry['path']}，加 --purge-weights 才删除。", f"Model files kept in {entry['path']}; add --purge-weights to delete them.")
