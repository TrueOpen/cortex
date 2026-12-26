"""The support table (card x model) and the network file."""
from __future__ import annotations

import json
import pathlib
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from .ui import Refused

HERE = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_TABLE = HERE / "support-table.json"


def load_table(path: Optional[str] = None) -> Dict[str, Any]:
    with open(path or DEFAULT_TABLE, encoding="utf-8") as fh:
        table = json.load(fh)
    if table.get("format") != 1:
        raise Refused("支持表格式不认识。", "The support table has an unknown format.")
    return table


def card_for(table: Dict[str, Any], gpu_name: str, vram_mib: int) -> Optional[Dict[str, Any]]:
    """The card must match by its exact name and by its memory size."""
    for card in table["cards"]:
        low, high = card["vram_mib"]
        if card["gpu_name"] == gpu_name and low <= vram_mib <= high:
            return card
    return None


def model(table: Dict[str, Any], model_id: str) -> Dict[str, Any]:
    for row in table["models"]:
        if row["id"] == model_id:
            return row
    raise Refused(f"支持表里没有模型 {model_id}。", f"The support table has no model {model_id}.")


def rows_for(table: Dict[str, Any], card: Optional[Dict[str, Any]], chain_id: Optional[str] = None) -> List[Dict[str, Any]]:
    if card is None:
        return []
    return [r for r in table["support"] if r["card"] == card["id"] and r["calibrated"] and r["registered"]
            and (chain_id is None or r["network"] == chain_id)]


def cpu_ok(row: Dict[str, Any], cpu_model: str) -> bool:
    return not row.get("cpu_model") or row["cpu_model"] == cpu_model


_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def load_network(path: str) -> Dict[str, Any]:
    try:
        with open(path, encoding="utf-8") as fh:
            net = json.load(fh)
    except FileNotFoundError:
        raise Refused(f"找不到网络文件 {path}。请用 TrueOpen 提供的文件，或复制 networks/testnet.example.json 填写。",
                      f"Network file {path} not found. Use the one TrueOpen gives you, or fill in a copy of networks/testnet.example.json.") from None
    bad = []
    for key, schemes in (("rpc_endpoint", ("https", "http")), ("rest_endpoint", ("https", "http"))):
        value = net.get(key, "")
        parts = urlsplit(value)
        host = parts.hostname or ""
        if parts.scheme not in schemes or not host or host.upper().endswith("_HOST"):
            bad.append(key)
        elif parts.scheme == "http" and host not in ("127.0.0.1", "::1", "localhost"):
            bad.append(key + " (https)")
    if not net.get("chain_id"):
        bad.append("chain_id")
    pin = net.get("node_tls_pubkey_hash", "")
    if pin and not _HEX64.match(pin):
        bad.append("node_tls_pubkey_hash")
    if bad:
        raise Refused(f"网络文件 {path} 缺这些项或格式不对：{', '.join(bad)}", f"Network file {path} lacks or has malformed: {', '.join(bad)}")
    return net
