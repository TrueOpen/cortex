"""Writes cortexd's intake signal (dispatch.intake_gate.file).

cortexd compares itself only with the chain node it is connected to, so it
cannot see that this node itself is behind. This process looks at the age of
the newest block, and at a second chain node when one is configured, and stops
new orders while either is late. Orders already accepted are not affected.
"""
from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, Tuple

from .chain import Chain, ChainError
from .doctor import NODE_LAG_BLOCKS

POLL_S = 4.0
MAX_BLOCK_AGE_S = 20.0
BAD_TO_CLOSE, GOOD_TO_OPEN = 2, 4


def look(net: Dict[str, Any]) -> Tuple[bool, str]:
    """One reading: (chain node is current, reason)."""
    try:
        chain = Chain(net)
        st = chain.status()
        if st["catching_up"]:
            return False, "chain node is catching up"
        if st["block_age_s"] > MAX_BLOCK_AGE_S:
            return False, f"newest block is {st['block_age_s']:.0f} s old"
        second = net.get("second_rpc_endpoint")
        if second:
            try:
                other = Chain({**net, "rpc_endpoint": second, "node_tls_pubkey_hash": ""}).status()["height"]
            except ChainError:
                return True, "second chain node unreachable"
            if other - st["height"] >= NODE_LAG_BLOCKS:
                return False, f"chain node is {other - st['height']} blocks behind"
        return True, "ok"
    except (ChainError, OSError, KeyError, ValueError) as err:
        return False, f"chain node unreadable: {err}"


class Hysteresis:
    """Starts closed. Two late readings close it, four good ones in a row open it."""

    def __init__(self) -> None:
        self.open, self.bad, self.good = False, 0, 0

    def feed(self, ok: bool) -> bool:
        self.good, self.bad = (self.good + 1, 0) if ok else (0, self.bad + 1)
        if self.open and self.bad >= BAD_TO_CLOSE:
            self.open = False
        elif not self.open and self.good >= GOOD_TO_OPEN:
            self.open = True
        return self.open


def write_signal(path: str, accept: bool, reason: str) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump({"accept": accept, "reason": reason, "updated": int(time.time())}, fh)
    os.replace(tmp, path)


def serve(cfg: Dict[str, Any]) -> int:
    path, pause = os.path.join(cfg["root"], "run", "intake.json"), os.path.join(cfg["root"], "state", "pause")
    gate, before = Hysteresis(), None
    while True:
        ok, reason = look(cfg["net"])
        accept = gate.feed(ok)
        if os.path.exists(pause):
            accept, reason = False, "paused by the operator"
        elif not accept and ok:
            reason = "waiting for steady readings"
        write_signal(path, accept, reason)
        if accept != before:
            print(f"{time.strftime('%FT%T')} intake {'open' if accept else 'closed'}: {reason}", flush=True)
            before = accept
        time.sleep(POLL_S)
