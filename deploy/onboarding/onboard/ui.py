"""Chinese and English output. Secrets never pass through here."""
from __future__ import annotations

import os
import sys

LANG = os.environ.get("ONBOARD_LANG", "both")


class Refused(Exception):
    """The installer or a command stops here; nothing after this point ran."""

    def __init__(self, zh: str, en: str):
        super().__init__(en)
        self.zh, self.en = zh, en


def text(zh: str, en: str, sep: str = "\n   ") -> str:
    if LANG == "zh":
        return zh
    if LANG == "en":
        return en
    return zh if zh == en else zh + sep + en


def say(zh: str, en: str, mark: str = "") -> None:
    print((mark + " " if mark else "") + text(zh, en), flush=True)


def step(zh: str, en: str) -> None:
    print("\n== " + text(zh, en, " / "), flush=True)


def fail(zh: str, en: str) -> None:
    sys.stdout.flush()  # keep the order when both go to one file
    print("✗ " + text(zh, en), file=sys.stderr, flush=True)
