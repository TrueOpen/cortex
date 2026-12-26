"""Read-only chain queries over the public REST and RPC endpoints."""
from __future__ import annotations

import datetime
import email.utils
import hashlib
import json
import socket
import ssl
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

TIMEOUT = 10.0


class ChainError(Exception):
    pass


def _open(url: str, insecure: bool = False):
    ctx = ssl._create_unverified_context() if insecure else None
    req = urllib.request.Request(url, headers={"User-Agent": "gpu-node-onboarding"})
    return urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx)


def spki_sha256(host: str, port: int) -> str:
    """SHA-256 of the server key (SubjectPublicKeyInfo), as cortexd pins it. Needs openssl."""
    import subprocess
    ctx = ssl._create_unverified_context()
    with socket.create_connection((host, port), timeout=TIMEOUT) as raw, ctx.wrap_socket(raw, server_hostname=host) as tls:
        der = tls.getpeercert(binary_form=True)
    pub = subprocess.run(["openssl", "x509", "-inform", "DER", "-pubkey", "-noout"], input=der, capture_output=True, check=True).stdout
    key = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub, capture_output=True, check=True).stdout
    return hashlib.sha256(key).hexdigest()


class Chain:
    def __init__(self, net: Dict[str, Any]):
        self.net = net
        self.rest = net["rest_endpoint"].rstrip("/")
        self.rpc = net["rpc_endpoint"].rstrip("/")
        self.pin = net.get("node_tls_pubkey_hash", "")

    def _checked(self, url: str) -> bool:
        """With a pinned key the certificate chain is not used; the pin is compared instead."""
        if not self.pin or urlsplit(url).scheme != "https":
            return False
        parts = urlsplit(url)
        if spki_sha256(parts.hostname or "", parts.port or 443) != self.pin:
            raise ChainError(f"{parts.hostname}: server key differs from node_tls_pubkey_hash")
        return True

    def json(self, url: str) -> Any:
        try:
            with _open(url, insecure=self._checked(url)) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as err:
            if err.code == 404:
                return None
            raise ChainError(f"HTTP {err.code}: {err.read(300).decode(errors='replace')}") from None
        except (OSError, ValueError) as err:
            raise ChainError(str(err)) from None

    def status(self, rpc: Optional[str] = None) -> Dict[str, Any]:
        """Height, seconds since the last block, and whether the node is catching up."""
        body = self.json((rpc or self.rpc).rstrip("/") + "/status")
        info = (body or {}).get("result", {}).get("sync_info")
        if not info:
            raise ChainError("no sync_info in /status")
        return {"chain_id": body["result"]["node_info"]["network"], "height": int(info["latest_block_height"]),
                "block_age_s": time.time() - parse_time(info["latest_block_time"]), "catching_up": bool(info["catching_up"])}

    def server_time_offset(self) -> float:
        """This machine's clock minus the server's, from the HTTP Date header (1 s resolution)."""
        url = self.rpc + "/status"
        try:
            before = time.time()
            with _open(url, insecure=self._checked(url)) as resp:
                stamp = resp.headers.get("Date")
            after = time.time()
        except OSError as err:
            raise ChainError(str(err)) from None
        if not stamp:
            raise ChainError("no Date header")
        # The header is cut to whole seconds, so on average it is half a second early.
        return (before + after) / 2 - (email.utils.parsedate_to_datetime(stamp).timestamp() + 0.5)

    def builders(self) -> List[Dict[str, Any]]:
        """The gateways of the current set, with the address each one published on chain."""
        out = []
        for row in (self.json(self.rest + "/TrueOpen/hub/v1/builders") or {}).get("builders", []):
            address = row["builder_address"]
            body = self.json(f"{self.rest}/TrueOpen/hub/v1/service_descriptor/PARTICIPANT_TYPE_BUILDER/{address}") or {}
            uri = next((e["uri"] for e in body.get("descriptor", {}).get("endpoints", [])
                        if e.get("endpoint_kind") == "SERVICE_ENDPOINT_KIND_NEXUS_GRPC"), "")
            out.append({"address": address, "uri": uri})
        return out

    def has_account(self, address: str) -> bool:
        """False only when the chain answers that there is none; a failed query raises."""
        return self.json(f"{self.rest}/cosmos/auth/v1beta1/accounts/{address}") is not None

    def bond(self, operator: str) -> Optional[Dict[str, Any]]:
        body = self.json(f"{self.rest}/TrueOpen/hub/v1/service_bond/{operator}")
        return (body or {}).get("bond")

    def model_support(self, operator: str, model_hex: str) -> Optional[Dict[str, Any]]:
        body = self.json(f"{self.rest}/TrueOpen/hub/v1/model_support/{operator}/0x{model_hex}")
        return (body or {}).get("support")

    def env_class(self, operator: str, model_hex: str) -> Dict[str, Any]:
        return self.json(f"{self.rest}/TrueOpen/task/v1/operator_env_class/{operator}?model_id=0x{model_hex}") or {}

    def earnings(self, operator: str) -> Dict[str, Any]:
        return (self.json(f"{self.rest}/TrueOpen/hub/v1/earnings/{operator}") or {}).get("earnings", {})


def parse_time(stamp: str) -> float:
    head = stamp.rstrip("Z").split(".")
    frac = float("0." + head[1]) if len(head) > 1 else 0.0
    return datetime.datetime.strptime(head[0], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp() + frac


def host_port(url: str) -> Tuple[str, int]:
    parts = urlsplit(url)
    return parts.hostname or "", parts.port or (80 if parts.scheme == "http" else 443)
