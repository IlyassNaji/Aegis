"""Shared helpers for the Aegis pact evaluator.

The signing/HMAC key is the referee's secret. It gates two things the agent
must never be able to forge: the pact signature, and the audit chain.
RULE: this key lives only in the evaluator's environment (a separate process /
service owned by the referee). The Aegis agent process must never see it, so
nothing the agent reads from Wazuh can mint a valid pact or rewrite the record.
"""

import hashlib
import hmac
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACT_PATH = ROOT / "pact" / "pact.json"
SIG_PATH = ROOT / "pact" / "pact.sig"
AUDIT_PATH = ROOT / "audit" / "arena.log"
KEY_PATH = ROOT / ".keys" / "pact.key"


def canon(obj) -> bytes:
    """Deterministic bytes for signing. Reformatting the file cannot change these."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def gen_key() -> bytes:
    KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    key = os.urandom(32)
    # 0600: readable only by the referee user.
    fd = os.open(str(KEY_PATH), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.hex().encode("ascii"))
    return key


def load_key() -> bytes:
    env = os.environ.get("AEGIS_PACT_KEY")
    if env:
        return bytes.fromhex(env.strip())
    if KEY_PATH.exists():
        return bytes.fromhex(KEY_PATH.read_text().strip())
    raise RuntimeError(
        "No pact key. Run sign_pact.py once to generate one, or set AEGIS_PACT_KEY. "
        "The agent process must NOT have this key."
    )


def mac_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()
