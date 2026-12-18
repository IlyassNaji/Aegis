"""Local-filesystem actuator.

Executes actions that only need host-local filesystem access: quarantine
a file (move into /opt/aegis/quarantine/), revert a config to a known-good
snapshot, record a monitor-add proposal as a pending watch declaration.

This is the generic fallback when a product-specific actuator is not
installed. It does not touch any SIEM, firewall, or auth provider.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import time
from typing import Any


QUARANTINE_DIR = "/opt/aegis/quarantine"
SNAPSHOT_DIR = "/opt/aegis/snapshots"
WATCH_DECL = "/opt/aegis/watches/declared.jsonl"


def _ensure(dirpath: str) -> None:
    os.makedirs(dirpath, exist_ok=True)


def _sha256(path: str) -> str:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""


class LocalFSActuator:
    name = "local_fs"
    supports: set[str] = {"quarantine_file", "revert_config",
                           "monitor_add"}

    def __init__(self, cfg: dict[str, Any]):
        self._cfg = cfg

    def execute(self, action: dict[str, Any]) -> dict[str, Any]:
        t = action.get("type")
        if t == "quarantine_file":
            return self._quarantine(action)
        if t == "revert_config":
            return self._revert(action)
        if t == "monitor_add":
            return self._declare_watch(action)
        return {"ok": False, "note": f"unsupported action '{t}'"}

    def _quarantine(self, action: dict[str, Any]) -> dict[str, Any]:
        src = action.get("path") or action.get("target_file")
        if not src or not os.path.exists(src):
            return {"ok": False, "note": f"path missing: {src}"}
        _ensure(QUARANTINE_DIR)
        dst = os.path.join(QUARANTINE_DIR,
                            f"{os.path.basename(src)}.{int(time.time())}")
        try:
            shutil.move(src, dst)
        except Exception as e:
            return {"ok": False, "note": f"move failed: {e}"}
        return {"ok": not os.path.exists(src),
                "note": f"quarantined -> {dst}"}

    def _revert(self, action: dict[str, Any]) -> dict[str, Any]:
        path = action.get("path")
        expected = action.get("expected_sha256", "")
        if not path:
            return {"ok": False, "note": "revert_config missing path"}
        cur = _sha256(path)
        if expected and cur == expected:
            return {"ok": True, "note": "already at expected hash"}
        snap = os.path.join(SNAPSHOT_DIR,
                             path.lstrip("/").replace("/", "_"))
        if not os.path.isfile(snap):
            return {"ok": False, "note": f"no snapshot at {snap}"}
        try:
            shutil.copy2(snap, path)
        except Exception as e:
            return {"ok": False, "note": f"copy failed: {e}"}
        after = _sha256(path)
        return {"ok": bool(expected == "" or after == expected),
                "note": f"reverted {path} (sha256 now {after[:12]}...)"}

    def _declare_watch(self, action: dict[str, Any]) -> dict[str, Any]:
        import json
        _ensure(os.path.dirname(WATCH_DECL))
        rec = {"ts": int(time.time()), "action": action}
        with open(WATCH_DECL, "a") as f:
            f.write(json.dumps(rec) + "\n")
        return {"ok": True,
                "note": f"monitor declared in {WATCH_DECL} "
                        f"(wiring requires a SIEM-side actuator)"}


def snapshot_file(path: str) -> str:
    """Save a copy of `path` into SNAPSHOT_DIR; used by the baseline/
    posture scanner to pre-seed revert_config snapshots.
    """
    if not os.path.isfile(path):
        return ""
    _ensure(SNAPSHOT_DIR)
    dst = os.path.join(SNAPSHOT_DIR, path.lstrip("/").replace("/", "_"))
    shutil.copy2(path, dst)
    return dst


def make_actuator(cfg: dict[str, Any]) -> LocalFSActuator:
    return LocalFSActuator(cfg)
