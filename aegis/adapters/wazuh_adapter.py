"""Wazuh telemetry + actuator adapter.

Wraps the existing aegis.wazuh.WazuhClient (which stays as the low-level
HTTP layer) behind the abstract adapter protocol in aegis.adapters.

The point of this file is that nothing in engine/discover/baseline/harden/
intents needs to know we are talking to Wazuh. Swap this for an Elastic
adapter and the rest of Aegis is unchanged.
"""

from __future__ import annotations

import os
import sys
from typing import Any, Iterable

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from wazuh import WazuhClient  # noqa: E402


class WazuhTelemetry:
    name = "wazuh"

    def __init__(self, cfg: dict[str, Any]):
        self._client = WazuhClient(cfg)
        self._cfg = cfg

    def events(self, gt: str | None = None, min_level: int = 0,
               size: int = 500) -> Iterable[dict[str, Any]]:
        for e in self._client.search_alerts(gt=gt, min_level=min_level,
                                             size=size):
            e["_source"] = "wazuh"
            yield e


class WazuhActuator:
    name = "wazuh"
    supports: set[str] = {"block_source", "quarantine_file"}

    def __init__(self, cfg: dict[str, Any]):
        self._client = WazuhClient(cfg)
        self._cfg = cfg

    def execute(self, action: dict[str, Any]) -> dict[str, Any]:
        t = action.get("type")
        if t == "block_source":
            ip = action.get("source") or action.get("target_ip")
            if not ip:
                return {"ok": False, "note": "block_source missing source"}
            resp = self._client.block(ip, [self._cfg.get("agent_id", "001")])
            ok = self._client.verify_block(ip)
            return {"ok": ok, "note": f"block_source({ip}) verified={ok}",
                    "response": resp}
        if t == "quarantine_file":
            p = action.get("path") or action.get("target_file")
            if not p:
                return {"ok": False, "note": "quarantine_file missing path"}
            resp = self._client.quarantine(p)
            ok = self._client.verify_quarantine(p)
            return {"ok": ok, "note": f"quarantine_file({p}) verified={ok}",
                    "response": resp}
        return {"ok": False, "note": f"unsupported action '{t}'"}


def make(cfg: dict[str, Any]) -> WazuhTelemetry:
    return WazuhTelemetry(cfg)


def make_actuator(cfg: dict[str, Any]) -> WazuhActuator:
    return WazuhActuator(cfg)
