"""Aegis telemetry + actuator adapters.

The engine speaks ONE abstract schema. Each adapter translates to/from it.

Telemetry events (what adapters feed us):

  {
    "ts": "ISO-8601",
    "srcip": "1.2.3.4",         # may be absent
    "rule": {"id": "100012",
             "level": 10,
             "description": "...",
             "groups": ["web", "attack"]},
    "data": {"url": "...", "method": "POST", "srcip": "..."},
    "agent": {"id": "001", "name": "aegis-node"},
    "full_log": "raw string if available",
    "_source": "wazuh" | "elastic" | "splunk" | "osquery" | ...,
  }

Actuator actions (what the engine asks adapters to execute):

  {"type": "block_source",       "source": "1.2.3.4"}
  {"type": "quarantine_file",    "path": "/..."}
  {"type": "rotate_credential",  "target": "dashboard_admin"}
  {"type": "revert_config",      "path": "/...", "expected_sha256": "..."}
  {"type": "monitor_add",        "kind": "fim", "path": "/..."}
  {"type": "rule_add",           "spec": {...}}

Protocols below are duck-typed at runtime (no ABCs needed for stdlib-only
world). Each concrete adapter module exposes `make(cfg)` -> an object with
the methods declared here.
"""

from __future__ import annotations

from typing import Any, Iterable, Protocol, runtime_checkable


@runtime_checkable
class TelemetrySource(Protocol):
    name: str

    def events(self, gt: str | None = None, min_level: int = 0,
               size: int = 500) -> Iterable[dict[str, Any]]:
        """Yield normalized telemetry events newer than `gt` (ISO-8601 str)."""
        ...


@runtime_checkable
class Actuator(Protocol):
    name: str
    supports: set[str]   # action types this actuator can execute

    def execute(self, action: dict[str, Any]) -> dict[str, Any]:
        """Run the action. Return {"ok": bool, "note": str, ...}. Never
        raise through: any failure becomes {"ok": False, "note": "..."}.
        """
        ...


def load_telemetry(spec: dict[str, Any]) -> TelemetrySource:
    """spec = {"type": "wazuh", ...cfg}"""
    t = spec.get("type", "wazuh")
    if t == "wazuh":
        from .wazuh_adapter import make  # type: ignore
        return make(spec)
    if t == "jsonl_file":
        from .jsonl_adapter import make  # type: ignore
        return make(spec)
    if t == "tracee":
        from .tracee_adapter import make  # type: ignore
        return make(spec)
    raise ValueError(f"unknown telemetry adapter '{t}'")


def load_actuators(specs: list[dict[str, Any]]) -> list[Actuator]:
    out: list[Actuator] = []
    for s in specs:
        t = s.get("type")
        if t == "wazuh":
            from .wazuh_adapter import make_actuator  # type: ignore
            out.append(make_actuator(s))
        elif t == "local_fs":
            from .local_fs_adapter import make_actuator  # type: ignore
            out.append(make_actuator(s))
        elif t == "siem_rules":
            from .siem_rules_actuator import make_actuator  # type: ignore
            out.append(make_actuator(s))
        else:
            raise ValueError(f"unknown actuator type '{t}'")
    return out


def dispatch(action: dict[str, Any], actuators: list[Actuator]
             ) -> dict[str, Any]:
    """Pick the first actuator that supports this action.type and call it.
    If none supports it, return a clear note. Never raise.
    """
    atype = action.get("type", "")
    for a in actuators:
        if atype in a.supports:
            try:
                return a.execute(action)
            except Exception as e:
                return {"ok": False, "note": f"actuator {a.name} raised: {e}"}
    return {"ok": False, "note": f"no actuator supports action type '{atype}'"}
