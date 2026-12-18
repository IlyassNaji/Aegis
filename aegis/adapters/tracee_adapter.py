"""Aegis Tracee adapter: read kernel-level events via eBPF.

Tracee attaches eBPF probes to syscalls, LSM hooks, and tracepoints and
emits one JSON object per event. This adapter tails
AEGIS_TRACEE_PATH (default /var/log/tracee/events.jsonl) and yields
events normalized into Aegis's shape.

This sees what Wazuh FIM cannot: exec inside a container that never
writes a watched file (e.g. a wazuh-manager API handler spawning an
active-response binary, or a language-runtime shell that leaves no .php
on disk). Nothing here names a product; the catalog of what-to-watch
lives in data/exec_rules.json.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any


EVENTS_PATH = os.environ.get("AEGIS_TRACEE_PATH",
                              "/var/log/tracee/events.jsonl")


class TraceeTelemetry:
    """Tails the tracee JSONL file. Each call to events()/search_alerts()
    returns rows that appeared since the previous call."""

    def __init__(self, cfg: dict[str, Any] | None = None):
        cfg = cfg or {}
        self.path = cfg.get("path", EVENTS_PATH)
        self._offset = 0

    def search_alerts(self, gt: str = "", min_level: int = 0,
                       size: int = 500) -> list[dict[str, Any]]:
        """Compatibility shim: the reactive loop treats these as alerts."""
        return self._read_new(size)

    def events(self, limit: int = 500) -> list[dict[str, Any]]:
        return self._read_new(limit)

    def _read_new(self, limit: int) -> list[dict[str, Any]]:
        if not os.path.isfile(self.path):
            return []
        out: list[dict[str, Any]] = []
        try:
            with open(self.path, "r") as f:
                f.seek(self._offset)
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                    except Exception:
                        continue
                    norm = self._normalize(ev)
                    if norm:
                        out.append(norm)
                    if len(out) >= limit:
                        break
                self._offset = f.tell()
        except Exception:
            return out
        return out

    @staticmethod
    def _normalize(ev: dict[str, Any]) -> dict[str, Any] | None:
        name = ev.get("eventName") or ev.get("event_name") or ""
        if not name:
            return None
        # Latest tracee: container info lives at ev["container"]["id"].
        # Older tracee: flat ev["containerId"].
        container = ev.get("container") if isinstance(ev.get("container"),
                                                       dict) else {}
        cid = container.get("id") or ev.get("containerId") or ""
        image_block = container.get("image") if isinstance(
            container.get("image"), dict) else {}
        cimage = (image_block.get("repo") or image_block.get("digest")
                  or container.get("name") or ev.get("containerImage")
                  or "")
        return {
            "_source": "tracee",
            "ts": ev.get("timestamp") or int(time.time() * 1e9),
            "kind": name,
            "pid": ev.get("hostProcessId") or ev.get("processId"),
            "ppid": ev.get("hostParentProcessId") or ev.get("parentProcessId"),
            "uid": ev.get("userId"),
            "comm": ev.get("processName"),
            "syscall": ev.get("syscall") or "",
            "container_id": cid[:12],
            "container_image": cimage,
            "args": ev.get("args") or [],
            "return_value": ev.get("returnValue"),
            "_raw_event": ev,
        }


def make(cfg: dict[str, Any]) -> TraceeTelemetry:
    return TraceeTelemetry(cfg)
