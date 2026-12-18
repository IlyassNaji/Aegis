"""JSONL-file telemetry adapter.

Reads events from a local JSONL file. Useful for offline replay, CI, and
for proving the adapter boundary works (no network, no SIEM).

Events in the file must already be in the normalized Aegis schema (one
JSON object per line). _source is tagged "jsonl".
"""

from __future__ import annotations

import json
from typing import Any, Iterable


class JSONLTelemetry:
    name = "jsonl_file"

    def __init__(self, cfg: dict[str, Any]):
        self._path = cfg["path"]

    def events(self, gt: str | None = None, min_level: int = 0,
               size: int = 500) -> Iterable[dict[str, Any]]:
        try:
            f = open(self._path)
        except Exception:
            return
        with f:
            n = 0
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    e = json.loads(line)
                except Exception:
                    continue
                if min_level and int(e.get("rule", {}).get("level", 0)) < min_level:
                    continue
                if gt and str(e.get("ts", "")) <= gt:
                    continue
                e["_source"] = "jsonl"
                yield e
                n += 1
                if n >= size:
                    break


def make(cfg: dict[str, Any]) -> JSONLTelemetry:
    return JSONLTelemetry(cfg)
