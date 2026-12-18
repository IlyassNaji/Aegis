"""Aegis baseline learner.

Generic. Nothing names a specific product. The telemetry source is pluggable
through adapters; the default built-in adapter is the one Aegis currently
ships (see aegis.wazuh.WazuhClient), but the same learner would work on any
adapter that returns `{timestamp, srcip, ruleid, agent, path, ...}` dicts.

Three outputs, each a fact for the pact / brain to reason about:

  admin_networks   -> CIDR set of source networks that consistently touch the
                       management surfaces over the lookback window. Computed
                       by grouping successful-auth events by /24 (or /64 for
                       v6) and keeping those above a floor count.

  normal_sources   -> per-surface IP sets: which IPs normally hit each
                       (endpoint, method) pair. Anything outside is anomalous.

  normal_configs   -> cryptographic hash per critical config file. Used later
                       to detect drift when a config is rewritten.

All three are plain JSON and get written to a facts file the evaluator can
substitute into pact invariants (`$admin_networks`, etc.) at gate time.
"""

from __future__ import annotations

import collections
import hashlib
import ipaddress
import json
import os
import re
import time
from typing import Any, Callable, Iterable

HERE = os.path.dirname(os.path.abspath(__file__))
FACTS_PATH = os.environ.get("AEGIS_FACTS",
                             "/opt/aegis/facts/baseline.json")

DEFAULT_LOOKBACK_HOURS = 72
DEFAULT_MIN_HITS = 3


# ---- generic fact helpers ------------------------------------------------

def _to_cidr(ip: str, v4_prefix: int = 24, v6_prefix: int = 64) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if a.version == 4:
        return str(ipaddress.ip_network(f"{ip}/{v4_prefix}", strict=False))
    return str(ipaddress.ip_network(f"{ip}/{v6_prefix}", strict=False))


def _hash_file(path: str) -> str:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""


# ---- admin-networks learner ---------------------------------------------

def admin_networks(events: Iterable[dict[str, Any]],
                   is_auth_success: Callable[[dict[str, Any]], bool] | None = None,
                   min_hits: int = DEFAULT_MIN_HITS) -> list[str]:
    """Infer admin source CIDRs from a stream of events.

    `events` is any iterable of dicts (the shape your telemetry adapter
    produces). `is_auth_success(e)` defaults to a generic heuristic that
    matches events whose rule groups mention authentication_success, or
    whose rule description contains "login success"/"successful login".
    """
    if is_auth_success is None:
        is_auth_success = _default_auth_success

    counts: collections.Counter[str] = collections.Counter()
    for e in events:
        if not is_auth_success(e):
            continue
        ip = _event_src_ip(e)
        if not ip:
            continue
        cidr = _to_cidr(ip)
        if cidr:
            counts[cidr] += 1
    return sorted(c for c, n in counts.items() if n >= min_hits)


def _default_auth_success(e: dict[str, Any]) -> bool:
    groups = e.get("rule", {}).get("groups") or e.get("groups") or []
    if isinstance(groups, str):
        groups = [groups]
    for g in groups:
        if "authentication_success" in str(g):
            return True
    desc = (e.get("rule", {}).get("description") or e.get("description")
            or "").lower()
    return "login success" in desc or "successful login" in desc


def _event_src_ip(e: dict[str, Any]) -> str:
    for k in ("srcip", "src_ip", "source_ip", "client_ip", "remote_addr"):
        v = e.get(k)
        if v:
            return str(v)
    data = e.get("data") or {}
    for k in ("srcip", "src_ip", "source_ip"):
        v = data.get(k)
        if v:
            return str(v)
    return ""


# ---- per-surface sources ------------------------------------------------

def normal_sources(events: Iterable[dict[str, Any]],
                    min_hits: int = DEFAULT_MIN_HITS) -> dict[str, list[str]]:
    """For each (surface, method) pair, the set of distinct source IPs that
    touched it at least min_hits times. The brain compares live events
    against this fact to decide whether a request is unusual.
    """
    buckets: dict[str, collections.Counter[str]] = collections.defaultdict(
        collections.Counter)
    for e in events:
        surf = _surface_key(e)
        ip = _event_src_ip(e)
        if not surf or not ip:
            continue
        buckets[surf][ip] += 1
    out: dict[str, list[str]] = {}
    for surf, c in buckets.items():
        out[surf] = sorted(ip for ip, n in c.items() if n >= min_hits)
    return out


def _surface_key(e: dict[str, Any]) -> str:
    data = e.get("data") or {}
    url = data.get("url") or e.get("url") or ""
    method = (data.get("method") or e.get("method")
              or _method_from_log(e.get("full_log", "")) or "").upper()
    if not url:
        url = _url_from_log(e.get("full_log", ""))
    if url and method:
        return f"{method} {url.split('?')[0]}"
    rule = e.get("rule", {}) or {}
    rid = rule.get("id")
    if rid:
        return f"RULE/{rid}"
    return ""


_METHOD_RE = re.compile(r'"(GET|POST|PUT|DELETE|PATCH|HEAD) ')
_URL_RE = re.compile(r'"(?:GET|POST|PUT|DELETE|PATCH|HEAD) (\S+)')


def _method_from_log(s: str) -> str:
    m = _METHOD_RE.search(s or "")
    return m.group(1) if m else ""


def _url_from_log(s: str) -> str:
    m = _URL_RE.search(s or "")
    return m.group(1) if m else ""


# ---- normal_configs: drift-detection hashes ------------------------------

def normal_configs(paths: Iterable[str]) -> dict[str, str]:
    """sha256 per path. Missing or unreadable files get an empty string;
    the brain treats that as "nothing to compare against yet".
    """
    out: dict[str, str] = {}
    for p in paths:
        out[p] = _hash_file(p)
    return out


# ---- bundling + persistence ---------------------------------------------

def compute(events: Iterable[dict[str, Any]],
            config_paths: Iterable[str] = (),
            lookback_hours: int = DEFAULT_LOOKBACK_HOURS,
            min_hits: int = DEFAULT_MIN_HITS) -> dict[str, Any]:
    ev_list = list(events)
    return {
        "ts": int(time.time()),
        "lookback_hours": lookback_hours,
        "min_hits": min_hits,
        "admin_networks": admin_networks(ev_list, min_hits=min_hits),
        "normal_sources": normal_sources(ev_list, min_hits=min_hits),
        "normal_configs": normal_configs(config_paths),
    }


def save(facts: dict[str, Any], path: str = FACTS_PATH) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(facts, f, indent=2, sort_keys=True)
    os.replace(tmp, path)
    return path


def load(path: str = FACTS_PATH) -> dict[str, Any]:
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return {}


# ---- CLI ----------------------------------------------------------------

def _wazuh_events(lookback_hours: int) -> list[dict[str, Any]]:
    """Thin shim that reuses the current wazuh adapter. Replace with an
    adapter dispatcher once aegis/adapters/* lands.
    """
    try:
        from .wazuh import WazuhClient  # type: ignore
    except Exception:
        from wazuh import WazuhClient  # type: ignore
    cfg_path = os.environ.get("AEGIS_CONFIG",
                              "/opt/aegis/aegis/config.json")
    try:
        cfg = json.load(open(cfg_path))
    except Exception:
        return []
    client = WazuhClient(cfg)
    gt = time.strftime("%Y-%m-%dT%H:%M:%S.000+0000",
                       time.gmtime(time.time() - lookback_hours * 3600))
    try:
        return client.search_alerts(gt=gt, min_level=0, size=10000)
    except Exception:
        return []


def _main() -> None:
    import argparse
    ap = argparse.ArgumentParser(description="Aegis baseline learner")
    ap.add_argument("--lookback-hours", type=int, default=DEFAULT_LOOKBACK_HOURS)
    ap.add_argument("--min-hits", type=int, default=DEFAULT_MIN_HITS)
    ap.add_argument("--config-path", action="append", default=[],
                    help="A config file to hash; may be repeated.")
    ap.add_argument("--out", default=FACTS_PATH)
    ap.add_argument("--from-file",
                    help="Read events from a JSONL file (one JSON per line) "
                         "instead of the wazuh adapter. For tests and offline "
                         "runs.")
    args = ap.parse_args()

    if args.from_file:
        with open(args.from_file) as f:
            events = [json.loads(line) for line in f if line.strip()]
    else:
        events = _wazuh_events(args.lookback_hours)

    facts = compute(events,
                    config_paths=args.config_path,
                    lookback_hours=args.lookback_hours,
                    min_hits=args.min_hits)
    where = save(facts, args.out)
    print(json.dumps({
        "events_in": len(events),
        "admin_networks": len(facts["admin_networks"]),
        "surfaces_tracked": len(facts["normal_sources"]),
        "configs_hashed": sum(1 for v in facts["normal_configs"].values() if v),
        "written_to": where,
    }, indent=2))


if __name__ == "__main__":
    _main()
