"""Aegis drift watcher.

Generic observer that polls a list of surveillance targets, hashes each
response, and emits a finding when the hash changes. Nothing in this
file names a product.

A surveillance target is a plain dict:

  {
    "name": "manager.groups.default.config",
    "url": "https://localhost:55000/groups/default/configuration",
    "method": "GET",
    "auth": {"type": "basic", "user": "wazuh-wui",
             "pwd_env": "WZ_API_PASS"},
    "headers": {"Authorization-via-envelope": "..."},
    "normalize": "json_sort_keys"
  }

Where targets come from:
  - the goal-tree's discovered API surfaces (write-ish methods on
    config/exec paths),
  - aegis/data/surveil.json for user-declared high-value surfaces,
  - findings from previous rounds that proposed `monitor_add`.

Baseline hashes live under AEGIS_FACTS (default /opt/aegis/facts/
baseline.json) under key "drift_hashes": {"<name>": "<sha256>"}. Drift
is detected by compare-against-stored. On drift the watcher:
  - adds a `drift_detected` fact,
  - adds a `config_drift` finding at severity "high",
  - adds a `revert_config` proposal with `expected_sha256` so the pact
    can gate the revert.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import ssl
import time
import urllib.error
import urllib.request
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
SURVEIL_PATH = os.path.join(HERE, "data", "surveil.json")
FACTS_PATH = os.environ.get("AEGIS_FACTS",
                             "/opt/aegis/facts/baseline.json")

TIMEOUT = 6


def _sha(body: bytes) -> str:
    return hashlib.sha256(body or b"").hexdigest()


# Response-body keys that are noise: they change across calls on the
# same URL and poison hash stability if we don't strip them. Add more
# over time; the test is "does this field change on an otherwise-identical
# response". Scoped to known-noisy field names, not a free-for-all.
_NOISY_JSON_KEYS = ("timestamp", "request_id", "instance_id", "trace_id",
                     "iat", "exp", "nbf", "server_time", "generated_at",
                     "nonce")


def _strip_noisy(data: Any) -> Any:
    if isinstance(data, dict):
        return {k: _strip_noisy(v) for k, v in data.items()
                if k not in _NOISY_JSON_KEYS}
    if isinstance(data, list):
        return [_strip_noisy(x) for x in data]
    return data


def _normalize(body: bytes, strategy: str) -> bytes:
    if not strategy:
        return body
    if strategy == "json_sort_keys":
        try:
            data = json.loads(body.decode("utf-8", "replace"))
            data = _strip_noisy(data)
            return json.dumps(data, sort_keys=True,
                              separators=(",", ":")).encode()
        except Exception:
            return body
    if strategy == "strip_whitespace":
        return b" ".join(body.split())
    return body


_CONFIG_CACHE: dict[str, Any] | None = None


def _load_config() -> dict[str, Any]:
    """Load /opt/aegis/aegis/config.json once per process; the loop uses
    the same file for api_user / api_pass."""
    global _CONFIG_CACHE
    if _CONFIG_CACHE is not None:
        return _CONFIG_CACHE
    path = os.environ.get("AEGIS_CONFIG", "/opt/aegis/aegis/config.json")
    try:
        with open(path) as f:
            _CONFIG_CACHE = json.load(f)
    except Exception:
        _CONFIG_CACHE = {}
    return _CONFIG_CACHE


def _env_resolve(spec: dict[str, Any]) -> dict[str, Any]:
    """Resolve user / pwd for a basic-auth spec. Order: explicit literal,
    then env var, then config.json fallback (api_user / api_pass). Never
    returns None; never logs the values."""
    out = dict(spec)
    cfg = _load_config()
    if "user" not in out:
        env_key = spec.get("user_env")
        v = os.environ.get(env_key, "") if env_key else ""
        out["user"] = v or cfg.get("api_user", "")
    if "pwd" not in out:
        env_key = spec.get("pwd_env")
        v = os.environ.get(env_key, "") if env_key else ""
        out["pwd"] = v or cfg.get("api_pass", "")
    return out


def _http(url: str, method: str, auth: dict[str, Any] | None,
          headers: dict[str, str] | None,
          body: bytes | None = None) -> tuple[int, bytes]:
    hdrs = dict(headers or {})
    hdrs.setdefault("User-Agent", "aegis-drift/1")
    if auth:
        a = _env_resolve(auth)
        if a.get("type") == "basic":
            tok = base64.b64encode(
                f"{a.get('user','')}:{a.get('pwd','')}".encode()).decode()
            hdrs["Authorization"] = "Basic " + tok
        elif a.get("type") == "bearer":
            hdrs["Authorization"] = "Bearer " + (a.get("token")
                                                 or os.environ.get(
                                                     a.get("token_env", ""), ""))
    req = urllib.request.Request(url, data=body, headers=hdrs,
                                  method=method)
    ctx = ssl._create_unverified_context() if url.startswith("https") else None
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=TIMEOUT) as r:
            return r.status, r.read(512 * 1024)
    except urllib.error.HTTPError as e:
        try:
            return e.code, (e.read() or b"")
        except Exception:
            return e.code, b""
    except Exception:
        return 0, b""


def load_targets() -> list[dict[str, Any]]:
    """Load targets from the user-editable catalog AND from facts emitted
    by the discover.endpoints handler (previous-round findings).
    """
    targets: list[dict[str, Any]] = []
    if os.path.isfile(SURVEIL_PATH):
        try:
            with open(SURVEIL_PATH) as f:
                data = json.load(f)
            if isinstance(data, list):
                targets.extend(data)
            elif isinstance(data, dict) and isinstance(data.get("targets"), list):
                targets.extend(data["targets"])
        except Exception:
            pass
    # TODO (later commit): merge targets inferred from goal-tree facts
    return targets


def _load_facts() -> dict[str, Any]:
    try:
        with open(FACTS_PATH) as f:
            return json.load(f)
    except Exception:
        return {}


def _save_facts(facts: dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(FACTS_PATH), exist_ok=True)
    tmp = FACTS_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(facts, f, indent=2, sort_keys=True)
    os.replace(tmp, FACTS_PATH)


def probe(target: dict[str, Any]) -> dict[str, Any]:
    url = target["url"]
    method = target.get("method", "GET").upper()
    status, body = _http(url, method, target.get("auth"),
                         target.get("headers"))
    norm = _normalize(body, target.get("normalize", ""))
    return {
        "name": target["name"],
        "url": url,
        "status": status,
        "bytes": len(body),
        "sha256": _sha(norm),
        "ts": int(time.time()),
    }


def check_once() -> list[dict[str, Any]]:
    """Walk every target, probe it, compare to the stored baseline, and
    return a list of drift records (one per target that drifted). The
    first time a target is seen its hash is simply recorded; drift is
    only emitted from the second observation onward.
    """
    targets = load_targets()
    facts = _load_facts()
    hashes: dict[str, str] = facts.get("drift_hashes") or {}
    drifts: list[dict[str, Any]] = []
    for t in targets:
        r = probe(t)
        name = r["name"]
        prev = hashes.get(name)
        if prev is None:
            hashes[name] = r["sha256"]
            continue
        if prev != r["sha256"]:
            drifts.append({**r, "expected_sha256": prev})
            hashes[name] = r["sha256"]  # track the new state, flag once
    facts["drift_hashes"] = hashes
    facts["_updated"] = int(time.time())
    _save_facts(facts)
    return drifts


# ---- handler integration -------------------------------------------------

def h_drift_check(tree: dict[str, Any], intent: dict[str, Any]) -> None:
    """Goal-tree intent handler. Runs one drift check cycle and posts
    findings for any drift seen. The handler is generic; what it watches
    is entirely data (surveil.json + goal-tree-fed targets).
    """
    # imported lazily to avoid a cycle with intents.py
    from . import intents
    try:
        drifts = check_once()
    except Exception as e:
        intent["state"] = intents.I_FAILED
        intent["last_error"] = str(e)[:300]
        return
    for d in drifts:
        fid = intents.add_fact(tree, intent["id"], "drift_detected", d)
        fdid = intents.add_finding(
            tree, [fid],
            title=f"config drift: {d['name']}",
            severity="high",
            body={"sha_now": d["sha256"],
                  "sha_prev": d["expected_sha256"],
                  "url": d["url"]},
        )
        intents.add_proposal(tree, fdid, {
            "type": "revert_config",
            "path": d["url"],
            "expected_sha256": d["expected_sha256"],
            "confidence": 0.92,
            "rationale": f"hash drift on {d['name']}",
        })
    # drift checking is recurring, but leaving this intent PENDING here
    # starves the frontier: pick_next keeps choosing it. Instead, mark
    # this pass DONE and spawn one fresh drift.watch intent for the next
    # cycle; the engine's tick sleep plus the frontier rotation give us a
    # natural cadence without an unbounded queue.
    intents.add_intent(tree, intent["goal_id"],
                        "Watch surveil catalog for drift",
                        "drift.watch")
    intent["state"] = intents.DONE


# ---- CLI -----------------------------------------------------------------

def _main() -> None:
    import argparse
    ap = argparse.ArgumentParser(description="Aegis drift watcher")
    ap.add_argument("--once", action="store_true",
                    help="run one check cycle and print the drift list")
    ap.add_argument("--list", action="store_true",
                    help="print the configured targets")
    args = ap.parse_args()

    if args.list:
        print(json.dumps(load_targets(), indent=2))
        return
    drifts = check_once()
    print(json.dumps({"drifts": drifts}, indent=2))


if __name__ == "__main__":
    _main()
