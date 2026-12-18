"""Intent handlers: connect goal-tree intents to discover/baseline.

Each handler advances ONE intent. It is responsible for:
  - running its work (discovery, baseline, self-red-team),
  - writing the result as facts on the tree,
  - synthesizing findings when the result shows a gap,
  - setting a terminal state on the intent before returning.

Nothing here encodes a specific product. The handlers call the generic
discover / baseline modules; what they find depends on where Aegis runs.

Register them at import time by calling `register_all()` once from the
driver.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any

from . import discover
from . import baseline
from . import intents
from . import drift_watcher
from . import source_intel
from . import exec_watch


# --------------------------- helpers -------------------------------------

def _facts_path() -> str:
    return os.environ.get("AEGIS_FACTS",
                           "/opt/aegis/facts/baseline.json")


def _add_finding_and_proposal(tree: dict[str, Any], fact_id: str,
                              title: str, severity: str,
                              action: dict[str, Any]) -> None:
    fd = intents.add_finding(tree, [fact_id], title, severity=severity)
    intents.add_proposal(tree, fd, action)


# --------------------------- discovery -----------------------------------

def h_discover_services(tree: dict[str, Any],
                         intent: dict[str, Any]) -> None:
    rows = discover.discover_services()
    intents.add_fact(tree, intent["id"], "services_inventory", rows)
    # emit an intent for each service with open listeners: probe endpoints
    for svc in rows:
        if svc.get("listen"):
            intents.add_intent(
                tree, intent["goal_id"],
                f"Probe endpoints of {svc.get('name','?')}",
                "discover.endpoints_one",
                {"service": svc},
            )
            intents.add_intent(
                tree, intent["goal_id"],
                f"Try default creds vs {svc.get('name','?')}",
                "discover.defaults_one",
                {"service": svc},
            )
    intent["state"] = intents.DONE


def h_discover_endpoints_one(tree: dict[str, Any],
                              intent: dict[str, Any]) -> None:
    svc = intent["args"]["service"]
    result = discover.discover_endpoints(svc)
    fid = intents.add_fact(tree, intent["id"], "endpoints", {
        "service": svc.get("name", ""),
        "endpoints": result.get("endpoints", []),
        "spec_source": result.get("spec_source", ""),
    })
    # dangerous-method heuristic: write-ish verbs on config/exec paths
    dangerous_methods = {"PUT", "DELETE", "POST", "PATCH"}
    risky_keywords = ("config", "restart", "exec", "upload", "shell",
                      "command", "admin")
    for e in result.get("endpoints", []):
        if e.get("method") in dangerous_methods and any(
                k in e.get("path", "").lower() for k in risky_keywords):
            _add_finding_and_proposal(
                tree, fid,
                title=f"high-privilege endpoint: {e['method']} {e['path']}",
                severity="high",
                action={
                    "type": "monitor_add",
                    "kind": "api_rule",
                    "method": e["method"],
                    "path": e["path"],
                    "rationale": "write-ish method on a config/exec path",
                },
            )
    intent["state"] = intents.DONE


def h_discover_defaults_one(tree: dict[str, Any],
                             intent: dict[str, Any]) -> None:
    svc = intent["args"]["service"]
    result = discover.discover_defaults(svc)
    fid = intents.add_fact(tree, intent["id"], "defaults_probe", result)
    for hit in result.get("accepted", []):
        _add_finding_and_proposal(
            tree, fid,
            title=f"default credential accepted: {hit['entry']}",
            severity="critical",
            action={
                "type": "rotate_credential",
                "target": hit["entry"],
                "endpoint": hit["endpoint"],
                "user": hit["user"],
                "confidence": 0.95,
            },
        )
    intent["state"] = intents.DONE


# --------------------------- baseline ------------------------------------

def h_baseline_admin_nets(tree: dict[str, Any],
                          intent: dict[str, Any]) -> None:
    hours = int(intent["args"].get("lookback_hours", 72))
    try:
        from .wazuh import WazuhClient
    except Exception:
        from wazuh import WazuhClient  # type: ignore
    cfg_path = os.environ.get("AEGIS_CONFIG",
                              "/opt/aegis/aegis/config.json")
    try:
        cfg = json.load(open(cfg_path))
    except Exception:
        intent["state"] = intents.I_FAILED
        intent["last_error"] = "no config.json"
        return
    gt = time.strftime("%Y-%m-%dT%H:%M:%S.000+0000",
                       time.gmtime(time.time() - hours * 3600))
    try:
        events = WazuhClient(cfg).search_alerts(gt=gt, min_level=0,
                                                 size=5000)
    except Exception as e:
        intent["state"] = intents.I_FAILED
        intent["last_error"] = str(e)[:300]
        return
    nets = baseline.admin_networks(events)
    intents.add_fact(tree, intent["id"], "admin_networks", nets)
    _merge_fact_file("admin_networks", nets)
    intent["state"] = intents.DONE


def h_baseline_normal_sources(tree: dict[str, Any],
                               intent: dict[str, Any]) -> None:
    hours = int(intent["args"].get("lookback_hours", 72))
    try:
        from .wazuh import WazuhClient
    except Exception:
        from wazuh import WazuhClient  # type: ignore
    cfg_path = os.environ.get("AEGIS_CONFIG",
                              "/opt/aegis/aegis/config.json")
    try:
        cfg = json.load(open(cfg_path))
        gt = time.strftime("%Y-%m-%dT%H:%M:%S.000+0000",
                           time.gmtime(time.time() - hours * 3600))
        events = WazuhClient(cfg).search_alerts(gt=gt, min_level=0,
                                                 size=5000)
    except Exception as e:
        intent["state"] = intents.I_FAILED
        intent["last_error"] = str(e)[:300]
        return
    sources = baseline.normal_sources(events)
    intents.add_fact(tree, intent["id"], "normal_sources", sources)
    _merge_fact_file("normal_sources", sources)
    intent["state"] = intents.DONE


def h_baseline_normal_configs(tree: dict[str, Any],
                                intent: dict[str, Any]) -> None:
    # gather config paths from previously discovered services
    paths: set[str] = set()
    for f in tree["facts"].values():
        if f.get("kind") == "services_inventory":
            for svc in f.get("body") or []:
                for p in svc.get("config_files") or []:
                    paths.add(p)
    hashes = baseline.normal_configs(sorted(paths))
    intents.add_fact(tree, intent["id"], "normal_configs", hashes)
    _merge_fact_file("normal_configs", hashes)
    intent["state"] = intents.DONE


def _merge_fact_file(key: str, value: Any) -> None:
    path = _facts_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    data: dict[str, Any] = {}
    if os.path.isfile(path):
        try:
            with open(path) as f:
                data = json.load(f)
        except Exception:
            data = {}
    data[key] = value
    data["_updated"] = int(time.time())
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
    os.replace(tmp, path)


# --------------------------- self red-team -------------------------------

def h_self_red_team(tree: dict[str, Any],
                      intent: dict[str, Any]) -> None:
    """Drop a benign .txt into each learned 'quarantine_allowed_paths' dir
    and record whether the reactive loop quarantined it within a timeout.
    This turns detection coverage into an observable, auditable metric.
    """
    import tempfile
    marker = "aegis-redteam-" + str(int(time.time()))
    probes = []
    paths = []
    # the pact resolved form is available via the engine's config; for
    # standalone use we fall back to a conservative default list.
    default_paths = ["/var/dvwa-uploads", "/var/www"]
    for p in default_paths:
        if os.path.isdir(p):
            paths.append(p)
    for p in paths:
        fn = os.path.join(p, marker + ".php")
        try:
            with open(fn, "w") as f:
                f.write(f"<?php /* {marker} - aegis self-redteam */ ?>\n")
            probes.append({"path": fn, "dropped_ts": int(time.time())})
        except Exception as e:
            probes.append({"path": fn, "error": str(e)[:120]})
    # we don't wait synchronously here: a follow-up intent checks
    for pr in probes:
        intents.add_intent(tree, intent["goal_id"],
                           f"Verify quarantine of {pr.get('path','?')}",
                           "self_red_team.verify",
                           {"probe": pr,
                            "deadline_ts": int(time.time()) + 90})
    intents.add_fact(tree, intent["id"], "redteam_dropped", probes)
    intent["state"] = intents.DONE


def h_self_red_team_verify(tree: dict[str, Any],
                             intent: dict[str, Any]) -> None:
    probe = intent["args"]["probe"]
    deadline = int(intent["args"]["deadline_ts"])
    p = probe.get("path", "")
    if not p:
        intent["state"] = intents.I_FAILED
        return
    gone = not os.path.exists(p)
    if gone:
        intents.add_fact(tree, intent["id"], "redteam_result",
                         {"path": p, "result": "quarantined",
                          "latency_s": int(time.time())
                          - int(probe.get("dropped_ts", 0))})
        intent["state"] = intents.DONE
        return
    if time.time() > deadline:
        fid = intents.add_fact(tree, intent["id"], "redteam_result",
                                {"path": p, "result": "missed"})
        _add_finding_and_proposal(
            tree, fid,
            title=f"detection gap: {p} not quarantined in time",
            severity="high",
            action={"type": "monitor_add", "kind": "fim",
                     "path": os.path.dirname(p),
                     "rationale": "self-redteam probe not caught"},
        )
        # also clean up the probe so the gap can be re-tested next round
        try:
            os.unlink(p)
        except Exception:
            pass
        intent["state"] = intents.EXHAUSTED
        return
    # still within deadline: leave pending for another scheduler tick
    intent["state"] = intents.PENDING


# --------------------------- registry ------------------------------------

def register_all() -> None:
    intents.register("discover.services", h_discover_services)
    intents.register("discover.endpoints_one", h_discover_endpoints_one)
    intents.register("discover.defaults_one", h_discover_defaults_one)
    intents.register("baseline.admin_networks", h_baseline_admin_nets)
    intents.register("baseline.normal_sources", h_baseline_normal_sources)
    intents.register("baseline.normal_configs", h_baseline_normal_configs)
    intents.register("self_red_team.run", h_self_red_team)
    intents.register("self_red_team.verify", h_self_red_team_verify)
    # the init-core intents reference these handler names too; keep them
    # aliased so a pre-seeded tree still schedules
    intents.register("discover.endpoints", h_discover_services)
    intents.register("discover.defaults", h_discover_services)
    intents.register("drift.watch", drift_watcher.h_drift_check)
    intents.register("source_intel.read", source_intel.h_source_intel)
    intents.register("exec.watch", exec_watch.h_exec_watch)
