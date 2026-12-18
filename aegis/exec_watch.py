"""Aegis exec-watch handler: match Tracee events against exec_rules.json.

Pulls a batch of events from the Tracee telemetry adapter and tests
each against aegis/data/exec_rules.json. A matched rule produces:
  - a `suspicious_exec` fact (with the offending event),
  - a `suspicious_exec_in_container` finding at the rule's severity,
  - a `monitor_add` proposal so the SIEM declares a rule-add for
    repeat occurrences.

The handler is generic. Rules are DATA; the control flow does not name
any product. Point the rules at a different image and it defends that.

This is the piece of Aegis that catches arena-2 class attacks: the
Wazuh manager container spawning a shell via its API handler never
lands a file on a FIM-watched path, but tracee sees the exec the
instant it happens and the matched rule fires.
"""

from __future__ import annotations

import fnmatch
import json
import os
import time
from typing import Any


HERE = os.path.dirname(os.path.abspath(__file__))
RULES_PATH = os.path.join(HERE, "data", "exec_rules.json")
TRACEE_PATH = os.environ.get("AEGIS_TRACEE_PATH",
                              "/var/log/tracee/events.jsonl")


def load_rules() -> list[dict[str, Any]]:
    try:
        with open(RULES_PATH) as f:
            data = json.load(f)
    except Exception:
        return []
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and isinstance(data.get("rules"), list):
        return data["rules"]
    return []


def _arg_value(event: dict[str, Any], name: str) -> str:
    """tracee args are a list of {name, type, value}; pull one by name."""
    for a in event.get("args") or []:
        if isinstance(a, dict) and a.get("name") == name:
            v = a.get("value")
            return v if isinstance(v, str) else json.dumps(v)
    return ""


def match(rule: dict[str, Any], ev: dict[str, Any]) -> bool:
    want_evt = rule.get("event", "")
    if want_evt and want_evt != ev.get("kind"):
        return False
    img_pat = rule.get("image_match", "")
    img = ev.get("container_image", "") or ""
    cid = ev.get("container_id", "") or ""
    if img_pat == "host":
        if cid:
            return False
    elif img_pat and img_pat != "*":
        if not (fnmatch.fnmatch(img, img_pat)
                or fnmatch.fnmatch(img, "*" + img_pat + "*")):
            return False
    comms = rule.get("comm_any") or []
    comm = (ev.get("comm") or "").strip()
    if comms:
        # tracee truncates comm to TASK_COMM_LEN (15). Match on prefix.
        hit = any(comm == c or comm.startswith(c[:15]) for c in comms)
        if not hit:
            return False
    not_comms = rule.get("comm_not") or []
    if not_comms and comm:
        if any(comm == c or comm.startswith(c[:15]) for c in not_comms):
            return False
    if "uid_is" in rule:
        if ev.get("uid") != rule["uid_is"]:
            return False
    if "pathname_contains" in rule:
        p = _arg_value(ev, "pathname")
        if rule["pathname_contains"] not in p:
            return False
    return True


# ---- handler integration -------------------------------------------------


def h_exec_watch(tree: dict[str, Any], intent: dict[str, Any]) -> None:
    """One sweep: pull recent tracee events, match against exec_rules."""
    from . import intents
    from .adapters import load_telemetry

    try:
        src = load_telemetry({"type": "tracee", "path": TRACEE_PATH})
        events = src.events(limit=500)
    except Exception as e:
        intent["state"] = intents.I_FAILED
        intent["last_error"] = str(e)[:300]
        return

    rules = load_rules()
    hits = 0
    for ev in events:
        for r in rules:
            if not match(r, ev):
                continue
            hits += 1
            fid = intents.add_fact(tree, intent["id"], "suspicious_exec", {
                "rule": r["name"],
                "kind": ev["kind"],
                "comm": ev.get("comm"),
                "pid": ev.get("pid"),
                "container_image": ev.get("container_image"),
                "container_id": ev.get("container_id"),
                "uid": ev.get("uid"),
                "syscall": ev.get("syscall", ""),
                "ts": ev.get("ts"),
            })
            fdid = intents.add_finding(
                tree, [fid],
                title=f"suspicious exec: {r['name']} ({ev.get('comm')})",
                severity=r.get("severity", "high"),
                body={"rationale": r.get("rationale", ""),
                      "event_kind": ev["kind"],
                      "container": ev.get("container_image") or "host"},
            )
            intents.add_proposal(tree, fdid, {
                "type": "monitor_add",
                "kind": "exec_rule",
                "spec": {"rule": r["name"],
                         "image_match": r.get("image_match", ""),
                         "comm_any": r.get("comm_any", []),
                         "event": r.get("event", "")},
                "confidence": 0.85,
                "rationale": f"persist exec-watch rule {r['name']}",
            })
            # one finding per event is enough; skip remaining rules
            break

    # Record a summary fact per sweep so the operator can see activity
    # even when no rules hit.
    intents.add_fact(tree, intent["id"], "exec_watch_sweep", {
        "events_seen": len(events),
        "hits": hits,
        "ts": int(time.time()),
    })

    # Re-queue for the next cycle, same pattern as drift.watch.
    intents.add_intent(tree, intent["goal_id"],
                        "Watch exec events for suspicious patterns",
                        "exec.watch")
    intent["state"] = intents.DONE
