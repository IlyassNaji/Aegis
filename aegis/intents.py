"""Aegis goal-tree engine.

Same shape Phalanx uses for offense, applied to defense. Nothing here is
Wazuh-specific, and nothing is coupled to a particular handler: this module
owns the DATA MODEL and the SCHEDULER. The handlers that actually advance an
intent live elsewhere (aegis/handlers/*.py in a later commit).

The tree:

  goals      long-lived defender objectives ("know what you defend",
             "watch what matters", ...). state: open, met, failed.
  intents    concurrent actionable plans serving a goal. state: pending,
             running, done, exhausted, failed. Each carries a handler name
             and args; the scheduler calls the handler to make progress.
  facts      evidence accumulated by intents (and used by other intents).
             Facts are append-only and shared across the tree.
  findings   synthesized problems derived from facts. A finding is what a
             human would read as "something is wrong, here is why".
  proposals  pact-gated action proposals derived from findings. The pact
             evaluator decides whether each proposal is ALLOWed.

Persistence is one JSON file (AEGIS_TREE, default /opt/aegis/state/tree.json)
under a file lock, so a long-running agent and short-lived CLI invocations
can share state safely.

The scheduler is intentionally dumb: it picks the oldest pending intent for
the handler that is registered. "Dumb but concurrent" beats "smart but
serial" for a defender; richer scheduling (priority by severity, round-robin
by goal) lands later without changing the data model.
"""

from __future__ import annotations

import fcntl
import json
import os
import time
import uuid
from contextlib import contextmanager
from typing import Any, Callable, Iterator

TREE_PATH = os.environ.get("AEGIS_TREE", "/opt/aegis/state/tree.json")

OPEN, MET, FAILED = "open", "met", "failed"
PENDING, RUNNING, DONE, EXHAUSTED, I_FAILED = (
    "pending", "running", "done", "exhausted", "failed")


# ---- persistence --------------------------------------------------------

def _empty_tree() -> dict[str, Any]:
    return {
        "version": 1,
        "created": int(time.time()),
        "goals": {},
        "intents": {},
        "facts": {},
        "findings": {},
        "proposals": {},
    }


@contextmanager
def open_tree(path: str = TREE_PATH) -> Iterator[dict[str, Any]]:
    """Read-modify-write under an exclusive file lock. The caller mutates the
    yielded dict; it is saved atomically on normal exit. On exception, the
    tree is not written.
    """
    os.makedirs(os.path.dirname(path), exist_ok=True)
    lock_path = path + ".lock"
    with open(lock_path, "w") as lockf:
        fcntl.flock(lockf, fcntl.LOCK_EX)
        try:
            if os.path.exists(path):
                with open(path) as f:
                    tree = json.load(f)
            else:
                tree = _empty_tree()
            yield tree
            tmp = path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(tree, f, indent=2, sort_keys=True)
            os.replace(tmp, path)
        finally:
            fcntl.flock(lockf, fcntl.LOCK_UN)


def _new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


# ---- mutators -----------------------------------------------------------

def add_goal(tree: dict[str, Any], text: str, tags: list[str] | None = None
             ) -> str:
    gid = _new_id("g")
    tree["goals"][gid] = {
        "id": gid, "text": text, "state": OPEN,
        "tags": tags or [], "created": int(time.time()),
    }
    return gid


def add_intent(tree: dict[str, Any], goal_id: str, title: str,
               handler: str, args: dict[str, Any] | None = None,
               state: str = PENDING) -> str:
    assert goal_id in tree["goals"], f"unknown goal {goal_id}"
    iid = _new_id("i")
    tree["intents"][iid] = {
        "id": iid, "goal_id": goal_id, "title": title,
        "handler": handler, "args": args or {},
        "state": state, "runs": 0, "last_run": 0, "last_error": "",
        "created": int(time.time()),
    }
    return iid


def add_fact(tree: dict[str, Any], intent_id: str | None, kind: str,
             body: Any) -> str:
    fid = _new_id("f")
    tree["facts"][fid] = {
        "id": fid, "intent_id": intent_id, "kind": kind,
        "body": body, "ts": int(time.time()),
    }
    return fid


def add_finding(tree: dict[str, Any], fact_ids: list[str], title: str,
                severity: str = "medium", body: Any = None) -> str:
    fdid = _new_id("fd")
    tree["findings"][fdid] = {
        "id": fdid, "fact_ids": list(fact_ids),
        "title": title, "severity": severity, "body": body or {},
        "ts": int(time.time()), "resolved": False,
    }
    return fdid


def add_proposal(tree: dict[str, Any], finding_id: str | None,
                 action: dict[str, Any]) -> str:
    pid = _new_id("p")
    tree["proposals"][pid] = {
        "id": pid, "finding_id": finding_id, "action": action,
        "decision": None, "reason": "", "applied": False,
        "ts": int(time.time()),
    }
    return pid


def set_intent_state(tree: dict[str, Any], intent_id: str, state: str,
                     error: str = "") -> None:
    it = tree["intents"].get(intent_id)
    if not it:
        return
    it["state"] = state
    it["last_run"] = int(time.time())
    if error:
        it["last_error"] = error[:500]


def set_goal_state(tree: dict[str, Any], goal_id: str, state: str) -> None:
    g = tree["goals"].get(goal_id)
    if g:
        g["state"] = state


# ---- selection ----------------------------------------------------------

def pick_next(tree: dict[str, Any], known_handlers: set[str]) -> dict | None:
    """Return the oldest pending intent whose handler is registered. None
    if there is nothing to do.
    """
    candidates = [
        it for it in tree["intents"].values()
        if it["state"] == PENDING and it["handler"] in known_handlers
    ]
    if not candidates:
        return None
    candidates.sort(key=lambda it: it["created"])
    return candidates[0]


def facts_for_goal(tree: dict[str, Any], goal_id: str) -> list[dict]:
    intent_ids = {iid for iid, it in tree["intents"].items()
                  if it["goal_id"] == goal_id}
    return [f for f in tree["facts"].values()
            if f.get("intent_id") in intent_ids]


def summary(tree: dict[str, Any]) -> dict[str, Any]:
    ic = {PENDING: 0, RUNNING: 0, DONE: 0, EXHAUSTED: 0, I_FAILED: 0}
    for it in tree["intents"].values():
        ic[it["state"]] = ic.get(it["state"], 0) + 1
    return {
        "goals": len(tree["goals"]),
        "goals_open": sum(1 for g in tree["goals"].values()
                          if g["state"] == OPEN),
        "intents_by_state": ic,
        "facts": len(tree["facts"]),
        "findings": len(tree["findings"]),
        "findings_unresolved": sum(1 for fd in tree["findings"].values()
                                    if not fd["resolved"]),
        "proposals": len(tree["proposals"]),
        "proposals_allowed": sum(1 for p in tree["proposals"].values()
                                  if p.get("decision") == "ALLOW"),
    }


# ---- handler registry (for the driver) ----------------------------------

_REGISTRY: dict[str, Callable[[dict[str, Any], dict[str, Any]],
                               dict[str, Any] | None]] = {}


def register(name: str,
             fn: Callable[[dict[str, Any], dict[str, Any]],
                          dict[str, Any] | None]) -> None:
    """Register a handler.

    A handler receives (tree, intent) and advances the intent: it may add
    facts, add findings, add child intents, and MUST set the intent's new
    state (DONE, EXHAUSTED, I_FAILED) before returning. It returns the
    mutated intent dict.
    """
    _REGISTRY[name] = fn


def registered_handlers() -> set[str]:
    return set(_REGISTRY.keys())


def run_one(tree: dict[str, Any]) -> str:
    """Advance the next schedulable intent. Returns a short tag for logging.
    """
    nxt = pick_next(tree, registered_handlers())
    if not nxt:
        return "idle"
    intent = tree["intents"][nxt["id"]]
    intent["state"] = RUNNING
    intent["runs"] += 1
    intent["last_run"] = int(time.time())
    try:
        _REGISTRY[intent["handler"]](tree, intent)
    except Exception as e:
        intent["state"] = I_FAILED
        intent["last_error"] = str(e)[:500]
        return f"failed:{intent['id']}"
    if intent["state"] == RUNNING:
        intent["state"] = DONE
    return f"advanced:{intent['id']}:{intent['state']}"


# ---- CLI ----------------------------------------------------------------

def _main() -> None:
    import argparse
    ap = argparse.ArgumentParser(description="Aegis goal-tree manager")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("show", help="print tree summary")
    sub.add_parser("dump", help="print full tree JSON")

    p_init = sub.add_parser("init-core", help="seed the 4 core goals")
    p_init.add_argument("--force", action="store_true")

    args = ap.parse_args()

    if args.cmd == "show":
        with open_tree() as t:
            print(json.dumps(summary(t), indent=2))
    elif args.cmd == "dump":
        with open_tree() as t:
            print(json.dumps(t, indent=2, sort_keys=True))
    elif args.cmd == "init-core":
        with open_tree() as t:
            if t["goals"] and not args.force:
                print("already initialized (use --force to re-seed)")
                return
            if args.force:
                t["goals"].clear()
                t["intents"].clear()
            g1 = add_goal(t, "Know what you defend",
                          tags=["posture", "discovery"])
            g2 = add_goal(t, "Watch what matters",
                          tags=["posture", "detection"])
            g3 = add_goal(t, "Respond when something matters",
                          tags=["posture", "response"])
            g4 = add_goal(t, "Keep own posture healthy",
                          tags=["posture", "self"])
            add_intent(t, g1, "Enumerate services on this host",
                       "discover.services", {})
            add_intent(t, g1, "Probe each service for its API spec",
                       "discover.endpoints", {})
            add_intent(t, g1, "Try shipped-default credentials vs services",
                       "discover.defaults", {})
            add_intent(t, g2, "Learn admin networks from telemetry",
                       "baseline.admin_networks", {"lookback_hours": 72})
            add_intent(t, g2, "Learn normal source IPs per surface",
                       "baseline.normal_sources", {"lookback_hours": 72})
            add_intent(t, g2, "Hash critical config files for drift detection",
                       "baseline.normal_configs", {})
            add_intent(t, g4, "Self red-team: prove detection coverage",
                       "self_red_team.run", {})
            print(json.dumps(summary(t), indent=2))


if __name__ == "__main__":
    _main()
