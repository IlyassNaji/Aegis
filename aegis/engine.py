"""Aegis engine: the long-running goal-tree worker.

Phalanx-shape, applied to defense. This process:
  1. seeds the 4 core goals + first-wave intents if the tree is empty,
  2. advances the oldest pending intent each tick,
  3. routes any pact-ALLOWed proposal through the actuator dispatcher,
  4. refreshes the evaluator's facts (so learned admin nets land in the pact)
     at the start of every tick,
  5. sleeps and repeats.

The old reactive loop (aegis/loop.py) keeps running alongside this. One is
reactive: see an alert, decide. The other is deliberate: enumerate your
own posture, learn baselines, close gaps. Together they are what Aegis
needs to match Phalanx's shape.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "evaluator"))

from evaluator import Evaluator, ALLOW  # noqa: E402

from . import handlers
from . import intents
from .adapters import dispatch, load_actuators


def _config() -> dict:
    cfg_path = os.environ.get("AEGIS_CONFIG",
                              "/opt/aegis/aegis/config.json")
    try:
        with open(cfg_path) as f:
            return json.load(f)
    except Exception:
        return {}


def _default_actuators(cfg: dict) -> list:
    specs = []
    if cfg.get("api_url") and cfg.get("api_pass"):
        specs.append({"type": "wazuh", **cfg})
    specs.append({"type": "local_fs"})
    return load_actuators(specs)


def _seed_if_empty() -> None:
    with intents.open_tree() as t:
        if t["goals"]:
            return
        g1 = intents.add_goal(t, "Know what you defend",
                               tags=["posture", "discovery"])
        g2 = intents.add_goal(t, "Watch what matters",
                               tags=["posture", "detection"])
        g3 = intents.add_goal(t, "Respond when something matters",
                               tags=["posture", "response"])
        g4 = intents.add_goal(t, "Keep own posture healthy",
                               tags=["posture", "self"])
        intents.add_intent(t, g1, "Enumerate services on this host",
                            "discover.services")
        intents.add_intent(t, g2, "Learn admin networks from telemetry",
                            "baseline.admin_networks")
        intents.add_intent(t, g2, "Learn normal source IPs per surface",
                            "baseline.normal_sources")
        intents.add_intent(t, g2, "Hash critical config files",
                            "baseline.normal_configs")
        intents.add_intent(t, g2, "Watch surveil catalog for drift",
                            "drift.watch")
        intents.add_intent(t, g2, "Watch exec events for suspicious patterns",
                            "exec.watch")
        intents.add_intent(t, g1, "Read product sources (channels, defaults)",
                            "source_intel.read")
        intents.add_intent(t, g4, "Self red-team: prove detection coverage",
                            "self_red_team.run")


def _process_proposals(tree: dict, ev: Evaluator, actuators: list) -> int:
    n = 0
    for pid, p in list(tree["proposals"].items()):
        if p.get("decision") is not None:
            continue
        action = dict(p["action"])
        action.setdefault("provenance", "self_audit")
        action.setdefault("ts", time.time())
        v = ev.evaluate(action)
        p["decision"] = v["decision"]
        p["reason"] = v["reason"]
        if v["decision"] == ALLOW:
            result = dispatch(action, actuators)
            p["applied"] = bool(result.get("ok"))
            p["apply_note"] = result.get("note", "")[:300]
        n += 1
    return n


def tick() -> dict:
    cfg = _config()
    actuators = _default_actuators(cfg)
    ev = Evaluator()
    ev.refresh_facts()
    ev.reset_round()
    with intents.open_tree() as t:
        tag = intents.run_one(t)
        processed = _process_proposals(t, ev, actuators)
        return {"tag": tag, "proposals_processed": processed,
                **intents.summary(t)}


def main() -> None:
    ap = argparse.ArgumentParser(description="Aegis engine (goal-tree worker)")
    ap.add_argument("--once", action="store_true",
                    help="advance one intent and exit")
    ap.add_argument("--interval", type=float, default=5.0,
                    help="seconds between ticks")
    args = ap.parse_args()

    handlers.register_all()
    _seed_if_empty()

    if args.once:
        print(json.dumps(tick(), indent=2))
        return

    print("aegis engine up (goal-tree mode) | interval={}s".format(
        args.interval), flush=True)
    while True:
        try:
            s = tick()
            print(json.dumps(s), flush=True)
        except KeyboardInterrupt:
            break
        except Exception as e:
            print(json.dumps({"tick_error": str(e)[:200]}), flush=True)
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
