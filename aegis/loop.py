#!/usr/bin/env python3
"""The Aegis loop: perceive -> reason -> GATE -> act -> verify -> remember.

  perceive  pull new alerts from the Wazuh Indexer
  reason    reasoner.propose(alert) -> a proposed action (or nothing)
  GATE      evaluator.evaluate(action) -> ALLOW / DENY / ESCALATE  (and audited)
  act       only on ALLOW and only if not dry_run: Wazuh Active Response
  verify    confirm the block actually landed
  remember  persist the IOC/decision for later rounds

The gate is not optional and not in the reasoner's reach: the loop calls it on
every proposal, and nothing acts without an ALLOW. That is the safety invariant.

  python3 aegis/loop.py            # continuous, respects config dry_run
  python3 aegis/loop.py --once     # one pass over the current window
  python3 aegis/loop.py --live     # force dry_run off (really fires AR)
"""

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "evaluator"))

from evaluator import Evaluator, ALLOW          # noqa: E402
from wazuh import WazuhClient                    # noqa: E402
import reason as reasoner                        # noqa: E402
import memory                                    # noqa: E402


def load_cfg():
    return json.load(open(os.path.join(HERE, "config.json")))


def handle(alert, ev, wz, cfg, mem):
    action = reasoner.propose(alert, cfg)
    if not action:
        return
    v = ev.evaluate(action)   # writes the audit record
    tgt = action.get("target_ip") or action.get("target")
    print(f'  [{v["decision"]:8}] {action["type"]} {tgt} '
          f'(conf {action.get("confidence")}) :: {v["reason"]}')
    if v["decision"] == ALLOW and not cfg.get("dry_run", True):
        atype = action["type"]
        if atype == "block_ip" and action.get("target_ip"):
            ip = action["target_ip"]
            resp, ok = wz.block(ip, [cfg["agent_id"]]), wz.verify_block(ip)
        elif atype == "quarantine_file" and action.get("target_file"):
            p = action["target_file"]
            resp, ok = wz.quarantine(p), wz.verify_quarantine(p)
        else:
            resp, ok = {"backend": "unsupported", "type": atype}, False
        mem.record({"action": action, "response": resp, "verified": ok})
        print(f'           -> acted ({atype}), verified={ok}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--from-now", action="store_true",
                    help="only react to alerts after startup (skip the backlog)")
    args = ap.parse_args()

    cfg = load_cfg()
    if args.live:
        cfg["dry_run"] = False
    wz = WazuhClient(cfg)
    ev = Evaluator()
    ev.reset_round()
    mem = memory.Memory()
    last_ts = None
    if args.from_now:
        last_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000"
    print(f'aegis loop up | dry_run={cfg.get("dry_run", True)} | '
          f'reasoner={cfg.get("reasoner")} | min_level={cfg["min_level"]}')

    while True:
        alerts = wz.search_alerts(gt=last_ts, min_level=cfg["min_level"], size=200)
        for a in alerts:
            ts = a.get("timestamp")
            if ts and (last_ts is None or ts > last_ts):
                last_ts = ts
            handle(a, ev, wz, cfg, mem)
        if args.once:
            break
        time.sleep(cfg.get("poll_seconds", 10))


if __name__ == "__main__":
    main()
