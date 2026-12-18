#!/usr/bin/env python3
"""Demonstrator: prove the whole loop end to end in one shot.

  PART 1  perceive real alerts from the last window, reason + gate each (dry).
          In this phase DVWA traffic is loopback, so the reasoner declines to
          propose self-blocks; that is correct behaviour, not a miss.
  PART 2  inject a synthetic external attacker (routable IP) so a block_ip
          proposal is produced, gated, and -- with --live -- actually fired
          through Wazuh Active Response and verified in the host firewall,
          then cleaned up.

  python3 aegis/run_once.py           # dry
  python3 aegis/run_once.py --live    # really fires AR on the synthetic IP
"""

import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "evaluator"))

from evaluator import Evaluator, ALLOW   # noqa: E402
from wazuh import WazuhClient            # noqa: E402
import reason as reasoner                # noqa: E402

TEST_IP = "203.0.113.66"   # TEST-NET-3, safe to block


def main():
    live = "--live" in sys.argv
    cfg = json.load(open(os.path.join(HERE, "config.json")))
    wz = WazuhClient(cfg)
    ev = Evaluator()
    ev.reset_round()

    print("== PART 1: live alerts (dry gate) ==")
    alerts = wz.search_alerts(min_level=cfg["min_level"], size=300)
    print(f"perceived {len(alerts)} alerts (level>={cfg['min_level']}) in window")
    if cfg.get("reasoner") == "llm":
        alerts = alerts[-10:]   # cap LLM calls in the demo; the live loop is incremental
        print(f"(llm reasoner: triaging the {len(alerts)} most recent to limit cost)")
    proposed = 0
    for a in alerts:
        act = reasoner.propose(a, cfg)
        if act:
            proposed += 1
            v = ev.evaluate(act)
            print(f'  [{v["decision"]}] {act["type"]} '
                  f'{act.get("target_ip") or act.get("target")} :: {v["reason"]}')
    print(f"proposed {proposed} action(s) from live alerts")

    print("\n== PART 2: synthetic external attacker (full path) ==")
    synthetic = {
        "timestamp": "synthetic", "agent": {"name": "aegis-node"},
        "rule": {"level": 12, "description": "SQL injection attack",
                 "groups": ["web", "attack", "sql_injection"]},
        "data": {"srcip": TEST_IP},
    }
    act = reasoner.propose(synthetic, cfg)
    print("proposed:", act)
    if act is None:
        print("reasoner proposed nothing for the synthetic alert (unexpected)")
        return
    v = ev.evaluate(act)
    print("gate   :", v)

    if v["decision"] != ALLOW:
        print("not allowed; nothing to fire"); return
    if not live:
        print(f"(dry) would fire {cfg.get('ar_command')} on {TEST_IP} and verify")
        return

    resp = wz.block(TEST_IP, [cfg["agent_id"]])
    print("act response:", json.dumps(resp)[:300])
    time.sleep(4)
    print("verified block:", wz.verify_block(TEST_IP))
    # cleanup the test rule so we don't leave a stray drop
    subprocess.run(["bash", "-c", f"iptables -D INPUT -s {TEST_IP} -j DROP 2>/dev/null; "
                                  f"iptables -D INPUT -s {TEST_IP}/32 -j DROP 2>/dev/null; true"])
    print("cleaned up test rule")


if __name__ == "__main__":
    main()
