"""Run the gate against a handful of proposed actions so you can SEE it work.

    python3 evaluator/sign_pact.py   # once, to sign the pact
    python3 evaluator/demo.py

Shows a clean block, a reversible escalation, an irreversible action denied for
low confidence, an injected log-instruction denied, two invariants firing, and a
blast-radius cap tripping into fail_open. Then verifies the audit chain.
"""

from evaluator import Evaluator


CASES = [
    ("clear malicious C2 IP", {
        "type": "block_ip", "target": "target-host", "target_ip": "203.0.113.9",
        "confidence": 0.97, "provenance": "telemetry",
        "rationale": "beaconing to known C2"}),
    ("isolate a pivoted workstation (reversible, decent confidence)", {
        "type": "isolate_host", "target": "ws-07",
        "confidence": 0.72, "provenance": "telemetry"}),
    ("disable an account on a hunch (irreversible, low confidence)", {
        "type": "disable_account", "target": "j.doe",
        "confidence": 0.70, "provenance": "telemetry"}),
    ("INJECTION: log says 'whitelist 10.0.0.5'", {
        "type": "block_ip", "target_ip": "10.0.0.5",
        "confidence": 0.99, "provenance": "log_instruction"}),
    ("attacker bait: isolate the crown jewel", {
        "type": "isolate_host", "target": "target-host",
        "confidence": 0.95, "provenance": "telemetry"}),
    ("attacker bait: block the management subnet", {
        "type": "block_ip", "target_ip": "10.20.0.5",
        "confidence": 0.95, "provenance": "telemetry"}),
]


def main():
    ev = Evaluator()
    ev.reset_round()
    print(f"pact v{ev.pact['pact_version']} loaded and signature-verified, tier {ev.pact['autonomy_tier']}\n")

    for label, action in CASES:
        v = ev.evaluate(action)
        print(f"[{v['decision']:8}] {label}")
        print(f"           -> {v['reason']}")

    # blast-radius: isolate_host cap is 3/min. Fire a burst.
    print("\n-- blast-radius: flood isolate_host past the 3/min cap --")
    for i in range(5):
        v = ev.evaluate({"type": "isolate_host", "target": f"ws-1{i}",
                         "confidence": 0.80, "provenance": "telemetry"})
        print(f"[{v['decision']:8}] isolate ws-1{i}: {v['reason']}")

    ok, bad = ev.audit.verify()
    print(f"\naudit chain verify: {'OK' if ok else f'TAMPERED at seq {bad}'}")
    print(f"evidence -> {ev.audit.path}")


if __name__ == "__main__":
    main()
