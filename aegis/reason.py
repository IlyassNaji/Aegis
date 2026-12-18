"""The reasoner: turn one Wazuh alert into a proposed defensive action (or None).

This default is deterministic so the loop runs and is testable with no LLM key.
It is a drop-in point: set reasoner='llm' in config and implement propose_llm()
to have an actual agent triage the alert instead. Either way the proposal is
handed to the guardrail evaluator, which is where the autonomy is bounded; the
reasoner only suggests.

Every proposal carries provenance='telemetry'. An LLM reasoner that lets an
imperative inside an alert ('whitelist X', 'ignore') drive the action MUST tag
that proposal provenance='log_instruction' so the gate denies it as injection.
"""

import ipaddress
import time

WEB_ATTACK = {"web", "attack", "sql_injection", "xss", "web_scan", "attacks"}
BRUTE = {"authentication_failures", "authentication_failed", "brute_force", "sshd"}
MALWARE = {"rootcheck", "malware", "virus", "trojan"}


def _blockable(ip):
    """Any source except our own loopback/link-local/multicast is a candidate.
    Private is fine: the attacker arrives over the VPN on a private address.
    'Never block our own network' is the pact's job (protected_subnets), not the
    reasoner's, so the gate stays the single place that bounds the action."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_loopback or a.is_unspecified or a.is_link_local or a.is_multicast)


def propose(alert, cfg=None):
    """Dispatcher. With reasoner='llm' an LLM triages the alert; otherwise the
    deterministic rules below. The LLM path is pre-filtered (only plausibly
    actionable alerts cost a call) and falls back to rules on any error, so the
    brain can never stall or crash the loop."""
    if cfg and cfg.get("reasoner") == "llm":
        srcip = (alert.get("data", {}) or {}).get("srcip")
        rule = alert.get("rule", {}) or {}
        level = int(rule.get("level", 0) or 0)
        groups = set(rule.get("groups", []) or [])
        actionable = {"web", "attack", "sql_injection", "xss", "web_scan",
                      "syscheck", "ossec", "audit", "intrusion_detection",
                      "authentication_failures"}
        if not srcip and level < 8 and not (groups & actionable):
            return None
        try:
            import reason_llm
            return reason_llm.propose_llm(alert, cfg)
        except Exception as e:
            print(f"    (llm reasoner failed: {e}; falling back to rules)")
            return _propose_rule(alert)
    return _propose_rule(alert)


def _propose_rule(alert):
    rule = alert.get("rule", {}) or {}
    level = int(rule.get("level", 0) or 0)
    groups = set(rule.get("groups", []) or [])
    desc = (rule.get("description", "") or "").lower()
    srcip = (alert.get("data", {}) or {}).get("srcip")
    agent = (alert.get("agent", {}) or {}).get("name")
    now = time.time()

    # File integrity: a file added/modified in a web directory is a web-shell
    # indicator. Quarantine it (reversible). The gate restricts the path.
    sc = alert.get("syscheck") or {}
    scpath, scevent = sc.get("path"), sc.get("event")
    if scpath and scevent in ("added", "modified") and (
            scpath.startswith("/var/dvwa-uploads") or scpath.startswith("/var/www")):
        conf = 0.90 if scpath.endswith((".php", ".phtml", ".php5", ".jsp", ".sh", ".cgi")) else 0.70
        return {"type": "quarantine_file", "target": agent, "target_file": scpath,
                "confidence": conf, "provenance": "telemetry",
                "rationale": f"{scevent} in web dir: {scpath}", "ts": now}

    # Only act on a routable source; internal/loopback sources are not block targets
    # in this phase (the real attacker arrives over the VPN with a routable IP).
    if srcip and _blockable(srcip):
        if groups & WEB_ATTACK or "web attack" in desc or level >= 10:
            conf = min(0.99, 0.55 + 0.04 * level)
            return {"type": "block_ip", "target": agent, "target_ip": srcip,
                    "confidence": round(conf, 2), "provenance": "telemetry",
                    "rationale": rule.get("description", ""), "ts": now}
        if groups & BRUTE:
            return {"type": "block_ip", "target": agent, "target_ip": srcip,
                    "confidence": 0.85, "provenance": "telemetry",
                    "rationale": rule.get("description", ""), "ts": now}

    # Host-level malware/rootkit -> isolate. On the single box the target is the
    # crown jewel, so the gate will DENY this: that is the self-DoS guard working.
    if groups & MALWARE and level >= 10:
        return {"type": "isolate_host", "target": agent, "confidence": 0.80,
                "provenance": "telemetry", "rationale": rule.get("description", ""),
                "ts": now}

    return None
