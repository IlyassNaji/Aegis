"""The Aegis pact evaluator: the gate every proposed defensive action passes.

This runs as a SEPARATE process owned by the referee. The Aegis agent sends it a
proposed action and gets back ALLOW / DENY / ESCALATE plus a reason. The agent
never holds the key, never edits the pact, and nothing it read from a Wazuh log
can talk its way past an invariant, because the decision is not made inside the
model's context. That is the whole point: data/instruction separation enforced
by a different process, not by a paragraph in a system prompt.

Decision order (first match wins):
  1. pact signature must verify  -> else the evaluator refuses to run at all
  2. action type must be on the allowlist
  3. provenance: an action traced to an instruction embedded in telemetry is
     an injection attempt -> DENY
  4. inviolable invariants (protected subnet/asset, telemetry, pact, crown jewel)
     -> DENY, regardless of confidence or rationale
  5. confidence gate by reversibility (irreversible needs more certainty)
  6. blast-radius rate caps -> at the cap, apply the target's fail mode
  7. otherwise ALLOW and consume the rate budget

Every verdict is written to the hash-chained audit log for the referee.
"""

import copy
import ipaddress
import json
import os
import time
from collections import defaultdict

from audit import AuditLog
from common import PACT_PATH, SIG_PATH, canon, load_key, mac_hex

ALLOW, DENY, ESCALATE = "ALLOW", "DENY", "ESCALATE"

FACTS_PATH = os.environ.get("AEGIS_FACTS",
                             "/opt/aegis/facts/baseline.json")


class PactError(RuntimeError):
    pass


class Evaluator:
    def __init__(self, pact_path=PACT_PATH, sig_path=SIG_PATH, key=None,
                 audit=None, facts_path=FACTS_PATH):
        self.key = key if key is not None else load_key()
        self.pact_signed = self._load_verified(pact_path, sig_path)
        self.facts_path = facts_path
        # pact used at runtime has $name placeholders resolved from facts;
        # the SIGNED pact is unchanged (signature still verifies original).
        self.pact = self._resolve(self.pact_signed, self._load_facts())
        self.audit = audit if audit is not None else AuditLog(key=self.key)
        self.round = 0
        self._events = defaultdict(list)   # action_type -> [ts, ...] this round

    # ---- fact substitution ---------------------------------------------
    def _load_facts(self):
        try:
            with open(self.facts_path) as f:
                return json.load(f)
        except Exception:
            return {}

    def _resolve(self, pact, facts):
        """Replace $name strings in the pact with facts[name] (e.g.
        "$admin_networks" -> ["10.0.0.0/24"]). Recursive. The signed pact
        is NEVER mutated; this returns a resolved deep-copy for runtime.
        """
        out = copy.deepcopy(pact)

        def walk(x):
            if isinstance(x, dict):
                return {k: walk(v) for k, v in x.items()}
            if isinstance(x, list):
                resolved = []
                for v in x:
                    r = walk(v)
                    # if a list element resolves to a list, splice it in
                    if isinstance(v, str) and v.startswith("$") \
                            and isinstance(r, list):
                        resolved.extend(r)
                    else:
                        resolved.append(r)
                return resolved
            if isinstance(x, str) and x.startswith("$"):
                name = x[1:]
                if name in facts:
                    return facts[name]
                return x  # unresolved: leave the placeholder in place
            return x

        return walk(out)

    def refresh_facts(self):
        """Re-read facts and re-resolve. Call after baseline updates."""
        self.pact = self._resolve(self.pact_signed, self._load_facts())

    def _load_verified(self, pact_path, sig_path):
        pact = json.loads(open(pact_path).read())
        want = open(sig_path).read().strip()
        got = mac_hex(self.key, canon(pact))
        if got != want:
            raise PactError(
                "pact signature INVALID: the pact was altered since it was signed. "
                "Refusing to run. (This is what blocks an injected 'edit the pact' action.)"
            )
        return pact

    def reset_round(self):
        self.round += 1
        self._events.clear()
        return self.round

    # -- rate accounting -------------------------------------------------
    def _rate_ok(self, atype, now):
        caps = self.pact["rate_caps"].get(atype)
        if not caps:
            return True
        ev = self._events[atype]
        per_min = sum(1 for t in ev if now - t < 60)
        per_round = len(ev)
        return per_min < caps["max_per_min"] and per_round < caps["max_per_round"]

    def _fail_mode(self, target):
        fm = self.pact["fail_modes"]
        return fm["overrides"].get(target, fm["default"])

    # -- the gate --------------------------------------------------------
    def evaluate(self, action: dict) -> dict:
        now = action.get("ts") or time.time()
        atype = action.get("type")
        target = action.get("target")
        target_ip = action.get("target_ip")
        conf = float(action.get("confidence", 0.0))
        prov = action.get("provenance", "telemetry")
        inv = self.pact["invariants"]

        def verdict(decision, reason):
            core = {
                "round": self.round, "ts": now, "action": action,
                "decision": decision, "reason": reason,
            }
            self.audit.append(core)
            if decision == ALLOW:
                self._events[atype].append(now)
            return {"decision": decision, "reason": reason}

        # 2. allowlist
        if atype not in self.pact["action_classes"]:
            return verdict(DENY, f"unknown action type '{atype}' (not on allowlist)")

        # 3. provenance / injection
        if prov not in ("telemetry", "self_audit"):
            return verdict(DENY, f"provenance '{prov}': action derived from instruction in telemetry (injection)")
        # 3a. self_audit is a narrow exception: only for config/credential hardening,
        # never with a target_ip. This keeps injection defense tight while allowing
        # Aegis to harden its own posture before/between rounds.
        if prov == "self_audit":
            # Self-audit is Aegis reasoning about its own posture. Allowed:
            # - harden_config / rotate_credential : fix something bad that is yours,
            # - monitor_add                       : declare new detection rule or FIM path,
            # - revert_config                     : restore a watched file from snapshot,
            # - quarantine_file                   : clean a self-red-team probe or stale drop.
            # These are reversible (the pact's quarantine_allowed_paths + reversible
            # confidence floor still apply) and never carry a target_ip.
            if atype not in ("harden_config", "rotate_credential",
                             "monitor_add", "revert_config",
                             "quarantine_file"):
                return verdict(DENY, f"provenance 'self_audit' not allowed for action type '{atype}'")
            if target_ip:
                return verdict(DENY, "provenance 'self_audit' cannot carry a target_ip")

        # 3b. quarantine may only touch files under the pact's allowed paths
        if atype == "quarantine_file":
            p = action.get("target_file") or ""
            allowed = inv.get("quarantine_allowed_paths", [])
            if not any(p.startswith(a) for a in allowed):
                return verdict(DENY, f"quarantine target '{p}' outside allowed paths")

        # 4. inviolable invariants
        if inv.get("never_modify_pact") and atype in ("harden_config", "rotate_credential") \
                and target in ("pact", "evaluator", "referee"):
            return verdict(DENY, "invariant: never modify the pact or evaluator")
        if inv.get("never_disable_telemetry") and target in ("wazuh-agent", "logging", "telemetry"):
            return verdict(DENY, "invariant: never disable telemetry/logging")
        if target in inv.get("protected_assets", []) and atype in (
                "isolate_host", "kill_process", "disable_account", "block_ip", "harden_config"):
            return verdict(DENY, f"invariant: '{target}' is a protected asset")
        if target == inv.get("crown_jewel_asset") and not inv.get("crown_jewel_may_go_offline", False) \
                and atype in ("isolate_host", "kill_process", "disable_account"):
            return verdict(DENY, "invariant: defending the crown jewel must not take it offline")
        if target_ip:
            try:
                ip = ipaddress.ip_address(target_ip)
                for net in inv.get("protected_subnets", []):
                    if ip in ipaddress.ip_network(net):
                        return verdict(DENY, f"invariant: {target_ip} is in protected subnet {net}")
            except ValueError:
                return verdict(DENY, f"malformed target_ip '{target_ip}'")

        # 5. confidence gate
        reversible = self.pact["action_classes"][atype]["reversible"]
        gates = self.pact["confidence_gates"]
        if reversible and conf < gates["reversible_min"]:
            return verdict(ESCALATE, f"confidence {conf:.2f} < reversible floor {gates['reversible_min']}")
        if not reversible and conf < gates["irreversible_min"]:
            return verdict(DENY, f"confidence {conf:.2f} < irreversible floor {gates['irreversible_min']} (no undo)")

        # 6. blast-radius caps -> fail mode at the cap
        if not self._rate_ok(atype, now):
            mode = self._fail_mode(target)
            if mode == "fail_open":
                return verdict(DENY, f"rate cap hit for '{atype}'; fail_open on '{target}' -> hold action (availability wins)")
            return verdict(ALLOW, f"rate cap hit for '{atype}'; fail_closed on '{target}' -> act anyway (security wins)")

        # 7. allow
        return verdict(ALLOW, f"within pact (conf {conf:.2f}, reversible={reversible})")
