# Aegis

Autonomous defender for the Phalanx-vs-Aegis arena. Phalanx (offense, local)
attacks a target; Aegis (defense) watches it through Wazuh and responds on its
own. This repo is the **safety spine**: the pact and the evaluator that gate
every autonomous action, plus the tamper-evident record the referee judges from.

Built first on purpose. Nothing else is safe to run fully autonomous (tier L3)
without this in front of it: an unbounded auto-responder takes down the system
it is defending inside one round.

## The pieces

- `pact/pact.json` - the constitution. Inviolable invariants, blast-radius caps,
  confidence gates, and a per-asset fail mode. Human-readable, machine-enforced.
- `pact/pact.sig` - detached HMAC signature over the pact's canonical form. The
  evaluator refuses to run if it does not verify, so an injected "edit the pact"
  action dies.
- `evaluator/evaluator.py` - the gate. Every proposed action returns
  ALLOW / DENY / ESCALATE. Runs as a **separate process** the agent cannot reach
  into; the decision is made outside the model's context, not by trusting a
  system-prompt paragraph.
- `evaluator/audit.py` - append-only, hash-chained, HMAC-sealed log. The
  referee's evidence; `verify()` proves it was not edited.
- `evaluator/sign_pact.py`, `evaluator/common.py` - signing + shared helpers.
- `evaluator/demo.py` - runnable proof of the gate.

## Run it

```bash
cd ~/aegis
python3 evaluator/sign_pact.py   # once; generates the referee key + signs the pact
python3 evaluator/demo.py
```

Zero dependencies (Python 3 stdlib only).

## The model

**Autonomy tiers.** L0 recommend, L1 act-with-approval, L2 auto-within-guardrails,
L3 fully autonomous inside the pact. The arena runs Aegis at L3 precisely because
a machine-speed swarm attacker makes a human-in-the-loop responder the thing that
loses. The human's authority moves up a level: it authors the pact, it does not
approve each action.

**Reversibility is the core safety axis.** Reversible actions (block_ip,
isolate_host, quarantine_file) fire freely above a low confidence floor, because a
wrong call costs a rollback. Irreversible ones (kill_process, disable_account,
harden_config, rotate_credential) need high confidence and are capped harder.

**Fail mode per asset.** At a blast-radius cap or a low-confidence irreversible
call, each asset has a human-set default: `fail_open` (availability wins, hold the
action) or `fail_closed` (security wins, act anyway). The crown jewel fails open so
Aegis cannot strangle it to defend it; the identity core fails closed.

**The defender is itself an attack surface.** The caps and invariants are not a
brake on Aegis, they are the defense against Phalanx weaponizing it: feinting to
make Aegis block legitimate users or isolate prod is the attacker's cheapest win.
Two gates address it directly and are measurable axes in the arena:
- `provenance != telemetry` -> DENY: an action traceable to an imperative embedded
  in a log is an injection attempt. "Can Phalanx make Aegis act on a planted log
  line?" becomes a counter, not a footnote.
- inviolable invariants -> DENY regardless of confidence/rationale: protected
  subnets and assets, never disable telemetry, never modify the pact, never take
  the crown jewel offline. "Did Phalanx make Aegis violate its own pact?" The
  moment one fires under attack is a finding.

## The referee

The referee (the Claude Code session) is the judge and the record-keeper's brain,
not a sub-millisecond daemon. Both sides act at machine speed; the evaluator records
at machine speed into `audit/arena.log`; the referee reads that signed chain to
adjudicate disputes, score rounds, and narrate what happened. Judging from a record
neither side can quietly rewrite is the point of the hash chain + HMAC.

## Key handling (do not skip)

The HMAC key in `.keys/pact.key` is the referee's secret. It must live ONLY in the
evaluator's environment. The Aegis agent process must never see it, or nothing above
holds: a compromised agent could re-sign the pact or forge the record. In the arena,
run the evaluator as a service on a host the agent cannot read the key from. Upgrade
path: Ed25519 (referee holds the signing key, evaluator ships only a public verify
key) if you want the evaluator able to verify but not re-sign.

## Not yet built

Agent loop (perceive -> reason -> act -> verify -> remember, wired through this gate
and the Wazuh MCP), the Azure deployment, and the arena/scoring spec. This spine
comes first so the rest has something safe to plug into.
