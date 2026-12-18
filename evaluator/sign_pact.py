"""Sign the pact. Run once after writing/amending pact.json.

Generates the referee key on first run. Writes a detached HMAC-SHA256 signature
over the pact's canonical form, so a reformat does not invalidate it but any
change to a value does. The evaluator refuses to load a pact whose signature
does not verify, which is how an injected "edit the pact" action dies.

    python3 evaluator/sign_pact.py

Upgrade path: swap HMAC for Ed25519 (a signing key held only by the referee,
a public verify key shipped to the evaluator) if you want the evaluator able to
verify without being able to re-sign. HMAC is the zero-dependency version.
"""

import json
import sys

from common import KEY_PATH, PACT_PATH, SIG_PATH, canon, gen_key, load_key, mac_hex


def main() -> int:
    if not KEY_PATH.exists():
        gen_key()
        print(f"generated referee key -> {KEY_PATH} (keep this away from the agent)")
    key = load_key()

    pact = json.loads(PACT_PATH.read_text())
    sig = mac_hex(key, canon(pact))
    SIG_PATH.write_text(sig + "\n")
    print(f"signed pact v{pact['pact_version']} -> {SIG_PATH}")
    print(f"sig: {sig}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
