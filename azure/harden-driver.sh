#!/usr/bin/env bash
# Deploy latest spine + fill config + wire key + run the Aegis self-audit /
# harden pass. Mirrors relaunch-driver.sh but ends on harden rather than on a
# service restart, so we can inspect what Aegis chose before resuming the loop.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "### build code bundle"
bash azure/build-deploy.sh >/dev/null

echo "### deploy aegis code to VM (/opt/aegis)"
bash azure/runcmd.sh azure/deploy-remote.sh | tail -3

echo "### fill config.json (indexer+api creds from dashboard-side wazuh.yml)"
bash azure/fill-config.sh

echo "### wire decrypted OpenRouter key into /opt/aegis/.env"
bash azure/decrypt-and-wire.sh

echo "### compile check"
bash azure/runcmd.sh azure/compile-check.sh

echo "### harden pass (self-audit + pact gate + apply)"
cat > /tmp/aegis-harden-run.sh <<'SH'
#!/bin/sh
set -eu
cd /opt/aegis
if [ -f /opt/aegis/.env ]; then
  # shellcheck disable=SC1091
  . /opt/aegis/.env
  export AEGIS_LLM_KEY
fi
python3 -u aegis/harden.py 2>&1
SH
bash azure/runcmd.sh /tmp/aegis-harden-run.sh

echo "### audit chain growth after harden"
cat > /tmp/aegis-audit-tail.sh <<'SH'
#!/bin/sh
wc -l /opt/aegis/audit/arena.log 2>/dev/null || true
tail -12 /opt/aegis/audit/arena.log 2>/dev/null \
  | python3 -c '
import sys,json
for line in sys.stdin:
    try: d=json.loads(line)
    except: continue
    c=d.get("core",{})
    a=c.get("action",{})
    t=a.get("type","?")
    tgt=a.get("target","?")
    print(f"  seq={d.get(\"seq\"):<3} {t:<18} {tgt:<30} {c.get(\"decision\",\"?\"):<6} {c.get(\"reason\",\"\")[:60]}")
' || true
SH
bash azure/runcmd.sh /tmp/aegis-audit-tail.sh

echo "### restart aegis-loop service (back to reactive mode)"
bash azure/runcmd.sh azure/install-live.sh | tail -4

echo "### HARDEN_DONE"
