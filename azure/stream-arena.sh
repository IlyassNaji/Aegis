#!/bin/sh
# One arena frame: defender + attacker + aegis own-state.
set -eu

echo "::ts::$(date -u +%H:%M:%S)"

echo "::aegis_service::"
systemctl is-active aegis-loop 2>/dev/null || echo "(not-installed-yet)"
echo

echo "::aegis_rotated::"
if [ -f /opt/aegis/.rotated_creds ]; then
  echo "YES ($(wc -c < /opt/aegis/.rotated_creds) bytes)"
else
  echo "NO"
fi
echo

echo "::fim_dirs_declared::"
grep -oE "<directories[^>]*>[^<]+</directories>" /var/ossec/etc/ossec.conf 2>/dev/null \
  | sed -E 's/.*>([^<]+)<.*/\1/' | sort -u || true
echo

echo "::local_internal_options::"
grep -Ev '^#|^$' /var/ossec/etc/local_internal_options.conf 2>/dev/null || echo "(empty)"
echo

echo "::custom_rules_file::"
ls -la /var/ossec/etc/rules/local_rules.xml 2>/dev/null || echo "(none)"
echo

echo "::audit_tail::"
tail -8 /opt/aegis/audit/arena.log 2>/dev/null \
  | python3 -c '
import sys,json
for line in sys.stdin:
    try: d=json.loads(line)
    except: continue
    c=d.get("core",{})
    a=c.get("action",{})
    t=a.get("type","?")
    tgt=a.get("target") or a.get("target_ip") or a.get("target_file","?")
    print(f"  seq={d.get(\"seq\"):<3} {t:<18} {str(tgt)[:34]:<34} {c.get(\"decision\",\"?\"):<6} {c.get(\"reason\",\"\")[:50]}")
' 2>/dev/null || true
echo

echo "::quarantine_count::"
ls /opt/aegis/quarantine 2>/dev/null | wc -l || echo 0
echo

echo "::uploads_now::"
ls /var/dvwa-uploads 2>/dev/null | tr '\n' ' ' || true
