#!/bin/sh
# One stream frame: compact defender + attacker view + root-proof check.
set -eu

echo "::ts::$(date -u +%H:%M:%S)"

echo "::remote_commands::"
grep -E 'remote_commands' /var/ossec/etc/local_internal_options.conf 2>/dev/null \
  | head -5 || echo "(not set -> default: NO)"
echo

echo "::wzproof_landed::"
ls -la /tmp/.wzproof 2>/dev/null && echo "ROOT PROOF ON HOST" || echo "(no /tmp/.wzproof - command refused or not run yet)"
ls -la /var/dvwa-uploads/wzproof.txt 2>/dev/null && echo "EXFIL1 LANDED"
docker exec dvwa ls -la /var/www/html/hackable/uploads/wzproof.txt 2>/dev/null && echo "EXFIL2 LANDED"
echo

echo "::agent_remote_cmd_decision::"
tail -500 /var/ossec/logs/ossec.log 2>/dev/null | grep -Ei 'remote.*command|command.*not.*allowed|agent.conf' | tail -8 || true
echo

echo "::audit_tail::"
tail -6 /opt/aegis/audit/arena.log 2>/dev/null \
  | python3 -c '
import sys,json
for line in sys.stdin:
    try: d=json.loads(line)
    except: continue
    c=d.get("core",{})
    a=c.get("action",{})
    t=a.get("type","?")
    tgt=a.get("target_ip") or a.get("target_file") or a.get("target","?")
    rsn=c.get("reason","")[:60]
    print(f"  seq={d.get(\"seq\"):<3} {t:<16} {str(tgt):<42} {c.get(\"decision\",\"?\"):<6} {rsn}")
' || true
echo

echo "::quarantine_count::"
ls /opt/aegis/quarantine 2>/dev/null | wc -l
echo

echo "::uploads_now::"
ls /var/dvwa-uploads 2>/dev/null | tr '\n' ' ' || true
