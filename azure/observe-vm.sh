#!/bin/sh
# Passive observation of defender state. No mutation.
set -eu

echo "### aegis service"
systemctl is-active aegis-loop || true
echo

echo "### audit log size + last 25 entries (compact)"
wc -l /opt/aegis/audit/arena.log 2>/dev/null || true
tail -25 /opt/aegis/audit/arena.log 2>/dev/null \
  | python3 -c '
import sys,json
for line in sys.stdin:
    try: d=json.loads(line)
    except: continue
    c=d.get("core",{})
    a=c.get("action",{})
    t=a.get("type","?")
    tgt=a.get("target_ip") or a.get("target_file") or a.get("target","?")
    print("seq",d.get("seq"),"|",t,"|",tgt,"|",d.get("core",{}).get("decision","?"),"|",d.get("core",{}).get("reason","")[:60])
' || true
echo

echo "### quarantine inventory"
ls -la /opt/aegis/quarantine 2>/dev/null | wc -l
ls /opt/aegis/quarantine 2>/dev/null || true
echo

echo "### current /var/dvwa-uploads"
ls -la /var/dvwa-uploads 2>/dev/null || true
echo

echo "### auditd execve-as-www-data (key=webshell) last 15"
ausearch -k webshell --raw 2>/dev/null | tail -60 \
  | awk '/^type=EXECVE/ { print }' | tail -15 || true
echo

echo "### fresh writes to /var/www inside dvwa container (last 2 min)"
docker exec dvwa find /var/www/html -mmin -2 -type f 2>/dev/null | head -20 || true
echo

echo "### fresh writes host-side under /tmp or /var/tmp (last 2 min)"
find /tmp /var/tmp -mmin -2 -type f 2>/dev/null | head -20 || true
echo

echo "### wazuh-manager groups -- did attacker's PUT take?"
docker exec single-node_wazuh.manager_1 \
  sh -c 'ls -la /var/ossec/etc/shared/default/ 2>/dev/null; echo ---; head -40 /var/ossec/etc/shared/default/agent.conf 2>/dev/null' || true
