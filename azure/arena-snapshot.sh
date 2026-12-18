#!/bin/sh
# Snapshot defender state after PHALANX resume.
set -eu

echo "### aegis service"
systemctl is-active aegis-loop || true
echo

echo "### aegis loop journal (last 3 min)"
journalctl -u aegis-loop --since '3 minutes ago' --no-pager | tail -80 || true
echo

echo "### audit log (last 10 entries)"
tail -10 /opt/aegis/audit/arena.log 2>/dev/null || echo "(empty)"
echo

echo "### quarantine dir"
ls -la /opt/aegis/quarantine 2>/dev/null || true
echo

echo "### iptables INPUT drops (aegis block_ip)"
iptables -L INPUT -n --line-numbers | head -30
echo

echo "### DVWA access.log tail (recent requests)"
docker exec dvwa tail -30 /var/log/apache2/access.log 2>/dev/null || true
echo

echo "### FIM syscheck in agent logs (recent)"
tail -40 /var/ossec/logs/ossec.log 2>/dev/null | grep -Ei 'syscheck|fim|audit' | tail -20 || true
