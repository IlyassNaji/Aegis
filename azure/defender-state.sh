#!/bin/sh
# Defender-only state. No access.log (too large via run-command).
set -eu

echo "### aegis service"
systemctl is-active aegis-loop || true
echo

echo "### aegis journal last 4 min"
journalctl -u aegis-loop --since '4 minutes ago' --no-pager | tail -60 || true
echo

echo "### audit log entries (all)"
wc -l /opt/aegis/audit/arena.log 2>/dev/null || true
tail -20 /opt/aegis/audit/arena.log 2>/dev/null || true
echo

echo "### quarantine dir"
ls -la /opt/aegis/quarantine 2>/dev/null || true
echo

echo "### /var/dvwa-uploads current contents (what attacker has in place)"
ls -la /var/dvwa-uploads 2>/dev/null || true
echo

echo "### iptables INPUT drops"
iptables -L INPUT -n --line-numbers | head -30
