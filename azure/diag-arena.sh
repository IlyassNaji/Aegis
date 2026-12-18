#!/bin/sh
set -eu
echo "### aegis-loop journal last 60s"
journalctl -u aegis-loop --since '60 seconds ago' --no-pager | tail -40
echo
echo "### aegis config.json"
ls -la /opt/aegis/aegis/config.json 2>/dev/null
head -20 /opt/aegis/aegis/config.json 2>/dev/null
echo
echo "### aegis .env present?"
ls -la /opt/aegis/.env 2>/dev/null && echo "(yes)" || echo "(no)"
echo
echo "### pact sig"
ls -la /opt/aegis/pact/pact.sig 2>/dev/null
echo
echo "### audit log"
ls -la /opt/aegis/audit 2>/dev/null
wc -l /opt/aegis/audit/arena.log 2>/dev/null || echo "(no log)"
echo
echo "### quarantine dir"
ls -la /opt/aegis/quarantine 2>/dev/null
echo
echo "### uploads"
ls -la /var/dvwa-uploads 2>/dev/null
