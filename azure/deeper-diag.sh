#!/bin/sh
set -eu
echo "### aegis-loop last 30 log lines (any time)"
journalctl -u aegis-loop -n 30 --no-pager 2>/dev/null
echo
echo "### aegis-loop status"
systemctl status aegis-loop --no-pager -l 2>/dev/null | head -20
echo
echo "### is loop actually running?"
pgrep -fa 'loop.py' | head -3
echo
echo "### uploads now"
ls -la /var/dvwa-uploads 2>/dev/null
echo
echo "### audit log content (if any)"
cat /opt/aegis/audit/arena.log 2>/dev/null | head -20 || echo "(no log)"
