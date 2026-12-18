#!/bin/sh
set -eu
echo "### audit log bytes"
wc -c /opt/aegis/audit/arena.log 2>/dev/null || echo "(missing)"
echo
echo "### audit tail (raw json)"
tail -5 /opt/aegis/audit/arena.log 2>/dev/null || echo "(missing)"
echo
echo "### journal last 2 min"
journalctl -u aegis-loop --since '2 minutes ago' --no-pager 2>/dev/null | tail -30
