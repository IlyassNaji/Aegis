#!/bin/sh
# Aegis-only live view. Compact and robust: raw audit tail (one line per
# decision), quarantine state, uploads state. The audit log is the ground
# truth for what the gate decided, independent of python print buffering.
set -eu

echo "::ts::$(date -u +%H:%M:%S)"

echo "::audit_tail::"
if [ -s /opt/aegis/audit/arena.log ]; then
  tail -4 /opt/aegis/audit/arena.log | sed 's/,"hash":".*$//' | cut -c1-320
else
  echo "(no audit entries yet)"
fi
echo

echo "::quarantine::"
QC=$(ls /opt/aegis/quarantine 2>/dev/null | wc -l || echo 0)
echo "count=${QC}"
ls /opt/aegis/quarantine 2>/dev/null | tail -8 || true
echo

echo "::uploads_now::"
UP=$(ls /var/dvwa-uploads 2>/dev/null)
if [ -z "${UP}" ]; then
  echo "(empty)"
else
  echo "${UP}"
fi
echo

echo "::loop_running::"
pgrep -fa 'loop.py' | head -1 || echo "(not running)"
