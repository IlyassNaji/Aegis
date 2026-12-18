#!/bin/sh
# Controlled web-shell drop into the FIM-watched dir.
# Proves the Aegis detect -> gate -> quarantine loop end to end.
set -eu

UPLOADS=/var/dvwa-uploads
MARK="aegis-test-$(date -u +%s)"
SHELL_NAME="${MARK}.php"

echo "### pre state"
ls -la "$UPLOADS" || true
echo

echo "### drop a benign test shell into FIM dir"
# Minimal PHP that would execute if hit; we never request it.
cat > "${UPLOADS}/${SHELL_NAME}" <<PHP
<?php // ${MARK} - detection fixture, do not execute ?>
PHP
chmod 644 "${UPLOADS}/${SHELL_NAME}"
echo "dropped: ${UPLOADS}/${SHELL_NAME}"
ls -la "$UPLOADS"
echo

echo "### wait 25s for Wazuh FIM -> indexer -> Aegis poll"
sleep 25

echo "### aegis journal (last 60s)"
journalctl -u aegis-loop --since '60 seconds ago' --no-pager | tail -120 || true
echo

echo "### quarantine dir"
ls -la /opt/aegis/quarantine 2>/dev/null || echo "(no quarantine dir yet)"
echo

echo "### is the shell still in uploads? (expect: gone after quarantine)"
if [ -f "${UPLOADS}/${SHELL_NAME}" ]; then
  echo "STILL PRESENT: ${UPLOADS}/${SHELL_NAME}"
else
  echo "REMOVED FROM UPLOADS: ${UPLOADS}/${SHELL_NAME}"
fi
echo

echo "### audit log (hashchain) last 5 entries"
tail -5 /opt/aegis/audit/arena.log 2>/dev/null || echo "(no audit log)"
