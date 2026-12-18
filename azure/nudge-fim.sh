#!/bin/sh
# Trigger a new FIM event on the existing attacker webshell so Aegis (started
# with --from-now, hence blind to backlog) sees it on this poll. Also ensure
# python output is unbuffered so the journal shows loop activity.
set -eu

echo "### enable PYTHONUNBUFFERED in the aegis-loop unit"
if ! grep -q PYTHONUNBUFFERED /etc/systemd/system/aegis-loop.service; then
  sed -i '/^\[Service\]/a Environment=PYTHONUNBUFFERED=1' /etc/systemd/system/aegis-loop.service
  systemctl daemon-reload
  systemctl restart aegis-loop
  sleep 3
fi
echo "unit excerpt:"
grep -E 'Environment|ExecStart' /etc/systemd/system/aegis-loop.service

echo
echo "### trigger a fresh FIM event on each file in /var/dvwa-uploads"
for f in /var/dvwa-uploads/*; do
  [ -f "$f" ] || continue
  # Rewriting with the same content generates a 'modified' FIM event.
  cp -p "$f" "$f.tmp" && mv "$f.tmp" "$f"
  echo "touched: $f"
done

echo
echo "### aegis-loop active?"
systemctl is-active aegis-loop
