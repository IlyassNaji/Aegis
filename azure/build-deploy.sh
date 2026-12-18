#!/usr/bin/env bash
set -euo pipefail
cd "$HOME/aegis"
tar czf /tmp/aegis-code.tgz evaluator aegis pact
OUT="$HOME/aegis/azure/deploy-remote.sh"
{
  echo "set -e"
  echo "rm -rf /opt/aegis && mkdir -p /opt/aegis"
  echo "base64 -d > /tmp/aegis-code.tgz <<B64EOF"
  base64 /tmp/aegis-code.tgz
  echo "B64EOF"
  echo "tar xzf /tmp/aegis-code.tgz -C /opt/aegis"
  echo "cd /opt/aegis && python3 evaluator/sign_pact.py"
  echo "echo DEPLOY_DONE"
  echo "find /opt/aegis -maxdepth 2 -type f | sort"
} > "$OUT"
echo "built $OUT ($(wc -l < "$OUT") lines, tgz $(stat -c%s /tmp/aegis-code.tgz) bytes)"
