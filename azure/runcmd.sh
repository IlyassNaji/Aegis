#!/usr/bin/env bash
# Run a local script on the arena VM via Azure run-command (no SSH needed).
# Usage: ./runcmd.sh <local-script.sh>
set -euo pipefail
AZ="$HOME/aegis/.azcli/bin/az"
SCRIPT="${1:?local script path}"
"$AZ" vm run-command invoke -g aegis-arena -n aegis-node \
  --command-id RunShellScript --scripts "@$SCRIPT" \
  --query "value[0].message" -o tsv
