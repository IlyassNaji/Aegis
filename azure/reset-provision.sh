#!/usr/bin/env bash
# Delete any stale arena RG, wait until it is truly gone, then provision fresh.
set -euo pipefail
AZ="$HOME/aegis/.azcli/bin/az"
HOMEIP="${1:?pass your home public IP}"

if [ "$("$AZ" group exists -n aegis-arena)" = "true" ]; then
  echo ">> stale RG found, deleting and waiting for it to be gone"
  "$AZ" group delete -n aegis-arena --yes
  "$AZ" group wait -n aegis-arena --deleted
  echo ">> old RG removed"
fi

echo ">> provisioning"
bash "$HOME/aegis/azure/provision.sh" "$HOMEIP"
