#!/usr/bin/env bash
set -euo pipefail
AZ="$HOME/aegis/.azcli/bin/az"
for R in germanywestcentral switzerlandnorth spaincentral italynorth polandcentral; do
  echo "== $R =="
  "$AZ" vm list-usage -l "$R" -o table 2>/dev/null | grep -iE "Total Regional vCPUs|BS Family" || echo "  (query failed)"
done
