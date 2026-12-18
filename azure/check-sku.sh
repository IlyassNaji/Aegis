#!/usr/bin/env bash
set -euo pipefail
AZ="$HOME/aegis/.azcli/bin/az"
for R in germanywestcentral switzerlandnorth spaincentral italynorth polandcentral; do
  for S in Standard_B4ms Standard_B2ms Standard_B2s; do
    out=$("$AZ" vm list-skus -l "$R" --size "$S" --all -o json 2>/dev/null)
    # find the exact size and whether it has a location/zone restriction
    verdict=$(python3 -I - "$S" <<PY
import json,sys
size=sys.argv[1]
data=json.loads('''$out''' or "[]")
hit=[d for d in data if d.get("name")==size]
if not hit:
    print("absent"); raise SystemExit
r=hit[0].get("restrictions") or []
print("AVAILABLE" if not r else "restricted:"+",".join(x.get("type","?") for x in r))
PY
)
    printf "%-20s %-16s %s\n" "$R" "$S" "$verdict"
  done
done
