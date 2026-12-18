#!/usr/bin/env bash
set -euo pipefail
AZ="$HOME/aegis/.azcli/bin/az"
echo "== policy assignments and any allowed-location lists =="
"$AZ" policy assignment list -o json > /tmp/aegis_pol.json 2>/dev/null || true
python3 - <<'PY'
import json
try:
    data = json.load(open('/tmp/aegis_pol.json'))
except Exception as e:
    print("no policy json:", e); data = []
for a in data:
    name = a.get('displayName') or a.get('name')
    params = a.get('parameters') or {}
    allowed = None
    for k, v in params.items():
        if 'location' in k.lower() and isinstance(v, dict) and 'value' in v:
            allowed = v['value']
    if allowed:
        print(f"- {name}: {allowed}")
    else:
        print(f"- {name}: (no location list)")
PY
