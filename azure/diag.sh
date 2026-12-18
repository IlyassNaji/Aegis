#!/usr/bin/env bash
set -uo pipefail
AZ="$HOME/aegis/.azcli/bin/az"
echo "== current egress IP =="
curl -s https://api.ipify.org; echo
echo "== vm power state =="
"$AZ" vm get-instance-view -g aegis-arena -n aegis-node -o json 2>/dev/null \
  | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print([s["displayStatus"] for s in d["instanceView"]["statuses"] if s["code"].startswith("PowerState")])'
echo "== nsg ssh rule =="
"$AZ" network nsg rule show -g aegis-arena --nsg-name aegis-nsg -n allow-ssh \
  --query "{src:sourceAddressPrefix, ports:destinationPortRange, access:access}" -o json 2>/dev/null
echo "== probe port 22 =="
timeout 10 bash -c 'cat < /dev/null > /dev/tcp/203.0.113.10/22' 2>/dev/null && echo "22 OPEN" || echo "22 unreachable"
