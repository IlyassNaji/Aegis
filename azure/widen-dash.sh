#!/usr/bin/env bash
set -euo pipefail
AZ="$HOME/aegis/.azcli/bin/az"
"$AZ" network nsg rule update -g aegis-arena --nsg-name aegis-nsg -n allow-dashboard \
  --source-address-prefixes 198.51.100.0/24 -o none
echo "updated:"
"$AZ" network nsg rule show -g aegis-arena --nsg-name aegis-nsg -n allow-dashboard \
  --query "{name:name, src:sourceAddressPrefix, port:destinationPortRange, access:access}" -o json
