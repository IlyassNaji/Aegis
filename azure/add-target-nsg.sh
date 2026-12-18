#!/usr/bin/env bash
set -euo pipefail
AZ="$HOME/aegis/.azcli/bin/az"
"$AZ" network nsg rule create -g aegis-arena --nsg-name aegis-nsg -n allow-target \
  --priority 120 --source-address-prefixes 198.51.100.0/24 \
  --destination-port-ranges 80 --access Allow --protocol Tcp --direction Inbound -o none
echo "allow-target rule created (80 from 198.51.100.0/24)"
