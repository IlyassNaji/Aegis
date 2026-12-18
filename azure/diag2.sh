#!/usr/bin/env bash
set -uo pipefail
AZ="$HOME/aegis/.azcli/bin/az"
echo "== all nsg rules on aegis-nsg =="
"$AZ" network nsg rule list -g aegis-arena --nsg-name aegis-nsg \
  --query "[].{name:name, src:sourceAddressPrefix, ports:destinationPortRange, access:access, prio:priority}" -o table
echo "== nic -> nsg association =="
NIC=$("$AZ" vm show -g aegis-arena -n aegis-node --query "networkProfile.networkInterfaces[0].id" -o tsv)
echo "nic: $NIC"
"$AZ" network nic show --ids "$NIC" --query "{nicNsg:networkSecurityGroup.id}" -o json
"$AZ" network nic show --ids "$NIC" --query "ipConfigurations[0].subnet.id" -o tsv
echo "== subnet -> nsg association =="
"$AZ" network vnet subnet show -g aegis-arena --vnet-name aegis-vnet -n main \
  --query "{subnetNsg:networkSecurityGroup.id}" -o json
