#!/usr/bin/env bash
# Stand up the single-node Aegis arena VM (student-sub sized).
# Usage: ./provision.sh <home-ip>
set -euo pipefail

# use the clean az in the isolated venv (distro az has a broken resource SDK)
az() { "$HOME/aegis/.azcli/bin/az" "$@"; }

RG=aegis-arena
LOC=switzerlandnorth
VM=aegis-node
SIZE=Standard_B4ms          # 4 vCPU / 16 GB, fits the BS-family quota of 4
IMG="Canonical:0001-com-ubuntu-server-jammy:22_04-lts-gen2:latest"
KEY="$HOME/aegis/.keys/arena"
INIT="$HOME/aegis/azure/cloud-init.yaml"
HOMEIP="${1:?pass your home public IP}"

echo ">> resource group"
az group create -n "$RG" -l "$LOC" -o none

echo ">> network (vnet 10.20.0.0/16, subnet main 10.20.1.0/24)"
az network vnet create -g "$RG" -n aegis-vnet --address-prefixes 10.20.0.0/16 \
  --subnet-name main --subnet-prefixes 10.20.1.0/24 -o none

echo ">> nsg locked to $HOMEIP (ssh 22 + dashboard 443 only)"
az network nsg create -g "$RG" -n aegis-nsg -o none
az network nsg rule create -g "$RG" --nsg-name aegis-nsg -n allow-ssh \
  --priority 100 --source-address-prefixes "$HOMEIP" --destination-port-ranges 22 \
  --access Allow --protocol Tcp --direction Inbound -o none
az network nsg rule create -g "$RG" --nsg-name aegis-nsg -n allow-dashboard \
  --priority 110 --source-address-prefixes "$HOMEIP" --destination-port-ranges 443 \
  --access Allow --protocol Tcp --direction Inbound -o none

echo ">> vm $VM ($SIZE, Ubuntu 22.04, 64 GB disk)"
az vm create -g "$RG" -n "$VM" --image "$IMG" --size "$SIZE" \
  --admin-username azureuser --ssh-key-values "${KEY}.pub" \
  --vnet-name aegis-vnet --subnet main --nsg aegis-nsg \
  --public-ip-sku Standard --os-disk-size-gb 64 \
  --custom-data "$INIT" -o none

IP=$(az vm show -g "$RG" -n "$VM" -d --query publicIps -o tsv)
echo ">> done. public ip: $IP"
echo ">> ssh: ssh -i $KEY azureuser@$IP"
