#!/usr/bin/env bash
# Tear the whole arena down. The resource group holds everything, so one delete
# resets the board. Use between rounds or when you are done for the day.
set -euo pipefail
RG=aegis-arena
echo ">> deleting resource group $RG (all arena resources)"
az group delete -n "$RG" --yes --no-wait
echo ">> delete requested (running in background)"
