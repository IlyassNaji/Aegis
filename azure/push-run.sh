#!/usr/bin/env bash
# Copy a script to the arena VM and run it. Usage: ./push-run.sh <local-script> [remote-name]
set -euo pipefail
KEY="$HOME/aegis/.keys/arena"
IP=203.0.113.10
LOCAL="${1:?local script path}"
REMOTE="${2:-$(basename "$LOCAL")}"
scp -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    "$LOCAL" "azureuser@$IP:/home/azureuser/$REMOTE"
ssh -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    "azureuser@$IP" "chmod +x $REMOTE && ./$REMOTE"
