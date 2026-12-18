#!/usr/bin/env bash
set -uo pipefail
AZ="$HOME/aegis/.azcli/bin/az"
IP=$("$AZ" network public-ip show -g aegis-arena -n aegis-nodePublicIP --query ipAddress -o tsv 2>/dev/null)
echo "public ip resource: $IP"
IP="${IP:-203.0.113.10}"
for i in $(seq 1 12); do
  if timeout 8 bash -c "cat < /dev/null > /dev/tcp/$IP/22" 2>/dev/null; then
    echo "port 22 OPEN after ~$(( (i-1)*12 ))s"
    ssh -i "$HOME/aegis/.keys/arena" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=15 "azureuser@$IP" \
        "echo CONNECTED; sudo cloud-init status --wait 2>/dev/null; docker --version; docker-compose --version; echo -n 'cpus: '; nproc; free -h | awk '/Mem/{print \"ram: \"\$2}'"
    exit 0
  fi
  echo "attempt $i: 22 not open yet, waiting 12s..."
  sleep 12
done
echo "gave up after ~2.5 min; VM may still be booting or IP/NSG mismatch"
exit 1
