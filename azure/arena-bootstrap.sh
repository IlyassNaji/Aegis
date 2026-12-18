#!/bin/bash
# Runs as root on the VM via Azure run-command. Writes the real bring-up script
# and launches it in the background so run-command returns immediately; progress
# goes to /var/log/aegis-wazuh.log (poll it with poll.sh).
set -e

cat > /opt/aegis-wazuh.sh <<'EOS'
#!/bin/bash
set -e
sysctl -w vm.max_map_count=262144
mkdir -p /opt && cd /opt
if [ ! -d /opt/wazuh-docker ]; then
  TAG=$(git ls-remote --tags https://github.com/wazuh/wazuh-docker.git \
        | grep -oE 'v4\.[0-9]+\.[0-9]+$' | sort -V | tail -1)
  echo "cloning wazuh-docker $TAG"
  git clone https://github.com/wazuh/wazuh-docker.git -b "$TAG" --depth 1 /opt/wazuh-docker
fi
cd /opt/wazuh-docker/single-node
echo "generating certs"
docker-compose -f generate-indexer-certs.yml run --rm generator
echo "starting stack"
docker-compose up -d
docker-compose ps
echo "WAZUH_BRINGUP_DONE"
EOS

chmod +x /opt/aegis-wazuh.sh
: > /var/log/aegis-wazuh.log
nohup /opt/aegis-wazuh.sh >> /var/log/aegis-wazuh.log 2>&1 &
echo "launched pid $!"
