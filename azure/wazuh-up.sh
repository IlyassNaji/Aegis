#!/usr/bin/env bash
# Runs ON the arena VM. Brings up Wazuh single-node (manager + indexer + dashboard).
set -euo pipefail

sudo sysctl -w vm.max_map_count=262144 >/dev/null

if [ ! -d "$HOME/wazuh-docker" ]; then
  TAG=$(git ls-remote --tags https://github.com/wazuh/wazuh-docker.git \
        | grep -oE 'v4\.[0-9]+\.[0-9]+$' | sort -V | tail -1)
  echo ">> cloning wazuh-docker $TAG"
  git clone https://github.com/wazuh/wazuh-docker.git -b "$TAG" --depth 1 "$HOME/wazuh-docker"
fi

cd "$HOME/wazuh-docker/single-node"
echo ">> generating indexer certs"
sudo docker-compose -f generate-indexer-certs.yml run --rm generator
echo ">> starting stack (pulling images, this takes a few minutes)"
sudo docker-compose up -d
echo ">> containers:"
sudo docker-compose ps
echo ">> default dashboard creds are admin / SecretPassword (change later)"
