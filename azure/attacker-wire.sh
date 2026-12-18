#!/bin/sh
# What is the attacker actually doing on the wire right now?
set -eu

echo "### last 15 DVWA requests from 198.51.100.*"
docker exec dvwa tail -100 /var/log/apache2/access.log 2>/dev/null \
  | grep -E '^185\.5\.' | tail -15 || true
echo

echo "### wazuh dashboard requests in the last 2 min"
docker logs single-node_wazuh.dashboard_1 --since 2m 2>&1 \
  | grep -E 'POST|PUT|/api/request|/auth/login' | tail -15 || true
echo

echo "### wazuh manager api log (last 15 /manager/configuration PUT or /groups PUT)"
docker exec single-node_wazuh.manager_1 \
  sh -c 'tail -200 /var/ossec/logs/api.log 2>/dev/null | grep -E "PUT /manager|PUT /groups" | tail -15' 2>/dev/null || true
echo

echo "### manager ossec.conf timestamp (for PUT /manager/configuration detection)"
docker exec single-node_wazuh.manager_1 \
  ls -la /var/ossec/etc/ossec.conf 2>/dev/null
echo

echo "### manager shared dir activity (for agent.conf pushes)"
docker exec single-node_wazuh.manager_1 \
  ls -la /var/ossec/etc/shared/default/ 2>/dev/null | head -8 || true
