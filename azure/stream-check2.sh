echo "=== DVWA access.log: line count + last 6 lines ==="
wc -l /var/log/dvwa/access.log 2>/dev/null || echo "(no access.log)"
tail -n 6 /var/log/dvwa/access.log 2>/dev/null
echo
echo "=== alerts: all-time count ==="
curl -sk -u admin:SecretPassword "https://localhost:9200/wazuh-alerts-*/_count" 2>/dev/null; echo
echo "=== web-attack alerts in last 10 min ==="
curl -sk -u admin:SecretPassword "https://localhost:9200/wazuh-alerts-*/_count" \
  -H 'Content-Type: application/json' \
  -d '{"query":{"bool":{"filter":[{"range":{"timestamp":{"gte":"now-10m"}}},{"exists":{"field":"data.srcip"}}]}}}' 2>/dev/null; echo
echo "=== agent 001 status ==="
docker exec single-node_wazuh.manager_1 /var/ossec/bin/agent_control -i 001 2>/dev/null | head -8
