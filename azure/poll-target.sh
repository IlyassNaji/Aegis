for i in $(seq 1 36); do
  grep -q TARGET_BRINGUP_DONE /var/log/aegis-target.log 2>/dev/null && break
  sleep 10
done
echo "=== target log tail ==="
tail -n 20 /var/log/aegis-target.log 2>/dev/null
echo "=== containers ==="
docker ps --format '{{.Names}}  {{.Status}}' 2>/dev/null
echo "=== agents known to manager ==="
docker exec single-node_wazuh.manager_1 /var/ossec/bin/agent_control -l 2>/dev/null || echo "(agent_control not ready)"
echo "=== dvwa local probe ==="
curl -s -o /dev/null -w "dvwa http %{http_code}\n" http://127.0.0.1:8080/ 2>/dev/null || echo "dvwa not answering"
