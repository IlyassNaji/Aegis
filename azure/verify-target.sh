echo "=== agent status ==="
docker exec single-node_wazuh.manager_1 /var/ossec/bin/agent_control -l 2>/dev/null
echo "=== fire a couple of web-attack patterns at DVWA ==="
curl -s -o /dev/null "http://127.0.0.1:8080/vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271&Submit=Submit" || true
curl -s -o /dev/null "http://127.0.0.1:8080/index.php?page=../../../../etc/passwd" || true
curl -s -o /dev/null "http://127.0.0.1:8080/?x=<script>alert(1)</script>" || true
echo "fired 3 test requests"
echo "=== wait for pipeline, then count alerts ==="
sleep 25
curl -sk -u admin:SecretPassword "https://localhost:9200/wazuh-alerts-*/_count" 2>/dev/null; echo
echo "=== most recent 3 alert rule descriptions ==="
curl -sk -u admin:SecretPassword "https://localhost:9200/wazuh-alerts-*/_search?size=3&sort=timestamp:desc&_source=rule.description,rule.level,agent.name" 2>/dev/null | head -c 800; echo
