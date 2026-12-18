M=single-node_wazuh.manager_1
D=single-node_wazuh.dashboard_1
echo "=== API user/url from dashboard config (password NOT printed) ==="
docker exec "$D" sh -c 'grep -iE "url|username|run_as|port" /usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml 2>/dev/null' || echo "(wazuh.yml not found)"
echo "=== manager: is firewall-drop declared as a <command>? ==="
docker exec "$M" sh -c 'grep -n -A2 "firewall-drop" /var/ossec/etc/ossec.conf 2>/dev/null || echo "NOT in ossec.conf"'
echo "=== manager: AR command binaries present ==="
docker exec "$M" sh -c 'ls -1 /var/ossec/active-response/bin/ 2>/dev/null'
echo "=== manager API reachable? (expect 401 without token) ==="
docker exec "$M" sh -c 'curl -sk -o /dev/null -w "api http %{http_code}\n" https://localhost:55000/'
