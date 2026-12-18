for i in $(seq 1 36); do
  if grep -q WAZUH_BRINGUP_DONE /var/log/aegis-wazuh.log 2>/dev/null; then break; fi
  sleep 10
done
echo "=== wazuh bring-up log (tail) ==="
tail -n 15 /var/log/aegis-wazuh.log 2>/dev/null
echo "=== containers ==="
docker ps --format '{{.Names}}  {{.Status}}' 2>/dev/null
echo "=== indexer health probe ==="
curl -sk -u admin:SecretPassword https://localhost:9200/_cluster/health 2>/dev/null | head -c 300 || echo "(indexer not answering yet)"
