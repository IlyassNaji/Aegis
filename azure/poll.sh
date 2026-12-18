echo "=== wazuh bring-up log (tail) ==="
tail -n 25 /var/log/aegis-wazuh.log 2>/dev/null || echo "(no log yet)"
echo "=== containers ==="
docker ps --format '{{.Names}}  {{.Status}}' 2>/dev/null || echo "(docker not ready)"
