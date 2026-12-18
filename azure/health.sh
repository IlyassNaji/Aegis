echo "=== indexer cluster health ==="
curl -sk -u admin:SecretPassword https://localhost:9200/_cluster/health 2>/dev/null | head -c 400; echo
echo "=== dashboard (local 443) ==="
curl -sk -o /dev/null -w "http %{http_code}\n" https://localhost:443/ 2>/dev/null || echo "not ready"
echo "=== manager API (local 55000) ==="
curl -sk -o /dev/null -w "http %{http_code}\n" https://localhost:55000/ 2>/dev/null || echo "not ready"
