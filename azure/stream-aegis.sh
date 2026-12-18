echo "=== Aegis loop decisions (last 30 journal lines) ==="
journalctl -u aegis-loop -n 30 --no-pager 2>/dev/null | tail -30
echo
echo "=== target alerts, last 5 min (level>=6) ==="
curl -sk -u admin:SecretPassword "https://localhost:9200/wazuh-alerts-*/_search" \
  -H 'Content-Type: application/json' \
  -d '{"size":8,"sort":[{"timestamp":"desc"}],"query":{"bool":{"filter":[{"range":{"rule.level":{"gte":6}}},{"range":{"timestamp":{"gte":"now-5m"}}}]}}}' \
  2>/dev/null | python3 -c '
import sys,json
d=json.load(sys.stdin)
hits=d.get("hits",{}).get("hits",[])
print("count:",d.get("hits",{}).get("total",{}).get("value"))
for h in hits:
    s=h["_source"]; r=s.get("rule",{})
    print(" -", r.get("level"), r.get("description"), "| src=", (s.get("data",{}) or {}).get("srcip"))
'
echo
echo "=== active firewall DROP rules ==="
iptables -n -L INPUT 2>/dev/null | grep DROP || echo "(none)"
