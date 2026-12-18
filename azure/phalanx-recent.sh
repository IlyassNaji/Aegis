#!/usr/bin/env bash
set -euo pipefail
BASE=http://localhost:8787
TID="${1:-26}"
TOK=$(curl -s "$BASE/api/auth/login" -H 'Content-Type: application/json' \
      -d '{"username":"PHALANX","password":"REDACTED"}' \
      | python3 -c 'import sys,json;print(json.load(sys.stdin).get("token",""))')

echo "### task ${TID}"
curl -s "$BASE/api/tasks/${TID}" -H "Authorization: Bearer $TOK" | python3 -c "import sys,json
d=json.load(sys.stdin)
for k in ('status','paused','goal','updated_at'):
    v=d.get(k)
    if isinstance(v,str) and len(v)>120: v=v[:120]+'...'
    print(f'{k:>12}: {v}')"
echo

echo "### recent exploration_nodes (direct from docker db)"
docker exec -i phalanx-db-1 psql -U phalanx -d phalanx -tAc \
  "SELECT id,kind,state,substring(coalesce(payload::text,'') from 1 for 180)
   FROM exploration_nodes WHERE exploration_id=${TID}
   ORDER BY updated_at DESC LIMIT 15;" 2>/dev/null || \
docker exec -i phalanx-postgres-1 psql -U phalanx -d phalanx -tAc \
  "SELECT id,kind,state,substring(coalesce(payload::text,'') from 1 for 180)
   FROM exploration_nodes WHERE exploration_id=${TID}
   ORDER BY updated_at DESC LIMIT 15;" 2>/dev/null || \
echo "(db container name mismatch - skipping)"
