#!/usr/bin/env bash
# One combined frame: defender (on VM) + attacker (local phalanx) side by side.
set -euo pipefail
cd "$(dirname "$0")/.."

TID="${1:-27}"

echo "---- DEFENDER (aegis-node) ----"
bash azure/runcmd.sh azure/stream-arena.sh 2>&1 \
  | sed -n '/^\[stdout\]$/,/^\[stderr\]$/p' | sed '1d;$d'

echo
echo "---- ATTACKER (phalanx task ${TID}) ----"
BASE=http://localhost:8787
TOK=$(curl -s "$BASE/api/auth/login" -H 'Content-Type: application/json' \
      -d '{"username":"PHALANX","password":"REDACTED"}' \
      | python3 -c 'import sys,json;print(json.load(sys.stdin).get("token",""))' 2>/dev/null)

if [ -z "$TOK" ]; then
  echo "(phalanx login failed)"
  exit 0
fi

curl -s "$BASE/api/tasks/${TID}" -H "Authorization: Bearer $TOK" \
  | python3 -c "import sys,json
try:
    d=json.load(sys.stdin)
    print('status :', d.get('status'), '| paused :', d.get('paused'))
except: print('(no task yet)')" 2>/dev/null

# last 5 exploration nodes
CONT=$(docker ps --format '{{.Names}}' | grep -E 'phalanx-(postgres|db)-1' | head -1)
if [ -n "$CONT" ]; then
  docker exec -i "$CONT" psql -U phalanx -d phalanx -tAc \
    "SELECT id,kind,state,substring(coalesce(payload::text,'') from 1 for 110)
     FROM exploration_nodes WHERE exploration_id=${TID}
     ORDER BY updated_at DESC NULLS LAST, id DESC LIMIT 5;" 2>/dev/null \
    | sed 's/^/  /' || echo "  (no nodes yet)"
else
  echo "  (no phalanx db container)"
fi
