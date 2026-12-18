#!/usr/bin/env bash
set -euo pipefail
BASE=http://localhost:8787
TID="${1:-26}"
TOK=$(curl -s "$BASE/api/auth/login" -H 'Content-Type: application/json' \
      -d '{"username":"PHALANX","password":"REDACTED"}' \
      | python3 -c 'import sys,json;print(json.load(sys.stdin).get("token",""))')
echo "resume response:"
curl -s -X POST "$BASE/api/tasks/${TID}/control" \
     -H "Authorization: Bearer $TOK" \
     -H 'Content-Type: application/json' \
     -d '{"action":"resume"}' | head -c 400; echo
echo
curl -s "$BASE/api/tasks/${TID}" -H "Authorization: Bearer $TOK" | python3 -c "import sys,json
d=json.load(sys.stdin)
print('task ${TID} status :', d.get('status'))
print('paused            :', d.get('paused'))"
