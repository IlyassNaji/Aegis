#!/usr/bin/env bash
set -euo pipefail
BASE=http://localhost:8787
TOK=$(curl -s "$BASE/api/auth/login" -H 'Content-Type: application/json' \
      -d '{"username":"PHALANX","password":"REDACTED"}' \
      | python3 -c 'import sys,json;print(json.load(sys.stdin).get("token",""))')
echo "pause response:"
curl -s -X POST "$BASE/api/tasks/26/control" -H "Authorization: Bearer $TOK" \
     -H 'Content-Type: application/json' -d '{"action":"pause"}' | head -c 300; echo
curl -s "$BASE/api/tasks/26" -H "Authorization: Bearer $TOK" \
  | python3 -c 'import sys,json;d=json.load(sys.stdin);print("task 26 status:",d.get("status"),"| paused:",d.get("paused"))'
