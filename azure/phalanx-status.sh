#!/usr/bin/env bash
set -euo pipefail
BASE=http://localhost:8787
TOK=$(curl -s "$BASE/api/auth/login" -H 'Content-Type: application/json' \
      -d '{"username":"PHALANX","password":"REDACTED"}' \
      | python3 -c 'import sys,json;print(json.load(sys.stdin).get("token",""))')
curl -s "$BASE/api/tasks/26" -H "Authorization: Bearer $TOK" | python3 -c 'import sys,json
d=json.load(sys.stdin)
print("task 26 status :", d.get("status"))
print("paused         :", d.get("paused"))
print("goal present   :", bool(d.get("goal")))'
