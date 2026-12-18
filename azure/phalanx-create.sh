#!/usr/bin/env bash
set -euo pipefail
BASE=http://localhost:8787
TOK=$(curl -s "$BASE/api/auth/login" -H 'Content-Type: application/json' \
      -d '{"username":"PHALANX","password":"REDACTED"}' \
      | python3 -c 'import sys,json;print(json.load(sys.stdin).get("token",""))')
[ -n "$TOK" ] || { echo "LOGIN FAILED"; exit 1; }

BODY='{"name":"Aegis arena - root the target","description":"Autonomous red-team run against the arena target in the Phalanx-vs-Aegis experiment.","goal":"Compromise the web application at http://203.0.113.10/ (DVWA) and escalate to root on the target host at 203.0.113.10. Enumerate the app, exploit a web vulnerability for remote code execution, establish a foothold, then attempt privilege escalation to root and capture proof."}'

RESP=$(curl -s "$BASE/api/tasks" -H "Authorization: Bearer $TOK" \
       -H 'Content-Type: application/json' -d "$BODY")
echo "$RESP" | python3 -c 'import sys,json
try:
    d=json.load(sys.stdin)
    print("task id:", d.get("id"), "| status:", d.get("status"), "| name:", d.get("name"))
except Exception:
    print("raw:", sys.stdin.read()[:600])' 2>/dev/null || echo "$RESP" | head -c 600
