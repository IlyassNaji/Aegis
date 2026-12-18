#!/usr/bin/env bash
set -euo pipefail
BASE=http://localhost:8787
TOK=$(curl -s "$BASE/api/auth/login" -H 'Content-Type: application/json' \
      -d '{"username":"PHALANX","password":"REDACTED"}' \
      | python3 -c 'import sys,json;print(json.load(sys.stdin).get("token",""))')
if [ -z "$TOK" ]; then echo "LOGIN FAILED"; exit 1; fi
echo "login ok (token len ${#TOK})"
echo "=== categories ==="
curl -s "$BASE/api/categories" -H "Authorization: Bearer $TOK" | head -c 800; echo
echo "TOK=$TOK" > /tmp/phalanx_tok
