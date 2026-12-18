#!/bin/sh
# Show decision + reason for each audit entry, one line per seq.
set -eu
cat > /tmp/__p.py <<'PY'
import sys, json
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    try:
        d = json.loads(line)
    except Exception:
        continue
    c = d.get("core", {})
    a = c.get("action", {})
    t = a.get("type", "?")
    tgt = a.get("target_file") or a.get("target_ip") or a.get("target") or "?"
    conf = a.get("confidence", "?")
    seq = d.get("seq")
    dec = c.get("decision", "?")
    rsn = c.get("reason", "")[:70]
    print(f"seq={seq:<3} {t:<16} {str(tgt)[:36]:<36} conf={conf} {dec:<6} {rsn}")
PY
tail -20 /opt/aegis/audit/arena.log 2>/dev/null | python3 /tmp/__p.py
