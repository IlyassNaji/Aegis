cd /opt/aegis
set -a; . /opt/aegis/.env 2>/dev/null; set +a
echo "=== DRY RUN ==="
python3 aegis/run_once.py 2>&1 | tail -40
echo "=== audit tail (gate verdicts recorded) ==="
tail -n 6 /opt/aegis/audit/arena.log 2>/dev/null
