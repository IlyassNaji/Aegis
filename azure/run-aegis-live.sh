cd /opt/aegis
set -a; . /opt/aegis/.env 2>/dev/null; set +a
echo "=== LIVE RUN (Part 1 dry; Part 2 really fires AR on a TEST-NET IP) ==="
python3 aegis/run_once.py --live 2>&1 | tail -45
echo "=== active-response log tail ==="
tail -n 5 /var/ossec/logs/active-responses.log 2>/dev/null || echo "(no AR log yet)"
echo "=== audit chain verify ==="
python3 -c "import sys; sys.path.insert(0,'/opt/aegis/evaluator'); from audit import AuditLog; ok,bad=AuditLog().verify(); print('audit chain:', 'OK' if ok else 'TAMPERED at '+str(bad))"
