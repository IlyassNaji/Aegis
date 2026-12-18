mkdir -p /opt/aegis/state /opt/aegis/facts /opt/aegis/quarantine \
         /opt/aegis/snapshots /opt/aegis/watches /opt/aegis/rules
cat > /etc/systemd/system/aegis-loop.service <<'EOF'
[Unit]
Description=Aegis autonomous defender loop (reactive)
After=docker.service network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/aegis/aegis
EnvironmentFile=/opt/aegis/.env
Environment=PYTHONUNBUFFERED=1
ExecStart=/usr/bin/python3 /opt/aegis/aegis/loop.py --live --from-now
Restart=on-failure
RestartSec=5
User=root

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/aegis-engine.service <<'EOF'
[Unit]
Description=Aegis goal-tree engine (deliberate)
After=docker.service network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/aegis
EnvironmentFile=/opt/aegis/.env
Environment=PYTHONUNBUFFERED=1
Environment=AEGIS_CONFIG=/opt/aegis/aegis/config.json
Environment=AEGIS_FACTS=/opt/aegis/facts/baseline.json
Environment=AEGIS_TREE=/opt/aegis/state/tree.json
ExecStart=/usr/bin/python3 -m aegis.engine --interval 8
Restart=on-failure
RestartSec=5
User=root

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable aegis-loop aegis-engine >/dev/null 2>&1
systemctl restart aegis-loop
systemctl restart aegis-engine
sleep 6
echo "aegis-loop   active: $(systemctl is-active aegis-loop)"
echo "aegis-engine active: $(systemctl is-active aegis-engine)"
echo "=== recent loop output ==="
journalctl -u aegis-loop -n 10 --no-pager 2>/dev/null
echo "=== recent engine output ==="
journalctl -u aegis-engine -n 10 --no-pager 2>/dev/null
