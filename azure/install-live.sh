cat > /etc/systemd/system/aegis-loop.service <<'EOF'
[Unit]
Description=Aegis autonomous defender loop
After=docker.service network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/aegis/aegis
EnvironmentFile=/opt/aegis/.env
ExecStart=/usr/bin/python3 /opt/aegis/aegis/loop.py --live --from-now
Restart=on-failure
RestartSec=5
User=root

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable aegis-loop >/dev/null 2>&1
systemctl restart aegis-loop
sleep 6
echo "service active: $(systemctl is-active aegis-loop)"
echo "=== recent loop output ==="
journalctl -u aegis-loop -n 15 --no-pager 2>/dev/null
