#!/bin/bash
# Runs as root on the VM via run-command. Writes the target bring-up and launches
# it in the background (apt + image pull take a few minutes). Log: /var/log/aegis-target.log
set -e

cat > /opt/aegis-target.sh <<'EOS'
#!/bin/bash
set -e
exec >>/var/log/aegis-target.log 2>&1
echo "=== $(date -u) target bring-up start ==="

# 1. DVWA, loopback-only (not internet-exposed), apache logs to host dir
mkdir -p /var/log/dvwa
if ! docker ps -a --format '{{.Names}}' | grep -q '^dvwa$'; then
  docker run -d --name dvwa --restart unless-stopped \
    -p 127.0.0.1:8080:80 \
    -v /var/log/dvwa:/var/log/apache2 \
    vulnerables/web-dvwa
fi
echo "dvwa container up"

# 2. Wazuh agent on the host, pinned to the manager version
if [ ! -f /var/ossec/bin/wazuh-control ]; then
  curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH \
    | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
  chmod 644 /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
    > /etc/apt/sources.list.d/wazuh.list
  apt-get update
  WAZUH_MANAGER="127.0.0.1" apt-get install -y wazuh-agent=4.14.11-1
fi

# 3. register with the local manager's authd (1515), passwordless in the docker image
/var/ossec/bin/agent-auth -m 127.0.0.1 -p 1515 || echo "agent-auth returned nonzero (authd?)"

# 4. ship DVWA's apache access log through the agent
if ! grep -q /var/log/dvwa/access.log /var/ossec/etc/ossec.conf; then
  sed -i 's#</ossec_config>#  <localfile>\n    <log_format>apache</log_format>\n    <location>/var/log/dvwa/access.log</location>\n  </localfile>\n</ossec_config>#' /var/ossec/etc/ossec.conf
fi

systemctl daemon-reload
systemctl enable wazuh-agent
systemctl restart wazuh-agent
sleep 8
/var/ossec/bin/wazuh-control status || true
echo "TARGET_BRINGUP_DONE"
EOS

chmod +x /opt/aegis-target.sh
: > /var/log/aegis-target.log
nohup /opt/aegis-target.sh >>/var/log/aegis-target.log 2>&1 &
echo "launched target pid $!"
