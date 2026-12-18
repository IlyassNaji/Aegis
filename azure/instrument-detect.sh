export DEBIAN_FRONTEND=noninteractive
apt-get install -y auditd audispd-plugins >/dev/null 2>&1 || apt-get install -y auditd >/dev/null 2>&1 || true
systemctl enable --now auditd >/dev/null 2>&1 || true

# command execution by the web-server user (uid 33 = www-data) -> RCE visibility
auditctl -D >/dev/null 2>&1 || true
auditctl -a always,exit -F arch=b64 -S execve -F euid=33 -k webshell 2>/dev/null || true
auditctl -a always,exit -F arch=b32 -S execve -F euid=33 -k webshell 2>/dev/null || true
echo '-a always,exit -F arch=b64 -S execve -F euid=33 -k webshell' > /etc/audit/rules.d/webshell.rules

CONF=/var/ossec/etc/ossec.conf
# FIM realtime on the web upload dir (catches dropped web shells)
if ! grep -q /var/dvwa-uploads "$CONF"; then
  sed -i '0,/<\/syscheck>/s##  <directories realtime="yes" check_all="yes" report_changes="yes" whodata="no">/var/dvwa-uploads</directories>\n  </syscheck>#' "$CONF"
fi
# ingest the audit log
if ! grep -q "/var/log/audit/audit.log" "$CONF"; then
  sed -i 's#</ossec_config>#  <localfile>\n    <log_format>audit</log_format>\n    <location>/var/log/audit/audit.log</location>\n  </localfile>\n</ossec_config>#' "$CONF"
fi

systemctl restart wazuh-agent
sleep 4
echo "auditd: $(systemctl is-active auditd) | wazuh-agent: $(systemctl is-active wazuh-agent)"
echo "audit rule:"; auditctl -l | grep webshell || echo "(none)"
echo "fim dir in conf: $(grep -c /var/dvwa-uploads "$CONF")  audit localfile: $(grep -c '/var/log/audit/audit.log' "$CONF")"
