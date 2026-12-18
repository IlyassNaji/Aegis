python3 - <<'PY'
import json, re, subprocess
tmpl = json.load(open('/opt/aegis/aegis/config.template.json'))
raw = subprocess.run(
    ['docker', 'exec', 'single-node_wazuh.dashboard_1', 'sh', '-c',
     'cat /usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml'],
    capture_output=True, text=True).stdout
m = re.search(r'password:\s*"?([^"\n]+)"?', raw)
if m:
    tmpl['api_pass'] = m.group(1).strip()
json.dump(tmpl, open('/opt/aegis/aegis/config.json', 'w'), indent=2)
print('config.json written | api_pass set:', bool(m), '| api_user:', tmpl['api_user'])
PY
