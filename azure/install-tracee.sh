set -e
mkdir -p /var/log/tracee

# Latest standalone tag. Older pinned versions (0.19.0) fail to load
# their BPF programs on recent kernels without the btfhub-archive data.
# Latest ships CO-RE and reads BTF from the host.
TAG=latest
docker pull aquasec/tracee:${TAG} >/dev/null 2>&1 || {
  echo "tracee pull failed; aborting"; exit 1; }

docker rm -f tracee >/dev/null 2>&1 || true

cat > /etc/systemd/system/tracee.service <<EOF
[Unit]
Description=Aegis Tracee eBPF sensor (streams kernel events to JSONL)
After=docker.service
Requires=docker.service

[Service]
Type=simple
Restart=always
RestartSec=5
ExecStartPre=-/usr/bin/docker rm -f tracee
ExecStart=/bin/bash -c '/usr/bin/docker run --name tracee --rm \
  --privileged --pid=host --cgroupns=host \
  -v /etc/os-release:/etc/os-release-host:ro \
  -v /sys/kernel/debug:/sys/kernel/debug \
  -v /lib/modules:/lib/modules:ro \
  -v /usr/src:/usr/src:ro \
  aquasec/tracee:${TAG} \
  --output json \
  --events sched_process_exec,security_file_open,security_socket_connect \
  >> /var/log/tracee/events.jsonl 2>> /var/log/tracee/stderr.log'
ExecStop=-/usr/bin/docker rm -f tracee
User=root

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable tracee >/dev/null 2>&1
systemctl restart tracee
sleep 12

echo "tracee service: $(systemctl is-active tracee)"
echo "=== events.jsonl ==="
ls -la /var/log/tracee/events.jsonl 2>&1
echo "=== first 3 event kinds ==="
tail -20 /var/log/tracee/events.jsonl 2>/dev/null \
  | python3 -c 'import sys, json
seen = {}
for line in sys.stdin:
    try: d = json.loads(line)
    except: continue
    k = d.get("eventName","?")
    seen[k] = seen.get(k,0)+1
print(seen)' 2>/dev/null || echo "no events yet"
echo "=== stderr tail ==="
tail -5 /var/log/tracee/stderr.log 2>/dev/null
