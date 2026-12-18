"""Thin Wazuh client (stdlib only): read alerts from the Indexer, invoke Active
Response through the Manager API, verify a block landed. No external deps so it
runs on the VM with nothing to install."""

import base64
import json
import os
import shutil
import ssl
import subprocess
import time
import urllib.request

_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE


class WazuhClient:
    def __init__(self, cfg):
        self.cfg = cfg
        self._token = None
        self._token_ts = 0

    def _req(self, url, method="GET", headers=None, data=None):
        h = dict(headers or {})
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            h.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(url, data=body, method=method, headers=h)
        with urllib.request.urlopen(req, context=_CTX, timeout=30) as r:
            return json.loads(r.read().decode() or "{}")

    def _basic(self, user, pw):
        return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()

    # ---- perception: Indexer ----
    def search_alerts(self, gt=None, min_level=0, size=100):
        url = self.cfg["indexer_url"] + "/wazuh-alerts-*/_search"
        filt = [{"range": {"rule.level": {"gte": min_level}}}]
        if gt:
            filt.append({"range": {"timestamp": {"gt": gt}}})
        else:
            filt.append({"range": {"timestamp": {"gte": "now-30m"}}})
        query = {"size": size, "sort": [{"timestamp": "asc"}],
                 "query": {"bool": {"filter": filt}}}
        hdr = {"Authorization": self._basic(self.cfg["indexer_user"], self.cfg["indexer_pass"])}
        res = self._req(url, "POST", hdr, query)
        return [h["_source"] for h in res.get("hits", {}).get("hits", [])]

    # ---- action: Manager API ----
    def api_token(self):
        if self._token and time.time() - self._token_ts < 800:
            return self._token
        url = self.cfg["api_url"] + "/security/user/authenticate"
        hdr = {"Authorization": self._basic(self.cfg["api_user"], self.cfg["api_pass"])}
        res = self._req(url, "POST", hdr)
        self._token = res["data"]["token"]
        self._token_ts = time.time()
        return self._token

    def active_response(self, command, arguments, agents, srcip=None):
        url = self.cfg["api_url"] + "/active-response?agents_list=" + ",".join(agents)
        hdr = {"Authorization": "Bearer " + self.api_token()}
        body = {"command": command, "arguments": list(arguments or [])}
        if srcip:
            body["alert"] = {"data": {"srcip": srcip}}
        return self._req(url, "PUT", hdr, body)

    def local_block(self, ip):
        """Drop an IP at the host firewall. On the single-box arena the agent is
        the host, so this is the same containment firewall-drop performs, done
        reliably without the on-demand-AR config dance. Idempotent."""
        cmd = (f"iptables -C INPUT -s {ip} -j DROP 2>/dev/null || "
               f"iptables -I INPUT -s {ip} -j DROP")
        rc = subprocess.run(["bash", "-c", cmd]).returncode
        return {"backend": "local_iptables", "ip": ip, "rc": rc}

    def block(self, ip, agents):
        """Dispatch a block through the configured act backend."""
        if self.cfg.get("act_backend") == "wazuh_ar":
            return self.active_response(self.cfg.get("ar_command", "firewall-drop"),
                                        [], agents, srcip=ip)
        return self.local_block(ip)

    def quarantine(self, path):
        """Move a suspect file out of the web root into quarantine. Reversible:
        the file is kept, not deleted, so a wrong call is undone by moving back."""
        qdir = "/opt/aegis/quarantine"
        os.makedirs(qdir, exist_ok=True)
        dest = os.path.join(qdir, os.path.basename(path) + "." + str(int(time.time())))
        try:
            shutil.move(path, dest)
            return {"backend": "quarantine", "from": path, "to": dest}
        except Exception as e:
            return {"backend": "quarantine", "error": str(e)}

    def verify_quarantine(self, path):
        return not os.path.exists(path)

    # ---- verification ----
    def verify_block(self, ip):
        """On the single-box arena the agent is the host; the firewall-drop rule
        lands in the host iptables, and the AR log records it."""
        try:
            out = subprocess.run(["iptables", "-n", "-L"], capture_output=True,
                                 text=True, timeout=10).stdout
            if ip in out:
                return True
        except Exception:
            pass
        try:
            with open("/var/ossec/logs/active-responses.log") as f:
                return ip in f.read()
        except Exception:
            return False
