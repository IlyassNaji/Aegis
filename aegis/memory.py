"""Cross-incident memory: persist acted-on IOCs and decisions so Aegis adapts
across rounds. Deliberately simple (JSONL); the point is persistence, not a DB."""

import json
import os
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT = os.path.join(HERE, "..", "memory", "aegis-memory.jsonl")


class Memory:
    def __init__(self, path=DEFAULT):
        self.path = path
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.iocs = set()
        if os.path.exists(path):
            with open(path) as f:
                for line in f:
                    try:
                        rec = json.loads(line)
                        ip = (rec.get("action") or {}).get("target_ip")
                        if ip:
                            self.iocs.add(ip)
                    except Exception:
                        pass

    def record(self, rec):
        rec.setdefault("ts", time.time())
        with open(self.path, "a") as f:
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
        ip = (rec.get("action") or {}).get("target_ip")
        if ip:
            self.iocs.add(ip)

    def seen(self, ip):
        return ip in self.iocs
