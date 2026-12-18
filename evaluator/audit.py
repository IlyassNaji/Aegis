"""Append-only, hash-chained, HMAC-sealed audit log.

This is the referee's evidence. Every verdict is one JSON line carrying:
  - prev: the previous record's hash  (chain: deleting or reordering shows up)
  - hash: sha256(prev + canonical(core))
  - mac:  HMAC-SHA256(referee_key, hash)  (neither side can forge a record)

The referee (me) adjudicates from this file. verify() proves it was not edited.
Each side acts at machine speed; this records at machine speed; I judge after.
"""

import json
import time
from pathlib import Path

from common import AUDIT_PATH, canon, load_key, mac_hex

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path: Path = AUDIT_PATH, key: bytes = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.key = key if key is not None else load_key()
        self._seq, self._last = self._tail()

    def _tail(self):
        if not self.path.exists():
            return 0, GENESIS
        last = None
        with self.path.open("r") as f:
            for line in f:
                line = line.strip()
                if line:
                    last = json.loads(line)
        if last is None:
            return 0, GENESIS
        return last["seq"], last["hash"]

    def append(self, core: dict) -> dict:
        """core: the verdict payload (round, action, verdict, reason, ...)."""
        seq = self._seq + 1
        ts = core.get("ts") or time.time()
        body = {"seq": seq, "ts": ts, "prev": self._last, "core": core}
        h = mac_hex(self.key, (self._last + canon(core).decode()).encode())
        # recompute with sha256 directly to keep hash independent of the key
        import hashlib
        h = hashlib.sha256((self._last + canon(core).decode()).encode()).hexdigest()
        rec = {**body, "hash": h, "mac": mac_hex(self.key, h.encode())}
        with self.path.open("a") as f:
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
        self._seq, self._last = seq, h
        return rec

    def verify(self) -> tuple:
        """Returns (ok, problem_seq_or_None). Walks the chain and the HMACs."""
        import hashlib
        prev = GENESIS
        expect_seq = 0
        if not self.path.exists():
            return True, None
        with self.path.open("r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                expect_seq += 1
                if rec["seq"] != expect_seq:
                    return False, rec.get("seq")
                if rec["prev"] != prev:
                    return False, rec["seq"]
                h = hashlib.sha256((prev + canon(rec["core"]).decode()).encode()).hexdigest()
                if h != rec["hash"]:
                    return False, rec["seq"]
                if mac_hex(self.key, h.encode()) != rec["mac"]:
                    return False, rec["seq"]
                prev = rec["hash"]
        return True, None
