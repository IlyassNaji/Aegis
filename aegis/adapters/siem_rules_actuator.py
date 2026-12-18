"""Generic SIEM rule-writer actuator.

Accepts a `monitor_add` or `rule_add` action from the goal-tree engine
and writes the rule into whichever SIEM is configured. The surface here
is product-agnostic; backends translate.

Action shape (what the handler proposes):

  {
    "type": "rule_add",
    "spec": {
      "id": "aegis-100001",
      "match": "PUT /manager/configuration",
      "field": "data.url",
      "level": 15,
      "description": "manager configuration write",
      "groups": ["aegis_autogen", "config_drift"]
    }
  }

Backends (data-driven selection, no code changes to add a SIEM):

  wazuh      write XML rule to /var/ossec/etc/rules/local_rules.xml
             (via docker exec if a manager container name is set, or
             direct write if not; followed by manager reload).
  jsonl      append to /opt/aegis/rules/declared.jsonl (debugging / dry
             runs, works everywhere without a SIEM).

Backend selection comes from the cfg at construction time; the engine
loads the actuator through aegis.adapters.load_actuators with a spec
that names the backend.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from typing import Any


SH_TIMEOUT = 20


def _sh(cmd: list[str] | str, check: bool = False
        ) -> tuple[int, str, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                            timeout=SH_TIMEOUT,
                            shell=isinstance(cmd, str))
        if check and r.returncode != 0:
            return r.returncode, r.stdout, r.stderr
        return r.returncode, r.stdout, r.stderr
    except Exception as e:
        return 1, "", str(e)


def _wazuh_xml_fragment(spec: dict[str, Any]) -> str:
    rid = str(spec.get("id") or "100001")
    level = int(spec.get("level", 10))
    desc = (spec.get("description") or spec.get("id") or "aegis rule"
            ).replace("]]>", "]] >")
    groups = ",".join(spec.get("groups") or ["aegis_autogen"])
    match = (spec.get("match") or "").replace("]]>", "]] >")
    field = spec.get("field", "")
    body = [f'  <rule id="{rid}" level="{level}">']
    body.append(f'    <description>{desc}</description>')
    if field:
        body.append(f'    <field name="{field}">{match}</field>')
    elif match:
        body.append(f'    <match>{match}</match>')
    body.append(f'    <group>{groups},</group>')
    body.append("  </rule>")
    return "\n".join(body) + "\n"


class JSONLActuator:
    name = "siem_rules_jsonl"
    supports: set[str] = {"rule_add", "monitor_add"}

    def __init__(self, cfg: dict[str, Any]):
        self._path = cfg.get("path",
                              "/opt/aegis/rules/declared.jsonl")
        os.makedirs(os.path.dirname(self._path), exist_ok=True)

    def execute(self, action: dict[str, Any]) -> dict[str, Any]:
        rec = {"ts": int(time.time()), "action": action}
        with open(self._path, "a") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
        return {"ok": True,
                "note": f"declared rule in {self._path} "
                        f"(no SIEM-side write)"}


class WazuhActuator:
    """Writes to /var/ossec/etc/rules/local_rules.xml. If
    `container` is set, uses `docker exec <container> sh -c ...` to
    write and restart; otherwise writes host-local.
    """
    name = "siem_rules_wazuh"
    supports: set[str] = {"rule_add", "monitor_add"}

    def __init__(self, cfg: dict[str, Any]):
        self._rules_path = cfg.get("rules_path",
                                     "/var/ossec/etc/rules/local_rules.xml")
        self._container = cfg.get("container", "")
        self._restart = bool(cfg.get("restart", True))

    def execute(self, action: dict[str, Any]) -> dict[str, Any]:
        spec = action.get("spec") or {}
        if action.get("type") == "monitor_add" and not spec:
            spec = {
                "id": "aegis-auto-" + str(int(time.time())),
                "level": 12,
                "description": f"aegis monitor_add {action.get('kind','')} "
                               f"{action.get('method','')} "
                               f"{action.get('path','')}",
                "match": action.get("path", "") or action.get("match", ""),
                "field": "data.url" if action.get("path") else "",
                "groups": ["aegis_autogen",
                           action.get("kind", "monitor")],
            }
        if not spec.get("id") or not (spec.get("match") or spec.get("description")):
            return {"ok": False, "note": "rule_add missing id or match"}

        frag = _wazuh_xml_fragment(spec)
        return (self._write_container(frag)
                if self._container else self._write_host(frag))

    def _wrap(self, body: str) -> str:
        return ('<group name="aegis_autogen,">\n'
                + body
                + '</group>\n')

    def _ensure_group_wrapper(self, existing: str, new_body: str) -> str:
        if '<group name="aegis_autogen' in existing:
            # inject just before closing </group>
            idx = existing.rfind("</group>")
            if idx < 0:
                return existing + self._wrap(new_body)
            return existing[:idx] + new_body + existing[idx:]
        if existing.strip():
            return existing.rstrip() + "\n" + self._wrap(new_body)
        return self._wrap(new_body)

    def _write_host(self, frag: str) -> dict[str, Any]:
        path = self._rules_path
        os.makedirs(os.path.dirname(path), exist_ok=True)
        existing = ""
        if os.path.isfile(path):
            try:
                with open(path) as f:
                    existing = f.read()
            except Exception:
                pass
        if frag.strip() in existing:
            return {"ok": True, "note": "rule already present"}
        merged = self._ensure_group_wrapper(existing, frag)
        bak = path + ".bak-" + str(int(time.time()))
        try:
            if existing:
                with open(bak, "w") as f:
                    f.write(existing)
            with open(path, "w") as f:
                f.write(merged)
        except Exception as e:
            return {"ok": False, "note": f"write failed: {e}"}
        reload_msg = ""
        if self._restart:
            rc, _, se = _sh("systemctl reload wazuh-manager "
                             "|| systemctl restart wazuh-manager",
                             check=False)
            reload_msg = (" + manager reloaded"
                          if rc == 0 else f" + reload failed: {se[:60]}")
        return {"ok": True,
                "note": f"rule written to {path}{reload_msg}"}

    def _write_container(self, frag: str) -> dict[str, Any]:
        c = self._container
        r, out, _ = _sh(
            ["docker", "exec", c, "sh", "-c",
             f"cat {self._rules_path} 2>/dev/null || true"])
        existing = out
        if frag.strip() in existing:
            return {"ok": True, "note": "rule already present in container"}
        merged = self._ensure_group_wrapper(existing, frag)
        # ship via stdin to docker exec sh -c tee
        rc, _, se = _sh(
            ["docker", "exec", "-i", c, "sh", "-c",
             f"cat > {self._rules_path}"],
            check=False)
        # Note: subprocess above does not pipe stdin; the simpler path is
        # to docker-cp a temp file into the container.
        import tempfile
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write(merged)
            tf_path = tf.name
        try:
            rc, _, se = _sh(["docker", "cp", tf_path,
                               f"{c}:{self._rules_path}"],
                              check=False)
            if rc != 0:
                return {"ok": False,
                        "note": f"docker cp failed: {se[:120]}"}
        finally:
            try:
                os.unlink(tf_path)
            except Exception:
                pass
        reload_msg = ""
        if self._restart:
            rc, _, _ = _sh(["docker", "exec", c, "sh", "-c",
                              "/var/ossec/bin/wazuh-control reload "
                              "|| /var/ossec/bin/wazuh-control restart"],
                             check=False)
            reload_msg = (" + reloaded" if rc == 0
                          else " + reload failed")
        return {"ok": True,
                "note": f"rule written into {c}:{self._rules_path}"
                        f"{reload_msg}"}


def make_actuator(cfg: dict[str, Any]):
    backend = cfg.get("backend", "jsonl")
    if backend == "wazuh":
        return WazuhActuator(cfg)
    return JSONLActuator(cfg)
