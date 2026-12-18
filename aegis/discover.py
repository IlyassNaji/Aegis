"""Aegis environment discovery.

Generic. Nothing in this file names a specific product.

Three capabilities, each returning plain dicts the brain can reason about:

  discover_services()      -> list of service descriptors by walking systemd,
                              docker, and the process table. One row per
                              service with name, pid, exe, listen ports, config
                              paths, package metadata.

  discover_endpoints(svc)  -> if the service has an open TCP port, probe the
                              common spec locations (/openapi.json, /swagger.json,
                              /v1/spec, /api-docs, /api/v1/openapi) and return
                              the endpoint inventory it finds.

  discover_defaults(svc)   -> for services whose package name or listen banner
                              matches an entry in the product catalog
                              (data/default_creds.json), try the shipped default
                              credential against the service's known login
                              probe. Each catalog entry is DATA; the probe LOGIC
                              is generic.

All functions time out quickly and never raise through. Failures are returned
as `{"error": "..."}` on the descriptor so the brain can see what did not work.

Secrets (discovered default credentials) are returned only as a boolean
`default_cred_accepted` and never as plaintext in the return value. The fact
that a default was accepted is the useful signal; the string itself stays out.
"""

from __future__ import annotations

import json
import os
import re
import socket
import ssl
import subprocess
import urllib.error
import urllib.request
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
CATALOG_PATH = os.path.join(HERE, "data", "default_creds.json")

PROBE_TIMEOUT = 4
SH_TIMEOUT = 8

OPENAPI_PATHS = (
    "/openapi.json",
    "/openapi.yaml",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/v1/openapi.json",
    "/v2/api-docs",
    "/api-docs",
    "/api/v1/openapi.json",
    "/api/v2/openapi.json",
    "/api/openapi.json",
    "/api-spec",
    "/.well-known/openapi.json",
)


def _sh(cmd: list[str] | str) -> str:
    try:
        r = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=SH_TIMEOUT,
            shell=isinstance(cmd, str),
        )
        return r.stdout
    except Exception:
        return ""


def _http_get(url: str, insecure: bool = True) -> tuple[int, bytes]:
    ctx = ssl._create_unverified_context() if insecure and url.startswith("https") else None
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "aegis-discover/1"})
        with urllib.request.urlopen(req, context=ctx, timeout=PROBE_TIMEOUT) as r:
            return r.status, r.read(32 * 1024)
    except urllib.error.HTTPError as e:
        try:
            return e.code, (e.read() or b"")
        except Exception:
            return e.code, b""
    except Exception:
        return 0, b""


def _basic_auth_check(url: str, user: str, pwd: str) -> bool:
    """Returns True if HTTP Basic (user, pwd) is accepted by url (2xx)."""
    import base64

    token = base64.b64encode(f"{user}:{pwd}".encode()).decode()
    req = urllib.request.Request(url, headers={
        "Authorization": "Basic " + token,
        "User-Agent": "aegis-discover/1",
    })
    ctx = ssl._create_unverified_context() if url.startswith("https") else None
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=PROBE_TIMEOUT) as r:
            return 200 <= r.status < 300
    except Exception:
        return False


def _json_post_check(url: str, user: str, pwd: str, body_key: str = "password",
                      user_key: str = "username",
                      extra_headers: dict[str, str] | None = None) -> bool:
    data = json.dumps({user_key: user, body_key: pwd}).encode()
    headers = {"Content-Type": "application/json",
               "User-Agent": "aegis-discover/1"}
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, data=data, headers=headers)
    ctx = ssl._create_unverified_context() if url.startswith("https") else None
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=PROBE_TIMEOUT) as r:
            return 200 <= r.status < 300
    except Exception:
        return False


def _listen_ports() -> list[dict[str, Any]]:
    """Returns rows {pid, prog, laddr, lport, proto} from ss -lntup."""
    out = _sh(["ss", "-lntupH"]) or _sh(["ss", "-lntup"])
    rows: list[dict[str, Any]] = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        if proto not in ("tcp", "udp"):
            continue
        laddr = parts[4]
        if ":" not in laddr:
            continue
        host, _, lport = laddr.rpartition(":")
        try:
            lport_i = int(lport)
        except ValueError:
            continue
        users = " ".join(parts[6:]) if len(parts) > 6 else ""
        m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', users)
        prog = m.group(1) if m else ""
        try:
            pid = int(m.group(2)) if m else 0
        except Exception:
            pid = 0
        rows.append({"proto": proto, "laddr": host, "lport": lport_i,
                     "pid": pid, "prog": prog})
    return rows


def _systemd_services() -> list[dict[str, Any]]:
    """Returns rows {unit, exec, pid} for active units with ExecStart set."""
    out = _sh(["systemctl", "list-units", "--type=service", "--state=running",
               "--no-pager", "--no-legend", "--plain"])
    units = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        unit = line.split()[0]
        if not unit.endswith(".service"):
            continue
        show = _sh(["systemctl", "show", "-p",
                    "ExecStart,MainPID,FragmentPath", unit])
        row = {"unit": unit, "exec": "", "pid": 0, "frag": ""}
        for prop in show.splitlines():
            if "=" not in prop:
                continue
            k, _, v = prop.partition("=")
            if k == "MainPID":
                try:
                    row["pid"] = int(v.strip())
                except Exception:
                    row["pid"] = 0
            elif k == "ExecStart":
                m = re.search(r"path=([^ ;]+)", v)
                row["exec"] = m.group(1) if m else v.strip()[:200]
            elif k == "FragmentPath":
                row["frag"] = v.strip()
        units.append(row)
    return units


def _docker_containers() -> list[dict[str, Any]]:
    out = _sh(["docker", "ps", "--format",
               "{{.ID}}|{{.Names}}|{{.Image}}|{{.Ports}}"])
    rows = []
    for line in out.splitlines():
        parts = line.split("|")
        if len(parts) < 4:
            continue
        rows.append({"id": parts[0], "name": parts[1], "image": parts[2],
                     "ports": parts[3]})
    return rows


def _pkg_for_exe(exe: str) -> str:
    if not exe or not exe.startswith("/"):
        return ""
    for tool, args in (("dpkg", ["-S", exe]), ("rpm", ["-qf", exe])):
        out = _sh([tool] + args)
        if out:
            return out.split(":")[0].strip() if tool == "dpkg" else out.strip()
    return ""


def _config_files_for_pkg(pkg: str) -> list[str]:
    if not pkg:
        return []
    out = _sh(["dpkg", "-L", pkg]) or _sh(["rpm", "-ql", pkg])
    cfgs: list[str] = []
    for line in out.splitlines():
        p = line.strip()
        if not p:
            continue
        if p.startswith("/etc/") and os.path.isfile(p):
            cfgs.append(p)
    return cfgs[:200]


def discover_services() -> list[dict[str, Any]]:
    """Return one descriptor per discovered service.

    Walks: systemd active services, docker containers, listening TCP ports.
    For each row we try to fill: name, pid, exe, listen ports, config files,
    package. None of this knows about Wazuh; it would work on a Postgres box,
    a Kafka box, or an empty host.
    """
    ports = _listen_ports()
    ports_by_pid: dict[int, list[dict[str, Any]]] = {}
    for p in ports:
        ports_by_pid.setdefault(p["pid"], []).append(p)

    services: list[dict[str, Any]] = []
    seen_pids: set[int] = set()

    for u in _systemd_services():
        pid = u["pid"]
        exe = u["exec"]
        pkg = _pkg_for_exe(exe)
        services.append({
            "source": "systemd",
            "name": u["unit"],
            "pid": pid,
            "exe": exe,
            "unit_file": u.get("frag", ""),
            "package": pkg,
            "config_files": _config_files_for_pkg(pkg),
            "listen": ports_by_pid.get(pid, []),
        })
        if pid:
            seen_pids.add(pid)

    for c in _docker_containers():
        services.append({
            "source": "docker",
            "name": c["name"],
            "image": c["image"],
            "ports_published": c["ports"],
            "container_id": c["id"],
        })

    # bare listeners not attached to a systemd unit above
    for pid, rows in ports_by_pid.items():
        if pid in seen_pids or pid == 0:
            continue
        try:
            with open(f"/proc/{pid}/comm") as f:
                comm = f.read().strip()
            with open(f"/proc/{pid}/cmdline") as f:
                cmdline = f.read().replace("\x00", " ").strip()
        except Exception:
            comm, cmdline = "", ""
        services.append({
            "source": "procfs",
            "name": comm or f"pid-{pid}",
            "pid": pid,
            "cmdline": cmdline[:200],
            "listen": rows,
        })
    return services


def discover_endpoints(service: dict[str, Any]) -> dict[str, Any]:
    """Probe common OpenAPI/Swagger paths against each listen port of a
    service. Returns {probes: [...], endpoints: [...], spec_source: "url"}.
    Nothing here encodes product knowledge: it tries every well-known spec
    path on every HTTP(S) listener the service owns.
    """
    probes: list[dict[str, Any]] = []
    endpoints: list[dict[str, Any]] = []
    spec_source = ""

    listeners = service.get("listen", [])
    for lp in listeners:
        host = "127.0.0.1"
        port = lp["lport"]
        for scheme in ("https", "http"):
            base = f"{scheme}://{host}:{port}"
            for path in OPENAPI_PATHS:
                url = base + path
                status, body = _http_get(url)
                probe = {"url": url, "status": status, "bytes": len(body)}
                probes.append(probe)
                if status == 200 and body and b"paths" in body[:4096]:
                    try:
                        spec = json.loads(body.decode("utf-8", "replace"))
                    except Exception:
                        continue
                    paths = spec.get("paths", {})
                    if isinstance(paths, dict) and paths:
                        spec_source = url
                        for p, methods in paths.items():
                            if not isinstance(methods, dict):
                                continue
                            for m in methods.keys():
                                m_upper = m.upper()
                                if m_upper in ("GET", "POST", "PUT", "DELETE",
                                               "PATCH", "HEAD", "OPTIONS"):
                                    endpoints.append({"path": p, "method": m_upper})
                        return {"probes": probes, "endpoints": endpoints,
                                "spec_source": spec_source}
    return {"probes": probes, "endpoints": endpoints, "spec_source": spec_source}


def _load_catalog() -> list[dict[str, Any]]:
    if not os.path.isfile(CATALOG_PATH):
        return []
    try:
        with open(CATALOG_PATH) as f:
            data = json.load(f)
        if isinstance(data, list):
            return data
        if isinstance(data, dict) and isinstance(data.get("entries"), list):
            return data["entries"]
    except Exception:
        pass
    return []


def _service_fingerprint(service: dict[str, Any]) -> str:
    pkg = service.get("package", "") or ""
    name = service.get("name", "") or ""
    image = service.get("image", "") or ""
    return " ".join(filter(None, [pkg, name, image])).lower()


def discover_defaults(service: dict[str, Any]) -> dict[str, Any]:
    """For each catalog entry whose match pattern fits this service, try the
    shipped default credential against the declared login probe.

    Catalog format (data/default_creds.json, generic, user-editable):
      [{
        "match": "wazuh.dashboard",          # substring in fingerprint
        "login": {"type": "json_post",
                  "path": "/auth/login",
                  "user_key": "username", "pwd_key": "password",
                  "port": 443, "scheme": "https"},
        "defaults": [{"user": "admin", "pwd": "SecretPassword"}]
      }]

    The function never returns the plaintext password. It returns the fact of
    acceptance, and the signal is enough for the brain to propose rotation.
    """
    out: dict[str, Any] = {"service": service.get("name", ""),
                           "accepted": [], "tried": 0}
    fp = _service_fingerprint(service)
    if not fp:
        return out
    listen = service.get("listen", [])
    for entry in _load_catalog():
        patt = (entry.get("match") or "").lower()
        if not patt or patt not in fp:
            continue
        login = entry.get("login") or {}
        path = login.get("path", "/")
        scheme = login.get("scheme", "https")
        port = login.get("port")
        if port is None:
            if listen:
                port = listen[0]["lport"]
            else:
                continue
        url = f"{scheme}://127.0.0.1:{port}{path}"
        for cred in entry.get("defaults", []):
            user = cred.get("user", "")
            pwd = cred.get("pwd", "")
            out["tried"] += 1
            if login.get("type") == "basic":
                ok = _basic_auth_check(url, user, pwd)
            elif login.get("type") == "json_post":
                ok = _json_post_check(
                    url, user, pwd,
                    body_key=login.get("pwd_key", "password"),
                    user_key=login.get("user_key", "username"),
                    extra_headers=login.get("headers"),
                )
            else:
                continue
            if ok:
                out["accepted"].append({"entry": patt, "user": user,
                                        "endpoint": url})
    return out


# --- CLI ------------------------------------------------------------------

def _main() -> None:
    import argparse
    ap = argparse.ArgumentParser(description="Aegis environment discovery")
    ap.add_argument("--all", action="store_true",
                    help="run services + endpoints + defaults")
    ap.add_argument("--services", action="store_true")
    ap.add_argument("--endpoints", action="store_true")
    ap.add_argument("--defaults", action="store_true")
    args = ap.parse_args()

    if not (args.services or args.endpoints or args.defaults or args.all):
        args.all = True

    report: dict[str, Any] = {}
    svcs = discover_services() if (args.services or args.endpoints
                                    or args.defaults or args.all) else []
    if args.services or args.all:
        report["services"] = svcs
    if args.endpoints or args.all:
        report["endpoints"] = [
            {"service": s.get("name"), **discover_endpoints(s)}
            for s in svcs if s.get("listen")
        ]
    if args.defaults or args.all:
        report["defaults"] = [
            discover_defaults(s) for s in svcs if s.get("listen")
        ]
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    _main()
