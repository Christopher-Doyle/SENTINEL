"""ST-N01.6 (static half) and ST-N01.7: no network client code, loopback-only published ports.

* No module under ``services/`` imports an HTTP client or socket library, or calls an
  outbound-connection API. ``urllib.parse`` (pure string parsing) stays allowed.
* Every port published by ``docker-compose.yml`` binds to 127.0.0.1; ``migrate`` publishes none.
  PyYAML is not a dependency, so the compose file is read with a small parser for the subset
  of YAML it uses. When the Docker CLI is available, ``docker compose config`` cross-checks the
  resolved bindings (using placeholder values, never the developer's ``.env``).
"""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
SERVICES = ROOT / "services"
COMPOSE = ROOT / "docker-compose.yml"

# Modules that open network connections (or are only useful for doing so).
FORBIDDEN_MODULES = frozenset(
    {
        "socket",
        "ssl",
        "http.client",
        "urllib.request",
        "xmlrpc.client",
        "smtplib",
        "ftplib",
        "poplib",
        "imaplib",
        "telnetlib",
        "requests",
        "httpx",
        "httpcore",
        "aiohttp",
        "urllib3",
        "websocket",
        "websockets",
        "grpc",
        "paramiko",
        "dns",
    }
)
# Attribute calls that open outbound connections through otherwise allowed modules (e.g. asyncio).
FORBIDDEN_CALLS = frozenset({"open_connection", "create_connection", "sock_connect", "create_datagram_endpoint"})


def _forbidden(module: str) -> bool:
    return any(module == m or module.startswith(m + ".") for m in FORBIDDEN_MODULES)


def network_findings(source: str, filename: str = "<string>") -> list[str]:
    tree = ast.parse(source, filename=filename)
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [f"import {a.name}" for a in node.names if _forbidden(a.name)]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            if _forbidden(node.module):
                found.append(f"from {node.module} import ...")
            else:
                found += [
                    f"from {node.module} import {a.name}" for a in node.names if _forbidden(f"{node.module}.{a.name}")
                ]
        elif isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
            if name in FORBIDDEN_CALLS:
                found.append(f"call {name}()")
            if name in ("import_module", "__import__") and node.args:
                arg = node.args[0]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and _forbidden(arg.value):
                    found.append(f"dynamic import {arg.value}")
    return found


@pytest.mark.parametrize(
    ("snippet", "flagged"),
    [
        ("import socket", True),
        ("import urllib.request as r", True),
        ("from http import client", True),
        ("from http.client import HTTPConnection", True),
        ("import httpx", True),
        ("from requests.adapters import HTTPAdapter", True),
        ("import asyncio\nasyncio.open_connection('h', 1)", True),
        ("import importlib\nimportlib.import_module('socket')", True),
        ("from urllib.parse import urlparse", False),
        ("from http import HTTPStatus", False),
        ("import ipaddress, asyncio", False),
        ("from .socket_utils import x", False),
    ],
)
def test_scanner_recognises_network_code(snippet: str, flagged: bool) -> None:
    assert bool(network_findings(snippet)) is flagged


def test_no_network_client_code_under_services() -> None:
    files = sorted(SERVICES.rglob("*.py"))
    assert len(files) > 20  # the scan really covers the service packages
    findings = {
        str(f.relative_to(ROOT)): hits
        for f in files
        if (hits := network_findings(f.read_text(encoding="utf-8"), str(f)))
    }
    assert findings == {}


# --- docker-compose.yml -------------------------------------------------------------------------


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _scalar(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def compose_services(text: str) -> dict[str, dict[str, Any]]:
    """Extract each service's ``ports`` (short or long syntax) and ``network_mode``.

    Handles the block-style subset used by docker-compose.yml. Flow-style port lists
    (``ports: [...]``) are reported as-is so the assertions below fail loudly on them.
    """
    services: dict[str, dict[str, Any]] = {}
    in_services = False
    service: dict[str, Any] | None = None
    service_indent = key_indent = -1
    in_ports = False
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        ind = _indent(raw)
        line = raw.strip()
        if ind == 0:
            in_services = line == "services:"
            service, in_ports = None, False
            continue
        if not in_services:
            continue
        if service_indent < 0:
            service_indent = ind
        if ind == service_indent:
            service = services.setdefault(line.rstrip(":"), {"ports": [], "network_mode": None})
            key_indent, in_ports = -1, False
            continue
        assert service is not None
        if key_indent < 0:
            key_indent = ind
        if ind == key_indent:
            key, _, value = line.partition(":")
            in_ports = key == "ports"
            if in_ports and value.strip():
                service["ports"].append(_scalar(value))  # flow style: kept verbatim
            if key == "network_mode":
                service["network_mode"] = _scalar(value)
            continue
        if in_ports and ind > key_indent:
            if line.startswith("- "):
                item = line[2:]
                key, sep, value = item.partition(": ")
                if sep and not item.startswith(("'", '"')):  # long syntax mapping
                    service["ports"].append({key.strip(): _scalar(value)})
                else:
                    service["ports"].append(_scalar(item))
            elif service["ports"] and isinstance(service["ports"][-1], dict):
                key, _, value = line.partition(":")
                service["ports"][-1][key.strip()] = _scalar(value)
    return services


def short_port_host_ip(spec: str) -> str | None:
    """Host IP of a short-syntax port ``[HOST_IP:]HOST_PORT:CONTAINER_PORT``; None when absent."""
    # Strip ${VAR:-default} interpolations first: they can contain ':' characters.
    plain = spec
    while "${" in plain:
        start = plain.index("${")
        end = plain.index("}", start)
        plain = plain[:start] + "VAR" + plain[end + 1 :]
    parts = plain.split(":")
    if len(parts) == 3:
        return parts[0]
    if plain.startswith("["):  # IPv6 host, e.g. [::1]:8740:8740
        return plain[1 : plain.index("]")]
    return None


def test_compose_parser_reads_short_and_long_syntax() -> None:
    sample = (
        'services:\n  a:\n    image: x\n    ports:\n      - "127.0.0.1:${P:-1}:80"\n      - 9000:9000\n'
        "  b:\n    ports:\n      - target: 80\n        host_ip: 0.0.0.0\n        published: 8080\n"
        "    network_mode: host\nvolumes:\n  v:\n"
    )
    parsed = compose_services(sample)
    assert parsed["a"]["ports"] == ["127.0.0.1:${P:-1}:80", "9000:9000"]
    assert parsed["b"]["ports"] == [{"target": "80", "host_ip": "0.0.0.0", "published": "8080"}]  # noqa: S104
    assert parsed["b"]["network_mode"] == "host"
    assert short_port_host_ip("127.0.0.1:${P:-1}:80") == "127.0.0.1"
    assert short_port_host_ip("9000:9000") is None


def test_compose_publishes_ports_on_loopback_only() -> None:
    services = compose_services(COMPOSE.read_text(encoding="utf-8"))
    assert {"db", "migrate", "app"} <= set(services)
    assert services["migrate"]["ports"] == []
    published = 0
    for name, svc in services.items():
        assert svc["network_mode"] != "host", name
        for port in svc["ports"]:
            published += 1
            host_ip = port.get("host_ip") if isinstance(port, dict) else short_port_host_ip(port)
            assert host_ip == "127.0.0.1", f"{name} publishes {port!r} beyond loopback"
    assert published == 2  # db and app, one port each
    assert [len(services[s]["ports"]) for s in ("db", "app")] == [1, 1]


def test_docker_compose_config_resolves_loopback_bindings(tmp_path: Path) -> None:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("Docker CLI not installed")
    empty_env = tmp_path / "empty.env"
    empty_env.write_text("", encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k not in ("DB_PORT", "APP_PORT")}
    # Placeholders satisfy the required-variable checks; --env-file keeps the real .env out of it.
    env.update(
        {
            "POSTGRES_PASSWORD": "placeholder",
            "SENTINEL_APP_DB_PASSWORD": "placeholder",
            "SENTINEL_ACCESS_TOKEN": "placeholder",
        }
    )
    cmd = [docker, "compose", "-f", str(COMPOSE), "--env-file", str(empty_env), "config", "--format", "json"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        pytest.skip(f"docker compose unavailable: {type(exc).__name__}")
    if proc.returncode != 0:
        pytest.skip("docker compose config failed (Compose v2 not available)")
    services = json.loads(proc.stdout)["services"]
    bindings = {
        name: [(p.get("host_ip"), p.get("published"), p.get("target")) for p in svc.get("ports", [])]
        for name, svc in services.items()
    }
    assert bindings == {
        "db": [("127.0.0.1", "5433", 5432)],
        "migrate": [],
        "app": [("127.0.0.1", "8740", 8740)],
    }
