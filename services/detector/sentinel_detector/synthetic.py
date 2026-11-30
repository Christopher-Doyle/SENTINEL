"""Deterministic synthetic telemetry scenarios (ST-F02).

All identities are fabricated, all IP addresses come from the RFC 5737
documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and all
coordinates are simulated. Nothing here touches a real host or network.

The attack structure of each scenario is fixed; the seed only controls benign
background noise and timing jitter, so golden tests can pin exact detections.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

SCENARIO_DURATION = timedelta(minutes=30)

USERS = {
    "amara.okafor": ("ws-lab-07", "192.0.2.17", (-26.2041, 28.0473, "Johannesburg (simulated)")),
    "liam.chen": ("ws-lab-12", "192.0.2.24", (-26.2041, 28.0473, "Johannesburg (simulated)")),
    "sofia.reyes": ("ws-lab-03", "192.0.2.31", (-33.9249, 18.4241, "Cape Town (simulated)")),
    "noah.patel": ("ws-lab-15", "192.0.2.42", (-29.8587, 31.0218, "Durban (simulated)")),
    "zanele.dube": ("ws-lab-09", "192.0.2.55", (-25.7479, 28.2293, "Pretoria (simulated)")),
    "svc-backup": ("srv-backup-01", "192.0.2.80", (-26.2041, 28.0473, "Johannesburg (simulated)")),
}
SERVERS = ("srv-files-01", "srv-web-02", "srv-db-01")
BENIGN_PROCESSES = (
    "explorer.exe",
    "outlook.exe",
    "teams.exe",
    "chrome.exe",
    "code.exe",
    "python.exe",
    "excel.exe",
    "onedrive.exe",
)
BURST_PROCESSES = (
    "cmd.exe",
    "powershell.exe",
    "whoami.exe",
    "net.exe",
    "certutil.exe",
    "tasklist.exe",
    "ipconfig.exe",
    "systeminfo.exe",
    "schtasks.exe",
    "reg.exe",
)

SCENARIOS: dict[str, dict[str, Any]] = {
    "full-demo": {
        "title": "Full SOC demonstration",
        "description": (
            "Normal activity plus password guessing that succeeds, simulated impossible travel, "
            "a second unsuccessful guessing campaign and a process burst on a workstation."
        ),
        "parts": ("baseline", "credential", "secondary", "burst"),
    },
    "credential-attack": {
        "title": "Credential attack",
        "description": "Password guessing followed by a successful login and simulated impossible travel.",
        "parts": ("baseline", "credential"),
    },
    "process-burst": {
        "title": "Process burst",
        "description": "A workstation starts dozens of discovery and scripting tools within a minute.",
        "parts": ("baseline", "burst"),
    },
    "baseline": {
        "title": "Normal activity only",
        "description": "Benign logins, processes and connections. Should produce no detections.",
        "parts": ("baseline",),
    },
}


@dataclass(frozen=True, slots=True)
class SyntheticEvent:
    offset_seconds: float
    record: dict[str, Any]
    dedupe_key: str


def _rec(
    start: datetime,
    offset: float,
    kind: str,
    actor: str | None,
    asset: str | None,
    ip: str | None,
    data: dict[str, Any],
) -> tuple[float, dict[str, Any]]:
    ts = start + timedelta(seconds=offset)
    return offset, {
        "event_time": ts.isoformat().replace("+00:00", "Z"),
        "kind": kind,
        "actor": actor,
        "asset": asset,
        "ip": ip,
        "data": {"simulated": True, **data},
    }


def _geo(loc: tuple[float, float, str]) -> dict[str, Any]:
    return {"lat": loc[0], "lon": loc[1], "label": loc[2]}


def _baseline(rng: random.Random, start: datetime) -> list[tuple[float, dict[str, Any]]]:
    out: list[tuple[float, dict[str, Any]]] = []
    total = SCENARIO_DURATION.total_seconds()
    for user, (host, ip, loc) in USERS.items():
        # One morning login per user, from their usual location.
        t = rng.uniform(5, 240)
        out.append(
            _rec(
                start, t, "auth.success", user, host, ip, {"method": "password+otp", "geo": _geo(loc), "service": "sso"}
            )
        )
        # Background process activity: roughly one start every 20-60 seconds.
        t = rng.uniform(30, 90)
        while t < total - 10:
            proc = rng.choice(BENIGN_PROCESSES)
            out.append(
                _rec(start, t, "process.start", user, host, ip, {"process": {"name": proc, "parent": "explorer.exe"}})
            )
            t += rng.uniform(20, 60)
        # Network connections to internal servers.
        for _ in range(rng.randint(4, 8)):
            out.append(
                _rec(
                    start,
                    rng.uniform(60, total - 30),
                    "network.connection",
                    user,
                    host,
                    ip,
                    {"destination": rng.choice(SERVERS), "port": rng.choice([443, 445, 5432]), "protocol": "tcp"},
                )
            )
    # Occasional benign typos: a handful of failures well below the threshold.
    for user in ("amara.okafor", "noah.patel"):
        host, ip, loc = USERS[user]
        base = rng.uniform(300, 900)
        for i in range(rng.randint(2, 4)):
            out.append(
                _rec(
                    start,
                    base + i * rng.uniform(8, 20),
                    "auth.failure",
                    user,
                    host,
                    ip,
                    {"reason": "bad_password", "service": "sso"},
                )
            )
        out.append(
            _rec(
                start,
                base + 90,
                "auth.success",
                user,
                host,
                ip,
                {"method": "password+otp", "geo": _geo(loc), "service": "sso"},
            )
        )
    # Health heartbeats from servers every five minutes.
    for server in SERVERS:
        for t in range(60, int(total), 300):
            out.append(
                _rec(
                    start,
                    t + rng.uniform(0, 5),
                    "system.info",
                    None,
                    server,
                    None,
                    {"message": "agent heartbeat", "status": "ok"},
                )
            )
    return out


def _credential(rng: random.Random, start: datetime) -> list[tuple[float, dict[str, Any]]]:
    out: list[tuple[float, dict[str, Any]]] = []
    attacker_ip = "203.0.113.66"
    victim = "liam.chen"
    # 12 failures in ~70 seconds -> ST-R001 at the 8th failure.
    t0 = 1080.0
    for i in range(12):
        out.append(
            _rec(
                start,
                t0 + i * 6 + rng.uniform(0, 1.5),
                "auth.failure",
                victim,
                "vpn-gw-01",
                attacker_ip,
                {"reason": "bad_password", "service": "vpn", "user_agent": "python-requests/2.x (simulated)"},
            )
        )
    # Success 40 seconds after the last failure from the same IP -> ST-R002.
    out.append(
        _rec(
            start,
            t0 + 72 + 40,
            "auth.success",
            victim,
            "vpn-gw-01",
            attacker_ip,
            {
                "method": "password",
                "service": "vpn",
                "geo": {"lat": 50.1109, "lon": 8.6821, "label": "Frankfurt (simulated)"},
            },
        )
    )
    # Post-login discovery on the VPN gateway (below the burst threshold).
    for i in range(6):
        out.append(
            _rec(
                start,
                t0 + 130 + i * 9,
                "process.start",
                victim,
                "vpn-gw-01",
                attacker_ip,
                {"process": {"name": rng.choice(("whoami.exe", "net.exe", "ipconfig.exe")), "parent": "cmd.exe"}},
            )
        )
    return out


def _secondary(rng: random.Random, start: datetime) -> list[tuple[float, dict[str, Any]]]:
    # Slower guessing against a different account; never succeeds. ST-R001 only.
    out = []
    t0 = 600.0
    for i in range(9):
        out.append(
            _rec(
                start,
                t0 + i * 25 + rng.uniform(0, 3),
                "auth.failure",
                "sofia.reyes",
                "mail-gw-01",
                "198.51.100.23",
                {"reason": "bad_password", "service": "webmail"},
            )
        )
    return out


def _burst(rng: random.Random, start: datetime) -> list[tuple[float, dict[str, Any]]]:
    user = "amara.okafor"
    host, ip, _ = USERS[user]
    out = []
    t0 = 1500.0
    for i in range(40):
        proc = BURST_PROCESSES[i % len(BURST_PROCESSES)]
        out.append(
            _rec(
                start,
                t0 + i * 1.1 + rng.uniform(0, 0.3),
                "process.start",
                user,
                host,
                ip,
                {"process": {"name": proc, "parent": "powershell.exe", "command_line": f"{proc} /all"}},
            )
        )
    return out


PARTS = {"baseline": _baseline, "credential": _credential, "secondary": _secondary, "burst": _burst}


def generate(scenario: str, seed: int, start: datetime) -> list[SyntheticEvent]:
    """Return the scenario's events ordered by time, starting at ``start`` (UTC)."""
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario {scenario!r}")
    if start.tzinfo is None:
        raise ValueError("start must be timezone-aware")
    events: list[tuple[float, dict[str, Any]]] = []
    for part in SCENARIOS[scenario]["parts"]:
        # Independent RNG per part keeps parts stable when combined.
        events.extend(PARTS[part](random.Random(f"{seed}:{part}"), start))  # noqa: S311 - deterministic test data, not crypto
    events.sort(key=lambda e: (e[0], e[1]["kind"], e[1]["actor"] or ""))
    return [
        SyntheticEvent(offset_seconds=round(off, 3), record=rec, dedupe_key=f"{scenario}:{seed}:{i}")
        for i, (off, rec) in enumerate(events)
    ]


def describe_scenarios() -> list[dict[str, Any]]:
    return [
        {"id": key, "title": val["title"], "description": val["description"], "duration_minutes": 30}
        for key, val in SCENARIOS.items()
    ]
