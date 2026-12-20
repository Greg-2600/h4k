"""Docker socket guard — exposure detection + hardening policy (Backlog #47).

An offline-first audit of how much control over a container runtime this
process (or a supplied snapshot) has. It answers one question: **can a
workload at this position drive the Docker/containerd/podman daemon?** A
reachable daemon socket is root for the host, so every finding pairs the
evidence with a concrete hardening step instead of just a severity.

Inputs are either an operator-supplied snapshot (the deterministic path used
by tests and by reviews of another machine) or a read-only local probe that
only `stat`s well-known socket paths, checks the process's group ids and reads
`DOCKER_HOST`/`DOCKER_TLS_VERIFY`. Nothing here opens a socket, calls the
daemon API, starts a container, reads `daemon.json`, or touches the clock.

Secret hygiene: a `DOCKER_HOST` may carry `user:password@`; the value is
scrubbed before it is returned, echoed in a finding or written to the
engagement ledger.
"""

from __future__ import annotations

import logging
import os
import stat
from typing import Any

logger = logging.getLogger("h4k.docker_guard")

# (runtime, path) pairs worth checking. /var/run is usually a symlink to /run,
# so the local probe resolves duplicates before reporting.
SOCKET_PATHS: tuple[tuple[str, str], ...] = (
    ("docker", "/var/run/docker.sock"),
    ("docker", "/run/docker.sock"),
    ("containerd", "/var/run/containerd/containerd.sock"),
    ("containerd", "/run/containerd/containerd.sock"),
    ("podman", "/var/run/podman/podman.sock"),
    ("podman", "/run/podman/podman.sock"),
)

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_SEVERITY_PENALTY = {"CRITICAL": 30, "HIGH": 15, "MEDIUM": 8, "LOW": 3}
MAX_SOCKETS = 64
MAX_DAEMON_HOSTS = 64
MAX_TEXT = 300

LIMITATIONS = (
    "Offline/runtime exposure audit only: the local probe stats known socket "
    "paths, reads this process's group ids and DOCKER_HOST, and never contacts "
    "a daemon API, opens a socket, runs a container or reads daemon.json. "
    "Indirect exposure (a mounted socket path outside the well-known list, a "
    "rootless runtime's user socket, or host-level permissions the process "
    "cannot see) is not modelled. Findings are review leads: confirm with "
    "`docker context ls` and the host's daemon unit before changing policy."
)

RECOMMENDATIONS = (
    "Do not bind-mount /var/run/docker.sock into analysis or build "
    "containers; a workload with the socket can start a privileged container "
    "and own the host.",
    "If a workload genuinely needs Docker reads, front the socket with a "
    "least-privilege filtering proxy (read-only API allowlist) instead.",
    "Keep daemon sockets at root:docker 0660 and never world-writable; a "
    "world-writable control socket is root for every local uid.",
    "Treat membership of the `docker` group as root-equivalent; prefer "
    "rootless Docker, sudo-scoped workflows or a remote context.",
    "Never expose the daemon over unauthenticated TCP (tcp://0.0.0.0:2375); "
    "keep the unix socket or require mutual TLS on a loopback/private bind.",
)

_POLICIES: dict[str, str] = {
    "socket_exposed": (
        "Remove the socket bind mount from this container/workload and talk to "
        "the runtime through an API proxy or a scoped builder service instead."
    ),
    "socket_world_writable": (
        "Restrict the daemon socket to root:docker 0660 (`chmod 660`) and "
        "re-check the parent directory; world-writable means any local uid is "
        "root."
    ),
    "socket_path_unexpected": (
        "A non-socket object sits at a well-known daemon path — verify it is "
        "not a shim or proxy that forwards control calls, and remove it if it "
        "is unexpected."
    ),
    "docker_group_member": (
        "Remove this principal from the `docker` group (root-equivalent) and "
        "use rootless Docker, a sudo-scoped helper or a remote context."
    ),
    "docker_host_tcp": (
        "Point DOCKER_HOST at a unix socket, or protect TCP with mutual TLS "
        "(DOCKER_TLS_VERIFY=1 + client certs) on a loopback/private bind; never "
        "an unauthenticated tcp:// daemon."
    ),
    "daemon_tcp_exposed": (
        "Drop the TCP listener from the daemon config; if a remote client is "
        "required, require TLS and bind to a private address (or use an SSH "
        "tunnel to the unix socket)."
    ),
}

_CWE = {
    "socket_exposed": "CWE-269",
    "socket_world_writable": "CWE-732",
    "socket_path_unexpected": "CWE-284",
    "docker_group_member": "CWE-269",
    "docker_host_tcp": "CWE-306",
    "daemon_tcp_exposed": "CWE-306",
}

_WILDCARD_BINDS = frozenset({"0.0.0.0", "::", "[::]", "*", ""})

_TCP_SCHEMES = ("tcp://", "http://", "https://", "ssh://")


def _scrub(value: Any) -> str:
    """Best-effort DOCKER_HOST sanitizer: drop embedded userinfo, keep address."""
    text = str(value or "").strip()[:MAX_TEXT]
    if not text:
        return ""
    if "://" in text:
        scheme, rest = text.split("://", 1)
        if "@" in rest:
            rest = rest.rsplit("@", 1)[1]
        return f"{scheme}://{rest}"
    if "@" in text:
        return text.rsplit("@", 1)[1]
    return text


def _is_tcp(value: str) -> bool:
    lowered = value.lower()
    return any(lowered.startswith(scheme) for scheme in _TCP_SCHEMES)


def _tcp_address(value: str) -> str:
    """Host:port part of a scrubbed TCP endpoint (no scheme, no userinfo)."""
    rest = value.split("://", 1)[1] if "://" in value else value
    return rest.strip().strip("/")


def _tcp_host(value: str) -> str:
    address = _tcp_address(value)
    if address.startswith("["):  # bracketed IPv6
        return address[1:].split("]", 1)[0]
    return address.rsplit(":", 1)[0] if ":" in address else address


def _runtime_for(path: str) -> str:
    lowered = path.lower()
    for runtime, known in SOCKET_PATHS:
        if lowered == known:
            return runtime
    if "containerd" in lowered:
        return "containerd"
    if "podman" in lowered:
        return "podman"
    if "docker" in lowered:
        return "docker"
    return "runtime"


def normalize_snapshot(raw: Any) -> dict[str, Any]:
    """Validate and shape a supplied snapshot; raises ValueError on bad input."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("snapshot must be an object")

    entries = raw.get("sockets") or []
    if not isinstance(entries, list):
        raise ValueError("sockets must be a list")
    if len(entries) > MAX_SOCKETS:
        raise ValueError(f"too many sockets (max {MAX_SOCKETS})")
    sockets: list[dict[str, Any]] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError(f"sockets[{index}] must be an object")
        path = str(entry.get("path") or "").strip()
        if not path:
            raise ValueError(f"sockets[{index}].path required")
        sockets.append(
            {
                "path": path[:MAX_TEXT],
                "present": bool(entry.get("present", False)),
                "is_socket": bool(entry.get("is_socket", False)),
                "world_writable": bool(entry.get("world_writable", False)),
            }
        )

    member = raw.get("docker_group_member", False)
    if not isinstance(member, bool):
        raise ValueError("docker_group_member must be a boolean")

    daemon = raw.get("daemon") or {}
    if not isinstance(daemon, dict):
        raise ValueError("daemon must be an object")
    hosts = daemon.get("hosts")
    if hosts is None:
        # Accept an already-normalized snapshot so analyze(normalize(x)) is a
        # no-op rather than silently dropping daemon listeners.
        hosts = raw.get("daemon_hosts") or []
    if not isinstance(hosts, list):
        raise ValueError("daemon.hosts must be a list")
    if len(hosts) > MAX_DAEMON_HOSTS:
        raise ValueError(f"too many daemon hosts (max {MAX_DAEMON_HOSTS})")
    daemon_tls = daemon.get("tls")
    if daemon_tls is None:
        daemon_tls = raw.get("daemon_tls", False)

    return {
        "sockets": sockets,
        "docker_group_member": member,
        "docker_host": _scrub(raw.get("docker_host")),
        "docker_tls_verify": bool(raw.get("docker_tls_verify", False)),
        "daemon_hosts": [_scrub(host) for host in hosts if str(host or "").strip()],
        "daemon_tls": bool(daemon_tls),
    }


def _finding(kind: str, severity: str, detail: str, **extra: Any) -> dict[str, Any]:
    finding = {
        "kind": kind,
        "severity": severity,
        "cwe": _CWE.get(kind, "CWE-284"),
        "detail": detail[:400],
        "policy": _POLICIES.get(kind, ""),
    }
    finding.update(extra)
    return finding


def _tcp_severity(address: str, tls: bool) -> str:
    """Unauthenticated wildcard TCP is CRITICAL; anything TCP is at least MEDIUM."""
    if _tcp_host(address) in _WILDCARD_BINDS:
        return "HIGH" if tls else "CRITICAL"
    if not tls:
        return "HIGH"
    return "MEDIUM"


def analyze(snapshot: Any = None) -> dict[str, Any]:
    """Lint a runtime exposure snapshot and return deterministic findings."""
    data = normalize_snapshot(snapshot)
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(finding: dict[str, Any], marker: str) -> None:
        key = (str(finding["kind"]), marker)
        if key in seen:
            return
        seen.add(key)
        findings.append(finding)

    sockets: list[dict[str, Any]] = []
    for entry in data["sockets"]:
        runtime = _runtime_for(entry["path"])
        sockets.append({**entry, "runtime": runtime})
        if not entry["present"]:
            continue
        if not entry["is_socket"]:
            add(
                _finding(
                    "socket_path_unexpected",
                    "LOW",
                    f"{runtime} daemon path {entry['path']} exists but is not a "
                    "socket",
                    runtime=runtime,
                    path=entry["path"],
                    evidence="present=true, is_socket=false",
                ),
                entry["path"],
            )
            continue
        if entry["world_writable"]:
            add(
                _finding(
                    "socket_world_writable",
                    "CRITICAL",
                    f"{runtime} control socket {entry['path']} is "
                    "world-writable (any local uid is root)",
                    runtime=runtime,
                    path=entry["path"],
                    evidence="present=true, is_socket=true, world_writable=true",
                ),
                entry["path"],
            )
            continue
        add(
            _finding(
                "socket_exposed",
                "HIGH",
                f"{runtime} control socket {entry['path']} is reachable from "
                "this process (daemon control is root-equivalent)",
                runtime=runtime,
                path=entry["path"],
                evidence="present=true, is_socket=true",
            ),
            entry["path"],
        )

    if data["docker_group_member"]:
        add(
            _finding(
                "docker_group_member",
                "HIGH",
                "this principal is in the `docker` group (root-equivalent)",
                evidence="docker_group_member=true",
            ),
            "docker_group_member",
        )

    if _is_tcp(data["docker_host"]):
        address = _tcp_address(data["docker_host"])
        tls = data["docker_tls_verify"]
        add(
            _finding(
                "docker_host_tcp",
                _tcp_severity(address, tls),
                f"DOCKER_HOST points at TCP endpoint {address} "
                f"({'TLS' if tls else 'no TLS/auth'})",
                endpoint=address,
                evidence=f"docker_host=tcp, tls_verify={str(tls).lower()}",
            ),
            address,
        )

    for host in data["daemon_hosts"]:
        if not _is_tcp(host):
            continue
        address = _tcp_address(host)
        tls = data["daemon_tls"]
        add(
            _finding(
                "daemon_tcp_exposed",
                _tcp_severity(address, tls),
                f"daemon config listens on TCP {address} "
                f"({'TLS' if tls else 'no TLS/auth'})",
                endpoint=address,
                evidence=f"daemon.hosts=tcp, tls={str(tls).lower()}",
            ),
            address,
        )

    counts = dict.fromkeys(SEVERITIES, 0)
    for finding in findings:
        counts[finding["severity"]] += 1
    score = max(
        0,
        100 - sum(_SEVERITY_PENALTY[finding["severity"]] for finding in findings),
    )
    return {
        "sockets": sockets,
        "socket_count": len(sockets),
        "present_count": sum(1 for entry in sockets if entry["present"]),
        "docker_group_member": data["docker_group_member"],
        "docker_host": data["docker_host"],
        "daemon_hosts": data["daemon_hosts"],
        "findings": findings,
        "finding_count": len(findings),
        "by_severity": counts,
        "score": score,
        "guarded": counts["CRITICAL"] == 0 and counts["HIGH"] == 0,
        "recommendations": list(RECOMMENDATIONS),
        "read_only": True,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def _docker_group_gid() -> int | None:
    """Local `docker` gid, or None when the group does not exist."""
    try:
        import grp
    except ImportError:  # pragma: no cover - non-POSIX
        return None
    try:
        return int(grp.getgrnam("docker").gr_gid)
    except KeyError:
        return None


def collect_snapshot(
    *,
    stat_path: Any = os.stat,
    group_ids: Any = os.getgroups,
    env: Any = None,
    docker_gid: int | None = None,
    resolve: Any = os.path.realpath,
) -> dict[str, Any]:
    """Read-only local probe: stat known sockets, groups and DOCKER_HOST.

    All probe hooks are injectable so tests stay offline and deterministic.
    Never opens a socket and never raises for an absent path.
    """
    environment = os.environ if env is None else env
    if docker_gid is None:
        docker_gid = _docker_group_gid()
    sockets: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    for _runtime, path in SOCKET_PATHS:
        try:
            resolved = str(resolve(path))
        except OSError:
            resolved = path
        if resolved in seen_paths:
            continue
        seen_paths.add(resolved)
        try:
            info = stat_path(path)
        except OSError:
            sockets.append({"path": path, "present": False})
            continue
        mode = int(info.st_mode)
        sockets.append(
            {
                "path": path,
                "present": True,
                "is_socket": stat.S_ISSOCK(mode),
                "world_writable": bool(mode & stat.S_IWOTH),
            }
        )
    member = False
    if docker_gid is not None:
        try:
            member = int(docker_gid) in {int(gid) for gid in group_ids()}
        except (OSError, TypeError, ValueError):
            member = False
    return {
        "sockets": sockets,
        "docker_group_member": member,
        "docker_host": str(environment.get("DOCKER_HOST") or ""),
        "docker_tls_verify": str(environment.get("DOCKER_TLS_VERIFY") or "")
        not in (
            "",
            "0",
        ),
        "daemon": {},
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Map findings to engagement vuln rows (deterministic, deduped)."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in result.get("findings") or []:
        kind = str(finding.get("kind") or "finding")
        name = f"docker-guard: {kind}"[:220]
        if name in seen:
            continue
        seen.add(name)
        severity = str(finding.get("severity") or "LOW").upper()
        if severity not in _SEVERITY_PENALTY:
            severity = "LOW"
        rows.append(
            {
                "host": str(host or "127.0.0.1")[:100],
                "name": name,
                "severity": severity,
                "module": "docker-guard",
                "reference": str(finding.get("path") or finding.get("endpoint") or "")[
                    :200
                ],
                "cwe": str(finding.get("cwe") or "CWE-284")[:20],
                "detail": str(finding.get("detail") or "")[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Canned exposure snapshot for sandbox mode/CI (no filesystem reads)."""
    result = analyze(
        {
            "sockets": [
                {
                    "path": "/var/run/docker.sock",
                    "present": True,
                    "is_socket": True,
                    "world_writable": False,
                },
                {
                    "path": "/run/containerd/containerd.sock",
                    "present": True,
                    "is_socket": True,
                    "world_writable": True,
                },
            ],
            "docker_group_member": True,
            "docker_host": "tcp://0.0.0.0:2375",
            "docker_tls_verify": False,
            "daemon": {"hosts": ["unix:///var/run/docker.sock"], "tls": False},
        }
    )
    result["sandbox"] = True
    return result
