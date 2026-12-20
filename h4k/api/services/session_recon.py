"""Session post-exploit recon pack (Backlog #30).

A foothold answers a handful of boring questions before anything interesting
can be said about it: who am I, what host is this, what network am I on, what
is watching me, and what did I just find. That output usually lives in a pile
of pasted command results — `sysinfo`, `getuid`, `env`, `ipconfig`, `ps` — and
a chat log.

This module turns *operator-supplied* session output into one deterministic
record: identity, system facts, network addresses, process-name signals, masked
loot labels and a chronological timeline. It is deliberately offline: h4k does
not open a session, run a command, read a file, open a socket, consult a clock
or call a model. Secret *values* are never accepted, echoed, hashed or stored —
only their kind and the name of the environment variable that carried them.
Ledger rows cover the credential/secret exposure, persistence and telemetry
gaps the supplied output actually shows.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

MAX_SECTIONS = 32
MAX_TEXT = 200_000
MAX_LOOT = 500
MAX_ISSUES = 100
MAX_TIMELINE = 500
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
LOOT_KINDS = (
    "credential",
    "hash",
    "key",
    "token",
    "flag",
    "share",
    "note",
)
SECRET_ENV_MARKERS = (
    "PASS",
    "SECRET",
    "TOKEN",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AWS_",
    "AZURE_",
    "GCP_",
)
EDR_MARKERS = (
    "msmpeng",
    "windefend",
    "defender",
    "csfalcon",
    "crowdstrike",
    "sentinelone",
    "sentinelagent",
    "cb.exe",
    "carbonblack",
    "cylance",
    "sophos",
    "tanium",
    "osqueryd",
    "sysmon",
    "wazuh",
    "velociraptor",
    "elastic-endpoint",
)
PERSISTENCE_MARKERS = (
    "cron",
    "systemd",
    "schtasks",
    "startup",
    "run:",
    "runonce",
    "rc.local",
    "authorized_keys",
    "launchd",
    "wmi",
)
CWE_BY_SIGNAL = {
    "secret_env": "CWE-526",  # nosec B105 - CWE id label
    "persistence_observed": "CWE-284",
    "edr_not_observed": "CWE-693",
}
_LOOT_SECRET_KEYS = {"value", "password", "secret", "token", "hash", "key_material"}
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_GETUID_RE = re.compile(r"(?im)^\s*server username:\s*(\S.*?)\s*$")
_UID_RE = re.compile(r"\buid=(\d+)\(")
_ENV_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
_CRON_RE = re.compile(r"^\s*[\d*/,.-]+(?:\s+[\d*/,.-]+){4,}\s+")
LIMITATIONS = (
    "Offline post-exploit recon only: the command output and loot labels are "
    "operator-supplied, and nothing here opens a session, runs a command, reads "
    "a file, opens a socket, touches a clock, or calls a model or dataset. "
    "Secret values are never accepted, echoed, hashed or stored — loot rows "
    "carry a kind and optional labels only, and an environment variable is "
    "reported by name, never by value. Process and persistence checks are "
    "name/line heuristics over the supplied text, not endpoint telemetry, so a "
    "missing EDR match is a lead rather than proof of absence. Ledger rows are "
    "recorded on the labeled host only when it is in scope."
)


def _text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _issue(code: str, detail: str = "") -> dict[str, str]:
    return {"code": code, "detail": detail[:200]}


def _valid_ipv4(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(part) <= 255 for part in parts)
    except ValueError:
        return False


def _ipv4_in_text(text: str) -> list[str]:
    """Extract IPv4 candidates, dropping masks and broadcast halves."""
    found: list[str] = []
    for line in text.splitlines():
        if re.search(r"subnet mask|netmask", line, re.I):
            continue
        trimmed = re.split(r"\bbrd\b|\bbroadcast\b|\bbcast:", line, flags=re.I)[0]
        found.extend(_IPV4_RE.findall(trimmed))
    return found


def normalize_sections(sections: Any = None) -> dict[str, str]:
    """Normalize raw session output into a `{command: text}` mapping.

    Accepts a mapping or a list of `{command|name, output|text}` rows.
    Duplicate command names are concatenated in supplied order; section names
    are lowercased and whitespace-collapsed so `SysInfo` and `sysinfo` merge.
    """
    if sections in (None, ""):
        return {}
    if isinstance(sections, dict):
        rows = [{"command": key, "output": value} for key, value in sections.items()]
    elif isinstance(sections, (list, tuple)):
        rows = list(sections)
    else:
        raise ValueError("sections must be an object or a list")
    if len(rows) > MAX_SECTIONS:
        raise ValueError(f"at most {MAX_SECTIONS} sections are accepted")

    out: dict[str, list[str]] = {}
    for raw in rows:
        if not isinstance(raw, dict):
            raise ValueError("each section must be an object")
        name = _text(raw.get("command") or raw.get("name"), 60).lower()
        name = re.sub(r"\s+", " ", name)
        if not name:
            raise ValueError("each section needs a command name")
        output = raw.get("output")
        if output is None:
            output = raw.get("text")
        if output in (None, ""):
            continue
        if not isinstance(output, str):
            raise ValueError(f"section output for {name} must be a string")
        if len(output) > MAX_TEXT:
            raise ValueError(f"section output for {name} is too large")
        out.setdefault(name, []).append(output)
    return {name: "\n".join(parts) for name, parts in sorted(out.items())}


def _section(sections: dict[str, str], *names: str) -> str:
    for name in names:
        if name in sections:
            return sections[name]
    return ""


def _kv_lines(text: str) -> dict[str, str]:
    """Parse `Key: value` / `Key = value` output into lowercased keys."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        separator = ":" if ":" in line else ("=" if "=" in line else "")
        if not separator:
            continue
        key, _, value = line.partition(separator)
        key = re.sub(r"\s+", "_", key.strip().lower().strip("_"))
        value = value.strip()
        if key and value and key not in out:
            out[key] = value[:300]
    return out


def _infer_platform(sections: dict[str, str], explicit: str, os_name: str) -> str:
    platform = _text(explicit, 20).lower()
    if platform in ("linux", "windows"):
        return platform
    if "systeminfo" in sections or "windows" in os_name.lower():
        return "windows"
    if _UID_RE.search(_section(sections, "getuid", "id")):
        return "linux"
    if "linux" in os_name.lower():
        return "linux"
    return "unknown"


def _parse_identity(sections: dict[str, str]) -> dict[str, Any]:
    user = ""
    domain = ""
    uid: int | None = None
    getuid = _section(sections, "getuid")
    match = _GETUID_RE.search(getuid)
    if match:
        user = match.group(1)
    elif getuid.strip():
        user = getuid.strip().splitlines()[-1]
    if not user:
        whoami = _section(sections, "whoami", "id").strip()
        if whoami:
            user = whoami.splitlines()[-1]
    uid_match = _UID_RE.search(getuid or _section(sections, "id"))
    if uid_match:
        uid = int(uid_match.group(1))
        named = re.search(r"uid=\d+\(([^)]+)\)", getuid or "")
        if named:
            user = named.group(1)
    user = user.strip()[:128]
    if "\\" in user:
        domain, user = user.split("\\", 1)
    elif "@" in user:
        user, domain = user.split("@", 1)

    lowered = user.lower()
    privileged = bool(
        uid == 0
        or lowered in ("root", "system", "administrator", "localsystem")
        or (domain.upper() == "NT AUTHORITY" and lowered == "system")
    )
    if uid == 0 or lowered == "root":
        kind = "root"
    elif lowered in ("system", "localsystem") or domain.upper() == "NT AUTHORITY":
        kind = "system"
    elif lowered == "administrator":
        kind = "admin"
    elif user:
        kind = "user"
    else:
        kind = "unknown"
    return {
        "user": user,
        "domain": domain[:128],
        "uid": uid,
        "kind": kind,
        "privileged": privileged,
    }


def _parse_system(sections: dict[str, str], fallback_host: str) -> dict[str, str]:
    info = _kv_lines(_section(sections, "sysinfo", "systeminfo"))
    host_text = _section(sections, "hostname", "host").strip()
    host_line = host_text.splitlines()[-1] if host_text else ""
    hostname = (
        info.get("computer")
        or info.get("host_name")
        or info.get("hostname")
        or host_line
    )
    return {
        "hostname": _text(hostname, 255) or _text(fallback_host, 255),
        "os": _text(info.get("os") or info.get("os_name"), 200),
        "os_version": _text(info.get("os_version") or info.get("version"), 120),
        "arch": _text(info.get("arch") or info.get("architecture"), 60)
        or _text(info.get("system_type"), 60),
        "domain": _text(info.get("domain"), 200),
        "kernel": _text(info.get("kernel"), 120),
    }


def _parse_network(sections: dict[str, str]) -> dict[str, Any]:
    addresses: set[str] = set()
    for name in (
        "ipconfig",
        "ifconfig",
        "ip_addr",
        "ip addr",
        "ip_a",
        "ip",
        "hostname_i",
    ):
        text = _section(sections, name)
        for candidate in _ipv4_in_text(text):
            if not _valid_ipv4(candidate):
                continue
            if candidate in ("0.0.0.0", "255.255.255.255") or candidate.startswith(
                "127."
            ):
                continue
            addresses.add(candidate)
    peers: set[str] = set()
    arp_text = _section(sections, "arp", "arp_a", "neighbors")
    for candidate in _ipv4_in_text(arp_text):
        if not _valid_ipv4(candidate):
            continue
        if candidate in ("0.0.0.0", "255.255.255.255") or candidate.startswith("127."):
            continue
        peers.add(candidate)
    route_text = _section(sections, "route", "ip_route", "netstat_r")
    routes = len([line for line in route_text.splitlines() if line.strip()])
    return {
        "addresses": sorted(addresses),
        "peers": sorted(peers),
        "peer_count": len(peers),
        "route_lines": routes,
    }


def _parse_processes(sections: dict[str, str]) -> dict[str, Any]:
    text = _section(sections, "ps", "tasklist", "processes", "ps_aux").lower()
    lines = [line for line in text.splitlines() if line.strip()]
    notable: list[dict[str, str]] = []
    for marker in EDR_MARKERS:
        if marker in text:
            notable.append({"name": marker, "class": "endpoint_agent"})
    return {
        "lines": len(lines),
        "notable": sorted(notable, key=lambda row: row["name"]),
        "endpoint_agent_observed": bool(notable),
        "parsed": bool(text.strip()),
    }


def _parse_env(sections: dict[str, str]) -> dict[str, Any]:
    text = _section(sections, "env", "printenv", "set")
    keys: set[str] = set()
    secret_keys: set[str] = set()
    for line in text.splitlines():
        match = _ENV_RE.match(line)
        if not match:
            continue
        key = match.group(1)
        keys.add(key)
        if any(marker in key.upper() for marker in SECRET_ENV_MARKERS):
            secret_keys.add(key)
    return {
        "count": len(keys),
        "keys": sorted(keys)[:100],
        "secret_keys": sorted(secret_keys)[:100],
        "secret_key_count": len(secret_keys),
    }


def normalize_loot(
    loot: Any = None,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Normalize loot labels without ever accepting a secret value."""
    if loot in (None, ""):
        return [], []
    if not isinstance(loot, (list, tuple)):
        raise ValueError("loot must be a list")
    if len(loot) > MAX_LOOT:
        raise ValueError(f"at most {MAX_LOOT} loot rows are accepted")

    rows: list[dict[str, Any]] = []
    issues: list[dict[str, str]] = []
    seen: set[tuple[str, str, str, str, str]] = set()
    for raw in loot:
        if not isinstance(raw, dict):
            issues.append(_issue("loot_not_object"))
            continue
        if any(key in raw for key in _LOOT_SECRET_KEYS):
            issues.append(_issue("secret_value_ignored"))
        kind = _text(raw.get("kind"), 40).lower() or "note"
        if kind not in LOOT_KINDS:
            issues.append(_issue("unknown_loot_kind", kind))
            kind = "note"
        row: dict[str, Any] = {
            "kind": kind,
            "user": _text(raw.get("user"), 128),
            "host": _text(raw.get("host"), 255),
            "secret_kind": _text(raw.get("secret_kind"), 80),
            "source": _text(raw.get("source"), 120),
            "at": _text(raw.get("at"), 40),
            "masked": True,
        }
        key = (
            row["kind"],
            row["user"],
            row["host"],
            row["secret_kind"],
            row["at"],
        )
        if key in seen:
            continue
        seen.add(key)
        rows.append(row)
    rows.sort(
        key=lambda row: (
            row["at"],
            row["kind"],
            row["user"],
            row["host"],
            row["secret_kind"],
        )
    )
    return rows[:MAX_LOOT], issues[:MAX_ISSUES]


def _persistence_count(sections: dict[str, str]) -> int:
    text = _section(
        sections,
        "persistence",
        "cron",
        "systemd",
        "schtasks",
        "autoruns",
        "startup",
    ).lower()
    hits = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        if _CRON_RE.match(line) or any(
            marker in line for marker in PERSISTENCE_MARKERS
        ):
            hits += 1
    return hits


def _build_signals(
    env: dict[str, Any],
    loot_rows: list[dict[str, Any]],
    process: dict[str, Any],
    persistence: int,
    platform: str,
) -> list[dict[str, Any]]:
    signals: list[dict[str, Any]] = []
    credential_kinds = {
        row["kind"] for row in loot_rows if row["kind"] in ("credential", "hash", "key")
    }
    if credential_kinds:
        signals.append(
            {
                "code": "credential_material",
                "severity": "HIGH",
                "detail": f"{len(credential_kinds)} credential material kind(s) labelled",
            }
        )
    if env["secret_key_count"]:
        signals.append(
            {
                "code": "secret_env",
                "severity": "HIGH",
                "detail": (
                    f"{env['secret_key_count']} environment variable name(s) matched "
                    "secret markers (values not supplied)"
                ),
            }
        )
    if persistence:
        signals.append(
            {
                "code": "persistence_observed",
                "severity": "MEDIUM",
                "detail": f"{persistence} persistence location(s) matched",
            }
        )
    if process["parsed"] and not process["endpoint_agent_observed"] and platform:
        signals.append(
            {
                "code": "edr_not_observed",
                "severity": "LOW",
                "detail": "no known endpoint-agent process name matched the list",
            }
        )
    signals.sort(key=lambda row: (row["code"], row["detail"]))
    return signals


def _build_findings(
    env: dict[str, Any], loot_rows: list[dict[str, Any]], signals: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    for row in loot_rows:
        counts[row["kind"]] = counts.get(row["kind"], 0) + 1
    labels = {
        "credential": "Credential material observed in a session",
        "hash": "Credential hash observed in a session",
        "key": "Key material observed in a session",
        "token": "Access token observed in a session",  # nosec B105 - text label
    }
    for kind in ("credential", "hash", "key", "token"):
        if not counts.get(kind):
            continue
        findings.append(
            {
                "kind": f"loot_{kind}",
                "severity": "HIGH",
                "name": labels[kind],
                "cwe": "CWE-522",
                "reference": "post-exploit-session-recon",
                "detail": f"{counts[kind]} labelled row(s); values were not supplied",
            }
        )
    for signal in signals:
        code = signal["code"]
        if code not in CWE_BY_SIGNAL:
            continue
        names = {
            "secret_env": (
                "Secrets exposed through environment variables"  # nosec B105 - label
            ),
            "persistence_observed": "Persistence locations observed on the host",
            "edr_not_observed": "No known endpoint agent observed in the process list",
        }
        findings.append(
            {
                "kind": code,
                "severity": signal["severity"],
                "name": names.get(code, code),
                "cwe": CWE_BY_SIGNAL[code],
                "reference": "post-exploit-session-recon",
                "detail": signal["detail"],
            }
        )
    findings.sort(key=lambda row: (row["name"], row["kind"]))
    return findings


def _build_timeline(
    identity: dict[str, Any],
    system: dict[str, str],
    network: dict[str, Any],
    loot_rows: list[dict[str, Any]],
    signals: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    if identity["kind"] != "unknown":
        label = (
            f"{identity['domain']}\\{identity['user']}"
            if identity["domain"]
            else identity["user"]
        )
        events.append(
            {
                "at": "",
                "kind": "identity",
                "summary": f"session identity: {label} ({identity['kind']})",
            }
        )
    if system["hostname"] or system["os"]:
        events.append(
            {
                "at": "",
                "kind": "system",
                "summary": (
                    f"host facts: {system['hostname'] or 'unknown host'}"
                    f" / {system['os'] or 'unknown OS'}"
                ),
            }
        )
    if network["addresses"] or network["peers"]:
        events.append(
            {
                "at": "",
                "kind": "network",
                "summary": (
                    f"network: {len(network['addresses'])} address(es), "
                    f"{network['peer_count']} peer(s)"
                ),
            }
        )
    for row in loot_rows:
        parts = [f"loot: {row['kind']}"]
        if row["secret_kind"]:
            parts.append(f"({row['secret_kind']})")
        if row["host"]:
            parts.append(f"on {row['host']}")
        if row["user"]:
            parts.append(f"for {row['user']}")
        events.append(
            {"at": row["at"], "kind": "loot", "summary": " ".join(parts)[:300]}
        )
    for signal in signals:
        events.append(
            {
                "at": "",
                "kind": "signal",
                "summary": f"{signal['code']}: {signal['detail']}"[:300],
            }
        )
    ordered = sorted(
        enumerate(events),
        key=lambda item: (item[1]["at"] or "~", item[0]),
    )
    timeline: list[dict[str, Any]] = []
    for seq, (_, event) in enumerate(ordered[:MAX_TIMELINE]):
        timeline.append({"seq": seq, **event})
    return timeline


def analyze(
    sections: Any = None,
    loot: Any = None,
    *,
    host: str = "",
    platform: str = "",
) -> dict[str, Any]:
    """Normalize one post-exploit session into facts, loot labels + a timeline."""
    normalized = normalize_sections(sections)
    loot_rows, issues = normalize_loot(loot)
    if not normalized and not loot_rows:
        raise ValueError("at least one section or loot row is required")

    system = _parse_system(normalized, host)
    identity = _parse_identity(normalized)
    inferred = _infer_platform(normalized, platform, system["os"])
    network = _parse_network(normalized)
    process = _parse_processes(normalized)
    env = _parse_env(normalized)
    persistence = _persistence_count(normalized)
    signals = _build_signals(env, loot_rows, process, persistence, inferred)
    findings = _build_findings(env, loot_rows, signals)
    timeline = _build_timeline(identity, system, network, loot_rows, signals)

    by_kind = dict.fromkeys(LOOT_KINDS, 0)
    for row in loot_rows:
        by_kind[row["kind"]] += 1
    summary = {
        "sections": len(normalized),
        "platform": inferred,
        "privileged": identity["privileged"],
        "loot": len(loot_rows),
        "signals": len(signals),
        "findings": len(findings),
        "timeline": len(timeline),
        "addresses": len(network["addresses"]),
        "peers": network["peer_count"],
        "process_lines": process["lines"],
        "endpoint_agent_observed": process["endpoint_agent_observed"],
        "secret_env_keys": env["secret_key_count"],
        "persistence_hits": persistence,
        "executed": False,
        "sent": False,
    }
    return {
        "host": _text(host, 255),
        "platform": inferred,
        "identity": identity,
        "system": system,
        "network": network,
        "processes": process,
        "env": env,
        "loot": {"items": loot_rows, "count": len(loot_rows), "by_kind": by_kind},
        "signals": signals,
        "timeline": timeline,
        "findings": findings,
        "issues": issues,
        "summary": summary,
        "read_only": True,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger post-exploit exposure findings on the labeled host (scope-checked)."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in result.get("findings") or []:
        name = _text(finding.get("name"), 200) or "session recon finding"
        if name in seen:
            continue
        seen.add(name)
        severity = finding.get("severity")
        rows.append(
            {
                "host": host,
                "name": name,
                "severity": (severity if severity in VALID_SEVERITIES else "LOW"),
                "cwe": _text(finding.get("cwe"), 40),
                "module": "session-recon",
                "reference": _text(finding.get("reference"), 200),
                "detail": _text(finding.get("detail"), 400),
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned session recon for sandbox mode and CI."""
    result = analyze(
        {
            "sysinfo": (
                "Computer        : WIN-WEB01\n"
                "OS              : Windows Server 2019 (10.0 Build 17763).\n"
                "Arch            : x64\n"
                "Domain          : LAB.LOCAL\n"
                "Meterpreter     : x64/windows\n"
            ),
            "getuid": "Server username: NT AUTHORITY\\SYSTEM\n",
            "env": "PATH=C:\\Windows\\system32\nAPI_TOKEN=not-supplied\n",
            "ipconfig": "IPv4 Address. . . : 10.10.10.25\n",
            "arp": "10.10.10.1          00-11-22-33-44-55     dynamic\n",
            "tasklist": "MsMpEng.exe 1234 Services 0 12,345 K\n",
            "persistence": "schtasks /query /fo LIST\n",
        },
        loot=[
            {
                "kind": "credential",
                "user": "svc-backup",
                "host": "10.10.10.25",
                "secret_kind": "password",  # nosec B105 - kind label
                "at": "2024-01-01T10:00:00Z",
            },
            {
                "kind": "hash",
                "user": "svc-backup",
                "host": "10.10.10.25",
                "secret_kind": "ntlm",  # nosec B105 - kind label
                "at": "2024-01-01T10:01:00Z",
            },
        ],
        host="10.10.10.25",
        platform="windows",
    )
    result["sandbox"] = True
    return result


# ---- offline Markdown digest ------------------------------------------------
MAX_DIGEST_ROWS = 40
MAX_DIGEST_FIELD_CHARS = 120
MAX_REPORTED_ERRORS = 20
MAX_RECON_BYTES = 2 * 1024 * 1024
MAX_RECON_ROWS = 5000
RECON_DIGEST_FILENAME = "h4k-session-recon.md"
SEVERITY_ORDER = {name: index for index, name in enumerate(VALID_SEVERITIES)}
_RECON_MARKERS = (
    "identity",
    "system",
    "network",
    "processes",
    "env",
    "loot",
    "signals",
    "findings",
    "timeline",
    "summary",
    "host",
    "platform",
    "issues",
)


def _as_non_negative_int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0
    return max(number, 0)


def _as_bool(value: Any) -> bool:
    return value if isinstance(value, bool) else False


def _cell(value: Any, limit: int = MAX_DIGEST_FIELD_CHARS) -> str:
    """One Markdown table cell: whitespace collapsed, pipes/backticks tamed."""
    text = " ".join(str("" if value is None else value).split())
    return text.replace("|", "\\|").replace("`", "'")[:limit]


def _parse_recon_snapshot(
    value: Any, label: str = "recon", depth: int = 0
) -> Mapping[str, Any]:
    """Accept a saved recon result, raw JSON text, content envelope or None."""
    if depth > 4:
        raise ValueError(f"{label} content envelope is nested too deeply")
    if value is None:
        return {}
    if isinstance(value, str):
        try:
            size = len(value.encode("utf-8"))
        except (AttributeError, UnicodeError):
            raise ValueError(f"{label} is not valid text") from None
        if size > MAX_RECON_BYTES:
            raise ValueError(f"{label} exceeds {MAX_RECON_BYTES} bytes")
        if not value.strip():
            return {}
        try:
            value = json.loads(value)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"{label} is not valid JSON") from exc

    if isinstance(value, Mapping):
        if "content" in value and not any(key in value for key in _RECON_MARKERS):
            inner = value["content"]
            if isinstance(inner, (str, Mapping)):
                return _parse_recon_snapshot(inner, label, depth + 1)
            raise ValueError(
                f"{label} must be a session recon result, JSON text or a "
                "content envelope"
            )
        try:
            encoded = json.dumps(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{label} is not valid JSON data") from exc
        if len(encoded.encode("utf-8")) > MAX_RECON_BYTES:
            raise ValueError(f"{label} exceeds {MAX_RECON_BYTES} bytes")
        return value
    raise ValueError(
        f"{label} must be a session recon result, JSON text or a content envelope"
    )


def _mapping_field(
    data: Mapping[str, Any], key: str, errors: list[str]
) -> Mapping[str, Any]:
    value = data.get(key)
    if value is None:
        return {}
    if isinstance(value, Mapping):
        return value
    errors.append(f"{key}: must be an object")
    return {}


def _list_field(data: Mapping[str, Any], key: str, errors: list[str]) -> list[Any]:
    value = data.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        errors.append(f"{key}: must be a list")
        return []
    if len(value) > MAX_RECON_ROWS:
        raise ValueError(f"{key} exceeds {MAX_RECON_ROWS} rows")
    return value


def _string_list(value: Any, limit: int = MAX_DIGEST_ROWS) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    out: list[str] = []
    for item in value:
        text = _text(item, MAX_DIGEST_FIELD_CHARS)
        if text and text not in out:
            out.append(text)
        if len(out) >= limit:
            break
    return sorted(out)


def _digest_loot(raw_loot: Any, errors: list[str]) -> list[dict[str, Any]]:
    if raw_loot is None:
        return []
    if isinstance(raw_loot, Mapping):
        rows = raw_loot.get("items")
        if rows is None:
            rows = []
    elif isinstance(raw_loot, list):
        rows = raw_loot
    else:
        errors.append("loot: must be an object with items or a list")
        return []
    if not isinstance(rows, list):
        errors.append("loot.items: must be a list")
        return []
    if len(rows) > MAX_RECON_ROWS:
        raise ValueError(f"loot exceeds {MAX_RECON_ROWS} rows")

    loot: list[dict[str, Any]] = []
    for index, raw in enumerate(rows):
        if not isinstance(raw, Mapping):
            errors.append(f"loot[{index}]: not an object")
            continue
        kind = _text(raw.get("kind"), 40).lower() or "note"
        if kind not in LOOT_KINDS:
            kind = "note"
        loot.append(
            {
                "kind": kind,
                "user": _text(raw.get("user"), 128),
                "host": _text(raw.get("host"), 255),
                "secret_kind": _text(raw.get("secret_kind"), 80),
                "source": _text(raw.get("source"), 120),
                "at": _text(raw.get("at"), 40),
                "masked": True,
            }
        )
    loot.sort(
        key=lambda row: (
            row["at"],
            row["kind"],
            row["user"],
            row["host"],
            row["secret_kind"],
            row["source"],
        )
    )
    return loot


def _digest_signals(raw_rows: list[Any], errors: list[str]) -> list[dict[str, Any]]:
    signals: list[dict[str, Any]] = []
    for index, raw in enumerate(raw_rows):
        if not isinstance(raw, Mapping):
            errors.append(f"signals[{index}]: not an object")
            continue
        code = _text(raw.get("code"), 80)
        if not code:
            errors.append(f"signals[{index}]: code is required")
            continue
        severity = _text(raw.get("severity"), 20).upper()
        if severity not in VALID_SEVERITIES:
            severity = "INFO"
        signals.append(
            {
                "code": code,
                "severity": severity,
                "detail": _text(raw.get("detail"), 300),
            }
        )
    signals.sort(
        key=lambda row: (
            SEVERITY_ORDER.get(row["severity"], 99),
            row["code"],
            row["detail"],
        )
    )
    return signals


def _digest_findings(raw_rows: list[Any], errors: list[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for index, raw in enumerate(raw_rows):
        if not isinstance(raw, Mapping):
            errors.append(f"findings[{index}]: not an object")
            continue
        kind = _text(raw.get("kind"), 80)
        name = _text(raw.get("name"), 200)
        if not kind and not name:
            errors.append(f"findings[{index}]: kind or name is required")
            continue
        kind = kind or "session-recon"
        name = name or kind
        severity = _text(raw.get("severity"), 20).upper()
        if severity not in VALID_SEVERITIES:
            severity = "INFO"
        findings.append(
            {
                "kind": kind,
                "severity": severity,
                "name": name,
                "cwe": _text(raw.get("cwe"), 40),
                "reference": _text(raw.get("reference"), 200),
                "detail": _text(raw.get("detail"), 300),
            }
        )
    findings.sort(
        key=lambda row: (
            SEVERITY_ORDER.get(row["severity"], 99),
            row["name"].lower(),
            row["kind"].lower(),
            row["detail"],
        )
    )
    return findings


def _digest_timeline(raw_rows: list[Any], errors: list[str]) -> list[dict[str, Any]]:
    timeline: list[dict[str, Any]] = []
    for index, raw in enumerate(raw_rows):
        if not isinstance(raw, Mapping):
            errors.append(f"timeline[{index}]: not an object")
            continue
        summary = _text(raw.get("summary"), 300)
        if not summary:
            errors.append(f"timeline[{index}]: summary is required")
            continue
        seq = raw.get("seq", index)
        if isinstance(seq, bool) or not isinstance(seq, int):
            seq = index
        timeline.append(
            {
                "seq": max(seq, 0),
                "at": _text(raw.get("at"), 40),
                "kind": _text(raw.get("kind"), 40),
                "summary": summary,
            }
        )
    timeline.sort(key=lambda row: (row["seq"], row["at"], row["kind"], row["summary"]))
    return timeline


def _digest_issues(data: Mapping[str, Any]) -> list[dict[str, str]]:
    raw_issues = data.get("issues")
    if not isinstance(raw_issues, (list, tuple)):
        return []
    issues: list[dict[str, str]] = []
    for raw in raw_issues[:MAX_RECON_ROWS]:
        if isinstance(raw, Mapping):
            code = _text(raw.get("code"), 80)
            detail = _text(raw.get("detail"), MAX_DIGEST_FIELD_CHARS)
            if not code and not detail:
                continue
            issues.append({"code": code, "detail": detail})
        elif isinstance(raw, str) and raw.strip():
            issues.append({"code": "", "detail": _text(raw, MAX_DIGEST_FIELD_CHARS)})
        if len(issues) >= MAX_RECON_ROWS:
            break
    return issues


def _digest_notable(value: Any) -> list[dict[str, str]]:
    if not isinstance(value, (list, tuple)):
        return []
    rows: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw in value[:MAX_RECON_ROWS]:
        if not isinstance(raw, Mapping):
            continue
        name = _text(raw.get("name"), 80).lower()
        klass = _text(raw.get("class"), 40).lower()
        if not name:
            continue
        key = (name, klass)
        if key in seen:
            continue
        seen.add(key)
        rows.append({"name": name, "class": klass})
        if len(rows) >= MAX_DIGEST_ROWS:
            break
    rows.sort(key=lambda row: (row["name"], row["class"]))
    return rows


def build_digest(recon_result: Any, *, label: str = "") -> dict[str, Any]:
    """Summarize an offline session recon result for a Markdown handoff.

    Accepts a saved ``POST /api/source/session-recon`` result, raw JSON text,
    a content envelope or ``None``. Only whitelisted fields leave this
    function: loot values/passwords/secrets/tokens/hashes and any stray
    credential fields are dropped, environment variables appear by name only
    and every loot row is marked masked. Rows are sorted deterministically,
    rendered tables are capped at ``MAX_DIGEST_ROWS`` and malformed rows are
    counted/reported rather than fatal. Pure: no session, process, file,
    socket, clock, model or secret values.
    """
    data = _parse_recon_snapshot(recon_result)
    errors: list[str] = []
    loot_all = _digest_loot(data.get("loot"), errors)
    signals_all = _digest_signals(_list_field(data, "signals", errors), errors)
    findings_all = _digest_findings(_list_field(data, "findings", errors), errors)
    timeline_all = _digest_timeline(_list_field(data, "timeline", errors), errors)
    issues_all = _digest_issues(data)

    identity_in = _mapping_field(data, "identity", errors)
    uid = identity_in.get("uid")
    if isinstance(uid, bool) or not isinstance(uid, int):
        uid = None
    identity = {
        "user": _text(identity_in.get("user"), 128),
        "domain": _text(identity_in.get("domain"), 128),
        "uid": uid,
        "kind": _text(identity_in.get("kind"), 20).lower() or "unknown",
        "privileged": _as_bool(identity_in.get("privileged")),
    }

    system_in = _mapping_field(data, "system", errors)
    system = {
        "hostname": _text(system_in.get("hostname"), 255),
        "os": _text(system_in.get("os"), 200),
        "os_version": _text(system_in.get("os_version"), 120),
        "arch": _text(system_in.get("arch"), 60),
        "domain": _text(system_in.get("domain"), 200),
        "kernel": _text(system_in.get("kernel"), 120),
    }

    network_in = _mapping_field(data, "network", errors)
    addresses_all = _string_list(network_in.get("addresses"), limit=MAX_RECON_ROWS)
    peers_all = _string_list(network_in.get("peers"), limit=MAX_RECON_ROWS)
    network = {
        "addresses": addresses_all[:MAX_DIGEST_ROWS],
        "addresses_count": len(addresses_all),
        "addresses_truncated": len(addresses_all) > MAX_DIGEST_ROWS,
        "peers": peers_all[:MAX_DIGEST_ROWS],
        "peers_count": len(peers_all),
        "peers_truncated": len(peers_all) > MAX_DIGEST_ROWS,
        "peer_count": len(peers_all),
        "route_lines": _as_non_negative_int(network_in.get("route_lines")),
    }

    processes_in = _mapping_field(data, "processes", errors)
    processes = {
        "lines": _as_non_negative_int(processes_in.get("lines")),
        "endpoint_agent_observed": _as_bool(
            processes_in.get("endpoint_agent_observed")
        ),
        "notable": _digest_notable(processes_in.get("notable")),
        "parsed": _as_bool(processes_in.get("parsed")),
    }

    env_in = _mapping_field(data, "env", errors)
    secret_keys_all = _string_list(env_in.get("secret_keys"), limit=MAX_RECON_ROWS)
    env = {
        "count": _as_non_negative_int(env_in.get("count")),
        "secret_keys": secret_keys_all[:MAX_DIGEST_ROWS],
        "secret_keys_count": len(secret_keys_all),
        "secret_keys_truncated": len(secret_keys_all) > MAX_DIGEST_ROWS,
        "secret_key_count": len(secret_keys_all),
    }

    summary_in = data.get("summary")
    if not isinstance(summary_in, Mapping):
        summary_in = {}
    platform = _text(data.get("platform"), 20).lower()
    if not platform:
        platform = _text(summary_in.get("platform"), 20).lower() or "unknown"
    summary = {
        "sections": _as_non_negative_int(summary_in.get("sections")),
        "platform": platform,
        "privileged": identity["privileged"],
        "loot": len(loot_all),
        "signals": len(signals_all),
        "findings": len(findings_all),
        "timeline": len(timeline_all),
        "addresses": len(addresses_all),
        "peers": len(peers_all),
        "process_lines": processes["lines"],
        "endpoint_agent_observed": processes["endpoint_agent_observed"],
        "secret_env_keys": len(secret_keys_all),
        "persistence_hits": _as_non_negative_int(summary_in.get("persistence_hits")),
        "executed": False,
        "sent": False,
    }

    by_kind = dict.fromkeys(LOOT_KINDS, 0)
    for row in loot_all:
        by_kind[row["kind"]] += 1

    def _cap(rows: list[dict[str, Any]]) -> dict[str, Any]:
        returned = min(len(rows), MAX_DIGEST_ROWS)
        return {
            "count": len(rows),
            "rows": rows[:returned],
            "returned": returned,
            "truncated": len(rows) > returned,
        }

    loot = _cap(loot_all)
    loot["by_kind"] = by_kind
    signals = _cap(signals_all)
    findings = _cap(findings_all)
    timeline = _cap(timeline_all)

    return {
        "label": str(label or ""),
        "host": _text(data.get("host"), 255),
        "platform": platform,
        "identity": identity,
        "system": system,
        "network": network,
        "processes": processes,
        "env": env,
        "loot": loot,
        "signals": signals,
        "findings": findings,
        "timeline": timeline,
        "summary": summary,
        "issue_count": len(issues_all),
        "issues": issues_all[:MAX_REPORTED_ERRORS],
        "issues_truncated": len(issues_all) > MAX_REPORTED_ERRORS,
        "skipped_rows": len(errors),
        "errors": errors[:MAX_REPORTED_ERRORS],
        "errors_truncated": len(errors) > MAX_REPORTED_ERRORS,
        "read_only": True,
    }


def render_digest(report: Mapping[str, Any]) -> str:
    """Render a ``build_digest`` report as a bounded Markdown handoff."""
    label = str(report.get("label") or "")
    host = str(report.get("host") or "")
    platform = str(report.get("platform") or "unknown")
    summary = report.get("summary")
    if not isinstance(summary, Mapping):
        summary = {}
    identity = report.get("identity")
    if not isinstance(identity, Mapping):
        identity = {}
    system = report.get("system")
    if not isinstance(system, Mapping):
        system = {}
    network = report.get("network")
    if not isinstance(network, Mapping):
        network = {}
    processes = report.get("processes")
    if not isinstance(processes, Mapping):
        processes = {}
    env = report.get("env")
    if not isinstance(env, Mapping):
        env = {}

    title = "# Session recon digest"
    if label:
        title += f" — {_cell(label)}"
    lines = [title, ""]
    if label:
        lines.append(f"- Label: `{_cell(label)}`")
    if host:
        lines.append(f"- Host: `{_cell(host)}`")
    lines += [
        f"- Platform: {_cell(platform, 20)}",
        "- Summary: "
        + f"sections {_as_non_negative_int(summary.get('sections'))}, "
        + f"loot {_as_non_negative_int(summary.get('loot'))}, "
        + f"signals {_as_non_negative_int(summary.get('signals'))}, "
        + f"findings {_as_non_negative_int(summary.get('findings'))}, "
        + f"timeline {_as_non_negative_int(summary.get('timeline'))}, "
        + f"addresses {_as_non_negative_int(summary.get('addresses'))}, "
        + f"peers {_as_non_negative_int(summary.get('peers'))}, "
        + f"secret env keys {_as_non_negative_int(summary.get('secret_env_keys'))}, "
        + f"persistence hits {_as_non_negative_int(summary.get('persistence_hits'))}",
        "- Read-only: operator-supplied session output only — no session, "
        "process, file, socket, clock, model or secret values",
        "",
        "## Identity",
        "",
    ]
    user = _cell(identity.get("user")) or "unknown"
    domain = _cell(identity.get("domain"))
    display_user = f"{domain}\\{user}" if domain else user
    uid = identity.get("uid")
    lines += [
        f"- User: {display_user}",
        f"- Kind: {_cell(identity.get('kind')) or 'unknown'}",
        f"- Privileged: {'yes' if _as_bool(identity.get('privileged')) else 'no'}",
    ]
    if isinstance(uid, int) and not isinstance(uid, bool):
        lines.append(f"- UID: {uid}")

    lines += ["", "## System facts", ""]
    system_labels = (
        ("hostname", "Hostname"),
        ("os", "OS"),
        ("os_version", "OS version"),
        ("arch", "Arch"),
        ("domain", "Domain"),
        ("kernel", "Kernel"),
    )
    for key, label_text in system_labels:
        value = _cell(system.get(key))
        if value:
            lines.append(f"- {label_text}: {value}")
    if len(lines) and lines[-1] == "":
        lines.append("- No system facts recorded.")

    lines += ["", "## Network", ""]
    addresses = network.get("addresses")
    peers = network.get("peers")
    address_text = (
        ", ".join(_cell(item, 80) for item in addresses[:MAX_DIGEST_ROWS])
        if isinstance(addresses, (list, tuple))
        else ""
    )
    peer_text = (
        ", ".join(_cell(item, 80) for item in peers[:MAX_DIGEST_ROWS])
        if isinstance(peers, (list, tuple))
        else ""
    )
    address_count = _as_non_negative_int(
        network.get(
            "addresses_count",
            len(addresses) if isinstance(addresses, (list, tuple)) else 0,
        )
    )
    peer_count = _as_non_negative_int(
        network.get(
            "peers_count",
            len(peers) if isinstance(peers, (list, tuple)) else 0,
        )
    )
    lines.append(f"- Addresses ({address_count}): {address_text or 'none'}")
    if _as_bool(network.get("addresses_truncated")):
        lines.append(f"- … more addresses omitted (showing {MAX_DIGEST_ROWS})")
    lines.append(f"- Peers ({peer_count}): {peer_text or 'none'}")
    if _as_bool(network.get("peers_truncated")):
        lines.append(f"- … more peers omitted (showing {MAX_DIGEST_ROWS})")
    lines.append(f"- Route lines: {_as_non_negative_int(network.get('route_lines'))}")

    lines += ["", "## Processes", ""]
    notable = processes.get("notable")
    notable_rows = notable if isinstance(notable, (list, tuple)) else []
    notable_text = ", ".join(
        _cell(
            (
                f"{row.get('name', '')} ({row.get('class', '')})"
                if isinstance(row, Mapping)
                else row
            ),
            80,
        )
        for row in notable_rows[:MAX_DIGEST_ROWS]
    )
    lines += [
        f"- Process lines: {_as_non_negative_int(processes.get('lines'))}",
        "- Endpoint agent observed: "
        + ("yes" if _as_bool(processes.get("endpoint_agent_observed")) else "no"),
        f"- Notable endpoint signals: {notable_text or 'none'}",
    ]

    lines += ["", "## Environment", ""]
    secret_keys = env.get("secret_keys")
    secret_key_text = (
        ", ".join(_cell(item, 80) for item in secret_keys[:MAX_DIGEST_ROWS])
        if isinstance(secret_keys, (list, tuple))
        else ""
    )
    secret_key_count = _as_non_negative_int(
        env.get(
            "secret_key_count",
            len(secret_keys) if isinstance(secret_keys, (list, tuple)) else 0,
        )
    )
    lines += [
        f"- Variable names seen: {_as_non_negative_int(env.get('count'))}",
        "- Secret-marker variable names (values never supplied): "
        + f"{secret_key_count}",
    ]
    if secret_key_text:
        lines.append(f"- Names: {secret_key_text}")
    if _as_bool(env.get("secret_keys_truncated")):
        lines.append(
            f"- … more secret-marker names omitted (showing {MAX_DIGEST_ROWS})"
        )

    def _section_rows(
        key: str, title_text: str, empty_text: str, headers: tuple[str, ...]
    ) -> None:
        section = report.get(key)
        if not isinstance(section, Mapping):
            section = {}
        rows = section.get("rows")
        if not isinstance(rows, list):
            rows = []
        count = _as_non_negative_int(section.get("count", len(rows)))
        returned = _as_non_negative_int(section.get("returned", len(rows)))
        lines.extend(["", f"## {title_text} ({count})", ""])
        if not rows:
            lines.append(empty_text)
            return
        lines.append("| " + " | ".join(headers) + " |")
        lines.append("| " + " | ".join("---" for _ in headers) + " |")
        for row in rows[:MAX_DIGEST_ROWS]:
            if not isinstance(row, Mapping):
                continue
            if key == "loot":
                cells = [
                    _cell(row.get("kind")),
                    _cell(row.get("user")),
                    _cell(row.get("host")),
                    _cell(row.get("secret_kind")),
                    _cell(row.get("source")),
                    _cell(row.get("at")),
                    "yes" if row.get("masked", True) else "no",
                ]
            elif key == "signals":
                cells = [
                    _cell(row.get("severity")),
                    _cell(row.get("code")),
                    _cell(row.get("detail")),
                ]
            elif key == "findings":
                cells = [
                    _cell(row.get("severity")),
                    _cell(row.get("kind")),
                    _cell(row.get("name")),
                    _cell(row.get("cwe")),
                    _cell(row.get("reference")),
                    _cell(row.get("detail")),
                ]
            else:
                cells = [
                    _cell(row.get("seq")),
                    _cell(row.get("at")),
                    _cell(row.get("kind")),
                    _cell(row.get("summary")),
                ]
            lines.append("| " + " | ".join(cells) + " |")
        if count > returned:
            lines.append(f"- … {count - returned} more row(s) omitted")

    by_kind = {}
    loot_section = report.get("loot")
    if isinstance(loot_section, Mapping) and isinstance(
        loot_section.get("by_kind"), Mapping
    ):
        by_kind = loot_section["by_kind"]
    if by_kind:
        kinds = ", ".join(
            f"{name} {_as_non_negative_int(by_kind.get(name, 0))}"
            for name in LOOT_KINDS
        )
        lines += ["", f"- Loot kinds: {kinds}"]

    _section_rows(
        "loot",
        "Masked loot labels",
        "No loot labels recorded.",
        ("Kind", "User", "Host", "Secret kind", "Source", "At", "Masked"),
    )
    _section_rows(
        "signals",
        "Signals",
        "No signals recorded.",
        ("Severity", "Code", "Detail"),
    )
    _section_rows(
        "findings",
        "Findings",
        "No findings recorded.",
        ("Severity", "Kind", "Name", "CWE", "Reference", "Detail"),
    )
    _section_rows(
        "timeline",
        "Timeline",
        "No timeline events recorded.",
        ("Seq", "At", "Kind", "Summary"),
    )

    issue_count = _as_non_negative_int(report.get("issue_count"))
    if issue_count:
        lines += ["", f"## Issues ({issue_count})", ""]
        issues = report.get("issues") or []
        for issue in issues[:MAX_REPORTED_ERRORS]:
            if isinstance(issue, Mapping):
                code = _cell(issue.get("code"))
                detail = _cell(issue.get("detail"))
                lines.append(
                    f"- {code}: {detail}" if code and detail else f"- {code or detail}"
                )
        if report.get("issues_truncated"):
            lines.append(f"- … {issue_count - MAX_REPORTED_ERRORS} more omitted")
    skipped = _as_non_negative_int(report.get("skipped_rows"))
    if skipped:
        lines += ["", f"## Skipped rows ({skipped})", ""]
        errors = report.get("errors") or []
        for error in errors[:MAX_REPORTED_ERRORS]:
            lines.append(f"- {_cell(error)}")
        if report.get("errors_truncated"):
            lines.append(f"- … {skipped - MAX_REPORTED_ERRORS} more omitted")

    lines += [
        "",
        "_Read-only digest of an offline session recon — no session, process, "
        "file, socket, clock, model or secret values._",
    ]
    return "\n".join(lines) + "\n"
