"""Offline lab traffic kit: WireGuard mesh, shaping, sinkhole and flow scrub.

Backlog #87 keeps the planning half of the lab traffic kit deterministic and
offline. Given operator-supplied peers, shaping profiles, malicious domains and
flow records it:

* renders a full-mesh WireGuard testbed config per peer (private keys are a
  placeholder for the host to generate, never produced here);
* turns slow/lossy profiles into ``tc netem`` command lines without running
  them;
* renders hosts and dnsmasq sinkhole entries for malicious lab domains;
* strips payload bytes from supplied flows, keeping metadata plus a payload
  length and SHA-256 for correlation.

Nothing here opens a socket, reads the wall clock, writes a file or executes a
command. Sandbox mode returns a canned plan. Ledger entries cover lab-escape
risks in the supplied plan (public WireGuard endpoints, public sinkhole
addresses and flows that stay entirely on public addresses).
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Any

from services import wire

LIMITATIONS = (
    "Offline lab traffic planning aid only: peers, profiles, domains and flows "
    "are supplied by the operator and the result is a deterministic what-if "
    "plan. No WireGuard interface is created, no tc rule is applied, no DNS "
    "answer is served, no file is written, no packet is captured or replayed "
    "and no network or wall clock is touched. Private keys are placeholders "
    "for the host to generate; only operator-supplied public keys are echoed. "
    "Scrubbed flows keep metadata and a payload digest, never payload bytes. "
    "Ledger entries flag lab-escape risks seen in the supplied plan."
)

MAX_PEERS = 32
MAX_SHAPERS = 16
MAX_DOMAINS = 200
MAX_FLOWS = 500
MAX_PAYLOAD_BYTES = 1_048_576
DEFAULT_LISTEN_PORT = 51820
DEFAULT_SINKHOLE_IP = "0.0.0.0"
DEFAULT_KEEPALIVE = 25
DEFAULT_INTERFACE = "eth0"

_INTERFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
_DOMAIN_RE = re.compile(
    r"^(?:\*\.)?(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
_NUMBER_RE = re.compile(r"^-?\d+(?:\.\d+)?$")


def _text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _number(
    value: Any, field: str, default: float, minimum: float, maximum: float
) -> float:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        raise ValueError(f"{field} must be a number")
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be a number") from exc
    if number < minimum or number > maximum:
        raise ValueError(f"{field} must be between {minimum:g} and {maximum:g}")
    return number


def _whole(value: Any, field: str, default: int, minimum: int, maximum: int) -> int:
    number = _number(value, field, float(default), float(minimum), float(maximum))
    if not number.is_integer():
        raise ValueError(f"{field} must be an integer")
    return int(number)


def _optional_port(value: Any, field: str) -> int | None:
    if value is None or value == "":
        return None
    return _whole(value, field, 0, 0, 65535)


def _as_list(value: Any, field: str) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    if isinstance(value, (list, tuple, set)):
        return list(value)
    raise ValueError(f"{field} must be a list or comma-separated string")


def _trim(number: float) -> str:
    return str(int(number)) if float(number).is_integer() else f"{number:g}"


def _endpoint_host(endpoint: str) -> str:
    if not endpoint:
        return ""
    return wire.parse_target(endpoint, default_port=0).host


def _public_address(address: str) -> bool:
    try:
        ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    return not wire.is_lab_address(address)


def normalize_wireguard(raw: Any) -> dict[str, Any]:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("wireguard must be an object")
    listen_port = _whole(
        raw.get("listen_port"),
        "wireguard.listen_port",
        DEFAULT_LISTEN_PORT,
        1,
        65535,
    )
    raw_peers = raw.get("peers") or []
    if not isinstance(raw_peers, list):
        raise ValueError("wireguard.peers must be a list")
    if len(raw_peers) > MAX_PEERS:
        raise ValueError(f"at most {MAX_PEERS} wireguard peers are accepted")
    peers: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(raw_peers):
        if not isinstance(item, dict):
            raise ValueError(f"wireguard.peers[{index}] must be an object")
        name = _text(item.get("name") or f"peer-{index + 1}", 80)
        if name in seen:
            raise ValueError(f"duplicate wireguard peer {name!r}")
        seen.add(name)
        allowed: list[str] = []
        for entry in _as_list(
            item.get("allowed_ips"), f"wireguard.peers[{index}].allowed_ips"
        ):
            for part in _text(entry, 500).split(","):
                if part.strip() and part.strip() not in allowed:
                    allowed.append(part.strip()[:120])
        if not allowed:
            allowed = [f"10.66.0.{index + 1}/32"]
        peers.append(
            {
                "name": name,
                "public_key": _text(item.get("public_key"), 128),
                "endpoint": _text(item.get("endpoint"), 255),
                "allowed_ips": allowed,
                "keepalive": _whole(
                    item.get("keepalive"),
                    f"wireguard.peers[{index}].keepalive",
                    DEFAULT_KEEPALIVE,
                    0,
                    65535,
                ),
            }
        )
    return {"listen_port": listen_port, "peers": peers}


def _wireguard_plan(raw: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    plan = normalize_wireguard(raw)
    peers = plan["peers"]
    issues: list[dict[str, Any]] = []
    configs: list[dict[str, Any]] = []
    for peer in peers:
        lines = [
            f"# {peer['name']}",
            "[Interface]",
            "PrivateKey = <GENERATE_ON_HOST>",
            f"Address = {peer['allowed_ips'][0]}",
            f"ListenPort = {plan['listen_port']}",
        ]
        for other in peers:
            if other["name"] == peer["name"]:
                continue
            lines.extend(
                [
                    "",
                    f"# peer {other['name']}",
                    "[Peer]",
                    "PublicKey = " + (other["public_key"] or "<GENERATE_ON_HOST>"),
                ]
            )
            if other["endpoint"]:
                lines.append(f"Endpoint = {other['endpoint']}")
            lines.append(f"AllowedIPs = {', '.join(other['allowed_ips'])}")
            lines.append(f"PersistentKeepalive = {other['keepalive']}")
        configs.append({"peer": peer["name"], "config": "\n".join(lines)})
        host = _endpoint_host(peer["endpoint"])
        if host and _public_address(host):
            issues.append(
                {
                    "code": "public_endpoint",
                    "ref": peer["name"],
                    "severity": "MEDIUM",
                    "detail": f"WireGuard endpoint {host} is a public address",
                }
            )
    return (
        {
            "listen_port": plan["listen_port"],
            "peers": peers,
            "configs": configs,
        },
        issues,
    )


def normalize_shapers(raw: Any) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("shapers must be a list")
    if len(raw) > MAX_SHAPERS:
        raise ValueError(f"at most {MAX_SHAPERS} shapers are accepted")
    shapers: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(f"shapers[{index}] must be an object")
        name = _text(item.get("name") or f"shaper-{index + 1}", 80)
        if name in seen:
            raise ValueError(f"duplicate shaper {name!r}")
        seen.add(name)
        interface = _text(item.get("interface") or DEFAULT_INTERFACE, 15)
        if not _INTERFACE_RE.match(interface):
            raise ValueError(f"shapers[{index}].interface is not a valid ifname")
        rate = item.get("rate_mbit")
        shapers.append(
            {
                "name": name,
                "interface": interface,
                "delay_ms": _whole(
                    item.get("delay_ms"), f"shapers[{index}].delay_ms", 0, 0, 60000
                ),
                "jitter_ms": _whole(
                    item.get("jitter_ms"), f"shapers[{index}].jitter_ms", 0, 0, 60000
                ),
                "loss_pct": _number(
                    item.get("loss_pct"), f"shapers[{index}].loss_pct", 0, 0, 100
                ),
                "duplicate_pct": _number(
                    item.get("duplicate_pct"),
                    f"shapers[{index}].duplicate_pct",
                    0,
                    0,
                    100,
                ),
                "corrupt_pct": _number(
                    item.get("corrupt_pct"),
                    f"shapers[{index}].corrupt_pct",
                    0,
                    0,
                    100,
                ),
                "rate_mbit": (
                    None
                    if rate in (None, "")
                    else _number(rate, f"shapers[{index}].rate_mbit", 0, 0.001, 100000)
                ),
            }
        )
    return shapers


def _shaper_command(shaper: dict[str, Any]) -> str:
    parts = [
        "tc",
        "qdisc",
        "replace",
        "dev",
        shaper["interface"],
        "root",
        "netem",
    ]
    if shaper["delay_ms"] or shaper["jitter_ms"]:
        parts.append(f"delay {shaper['delay_ms']}ms")
        if shaper["jitter_ms"]:
            parts.append(f"{shaper['jitter_ms']}ms")
    for field, label in (
        ("loss_pct", "loss"),
        ("duplicate_pct", "duplicate"),
        ("corrupt_pct", "corrupt"),
    ):
        if shaper[field]:
            parts.append(f"{label} {_trim(shaper[field])}%")
    if shaper["rate_mbit"]:
        parts.append(f"rate {_trim(shaper['rate_mbit'])}mbit")
    return " ".join(parts)


def _shaper_plan(raw: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    shapers = normalize_shapers(raw)
    rows = [
        {
            "name": shaper["name"],
            "interface": shaper["interface"],
            "command": _shaper_command(shaper),
            "expected": {
                "delay_ms": shaper["delay_ms"],
                "jitter_ms": shaper["jitter_ms"],
                "loss_pct": shaper["loss_pct"],
                "duplicate_pct": shaper["duplicate_pct"],
                "corrupt_pct": shaper["corrupt_pct"],
                "rate_mbit": shaper["rate_mbit"],
            },
        }
        for shaper in shapers
    ]
    return {"profiles": rows, "commands": [row["command"] for row in rows]}, []


def _normalize_domain(value: Any, field: str) -> str:
    domain = _text(value, 253).lower().rstrip(".")
    if not domain:
        raise ValueError(f"{field} must not be empty")
    if not _DOMAIN_RE.match(domain):
        raise ValueError(f"{field} is not a valid domain: {domain!r}")
    return domain


def normalize_sinkhole(raw: Any) -> dict[str, Any]:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("sinkhole must be an object")
    address = _text(raw.get("ip") or DEFAULT_SINKHOLE_IP, 64)
    try:
        ipaddress.ip_address(address)
    except ValueError as exc:
        raise ValueError(f"sinkhole.ip is not a valid address: {address!r}") from exc
    raw_domains = _as_list(raw.get("domains"), "sinkhole.domains")
    if len(raw_domains) > MAX_DOMAINS:
        raise ValueError(f"at most {MAX_DOMAINS} sinkhole domains are accepted")
    domains: list[str] = []
    for index, value in enumerate(raw_domains):
        domain = _normalize_domain(value, f"sinkhole.domains[{index}]")
        if domain not in domains:
            domains.append(domain)
    return {"ip": address, "domains": domains}


def _sinkhole_plan(raw: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    plan = normalize_sinkhole(raw)
    issues: list[dict[str, Any]] = []
    if plan["domains"] and _public_address(plan["ip"]):
        issues.append(
            {
                "code": "public_sinkhole",
                "ref": plan["ip"],
                "severity": "MEDIUM",
                "detail": f"sinkhole address {plan['ip']} is public",
            }
        )
    hosts = [f"{plan['ip']} {domain.lstrip('*.')}" for domain in plan["domains"]]
    dnsmasq = [f"address=/{domain}/{plan['ip']}" for domain in plan["domains"]]
    wildcards = [domain for domain in plan["domains"] if domain.startswith("*.")]
    return (
        {
            "ip": plan["ip"],
            "domains": plan["domains"],
            "hosts": hosts,
            "dnsmasq": dnsmasq,
            "wildcards": wildcards,
        },
        issues,
    )


def _payload_bytes(item: dict[str, Any], index: int) -> bytes:
    raw_hex = item.get("payload_hex")
    if raw_hex not in (None, ""):
        text = "".join(str(raw_hex).split())
        try:
            payload = bytes.fromhex(text)
        except ValueError as exc:
            raise ValueError(f"flows[{index}].payload_hex is not valid hex") from exc
    elif item.get("payload") not in (None, ""):
        value = item["payload"]
        payload = value if isinstance(value, bytes) else str(value).encode("utf-8")
    else:
        payload = b""
    if len(payload) > MAX_PAYLOAD_BYTES:
        raise ValueError(f"flows[{index}] payload exceeds {MAX_PAYLOAD_BYTES} bytes")
    return payload


def normalize_flows(raw: Any) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("flows must be a list")
    if len(raw) > MAX_FLOWS:
        raise ValueError(f"at most {MAX_FLOWS} flows are accepted")
    flows: list[dict[str, Any]] = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(f"flows[{index}] must be an object")
        payload = _payload_bytes(item, index)
        flows.append(
            {
                "src": _text(item.get("src"), 255),
                "dst": _text(item.get("dst"), 255),
                "sport": _optional_port(item.get("sport"), f"flows[{index}].sport"),
                "dport": _optional_port(item.get("dport"), f"flows[{index}].dport"),
                "protocol": _text(item.get("protocol") or "ip", 32).lower(),
                "bytes": _whole(
                    item.get("bytes"), f"flows[{index}].bytes", 0, 0, 2**63 - 1
                ),
                "packets": _whole(
                    item.get("packets"), f"flows[{index}].packets", 0, 0, 2**63 - 1
                ),
                "payload": payload,
            }
        )
    return flows


def _scrubber_plan(raw: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if isinstance(raw, dict):
        flows = normalize_flows(raw.get("flows") or [])
    else:
        flows = normalize_flows(raw)
    issues: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []
    by_protocol: dict[str, dict[str, int]] = {}
    payload_flows = 0
    payload_bytes = 0
    for flow in flows:
        payload = flow["payload"]
        if payload:
            payload_flows += 1
            payload_bytes += len(payload)
        row = {
            "src": flow["src"],
            "dst": flow["dst"],
            "sport": flow["sport"],
            "dport": flow["dport"],
            "protocol": flow["protocol"],
            "bytes": flow["bytes"],
            "packets": flow["packets"],
            "payload_removed": bool(payload),
            "payload_bytes": len(payload),
            "payload_sha256": hashlib.sha256(payload).hexdigest() if payload else "",
        }
        rows.append(row)
        bucket = by_protocol.setdefault(
            flow["protocol"], {"flows": 0, "payload_flows": 0, "payload_bytes": 0}
        )
        bucket["flows"] += 1
        if payload:
            bucket["payload_flows"] += 1
            bucket["payload_bytes"] += len(payload)
        src_public = _public_address(flow["src"])
        dst_public = _public_address(flow["dst"])
        if src_public and dst_public:
            issues.append(
                {
                    "code": "public_flow",
                    "ref": f"{flow['src']}->{flow['dst']}",
                    "severity": "LOW",
                    "detail": "flow stays entirely on public addresses",
                }
            )
    summary = {
        "flows": len(rows),
        "payload_flows": payload_flows,
        "payload_bytes": payload_bytes,
        "payloads_stripped": payload_flows,
        "by_protocol": by_protocol,
    }
    return {"flows": rows, "summary": summary}, issues


def analyze(
    wireguard: Any = None,
    shapers: Any = None,
    sinkhole: Any = None,
    scrubber: Any = None,
) -> dict[str, Any]:
    """Plan the lab traffic kit offline; no socket, file or command is touched."""
    wireguard_plan, wireguard_issues = _wireguard_plan(wireguard)
    shaper_plan, shaper_issues = _shaper_plan(shapers)
    sinkhole_plan, sinkhole_issues = _sinkhole_plan(sinkhole)
    scrubber_plan, scrubber_issues = _scrubber_plan(scrubber)
    if not (
        wireguard_plan["peers"]
        or shaper_plan["profiles"]
        or sinkhole_plan["domains"]
        or scrubber_plan["flows"]
    ):
        raise ValueError(
            "at least one wireguard peer, shaper, sinkhole domain or flow is required"
        )
    issues = wireguard_issues + shaper_issues + sinkhole_issues + scrubber_issues
    summary = {
        "peers": len(wireguard_plan["peers"]),
        "links": len(wireguard_plan["peers"]) * (len(wireguard_plan["peers"]) - 1) // 2,
        "shapers": len(shaper_plan["profiles"]),
        "sinkhole_domains": len(sinkhole_plan["domains"]),
        "flows": scrubber_plan["summary"]["flows"],
        "payload_flows": scrubber_plan["summary"]["payload_flows"],
        "payload_bytes": scrubber_plan["summary"]["payload_bytes"],
        "issues": len(issues),
    }
    return {
        "wireguard": wireguard_plan,
        "shapers": shaper_plan,
        "sinkhole": sinkhole_plan,
        "scrubber": scrubber_plan,
        "issues": issues,
        "summary": summary,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger only lab-escape risks from the supplied plan."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for issue in result.get("issues") or []:
        code = issue.get("code", "lab-escape")
        ref = issue.get("ref", "")
        name = f"lab-traffic-kit: {code}: {ref}"[:200]
        if name in seen:
            continue
        seen.add(name)
        severity = issue.get("severity")
        rows.append(
            {
                "host": host,
                "name": name,
                "severity": (
                    severity
                    if severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
                    else "MEDIUM"
                ),
                "cwe": "CWE-441",
                "module": "lab-traffic-kit",
                "reference": "LAB-KIT",
                "detail": str(issue.get("detail", ""))[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned plan for sandbox mode and CI."""
    result = analyze(
        wireguard={
            "listen_port": DEFAULT_LISTEN_PORT,
            "peers": [
                {
                    "name": "gateway",
                    "public_key": "pub-gateway-demo",
                    "endpoint": "10.66.0.1:51820",
                    "allowed_ips": ["10.66.0.1/32"],
                },
                {
                    "name": "target",
                    "public_key": "pub-target-demo",
                    "endpoint": "8.8.8.8:51820",
                    "allowed_ips": ["10.66.0.2/32"],
                },
            ],
        },
        shapers=[
            {
                "name": "slow-lossy",
                "interface": "wg0",
                "delay_ms": 120,
                "jitter_ms": 30,
                "loss_pct": 2,
                "duplicate_pct": 0.1,
                "corrupt_pct": 0.01,
                "rate_mbit": 10,
            }
        ],
        sinkhole={
            "ip": "8.8.4.4",
            "domains": ["*.malware.example", "c2.example"],
        },
        scrubber={
            "flows": [
                {
                    "src": "10.66.0.2",
                    "dst": "10.66.0.1",
                    "sport": 443,
                    "dport": 51515,
                    "protocol": "tcp",
                    "bytes": 512,
                    "packets": 4,
                    "payload": "GET / HTTP/1.1\r\nHost: demo\r\n\r\n",
                }
            ]
        },
    )
    result["sandbox"] = True
    return result
