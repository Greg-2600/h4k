"""Offline telemetry ingest: NetFlow, Zeek, Suricata EVE and Sigma (#88).

Backlog #88 turns operator-supplied telemetry records into an asset map and
ledgerable leads without standing up a collector or contacting a target:

* decoded NetFlow-style flow records become hosts in the asset map;
* Zeek-shaped connection logs become hosts and their observed services;
* Suricata EVE alerts become leads;
* Sigma hits become importable findings with technique tags.

Nothing here opens a socket, reads a file or clock, runs a tool or calls a
model. Every input is supplied by the caller and the result is a deterministic
normalization. Ledger rows are scope-checked in the engagement store: assets
are recorded on the discovered IPs, leads and findings on the labeled host.
Sandbox mode returns a canned result.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from typing import Any

LIMITATIONS = (
    "Offline telemetry normalization aid only: records are supplied by the "
    "operator as already-decoded NetFlow/Zeek/EVE/Sigma-shaped objects. No "
    "collector, socket, file, tool, network, wall clock or model is used. Raw "
    "NetFlow datagrams, pcap bytes and arbitrary event fields are not parsed or "
    "replayed, and payloads are never returned. Severity mappings are the "
    "stated static tables below, not a vendor verdict. Assets are recorded on "
    "the discovered IPs, EVE leads and Sigma findings on the labeled host; "
    "both are scope-enforced by the engagement store and out-of-scope rows are "
    "skipped, never recorded."
)

MAX_RECORDS = 500
EVE_SEVERITY = {1: "HIGH", 2: "MEDIUM", 3: "LOW"}
SIGMA_SEVERITY = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "informational": "INFO",
}
_TECHNIQUE_RE = re.compile(r"attack\.(T\d{4}(?:\.\d{3})?)", re.IGNORECASE)


def _text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _first(source: dict[str, Any], *names: str) -> Any:
    for name in names:
        value = source.get(name)
        if value not in (None, ""):
            return value
    return ""


def _records(raw: Any, field: str) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(f"{field} must be a list")
    if len(raw) > MAX_RECORDS:
        raise ValueError(f"at most {MAX_RECORDS} {field} records are accepted")
    rows: list[dict[str, Any]] = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(f"{field}[{index}] must be an object")
        rows.append(item)
    return rows


def _ip(value: Any) -> str:
    text = _text(value, 64).split("%", 1)[0]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return ""


def _port(value: Any, field: str) -> int:
    if value is None or value == "":
        return 0
    if isinstance(value, bool):
        raise ValueError(f"{field} must be a port")
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be a port") from exc
    if number < 0 or number > 65535:
        raise ValueError(f"{field} must be between 0 and 65535")
    return number


def _count(value: Any, field: str) -> int:
    if value is None or value == "":
        return 0
    if isinstance(value, bool):
        raise ValueError(f"{field} must be a count")
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be a count") from exc
    if number < 0 or number > 2**63 - 1:
        raise ValueError(f"{field} must be between 0 and {2**63 - 1}")
    return number


def _timestamp(value: Any) -> str:
    if value is None or value == "" or isinstance(value, bool):
        return ""
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), UTC).isoformat(
                timespec="seconds"
            )
        except (OverflowError, OSError, ValueError):
            return ""
    return _text(value, 64)


def _techniques(tags: Any) -> list[str]:
    if not isinstance(tags, (list, tuple, set)):
        return []
    found: set[str] = set()
    for tag in tags:
        match = _TECHNIQUE_RE.search(str(tag))
        if match:
            found.add(match.group(1).upper())
    return sorted(found)


def normalize_netflow(raw: Any) -> list[dict[str, Any]]:
    """Normalize decoded NetFlow-style flow records; skip rows without two IPs."""
    flows: list[dict[str, Any]] = []
    for index, item in enumerate(_records(raw, "netflow")):
        src = _ip(_first(item, "src", "src_ip", "srcaddr", "source"))
        dst = _ip(_first(item, "dst", "dst_ip", "dstaddr", "destination"))
        if not src or not dst:
            continue
        field = f"netflow[{index}]"
        flows.append(
            {
                "src": src,
                "dst": dst,
                "sport": _port(
                    _first(item, "sport", "src_port", "srcport"), f"{field}.sport"
                ),
                "dport": _port(
                    _first(item, "dport", "dst_port", "dstport"), f"{field}.dport"
                ),
                "protocol": _text(
                    _first(item, "protocol", "proto", "ip_proto") or "ip", 16
                ).lower(),
                "bytes": _count(_first(item, "bytes", "octets"), f"{field}.bytes"),
                "packets": _count(_first(item, "packets"), f"{field}.packets"),
                "start": _timestamp(_first(item, "start", "start_time", "ts")),
            }
        )
    return flows


def normalize_zeek(raw: Any) -> list[dict[str, Any]]:
    """Normalize Zeek-shaped connection logs; skip rows without two IPs."""
    rows: list[dict[str, Any]] = []
    for index, item in enumerate(_records(raw, "zeek")):
        src = _ip(_first(item, "id.orig_h", "src", "src_ip", "orig_h"))
        dst = _ip(_first(item, "id.resp_h", "dst", "dest_ip", "resp_h"))
        if not src or not dst:
            continue
        field = f"zeek[{index}]"
        rows.append(
            {
                "ts": _timestamp(_first(item, "ts", "timestamp")),
                "src": src,
                "dst": dst,
                "sport": _port(
                    _first(item, "id.orig_p", "sport", "src_port"), f"{field}.sport"
                ),
                "dport": _port(
                    _first(item, "id.resp_p", "dport", "dst_port"), f"{field}.dport"
                ),
                "protocol": _text(
                    _first(item, "proto", "protocol") or "tcp", 16
                ).lower(),
                "service": _text(_first(item, "service"), 32).lower(),
                "uid": _text(_first(item, "uid"), 64),
            }
        )
    return rows


def normalize_eve(raw: Any) -> list[dict[str, Any]]:
    """Turn Suricata EVE alert records into ledger-ready leads."""
    leads: list[dict[str, Any]] = []
    for item in _records(raw, "eve"):
        alert = item.get("alert")
        if not isinstance(alert, dict):
            alert = item
        signature = _text(_first(alert, "signature", "name", "msg"), 200)
        sid = _text(_first(alert, "signature_id", "sid"), 64)
        if not signature and not sid:
            continue
        name = f"eve: {signature or sid}"[:200]
        try:
            severity = EVE_SEVERITY.get(int(_text(alert.get("severity"), 16)), "MEDIUM")
        except ValueError:
            severity = "MEDIUM"
        leads.append(
            {
                "name": name,
                "severity": severity,
                "host": _ip(_first(item, "dest_ip", "dst_ip", "dst"))
                or _ip(_first(item, "src_ip", "src")),
                "signature_id": sid,
                "category": _text(_first(alert, "category"), 100),
                "timestamp": _timestamp(_first(item, "timestamp", "ts")),
                "detail": (
                    f"Suricata alert {sid or 'no-sid'} "
                    f"({_text(alert.get('category'), 80) or 'no category'})"
                )[:400],
            }
        )
    return leads


def normalize_sigma(raw: Any) -> list[dict[str, Any]]:
    """Turn Sigma hit records into ledger-ready findings with technique tags."""
    findings: list[dict[str, Any]] = []
    for item in _records(raw, "sigma"):
        rule = item.get("rule")
        if not isinstance(rule, dict):
            rule = item
        title = _text(_first(rule, "title", "name"), 200)
        rule_id = _text(_first(rule, "id"), 100)
        level = _text(_first(rule, "level"), 32).lower()
        if not (title or rule_id or level):
            continue
        name = f"sigma: {title or rule_id or 'untitled rule'}"[:200]
        findings.append(
            {
                "name": name,
                "severity": SIGMA_SEVERITY.get(level, "MEDIUM"),
                "host": _text(_first(item, "host", "hostname", "computer"), 255),
                "rule_id": rule_id,
                "techniques": _techniques(_first(rule, "tags") or item.get("tags")),
                "timestamp": _timestamp(_first(item, "timestamp", "ts")),
                "detail": f"Sigma hit {rule_id or 'no-id'} ({level or 'no level'})"[
                    :400
                ],
            }
        )
    return findings


def _assets(
    flows: list[dict[str, Any]], zeek: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    by_host: dict[str, set[str]] = {}
    for flow in flows:
        for host in (flow["src"], flow["dst"]):
            by_host.setdefault(host, set()).add("netflow")
    for record in zeek:
        by_host.setdefault(record["src"], set()).add("zeek")
        responder = by_host.setdefault(record["dst"], set())
        responder.add("zeek")
        if record["service"]:
            responder.add(record["service"])
    return [
        {"host": host, "technology": sorted(by_host[host])} for host in sorted(by_host)
    ]


def analyze(
    netflow: Any = None,
    zeek: Any = None,
    eve: Any = None,
    sigma: Any = None,
) -> dict[str, Any]:
    """Normalize supplied telemetry offline; no socket, file, tool or clock."""
    raw_inputs = {
        "netflow": netflow if netflow is not None else [],
        "zeek": zeek if zeek is not None else [],
        "eve": eve if eve is not None else [],
        "sigma": sigma if sigma is not None else [],
    }
    if not any(raw_inputs.values()):
        raise ValueError("netflow, zeek, eve or sigma records are required")
    flows = normalize_netflow(raw_inputs["netflow"])
    zeek_rows = normalize_zeek(raw_inputs["zeek"])
    leads = normalize_eve(raw_inputs["eve"])
    findings = normalize_sigma(raw_inputs["sigma"])
    assets = _assets(flows, zeek_rows)
    dropped = sum(
        len(raw_inputs[name]) - len(rows)
        for name, rows in (
            ("netflow", flows),
            ("zeek", zeek_rows),
            ("eve", leads),
            ("sigma", findings),
        )
    )
    issues: list[dict[str, Any]] = []
    if dropped:
        issues.append(
            {
                "code": "records_skipped",
                "severity": "INFO",
                "detail": f"{dropped} record(s) lacked usable fields and were skipped",
            }
        )
    summary = {
        "netflow_flows": len(flows),
        "zeek_records": len(zeek_rows),
        "suricata_leads": len(leads),
        "sigma_findings": len(findings),
        "assets": len(assets),
        "records_skipped": dropped,
        "issues": len(issues),
    }
    return {
        "netflow": flows,
        "zeek": zeek_rows,
        "suricata": leads,
        "sigma": findings,
        "assets": assets,
        "issues": issues,
        "summary": summary,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_asset_ledger(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Rows for engagement asset upserts; scope is checked by the store."""
    return [
        {
            "host": _text(asset.get("host"), 255),
            "technology": [_text(item, 64) for item in (asset.get("technology") or [])],
        }
        for asset in result.get("assets") or []
        if _text(asset.get("host"), 255)
    ]


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger EVE leads and Sigma findings on the labeled host."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    entries = list(result.get("suricata") or []) + list(result.get("sigma") or [])
    for entry in entries:
        name = _text(entry.get("name"), 200)
        if not name or name in seen:
            continue
        seen.add(name)
        severity = entry.get("severity")
        rows.append(
            {
                "host": host,
                "name": name,
                "severity": (
                    severity
                    if severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
                    else "MEDIUM"
                ),
                "cwe": "CWE-778",
                "module": "telemetry-ingest",
                "reference": _text(
                    entry.get("rule_id") or entry.get("signature_id"), 100
                ),
                "detail": _text(entry.get("detail"), 400),
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned telemetry for sandbox mode and CI."""
    result = analyze(
        netflow=[
            {
                "src": "10.10.10.12",
                "dst": "10.10.10.20",
                "src_port": 52345,
                "dst_port": 443,
                "protocol": "tcp",
                "bytes": 1024,
                "packets": 8,
                "start": "2026-01-02T03:04:05+00:00",
            },
            {
                "src": "203.0.113.9",
                "dst": "10.10.10.12",
                "src_port": 1234,
                "dst_port": 22,
                "protocol": "tcp",
                "bytes": 512,
                "packets": 3,
            },
        ],
        zeek=[
            {
                "ts": "2026-01-02T03:04:06+00:00",
                "id.orig_h": "10.10.10.20",
                "id.resp_h": "10.10.10.30",
                "id.orig_p": 50123,
                "id.resp_p": 53,
                "proto": "udp",
                "service": "dns",
            },
            {
                "ts": "2026-01-02T03:04:07+00:00",
                "id.orig_h": "10.10.10.12",
                "id.resp_h": "10.10.10.20",
                "id.orig_p": 50124,
                "id.resp_p": 80,
                "proto": "tcp",
                "service": "http",
            },
        ],
        eve=[
            {
                "timestamp": "2026-01-02T03:04:08+00:00",
                "src_ip": "203.0.113.9",
                "dest_ip": "10.10.10.20",
                "src_port": 1234,
                "dest_port": 443,
                "proto": "tcp",
                "alert": {
                    "signature": "ET SCAN potential SYN scan",
                    "signature_id": 2010001,
                    "severity": 2,
                    "category": "Attempted Information Leak",
                },
            }
        ],
        sigma=[
            {
                "timestamp": "2026-01-02T03:04:09+00:00",
                "host": "10.10.10.20",
                "rule": {
                    "id": "demo-sigma-1",
                    "title": "Suspicious shell execution",
                    "level": "high",
                    "tags": ["attack.execution", "attack.t1059"],
                },
            }
        ],
    )
    result["sandbox"] = True
    return result
