"""Attack-surface score per host: which host is worth working next?

An engagement graph is a list of facts. An operator needs a queue. This module
turns the stored services, findings, verified logins, shares and declared
objectives into one explainable 0-100 score per host, so a host with a critical
finding, a remote-admin service and a working credential outranks a quiet box
with a single web port.

Every contribution is returned as a named factor with points and a short
detail, and the final score is the capped sum. The scoring is deterministic and
uses only the engagement store: no request, socket, tool run, clock or model.

Honest limits: the score is a prioritisation aid, not a risk verdict. Exposure
is inferred from the recorded service name/port, an unverified credential has
no host association and therefore adds nothing, and only live (non-suppressed)
findings with the newest CVSS re-score applied are counted.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from typing import Any

logger = logging.getLogger("h4k.attack_surface")

SCORE_SCALE = "0-100"
MAX_SCORE = 100

# Finding severity -> points, capped so one noisy host cannot dominate.
SEVERITY_POINTS = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 1,
    "informational": 1,
    "unknown": 5,
}
MAX_VULN_POINTS = 40

# Service classes. Ports win over names because a banner can be wrong.
REMOTE_ADMIN_PORTS = {22, 23, 139, 445, 3389, 5900, 5985, 5986}
REMOTE_ADMIN_HINTS = (
    "ssh",
    "telnet",
    "smb",
    "microsoft-ds",
    "netbios",
    "rdp",
    "ms-wbt",
    "winrm",
    "vnc",
    "ldap",
)
REMOTE_ADMIN_POINTS, REMOTE_ADMIN_CAP = 10, 20

DATABASE_PORTS = {1433, 1521, 3306, 5432, 6379, 9042, 9200, 9300, 11211, 27017}
DATABASE_HINTS = (
    "mysql",
    "postgres",
    "mssql",
    "ms-sql",
    "oracle",
    "mongo",
    "redis",
    "elastic",
    "memcached",
    "cassandra",
)
DATABASE_POINTS, DATABASE_CAP = 8, 16

WEB_PORTS = {80, 443, 8000, 8080, 8443, 8888}
WEB_HINTS = ("http", "https", "nginx", "apache")
WEB_POINTS, WEB_CAP = 4, 8

OTHER_POINTS, OTHER_CAP = 1, 4

VERIFIED_CREDENTIAL_POINTS = 15
CROWN_JEWEL_POINTS = 20
SHARE_POINTS = 5

BANDS = (
    (70, "critical"),
    (50, "high"),
    (30, "medium"),
    (10, "low"),
    (1, "info"),
    (0, "none"),
)


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _is_open(service: dict[str, Any]) -> bool:
    return str(service.get("state") or "open").strip().lower() == "open"


def service_class(service: dict[str, Any]) -> str:
    """Coarse service class (remote_admin/database/web/other) for scoring.

    Ports win over names because a banner can be wrong. Public so the asset
    inventory export reuses exactly the same classification as the score.
    """
    port = _as_int(service.get("port"))
    name = str(service.get("service") or "").strip().lower()
    if port in REMOTE_ADMIN_PORTS or any(k in name for k in REMOTE_ADMIN_HINTS):
        return "remote_admin"
    if port in DATABASE_PORTS or any(k in name for k in DATABASE_HINTS):
        return "database"
    if port in WEB_PORTS or any(k in name for k in WEB_HINTS):
        return "web"
    return "other"


def _band(score: int) -> str:
    for threshold, label in BANDS:
        if score >= threshold:
            return label
    return "none"


def _vuln_factor(vulns: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not vulns:
        return None
    counts: dict[str, int] = defaultdict(int)
    raw = 0
    for vuln in vulns:
        severity = str(vuln.get("severity") or "unknown").strip().lower()
        # An explicit numeric score is more precise than the severity label.
        cvss = vuln.get("cvss")
        if isinstance(cvss, (int, float)) and cvss > 0:
            points = max(1, min(25, round(float(cvss) * 2.5)))
        else:
            points = SEVERITY_POINTS.get(severity, SEVERITY_POINTS["unknown"])
        counts[severity] += 1
        raw += points
    points = min(MAX_VULN_POINTS, raw)
    detail = ", ".join(f"{n} {sev}" for sev, n in sorted(counts.items()))
    if raw > points:
        detail += f" (raw {raw}, capped {points})"
    return {"name": "findings", "points": points, "detail": detail}


def _service_factor(services: list[dict[str, Any]]) -> dict[str, Any] | None:
    open_services = [svc for svc in services if _is_open(svc)]
    if not open_services:
        return None
    counts: dict[str, int] = defaultdict(int)
    for service in open_services:
        counts[service_class(service)] += 1

    remote = min(REMOTE_ADMIN_CAP, counts["remote_admin"] * REMOTE_ADMIN_POINTS)
    database = min(DATABASE_CAP, counts["database"] * DATABASE_POINTS)
    web = min(WEB_CAP, counts["web"] * WEB_POINTS)
    other = min(OTHER_CAP, counts["other"] * OTHER_POINTS)
    points = remote + database + web + other
    parts = [
        f"{counts[key]} {label}"
        for key, label in (
            ("remote_admin", "remote-admin"),
            ("database", "database"),
            ("web", "web"),
            ("other", "other"),
        )
        if counts[key]
    ]
    return {
        "name": "open_services",
        "points": points,
        "detail": f"{len(open_services)} open ({', '.join(parts)})",
    }


def _score_host(
    host: str,
    services: list[dict[str, Any]],
    vulns: list[dict[str, Any]],
    has_verified_access: bool,
    crown_jewels: list[dict[str, Any]],
    shares: list[dict[str, Any]],
) -> dict[str, Any]:
    factors: list[dict[str, Any]] = []
    vuln_factor = _vuln_factor(vulns)
    if vuln_factor:
        factors.append(vuln_factor)
    service_factor = _service_factor(services)
    if service_factor:
        factors.append(service_factor)
    if has_verified_access:
        factors.append(
            {
                "name": "verified_access",
                "points": VERIFIED_CREDENTIAL_POINTS,
                "detail": "a verified login is recorded for this host",
            }
        )
    if crown_jewels:
        labels = ", ".join(
            str(cj.get("label") or cj.get("kind") or "objective") for cj in crown_jewels
        )
        factors.append(
            {
                "name": "crown_jewel",
                "points": CROWN_JEWEL_POINTS,
                "detail": f"declared objective: {labels}",
            }
        )
    if shares:
        factors.append(
            {
                "name": "exposed_shares",
                "points": SHARE_POINTS,
                "detail": f"{len(shares)} SMB share(s) recorded",
            }
        )

    raw_score = sum(int(factor["points"]) for factor in factors)
    score = min(MAX_SCORE, raw_score)
    return {
        "host": host,
        "score": score,
        "raw_score": raw_score,
        "band": _band(score),
        "open_services": sum(1 for svc in services if _is_open(svc)),
        "factors": factors,
    }


def _assets_by_host(store: Any, engagement_id: str) -> dict[str, dict[str, Any]]:
    try:
        return {
            str(asset.get("host")): asset
            for asset in store.assets(engagement_id)
            if asset.get("host")
        }
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug("attack_surface: asset read failed: %s", exc)
        return {}


def _services_by_host(
    store: Any, engagement_id: str
) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = defaultdict(list)
    try:
        for service in store.services(engagement_id):
            host = service.get("host")
            if host:
                out[str(host)].append(service)
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug("attack_surface: service read failed: %s", exc)
    return out


def _vulns_by_host(store: Any, engagement_id: str) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = defaultdict(list)
    reader = getattr(store, "effective_vulns", None) or store.vulns
    try:
        for vuln in reader(engagement_id):
            if vuln.get("suppressed"):
                continue
            host = vuln.get("host")
            if host:
                out[str(host)].append(vuln)
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug("attack_surface: vuln read failed: %s", exc)
    return out


def _verified_access_hosts(store: Any, engagement_id: str) -> set[str]:
    hosts: set[str] = set()
    try:
        for cred in store.credentials(engagement_id):
            if not cred.get("verified"):
                continue
            for entry in cred.get("hosts") or []:
                if entry.get("host"):
                    hosts.add(str(entry["host"]))
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug("attack_surface: credential read failed: %s", exc)
    return hosts


def _crown_jewels_by_host(
    store: Any, engagement_id: str
) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = defaultdict(list)
    try:
        for jewel in store.list_crown_jewels(engagement_id):
            if jewel.get("host"):
                out[str(jewel["host"])].append(jewel)
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug("attack_surface: crown jewel read failed: %s", exc)
    return out


def _shares_by_host(store: Any, engagement_id: str) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = defaultdict(list)
    try:
        for share in store.shares(engagement_id):
            if share.get("host"):
                out[str(share["host"])].append(share)
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug("attack_surface: share read failed: %s", exc)
    return out


def build_attack_surface(store: Any, engagement_id: str) -> dict[str, Any]:
    """Rank every known host by its recorded attack surface (0-100)."""
    assets = _assets_by_host(store, engagement_id)
    services = _services_by_host(store, engagement_id)
    vulns = _vulns_by_host(store, engagement_id)
    verified = _verified_access_hosts(store, engagement_id)
    jewels = _crown_jewels_by_host(store, engagement_id)
    shares = _shares_by_host(store, engagement_id)

    hosts = set(assets) | set(services) | set(vulns) | verified
    hosts |= set(jewels) | set(shares)

    scored: list[dict[str, Any]] = []
    for host in hosts:
        asset = assets.get(host, {})
        row = _score_host(
            host,
            services.get(host, []),
            vulns.get(host, []),
            host in verified,
            jewels.get(host, []),
            shares.get(host, []),
        )
        row["hostname"] = asset.get("hostname")
        row["os"] = asset.get("os")
        scored.append(row)

    scored.sort(key=lambda row: (-row["score"], row["host"]))

    bands: dict[str, int] = {label: 0 for _threshold, label in BANDS}
    for row in scored:
        bands[row["band"]] += 1
    top = scored[0] if scored else None
    return {
        "engagement_id": engagement_id,
        "scale": SCORE_SCALE,
        "hosts": scored,
        "summary": {
            "hosts": len(scored),
            "scored": sum(1 for row in scored if row["score"] > 0),
            "top": top["host"] if top else None,
            "top_score": top["score"] if top else 0,
            "bands": bands,
        },
    }
