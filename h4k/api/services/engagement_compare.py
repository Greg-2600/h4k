"""Engagement compare/diff — vulns and paths across two runs (Backlog #32).

A single engagement is a snapshot in time; two runs tell a story. This module
diffs two engagement snapshots so an operator can answer "is this estate
better or worse than last week?" without re-reading both reports.

Everything here is read-only and deterministic. Credential rows are compared
by account and service only: passwords are never copied into a diff, a log
line or the markdown export. Attack paths are reduced to their summary counts
and best score for the same reason — the path payload carries credential
material that a diff has no need to repeat.
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger("h4k.engagement_compare")


def _key(value: Any) -> str:
    return str(value or "")


def _port(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _service_map(snapshot: dict[str, Any]) -> dict[tuple[str, int], dict[str, Any]]:
    out: dict[tuple[str, int], dict[str, Any]] = {}
    for svc in snapshot.get("services") or []:
        host = _key(svc.get("host"))
        port = _port(svc.get("port"))
        if not host or port is None:
            continue
        out[(host, port)] = {
            "service": _key(svc.get("service")),
            "version": _key(svc.get("version")),
        }
    return out


def _vuln_map(snapshot: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for vuln in snapshot.get("vulns") or []:
        host = _key(vuln.get("host"))
        name = _key(vuln.get("name"))
        if not host or not name:
            continue
        out[(host, name)] = vuln
    return out


def _asset_fields(asset: dict[str, Any]) -> dict[str, Any]:
    tech = asset.get("technology")
    if isinstance(tech, (list, tuple)):
        technology = sorted(_key(item) for item in tech)
    elif tech:
        technology = [_key(tech)]
    else:
        technology = []
    return {
        "os": _key(asset.get("os")),
        "vendor": _key(asset.get("vendor")),
        "technology": technology,
    }


def _asset_map(snapshot: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for asset in snapshot.get("assets") or []:
        host = _key(asset.get("host"))
        if not host:
            continue
        out[host] = _asset_fields(asset)
    return out


def _credential_set(snapshot: dict[str, Any]) -> set[tuple[str, str]]:
    """Verified account/service pairs — deliberately without the password."""
    out: set[tuple[str, str]] = set()
    for cred in snapshot.get("credentials") or []:
        if not cred.get("verified"):
            continue
        out.add((_key(cred.get("user")), _key(cred.get("service"))))
    return out


def _jewel_map(
    snapshot: dict[str, Any],
) -> dict[tuple[str, str], dict[str, Any]]:
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for jewel in snapshot.get("crown_jewels") or []:
        host = _key(jewel.get("host"))
        label = _key(jewel.get("label"))
        if not host:
            continue
        out[(host, label)] = {
            "host": host,
            "label": label,
            "value": jewel.get("value"),
            "criticality": jewel.get("criticality"),
        }
    return out


def _path_summary(paths: dict[str, Any] | None) -> dict[str, int]:
    summary = (paths or {}).get("summary") or {}
    return {
        "paths": int(summary.get("paths") or 0),
        "best_score": int(summary.get("best_score") or 0),
        "footholds": int(summary.get("footholds") or 0),
        "crown_jewels": int(summary.get("crown_jewels") or 0),
    }


def _sorted_rows(rows: list[dict[str, Any]], *fields: str) -> list[dict[str, Any]]:
    return sorted(rows, key=lambda row: tuple(_key(row.get(f)) for f in fields))


def diff_engagement_snapshots(
    from_snapshot: dict[str, Any],
    to_snapshot: dict[str, Any],
    from_paths: dict[str, Any] | None = None,
    to_paths: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Diff ``to_snapshot`` against ``from_snapshot`` (both export-shaped).

    Returns added/cleared rows per category plus a flat summary. It never
    copies a credential password: credentials are identified by account and
    service, and path results are reduced to counts by the caller.
    """
    from_assets = _asset_map(from_snapshot)
    to_assets = _asset_map(to_snapshot)
    from_hosts = set(from_assets)
    to_hosts = set(to_assets)
    changed_hosts = [
        {
            "host": host,
            "from": from_assets[host],
            "to": to_assets[host],
        }
        for host in sorted(from_hosts & to_hosts)
        if from_assets[host] != to_assets[host]
    ]

    from_services = _service_map(from_snapshot)
    to_services = _service_map(to_snapshot)
    added_services = [
        {"host": host, "port": port, **_svc_fields(to_services[(host, port)])}
        for host, port in sorted(to_services)
        if (host, port) not in from_services
    ]
    removed_services = [
        {"host": host, "port": port, **_svc_fields(from_services[(host, port)])}
        for host, port in sorted(from_services)
        if (host, port) not in to_services
    ]
    changed_services = [
        {
            "host": host,
            "port": port,
            "from": _svc_fields(from_services[(host, port)]),
            "to": _svc_fields(to_services[(host, port)]),
        }
        for host, port in sorted(set(from_services) & set(to_services))
        if from_services[(host, port)] != to_services[(host, port)]
    ]

    from_vulns = _vuln_map(from_snapshot)
    to_vulns = _vuln_map(to_snapshot)
    added_vulns = [
        _vuln_row(to_vulns[key]) for key in sorted(to_vulns) if key not in from_vulns
    ]
    cleared_vulns = [
        _vuln_row(from_vulns[key]) for key in sorted(from_vulns) if key not in to_vulns
    ]
    changed_vulns = [
        {
            "host": key[0],
            "name": key[1],
            "from": {"severity": _key(from_vulns[key].get("severity"))},
            "to": {"severity": _key(to_vulns[key].get("severity"))},
        }
        for key in sorted(set(from_vulns) & set(to_vulns))
        if _key(from_vulns[key].get("severity")).lower()
        != _key(to_vulns[key].get("severity")).lower()
    ]

    from_creds = _credential_set(from_snapshot)
    to_creds = _credential_set(to_snapshot)
    added_creds = [
        {"user": user, "service": service}
        for user, service in sorted(to_creds - from_creds)
    ]
    removed_creds = [
        {"user": user, "service": service}
        for user, service in sorted(from_creds - to_creds)
    ]

    from_jewels = _jewel_map(from_snapshot)
    to_jewels = _jewel_map(to_snapshot)
    added_jewels = [
        to_jewels[key] for key in sorted(to_jewels) if key not in from_jewels
    ]
    removed_jewels = [
        from_jewels[key] for key in sorted(from_jewels) if key not in to_jewels
    ]

    path_from = _path_summary(from_paths)
    path_to = _path_summary(to_paths)
    path_diff = {
        "from": path_from,
        "to": path_to,
        "paths_delta": path_to["paths"] - path_from["paths"],
        "score_delta": path_to["best_score"] - path_from["best_score"],
        "footholds_delta": path_to["footholds"] - path_from["footholds"],
    }

    return {
        "summary": {
            "hosts_added": len(to_hosts - from_hosts),
            "hosts_removed": len(from_hosts - to_hosts),
            "hosts_changed": len(changed_hosts),
            "services_added": len(added_services),
            "services_removed": len(removed_services),
            "services_changed": len(changed_services),
            "vulns_added": len(added_vulns),
            "vulns_cleared": len(cleared_vulns),
            "vulns_changed": len(changed_vulns),
            "credentials_added": len(added_creds),
            "credentials_removed": len(removed_creds),
            "crown_jewels_added": len(added_jewels),
            "crown_jewels_removed": len(removed_jewels),
            "paths_delta": path_diff["paths_delta"],
            "path_score_delta": path_diff["score_delta"],
        },
        "hosts": {
            "added": sorted(to_hosts - from_hosts),
            "removed": sorted(from_hosts - to_hosts),
            "changed": changed_hosts,
            "common": len(from_hosts & to_hosts),
        },
        "services": {
            "added": added_services,
            "removed": removed_services,
            "changed": changed_services,
        },
        "vulns": {
            "added": added_vulns,
            "cleared": cleared_vulns,
            "changed": changed_vulns,
        },
        "credentials": {"added": added_creds, "removed": removed_creds},
        "crown_jewels": {"added": added_jewels, "removed": removed_jewels},
        "paths": path_diff,
    }


def _svc_fields(row: dict[str, Any]) -> dict[str, str]:
    return {"service": row["service"], "version": row["version"]}


def _vuln_row(vuln: dict[str, Any]) -> dict[str, Any]:
    return {
        "host": _key(vuln.get("host")),
        "name": _key(vuln.get("name")),
        "severity": _key(vuln.get("severity")),
        "cwe": _key(vuln.get("cwe")),
    }


def compare_engagements(store: Any, from_id: str, to_id: str) -> dict[str, Any]:
    """Diff engagement ``to_id`` against ``from_id`` (read-only).

    Raises ``ValueError`` when either engagement does not exist.
    """
    from_eng = store.get_engagement(from_id)
    if not from_eng:
        raise ValueError(f"unknown engagement: {from_id}")
    to_eng = store.get_engagement(to_id)
    if not to_eng:
        raise ValueError(f"unknown engagement: {to_id}")

    from services.engagement import export_snapshot

    from_snapshot = export_snapshot(store, from_id)
    to_snapshot = export_snapshot(store, to_id)

    from_paths: dict[str, Any] | None = None
    to_paths: dict[str, Any] | None = None
    try:
        from services.attack_paths import compute_attack_paths

        from_paths = compute_attack_paths(store, from_id, limit=10)
        to_paths = compute_attack_paths(store, to_id, limit=10)
    except Exception:  # pragma: no cover - a diff must not fail on path math
        logger.warning("attack-path summary unavailable during compare", exc_info=True)

    result = diff_engagement_snapshots(from_snapshot, to_snapshot, from_paths, to_paths)
    result["from"] = {"id": from_id, "name": from_eng.get("name")}
    result["to"] = {"id": to_id, "name": to_eng.get("name")}
    return result


def compare_markdown(result: dict[str, Any]) -> str:
    """Render a compare result as a handoff-friendly Markdown note."""
    summary = result.get("summary") or {}
    source = result.get("from") or {}
    target = result.get("to") or {}
    lines = [
        "# Engagement compare",
        "",
        f"**From:** {source.get('name') or source.get('id')} "
        f"(`{source.get('id')}`)",
        f"**To:** {target.get('name') or target.get('id')} " f"(`{target.get('id')}`)",
        "",
        "## Summary",
        "",
        "| Change | Count |",
        "| --- | ---: |",
    ]
    labels = (
        ("hosts_added", "hosts added"),
        ("hosts_removed", "hosts removed"),
        ("hosts_changed", "hosts changed"),
        ("services_added", "services added"),
        ("services_removed", "services removed"),
        ("services_changed", "services changed"),
        ("vulns_added", "findings added"),
        ("vulns_cleared", "findings cleared"),
        ("vulns_changed", "findings re-rated"),
        ("credentials_added", "verified credentials added"),
        ("credentials_removed", "verified credentials removed"),
        ("crown_jewels_added", "objectives added"),
        ("crown_jewels_removed", "objectives retired"),
        ("paths_delta", "attack paths (delta)"),
        ("path_score_delta", "best path score (delta)"),
    )
    for key, label in labels:
        lines.append(f"| {label} | {summary.get(key, 0)} |")

    lines.extend(["", "## Findings", ""])
    added = result.get("vulns", {}).get("added", [])
    cleared = result.get("vulns", {}).get("cleared", [])
    changed = result.get("vulns", {}).get("changed", [])
    if not (added or cleared or changed):
        lines.append("_No finding changes._")
    for row in added:
        lines.append(
            f"- **added** {row.get('name')} on `{row.get('host')}` "
            f"({row.get('severity') or 'unknown'})"
        )
    for row in cleared:
        lines.append(
            f"- **cleared** {row.get('name')} on `{row.get('host')}` "
            f"({row.get('severity') or 'unknown'})"
        )
    for row in changed:
        lines.append(
            f"- **re-rated** {row.get('name')} on `{row.get('host')}`: "
            f"{row.get('from', {}).get('severity') or 'unknown'} → "
            f"{row.get('to', {}).get('severity') or 'unknown'}"
        )

    paths = result.get("paths") or {}
    lines.extend(["", "## Attack paths", ""])
    lines.append(
        f"Paths: {paths.get('from', {}).get('paths', 0)} → "
        f"{paths.get('to', {}).get('paths', 0)}; best score: "
        f"{paths.get('from', {}).get('best_score', 0)} → "
        f"{paths.get('to', {}).get('best_score', 0)}."
    )
    lines.append("")
    return "\n".join(lines)
