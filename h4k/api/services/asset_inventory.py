"""Read-only asset inventory CSV handoff.

The engagement store already knows the estate: hosts, the services recorded
against them, which credentials actually logged in and which SMB shares were
enumerated. This module turns that into one spreadsheet row per host so the
inventory opens cleanly in Excel/Sheets without copying it out of the console.

It is pure: no store read, clock, network or model. The caller passes the
store's ``assets``/``services``/``credentials``/``shares`` rows.

Deliberate operator-grade details, matching the findings export:

* **Interesting hosts first.** Rows with a verified login come first, then the
  busiest hosts, then alphabetical by host — the top of the sheet is the part
  worth working.
* **CSV formula injection is neutralised.** Hosts, banners and service names
  come from scanned targets; a cell that begins ``=``, ``+``, ``-``, ``@``,
  tab or carriage return is prefixed with an apostrophe.
* **No credential material.** Only the verified-access *flag* leaves the
  store; user names and passwords never enter a row.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable, Mapping
from typing import Any

from services.attack_surface import service_class
from services.findings_csv import safe_cell

CSV_COLUMNS = (
    "host",
    "os",
    "vendor",
    "technology",
    "open_service_count",
    "open_ports",
    "service_classes",
    "verified_access",
    "share_count",
    "first_seen",
    "last_seen",
)

_CLASS_LABELS = {
    "remote_admin": "remote-admin",
    "database": "database",
    "web": "web",
    "other": "other",
}


def _is_open(service: Mapping[str, Any]) -> bool:
    return str(service.get("state") or "open").strip().lower() == "open"


def _technology(asset: Mapping[str, Any]) -> str:
    tech = asset.get("technology")
    if isinstance(tech, str):
        try:
            tech = json.loads(tech) if tech else []
        except (TypeError, ValueError):
            tech = [tech]
    if not isinstance(tech, (list, tuple)):
        return safe_cell(tech)
    return ", ".join(str(item) for item in tech if item)


def _port_label(service: Mapping[str, Any]) -> str:
    port = service.get("port")
    name = str(service.get("service") or "").strip()
    version = str(service.get("version") or "").strip()
    label = f"{port}/{name}" if name else str(port)
    if version:
        label += f" {version}"
    return label


def _services_by_host(
    assets: list[Mapping[str, Any]],
    services: Iterable[Mapping[str, Any]] | None,
) -> dict[str, list[Mapping[str, Any]]]:
    out: dict[str, list[Mapping[str, Any]]] = {}
    nested: set[str] = set()
    for asset in assets:
        host = str(asset.get("host") or "")
        rows = asset.get("services")
        if host and isinstance(rows, (list, tuple)):
            out.setdefault(host, list(rows))
            nested.add(host)
    for service in services or ():
        if not isinstance(service, Mapping):
            continue
        host = str(service.get("host") or "")
        if host and host not in nested:
            out.setdefault(host, []).append(service)
    return out


def _verified_hosts(
    credentials: Iterable[Mapping[str, Any]] | None,
) -> set[str]:
    hosts: set[str] = set()
    for cred in credentials or ():
        if not isinstance(cred, Mapping) or not cred.get("verified"):
            continue
        for entry in cred.get("hosts") or ():
            if isinstance(entry, Mapping) and entry.get("host"):
                hosts.add(str(entry["host"]))
    return hosts


def _share_counts(shares: Iterable[Mapping[str, Any]] | None) -> dict[str, int]:
    counts: dict[str, int] = {}
    for share in shares or ():
        if not isinstance(share, Mapping):
            continue
        host = str(share.get("host") or "")
        if host:
            counts[host] = counts.get(host, 0) + 1
    return counts


def _row(
    host: str,
    asset: Mapping[str, Any],
    services: list[Mapping[str, Any]],
    verified: bool,
    share_count: int,
) -> dict[str, Any]:
    open_services = sorted(
        (svc for svc in services if isinstance(svc, Mapping) and _is_open(svc)),
        key=lambda svc: (int(svc.get("port") or 0), str(svc.get("service") or "")),
    )
    classes = []
    for service in open_services:
        label = _CLASS_LABELS.get(service_class(service), "other")
        if label not in classes:
            classes.append(label)
    return {
        "host": host,
        "os": asset.get("os"),
        "vendor": asset.get("vendor"),
        "technology": _technology(asset),
        "open_service_count": len(open_services),
        "open_ports": ", ".join(_port_label(svc) for svc in open_services),
        "service_classes": ", ".join(classes),
        "verified_access": "yes" if verified else "no",
        "share_count": share_count,
        "first_seen": asset.get("first_seen"),
        "last_seen": asset.get("last_seen"),
    }


def _sort_key(row: Mapping[str, Any]) -> tuple:
    return (
        0 if row.get("verified_access") == "yes" else 1,
        -int(row.get("open_service_count") or 0),
        str(row.get("host") or ""),
    )


def render_asset_inventory_csv(
    assets: Iterable[Mapping[str, Any]],
    *,
    services: Iterable[Mapping[str, Any]] | None = None,
    credentials: Iterable[Mapping[str, Any]] | None = None,
    shares: Iterable[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Asset graph → CSV content plus a small result envelope."""
    assets = [a for a in (assets or ()) if isinstance(a, Mapping) and a.get("host")]
    by_host = _services_by_host(assets, services)
    verified = _verified_hosts(credentials)
    share_counts = _share_counts(shares)

    rows = []
    seen: set[str] = set()
    for asset in assets:
        host = str(asset["host"])
        if host in seen:
            continue
        seen.add(host)
        rows.append(
            _row(
                host,
                asset,
                by_host.get(host, []),
                host in verified,
                share_counts.get(host, 0),
            )
        )
    # A host with services but no asset row (older ingest) still belongs in the
    # inventory; an empty row is more honest than silently dropping it.
    for host in sorted(by_host):
        if host in seen:
            continue
        rows.append(
            _row(
                host,
                {},
                by_host[host],
                host in verified,
                share_counts.get(host, 0),
            )
        )
    rows.sort(key=_sort_key)

    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)
    for row in rows:
        writer.writerow([safe_cell(row.get(col)) for col in CSV_COLUMNS])

    return {
        "fmt": "csv",
        "columns": list(CSV_COLUMNS),
        "count": len(rows),
        "content": buffer.getvalue(),
    }


def asset_inventory_filename(engagement_id: str) -> str:
    """Stable download name; the id is already a hex token."""
    safe = "".join(c for c in str(engagement_id or "") if c.isalnum() or c in "-_")
    return f"h4k-assets-{safe or 'engagement'}.csv"
