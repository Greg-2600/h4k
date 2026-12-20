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

MAX_INVENTORY_BYTES = 2 * 1024 * 1024
MAX_INVENTORY_ROWS = 5000
MAX_DIGEST_ROWS = 40
MAX_FIELD_CHARS = 120
MAX_REPORTED_ERRORS = 20
INVENTORY_DIGEST_FILENAME = "h4k-asset-inventory.md"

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


def _digest_cell(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    """One Markdown table cell: whitespace collapsed, pipes/backticks tamed."""
    text = " ".join(str(value or "").split())
    return text.replace("|", "\\|").replace("`", "'")[:limit]


def _digest_int(value: Any) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return 0


def _digest_bool(value: Any) -> bool:
    text = str(value or "").strip().lower()
    return text in {"yes", "true", "1", "y"}


def _digest_csv_text(value: Any, label: str) -> str:
    """Raw CSV text from an export envelope; other shapes return ``""``."""
    if isinstance(value, Mapping):
        if "content" not in value:
            raise ValueError(
                f"{label} must be asset-inventory CSV text, an export envelope "
                "or a list of per-host rows"
            )
        value = value.get("content")
    if not isinstance(value, str):
        raise ValueError(
            f"{label} must be asset-inventory CSV text, an export envelope "
            "or a list of per-host rows"
        )
    text = value.lstrip("\ufeff")
    if len(text.encode("utf-8")) > MAX_INVENTORY_BYTES:
        raise ValueError(f"{label} exceeds {MAX_INVENTORY_BYTES} bytes")
    return text


def _digest_raw_rows(value: Any, label: str) -> list[Mapping[str, Any]]:
    """Accept CSV text/envelope or a per-host row list as raw mappings."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        if len(value) > MAX_INVENTORY_ROWS:
            raise ValueError(f"{label} exceeds {MAX_INVENTORY_ROWS} rows")
        return [
            row if isinstance(row, Mapping) else {"__invalid__": "not an object"}
            for row in value
        ]
    text = _digest_csv_text(value, label)
    if not text.strip():
        return []
    try:
        reader = csv.DictReader(io.StringIO(text, newline=""))
        columns = [str(name) for name in (reader.fieldnames or []) if name]
        if "host" not in columns:
            raise ValueError(f"{label} CSV is missing required column(s): host")
        rows: list[Mapping[str, Any]] = []
        for index, raw in enumerate(reader):
            if index >= MAX_INVENTORY_ROWS:
                raise ValueError(f"{label} exceeds {MAX_INVENTORY_ROWS} rows")
            if None in raw:
                rows.append({"__invalid__": "more cells than the header"})
                continue
            rows.append(raw)
        return rows
    except csv.Error as exc:
        raise ValueError(f"{label} CSV is malformed: {exc}") from exc


def build_inventory_digest(
    inventory_result: Any,
    *,
    label: str = "",
) -> dict[str, Any]:
    """Summarize an asset inventory export for a bounded Markdown handoff.

    Accepts the saved ``GET /api/engagement/{id}/assets/export`` envelope, raw
    CSV text, a list of per-host row objects or ``None`` for an empty
    inventory. Only whitelisted inventory columns leave this function — stray
    credential fields on an input row are dropped. Rows are sorted verified
    access first, then busiest, then host (matching the CSV export), the
    rendered table is capped at ``MAX_DIGEST_ROWS`` and malformed rows are
    counted/reported rather than fatal. Pure: no store, clock or network.
    """
    raw_rows = _digest_raw_rows(inventory_result, "inventory")
    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    duplicates = 0
    duplicate_hosts: set[str] = set()
    seen: set[str] = set()
    for index, raw in enumerate(raw_rows):
        if "__invalid__" in raw:
            errors.append(f"rows[{index}]: {raw['__invalid__']}")
            continue
        host = str(raw.get("host") or "").strip()
        if not host:
            errors.append(f"rows[{index}]: host required")
            continue
        if host in seen:
            duplicates += 1
            duplicate_hosts.add(host)
            continue
        seen.add(host)
        technology = raw.get("technology")
        if isinstance(technology, (list, tuple)):
            technology = ", ".join(str(item) for item in technology if item)
        rows.append(
            {
                "host": host,
                "os": str(raw.get("os") or "").strip(),
                "vendor": str(raw.get("vendor") or "").strip(),
                "technology": str(technology or "").strip(),
                "open_service_count": _digest_int(raw.get("open_service_count")),
                "open_ports": str(raw.get("open_ports") or "").strip(),
                "service_classes": str(raw.get("service_classes") or "").strip(),
                "verified_access": _digest_bool(raw.get("verified_access")),
                "share_count": _digest_int(raw.get("share_count")),
                "first_seen": str(raw.get("first_seen") or "").strip(),
                "last_seen": str(raw.get("last_seen") or "").strip(),
            }
        )
    rows.sort(
        key=lambda row: (
            0 if row["verified_access"] else 1,
            -row["open_service_count"],
            row["host"].lower(),
            row["host"],
        )
    )
    verified = sum(1 for row in rows if row["verified_access"])
    with_services = sum(1 for row in rows if row["open_service_count"] > 0)
    open_services = sum(row["open_service_count"] for row in rows)
    share_total = sum(row["share_count"] for row in rows)
    shared_hosts = sum(1 for row in rows if row["share_count"] > 0)
    returned = min(len(rows), MAX_DIGEST_ROWS)
    return {
        "label": str(label or ""),
        "count": len(rows),
        "verified": verified,
        "with_services": with_services,
        "open_services": open_services,
        "shared_hosts": shared_hosts,
        "share_count": share_total,
        "rows": rows[:returned],
        "returned": returned,
        "truncated": len(rows) > returned,
        "duplicates": {
            "entries": duplicates,
            "hosts": sorted(duplicate_hosts),
        },
        "skipped_rows": len(errors),
        "errors": errors[:MAX_REPORTED_ERRORS],
        "errors_truncated": len(errors) > MAX_REPORTED_ERRORS,
        "read_only": True,
    }


def render_inventory_digest(report: Mapping[str, Any]) -> str:
    """Render a ``build_inventory_digest`` report as a bounded Markdown handoff."""
    label = str(report.get("label") or "")
    count = int(report.get("count", 0))
    rows = report.get("rows")
    if not isinstance(rows, list):
        rows = []
    returned = int(report.get("returned", len(rows)))
    skipped = int(report.get("skipped_rows", 0))
    duplicates = report.get("duplicates")
    if not isinstance(duplicates, Mapping):
        duplicates = {}

    title = "# Asset inventory digest"
    if label:
        title += f" — {_digest_cell(label)}"
    lines = [title, ""]
    if label:
        lines.append(f"- Label: `{_digest_cell(label)}`")
    lines += [
        f"- Hosts: {count}",
        f"- Verified access: {int(report.get('verified', 0))}",
        f"- Hosts with open services: {int(report.get('with_services', 0))}",
        f"- Open services: {int(report.get('open_services', 0))}",
        f"- Hosts with shares: {int(report.get('shared_hosts', 0))} "
        f"({int(report.get('share_count', 0))} share(s))",
        f"- Duplicate rows skipped: {int(duplicates.get('entries', 0))}",
        f"- Shown: {returned} of {count}",
        "- Read-only: operator-supplied inventory only — no store write, "
        "network, clock or credential material",
        "",
        f"## Hosts ({count})",
        "",
    ]
    if rows:
        lines += [
            "| Host | OS | Open services/ports | Service classes | "
            "Verified access | Shares |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for row in rows[:MAX_DIGEST_ROWS]:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _digest_cell(row.get("host")),
                        _digest_cell(row.get("os")),
                        _digest_cell(row.get("open_ports")),
                        _digest_cell(row.get("service_classes")),
                        "yes" if row.get("verified_access") else "no",
                        _digest_cell(row.get("share_count")),
                    ]
                )
                + " |"
            )
        if count > returned:
            lines.append(
                "| … | " + f"{count - returned} more row(s) omitted" + " |" + " |" * 4
            )
    else:
        lines.append("No hosts recorded.")

    if skipped:
        lines += ["", f"## Skipped rows ({skipped})", ""]
        errors = report.get("errors") or []
        for error in errors[:MAX_REPORTED_ERRORS]:
            lines.append(f"- {_digest_cell(error)}")
        if report.get("errors_truncated"):
            lines.append(f"- … {skipped - MAX_REPORTED_ERRORS} more omitted")
    lines += [
        "",
        "_Read-only digest of a read-only asset inventory — no store write, "
        "network, clock, credential material or model._",
    ]
    return "\n".join(lines) + "\n"
