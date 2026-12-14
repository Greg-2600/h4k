"""Asset inventory CSV delta — compare two estate handoffs offline.

A retest handoff wants to know how the estate moved, not diff two spreadsheets
by eye: which hosts appeared, which disappeared and which stayed but changed
(open services/ports, service classes, verified access, share count, …).
``GET /api/engagement/{id}/assets/export`` already emits a stable CSV (one row
per host), so two saved exports are enough.

This module is pure: it never reads the engagement store, the clock, the
network or a model, so identical input always produces identical output.

Accepted sides are raw CSV text, the export envelope (``{"content": "..."}``)
or ``None`` (an empty export). Rows are keyed by ``host``. Hosts only in
``after`` are **added**; hosts only in ``before`` are **removed**; hosts in both
are **changed** when any non-key column differs. Malformed rows and over-cap
input are reported, never fatal (except an unusable manifest shape).
"""

from __future__ import annotations

import csv
import io
from collections.abc import Mapping
from typing import Any

KEY_COLUMNS = ("host",)
MAX_CSV_BYTES = 2 * 1024 * 1024
MAX_CSV_ROWS = 5000
MAX_REPORTED_ERRORS = 20


def _csv_text(side: Any, label: str) -> str:
    """Raw CSV text from a string, an export envelope or ``None``."""
    if side is None:
        return ""
    if isinstance(side, Mapping):
        if "content" not in side:
            raise ValueError(f"{label} must be CSV text or an object with content")
        side = side.get("content")
    if not isinstance(side, str):
        raise ValueError(f"{label} must be CSV text or an object with content")
    text = side.lstrip("\ufeff")
    if len(text.encode("utf-8")) > MAX_CSV_BYTES:
        raise ValueError(f"{label} CSV exceeds {MAX_CSV_BYTES} bytes")
    return text


def _parse(
    text: str, label: str
) -> tuple[list[str], dict[str, dict[str, str]], int, list[str], list[str]]:
    """Parse one CSV side into header, keyed rows, duplicate count and errors."""
    if not text.strip():
        return [], {}, 0, [], []
    try:
        reader = csv.DictReader(io.StringIO(text, newline=""))
        columns = [str(name) for name in (reader.fieldnames or []) if name]
        missing = [name for name in KEY_COLUMNS if name not in columns]
        if missing:
            raise ValueError(
                f"{label} CSV is missing required column(s): {', '.join(missing)}"
            )
        rows: dict[str, dict[str, str]] = {}
        duplicates = 0
        duplicate_hosts: set[str] = set()
        errors: list[str] = []
        for index, raw in enumerate(reader):
            if index >= MAX_CSV_ROWS:
                raise ValueError(f"{label} CSV exceeds {MAX_CSV_ROWS} rows")
            if None in raw:
                errors.append(f"{label}[{index}]: more cells than the header")
                continue
            row = {
                name: "" if raw.get(name) is None else str(raw.get(name))
                for name in columns
            }
            host = row.get("host", "").strip()
            if not host:
                errors.append(f"{label}[{index}]: host required")
                continue
            row["host"] = host
            if host in rows:
                duplicates += 1
                duplicate_hosts.add(host)
                continue
            rows[host] = row
    except csv.Error as exc:
        raise ValueError(f"{label} CSV is malformed: {exc}") from exc
    return columns, rows, duplicates, sorted(duplicate_hosts), errors


def _columns(before: list[str], after: list[str]) -> list[str]:
    """Union of non-key columns, in a stable before-then-after order."""
    seen: list[str] = []
    for name in list(before) + list(after):
        if name and name not in KEY_COLUMNS and name not in seen:
            seen.append(name)
    return seen


def _row_view(
    row: Mapping[str, str], columns: list[str], side_columns: list[str]
) -> dict[str, str]:
    """One row restricted to the supplied columns, absent values blank."""
    return {name: row.get(name, "") for name in columns if name in side_columns}


def _changes(
    before: Mapping[str, str], after: Mapping[str, str], columns: list[str]
) -> list[dict[str, str]]:
    out = []
    for name in columns:
        old = before.get(name, "")
        new = after.get(name, "")
        if old != new:
            out.append({"column": name, "before": old, "after": new})
    return out


def diff_asset_inventory_csv(before: Any, after: Any) -> dict[str, Any]:
    """Diff two asset-inventory CSV exports: added / removed / changed.

    Raises ``ValueError`` for an unusable side (not CSV, missing key column,
    too large/too many rows). Per-row problems stay in ``errors`` (bounded).
    """
    before_columns, before_rows, before_dups, before_dup_hosts, before_errors = _parse(
        _csv_text(before, "before"), "before"
    )
    after_columns, after_rows, after_dups, after_dup_hosts, after_errors = _parse(
        _csv_text(after, "after"), "after"
    )
    columns = _columns(before_columns, after_columns)

    before_hosts = set(before_rows)
    after_hosts = set(after_rows)

    added = [
        {
            "host": host,
            "row": _row_view(after_rows[host], columns, after_columns),
        }
        for host in sorted(after_hosts - before_hosts)
    ]
    removed = [
        {
            "host": host,
            "row": _row_view(before_rows[host], columns, before_columns),
        }
        for host in sorted(before_hosts - after_hosts)
    ]

    changed: list[dict[str, Any]] = []
    verified_access_changes: list[dict[str, str]] = []
    for host in sorted(before_hosts & after_hosts):
        diffs = _changes(before_rows[host], after_rows[host], columns)
        if not diffs:
            continue
        changed.append({"host": host, "changes": diffs})
        for diff in diffs:
            if diff["column"] == "verified_access":
                verified_access_changes.append(
                    {
                        "host": host,
                        "before": diff["before"],
                        "after": diff["after"],
                    }
                )

    errors = before_errors + after_errors
    unchanged = len(before_hosts & after_hosts) - len(changed)
    return {
        "fmt": "json",
        "before": {"hosts": len(before_rows), "columns": before_columns},
        "after": {"hosts": len(after_rows), "columns": after_columns},
        "count_delta": len(after_rows) - len(before_rows),
        "added": added,
        "removed": removed,
        "changed_rows": changed,
        "added_count": len(added),
        "removed_count": len(removed),
        "changed_count": len(changed),
        "unchanged_count": unchanged,
        "changed": bool(added or removed or changed),
        "verified_access_changes": verified_access_changes,
        "duplicates": {
            "before": {"entries": before_dups, "hosts": before_dup_hosts},
            "after": {"entries": after_dups, "hosts": after_dup_hosts},
        },
        "errors": errors[:MAX_REPORTED_ERRORS],
        "error_count": len(errors),
        "errors_truncated": len(errors) > MAX_REPORTED_ERRORS,
    }
