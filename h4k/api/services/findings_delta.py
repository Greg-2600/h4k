"""Findings CSV delta — compare two export handoffs without opening both.

A retest handoff wants movement, not two spreadsheets: which findings are new,
which disappeared and which stayed but changed (severity re-score, suppression,
suppression expiry, …). `GET /api/engagement/{id}/vulns/export` already emits a
stable CSV (host, finding and the effective columns), so two saved exports are
enough.

This module is pure: it never reads the engagement store, the clock, the
network or a model, so identical input always produces identical output.

Accepted sides are raw CSV text, the ``GET .../vulns/export`` envelope
(``{"content": "..."}``) or ``None`` (an empty export). A finding is keyed by
``(host, finding)``. Rows only in ``after`` are **added**; rows only in
``before`` are **fixed** (the retest convention — the supplied exports are the
only evidence, so this is never a stronger claim than "absent from the retest");
rows in both are **changed** when any non-key column differs. Malformed rows and
over-cap input are reported, never fatal (except an unusable manifest shape).
"""

from __future__ import annotations

import csv
import io
from collections.abc import Mapping
from typing import Any

KEY_COLUMNS = ("host", "finding")
MAX_CSV_BYTES = 2 * 1024 * 1024
MAX_CSV_ROWS = 5000
MAX_REPORTED_ERRORS = 20
MAX_DIGEST_ROWS = 40
DIGEST_FILENAME = "h4k-findings-delta.md"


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
) -> tuple[list[str], dict[tuple[str, str], dict], int, list[str], list[str]]:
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
        rows: dict[tuple[str, str], dict[str, str]] = {}
        duplicates = 0
        duplicate_keys: set[str] = set()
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
            finding = row.get("finding", "").strip()
            if not host or not finding:
                errors.append(f"{label}[{index}]: host and finding required")
                continue
            row["host"], row["finding"] = host, finding
            key = (host, finding)
            if key in rows:
                duplicates += 1
                duplicate_keys.add(f"{host}: {finding}")
                continue
            rows[key] = row
    except csv.Error as exc:
        raise ValueError(f"{label} CSV is malformed: {exc}") from exc
    return columns, rows, duplicates, sorted(duplicate_keys), errors


def _columns(before: list[str], after: list[str]) -> list[str]:
    """Union of non-key columns, in a stable before-then-after order."""
    seen: list[str] = []
    for name in list(before) + list(after):
        if name and name not in KEY_COLUMNS and name not in seen:
            seen.append(name)
    return seen


def _row_view(
    row: Mapping[str, str], columns: list[str], side_columns: list[str]
) -> dict:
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


def diff_findings_csv(before: Any, after: Any) -> dict[str, Any]:
    """Diff two findings CSV exports: added / fixed / changed / unchanged.

    Raises ``ValueError`` for an unusable side (not CSV, missing key columns,
    too large/too many rows). Per-row problems stay in ``errors`` (bounded).
    """
    before_columns, before_rows, before_dups, before_dup_keys, before_errors = _parse(
        _csv_text(before, "before"), "before"
    )
    after_columns, after_rows, after_dups, after_dup_keys, after_errors = _parse(
        _csv_text(after, "after"), "after"
    )
    columns = _columns(before_columns, after_columns)

    before_keys = set(before_rows)
    after_keys = set(after_rows)

    added = [
        {
            "host": key[0],
            "finding": key[1],
            "row": _row_view(after_rows[key], columns, after_columns),
        }
        for key in sorted(after_keys - before_keys)
    ]
    fixed = [
        {
            "host": key[0],
            "finding": key[1],
            "row": _row_view(before_rows[key], columns, before_columns),
        }
        for key in sorted(before_keys - after_keys)
    ]

    changed: list[dict[str, Any]] = []
    severity_changes: list[dict[str, str]] = []
    for key in sorted(before_keys & after_keys):
        diffs = _changes(before_rows[key], after_rows[key], columns)
        if not diffs:
            continue
        changed.append({"host": key[0], "finding": key[1], "changes": diffs})
        for diff in diffs:
            if diff["column"] == "severity":
                severity_changes.append(
                    {
                        "host": key[0],
                        "finding": key[1],
                        "before": diff["before"],
                        "after": diff["after"],
                    }
                )

    errors = before_errors + after_errors
    unchanged = len(before_keys & after_keys) - len(changed)
    return {
        "fmt": "json",
        "before": {"rows": len(before_rows), "columns": before_columns},
        "after": {"rows": len(after_rows), "columns": after_columns},
        "count_delta": len(after_rows) - len(before_rows),
        "added": added,
        "fixed": fixed,
        "changed_rows": changed,
        "added_count": len(added),
        "fixed_count": len(fixed),
        "changed_count": len(changed),
        "unchanged_count": unchanged,
        "changed": bool(added or fixed or changed),
        "severity_changes": severity_changes,
        "duplicates": {
            "before": {"entries": before_dups, "keys": before_dup_keys},
            "after": {"entries": after_dups, "keys": after_dup_keys},
        },
        "errors": errors[:MAX_REPORTED_ERRORS],
        "error_count": len(errors),
        "errors_truncated": len(errors) > MAX_REPORTED_ERRORS,
    }


def _cell(value: Any, limit: int = 120) -> str:
    """One Markdown table cell: whitespace collapsed, pipes/backticks tamed."""
    text = " ".join(str(value or "").split())
    return text.replace("|", "\\|").replace("`", "'")[:limit]


def _row_table(rows: list[dict[str, Any]], columns: tuple[str, ...]) -> list[str]:
    lines = [
        "| " + " | ".join(columns) + " |",
        "| " + " | ".join("---" for _ in columns) + " |",
    ]
    for row in rows[:MAX_DIGEST_ROWS]:
        lines.append("| " + " | ".join(_cell(row.get(c)) for c in columns) + " |")
    if len(rows) > MAX_DIGEST_ROWS:
        lines.append(
            "| "
            + " | ".join(
                ["…"]
                + [f"{len(rows) - MAX_DIGEST_ROWS} more row(s) omitted"]
                + [""] * (len(columns) - 2)
            )
            + " |"
        )
    return lines


def render_digest(report: Mapping[str, Any]) -> str:
    """Render a ``diff_findings_csv`` report as a pastable Markdown digest.

    The digest is intentionally compact: per-side row counts and the delta,
    severity movement, bounded added/fixed/changed tables, duplicate counts and
    skipped-row errors. It is pure — the report it reads is already computed
    from the CSV exports, so no store is opened and identical input always
    renders identical Markdown.
    """
    before = report.get("before") or {}
    after = report.get("after") or {}
    added = report.get("added") or []
    fixed = report.get("fixed") or []
    changed_rows = report.get("changed_rows") or []
    severity_changes = report.get("severity_changes") or []
    duplicates = report.get("duplicates") or {}
    dup_before = duplicates.get("before") or {}
    dup_after = duplicates.get("after") or {}

    lines = [
        "# Findings retest digest",
        "",
        f"- Before: {int(before.get('rows', 0))} finding(s)",
        f"- After: {int(after.get('rows', 0))} finding(s)",
        f"- Delta: {int(report.get('count_delta', 0))} finding(s)",
        f"- Added: {int(report.get('added_count', 0))} (only in the retest)",
        f"- Fixed: {int(report.get('fixed_count', 0))} (absent from the retest)",
        f"- Changed: {int(report.get('changed_count', 0))}",
        f"- Unchanged: {int(report.get('unchanged_count', 0))}",
        f"- Severity movement: {len(severity_changes)}",
        f"- Changed: {'yes' if report.get('changed') else 'no'}",
        "",
        f"## Severity movement ({len(severity_changes)})",
        "",
    ]
    if severity_changes:
        lines += [
            "| Host | Finding | Before | After |",
            "| --- | --- | --- | --- |",
        ]
        for row in severity_changes[:MAX_DIGEST_ROWS]:
            lines.append(
                f"| {_cell(row.get('host'))} | "
                f"{_cell(row.get('finding'))} | "
                f"{_cell(row.get('before'))} | "
                f"{_cell(row.get('after'))} |"
            )
        if len(severity_changes) > MAX_DIGEST_ROWS:
            lines.append(
                f"| … | {len(severity_changes) - MAX_DIGEST_ROWS} more row(s) "
                "omitted | | |"
            )
    else:
        lines.append("No severity movement.")

    lines += ["", f"## Added ({len(added)})", ""]
    if added:
        rows = [
            {
                "host": row.get("host"),
                "finding": row.get("finding"),
                "severity": (row.get("row") or {}).get("severity", ""),
            }
            for row in added
        ]
        lines += _row_table(rows, ("host", "finding", "severity"))
    else:
        lines.append("No findings added.")

    lines += ["", f"## Fixed ({len(fixed)})", ""]
    if fixed:
        rows = [
            {
                "host": row.get("host"),
                "finding": row.get("finding"),
                "severity": (row.get("row") or {}).get("severity", ""),
            }
            for row in fixed
        ]
        lines += _row_table(rows, ("host", "finding", "severity"))
    else:
        lines.append("No findings fixed.")

    lines += ["", f"## Changed ({len(changed_rows)})", ""]
    if changed_rows:
        rows = []
        for row in changed_rows:
            changes = ", ".join(
                f"{c.get('column')}: {c.get('before')} → {c.get('after')}"
                for c in (row.get("changes") or [])
            )
            rows.append(
                {
                    "host": row.get("host"),
                    "finding": row.get("finding"),
                    "changes": changes,
                }
            )
        lines += _row_table(rows, ("host", "finding", "changes"))
    else:
        lines.append("No findings changed.")

    lines += [
        "",
        "## Duplicates",
        "",
        f"- Before: {int(dup_before.get('entries', 0))} duplicate row(s)",
        f"- After: {int(dup_after.get('entries', 0))} duplicate row(s)",
    ]
    error_count = int(report.get("error_count", 0))
    lines += ["", f"## Skipped rows ({error_count})", ""]
    if error_count:
        for error in (report.get("errors") or [])[:MAX_REPORTED_ERRORS]:
            lines.append(f"- {_cell(error)}")
        if report.get("errors_truncated"):
            lines.append(f"- … {error_count - MAX_REPORTED_ERRORS} more omitted")
    else:
        lines.append("No malformed rows.")
    return "\n".join(lines) + "\n"
