"""Findings JSON delta — compare two schema-versioned findings exports offline.

The CSV delta keeps spreadsheets readable, but downstream tooling trades in the
schema-versioned JSON export. Two saved exports still need a retest movement
view: which findings were added, fixed or changed, with suppression and re-score
fields preserved as native JSON values.

This module is pure: it never reads the engagement store, the clock, the
network or a model, so identical input always produces identical output.

Accepted sides are raw JSON text, the saved ``GET .../vulns/export?fmt=json``
document/envelope (with a ``findings`` list) or an object carrying the saved
``content`` string, plus ``None`` for an empty export. A finding is keyed by
``(host, finding)``. Rows only in ``after`` are **added**; rows only in
``before`` are **fixed** (the retest convention — the supplied exports are the
only evidence); rows in both are **changed** when any non-key field differs.
Malformed rows and over-cap input are reported, never fatal (except an unusable
side, wrong schema or malformed document).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from services.findings_json import FINDINGS_JSON_KIND, FINDINGS_JSON_SCHEMA_VERSION

KEY_COLUMNS = ("host", "finding")
MAX_JSON_BYTES = 2 * 1024 * 1024
MAX_JSON_ROWS = 5000
MAX_REPORTED_ERRORS = 20
MAX_DIGEST_ROWS = 40
DIGEST_FILENAME = "h4k-findings-json-delta.md"
SUPPRESSION_COLUMNS = (
    "suppressed",
    "suppression_reason",
    "suppression_expires_at",
)
RESCORE_COLUMNS = (
    "rescored",
    "original_severity",
    "cvss_score",
    "cvss_vector",
    "rescore_actor",
    "rescore_rationale",
    "rescored_at",
)
_SIDE_ERROR = (
    "{label} must be findings JSON text, an export document or an object with content"
)


def _check_size(size: int, label: str) -> None:
    if size > MAX_JSON_BYTES:
        raise ValueError(f"{label} JSON exceeds {MAX_JSON_BYTES} bytes")


def _validate_document(doc: Mapping[str, Any], label: str) -> dict[str, Any]:
    """Check the schema marker and findings list of one export document."""
    encoded = json.dumps(doc, ensure_ascii=False, default=str).encode("utf-8")
    _check_size(len(encoded), label)
    if doc.get("schema_version") != FINDINGS_JSON_SCHEMA_VERSION:
        raise ValueError(
            f"{label} schema_version must be {FINDINGS_JSON_SCHEMA_VERSION}"
        )
    if doc.get("kind") != FINDINGS_JSON_KIND:
        raise ValueError(f"{label} kind must be {FINDINGS_JSON_KIND}")
    if not isinstance(doc.get("findings"), list):
        raise ValueError(f"{label} findings must be a list")
    return dict(doc)


def _parse_document(text: str, label: str) -> dict[str, Any] | None:
    """Parse raw JSON text into a validated findings document (blank = empty)."""
    _check_size(len(text.encode("utf-8")), label)
    if not text.strip():
        return None
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label} JSON is malformed: {exc}") from exc
    if not isinstance(parsed, Mapping):
        raise ValueError(f"{label} JSON must be an object with a findings list")
    if "findings" not in parsed and "schema_version" not in parsed:
        content = parsed.get("content")
        if isinstance(content, str):
            return _parse_document(content, label)
    return _validate_document(parsed, label)


def _json_document(side: Any, label: str) -> dict[str, Any] | None:
    """Accepted side (string / export document / content envelope / None)."""
    if side is None:
        return None
    if isinstance(side, str):
        return _parse_document(side, label)
    if not isinstance(side, Mapping):
        raise ValueError(_SIDE_ERROR.format(label=label))
    if any(key in side for key in ("findings", "schema_version", "kind")):
        return _validate_document(side, label)
    if "content" in side:
        content = side.get("content")
        if not isinstance(content, str):
            raise ValueError(f"{label} content must be JSON text")
        return _parse_document(content, label)
    raise ValueError(_SIDE_ERROR.format(label=label))


def _parse(side: Any, label: str) -> tuple[
    list[str],
    dict[tuple[str, str], dict[str, Any]],
    int,
    list[str],
    list[str],
    dict[str, Any] | None,
]:
    """Parse one side into columns, keyed rows, duplicate count, errors, doc."""
    doc = _json_document(side, label)
    if doc is None:
        return [], {}, 0, [], [], None
    findings = doc["findings"]
    if len(findings) > MAX_JSON_ROWS:
        raise ValueError(f"{label} JSON exceeds {MAX_JSON_ROWS} rows")
    columns: list[str] = []
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    duplicates = 0
    duplicate_keys: set[str] = set()
    errors: list[str] = []
    for index, raw in enumerate(findings):
        if not isinstance(raw, Mapping):
            errors.append(f"{label}[{index}]: row must be an object")
            continue
        row = {str(key): value for key, value in raw.items()}
        host = str(row.get("host") or "").strip()
        finding = str(row.get("finding") or "").strip()
        if not host or not finding:
            errors.append(f"{label}[{index}]: host and finding required")
            continue
        row["host"], row["finding"] = host, finding
        key = (host, finding)
        if key in rows:
            duplicates += 1
            duplicate_keys.add(f"{host}: {finding}")
            continue
        for name in row:
            if name not in KEY_COLUMNS and name not in columns:
                columns.append(name)
        rows[key] = row
    return columns, rows, duplicates, sorted(duplicate_keys), errors, doc


def _columns(before: list[str], after: list[str]) -> list[str]:
    """Union of non-key columns, in a stable before-then-after order."""
    seen: list[str] = []
    for name in before + after:
        if name and name not in KEY_COLUMNS and name not in seen:
            seen.append(name)
    return seen


def _row_view(
    row: Mapping[str, Any], columns: list[str], side_columns: list[str]
) -> dict[str, Any]:
    """One row restricted to the expected columns, present fields only."""
    return {name: row.get(name) for name in columns if name in side_columns}


def _changes(
    before: Mapping[str, Any], after: Mapping[str, Any], columns: list[str]
) -> list[dict[str, Any]]:
    out = []
    for name in columns:
        old = before.get(name)
        new = after.get(name)
        if old != new:
            out.append({"column": name, "before": old, "after": new})
    return out


def _side_info(doc: Mapping[str, Any] | None, rows: int) -> dict[str, Any]:
    return {
        "rows": rows,
        "schema_version": None if doc is None else doc.get("schema_version"),
    }


def diff_findings_json(before: Any, after: Any) -> dict[str, Any]:
    """Diff two serialized findings exports: added / fixed / changed / unchanged.

    Raises ``ValueError`` for an unusable side (bad shape, malformed JSON, wrong
    schema/kind, too large/too many rows). Per-row problems stay in ``errors``
    (bounded).
    """
    (
        before_columns,
        before_rows,
        before_dups,
        before_dup_keys,
        before_errors,
        before_doc,
    ) = _parse(before, "before")
    (
        after_columns,
        after_rows,
        after_dups,
        after_dup_keys,
        after_errors,
        after_doc,
    ) = _parse(after, "after")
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
    severity_changes: list[dict[str, Any]] = []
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
        "before": _side_info(before_doc, len(before_rows)),
        "after": _side_info(after_doc, len(after_rows)),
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


def _inline_value(value: Any) -> str:
    """Render a native JSON value compactly for a Markdown cell."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    return str(value)


def _cell(value: Any, limit: int = 120) -> str:
    """One Markdown table cell: whitespace collapsed, pipes/backticks tamed."""
    text = " ".join(_inline_value(value).split())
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


def _movement(
    changed_rows: list[dict[str, Any]], columns: tuple[str, ...]
) -> list[dict[str, Any]]:
    """Flatten changed-row entries whose field belongs to ``columns``."""
    wanted = set(columns)
    rows: list[dict[str, Any]] = []
    for row in changed_rows:
        for change in row.get("changes") or []:
            column = change.get("column")
            if column in wanted:
                rows.append(
                    {
                        "host": row.get("host"),
                        "finding": row.get("finding"),
                        "field": column,
                        "before": change.get("before"),
                        "after": change.get("after"),
                    }
                )
    return rows


def _movement_section(
    title: str, rows: list[dict[str, Any]], empty_text: str
) -> list[str]:
    lines = ["", f"## {title} ({len(rows)})", ""]
    if not rows:
        return [*lines, empty_text]
    return [
        *lines,
        *_row_table(rows, ("host", "finding", "field", "before", "after")),
    ]


def render_digest(report: Mapping[str, Any]) -> str:
    """Render a ``diff_findings_json`` report as a pastable Markdown digest.

    The digest is intentionally compact: per-side finding counts and delta,
    severity, suppression and re-score movement, bounded added/fixed/changed
    tables, duplicate counts and skipped-row errors. Native JSON values are
    rendered compactly (``true``/``false``/``null``/JSON) so suppression and
    re-score movement stays readable. It is pure — the report it reads is
    already computed from the JSON exports, so no store is opened and identical
    input always renders identical Markdown.
    """
    before = report.get("before") or {}
    after = report.get("after") or {}
    added = report.get("added") or []
    fixed = report.get("fixed") or []
    changed_rows = report.get("changed_rows") or []
    severity_changes = report.get("severity_changes") or []
    suppression_changes = _movement(changed_rows, SUPPRESSION_COLUMNS)
    rescore_changes = _movement(changed_rows, RESCORE_COLUMNS)
    duplicates = report.get("duplicates") or {}
    dup_before = duplicates.get("before") or {}
    dup_after = duplicates.get("after") or {}
    schema_before = before.get("schema_version")
    schema_after = after.get("schema_version")

    lines = [
        "# Findings retest digest",
        "",
        "- Source: schema-versioned findings JSON export",
        f"- Schema version: {schema_before if schema_before is not None else 'none'} → "
        f"{schema_after if schema_after is not None else 'none'}",
        f"- Before: {int(before.get('rows', 0))} finding(s)",
        f"- After: {int(after.get('rows', 0))} finding(s)",
        f"- Delta: {int(report.get('count_delta', 0))} finding(s)",
        f"- Added: {int(report.get('added_count', 0))} (only in the retest)",
        f"- Fixed: {int(report.get('fixed_count', 0))} (absent from the retest)",
        f"- Changed: {int(report.get('changed_count', 0))}",
        f"- Unchanged: {int(report.get('unchanged_count', 0))}",
        f"- Severity movement: {len(severity_changes)}",
        f"- Suppression movement: {len(suppression_changes)}",
        f"- Re-score movement: {len(rescore_changes)}",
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

    lines += _movement_section(
        "Suppression movement", suppression_changes, "No suppression movement."
    )
    lines += _movement_section(
        "Re-score movement", rescore_changes, "No re-score movement."
    )

    lines += ["", f"## Added ({len(added)})", ""]
    if added:
        rows = [
            {
                "host": row.get("host"),
                "finding": row.get("finding"),
                "severity": (row.get("row") or {}).get("severity"),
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
                "severity": (row.get("row") or {}).get("severity"),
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
                f"{c.get('column')}: {_inline_value(c.get('before'))} → "
                f"{_inline_value(c.get('after'))}"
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
