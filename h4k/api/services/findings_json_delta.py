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
