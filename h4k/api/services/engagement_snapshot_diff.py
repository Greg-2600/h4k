"""Offline engagement snapshot diff (ROADMAP "Next up").

Compare two exported engagement snapshots without touching the engagement
store, the network, the clock or the model. The same added/cleared/changed
sections as the live compare endpoint are produced by reusing
``engagement_compare.diff_engagement_snapshots``; credential rows are reduced
to account + service pairs so passwords are never copied into the diff.
"""

from __future__ import annotations

import json
from typing import Any

from services.engagement_compare import diff_engagement_snapshots

MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024
MAX_SNAPSHOT_ROWS = 5000
SNAPSHOT_SECTIONS = (
    "assets",
    "services",
    "credentials",
    "access",
    "vulns",
    "attempts",
    "crown_jewels",
)
PATH_KEYS = ("paths", "best_score", "footholds", "crown_jewels")


def _snapshot_bytes(value: Any) -> int:
    try:
        encoded = json.dumps(value)
    except (TypeError, ValueError):
        return 0
    return len(encoded.encode("utf-8"))


def _validate_snapshot(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{label} snapshot must be an object")
    if _snapshot_bytes(value) > MAX_SNAPSHOT_BYTES:
        raise ValueError(f"{label} snapshot exceeds {MAX_SNAPSHOT_BYTES} bytes")
    fmt = value.get("format")
    if fmt not in (None, "h4k-engagement"):
        raise ValueError(f"{label} snapshot has unsupported format: {fmt}")
    version = value.get("version")
    if version not in (None, 1):
        raise ValueError(f"{label} snapshot has unsupported version: {version}")
    engagement = value.get("engagement")
    if engagement is not None and not isinstance(engagement, dict):
        raise ValueError(f"{label} snapshot engagement must be an object")
    for section in SNAPSHOT_SECTIONS:
        rows = value.get(section)
        if rows is None:
            continue
        if not isinstance(rows, list):
            raise ValueError(f"{label} snapshot section {section} must be a list")
        if len(rows) > MAX_SNAPSHOT_ROWS:
            raise ValueError(
                f"{label} snapshot section {section} exceeds "
                f"{MAX_SNAPSHOT_ROWS} rows"
            )
        for index, row in enumerate(rows):
            if not isinstance(row, dict):
                raise ValueError(
                    f"{label} snapshot section {section} row {index} "
                    "must be an object"
                )
    return value


def _parse_snapshot(value: Any, label: str) -> dict[str, Any]:
    """Accept a snapshot object, raw JSON text, content envelope or None."""
    if value is None:
        return {}
    if isinstance(value, str):
        if len(value.encode("utf-8")) > MAX_SNAPSHOT_BYTES:
            raise ValueError(f"{label} snapshot exceeds {MAX_SNAPSHOT_BYTES} bytes")
        if not value.strip():
            return {}
        try:
            value = json.loads(value)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"{label} snapshot is not valid JSON") from exc
        return _validate_snapshot(value, label)
    if isinstance(value, dict):
        snapshot_keys = (*SNAPSHOT_SECTIONS, "format", "version", "engagement")
        if "content" in value and not any(k in value for k in snapshot_keys):
            inner = value["content"]
            if isinstance(inner, (str, dict)):
                return _parse_snapshot(inner, label)
            raise ValueError(
                f"{label} snapshot must be an object, JSON text or "
                "a content envelope"
            )
        return _validate_snapshot(value, label)
    raise ValueError(
        f"{label} snapshot must be an object, JSON text or a content envelope"
    )


def _normalise_paths(value: Any, label: str) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError(f"{label} paths must be an object")
    summary = value.get("summary")
    if summary is None:
        summary = value
    if not isinstance(summary, dict):
        raise ValueError(f"{label} paths summary must be an object")
    out: dict[str, int] = {}
    for key in PATH_KEYS:
        raw = summary.get(key, 0)
        if isinstance(raw, bool):
            raise ValueError(f"{label} paths {key} must be a non-negative integer")
        try:
            number = int(raw)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"{label} paths {key} must be a non-negative integer"
            ) from exc
        if number < 0:
            raise ValueError(f"{label} paths {key} must be a non-negative integer")
        out[key] = number
    return {"summary": out}


def _snapshot_paths(
    snapshot: dict[str, Any], explicit: Any, label: str
) -> dict[str, Any] | None:
    if explicit is not None:
        return _normalise_paths(explicit, label)
    embedded = snapshot.get("paths")
    if embedded is not None:
        return _normalise_paths(embedded, label)
    return None


def _meta(snapshot: dict[str, Any]) -> dict[str, str]:
    engagement = snapshot.get("engagement")
    if not isinstance(engagement, dict):
        engagement = {}
    ident = engagement.get("id") or snapshot.get("id") or ""
    name = engagement.get("name") or snapshot.get("name") or ""
    return {"id": str(ident), "name": str(name)}


def diff_offline_snapshots(
    before: Any,
    after: Any,
    before_paths: Any = None,
    after_paths: Any = None,
) -> dict[str, Any]:
    """Diff two exported engagement snapshots entirely offline."""
    before_snap = _parse_snapshot(before, "before")
    after_snap = _parse_snapshot(after, "after")
    from_paths = _snapshot_paths(before_snap, before_paths, "before")
    to_paths = _snapshot_paths(after_snap, after_paths, "after")

    result = diff_engagement_snapshots(before_snap, after_snap, from_paths, to_paths)
    result["fmt"] = "json"
    result["changed"] = any(
        int(value) != 0 for value in (result.get("summary") or {}).values()
    )
    result["from"] = _meta(before_snap)
    result["to"] = _meta(after_snap)
    return result
