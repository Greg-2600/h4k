"""Offline engagement snapshot diff (ROADMAP "Next up").

Compare two exported engagement snapshots without touching the engagement
store, the network, the clock or the model. The same added/cleared/changed
sections as the live compare endpoint are produced by reusing
``engagement_compare.diff_engagement_snapshots``; credential rows are reduced
to account + service pairs so passwords are never copied into the diff.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from services.engagement_compare import diff_engagement_snapshots

MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024
MAX_SNAPSHOT_ROWS = 5000
MAX_DIGEST_ROWS = 40
DIGEST_FILENAME = "h4k-snapshot-diff.md"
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


def _inline(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True, separators=(",", ":"))
    return str(value or "")


def _cell(value: Any, limit: int = 120) -> str:
    """One Markdown table cell: whitespace collapsed, pipes/backticks tamed."""
    text = " ".join(_inline(value).split())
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


def _change_summary(
    before: Mapping[str, Any], after: Mapping[str, Any], fields: tuple[str, ...]
) -> str:
    parts = []
    for field in fields:
        old = before.get(field)
        new = after.get(field)
        if old != new:
            parts.append(f"{field}: {_inline(old)} → {_inline(new)}")
    return "; ".join(parts)


def _section(
    title: str,
    rows: list[dict[str, Any]],
    columns: tuple[str, ...],
    empty_text: str,
) -> list[str]:
    lines = ["", f"## {title} ({len(rows)})", ""]
    if not rows:
        return [*lines, empty_text]
    return [*lines, *_row_table(rows, columns)]


def _meta_label(value: Any) -> str:
    meta = value if isinstance(value, Mapping) else {}
    name = str(meta.get("name") or "")
    ident = str(meta.get("id") or "")
    if name and ident:
        return f"{name} (`{ident}`)"
    return name or ident or "none"


def render_digest(report: Mapping[str, Any]) -> str:
    """Render a ``diff_offline_snapshots`` report as a bounded Markdown digest.

    The digest is intentionally compact: from/to labels and change status,
    summary counts, bounded added/removed/changed tables for hosts, services,
    findings, verified credentials and objectives, plus attack-path count and
    score deltas. It is pure — the report it reads is already computed from
    operator-supplied snapshots, credentials carry account + service only (no
    passwords), no store/clock/network is touched and identical input always
    renders identical Markdown.
    """
    summary = report.get("summary") or {}
    hosts = report.get("hosts") or {}
    services = report.get("services") or {}
    vulns = report.get("vulns") or {}
    credentials = report.get("credentials") or {}
    jewels = report.get("crown_jewels") or {}
    paths = report.get("paths") or {}
    path_from = paths.get("from") or {}
    path_to = paths.get("to") or {}

    lines = [
        "# Engagement snapshot diff",
        "",
        "- Source: offline engagement snapshot diff",
        f"- From: {_cell(_meta_label(report.get('from')), limit=160)}",
        f"- To: {_cell(_meta_label(report.get('to')), limit=160)}",
        f"- Changed: {'yes' if report.get('changed') else 'no'}",
        f"- Hosts: +{int(summary.get('hosts_added', 0))} / "
        f"-{int(summary.get('hosts_removed', 0))} / "
        f"~{int(summary.get('hosts_changed', 0))}",
        f"- Services: +{int(summary.get('services_added', 0))} / "
        f"-{int(summary.get('services_removed', 0))} / "
        f"~{int(summary.get('services_changed', 0))}",
        f"- Findings: +{int(summary.get('vulns_added', 0))} / "
        f"cleared {int(summary.get('vulns_cleared', 0))} / "
        f"re-rated {int(summary.get('vulns_changed', 0))}",
        f"- Verified credentials: "
        f"+{int(summary.get('credentials_added', 0))} / "
        f"-{int(summary.get('credentials_removed', 0))}",
        f"- Objectives: +{int(summary.get('crown_jewels_added', 0))} / "
        f"-{int(summary.get('crown_jewels_removed', 0))}",
        f"- Attack paths: {int(path_from.get('paths', 0))} → "
        f"{int(path_to.get('paths', 0))} "
        f"(delta {int(paths.get('paths_delta', 0)):+d})",
        f"- Best path score: {int(path_from.get('best_score', 0))} → "
        f"{int(path_to.get('best_score', 0))} "
        f"(delta {int(paths.get('score_delta', 0)):+d})",
    ]

    lines += _section(
        "Hosts added",
        [{"host": host} for host in (hosts.get("added") or [])],
        ("host",),
        "No hosts added.",
    )
    lines += _section(
        "Hosts removed",
        [{"host": host} for host in (hosts.get("removed") or [])],
        ("host",),
        "No hosts removed.",
    )
    lines += _section(
        "Hosts changed",
        [
            {
                "host": row.get("host"),
                "changes": _change_summary(
                    row.get("from") or {},
                    row.get("to") or {},
                    ("os", "vendor", "technology"),
                ),
            }
            for row in (hosts.get("changed") or [])
        ],
        ("host", "changes"),
        "No hosts changed.",
    )
    lines += _section(
        "Services added",
        list(services.get("added") or []),
        ("host", "port", "service", "version"),
        "No services added.",
    )
    lines += _section(
        "Services removed",
        list(services.get("removed") or []),
        ("host", "port", "service", "version"),
        "No services removed.",
    )
    lines += _section(
        "Services changed",
        [
            {
                "host": row.get("host"),
                "port": row.get("port"),
                "changes": _change_summary(
                    row.get("from") or {},
                    row.get("to") or {},
                    ("service", "version"),
                ),
            }
            for row in (services.get("changed") or [])
        ],
        ("host", "port", "changes"),
        "No services changed.",
    )
    lines += _section(
        "Findings added",
        [
            {
                "host": row.get("host"),
                "finding": row.get("name"),
                "severity": row.get("severity"),
                "cwe": row.get("cwe"),
            }
            for row in (vulns.get("added") or [])
        ],
        ("host", "finding", "severity", "cwe"),
        "No findings added.",
    )
    lines += _section(
        "Findings cleared",
        [
            {
                "host": row.get("host"),
                "finding": row.get("name"),
                "severity": row.get("severity"),
                "cwe": row.get("cwe"),
            }
            for row in (vulns.get("cleared") or [])
        ],
        ("host", "finding", "severity", "cwe"),
        "No findings cleared.",
    )
    lines += _section(
        "Findings changed",
        [
            {
                "host": row.get("host"),
                "finding": row.get("name"),
                "changes": _change_summary(
                    row.get("from") or {}, row.get("to") or {}, ("severity",)
                ),
            }
            for row in (vulns.get("changed") or [])
        ],
        ("host", "finding", "changes"),
        "No findings changed.",
    )
    lines += _section(
        "Verified credentials added",
        list(credentials.get("added") or []),
        ("user", "service"),
        "No verified credentials added.",
    )
    lines += _section(
        "Verified credentials removed",
        list(credentials.get("removed") or []),
        ("user", "service"),
        "No verified credentials removed.",
    )
    lines += _section(
        "Objectives added",
        list(jewels.get("added") or []),
        ("host", "label", "value", "criticality"),
        "No objectives added.",
    )
    lines += _section(
        "Objectives removed",
        list(jewels.get("removed") or []),
        ("host", "label", "value", "criticality"),
        "No objectives removed.",
    )

    lines += [
        "",
        "## Attack paths",
        "",
        f"- Paths: {int(path_from.get('paths', 0))} → "
        f"{int(path_to.get('paths', 0))} "
        f"(delta {int(paths.get('paths_delta', 0)):+d})",
        f"- Best path score: {int(path_from.get('best_score', 0))} → "
        f"{int(path_to.get('best_score', 0))} "
        f"(delta {int(paths.get('score_delta', 0)):+d})",
        f"- Footholds: {int(path_from.get('footholds', 0))} → "
        f"{int(path_to.get('footholds', 0))} "
        f"(delta {int(paths.get('footholds_delta', 0)):+d})",
    ]
    return "\n".join(lines) + "\n"
