"""Read-only serialized findings JSON export.

The CSV handoff is designed for spreadsheets; this is the machine-readable
counterpart of the same effective findings view (live suppressions applied,
newest CVSS re-score applied). Rows are a fixed, schema-versioned projection
of the effective store fields — never an arbitrary dump — so credential
material cannot leak into an export and downstream tooling has a stable
contract.

It is pure: no store read, clock, network or model. Same input yields
byte-identical JSON (stable key order and severity-first row order).
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import Any

from services.findings_csv import SEVERITY_RANK

FINDINGS_JSON_SCHEMA_VERSION = 1
FINDINGS_JSON_KIND = "h4k.findings"
_UNKNOWN_RANK = 6


def _suppression_map(suppressions: Iterable[Mapping[str, Any]] | None) -> dict:
    out: dict[tuple[str, str], Mapping[str, Any]] = {}
    for row in suppressions or ():
        if not isinstance(row, Mapping):
            continue
        key = (str(row.get("host") or ""), str(row.get("name") or ""))
        out.setdefault(key, row)
    return out


def _score(value: Any) -> float | None:
    """Rescore score as a number when valid, otherwise absent (None)."""
    if value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _row(vuln: Mapping[str, Any], suppression: Mapping[str, Any] | None) -> dict:
    override = vuln.get("override") or {}
    suppressed = bool(vuln.get("suppressed"))
    live = suppression if suppressed else None
    original = override.get("original_severity")
    if original is None:
        original = vuln.get("original_severity")
    return {
        "host": vuln.get("host"),
        "finding": vuln.get("name"),
        "severity": vuln.get("severity"),
        "cwe": vuln.get("cwe"),
        "cvss_score": _score(override.get("score")),
        "cvss_vector": override.get("vector"),
        "suppressed": suppressed,
        "suppression_reason": (live or {}).get("reason"),
        "suppression_expires_at": (live or {}).get("expires_at"),
        "rescored": bool(override),
        "original_severity": original,
        "rescore_actor": override.get("actor"),
        "rescore_rationale": override.get("rationale"),
        "rescored_at": override.get("created_at"),
        "module": vuln.get("module"),
        "reference": vuln.get("reference"),
        "first_seen": vuln.get("first_seen"),
    }


def _sort_key(row: Mapping[str, Any]) -> tuple:
    severity = str(row.get("severity") or "").lower()
    return (
        SEVERITY_RANK.get(severity, _UNKNOWN_RANK),
        str(row.get("host") or ""),
        str(row.get("finding") or ""),
    )


def render_findings_json(
    vulns: Iterable[Mapping[str, Any]],
    *,
    suppressions: Iterable[Mapping[str, Any]] | None = None,
    include_suppressed: bool = True,
) -> dict[str, Any]:
    """Effective findings → versioned JSON document plus result envelope."""
    if not isinstance(vulns, (list, tuple)):
        vulns = list(vulns or ())
    hidden = _suppression_map(suppressions)

    rows = []
    for vuln in vulns:
        if not isinstance(vuln, Mapping):
            continue
        if vuln.get("suppressed") and not include_suppressed:
            continue
        key = (str(vuln.get("host") or ""), str(vuln.get("name") or ""))
        rows.append(_row(vuln, hidden.get(key)))
    rows.sort(key=_sort_key)

    document = {
        "schema_version": FINDINGS_JSON_SCHEMA_VERSION,
        "kind": FINDINGS_JSON_KIND,
        "include_suppressed": bool(include_suppressed),
        "count": len(rows),
        "findings": rows,
    }
    content = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    return {
        "fmt": "json",
        "schema_version": FINDINGS_JSON_SCHEMA_VERSION,
        "kind": FINDINGS_JSON_KIND,
        "include_suppressed": bool(include_suppressed),
        "count": len(rows),
        "findings": rows,
        "content": content,
    }


def json_filename(engagement_id: str) -> str:
    """Stable download name; the id is already a hex token."""
    safe = "".join(c for c in str(engagement_id or "") if c.isalnum() or c in "-_")
    return f"h4k-findings-{safe or 'engagement'}.json"
