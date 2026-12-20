"""Read-only findings CSV handoff.

The engagement store already knows the *effective* findings (live
suppressions applied, newest CVSS re-score applied). This module turns that
list into one spreadsheet-friendly CSV row per finding so the results open
cleanly in Excel/Sheets without copying them out of the UI.

It is pure: no store read, clock, network or model. The caller passes the
``effective_vulns`` rows (plus the suppression list, for the reason/expiry
that the effective view only reduces to a boolean).

Two operator-grade details are deliberate:

* **Severity first.** Rows are sorted critical → info, then by host and
  finding name, so the top of the sheet is the part that matters.
* **CSV formula injection is neutralised.** Hostnames, banners and finding
  names come from scanned targets; a cell that begins ``=``, ``+``, ``-``,
  ``@``, tab or carriage return is prefixed with an apostrophe so a
  spreadsheet treats it as text instead of executing it.
"""

from __future__ import annotations

import csv
import io
from collections.abc import Iterable, Mapping
from typing import Any

CSV_COLUMNS = (
    "host",
    "finding",
    "severity",
    "cwe",
    "cvss_score",
    "cvss_vector",
    "suppressed",
    "suppression_reason",
    "suppression_expires_at",
    "rescored",
    "original_severity",
    "rescore_actor",
    "rescored_at",
    "module",
    "reference",
    "first_seen",
)

SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "none": 5,
}
_UNKNOWN_RANK = 6
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def safe_cell(value: Any) -> str:
    """One safe, single-line, spreadsheet-inert cell.

    Shared with the other CSV handoffs (asset inventory) so a scanned host or
    banner can never become a live spreadsheet formula in any export.
    """
    if value is None:
        return ""
    text = str(value).replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    if text.startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text


_text = safe_cell


def _score(value: Any) -> str:
    """CVSS scores print as numbers; unknown/blank stays empty."""
    if value in (None, ""):
        return ""
    try:
        return f"{float(value):.1f}"
    except (TypeError, ValueError):
        return _text(value)


def _suppression_map(suppressions: Iterable[Mapping[str, Any]] | None) -> dict:
    out: dict[tuple[str, str], Mapping[str, Any]] = {}
    for row in suppressions or ():
        if not isinstance(row, Mapping):
            continue
        key = (str(row.get("host") or ""), str(row.get("name") or ""))
        out.setdefault(key, row)
    return out


def _row(vuln: Mapping[str, Any], suppression: Mapping[str, Any] | None) -> dict:
    override = vuln.get("override") or {}
    suppressed = bool(vuln.get("suppressed"))
    live = suppression if suppressed else None
    return {
        "host": vuln.get("host"),
        "finding": vuln.get("name"),
        "severity": vuln.get("severity"),
        "cwe": vuln.get("cwe"),
        "cvss_score": _score(override.get("score")),
        "cvss_vector": override.get("vector"),
        "suppressed": "yes" if suppressed else "no",
        "suppression_reason": (live or {}).get("reason"),
        "suppression_expires_at": (live or {}).get("expires_at"),
        "rescored": "yes" if override else "no",
        "original_severity": override.get("original_severity"),
        "rescore_actor": override.get("actor"),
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


def render_findings_csv(
    vulns: Iterable[Mapping[str, Any]],
    *,
    suppressions: Iterable[Mapping[str, Any]] | None = None,
    include_suppressed: bool = True,
) -> dict[str, Any]:
    """Effective findings → CSV content plus a small result envelope."""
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

    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)
    for row in rows:
        writer.writerow([_text(row.get(col)) for col in CSV_COLUMNS])

    return {
        "fmt": "csv",
        "columns": list(CSV_COLUMNS),
        "count": len(rows),
        "content": buffer.getvalue(),
    }


def csv_filename(engagement_id: str) -> str:
    """Stable download name; the id is already a hex token."""
    safe = "".join(c for c in str(engagement_id or "") if c.isalnum() or c in "-_")
    return f"h4k-findings-{safe or 'engagement'}.csv"
