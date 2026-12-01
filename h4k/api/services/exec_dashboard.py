"""Executive dashboard, portfolio rollup and role views (Backlog #80).

Deterministic, offline rollups over engagement snapshots the operator supplies:

* **Exposure score** — a transparent, capped weighted sum of still-open findings
  per severity, with a matching host breakdown.
* **Risk trend** — weekly open-finding and risk points over a bounded lookback
  window, computed from supplied ``opened_at``/``closed_at`` dates only.
* **Portfolio** — multi-engagement totals (engagements, assets, credentials,
  findings, severity mix) with the riskiest engagements ranked.
* **Role views** — one result rendered for ``operator`` (per-engagement detail),
  ``viewer`` (aggregate only, no hosts/finding detail) or ``auditor`` (all
  detail plus finding dates). Credential values are never read or echoed.

There is no wall-clock dependency, store read, model, network or execution;
sandbox mode returns a deterministic canned rollup.
"""

from __future__ import annotations

import copy
import re
from datetime import date, datetime, timedelta
from typing import Any

LIMITATIONS = (
    "Offline executive rollup only: exposure scores and trends are "
    "deterministic weighted sums over the engagement snapshots you supply "
    "(no live telemetry, store read, wall clock, model or network); role "
    "views filter the same computed result (viewer = aggregates only, "
    "operator = per-engagement detail, auditor = detail plus finding dates) "
    "and credential values are never read or echoed. This is a prioritisation "
    "aid, not a certified risk assessment."
)

MAX_ENGAGEMENTS = 100
MAX_FINDINGS = 2000
DEFAULT_AS_OF = date(2020, 1, 1)
LEDGER_SCORE = 40

ROLES = ("operator", "viewer", "auditor")

_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SEVERITY_ALIASES = {
    "INFORMATIONAL": "INFO",
    "INFORMATION": "INFO",
    "MED": "MEDIUM",
    "CRIT": "CRITICAL",
    "CRITICAL/HIGH": "CRITICAL",
}
_CLOSED_STATUSES = {"closed", "fixed", "resolved", "done", "mitigated"}

_WEIGHTS = {
    "CRITICAL": 25,
    "HIGH": 12,
    "MEDIUM": 4,
    "LOW": 1,
    "INFO": 0,
}

_CWE_RE = re.compile(r"(\d{1,5})")

_ROLE_REDACTIONS = {
    "viewer": ["finding_detail", "host_detail", "asset_counts", "credential_counts"],
    "operator": ["finding_dates"],
    "auditor": [],
}


def _text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _to_date(value: Any, field: str) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    text = _text(value, 40)
    if not text:
        raise ValueError(f"{field} is required")
    try:
        return date.fromisoformat(text[:10])
    except ValueError as exc:
        raise ValueError(f"invalid {field} date {text!r}") from exc


def _severity(value: Any) -> str:
    label = _text(value, 40).upper()
    label = _SEVERITY_ALIASES.get(label, label)
    return label if label in _SEVERITIES else "UNKNOWN"


def _normalize_cwe(value: Any) -> str:
    text = _text(value, 40).upper()
    if not text:
        return ""
    match = _CWE_RE.search(text)
    return f"CWE-{match.group(1)}" if match else ""


def _band(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 40:
        return "high"
    if score >= 15:
        return "moderate"
    if score > 0:
        return "low"
    return "none"


def _score(weights: dict[str, int]) -> int:
    total = sum(_WEIGHTS.get(key, 0) * count for key, count in weights.items())
    return min(100, total * 2)


def _severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = dict.fromkeys(_SEVERITIES, 0)
    for finding in findings:
        if finding["state"] == "open":
            counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    return counts


def _derive_as_of(engagements: list[Any]) -> date:
    candidates: list[date] = []
    for engagement in engagements:
        if not isinstance(engagement, dict):
            continue
        for finding in engagement.get("findings") or []:
            if not isinstance(finding, dict):
                continue
            for key in (
                "opened_at",
                "discovered_at",
                "first_seen",
                "closed_at",
                "fixed_at",
            ):
                if finding.get(key):
                    candidates.append(_to_date(finding[key], key))
    return max(candidates) if candidates else DEFAULT_AS_OF


def _asset_host(asset: Any) -> str:
    if isinstance(asset, dict):
        return _text(asset.get("host") or asset.get("target") or asset.get("ip"), 120)
    return _text(asset, 120)


def normalize_engagements(engagements: list[Any], as_of: date) -> list[dict[str, Any]]:
    """Validate engagement snapshots and normalise their open findings."""
    if not isinstance(engagements, list):
        raise ValueError("engagements must be a list")
    if len(engagements) > MAX_ENGAGEMENTS:
        raise ValueError(f"at most {MAX_ENGAGEMENTS} engagements allowed")
    rows: list[dict[str, Any]] = []
    total_findings = 0
    for index, item in enumerate(engagements):
        if not isinstance(item, dict):
            raise ValueError(f"engagements[{index}] must be an object")
        name = _text(item.get("name") or item.get("id"), 200) or (
            f"engagement-{index + 1}"
        )
        engagement_id = _text(item.get("id"), 120) or name
        findings_raw = item.get("findings")
        if findings_raw is None:
            findings_raw = []
        if not isinstance(findings_raw, list):
            raise ValueError(f"engagements[{index}].findings must be a list")
        findings: list[dict[str, Any]] = []
        for position, finding in enumerate(findings_raw):
            if not isinstance(finding, dict):
                raise ValueError(
                    f"engagements[{index}].findings[{position}] must be an object"
                )
            total_findings += 1
            if total_findings > MAX_FINDINGS:
                raise ValueError(f"at most {MAX_FINDINGS} findings allowed")
            title = (
                _text(finding.get("name") or finding.get("title"), 200) or "h4k finding"
            )
            opened_at = _to_date(
                finding.get("opened_at")
                or finding.get("discovered_at")
                or finding.get("first_seen"),
                f"engagements[{index}].findings[{position}].opened_at",
            )
            closed_raw = finding.get("closed_at") or finding.get("fixed_at")
            status = _text(finding.get("status"), 40).lower()
            closed_at = (
                _to_date(
                    closed_raw,
                    f"engagements[{index}].findings[{position}].closed_at",
                )
                if closed_raw
                else (as_of if status in _CLOSED_STATUSES else None)
            )
            if closed_at is not None and closed_at < opened_at:
                raise ValueError(
                    f"engagements[{index}].findings[{position}].closed_at "
                    "is before opened_at"
                )
            findings.append(
                {
                    "name": title,
                    "severity": _severity(finding.get("severity")),
                    "host": _text(finding.get("host") or finding.get("target"), 120),
                    "cwe": _normalize_cwe(finding.get("cwe")),
                    "state": "closed" if closed_at is not None else "open",
                    "opened_at": opened_at.isoformat(),
                    "closed_at": closed_at.isoformat() if closed_at else None,
                }
            )
        assets_raw = item.get("assets")
        if assets_raw is None:
            assets_raw = []
        if not isinstance(assets_raw, list):
            raise ValueError(f"engagements[{index}].assets must be a list")
        credentials_raw = item.get("credentials")
        if credentials_raw is None:
            credentials_raw = []
        if not isinstance(credentials_raw, list):
            raise ValueError(f"engagements[{index}].credentials must be a list")
        hosts = {finding["host"] for finding in findings if finding["host"]}
        hosts.update(
            host for host in (_asset_host(asset) for asset in assets_raw) if host
        )
        findings.sort(
            key=lambda row: (
                row["opened_at"],
                row["name"],
                row["host"],
                row["severity"],
            )
        )
        rows.append(
            {
                "id": engagement_id,
                "name": name,
                "assets": len(hosts),
                "credentials": len(credentials_raw),
                "findings": findings,
            }
        )
    rows.sort(key=lambda row: (row["name"], row["id"]))
    return rows


def _open_findings(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        finding
        for row in rows
        for finding in row["findings"]
        if finding["state"] == "open"
    ]


def _exposure(findings: list[dict[str, Any]]) -> dict[str, Any]:
    counts = _severity_counts(findings)
    score = _score(counts)
    return {
        "score": score,
        "band": _band(score),
        "open_findings": sum(counts.values()),
        "severity": counts,
    }


def _host_exposure(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_host: dict[str, dict[str, int]] = {}
    for finding in findings:
        host = finding["host"] or "(unlabelled)"
        bucket = by_host.setdefault(host, dict.fromkeys(_SEVERITIES, 0))
        bucket[finding["severity"]] = bucket.get(finding["severity"], 0) + 1
    rows: list[dict[str, Any]] = [
        {
            "host": host,
            "score": _score(counts),
            "band": _band(_score(counts)),
            "findings": sum(counts.values()),
        }
        for host, counts in by_host.items()
    ]
    rows.sort(key=lambda row: (-row["score"], -row["findings"], row["host"]))
    return rows[:20]


def risk_trend(
    findings: list[dict[str, Any]], as_of: date, days: int = 30
) -> list[dict[str, Any]]:
    """Weekly open count and exposure-score points over a bounded window."""
    days = max(7, min(int(days), 365))
    start = as_of - timedelta(days=days)
    points = [start]
    cursor = start + timedelta(days=7)
    while cursor < as_of:
        points.append(cursor)
        cursor += timedelta(days=7)
    if points[-1] != as_of:
        points.append(as_of)
    series: list[dict[str, Any]] = []
    for point in points:
        counts = dict.fromkeys(_SEVERITIES, 0)
        for finding in findings:
            opened = date.fromisoformat(finding["opened_at"])
            closed = (
                date.fromisoformat(finding["closed_at"])
                if finding["closed_at"]
                else None
            )
            if opened <= point and (closed is None or closed > point):
                counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
        series.append(
            {
                "date": point.isoformat(),
                "open": sum(counts.values()),
                "risk": _score(counts),
            }
        )
    return series


def _role(value: Any) -> str:
    role = _text(value, 40).lower() or "operator"
    if role not in ROLES:
        raise ValueError(f"unknown role {value!r}; choose from " + ", ".join(ROLES))
    return role


def apply_role(result: dict[str, Any], role: Any) -> dict[str, Any]:
    """Render a computed rollup for the requested operator/viewer/auditor role."""
    selected = _role(role)
    rendered = copy.deepcopy(result)
    if selected == "viewer":
        rendered["exposure"].pop("hosts", None)
        for engagement in rendered["engagements"]:
            for key in ("findings", "assets", "credentials"):
                engagement.pop(key, None)
    elif selected == "operator":
        for engagement in rendered["engagements"]:
            for finding in engagement["findings"]:
                finding.pop("opened_at", None)
                finding.pop("closed_at", None)
    rendered["role"] = selected
    rendered["role_view"] = {
        "role": selected,
        "sections": [
            "as_of",
            "role",
            "exposure",
            "trend",
            "portfolio",
            "engagements",
            "role_view",
            "limitations",
            "sandbox",
        ],
        "redacted": list(_ROLE_REDACTIONS[selected]),
    }
    return rendered


def analyze(
    engagements: list[Any] | None = None,
    as_of: Any = None,
    role: Any = "operator",
    trend_days: int = 30,
) -> dict[str, Any]:
    """Compute the offline executive/portfolio rollup from supplied snapshots."""
    engagements = engagements or []
    if not engagements:
        raise ValueError("at least one engagement is required")
    as_of_date = _to_date(as_of, "as_of") if as_of else _derive_as_of(engagements)
    rows = normalize_engagements(engagements, as_of_date)
    open_findings = _open_findings(rows)
    exposure = _exposure(open_findings)
    exposure["hosts"] = _host_exposure(open_findings)
    portfolio_findings = [finding for row in rows for finding in row["findings"]]
    portfolio = {
        "engagements": len(rows),
        "assets": sum(row["assets"] for row in rows),
        "credentials": sum(row["credentials"] for row in rows),
        "findings": len(portfolio_findings),
        "open_findings": len(open_findings),
        "by_severity": _severity_counts(open_findings),
        "exposure_score": exposure["score"],
        "exposure_band": exposure["band"],
        "top_risks": [],
    }
    detailed: list[dict[str, Any]] = []
    for row in rows:
        row_exposure = _exposure(
            [finding for finding in row["findings"] if finding["state"] == "open"]
        )
        detailed.append(
            {
                "id": row["id"],
                "name": row["name"],
                "assets": row["assets"],
                "credentials": row["credentials"],
                "exposure": row_exposure,
                "findings": [dict(finding) for finding in row["findings"]],
            }
        )
    detailed.sort(
        key=lambda row: (
            -row["exposure"]["score"],
            row["name"],
            row["id"],
        )
    )
    portfolio["top_risks"] = [
        {
            "engagement_id": row["id"],
            "name": row["name"],
            "score": row["exposure"]["score"],
            "band": row["exposure"]["band"],
        }
        for row in detailed[:5]
    ]
    result = {
        "as_of": as_of_date.isoformat(),
        "role": "operator",
        "exposure": exposure,
        "trend": risk_trend(portfolio_findings, as_of_date, trend_days),
        "portfolio": portfolio,
        "engagements": detailed,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }
    return apply_role(result, role)


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger engagements whose exposure score crosses the high-risk band."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for engagement in result.get("engagements") or []:
        exposure = engagement.get("exposure") or {}
        try:
            score = int(exposure.get("score") or 0)
        except (TypeError, ValueError):
            score = 0
        if score < LEDGER_SCORE:
            continue
        name = f"exec: high exposure: {engagement.get('name', 'engagement')}"[:200]
        if name in seen:
            continue
        seen.add(name)
        band = _text(exposure.get("band"), 40) or _band(score)
        severity = {
            "critical": "CRITICAL",
            "high": "HIGH",
            "moderate": "MEDIUM",
        }.get(band, "LOW")
        rows.append(
            {
                "host": host,
                "name": name,
                "severity": severity,
                "cwe": "",
                "module": "exec-exposure",
                "reference": "EXPOSURE",
                "detail": (
                    f"score={score} band={band} "
                    f"open={exposure.get('open_findings', 0)}"
                )[:400],
            }
        )
    return rows


def sandbox_result(role: Any = "operator") -> dict[str, Any]:
    """Deterministic canned rollup for sandbox mode and CI."""
    result = analyze(
        as_of="2020-03-01",
        role=role,
        trend_days=14,
        engagements=[
            {
                "id": "eng-alpha",
                "name": "Alpha HQ",
                "findings": [
                    {
                        "name": "SQL injection in login form",
                        "severity": "CRITICAL",
                        "host": "10.10.10.5",
                        "cwe": "89",
                        "opened_at": "2020-01-01",
                    },
                    {
                        "name": "Reflected XSS in search",
                        "severity": "MEDIUM",
                        "host": "10.10.10.9",
                        "cwe": "79",
                        "opened_at": "2020-02-25",
                    },
                ],
                "assets": [{"host": "10.10.10.5"}, {"host": "10.10.10.9"}],
                "credentials": [{"user": "operator"}],
            },
            {
                "id": "eng-beta",
                "name": "Beta DC",
                "findings": [
                    {
                        "name": "Outdated Apache",
                        "severity": "LOW",
                        "host": "10.10.20.5",
                        "cwe": "1104",
                        "opened_at": "2020-01-10",
                        "closed_at": "2020-01-15",
                    },
                    {
                        "name": "Weak TLS cipher",
                        "severity": "HIGH",
                        "host": "10.10.20.5",
                        "cwe": "327",
                        "opened_at": "2020-02-01",
                    },
                ],
                "assets": ["10.10.20.5"],
                "credentials": [],
            },
        ],
    )
    result["sandbox"] = True
    return result
