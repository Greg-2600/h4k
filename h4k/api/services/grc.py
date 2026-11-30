"""GRC tracking: SLA ageing, risk acceptance and compliance crosswalk (Backlog #79).

Offline governance helpers for the findings an engagement already holds:

* **SLA ageing + burndown** — each finding gets a due date from a per-severity
  policy, an age in days, an ``overdue``/``due_soon``/``on_track`` state and an
  ageing bucket. A deterministic weekly burndown is computed over a bounded
  lookback window from the supplied open/close dates.
* **Risk acceptance** — acceptances carry a reason, a signer and an explicit
  expiry. Only an active, signed acceptance is reported as active; expired or
  revoked acceptances are inert and never silently suppress anything.
* **Compliance crosswalk** — a small curated CWE → CIS Controls v8 / NIST SP
  800-53 Rev. 5 / PCI DSS v4.0 map, with an honest "unmapped" result for CWEs
  outside the curated subset.

All dates are pure calendar arithmetic over operator-supplied values (there is
no wall-clock dependency), nothing is fetched, executed or persisted by the
service itself, and no model or network is used. Sandbox mode returns canned
data.
"""

from __future__ import annotations

import re
from datetime import date, datetime, timedelta
from typing import Any

LIMITATIONS = (
    "Offline governance aid only: SLA due dates and burndown are calendar "
    "arithmetic over the dates you supply (no ticketing integration, "
    "scheduling or wall-clock default), risk acceptances are evaluated from "
    "the supplied signer/expiry fields and are not cryptographically signed, "
    "and the CIS/NIST/PCI crosswalk is a small curated illustrative subset of "
    "each framework — not a certified control assessment. No network, "
    "framework feed, model or external dataset is used."
)

MAX_FINDINGS = 200
MAX_ACCEPTANCES = 100
MAX_CWE_IDS = 50
DUE_SOON_DAYS = 3
DEFAULT_AS_OF = date(2020, 1, 1)

DEFAULT_SLA_DAYS: dict[str, int] = {
    "CRITICAL": 7,
    "HIGH": 14,
    "MEDIUM": 30,
    "LOW": 90,
    "INFO": 180,
}

_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SEVERITY_ALIASES = {
    "INFORMATIONAL": "INFO",
    "INFORMATION": "INFO",
    "MED": "MEDIUM",
    "CRIT": "CRITICAL",
    "CRITICAL/HIGH": "CRITICAL",
}

_CLOSED_STATUSES = {"closed", "fixed", "resolved", "done", "mitigated"}

_CWE_RE = re.compile(r"(\d{1,5})")

FRAMEWORKS: dict[str, str] = {
    "cis": "CIS Critical Security Controls v8",
    "nist": "NIST SP 800-53 Rev. 5",
    "pci": "PCI DSS v4.0",
}

CONTROLS: dict[str, dict[str, str]] = {
    "cis": {
        "4.1": "Secure Configuration Process",
        "4.2": "Secure Configuration for Network Infrastructure",
        "4.7": "Manage Default Accounts",
        "5.2": "Use Unique Passwords",
        "16.1": "Application Security",
        "16.11": "Leverage Vetted Components",
    },
    "nist": {
        "AC-2": "Account Management",
        "CM-6": "Configuration Settings",
        "SA-11": "Developer Testing and Evaluation",
        "SC-7": "Boundary Protection",
        "SC-8": "Transmission Confidentiality and Integrity",
        "SC-13": "Cryptographic Protection",
        "SI-2": "Flaw Remediation",
        "SI-10": "Information Input Validation",
    },
    "pci": {
        "2.2": "System Configuration Standards",
        "2.2.1": "Default Accounts",
        "3.5": "Strong Cryptography",
        "4.2": "Strong Cryptography in Transit",
        "6.2": "Secure Development",
        "6.3": "Vulnerability Management",
        "6.4": "Public-facing Web Applications",
        "8.2": "User Identification and Authentication",
        "8.3": "Strong Authentication",
    },
}

CWE_TITLES: dict[str, str] = {
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Path Traversal",
    "CWE-78": "OS Command Injection",
    "CWE-79": "Cross-site Scripting",
    "CWE-89": "SQL Injection",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-327": "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-918": "Server-Side Request Forgery",
    "CWE-1104": "Use of Unmaintained Third Party Components",
    "CWE-1392": "Use of Default Credentials",
}

CWE_CONTROLS: dict[str, dict[str, tuple[str, ...]]] = {
    "CWE-20": {"cis": ("16.1",), "nist": ("SI-10",), "pci": ("6.2",)},
    "CWE-22": {"cis": ("16.1",), "nist": ("SI-10",), "pci": ("6.2",)},
    "CWE-78": {"cis": ("16.1",), "nist": ("SI-10",), "pci": ("6.2",)},
    "CWE-79": {
        "cis": ("16.1",),
        "nist": ("SI-10",),
        "pci": ("6.2", "6.4"),
    },
    "CWE-89": {
        "cis": ("16.1",),
        "nist": ("SI-10",),
        "pci": ("6.2", "6.4"),
    },
    "CWE-319": {"cis": ("4.2",), "nist": ("SC-8",), "pci": ("4.2",)},
    "CWE-327": {
        "cis": ("4.2",),
        "nist": ("SC-13",),
        "pci": ("3.5", "4.2"),
    },
    "CWE-502": {"cis": ("16.1",), "nist": ("SI-10",), "pci": ("6.2",)},
    "CWE-798": {
        "cis": ("4.7", "5.2"),
        "nist": ("AC-2", "CM-6"),
        "pci": ("2.2.1", "8.2"),
    },
    "CWE-918": {
        "cis": ("4.2", "16.1"),
        "nist": ("SC-7", "SI-10"),
        "pci": ("6.2",),
    },
    "CWE-1104": {
        "cis": ("16.11",),
        "nist": ("SA-11", "SI-2"),
        "pci": ("6.2", "6.3"),
    },
    "CWE-1392": {
        "cis": ("4.7", "5.2"),
        "nist": ("AC-2", "CM-6"),
        "pci": ("2.2.1", "8.2"),
    },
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


def _sla_policy(sla_days: dict[str, Any] | None) -> dict[str, int]:
    policy = dict(DEFAULT_SLA_DAYS)
    if not sla_days:
        return policy
    if not isinstance(sla_days, dict):
        raise ValueError("sla_days must be an object")
    for key, value in sla_days.items():
        severity = _SEVERITY_ALIASES.get(
            str(key).strip().upper(), str(key).strip().upper()
        )
        if severity not in _SEVERITIES:
            raise ValueError(f"unknown severity in sla_days: {key!r}")
        try:
            days = int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"sla_days[{key}] must be an integer") from exc
        if not 1 <= days <= 3650:
            raise ValueError(f"sla_days[{key}] must be between 1 and 3650")
        policy[severity] = days
    return policy


def _derive_as_of(findings: list[Any], acceptances: list[Any]) -> date:
    candidates: list[date] = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        for key in (
            "opened_at",
            "discovered_at",
            "first_seen",
            "closed_at",
            "fixed_at",
        ):
            if item.get(key):
                candidates.append(_to_date(item[key], key))
    for item in acceptances:
        if not isinstance(item, dict):
            continue
        if item.get("accepted_at"):
            candidates.append(_to_date(item["accepted_at"], "accepted_at"))
    return max(candidates) if candidates else DEFAULT_AS_OF


def _ageing_bucket(age_days: int) -> str:
    if age_days <= 7:
        return "0-7"
    if age_days <= 30:
        return "8-30"
    if age_days <= 90:
        return "31-90"
    return "90+"


def normalize_findings(
    findings: list[Any],
    as_of: date,
    sla_days: dict[str, int] | None = None,
) -> list[dict[str, Any]]:
    """Validate findings and derive SLA state, age and bucket for each."""
    if not isinstance(findings, list):
        raise ValueError("findings must be a list")
    if len(findings) > MAX_FINDINGS:
        raise ValueError(f"at most {MAX_FINDINGS} findings allowed")
    policy = _sla_policy(sla_days)
    rows: list[dict[str, Any]] = []
    for index, item in enumerate(findings):
        if not isinstance(item, dict):
            raise ValueError(f"findings[{index}] must be an object")
        name = _text(item.get("name") or item.get("title"), 200) or "h4k finding"
        opened_at = _to_date(
            item.get("opened_at")
            or item.get("discovered_at")
            or item.get("first_seen"),
            f"findings[{index}].opened_at",
        )
        closed_raw = item.get("closed_at") or item.get("fixed_at")
        status = _text(item.get("status"), 40).lower()
        closed_at = (
            _to_date(closed_raw, f"findings[{index}].closed_at")
            if closed_raw
            else (as_of if status in _CLOSED_STATUSES else None)
        )
        if closed_at is not None and closed_at < opened_at:
            raise ValueError(f"findings[{index}].closed_at is before opened_at")
        severity = _severity(item.get("severity"))
        sla = policy.get(severity, policy["INFO"])
        due_at = opened_at + timedelta(days=sla)
        end = closed_at or as_of
        age_days = max(0, (end - opened_at).days)
        if closed_at is not None:
            late = closed_at > due_at
            state = "closed_late" if late else "closed_on_time"
            days_overdue = max(0, (closed_at - due_at).days)
            days_left = 0
        else:
            days_overdue = max(0, (as_of - due_at).days)
            days_left = max(0, (due_at - as_of).days)
            if as_of > due_at:
                state = "overdue"
            elif days_left <= DUE_SOON_DAYS:
                state = "due_soon"
            else:
                state = "on_track"
        rows.append(
            {
                "id": _text(item.get("id"), 120) or name,
                "name": name,
                "host": _text(item.get("host") or item.get("target"), 120),
                "severity": severity,
                "cwe": _normalize_cwe(item.get("cwe")),
                "owner": _text(item.get("owner"), 120),
                "opened_at": opened_at.isoformat(),
                "closed_at": closed_at.isoformat() if closed_at else None,
                "due_at": due_at.isoformat(),
                "sla_days": sla,
                "age_days": age_days,
                "days_left": days_left,
                "days_overdue": days_overdue,
                "ageing_bucket": _ageing_bucket(age_days),
                "state": state,
                "closed": closed_at is not None,
            }
        )
    rows.sort(key=lambda row: (row["opened_at"], row["name"], row["id"]))
    return rows


def sla_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Counts by SLA state plus ageing buckets over the still-open items."""
    open_rows = [row for row in rows if not row["closed"]]
    states = {
        "overdue": sum(1 for row in rows if row["state"] == "overdue"),
        "due_soon": sum(1 for row in rows if row["state"] == "due_soon"),
        "on_track": sum(1 for row in rows if row["state"] == "on_track"),
        "closed_on_time": sum(1 for row in rows if row["state"] == "closed_on_time"),
        "closed_late": sum(1 for row in rows if row["state"] == "closed_late"),
    }
    ageing = dict.fromkeys(("0-7", "8-30", "31-90", "90+"), 0)
    for row in open_rows:
        ageing[row["ageing_bucket"]] += 1
    return {
        "total": len(rows),
        "open": len(open_rows),
        "closed": len(rows) - len(open_rows),
        **states,
        "ageing": ageing,
    }


def burndown(
    rows: list[dict[str, Any]],
    as_of: date,
    days: int = 30,
) -> list[dict[str, Any]]:
    """Weekly open-finding counts over a bounded lookback window."""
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
        opened = [
            date.fromisoformat(row["opened_at"])
            for row in rows
            if date.fromisoformat(row["opened_at"]) <= point
        ]
        closed = [
            date.fromisoformat(row["closed_at"])
            for row in rows
            if row["closed_at"] and date.fromisoformat(row["closed_at"]) <= point
        ]
        series.append(
            {
                "date": point.isoformat(),
                "open": max(0, len(opened) - len(closed)),
            }
        )
    return series


def normalize_acceptances(
    acceptances: list[Any],
    as_of: date,
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Validate risk acceptances and evaluate their state as of ``as_of``."""
    if not isinstance(acceptances, list):
        raise ValueError("acceptances must be a list")
    if len(acceptances) > MAX_ACCEPTANCES:
        raise ValueError(f"at most {MAX_ACCEPTANCES} acceptances allowed")
    index: dict[str, str] = {}
    for row in findings:
        index[row["id"]] = row["name"]
        index.setdefault(row["name"], row["name"])
    rows: list[dict[str, Any]] = []
    for position, item in enumerate(acceptances):
        if not isinstance(item, dict):
            raise ValueError(f"acceptances[{position}] must be an object")
        finding = _text(
            item.get("finding_id") or item.get("finding") or item.get("id"),
            200,
        )
        if not finding:
            raise ValueError(f"acceptances[{position}].finding is required")
        reason = _text(item.get("reason"), 400)
        if not reason:
            raise ValueError(f"acceptances[{position}].reason is required")
        signer = _text(item.get("signer"), 120)
        if not signer:
            raise ValueError(f"acceptances[{position}].signer is required")
        accepted_at = _to_date(
            item.get("accepted_at"),
            f"acceptances[{position}].accepted_at",
        )
        expires_at = _to_date(
            item.get("expires_at"),
            f"acceptances[{position}].expires_at",
        )
        if expires_at <= accepted_at:
            raise ValueError(
                f"acceptances[{position}].expires_at must be after accepted_at"
            )
        revoked = bool(item.get("revoked")) or (
            _text(item.get("status"), 40).lower() == "revoked"
        )
        if revoked:
            state = "revoked"
        elif as_of < accepted_at:
            state = "pending"
        elif as_of >= expires_at:
            state = "expired"
        else:
            state = "active"
        days_remaining = max(0, (expires_at - as_of).days) if state == "active" else 0
        rows.append(
            {
                "finding": finding,
                "matched_finding": index.get(finding, ""),
                "reason": reason,
                "signer": signer,
                "accepted_at": accepted_at.isoformat(),
                "expires_at": expires_at.isoformat(),
                "state": state,
                "revoked": revoked,
                "days_remaining": days_remaining,
            }
        )
    rows.sort(key=lambda row: (row["expires_at"], row["finding"], row["signer"]))
    return rows


def acceptance_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Counts by acceptance state; only ``active`` means currently accepted."""
    return {
        "total": len(rows),
        "active": sum(1 for row in rows if row["state"] == "active"),
        "expired": sum(1 for row in rows if row["state"] == "expired"),
        "revoked": sum(1 for row in rows if row["state"] == "revoked"),
        "pending": sum(1 for row in rows if row["state"] == "pending"),
    }


def _frameworks(values: list[Any] | None) -> list[str]:
    if not values:
        return list(FRAMEWORKS)
    selected: list[str] = []
    for value in values:
        key = _text(value, 40).lower()
        if key not in FRAMEWORKS:
            raise ValueError(
                f"unknown framework {value!r}; choose from "
                + ", ".join(sorted(FRAMEWORKS))
            )
        if key not in selected:
            selected.append(key)
    return selected


def compliance_crosswalk(
    findings: list[dict[str, Any]],
    cwe_ids: list[Any] | None,
    frameworks: list[Any] | None,
) -> dict[str, Any]:
    """Map finding/CWE ids onto the curated framework controls."""
    if cwe_ids is None:
        cwe_ids = []
    if not isinstance(cwe_ids, list):
        raise ValueError("cwe_ids must be a list")
    if len(cwe_ids) > MAX_CWE_IDS:
        raise ValueError(f"at most {MAX_CWE_IDS} cwe_ids allowed")
    selected = _frameworks(frameworks)
    by_cwe: dict[str, list[str]] = {}
    for row in findings:
        if row["cwe"]:
            by_cwe.setdefault(row["cwe"], []).append(row["name"])
    for value in cwe_ids:
        cwe = _normalize_cwe(value)
        if not cwe:
            raise ValueError(f"invalid cwe id {value!r}")
        by_cwe.setdefault(cwe, [])
    entries: list[dict[str, Any]] = []
    for cwe in sorted(by_cwe, key=lambda item: int(item.split("-")[1])):
        mapping = CWE_CONTROLS.get(cwe, {})
        controls = {
            framework: [
                {
                    "id": control,
                    "title": CONTROLS[framework].get(control, ""),
                }
                for control in mapping.get(framework, ())
            ]
            for framework in selected
        }
        names = sorted(set(by_cwe[cwe]))
        entries.append(
            {
                "cwe": cwe,
                "title": CWE_TITLES.get(cwe, ""),
                "mapped": bool(mapping),
                "findings": names,
                "controls": controls,
            }
        )
    framework_rows: list[dict[str, Any]] = []
    for framework in selected:
        controls_seen: set[str] = set()
        mapped = 0
        for entry in entries:
            ids = {item["id"] for item in entry["controls"][framework]}
            if ids:
                mapped += 1
                controls_seen.update(ids)
        framework_rows.append(
            {
                "key": framework,
                "name": FRAMEWORKS[framework],
                "controls": len(controls_seen),
                "mapped_cwes": mapped,
            }
        )
    return {
        "entries": entries,
        "summary": {
            "cwe_count": len(entries),
            "mapped_cwes": sum(1 for entry in entries if entry["mapped"]),
            "unmapped_cwes": [entry["cwe"] for entry in entries if not entry["mapped"]],
            "frameworks": framework_rows,
        },
    }


def analyze(
    findings: list[Any] | None = None,
    acceptances: list[Any] | None = None,
    as_of: Any = None,
    sla_days: dict[str, Any] | None = None,
    cwe_ids: list[Any] | None = None,
    frameworks: list[Any] | None = None,
    burndown_days: int = 30,
) -> dict[str, Any]:
    """Compute the offline GRC view from operator-supplied inputs."""
    findings = findings or []
    acceptances = acceptances or []
    cwe_ids = cwe_ids or []
    if not (findings or acceptances or cwe_ids):
        raise ValueError("at least one finding, acceptance or cwe id is required")
    as_of_date = (
        _to_date(as_of, "as_of") if as_of else _derive_as_of(findings, acceptances)
    )
    rows = normalize_findings(findings, as_of_date, sla_days)
    acc_rows = normalize_acceptances(acceptances, as_of_date, rows)
    crosswalk = compliance_crosswalk(rows, cwe_ids, frameworks)
    summary = {
        "findings": len(rows),
        "overdue": sum(1 for row in rows if row["state"] == "overdue"),
        "active_acceptances": sum(1 for row in acc_rows if row["state"] == "active"),
        "expired_acceptances": sum(1 for row in acc_rows if row["state"] == "expired"),
        "mapped_cwes": crosswalk["summary"]["mapped_cwes"],
    }
    return {
        "as_of": as_of_date.isoformat(),
        "sla": {
            "policy": _sla_policy(sla_days),
            "items": rows,
            "summary": sla_summary(rows),
            "burndown": burndown(rows, as_of_date, burndown_days),
        },
        "risk_acceptance": {
            "items": acc_rows,
            "summary": acceptance_summary(acc_rows),
        },
        "compliance": crosswalk,
        "summary": summary,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger actionable governance gaps (SLA breaches, expired acceptances)."""
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in (result.get("sla") or {}).get("items") or []:
        if item.get("state") != "overdue":
            continue
        name = f"grc: SLA breach: {item.get('name', 'finding')}"[:200]
        key = (name, "grc-sla")
        if key in seen:
            continue
        seen.add(key)
        rows.append(
            {
                "host": host,
                "name": name,
                "severity": (
                    item.get("severity")
                    if item.get("severity") in _SEVERITIES
                    else "MEDIUM"
                ),
                "cwe": item.get("cwe") or "",
                "module": "grc-sla",
                "reference": "SLA",
                "detail": (
                    f"open {item.get('age_days', 0)}d, "
                    f"overdue {item.get('days_overdue', 0)}d "
                    f"(sla {item.get('sla_days', 0)}d)"
                )[:400],
            }
        )
    for item in (result.get("risk_acceptance") or {}).get("items") or []:
        if item.get("state") != "expired":
            continue
        name = f"grc: expired risk acceptance: {item.get('finding', '')}"[:200]
        key = (name, "grc-risk")
        if key in seen:
            continue
        seen.add(key)
        rows.append(
            {
                "host": host,
                "name": name,
                "severity": "MEDIUM",
                "cwe": "",
                "module": "grc-risk",
                "reference": "RISK-ACCEPT",
                "detail": (
                    f"signer={item.get('signer', '')} "
                    f"expired={item.get('expires_at', '')} "
                    "(acceptance is inert)"
                )[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned result for sandbox mode and CI."""
    result = analyze(
        as_of="2020-03-01",
        findings=[
            {
                "id": "F-1",
                "name": "SQL injection in login form",
                "severity": "HIGH",
                "host": "10.10.10.5",
                "cwe": "89",
                "opened_at": "2020-01-01",
            },
            {
                "id": "F-2",
                "name": "Reflected XSS in search",
                "severity": "LOW",
                "host": "10.10.10.9",
                "cwe": "CWE-79",
                "opened_at": "2020-02-25",
            },
            {
                "id": "F-3",
                "name": "Outdated Apache",
                "severity": "MEDIUM",
                "host": "10.10.10.9",
                "cwe": "1104",
                "opened_at": "2020-01-10",
                "closed_at": "2020-01-15",
            },
        ],
        acceptances=[
            {
                "finding_id": "F-1",
                "reason": "Compensating WAF rule in place until the rewrite",
                "signer": "risk-owner@lab",
                "accepted_at": "2020-01-05",
                "expires_at": "2020-02-01",
            },
            {
                "finding_id": "F-2",
                "reason": "Accepted until the next release window",
                "signer": "security-lead@lab",
                "accepted_at": "2020-02-01",
                "expires_at": "2020-12-31",
            },
        ],
        cwe_ids=["CWE-918"],
    )
    result["sandbox"] = True
    return result
