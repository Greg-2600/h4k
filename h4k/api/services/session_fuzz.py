"""Header/cookie session fuzz — auth-bypass leads (#56).

Authentication bypass is often not a clever payload but a missing check: the
endpoint still renders the authenticated page when the session cookie is
removed, when the bearer header is emptied, when a role parameter is appended
or when an identity header is duplicated in a different case. Replaying those
mutations against one endpoint of your own is cheap; judging the results by eye
is not.

This module turns operator-supplied observations into deterministic leads. The
operator supplies a baseline observation (was the response authenticated? was
it privileged?) and one row per replay with what changed — strip a carrier,
empty it, swap its value for a null/boolean/admin value, inject a role
parameter, change the carrier's case or duplicate it. The module classifies
each row, aggregates the confirmed-looking replays into two findings
(`auth_bypass` and `privilege_escalation`), scores the result and can ledger it
on the labeled host scope-checked.

Nothing is sent: every status, flag and marker is pasted by the operator. The
module never opens a socket, launches a process, reads a file, touches the
clock, calls a model or bundles a dataset. A surviving marker is a lead, not
proof — state-changing side effects, cache intervals and CSRF tokens still need
human confirmation. Markers are used for comparison only and are never echoed.
Sandbox mode returns a canned result.
"""

from __future__ import annotations

from typing import Any

LIMITATIONS = (
    "Offline header/cookie session-fuzz triage only: the baseline and every "
    "replay are operator-supplied observations (status, authenticated flag, "
    "privileged flag, markers). This module does not send a request, open a "
    "socket, start a process, read a file, touch the clock, call a model or "
    "bundle a dataset. A surviving authenticated/privileged marker is a lead, "
    "not proof of exploitability: confirm it in a real browser session, check "
    "for cached or client-side rendering, and never treat a GET replay as "
    "authorization for state-changing actions. Marker values are compared and "
    "never echoed; only mutation names, carriers and observed flags are "
    "reported. Ledger entries are recorded on the labeled host only when it is "
    "in scope."
)

MAX_ITEMS = 200
MAX_TEXT = 2000
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_ORDER = {name: index for index, name in enumerate(VALID_SEVERITIES)}
SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 2, "INFO": 0}

MUTATIONS = ("strip", "empty", "swap", "role", "case", "duplicate")
MUTATION_SEVERITY = {
    "strip": "HIGH",
    "empty": "HIGH",
    "swap": "HIGH",
    "role": "HIGH",
    "case": "MEDIUM",
    "duplicate": "MEDIUM",
}
MUTATION_LABELS = {
    "strip": "removed the identity carrier",
    "empty": "sent the identity carrier with an empty value",
    "swap": "replaced the identity value with a null/boolean/admin value",
    "role": "injected a role/privilege parameter or header",
    "case": "changed the carrier name's case",
    "duplicate": "duplicated the identity carrier",
}
CWE_BY_KIND = {
    "auth_bypass": "CWE-287",
    "privilege_escalation": "CWE-639",
}

# kind -> (title, severity, category, detail, remediation, ATT&CK technique)
FINDING_META: dict[str, tuple[str, str, str, str, str, str]] = {
    "auth_bypass": (
        "Authentication survives a header/cookie mutation",
        "HIGH",
        "session",
        "At least one replay that removed, emptied, swapped, duplicated or "
        "case-varied an identity carrier still returned the authenticated "
        "response, so the endpoint may not enforce the session it presents.",
        "Authenticate from one canonical, server-validated source (signed "
        "session cookie or bearer token); reject requests when that carrier is "
        "missing, empty, duplicated or unrecognised before rendering.",
        "T1190",
    ),
    "privilege_escalation": (
        "Privileged content appears after an identity mutation",
        "CRITICAL",
        "session",
        "A mutated replay returned privileged content that the baseline did "
        "not, so a role parameter, swapped identity value or duplicate carrier "
        "may be trusted for authorization.",
        "Derive roles from the server-side session only; ignore client-supplied "
        "role/admin parameters and headers, and reject ambiguous duplicates.",
        "T1078",
    ),
}


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return _text(value).lower() in ("1", "true", "yes", "on")


def _status(value: Any) -> int | None:
    try:
        return int(value) if value is not None and value != "" else None
    except (TypeError, ValueError):
        return None


def _markers(raw: dict[str, Any], field: str) -> list[str]:
    value = raw.get(field)
    if isinstance(value, (list, tuple)):
        return [_text(item, MAX_TEXT) for item in value if _text(item, MAX_TEXT)]
    if isinstance(value, str) and value.strip():
        return [_text(value, MAX_TEXT)]
    return []


def _observed(raw: dict[str, Any], field: str, marker: str) -> bool:
    """Use an explicit flag when present, else look for the marker."""
    if field in raw and raw.get(field) is not None:
        return _bool(raw.get(field))
    marker = _text(marker, MAX_TEXT)
    if not marker:
        return False
    return any(marker in item for item in _markers(raw, "body_markers"))


def _finding(kind: str, targets: list[str], *, evidence: Any = None) -> dict[str, Any]:
    title, severity, category, detail, remediation, technique = FINDING_META[kind]
    unique = sorted({_text(target, 200) for target in targets if _text(target, 200)})
    return {
        "kind": kind,
        "title": title,
        "severity": severity,
        "category": category,
        "cwe": CWE_BY_KIND.get(kind, "CWE-287"),
        "technique": technique,
        "targets": unique[:20],
        "count": len(unique),
        "detail": detail,
        "remediation": remediation,
        "evidence": evidence if isinstance(evidence, dict) else {},
    }


def _sort_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        findings,
        key=lambda item: (SEVERITY_ORDER.get(item["severity"], 99), item["kind"]),
    )


def _probe_rows(raw: Any) -> list[dict[str, Any]]:
    if raw in (None, ""):
        raise ValueError("at least one probe observation is required")
    if not isinstance(raw, (list, tuple)):
        raise ValueError("probes must be a list of observations")
    if len(raw) > MAX_ITEMS:
        raise ValueError(f"at most {MAX_ITEMS} probe observations are accepted")
    rows = [item for item in raw if isinstance(item, dict)]
    if not rows:
        raise ValueError("at least one probe observation is required")
    return rows


def _baseline(raw: Any, authed_marker: str, privileged_marker: str) -> dict[str, Any]:
    if not isinstance(raw, dict) or not raw:
        raise ValueError("baseline observation is required")
    authed = _observed(raw, "authed", authed_marker)
    if not authed:
        raise ValueError(
            "baseline must be authenticated (set authed=true or include "
            "authed_marker in body_markers)"
        )
    return {
        "status": _status(raw.get("status")),
        "authed": True,
        "privileged": _observed(raw, "privileged", privileged_marker),
    }


def _severity(mutation: str, carrier: str) -> str:
    if mutation == "strip" and carrier in ("", "all", "*"):
        return "CRITICAL"
    return MUTATION_SEVERITY[mutation]


def _normalize_probe(
    raw: dict[str, Any],
    index: int,
    authed_marker: str,
    privileged_marker: str,
) -> dict[str, Any]:
    mutation = _text(raw.get("mutation"), 40).lower()
    if not mutation:
        raise ValueError(
            f"probe mutation is required (expected one of {', '.join(MUTATIONS)})"
        )
    if mutation not in MUTATIONS:
        raise ValueError(
            f"unsupported mutation {mutation} "
            f"(expected one of {', '.join(MUTATIONS)})"
        )
    kind = _text(raw.get("kind"), 40).lower() or "header"
    if kind not in ("header", "cookie", "all"):
        raise ValueError("kind must be header, cookie or all")
    carrier = _text(raw.get("carrier"), 200)
    if mutation == "strip" and kind == "all":
        carrier = "all"
    carrier = carrier or ("all" if mutation == "strip" else kind)
    name = _text(raw.get("name"), 200) or f"{mutation}-{kind}-{carrier}"
    authed = _observed(raw, "authed", authed_marker)
    privileged = _observed(raw, "privileged", privileged_marker)
    return {
        "name": name,
        "index": index,
        "kind": kind,
        "carrier": carrier,
        "mutation": mutation,
        "status": _status(raw.get("status")),
        "authed": authed,
        "privileged": privileged,
    }


def _classify(probe: dict[str, Any], baseline: dict[str, Any]) -> tuple[str, str, str]:
    """Return (verdict, severity, reason) for one normalized probe."""
    escalation = probe["privileged"] and not baseline["privileged"]
    if escalation:
        return (
            "FINDING",
            "CRITICAL",
            f"privileged content appeared after the probe {MUTATION_LABELS[probe['mutation']]}",
        )
    if probe["authed"]:
        severity = _severity(probe["mutation"], probe["carrier"])
        return (
            "FINDING",
            severity,
            f"authenticated content survived the probe {MUTATION_LABELS[probe['mutation']]}",
        )
    return (
        "SAFE",
        "",
        f"authentication was rejected after the probe {MUTATION_LABELS[probe['mutation']]}",
    )


def _risk(findings: list[dict[str, Any]]) -> tuple[int, str]:
    score = min(100, sum(SEVERITY_WEIGHT.get(item["severity"], 0) for item in findings))
    level = (
        "critical"
        if score >= 60
        else "high" if score >= 35 else "medium" if score >= 15 else "low"
    )
    return score, level


def analyze(
    baseline: Any = None,
    probes: Any = None,
    url: str = "",
    authed_marker: str = "",
    privileged_marker: str = "",
) -> dict[str, Any]:
    """Triage supplied header/cookie mutation observations offline."""
    base = _baseline(baseline, authed_marker, privileged_marker)
    normalized = [
        _normalize_probe(row, index, authed_marker, privileged_marker)
        for index, row in enumerate(_probe_rows(probes), start=1)
    ]
    classified: list[dict[str, Any]] = []
    bypassed: list[str] = []
    escalated: list[str] = []
    for probe in normalized:
        verdict, severity, reason = _classify(probe, base)
        row = {**probe, "verdict": verdict, "severity": severity, "reason": reason}
        classified.append(row)
        if verdict == "FINDING":
            if probe["privileged"] and not base["privileged"]:
                escalated.append(probe["name"])
            else:
                bypassed.append(probe["name"])

    findings: list[dict[str, Any]] = []
    if bypassed:
        worst = min(
            (row for row in classified if row["name"] in bypassed),
            key=lambda row: SEVERITY_ORDER.get(row["severity"], 99),
        )["severity"]
        bypass_finding = _finding(
            "auth_bypass",
            bypassed,
            evidence={
                "mutations": sorted(
                    {row["mutation"] for row in classified if row["name"] in bypassed}
                )
            },
        )
        bypass_finding["severity"] = worst
        findings.append(bypass_finding)
    if escalated:
        escalation_finding = _finding(
            "privilege_escalation",
            escalated,
            evidence={
                "mutations": sorted(
                    {row["mutation"] for row in classified if row["name"] in escalated}
                )
            },
        )
        escalation_finding["severity"] = "CRITICAL"
        findings.append(escalation_finding)
    findings = _sort_findings(findings)

    counts = dict.fromkeys(VALID_SEVERITIES, 0)
    for finding in findings:
        counts[finding["severity"]] += 1
    score, risk = _risk(findings)
    return {
        "url": _text(url, MAX_TEXT),
        "baseline": base,
        "probes": classified,
        "findings": findings,
        "summary": {
            "probes": len(classified),
            "bypassed": len(bypassed),
            "escalated": len(escalated),
            "safe": len(classified) - len(bypassed) - len(escalated),
            "findings": len(findings),
            "by_severity": counts,
            "risk_score": score,
            "risk": risk,
        },
        "risk_score": score,
        "risk": risk,
        "read_only": True,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger session-fuzz findings on the labeled host (caller scopes)."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in result.get("findings") or []:
        kind = _text(finding.get("kind"), 60) or "session-fuzz"
        name = f"session-fuzz: {kind}"[:200]
        if name in seen:
            continue
        seen.add(name)
        severity = finding.get("severity")
        targets = [str(target) for target in finding.get("targets") or []]
        detail = _text(finding.get("detail"), 320)
        if targets:
            detail = f"{detail} Affected probes: {', '.join(targets[:5])}"
        rows.append(
            {
                "host": _text(host, 100) or "127.0.0.1",
                "name": name,
                "severity": severity if severity in VALID_SEVERITIES else "HIGH",
                "cwe": _text(finding.get("cwe"), 20)
                or CWE_BY_KIND.get(kind, "CWE-287"),
                "module": "session-fuzz",
                "reference": "https://attack.mitre.org/techniques/"
                + _text(finding.get("technique"), 40),
                "detail": detail[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned session-fuzz result for sandbox mode/CI."""
    result = analyze(
        url="https://lab.example/account",
        baseline={"status": 200, "authed": True, "privileged": False},
        probes=[
            {
                "name": "strip-all",
                "mutation": "strip",
                "kind": "all",
                "status": 200,
                "authed": True,
            },
            {
                "name": "empty-cookie-session",
                "mutation": "empty",
                "kind": "cookie",
                "carrier": "session",
                "status": 200,
                "authed": True,
            },
            {
                "name": "role-param-admin",
                "mutation": "role",
                "kind": "header",
                "carrier": "X-Role",
                "status": 200,
                "authed": True,
                "privileged": True,
            },
            {
                "name": "strip-header-authorization",
                "mutation": "strip",
                "kind": "header",
                "carrier": "Authorization",
                "status": 401,
                "authed": False,
            },
        ],
    )
    result["sandbox"] = True
    return result
