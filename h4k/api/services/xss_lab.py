"""Offline XSS catch/replay lab: token + cookie exposure triage (#39).

A reflected, stored or DOM XSS is only a headline until you can show what it
reached. This module turns operator-supplied lab evidence into a deterministic
impact assessment without touching the target:

* **catcher plan** — validates that the callback is a lab-only host, derives a
  stable capture marker and states the fields a catcher should record;
* **captures** — classifies confirmed reflected/stored/DOM hits, rejects rows
  whose marker does not match the plan, and inventories exposed cookie *names*
  and token *kinds* (values are never accepted, captured or echoed);
* **replay** — classifies an operator-run replay of a captured session
  (confirmed/rejected/inconclusive) and returns a receipt-only replay plan.

Every endpoint, marker, flag and name is pasted by the operator; this module
never sends a request, opens a socket, launches a process, reads a file,
touches the clock, calls a model or bundles a dataset. It returns hints and
leads, not proof. Ledger rows record findings on the labeled host only when
engagement scope allows it. Sandbox mode returns a canned result.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

LIMITATIONS = (
    "Offline XSS catch/replay triage only: callback URLs, capture rows and "
    "replay outcomes are supplied by the operator from an authorized lab. This "
    "module does not send a request, open a socket, start a process, read a "
    "file, touch the clock, call a model or bundle a dataset, and it ships no "
    "XSS payloads. A marker mismatch, callback or successful replay is a lead, "
    "not proof: confirm it against the real target before reporting it. Cookie "
    "and token values are never accepted, captured or echoed; only names, kinds "
    "and counts are reported. Ledger entries are recorded on the labeled host "
    "only when it is in scope."
)

MAX_ITEMS = 200
MAX_TEXT = 4000
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_ORDER = {name: index for index, name in enumerate(VALID_SEVERITIES)}
SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 2, "INFO": 0}

CONTEXTS = ("reflected", "stored", "dom")

# Recognised session cookie names. Only the name is recorded, never a value.
SESSION_COOKIES = frozenset(
    {
        "asp.net_sessionid",
        "auth",
        "auth_token",
        "connect.sid",
        "jsessionid",
        "jwt",
        "phpsessid",
        "remember_me",
        "rememberme",
        "session",
        "sessionid",
        "session_id",
        "sid",
        "token",
    }
)

# Operator labels are mapped to canonical token kinds; the label itself is
# optional and the kind is what gets reported.
TOKEN_KINDS = (
    "api-key",
    "bearer",
    "csrf",
    "jwt",
    "oauth",
    "password",
    "session",
)
TOKEN_ALIASES = {
    "access-token": "bearer",
    "access_token": "bearer",  # nosec B105 - token kind label, not a credential
    "auth": "session",
    "authorization": "bearer",
    "cookie": "session",
    "csrf-token": "csrf",
    "csrf_token": "csrf",  # nosec B105 - token kind label, not a credential
    "id-token": "jwt",
    "id_token": "jwt",  # nosec B105 - token kind label, not a credential
    "local-storage": "session",
    "localstorage": "session",
    "refresh-token": "oauth",
    "refresh_token": "oauth",  # nosec B105 - token kind label, not a credential
    "sessionstorage": "session",
    "xsrf": "csrf",
}

MARKER_RE = re.compile(r"^[A-Za-z0-9._-]{1,120}$")

LAB_HOST_SUFFIXES = (".localhost", ".test", ".local", ".internal")

CWE_BY_KIND = {
    "xss_reflected": "CWE-79",
    "xss_stored": "CWE-79",
    "xss_dom": "CWE-79",
    "xss_session_cookie_exposed": "CWE-1004",
    "xss_cookie_exposed": "CWE-315",
    "xss_token_exposed": "CWE-522",  # nosec B105 - CWE label, not a credential
    "xss_replay_confirmed": "CWE-384",
}

# kind -> (title, severity, category, detail, remediation, ATT&CK technique)
FINDING_META: dict[str, tuple[str, str, str, str, str, str]] = {
    "xss_reflected": (
        "Reflected XSS confirmed in the lab",
        "HIGH",
        "xss",
        "A supplied capture shows the lab marker executed (or called back) "
        "after being reflected by the application, so request data reaches an "
        "HTML execution context unencoded.",
        "Encode output for the exact HTML/attribute/URL/JS context, apply a "
        "strict CSP and add a regression test for the reflected parameter.",
        "T1059.007",
    ),
    "xss_stored": (
        "Stored XSS confirmed in the lab",
        "HIGH",
        "xss",
        "A supplied capture shows the lab marker executing from persisted "
        "content, so one user's input runs in another user's session.",
        "Encode on render, sanitize rich text with an allowlist and keep the "
        "stored value out of executable contexts.",
        "T1059.007",
    ),
    "xss_dom": (
        "DOM XSS confirmed in the lab",
        "HIGH",
        "xss",
        "A supplied capture shows the marker executing after client-side "
        "sink handling, so a DOM sink consumes attacker-controlled data "
        "without server-side encoding.",
        "Use textContent or a safe templating path, avoid innerHTML with "
        "untrusted data and add a DOM regression test.",
        "T1059.007",
    ),
    "xss_session_cookie_exposed": (
        "Session cookie readable by script",
        "HIGH",
        "cookie",
        "The lab capture carried one or more session cookie names, so the "
        "cookie lacks HttpOnly and any XSS can steal the session directly.",
        "Set HttpOnly, Secure and an appropriate SameSite value on session "
        "cookies, then rotate the exposed sessions.",
        "T1539",
    ),
    "xss_cookie_exposed": (
        "Application cookie readable by script",
        "MEDIUM",
        "cookie",
        "The lab capture carried application cookie names, so the cookie is "
        "script-readable and available to an XSS payload.",
        "Mark non-essential cookies HttpOnly where possible and review any "
        "cookie that a script genuinely needs.",
        "T1539",
    ),
    "xss_token_exposed": (
        "Token material exposed to script",
        "HIGH",
        "token",
        "The lab capture carried token kinds (bearer/JWT/CSRF/API key) that a "
        "script could read, so an XSS can act with the victim's authority.",
        "Move tokens out of script-readable storage where possible, use "
        "short-lived scoped tokens and rotate the exposed credentials.",
        "T1528",
    ),
    "xss_replay_confirmed": (
        "Captured session replayed successfully",
        "HIGH",
        "replay",
        "The operator-supplied replay of the captured session authenticated "
        "against the target, proving the XSS led to account takeover.",
        "Rotate the captured session and credentials, fix the XSS, and add "
        "HttpOnly/SameSite plus server-side session invalidation.",
        "T1539",
    ),
}

# Static lab procedure. Steps describe a manual, authorized exercise; there
# are no payload strings here.
CATCH_CHECKLIST: tuple[dict[str, Any], ...] = (
    {
        "id": "catch-lab-scope",
        "title": "Keep every callback on a lab-only host",
        "detail": "Use a loopback or private callback you control. The catcher "
        "plan refuses public callbacks.",
    },
    {
        "id": "catch-unique-marker",
        "title": "Use one unique marker per test",
        "detail": "The plan derives a stable marker so captures from another "
        "run can be rejected instead of inflating the result.",
    },
    {
        "id": "catch-context",
        "title": "Record where the marker executed",
        "detail": "Label captures as reflected, stored or DOM so the report can "
        "distinguish the delivery path.",
    },
    {
        "id": "catch-names-only",
        "title": "Record cookie and token names, never values",
        "detail": "The analyzer accepts names and kinds only; values are never "
        "requested, stored or echoed.",
    },
    {
        "id": "catch-replay",
        "title": "Replay in a fresh session",
        "detail": "Replay the captured session in a separate lab profile and "
        "record only the status, authenticated flag and role.",
    },
)


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return _text(value).lower() in ("1", "true", "yes", "on")


def _int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return 0


def _labels(items: Any, limit: int = MAX_ITEMS) -> list[str]:
    if items in (None, ""):
        return []
    if isinstance(items, str):
        value = _text(items, 200)
        return [value] if value else []
    if not isinstance(items, (list, tuple)):
        return []
    return [text for text in (_text(item, 200) for item in items[:limit]) if text]


def _rows(raw: Any, label: str) -> list[dict[str, Any]]:
    if raw in (None, ""):
        return []
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"{label} must be a list of observations")
    if len(raw) > MAX_ITEMS:
        raise ValueError(f"at most {MAX_ITEMS} {label} observations are accepted")
    return [item for item in raw if isinstance(item, dict)]


def _finding(kind: str, targets: list[str], *, evidence: Any = None) -> dict[str, Any]:
    title, severity, category, detail, remediation, technique = FINDING_META[kind]
    unique = sorted({_text(target, 200) for target in targets if _text(target, 200)})
    return {
        "kind": kind,
        "title": title,
        "severity": severity,
        "category": category,
        "cwe": CWE_BY_KIND.get(kind, "CWE-79"),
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


def _lab_host(host: str) -> bool:
    """True only for loopback, private, link-local or reserved lab names."""
    value = host.strip().lower().strip("[]").rstrip(".")
    if not value:
        return False
    if value == "localhost" or value.endswith(LAB_HOST_SUFFIXES):
        return True
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return bool(address.is_loopback or address.is_private or address.is_link_local)


def _marker_for(target: str, callback: str) -> str:
    seed = f"{target}\n{callback}".encode()
    return "h4k-xss-" + hashlib.sha256(seed).hexdigest()[:12]


def _callback_host(callback: str) -> str:
    parts = urlsplit(callback)
    if parts.scheme not in ("http", "https"):
        raise ValueError("catcher callback_url must use http or https")
    if parts.username or parts.password:
        raise ValueError("catcher callback_url must not embed credentials")
    host = parts.hostname or ""
    if not host:
        raise ValueError("catcher callback_url must include a host")
    return host


def catcher_plan(raw: Any, target: str = "") -> dict[str, Any]:
    """Validate a lab-only callback and derive the capture marker."""
    if raw in (None, "", {}):
        return {"planned": False, "lab_only": True, "payloads_shipped": 0}
    if not isinstance(raw, dict):
        raise ValueError("catcher must be an object")
    callback = _text(raw.get("callback_url") or raw.get("url"), 2000)
    if not callback:
        raise ValueError("catcher.callback_url is required")
    host = _callback_host(callback)
    if not _lab_host(host):
        raise ValueError(
            "catcher callback_url must point at a lab-only host "
            "(loopback, private range or .localhost/.test/.local/.internal)"
        )
    supplied_marker = raw.get("marker")
    marker = str(supplied_marker).strip() if supplied_marker is not None else ""
    if not marker:
        marker = _marker_for(target, callback)
    if not MARKER_RE.match(marker):
        raise ValueError(
            "catcher marker must be 1-120 characters of letters, digits, "
            "dot, underscore or hyphen"
        )
    return {
        "planned": True,
        "callback_url": callback,
        "marker": marker,
        "lab_only": True,
        "payloads_shipped": 0,
        "expected_fields": [
            "marker",
            "context",
            "cookie_names",
            "token_kinds",
            "origin",
        ],
        "notes": [
            "Ship no payload from h4k; use your own authorized lab probe.",
            "Record cookie and token names only - values are never accepted.",
            "HttpOnly cookies cannot be read by script; a capture without them "
            "is not evidence that they are safe.",
        ],
    }


def token_kind(value: Any) -> str:
    """Map an operator-supplied token label to a canonical kind."""
    token = _text(value, 80).lower().replace("_", "-").replace(" ", "-")
    if not token:
        return ""
    if token in TOKEN_ALIASES:
        return TOKEN_ALIASES[token]
    if token in TOKEN_KINDS:
        return token
    if "csrf" in token or "xsrf" in token:
        return "csrf"
    if "jwt" in token or "id-token" in token:
        return "jwt"
    if "bearer" in token or "access" in token:
        return "bearer"
    if "api" in token or "key" in token:
        return "api-key"
    if "session" in token or "cookie" in token:
        return "session"
    return "other"


def _cookie_label(value: Any) -> str:
    name = _text(value, 120).lower()
    # A pasted "name=value" pair must never carry the value into the report.
    if "=" in name:
        name = name.split("=", 1)[0]
    return name.strip()


def audit_captures(
    rows: Any, marker: str = ""
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Classify supplied XSS captures and inventory exposed names/kinds."""
    observations = _rows(rows, "captures")
    hits: dict[str, list[str]] = {context: [] for context in CONTEXTS}
    cookie_names: set[str] = set()
    token_kinds: set[str] = set()
    origins: set[str] = set()
    blocked = 0
    rejected = 0
    confirmed = 0
    for raw in observations:
        row_marker = _text(raw.get("marker"), 120)
        if marker and row_marker and row_marker != marker:
            rejected += 1
            continue
        fired = (
            _bool(raw.get("callback"))
            or _bool(raw.get("executed"))
            or _bool(raw.get("reflected"))
        )
        if not fired:
            continue
        context = _text(raw.get("context") or raw.get("type"), 20).lower()
        if context not in CONTEXTS:
            context = "reflected"
        label = (
            _text(raw.get("origin") or raw.get("url") or raw.get("endpoint"), 2000)
            or context
        )
        hits[context].append(label)
        confirmed += 1
        for item in _labels(raw.get("cookie_names")):
            name = _cookie_label(item)
            if name:
                cookie_names.add(name)
        for item in _labels(raw.get("token_kinds")):
            kind = token_kind(item)
            if kind:
                token_kinds.add(kind)
        origin = _text(raw.get("origin"), 2000)
        if origin:
            origins.add(origin)
        if _bool(raw.get("csp_blocked")):
            blocked += 1

    findings: list[dict[str, Any]] = []
    for context in CONTEXTS:
        if hits[context]:
            findings.append(_finding(f"xss_{context}", hits[context]))
    session_cookies = sorted(cookie_names & SESSION_COOKIES)
    other_cookies = sorted(cookie_names - SESSION_COOKIES)
    if session_cookies:
        findings.append(
            _finding(
                "xss_session_cookie_exposed",
                session_cookies,
                evidence={"cookie_names": session_cookies},
            )
        )
    if other_cookies:
        findings.append(
            _finding(
                "xss_cookie_exposed",
                other_cookies,
                evidence={"cookie_names": other_cookies},
            )
        )
    if token_kinds:
        kinds = sorted(token_kinds)
        findings.append(
            _finding(
                "xss_token_exposed",
                ["tokens"],
                evidence={"token_kinds": kinds, "count": len(kinds)},
            )
        )
    section = {
        "observations": len(observations),
        "confirmed": confirmed,
        "rejected_marker_mismatch": rejected,
        "by_context": {context: len(hits[context]) for context in CONTEXTS},
        "cookie_names": sorted(cookie_names),
        "session_cookie_names": session_cookies,
        "token_kinds": sorted(token_kinds),
        "origins": sorted(origins),
        "csp_blocked": blocked,
    }
    return section, findings


def replay_plan() -> list[dict[str, Any]]:
    """Return the static, receipt-only captured-session replay procedure."""
    return [
        {
            "step": 1,
            "action": "Open a fresh private-lab browser profile on the same origin.",
        },
        {
            "step": 2,
            "action": "Import only the captured session cookie/token names.",
        },
        {
            "step": 3,
            "action": "Request an authenticated landing page and record the status.",
        },
        {
            "step": 4,
            "action": "Confirm the identity and role shown, never a password value.",
        },
        {
            "step": 5,
            "action": "Rotate the captured session and credentials after the test.",
        },
    ]


def audit_replay(
    raw: Any, target: str = ""
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Classify an operator-run replay of a captured session."""
    plan = replay_plan()
    if raw in (None, "", {}):
        return {
            "attempted": False,
            "verdict": "not_attempted",
            "status": 0,
            "authenticated": False,
            "role": "",
            "plan": plan,
        }, []
    if not isinstance(raw, dict):
        raise ValueError("replay must be an object")
    status = _int(raw.get("status"))
    authenticated = _bool(raw.get("authenticated"))
    role = _text(raw.get("role"), 80).lower()
    if not status:
        verdict = "not_attempted"
    elif 200 <= status < 300 and authenticated:
        verdict = "confirmed"
    elif status in (401, 403) or (200 <= status < 300 and not authenticated):
        verdict = "rejected"
    else:
        verdict = "inconclusive"
    findings: list[dict[str, Any]] = []
    if verdict == "confirmed":
        findings.append(
            _finding(
                "xss_replay_confirmed",
                [target or _text(raw.get("url"), 2000) or "target"],
                evidence={"status": status, "role": role or "unknown"},
            )
        )
    section = {
        "attempted": bool(status),
        "verdict": verdict,
        "status": status,
        "authenticated": authenticated,
        "role": role,
        "cookie_names": sorted(
            {_cookie_label(item) for item in _labels(raw.get("cookie_names")) if item}
        ),
        "token_kinds": sorted(
            {
                kind
                for kind in (
                    token_kind(item) for item in _labels(raw.get("token_kinds"))
                )
                if kind
            }
        ),
        "plan": plan,
    }
    return section, findings


def _risk(findings: list[dict[str, Any]]) -> tuple[int, str]:
    score = min(100, sum(SEVERITY_WEIGHT.get(item["severity"], 0) for item in findings))
    level = (
        "critical"
        if score >= 60
        else "high" if score >= 35 else "medium" if score >= 15 else "low"
    )
    return score, level


def analyze(
    catcher: Any = None,
    captures: Any = None,
    replay: Any = None,
    target: str = "",
) -> dict[str, Any]:
    """Triage supplied XSS captures and a captured-session replay, offline."""
    if not any((catcher, captures, replay)):
        raise ValueError("at least one catcher, captures or replay section is required")
    catcher_section = catcher_plan(catcher, target)
    marker = _text(catcher_section.get("marker"), 120)
    capture_section, capture_findings = audit_captures(captures, marker)
    replay_section, replay_findings = audit_replay(replay, target)
    findings = _sort_findings(capture_findings + replay_findings)
    counts = dict.fromkeys(VALID_SEVERITIES, 0)
    for finding in findings:
        counts[finding["severity"]] += 1
    score, risk = _risk(findings)
    return {
        "target": _text(target, 2000),
        "catcher": catcher_section,
        "captures": capture_section,
        "replay": replay_section,
        "checklist": [dict(item) for item in CATCH_CHECKLIST],
        "findings": findings,
        "summary": {
            "findings": len(findings),
            "by_severity": counts,
            "confirmed_captures": capture_section["confirmed"],
            "cookie_names": capture_section["cookie_names"],
            "token_kinds": capture_section["token_kinds"],
            "replay": replay_section["verdict"],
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
    """Ledger XSS findings on the labeled host (caller scopes)."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in result.get("findings") or []:
        kind = _text(finding.get("kind"), 60) or "xss-lab"
        name = f"xss-lab: {kind}"[:200]
        if name in seen:
            continue
        seen.add(name)
        severity = finding.get("severity")
        targets = [str(target) for target in finding.get("targets") or []]
        detail = _text(finding.get("detail"), 320)
        if targets:
            detail = f"{detail} Affected: {', '.join(targets[:5])}"
        rows.append(
            {
                "host": _text(host, 100) or "127.0.0.1",
                "name": name,
                "severity": severity if severity in VALID_SEVERITIES else "MEDIUM",
                "cwe": _text(finding.get("cwe"), 20) or CWE_BY_KIND.get(kind, "CWE-79"),
                "module": "xss-lab",
                "reference": "https://attack.mitre.org/techniques/"
                + _text(finding.get("technique"), 40),
                "detail": detail[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned XSS-lab result for sandbox mode/CI."""
    result = analyze(
        target="https://lab.example/search",
        catcher={
            "callback_url": "http://127.0.0.1:8088/catch",
            "marker": "h4k-xss-demo",
        },
        captures=[
            {
                "marker": "h4k-xss-demo",
                "context": "reflected",
                "executed": True,
                "origin": "https://lab.example/search?q=demo",
                "cookie_names": ["sessionid", "theme"],
                "token_kinds": ["csrf"],
            },
            {
                "marker": "h4k-xss-demo",
                "context": "stored",
                "callback": True,
                "origin": "https://lab.example/comments",
                "cookie_names": ["sessionid"],
                "token_kinds": ["bearer"],
            },
            {
                "marker": "h4k-xss-demo",
                "context": "dom",
                "executed": True,
                "origin": "https://lab.example/#/profile",
            },
            {
                "marker": "another-run",
                "context": "reflected",
                "executed": True,
            },
        ],
        replay={
            "status": 200,
            "authenticated": True,
            "role": "admin",
            "cookie_names": ["sessionid"],
            "token_kinds": ["bearer"],
        },
    )
    result["sandbox"] = True
    return result
