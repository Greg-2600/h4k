"""Offline cache deception + host-header poisoning audit (#98).

Two classic web-cache bugs need only response metadata to find:

* **cache deception** — an authenticated page is cached because an attacker
  appends a static-looking suffix (`/account/profile.css`) that the cache
  treats as a static asset while the origin still renders the private profile;
* **host-header poisoning** — the origin builds absolute links, reset URLs or
  cache keys from an attacker-supplied `Host`/`X-Forwarded-Host` and the
  response is reflected or cached for other users.

This module turns operator-supplied observations into deterministic findings
without sending a request. Every path, header, status and cache marker is
pasted by the operator; the module never opens a socket, launches a process,
reads a file, touches the clock, calls a model or bundles a dataset. Response
bodies are represented by operator flags/markers, not captured content, and
ledger rows record findings on the labeled host only when engagement scope
allows it. Sandbox mode returns a canned result.
"""

from __future__ import annotations

from typing import Any

LIMITATIONS = (
    "Offline cache-deception and host-header audit only: paths, statuses, "
    "headers, cache markers and body flags are supplied by the operator from "
    "already-collected responses. This module does not send a request, open a "
    "socket, start a process, read a file, touch the clock, call a model or "
    "bundle a dataset. A response that looks cacheable is a lead, not proof: "
    "the operator must replay it through the real cache to confirm the bug. "
    "Body content is never supplied or echoed; only operator flags/markers are "
    "used. Ledger entries are recorded on the labeled host only when it is in "
    "scope."
)

MAX_ITEMS = 200
MAX_TEXT = 4000
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_ORDER = {name: index for index, name in enumerate(VALID_SEVERITIES)}
SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 2, "INFO": 0}

STATIC_EXTENSIONS = (
    ".css",
    ".js",
    ".mjs",
    ".json",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".txt",
    ".xml",
    ".pdf",
    ".zip",
)
DYNAMIC_CONTENT_TYPES = (
    "text/html",
    "application/json",
    "text/plain",
    "application/xml",
    "text/xml",
)
CACHEABLE_CONTROL = ("public", "max-age", "s-maxage")
STOREABLE_CONTROL = ("no-store", "private", "no-cache")
CACHE_HIT_VALUES = ("hit", "hit;", "hit,", "tcp_hit", "tcp_hit_miss")

CWE_BY_KIND = {
    "cache_deception": "CWE-524",
    "cache_dynamic_as_static": "CWE-524",
    "cache_missing_no_store": "CWE-525",
    "cache_missing_vary": "CWE-525",
    "cache_public_sensitive": "CWE-525",
    "host_header_reflected": "CWE-644",
    "host_header_accepted": "CWE-644",
    "host_header_cache_poison": "CWE-644",
    "forwarded_host_trusted": "CWE-348",
}

# kind -> (title, severity, category, detail, remediation, ATT&CK technique)
FINDING_META: dict[str, tuple[str, str, str, str, str, str]] = {
    "cache_deception": (
        "Authenticated content cached under a static-looking path",
        "HIGH",
        "cache",
        "A static-suffixed variant of a private path returned a cache HIT for "
        "content flagged as sensitive/authenticated, so the cache may serve "
        "one user's data to another.",
        "Never cache authenticated responses; strip unknown extensions at the "
        "edge and cache only a positive allowlist of static paths.",
        "T1190",
    ),
    "cache_dynamic_as_static": (
        "Static-looking path returns dynamic content",
        "MEDIUM",
        "cache",
        "A path ending in a static extension returned an HTML/JSON/text "
        "content type, a cache-deception precondition even without a confirmed "
        "HIT.",
        "Reject extension-confused routes and require an explicit content type "
        "for static assets.",
        "T1190",
    ),
    "cache_missing_no_store": (
        "Authenticated response is cacheable",
        "MEDIUM",
        "cache",
        "A response flagged as authenticated lacks `no-store`/`private`/"
        "`no-cache`, so a shared cache may store per-user content.",
        "Send `Cache-Control: no-store` on authenticated and error responses.",
        "T1190",
    ),
    "cache_missing_vary": (
        "Authenticated response is cacheable without a Vary key",
        "MEDIUM",
        "cache",
        "An authenticated response can be cached but does not vary on "
        "`Cookie`/`Authorization` (or `*`), so a cache keyed only by URL can "
        "mix users.",
        "Add `Vary: Cookie, Authorization` or mark the response `private`.",
        "T1190",
    ),
    "cache_public_sensitive": (
        "Sensitive response marked public",
        "HIGH",
        "cache",
        "A response flagged as sensitive/authenticated carries a `public` or "
        "`max-age` cache directive, inviting shared caches to keep it.",
        "Remove `public`/`max-age` from sensitive responses and use "
        "`private, no-store`.",
        "T1190",
    ),
    "host_header_reflected": (
        "Attacker-controlled host reflected in the response",
        "HIGH",
        "host_header",
        "A supplied `Host`/`X-Forwarded-Host` value that is not an allowed "
        "host appears in a redirect target or is flagged as present in the "
        "body, enabling password-reset and link poisoning.",
        "Build absolute URLs from a configured canonical host, never from the "
        "request header.",
        "T1190",
    ),
    "host_header_accepted": (
        "Unknown Host header accepted",
        "MEDIUM",
        "host_header",
        "The origin answered a request for a host that is not in the expected "
        "allowlist with a non-error status, so virtual-host routing trusts the "
        "header.",
        "Reject unknown `Host` values at the edge and define an explicit "
        "server-name allowlist.",
        "T1190",
    ),
    "host_header_cache_poison": (
        "Host header echoed into a cacheable response",
        "HIGH",
        "host_header",
        "An attacker-controlled host is reflected while the response is marked "
        "cacheable/HIT, the classic cache-poisoning chain that serves the "
        "poisoned link to other users.",
        "Normalise to the canonical host before caching and include the host "
        "in the cache key only when it is trusted.",
        "T1190",
    ),
    "forwarded_host_trusted": (
        "X-Forwarded-Host trusted from the client",
        "MEDIUM",
        "host_header",
        "A client-supplied `X-Forwarded-Host` differing from the expected host "
        "was accepted or reflected, so a proxy trusts a header it should "
        "overwrite.",
        "Strip and re-set `X-Forwarded-*` at the trusted edge; never trust it "
        "from the client.",
        "T1190",
    ),
}


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return _text(value).lower() in ("1", "true", "yes", "on")


def _finding(kind: str, targets: list[str], *, evidence: Any = None) -> dict[str, Any]:
    title, severity, category, detail, remediation, technique = FINDING_META[kind]
    unique = sorted({_text(target, 200) for target in targets if _text(target, 200)})
    return {
        "kind": kind,
        "title": title,
        "severity": severity,
        "category": category,
        "cwe": CWE_BY_KIND.get(kind, "CWE-524"),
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


def _header_rows(raw: Any) -> list[tuple[str, str]]:
    if raw in (None, ""):
        return []
    if isinstance(raw, dict):
        items = list(raw.items())
    elif isinstance(raw, (list, tuple)):
        items = []
        for item in raw:
            if not isinstance(item, str) or ":" not in item:
                continue
            name, value = item.split(":", 1)
            items.append((name, value))
    else:
        raise ValueError("headers must be an object or a list of header lines")
    return [(_text(name, 200).lower(), _text(value)) for name, value in items]


def normalize_headers(raw: Any) -> dict[str, str]:
    """Lower-case header names and join duplicate values deterministically."""
    merged: dict[str, list[str]] = {}
    for name, value in _header_rows(raw):
        if not name:
            continue
        merged.setdefault(name, []).append(value)
    return {name: ", ".join(values) for name, values in merged.items()}


def _rows(raw: Any, label: str) -> list[dict[str, Any]]:
    if raw in (None, ""):
        return []
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"{label} must be a list of observations")
    if len(raw) > MAX_ITEMS:
        raise ValueError(f"at most {MAX_ITEMS} {label} observations are accepted")
    return [item for item in raw if isinstance(item, dict)]


def _cache_status(raw: dict[str, Any], headers: dict[str, str]) -> str:
    value = _text(
        raw.get("cache_status")
        or raw.get("x_cache")
        or headers.get("x-cache")
        or headers.get("cf-cache-status"),
        80,
    )
    return value.lower()


def _is_cache_hit(status: str) -> bool:
    return any(status.startswith(value) for value in CACHE_HIT_VALUES)


def _content_type(raw: dict[str, Any], headers: dict[str, str]) -> str:
    return _text(raw.get("content_type") or headers.get("content-type"), 200).lower()


def _static_path(path: str) -> bool:
    lowered = path.lower().split("?", 1)[0].split("#", 1)[0]
    return any(lowered.endswith(ext) for ext in STATIC_EXTENSIONS)


def _sensitive(raw: dict[str, Any]) -> bool:
    markers = raw.get("body_markers")
    if isinstance(markers, (list, tuple)) and any(_text(item) for item in markers):
        return True
    return _bool(raw.get("sensitive") or raw.get("contains_sensitive_data"))


def audit_deception(rows: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Check supplied cache-deception observations."""
    observations = _rows(rows, "deception")
    deception: list[str] = []
    dynamic_as_static: list[str] = []
    missing_no_store: list[str] = []
    missing_vary: list[str] = []
    public_sensitive: list[str] = []
    checked = 0
    for raw in observations:
        path = _text(raw.get("path"), 2000)
        variant = _text(raw.get("variant_path"), 2000)
        headers = normalize_headers(raw.get("headers"))
        status = raw.get("status")
        try:
            status_code = int(status) if status is not None else 0
        except (TypeError, ValueError):
            status_code = 0
        authenticated = _bool(raw.get("authenticated"))
        sensitive = _sensitive(raw)
        cache_control = headers.get("cache-control", "").lower()
        vary = headers.get("vary", "").lower()
        content_type = _content_type(raw, headers)
        cache_status = _cache_status(raw, headers)
        label = variant or path or "response"
        checked += 1

        dynamic = any(kind in content_type for kind in DYNAMIC_CONTENT_TYPES)
        if variant and _static_path(variant) and 200 <= status_code < 300:
            if _is_cache_hit(cache_status) and (authenticated or sensitive):
                deception.append(label)
            elif dynamic:
                dynamic_as_static.append(label)
        if (authenticated or sensitive) and 200 <= status_code < 300:
            if "public" in cache_control or any(
                token in cache_control for token in CACHEABLE_CONTROL[1:]
            ):
                public_sensitive.append(label)
            elif not any(token in cache_control for token in STOREABLE_CONTROL):
                missing_no_store.append(label)
            storeable = not any(token in cache_control for token in STOREABLE_CONTROL)
            if storeable and not any(
                token in vary for token in ("cookie", "authorization", "*")
            ):
                missing_vary.append(label)

    findings: list[dict[str, Any]] = []
    if deception:
        findings.append(_finding("cache_deception", deception))
    if dynamic_as_static:
        findings.append(_finding("cache_dynamic_as_static", dynamic_as_static))
    if public_sensitive:
        findings.append(_finding("cache_public_sensitive", public_sensitive))
    if missing_no_store:
        findings.append(_finding("cache_missing_no_store", missing_no_store))
    if missing_vary:
        findings.append(_finding("cache_missing_vary", missing_vary))
    section = {
        "observations": checked,
        "cache_deception": sorted(set(deception)),
        "dynamic_as_static": sorted(set(dynamic_as_static)),
        "missing_no_store": sorted(set(missing_no_store)),
        "missing_vary": sorted(set(missing_vary)),
        "public_sensitive": sorted(set(public_sensitive)),
    }
    return section, findings


def _hostname(value: str) -> str:
    text = _text(value, 2000).lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    return text.split("/", 1)[0].split(":", 1)[0]


def _expected_host(raw: dict[str, Any], url: str) -> str:
    return _hostname(raw.get("host") or raw.get("expected_host") or url)


def _sent_host(raw: dict[str, Any], headers: dict[str, str]) -> str:
    return _text(
        raw.get("sent_host") or raw.get("host_header") or headers.get("host"),
        400,
    ).lower()


def _forwarded_host(raw: dict[str, Any], headers: dict[str, str]) -> str:
    return _text(
        raw.get("forwarded_host") or headers.get("x-forwarded-host"),
        400,
    ).lower()


def audit_host_header(
    rows: Any, url: str = "", allowed_hosts: Any = None
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Check supplied host-header poisoning observations."""
    observations = _rows(rows, "host_header")
    allowed = {_hostname(item) for item in (allowed_hosts or []) if _hostname(item)}
    reflected: list[str] = []
    accepted: list[str] = []
    poison: list[str] = []
    forwarded_trusted: list[str] = []
    checked = 0
    for raw in observations:
        headers = normalize_headers(raw.get("headers"))
        expected = _expected_host(raw, url)
        if expected:
            allowed.add(expected)
        sent = _sent_host(raw, headers)
        forwarded = _forwarded_host(raw, headers)
        status = raw.get("status")
        try:
            status_code = int(status) if status is not None else 0
        except (TypeError, ValueError):
            status_code = 0
        cache_status = _cache_status(raw, headers)
        cache_control = headers.get("cache-control", "").lower()
        cacheable = _is_cache_hit(cache_status) or any(
            token in cache_control for token in CACHEABLE_CONTROL
        )
        location = _text(
            raw.get("location")
            or raw.get("redirect")
            or headers.get("location")
            or headers.get("content-location"),
            2000,
        ).lower()
        body_reflects = _bool(raw.get("body_contains_host") or raw.get("reflected"))
        label = sent or forwarded or expected or "response"
        checked += 1

        candidate = sent or forwarded
        is_allowed = bool(candidate) and (
            candidate in allowed
            or any(candidate.endswith("." + item) for item in allowed)
        )
        reflects = bool(candidate) and (
            (sent and body_reflects)
            or (sent and sent in location)
            or (forwarded and forwarded in location)
        )
        if candidate and not is_allowed:
            if reflects:
                reflected.append(label)
                if cacheable:
                    poison.append(label)
            if 0 < status_code < 400:
                accepted.append(label)
        if (
            forwarded
            and forwarded not in allowed
            and (0 < status_code < 400 or forwarded in location)
        ):
            forwarded_trusted.append(forwarded)

    findings: list[dict[str, Any]] = []
    if reflected:
        findings.append(_finding("host_header_reflected", reflected))
    if poison:
        findings.append(_finding("host_header_cache_poison", poison))
    if accepted:
        findings.append(_finding("host_header_accepted", accepted))
    if forwarded_trusted:
        findings.append(_finding("forwarded_host_trusted", forwarded_trusted))
    section = {
        "observations": checked,
        "allowed_hosts": sorted(allowed),
        "reflected": sorted(set(reflected)),
        "accepted": sorted(set(accepted)),
        "cache_poison": sorted(set(poison)),
        "forwarded_host_trusted": sorted(set(forwarded_trusted)),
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
    deception: Any = None,
    host_header: Any = None,
    url: str = "",
    allowed_hosts: Any = None,
) -> dict[str, Any]:
    """Audit supplied cache-deception and host-header observations offline."""
    if not any((deception, host_header)):
        raise ValueError("at least one deception or host_header section is required")
    deception_section, deception_findings = audit_deception(deception)
    host_section, host_findings = audit_host_header(host_header, url, allowed_hosts)
    findings = _sort_findings(deception_findings + host_findings)
    counts = dict.fromkeys(VALID_SEVERITIES, 0)
    for finding in findings:
        counts[finding["severity"]] += 1
    score, risk = _risk(findings)
    return {
        "url": _text(url, 2000),
        "deception": deception_section,
        "host_header": host_section,
        "findings": findings,
        "summary": {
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
    """Ledger cache/host findings on the labeled host (caller scopes)."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in result.get("findings") or []:
        kind = _text(finding.get("kind"), 60) or "cache-host-audit"
        name = f"cache-host-audit: {kind}"[:200]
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
                "cwe": _text(finding.get("cwe"), 20)
                or CWE_BY_KIND.get(kind, "CWE-524"),
                "module": "cache-host-audit",
                "reference": "https://attack.mitre.org/techniques/"
                + _text(finding.get("technique"), 40),
                "detail": detail[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned cache/host result for sandbox mode/CI."""
    result = analyze(
        url="https://lab.example/",
        deception=[
            {
                "path": "/account/profile",
                "variant_path": "/account/profile.css",
                "status": 200,
                "authenticated": True,
                "sensitive": True,
                "cache_status": "HIT",
                "content_type": "text/html",
                "headers": {"Cache-Control": "public, max-age=600"},
                "body_markers": ["email", "account"],
            },
            {
                "path": "/api/me",
                "variant_path": "/api/me.jpg",
                "status": 200,
                "authenticated": True,
                "content_type": "application/json",
                "headers": {"Cache-Control": "public, max-age=60"},
            },
        ],
        host_header=[
            {
                "host": "lab.example",
                "sent_host": "evil.example",
                "status": 200,
                "body_contains_host": True,
                "cache_status": "HIT",
                "headers": {"Cache-Control": "public, max-age=600"},
            },
            {
                "host": "lab.example",
                "sent_host": "evil.example",
                "forwarded_host": "evil.example",
                "status": 302,
                "location": "https://evil.example/reset",
            },
        ],
    )
    result["sandbox"] = True
    return result
