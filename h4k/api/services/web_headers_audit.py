"""Offline web headers + cookies + CORS audit (#95).

A web app is only as hardened as its response configuration: a missing CSP,
a session cookie without `Secure`, or a permissive CORS policy that echoes
any supplied `Origin` can undo otherwise solid application code. This module
turns operator-supplied response metadata into deterministic findings without
sending a request.

* **security headers** — Lighthouse-style checks for CSP, HSTS (HTTPS only),
  `X-Content-Type-Options`, frame protection (`X-Frame-Options` or a CSP
  `frame-ancestors` directive), `Referrer-Policy` and `Permissions-Policy`,
  plus weak values (`unsafe-inline`/`unsafe-eval`, bad `nosniff`, short HSTS
  `max-age`, unsafe referrer policy) and version/banner disclosure;
* **cookies** — parses `Set-Cookie` lines or structured rows, flags missing
  `Secure`/`HttpOnly`/`SameSite`, `SameSite=None` without `Secure` and
  `__Secure-`/`__Host-` prefix violations. Cookie values are never echoed;
* **CORS** — evaluates supplied preflight/response observations for
  wildcard-plus-credentials, origin reflection, a `null` origin allowance,
  wildcard methods and a missing `Vary: Origin` on a reflected response.

There is no HTTP client, socket, process launch, file read, clock or model:
every header, cookie and CORS observation is supplied by the operator, and
the `Origin` value is whatever canary the operator chose to test with. Ledger
rows record each finding on the labeled host only when engagement scope
allows it. Sandbox mode returns a canned result.
"""

from __future__ import annotations

from typing import Any

LIMITATIONS = (
    "Offline web response-configuration audit only: headers, Set-Cookie lines "
    "and CORS observations are supplied by the operator as already-collected "
    "data. This module does not send a request, open a socket, start a "
    "process, read a file, touch the clock, call a model or bundle a dataset. "
    "CORS origin reflection is judged against the operator-supplied Origin "
    "canary, not a crawled set of real origins; a missing header may still be "
    "set by an upstream proxy the operator did not capture. Cookie values are "
    "parsed only for their name and attributes and are never echoed. Ledger "
    "entries are recorded on the labeled host only when it is in scope."
)

MAX_ITEMS = 200
MAX_TEXT = 4000
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_ORDER = {name: index for index, name in enumerate(VALID_SEVERITIES)}
SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 2, "INFO": 0}

HSTS_MIN_MAX_AGE = 15_552_000  # 180 days, the common hardening floor
UNSAFE_REFERRER_POLICIES = ("unsafe-url",)
LEGACY_REFERRER_POLICIES = ("no-referrer-when-downgrade",)
BANNER_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-generator")

CWE_BY_KIND = {
    "header_missing": "CWE-693",
    "header_weak": "CWE-693",
    "header_info_disclosure": "CWE-200",
    "cookie_missing_secure": "CWE-614",
    "cookie_missing_httponly": "CWE-1004",
    "cookie_missing_samesite": "CWE-1275",
    "cookie_samesite_none_insecure": "CWE-1275",
    "cookie_prefix_violation": "CWE-614",
    "cors_wildcard_credentials": "CWE-942",
    "cors_origin_reflected": "CWE-942",
    "cors_null_origin": "CWE-942",
    "cors_methods_wildcard": "CWE-942",
    "cors_missing_vary": "CWE-942",
}

# kind -> (title, severity, category, detail, remediation, ATT&CK technique)
FINDING_META: dict[str, tuple[str, str, str, str, str, str]] = {
    "header_missing": (
        "Security response headers missing",
        "MEDIUM",
        "headers",
        "One or more recommended security headers are absent, so the browser "
        "applies permissive defaults for framing, content sniffing, referrers "
        "or transport security.",
        "Set the missing headers at the edge and re-capture the response.",
        "T1190",
    ),
    "header_weak": (
        "Security response header is weak",
        "MEDIUM",
        "headers",
        "A security header is present but its value permits unsafe behaviour "
        "(for example `unsafe-inline` CSP, a non-`nosniff` content type "
        "option, an invalid frame option, an unsafe referrer policy or a very "
        "short HSTS max-age).",
        "Tighten the header value and verify it survives the edge/proxy.",
        "T1190",
    ),
    "header_info_disclosure": (
        "Response headers disclose software versions",
        "LOW",
        "headers",
        "Banner headers reveal server/framework versions, giving an attacker "
        "free fingerprinting and CVE matching.",
        "Suppress or genericise banner headers.",
        "T1592",
    ),
    "cookie_missing_secure": (
        "Cookie missing the Secure flag",
        "MEDIUM",
        "cookies",
        "A cookie is set without `Secure`, so a single HTTP request can leak "
        "it over cleartext and enable session hijacking.",
        "Set `Secure` on every cookie and redirect HTTP to HTTPS.",
        "T1539",
    ),
    "cookie_missing_httponly": (
        "Cookie missing the HttpOnly flag",
        "MEDIUM",
        "cookies",
        "A cookie is readable from JavaScript, so any XSS becomes immediate "
        "session theft.",
        "Set `HttpOnly` on session and sensitive cookies.",
        "T1539",
    ),
    "cookie_missing_samesite": (
        "Cookie missing the SameSite attribute",
        "LOW",
        "cookies",
        "No `SameSite` attribute leaves the browser default in charge and "
        "weakens cross-site request forgery defences.",
        "Set `SameSite=Lax` (or `Strict`) explicitly.",
        "T1539",
    ),
    "cookie_samesite_none_insecure": (
        "SameSite=None cookie without Secure",
        "HIGH",
        "cookies",
        "`SameSite=None` deliberately allows cross-site sending; without "
        "`Secure` the cookie travels in cleartext and is rejected by modern "
        "browsers.",
        "Pair `SameSite=None` with `Secure`, or use `Lax`/`Strict`.",
        "T1539",
    ),
    "cookie_prefix_violation": (
        "Cookie prefix contract violated",
        "MEDIUM",
        "cookies",
        "A `__Secure-` or `__Host-` cookie is missing its required `Secure`, "
        "`Path=/` or domain constraints, so the browser will reject it or the "
        "guarantee is not enforced.",
        "Honour the `__Secure-`/`__Host-` prefix rules or rename the cookie.",
        "T1539",
    ),
    "cors_wildcard_credentials": (
        "CORS allows any origin with credentials",
        "HIGH",
        "cors",
        "The policy combines a wildcard `Access-Control-Allow-Origin` with "
        "`Access-Control-Allow-Credentials: true`, an over-broad cross-origin "
        "read of authenticated data.",
        "Replace `*` with an explicit allowlist and drop credentials where "
        "not needed.",
        "T1190",
    ),
    "cors_origin_reflected": (
        "CORS reflects the supplied Origin",
        "HIGH",
        "cors",
        "The response echoes the operator-supplied Origin canary (and may "
        "allow credentials), so any site can drive authenticated cross-origin "
        "requests.",
        "Allowlist known origins, never echo the request Origin blindly.",
        "T1190",
    ),
    "cors_null_origin": (
        "CORS allows the null origin",
        "MEDIUM",
        "cors",
        "`Access-Control-Allow-Origin: null` can be satisfied by sandboxed "
        "iframes and local files, bypassing a naive allowlist.",
        "Reject `null` and allow only named origins.",
        "T1190",
    ),
    "cors_methods_wildcard": (
        "CORS allows wildcard methods",
        "LOW",
        "cors",
        "`Access-Control-Allow-Methods: *` exposes every method to allowed "
        "origins, including state-changing verbs that should be restricted.",
        "List the exact methods each cross-origin route needs.",
        "T1190",
    ),
    "cors_missing_vary": (
        "Reflected CORS response is cacheable",
        "LOW",
        "cors",
        "A reflected `Access-Control-Allow-Origin` without `Vary: Origin` "
        "lets a shared cache serve one origin's response to another.",
        "Add `Vary: Origin` whenever the CORS response varies by origin.",
        "T1190",
    ),
}

REQUIRED_HEADERS = {
    "content-security-policy": "content-security-policy",
    "x-content-type-options": "x-content-type-options",
    "referrer-policy": "referrer-policy",
    "permissions-policy": "permissions-policy",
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
        "cwe": CWE_BY_KIND.get(kind, "CWE-693"),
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


# ---- headers ----------------------------------------------------------------
def _header_rows(raw: Any) -> tuple[list[tuple[str, str]], list[str]]:
    """Accept a header mapping or a list of `Name: value` lines."""
    if raw in (None, ""):
        return [], []
    rows: list[tuple[str, str]] = []
    issues: list[str] = []
    if isinstance(raw, dict):
        items = list(raw.items())
    elif isinstance(raw, (list, tuple)):
        items = []
        for index, item in enumerate(raw):
            if not isinstance(item, str) or ":" not in item:
                issues.append(f"headers[{index}]: dropped malformed header line")
                continue
            name, value = item.split(":", 1)
            items.append((name, value))
    else:
        raise ValueError("headers must be an object or a list of header lines")
    if len(items) > MAX_ITEMS:
        raise ValueError(f"at most {MAX_ITEMS} headers are accepted")
    for name, value in items:
        key = _text(name, 200).lower()
        if not key:
            issues.append("headers: dropped empty header name")
            continue
        rows.append((key, _text(value)))
    return rows, issues


def normalize_headers(raw: Any) -> tuple[dict[str, str], list[str]]:
    """Lower-case header names and join duplicate values deterministically."""
    rows, issues = _header_rows(raw)
    merged: dict[str, list[str]] = {}
    for name, value in rows:
        merged.setdefault(name, []).append(value)
    return {name: ", ".join(values) for name, values in merged.items()}, issues


def _https_enabled(url: str, https: Any) -> tuple[bool, str]:
    if isinstance(https, bool):
        return https, "https" if https else "http"
    text = url.strip().lower()
    if text.startswith("http://"):
        return False, "http"
    if text.startswith("https://"):
        return True, "https"
    return True, "unknown"


def _hsts_max_age(value: str) -> int | None:
    for part in value.split(";"):
        key, _, raw = part.strip().partition("=")
        if key.strip().lower() == "max-age":
            try:
                return int(raw.strip().strip('"'), 10)
            except ValueError:
                return None
    return None


def audit_headers(
    headers: dict[str, str], https: bool
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Lighthouse-style header checks over normalized lower-case headers."""
    missing: list[str] = []
    for name in REQUIRED_HEADERS:
        if name not in headers:
            missing.append(name)
    csp = headers.get("content-security-policy", "")
    if "x-frame-options" not in headers and "frame-ancestors" not in csp.lower():
        missing.append("x-frame-options")
    hsts = headers.get("strict-transport-security", "")
    hsts_age: int | None = None
    if https:
        if not hsts:
            missing.append("strict-transport-security")
        else:
            hsts_age = _hsts_max_age(hsts)

    weak: dict[str, str] = {}
    lower_csp = csp.lower()
    if csp and any(
        token in lower_csp
        for token in ("'unsafe-inline'", "'unsafe-eval'", "default-src *")
    ):
        weak["content-security-policy"] = "allows unsafe-inline/unsafe-eval/wildcard"
    xcto = headers.get("x-content-type-options")
    if xcto is not None and xcto.strip().lower() != "nosniff":
        weak["x-content-type-options"] = "not nosniff"
    xfo = headers.get("x-frame-options")
    if xfo is not None and xfo.strip().upper() not in ("DENY", "SAMEORIGIN"):
        weak["x-frame-options"] = "invalid frame policy"
    referrer = headers.get("referrer-policy", "").strip().lower()
    if referrer in UNSAFE_REFERRER_POLICIES:
        weak["referrer-policy"] = "unsafe-url"
    elif referrer in LEGACY_REFERRER_POLICIES:
        weak["referrer-policy"] = "legacy downgrade policy"
    if https and hsts and (hsts_age is None or hsts_age < HSTS_MIN_MAX_AGE):
        weak["strict-transport-security"] = "max-age below 180 days"

    banners = [name for name in BANNER_HEADERS if name in headers]
    findings: list[dict[str, Any]] = []
    if missing:
        findings.append(
            _finding(
                "header_missing",
                missing,
                evidence={"missing": sorted(missing), "https": https},
            )
        )
    if weak:
        findings.append(
            _finding(
                "header_weak",
                list(weak),
                evidence={
                    "issues": {name: weak[name] for name in sorted(weak)},
                    "hsts_max_age": hsts_age,
                },
            )
        )
    if banners:
        findings.append(
            _finding(
                "header_info_disclosure",
                banners,
                evidence={"headers": {name: headers[name] for name in banners}},
            )
        )
    section = {
        "https": https,
        "headers": len(headers),
        "missing": sorted(missing),
        "weak": {name: weak[name] for name in sorted(weak)},
        "banners": sorted(banners),
        "hsts_max_age": hsts_age,
    }
    return section, findings


# ---- cookies ----------------------------------------------------------------
def _parse_set_cookie(line: str) -> dict[str, Any] | None:
    parts = [part.strip() for part in line.split(";") if part.strip()]
    if not parts or "=" not in parts[0]:
        return None
    name, _, _value = parts[0].partition("=")
    name = _text(name, 200)
    if not name:
        return None
    cookie: dict[str, Any] = {
        "name": name,
        "secure": False,
        "httponly": False,
        "samesite": "",
        "path": "",
        "domain": "",
    }
    for part in parts[1:]:
        key, _, raw = part.partition("=")
        key = key.strip().lower()
        value = raw.strip()
        if key == "secure":
            cookie["secure"] = True
        elif key == "httponly":
            cookie["httponly"] = True
        elif key == "samesite":
            cookie["samesite"] = value.lower()
        elif key in ("path", "domain"):
            cookie[key] = value
    return cookie


def _cookie_row(raw: dict[str, Any], index: int, issues: list[str]) -> dict[str, Any]:
    name = _text(raw.get("name"), 200)
    if not name:
        issues.append(f"cookies[{index}]: dropped cookie without a name")
        return {}
    samesite = _text(raw.get("samesite", raw.get("same_site")), 40).lower()
    return {
        "name": name,
        "secure": _bool(raw.get("secure")),
        "httponly": _bool(raw.get("httponly", raw.get("http_only"))),
        "samesite": samesite,
        "path": _text(raw.get("path"), 200),
        "domain": _text(raw.get("domain"), 200),
    }


def normalize_cookies(raw: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse Set-Cookie lines or structured rows; values are discarded."""
    if raw in (None, ""):
        return [], []
    if not isinstance(raw, (list, tuple)):
        raise ValueError("cookies must be a list")
    if len(raw) > MAX_ITEMS:
        raise ValueError(f"at most {MAX_ITEMS} cookies are accepted")
    cookies: list[dict[str, Any]] = []
    issues: list[str] = []
    seen: set[str] = set()
    for index, item in enumerate(raw):
        if isinstance(item, str):
            parsed = _parse_set_cookie(item)
            if parsed is None:
                issues.append(f"cookies[{index}]: dropped malformed Set-Cookie line")
                continue
            row = parsed
        elif isinstance(item, dict):
            row = _cookie_row(item, index, issues)
            if not row:
                continue
        else:
            issues.append(f"cookies[{index}]: dropped non-string/object entry")
            continue
        key = f"{row['name'].lower()}|{row['path']}|{row['domain']}"
        if key in seen:
            continue
        seen.add(key)
        cookies.append(row)
    return cookies, issues


def audit_cookies(
    cookies: list[dict[str, Any]], https: bool
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Flag missing/contradictory cookie attributes without echoing values."""
    missing_secure: list[str] = []
    missing_httponly: list[str] = []
    missing_samesite: list[str] = []
    insecure_none: list[str] = []
    prefix_violation: list[str] = []
    for cookie in cookies:
        name = cookie["name"]
        secure = bool(cookie["secure"])
        if https and not secure:
            missing_secure.append(name)
        if not cookie["httponly"]:
            missing_httponly.append(name)
        samesite = cookie["samesite"]
        if not samesite:
            missing_samesite.append(name)
        elif samesite == "none" and not secure:
            insecure_none.append(name)
        lowered = name.lower()
        if lowered.startswith("__secure-") and not secure:
            prefix_violation.append(name)
        if lowered.startswith("__host-") and (
            not secure or cookie["path"] != "/" or cookie["domain"]
        ):
            prefix_violation.append(name)
    findings: list[dict[str, Any]] = []
    if missing_secure:
        findings.append(_finding("cookie_missing_secure", missing_secure))
    if missing_httponly:
        findings.append(_finding("cookie_missing_httponly", missing_httponly))
    if missing_samesite:
        findings.append(_finding("cookie_missing_samesite", missing_samesite))
    if insecure_none:
        findings.append(_finding("cookie_samesite_none_insecure", insecure_none))
    if prefix_violation:
        findings.append(_finding("cookie_prefix_violation", prefix_violation))
    section = {
        "cookies": len(cookies),
        "names": sorted({cookie["name"] for cookie in cookies}),
        "missing_secure": sorted(set(missing_secure)),
        "missing_httponly": sorted(set(missing_httponly)),
        "missing_samesite": sorted(set(missing_samesite)),
        "samesite_none_insecure": sorted(set(insecure_none)),
        "prefix_violation": sorted(set(prefix_violation)),
        "https": https,
    }
    return section, findings


# ---- CORS -------------------------------------------------------------------
def _cors_row(raw: dict[str, Any], index: int, issues: list[str]) -> dict[str, Any]:
    headers, header_issues = normalize_headers(
        raw.get("headers") or raw.get("response_headers") or {}
    )
    issues.extend(f"cors[{index}].{issue}" for issue in header_issues)
    origin = _text(raw.get("origin") or raw.get("request_origin"), 400)
    allow_origin = _text(
        raw.get("allow_origin") or headers.get("access-control-allow-origin"), 400
    )
    credentials = _bool(
        raw.get("allow_credentials")
        if "allow_credentials" in raw
        else headers.get("access-control-allow-credentials")
    )
    methods = _text(
        raw.get("allow_methods") or headers.get("access-control-allow-methods"),
        400,
    )
    vary = _text(raw.get("vary") or headers.get("vary"), 400)
    return {
        "origin": origin,
        "allow_origin": allow_origin,
        "allow_credentials": credentials,
        "allow_methods": methods,
        "vary": vary,
    }


def normalize_cors(raw: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """Accept CORS response observations as structured rows."""
    if raw in (None, ""):
        return [], []
    if not isinstance(raw, (list, tuple)):
        raise ValueError("cors must be a list of observations")
    if len(raw) > MAX_ITEMS:
        raise ValueError(f"at most {MAX_ITEMS} CORS observations are accepted")
    rows: list[dict[str, Any]] = []
    issues: list[str] = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            issues.append(f"cors[{index}]: dropped non-object entry")
            continue
        rows.append(_cors_row(item, index, issues))
    return rows, issues


def audit_cors(
    rows: list[dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Check supplied CORS responses for permissive origin/method policy."""
    wildcard_credentials: list[str] = []
    reflected: list[str] = []
    reflected_with_credentials: list[str] = []
    null_origin: list[str] = []
    methods_wildcard: list[str] = []
    missing_vary: list[str] = []
    for row in rows:
        origin = row["origin"]
        allow_origin = row["allow_origin"].strip()
        credentials = bool(row["allow_credentials"])
        label = origin or allow_origin or "response"
        if allow_origin == "*" and credentials:
            wildcard_credentials.append(label)
        if (
            origin
            and allow_origin
            and allow_origin not in ("*", "null")
            and allow_origin == origin
        ):
            reflected.append(origin)
            if credentials:
                reflected_with_credentials.append(origin)
            if "origin" not in row["vary"].lower():
                missing_vary.append(origin)
        if allow_origin.lower() == "null":
            null_origin.append(label)
        if row["allow_methods"].strip() == "*":
            methods_wildcard.append(label)
    findings: list[dict[str, Any]] = []
    if wildcard_credentials:
        findings.append(_finding("cors_wildcard_credentials", wildcard_credentials))
    if reflected:
        findings.append(
            _finding(
                "cors_origin_reflected",
                reflected,
                evidence={"with_credentials": sorted(set(reflected_with_credentials))},
            )
        )
    if null_origin:
        findings.append(_finding("cors_null_origin", null_origin))
    if methods_wildcard:
        findings.append(_finding("cors_methods_wildcard", methods_wildcard))
    if missing_vary:
        findings.append(_finding("cors_missing_vary", missing_vary))
    section = {
        "observations": len(rows),
        "wildcard_credentials": sorted(set(wildcard_credentials)),
        "reflected": sorted(set(reflected)),
        "reflected_with_credentials": sorted(set(reflected_with_credentials)),
        "null_origin": sorted(set(null_origin)),
        "methods_wildcard": sorted(set(methods_wildcard)),
        "missing_vary": sorted(set(missing_vary)),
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
    headers: Any = None,
    cookies: Any = None,
    cors: Any = None,
    url: str = "",
    https: Any = None,
) -> dict[str, Any]:
    """Audit supplied response headers, cookies and CORS observations offline."""
    if not any((headers, cookies, cors)):
        raise ValueError("at least one headers, cookies or cors section is required")
    normalized, issues = normalize_headers(headers)
    cookie_rows, cookie_issues = normalize_cookies(cookies)
    cors_rows, cors_issues = normalize_cors(cors)
    issues.extend(cookie_issues)
    issues.extend(cors_issues)
    secure, scheme = _https_enabled(_text(url, 2000), https)
    header_section, header_findings = audit_headers(normalized, secure)
    cookie_section, cookie_findings = audit_cookies(cookie_rows, secure)
    cors_section, cors_findings = audit_cors(cors_rows)
    findings = _sort_findings(header_findings + cookie_findings + cors_findings)
    counts = dict.fromkeys(VALID_SEVERITIES, 0)
    for finding in findings:
        counts[finding["severity"]] += 1
    score, risk = _risk(findings)
    return {
        "url": _text(url, 2000),
        "scheme": scheme,
        "headers": header_section,
        "cookies": cookie_section,
        "cors": cors_section,
        "findings": findings,
        "issues": issues,
        "summary": {
            "findings": len(findings),
            "by_severity": counts,
            "risk_score": score,
            "risk": risk,
            "issues": len(issues),
        },
        "risk_score": score,
        "risk": risk,
        "read_only": True,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger web response-config findings on the labeled host (caller scopes)."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in result.get("findings") or []:
        kind = _text(finding.get("kind"), 60) or "web-headers-audit"
        name = f"web-headers-audit: {kind}"[:200]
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
                or CWE_BY_KIND.get(kind, "CWE-693"),
                "module": "web-headers-audit",
                "reference": "https://attack.mitre.org/techniques/"
                + _text(finding.get("technique"), 40),
                "detail": detail[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned web response-config result for sandbox mode/CI."""
    result = analyze(
        url="https://lab.example/",
        headers={
            "Server": "nginx/1.18.0",
            "X-Powered-By": "Express",
            "X-Content-Type-Options": "sniff",
            "Content-Security-Policy": "default-src * 'unsafe-inline'",
            "Strict-Transport-Security": "max-age=300",
        },
        cookies=[
            "session=SECRETVALUE; Path=/; SameSite=None",
            "__Host-csrf=SECRETVALUE; Path=/admin",
        ],
        cors=[
            {
                "origin": "https://canary.example",
                "allow_origin": "*",
                "allow_credentials": True,
            },
            {
                "origin": "https://canary.example",
                "allow_origin": "https://canary.example",
                "allow_credentials": True,
                "allow_methods": "*",
            },
        ],
    )
    result["sandbox"] = True
    return result
