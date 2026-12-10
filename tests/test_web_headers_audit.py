"""Backlog #95: offline web headers + cookies + CORS audit."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

from services.web_headers_audit import (
    _hsts_max_age,
    _https_enabled,
    _risk,
    analyze,
    audit_cookies,
    audit_cors,
    audit_headers,
    normalize_cookies,
    normalize_cors,
    normalize_headers,
    sandbox_result,
    to_ledger,
)

SECURE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), camera=()",
}


def _kinds(findings: list[dict[str, Any]]) -> set[str]:
    return {finding["kind"] for finding in findings}


def _targets(findings: list[dict[str, Any]], kind: str) -> list[str]:
    return next(f for f in findings if f["kind"] == kind)["targets"]


def test_normalize_headers_mapping_lines_duplicates_and_issues() -> None:
    headers, issues = normalize_headers(
        {
            "Content-Type": "text/html",
            "Set-Cookie": "a=1",
        }
    )
    assert headers == {"content-type": "text/html", "set-cookie": "a=1"}
    assert issues == []

    headers, issues = normalize_headers(
        [
            "X-Test: one",
            "x-test: two",
            "malformed",
            42,
            ": empty-name",
        ]
    )
    assert headers == {"x-test": "one, two"}
    assert len(issues) == 3

    assert normalize_headers(None) == ({}, [])
    assert normalize_headers("") == ({}, [])


def test_normalize_headers_rejects_wrong_type() -> None:
    try:
        normalize_headers(42)
    except ValueError as exc:
        assert "headers must be" in str(exc)
    else:  # pragma: no cover - defensive
        raise AssertionError("expected ValueError")


def test_https_detection_from_url_and_override() -> None:
    assert _https_enabled("http://lab.example/", None) == (False, "http")
    assert _https_enabled("https://lab.example/", None) == (True, "https")
    assert _https_enabled("", None) == (True, "unknown")
    assert _https_enabled("http://lab.example/", True) == (True, "https")
    assert _https_enabled("https://lab.example/", False) == (False, "http")


def test_hsts_max_age_parsing() -> None:
    assert _hsts_max_age("max-age=31536000; includeSubDomains") == 31536000
    assert _hsts_max_age('"max-age"="600"') is None
    assert _hsts_max_age("max-age=abc") is None
    assert _hsts_max_age("includeSubDomains") is None


def test_secure_header_set_has_no_findings() -> None:
    section, findings = audit_headers(normalize_headers(SECURE_HEADERS)[0], True)
    assert findings == []
    assert section["missing"] == []
    assert section["weak"] == {}
    assert section["hsts_max_age"] == 31536000


def test_missing_headers_https_and_http() -> None:
    section, findings = audit_headers({}, True)
    assert section["https"] is True
    assert section["missing"] == [
        "content-security-policy",
        "permissions-policy",
        "referrer-policy",
        "strict-transport-security",
        "x-content-type-options",
        "x-frame-options",
    ]
    assert _kinds(findings) == {"header_missing"}
    assert findings[0]["severity"] == "MEDIUM"
    assert findings[0]["evidence"]["https"] is True

    section, findings = audit_headers({}, False)
    assert "strict-transport-security" not in section["missing"]
    assert findings[0]["evidence"]["https"] is False


def test_frame_ancestors_csp_satisfies_x_frame_options() -> None:
    section, findings = audit_headers(
        normalize_headers({"Content-Security-Policy": "frame-ancestors 'self'"})[0],
        False,
    )
    assert "x-frame-options" not in section["missing"]
    assert "header_missing" in _kinds(findings)


def test_weak_header_values_and_banner_disclosure() -> None:
    section, findings = audit_headers(
        normalize_headers(
            {
                "Content-Security-Policy": "default-src * 'unsafe-inline'",
                "Strict-Transport-Security": "max-age=300",
                "X-Content-Type-Options": "sniff",
                "X-Frame-Options": "ALLOWALL",
                "Referrer-Policy": "unsafe-url",
                "Server": "nginx/1.18.0",
                "X-Powered-By": "Express",
            }
        )[0],
        True,
    )
    assert section["weak"] == {
        "content-security-policy": "allows unsafe-inline/unsafe-eval/wildcard",
        "referrer-policy": "unsafe-url",
        "strict-transport-security": "max-age below 180 days",
        "x-content-type-options": "not nosniff",
        "x-frame-options": "invalid frame policy",
    }
    assert section["banners"] == ["server", "x-powered-by"]
    assert _kinds(findings) == {
        "header_missing",
        "header_weak",
        "header_info_disclosure",
    }
    assert "permissions-policy" in _targets(findings, "header_missing")
    assert "strict-transport-security" in _targets(findings, "header_weak")
    assert _targets(findings, "header_info_disclosure") == [
        "server",
        "x-powered-by",
    ]


def test_legacy_referrer_policy_and_invalid_hsts() -> None:
    section, _ = audit_headers(
        normalize_headers({"Referrer-Policy": "no-referrer-when-downgrade"})[0],
        False,
    )
    assert section["weak"] == {"referrer-policy": "legacy downgrade policy"}

    section, findings = audit_headers(
        normalize_headers({"Strict-Transport-Security": "max-age=oops"})[0],
        True,
    )
    assert section["hsts_max_age"] is None
    assert "strict-transport-security" in _targets(findings, "header_weak")


def test_normalize_limits_and_empty_inputs() -> None:
    assert normalize_cookies(None) == ([], [])
    assert normalize_cookies("") == ([], [])
    assert normalize_cors(None) == ([], [])
    assert normalize_cors("") == ([], [])
    cookies, issues = normalize_cookies(["=SECRET; Path=/"])
    assert cookies == []
    assert issues == ["cookies[0]: dropped malformed Set-Cookie line"]

    too_many_headers = {f"X-{index}": "v" for index in range(201)}
    too_many_cookies = [f"c{index}=v" for index in range(201)]
    too_many_cors = [{"origin": f"https://o{index}.example"} for index in range(201)]
    for call, label in (
        (lambda: normalize_headers(too_many_headers), "headers"),
        (lambda: normalize_cookies(too_many_cookies), "cookies"),
        (lambda: normalize_cors(too_many_cors), "CORS observations"),
    ):
        try:
            call()
        except ValueError as exc:
            assert f"at most 200 {label} are accepted" in str(exc)
        else:  # pragma: no cover - defensive
            raise AssertionError("expected ValueError")


def test_parse_set_cookie_lines() -> None:
    cookies, issues = normalize_cookies(
        [
            "session=SECRET; Path=/; Secure; HttpOnly; SameSite=Lax",
            "SD=SECRET; Path=/api; Secure; SameSite=None",
            "theme=dark",
            "malformed-cookie",
            42,
        ]
    )
    assert issues == [
        "cookies[3]: dropped malformed Set-Cookie line",
        "cookies[4]: dropped non-string/object entry",
    ]
    by_name = {cookie["name"]: cookie for cookie in cookies}
    assert set(by_name) == {"session", "SD", "theme"}
    assert by_name["session"]["secure"] is True
    assert by_name["session"]["httponly"] is True
    assert by_name["session"]["samesite"] == "lax"
    assert by_name["SD"]["samesite"] == "none"
    assert by_name["theme"]["path"] == ""
    assert "SECRET" not in json.dumps(cookies)


def test_structured_cookie_rows_and_validation() -> None:
    cookies, issues = normalize_cookies(
        [
            {
                "name": "__Host-csrf",
                "secure": "false",
                "httponly": "yes",
                "samesite": "Lax",
                "path": "/",
                "value": "SECRET",
            },
            {"name": "", "secure": True},
            "session=SECRET; Path=/",
            "session=OTHER; Path=/",
        ]
    )
    assert cookies[0]["name"] == "__Host-csrf"
    assert cookies[0]["secure"] is False
    assert cookies[0]["httponly"] is True
    assert len(cookies) == 2
    assert issues == ["cookies[1]: dropped cookie without a name"]
    assert "SECRET" not in json.dumps(cookies)
    assert "OTHER" not in json.dumps(cookies)

    try:
        normalize_cookies({"name": "x"})
    except ValueError as exc:
        assert "cookies must be a list" in str(exc)
    else:  # pragma: no cover - defensive
        raise AssertionError("expected ValueError")


def test_cookie_attributes_flagged_without_echoing_values() -> None:
    cookies, _ = normalize_cookies(
        [
            "session=SECRET; Path=/",
            "csrf=SECRET; Path=/; SameSite=None",
            "__Secure-id=SECRET; Path=/; HttpOnly",
            "__Host-x=SECRET; Path=/admin; Secure; HttpOnly",
        ]
    )
    section, findings = audit_cookies(cookies, True)
    assert section["missing_secure"] == ["__Secure-id", "csrf", "session"]
    assert section["missing_httponly"] == ["csrf", "session"]
    assert section["missing_samesite"] == ["__Host-x", "__Secure-id", "session"]
    assert section["samesite_none_insecure"] == ["csrf"]
    assert section["prefix_violation"] == ["__Host-x", "__Secure-id"]
    assert _kinds(findings) == {
        "cookie_missing_secure",
        "cookie_missing_httponly",
        "cookie_missing_samesite",
        "cookie_samesite_none_insecure",
        "cookie_prefix_violation",
    }
    serialized = json.dumps([section, findings])
    assert "SECRET" not in serialized


def test_cookie_secure_flag_not_required_on_http() -> None:
    cookies, _ = normalize_cookies(["session=SECRET; Path=/; HttpOnly; SameSite=Lax"])
    section, findings = audit_cookies(cookies, False)
    assert section["missing_secure"] == []
    assert findings == []


def test_cookie_samesite_none_with_secure_is_ok() -> None:
    cookies, _ = normalize_cookies(["session=SECRET; Secure; HttpOnly; SameSite=None"])
    section, findings = audit_cookies(cookies, True)
    assert section["samesite_none_insecure"] == []
    assert findings == []


def test_normalize_cors_rows_fields_and_headers() -> None:
    rows, issues = normalize_cors(
        [
            {
                "origin": "https://canary.example",
                "allow_origin": "*",
                "allow_credentials": True,
                "allow_methods": "*",
            },
            {
                "origin": "https://canary.example",
                "headers": {
                    "Access-Control-Allow-Origin": "https://canary.example",
                    "Access-Control-Allow-Credentials": "true",
                    "Vary": "Origin",
                },
            },
            42,
        ]
    )
    assert issues == ["cors[2]: dropped non-object entry"]
    assert rows[0]["allow_origin"] == "*"
    assert rows[0]["allow_credentials"] is True
    assert rows[0]["allow_methods"] == "*"
    assert rows[1]["allow_origin"] == "https://canary.example"
    assert rows[1]["allow_credentials"] is True
    assert rows[1]["vary"] == "Origin"

    try:
        normalize_cors({"origin": "x"})
    except ValueError as exc:
        assert "cors must be a list" in str(exc)
    else:  # pragma: no cover - defensive
        raise AssertionError("expected ValueError")


def test_cors_wildcard_credentials_reflection_null_and_methods() -> None:
    rows, _ = normalize_cors(
        [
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
            {"origin": "null", "allow_origin": "null"},
        ]
    )
    section, findings = audit_cors(rows)
    assert section["wildcard_credentials"] == ["https://canary.example"]
    assert section["reflected"] == ["https://canary.example"]
    assert section["reflected_with_credentials"] == ["https://canary.example"]
    assert section["null_origin"] == ["null"]
    assert section["methods_wildcard"] == ["https://canary.example"]
    assert section["missing_vary"] == ["https://canary.example"]
    assert _kinds(findings) == {
        "cors_wildcard_credentials",
        "cors_origin_reflected",
        "cors_null_origin",
        "cors_methods_wildcard",
        "cors_missing_vary",
    }
    reflected = next(f for f in findings if f["kind"] == "cors_origin_reflected")
    assert reflected["severity"] == "HIGH"
    assert reflected["evidence"]["with_credentials"] == ["https://canary.example"]


def test_cors_allowlist_and_vary_are_clean() -> None:
    rows, _ = normalize_cors(
        [
            {
                "origin": "https://canary.example",
                "allow_origin": "https://app.example",
            },
            {
                "origin": "https://canary.example",
                "allow_origin": "https://canary.example",
                "vary": "Accept-Encoding, Origin",
            },
        ]
    )
    section, findings = audit_cors(rows)
    assert section["wildcard_credentials"] == []
    assert section["null_origin"] == []
    assert section["missing_vary"] == []
    assert _kinds(findings) == {"cors_origin_reflected"}
    assert findings[0]["severity"] == "HIGH"


def test_analyze_combines_sections_and_rejects_empty() -> None:
    result = analyze(
        url="http://lab.example/",
        headers={"X-Content-Type-Options": "nosniff"},
        cookies=["session=SECRET; Path=/"],
        cors=[
            {
                "origin": "https://canary.example",
                "allow_origin": "https://canary.example",
            }
        ],
    )
    assert result["scheme"] == "http"
    assert result["read_only"] is True
    assert result["limitations"]
    assert result["summary"]["findings"] == len(result["findings"])
    assert result["summary"]["issues"] == 0
    assert result["risk_score"] == result["summary"]["risk_score"]
    assert "strict-transport-security" not in result["headers"]["missing"]
    assert "cookie_missing_secure" not in _kinds(result["findings"])
    assert "SECRET" not in json.dumps(result)
    assert result["sandbox"] is False

    try:
        analyze()
    except ValueError as exc:
        assert "at least one" in str(exc)
    else:  # pragma: no cover - defensive
        raise AssertionError("expected ValueError")


def test_analyze_surfaces_section_issues() -> None:
    result = analyze(
        headers=["X-Test: ok", "broken"],
        cookies=[42],
        cors=[{"origin": "x", "headers": ["Vary: Origin", "bad"]}],
    )
    assert result["issues"] == [
        "headers[1]: dropped malformed header line",
        "cookies[0]: dropped non-string/object entry",
        "cors[0].headers[1]: dropped malformed header line",
    ]
    assert result["summary"]["issues"] == 3


def test_risk_boundaries() -> None:
    assert _risk([]) == (0, "low")
    assert _risk([{"severity": "HIGH"}]) == (15, "medium")
    assert _risk([{"severity": "HIGH"}, {"severity": "MEDIUM"}]) == (22, "medium")
    assert _risk([{"severity": "HIGH"}, {"severity": "HIGH"}]) == (30, "medium")
    assert (
        _risk([{"severity": "HIGH"}, {"severity": "HIGH"}, {"severity": "MEDIUM"}])[0]
        == 37
    )
    assert _risk(
        [
            {"severity": "HIGH"},
            {"severity": "HIGH"},
            {"severity": "MEDIUM"},
            {"severity": "LOW"},
            {"severity": "CRITICAL"},
        ]
    ) == (64, "critical")
    assert _risk([{"severity": "UNKNOWN"}]) == (0, "low")


def test_to_ledger_dedups_and_never_drops_fields() -> None:
    result = analyze(
        headers={"Server": "nginx"},
        cookies=["session=SECRET"],
        cors=[
            {
                "origin": "https://canary.example",
                "allow_origin": "*",
                "allow_credentials": True,
            }
        ],
    )
    rows = to_ledger("10.10.10.5", result)
    names = [row["name"] for row in rows]
    assert len(names) == len(set(names))
    assert all(row["host"] == "10.10.10.5" for row in rows)
    assert all(row["module"] == "web-headers-audit" for row in rows)
    assert all(row["detail"] for row in rows)
    assert "SECRET" not in json.dumps(rows)
    assert any(row["name"] == "web-headers-audit: header_missing" for row in rows)

    rows = to_ledger(
        "10.0.0.1",
        {
            "findings": [
                {"kind": "header_missing", "severity": "NOT-A-SEVERITY"},
                {"kind": "header_missing", "severity": "NOT-A-SEVERITY"},
            ]
        },
    )
    assert len(rows) == 1
    assert rows[0]["severity"] == "MEDIUM"
    assert rows[0]["detail"] == ""
    assert rows[0]["cwe"] == "CWE-693"

    bare = to_ledger("", {"findings": [{"severity": "HIGH"}]})
    assert bare[0]["host"] == "127.0.0.1"
    assert bare[0]["name"] == "web-headers-audit: web-headers-audit"
    assert bare[0]["cwe"] == "CWE-693"


def test_sandbox_result_is_canned_and_offline() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["read_only"] is True
    assert result["summary"]["findings"] >= 6
    assert "header_missing" in _kinds(result["findings"])
    assert "cookie_samesite_none_insecure" in _kinds(result["findings"])
    assert "cors_wildcard_credentials" in _kinds(result["findings"])
    assert "SECRETVALUE" not in json.dumps(result)


def _client(tmp_path: Any, monkeypatch: Any, sandbox: bool) -> Any:
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "1" if sandbox else "0")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_router_sandbox_validation_and_ledger(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=True)
    assert client.post("/api/source/web-headers-audit", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/web-headers-audit",
            json={"headers": {"Server": "x"}, "engagement_id": "nope"},
        ).status_code
        == 404
    )
    response = client.post(
        "/api/source/web-headers-audit", json={"headers": {"Server": "x"}}
    )
    assert response.status_code == 200
    assert response.json()["sandbox"] is True
    assert response.json()["summary"]["findings"] >= 6

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/web-headers-audit",
        json={
            "headers": {"Server": "x"},
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] >= 6
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("web-headers-audit:") for row in vulns["vulns"])


def test_router_real_analysis_scope_and_bad_input(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    payload = {
        "url": "https://lab.example/",
        "headers": {
            "X-Content-Type-Options": "sniff",
            "Referrer-Policy": "unsafe-url",
            "Server": "nginx/1.18.0",
        },
        "cookies": ["session=SECRET; Path=/; SameSite=None"],
        "cors": [
            {
                "origin": "https://canary.example",
                "allow_origin": "https://canary.example",
                "allow_credentials": True,
            }
        ],
    }
    response = client.post("/api/source/web-headers-audit", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["read_only"] is True
    assert body["scheme"] == "https"
    assert body["summary"]["findings"] >= 6
    assert "SECRET" not in response.text

    assert (
        client.post("/api/source/web-headers-audit", json={"headers": 42}).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/web-headers-audit",
            json={"headers": {"Server": "x"}, "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post(
        "/api/engagement", json={"name": "headers-lab", "scope": ["10.10.10.0/24"]}
    ).json()
    response = client.post(
        "/api/source/web-headers-audit",
        json={**payload, "host": "10.10.10.5", "engagement_id": engagement["id"]},
    )
    assert response.status_code == 200
    assert response.json()["ingested"] > 0
    assert response.json()["skipped_out_of_scope"] == []

    second = client.post(
        "/api/engagement", json={"name": "headers-lab-2", "scope": ["10.10.10.0/24"]}
    ).json()
    out_of_scope = client.post(
        "/api/source/web-headers-audit",
        json={**payload, "host": "203.0.113.9", "engagement_id": second["id"]},
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]
