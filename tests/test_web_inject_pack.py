"""Backlog #96: offline web injection pack (SSTI/XXE/deser/SSRF/allowlist)."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

from services.web_inject_pack import (
    LIMITATIONS,
    _bool,
    _confusion,
    _engine,
    _markers,
    _ms,
    _rows,
    _text,
    _xml_error,
    analyze,
    audit_deserialization,
    audit_ssrf,
    audit_ssti,
    audit_xxe,
    canonical_host,
    deser_index,
    sandbox_result,
    test_allowlist as check_allowlist,
    to_ledger,
)


def _kinds(findings: list[dict[str, Any]]) -> set[str]:
    return {finding["kind"] for finding in findings}


def test_scalar_helpers() -> None:
    assert _text(None) == ""
    assert _text("  value  ") == "value"
    assert _text(42) == "42"
    assert _bool(True) is True
    assert _bool("yes") is True
    assert _bool("0") is False
    assert _ms("1500") == 1500
    assert _ms(-5) == 0
    assert _ms("bad") == 0
    assert _markers(["A", " b "]) == ["a", "b"]
    assert _markers("token") == ["token"]
    assert _markers(None) == []
    assert _engine("freemarker.core.InvalidReferenceException") == "freemarker"
    assert _engine("nothing useful") == ""
    assert _xml_error("SAXParseException: DOCTYPE is disallowed") is True
    assert _xml_error("plain failure") is False


def test_rows_validation() -> None:
    assert _rows(None, "ssti") == []
    assert _rows([{"a": 1}, 2, "x"], "ssti") == [{"a": 1}]
    try:
        _rows(42, "ssti")
    except ValueError as exc:
        assert "must be a list" in str(exc)
    else:  # pragma: no cover - defensive
        raise AssertionError("expected ValueError")
    try:
        _rows([{}] * 201, "ssti")
    except ValueError as exc:
        assert "at most 200" in str(exc)
    else:  # pragma: no cover - defensive
        raise AssertionError("expected ValueError")


def test_audit_ssti_confirmed_blind_and_engine() -> None:
    section, findings = audit_ssti(
        [
            {"parameter": "q", "evaluated": True},
            {"path": "/search", "callback_received": True},
            {"parameter": "wait", "baseline_ms": 100, "elapsed_ms": 2600},
            {"parameter": "slow-enough", "baseline_ms": 100, "elapsed_ms": 300},
            {
                "parameter": "name",
                "error_excerpt": "jinja2.exceptions.UndefinedError",
            },
            {"parameter": "engine-only", "engine": "twig"},
            {"parameter": "clean"},
        ]
    )
    kinds = _kinds(findings)
    assert kinds == {"ssti_confirmed", "ssti_blind", "ssti_engine_disclosure"}
    assert section["confirmed"] == ["/search", "q"]
    assert section["blind_leads"] == ["wait"]
    assert section["engines"] == ["jinja2", "twig"]
    assert section["observations"] == 7


def test_audit_ssti_empty() -> None:
    section, findings = audit_ssti(None)
    assert findings == []
    assert section == {
        "observations": 0,
        "confirmed": [],
        "blind_leads": [],
        "engine_disclosure": [],
        "engines": [],
    }


def test_audit_xxe_flags_each_signal() -> None:
    section, findings = audit_xxe(
        [
            {"endpoint": "/import", "file_marker": True},
            {"endpoint": "/preview", "callback_received": True},
            {"endpoint": "/parse", "error_excerpt": "external entity not allowed"},
            {"endpoint": "/upload", "doctype_accepted": True},
            {"endpoint": "/clean"},
        ]
    )
    assert _kinds(findings) == {
        "xxe_file_disclosure",
        "xxe_oob_callback",
        "xxe_error_disclosure",
        "xxe_doctype_accepted",
    }
    assert section["file_disclosure"] == ["/import"]
    assert section["oob_callback"] == ["/preview"]
    assert section["doctype_accepted"] == ["/upload"]
    assert section["observations"] == 5


def test_deser_index_and_audit() -> None:
    hints = deser_index(["Java", "spring", "java"])
    assert [hint["format"] for hint in hints] == ["java-serialization"]
    assert hints[0]["risk"] == "HIGH"
    assert deser_index(["java-serialization"])[0]["language"] == "java"
    assert deser_index([]) == []
    assert deser_index(["cobol"]) == []

    section, findings = audit_deserialization(
        [
            {"endpoint": "/session", "format": "java-serialization", "accepted": True},
            {"parameter": "state", "format": "pickle"},
            {"endpoint": "/blob", "sample_prefix": "aced0005"},
            {"endpoint": "/blob2", "sample_prefix": "0x80040000"},
            {"path": "/csv", "format": "csv"},
            {"path": "/empty"},
        ],
        stack=["python"],
    )
    assert _kinds(findings) == {"unsafe_deserialization", "deser_magic"}
    assert section["formats"] == ["binaryformatter", "java-serialization", "pickle"]
    assert section["unmatched_formats"] == ["csv"]
    assert section["unsafe_accepted"] == ["/session"]
    assert section["magic_observed"] == ["/blob", "/blob2"]
    assert [hint["format"] for hint in section["index"]] == ["pickle"]


def test_audit_ssrf_each_signal() -> None:
    section, findings = audit_ssrf(
        [
            {"url": "https://x/fetch", "metadata_reachable": True},
            {"url": "https://x/proxy", "body_markers": ["iam/security-credentials"]},
            {"url": "https://x/internal", "internal_reachable": True},
            {"url": "https://x/redir", "redirect_to": "http://169.254.169.254/"},
            {"url": "https://x/redir-blocked", "redirect_to": "/next", "blocked": True},
            {"url": "https://x/file", "scheme": "FILE"},
            {"url": "https://x/gopher", "scheme": "gopher", "blocked": True},
            {"url": "https://x/ok", "scheme": "https"},
        ]
    )
    assert _kinds(findings) == {
        "ssrf_metadata_reachable",
        "ssrf_internal_reachable",
        "ssrf_redirect_followed",
        "ssrf_scheme_allowed",
    }
    assert section["metadata_reachable"] == ["https://x/fetch", "https://x/proxy"]
    assert section["redirect_followed"] == ["https://x/redir"]
    assert section["dangerous_scheme"] == ["https://x/file (file)"]
    assert section["observations"] == 8


def test_canonical_host_covers_confusions() -> None:
    assert canonical_host("https://Lab.Example:8443/path?q=1") == "lab.example"
    assert canonical_host("lab.example.") == "lab.example"
    assert canonical_host("https://user:pw@evil.test/x") == "evil.test"
    assert canonical_host("https://api%2elab%2eexample/x") == "api.lab.example"
    assert canonical_host("https://a\u3002b\uff0ec\uff61d/x") == "a.b.c.d"
    assert canonical_host("http://2130706433/") == "127.0.0.1"
    assert canonical_host("http://0x7f.01/") == "127.0.0.1"
    assert canonical_host("http://10.1.65535/") == "10.1.255.255"
    assert canonical_host("http://999.1.1.1/") == "999.1.1.1"
    assert canonical_host("http://3232235778/") == "192.168.1.2"
    assert canonical_host("http://[::1]/") == "::1"
    assert canonical_host("http://99999999999/") == "99999999999"
    assert canonical_host("http://10.999.1/") == "10.999.1"
    assert canonical_host("http://1.2.3.999/") == "1.2.3.999"
    assert canonical_host("http://0xzz.1/") == "0xzz.1"
    assert canonical_host("http://10.99999999/") == "10.99999999"
    assert canonical_host("https://a@b%40c.test/") == "c.test"
    assert canonical_host("") == ""
    assert canonical_host("http:///path") == ""


def test_confusion_reasons() -> None:
    allowed = ["api.lab.example"]
    assert _confusion("https://api.lab.example@evil.test/", allowed) == "userinfo"
    assert _confusion("https://api%2elab%2eexample.evil.test/", allowed) == (
        "percent-encoding"
    )
    assert _confusion("https://api\u3002lab\u3002example.evil.test/", allowed) == (
        "unicode-dot"
    )
    assert _confusion("https://evil.test\\@api.lab.example/", allowed) == "backslash"
    assert _confusion("http://0x7f.0.0.1/", allowed) == "numeric-ip"
    assert _confusion("https://sub.api.lab.example/", allowed) == "subdomain"
    assert _confusion("https://api.lab.example.evil.test/", allowed) == "prefix"
    assert _confusion("https://evil.test/#api.lab.example", allowed) == "substring"


def test_allowlist_tester_bypass_wildcard_and_missing() -> None:
    section, findings = check_allowlist(
        ["api.lab.example"],
        [
            {"url": "https://api.lab.example/ok"},
            {"url": "https://api.lab.example@evil.test/x"},
            {"url": "https://api.lab.example.evil.test/x"},
        ],
    )
    assert _kinds(findings) == {"allowlist_bypass"}
    assert section["bypassed"] == [
        "https://api.lab.example.evil.test/x",
        "https://api.lab.example@evil.test/x",
    ]
    rows = {row["candidate"]: row for row in section["results"]}
    assert rows["https://api.lab.example/ok"]["allowed"] is True
    assert rows["https://api.lab.example@evil.test/x"]["reason"] == "userinfo"

    wildcard, wildcard_findings = check_allowlist(
        ["*"], [{"url": "https://anything.test/"}]
    )
    assert wildcard["wildcard"] is True
    assert _kinds(wildcard_findings) == {"allowlist_wildcard"}

    missing, missing_findings = check_allowlist([], [{"url": "https://x.test/"}])
    assert _kinds(missing_findings) == {"allowlist_missing"}
    assert missing["allowed_hosts"] == []
    assert check_allowlist([], []) == (
        {
            "observations": 0,
            "allowed_hosts": [],
            "wildcard": False,
            "bypassed": [],
            "results": [],
        },
        [],
    )
    skipped, _ = check_allowlist(["api.lab.example"], [{"candidate": ""}])
    assert skipped["observations"] == 0


def test_analyze_requires_a_section_and_aggregates() -> None:
    try:
        analyze()
    except ValueError as exc:
        assert "at least one" in str(exc)
    else:  # pragma: no cover - defensive
        raise AssertionError("expected ValueError")

    result = analyze(
        url="https://lab.example/",
        ssti=[{"parameter": "q", "evaluated": True}],
        xxe=[{"endpoint": "/import", "file_marker": True}],
        deserialization=[{"endpoint": "/s", "format": "pickle", "accepted": True}],
        ssrf=[{"url": "https://lab.example/fetch", "metadata_reachable": True}],
        allowlist={
            "allowed_hosts": ["api.lab.example"],
            "candidates": [{"url": "https://api.lab.example@evil.test/"}],
        },
        stack=["python"],
    )
    assert result["read_only"] is True
    assert result["sandbox"] is False
    assert result["limitations"] == LIMITATIONS
    assert result["summary"]["findings"] == 5
    assert result["summary"]["by_severity"]["CRITICAL"] == 1
    assert result["summary"]["risk"] == "critical"
    assert result["risk_score"] == 85
    assert next(finding["severity"] for finding in result["findings"]) == "CRITICAL"
    assert result["deserialization"]["index"][0]["format"] == "pickle"

    # A non-dict allowlist section is ignored rather than crashing.
    empty = analyze(allowlist=[{"url": "https://x.test/"}])
    assert empty["allowlist"]["observations"] == 0
    assert empty["summary"]["findings"] == 0
    assert empty["summary"]["risk"] == "low"


def test_to_ledger_dedupes_and_caps_detail() -> None:
    result = {
        "findings": [
            {
                "kind": "ssti_confirmed",
                "severity": "HIGH",
                "cwe": "CWE-1336",
                "technique": "T1190",
                "targets": ["q", "name"],
                "detail": "x" * 400,
            },
            {"kind": "ssti_confirmed", "severity": "LOW", "targets": []},
            {"kind": "weird", "severity": "NOT-A-SEVERITY", "targets": []},
        ]
    }
    rows = to_ledger("10.10.10.5", result)
    assert [row["name"] for row in rows] == [
        "web-inject-audit: ssti_confirmed",
        "web-inject-audit: weird",
    ]
    assert rows[0]["host"] == "10.10.10.5"
    assert rows[0]["module"] == "web-inject-audit"
    assert rows[0]["cwe"] == "CWE-1336"
    assert rows[0]["detail"].startswith("x")
    assert len(rows[0]["detail"]) <= 400
    assert rows[1]["severity"] == "MEDIUM"
    assert rows[1]["cwe"] == "CWE-119"
    assert to_ledger("", {"findings": []}) == []


def test_sandbox_result_is_canned_and_complete() -> None:
    result = sandbox_result()
    assert result["sandbox"] is True
    assert result["summary"]["findings"] == 10
    assert result["summary"]["risk"] == "critical"
    kinds = _kinds(result["findings"])
    assert {
        "ssti_confirmed",
        "xxe_file_disclosure",
        "unsafe_deserialization",
        "ssrf_metadata_reachable",
        "allowlist_bypass",
    } <= kinds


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
    assert client.post("/api/source/web-inject-audit", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/web-inject-audit",
            json={"ssti": [{}], "engagement_id": "nope"},
        ).status_code
        == 404
    )
    response = client.post("/api/source/web-inject-audit", json={"ssti": [{}]})
    assert response.status_code == 200
    assert response.json()["sandbox"] is True
    assert response.json()["summary"]["findings"] >= 10

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/web-inject-audit",
        json={
            "ssti": [{}],
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] >= 10
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("web-inject-audit:") for row in vulns["vulns"])


def test_router_real_analysis_scope_and_bad_input(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    payload = {
        "url": "https://lab.example/",
        "ssti": [{"parameter": "q", "payload": "{{7*7}}", "evaluated": True}],
        "xxe": [{"endpoint": "/import", "file_marker": True}],
        "deserialization": [
            {"endpoint": "/session", "format": "java-serialization", "accepted": True}
        ],
        "ssrf": [{"url": "https://lab.example/fetch", "metadata_reachable": True}],
        "allowlist": {
            "allowed_hosts": ["api.lab.example"],
            "candidates": [
                {"url": "https://api.lab.example@evil.test/"},
                {"url": "https://sub.api.lab.example/"},
            ],
        },
        "stack": ["java"],
    }
    response = client.post("/api/source/web-inject-audit", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["read_only"] is True
    assert body["summary"]["findings"] >= 5
    assert body["deserialization"]["index"][0]["format"] == "java-serialization"
    assert body["allowlist"]["bypassed"] == [
        "https://api.lab.example@evil.test/",
        "https://sub.api.lab.example/",
    ]

    assert (
        client.post("/api/source/web-inject-audit", json={"ssti": 42}).status_code
        == 422
    )
    assert (
        client.post(
            "/api/source/web-inject-audit",
            json={"ssti": [{}] * 201},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/web-inject-audit",
            json={"xxe": [{}], "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post(
        "/api/engagement", json={"name": "inject-lab", "scope": ["10.10.10.0/24"]}
    ).json()
    response = client.post(
        "/api/source/web-inject-audit",
        json={**payload, "host": "10.10.10.5", "engagement_id": engagement["id"]},
    )
    assert response.status_code == 200
    assert response.json()["ingested"] > 0
    assert response.json()["skipped_out_of_scope"] == []

    second = client.post(
        "/api/engagement", json={"name": "inject-lab-2", "scope": ["10.10.10.0/24"]}
    ).json()
    out_of_scope = client.post(
        "/api/source/web-inject-audit",
        json={**payload, "host": "203.0.113.9", "engagement_id": second["id"]},
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]
