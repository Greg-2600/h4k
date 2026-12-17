"""Backlog #98: offline cache deception + host-header poisoning audit."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

from services.cache_host_pack import (
    _hostname,
    _is_cache_hit,
    _risk,
    _static_path,
    analyze,
    audit_deception,
    audit_host_header,
    normalize_headers,
    sandbox_result,
    to_ledger,
)


def _kinds(findings: list[dict[str, Any]]) -> set[str]:
    return {finding["kind"] for finding in findings}


def test_normalize_headers_mapping_lines_duplicates_and_types() -> None:
    assert normalize_headers({"Cache-Control": "no-store"}) == {
        "cache-control": "no-store"
    }
    assert normalize_headers(["X-Cache: HIT", "x-cache: MISS", "bad", ": empty"]) == {
        "x-cache": "HIT, MISS"
    }
    assert normalize_headers(None) == {}
    assert normalize_headers("") == {}
    try:
        normalize_headers(42)
    except ValueError as exc:
        assert "headers must be" in str(exc)
    else:  # pragma: no cover - defensive
        raise AssertionError("expected ValueError")


def test_path_and_cache_helpers() -> None:
    assert _static_path("/account/profile.css")
    assert _static_path("/a.JPG?x=1")
    assert not _static_path("/account/profile")
    assert _is_cache_hit("hit")
    assert _is_cache_hit("tcp_hit_miss")
    assert not _is_cache_hit("miss")
    assert _hostname("https://Lab.Example:8443/path") == "lab.example"
    assert _hostname("lab.example") == "lab.example"


def test_audit_deception_flags_extension_confusion_and_private_cache() -> None:
    section, findings = audit_deception(
        [
            {
                "path": "/account/profile",
                "variant_path": "/account/profile.css",
                "status": 200,
                "authenticated": True,
                "sensitive": True,
                "cache_status": "HIT",
                "content_type": "text/html",
                "headers": {"Cache-Control": "public, max-age=600"},
                "body_markers": ["email", "SECRETVALUE"],
            },
            {
                "path": "/api/me",
                "variant_path": "/api/me.json",
                "status": 200,
                "authenticated": True,
                "content_type": "application/json",
                "headers": {"Cache-Control": "max-age=60"},
            },
        ]
    )
    kinds = _kinds(findings)
    assert "cache_deception" in kinds
    assert "cache_public_sensitive" in kinds
    assert "cache_missing_vary" in kinds
    assert section["cache_deception"] == ["/account/profile.css"]
    assert section["public_sensitive"] == ["/account/profile.css", "/api/me.json"]
    assert "SECRETVALUE" not in json.dumps(findings)


def test_audit_deception_flags_dynamic_static_and_missing_no_store() -> None:
    section, findings = audit_deception(
        [
            {
                "path": "/api/me",
                "variant_path": "/api/me.jpg",
                "status": 200,
                "authenticated": True,
                "content_type": "application/json",
                "headers": {},
            }
        ]
    )
    kinds = _kinds(findings)
    assert "cache_dynamic_as_static" in kinds
    assert "cache_missing_no_store" in kinds
    assert "cache_missing_vary" in kinds
    assert section["dynamic_as_static"] == ["/api/me.jpg"]
    assert section["missing_no_store"] == ["/api/me.jpg"]


def test_audit_deception_safe_response_has_no_findings() -> None:
    section, findings = audit_deception(
        [
            {
                "path": "/static/app.css",
                "variant_path": "/static/app.css",
                "status": 200,
                "content_type": "text/css",
                "headers": {"Cache-Control": "public, max-age=31536000"},
            },
            {
                "path": "/account/profile",
                "status": 200,
                "authenticated": True,
                "content_type": "text/html",
                "headers": {
                    "Cache-Control": "private, no-store",
                    "Vary": "Cookie, Authorization",
                },
            },
        ]
    )
    assert findings == []
    assert section["observations"] == 2
    assert section["cache_deception"] == []


def test_audit_deception_ignores_non_object_and_bad_status() -> None:
    section, findings = audit_deception(
        [
            "not-a-row",
            {
                "path": "/x",
                "variant_path": "/x.css",
                "status": "not-a-number",
                "authenticated": True,
                "cache_status": "HIT",
                "content_type": "text/html",
            },
        ]
    )
    assert section["observations"] == 1
    assert findings == []


def test_audit_host_header_reflection_acceptance_and_poison() -> None:
    section, findings = audit_host_header(
        [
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
        url="https://lab.example/",
    )
    kinds = _kinds(findings)
    assert kinds == {
        "host_header_reflected",
        "host_header_cache_poison",
        "host_header_accepted",
        "forwarded_host_trusted",
    }
    assert section["allowed_hosts"] == ["lab.example"]
    assert section["reflected"] == ["evil.example"]
    assert section["cache_poison"] == ["evil.example"]
    assert section["forwarded_host_trusted"] == ["evil.example"]


def test_audit_host_header_allows_expected_and_subdomain() -> None:
    section, findings = audit_host_header(
        [
            {
                "host": "lab.example",
                "sent_host": "lab.example",
                "status": 200,
                "body_contains_host": True,
            },
            {
                "host": "lab.example",
                "sent_host": "api.lab.example",
                "status": 200,
                "body_contains_host": True,
            },
        ],
        allowed_hosts=["https://lab.example/"],
    )
    assert findings == []
    assert section["allowed_hosts"] == ["lab.example"]


def test_audit_host_header_safe_error_and_unknown_forwarded() -> None:
    section, findings = audit_host_header(
        [
            {
                "host": "lab.example",
                "sent_host": "evil.example",
                "status": 404,
                "body_contains_host": False,
                "headers": {"Cache-Control": "no-store"},
            }
        ],
        url="https://lab.example/",
    )
    assert findings == []
    assert section["observations"] == 1
    assert section["accepted"] == []

    _, bad_status = audit_host_header(
        [
            {
                "host": "lab.example",
                "sent_host": "evil.example",
                "status": "not-a-number",
                "body_contains_host": True,
            }
        ]
    )
    assert _kinds(bad_status) == {"host_header_reflected"}


def test_audit_rows_validation() -> None:
    for function, label in (
        (audit_deception, "deception"),
        (audit_host_header, "host_header"),
    ):
        for bad in (42, "nope"):
            try:
                function(bad)
            except ValueError as exc:
                assert label in str(exc)
            else:  # pragma: no cover - defensive
                raise AssertionError("expected ValueError")
        try:
            function([{}] * 201)
        except ValueError as exc:
            assert "at most 200" in str(exc)
        else:  # pragma: no cover - defensive
            raise AssertionError("expected ValueError")


def test_analyze_requires_a_section_and_scores_risk() -> None:
    try:
        analyze()
    except ValueError as exc:
        assert "at least one" in str(exc)
    else:  # pragma: no cover - defensive
        raise AssertionError("expected ValueError")

    result = analyze(
        deception=[
            {
                "path": "/account",
                "variant_path": "/account.css",
                "status": 200,
                "authenticated": True,
                "cache_status": "HIT",
                "content_type": "text/html",
            }
        ],
        host_header=[
            {
                "host": "lab.example",
                "sent_host": "evil.example",
                "status": 200,
                "body_contains_host": True,
                "cache_status": "HIT",
            }
        ],
        url="https://lab.example/",
    )
    assert result["read_only"] is True
    assert result["sandbox"] is False
    assert result["summary"]["findings"] == len(result["findings"])
    assert result["summary"]["risk"] in ("medium", "high", "critical")
    assert result["risk_score"] == result["summary"]["risk_score"]
    assert _risk([]) == (0, "low")
    assert _risk([{"severity": "HIGH"}, {"severity": "MEDIUM"}]) == (22, "medium")
    assert _risk([{"severity": "UNKNOWN"}]) == (0, "low")


def test_to_ledger_dedups_and_defaults() -> None:
    result = analyze(
        deception=[
            {
                "path": "/account",
                "variant_path": "/account.css",
                "status": 200,
                "authenticated": True,
                "sensitive": True,
                "cache_status": "HIT",
                "content_type": "text/html",
                "body_markers": ["SECRETVALUE"],
            }
        ],
    )
    rows = to_ledger("10.10.10.5", result)
    assert rows
    assert all(row["host"] == "10.10.10.5" for row in rows)
    assert all(row["module"] == "cache-host-audit" for row in rows)
    assert "SECRETVALUE" not in json.dumps(rows)

    rows = to_ledger(
        "10.0.0.1",
        {
            "findings": [
                {"kind": "cache_deception", "severity": "NOT-A-SEVERITY"},
                {"kind": "cache_deception", "severity": "NOT-A-SEVERITY"},
            ]
        },
    )
    assert len(rows) == 1
    assert rows[0]["severity"] == "MEDIUM"
    assert rows[0]["cwe"] == "CWE-524"

    bare = to_ledger("", {"findings": [{"severity": "HIGH"}]})
    assert bare[0]["host"] == "127.0.0.1"
    assert bare[0]["name"] == "cache-host-audit: cache-host-audit"


def test_sandbox_result_is_canned_and_offline() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["read_only"] is True
    assert result["summary"]["findings"] >= 4
    kinds = _kinds(result["findings"])
    assert "cache_deception" in kinds
    assert "host_header_reflected" in kinds
    assert "host_header_cache_poison" in kinds
    assert "forwarded_host_trusted" in kinds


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
    assert client.post("/api/source/cache-host-audit", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/cache-host-audit",
            json={"deception": [{}], "engagement_id": "nope"},
        ).status_code
        == 404
    )
    response = client.post("/api/source/cache-host-audit", json={"deception": [{}]})
    assert response.status_code == 200
    assert response.json()["sandbox"] is True
    assert response.json()["summary"]["findings"] >= 4

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/cache-host-audit",
        json={
            "deception": [{}],
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] >= 4
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("cache-host-audit:") for row in vulns["vulns"])


def test_router_real_analysis_scope_and_bad_input(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    payload = {
        "url": "https://lab.example/",
        "deception": [
            {
                "path": "/account",
                "variant_path": "/account.css",
                "status": 200,
                "authenticated": True,
                "sensitive": True,
                "cache_status": "HIT",
                "content_type": "text/html",
            }
        ],
        "host_header": [
            {
                "host": "lab.example",
                "sent_host": "evil.example",
                "status": 200,
                "body_contains_host": True,
                "cache_status": "HIT",
            }
        ],
    }
    response = client.post("/api/source/cache-host-audit", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["read_only"] is True
    assert body["summary"]["findings"] >= 3
    assert "SECRETVALUE" not in response.text

    assert (
        client.post("/api/source/cache-host-audit", json={"deception": 42}).status_code
        == 422
    )
    assert (
        client.post(
            "/api/source/cache-host-audit",
            json={"deception": [{}], "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post(
        "/api/engagement", json={"name": "cache-lab", "scope": ["10.10.10.0/24"]}
    ).json()
    response = client.post(
        "/api/source/cache-host-audit",
        json={**payload, "host": "10.10.10.5", "engagement_id": engagement["id"]},
    )
    assert response.status_code == 200
    assert response.json()["ingested"] > 0
    assert response.json()["skipped_out_of_scope"] == []

    second = client.post(
        "/api/engagement", json={"name": "cache-lab-2", "scope": ["10.10.10.0/24"]}
    ).json()
    out_of_scope = client.post(
        "/api/source/cache-host-audit",
        json={**payload, "host": "203.0.113.9", "engagement_id": second["id"]},
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_ui_exposes_the_cache_host_audit_card() -> None:
    from pathlib import Path

    web = Path(__file__).resolve().parents[1] / "h4k" / "web"
    html = (web / "index.html").read_text(encoding="utf-8")
    js = (web / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-cache-host-audit"' in html
    assert 'data-testid="btn-cache-host-audit"' in html
    for ident in (
        "cache-host-audit-host",
        "cache-host-audit-url",
        "cache-host-audit-allowed-hosts",
        "cache-host-audit-deception",
        "cache-host-audit-host-header",
        "cache-host-audit-status",
        "cache-host-audit-body",
    ):
        assert f'id="{ident}"' in html
        assert f'data-testid="{ident}"' in html
    assert "nothing is requested" in html
    assert (
        "$('btn-cache-host-audit').addEventListener('click', runCacheHostAudit)" in js
    )
    assert "'/api/source/cache-host-audit'" in js
    assert 'data-testid="cache-host-audit-result"' in js
    assert 'data-testid="cache-host-audit-finding"' in js
    assert 'data-cmd="cachehostaudit"' in html
    # Readout renders counts, risk and static finding metadata only — never
    # operator-supplied targets, headers, body flags or evidence.
    assert "res.sandbox" in js
    assert "res.findings" in js
    render_js = js.split("function renderCacheHostAudit")[1].split(
        "async function runCacheHostAudit"
    )[0]
    for forbidden in (
        "body_markers",
        "body_contains_host",
        "headers",
        "evidence",
        "targets",
        "sent_host",
        "location",
    ):
        assert forbidden not in render_js
