"""Backlog #39: offline XSS catch/replay lab (catcher + captures + replay)."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.xss_lab import (
    CATCH_CHECKLIST,
    LIMITATIONS,
    MARKER_RE,
    _bool,
    _cookie_label,
    _int,
    _lab_host,
    _labels,
    analyze,
    audit_captures,
    audit_replay,
    catcher_plan,
    replay_plan,
    sandbox_result,
    to_ledger,
    token_kind,
)


def _kinds(findings: list[dict[str, Any]]) -> set[str]:
    return {finding["kind"] for finding in findings}


def test_scalar_helpers() -> None:
    assert _int(5) == 5
    assert _int("3.7") == 3
    assert _int("nope") == 0
    assert _int(None) == 0
    assert _int(True) == 0
    assert _bool(True)
    assert _bool("yes")
    assert not _bool("no")
    assert _labels(None) == []
    assert _labels("") == []
    assert _labels("one") == ["one"]
    assert _labels(["a", "", "b", 3]) == ["a", "b", "3"]
    assert _labels(42) == []
    assert _labels(["a", "b", "c"], limit=2) == ["a", "b"]


def test_catcher_plan_is_lab_only_and_deterministic() -> None:
    plan = catcher_plan(
        {"callback_url": "http://127.0.0.1:8088/catch"}, "https://lab.test/search"
    )
    assert plan["planned"] is True
    assert plan["lab_only"] is True
    assert plan["payloads_shipped"] == 0
    assert plan["callback_url"] == "http://127.0.0.1:8088/catch"
    assert MARKER_RE.match(plan["marker"])
    assert plan["marker"].startswith("h4k-xss-")
    assert (
        plan["marker"]
        == catcher_plan(
            {"callback_url": "http://127.0.0.1:8088/catch"}, "https://lab.test/search"
        )["marker"]
    )

    assert catcher_plan({"callback_url": "http://10.2.3.4/c"})["planned"] is True
    assert catcher_plan({"callback_url": "http://lab.internal/c"})["planned"] is True
    assert catcher_plan({"callback_url": "https://[::1]:8443/c"})["planned"] is True
    assert catcher_plan({})["planned"] is False
    assert catcher_plan(None)["planned"] is False


def test_catcher_plan_refuses_public_and_bad_callbacks() -> None:
    for bad in (
        {"callback_url": "https://example.com/catch"},
        {"callback_url": "https://8.8.8.8/catch"},
        {"callback_url": "ftp://127.0.0.1/catch"},
        {"callback_url": "http://user:pass@127.0.0.1/catch"},
        {"callback_url": "http:///catch"},
        {"callback_url": ""},
    ):
        with pytest.raises(ValueError):
            catcher_plan(bad)
    with pytest.raises(ValueError):
        catcher_plan("not-an-object")
    with pytest.raises(ValueError):
        catcher_plan(
            {"callback_url": "http://127.0.0.1/catch", "marker": "bad marker!"}
        )
    with pytest.raises(ValueError):
        catcher_plan({"callback_url": "http://127.0.0.1/catch", "marker": "x" * 121})


def test_lab_host_recognises_private_names_only() -> None:
    assert _lab_host("localhost")
    assert _lab_host("app.localhost")
    assert _lab_host("lab.test")
    assert _lab_host("db.internal")
    assert _lab_host("127.0.0.1")
    assert _lab_host("10.1.2.3")
    assert _lab_host("172.16.0.9")
    assert _lab_host("192.168.1.5")
    assert _lab_host("::1")
    assert not _lab_host("example.com")
    assert not _lab_host("8.8.8.8")
    assert not _lab_host("")


def test_token_kind_maps_labels_only() -> None:
    assert token_kind("access_token") == "bearer"
    assert token_kind("Authorization: Bearer") == "bearer"
    assert token_kind("XSRF-TOKEN") == "csrf"
    assert token_kind("id-token") == "jwt"
    assert token_kind("api_key") == "api-key"
    assert token_kind("refresh-token") == "oauth"
    assert token_kind("localStorage") == "session"
    assert token_kind("my-jwt") == "jwt"
    assert token_kind("api weird") == "api-key"
    assert token_kind("session-store") == "session"
    assert token_kind("password") == "password"
    assert token_kind("weird") == "other"
    assert token_kind("") == ""
    assert _cookie_label("sessionid=super-secret") == "sessionid"
    assert _cookie_label(" Theme ") == "theme"


def test_audit_captures_classifies_contexts_and_masks_values() -> None:
    rows = [
        {
            "marker": "run-1",
            "context": "reflected",
            "executed": True,
            "origin": "https://lab.test/search?q=demo",
            "cookie_names": ["SESSIONID=super-secret", "theme"],
            "cookie_values": ["super-secret"],
            "token_kinds": ["access_token", "csrf"],
        },
        {
            "marker": "run-1",
            "context": "stored",
            "callback": True,
            "origin": "https://lab.test/comments",
        },
        {
            "marker": "run-1",
            "context": "dom",
            "reflected": True,
        },
        {"marker": "another-run", "context": "stored", "executed": True},
        {"marker": "run-1", "context": "stored", "executed": False},
    ]
    section, findings = audit_captures(rows, "run-1")
    assert section["observations"] == 5
    assert section["confirmed"] == 3
    assert section["rejected_marker_mismatch"] == 1
    assert section["by_context"] == {"reflected": 1, "stored": 1, "dom": 1}
    assert section["cookie_names"] == ["sessionid", "theme"]
    assert section["session_cookie_names"] == ["sessionid"]
    assert section["token_kinds"] == ["bearer", "csrf"]
    assert section["origins"] == [
        "https://lab.test/comments",
        "https://lab.test/search?q=demo",
    ]
    assert _kinds(findings) == {
        "xss_reflected",
        "xss_stored",
        "xss_dom",
        "xss_session_cookie_exposed",
        "xss_cookie_exposed",
        "xss_token_exposed",
    }
    serialized = json.dumps({"section": section, "findings": findings})
    assert "super-secret" not in serialized
    assert "SESSIONID" not in serialized


def test_audit_captures_accepts_unscoped_rows_and_ignores_non_hits() -> None:
    section, findings = audit_captures(
        [
            {"context": "reflected", "executed": True, "csp_blocked": True},
            {"context": "stored", "callback": False, "executed": False},
            {"context": "vue", "callback": True},
        ]
    )
    assert section["confirmed"] == 2
    assert section["csp_blocked"] == 1
    assert section["by_context"] == {"reflected": 2, "stored": 0, "dom": 0}
    assert _kinds(findings) == {"xss_reflected"}
    assert audit_captures(None) == (
        {
            "observations": 0,
            "confirmed": 0,
            "rejected_marker_mismatch": 0,
            "by_context": {"reflected": 0, "stored": 0, "dom": 0},
            "cookie_names": [],
            "session_cookie_names": [],
            "token_kinds": [],
            "origins": [],
            "csp_blocked": 0,
        },
        [],
    )


def test_audit_captures_validates_shape() -> None:
    with pytest.raises(ValueError):
        audit_captures(42)
    with pytest.raises(ValueError):
        audit_captures([{}] * 201)


def test_audit_replay_classifies_outcomes() -> None:
    section, findings = audit_replay(
        {
            "status": 200,
            "authenticated": True,
            "role": "ADMIN",
            "cookie_names": ["SESSIONID=secret"],
            "token_kinds": ["access_token"],
        },
        "https://lab.test/",
    )
    assert section["attempted"] is True
    assert section["verdict"] == "confirmed"
    assert section["role"] == "admin"
    assert section["cookie_names"] == ["sessionid"]
    assert section["token_kinds"] == ["bearer"]
    assert len(section["plan"]) == 5
    assert _kinds(findings) == {"xss_replay_confirmed"}
    assert findings[0]["targets"] == ["https://lab.test/"]
    assert findings[0]["evidence"]["role"] == "admin"

    rejected, no_findings = audit_replay({"status": 403})
    assert rejected["verdict"] == "rejected"
    assert no_findings == []

    unauthenticated, _ = audit_replay({"status": 200, "authenticated": False})
    assert unauthenticated["verdict"] == "rejected"

    broken, _ = audit_replay({"status": 500})
    assert broken["verdict"] == "inconclusive"

    missing, missing_findings = audit_replay({})
    assert missing["attempted"] is False
    assert missing["verdict"] == "not_attempted"
    assert missing_findings == []
    assert missing["plan"] == replay_plan()

    zero, _ = audit_replay({"status": 0})
    assert zero["verdict"] == "not_attempted"

    with pytest.raises(ValueError):
        audit_replay(["not-an-object"])


def test_analyze_requires_a_section_and_composes_result() -> None:
    with pytest.raises(ValueError):
        analyze()
    result = analyze(
        target="https://lab.test/",
        catcher={"callback_url": "http://127.0.0.1:8088/catch"},
        captures=[{"marker": "wrong", "context": "reflected", "executed": True}],
        replay={"status": 200, "authenticated": True},
    )
    assert result["sandbox"] is False
    assert result["read_only"] is True
    assert result["limitations"] == LIMITATIONS
    # The capture marker does not match the derived plan marker.
    assert result["captures"]["rejected_marker_mismatch"] == 1
    assert result["captures"]["confirmed"] == 0
    assert _kinds(result["findings"]) == {"xss_replay_confirmed"}
    assert result["summary"]["replay"] == "confirmed"
    assert result["checklist"] == [dict(item) for item in CATCH_CHECKLIST]
    assert result["risk"] in ("low", "medium", "high", "critical")


def test_to_ledger_dedupes_and_caps_detail() -> None:
    rows = to_ledger(
        "10.10.10.5",
        {
            "findings": [
                {
                    "kind": "xss_reflected",
                    "severity": "HIGH",
                    "cwe": "CWE-79",
                    "technique": "T1059.007",
                    "targets": ["q", "name"],
                    "detail": "x" * 400,
                },
                {"kind": "xss_reflected", "severity": "LOW", "targets": []},
                {"kind": "weird", "severity": "NOT-A-SEVERITY", "targets": []},
            ]
        },
    )
    assert [row["name"] for row in rows] == [
        "xss-lab: xss_reflected",
        "xss-lab: weird",
    ]
    assert rows[0]["host"] == "10.10.10.5"
    assert rows[0]["module"] == "xss-lab"
    assert rows[0]["cwe"] == "CWE-79"
    assert rows[0]["detail"].startswith("x")
    assert len(rows[0]["detail"]) <= 400
    assert rows[1]["severity"] == "MEDIUM"
    assert rows[1]["cwe"] == "CWE-79"
    assert to_ledger("", {"findings": []}) == []


def test_sandbox_result_is_canned_and_complete() -> None:
    result = sandbox_result()
    assert result["sandbox"] is True
    assert result["catcher"]["planned"] is True
    assert result["captures"]["confirmed"] == 3
    assert result["captures"]["rejected_marker_mismatch"] == 1
    assert result["replay"]["verdict"] == "confirmed"
    assert result["summary"]["findings"] == 7
    assert result["summary"]["by_severity"]["MEDIUM"] == 1
    assert result["summary"]["risk"] == "critical"
    assert {
        "xss_reflected",
        "xss_stored",
        "xss_dom",
        "xss_session_cookie_exposed",
        "xss_cookie_exposed",
        "xss_token_exposed",
        "xss_replay_confirmed",
    } <= _kinds(result["findings"])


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
    assert client.post("/api/source/xss-lab", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/xss-lab",
            json={"captures": [{}], "engagement_id": "nope"},
        ).status_code
        == 404
    )
    response = client.post("/api/source/xss-lab", json={"captures": [{}]})
    assert response.status_code == 200
    assert response.json()["sandbox"] is True
    assert response.json()["summary"]["findings"] == 7

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/xss-lab",
        json={
            "captures": [{}],
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 7
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("xss-lab:") for row in vulns["vulns"])


def test_router_real_analysis_scope_and_bad_input(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    payload = {
        "target": "https://lab.example/search",
        "catcher": {"callback_url": "http://127.0.0.1:8088/catch"},
        "captures": [
            {
                "context": "reflected",
                "executed": True,
                "origin": "https://lab.example/search?q=demo",
                "cookie_names": ["sessionid"],
                "token_kinds": ["csrf"],
            }
        ],
        "replay": {"status": 200, "authenticated": True, "role": "admin"},
    }
    response = client.post("/api/source/xss-lab", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["read_only"] is True
    assert body["summary"]["findings"] == 4
    assert body["replay"]["verdict"] == "confirmed"

    assert (
        client.post("/api/source/xss-lab", json={"captures": "nope"}).status_code == 422
    )
    assert (
        client.post("/api/source/xss-lab", json={"captures": [{}] * 201}).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/xss-lab",
            json={"catcher": {"callback_url": "https://example.com/catch"}},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/xss-lab",
            json={"captures": [{}], "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post(
        "/api/engagement", json={"name": "xss-lab", "scope": ["10.10.10.0/24"]}
    ).json()
    response = client.post(
        "/api/source/xss-lab",
        json={**payload, "host": "10.10.10.5", "engagement_id": engagement["id"]},
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 4
    assert response.json()["skipped_out_of_scope"] == []

    second = client.post(
        "/api/engagement", json={"name": "xss-lab-2", "scope": ["10.10.10.0/24"]}
    ).json()
    out_of_scope = client.post(
        "/api/source/xss-lab",
        json={**payload, "host": "203.0.113.9", "engagement_id": second["id"]},
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]
