"""Backlog #56: offline header/cookie session fuzz (auth-bypass leads)."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

from services.session_fuzz import (
    _bool,
    _markers,
    _observed,
    _probe_rows,
    _risk,
    _status,
    analyze,
    sandbox_result,
    to_ledger,
)


def _kinds(findings: list[dict[str, Any]]) -> set[str]:
    return {finding["kind"] for finding in findings}


def test_small_helpers_cover_edge_inputs() -> None:
    assert _bool(None) is False
    assert _bool("yes") is True
    assert _bool("0") is False
    assert _status("200") == 200
    assert _status("") is None
    assert _status("not-a-status") is None
    assert _markers({"body_markers": ("Logout", "")}, "body_markers") == ["Logout"]
    assert _markers({"body_markers": 42}, "body_markers") == []
    try:
        _probe_rows(42)
    except ValueError as exc:
        assert "list" in str(exc)
    else:  # pragma: no cover - defensive
        raise AssertionError("expected ValueError")


def test_observed_uses_explicit_flags_or_markers() -> None:
    assert _observed({"authed": True}, "authed", "") is True
    assert _observed({"authed": False}, "authed", "Logout") is False
    assert _observed({"body_markers": ["Welcome", "Logout"]}, "authed", "Logout")
    assert _observed({"body_markers": "Logout"}, "authed", "Logout")
    assert not _observed({"body_markers": ["Logout"]}, "privileged", "")
    assert not _observed({}, "authed", "")


def test_baseline_must_be_present_and_authenticated() -> None:
    for baseline in (None, {}, "x"):
        try:
            analyze(baseline=baseline, probes=[{"mutation": "strip"}])
        except ValueError as exc:
            assert "baseline" in str(exc)
        else:  # pragma: no cover - defensive
            raise AssertionError("expected ValueError")

    try:
        analyze(baseline={"authed": False}, probes=[{"mutation": "strip"}])
    except ValueError as exc:
        assert "authenticated" in str(exc)
    else:  # pragma: no cover - defensive
        raise AssertionError("expected ValueError")

    result = analyze(
        baseline={"status": 200, "body_markers": ["Welcome", "Logout"]},
        probes=[{"mutation": "strip", "authed": False}],
        authed_marker="Logout",
    )
    assert result["baseline"] == {
        "status": 200,
        "authed": True,
        "privileged": False,
    }


def test_probe_validation() -> None:
    baseline = {"authed": True}
    for probes in (None, [], [{}], ["x"]):
        try:
            analyze(baseline=baseline, probes=probes)
        except ValueError as exc:
            assert "probe" in str(exc)
        else:  # pragma: no cover - defensive
            raise AssertionError("expected ValueError")

    try:
        analyze(baseline=baseline, probes=[{"mutation": "unknown"}])
    except ValueError as exc:
        assert "unsupported mutation" in str(exc)
    else:  # pragma: no cover - defensive
        raise AssertionError("expected ValueError")

    try:
        analyze(baseline=baseline, probes=[{"mutation": "strip", "kind": "query"}])
    except ValueError as exc:
        assert "kind must be" in str(exc)
    else:  # pragma: no cover - defensive
        raise AssertionError("expected ValueError")

    try:
        analyze(baseline=baseline, probes=[{"mutation": "strip"}] * 201)
    except ValueError as exc:
        assert "at most" in str(exc)
    else:  # pragma: no cover - defensive
        raise AssertionError("expected ValueError")


def test_strip_all_is_critical_and_per_carrier_is_high() -> None:
    result = analyze(
        baseline={"authed": True},
        probes=[
            {"mutation": "strip", "kind": "all", "authed": True},
            {
                "mutation": "strip",
                "kind": "cookie",
                "carrier": "session",
                "authed": True,
            },
        ],
    )
    assert result["summary"]["bypassed"] == 2
    (finding,) = result["findings"]
    assert finding["kind"] == "auth_bypass"
    assert finding["severity"] == "CRITICAL"
    assert finding["cwe"] == "CWE-287"
    assert finding["targets"] == ["strip-all-all", "strip-cookie-session"]
    assert finding["evidence"]["mutations"] == ["strip"]
    assert [row["verdict"] for row in result["probes"]] == ["FINDING", "FINDING"]


def test_empty_swap_case_and_duplicate_severities() -> None:
    result = analyze(
        baseline={"authed": True},
        probes=[
            {
                "mutation": "empty",
                "kind": "header",
                "carrier": "X-Token",
                "authed": True,
            },
            {"mutation": "swap", "kind": "cookie", "carrier": "sid", "authed": True},
            {
                "mutation": "case",
                "kind": "header",
                "carrier": "authorization",
                "authed": True,
            },
            {
                "mutation": "duplicate",
                "kind": "cookie",
                "carrier": "sid",
                "authed": True,
            },
        ],
    )
    by_name = {row["name"]: row for row in result["probes"]}
    assert by_name["empty-header-X-Token"]["severity"] == "HIGH"
    assert by_name["swap-cookie-sid"]["severity"] == "HIGH"
    assert by_name["case-header-authorization"]["severity"] == "MEDIUM"
    assert by_name["duplicate-cookie-sid"]["severity"] == "MEDIUM"
    assert result["findings"][0]["severity"] == "HIGH"


def test_privilege_escalation_beats_auth_bypass_and_is_critical() -> None:
    result = analyze(
        baseline={"authed": True, "privileged": False},
        probes=[
            {
                "name": "role-param-admin",
                "mutation": "role",
                "kind": "header",
                "carrier": "X-Role",
                "authed": True,
                "privileged": True,
            },
            {"mutation": "strip", "kind": "all", "authed": True},
        ],
    )
    assert result["summary"]["escalated"] == 1
    assert result["summary"]["bypassed"] == 1
    assert result["summary"]["safe"] == 0
    kinds = _kinds(result["findings"])
    assert kinds == {"auth_bypass", "privilege_escalation"}
    escalation = next(
        item for item in result["findings"] if item["kind"] == "privilege_escalation"
    )
    assert escalation["severity"] == "CRITICAL"
    assert escalation["cwe"] == "CWE-639"
    assert escalation["targets"] == ["role-param-admin"]
    assert result["risk_score"] >= 50


def test_privileged_baseline_does_not_count_as_escalation() -> None:
    result = analyze(
        baseline={"authed": True, "privileged": True},
        probes=[
            {
                "mutation": "role",
                "kind": "header",
                "carrier": "X-Role",
                "authed": True,
                "privileged": True,
            }
        ],
    )
    assert [item["kind"] for item in result["findings"]] == ["auth_bypass"]
    assert result["summary"]["escalated"] == 0


def test_safe_probes_are_reported_without_findings_or_marker_echo() -> None:
    result = analyze(
        baseline={"authed": True, "body_markers": ["SECRET-MARKER"]},
        probes=[
            {
                "name": "strip-cookie-session",
                "mutation": "strip",
                "kind": "cookie",
                "carrier": "session",
                "status": 401,
                "body_markers": ["Login required"],
            },
            {
                "name": "swap-header-authorization",
                "mutation": "swap",
                "kind": "header",
                "carrier": "Authorization",
                "status": 403,
                "authed": False,
            },
        ],
        authed_marker="SECRET-MARKER",
    )
    assert result["findings"] == []
    assert result["summary"]["safe"] == 2
    assert result["summary"]["risk"] == "low"
    assert result["risk_score"] == 0
    assert all(row["verdict"] == "SAFE" for row in result["probes"])
    assert "SECRET-MARKER" not in json.dumps(result)
    assert result["read_only"] is True
    assert "operator-supplied" in result["limitations"]


def test_risk_helper_bands() -> None:
    assert _risk([]) == (0, "low")
    assert _risk([{"severity": "MEDIUM"}]) == (7, "low")
    assert _risk([{"severity": "HIGH"}]) == (15, "medium")
    assert _risk([{"severity": "HIGH"}, {"severity": "CRITICAL"}]) == (40, "high")
    assert _risk([{"severity": "CRITICAL"}] * 3) == (75, "critical")


def test_to_ledger_dedups_defaults_and_never_echoes_markers() -> None:
    result = analyze(
        baseline={"authed": True},
        probes=[{"mutation": "strip", "kind": "all", "authed": True}],
    )
    rows = to_ledger("10.10.10.5", result)
    assert len(rows) == 1
    assert rows[0]["host"] == "10.10.10.5"
    assert rows[0]["module"] == "session-fuzz"
    assert rows[0]["name"] == "session-fuzz: auth_bypass"
    assert rows[0]["cwe"] == "CWE-287"

    rows = to_ledger(
        "",
        {
            "findings": [
                {"kind": "auth_bypass", "severity": "NOT-A-SEVERITY"},
                {"kind": "auth_bypass", "severity": "NOT-A-SEVERITY"},
            ]
        },
    )
    assert len(rows) == 1
    assert rows[0]["host"] == "127.0.0.1"
    assert rows[0]["severity"] == "HIGH"

    bare = to_ledger("10.0.0.1", {"findings": [{"severity": "HIGH"}]})
    assert bare[0]["name"] == "session-fuzz: session-fuzz"
    assert bare[0]["cwe"] == "CWE-287"


def test_sandbox_result_is_canned_and_offline() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["read_only"] is True
    assert result["summary"]["probes"] == 4
    assert result["summary"]["findings"] == 2
    assert _kinds(result["findings"]) == {"auth_bypass", "privilege_escalation"}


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
    assert client.post("/api/session/fuzz", json={}).status_code == 400
    assert (
        client.post(
            "/api/session/fuzz",
            json={"probes": [{"mutation": "strip"}], "engagement_id": "nope"},
        ).status_code
        == 404
    )
    response = client.post(
        "/api/session/fuzz", json={"probes": [{"mutation": "strip"}]}
    )
    assert response.status_code == 200
    assert response.json()["sandbox"] is True
    assert response.json()["summary"]["findings"] == 2

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/session/fuzz",
        json={
            "probes": [{"mutation": "strip"}],
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 2
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("session-fuzz:") for row in vulns["vulns"])


def test_router_real_analysis_scope_and_bad_input(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    payload = {
        "url": "https://lab.example/account",
        "baseline": {"status": 200, "authed": True},
        "probes": [
            {"name": "strip-all", "mutation": "strip", "kind": "all", "authed": True},
            {
                "name": "role-param-admin",
                "mutation": "role",
                "kind": "header",
                "carrier": "X-Role",
                "authed": True,
                "privileged": True,
            },
        ],
    }
    response = client.post("/api/session/fuzz", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["read_only"] is True
    assert body["summary"]["findings"] == 2
    assert body["summary"]["risk"] == "high"

    # Missing baseline is rejected, not silently treated as unauthenticated.
    assert (
        client.post(
            "/api/session/fuzz", json={"probes": [{"mutation": "strip"}]}
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/session/fuzz",
            json={"baseline": {"authed": True}, "probes": 42},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/session/fuzz",
            json={**payload, "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post(
        "/api/engagement", json={"name": "session-lab", "scope": ["10.10.10.0/24"]}
    ).json()
    response = client.post(
        "/api/session/fuzz",
        json={**payload, "host": "10.10.10.5", "engagement_id": engagement["id"]},
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 2
    assert response.json()["skipped_out_of_scope"] == []

    second = client.post(
        "/api/engagement", json={"name": "session-lab-2", "scope": ["10.10.10.0/24"]}
    ).json()
    out_of_scope = client.post(
        "/api/session/fuzz",
        json={**payload, "host": "203.0.113.9", "engagement_id": second["id"]},
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]
