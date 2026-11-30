"""Backlog #77: purple-team pack (D3FEND map + tabletop + deception + replay)."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.purple_team import (
    D3FEND,
    GENERIC_D3FEND,
    analyze,
    build_tabletop,
    sandbox_result,
    to_ledger,
)

T1110 = "T1110"
T1190 = "T1190"
T1021 = "T1021"


def test_analyze_maps_known_techniques_to_d3fend_and_deception() -> None:
    result = analyze(techniques=[T1110, T1190])
    assert result["sandbox"] is False
    assert [row["id"] for row in result["techniques"]] == [T1110, T1190]
    by_id = {row["id"]: row for row in result["techniques"]}
    assert {cm["id"] for cm in by_id[T1110]["countermeasures"]} == {
        "D3-AL",
        "D3-MFA",
        "D3-UBA",
    }
    assert by_id[T1110]["tactic"] == "Credential Access"
    assert any(idea["kind"] == "canary" for idea in by_id[T1110]["deception"])
    assert result["d3fend"]
    assert {item["id"] for item in result["d3fend"]} >= {"D3-AL", "D3-IPI"}
    assert result["summary"]["technique_count"] == 2
    assert result["summary"]["countermeasure_count"] == len(result["d3fend"])
    assert result["summary"]["telemetry_supplied"] is False
    assert result["summary"]["not_checked"] == 2
    assert result["summary"]["covered"] == 0
    assert result["summary"]["gaps"] == 0
    assert result["tabletop"]["focus_techniques"] == [T1110, T1190]
    assert "no live" not in result["limitations"]
    assert "does not run an attack" in result["limitations"]
    json.dumps(result)


def test_analyze_unknown_technique_uses_generic_fallbacks() -> None:
    result = analyze(techniques=["T9999"])
    row = result["techniques"][0]
    assert row["name"] == "Unknown"
    assert row["tactic"] == "Unknown"
    assert {cm["id"] for cm in row["countermeasures"]} == set(GENERIC_D3FEND)
    assert row["deception"][0]["name"] == "Canary token"
    assert row["replay"]["expected_telemetry"] == []


def test_analyze_resolves_actions_and_findings_and_dedupes() -> None:
    result = analyze(
        techniques=[T1110],
        actions=["hydra", "exploit"],
        findings=[{"name": "brute force on ssh", "service": "ssh"}],
    )
    ids = [row["id"] for row in result["techniques"]]
    assert ids == sorted(set(ids))
    assert {T1110, T1190, T1021}.issubset(set(ids))
    assert result["summary"]["technique_count"] == len(ids)


def test_replay_reports_covered_gap_and_not_checked() -> None:
    covered = analyze(
        techniques=[T1110],
        telemetry=["linux auth.log failed password"],
    )
    replay = covered["replay"][0]
    assert replay["status"] == "covered"
    assert replay["matched_telemetry"] == ["Linux auth.log failed password"]
    assert "Linux auth.log failed password" not in replay["missing_telemetry"]
    assert covered["summary"]["covered"] == 1

    gap = analyze(techniques=[T1110], telemetry=["nothing relevant"])
    assert gap["replay"][0]["status"] == "gap"
    assert gap["replay"][0]["missing_telemetry"]
    assert gap["summary"]["gaps"] == 1

    not_checked = analyze(techniques=[T1110])
    assert not_checked["replay"][0]["status"] == "not_checked"


def test_deception_ideas_are_deduplicated_with_technique_lists() -> None:
    result = analyze(techniques=["T9998", "T9999"])
    assert len(result["deception"]) == 1
    assert result["deception"][0]["techniques"] == ["T9998", "T9999"]

    t1110 = analyze(techniques=[T1110])
    assert len(t1110["deception"]) == 2
    assert {idea["kind"] for idea in t1110["deception"]} == {"honeypot", "canary"}


def test_build_tabletop_difficulties_and_options() -> None:
    rows = analyze(techniques=[T1110])["techniques"]
    light = build_tabletop(rows, {"difficulty": "light"})
    assert [round_["phase"] for round_ in light["rounds"]] == [
        "Detect",
        "Contain",
        "Lessons learned",
    ]
    deep = build_tabletop(
        rows,
        {
            "name": "Custom exercise",
            "difficulty": "DEEP",
            "participants": ["Only me"],
        },
    )
    assert deep["name"] == "Custom exercise"
    assert deep["difficulty"] == "deep"
    assert deep["participants"] == ["Only me"]
    assert [round_["phase"] for round_ in deep["rounds"]] == [
        "Detect",
        "Contain",
        "Eradicate",
        "Recover",
        "Lessons learned",
    ]
    assert deep["rounds"][0]["expected_detections"]
    assert all(round_["questions"] for round_ in deep["rounds"])

    with pytest.raises(ValueError, match="difficulty must be"):
        build_tabletop(rows, {"difficulty": "impossible"})
    with pytest.raises(ValueError, match="scenario must be an object"):
        build_tabletop(rows, "nope")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="too large"):
        build_tabletop(rows, {"name": "A" * 121})
    with pytest.raises(ValueError, match="participants must be a list"):
        build_tabletop(rows, {"participants": "me"})


def test_analyze_validation() -> None:
    with pytest.raises(ValueError, match="at least one technique"):
        analyze()
    with pytest.raises(ValueError, match="techniques must be a list"):
        analyze(techniques="T1110")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="at most"):
        analyze(techniques=[T1110] * 51)
    with pytest.raises(ValueError, match="must include an id"):
        analyze(techniques=[{}])
    with pytest.raises(ValueError, match="not a valid ATT&CK id"):
        analyze(techniques=["not-a-technique"])
    with pytest.raises(ValueError, match="actions must be a list"):
        analyze(actions="hydra")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=r"actions\[0\] must be a string"):
        analyze(actions=[1])
    with pytest.raises(ValueError, match="findings must be a list"):
        analyze(findings={})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=r"findings\[0\] must be an object"):
        analyze(findings=["nope"])
    with pytest.raises(ValueError, match="telemetry must be a list"):
        analyze(techniques=[T1110], telemetry="auth.log")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="at most 200 telemetry"):
        analyze(techniques=[T1110], telemetry=["x"] * 201)
    with pytest.raises(ValueError, match="telemetry item too large"):
        analyze(techniques=[T1110], telemetry=["A" * 201])
    with pytest.raises(ValueError, match="no ATT&CK techniques resolved"):
        analyze(actions=["sast"])


def test_to_ledger_only_records_detection_gaps() -> None:
    gap = analyze(
        techniques=[T1110, T1190], telemetry=["linux auth.log failed password"]
    )
    rows = to_ledger("10.10.10.77", gap)
    assert len(rows) == 1
    assert rows[0]["host"] == "10.10.10.77"
    assert rows[0]["module"] == "purple-team"
    assert rows[0]["severity"] == "MEDIUM"
    assert T1190 in rows[0]["name"]
    assert "expected sources" in rows[0]["detail"]

    covered = analyze(techniques=[T1110], telemetry=["linux auth.log failed password"])
    assert to_ledger("h", covered) == []
    unchecked = analyze(techniques=[T1110])
    assert to_ledger("h", unchecked) == []
    assert to_ledger("h", {}) == []


def test_sandbox_result_is_canned_and_deterministic() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["summary"]["technique_count"] == 3
    assert result["summary"]["telemetry_supplied"] is True
    assert result["summary"]["covered"] == 2
    assert result["summary"]["gaps"] == 1
    assert len(to_ledger("h", result)) == 1
    assert set(D3FEND) >= {"D3-NTA", "D3-AL"}
    json.dumps(result)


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
    response = client.post(
        "/api/source/purple-team",
        json={"techniques": ["T1110"]},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["summary"]["technique_count"] == 3
    assert client.post("/api/source/purple-team", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/purple-team",
            json={"techniques": ["T1110"], "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/purple-team",
        json={
            "techniques": ["T1110"],
            "telemetry": ["linux auth.log failed password"],
            "host": "10.10.10.77",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 1
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert "purple-team" in str(vulns)

    out_of_scope = client.post(
        "/api/source/purple-team",
        json={
            "techniques": ["T1110"],
            "telemetry": ["linux auth.log failed password"],
            "host": "203.0.113.9",
            "engagement_id": engagement["id"],
        },
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_router_real_analysis_without_sandbox(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post(
        "/api/source/purple-team",
        json={
            "actions": ["hydra"],
            "findings": [{"name": "brute force", "service": "ssh"}],
            "telemetry": ["linux auth.log failed password"],
            "scenario": {"difficulty": "light", "name": "Tabletop"},
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["summary"]["covered"] >= 1
    assert body["tabletop"]["name"] == "Tabletop"
    assert [round_["phase"] for round_ in body["tabletop"]["rounds"]] == [
        "Detect",
        "Contain",
        "Lessons learned",
    ]

    assert (
        client.post(
            "/api/source/purple-team",
            json={"techniques": ["not-a-technique"]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/purple-team",
            json={"techniques": ["T1110"], "scenario": "nope"},
        ).status_code
        == 422
    )
