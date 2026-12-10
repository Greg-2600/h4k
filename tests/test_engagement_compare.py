"""Backlog #32: engagement compare/diff across two runs."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.engagement import EngagementStore
from services.engagement_compare import (
    compare_engagements,
    compare_markdown,
    diff_engagement_snapshots,
)


def _snapshot(
    *,
    hosts: list[str],
    services: list[dict[str, Any]],
    vulns: list[dict[str, Any]],
    credentials: list[dict[str, Any]] | None = None,
    jewels: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "assets": [{"host": host} for host in hosts],
        "services": services,
        "vulns": vulns,
        "credentials": credentials or [],
        "crown_jewels": jewels or [],
    }


def _paths(count: int, score: int, footholds: int = 0) -> dict[str, Any]:
    return {
        "summary": {
            "paths": count,
            "best_score": score,
            "footholds": footholds,
            "crown_jewels": 1,
        }
    }


def test_diff_reports_added_cleared_and_changed() -> None:
    before = _snapshot(
        hosts=["10.0.0.5", "10.0.0.6"],
        services=[
            {"host": "10.0.0.5", "port": 22, "service": "ssh", "version": "8.0"},
        ],
        vulns=[
            {"host": "10.0.0.5", "name": "Old", "severity": "high"},
            {"host": "10.0.0.5", "name": "Shared", "severity": "low"},
        ],
        credentials=[
            {
                "user": "root",
                "password": "Sup3rSecret",
                "service": "ssh",
                "verified": True,
            },
            {
                "user": "noise",
                "password": "Sup3rSecret",
                "service": "ssh",
                "verified": False,
            },
        ],
        jewels=[{"host": "10.0.0.6", "label": "DC", "value": 80}],
    )
    after = _snapshot(
        hosts=["10.0.0.5", "10.0.0.7"],
        services=[
            {"host": "10.0.0.5", "port": 22, "service": "ssh", "version": "9.0"},
            {"host": "10.0.0.7", "port": 80, "service": "http", "version": "2.4"},
        ],
        vulns=[
            {"host": "10.0.0.5", "name": "Shared", "severity": "medium"},
            {"host": "10.0.0.7", "name": "New", "severity": "critical"},
        ],
        credentials=[
            {
                "user": "admin",
                "password": "Sup3rSecret",
                "service": "smb",
                "verified": True,
            },
        ],
        jewels=[{"host": "10.0.0.7", "label": "DB", "value": 90}],
    )

    out = diff_engagement_snapshots(before, after, _paths(1, 30, 2), _paths(3, 70, 4))

    assert out["hosts"]["added"] == ["10.0.0.7"]
    assert out["hosts"]["removed"] == ["10.0.0.6"]
    assert out["hosts"]["common"] == 1

    assert out["summary"]["services_added"] == 1
    assert out["summary"]["services_changed"] == 1
    assert out["services"]["changed"][0]["from"]["version"] == "8.0"
    assert out["services"]["changed"][0]["to"]["version"] == "9.0"

    assert [v["name"] for v in out["vulns"]["added"]] == ["New"]
    assert [v["name"] for v in out["vulns"]["cleared"]] == ["Old"]
    assert out["vulns"]["changed"][0]["from"]["severity"] == "low"
    assert out["vulns"]["changed"][0]["to"]["severity"] == "medium"

    assert out["credentials"]["added"] == [{"user": "admin", "service": "smb"}]
    assert out["credentials"]["removed"] == [{"user": "root", "service": "ssh"}]
    assert [j["label"] for j in out["crown_jewels"]["added"]] == ["DB"]
    assert [j["label"] for j in out["crown_jewels"]["removed"]] == ["DC"]

    assert out["paths"]["paths_delta"] == 2
    assert out["paths"]["score_delta"] == 40
    assert out["summary"]["path_score_delta"] == 40

    # Passwords must never appear in a diff, even when supplied on both sides.
    assert "Sup3rSecret" not in json.dumps(out)


def test_diff_identical_snapshots_is_empty() -> None:
    snap = _snapshot(
        hosts=["10.0.0.5"],
        services=[{"host": "10.0.0.5", "port": 22, "service": "ssh"}],
        vulns=[{"host": "10.0.0.5", "name": "Same", "severity": "high"}],
        credentials=[
            {"user": "root", "password": "x", "service": "ssh", "verified": True}
        ],
        jewels=[{"host": "10.0.0.5", "label": "DC", "value": 80}],
    )
    out = diff_engagement_snapshots(snap, snap, _paths(2, 20), _paths(2, 20))
    assert all(
        value == 0
        for key, value in out["summary"].items()
        if key not in {"paths_delta", "path_score_delta"}
    )
    assert out["hosts"]["added"] == []
    assert out["vulns"]["added"] == []


def _seed(store: EngagementStore, name: str, report: dict[str, Any]) -> str:
    eng = store.create_engagement(name, ["10.0.0.0/24"])
    store.ingest_scan(eng["id"], report)
    return eng["id"]


def test_compare_engagements_round_trip_and_unknown(tmp_path: Any) -> None:
    store = EngagementStore(tmp_path / "compare.db")
    first = _seed(
        store,
        "week1",
        {
            "hosts": [{"address": "10.0.0.5", "services": [{"port": 22}]}],
            "vulns": [{"host": "10.0.0.5", "name": "Old", "severity": "high"}],
        },
    )
    second = _seed(
        store,
        "week2",
        {
            "hosts": [{"address": "10.0.0.6", "services": [{"port": 80}]}],
            "vulns": [{"host": "10.0.0.6", "name": "New", "severity": "low"}],
        },
    )
    out = compare_engagements(store, first, second)
    assert out["from"]["id"] == first
    assert out["to"]["id"] == second
    assert out["vulns"]["added"][0]["name"] == "New"
    assert out["vulns"]["cleared"][0]["name"] == "Old"
    assert out["hosts"]["added"] == ["10.0.0.6"]

    with pytest.raises(ValueError):
        compare_engagements(store, "nope", second)


def test_compare_markdown_never_echoes_password() -> None:
    result = {
        "from": {"id": "a", "name": "week1"},
        "to": {"id": "b", "name": "week2"},
        "summary": {"vulns_added": 1, "vulns_cleared": 0},
        "vulns": {
            "added": [
                {"host": "10.0.0.5", "name": "New", "severity": "high"},
            ],
            "cleared": [],
            "changed": [],
        },
        "paths": {"from": {"paths": 1}, "to": {"paths": 2}},
    }
    content = compare_markdown(result)
    assert "# Engagement compare" in content
    assert "week1" in content and "week2" in content
    assert "**added** New" in content
    assert "password" not in content.lower()


@pytest.fixture()
def client(monkeypatch: Any, tmp_path: Any) -> Any:
    from routers import engagement as eng_router

    store = EngagementStore(tmp_path / "api.db")
    monkeypatch.setattr(eng_router, "get_store", lambda: store)

    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_compare_api_reports_diff_and_markdown(client: Any) -> None:
    def create(name: str) -> str:
        res = client.post(
            "/api/engagement", json={"name": name, "scope": ["10.0.0.0/24"]}
        )
        assert res.status_code == 200, res.text
        return res.json()["id"]

    def ingest(eng_id: str, host: str, vuln: str) -> None:
        report = {
            "hosts": [{"address": host, "services": [{"port": 22}]}],
            "credentials": [
                {
                    "host": host,
                    "port": 22,
                    "service": "ssh",
                    "user": "root",
                    "password": "Sup3rSecret",
                    "verified": True,
                }
            ],
            "vulns": [{"host": host, "name": vuln, "severity": "high"}],
        }
        res = client.post(f"/api/engagement/{eng_id}/ingest", json=report)
        assert res.status_code == 200, res.text

    first = create("week1")
    second = create("week2")
    ingest(first, "10.0.0.5", "Old")
    ingest(second, "10.0.0.5", "New")

    res = client.get(f"/api/engagement/{first}/compare/{second}")
    assert res.status_code == 200, res.text
    payload = res.json()
    assert payload["from"]["id"] == first
    assert payload["to"]["id"] == second
    assert [v["name"] for v in payload["vulns"]["added"]] == ["New"]
    assert [v["name"] for v in payload["vulns"]["cleared"]] == ["Old"]
    assert "Sup3rSecret" not in res.text

    md = client.get(f"/api/engagement/{first}/compare/{second}?fmt=md")
    assert md.status_code == 200, md.text
    assert md.json()["fmt"] == "md"
    assert "# Engagement compare" in md.json()["content"]
    assert "Sup3rSecret" not in md.text

    missing = client.get(f"/api/engagement/{first}/compare/nope")
    assert missing.status_code == 404

    # The compare route must not shadow the ordinary engagement endpoint.
    assert client.get(f"/api/engagement/{first}").status_code == 200
