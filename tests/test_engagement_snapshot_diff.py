"""Offline engagement snapshot diff (ROADMAP "Next up").

Two layers are pinned here: the pure diff over two snapshot documents (same
sections and path deltas as the live compare endpoint, no passwords) and the
HTTP route. Everything is offline and deterministic — no store, clock,
network or model.
"""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.engagement import EngagementStore, export_snapshot
from services.engagement_compare import diff_engagement_snapshots
from services.engagement_snapshot_diff import (
    MAX_SNAPSHOT_BYTES,
    MAX_SNAPSHOT_ROWS,
    diff_offline_snapshots,
)


def _snapshot(
    *,
    name: str,
    host_rows: list[dict[str, Any]],
    services: list[dict[str, Any]],
    vulns: list[dict[str, Any]],
    credentials: list[dict[str, Any]],
    jewels: list[dict[str, Any]],
    paths: dict[str, Any] | None = None,
) -> dict[str, Any]:
    snap: dict[str, Any] = {
        "format": "h4k-engagement",
        "version": 1,
        "engagement": {"id": f"id-{name}", "name": name, "scope": ["10.0.0.0/24"]},
        "assets": host_rows,
        "services": services,
        "credentials": credentials,
        "access": [],
        "vulns": vulns,
        "attempts": [],
        "crown_jewels": jewels,
    }
    if paths is not None:
        snap["paths"] = paths
    return snap


def _before() -> dict[str, Any]:
    return _snapshot(
        name="week1",
        host_rows=[
            {
                "host": "10.0.0.5",
                "os": "Linux",
                "vendor": "Debian",
                "technology": ["openssh"],
            },
            {
                "host": "10.0.0.6",
                "os": "Linux",
                "vendor": "Debian",
                "technology": [],
            },
        ],
        services=[
            {"host": "10.0.0.5", "port": 22, "service": "ssh", "version": "8.0"},
            {"host": "10.0.0.6", "port": 22, "service": "ssh", "version": "8.0"},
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


def _after() -> dict[str, Any]:
    return _snapshot(
        name="week2",
        host_rows=[
            {
                "host": "10.0.0.5",
                "os": "Ubuntu",
                "vendor": "Canonical",
                "technology": ["nginx", "openssh"],
            },
            {
                "host": "10.0.0.7",
                "os": "Windows",
                "vendor": "Microsoft",
                "technology": [],
            },
        ],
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


def test_offline_diff_matches_live_sections_and_hides_passwords() -> None:
    out = diff_offline_snapshots(
        _before(),
        _after(),
        {"summary": {"paths": 1, "best_score": 30, "footholds": 2, "crown_jewels": 1}},
        {"paths": 3, "best_score": 70, "footholds": 4, "crown_jewels": 2},
    )

    assert out["fmt"] == "json"
    assert out["changed"] is True
    assert out["from"] == {"id": "id-week1", "name": "week1"}
    assert out["to"] == {"id": "id-week2", "name": "week2"}

    assert out["hosts"]["added"] == ["10.0.0.7"]
    assert out["hosts"]["removed"] == ["10.0.0.6"]
    assert out["hosts"]["common"] == 1
    assert len(out["hosts"]["changed"]) == 1
    host_change = out["hosts"]["changed"][0]
    assert host_change["host"] == "10.0.0.5"
    assert host_change["from"]["os"] == "Linux"
    assert host_change["to"]["os"] == "Ubuntu"
    assert host_change["to"]["technology"] == ["nginx", "openssh"]
    assert out["summary"]["hosts_changed"] == 1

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

    # Passwords must never appear in an offline diff either.
    assert "Sup3rSecret" not in json.dumps(out)


def test_offline_diff_matches_the_live_diff_engine() -> None:
    before = _before()
    after = _after()
    paths_before = {"summary": {"paths": 1, "best_score": 30}}
    paths_after = {"summary": {"paths": 3, "best_score": 70}}
    offline = diff_offline_snapshots(before, after, paths_before, paths_after)
    live = diff_engagement_snapshots(before, after, paths_before, paths_after)
    for key in (
        "summary",
        "hosts",
        "services",
        "vulns",
        "credentials",
        "crown_jewels",
        "paths",
    ):
        assert offline[key] == live[key]


def test_identical_and_empty_snapshots_have_no_changes() -> None:
    snap = _before()
    same_text = json.dumps(snap, sort_keys=True)
    out = diff_offline_snapshots(snap, same_text)
    assert out["changed"] is False
    assert all(value == 0 for value in out["summary"].values())

    empty = diff_offline_snapshots(None, "  ")
    assert empty["changed"] is False
    assert empty["from"] == {"id": "", "name": ""}
    assert empty["hosts"]["common"] == 0

    added = diff_offline_snapshots(None, _after())
    assert added["changed"] is True
    assert len(added["hosts"]["added"]) == 2


def test_accepts_raw_json_content_envelope_and_embedded_paths() -> None:
    before = _before()
    before["paths"] = {"paths": 1, "best_score": 30}
    after = _after()
    out = diff_offline_snapshots(json.dumps(before), {"content": json.dumps(after)})
    assert out["changed"] is True
    assert out["paths"]["paths_delta"] == -1
    assert out["summary"]["path_score_delta"] == -30

    wrapped_dict = diff_offline_snapshots({"content": before}, {"content": after})
    assert wrapped_dict["hosts"]["added"] == ["10.0.0.7"]


def test_asset_technology_shape_is_normalised_for_compare() -> None:
    before = {
        "assets": [
            {"host": "10.0.0.5", "technology": "openssh"},
            {"host": "10.0.0.6", "technology": ["ssh", "http"]},
        ]
    }
    after = {
        "assets": [
            {"host": "10.0.0.5", "technology": ["openssh"]},
            {"host": "10.0.0.6", "technology": ["http", "ssh"]},
        ]
    }
    out = diff_offline_snapshots(before, after)
    assert out["hosts"]["changed"] == []
    assert out["changed"] is False


@pytest.mark.parametrize(
    ("side", "match"),
    [
        ("not json", "not valid JSON"),
        ({"format": "other"}, "unsupported format"),
        ({"version": 2}, "unsupported version"),
        ({"engagement": []}, "engagement must be an object"),
        ({"assets": {}}, "section assets must be a list"),
        ({"services": ["bad"]}, "section services row 0 must be an object"),
        (5, "must be an object, JSON text or a content envelope"),
        ({"content": 5}, "must be an object, JSON text or a content envelope"),
    ],
)
def test_bad_snapshots_are_rejected(side: Any, match: str) -> None:
    with pytest.raises(ValueError, match=match):
        diff_offline_snapshots(side, None)
    with pytest.raises(ValueError, match=match):
        diff_offline_snapshots(None, side)


def test_snapshot_size_and_row_caps_are_rejected() -> None:
    huge = "x" * (MAX_SNAPSHOT_BYTES + 1)
    with pytest.raises(ValueError, match="exceeds"):
        diff_offline_snapshots(huge, None)

    rows = [{"host": f"10.0.0.{i % 250}"} for i in range(MAX_SNAPSHOT_ROWS + 1)]
    with pytest.raises(ValueError, match=f"exceeds {MAX_SNAPSHOT_ROWS} rows"):
        diff_offline_snapshots({"assets": rows}, None)


@pytest.mark.parametrize(
    ("paths", "match"),
    [
        ([], "paths must be an object"),
        ({"summary": []}, "paths summary must be an object"),
        ({"paths": "bad"}, "paths paths must be a non-negative integer"),
        ({"paths": -1}, "paths paths must be a non-negative integer"),
        ({"paths": True}, "paths paths must be a non-negative integer"),
    ],
)
def test_bad_path_summaries_are_rejected(paths: Any, match: str) -> None:
    with pytest.raises(ValueError, match=match):
        diff_offline_snapshots({}, {}, before_paths=paths)


def test_exported_snapshot_pairs_diff_offline(tmp_path: Any) -> None:
    store = EngagementStore(tmp_path / "snap.db")
    first = store.create_engagement("week1", ["10.0.0.0/24"])
    store.ingest_scan(
        first["id"],
        {
            "hosts": [{"address": "10.0.0.5", "services": [{"port": 22}]}],
            "credentials": [
                {
                    "host": "10.0.0.5",
                    "port": 22,
                    "service": "ssh",
                    "user": "root",
                    "password": "toor",
                    "verified": True,
                }
            ],
            "vulns": [{"host": "10.0.0.5", "name": "Old", "severity": "high"}],
        },
    )
    second = store.create_engagement("week2", ["10.0.0.0/24"])
    store.ingest_scan(
        second["id"],
        {
            "hosts": [{"address": "10.0.0.5", "services": [{"port": 80}]}],
            "vulns": [{"host": "10.0.0.5", "name": "New", "severity": "low"}],
        },
    )
    out = diff_offline_snapshots(
        export_snapshot(store, first["id"]),
        export_snapshot(store, second["id"]),
    )
    assert out["from"]["name"] == "week1"
    assert out["to"]["name"] == "week2"
    assert out["vulns"]["added"][0]["name"] == "New"
    assert out["vulns"]["cleared"][0]["name"] == "Old"
    assert out["credentials"]["removed"] == [{"user": "root", "service": "ssh"}]
    assert "toor" not in json.dumps(out)


@pytest.fixture()
def client(monkeypatch: Any) -> Any:
    from routers import engagement as eng_router

    def no_store() -> Any:
        raise AssertionError("offline endpoint must not touch the engagement store")

    monkeypatch.setattr(eng_router, "get_store", no_store)

    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_snapshot_diff_api_offline_contract(client: Any) -> None:
    res = client.post(
        "/api/engagement/snapshot-diff",
        json={
            "before": _before(),
            "after": json.dumps(_after()),
            "before_paths": {"summary": {"paths": 1, "best_score": 30}},
            "after_paths": {"paths": 3, "best_score": 70},
        },
    )
    assert res.status_code == 200, res.text
    payload = res.json()
    assert payload["changed"] is True
    assert payload["hosts"]["added"] == ["10.0.0.7"]
    assert payload["paths"]["paths_delta"] == 2
    assert payload["summary"]["path_score_delta"] == 40
    assert "Sup3rSecret" not in res.text

    bad = client.post(
        "/api/engagement/snapshot-diff",
        json={"before": {"format": "other"}, "after": None},
    )
    assert bad.status_code == 400, bad.text

    invalid_shape = client.post(
        "/api/engagement/snapshot-diff",
        json={"before": {}, "after": {}, "before_paths": "nope"},
    )
    assert invalid_shape.status_code == 422
