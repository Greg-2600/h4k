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
    DIGEST_FILENAME,
    MAX_DIGEST_ROWS,
    MAX_SNAPSHOT_BYTES,
    MAX_SNAPSHOT_ROWS,
    diff_offline_snapshots,
    render_digest,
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


def test_digest_renders_all_sections_and_deltas() -> None:
    report = diff_offline_snapshots(
        _before(),
        _after(),
        {"summary": {"paths": 1, "best_score": 30, "footholds": 2}},
        {"paths": 3, "best_score": 70, "footholds": 4},
    )
    digest = render_digest(report)

    assert digest.startswith("# Engagement snapshot diff\n")
    assert "- Source: offline engagement snapshot diff" in digest
    assert "- From: week1 ('id-week1')" in digest
    assert "- To: week2 ('id-week2')" in digest
    assert "- Changed: yes" in digest
    assert "- Hosts: +1 / -1 / ~1" in digest
    assert "- Services: +1 / -1 / ~1" in digest
    assert "- Findings: +1 / cleared 1 / re-rated 1" in digest
    assert "- Verified credentials: +1 / -1" in digest
    assert "- Objectives: +1 / -1" in digest
    assert "- Attack paths: 1 → 3 (delta +2)" in digest
    assert "- Best path score: 30 → 70 (delta +40)" in digest

    assert "## Hosts added (1)" in digest
    assert "| 10.0.0.7 |" in digest
    assert "## Hosts removed (1)" in digest
    assert "| 10.0.0.6 |" in digest
    assert "## Hosts changed (1)" in digest
    assert (
        "| 10.0.0.5 | os: Linux → Ubuntu; vendor: Debian → Canonical; "
        "technology: openssh → nginx, openssh |" in digest
    )
    assert "## Services added (1)" in digest
    assert "| 10.0.0.7 | 80 | http | 2.4 |" in digest
    assert "## Services removed (1)" in digest
    assert "| 10.0.0.6 | 22 | ssh | 8.0 |" in digest
    assert "## Services changed (1)" in digest
    assert "| 10.0.0.5 | 22 | version: 8.0 → 9.0 |" in digest
    assert "## Findings added (1)" in digest
    assert "| 10.0.0.7 | New | critical |  |" in digest
    assert "## Findings cleared (1)" in digest
    assert "| 10.0.0.5 | Old | high |  |" in digest
    assert "## Findings changed (1)" in digest
    assert "| 10.0.0.5 | Shared | severity: low → medium |" in digest
    assert "## Verified credentials added (1)" in digest
    assert "| admin | smb |" in digest
    assert "## Verified credentials removed (1)" in digest
    assert "| root | ssh |" in digest
    assert "## Objectives added (1)" in digest
    assert "| 10.0.0.7 | DB | 90 |  |" in digest
    assert "## Objectives removed (1)" in digest
    assert "| 10.0.0.6 | DC | 80 |  |" in digest
    assert "## Attack paths" in digest
    assert "- Footholds: 2 → 4 (delta +2)" in digest

    # Passwords must never appear in a digest either.
    assert "Sup3rSecret" not in digest
    assert digest == render_digest(
        diff_offline_snapshots(
            _before(),
            _after(),
            {"summary": {"paths": 1, "best_score": 30, "footholds": 2}},
            {"paths": 3, "best_score": 70, "footholds": 4},
        )
    )


def test_digest_handles_unchanged_and_empty_snapshots() -> None:
    snap = _before()
    same = render_digest(diff_offline_snapshots(snap, json.dumps(snap)))
    assert "- Changed: no" in same
    assert "- Hosts: +0 / -0 / ~0" in same
    assert "- Attack paths: 0 → 0 (delta +0)" in same
    for empty_text in (
        "No hosts added.",
        "No hosts removed.",
        "No hosts changed.",
        "No services added.",
        "No findings added.",
        "No findings cleared.",
        "No findings changed.",
        "No verified credentials added.",
        "No objectives added.",
    ):
        assert empty_text in same

    empty = render_digest(diff_offline_snapshots(None, "  "))
    assert "- From: none" in empty
    assert "- To: none" in empty
    assert "- Changed: no" in empty


def test_digest_bounds_rows_and_neutralises_cells() -> None:
    count = MAX_DIGEST_ROWS + 3
    before = {
        "assets": [{"host": f"10.0.0.{i % 250}"} for i in range(count)],
        "vulns": [
            {"host": f"10.0.0.{i % 250}", "name": f"pipe|name`{i}", "severity": "low"}
            for i in range(count)
        ],
    }
    after = {
        "assets": [{"host": f"10.1.0.{i % 250}"} for i in range(count)],
        "vulns": [
            {
                "host": f"10.0.0.{i % 250}",
                "name": f"pipe|name`{i}",
                "severity": "critical",
            }
            for i in range(count)
        ]
        + [
            {
                "host": f"10.2.0.{i % 250}",
                "name": f"added|{i}",
                "severity": "high",
            }
            for i in range(count)
        ],
    }
    digest = render_digest(diff_offline_snapshots(before, after))
    assert f"## Hosts added ({count})" in digest
    assert f"## Findings added ({count})" in digest
    assert f"## Findings changed ({count})" in digest
    assert "## Findings cleared (0)" in digest
    assert "pipe\\|name'0" in digest
    assert (
        digest.count("3 more row(s) omitted") == 4
    )  # added/removed hosts + added/changed findings
    assert digest == render_digest(diff_offline_snapshots(before, after))


def test_snapshot_diff_digest_api_offline_contract(client: Any) -> None:
    res = client.post(
        "/api/engagement/snapshot-diff/digest",
        json={
            "before": _before(),
            "after": json.dumps(_after()),
            "before_paths": {"summary": {"paths": 1, "best_score": 30}},
            "after_paths": {"paths": 3, "best_score": 70},
        },
    )
    assert res.status_code == 200, res.text
    payload = res.json()
    assert payload["filename"] == DIGEST_FILENAME == "h4k-snapshot-diff.md"
    assert payload["changed"] is True
    assert payload["from"] == {"id": "id-week1", "name": "week1"}
    assert payload["to"] == {"id": "id-week2", "name": "week2"}
    assert payload["summary"]["vulns_added"] == 1
    assert payload["paths"]["paths_delta"] == 2
    assert payload["markdown"].startswith("# Engagement snapshot diff\n")
    assert "## Findings added (1)" in payload["markdown"]
    assert "Sup3rSecret" not in res.text

    bad = client.post(
        "/api/engagement/snapshot-diff/digest",
        json={"before": {"format": "other"}, "after": None},
    )
    assert bad.status_code == 400, bad.text

    invalid_shape = client.post(
        "/api/engagement/snapshot-diff/digest",
        json={"before": {}, "after": {}, "before_paths": "nope"},
    )
    assert invalid_shape.status_code == 422


def test_ui_exposes_the_engagement_snapshot_diff_card() -> None:
    from pathlib import Path

    web = Path(__file__).resolve().parents[1] / "h4k" / "web"
    html = (web / "index.html").read_text(encoding="utf-8")
    js = (web / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-snapshot-diff"' in html
    assert 'data-testid="btn-snapshot-diff"' in html
    assert 'id="btn-snapshot-diff-digest"' in html
    assert 'data-testid="btn-snapshot-diff-digest"' in html
    for ident in (
        "snapshot-diff-before",
        "snapshot-diff-after",
        "snapshot-diff-status",
        "snapshot-diff-body",
    ):
        assert f'id="{ident}"' in html
        assert f'data-testid="{ident}"' in html
    assert "passwords are never copied" in html
    assert (
        "$('btn-snapshot-diff').addEventListener('click', diffEngagementSnapshots)"
        in js
    )
    assert (
        "$('btn-snapshot-diff-digest').addEventListener('click', "
        "downloadSnapshotDiffDigest)" in js
    )
    assert "'/api/engagement/snapshot-diff'" in js
    assert "'/api/engagement/snapshot-diff/digest'" in js
    assert 'data-testid="snapshot-diff-result"' in js
    assert 'data-testid="snapshot-diff-row"' in js
    assert 'data-testid="snapshot-diff-digest-done"' in js
    assert "snapshot must be valid JSON" in js
    assert "snapshot must be a JSON object" in js
    assert "paste the ${label} snapshot first" in js
    assert 'data-cmd="snapshotdiff"' in html
    assert 'data-cmd="snapshotdiffdigest"' in html
    # Readout renders counts plus host/finding labels only — never credential
    # material, collected attempts, access rows or password fields.
    render_js = js.split("function renderSnapshotDiff")[1].split(
        "async function diffEngagementSnapshots"
    )[0]
    for forbidden in (
        "password",
        "credentials",
        "attempts",
        "access",
        "jewels",
    ):
        assert forbidden not in render_js
