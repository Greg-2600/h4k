"""Backlog #5: per-engagement scheduled re-scans + MD digest."""

from __future__ import annotations

from typing import Any

from services.engagement import EngagementStore
from services.rescan import digest_markdown, due_engagements, run_due_rescans


def _eng(store: Any, scope: Any = None) -> Any:
    return store.create_engagement("acme", scope or ["10.0.0.0/24"])


def test_watch_interval_defaults_off_and_validates(tmp_path: Any) -> None:
    store = EngagementStore(tmp_path / "rescan.db")
    eng = _eng(store)
    assert store.get_watch_config(eng["id"])["interval"] == 0
    cfg = store.set_watch_config(eng["id"], interval=3600)
    assert cfg["interval"] == 3600
    cfg = store.set_watch_config(eng["id"], interval=999999)
    assert cfg["interval"] == 86400
    try:
        store.set_watch_config(eng["id"], interval="hourly")
    except ValueError:
        pass
    else:
        raise AssertionError("non-integer interval must raise")


def test_due_logic_respects_interval(tmp_path: Any) -> None:
    store = EngagementStore(tmp_path / "due.db")
    eng = _eng(store)
    assert due_engagements(store, now=1000.0) == []
    store.set_watch_config(eng["id"], interval=60)
    assert [d["id"] for d in due_engagements(store, now=1000.0)] == [eng["id"]]
    store.record_scheduled_pass(eng["id"], 1000.0)
    assert due_engagements(store, now=1030.0) == []
    assert [d["id"] for d in due_engagements(store, now=1061.0)] == [eng["id"]]


def test_digest_empty_state(tmp_path: Any) -> None:
    store = EngagementStore(tmp_path / "digest.db")
    eng = _eng(store)
    md = digest_markdown(store, eng["id"])
    assert md.startswith("# Lab Watch digest")
    assert "No estate changes" in md


def test_digest_renders_hot_and_cold_snapshots(tmp_path: Any) -> None:
    store = EngagementStore(tmp_path / "digest-changes.db")
    eng = _eng(store)
    store.record_watch_snapshot(
        eng["id"],
        {
            "hosts": [
                {
                    "address": "10.0.0.5",
                    "services": [{"port": 22, "proto": "tcp", "service": "ssh"}],
                }
            ],
            "vulns": [],
        },
        source="auto",
    )
    store.record_watch_snapshot(
        eng["id"],
        {
            "hosts": [
                {
                    "address": "10.0.0.5",
                    "services": [
                        {"port": 22, "proto": "tcp", "service": "ssh"},
                        {"port": 80, "proto": "tcp", "service": "http"},
                    ],
                },
                {"address": "10.0.0.6"},
            ],
            "vulns": [
                {
                    "host": "10.0.0.6",
                    "name": "CVE-2021-44228",
                    "port": 443,
                    "severity": "high",
                }
            ],
        },
        source="scheduled",
    )
    md = digest_markdown(store, eng["id"])
    assert md.startswith("# Lab Watch digest")
    assert "2 snapshot(s), 1 with new attack surface." in md
    assert "🔴" in md and "⚪" in md
    assert "- appeared_hosts: 1" in md and "  - 10.0.0.6" in md
    assert "- new_services: 1" in md
    assert "- new_vulns: 1" in md and "CVE-2021-44228" in md


def test_digest_rejects_unknown_engagement(tmp_path: Any) -> None:
    store = EngagementStore(tmp_path / "digest-missing.db")
    try:
        digest_markdown(store, "does-not-exist")
    except ValueError as exc:
        assert "unknown engagement" in str(exc)
    else:
        raise AssertionError("unknown engagement must raise")


def test_rescan_and_digest_router(tmp_path: Any, monkeypatch: Any) -> None:
    from contextlib import asynccontextmanager

    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "1")
    monkeypatch.setenv("H4K_AUTO_SCAN", "0")
    import main as main_module
    from routers import engagement as eng_router

    store = EngagementStore(tmp_path / "rescan-router.db")
    monkeypatch.setattr(eng_router, "get_store", lambda: store)

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    c = TestClient(main_module.app)
    eid = c.post("/api/engagement/sandbox-seed").json()["engagement"]["id"]
    r = c.post(f"/api/engagement/{eid}/watch/config", json={"interval": 60})
    assert r.status_code == 200 and r.json()["interval"] == 60
    r = c.post(f"/api/engagement/{eid}/rescan", json={})
    assert r.status_code == 200, r.text
    assert c.post("/api/engagement/nope/rescan", json={}).status_code == 404
    r = c.get(f"/api/engagement/{eid}/watch/digest?fmt=md")
    assert r.status_code == 200
    assert r.json()["content"].startswith("# Lab Watch digest")
    r = c.get(f"/api/engagement/{eid}/watch/digest?fmt=json")
    assert r.status_code == 200 and "changes" in r.json()
    assert c.get("/api/engagement/nope/watch/digest").status_code == 404
    due = run_due_rescans(store)
    assert due["ran"] >= 0


class _FakeStore:
    """Minimal in-memory store for exercising the rescan scheduler."""

    def __init__(self, engagements, configs, scopes):
        self.engagements = engagements
        self.configs = configs
        self.scopes = scopes
        self.recorded = []

    def list_engagements(self):
        return self.engagements

    def get_watch_config(self, engagement_id):
        return self.configs[engagement_id]

    def get_engagement(self, engagement_id):
        return self.scopes.get(engagement_id)

    def record_scheduled_pass(self, engagement_id, when):
        self.recorded.append((engagement_id, when))


def test_scope_cidrs_handles_missing_and_present_scope():
    from services.rescan import _scope_cidrs

    assert _scope_cidrs(_FakeStore([], {}, {}), "nope") == []
    store = _FakeStore([], {}, {"e1": {"scope": ["10.0.0.0/24"]}})
    assert _scope_cidrs(store, "e1") == ["10.0.0.0/24"]


def test_due_engagements_skips_bad_watch_config():
    store = _FakeStore(
        [{"id": "bad"}, {"id": "off"}],
        {"off": {"interval": 0}},
        {},
    )

    def _config(eid):
        if eid == "bad":
            raise ValueError("corrupt config")
        return store.configs[eid]

    store.get_watch_config = _config  # type: ignore[assignment]
    assert due_engagements(store, now=1000.0) == []


def test_run_due_rescans_aggregates_ipv4_and_records_pass(monkeypatch):
    from services import auto_scan

    calls = []

    def _fake_pass(cidr, engagement_id):
        calls.append((cidr, engagement_id))
        return {"hosts": 1, "services": 2, "vulns": 3}

    monkeypatch.setattr(auto_scan, "_run_one_pass", _fake_pass)
    store = _FakeStore(
        [{"id": "e1", "name": "Acme"}],
        {"e1": {"interval": 60, "last_scheduled": None}},
        {"e1": {"scope": ["10.0.0.0/24", "10.0.1.0/24", "2001:db8::/64", ""]}},
    )
    out = run_due_rescans(store, now=1000.0)
    assert out == {
        "ran": 1,
        "results": [
            {
                "id": "e1",
                "name": "Acme",
                "hosts": 2,
                "services": 4,
                "vulns": 6,
            }
        ],
    }
    assert calls == [("10.0.0.0/24", "e1"), ("10.0.1.0/24", "e1")]
    assert store.recorded == [("e1", 1000.0)]


def test_run_due_rescans_reports_failure_without_recording(monkeypatch):
    from services import auto_scan

    def _boom(_cidr, _engagement_id):
        raise RuntimeError("recon exploded")

    monkeypatch.setattr(auto_scan, "_run_one_pass", _boom)
    store = _FakeStore(
        [{"id": "e1", "name": "Acme"}],
        {"e1": {"interval": 60, "last_scheduled": None}},
        {"e1": {"scope": ["10.0.0.0/24"]}},
    )
    out = run_due_rescans(store, now=1000.0)
    assert out["ran"] == 1
    assert out["results"][0]["id"] == "e1"
    assert "recon exploded" in out["results"][0]["error"]
    assert store.recorded == []


def test_run_due_rescans_no_due_engagements():
    store = _FakeStore([], {}, {})
    assert run_due_rescans(store, now=1000.0) == {"ran": 0, "results": []}
