"""Backlog #31: engagement timeline (scan → creds → access → objectives).

Unit tests pin the deterministic sort/bucketing and the no-password contract;
API tests drive the real FastAPI app against a temp SQLite store. Everything is
offline: no request, socket, clock or model is involved.
"""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

import pytest
from services.engagement import EngagementStore
from services.engagement_timeline import (
    LIMITATIONS,
    build_timeline,
    events_from_store,
    normalize_event,
    render_markdown,
    sandbox_result,
)


class FakeMsf:
    @property
    def client(self):
        return self

    @property
    def core(self):
        class _Core:
            @property
            def version(self):
                return {"version": "6.5.0"}

        return _Core()

    def hosts(self, *a, **k):
        return []

    def services(self, *a, **k):
        return []

    def vulns(self, *a, **k):
        return []

    def jobs(self, *a, **k):
        return {}

    def sessions(self, *a, **k):
        return {}

    def current_workspace(self, *a, **k):
        return "default"

    def execute(self, *a, **k):
        return {}


@pytest.fixture()
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    import app_state
    import main as main_module
    from routers import engagement as engagement_router

    engagement_router._store = None
    app_state.msf_client = FakeMsf()

    @asynccontextmanager
    async def _noop(_app):
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def _event(at: str, kind: str, summary: str, **extra: Any) -> dict[str, Any]:
    return {"at": at, "kind": kind, "summary": summary, **extra}


# ---------------------------------------------------------------------------
# normalization
# ---------------------------------------------------------------------------
def test_normalize_event_parses_timestamps_and_defaults_phase() -> None:
    event = normalize_event(
        {
            "at": "2026-01-02T09:00:00Z",
            "kind": "HOST",
            "summary": "  Host   10.0.0.5\n first seen ",
            "host": "10.0.0.5",
        }
    )
    assert event["at"] == "2026-01-02T09:00:00Z"
    assert event["kind"] == "host"
    assert event["phase"] == "recon"
    assert event["summary"] == "Host 10.0.0.5 first seen"
    assert event["host"] == "10.0.0.5"

    naive = normalize_event(
        {
            "at": datetime(2026, 1, 2, 9, 0, 0),
            "kind": "access",
            "summary": "works",
        }
    )
    assert naive["at"] == "2026-01-02T09:00:00Z"
    assert naive["phase"] == "lateral"

    aware = normalize_event(
        {
            "at": datetime(2026, 1, 2, 11, 0, 0, tzinfo=UTC),
            "kind": "note",
            "summary": "wrap up",
        }
    )
    assert aware["phase"] == "review"


@pytest.mark.parametrize(
    "raw",
    [
        "not-an-object",
        {},
        {"at": "2026-01-02T09:00:00Z", "kind": "host"},
        {"at": "", "kind": "host", "summary": "x"},
        {"at": "not-a-date", "kind": "host", "summary": "x"},
        {"at": "2026-01-02T09:00:00Z", "kind": "teleport", "summary": "x"},
    ],
)
def test_normalize_event_rejects_bad_rows(raw: Any) -> None:
    with pytest.raises(ValueError):
        normalize_event(raw)


# ---------------------------------------------------------------------------
# build / render
# ---------------------------------------------------------------------------
def test_build_timeline_sorts_buckets_and_finds_gaps() -> None:
    events = [
        _event("2026-01-02T09:10:00Z", "objective", "Crown jewel declared"),
        _event("2026-01-02T09:00:00Z", "engagement", "Engagement created"),
        _event("2026-01-02T09:05:00Z", "host", "Host first seen", host="10.0.0.5"),
        _event("2026-01-02T09:10:00Z", "access", "Cred works", host="10.0.0.5"),
        _event("2026-01-02T09:05:00Z", "attempt", "Login failed"),
    ]
    timeline = build_timeline(events, engagement_id="eng1", name="lab")
    assert timeline["read_only"] is True
    assert timeline["limitations"] == LIMITATIONS
    assert timeline["event_count"] == 5
    assert timeline["returned"] == 5
    assert timeline["truncated"] is False
    assert timeline["starts_at"] == "2026-01-02T09:00:00Z"
    assert timeline["ends_at"] == "2026-01-02T09:10:00Z"
    assert timeline["span_seconds"] == 600
    assert timeline["hosts"] == ["10.0.0.5"]
    assert timeline["counts_by_phase"]["recon"] == 2
    assert timeline["counts_by_phase"]["access"] == 1
    assert timeline["counts_by_phase"]["lateral"] == 1
    assert timeline["counts_by_phase"]["objective"] == 1
    assert [e["n"] for e in timeline["events"]] == [1, 2, 3, 4, 5]
    # same-second events are broken by a stable kind order, not input order
    same_second = [
        e["kind"] for e in timeline["events"] if e["at"] == "2026-01-02T09:05:00Z"
    ]
    assert same_second == ["host", "attempt"]
    assert timeline["milestones"]["engagement"]["at"] == "2026-01-02T09:00:00Z"
    assert timeline["milestones"]["objective"]["at"] == "2026-01-02T09:10:00Z"
    assert timeline["milestones"]["service"] is None
    # zero-second gaps are not meaningful and must be dropped
    assert [g["seconds"] for g in timeline["gaps"]] == [300, 300]
    assert all(g["seconds"] > 0 for g in timeline["gaps"])


def test_build_timeline_truncates_to_newest_and_stays_deterministic() -> None:
    events = [
        _event("2026-01-02T09:00:00Z", "host", f"host {i}", host=f"10.0.0.{i}")
        for i in range(1, 6)
    ]
    first = build_timeline(events, limit=2)
    second = build_timeline(list(reversed(events)), limit=2)
    assert first["event_count"] == 5
    assert first["returned"] == 2
    assert first["truncated"] is True
    assert [e["host"] for e in first["events"]] == ["10.0.0.4", "10.0.0.5"]
    assert [e["host"] for e in second["events"]] == ["10.0.0.4", "10.0.0.5"]
    assert build_timeline(events, limit=0)["returned"] == 1
    assert build_timeline(events, limit="nope")["returned"] == 5


def test_build_timeline_empty_and_render_markdown() -> None:
    empty = build_timeline([], engagement_id="eng1", name="lab")
    assert empty["event_count"] == 0
    assert empty["starts_at"] is None
    assert empty["span_seconds"] == 0
    assert all(m is None for m in empty["milestones"].values())
    text = render_markdown(empty)
    assert text.startswith("# Engagement timeline — lab")
    assert "none recorded" in text
    assert LIMITATIONS in text

    timeline = build_timeline(
        [
            _event("2026-01-02T09:00:00Z", "engagement", "Engagement created"),
            _event(
                "2026-01-02T09:05:00Z",
                "host",
                "Host 10.0.0.5 first seen",
                host="10.0.0.5",
            ),
        ],
        engagement_id="eng1",
        name="lab",
    )
    text = render_markdown(timeline)
    assert "## Chronology" in text
    assert "Host 10.0.0.5 first seen" in text
    assert "`host`" in text
    assert "10.0.0.5" in text
    assert "## Milestones" in text
    assert "## Longest gaps" in text


# ---------------------------------------------------------------------------
# store projection
# ---------------------------------------------------------------------------
def _seeded_store(tmp_path) -> tuple[EngagementStore, str]:
    store = EngagementStore(tmp_path / "engagements.db")
    engagement = store.create_engagement("lab", ["10.0.0.0/24"], "")
    report = {
        "hosts": [
            {
                "address": "10.0.0.5",
                "services": [{"port": 22, "service": "ssh", "version": "OpenSSH 8.4"}],
            }
        ],
        "credentials": [
            {
                "host": "10.0.0.5",
                "port": 22,
                "service": "ssh",
                "user": "root",
                "password": "toor-secret",
                "verified": True,
            }
        ],
        "vulns": [
            {
                "host": "10.0.0.5",
                "name": "OpenSSH outdated",
                "severity": "high",
                "cwe": "CWE-1104",
            }
        ],
    }
    store.ingest_scan(engagement["id"], report)
    store.record_attempt(
        engagement["id"], "10.0.0.5", 22, "ssh", "root", "wrong-secret", "fail"
    )
    store.record_share(
        engagement["id"],
        "10.0.0.5",
        {"name": "C$", "type": "disk", "access": "read"},
    )
    store.record_coverage(
        engagement["id"], "10.0.0.5", "auth", "reported", port=22, reason="lab"
    )
    store.add_crown_jewel(engagement["id"], "10.0.0.5", "File server", 80)
    return store, engagement["id"]


def test_events_from_store_covers_every_fact_without_passwords(tmp_path) -> None:
    store, engagement_id = _seeded_store(tmp_path)
    events = events_from_store(store, engagement_id)
    kinds = {event["kind"] for event in events}
    assert {
        "engagement",
        "host",
        "service",
        "credential",
        "access",
        "attempt",
        "vuln",
        "share",
        "coverage",
        "objective",
    } <= kinds
    blob = json.dumps(events)
    assert "toor-secret" not in blob
    assert "wrong-secret" not in blob
    assert '"password"' not in blob
    assert "root" in blob


def test_events_from_store_rejects_unknown_engagement(tmp_path) -> None:
    store = EngagementStore(tmp_path / "engagements.db")
    with pytest.raises(ValueError):
        events_from_store(store, "missing")


def test_sandbox_result_is_deterministic_and_password_free() -> None:
    first = sandbox_result()
    second = sandbox_result()
    assert first == second
    assert first["sandbox"] is True
    assert first["engagement_id"] == "sandbox"
    assert first["event_count"] >= 5
    assert first["counts_by_phase"]["objective"] == 1
    assert '"password"' not in json.dumps(first).lower()


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
def _seed_via_api(client) -> str:
    engagement = client.post(
        "/api/engagement", json={"name": "timeline lab", "scope": ["10.0.0.0/24"]}
    ).json()
    report = {
        "hosts": [
            {
                "address": "10.0.0.5",
                "services": [{"port": 22, "service": "ssh"}],
            }
        ],
        "credentials": [
            {
                "host": "10.0.0.5",
                "port": 22,
                "service": "ssh",
                "user": "root",
                "password": "toor-secret",
                "verified": True,
            }
        ],
        "vulns": [{"host": "10.0.0.5", "name": "OpenSSH outdated", "severity": "high"}],
    }
    assert (
        client.post(
            f"/api/engagement/{engagement['id']}/ingest", json=report
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/engagement/{engagement['id']}/crown-jewels",
            json={"host": "10.0.0.5", "label": "File server", "value": 80},
        ).status_code
        == 200
    )
    return engagement["id"]


def test_timeline_api_json_markdown_and_password_contract(client) -> None:
    engagement_id = _seed_via_api(client)
    response = client.get(f"/api/engagement/{engagement_id}/timeline")
    assert response.status_code == 200
    body = response.json()
    assert body["read_only"] is True
    assert body["engagement_id"] == engagement_id
    assert body["name"] == "timeline lab"
    assert body["event_count"] >= 5
    assert body["counts_by_phase"]["recon"] >= 2
    assert body["milestones"]["engagement"]
    assert "toor-secret" not in response.text
    assert '"password"' not in response.text

    markdown = client.get(f"/api/engagement/{engagement_id}/timeline?fmt=md")
    assert markdown.status_code == 200
    assert markdown.json()["fmt"] == "md"
    assert markdown.json()["content"].startswith("# Engagement timeline")
    assert "## Chronology" in markdown.json()["content"]

    limited = client.get(f"/api/engagement/{engagement_id}/timeline?limit=2")
    assert limited.status_code == 200
    assert limited.json()["returned"] == 2
    assert limited.json()["truncated"] is True


def test_timeline_api_unknown_and_bad_limit(client) -> None:
    assert client.get("/api/engagement/nope/timeline").status_code == 404
    engagement_id = _seed_via_api(client)
    assert (
        client.get(f"/api/engagement/{engagement_id}/timeline?limit=abc").status_code
        == 422
    )
