"""Backlog #100 demo-seeder half: one-click 5-minute talk seed.

Unit tests pin the deterministic run sheet and the sandbox-only API contract.
Everything is offline: the seed writes the canned sandbox estate to a temp
SQLite store, and no request, socket, clock or model is involved.
"""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from services import demo_seed
from services.engagement import EngagementStore

WEB = Path(__file__).resolve().parent.parent / "h4k" / "web"


# ---------------------------------------------------------------------------
# Run sheet
# ---------------------------------------------------------------------------
def test_talk_plan_is_deterministic_and_timed():
    first = demo_seed.talk_plan()
    second = demo_seed.talk_plan()
    assert first == second
    assert first["name"] == demo_seed.TALK_NAME
    assert first["duration_seconds"] == 300
    assert first["duration_clock"] == "5:00"
    assert first["step_count"] == len(first["steps"])
    offsets = [step["at"] for step in first["steps"]]
    assert offsets == sorted(offsets)
    assert offsets[0] == 0
    assert offsets[-1] == demo_seed.TALK_SECONDS
    assert all(0 <= at <= demo_seed.TALK_SECONDS for at in offsets)
    assert [step["clock"] for step in first["steps"]][:2] == ["0:00", "0:30"]


def test_plan_is_a_copy_not_the_template():
    plan = demo_seed.talk_plan("eng1")
    plan["steps"][0]["title"] = "mutated"
    assert demo_seed.talk_plan()["steps"][0]["title"] == "Seed the talk"
    assert demo_seed.talk_plan("eng1")["engagement_id"] == "eng1"
    assert demo_seed.talk_plan()["engagement_id"] == ""


def test_every_step_points_at_a_real_ui_control():
    html = (WEB / "index.html").read_text()
    tabs = {"discover", "recon", "exploit", "pivot", "persist", "score", "ops"}
    phases = {"labs", "ad", "telemetry", "nightly", "report", "settings"}
    for step in demo_seed.talk_plan()["steps"]:
        testid = step["testid"]
        assert (
            f'id="{testid}"' in html or f'data-testid="{testid}"' in html
        ), f"run-sheet step points at missing control {testid!r}"
        assert step["tab"] in tabs
        if step["phase"]:
            assert step["phase"] in phases
            assert f'data-ops-pane="{step["phase"]}"' in html


def test_run_sheet_never_carries_credential_values():
    blob = json.dumps(demo_seed.talk_plan())
    for secret in ("lab-admin", "backup-svc"):
        assert secret not in blob
    assert '"password"' not in blob


def test_render_markdown_lists_every_step_and_note():
    plan = demo_seed.talk_plan("eng1")
    text = demo_seed.render_markdown(plan)
    assert text.startswith(f"# {demo_seed.TALK_NAME}")
    for step in plan["steps"]:
        assert step["title"] in text
        assert step["testid"] in text
        assert step["action"] in text
    for note in plan["notes"]:
        assert f"> {note}" in text
    for secret in ("lab-admin", "backup-svc"):
        assert secret not in text


# ---------------------------------------------------------------------------
# Seeding
# ---------------------------------------------------------------------------
@pytest.fixture()
def store(tmp_path):
    return EngagementStore(tmp_path / "engagements.db")


def test_seed_creates_the_canned_estate(store):
    result = demo_seed.seed(store, name="talk")
    engagement = result["engagement"]
    assert engagement["name"] == "talk"
    assert engagement["scope"] == ["10.10.10.0/24"]
    summary = result["summary"]
    assert summary["assets"] == 3
    assert summary["verified_credentials"] == 2
    assert summary["pivotable_credentials"] >= 1
    assert summary["objectives"] == 1
    assert result["plan"]["engagement_id"] == engagement["id"]
    assert result["plan"]["step_count"] == len(result["plan"]["steps"])
    assert "lab-admin" not in json.dumps(result)
    assert "backup-svc" not in json.dumps(result)


def test_seed_defaults_the_name(store):
    result = demo_seed.seed(store, name="   ")
    assert result["engagement"]["name"] == demo_seed.TALK_NAME
    assert result["engagement"]["id"]


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
@pytest.fixture()
def api(monkeypatch, tmp_path):
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    import app_state
    import main as main_module
    import routers.automation as auto_router

    app_state.msf_client = None
    seeded = EngagementStore(tmp_path / "api-engagements.db")
    monkeypatch.setattr(auto_router, "get_engagement_store", lambda: seeded)

    @asynccontextmanager
    async def _noop(_app):
        yield

    main_module.app.router.lifespan_context = _noop
    main_module.reset_auth_cache()
    monkeypatch.delenv("H4K_AUTH_ENABLED", raising=False)
    main_module.reset_auth_cache()

    from fastapi.testclient import TestClient

    yield TestClient(main_module.app), seeded
    main_module.reset_auth_cache()


def test_api_demo_seed_requires_sandbox_mode(api, monkeypatch):
    client, store = api
    monkeypatch.delenv("H4K_SANDBOX", raising=False)
    response = client.post("/api/automation/demo-seed", json={})
    assert response.status_code == 404
    assert "sandbox" in response.json()["detail"]
    assert store.list_engagements() == []


def test_api_demo_seed_creates_engagement_and_plan(api, monkeypatch):
    client, store = api
    monkeypatch.setenv("H4K_SANDBOX", "1")
    response = client.post("/api/automation/demo-seed", json={})
    assert response.status_code == 200, response.text
    payload = response.json()
    engagement = payload["engagement"]
    assert engagement["scope"] == ["10.10.10.0/24"]
    assert payload["summary"]["assets"] == 3
    assert payload["summary"]["verified_credentials"] == 2
    assert payload["plan"]["duration_clock"] == "5:00"
    assert payload["plan"]["engagement_id"] == engagement["id"]
    assert [e["id"] for e in store.list_engagements()] == [engagement["id"]]


def test_api_demo_seed_accepts_a_name(api, monkeypatch):
    client, _store = api
    monkeypatch.setenv("H4K_SANDBOX", "1")
    response = client.post("/api/automation/demo-seed", json={"name": "demo night"})
    assert response.status_code == 200, response.text
    assert response.json()["engagement"]["name"] == "demo night"
