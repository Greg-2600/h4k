"""Offline edge-case tests for the automation (nightly schedules) router.

The router is exercised through FastAPI's TestClient against an in-memory fake
scheduler/store, so these tests never touch SQLite, the network or a
subprocess. Cron and timezone validation deliberately delegate to the real
``services.nightly`` primitives, which are pure offline functions.

Covered here and not elsewhere: invalid payloads (bad cron/timezone/name),
unknown schedule ids, the authorization middleware on /api/automation routes,
and sanitized failure responses (the fail-closed 503 and the global 500
handler never echo internal error text).
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import asynccontextmanager
from typing import Any

import main as main_module
import pytest
import routers.automation as automation_router
from fastapi import FastAPI
from fastapi.testclient import TestClient
from services import nightly

INTERNAL_MARKER = "secret-internal-marker"


class FakeScheduleStore:
    """In-memory stand-in for nightly.ScheduleStore (validation is real)."""

    def __init__(self) -> None:
        self.path = "memory://automation.db"
        self.schedules: dict[str, dict[str, Any]] = {}
        self.run_rows: list[dict[str, Any]] = []
        self.calls: list[tuple[Any, ...]] = []
        self.errors: dict[str, Exception] = {}

    def _raise_if_configured(self, method: str) -> None:
        exc = self.errors.get(method)
        if exc is not None:
            raise exc

    @staticmethod
    def _validate(name: str, cron: str, timezone: str) -> None:
        if not name.strip():
            raise ValueError("schedule name is required")
        nightly.parse_cron(cron)
        # next_run validates the timezone the same way ScheduleStore does.
        nightly.next_run(cron, tz=timezone)

    @staticmethod
    def _next_run(cron: str, timezone: str) -> str:
        return nightly.next_run(cron, tz=timezone).isoformat(timespec="seconds")

    def create(
        self,
        name: str,
        cron: str,
        *,
        engagement_id: str = "",
        deep_web: bool = False,
        enabled: bool = True,
        timezone: str = "UTC",
    ) -> dict[str, Any]:
        self.calls.append(("create", name, cron, engagement_id, timezone))
        self._raise_if_configured("create")
        self._validate(name, cron, timezone)
        schedule_id = f"s-{len(self.schedules) + 1}"
        schedule = {
            "id": schedule_id,
            "name": name.strip(),
            "cron": cron.strip(),
            "engagement_id": engagement_id,
            "deep_web": bool(deep_web),
            "enabled": bool(enabled),
            "timezone": timezone,
            "next_run": self._next_run(cron, timezone),
            "last_status": "never",
        }
        self.schedules[schedule_id] = schedule
        return dict(schedule)

    def list_all(self) -> list[dict[str, Any]]:
        self.calls.append(("list_all",))
        self._raise_if_configured("list_all")
        return [dict(row) for row in self.schedules.values()]

    def get(self, schedule_id: str) -> dict[str, Any] | None:
        self.calls.append(("get", schedule_id))
        self._raise_if_configured("get")
        schedule = self.schedules.get(schedule_id)
        return dict(schedule) if schedule else None

    def update(self, schedule_id: str, changes: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(("update", schedule_id, dict(changes)))
        self._raise_if_configured("update")
        schedule = self.schedules.get(schedule_id)
        if schedule is None:
            raise KeyError("schedule not found")
        cron = str(changes.get("cron") or schedule["cron"])
        timezone = str(changes.get("timezone") or schedule["timezone"])
        self._validate(str(changes.get("name") or schedule["name"]), cron, timezone)
        schedule.update(changes)
        schedule["next_run"] = (
            self._next_run(cron, timezone) if schedule["enabled"] else None
        )
        return dict(schedule)

    def delete(self, schedule_id: str) -> bool:
        self.calls.append(("delete", schedule_id))
        self._raise_if_configured("delete")
        return self.schedules.pop(schedule_id, None) is not None

    def due(self, now: Any = None) -> list[dict[str, Any]]:
        self.calls.append(("due",))
        self._raise_if_configured("due")
        return [
            dict(row)
            for row in self.schedules.values()
            if row["enabled"] and row["next_run"]
        ]

    def runs(self, schedule_id: str = "", limit: int = 50) -> list[dict[str, Any]]:
        self.calls.append(("runs", schedule_id, limit))
        self._raise_if_configured("runs")
        rows = [dict(row) for row in self.run_rows]
        if schedule_id:
            rows = [row for row in rows if row["schedule_id"] == schedule_id]
        return rows[:limit]


class FakeScheduler:
    """Stand-in for nightly.NightlyScheduler (run_now is scripted)."""

    def __init__(self, store: FakeScheduleStore | None = None) -> None:
        self.store = store or FakeScheduleStore()
        self.running = False
        self.run_results: list[dict[str, Any]] = []
        self.run_calls: list[str] = []

    def run_now(self, schedule_id: str) -> dict[str, Any]:
        self.run_calls.append(schedule_id)
        result = self.run_results.pop(0) if self.run_results else {"ok": True}
        return result


@pytest.fixture()
def store() -> FakeScheduleStore:
    return FakeScheduleStore()


@pytest.fixture()
def scheduler(store: FakeScheduleStore) -> FakeScheduler:
    return FakeScheduler(store)


@pytest.fixture()
def router_client(
    monkeypatch: pytest.MonkeyPatch, scheduler: FakeScheduler
) -> TestClient:
    """A minimal app hosting only the automation router (auth middleware off)."""
    from services import engagement as engagement_service

    class _EngagementStub:
        def list_engagements(self) -> list[dict[str, Any]]:
            return [{"id": "eng1"}]

    monkeypatch.setattr(engagement_service, "EngagementStore", _EngagementStub)
    monkeypatch.setattr(automation_router, "get_scheduler", lambda: scheduler)
    app = FastAPI()
    app.include_router(automation_router.router)
    return TestClient(app)


@pytest.fixture()
def app_client(
    monkeypatch: pytest.MonkeyPatch, scheduler: FakeScheduler
) -> Iterator[TestClient]:
    """The real main app with a no-op lifespan, for middleware/500-handler tests."""
    import app_state
    from services import engagement as engagement_service

    class _EngagementStub:
        def list_engagements(self) -> list[dict[str, Any]]:
            return [{"id": "eng1"}]

    class _CveStub:
        cves: tuple = ()
        path = "stub.json"

        def refresh(self) -> bool:
            return False

    app_state.msf_client = None
    app_state.cve_db = _CveStub()  # type: ignore[assignment]
    app_state.active_engagement_id = None
    monkeypatch.setattr(engagement_service, "EngagementStore", _EngagementStub)
    monkeypatch.setattr(automation_router, "get_scheduler", lambda: scheduler)

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    monkeypatch.delenv("H4K_AUTH_ENABLED", raising=False)
    monkeypatch.delenv("H4K_API_KEYS", raising=False)
    main_module.reset_auth_cache()
    yield TestClient(main_module.app)
    main_module.reset_auth_cache()


# ---------------------------------------------------------------------------
# Invalid payloads
# ---------------------------------------------------------------------------
def test_validate_rejects_bad_cron_and_timezone(router_client: TestClient) -> None:
    missing = router_client.post("/api/automation/validate", json={"cron": ""})
    assert missing.status_code == 400
    assert missing.json()["detail"] == "cron expression is required"

    short = router_client.post("/api/automation/validate", json={"cron": "* * * *"})
    assert short.status_code == 400
    assert "five fields" in short.json()["detail"]

    macro = router_client.post("/api/automation/validate", json={"cron": "@sometimes"})
    assert macro.status_code == 400
    assert macro.json()["detail"] == "unknown cron macro: @sometimes"

    bad_tz = router_client.post(
        "/api/automation/validate",
        json={"cron": "0 3 * * *", "timezone": "Mars/Olympus"},
    )
    assert bad_tz.status_code == 400
    assert bad_tz.json()["detail"] == "unknown timezone: Mars/Olympus"

    empty_body = router_client.post("/api/automation/validate", json={})
    assert empty_body.status_code == 400
    assert empty_body.json()["detail"] == "cron expression is required"


def test_create_schedule_invalid_payloads_are_rejected(
    router_client: TestClient, store: FakeScheduleStore
) -> None:
    missing_scope = router_client.post(
        "/api/automation/schedules", json={"name": "x", "cron": "* * * * *"}
    )
    assert missing_scope.status_code == 400
    assert missing_scope.json()["detail"] == (
        "engagement_id is required: an unattended run still needs an authorized scope"
    )

    unknown_scope = router_client.post(
        "/api/automation/schedules",
        json={"name": "x", "cron": "* * * * *", "engagement_id": "eng-other"},
    )
    assert unknown_scope.status_code == 404
    assert unknown_scope.json()["detail"] == "engagement not found"

    missing_name = router_client.post(
        "/api/automation/schedules",
        json={"cron": "0 3 * * *", "engagement_id": "eng1"},
    )
    assert missing_name.status_code == 400
    assert missing_name.json()["detail"] == "schedule name is required"

    bad_cron = router_client.post(
        "/api/automation/schedules",
        json={"name": "x", "cron": "nope", "engagement_id": "eng1"},
    )
    assert bad_cron.status_code == 400
    assert "five fields" in bad_cron.json()["detail"]

    bad_tz = router_client.post(
        "/api/automation/schedules",
        json={
            "name": "x",
            "cron": "0 3 * * *",
            "timezone": "Mars/Base",
            "engagement_id": "eng1",
        },
    )
    assert bad_tz.status_code == 400
    assert bad_tz.json()["detail"] == "unknown timezone: Mars/Base"

    # Nothing invalid was persisted.
    assert store.schedules == {}


def test_patch_schedule_invalid_payloads_are_rejected(
    router_client: TestClient, store: FakeScheduleStore
) -> None:
    created = store.create("nightly", "0 3 * * *", engagement_id="eng1")

    blank_scope = router_client.patch(
        f"/api/automation/schedules/{created['id']}", json={"engagement_id": ""}
    )
    assert blank_scope.status_code == 400
    assert blank_scope.json()["detail"] == (
        "engagement_id is required: an unattended run still needs an authorized scope"
    )

    null_scope = router_client.patch(
        f"/api/automation/schedules/{created['id']}", json={"engagement_id": None}
    )
    assert null_scope.status_code == 400

    bad_cron = router_client.patch(
        f"/api/automation/schedules/{created['id']}", json={"cron": "@nope"}
    )
    assert bad_cron.status_code == 400
    assert bad_cron.json()["detail"] == "unknown cron macro: @nope"

    bad_tz = router_client.patch(
        f"/api/automation/schedules/{created['id']}",
        json={"timezone": "Mars/Base"},
    )
    assert bad_tz.status_code == 400
    assert bad_tz.json()["detail"] == "unknown timezone: Mars/Base"

    # The stored schedule survived every rejected patch unchanged.
    assert store.get(created["id"]) == created


def test_patch_unknown_schedule_reports_404_before_validation(
    router_client: TestClient, store: FakeScheduleStore
) -> None:
    response = router_client.patch(
        "/api/automation/schedules/missing", json={"cron": "nope"}
    )
    assert response.status_code == 404
    assert response.json()["detail"] == "schedule not found"
    # The cron error never wins over the missing id.
    update_calls = [call for call in store.calls if call[0] == "update"]
    assert update_calls and update_calls[0][1] == "missing"


def test_runs_limit_must_be_an_integer(router_client: TestClient) -> None:
    response = router_client.get("/api/automation/runs", params={"limit": "abc"})
    assert response.status_code == 422


def test_run_endpoint_reports_failed_runner_result(
    router_client: TestClient, store: FakeScheduleStore, scheduler: FakeScheduler
) -> None:
    schedule = store.create("nightly", "0 3 * * *", engagement_id="eng1")
    scheduler.run_results.append({"ok": False, "status": "failed", "error": "no scope"})

    response = router_client.post(
        f"/api/automation/schedules/{schedule['id']}/run", json={"wait": True}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "failed"
    assert body["result"]["error"] == "no scope"
    assert scheduler.run_calls == [schedule["id"]]


def test_demo_seed_is_refused_outside_sandbox(
    router_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import sandbox

    monkeypatch.setattr(sandbox, "enabled", lambda: False)
    response = router_client.post("/api/automation/demo-seed", json={"name": "x"})
    assert response.status_code == 404
    assert "H4K_SANDBOX=1" in response.json()["detail"]
    assert "never invents data" in response.json()["detail"]


def test_demo_seed_passes_name_through_the_store_seam(
    router_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import demo_seed as talk_demo, sandbox

    seen: dict[str, Any] = {}

    class _FakeEngagementStore:
        pass

    def _fake_seed(seed_store: Any, name: str = "") -> dict[str, Any]:
        seen["store"] = seed_store
        seen["name"] = name
        return {"engagement": {"id": "eng-demo"}, "run_sheet": []}

    monkeypatch.setattr(sandbox, "enabled", lambda: True)
    monkeypatch.setattr(automation_router, "get_engagement_store", _FakeEngagementStore)
    monkeypatch.setattr(talk_demo, "seed", _fake_seed)

    named = router_client.post("/api/automation/demo-seed", json={"name": "demo night"})
    assert named.status_code == 200
    assert named.json()["engagement"]["id"] == "eng-demo"
    assert seen["name"] == "demo night"
    assert isinstance(seen["store"], _FakeEngagementStore)

    unnamed = router_client.post("/api/automation/demo-seed")
    assert unnamed.status_code == 200
    assert seen["name"] == ""


# ---------------------------------------------------------------------------
# Unknown ids
# ---------------------------------------------------------------------------
def test_unknown_schedule_ids_answer_404(router_client: TestClient) -> None:
    missing_get = router_client.get("/api/automation/schedules/missing")
    assert missing_get.status_code == 404
    assert missing_get.json()["detail"] == "schedule not found"

    missing_patch = router_client.patch("/api/automation/schedules/missing", json={})
    assert missing_patch.status_code == 404
    assert missing_patch.json()["detail"] == "schedule not found"

    missing_delete = router_client.delete("/api/automation/schedules/missing")
    assert missing_delete.status_code == 404
    assert missing_delete.json()["detail"] == "schedule not found"

    missing_run = router_client.post("/api/automation/schedules/missing/run", json={})
    assert missing_run.status_code == 404
    assert missing_run.json()["detail"] == "schedule not found"

    missing_runs = router_client.get("/api/automation/schedules/missing/runs")
    assert missing_runs.status_code == 404
    assert missing_runs.json()["detail"] == "schedule not found"


# ---------------------------------------------------------------------------
# Authorization failures (real middleware, real keys, no network)
# ---------------------------------------------------------------------------
def test_automation_writes_require_operator_role(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch, store: FakeScheduleStore
) -> None:
    monkeypatch.setenv("H4K_AUTH_ENABLED", "1")
    monkeypatch.setenv(
        "H4K_API_KEYS",
        "view:viewer:view-secret,op:operator:op-secret",
    )
    main_module.reset_auth_cache()

    viewer = {"X-API-Key": "view-secret"}
    operator = {"X-API-Key": "op-secret"}

    # Reads stay available to a viewer.
    assert app_client.get("/api/automation/status", headers=viewer).status_code == 200
    assert (
        app_client.get("/api/automation/schedules", headers=viewer).status_code == 200
    )

    # Every mutating automation route is operator-class.
    protected: list[tuple[str, str, dict[str, Any]]] = [
        ("post", "/api/automation/validate", {"json": {"cron": "0 3 * * *"}}),
        (
            "post",
            "/api/automation/schedules",
            {"json": {"name": "x", "cron": "* * * * *", "engagement_id": "eng1"}},
        ),
        ("patch", "/api/automation/schedules/s-1", {"json": {}}),
        ("delete", "/api/automation/schedules/s-1", {}),
        ("post", "/api/automation/schedules/s-1/run", {"json": {"wait": True}}),
    ]
    for method, path, kwargs in protected:
        response = getattr(app_client, method)(path, headers=viewer, **kwargs)
        assert response.status_code == 403, (method, path)
        expected = f"operator role required for {method.upper()} {path}"
        assert response.json()["detail"] == expected

    # The viewer's rejected writes never reached the scheduler.
    assert store.schedules == {}

    # Unauthenticated calls are rejected before authorization.
    anonymous = app_client.post("/api/automation/validate", json={"cron": "0 3 * * *"})
    assert anonymous.status_code == 401
    assert anonymous.json()["detail"] == "authentication required"
    assert anonymous.headers["WWW-Authenticate"] == "Bearer"

    # An operator key passes authorization and reaches the route.
    ok = app_client.post(
        "/api/automation/validate",
        json={"cron": "0 3 * * *"},
        headers=operator,
    )
    assert ok.status_code == 200
    assert ok.json()["valid"] is True


# ---------------------------------------------------------------------------
# Sanitized error responses
# ---------------------------------------------------------------------------
def test_engagement_lookup_failure_is_fail_closed_and_sanitized(
    app_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    import services.engagement as engagement

    class _RaisingEngagementStore:
        def list_engagements(self) -> list[dict[str, Any]]:
            raise RuntimeError(INTERNAL_MARKER)

    monkeypatch.setattr(engagement, "EngagementStore", _RaisingEngagementStore)

    response = app_client.post(
        "/api/automation/schedules",
        json={"name": "x", "cron": "* * * * *", "engagement_id": "eng1"},
    )
    assert response.status_code == 503
    assert response.json()["detail"] == "engagement lookup unavailable"
    assert INTERNAL_MARKER not in response.text

    # The same fail-closed guard protects PATCH's engagement replacement.
    patched = app_client.patch(
        "/api/automation/schedules/s-1", json={"engagement_id": "eng2"}
    )
    assert patched.status_code == 503
    assert patched.json()["detail"] == "engagement lookup unavailable"
    assert INTERNAL_MARKER not in patched.text


def test_unhandled_store_errors_are_sanitized_by_the_global_handler(
    app_client: TestClient, store: FakeScheduleStore
) -> None:
    client = TestClient(app_client.app, raise_server_exceptions=False)

    store.errors["list_all"] = RuntimeError(INTERNAL_MARKER)
    status = client.get("/api/automation/status")
    assert status.status_code == 500
    body = status.json()
    assert body["detail"] == "internal server error"
    assert body["path"] == "/api/automation/status"
    assert len(body["error_id"]) == 12
    int(body["error_id"], 16)  # a hex correlation id, not a traceback
    assert INTERNAL_MARKER not in status.text
    assert "RuntimeError" not in status.text
    assert "Traceback" not in status.text

    store.errors.pop("list_all")
    store.errors["create"] = RuntimeError(INTERNAL_MARKER)
    created = client.post(
        "/api/automation/schedules",
        json={"name": "x", "cron": "* * * * *", "engagement_id": "eng1"},
    )
    assert created.status_code == 500
    body = created.json()
    assert body["detail"] == "internal server error"
    assert body["path"] == "/api/automation/schedules"
    assert INTERNAL_MARKER not in created.text
