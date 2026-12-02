# Offline unit coverage for the lab router's scope, job-lifecycle and IoT
# branches. Every transport is stubbed: no DNS, sockets or background threads.
from typing import Any

import pytest
import routers.lab as lab_router
import routers.scan as scan_router
from fastapi import HTTPException

TARGET = "127.0.0.1:8080"


@pytest.fixture(autouse=True)
def _isolated_jobs(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the module-level job registry isolated between tests."""
    monkeypatch.setattr(lab_router, "_JOBS", {})


@pytest.fixture(autouse=True)
def _stub_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    """All lab targets resolve to loopback without touching DNS."""
    monkeypatch.setattr(lab_router.wire, "resolve_host", lambda host: ["127.0.0.1"])
    monkeypatch.setattr(scan_router, "_host_in_scope", lambda ip: (True, ""))


class _FakeThread:
    """A Thread whose start() does nothing: jobs stay 'running' deterministically."""

    def __init__(self, target: Any, daemon: bool = False) -> None:
        self.target = target
        self.daemon = daemon
        self.started = False

    def start(self) -> None:
        self.started = True


@pytest.fixture()
def _inline_thread(monkeypatch: pytest.MonkeyPatch) -> None:
    """Replace the worker thread so no real thread is ever started."""
    monkeypatch.setattr(lab_router.threading, "Thread", _FakeThread)


# ---------------------------------------------------------------------------
# Scope / resolution guards
# ---------------------------------------------------------------------------
def test_scope_check_turns_resolution_error_into_400(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _boom(host: str) -> list[str]:
        raise ValueError(f"cannot resolve {host}")

    monkeypatch.setattr(lab_router.wire, "resolve_host", _boom)
    with pytest.raises(HTTPException) as exc:
        lab_router._scope_check("lab-host.invalid")
    assert exc.value.status_code == 400
    assert "cannot resolve" in str(exc.value.detail)


def test_scope_check_rejects_address_outside_active_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        scan_router, "_host_in_scope", lambda ip: (False, "outside scope")
    )
    with pytest.raises(HTTPException) as exc:
        lab_router._scope_check("127.0.0.1")
    assert exc.value.status_code == 403
    assert exc.value.detail == "outside scope"


def test_traffic_run_propagates_out_of_scope_403(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        scan_router, "_host_in_scope", lambda ip: (False, "not authorized")
    )
    with pytest.raises(HTTPException) as exc:
        lab_router.traffic_run({"target": TARGET, "wait": True})
    assert exc.value.status_code == 403
    assert exc.value.detail == "not authorized"


# ---------------------------------------------------------------------------
# Traffic job lifecycle
# ---------------------------------------------------------------------------
def test_wait_run_maps_runner_value_error_to_400(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _bad_run(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise ValueError("bad traffic profile parameter")

    monkeypatch.setattr(
        lab_router.lab_traffic,
        "TrafficRunner",
        lambda **kw: type(
            "R", (), {"run": staticmethod(_bad_run), "stop_event": None}
        )(),
    )
    with pytest.raises(HTTPException) as exc:
        lab_router.traffic_run({"target": TARGET, "wait": True})
    assert exc.value.status_code == 400
    assert exc.value.detail == "bad traffic profile parameter"


def test_background_job_records_unexpected_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Boom:
        stop_event = lab_router.threading.Event()

        def run(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            raise RuntimeError("runner exploded")

    monkeypatch.setattr(lab_router.lab_traffic, "TrafficRunner", lambda **kw: _Boom())

    class _InlineThread:
        def __init__(self, target: Any, daemon: bool = False) -> None:
            target()

        def start(self) -> None:
            pass

    monkeypatch.setattr(lab_router.threading, "Thread", _InlineThread)
    started = lab_router.traffic_run({"target": TARGET})
    job = lab_router.traffic_job(started["job_id"])
    assert job["status"] == "error"
    assert job["error"] == "RuntimeError: runner exploded"
    assert "stop_event" not in job


def test_stop_sets_event_and_job_listing_hides_it(
    monkeypatch: pytest.MonkeyPatch, _inline_thread: None
) -> None:
    started = lab_router.traffic_run({"target": TARGET})
    job_id = started["job_id"]
    with lab_router._JOBS_LOCK:
        event = lab_router._JOBS[job_id]["stop_event"]

    assert lab_router.traffic_stop(job_id) == {
        "job_id": job_id,
        "status": "stop_requested",
    }
    assert event.is_set() is True
    job = lab_router.traffic_job(job_id)
    assert "stop_event" not in job
    assert job["status"] == "running"
    assert any(entry["id"] == job_id for entry in lab_router.traffic_jobs()["jobs"])


def test_prune_drops_oldest_finished_jobs(
    monkeypatch: pytest.MonkeyPatch, _inline_thread: None
) -> None:
    import time

    now = time.time()
    for index in range(lab_router._MAX_JOBS):
        lab_router._JOBS[f"old-{index}"] = {
            "id": f"old-{index}",
            "status": "complete",
            "profile": "web",
            "target": TARGET,
            "created": now - 100 + index,
            "summary": None,
            "events": [],
        }
    lab_router.traffic_run({"target": TARGET})
    assert len(lab_router._JOBS) == lab_router._MAX_JOBS
    assert "old-0" not in lab_router._JOBS
    assert "old-1" in lab_router._JOBS

    running = {
        "id": "stuck",
        "status": "running",
        "profile": "web",
        "target": TARGET,
        "created": 0,
        "summary": None,
        "events": [],
    }
    lab_router._JOBS["stuck"] = running
    lab_router._prune_jobs()
    assert "stuck" in lab_router._JOBS


# ---------------------------------------------------------------------------
# IoT / OT router
# ---------------------------------------------------------------------------
def test_iot_discover_forwards_options(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def _discover(host: str, **kwargs: Any) -> dict[str, Any]:
        seen["host"] = host
        seen.update(kwargs)
        return {"ok": True, "probed": 2, "findings": []}

    monkeypatch.setattr(lab_router.iot_ot, "discover", _discover)
    result = lab_router.iot_discover(
        {
            "target": "127.0.0.1",
            "protocols": ["mqtt"],
            "ports": [1883],
            "timeout": 0.4,
            "allow_public": False,
            "community": "private",
        }
    )
    assert result == {"ok": True, "probed": 2, "findings": []}
    assert seen["host"] == "127.0.0.1"
    assert seen["protocols"] == ["mqtt"]
    assert seen["ports"] == [1883]
    assert seen["timeout"] == 0.4
    assert seen["allow_public"] is False
    assert seen["community"] == "private"


def test_iot_discover_maps_value_error_to_400(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _bad(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise ValueError("unknown protocol")

    monkeypatch.setattr(lab_router.iot_ot, "discover", _bad)
    with pytest.raises(HTTPException) as exc:
        lab_router.iot_discover({"host": "127.0.0.1"})
    assert exc.value.status_code == 400
    assert exc.value.detail == "unknown protocol"


def test_iot_discover_rejects_out_of_scope_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        scan_router, "_host_in_scope", lambda ip: (False, "outside scope")
    )
    with pytest.raises(HTTPException) as exc:
        lab_router.iot_discover({"host": "127.0.0.1"})
    assert exc.value.status_code == 403
