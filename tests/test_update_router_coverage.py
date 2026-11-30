"""Offline unit coverage for the update router's state and background-task branches."""

import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
import routers.update as update_router
from fastapi import HTTPException
from services import cve_lookup, updater


class FakeTasks:
    """Capture background callbacks instead of executing them on a worker."""

    def __init__(self) -> None:
        self.tasks: list[tuple[object, tuple[object, ...], dict[str, object]]] = []

    def add_task(self, func: object, *args: object, **kwargs: object) -> None:
        self.tasks.append((func, args, kwargs))


def test_trigger_update_enqueues_updater_run() -> None:
    tasks = FakeTasks()

    assert update_router.trigger_update(tasks) == {"status": "started"}
    assert len(tasks.tasks) == 1
    assert tasks.tasks[0][0] is updater.run_update


def test_last_update_reads_persisted_state(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state = tmp_path / "state.json"
    state.write_text(
        json.dumps({"last": "2026-01-01T00:00:00Z", "report": {"ok": True}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(updater, "UPDATER_STATE", state)

    assert update_router.last_update() == {
        "last": "2026-01-01T00:00:00Z",
        "report": {"ok": True},
    }


def test_last_update_handles_invalid_json(monkeypatch: pytest.MonkeyPatch) -> None:
    state = SimpleNamespace(
        exists=lambda: True,
        read_text=lambda encoding: "not json",
    )
    monkeypatch.setattr(updater, "UPDATER_STATE", state)

    assert update_router.last_update() == {
        "last": None,
        "report": None,
        "error": "state unreadable",
    }


def test_last_update_handles_unreadable_file(monkeypatch: pytest.MonkeyPatch) -> None:
    def _denied(encoding: str) -> str:
        raise OSError("permission denied")

    state = SimpleNamespace(exists=lambda: True, read_text=_denied)
    monkeypatch.setattr(updater, "UPDATER_STATE", state)

    assert update_router.last_update() == {
        "last": None,
        "report": None,
        "error": "state unreadable",
    }


def test_cve_status_without_data_file(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeCveDb:
        path = "/nonexistent/cves.json"

    monkeypatch.setattr(cve_lookup, "CveDb", FakeCveDb)
    monkeypatch.setattr(
        update_router,
        "_cve_db_instance",
        lambda: SimpleNamespace(cves={"CVE-1": {}, "CVE-2": {}}),
    )

    assert update_router.cve_status() == {
        "loaded_at": None,
        "age_days": -1,
        "count": 2,
        "stale": False,
    }


def test_cve_status_marks_old_database_stale(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    old = datetime.now(UTC) - timedelta(days=10)
    db_path = tmp_path / "cves.json"
    db_path.write_text("{}", encoding="utf-8")
    os.utime(db_path, (old.timestamp(), old.timestamp()))

    class FakeCveDb:
        path = str(db_path)

    monkeypatch.setattr(cve_lookup, "CveDb", FakeCveDb)
    monkeypatch.setattr(
        update_router,
        "_cve_db_instance",
        lambda: SimpleNamespace(cves={"CVE-1": {}}),
    )

    result = update_router.cve_status()
    assert result["loaded_at"] is not None
    assert result["age_days"] >= 10
    assert result["count"] == 1
    assert result["stale"] is True


def test_cve_refresh_enqueues_refresh_task(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    db = SimpleNamespace(refresh=lambda: calls.append("refresh") or True)
    monkeypatch.setattr(update_router, "_cve_db_instance", lambda: db)
    logs: list[tuple[str, tuple[object, ...]]] = []

    def _info(fmt: str, *args: object) -> None:
        logs.append((fmt, args))

    monkeypatch.setattr(update_router.logger, "info", _info)
    tasks = FakeTasks()

    assert update_router.cve_refresh(tasks) == {"status": "started"}
    assert len(tasks.tasks) == 1

    task = tasks.tasks[0][0]
    assert callable(task)
    task()

    assert calls == ["refresh"]
    assert len(logs) == 1
    assert logs[0][0] == "CVE refresh completed: %s"
    assert logs[0][1] == (True,)


def test_cve_refresh_denied_when_db_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(update_router, "_cve_db_instance", lambda: None)

    with pytest.raises(HTTPException) as exc:
        update_router.cve_refresh(FakeTasks())

    assert exc.value.status_code == 503
    assert exc.value.detail == "CVE db unavailable"


def test_cve_db_instance_prefers_app_state(monkeypatch: pytest.MonkeyPatch) -> None:
    instance = object()
    monkeypatch.setitem(sys.modules, "app_state", SimpleNamespace(cve_db=instance))

    assert update_router._cve_db_instance() is instance


def test_cve_db_instance_falls_back_when_app_state_import_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "app_state", None)
    db = object()
    monkeypatch.setattr(cve_lookup, "CveDb", lambda: db)

    assert update_router._cve_db_instance() is db


def test_cve_db_instance_returns_none_when_all_sources_fail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "app_state", None)

    def _boom() -> object:
        raise RuntimeError("no db available")

    monkeypatch.setattr(cve_lookup, "CveDb", _boom)

    assert update_router._cve_db_instance() is None
