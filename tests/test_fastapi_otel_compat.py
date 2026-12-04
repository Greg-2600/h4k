# A request must not raise when OpenTelemetry 1.46 rejects FastAPI's positional
# get_logger(name, version, provider) call. No network and no Metasploit.
from __future__ import annotations

import inspect
import sys
from contextlib import asynccontextmanager

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from fastapi_app import _disable_native_telemetry, build_fastapi


def _reject_positional(name: str, *args: object, **kwargs: object) -> None:
    del name, kwargs
    if args:
        raise TypeError(
            "get_logger() takes 1 positional argument but 3 positional arguments "
            "(and 1 keyword-only argument) were given"
        )


def test_request_does_not_raise_when_get_logger_rejects_positional(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    logs = pytest.importorskip("opentelemetry._logs")
    monkeypatch.setattr(logs, "get_logger", _reject_positional)
    app = build_fastapi(title="h4k-compat")
    if "telemetry" in inspect.signature(FastAPI).parameters:
        telemetry = getattr(app, "_telemetry", None)
        assert isinstance(telemetry, dict)
        assert telemetry["logs"] is False

    @app.get("/health")
    def health() -> dict[str, bool]:
        return {"ok": True}

    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"ok": True}


def test_build_fastapi_keeps_logs_when_positional_call_works(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    logs = pytest.importorskip("opentelemetry._logs")
    monkeypatch.setattr(logs, "get_logger", lambda *args, **kwargs: None)
    app = build_fastapi(title="compat")
    telemetry = getattr(app, "_telemetry", None)
    if isinstance(telemetry, dict):
        assert telemetry.get("logs") is True


def test_build_fastapi_omits_telemetry_when_fastapi_has_no_argument(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import fastapi_app

    monkeypatch.setattr(
        fastapi_app.inspect, "signature", lambda _cls: inspect.Signature()
    )
    app = fastapi_app.build_fastapi(title="legacy-fastapi")
    telemetry = getattr(app, "_telemetry", None)
    if isinstance(telemetry, dict):
        assert telemetry["logs"] is True


def test_explicit_telemetry_is_preserved(monkeypatch: pytest.MonkeyPatch) -> None:
    if "telemetry" not in inspect.signature(FastAPI).parameters:
        return
    logs = pytest.importorskip("opentelemetry._logs")
    monkeypatch.setattr(logs, "get_logger", _reject_positional)
    app = build_fastapi(title="explicit", telemetry={"logs": True})
    telemetry = getattr(app, "_telemetry", None)
    assert isinstance(telemetry, dict)
    assert telemetry["logs"] is True


def test_disable_probe_ignores_missing_opentelemetry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "opentelemetry._logs", None)
    assert _disable_native_telemetry() is False


def test_h4k_app_health_request_does_not_raise() -> None:
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: object):
        yield

    previous = main_module.app.router.lifespan_context
    main_module.app.router.lifespan_context = _noop
    try:
        if _disable_native_telemetry():
            stored = getattr(main_module.app, "_telemetry", None)
            assert isinstance(stored, dict)
            assert stored["logs"] is False
        with TestClient(main_module.app) as client:
            response = client.get("/api/health")
        assert response.status_code == 200
        assert response.json()["status"] == "ok"
    finally:
        main_module.app.router.lifespan_context = previous
