"""Edge-case tests for the FastAPI application surface (issue #347).

Covers app construction via ``fastapi_app.build_fastapi``, the root/health/
landing routes, unknown routes, method-not-allowed responses, and the
rate-limit + structured-error middleware configuration. Fully offline: the
Metasploit client is faked, the startup lifespan is neutralized, and no
network, daemon or Metasploit is required.
"""

from __future__ import annotations

import hashlib
import time
from contextlib import asynccontextmanager
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from fastapi_app import build_fastapi


class FakeMsf:
    """Minimal stand-in so /api/health reports a reachable backend."""

    @property
    def client(self) -> FakeMsf:
        return self

    @property
    def core(self) -> Any:
        class _Core:
            @property
            def version(self) -> dict[str, str]:
                return {"version": "6.5.0", "ruby": "", "api": "1.0"}

        return _Core()


class CveDbStub:
    """Offline CVE database so readiness reports 'database: connected'."""

    def refresh(self, *a: Any, **k: Any) -> bool:
        return False

    def enrich(self, hosts: Any, vulns: Any) -> dict[str, Any]:
        del hosts, vulns
        return {"services": {}, "vulns": {}}


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> Any:
    """A TestClient for the real h4k app with a fake backend and fresh limiter."""
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path / "h4k-data"))
    import app_state
    import main as main_module

    app_state.msf_client = FakeMsf()
    app_state.cve_db = CveDbStub()
    # Isolate the per-IP rate-limit bucket: other suites share the global store.
    monkeypatch.setattr(main_module, "_rate_store", main_module._RateLimitStore())

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    previous = main_module.app.router.lifespan_context
    main_module.app.router.lifespan_context = _noop
    try:
        with TestClient(main_module.app) as test_client:
            yield test_client
    finally:
        main_module.app.router.lifespan_context = previous


def _exhaust_budget(monkeypatch: pytest.MonkeyPatch, ip: str = "testclient") -> None:
    """Pre-fill the per-IP limiter bucket so the next request is throttled."""
    import main as main_module

    key = hashlib.sha256(ip.encode()).hexdigest()[:16]
    store = main_module._RateLimitStore()
    store._hits[key] = [time.monotonic()] * main_module._RATE_LIMIT
    monkeypatch.setattr(main_module, "_rate_store", store)


# ---------------------------------------------------------------------------
# App construction
# ---------------------------------------------------------------------------


def test_build_fastapi_passes_app_kwargs_through() -> None:
    app = build_fastapi(
        title="edge", version="9.9.9", description="edge-test app", docs_url=None
    )
    assert isinstance(app, FastAPI)
    assert app.title == "edge"
    assert app.version == "9.9.9"
    assert app.description == "edge-test app"
    assert app.docs_url is None


def test_main_app_is_built_with_build_fastapi() -> None:
    import main as main_module

    assert isinstance(main_module.app, FastAPI)
    assert main_module.app.title == "h4k"
    assert main_module.app.version == "1.0.0"


# ---------------------------------------------------------------------------
# Root, health and landing routes
# ---------------------------------------------------------------------------


def test_root_route_serves_dashboard(client: Any) -> None:
    r = client.get("/")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert "<!doctype html" in r.text.lower()


def test_ops_legacy_url_redirects_to_dashboard(client: Any) -> None:
    r = client.get("/ops", follow_redirects=False)
    assert r.status_code == 307
    assert r.headers["location"] == "/?tab=ops"


def test_api_landing_page_lists_documentation(client: Any) -> None:
    r = client.get("/api")
    assert r.status_code == 200
    assert "h4k // API" in r.text


def test_health_reports_ok_with_fake_backend(client: Any) -> None:
    r = client.get("/api/health")
    assert r.status_code == 200
    payload = r.json()
    assert payload["status"] == "ok"
    assert payload["msf"]["reachable"] is True
    for key in ("ready", "readiness", "services", "jobs", "active_jobs"):
        assert key in payload


def test_openapi_schema_describes_the_app(client: Any) -> None:
    r = client.get("/openapi.json")
    assert r.status_code == 200
    schema = r.json()
    assert schema["info"]["title"] == "h4k"
    assert "/api/health" in schema["paths"]
    # The dashboard route is hidden from the schema.
    assert "/" not in schema["paths"]


# ---------------------------------------------------------------------------
# Unknown routes and method not allowed
# ---------------------------------------------------------------------------


def test_unknown_route_returns_structured_404(client: Any) -> None:
    r = client.get("/definitely-not-a-route")
    assert r.status_code == 404
    assert r.json() == {"detail": "Not Found"}
    # Same under the /api prefix.
    r = client.get("/api/definitely-not-a-route")
    assert r.status_code == 404
    assert r.json() == {"detail": "Not Found"}


def test_method_not_allowed_on_get_only_routes(client: Any) -> None:
    # Root is GET-only; /api/scan is POST-only; /api/jobs is GET-only.
    assert client.post("/").status_code == 405
    assert client.get("/api/scan").status_code == 405
    assert client.post("/api/jobs").status_code == 405
    assert client.delete("/api/health").status_code == 405


# ---------------------------------------------------------------------------
# Middleware configuration (rate limit + structured errors)
# ---------------------------------------------------------------------------


def test_rate_limit_middleware_and_error_handler_are_registered() -> None:
    import main as main_module

    middlewares = [
        mw
        for mw in main_module.app.user_middleware
        if mw.kwargs.get("dispatch") is main_module._rate_limit_middleware
    ]
    assert middlewares, "rate-limit middleware must be registered on the app"
    assert Exception in main_module.app.exception_handlers


def test_every_response_carries_rate_limit_headers(client: Any) -> None:
    import main as main_module

    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.headers["X-RateLimit-Limit"] == str(main_module._RATE_LIMIT)


def test_rate_limit_returns_429_when_budget_exhausted(
    client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    import main as main_module

    _exhaust_budget(monkeypatch)
    r = client.get("/api/health")
    assert r.status_code == 429
    assert r.headers["Retry-After"] == "60"
    assert r.headers["X-RateLimit-Limit"] == str(main_module._RATE_LIMIT)
    assert "Rate limit exceeded" in r.json()["detail"]


def test_exhausted_budget_still_serves_exempt_docs_paths(
    client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _exhaust_budget(monkeypatch)
    # /docs, /redoc and /openapi.json are exempt from the limiter.
    assert client.get("/openapi.json").status_code == 200
    assert client.get("/docs").status_code == 200
    assert client.get("/redoc").status_code == 200
    # Everything else is still throttled.
    assert client.get("/api/health").status_code == 429


def test_forwarded_for_client_gets_its_own_budget(
    client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _exhaust_budget(monkeypatch, ip="testclient")
    # The direct bucket is exhausted, but X-Forwarded-For keys a separate one.
    r = client.get("/api/health", headers={"x-forwarded-for": "203.0.113.9"})
    assert r.status_code == 200


def test_unhandled_exception_returns_structured_500(
    client: Any,
) -> None:
    import main as main_module

    boom_path = "/__edge-test-boom"

    @main_module.app.get(boom_path, include_in_schema=False)
    def _boom() -> Any:
        raise RuntimeError("edge-test boom")

    try:
        # raise_server_exceptions=False lets the registered Exception handler
        # answer instead of re-raising into the test.
        with TestClient(main_module.app, raise_server_exceptions=False) as boom_client:
            r = boom_client.get(boom_path)
        assert r.status_code == 500
        payload = r.json()
        assert payload["detail"] == "internal server error"
        assert len(payload["error_id"]) == 12
        assert payload["path"] == boom_path
    finally:
        main_module.app.router.routes = [
            route
            for route in main_module.app.router.routes
            if getattr(route, "path", None) != boom_path
        ]
