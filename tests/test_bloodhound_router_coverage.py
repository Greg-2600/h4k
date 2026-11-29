"""Offline unit coverage for the BloodHound CE router's client and endpoint branches."""

from collections.abc import Callable
from typing import Any

import pytest
import routers.bloodhound as bloodhound_router
import routers.scan as scan_router
from fastapi import HTTPException
from services.bloodhound_ce import BloodHoundError

CREDS = {"domain": "LAB.LOCAL", "username": "u", "password": "p"}


class StubClient:
    """Local stand-in for BloodHoundClient: records calls, opens no sockets."""

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.username = kwargs.get("username", "")
        self.password = kwargs.get("password", "")
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []

    def _record(self, name: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        self.calls.append((name, args, kwargs))
        return {"ok": True, "op": name}

    def status(self) -> dict[str, Any]:
        return self._record("status")

    def login(self) -> dict[str, Any]:
        return self._record("login")

    def collect(
        self, domain: str, username: str, password: str, **kwargs: Any
    ) -> dict[str, Any]:
        return self._record("collect", domain, username, password, **kwargs)

    def upload_zip(self, path: str) -> dict[str, Any]:
        return self._record("upload_zip", path)

    def start_analysis(self) -> dict[str, Any]:
        return self._record("start_analysis")

    def wait_for_analysis(self, **kwargs: Any) -> dict[str, Any]:
        return self._record("wait_for_analysis", **kwargs)

    def analysis_status(self) -> dict[str, Any]:
        return self._record("analysis_status")

    def collect_upload_analyze(
        self, domain: str, username: str, password: str, **kwargs: Any
    ) -> dict[str, Any]:
        return self._record(
            "collect_upload_analyze", domain, username, password, **kwargs
        )


@pytest.fixture(autouse=True)
def _reset_client() -> Any:
    bloodhound_router.reset_client()
    yield
    bloodhound_router.reset_client()


@pytest.fixture(autouse=True)
def _active_engagement(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan_router, "_active_scope", lambda: ("eng-1", object()))


@pytest.fixture()
def stub_client(monkeypatch: pytest.MonkeyPatch) -> StubClient:
    stub = StubClient()
    monkeypatch.setattr(bloodhound_router, "get_client", lambda body=None: stub)
    return stub


def test_get_client_caches_until_endpoint_or_identity_changes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    instances: list[StubClient] = []

    def _factory(**kwargs: Any) -> StubClient:
        stub = StubClient(**kwargs)
        instances.append(stub)
        return stub

    monkeypatch.setattr(bloodhound_router, "BloodHoundClient", _factory)
    first = bloodhound_router.get_client(
        {
            "base_url": "http://bh.test",
            "username": "u",
            "password": "p",
            "token": "tok",
        }
    )
    assert first.kwargs == {
        "base_url": "http://bh.test",
        "username": "u",
        "password": "p",
        "token": "tok",
    }
    assert bloodhound_router.get_client() is first

    other_url = bloodhound_router.get_client({"base_url": "http://other.test"})
    assert other_url is not first
    assert other_url.kwargs["base_url"] == "http://other.test"
    assert other_url.kwargs["username"] == ""

    other_user = bloodhound_router.get_client({"username": "u2"})
    assert other_user is not other_url
    assert other_user.kwargs["username"] == "u2"
    assert len(instances) == 3


def test_call_translates_client_and_value_errors() -> None:
    def _raising(exc: Exception) -> Callable[[], Any]:
        def _fn() -> Any:
            raise exc

        return _fn

    with pytest.raises(HTTPException) as exc:
        bloodhound_router._call(_raising(BloodHoundError("down", status_code=502)))
    assert exc.value.status_code == 502
    assert exc.value.detail == "down"

    with pytest.raises(HTTPException) as exc:
        bloodhound_router._call(_raising(ValueError("bad argument")))
    assert exc.value.status_code == 400
    assert exc.value.detail == "bad argument"

    assert bloodhound_router._call(lambda value: value + 1, 1) == 2


def test_collect_forwards_credentials_and_defaults(stub_client: StubClient) -> None:
    assert bloodhound_router.bloodhound_collect(
        {**CREDS, "dc_ip": "192.0.2.10", "method": "Session"}
    ) == {"ok": True, "op": "collect"}
    assert stub_client.calls[-1] == (
        "collect",
        ("LAB.LOCAL", "u", "p"),
        {"dc_ip": "192.0.2.10", "method": "Session"},
    )

    stub_client.username = "client-user"
    stub_client.password = "client-pass"
    bloodhound_router.bloodhound_collect({"domain": "LAB.LOCAL"})
    assert stub_client.calls[-1] == (
        "collect",
        ("LAB.LOCAL", "client-user", "client-pass"),
        {"dc_ip": "", "method": "All"},
    )


def test_upload_requires_path_and_forwards_it(stub_client: StubClient) -> None:
    with pytest.raises(HTTPException) as exc:
        bloodhound_router.bloodhound_upload({})
    assert exc.value.status_code == 400
    assert "path" in exc.value.detail

    assert bloodhound_router.bloodhound_upload({"path": "/tmp/graph.zip"}) == {
        "ok": True,
        "op": "upload_zip",
    }
    assert stub_client.calls[-1] == ("upload_zip", ("/tmp/graph.zip",), {})


def test_analyze_waits_or_starts(stub_client: StubClient) -> None:
    waited = bloodhound_router.bloodhound_analyze(
        {"wait": True, "timeout": "12", "interval": "0.25"}
    )
    assert waited == {"ok": True, "op": "wait_for_analysis"}
    assert stub_client.calls[-1] == (
        "wait_for_analysis",
        (),
        {"timeout": 12.0, "interval": 0.25},
    )

    started = bloodhound_router.bloodhound_analyze({})
    assert started == {"ok": True, "op": "start_analysis"}
    assert stub_client.calls[-1] == ("start_analysis", (), {})


def test_analysis_status_delegates(stub_client: StubClient) -> None:
    assert bloodhound_router.bloodhound_analysis_status() == {
        "ok": True,
        "op": "analysis_status",
    }
    assert stub_client.calls[-1] == ("analysis_status", (), {})


def test_full_loop_validates_and_forwards(stub_client: StubClient) -> None:
    with pytest.raises(HTTPException) as exc:
        bloodhound_router.bloodhound_full_loop({"domain": "LAB.LOCAL"})
    assert exc.value.status_code == 400

    assert bloodhound_router.bloodhound_full_loop(
        {**CREDS, "dc_ip": "192.0.2.10", "method": "All"}
    ) == {"ok": True, "op": "collect_upload_analyze"}
    assert stub_client.calls[-1] == (
        "collect_upload_analyze",
        ("LAB.LOCAL", "u", "p"),
        {"dc_ip": "192.0.2.10", "method": "All"},
    )
