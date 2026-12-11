"""Backlog #59: crash bisection — halve an input to its minimal trigger."""

from __future__ import annotations

import base64
import threading
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from services.bisect import (
    MAX_INPUT_BYTES,
    bisect_input,
    ddmin,
    http_probe,
    marker_probe,
    sandbox_result,
)


def test_ddmin_reduces_to_marker() -> None:
    data = b"HEADER-" + b"x" * 400 + b"-TRIGGER-" + b"y" * 200 + b"-TRAILER"
    result = ddmin(data, marker_probe(b"TRIGGER"))
    assert result["minimal"] == b"TRIGGER"
    assert result["minimal_size"] == 7
    assert result["original_size"] == len(data)
    assert result["reduced"] is True
    assert 0 < result["rounds"] <= 256
    assert any(entry["kept"] for entry in result["trace"])
    assert len(result["trace"]) <= 32


def test_ddmin_binary_safe() -> None:
    marker = b"\x00\xffTRIGGER"
    data = b"\x00\x01" + marker + b"\xfe\xff" * 50
    result = ddmin(data, marker_probe(marker))
    assert result["minimal"] == marker


def test_ddmin_rejects_empty_and_uninteresting() -> None:
    with pytest.raises(ValueError, match="input required"):
        ddmin(b"", lambda _candidate: True)
    with pytest.raises(ValueError, match="not interesting"):
        ddmin(b"abc", lambda _candidate: False)
    with pytest.raises(ValueError, match="marker required"):
        marker_probe(b"")


def test_ddmin_honours_round_cap() -> None:
    calls: list[int] = []

    def always(candidate: bytes) -> bool:
        calls.append(len(candidate))
        return True

    result = ddmin(b"a" * 1000, always, max_rounds=3)
    assert result["rounds"] <= 3
    # One initial interesting-check plus at most `max_rounds` candidates.
    assert len(calls) <= 4
    assert result["trace"]


def test_bisect_input_marker_mode() -> None:
    data = b"noise" * 100 + b"SQLSTATE-42" + b"noise" * 100
    result = bisect_input(data, marker="SQLSTATE-42")
    assert result["mode"] == "marker"
    assert result["minimal"] == "SQLSTATE-42"
    assert result["minimal_b64"] == base64.b64encode(b"SQLSTATE-42").decode()
    assert result["reduced"] is True
    assert "offline" in result["note"]


def test_bisect_input_requires_a_signal() -> None:
    with pytest.raises(ValueError, match="marker required"):
        bisect_input(b"hello")
    with pytest.raises(ValueError, match="not interesting"):
        bisect_input(b"hello", marker="absent")
    with pytest.raises(ValueError, match="http"):
        bisect_input(b"hello", url="file:///etc/passwd")


class _CrashHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        if b"TRIGGER" in body:
            self.send_response(500)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"internal error")
        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

    def log_message(self, *_args: Any) -> None:
        return


class _MarkerHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"BISECT-HIT" if b"TRIGGER" in body else b"clean")

    def log_message(self, *_args: Any) -> None:
        return


def _serve(handler: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = str(server.server_address[0]), int(server.server_address[1])
    return server, f"http://{host}:{port}/probe"


def test_http_probe_status_signal() -> None:
    server, url = _serve(_CrashHandler)
    try:
        result = bisect_input(b"prefix" + b"x" * 100 + b"TRIGGER" + b"y" * 100, url=url)
        assert result["mode"] == "http"
        assert result["minimal"] == "TRIGGER"
        assert "supplied URL" in result["note"]
    finally:
        server.shutdown()
        server.server_close()


def test_http_probe_response_marker() -> None:
    server, url = _serve(_MarkerHandler)
    try:
        probe = http_probe(url, marker="BISECT-HIT")
        assert probe(b"has TRIGGER inside") is True
        assert probe(b"nothing here") is False
        result = bisect_input(
            b"aaaaTRIGGERbbbb", url=url, marker="BISECT-HIT", status_ge=599
        )
        assert result["minimal"] == "TRIGGER"
    finally:
        server.shutdown()
        server.server_close()


def test_http_probe_unreachable_is_not_interesting() -> None:
    with pytest.raises(ValueError, match="not interesting"):
        bisect_input(b"TRIGGER", url="http://127.0.0.1:1/probe", timeout=0.2)


def test_input_size_cap() -> None:
    with pytest.raises(ValueError, match="too large"):
        bisect_input(b"a" * (MAX_INPUT_BYTES + 1), marker="a")


def test_sandbox_result_is_deterministic() -> None:
    first = sandbox_result()
    assert first == sandbox_result()
    assert first["mode"] == "marker"
    assert first["minimal"] == "TRIGGER"
    assert first["trace"]


def _client(tmp_path: Any, monkeypatch: Any) -> Any:
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "1")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_bisect_router_sandbox(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch)
    body = {"input": "xxxxTRIGGERyyyy", "marker": "TRIGGER"}
    response = client.post("/api/fuzz/bisect", json=body)
    assert response.status_code == 200
    payload = response.json()
    assert payload["minimal"] == "TRIGGER"
    assert payload["reduced"] is True
    assert "sandbox" in payload["note"]


def test_bisect_router_validation(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch)
    assert client.post("/api/fuzz/bisect", json={}).status_code == 400
    assert (
        client.post("/api/fuzz/bisect", json={"input": "", "marker": "T"}).status_code
        == 400
    )
    assert (
        client.post(
            "/api/fuzz/bisect", json={"input": "no marker", "marker": "TRIGGER"}
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/fuzz/bisect", json={"input": "TRIGGER", "marker": ""}
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/fuzz/bisect", json={"input_b64": "not base64!", "marker": "T"}
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/fuzz/bisect",
            json={
                "input_b64": base64.b64encode(b"TRIGGER").decode(),
                "marker": "TRIGGER",
            },
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/fuzz/bisect",
            json={"input": "TRIGGER", "url": "file:///etc/passwd"},
        ).status_code
        == 400
    )


def test_bisect_router_size_cap(tmp_path: Any, monkeypatch: Any) -> None:
    import services.bisect as bisect_module

    monkeypatch.setattr(bisect_module, "MAX_INPUT_BYTES", 4)
    client = _client(tmp_path, monkeypatch)
    response = client.post(
        "/api/fuzz/bisect", json={"input": "TRIGGER", "marker": "TRIGGER"}
    )
    assert response.status_code == 400
    assert "too large" in response.json()["detail"]
