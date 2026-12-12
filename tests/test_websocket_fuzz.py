"""Backlog #52: offline WebSocket frame mutation + explicit replay."""

from __future__ import annotations

import base64
import hashlib
import socket
import threading
import time
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Any

import pytest
from services import websocket_fuzz as ws

WEB = Path(__file__).resolve().parent.parent / "h4k" / "web"
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class _Stub:
    """Tiny RFC 6455 server: enough to prove replay works offline."""

    def __init__(self, mode: str = "data") -> None:
        self.mode = mode
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.received: list[bytes] = []
        self.connections = 0
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def url(self, path: str = "/socket") -> str:
        return f"ws://127.0.0.1:{self.port}{path}"

    def close(self) -> None:
        self._stop.set()
        with suppress(OSError):
            self.sock.close()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                break
            self.connections += 1
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(1.0)
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = conn.recv(1024)
                if not chunk:
                    return
                head += chunk
            key = ""
            for line in head.split(b"\r\n")[1:]:
                name, _, value = line.partition(b":")
                if name.strip().lower() == b"sec-websocket-key":
                    key = value.strip().decode("ascii")
            if self.mode == "closed":
                return
            if self.mode == "garbage":
                conn.sendall(b"not a handshake\r\n\r\n")
                return
            if self.mode == "403":
                conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                return
            accept = base64.b64encode(
                hashlib.sha1((key + GUID).encode("ascii")).digest()
            ).decode("ascii")
            if self.mode == "bad_accept":
                accept = "wrong"
            lines = [
                "HTTP/1.1 101 Switching Protocols",
                "Upgrade: websocket",
                "Connection: Upgrade",
            ]
            if self.mode != "no_accept":
                lines.append(f"Sec-WebSocket-Accept: {accept}")
            conn.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
            conn.settimeout(0.05)
            while True:
                try:
                    chunk = conn.recv(65536)
                except TimeoutError:
                    break
                if not chunk:
                    break
                self.received.append(chunk)
            if self.mode == "data":
                conn.sendall(ws.encode_frame(b"pong", mask=False))
            elif self.mode == "close":
                conn.sendall(
                    ws.encode_frame(b"\x03\xea", opcode=ws.OP_CLOSE, mask=False)
                )
            elif self.mode == "connect_close":
                return
            time.sleep(0.05)
        finally:
            with suppress(OSError):
                conn.close()


@pytest.fixture
def stub() -> Any:
    server = _Stub("data")
    try:
        yield server
    finally:
        server.close()


def _one_case(kind: str = "fragment") -> dict[str, Any]:
    return ws.build_plan("hello", [kind])["cases"][0]


def test_encode_and_parse_roundtrip_lengths() -> None:
    for size in (0, 1, 125, 126, 127, 65_535, 65_536):
        payload = b"A" * size
        for masked in (False, True):
            frame = ws.encode_frame(payload, mask=masked)
            parsed = ws.parse_frame(frame)
            assert parsed["payload"] == payload
            assert parsed["length"] == size
            assert parsed["masked"] is masked
            assert parsed["consumed"] == len(frame)
            assert parsed["fin"] is True
            assert parsed["opcode"] == ws.OP_TEXT
            assert parsed["rsv"] == 0


def test_encode_frame_rejects_bad_fields() -> None:
    with pytest.raises(ValueError, match="opcode"):
        ws.encode_frame(b"x", opcode=16)
    with pytest.raises(ValueError, match="rsv"):
        ws.encode_frame(b"x", rsv=8)
    with pytest.raises(ValueError, match="range"):
        ws.encode_frame(b"x", length_override=-1)
    with pytest.raises(ValueError, match="range"):
        ws.encode_frame(b"x", length_override=0x8000_0000_0000_0000)


def test_parse_frame_rejects_incomplete_input() -> None:
    with pytest.raises(ValueError, match="header"):
        ws.parse_frame(b"\x81")
    with pytest.raises(ValueError, match="16-bit"):
        ws.parse_frame(b"\x81\x7e\x00")
    with pytest.raises(ValueError, match="64-bit"):
        ws.parse_frame(b"\x81\x7f" + b"\x00" * 7)
    with pytest.raises(ValueError, match="mask key"):
        ws.parse_frame(b"\x81\x80\x00\x00")
    with pytest.raises(ValueError, match="payload"):
        ws.parse_frame(b"\x81\x05abc")


def test_build_plan_is_deterministic_and_bounded() -> None:
    first = ws.build_plan("hello", max_cases=64)
    second = ws.build_plan("hello", max_cases=64)
    assert first == second
    assert first["case_count"] == len(first["cases"]) <= 64
    assert first["kinds"] == list(ws.MUTATION_KINDS)
    assert first["mutations"] == list(ws.MUTATION_KINDS)
    assert first["limitations"] == ws.LIMITATIONS
    ids = [case["id"] for case in first["cases"]]
    assert len(ids) == len(set(ids))
    for case in first["cases"]:
        assert case["frame_count"] == len(case["frames"]) >= 1
        assert base64.b64decode(case["case_b64"])
        for frame in case["frames"]:
            assert base64.b64decode(frame["frame_b64"])

    truncated = ws.build_plan("hello", max_cases=2)
    assert truncated["case_count"] == 2
    assert truncated["omitted"] == first["case_count"] - 2


def test_build_plan_validates_input() -> None:
    with pytest.raises(ValueError, match="text or bytes"):
        ws.build_plan(1)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="exceeds"):
        ws.build_plan("A" * (ws.MAX_PAYLOAD_BYTES + 1))
    with pytest.raises(ValueError, match="integer"):
        ws.build_plan("x", max_cases=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="1-64"):
        ws.build_plan("x", max_cases=0)
    with pytest.raises(ValueError, match="1-64"):
        ws.build_plan("x", max_cases=65)
    with pytest.raises(ValueError, match="unknown"):
        ws.build_plan("x", ["not-a-kind"])


def test_mutation_specifics() -> None:
    cases = {case["kind"]: case for case in ws.build_plan("hello")["cases"]}
    assert cases["bitflip"]["frame_count"] == 1
    assert "bitflip-0" in {case["id"] for case in ws.build_plan("hello")["cases"]}

    boundaries = [
        case for case in ws.build_plan("hello")["cases"] if case["kind"] == "boundary"
    ]
    assert [case["frames"][0]["payload_bytes"] for case in boundaries] == [
        0,
        125,
        126,
        127,
    ]

    control = ws.parse_frame(
        base64.b64decode(cases["control"]["frames"][0]["frame_b64"])
    )
    assert control["opcode"] == ws.OP_PING
    assert control["length"] == 200

    fragment = cases["fragment"]
    assert fragment["frame_count"] == 2
    first = ws.parse_frame(base64.b64decode(fragment["frames"][0]["frame_b64"]))
    second = ws.parse_frame(base64.b64decode(fragment["frames"][1]["frame_b64"]))
    assert first["opcode"] == ws.OP_TEXT and first["fin"] is False
    assert second["opcode"] == ws.OP_CONTINUATION and second["fin"] is True

    invalid = ws.parse_frame(
        base64.b64decode(cases["invalid_utf8"]["frames"][0]["frame_b64"])
    )
    with pytest.raises(UnicodeDecodeError):
        invalid["payload"].decode("utf-8")

    lie = ws.parse_frame(
        base64.b64decode(cases["length_lie"]["frames"][0]["frame_b64"]) + b"\x00" * 16
    )
    assert lie["length"] == len(b"hello") + 16
    assert len(lie["payload"]) == len(b"hello") + 16

    reserved = ws.parse_frame(
        base64.b64decode(cases["opcode_confusion"]["frames"][0]["frame_b64"])
    )
    assert reserved["opcode"] == 0x03

    oversize = ws.parse_frame(
        base64.b64decode(cases["oversize"]["frames"][0]["frame_b64"])
    )
    assert oversize["length"] == 4096

    rsv = ws.parse_frame(base64.b64decode(cases["rsv"]["frames"][0]["frame_b64"]))
    assert rsv["rsv"] == 0x04

    assert "parse_error" in cases["truncated"]["frames"][0]
    unmasked = ws.parse_frame(
        base64.b64decode(cases["unmasked"]["frames"][0]["frame_b64"])
    )
    assert unmasked["masked"] is False


def test_empty_and_long_payloads_still_plan() -> None:
    empty = ws.build_plan("", ["bitflip", "control", "fragment"])
    assert empty["payload_bytes"] == 0
    assert all(case["frame_count"] >= 1 for case in empty["cases"])

    long_payload = "x" * 300
    control = ws._control(long_payload.encode("utf-8"))[0]
    assert control["frames"][0]["payload_bytes"] == 200
    oversize = ws._oversize(b"x" * 5_000)[0]
    assert oversize["frames"][0]["payload_bytes"] == 5_000


def test_sandbox_result_is_canned() -> None:
    result = ws.sandbox_result()
    assert result["sandbox"] is True
    assert result["case_count"] == 0
    assert result["cases"] == []
    assert "nothing sent" in result["limitations"]


def test_url_parser_validates() -> None:
    assert ws._url_parts("ws://example.test/socket?x=1") == (
        "example.test",
        "ws",
        80,
        "/socket?x=1",
    )
    assert ws._url_parts("wss://example.test") == ("example.test", "wss", 443, "/")
    with pytest.raises(ValueError, match="ws:// or wss://"):
        ws._url_parts("http://example.test")
    with pytest.raises(ValueError, match="host"):
        ws._url_parts("ws:///socket")
    with pytest.raises(ValueError, match="invalid"):
        ws._url_parts("ws://example.test:notaport/")


def test_headers_are_validated_without_echoing_values() -> None:
    with pytest.raises(ValueError, match="header name"):
        ws._check_headers({"Bad Name": "x"})
    with pytest.raises(ValueError, match="header value"):
        ws._check_headers({"X-Test": "ok\r\nInjected: 1"})
    with pytest.raises(ValueError, match="at most"):
        ws._check_headers({f"X-{i}": "v" for i in range(ws.MAX_HEADERS + 1)})
    with pytest.raises(ValueError, match="header value"):
        ws._check_headers({"X-Test": 1})  # type: ignore[dict-item]


@pytest.mark.parametrize("mode", ["403", "bad_accept", "no_accept", "garbage"])
def test_handshake_failures_are_classified(mode: str) -> None:
    server = _Stub(mode)
    try:
        result = ws.replay_cases(server.url(), [_one_case()], timeout=0.3)
    finally:
        server.close()
    row = result["cases"][0]
    assert row["outcome"] == "handshake_failed"
    assert row["sent_frames"] == 0
    assert "error" in row
    assert row["error"]


def test_replay_sends_masked_frames_and_reads_data(stub: _Stub) -> None:
    cases = ws.build_plan("hello", ["fragment", "boundary"], max_cases=2)["cases"]
    result = ws.replay_cases(
        stub.url(), cases, headers={"X-Lab": "yes"}, timeout=0.3, max_cases=8
    )
    assert result["sent"] == 2
    assert result["omitted"] == 0
    assert result["outcomes"].get("data") == 2
    assert result["note"].startswith("explicit opt-in")
    row = result["cases"][0]
    assert row["sent_frames"] == 2
    assert row["response_frames"][0]["opcode"] == ws.OP_TEXT
    assert row["response_frames"][0]["payload_bytes"] == 4
    assert "payload" not in row["response_frames"][0]
    assert stub.received
    parsed = ws.parse_frame(stub.received[0])
    assert parsed["masked"] is True


def test_replay_classifies_close_and_silence() -> None:
    close_server = _Stub("close")
    silent_server = _Stub("connect_close")
    try:
        closed = ws.replay_cases(close_server.url(), [_one_case()], timeout=0.2)
        silent = ws.replay_cases(silent_server.url(), [_one_case()], timeout=0.2)
    finally:
        close_server.close()
        silent_server.close()
    assert closed["cases"][0]["outcome"] == "closed"
    assert silent["cases"][0]["outcome"] in ("closed_without_frame", "no_response")


def test_replay_validates_limits_and_omits() -> None:
    with pytest.raises(ValueError, match="timeout"):
        ws.replay_cases("ws://example.test/", [], timeout=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="timeout"):
        ws.replay_cases("ws://example.test/", [], timeout=0)
    with pytest.raises(ValueError, match="max_cases"):
        ws.replay_cases("ws://example.test/", [], max_cases=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="max_cases"):
        ws.replay_cases("ws://example.test/", [], max_cases=0)
    server = _Stub("data")
    try:
        plan = ws.build_plan("hello", ["boundary"])["cases"]
        result = ws.replay_cases(server.url(), plan, timeout=0.2, max_cases=1)
    finally:
        server.close()
    assert result["sent"] == 1
    assert result["omitted"] == len(plan) - 1


def test_replay_case_catches_send_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Fake:
        def sendall(self, _data: bytes) -> None:
            raise OSError("boom")

        def close(self) -> None:
            pass

    monkeypatch.setattr(
        ws, "_open_socket", lambda url, timeout: (_Fake(), "h", 80, "/")
    )
    monkeypatch.setattr(ws, "_handshake", lambda *args: None)
    row = ws._replay_case("ws://example.test/", _one_case(), {}, 0.1)
    assert row["outcome"] == "error"
    assert "boom" in row["error"]


def test_replay_case_catches_connect_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fail(_url: str, _timeout: float) -> Any:
        raise OSError("refused")

    monkeypatch.setattr(ws, "_open_socket", _fail)
    row = ws._replay_case("ws://example.test/", _one_case(), {}, 0.1)
    assert row["outcome"] == "handshake_failed"
    assert "refused" in row["error"]


def _client(tmp_path: Any, monkeypatch: Any) -> Any:
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "0")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_api_plan_and_validation(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch)
    response = client.post(
        "/api/ws/fuzz",
        json={"payload": "hi", "mutations": ["boundary"], "max_cases": 3},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["case_count"] == 3
    assert body["omitted"] == 1
    assert body["replay"] is None
    assert body["sandbox"] is False
    assert body["limitations"]

    assert client.post("/api/ws/fuzz", json={"mutations": ["bogus"]}).status_code == 400
    assert (
        client.post("/api/ws/fuzz", json={"payload": "x" * 20_000}).status_code == 400
    )
    assert client.post("/api/ws/fuzz", json={"replay": True}).status_code == 400
    assert client.post("/api/ws/fuzz", json={"max_cases": 0}).status_code == 422


def test_api_sandbox_is_canned(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch)
    monkeypatch.setenv("H4K_SANDBOX", "1")
    response = client.post(
        "/api/ws/fuzz",
        json={"payload": "hello", "replay": True, "url": "ws://127.0.0.1:9/socket"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["case_count"] == 0
    assert body["replay"]["sent"] == 0
    assert "sandbox" in body["replay"]["note"]


def test_ui_card_and_palette_are_wired() -> None:
    html = (WEB / "index.html").read_text()
    app = (WEB / "app.js").read_text()
    for marker in (
        'id="btn-ws-fuzz"',
        'id="ws-payload"',
        'id="ws-muts"',
        'id="ws-url"',
        'id="ws-replay"',
        'id="ws-body"',
    ):
        assert marker in html
    assert 'data-cmd="wsfuzz"' in html
    assert 'data-btn="btn-ws-fuzz"' in html
    assert "/api/ws/fuzz" in app
    assert "$('btn-ws-fuzz').addEventListener" in app
