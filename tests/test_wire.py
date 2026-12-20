# Bounded wire helpers shared by the lab traffic kit and the IoT/OT probe
# pack: target parsing/policy, bounded reads, and one-shot TCP/UDP/HTTP
# exchanges. Every test here drives fake sockets and stubs the noise governor,
# so nothing touches the network, the real clock or an external resolver.
import socket

import pytest
from services import wire


class FakeSocket:
    """Minimal socket double: records sends, replays canned reads."""

    def __init__(self, chunks=(), *, error=None):
        self.chunks = list(chunks)
        self.error = error
        self.sent = []
        self.timeout = None
        self.closed = False

    def settimeout(self, value):
        self.timeout = value

    def sendall(self, payload):
        self.sent.append(payload)

    def recv(self, size):
        if self.chunks:
            return self.chunks.pop(0)
        if self.error is not None:
            raise self.error
        return b""

    def close(self):
        self.closed = True


class FakeDatagramSocket(FakeSocket):
    """Datagram double: records sendto, returns a canned reply or error."""

    def __init__(self, reply=b"", *, error=None):
        super().__init__(error=error)
        self.reply = reply
        self.target = None

    def sendto(self, payload, target):
        self.sent.append(payload)
        self.target = target

    def recvfrom(self, size):
        if self.error is not None:
            raise self.error
        return self.reply, ("127.0.0.1", 9)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.closed = True
        return False


@pytest.mark.parametrize(
    ("raw", "default_port", "host", "port"),
    [
        ("host:8080", 80, "host", 8080),
        ("10.0.0.1", 53, "10.0.0.1", 53),
        ("[::1]:8443", 80, "::1", 8443),
        ("[::1]", 8443, "::1", 8443),
        ("[::1]:bogus", 9443, "::1", 9443),
        ("  example.test  ", 80, "example.test", 80),
        ("host:notaport", 80, "host:notaport", 80),
    ],
)
def test_parse_target_forms(raw, default_port, host, port):
    target = wire.parse_target(raw, default_port=default_port)
    assert (target.host, target.port) == (host, port)
    assert target.key() == f"{host}:{port}"


@pytest.mark.parametrize(
    ("raw", "match"),
    [
        ("", "target is required"),
        ("   ", "target is required"),
        ("[::1", "malformed IPv6"),
    ],
)
def test_parse_target_rejects_malformed(raw, match):
    with pytest.raises(ValueError, match=match):
        wire.parse_target(raw)


@pytest.mark.parametrize(
    ("address", "lab"),
    [
        ("127.0.0.1", True),
        ("10.1.2.3", True),
        ("172.16.0.9", True),
        ("192.168.1.5", True),
        ("169.254.1.1", True),
        ("::1", True),
        ("fe80::1%eth0", True),
        ("0.0.0.0", True),
        ("8.8.8.8", False),
        ("2606:4700::1111", False),
        ("not-an-address", False),
    ],
)
def test_is_lab_address(address, lab):
    assert wire.is_lab_address(address) is lab


def test_resolve_host_dedupes_answers(monkeypatch):
    infos = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.2", 0)),
    ]
    monkeypatch.setattr(wire.socket, "getaddrinfo", lambda *args, **kwargs: infos)
    assert wire.resolve_host("lab.internal") == ["10.0.0.1", "10.0.0.2"]


def test_resolve_host_reports_dns_failure(monkeypatch):
    def unresolvable(*args, **kwargs):
        raise socket.gaierror("name or service not known")

    monkeypatch.setattr(wire.socket, "getaddrinfo", unresolvable)
    with pytest.raises(ValueError, match="cannot resolve"):
        wire.resolve_host("no-such-host.invalid")


def test_check_lab_target_refuses_mixed_public_resolution(monkeypatch):
    monkeypatch.setattr(wire, "resolve_host", lambda host: ["10.0.0.5", "8.8.8.8"])
    with pytest.raises(ValueError, match="public"):
        wire.check_lab_target("split-horizon.internal")
    assert wire.check_lab_target("split-horizon.internal", allow_public=True) == [
        "10.0.0.5",
        "8.8.8.8",
    ]


def test_read_bounded_stops_after_chunk_then_timeout():
    assert wire._read_bounded(FakeSocket([b"abc"], error=TimeoutError())) == b"abc"


def test_read_bounded_swallows_socket_errors():
    assert wire._read_bounded(FakeSocket(error=OSError("reset"))) == b""
    assert wire._read_bounded(FakeSocket()) == b""


def test_read_bounded_respects_byte_cap():
    class Endless(FakeSocket):
        def recv(self, size):
            return b"x" * size

    assert wire._read_bounded(Endless(), limit=100) == b"x" * 100


def _stub_tcp(monkeypatch, sock):
    """Wire a fake accepted socket and a no-op noise governor."""
    monkeypatch.setattr(wire.socket, "create_connection", lambda *a, **k: sock)
    monkeypatch.setattr(wire.noise, "acquire", lambda host: "permit")
    released = {}

    def release(permit, *, status_code=0):
        released.update(permit=permit, status_code=status_code)

    monkeypatch.setattr(wire.noise, "release", release)
    return released


def test_tcp_exchange_parses_http_status(monkeypatch):
    banner = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
    sock = FakeSocket([banner])
    released = _stub_tcp(monkeypatch, sock)
    payload = b"GET / HTTP/1.1\r\n\r\n"

    result = wire.tcp_exchange("10.0.0.5", 8080, payload, timeout=0.5)

    assert result["ok"] is True
    assert result["transport"] == "tcp"
    assert result["sent"] == len(payload)
    assert result["received"] == len(banner)
    assert result["banner"].startswith("HTTP/1.1 404")
    assert result["raw_hex"] == banner[:256].hex()
    assert result["error"] == ""
    assert sock.sent == [payload]
    assert sock.timeout == 0.5
    assert sock.closed is True
    assert released == {"permit": "permit", "status_code": 404}


def test_tcp_exchange_tolerates_unparsable_http_status(monkeypatch):
    sock = FakeSocket([b"HTTP/ nonsense"])
    released = _stub_tcp(monkeypatch, sock)

    result = wire.tcp_exchange("10.0.0.5", 8080)

    assert result["ok"] is True
    assert released["status_code"] == 0


def test_tcp_exchange_read_false_skips_the_read(monkeypatch):
    sock = FakeSocket([b"never read"])
    _stub_tcp(monkeypatch, sock)

    result = wire.tcp_exchange("10.0.0.5", 8080, b"probe", read=False)

    assert result["ok"] is True
    assert result["received"] == 0
    assert result["banner"] == ""
    assert sock.chunks == [b"never read"]


def test_tcp_exchange_reports_noise_governor_timeout(monkeypatch):
    def denied(host):
        raise TimeoutError(f"noise governor timeout waiting for {host}")

    connected = []
    monkeypatch.setattr(wire.noise, "acquire", denied)
    monkeypatch.setattr(
        wire.socket, "create_connection", lambda *a, **k: connected.append(1)
    )

    result = wire.tcp_exchange("10.0.0.5", 80)

    assert result["ok"] is False
    assert "noise governor" in result["error"]
    assert connected == []


def _stub_udp(monkeypatch, sock):
    monkeypatch.setattr(wire.socket, "socket", lambda *a, **k: sock)
    monkeypatch.setattr(wire.noise, "acquire", lambda host: "permit")
    released = []
    monkeypatch.setattr(wire.noise, "release", lambda permit: released.append(permit))
    return released


def test_udp_exchange_reads_reply(monkeypatch):
    sock = FakeDatagramSocket(b"\x00\x01")
    released = _stub_udp(monkeypatch, sock)

    result = wire.udp_exchange("10.0.0.5", 5353, b"probe", timeout=0.2)

    assert result["ok"] is True
    assert result["transport"] == "udp"
    assert result["sent"] == len(b"probe")
    assert result["received"] == 2
    assert result["raw"] == b"\x00\x01"
    assert result["raw_hex"] == "0001"
    assert sock.sent == [b"probe"]
    assert sock.target == ("10.0.0.5", 5353)
    assert released == ["permit"]


def test_udp_exchange_can_skip_the_reply(monkeypatch):
    sock = FakeDatagramSocket(b"never read")
    _stub_udp(monkeypatch, sock)

    result = wire.udp_exchange("10.0.0.5", 1900, b"probe", expect_reply=False)

    assert result["ok"] is True
    assert result["received"] == 0
    assert result["raw_hex"] == ""


def test_udp_exchange_reports_socket_timeout(monkeypatch):
    sock = FakeDatagramSocket(error=TimeoutError("timed out"))
    released = _stub_udp(monkeypatch, sock)

    result = wire.udp_exchange("10.0.0.5", 1900, b"probe", timeout=0.2)

    assert result["ok"] is False
    assert result["error"].startswith("TimeoutError")
    assert released == ["permit"]


def test_udp_exchange_reports_noise_governor_timeout(monkeypatch):
    def denied(host):
        raise TimeoutError(f"noise governor timeout waiting for {host}")

    monkeypatch.setattr(wire.noise, "acquire", denied)

    result = wire.udp_exchange("10.0.0.5", 1900, b"probe")

    assert result["ok"] is False
    assert "noise governor" in result["error"]
