"""Backlog #60: PCAP → deterministic seeds + opt-in replay."""

from __future__ import annotations

import base64
import hashlib
import socket
import struct
import threading
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services import pcap_seeds
from services.pcap_seeds import (
    LINKTYPE_ETHERNET,
    LINKTYPE_LINUX_SLL,
    LINKTYPE_RAW,
    _reassemble,
    load_source,
    parse_pcap,
    replay_flow,
    sandbox_result,
)


def _ip(value: str) -> bytes:
    return bytes(int(part) for part in value.split("."))


def _ipv4(
    src: str,
    sport: int,
    dst: str,
    dport: int,
    seq: int,
    payload: bytes,
    proto: int = 6,
) -> bytes:
    if proto == 6:
        l4 = struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 0x50, 0x18, 8192, 0, 0)
    else:
        l4 = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0)
    iph = (
        bytes([0x45, 0x00])
        + struct.pack(">HHHBBH", 20 + len(l4) + len(payload), 1, 0, 64, proto, 0)
        + _ip(src)
        + _ip(dst)
    )
    return iph + l4 + payload


def _tcp_frame(
    src: str,
    sport: int,
    dst: str,
    dport: int,
    seq: int,
    payload: bytes,
    *,
    vlan: bool = False,
) -> bytes:
    eth = b"\x00" * 6 + b"\x11" * 6
    if vlan:
        eth += struct.pack(">HH", 0x8100, 7)
    eth += struct.pack(">H", 0x0800)
    return eth + _ipv4(src, sport, dst, dport, seq, payload)


def _udp_frame(src: str, sport: int, dst: str, dport: int) -> bytes:
    eth = b"\x00" * 6 + b"\x11" * 6 + struct.pack(">H", 0x0800)
    return eth + _ipv4(src, sport, dst, dport, 0, b"\x00", proto=17)


def _pcap(
    frames: list[bytes],
    *,
    endian: str = "<",
    nano: bool = False,
    linktype: int = LINKTYPE_ETHERNET,
) -> bytes:
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = bytearray(struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, linktype))
    for index, frame in enumerate(frames):
        out += struct.pack(endian + "IIII", index, 0, len(frame), len(frame))
        out += frame
    return bytes(out)


def _sample() -> bytes:
    first = _tcp_frame("10.0.0.9", 43210, "10.0.0.5", 80, 1000, b"GET /")
    second = _tcp_frame("10.0.0.9", 43210, "10.0.0.5", 80, 1005, b" HTTP/1.0\r\n\r\n")
    retransmit = _tcp_frame("10.0.0.9", 43210, "10.0.0.5", 80, 1000, b"GET /")
    after_gap = _tcp_frame("10.0.0.9", 43210, "10.0.0.5", 80, 1021, b"ZZZ")
    duplicate_flow = _tcp_frame(
        "10.0.0.7", 50000, "10.0.0.5", 80, 1, b"GET / HTTP/1.0\r\n\r\nZZZ"
    )
    syn = _tcp_frame("10.0.0.9", 43210, "10.0.0.5", 80, 998, b"")
    udp = _udp_frame("10.0.0.7", 53, "10.0.0.8", 53)
    return _pcap([second, first, retransmit, after_gap, duplicate_flow, syn, udp])


def test_parse_reassembles_orders_and_dedupes() -> None:
    out = parse_pcap(_sample())
    assert out["packets"] == 7
    assert out["skipped"] == 1  # UDP is out of scope, not silently mangled
    assert out["flow_count"] == 2  # the forward flow + the duplicate data flow
    payload = b"GET / HTTP/1.0\r\n\r\nZZZ"
    by_key = {flow["key"]: flow for flow in out["flows"]}
    forward = by_key["tcp:10.0.0.9:43210->10.0.0.5:80"]
    assert forward["bytes"] == len(payload)
    assert forward["sha256"] == hashlib.sha256(payload).hexdigest()
    assert forward["packets"] == 5  # retransmit + SYN counted, not duplicated
    assert out["seed_count"] == 1  # identical payload on the second flow
    assert out["duplicates"] == 1
    assert base64.b64decode(out["seeds"][0]["seed_b64"]) == payload
    assert out["sandbox"] is False
    assert out["replay"] is None


def test_parse_is_deterministic() -> None:
    assert parse_pcap(_sample()) == parse_pcap(_sample())


def test_vlan_raw_and_sll_link_types() -> None:
    vlan = parse_pcap(
        _pcap([_tcp_frame("10.0.0.1", 1, "10.0.0.2", 2, 5, b"v", vlan=True)])
    )
    assert vlan["seed_count"] == 1
    assert base64.b64decode(vlan["seeds"][0]["seed_b64"]) == b"v"

    raw_ip = _ipv4("10.0.0.3", 3, "10.0.0.4", 4, 9, b"raw")
    raw = parse_pcap(_pcap([raw_ip], linktype=LINKTYPE_RAW))
    assert raw["seed_count"] == 1

    sll = struct.pack(">HHH", 0, 1, 6) + b"\x00" * 8 + struct.pack(">H", 0x0800)
    sll += _ipv4("10.0.0.5", 5, "10.0.0.6", 6, 1, b"sll")
    cooked = parse_pcap(_pcap([sll], linktype=LINKTYPE_LINUX_SLL))
    assert cooked["seed_count"] == 1


def test_big_endian_nanosecond_and_truncated_packet_count() -> None:
    frame = _tcp_frame("10.0.0.1", 1, "10.0.0.2", 2, 1, b"be")
    pcap = bytearray(_pcap([frame], endian=">", nano=True))
    # Wire length is larger than the captured length: report it honestly.
    struct.pack_into(">I", pcap, 24 + 12, len(frame) + 10)
    out = parse_pcap(bytes(pcap))
    assert out["truncated_packets"] == 1
    assert out["seed_count"] == 1


def test_parse_limits_are_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    frames = [
        _tcp_frame("10.0.0.1", 1000 + i, "10.0.0.2", 80, i, b"x") for i in range(3)
    ]
    monkeypatch.setattr(pcap_seeds, "MAX_FLOWS", 1)
    capped = parse_pcap(_pcap(frames))
    assert capped["flow_count"] == 1
    assert capped["skipped"] == 2

    monkeypatch.setattr(pcap_seeds, "MAX_SEED_BYTES", 2)
    clipped = parse_pcap(_pcap([_tcp_frame("10.0.0.1", 1, "10.0.0.2", 2, 1, b"abcd")]))
    assert clipped["flows"][0]["truncated"] is True
    assert clipped["seeds"][0]["size"] == 2

    monkeypatch.setattr(pcap_seeds, "MAX_PACKETS", 1)
    stopped = parse_pcap(_pcap(frames))
    assert stopped["packets"] == 1
    assert stopped["truncated"] is True


def test_reassemble_handles_overlap_empty_and_outliers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _reassemble([]) == b""
    assert _reassemble([(10, b"ABCD"), (12, b"CDEF")]) == b"ABCDEF"
    assert _reassemble([(0, b"a"), (pcap_seeds.MAX_SEED_BYTES * 5, b"b")]) == b"a"
    monkeypatch.setattr(pcap_seeds, "MAX_SEED_BYTES", 1)
    assert _reassemble([(0, b"ab"), (2, b"cd")]) == b"abcd"


def test_malformed_frames_are_skipped() -> None:
    def eth(payload: bytes, ethertype: int = 0x0800) -> bytes:
        return b"\x00" * 12 + struct.pack(">H", ethertype) + payload

    ipv4_header = (
        bytes([0x45, 0x00])
        + struct.pack(">HHHBBH", 40, 1, 0, 64, 6, 0)
        + _ip("10.0.0.1")
        + _ip("10.0.0.2")
    )
    bad_total = bytearray(ipv4_header)
    struct.pack_into(">H", bad_total, 2, 10)
    fragmented = bytearray(ipv4_header)
    struct.pack_into(">H", fragmented, 6, 1)
    not_tcp = bytearray(ipv4_header)
    not_tcp[9] = 17
    short_tcp = ipv4_header + b"\x00" * 10
    bad_data_off = bytearray(ipv4_header + b"\x00" * 20)
    bad_data_off[20 + 12] = 0x40
    past_total = bytearray(ipv4_header + b"\x00" * 20 + b"\x00" * 20)
    past_total[20 + 12] = 0x60
    frames = [
        b"\x00" * 10,  # short Ethernet
        b"\x00" * 12 + struct.pack(">H", 0x8100) + b"\x00\x01",  # short VLAN
        eth(b"", ethertype=0x0806),  # ARP, not IPv4
        eth(b"\x45" + b"\x00" * 5),  # short IPv4
        eth(b"\x35" + b"\x00" * 19),  # version 3
        eth(b"\x44" + b"\x00" * 19),  # IHL < 20
        eth(bytes(bad_total)),  # total length < IHL
        eth(bytes(fragmented)),  # non-first fragment
        eth(bytes(not_tcp)),  # not TCP
        eth(short_tcp),  # truncated TCP header
        eth(bytes(bad_data_off)),  # TCP data offset < 20
        eth(bytes(past_total)),  # TCP header past IPv4 total length
    ]
    out = parse_pcap(_pcap(frames))
    assert out["skipped"] == len(frames)
    assert out["flow_count"] == 0 and out["seed_count"] == 0

    assert parse_pcap(_pcap([b"\x45"], linktype=LINKTYPE_RAW))["skipped"] == 1
    imm = _pcap([b"\x00" * 10], linktype=LINKTYPE_LINUX_SLL)
    assert parse_pcap(imm)["skipped"] == 1
    sll_arp = struct.pack(">HHH", 0, 1, 6) + b"\x00" * 8 + struct.pack(">H", 0x0806)
    assert parse_pcap(_pcap([sll_arp], linktype=LINKTYPE_LINUX_SLL))["skipped"] == 1


def test_bad_inputs() -> None:
    with pytest.raises(ValueError, match="must be bytes"):
        parse_pcap("not bytes")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="too short"):
        parse_pcap(b"short")
    with pytest.raises(ValueError, match="bad magic"):
        parse_pcap(b"\x00" * 64)
    with pytest.raises(ValueError, match="exceeds"):
        parse_pcap(b"x" * (pcap_seeds.MAX_PCAP_BYTES + 1))
    with pytest.raises(ValueError, match="unsupported"):
        parse_pcap(_pcap([], linktype=147))
    with pytest.raises(ValueError, match="truncated packet"):
        raw = bytearray(_pcap([_tcp_frame("1.1.1.1", 1, "2.2.2.2", 2, 1, b"x")]))
        struct.pack_into("<I", raw, 24 + 8, 9999)
        parse_pcap(bytes(raw))


def test_load_source_accepts_prefixed_and_wrapped_base64() -> None:
    assert load_source(base64.b64encode(b"ABC").decode()) == b"ABC"
    assert load_source("base64:QUJD") == b"ABC"
    assert load_source("QU\nJD") == b"ABC"
    with pytest.raises(ValueError, match="pcap required"):
        load_source("")
    with pytest.raises(ValueError, match="not valid base64"):
        load_source("!!!")
    with pytest.raises(ValueError, match="not valid base64"):
        load_source("base64:!!!")


def test_sandbox_shape() -> None:
    result = sandbox_result()
    assert result["sandbox"] is True
    assert result["seed_count"] == 1
    assert result["replay"]["connected"] is True
    assert result["limitations"].startswith("sandbox")


def _echo_server() -> tuple[socket.socket, int, list[bytes]]:
    seen: list[bytes] = []
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def _serve() -> None:
        conn, _ = srv.accept()
        data = b""
        try:
            conn.settimeout(5)
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
        except OSError:
            pass
        finally:
            seen.append(data)
            try:
                conn.sendall(b"ECHO:" + data[:100])
                conn.close()
            except OSError:
                pass

    threading.Thread(target=_serve, daemon=True).start()
    return srv, port, seen


def test_replay_live_and_errors() -> None:
    srv, port, seen = _echo_server()
    try:
        out = replay_flow("127.0.0.1", port, b"seed-bytes", timeout=5.0)
    finally:
        srv.close()
    assert out["connected"] is True
    assert out["sent"] == len(b"seed-bytes")
    assert out["response"] == "ECHO:seed-bytes"
    assert seen == [b"seed-bytes"]

    unreachable = replay_flow("127.0.0.1", 1, b"x", timeout=0.5)
    assert unreachable["connected"] is False
    assert unreachable["error"]

    with pytest.raises(ValueError, match="host"):
        replay_flow("", 80, b"x")
    with pytest.raises(ValueError, match="port"):
        replay_flow("127.0.0.1", 0, b"x")
    with pytest.raises(ValueError, match="port"):
        replay_flow("127.0.0.1", None, b"x")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="empty"):
        replay_flow("127.0.0.1", 80, b"")


def _client(tmp_path: Any, monkeypatch: Any, sandbox: str) -> Any:
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", sandbox)
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def _payload() -> str:
    return base64.b64encode(_sample()).decode()


def test_router_parses_and_validates(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, "0")
    response = client.post("/api/pcap/seeds", json={"pcap_b64": _payload()})
    assert response.status_code == 200
    body = response.json()
    assert body["seed_count"] == 1
    assert body["duplicates"] == 1
    assert body["replay"] is None
    assert body["sandbox"] is False

    assert client.post("/api/pcap/seeds", json={}).status_code == 400
    assert client.post("/api/pcap/seeds", json={"pcap_b64": "!!!"}).status_code == 400
    bad = base64.b64encode(b"0" * 64).decode()
    assert client.post("/api/pcap/seeds", json={"pcap_b64": bad}).status_code == 400


def test_router_replay_selects_seed(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, "0")
    srv, port, seen = _echo_server()
    try:
        parsed = parse_pcap(_sample())
        target = base64.b64decode(parsed["seeds"][0]["seed_b64"])
        response = client.post(
            "/api/pcap/seeds",
            json={
                "pcap_b64": _payload(),
                "replay": True,
                "replay_host": "127.0.0.1",
                "replay_port": port,
                "seed_sha": parsed["seeds"][0]["sha256"],
            },
        )
    finally:
        srv.close()
    assert response.status_code == 200
    replay = response.json()["replay"]
    assert replay["connected"] is True
    assert replay["response"].startswith("ECHO:")
    assert seen == [target]

    no_host = client.post(
        "/api/pcap/seeds", json={"pcap_b64": _payload(), "replay": True}
    )
    assert no_host.status_code == 400
    no_port = client.post(
        "/api/pcap/seeds",
        json={"pcap_b64": _payload(), "replay": True, "replay_host": "127.0.0.1"},
    )
    assert no_port.status_code == 400
    missing = client.post(
        "/api/pcap/seeds",
        json={
            "pcap_b64": _payload(),
            "replay": True,
            "replay_host": "127.0.0.1",
            "replay_port": 9,
            "seed_sha": "0" * 64,
        },
    )
    assert missing.status_code == 404
    empty_seed = base64.b64encode(
        _pcap([_tcp_frame("10.0.0.1", 1, "10.0.0.2", 2, 1, b"")])
    ).decode()
    no_seeds = client.post(
        "/api/pcap/seeds",
        json={
            "pcap_b64": empty_seed,
            "replay": True,
            "replay_host": "127.0.0.1",
            "replay_port": 9,
        },
    )
    assert no_seeds.status_code == 400


def test_router_sandbox_is_canned_but_validates(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, "1")
    response = client.post("/api/pcap/seeds", json={"pcap_b64": _payload()})
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["packets"] == 5
    assert body["seed_count"] == 1

    assert client.post("/api/pcap/seeds", json={"pcap_b64": "!!!"}).status_code == 400
    replay = client.post(
        "/api/pcap/seeds",
        json={
            "pcap_b64": _payload(),
            "replay": True,
            "replay_host": "203.0.113.9",
            "replay_port": 9,
        },
    )
    assert replay.status_code == 200
    assert replay.json()["replay"]["connected"] is True
