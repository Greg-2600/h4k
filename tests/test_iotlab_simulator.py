"""Edge-case tests for iotlab/simulator.py — the multi-protocol lab fixture.

Covers the deterministic, in-memory surfaces of the simulator without ever
opening a socket or touching the network:

- device state transitions: Modbus FC5/FC6 writes mutating the register and
  coil files, read-back through FC1/FC3/FC4, the coil-pack byte flipping when
  every coil is dropped, and FC15/FC16 staying log-only (no state change);
- invalid commands: unknown Modbus function codes -> exception responses,
  truncated PDUs, empty PDUs, malformed/short MQTT frames, unexpected packet
  types, socket timeouts and mid-encoding EOF;
- boundary values: Modbus address folding (address % len), read-count
  clamping at 8 and wrap-around starts, MQTT remaining-length multi-byte
  encoding and its >3-byte overflow guard, BER length short/long forms, and
  CoAP token overruns on short datagrams.

The network servers (tcp_server/udp_server/main) are deliberately not
started; the request handlers are exercised through an in-memory fake socket.
The simulator has no randomness — the seed is pinned anyway so every run is
identical.
"""

from __future__ import annotations

import importlib.util
import random
import struct
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SIM_PATH = REPO / "iotlab" / "simulator.py"

FIXED_SEED = 1231

# Deterministic, non-default lab ports so the env-driven constants are pinned.
SIM_ENV = {
    "IOT_BIND": "127.0.0.1",
    "IOT_MQTT_PORT": "18830",
    "IOT_MODBUS_PORT": "15020",
    "IOT_COAP_PORT": "15683",
    "IOT_SSDP_PORT": "19000",
    "IOT_BACNET_PORT": "47808",
    "IOT_SNMP_PORT": "16100",
    "IOT_RTSP_PORT": "15554",
    "IOT_HTTP_PORT": "18080",
}

COAP_PAYLOAD = b'</temp>;rt="sensor",</humidity>;rt="sensor",</relay>;if="actuator"'


@pytest.fixture(autouse=True)
def _fixed_seed() -> None:
    """Pin the RNG seed: the simulator itself has no randomness, but every
    run must stay byte-identical even if that ever changes."""
    random.seed(FIXED_SEED)


@pytest.fixture()
def sim(monkeypatch):
    """Fresh module load per test: deterministic env plus an isolated
    REGISTERS/COILS state for every test."""
    for var, value in SIM_ENV.items():
        monkeypatch.setenv(var, value)
    spec = importlib.util.spec_from_file_location("h4k_iotlab_simulator", SIM_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeSocket:
    """In-memory stand-in for a connected socket: scripted recv(), captured
    sendall(). No real file descriptor is ever involved."""

    def __init__(
        self,
        chunks: list[bytes] | None = None,
        raise_timeout: bool = False,
        raise_oserror: bool = False,
    ) -> None:
        self._chunks = list(chunks or [])
        self.sent: list[bytes] = []
        self.timeout: float | None = None
        self._raise_timeout = raise_timeout
        self._raise_oserror = raise_oserror

    def settimeout(self, value: float) -> None:
        self.timeout = value

    def recv(self, size: int = 1) -> bytes:
        if self._raise_timeout:
            # socket.timeout is TimeoutError on py3.11+; the simulator catches
            # it by either name.
            raise TimeoutError
        if self._raise_oserror:
            raise OSError
        if not self._chunks:
            return b""
        return self._chunks.pop(0)

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)


def _read_pdu(function: int, start: int, count: int) -> bytes:
    """FC3/FC4/FC1/FC2 request: function + start + count."""
    return bytes([function]) + struct.pack("!HH", start, count)


def _write_pdu(function: int, address: int, value: int) -> bytes:
    """FC5/FC6/FC15/FC16 request: function + address + value/count."""
    return bytes([function]) + struct.pack("!HH", address, value)


def _modbus_frame(pdu: bytes, unit: int = 0, txid: int = 1) -> bytes:
    """MBAP header (txid, protocol, length, unit) + PDU as a client sends."""
    return struct.pack("!HHHB", txid, 0, len(pdu) + 1, unit) + pdu


def _read_registers(response: bytes) -> list[int]:
    """Unpack a function+bytecount+payload register response."""
    count = response[1]
    return [struct.unpack("!H", response[2 + i : 4 + i])[0] for i in range(0, count, 2)]


def _tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Minimal BER TLV walker: tag, value, next offset."""
    tag = data[offset]
    length = data[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    return tag, data[offset : offset + length], offset + length


# ---------------------------------------------------------------------------
# module constants / health / log
# ---------------------------------------------------------------------------
def test_ports_and_bind_come_from_environment(sim) -> None:
    assert sim.BIND == "127.0.0.1"
    assert sim.MQTT_PORT == 18830
    assert sim.MODBUS_PORT == 15020
    assert sim.COAP_PORT == 15683
    assert sim.SSDP_PORT == 19000
    assert sim.BACNET_PORT == 47808
    assert sim.SNMP_PORT == 16100
    assert sim.RTSP_PORT == 15554
    assert sim.HTTP_PORT == 18080


def test_health_reports_state_and_ports(sim) -> None:
    snap = sim.health()
    assert snap["status"] == "ok"
    assert snap["registers"] == sim.REGISTERS
    assert snap["coils"] == sim.COILS
    assert snap["ports"] == {
        "mqtt": sim.MQTT_PORT,
        "modbus": sim.MODBUS_PORT,
        "coap": sim.COAP_PORT,
        "ssdp": sim.SSDP_PORT,
        "bacnet": sim.BACNET_PORT,
        "snmp": sim.SNMP_PORT,
        "rtsp": sim.RTSP_PORT,
        "http": sim.HTTP_PORT,
    }


def test_health_tracks_device_state(sim) -> None:
    before = sim.health()
    assert before["registers"] == [42, 7, 19, 0, 0, 0, 0, 0]
    assert before["coils"] == [1, 0, 1, 0]
    sim.modbus_response(_write_pdu(6, 3, 99))
    sim.modbus_response(_write_pdu(5, 0, 0x0000))
    snap = sim.health()
    assert snap["registers"][3] == 99
    assert snap["coils"][0] == 0


def test_log_prefixes_message(capsys, sim) -> None:
    sim.log("hello")
    assert capsys.readouterr().out == "[iotlab] hello\n"


# ---------------------------------------------------------------------------
# Modbus: state transitions
# ---------------------------------------------------------------------------
def test_modbus_empty_pdu_returns_nothing(sim) -> None:
    assert sim.modbus_response(b"") == b""


def test_register_write_then_read_back(sim) -> None:
    read = sim.modbus_response(_read_pdu(3, 0, 8))
    assert read[:2] == b"\x03\x10"
    assert _read_registers(read) == [42, 7, 19, 0, 0, 0, 0, 0]

    # FC6 write lands in the register file and is visible on the next read.
    write = _write_pdu(6, 3, 0x1234)
    assert sim.modbus_response(write) == write
    assert sim.REGISTERS[3] == 0x1234

    read2 = sim.modbus_response(_read_pdu(4, 3, 1))
    assert read2 == b"\x04\x02" + struct.pack("!H", 0x1234)


def test_coil_write_then_read_transition(sim) -> None:
    # FC5 0xFF00 energises a coil, anything else drops it.
    on = _write_pdu(5, 1, 0xFF00)
    assert sim.modbus_response(on) == on
    assert sim.COILS[1] == 1
    off = _write_pdu(5, 1, 0x0000)
    assert sim.modbus_response(off) == off
    assert sim.COILS[1] == 0


def test_coil_pack_byte_follows_coil_state(sim) -> None:
    # Any coil energised -> packed byte 0b00001101; all dropped -> 0x00.
    assert sim.modbus_response(_read_pdu(1, 0, 8)) == b"\x01\x01\x0d"
    assert sim.modbus_response(_read_pdu(2, 0, 8)) == b"\x02\x01\x0d"
    for address in (0, 2):  # the two initially-energised coils
        sim.modbus_response(_write_pdu(5, address, 0x0000))
    assert sim.COILS == [0, 0, 0, 0]
    assert sim.modbus_response(_read_pdu(1, 0, 8)) == b"\x01\x01\x00"
    sim.modbus_response(_write_pdu(5, 3, 0xFF00))
    assert sim.modbus_response(_read_pdu(1, 0, 8)) == b"\x01\x01\x0d"


def test_write_multiple_is_log_only(sim) -> None:
    # FC15/FC16 echo the request but never touch the register/coil files.
    registers_before = list(sim.REGISTERS)
    coils_before = list(sim.COILS)
    for function in (15, 16):
        pdu = _write_pdu(function, 0, 0xFF00)
        assert sim.modbus_response(pdu) == pdu[:5]
    assert registers_before == sim.REGISTERS
    assert coils_before == sim.COILS


# ---------------------------------------------------------------------------
# Modbus: boundary values
# ---------------------------------------------------------------------------
def test_register_address_wraps(sim) -> None:
    # 10 % 8 == 2 and 65535 % 8 == 7: out-of-range writes fold into the file.
    sim.modbus_response(_write_pdu(6, 10, 0xBEEF))
    assert sim.REGISTERS[2] == 0xBEEF
    sim.modbus_response(_write_pdu(6, 65535, 0x0102))
    assert sim.REGISTERS[7] == 0x0102


def test_coil_address_wraps(sim) -> None:
    sim.modbus_response(_write_pdu(5, 6, 0xFF00))  # 6 % 4 == 2
    assert sim.COILS[2] == 1
    sim.modbus_response(_write_pdu(5, 65535, 0xFF00))  # 65535 % 4 == 3
    assert sim.COILS[3] == 1


def test_read_start_wraps_around_register_file(sim) -> None:
    # start 6, count 4 -> registers 6 and 7, then wrapping to 0 and 1.
    sim.modbus_response(_write_pdu(6, 10, 0xBEEF))  # REGISTERS[2] = 0xBEEF
    read = sim.modbus_response(_read_pdu(3, 6, 4))
    assert _read_registers(read) == [
        sim.REGISTERS[6],
        sim.REGISTERS[7],
        sim.REGISTERS[0],
        sim.REGISTERS[1],
    ]
    # the written register is visible from a window that covers index 2
    window = sim.modbus_response(_read_pdu(3, 0, 4))
    assert _read_registers(window)[2] == 0xBEEF


def test_read_count_is_clamped_to_eight(sim) -> None:
    read = sim.modbus_response(_read_pdu(3, 0, 100))
    assert read[1] == 16  # 8 registers x 2 bytes
    assert len(_read_registers(read)) == 8


def test_read_zero_count_returns_empty_payload(sim) -> None:
    assert sim.modbus_response(_read_pdu(3, 0, 0)) == b"\x03\x00"
    assert sim.modbus_response(_read_pdu(4, 5, 0)) == b"\x04\x00"


def test_read_from_last_register_slot(sim) -> None:
    # start 65535, count 2 -> registers 7 then 0 (wrap).
    read = sim.modbus_response(_read_pdu(3, 65535, 2))
    assert _read_registers(read) == [sim.REGISTERS[7], sim.REGISTERS[0]]


# ---------------------------------------------------------------------------
# Modbus: invalid commands
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("function", [0x00, 0x07, 0x08, 0x2B, 0x7F, 0xFF])
def test_unknown_function_gets_exception_response(sim, function: int) -> None:
    pdu = bytes([function]) + b"\x00\x00\x00\x00"
    assert sim.modbus_response(pdu) == bytes([function | 0x80, 0x01])


@pytest.mark.parametrize(
    "pdu",
    [
        b"\x03\x00\x01",  # read truncated: no count field
        b"\x06\x00",  # write truncated: no address/value
        b"\x05\x00\x00",  # coil write truncated
        b"\x10\x00",  # write-multiple truncated
    ],
)
def test_truncated_pdu_raises_struct_error(sim, pdu: bytes) -> None:
    # The lab simulator assumes well-formed PDUs; short ones blow up loudly.
    with pytest.raises(struct.error):
        sim.modbus_response(pdu)


# ---------------------------------------------------------------------------
# Modbus handler (fake socket, no servers)
# ---------------------------------------------------------------------------
def _run_handler(handler_cls, fake: FakeSocket) -> None:
    handler = handler_cls.__new__(handler_cls)
    handler.request = fake
    handler.handle()


def test_modbus_handler_write_register_echoes_frame(sim) -> None:
    pdu = _write_pdu(6, 3, 0x1234)
    frame = _modbus_frame(pdu)
    fake = FakeSocket([frame[:7], frame[7:], b""])
    _run_handler(sim.ModbusHandler, fake)
    assert fake.sent == [frame]
    assert sim.REGISTERS[3] == 0x1234


def test_modbus_handler_empty_pdu_round_trip(sim) -> None:
    # MBAP length 1 (unit only) -> empty PDU -> response with unit only.
    frame = _modbus_frame(b"")
    fake = FakeSocket([frame[:7], b""])
    _run_handler(sim.ModbusHandler, fake)
    assert fake.sent == [frame]


def test_modbus_handler_timeout_returns(sim) -> None:
    fake = FakeSocket(raise_timeout=True)
    _run_handler(sim.ModbusHandler, fake)
    assert fake.sent == []
    assert fake.timeout == 30


def test_modbus_handler_short_header_returns(sim) -> None:
    fake = FakeSocket([b"\x00\x01\x00"])
    _run_handler(sim.ModbusHandler, fake)
    assert fake.sent == []


# ---------------------------------------------------------------------------
# MQTT: remaining-length decoder boundaries
# ---------------------------------------------------------------------------
def test_mqtt_len_single_byte(sim) -> None:
    assert sim._mqtt_len(FakeSocket([b"\x00"])) == (0, 1)
    assert sim._mqtt_len(FakeSocket([b"\x05"])) == (5, 1)
    assert sim._mqtt_len(FakeSocket([b"\x7f"])) == (127, 1)


def test_mqtt_len_multibyte(sim) -> None:
    assert sim._mqtt_len(FakeSocket([b"\x80", b"\x01"])) == (128, 2)
    assert sim._mqtt_len(FakeSocket([b"\x90", b"\x01"])) == (144, 2)
    assert sim._mqtt_len(FakeSocket([b"\xff", b"\x7f"])) == (16383, 2)


def test_mqtt_len_eof_mid_encoding(sim) -> None:
    # Continuation byte, then the peer closes: zero length, bytes seen.
    assert sim._mqtt_len(FakeSocket([b"\x80"])) == (0, 1)


def test_mqtt_len_overflow_is_rejected(sim) -> None:
    # More than three continuation bytes -> malformed, zero length.
    fake = FakeSocket([b"\x80", b"\x80", b"\x80", b"\x80"])
    assert sim._mqtt_len(fake) == (0, 4)


# ---------------------------------------------------------------------------
# MQTT: client session state machine
# ---------------------------------------------------------------------------
def test_mqtt_client_connect_acknowledged(sim) -> None:
    fake = FakeSocket([b"\x10", b"\x00"])
    sim.mqtt_client(fake)
    assert fake.sent == [b"\x20\x02\x00\x00"]
    assert fake.timeout == 30


def test_mqtt_client_connect_with_body(sim, capsys) -> None:
    fake = FakeSocket([b"\x10", b"\x0a", b"MQTT/3.1.1"])
    sim.mqtt_client(fake)
    assert fake.sent == [b"\x20\x02\x00\x00"]
    assert "mqtt CONNECT accepted" in capsys.readouterr().out


def test_mqtt_client_connect_eof_mid_header_still_acks(sim) -> None:
    # A zero-length read counts as no body, so the CONNACK still goes out
    # before the loop notices the closed connection.
    fake = FakeSocket([b"\x10"])
    sim.mqtt_client(fake)
    assert fake.sent == [b"\x20\x02\x00\x00"]


def test_mqtt_client_subscribe_echoes_packet_id(sim) -> None:
    fake = FakeSocket([b"\x82", b"\x04", b"\x00\x07\x00\x02"])
    sim.mqtt_client(fake)
    assert fake.sent == [b"\x90\x03\x00\x07\x00"]


def test_mqtt_client_subscribe_short_body_uses_default_id(sim) -> None:
    fake = FakeSocket([b"\x82", b"\x01", b"\x09"])
    sim.mqtt_client(fake)
    assert fake.sent == [b"\x90\x03\x00\x01\x00"]


def test_mqtt_client_subscribe_empty_body_crashes(sim) -> None:
    # Characterization: `body` is only bound inside `if length:`, so a
    # zero-length SUBSCRIBE (an invalid command) raises UnboundLocalError
    # instead of replying with the default packet id. Pin the current
    # behaviour; a future fix should update this test.
    fake = FakeSocket([b"\x82", b"\x00"])
    with pytest.raises(UnboundLocalError):
        sim.mqtt_client(fake)


def test_mqtt_client_ping(sim) -> None:
    fake = FakeSocket([b"\xc0", b"\x00"])
    sim.mqtt_client(fake)
    assert fake.sent == [b"\xd0\x00"]


def test_mqtt_client_disconnect_ends_silently(sim) -> None:
    fake = FakeSocket([b"\xe0", b"\x00"])
    sim.mqtt_client(fake)
    assert fake.sent == []


def test_mqtt_client_publish_is_logged_only(sim, capsys) -> None:
    fake = FakeSocket([b"\x30", b"\x03", b"abc"])
    sim.mqtt_client(fake)
    assert fake.sent == []
    assert "mqtt PUBLISH 3 bytes" in capsys.readouterr().out


def test_mqtt_client_publish_multibyte_body(sim, capsys) -> None:
    body = b"payload-" * 16  # exactly 128 bytes -> two-byte length field
    assert len(body) == 128
    fake = FakeSocket([b"\x30", b"\x80", b"\x01", body])
    sim.mqtt_client(fake)
    assert fake.sent == []
    assert "mqtt PUBLISH 128 bytes" in capsys.readouterr().out


def test_mqtt_client_sequence_on_one_connection(sim) -> None:
    fake = FakeSocket([b"\x10", b"\x00", b"\xc0", b"\x00", b"\xe0", b"\x00"])
    sim.mqtt_client(fake)
    assert fake.sent == [b"\x20\x02\x00\x00", b"\xd0\x00"]


def test_mqtt_client_unknown_packet_type_is_ignored(sim) -> None:
    # Type 2 (CONNACK) is not a valid client request: no reply, and the loop
    # keeps going until the peer closes.
    fake = FakeSocket([b"\x20", b"\x00", b"\xe0", b"\x00"])
    sim.mqtt_client(fake)
    assert fake.sent == []


def test_mqtt_client_immediate_eof(sim) -> None:
    fake = FakeSocket([])
    sim.mqtt_client(fake)
    assert fake.sent == []


def test_mqtt_client_timeout_returns(sim) -> None:
    fake = FakeSocket(raise_timeout=True)
    sim.mqtt_client(fake)
    assert fake.sent == []


def test_mqtt_client_stop_event_short_circuits(sim) -> None:
    sim._stop.set()
    fake = FakeSocket([b"\x10", b"\x00"])
    sim.mqtt_client(fake)
    assert fake.sent == []


def test_mqtt_handler_connect_then_disconnect(sim) -> None:
    fake = FakeSocket([b"\x10", b"\x00", b"\xe0", b"\x00"])
    _run_handler(sim.MqttHandler, fake)
    assert fake.sent == [b"\x20\x02\x00\x00"]
    assert fake.timeout == 30


# ---------------------------------------------------------------------------
# CoAP response builder
# ---------------------------------------------------------------------------
def test_coap_empty_request_gets_default_header(sim) -> None:
    assert sim.coap_response(b"") == b"\x60\x45\x00\x01" + COAP_PAYLOAD


def test_coap_two_byte_request(sim) -> None:
    assert sim.coap_response(b"\x40\x01") == b"\x60\x45\x00\x01" + COAP_PAYLOAD


def test_coap_echoes_token_code_and_id(sim) -> None:
    data = bytes([0x42, 0x01, 0x44, 0x77, 0xAA, 0xBB])  # TKL 2
    assert sim.coap_response(data) == b"\x60\x45\x44\x77\xaa\xbb" + COAP_PAYLOAD


def test_coap_token_overrun_is_dropped(sim) -> None:
    # TKL claims five token bytes but only one is present: token must be empty.
    data = bytes([0x45, 0x01, 0x00, 0x01, 0xAA])
    assert sim.coap_response(data) == b"\x60\x45\x00\x01" + COAP_PAYLOAD


# ---------------------------------------------------------------------------
# SSDP / BACnet / SNMP fixtures
# ---------------------------------------------------------------------------
def test_ssdp_response_is_stable_and_announces_the_device(sim) -> None:
    out = sim.ssdp_response(b"M-SEARCH * HTTP/1.1\r\n\r\n")
    assert out == sim.ssdp_response(b"anything else")
    text = out.decode()
    assert text.startswith("HTTP/1.1 200 OK\r\n")
    assert "CACHE-CONTROL: max-age=1800" in text
    assert "ST: upnp:rootdevice" in text
    assert "USN: uuid:h4k-iotlab::upnp:rootdevice" in text
    assert "SERVER: Linux/6.1 UPnP/1.1 h4k-iotlab/1.0" in text
    assert f"LOCATION: http://127.0.0.1:{sim.HTTP_PORT}/device.xml" in text
    assert text.endswith("\r\n\r\n")


def test_bacnet_response_i_am_device_1234(sim) -> None:
    out = sim.bacnet_response(b"who-is")
    assert out == sim.bacnet_response(b"different")
    assert len(out) == 14
    assert out[:8] == b"\x81\x0a\x00\x0c\x01\x00\x10\x00"
    obj = struct.unpack("!I", out[8:12])[0]
    assert obj >> 22 == 8  # object type: device
    assert obj & 0x3FFFFF == 1234  # instance
    assert struct.unpack("!H", out[12:])[0] == 999  # vendor


def test_snmp_response_is_well_formed_ber(sim) -> None:
    out = sim.snmp_response(b"\x30\x00\x02\x04private")
    tag, body, next_offset = _tlv(out, 0)
    assert tag == 0x30  # outer SEQUENCE
    assert next_offset == len(out)

    tag, version, i = _tlv(body, 0)
    assert (tag, version) == (0x02, b"\x01")
    tag, community, i = _tlv(body, i)
    assert (tag, community) == (0x04, b"public")
    tag, pdu, i = _tlv(body, i)
    assert tag == 0xA2  # GetResponse

    tag, request_id, i = _tlv(pdu, 0)
    assert (tag, request_id) == (0x02, b"\x01")
    tag, error_status, i = _tlv(pdu, i)
    assert (tag, error_status) == (0x02, b"\x00")
    tag, error_index, i = _tlv(pdu, i)
    assert (tag, error_index) == (0x02, b"\x00")
    tag, varbinds, _ = _tlv(pdu, i)
    assert tag == 0x30

    tag, varbind, _ = _tlv(varbinds, 0)
    assert tag == 0x30
    tag, oid, i = _tlv(varbind, 0)
    assert tag == 0x06
    assert oid == b"\x2b\x06\x01\x02\x01\x01\x01\x00"  # 1.3.6.1.2.1.1.1.0
    tag, descr, _ = _tlv(varbind, i)
    assert (tag, descr) == (0x04, b"h4k-iotlab simulated PLC")


def test_snmp_response_always_answers_public(sim) -> None:
    # The fixture's community check is a no-op: every request, whatever it
    # carried, is answered with "public".
    for data in (b"", b"private", b"\x30\x2a-public-ish"):
        out = sim.snmp_response(data)
        _, body, _ = _tlv(out, 0)
        _, _version, i = _tlv(body, 0)
        _, community, _ = _tlv(body, i)
        assert community == b"public"


# ---------------------------------------------------------------------------
# BER helpers
# ---------------------------------------------------------------------------
def test_ber_len_boundaries(sim) -> None:
    assert sim._ber_len(0) == b"\x00"
    assert sim._ber_len(0x7F) == b"\x7f"  # last short-form length
    assert sim._ber_len(0x80) == b"\x81\x80"  # first long-form length
    assert sim._ber_len(0xFF) == b"\x81\xff"
    assert sim._ber_len(0x100) == b"\x82\x01\x00"
    assert sim._ber_len(0xFFFF) == b"\x82\xff\xff"


def test_ber_wraps_tag_and_length(sim) -> None:
    assert sim._ber(0x04, b"abc") == b"\x04\x03abc"
    assert sim._ber(0x30, b"") == b"\x30\x00"
    long_value = b"x" * 200
    assert sim._ber(0x04, long_value) == b"\x04\x81\xc8" + long_value


# ---------------------------------------------------------------------------
# RTSP handler (fake socket, no servers)
# ---------------------------------------------------------------------------
def test_rtsp_describe_returns_sdp(sim) -> None:
    request = b"DESCRIBE rtsp://127.0.0.1/live RTSP/1.0\r\nCSeq: 42\r\n\r\n"
    fake = FakeSocket([request])
    _run_handler(sim.RtspHandler, fake)
    out = b"".join(fake.sent).decode("latin-1")
    assert out.startswith("RTSP/1.0 200 OK\r\nCSeq: 42\r\n")
    assert "Content-Type: application/sdp" in out
    body = out.split("\r\n\r\n", 1)[1]
    assert "v=0" in body
    assert "a=rtpmap:96 H264/90000" in body
    declared = int(out.split("Content-Length: ")[1].split("\r\n")[0])
    assert declared == len(body)
    assert fake.timeout == 15


def test_rtsp_options_lists_methods(sim) -> None:
    fake = FakeSocket([b"OPTIONS * RTSP/1.0\r\nCSeq: 7\r\n\r\n"])
    _run_handler(sim.RtspHandler, fake)
    out = b"".join(fake.sent).decode()
    assert "CSeq: 7" in out
    assert "Public: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN" in out


def test_rtsp_empty_request_defaults_to_options(sim) -> None:
    fake = FakeSocket([b""])
    _run_handler(sim.RtspHandler, fake)
    out = b"".join(fake.sent).decode()
    assert out.startswith("RTSP/1.0 200 OK\r\nCSeq: 1\r\n")
    assert "Public:" in out


def test_rtsp_oserror_returns_silently(sim) -> None:
    fake = FakeSocket(raise_oserror=True)
    _run_handler(sim.RtspHandler, fake)
    assert fake.sent == []


# ---------------------------------------------------------------------------
# HTTP handler (fake socket, no servers)
# ---------------------------------------------------------------------------
def test_http_handler_serves_fixed_page(sim) -> None:
    fake = FakeSocket([b"GET /device.xml HTTP/1.1\r\nHost: lab\r\n\r\n"])
    _run_handler(sim.HttpHandler, fake)
    out = b"".join(fake.sent)
    assert out.startswith(b"HTTP/1.1 200 OK\r\n")
    assert b"Server: h4k-iotlab/1.0" in out
    assert b"Content-Type: text/html" in out
    assert b"h4k IoT lab device" in out
    assert b"No credentials here." in out
    head, _, body = out.partition(b"\r\n\r\n")
    length = int(head.split(b"Content-Length: ")[1].split(b"\r\n")[0])
    assert length == len(body)


def test_http_handler_oserror_still_responds(sim) -> None:
    fake = FakeSocket(raise_oserror=True)
    _run_handler(sim.HttpHandler, fake)
    assert len(fake.sent) == 1
    assert fake.sent[0].startswith(b"HTTP/1.1 200 OK")
