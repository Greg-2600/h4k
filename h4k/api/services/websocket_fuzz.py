"""WebSocket frame mutation + replay (Backlog #52).

Offline, stdlib-only frame builder for WebSocket (RFC 6455) targets you own.
The operator supplies a payload; the builder emits a deterministic, bounded
set of protocol-shaped mutations — bit flips, length-boundary frames,
oversized control frames, reserved opcodes/RSV bits, fragmented messages,
invalid UTF-8, lying/truncated length headers, an unmasked client frame and a
large data frame. Every case carries ready-to-send client frames (masked with
a fixed key so identical input always produces identical bytes).

`replay_cases` is explicit and opt-in: it opens one short-lived connection per
case to the operator's URL, performs the RFC 6455 upgrade, sends the frames
and records only response frame metadata (opcode, length, SHA-256) — response
payload bytes are never echoed. It is never automatic and the router keeps it
off in sandbox mode.

Honest limits: this is a frame-level protocol fuzzer, not a full WebSocket
stack. It does not perform permessage-deflate negotiation, does not follow
HTTP redirects, does not validate server certificates beyond Python's default
for `wss://`, and caps payloads, cases and responses. Nothing is read from the
filesystem and nothing is sent unless `replay` is true.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import re
import socket
import ssl
import struct
import time
from typing import Any
from urllib.parse import urlsplit

MAX_PAYLOAD_BYTES = 16_384
MAX_CASES = 64
MAX_REPLAY_CASES = 64
MAX_RESPONSE_BYTES = 8_192
MAX_RESPONSE_FRAMES = 16
MAX_HANDSHAKE_BYTES = 8_192
MAX_HEADERS = 32
MIN_TIMEOUT = 0.1
MAX_TIMEOUT = 10.0

OP_CONTINUATION = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA

MASK_KEY = b"\x37\xfa\x21\x3d"
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_KEY_BYTES = b"h4k-ws-fuzz-0001"
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

MUTATION_KINDS: tuple[str, ...] = (
    "bitflip",
    "boundary",
    "control",
    "fragment",
    "invalid_utf8",
    "length_lie",
    "opcode_confusion",
    "oversize",
    "rsv",
    "truncated",
    "unmasked",
)

LIMITATIONS = (
    "frame-level RFC 6455 mutations only; no permessage-deflate, no redirects, "
    "no custom CA for wss://; response metadata is recorded but payload bytes "
    "are never echoed; replay contacts only the supplied URL"
)


def _xor(data: bytes, key: bytes) -> bytes:
    if not key:
        return data
    return bytes(byte ^ key[index % len(key)] for index, byte in enumerate(data))


def encode_frame(
    payload: bytes,
    *,
    opcode: int = OP_TEXT,
    fin: bool = True,
    mask: bool = True,
    rsv: int = 0,
    length_override: int | None = None,
    mask_key: bytes = MASK_KEY,
) -> bytes:
    """Encode one client frame; `length_override` lies in the header only."""
    if not 0 <= opcode <= 0x0F:
        raise ValueError("opcode must be 0-15")
    if not 0 <= rsv <= 0x07:
        raise ValueError("rsv must be 0-7")
    declared = len(payload) if length_override is None else length_override
    if declared < 0 or declared > 0x7FFF_FFFF_FFFF_FFFF:
        raise ValueError("frame length out of range")
    first = (0x80 if fin else 0x00) | ((rsv & 0x07) << 4) | (opcode & 0x0F)
    mask_bit = 0x80 if mask else 0x00
    if declared < 126:
        header = bytes((first, mask_bit | declared))
    elif declared < 65_536:
        header = bytes((first, mask_bit | 126)) + struct.pack(">H", declared)
    else:
        header = bytes((first, mask_bit | 127)) + struct.pack(">Q", declared)
    if not mask:
        return header + payload
    return header + mask_key + _xor(payload, mask_key)


def parse_frame(data: bytes) -> dict[str, Any]:
    """Parse one (possibly masked) frame; raise ValueError when incomplete."""
    if len(data) < 2:
        raise ValueError("truncated frame header")
    first, second = data[0], data[1]
    fin = bool(first & 0x80)
    rsv = (first >> 4) & 0x07
    opcode = first & 0x0F
    masked = bool(second & 0x80)
    length = second & 0x7F
    offset = 2
    if length == 126:
        if len(data) < offset + 2:
            raise ValueError("truncated 16-bit length")
        length = struct.unpack(">H", data[offset : offset + 2])[0]
        offset += 2
    elif length == 127:
        if len(data) < offset + 8:
            raise ValueError("truncated 64-bit length")
        length = struct.unpack(">Q", data[offset : offset + 8])[0]
        offset += 8
    mask_key = b""
    if masked:
        if len(data) < offset + 4:
            raise ValueError("truncated mask key")
        mask_key = data[offset : offset + 4]
        offset += 4
    end = offset + length
    if len(data) < end:
        raise ValueError("truncated frame payload")
    payload = data[offset:end]
    if masked:
        payload = _xor(payload, mask_key)
    return {
        "fin": fin,
        "rsv": rsv,
        "opcode": opcode,
        "masked": masked,
        "length": length,
        "payload": payload,
        "consumed": end,
    }


def _frame_meta(frame: bytes, note: str) -> dict[str, Any]:
    """Describe a frame without echoing payload bytes."""
    try:
        parsed = parse_frame(frame)
    except ValueError:
        return {
            "frame_b64": base64.b64encode(frame).decode("ascii"),
            "bytes": len(frame),
            "note": note,
            "parse_error": "incomplete or malformed on the wire",
        }
    payload = parsed["payload"]
    return {
        "frame_b64": base64.b64encode(frame).decode("ascii"),
        "bytes": len(frame),
        "fin": parsed["fin"],
        "rsv": parsed["rsv"],
        "opcode": parsed["opcode"],
        "masked": parsed["masked"],
        "declared_length": parsed["length"],
        "payload_bytes": len(payload),
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "note": note,
    }


def _case(
    kind: str, label: str, frames: list[tuple[bytes, str]], why: str
) -> dict[str, Any]:
    metas = [_frame_meta(frame, note) for frame, note in frames]
    raw = b"".join(frame for frame, _ in frames)
    return {
        "id": label,
        "kind": kind,
        "frames": metas,
        "frame_count": len(metas),
        "bytes": len(raw),
        "case_b64": base64.b64encode(raw).decode("ascii"),
        "expectation": why,
    }


def _bitflip(base: bytes) -> list[dict[str, Any]]:
    source = base or b"\x00"
    cases = []
    for bit in range(8):
        mutated = bytes((source[0] ^ (1 << bit),)) + source[1:]
        frame = encode_frame(mutated)
        cases.append(
            _case(
                "bitflip",
                f"bitflip-{bit}",
                [(frame, f"payload bit {bit} flipped")],
                "a server must treat the bytes as ordinary data, not crash or "
                "desynchronise its frame parser",
            )
        )
    return cases


def _boundary(base: bytes) -> list[dict[str, Any]]:
    cases = []
    for size in (0, 125, 126, 127):
        fill = (base or b"A")[:size]
        payload = fill + b"A" * (size - len(fill))
        frame = encode_frame(payload)
        cases.append(
            _case(
                "boundary",
                f"boundary-{size}",
                [(frame, f"{size}-byte payload")],
                "exercises the 7/16-bit length switchover without lying",
            )
        )
    return cases


def _control(base: bytes) -> list[dict[str, Any]]:
    payload = (base or b"")[:200] + b"P" * max(0, 200 - len(base or b""))
    frame = encode_frame(payload, opcode=OP_PING)
    return [
        _case(
            "control",
            "control-ping-oversize",
            [(frame, "ping with a 200-byte payload")],
            "RFC 6455 caps control frames at 125 bytes; a conforming server "
            "closes with 1002 instead of copying the payload",
        )
    ]


def _fragment(base: bytes) -> list[dict[str, Any]]:
    payload = base or b"fragment"
    split = len(payload) // 2
    first = encode_frame(payload[:split], opcode=OP_TEXT, fin=False)
    second = encode_frame(payload[split:], opcode=OP_CONTINUATION, fin=True)
    return [
        _case(
            "fragment",
            "fragment-split",
            [(first, "text frame, FIN=0"), (second, "continuation, FIN=1")],
            "a correct reassembly returns the same message as one frame",
        )
    ]


def _invalid_utf8(base: bytes) -> list[dict[str, Any]]:
    frame = encode_frame((base or b"ok") + b"\xff\xfe")
    return [
        _case(
            "invalid_utf8",
            "invalid-utf8-text",
            [(frame, "invalid UTF-8 inside a text frame")],
            "a text frame must fail UTF-8 validation; a server may close 1007",
        )
    ]


def _length_lie(base: bytes) -> list[dict[str, Any]]:
    frame = encode_frame(base, length_override=len(base) + 16)
    return [
        _case(
            "length_lie",
            "length-lie-plus16",
            [(frame, "header declares 16 bytes more than are sent")],
            "a server must not block forever or read into the next frame",
        )
    ]


def _opcode_confusion(base: bytes) -> list[dict[str, Any]]:
    frame = encode_frame(base or b"reserved", opcode=0x03)
    return [
        _case(
            "opcode_confusion",
            "opcode-reserved-3",
            [(frame, "reserved non-control opcode 0x3")],
            "reserved opcodes must be rejected with 1002, never dispatched",
        )
    ]


def _oversize(base: bytes) -> list[dict[str, Any]]:
    size = min(MAX_PAYLOAD_BYTES, max(len(base), 4_096))
    payload = (base or b"O") + b"O" * (size - len(base or b"O"))
    frame = encode_frame(payload)
    return [
        _case(
            "oversize",
            f"oversize-{size}",
            [(frame, f"{size}-byte data frame")],
            "a large data frame exercises 16-bit length handling and buffers",
        )
    ]


def _rsv(base: bytes) -> list[dict[str, Any]]:
    frame = encode_frame(base or b"rsv", rsv=0x04)
    return [
        _case(
            "rsv",
            "rsv1-without-extension",
            [(frame, "RSV1 set without a negotiated extension")],
            "an unnegotiated RSV bit must be a protocol error (1002)",
        )
    ]


def _truncated(base: bytes) -> list[dict[str, Any]]:
    frame = encode_frame(base or b"truncated")
    return [
        _case(
            "truncated",
            "truncated-payload",
            [(frame[:-1], "last payload byte omitted from the wire")],
            "a short read must be bounded by a timeout, not treated as a frame",
        )
    ]


def _unmasked(base: bytes) -> list[dict[str, Any]]:
    frame = encode_frame(base or b"unmasked", mask=False)
    return [
        _case(
            "unmasked",
            "unmasked-client-frame",
            [(frame, "client frame without the mask bit")],
            "client-to-server frames must be masked; a server must close 1002",
        )
    ]


_BUILDERS = {
    "bitflip": _bitflip,
    "boundary": _boundary,
    "control": _control,
    "fragment": _fragment,
    "invalid_utf8": _invalid_utf8,
    "length_lie": _length_lie,
    "opcode_confusion": _opcode_confusion,
    "oversize": _oversize,
    "rsv": _rsv,
    "truncated": _truncated,
    "unmasked": _unmasked,
}


def build_plan(
    payload: str | bytes = "hello",
    kinds: list[str] | None = None,
    *,
    max_cases: int = 32,
) -> dict[str, Any]:
    """Build a deterministic, bounded frame-mutation plan (no network)."""
    if isinstance(payload, bytes):
        raw = payload
    elif isinstance(payload, str):
        raw = payload.encode("utf-8")
    else:
        raise ValueError("payload must be text or bytes")
    if len(raw) > MAX_PAYLOAD_BYTES:
        raise ValueError(f"payload exceeds {MAX_PAYLOAD_BYTES} bytes")
    if isinstance(max_cases, bool) or not isinstance(max_cases, int):
        raise ValueError("max_cases must be an integer")
    if not 1 <= max_cases <= MAX_CASES:
        raise ValueError(f"max_cases must be 1-{MAX_CASES}")
    selected = list(MUTATION_KINDS) if not kinds else list(dict.fromkeys(kinds))
    unknown = sorted(set(selected) - set(MUTATION_KINDS))
    if unknown:
        raise ValueError("unknown mutation kind(s): " + ", ".join(unknown))
    cases: list[dict[str, Any]] = []
    for kind in selected:
        cases.extend(_BUILDERS[kind](raw))
    omitted = max(0, len(cases) - max_cases)
    cases = cases[:max_cases]
    return {
        "payload_bytes": len(raw),
        "kinds": selected,
        "cases": cases,
        "case_count": len(cases),
        "omitted": omitted,
        "mutations": list(MUTATION_KINDS),
        "limitations": LIMITATIONS,
    }


def sandbox_result() -> dict[str, Any]:
    """Canned sandbox plan — no input parsed, no frames built or sent."""
    return {
        "payload_bytes": 0,
        "kinds": [],
        "cases": [],
        "case_count": 0,
        "omitted": 0,
        "mutations": list(MUTATION_KINDS),
        "sandbox": True,
        "limitations": "sandbox: canned result, no frame built and nothing sent",
    }


def _check_headers(headers: dict[str, str]) -> dict[str, str]:
    if len(headers) > MAX_HEADERS:
        raise ValueError(f"at most {MAX_HEADERS} extra headers")
    clean: dict[str, str] = {}
    for name, value in headers.items():
        if not isinstance(name, str) or not _HEADER_NAME.match(name):
            raise ValueError("invalid header name")
        if not isinstance(value, str) or "\r" in value or "\n" in value:
            raise ValueError("invalid header value")
        clean[name] = value
    return clean


def _url_parts(url: str) -> tuple[str, str, int, str]:
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("invalid WebSocket URL") from exc
    if parsed.scheme not in ("ws", "wss"):
        raise ValueError("WebSocket URL must use ws:// or wss://")
    if not parsed.hostname:
        raise ValueError("WebSocket URL needs a host")
    secure = parsed.scheme == "wss"
    target_port = port or (443 if secure else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    return parsed.hostname, parsed.scheme, target_port, path


def _open_socket(url: str, timeout: float) -> tuple[socket.socket, str, int, str]:
    host, scheme, port, path = _url_parts(url)
    sock = socket.create_connection((host, port), timeout=timeout)
    if scheme == "wss":
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        sock = context.wrap_socket(sock, server_hostname=host)
    return sock, host, port, path


def _read_head(sock: socket.socket) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(1024)
        if not chunk:
            raise ValueError("connection closed during WebSocket handshake")
        data += chunk
        if len(data) > MAX_HANDSHAKE_BYTES:
            raise ValueError("WebSocket handshake response too large")
    head, _, _ = data.partition(b"\r\n\r\n")
    return head


def _handshake(
    sock: socket.socket,
    host: str,
    port: int,
    path: str,
    headers: dict[str, str],
    timeout: float,
) -> None:
    """Perform the RFC 6455 upgrade or raise ValueError."""
    key = base64.b64encode(_KEY_BYTES).decode("ascii")
    default_port = 443 if isinstance(sock, ssl.SSLSocket) else 80
    host_literal = f"[{host}]" if ":" in host else host
    host_header = host_literal if port == default_port else f"{host_literal}:{port}"
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host_header}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
    ]
    reserved = {
        "host",
        "upgrade",
        "connection",
        "sec-websocket-key",
        "sec-websocket-version",
    }
    for name, value in headers.items():
        if name.lower() not in reserved:
            lines.append(f"{name}: {value}")
    sock.settimeout(timeout)
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8"))
    head = _read_head(sock)
    status_line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = status_line.split(" ", 2)
    try:
        status = int(parts[1])
    except (IndexError, ValueError) as exc:
        raise ValueError("invalid WebSocket handshake response") from exc
    if status != 101:
        raise ValueError(f"WebSocket handshake failed (HTTP {status})")
    expected = base64.b64encode(
        hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()
    ).decode("ascii")
    accept = ""
    for line in head.split(b"\r\n")[1:]:
        field_name, _, field_value = line.partition(b":")
        if field_name.strip().lower() == b"sec-websocket-accept":
            accept = field_value.strip().decode("latin-1", "replace")
    if not accept:
        raise ValueError("WebSocket handshake missing Sec-WebSocket-Accept")
    if accept != expected:
        raise ValueError("WebSocket handshake accept mismatch")


def _read_response(
    sock: socket.socket, timeout: float
) -> tuple[list[dict[str, Any]], bool]:
    """Read bounded server frames; return (metadata, closed)."""
    deadline = time.monotonic() + timeout
    data = b""
    closed = False
    while len(data) < MAX_RESPONSE_BYTES and time.monotonic() < deadline:
        sock.settimeout(max(0.01, deadline - time.monotonic()))
        try:
            chunk = sock.recv(4096)
        except TimeoutError:
            break
        if not chunk:
            closed = True
            break
        data += chunk
    frames: list[dict[str, Any]] = []
    offset = 0
    while offset < len(data) and len(frames) < MAX_RESPONSE_FRAMES:
        try:
            parsed = parse_frame(data[offset:])
        except ValueError:
            break
        offset += parsed["consumed"]
        payload = parsed["payload"]
        frames.append(
            {
                "fin": parsed["fin"],
                "opcode": parsed["opcode"],
                "payload_bytes": len(payload),
                "payload_sha256": hashlib.sha256(payload).hexdigest(),
            }
        )
    return frames, closed


def _outcome(frames: list[dict[str, Any]], closed: bool) -> str:
    if any(frame["opcode"] == OP_CLOSE for frame in frames):
        return "closed"
    if frames:
        return "data"
    return "closed_without_frame" if closed else "no_response"


def _replay_case(
    url: str,
    case: dict[str, Any],
    headers: dict[str, str],
    timeout: float,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "id": case.get("id", "?"),
        "kind": case.get("kind", "?"),
        "outcome": "not_sent",
        "sent_frames": 0,
        "response_frames": [],
        "closed": False,
    }
    try:
        sock, host, port, path = _open_socket(url, timeout)
    except (OSError, ValueError) as exc:
        result["outcome"] = "handshake_failed"
        result["error"] = str(exc)
        return result
    try:
        try:
            _handshake(sock, host, port, path, headers, timeout)
        except (OSError, ValueError) as exc:
            result["outcome"] = "handshake_failed"
            result["error"] = str(exc)
            return result
        for frame in case.get("frames", []):
            sock.sendall(base64.b64decode(frame["frame_b64"]))
            result["sent_frames"] += 1
        frames, closed = _read_response(sock, timeout)
        result["response_frames"] = frames
        result["closed"] = closed
        result["outcome"] = _outcome(frames, closed)
    except (OSError, ValueError) as exc:
        result["outcome"] = "error"
        result["error"] = str(exc)
    finally:
        with contextlib.suppress(OSError):
            sock.close()
    return result


def replay_cases(
    url: str,
    cases: list[dict[str, Any]],
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 2.0,
    max_cases: int = 8,
) -> dict[str, Any]:
    """Explicitly replay plan cases at one operator-supplied WebSocket URL."""
    _url_parts(url)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("timeout must be numeric")
    if not MIN_TIMEOUT <= float(timeout) <= MAX_TIMEOUT:
        raise ValueError(f"timeout must be {MIN_TIMEOUT}-{MAX_TIMEOUT} seconds")
    if isinstance(max_cases, bool) or not isinstance(max_cases, int):
        raise ValueError("max_cases must be an integer")
    if not 1 <= max_cases <= MAX_REPLAY_CASES:
        raise ValueError(f"max_cases must be 1-{MAX_REPLAY_CASES}")
    clean = _check_headers(headers or {})
    selected = cases[:max_cases]
    results = [_replay_case(url, case, clean, float(timeout)) for case in selected]
    counts: dict[str, int] = {}
    for row in results:
        counts[row["outcome"]] = counts.get(row["outcome"], 0) + 1
    return {
        "url": url,
        "sent": len(results),
        "omitted": max(0, len(cases) - len(results)),
        "timeout": float(timeout),
        "outcomes": dict(sorted(counts.items())),
        "cases": results,
        "note": "explicit opt-in replay; only the supplied URL was contacted",
    }
