"""PCAP → seed replay — deterministic fuzz seeds (Backlog #60).

Offline, stdlib-only reading of a captured pcap turns real traffic into
reproducible fuzz seeds. The reader handles the classic pcap global header
(micro/nanosecond, either endianness), Ethernet (with 802.1Q), Linux cooked
(SLL), raw IPv4 and TCP, groups packets into directed flows and reassembles
each flow's payload in sequence order. Retransmits and overlaps are dropped,
gaps are concatenated without padding (the bytes that were observed), and each
identifier is SHA-256 so identical captures always produce identical seeds.

Each flow with payload becomes one seed (base64 + size + SHA-256). Identical
payloads across flows dedupe to one seed, because fuzzing the same bytes twice
proves nothing. An opt-in `replay` sends one seed verbatim over TCP to the
operator's lab target and records a bounded response excerpt; it is never
automatic, never runs in sandbox mode and contacts only the supplied host.

Honest limits: classic pcap only (not pcapng), IPv4/TCP only (no IPv6, UDP,
ICMP or non-first fragments), no 32-bit sequence-wrap reconstruction, no TLS
decryption, and payloads are capped at 1 MiB each. Nothing is uploaded; the
input is pasted base64 and server-side paths are never read.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import logging
import socket
import struct
import time
from typing import Any

logger = logging.getLogger("h4k.pcap_seeds")

MAX_PCAP_BYTES = 5_000_000
MAX_PACKETS = 20_000
MAX_FLOWS = 512
MAX_SEED_BYTES = 1_000_000
MAX_RESPONSE_BYTES = 8192

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113

_MAGICS: dict[int, str] = {
    0xA1B2C3D4: ">",
    0xD4C3B2A1: "<",
    0xA1B23C4D: ">",
    0x4D3CB2A1: "<",
}

_VLAN_TYPES = (0x8100, 0x88A8)


def _ipv4(addr: bytes) -> str:
    return ".".join(str(part) for part in addr)


def _parse_frame(
    frame: bytes, linktype: int
) -> tuple[str, int, str, int, int, bytes] | None:
    """Frame → (src, sport, dst, dport, seq, payload); None when unusable."""
    if linktype == LINKTYPE_ETHERNET:
        if len(frame) < 14:
            return None
        ethertype = struct.unpack(">H", frame[12:14])[0]
        off = 14
        while ethertype in _VLAN_TYPES:
            if len(frame) < off + 4:
                return None
            ethertype = struct.unpack(">H", frame[off + 2 : off + 4])[0]
            off += 4
        if ethertype != 0x0800:
            return None
    elif linktype == LINKTYPE_LINUX_SLL:
        if len(frame) < 16:
            return None
        if struct.unpack(">H", frame[14:16])[0] != 0x0800:
            return None
        off = 16
    elif linktype == LINKTYPE_RAW:
        off = 0
    else:  # pragma: no cover - guarded in parse_pcap
        return None
    return _parse_ipv4(frame, off)


def _parse_ipv4(frame: bytes, off: int) -> tuple[str, int, str, int, int, bytes] | None:
    if len(frame) < off + 20:
        return None
    version_ihl = frame[off]
    ihl = (version_ihl & 0x0F) * 4
    if (version_ihl >> 4) != 4 or ihl < 20 or len(frame) < off + ihl:
        return None
    total_len = struct.unpack(">H", frame[off + 2 : off + 4])[0]
    if total_len and total_len < ihl:
        return None
    flags_frag = struct.unpack(">H", frame[off + 6 : off + 8])[0]
    if flags_frag & 0x1FFF:  # non-first fragment: no TCP header to parse
        return None
    if frame[off + 9] != 6:  # TCP only
        return None
    src = _ipv4(frame[off + 12 : off + 16])
    dst = _ipv4(frame[off + 16 : off + 20])
    base = off + ihl
    if len(frame) < base + 20:
        return None
    sport, dport, seq = struct.unpack(">HHI", frame[base : base + 8])
    data_off = (frame[base + 12] >> 4) * 4
    if data_off < 20 or len(frame) < base + data_off:
        return None
    end = len(frame)
    if total_len:
        end = min(end, off + total_len)
    if end < base + data_off:
        return None
    return (src, sport, dst, dport, seq, frame[base + data_off : end])


def _reassemble(segments: list[tuple[int, bytes]]) -> bytes:
    """Sequence-sorted TCP payload; retransmits/overlaps skipped, gaps joined."""
    if not segments:
        return b""
    ordered = sorted(segments, key=lambda item: item[0])
    base = ordered[0][0]
    out = bytearray()
    end = 0
    for seq, data in ordered:
        if not data:
            continue
        start = seq - base
        if start > MAX_SEED_BYTES * 4:
            continue  # wildly out-of-window segment (or a 32-bit wrap)
        if start >= end:
            out.extend(data)
            end = start + len(data)
        elif start + len(data) > end:
            out.extend(data[end - start :])
            end = start + len(data)
        if len(out) > MAX_SEED_BYTES * 2:
            break
    return bytes(out)


def parse_pcap(raw: bytes) -> dict[str, Any]:
    """Parse a classic pcap into directed TCP flows and deduped seeds."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("pcap must be bytes")
    raw = bytes(raw)
    if len(raw) > MAX_PCAP_BYTES:
        raise ValueError(f"pcap exceeds {MAX_PCAP_BYTES} bytes")
    if len(raw) < 24:
        raise ValueError("too short for a pcap global header")
    magic = struct.unpack(">I", raw[:4])[0]
    endian = _MAGICS.get(magic)
    if endian is None:
        raise ValueError("not a classic pcap (bad magic)")
    linktype = struct.unpack(endian + "I", raw[20:24])[0]
    if linktype not in (LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_LINUX_SLL):
        raise ValueError(f"unsupported pcap link type {linktype}")

    off = 24
    packets = 0
    skipped = 0
    truncated_packets = 0
    truncated = False
    flows: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    while off + 16 <= len(raw):
        if packets >= MAX_PACKETS:
            truncated = True
            break
        _, _, caplen, wirelen = struct.unpack(endian + "IIII", raw[off : off + 16])
        off += 16
        if caplen > len(raw) - off:
            raise ValueError("truncated packet record")
        frame = raw[off : off + caplen]
        off += caplen
        packets += 1
        if wirelen > caplen:
            truncated_packets += 1
        parsed = _parse_frame(frame, linktype)
        if parsed is None:
            skipped += 1
            continue
        src, sport, dst, dport, seq, payload = parsed
        key = f"tcp:{src}:{sport}->{dst}:{dport}"
        flow = flows.get(key)
        if flow is None:
            if len(flows) >= MAX_FLOWS:
                skipped += 1
                continue
            flow = {
                "key": key,
                "proto": "tcp",
                "src": src,
                "sport": sport,
                "dst": dst,
                "dport": dport,
                "packets": 0,
                "segments": [],
            }
            flows[key] = flow
            order.append(key)
        flow["segments"].append((seq, payload))
        flow["packets"] += 1

    out_flows: list[dict[str, Any]] = []
    seeds: list[dict[str, Any]] = []
    seen: set[str] = set()
    duplicates = 0
    for key in order:
        flow = flows[key]
        payload = _reassemble(flow["segments"])
        clipped = len(payload) > MAX_SEED_BYTES
        if clipped:
            payload = payload[:MAX_SEED_BYTES]
        sha = hashlib.sha256(payload).hexdigest() if payload else ""
        out_flows.append(
            {
                "key": key,
                "proto": "tcp",
                "src": flow["src"],
                "sport": flow["sport"],
                "dst": flow["dst"],
                "dport": flow["dport"],
                "packets": flow["packets"],
                "segments": len(flow["segments"]),
                "bytes": len(payload),
                "sha256": sha,
                "truncated": clipped,
            }
        )
        if not payload:
            continue
        if sha in seen:
            duplicates += 1
            continue
        seen.add(sha)
        seeds.append(
            {
                "flow": key,
                "sha256": sha,
                "size": len(payload),
                "seed_b64": base64.b64encode(payload).decode(),
            }
        )

    return {
        "packets": packets,
        "skipped": skipped,
        "truncated_packets": truncated_packets,
        "truncated": truncated,
        "flows": out_flows,
        "flow_count": len(out_flows),
        "seeds": seeds,
        "seed_count": len(seeds),
        "duplicates": duplicates,
        "replay": None,
        "sandbox": False,
        "limitations": (
            "classic pcap only (no pcapng); IPv4/TCP only (no IPv6/UDP/ICMP); "
            "non-first fragments skipped; 32-bit sequence wrap not reconstructed; "
            f"payloads capped at {MAX_SEED_BYTES} bytes"
        ),
    }


def load_source(text: str) -> bytes:
    """Decode pasted base64 (whitespace and an optional `base64:` tolerated)."""
    value = (text or "").strip()
    if value.startswith("base64:"):
        value = value[len("base64:") :]
    value = "".join(value.split())
    if not value:
        raise ValueError("pcap required (paste base64)")
    try:
        data = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"not valid base64: {exc}") from exc
    return data


def replay_flow(
    host: str, port: int, payload: bytes, timeout: float = 8.0
) -> dict[str, Any]:
    """Send one seed verbatim over TCP; return a bounded response excerpt."""
    host = (host or "").strip()
    if not host:
        raise ValueError("replay host required")
    try:
        port_num = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError("replay port must be an integer") from exc
    if not 1 <= port_num <= 65535:
        raise ValueError("replay port must be 1-65535")
    if not payload:
        raise ValueError("empty payload replays nothing")
    timeout = min(max(float(timeout), 0.5), 30.0)
    started = time.time()
    try:
        sock = socket.create_connection((host, port_num), timeout=timeout)
    except OSError as exc:
        return {
            "connected": False,
            "sent": 0,
            "received": 0,
            "response": "",
            "error": str(exc)[:160],
            "elapsed": round(time.time() - started, 2),
        }
    chunks: list[bytes] = []
    error = ""
    try:
        sock.settimeout(timeout)
        sock.sendall(payload)
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_WR)
        received = 0
        while received < MAX_RESPONSE_BYTES:
            chunk = sock.recv(8192)
            if not chunk:
                break
            chunks.append(chunk)
            received += len(chunk)
    except OSError as exc:
        error = str(exc)[:160]
    finally:
        sock.close()
    body = b"".join(chunks)
    return {
        "connected": True,
        "sent": len(payload),
        "received": len(body),
        "response": body[:512].decode("utf-8", errors="replace"),
        "error": error,
        "elapsed": round(time.time() - started, 2),
    }


def sandbox_result() -> dict[str, Any]:
    """Canned parse + replay result; nothing is parsed or sent."""
    payload = b"GET / HTTP/1.0\r\n\r\n"
    seed = base64.b64encode(payload).decode()
    key = "tcp:10.0.0.9:43210->10.0.0.5:80"
    return {
        "packets": 5,
        "skipped": 2,
        "truncated_packets": 0,
        "truncated": False,
        "flows": [
            {
                "key": key,
                "proto": "tcp",
                "src": "10.0.0.9",
                "sport": 43210,
                "dst": "10.0.0.5",
                "dport": 80,
                "packets": 3,
                "segments": 3,
                "bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "truncated": False,
            }
        ],
        "flow_count": 1,
        "seeds": [
            {
                "flow": key,
                "sha256": hashlib.sha256(payload).hexdigest(),
                "size": len(payload),
                "seed_b64": seed,
            }
        ],
        "seed_count": 1,
        "duplicates": 0,
        "replay": {
            "connected": True,
            "sent": len(payload),
            "received": 24,
            "response": "HTTP/1.0 200 OK (sandbox)",
            "error": "",
            "elapsed": 0.02,
        },
        "sandbox": True,
        "limitations": "sandbox: canned result, no pcap parsed and nothing sent",
    }
