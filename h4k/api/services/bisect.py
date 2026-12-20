"""Crash bisection — halve an input to its minimal trigger (Backlog #59).

This is generic delta-debugging (Zeller's ddmin), not the libFuzzer
``-minimize_crash=1`` wrapper in :mod:`services.fuzzer`. That wrapper needs a
local instrumented binary; this one works on any pasted input and a signal:

* ``marker`` — fully offline. The input is halved to the smallest substring
  that still contains the operator's marker (a token from a crash log, a
  sanitizer frame, a magic value). Nothing is requested.
* ``http`` — replays shrunken candidates at the operator's own URL and keeps
  the smallest input that still trips the signal (status >= ``status_ge`` or a
  response marker). Only that URL is ever contacted, with a bounded timeout
  and a bounded number of rounds.

Both modes are bounded, deterministic and auditable: every candidate is
recorded in a trace (round, size, kept) so the reduction is explainable rather
than magic. Sandbox mode returns a canned result and touches nothing.
"""

from __future__ import annotations

import base64
import logging
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

logger = logging.getLogger("h4k.bisect")

MAX_INPUT_BYTES = 1_000_000
MAX_ROUNDS = 64
TRACE_LIMIT = 32
MAX_RESPONSE_BYTES = 8192
DEFAULT_TIMEOUT = 2.0
MAX_TIMEOUT = 30.0


def ddmin(
    data: bytes,
    interesting: Callable[[bytes], bool],
    max_rounds: int = MAX_ROUNDS,
) -> dict[str, Any]:
    """Shrink ``data`` to a 1-minimal input that still satisfies ``interesting``.

    ``interesting`` is called once per candidate; each call counts as a round.
    The loop stops at ``max_rounds`` (clamped to 1..256), so an adversarial or
    expensive predicate can never run unbounded. Raises ``ValueError`` when
    there is nothing to halve or the original input is not interesting.
    """
    if not data:
        raise ValueError("input required (nothing to halve)")
    if not interesting(data):
        raise ValueError("original input is not interesting — check the signal")
    limit = max(1, min(int(max_rounds or MAX_ROUNDS), 256))
    current = data
    granularity = 2
    rounds = 0
    trace: list[dict[str, Any]] = []
    while len(current) >= 2 and rounds < limit:
        chunk = max(1, (len(current) + granularity - 1) // granularity)
        reduced = False
        for start in range(0, len(current), chunk):
            candidate = current[:start] + current[start + chunk :]
            rounds += 1
            try:
                kept = bool(interesting(candidate))
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("bisect predicate failed: %s", exc)
                kept = False
            trace.append({"round": rounds, "size": len(candidate), "kept": kept})
            if kept:
                current = candidate
                granularity = max(2, granularity - 1)
                reduced = True
                break
            if rounds >= limit:
                break
        if not reduced:
            if granularity >= len(current):
                break
            granularity = min(len(current), granularity * 2)
    return {
        "minimal": current,
        "original_size": len(data),
        "minimal_size": len(current),
        "reduced": len(current) < len(data),
        "rounds": rounds,
        "trace": trace[-TRACE_LIMIT:],
    }


def marker_probe(marker: bytes) -> Callable[[bytes], bool]:
    """An offline predicate: the candidate still contains ``marker``."""
    if not marker:
        raise ValueError("marker required for offline bisection")

    def _interesting(candidate: bytes) -> bool:
        return marker in candidate

    return _interesting


def _http_sender(
    url: str,
    method: str,
    timeout: float,
) -> Callable[[bytes], dict[str, Any]]:
    """Build a bounded sender for the operator-supplied URL only."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("url must be an http(s) URL")

    def _send(data: bytes) -> dict[str, Any]:
        req = urllib.request.Request(
            url,
            data=data if method.upper() != "GET" else None,
            headers={
                "User-Agent": "h4k-bisect",
                "Content-Type": "application/octet-stream",
            },
            method=method.upper(),
        )
        try:
            with urllib.request.urlopen(  # nosec B310 - operator-supplied lab target
                req, timeout=timeout
            ) as resp:
                body = resp.read(MAX_RESPONSE_BYTES).decode("utf-8", errors="replace")
                return {"status": resp.status, "body": body, "error": ""}
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(MAX_RESPONSE_BYTES).decode("utf-8", errors="replace")
            except Exception:  # pragma: no cover - defensive
                body = ""
            return {"status": exc.code, "body": body, "error": ""}
        except Exception as exc:
            return {"status": None, "body": "", "error": str(exc)[:160]}

    return _send


def http_probe(
    url: str,
    method: str = "POST",
    status_ge: int = 500,
    marker: str = "",
    timeout: float = DEFAULT_TIMEOUT,
) -> Callable[[bytes], bool]:
    """An opt-in predicate that replays candidates at ``url`` only."""
    send = _http_sender(url, method, max(0.1, min(float(timeout), MAX_TIMEOUT)))
    needle = marker.encode("utf-8") if marker else b""

    def _interesting(candidate: bytes) -> bool:
        result = send(candidate)
        if result["status"] is None:
            return False
        if result["status"] >= status_ge:
            return True
        return bool(needle and needle in result["body"].encode("utf-8", "replace"))

    return _interesting


def bisect_input(
    data: bytes,
    marker: str = "",
    url: str = "",
    method: str = "POST",
    status_ge: int = 500,
    max_rounds: int = MAX_ROUNDS,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Halve ``data`` to the smallest input that still shows the signal."""
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError(f"input too large (max {MAX_INPUT_BYTES} bytes)")
    if url:
        probe = http_probe(
            url,
            method=method,
            status_ge=max(100, min(int(status_ge), 599)),
            marker=marker,
            timeout=timeout,
        )
        mode = "http"
    else:
        probe = marker_probe(marker.encode("utf-8"))
        mode = "marker"
    result = ddmin(data, probe, max_rounds=max_rounds)
    minimal: bytes = result["minimal"]
    return {
        "mode": mode,
        "minimal": minimal.decode("latin1"),
        "minimal_b64": base64.b64encode(minimal).decode("ascii"),
        "original_size": result["original_size"],
        "minimal_size": result["minimal_size"],
        "reduced": result["reduced"],
        "rounds": result["rounds"],
        "trace": result["trace"],
        "note": (
            "replayed shrunken candidates at the supplied URL only"
            if mode == "http"
            else "offline: kept the smallest substring containing the marker"
        ),
    }


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned bisection for sandbox mode and CI."""
    return {
        "mode": "marker",
        "minimal": "TRIGGER",
        "minimal_b64": base64.b64encode(b"TRIGGER").decode("ascii"),
        "original_size": 64,
        "minimal_size": 7,
        "reduced": True,
        "rounds": 4,
        "trace": [
            {"round": 1, "size": 32, "kept": True},
            {"round": 2, "size": 16, "kept": True},
            {"round": 3, "size": 8, "kept": True},
            {"round": 4, "size": 7, "kept": True},
        ],
        "note": "sandbox: canned bisection, no input was replayed",
    }
