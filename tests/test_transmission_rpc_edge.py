# Deterministic offline edge-case tests for scripts/transmission_rpc.py (#345).
#
# Every network call (urllib.request.urlopen) is mocked; no socket, DNS or
# daemon is ever touched. Covers the session-id 409 handshake (success,
# missing header, retry payload replay), constructor/URL assembly, argument
# parsing and exit codes of main(), malformed/error RPC responses, and
# timeout/URLError propagation. The process-level exit code is exercised
# once through a subprocess with too-few arguments, which never reaches the
# network.
from __future__ import annotations

import base64
import io
import json
import subprocess
import sys
import urllib.error
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "transmission_rpc.py"
sys.path.insert(0, str(SCRIPT.parent))

import transmission_rpc as trpc  # noqa: E402

# Filled in by _install_urlopen on every recorded call; lets a test inspect
# the request that produced (or failed to produce) an outcome.
LAST_REQUEST: dict | None = None


class FakeResponse:
    """Minimal context-managed urlopen response with settable body/headers."""

    def __init__(self, body: bytes = b"", headers: dict | None = None):
        self._body = body
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self) -> bytes:
        return self._body


def _install_urlopen(monkeypatch, script):
    """Patch urlopen with a scripted sequence of responses/exceptions.

    Each element of ``script`` is either a callable taking (req, timeout) or
    an exception instance to raise. Recorded requests land in the returned
    list as dicts with method/url/data/headers/timeout.
    """
    global LAST_REQUEST
    seen: list[dict] = []
    queue = list(script)

    def _fake_urlopen(req, timeout=None):
        global LAST_REQUEST
        entry = queue.pop(0) if queue else pytest.fail("unexpected extra urlopen call")
        record = {
            "method": req.get_method(),
            "url": req.full_url,
            "data": req.data,
            "headers": dict(req.headers),
            "timeout": timeout,
        }
        seen.append(record)
        LAST_REQUEST = record
        if isinstance(entry, Exception):
            raise entry
        return entry(req, timeout)

    monkeypatch.setattr(trpc.urllib.request, "urlopen", _fake_urlopen)
    return seen


def _sent_session_id(record: dict) -> str | None:
    for key, value in record["headers"].items():
        if key.lower() == "x-transmission-session-id":
            return value
    return None


# --------------------------------------------------------------------------
# constructor / URL assembly / basic request shape
# --------------------------------------------------------------------------


def test_constructor_defaults_and_custom(monkeypatch):
    seen = _install_urlopen(monkeypatch, [lambda req, timeout: FakeResponse(b"{}")])
    t = trpc.Transmission("labhost")
    assert t.url == "http://labhost:9091/transmission/rpc"
    assert t.timeout == 20
    assert t.session_id is None

    t2 = trpc.Transmission("labhost", port=1234, path="/rpc", timeout=3)
    t2.rpc("session-get")
    assert seen[-1]["url"] == "http://labhost:1234/rpc"
    assert seen[-1]["timeout"] == 3


def test_rpc_sends_method_and_arguments(monkeypatch):
    body = json.dumps({"result": "success", "arguments": {"k": 1}}).encode()
    seen = _install_urlopen(monkeypatch, [lambda req, timeout: FakeResponse(body)])
    t = trpc.Transmission("h")
    out = t.rpc("session-set", {"alt-speed-enabled": True})
    assert out == {"result": "success", "arguments": {"k": 1}}
    req = seen[0]
    assert req["method"] == "POST"
    assert req["headers"]["Content-type"] == "application/json"
    assert _sent_session_id(req) is None
    assert json.loads(req["data"]) == {
        "method": "session-set",
        "arguments": {"alt-speed-enabled": True},
    }


def test_rpc_defaults_arguments_to_empty_dict(monkeypatch):
    seen = _install_urlopen(
        monkeypatch, [lambda req, timeout: FakeResponse(b'{"result":"success"}')]
    )
    trpc.Transmission("h").rpc("session-get")
    assert json.loads(seen[0]["data"])["arguments"] == {}


# --------------------------------------------------------------------------
# session-id 409 handshake
# --------------------------------------------------------------------------


def test_409_handshake_retries_with_session_id(monkeypatch):
    body = b'{"result":"success","arguments":{"download-dir":"/lab"}}'

    def _first_409(req, timeout):
        raise urllib.error.HTTPError(
            req.full_url,
            409,
            "Conflict",
            {"X-Transmission-Session-Id": "SID-abc"},
            io.BytesIO(),
        )

    seen = _install_urlopen(
        monkeypatch,
        [
            _first_409,
            lambda req, timeout: FakeResponse(
                body, {"X-Transmission-Session-Id": "SID-abc"}
            ),
        ],
    )
    t = trpc.Transmission("h")
    assert t.rpc("session-get")["arguments"]["download-dir"] == "/lab"
    # First attempt had no session id; the retry carried the fresh one.
    assert [_sent_session_id(r) for r in seen] == [None, "SID-abc"]
    assert t.session_id == "SID-abc"
    # The retry replays the identical payload to the identical URL.
    assert seen[0]["data"] == seen[1]["data"]
    assert seen[0]["url"] == seen[1]["url"]


def test_subsequent_calls_reuse_stored_session_id(monkeypatch):
    seen = _install_urlopen(
        monkeypatch,
        [
            lambda req, timeout: FakeResponse(b'{"result":"success"}'),
            lambda req, timeout: FakeResponse(b'{"result":"success"}'),
        ],
    )
    t = trpc.Transmission("h")
    t.session_id = "SID-1"
    t.rpc("session-get")
    assert _sent_session_id(seen[0]) == "SID-1"


def test_409_without_session_id_header_reraises(monkeypatch):
    err = urllib.error.HTTPError("http://h/x", 409, "Conflict", {}, io.BytesIO())
    seen = _install_urlopen(monkeypatch, [err])
    with pytest.raises(urllib.error.HTTPError) as excinfo:
        trpc.Transmission("h").rpc("session-get")
    assert excinfo.value.code == 409
    assert len(seen) == 1  # no retry possible without a session id


def test_http_error_with_session_id_header_retries_too(monkeypatch):
    # Any HTTPError carrying a session-id header triggers the retry, not
    # only 409 (e.g. a proxy that answers 503 after rotating the id).
    calls = []

    def _first_503(req, timeout):
        calls.append(1)
        raise urllib.error.HTTPError(
            req.full_url,
            503,
            "Unavailable",
            {"X-Transmission-Session-Id": "S2"},
            io.BytesIO(),
        )

    seen = _install_urlopen(
        monkeypatch,
        [_first_503, lambda req, timeout: FakeResponse(b'{"result":"success"}')],
    )
    assert trpc.Transmission("h").rpc("session-get") == {"result": "success"}
    assert len(calls) == 1 and len(seen) == 2
    assert _sent_session_id(seen[1]) == "S2"


def test_success_response_may_refresh_session_id(monkeypatch):
    _install_urlopen(
        monkeypatch,
        [
            lambda req, timeout: FakeResponse(
                b'{"result":"success"}', {"X-Transmission-Session-Id": "S9"}
            )
        ],
    )
    t = trpc.Transmission("h")
    t.rpc("session-get")
    assert t.session_id == "S9"


# --------------------------------------------------------------------------
# malformed / error RPC responses
# --------------------------------------------------------------------------


def test_malformed_json_body_raises(monkeypatch):
    _install_urlopen(
        monkeypatch, [lambda req, timeout: FakeResponse(b"<html>not json</html>")]
    )
    with pytest.raises(json.JSONDecodeError):
        trpc.Transmission("h").rpc("session-get")


def test_empty_body_raises(monkeypatch):
    _install_urlopen(monkeypatch, [lambda req, timeout: FakeResponse(b"")])
    with pytest.raises(json.JSONDecodeError):
        trpc.Transmission("h").rpc("session-get")


def test_retry_body_malformed_raises(monkeypatch):
    def _first_409(req, timeout):
        raise urllib.error.HTTPError(
            req.full_url,
            409,
            "Conflict",
            {"X-Transmission-Session-Id": "S"},
            io.BytesIO(),
        )

    _install_urlopen(
        monkeypatch, [_first_409, lambda req, timeout: FakeResponse(b"garbage")]
    )
    with pytest.raises(json.JSONDecodeError):
        trpc.Transmission("h").rpc("session-get")


def test_error_result_passes_through(monkeypatch):
    body = json.dumps({"result": "invalid request"}).encode()
    _install_urlopen(monkeypatch, [lambda req, timeout: FakeResponse(body)])
    # rpc() surfaces the raw result even for an error response.
    assert trpc.Transmission("h").rpc("session-get", None) == {
        "result": "invalid request"
    }


def test_session_get_tolerates_missing_arguments(monkeypatch):
    _install_urlopen(
        monkeypatch, [lambda req, timeout: FakeResponse(b'{"result":"success"}')]
    )
    assert trpc.Transmission("h").session_get() == {}


def test_session_helpers_delegate_to_rpc(monkeypatch):
    calls = []

    def _fake_rpc(self, method, args=None):
        calls.append((method, args))
        return {"result": "success"}

    monkeypatch.setattr(trpc.Transmission, "rpc", _fake_rpc)
    t = trpc.Transmission("h")
    t.session_get()
    t.session_set({"ratio-limit": 2})
    t.torrent_add(metainfo="abc", paused=False)
    assert calls == [
        ("session-get", None),
        ("session-set", {"ratio-limit": 2}),
        ("torrent-add", {"metainfo": "abc", "paused": False}),
    ]


# --------------------------------------------------------------------------
# timeouts / transport errors
# --------------------------------------------------------------------------


def test_timeout_propagates(monkeypatch):
    _install_urlopen(monkeypatch, [TimeoutError("timed out")])
    with pytest.raises(TimeoutError):
        trpc.Transmission("h", timeout=1).rpc("session-get")


def test_url_error_propagates(monkeypatch):
    _install_urlopen(monkeypatch, [urllib.error.URLError("connection refused")])
    with pytest.raises(urllib.error.URLError):
        trpc.Transmission("h").rpc("session-get")


def test_timeout_on_retry_propagates(monkeypatch):
    def _first_409(req, timeout):
        raise urllib.error.HTTPError(
            req.full_url,
            409,
            "Conflict",
            {"X-Transmission-Session-Id": "S"},
            io.BytesIO(),
        )

    _install_urlopen(monkeypatch, [_first_409, TimeoutError("timed out on retry")])
    with pytest.raises(TimeoutError):
        trpc.Transmission("h").rpc("session-get")


# --------------------------------------------------------------------------
# argument parsing + exit codes of main()
# --------------------------------------------------------------------------


def _run_main(monkeypatch, argv, script):
    monkeypatch.setattr(sys, "argv", ["transmission_rpc.py", *argv])
    _install_urlopen(monkeypatch, script)
    return trpc.main()


def test_main_usage_when_too_few_arguments(monkeypatch, capsys):
    # len(sys.argv) < 4 (script + host + command + one more) prints usage.
    assert _run_main(monkeypatch, ["host"], []) == 2
    out = capsys.readouterr().out
    assert "usage:" in out
    assert "session-get | session-set | torrent-add-empty" in out


def test_main_unknown_command_exit_2(monkeypatch, capsys):
    assert _run_main(monkeypatch, ["h", "bogus", "x=1"], []) == 2
    assert "unknown command bogus" in capsys.readouterr().out


def test_main_session_get_prints_arguments(monkeypatch, capsys):
    body = json.dumps({"result": "success", "arguments": {"version": "4.0.4"}}).encode()
    rc = _run_main(
        monkeypatch,
        ["h", "session-get", "unused"],
        [lambda req, timeout: FakeResponse(body)],
    )
    assert rc == 0
    assert json.loads(capsys.readouterr().out) == {"version": "4.0.4"}


def test_main_session_set_parses_key_value_pairs(monkeypatch, capsys):
    rc = _run_main(
        monkeypatch,
        ["h", "session-set", "alt-speed-enabled=true", "peer-limit=40", 'name="lab"'],
        [lambda req, timeout: FakeResponse(b'{"result":"success"}')],
    )
    assert rc == 0
    payload = json.loads(LAST_REQUEST["data"])
    assert payload["method"] == "session-set"
    assert payload["arguments"] == {
        "alt-speed-enabled": True,
        "peer-limit": 40,
        "name": "lab",
    }
    assert json.loads(capsys.readouterr().out) == {"result": "success"}


def test_main_session_set_malformed_value_raises(monkeypatch):
    # A value that is not valid JSON escapes as JSONDecodeError (current
    # documented behavior: the script does not catch parse errors).
    with pytest.raises(json.JSONDecodeError):
        _run_main(monkeypatch, ["h", "session-set", "count=not-json"], [])


def test_main_session_set_value_without_equals_raises(monkeypatch):
    # "flag" partitions to key="flag", val="" and json.loads("") fails.
    with pytest.raises(json.JSONDecodeError):
        _run_main(monkeypatch, ["h", "session-set", "flag"], [])


def test_main_torrent_add_empty_sends_base64_metainfo(monkeypatch, capsys):
    rc = _run_main(
        monkeypatch,
        ["h", "torrent-add-empty", "ignored"],
        [
            lambda req, timeout: FakeResponse(
                b'{"result":"success","arguments":{"torrent-added":{}}}'
            )
        ],
    )
    assert rc == 0
    payload = json.loads(LAST_REQUEST["data"])
    assert payload["method"] == "torrent-add"
    assert payload["arguments"]["paused"] is False
    meta = base64.b64decode(payload["arguments"]["metainfo"])
    assert meta.startswith(b"d") and meta.endswith(b"e")
    assert b"4:name9:h4k-probe" in meta
    assert json.loads(capsys.readouterr().out)["result"] == "success"


def test_empty_torrent_shape():
    raw = trpc.empty_torrent()
    assert b"6:pieces0:" in raw  # zero-length piece string
    assert b"8:announce0:" in raw
    assert b"10:created by3:h4k" in raw


# --------------------------------------------------------------------------
# process-level exit code (offline: too-few arguments never hits the network)
# --------------------------------------------------------------------------


def test_script_exit_code_without_arguments():
    proc = subprocess.run(
        [sys.executable, str(SCRIPT)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 2
    assert "usage:" in proc.stdout
