"""Offline edge-case tests for h4k/scripts/opencode_relay.py.

The relay is a single-file stdlib HTTP shim: it flattens an OpenAI-style
chat-completions request into one prompt and shells out to the host's
``opencode`` CLI. These tests drive the real ``BaseHTTPRequestHandler``
machinery over a fake in-memory socket, so nothing binds a port, spawns a
child process or touches the network:

* ``subprocess`` is replaced per test with a recorder that replays a canned
  result (or raises a canned exception);
* the ``__main__`` server wiring is exercised through a fake ``http.server``
  module injected via ``runpy``, so ``serve_forever`` never runs;
* environment parsing is covered by re-executing the script in a fresh
  module namespace with controlled ``OPENCODE_*`` variables.

Covered here: missing/invalid environment variables, request-line and
payload parsing edge cases (malformed JSON, missing/invalid Content-Length,
non-list messages, prompt fallback, system-role flattening), response
shaping (stdout/stderr/returncode combinations, empty output), subprocess
failures (missing binary, generic errors, timeouts), the 500 error envelope,
the GET health reply, unsupported methods and startup wiring.
"""

from __future__ import annotations

import http.server as real_http_server
import importlib.util
import io
import json
import os
import runpy
import subprocess
import sys
import types
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "h4k" / "scripts"
RELAY_PATH = SCRIPTS_DIR / "opencode_relay.py"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

# The relay reads OPENCODE_* at import time; clear them so the shared module
# import below is deterministic regardless of the ambient environment.
for _key in (
    "OPENCODE_BIN",
    "OPENCODE_MODEL",
    "OPENCODE_RELAY_PORT",
    "OPENCODE_TIMEOUT",
):
    os.environ.pop(_key, None)

import opencode_relay as relay  # noqa: E402

ENV_KEYS = ("OPENCODE_BIN", "OPENCODE_MODEL", "OPENCODE_RELAY_PORT", "OPENCODE_TIMEOUT")


class _RecordingConnection:
    """Fake socket for BaseHTTPRequestHandler: serves one canned request.

    ``makefile('rb', ...)`` hands out the canned request stream. The
    handler's ``wbufsize`` is 0, so response bytes go through
    ``socketserver._SocketWriter`` -> ``sendall``, which records everything.
    """

    def __init__(self, raw_request: bytes) -> None:
        self._rfile = io.BytesIO(raw_request)
        self.written = bytearray()

    def makefile(self, mode: str, bufsize: int = -1) -> io.BytesIO:
        if "r" not in mode:
            raise AssertionError(
                "writable stream request (wbufsize == 0 routes writes via sendall)"
            )
        return self._rfile

    def sendall(self, data: bytes) -> None:
        self.written.extend(data)

    def close(self) -> None:
        pass

    def settimeout(self, timeout: float) -> None:
        pass


class _Response:
    """Parsed HTTP response captured from the fake socket."""

    def __init__(self, status: int, headers: dict[str, str], raw_body: bytes) -> None:
        self.status = status
        self.headers = headers
        self.raw_body = raw_body
        try:
            self.json = json.loads(raw_body)
        except ValueError:
            self.json = None


def _parse_response(raw: bytes) -> _Response:
    head, _, payload = raw.partition(b"\r\n\r\n")
    status_line, _, header_block = head.partition(b"\r\n")
    status = int(status_line.split(b" ", 2)[1])
    headers: dict[str, str] = {}
    for line in header_block.split(b"\r\n"):
        if not line:
            continue
        key, _, value = line.partition(b":")
        headers[key.decode("latin-1").strip().lower()] = value.decode("latin-1").strip()
    return _Response(status, headers, payload)


def _raw_request(
    method: str,
    path: str = "/v1/chat/completions",
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    protocol: str = "HTTP/1.0",
) -> bytes:
    hdrs = {"Host": "relay.test"}
    if headers:
        hdrs.update(headers)
    if method == "POST" and "Content-Length" not in hdrs:
        hdrs["Content-Length"] = str(len(body))
    lines = [f"{method} {path} {protocol}"]
    lines.extend(f"{key}: {value}" for key, value in hdrs.items())
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def _run(
    relay_module,
    method: str,
    *,
    path: str = "/v1/chat/completions",
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    raw_request: bytes | None = None,
) -> _Response:
    if raw_request is None:
        raw_request = _raw_request(method, path, body=body, headers=headers)
    conn = _RecordingConnection(raw_request)
    relay_module.Handler(conn, ("127.0.0.1", 41234), None)
    return _parse_response(bytes(conn.written))


class FakeSubprocess:
    """Stand-in for the relay's ``subprocess`` module.

    Records every ``run`` invocation and replays a canned result (or raises
    a canned exception), so no child process is ever spawned.
    """

    def __init__(self, stdout="hi there\n", stderr="", returncode=0, exc=None):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode
        self.exc = exc
        self.calls: list[tuple[list[str], dict]] = []

    def run(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        if self.exc is not None:
            raise self.exc
        return types.SimpleNamespace(
            stdout=self.stdout, stderr=self.stderr, returncode=self.returncode
        )


@pytest.fixture
def relay_mod(monkeypatch):
    """The shared relay module pinned to neutral, deterministic defaults."""
    monkeypatch.setattr(relay, "OPENCODE_BIN", "opencode")
    monkeypatch.setattr(relay, "DEFAULT_MODEL", "")
    monkeypatch.setattr(relay, "PORT", 3777)
    monkeypatch.setattr(relay, "TIMEOUT", 300)
    return relay


@pytest.fixture
def patch_run(monkeypatch):
    """Install a FakeSubprocess into the given relay module."""

    def _patch(module, **kwargs):
        fake = FakeSubprocess(**kwargs)
        monkeypatch.setattr(module, "subprocess", fake)
        return fake

    return _patch


def _load_fresh_relay(monkeypatch, env: dict[str, str]):
    """Execute the relay script in a fresh module namespace with ``env`` set."""
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    spec = importlib.util.spec_from_file_location("opencode_relay_envtest", RELAY_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run_main(monkeypatch, env: dict[str, str]):
    """Run the script's __main__ block against a fake http.server module."""
    started: list[tuple] = []

    class FakeServer:
        def __init__(self, address, handler):
            started.append(("bind", address, handler))

        def serve_forever(self):
            started.append(("serve",))

    fake_module = types.ModuleType("http.server")
    fake_module.BaseHTTPRequestHandler = real_http_server.BaseHTTPRequestHandler
    fake_module.ThreadingHTTPServer = FakeServer
    monkeypatch.setitem(sys.modules, "http.server", fake_module)
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    runpy.run_path(str(RELAY_PATH), run_name="__main__")
    return started


# ── _flatten: prompt folding ─────────────────────────────────────────────────


def test_flatten_empty_message_list_is_empty_prompt():
    assert relay._flatten([]) == ""


def test_flatten_system_role_becomes_labelled_instructions():
    assert relay._flatten([{"role": "system", "content": "be brief"}]) == (
        "[Instructions]\nbe brief"
    )


def test_flatten_joins_messages_with_blank_lines():
    messages = [
        {"role": "system", "content": "rules"},
        {"role": "user", "content": "hi"},
        {"role": "user", "content": "again"},
    ]
    assert relay._flatten(messages) == "[Instructions]\nrules\n\nhi\n\nagain"


def test_flatten_missing_role_defaults_to_user():
    assert relay._flatten([{"content": "no role here"}]) == "no role here"


def test_flatten_drops_empty_and_missing_content_parts():
    messages = [
        {"role": "user", "content": "keep"},
        {"role": "user"},
        {"role": "user", "content": ""},
    ]
    assert relay._flatten(messages) == "keep"


def test_flatten_system_empty_content_still_emits_label():
    # The [Instructions] label is emitted even for empty system content; only
    # user-side empty parts are dropped by the join filter.
    assert relay._flatten([{"role": "system", "content": ""}]) == "[Instructions]\n"


def test_flatten_coerces_non_string_content():
    assert relay._flatten([{"role": "user", "content": 42}]) == "42"


def test_flatten_unknown_role_passes_content_through():
    assert relay._flatten([{"role": "tool", "content": "tool output"}]) == "tool output"


def test_flatten_only_empty_parts_yields_empty_prompt():
    assert relay._flatten([{"role": "user", "content": ""}]) == ""


# ── environment parsing at import time ───────────────────────────────────────


def test_env_defaults_when_opencode_vars_are_unset(monkeypatch):
    module = _load_fresh_relay(monkeypatch, {})
    assert module.OPENCODE_BIN == "opencode"
    assert module.DEFAULT_MODEL == ""
    assert module.PORT == 3777
    assert module.TIMEOUT == 300


def test_env_overrides_are_applied(monkeypatch):
    module = _load_fresh_relay(
        monkeypatch,
        {
            "OPENCODE_BIN": "/usr/local/bin/opencode",
            "OPENCODE_MODEL": "opencode/beam-free",
            "OPENCODE_RELAY_PORT": "3901",
            "OPENCODE_TIMEOUT": "45",
        },
    )
    assert module.OPENCODE_BIN == "/usr/local/bin/opencode"
    assert module.DEFAULT_MODEL == "opencode/beam-free"
    assert module.PORT == 3901
    assert module.TIMEOUT == 45


def test_empty_model_env_behaves_like_unset(monkeypatch):
    module = _load_fresh_relay(monkeypatch, {"OPENCODE_MODEL": ""})
    assert module.DEFAULT_MODEL == ""


def test_invalid_relay_port_env_raises_at_import(monkeypatch):
    with pytest.raises(ValueError):
        _load_fresh_relay(monkeypatch, {"OPENCODE_RELAY_PORT": "not-a-port"})


def test_invalid_timeout_env_raises_at_import(monkeypatch):
    with pytest.raises(ValueError):
        _load_fresh_relay(monkeypatch, {"OPENCODE_TIMEOUT": "soon"})


# ── GET health probe ─────────────────────────────────────────────────────────


def test_get_health_returns_ok_json(relay_mod, patch_run):
    fake = patch_run(relay_mod)
    resp = _run(relay_mod, "GET")
    assert resp.status == 200
    assert resp.headers["content-type"] == "application/json"
    assert int(resp.headers["content-length"]) == len(resp.raw_body)
    assert resp.json == {"status": "ok", "relay": "opencode"}
    assert fake.calls == []  # the health probe never shells out


# ── POST: argv shaping and response envelope ─────────────────────────────────


def test_post_chat_completions_runs_opencode_with_flattened_prompt(
    relay_mod, patch_run
):
    fake = patch_run(relay_mod)
    body = json.dumps(
        {
            "model": "opencode/beam-free",
            "messages": [
                {"role": "system", "content": "You are terse."},
                {"role": "user", "content": "hello"},
            ],
        }
    ).encode()
    resp = _run(relay_mod, "POST", body=body)

    assert resp.status == 200
    assert resp.headers["content-type"] == "application/json"
    assert len(fake.calls) == 1
    argv, kwargs = fake.calls[0]
    assert argv == [
        "opencode",
        "run",
        "--model",
        "opencode/beam-free",
        "[Instructions]\nYou are terse.\n\nhello",
    ]
    assert kwargs == {
        "capture_output": True,
        "text": True,
        "timeout": 300,
        "check": False,
    }
    assert resp.json == {
        "choices": [{"message": {"role": "assistant", "content": "hi there"}}],
        "model": "opencode/beam-free",
    }


def test_post_without_model_omits_flag_and_labels_default(relay_mod, patch_run):
    fake = patch_run(relay_mod)
    body = json.dumps({"messages": [{"role": "user", "content": "ping"}]}).encode()
    resp = _run(relay_mod, "POST", body=body)
    argv, _ = fake.calls[0]
    assert argv == ["opencode", "run", "ping"]
    assert resp.json["model"] == "opencode-default"


def test_post_env_model_default_used_when_request_omits_model(
    relay_mod, monkeypatch, patch_run
):
    monkeypatch.setattr(relay_mod, "DEFAULT_MODEL", "opencode/beam-free")
    fake = patch_run(relay_mod)
    body = json.dumps({"messages": [{"role": "user", "content": "ping"}]}).encode()
    resp = _run(relay_mod, "POST", body=body)
    argv, _ = fake.calls[0]
    assert argv == ["opencode", "run", "--model", "opencode/beam-free", "ping"]
    assert resp.json["model"] == "opencode/beam-free"


def test_post_request_model_overrides_env_default(relay_mod, monkeypatch, patch_run):
    monkeypatch.setattr(relay_mod, "DEFAULT_MODEL", "env-model")
    fake = patch_run(relay_mod)
    body = json.dumps({"model": "req-model", "messages": [{"content": "x"}]}).encode()
    _run(relay_mod, "POST", body=body)
    argv, _ = fake.calls[0]
    assert "--model" in argv
    assert argv[argv.index("--model") + 1] == "req-model"


def test_post_uses_configured_binary(relay_mod, monkeypatch, patch_run):
    monkeypatch.setattr(relay_mod, "OPENCODE_BIN", "/opt/opencode")
    fake = patch_run(relay_mod)
    _run(relay_mod, "POST", body=json.dumps({"prompt": "x"}).encode())
    assert fake.calls[0][0][0] == "/opt/opencode"


def test_post_passes_configured_timeout(relay_mod, monkeypatch, patch_run):
    monkeypatch.setattr(relay_mod, "TIMEOUT", 42)
    fake = patch_run(relay_mod)
    _run(relay_mod, "POST", body=json.dumps({"prompt": "x"}).encode())
    assert fake.calls[0][1]["timeout"] == 42


# ── POST: body/payload fallbacks ─────────────────────────────────────────────


def test_post_prompt_fallback_when_messages_missing(relay_mod, patch_run):
    fake = patch_run(relay_mod)
    body = json.dumps({"prompt": "raw prompt"}).encode()
    _run(relay_mod, "POST", body=body)
    assert fake.calls[0][0][-1] == "raw prompt"


def test_post_prompt_fallback_when_messages_null_or_empty(relay_mod, patch_run):
    fake = patch_run(relay_mod, stdout="ok")
    _run(
        relay_mod, "POST", body=json.dumps({"messages": None, "prompt": "p1"}).encode()
    )
    _run(relay_mod, "POST", body=json.dumps({"messages": [], "prompt": "p2"}).encode())
    assert [call[0][-1] for call in fake.calls] == ["p1", "p2"]


def test_post_empty_body_runs_with_empty_prompt(relay_mod, patch_run):
    fake = patch_run(relay_mod)
    resp = _run(relay_mod, "POST", body=b"")
    assert resp.status == 200
    assert fake.calls[0][0] == ["opencode", "run", ""]


def test_post_missing_content_length_reads_no_body(relay_mod, patch_run):
    fake = patch_run(relay_mod)
    raw = b"POST /v1/chat/completions HTTP/1.0\r\n" b"Host: relay.test\r\n" b"\r\n"
    resp = _run(relay_mod, "POST", raw_request=raw)
    assert resp.status == 200
    assert fake.calls[0][0] == ["opencode", "run", ""]


# ── POST: malformed requests answer a 500 error envelope ────────────────────


def test_post_malformed_json_returns_500_error_envelope(relay_mod, patch_run):
    fake = patch_run(relay_mod)
    resp = _run(relay_mod, "POST", body=b"{not json")
    assert resp.status == 500
    assert isinstance(resp.json, dict)
    assert isinstance(resp.json.get("error"), str)
    assert fake.calls == []  # never reached the subprocess


def test_post_non_object_json_body_returns_500(relay_mod, patch_run):
    fake = patch_run(relay_mod)
    resp = _run(relay_mod, "POST", body=b"[1, 2, 3]")
    assert resp.status == 500
    assert isinstance(resp.json.get("error"), str)
    assert fake.calls == []


def test_post_messages_wrong_type_returns_500(relay_mod, patch_run):
    fake = patch_run(relay_mod)
    resp = _run(relay_mod, "POST", body=json.dumps({"messages": "not-a-list"}).encode())
    assert resp.status == 500
    assert isinstance(resp.json.get("error"), str)
    assert fake.calls == []


def test_post_invalid_content_length_returns_500(relay_mod, patch_run):
    fake = patch_run(relay_mod)
    resp = _run(relay_mod, "POST", body=b"{}", headers={"Content-Length": "abc"})
    assert resp.status == 500
    assert isinstance(resp.json.get("error"), str)
    assert fake.calls == []


# ── POST: subprocess failure handling ────────────────────────────────────────


def test_post_missing_binary_returns_guidance_message(relay_mod, patch_run):
    patch_run(relay_mod, exc=FileNotFoundError(2, "No such file or directory"))
    resp = _run(relay_mod, "POST", body=json.dumps({"prompt": "x"}).encode())
    assert resp.status == 200
    assert resp.json["choices"][0]["message"]["content"] == (
        "(opencode not found on this host — start opencode or set OPENCODE_BIN)"
    )


def test_post_timeout_returns_error_content(relay_mod, patch_run):
    patch_run(relay_mod, exc=subprocess.TimeoutExpired(cmd="opencode", timeout=300))
    resp = _run(relay_mod, "POST", body=json.dumps({"prompt": "x"}).encode())
    assert resp.status == 200
    content = resp.json["choices"][0]["message"]["content"]
    assert content.startswith("(opencode relay error:")
    assert "timed out" in content


def test_post_generic_subprocess_failure_returns_error_content(relay_mod, patch_run):
    patch_run(relay_mod, exc=RuntimeError("boom"))
    resp = _run(relay_mod, "POST", body=json.dumps({"prompt": "x"}).encode())
    assert resp.status == 200
    assert (
        resp.json["choices"][0]["message"]["content"] == "(opencode relay error: boom)"
    )


# ── POST: shaping opencode's (possibly malformed) output ────────────────────


def test_post_stdout_is_stripped(relay_mod, patch_run):
    patch_run(relay_mod, stdout="answer\n\n")
    resp = _run(relay_mod, "POST", body=json.dumps({"prompt": "x"}).encode())
    assert resp.json["choices"][0]["message"]["content"] == "answer"


def test_post_stderr_used_when_stdout_empty(relay_mod, patch_run):
    patch_run(relay_mod, stdout="", stderr="bad thing\n", returncode=1)
    resp = _run(relay_mod, "POST", body=json.dumps({"prompt": "x"}).encode())
    assert resp.json["choices"][0]["message"]["content"] == "(opencode rc=1) bad thing"


def test_post_whitespace_only_stdout_falls_back_to_stderr(relay_mod, patch_run):
    patch_run(relay_mod, stdout="   \n\t ", stderr="oops", returncode=2)
    resp = _run(relay_mod, "POST", body=json.dumps({"prompt": "x"}).encode())
    assert resp.json["choices"][0]["message"]["content"] == "(opencode rc=2) oops"


def test_post_none_stdout_uses_stderr_with_returncode(relay_mod, patch_run):
    patch_run(relay_mod, stdout=None, stderr="x", returncode=3)
    resp = _run(relay_mod, "POST", body=json.dumps({"prompt": "x"}).encode())
    assert resp.json["choices"][0]["message"]["content"] == "(opencode rc=3) x"


def test_post_empty_stdout_and_stderr_yield_empty_content(relay_mod, patch_run):
    patch_run(relay_mod, stdout="", stderr="")
    resp = _run(relay_mod, "POST", body=json.dumps({"prompt": "x"}).encode())
    assert resp.json["choices"][0]["message"]["content"] == ""


def test_post_none_stdout_and_stderr_yield_empty_content(relay_mod, patch_run):
    patch_run(relay_mod, stdout=None, stderr=None)
    resp = _run(relay_mod, "POST", body=json.dumps({"prompt": "x"}).encode())
    assert resp.json["choices"][0]["message"]["content"] == ""


# ── request-line / method errors from the stdlib machinery ──────────────────


def test_empty_request_line_closes_connection_without_response(relay_mod, patch_run):
    fake = patch_run(relay_mod)
    conn = _RecordingConnection(b"")
    relay_mod.Handler(conn, ("127.0.0.1", 41234), None)
    assert bytes(conn.written) == b""
    assert fake.calls == []


def test_malformed_request_line_returns_400(relay_mod, patch_run):
    fake = patch_run(relay_mod)
    conn = _RecordingConnection(b"GARBAGE LINE\r\n\r\n")
    relay_mod.Handler(conn, ("127.0.0.1", 41234), None)
    raw = bytes(conn.written)
    # A request the stdlib cannot even version-detect gets an HTTP/0.9-style
    # reply: the HTML error page is the whole response, no status line.
    assert b"Error code: 400" in raw
    assert b"Bad HTTP/0.9 request type" in raw
    assert fake.calls == []


def test_bad_request_version_returns_400(relay_mod, patch_run):
    fake = patch_run(relay_mod)
    conn = _RecordingConnection(b"GET / HTTP/BAD\r\n\r\n")
    relay_mod.Handler(conn, ("127.0.0.1", 41234), None)
    raw = bytes(conn.written)
    assert b"Error code: 400" in raw
    assert b"Bad request version" in raw
    assert fake.calls == []


def test_unsupported_method_returns_501(relay_mod, patch_run):
    fake = patch_run(relay_mod)
    resp = _run(relay_mod, "PUT", body=b"{}")
    assert resp.status == 501
    assert fake.calls == []


# ── __main__ wiring (fake http.server; no socket is ever bound) ─────────────


def test_main_block_prints_banner_and_starts_relay_server(monkeypatch, capsys):
    started = _run_main(
        monkeypatch,
        {
            "OPENCODE_BIN": "opencode-lab",
            "OPENCODE_MODEL": "opencode/beam-free",
            "OPENCODE_RELAY_PORT": "3899",
        },
    )
    out = capsys.readouterr().out
    assert "http://127.0.0.1:3899/v1/chat/completions" in out
    assert "bin=opencode-lab" in out
    assert "model=opencode/beam-free" in out
    kind, address, handler = started[0]
    assert kind == "bind"
    assert address == ("127.0.0.1", 3899)
    assert issubclass(handler, real_http_server.BaseHTTPRequestHandler)
    assert started[1] == ("serve",)


def test_main_block_banner_uses_defaults_without_env(monkeypatch, capsys):
    started = _run_main(monkeypatch, {})
    out = capsys.readouterr().out
    assert "http://127.0.0.1:3777/v1/chat/completions" in out
    assert "bin=opencode" in out
    assert "model=opencode default" in out
    assert started[0][1] == ("127.0.0.1", 3777)


def test_main_block_rejects_invalid_port_env(monkeypatch):
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("OPENCODE_RELAY_PORT", "not-a-port")
    with pytest.raises(ValueError):
        runpy.run_path(str(RELAY_PATH), run_name="__main__")


def test_main_block_rejects_invalid_timeout_env(monkeypatch):
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("OPENCODE_TIMEOUT", "soon")
    with pytest.raises(ValueError):
        runpy.run_path(str(RELAY_PATH), run_name="__main__")
