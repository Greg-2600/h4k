"""Offline unit tests for the sandbox executor (services/sandbox_exec.py).

Every transport is stubbed: the sidecar HTTP client is replaced with a fake
``urlopen`` and local execution uses a fake ``Popen``. No test spawns a real
tool, reaches the network, or touches the runtime data directory.
"""

import io
import json
import resource
import subprocess
import urllib.error

import pytest
from services import sandbox_exec


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path):
    monkeypatch.setenv("H4K_APPROVAL_MODE", "off")
    monkeypatch.setenv("H4K_APPROVAL_DB", str(tmp_path / "approvals.db"))
    monkeypatch.delenv("H4K_SANDBOX_URL", raising=False)
    monkeypatch.delenv("H4K_SANDBOX_TOKEN", raising=False)
    monkeypatch.delenv("H4K_SANDBOX_NPROC", raising=False)
    yield
    sandbox_exec._semaphores.clear()


def _profile(name="unit", tools=("echo",), **overrides):
    values = {
        "name": name,
        "description": "unit-test profile",
        "tools": tools,
        "cpu_seconds": 10,
        "memory_mb": 256,
        "processes": 8,
        "file_mb": 1,
        "runtime_s": 5,
        "max_output_kb": 4,
    }
    values.update(overrides)
    return sandbox_exec.SandboxProfile(**values)


class _Response:
    def __init__(self, body):
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_limits_nproc_is_opt_in(monkeypatch):
    profile = _profile()
    ids = [entry[0] for entry in sandbox_exec._limits(profile)]
    assert resource.RLIMIT_NPROC not in ids

    monkeypatch.setenv("H4K_SANDBOX_NPROC", "YES")
    ids = [entry[0] for entry in sandbox_exec._limits(profile)]
    assert resource.RLIMIT_NPROC in ids


def test_truncate_marks_overflow_only():
    text, truncated = sandbox_exec._truncate("x" * 3000, 1)
    assert truncated is True
    assert text.endswith("[truncated at 1 KiB]…")
    same, flag = sandbox_exec._truncate("ok", 1)
    assert (same, flag) == ("ok", False)


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        ([], "argv must name a tool"),
        (["   "], "argv must name a tool"),
        (["echo"] * 257, "argv is too long"),
        (["echo", "bad\narg"], "argv contains a control character"),
        (["echo", "bad\x00arg"], "argv contains a control character"),
    ],
)
def test_validate_rejects_malformed_argv(argv, message):
    with pytest.raises(sandbox_exec.SandboxError) as exc:
        sandbox_exec.SandboxRunner(_profile()).validate(argv)
    assert message in exc.value.message


def test_validate_rejects_tool_outside_profile():
    with pytest.raises(sandbox_exec.SandboxError) as exc:
        sandbox_exec.SandboxRunner(_profile()).validate(["nmap"])
    assert exc.value.status_code == 403
    assert "not allowed" in exc.value.message


def test_validate_requires_installed_tool_locally():
    tool = "definitely-not-a-real-tool-xyz"
    profile = _profile(name="ghost", tools=(tool,))
    with pytest.raises(sandbox_exec.SandboxError) as exc:
        sandbox_exec.SandboxRunner(profile).validate([tool])
    assert "not installed" in exc.value.message


def test_validate_accepts_basename_of_absolute_path(monkeypatch):
    monkeypatch.setattr(sandbox_exec.shutil, "which", lambda raw: "/bin/echo")
    resolved = sandbox_exec.SandboxRunner(_profile()).validate(["/bin/echo", "hi"])
    assert resolved == "echo"


def test_remote_run_posts_payload_and_marks_sidecar(monkeypatch):
    captured = {}

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["headers"] = {
            key.lower(): value for key, value in request.header_items()
        }
        captured["body"] = json.loads(request.data.decode("utf-8"))
        captured["timeout"] = timeout
        return _Response(json.dumps({"ok": True, "rc": 0}).encode("utf-8"))

    monkeypatch.setattr(sandbox_exec.urllib.request, "urlopen", fake_urlopen)
    runner = sandbox_exec.SandboxRunner(
        _profile(name="remote-ok"),
        remote_url="http://sidecar:9099/",
        token="tok",
    )
    result = runner.run(
        ["echo", "hi"],
        timeout=2,
        stdin="in",
        env={"H4K_FOO": "1", "LC_ALL": "C", "TZ": "UTC", "SECRET": "no"},
    )

    assert result["mode"] == "sidecar"
    assert result["ok"] is True
    assert "duration_s" in result
    assert captured["url"] == "http://sidecar:9099/run"
    assert captured["headers"]["x-sandbox-token"] == "tok"
    assert captured["timeout"] == 17.0
    assert captured["body"]["profile"] == "remote-ok"
    assert captured["body"]["argv"] == ["echo", "hi"]
    assert captured["body"]["stdin"] == "in"
    assert captured["body"]["env"] == {"H4K_FOO": "1", "LC_ALL": "C", "TZ": "UTC"}


def test_remote_http_error_is_wrapped(monkeypatch):
    def fake_urlopen(request, timeout):
        raise urllib.error.HTTPError(
            request.full_url, 500, "boom", {}, io.BytesIO(b"nope")
        )

    monkeypatch.setattr(sandbox_exec.urllib.request, "urlopen", fake_urlopen)
    runner = sandbox_exec.SandboxRunner(
        _profile(name="remote-http"), remote_url="http://sidecar:9099"
    )
    with pytest.raises(sandbox_exec.SandboxError) as exc:
        runner.run(["echo"])
    assert exc.value.status_code == 502
    assert "rejected the job (500)" in exc.value.message
    assert "nope" in exc.value.message


@pytest.mark.parametrize("error", [urllib.error.URLError("down"), TimeoutError("slow")])
def test_remote_transport_error_is_wrapped(monkeypatch, error):
    def fake_urlopen(request, timeout):
        raise error

    monkeypatch.setattr(sandbox_exec.urllib.request, "urlopen", fake_urlopen)
    runner = sandbox_exec.SandboxRunner(
        _profile(name="remote-down"), remote_url="http://sidecar:9099"
    )
    with pytest.raises(sandbox_exec.SandboxError) as exc:
        runner.run(["echo"])
    assert "unreachable" in exc.value.message


def test_local_concurrency_limit_returns_429(monkeypatch):
    class _Busy:
        def acquire(self, blocking=False):
            return False

    monkeypatch.setattr(sandbox_exec, "_semaphore", lambda profile: _Busy())
    with pytest.raises(sandbox_exec.SandboxError) as exc:
        sandbox_exec.SandboxRunner(_profile(name="busy")).run(["echo"])
    assert exc.value.status_code == 429
    assert "concurrency limit" in exc.value.message


def test_local_run_filters_env_and_handles_timeout(monkeypatch):
    captured = {}

    class FakeProc:
        pid = 4242
        returncode = -9

        def __init__(self, *args, **kwargs):
            captured.update(kwargs)
            self._timed_out_once = False

        def communicate(self, input=None, timeout=None):
            if not self._timed_out_once:
                self._timed_out_once = True
                raise subprocess.TimeoutExpired(cmd="echo", timeout=timeout)
            return ("out", "err")

    monkeypatch.setattr(sandbox_exec.subprocess, "Popen", FakeProc)
    monkeypatch.setattr(
        sandbox_exec, "_kill_group", lambda proc: captured.setdefault("killed", True)
    )

    result = sandbox_exec.SandboxRunner(_profile(name="timeout")).run(
        ["echo", "hi"],
        timeout=0.01,
        env={"H4K_A": "1", "LC_ALL": "C", "OTHER": "x"},
    )

    assert result["timed_out"] is True
    assert result["ok"] is False
    assert result["rc"] == -9
    assert captured["killed"] is True
    assert captured["env"]["H4K_A"] == "1"
    assert captured["env"]["LC_ALL"] == "C"
    assert "OTHER" not in captured["env"]


def test_kill_group_uses_process_group(monkeypatch):
    calls = []
    monkeypatch.setattr(sandbox_exec.os, "getpgid", lambda pid: pid)
    monkeypatch.setattr(
        sandbox_exec.os, "killpg", lambda pgid, sig: calls.append((pgid, sig))
    )
    proc = type("Proc", (), {"pid": 123})()
    sandbox_exec._kill_group(proc)
    assert calls == [(123, sandbox_exec.signal.SIGKILL)]


def test_kill_group_falls_back_when_group_is_gone(monkeypatch):
    killed = []

    def _gone(pid):
        raise ProcessLookupError

    monkeypatch.setattr(sandbox_exec.os, "getpgid", _gone)
    proc = type("Proc", (), {"pid": 999, "kill": lambda self: killed.append(True)})()
    sandbox_exec._kill_group(proc)
    assert killed == [True]


def test_run_in_sandbox_delegates_to_runner(monkeypatch):
    calls = {}

    class FakeRunner:
        def __init__(self, profile):
            calls["profile"] = profile

        def run(self, argv, **kwargs):
            calls["argv"] = argv
            calls["kwargs"] = kwargs
            return {"ok": True}

    monkeypatch.setattr(sandbox_exec, "SandboxRunner", FakeRunner)
    assert sandbox_exec.run_in_sandbox("recon", ["nmap"], timeout=1) == {"ok": True}
    assert calls == {
        "profile": "recon",
        "argv": ["nmap"],
        "kwargs": {"timeout": 1},
    }
