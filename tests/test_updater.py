# Tests for updater.py
import io
import json
import os
from unittest.mock import MagicMock, patch
from urllib.parse import urlparse

from h4k.api.services import updater
from h4k.api.services.updater import (
    _persist_state,
    _run,
    _which,
    refresh_tools,
    run_update,
    should_run,
)


class _FakeUrlResponse:
    """Minimal context-manager stand-in for `urllib.request.urlopen`.

    Keeps every test offline: both the GitHub release lookup (json.load) and
    the binary download (shutil.copyfileobj) read from these bytes.
    """

    def __init__(self, payload: bytes) -> None:
        self._stream = io.BytesIO(payload)

    def __enter__(self) -> io.BytesIO:
        return self._stream

    def __exit__(self, *_exc: object) -> bool:
        return False

    def read(self) -> bytes:
        return self._stream.read()


class TestRun:
    @patch("subprocess.run")
    def test_run_success(self, mock_run):
        mock_proc = MagicMock()
        mock_proc.stdout = "output"
        mock_proc.stderr = ""
        mock_proc.returncode = 0
        mock_run.return_value = mock_proc

        rc, out = _run(["echo", "hello"])
        assert rc == 0
        assert "output" in out

    @patch("subprocess.run")
    def test_run_failure(self, mock_run):
        mock_proc = MagicMock()
        mock_proc.stdout = ""
        mock_proc.stderr = "error"
        mock_proc.returncode = 1
        mock_run.return_value = mock_proc

        rc, out = _run(["false"])
        assert rc == 1
        assert "error" in out

    @patch("subprocess.run")
    def test_run_file_not_found(self, mock_run):
        mock_run.side_effect = FileNotFoundError()

        rc, out = _run(["nonexistent"])
        assert rc == -1
        assert "not installed" in out

    @patch("subprocess.run")
    def test_run_timeout(self, mock_run):
        import subprocess

        mock_run.side_effect = subprocess.TimeoutExpired("cmd", 300)

        rc, out = _run(["sleep", "10"])
        assert rc == -1
        assert "timed out" in out


class TestWhich:
    @patch("shutil.which")
    def test_found(self, mock_which):
        mock_which.return_value = "/usr/bin/python3"

        result = _which("python3")
        assert result == "/usr/bin/python3"

    @patch("shutil.which")
    def test_not_found(self, mock_which):
        mock_which.return_value = None

        result = _which("nonexistent_tool_xyz")
        assert result is None


class TestRefreshTools:
    @patch("h4k.api.services.updater._which")
    def test_refresh_tools_semgrep_not_installed(self, mock_which):
        mock_which.return_value = None

        result = refresh_tools()

        assert result["semgrep"] == "not installed"

    @patch("h4k.api.services.updater._which")
    @patch("h4k.api.services.updater._run")
    def test_refresh_tools_semgrep_upgrade_fails(self, mock_run, mock_which):
        # Only semgrep is present: keep the osv/trivy network branches out of
        # this test (they have dedicated offline tests below).
        mock_which.side_effect = lambda tool: (
            "/usr/bin/semgrep" if tool == "semgrep" else None
        )
        mock_run.return_value = (1, "install failed")

        result = refresh_tools()

        assert result["semgrep_upgrade_rc"] == 1
        assert result["osv_scanner"] == "not installed"
        assert result["trivy"] == "not installed"

    @patch("h4k.api.services.updater._which")
    def test_refresh_tools_osv_not_installed(self, mock_which):
        def which_side_effect(tool):
            if tool == "semgrep":
                return "/usr/bin/semgrep"
            return None

        mock_which.side_effect = which_side_effect

        result = refresh_tools()

        assert result["osv_scanner"] == "not installed"

    @patch("h4k.api.services.updater._which")
    def test_refresh_tools_trivy_not_installed(self, mock_which):
        def which_side_effect(tool):
            if tool == "semgrep":
                return "/usr/bin/semgrep"
            if tool == "osv-scanner":
                return "/usr/bin/osv-scanner"
            return None

        mock_which.side_effect = which_side_effect

        result = refresh_tools()

        assert result["trivy"] == "not installed"


class TestRefreshToolsOSV:
    """osv-scanner refresh uses only stubbed HTTP responses (offline)."""

    def test_osv_scanner_update_success(self, monkeypatch, tmp_path):
        destination = tmp_path / "osv-scanner"
        monkeypatch.setattr(
            updater,
            "_which",
            lambda tool: str(destination) if tool == "osv-scanner" else None,
        )
        responses = iter(
            [
                _FakeUrlResponse(b'{"tag_name": "v9.9.9"}'),
                _FakeUrlResponse(b"#!/bin/sh\n"),
            ]
        )
        monkeypatch.setattr(
            updater.urllib.request,
            "urlopen",
            lambda *_args, **_kwargs: next(responses),
        )

        report = refresh_tools()

        assert report["osv_scanner"] == "updated to v9.9.9"
        assert destination.read_bytes() == b"#!/bin/sh\n"
        assert destination.stat().st_mode & 0o777 == 0o755

    def test_osv_scanner_download_failure_removes_temp(self, monkeypatch, tmp_path):
        destination = tmp_path / "osv-scanner"
        partial = tmp_path / "osv-download"
        monkeypatch.setattr(
            updater,
            "_which",
            lambda tool: str(destination) if tool == "osv-scanner" else None,
        )

        def fake_mkstemp(*, suffix):
            assert suffix == ".osv"
            fd = os.open(str(partial), os.O_CREAT | os.O_RDWR, 0o600)
            return fd, str(partial)

        def fake_urlopen(url, timeout):
            if urlparse(url).hostname == "api.github.com":
                return _FakeUrlResponse(b'{"tag_name": "v9.9.9"}')
            raise OSError("network down")

        monkeypatch.setattr(updater.tempfile, "mkstemp", fake_mkstemp)
        monkeypatch.setattr(updater.urllib.request, "urlopen", fake_urlopen)

        report = refresh_tools()

        assert report["osv_scanner"] == "update failed: network down"
        # The half-downloaded binary must not be left behind.
        assert not partial.exists()


class TestRefreshToolsTrivy:
    def test_trivy_update_success_uses_install_script(self, monkeypatch):
        monkeypatch.setattr(
            updater,
            "_which",
            lambda tool: "/usr/local/bin/trivy" if tool == "trivy" else None,
        )
        script = b"#!/bin/sh\necho install\n"
        monkeypatch.setattr(
            updater.urllib.request,
            "urlopen",
            lambda *_args, **_kwargs: _FakeUrlResponse(script),
        )
        seen = {}

        def fake_run(argv, **kwargs):
            seen["argv"] = argv
            seen["input"] = kwargs.get("input")
            return MagicMock(returncode=0)

        monkeypatch.setattr(updater.subprocess, "run", fake_run)

        report = refresh_tools()

        assert report["trivy"] == "update rc=0"
        assert seen["argv"][-2:] == ["-b", "/usr/local/bin"]
        assert seen["input"] == script

    def test_trivy_update_failure_is_reported(self, monkeypatch):
        monkeypatch.setattr(
            updater,
            "_which",
            lambda tool: "/usr/local/bin/trivy" if tool == "trivy" else None,
        )

        def fake_urlopen(*_args, **_kwargs):
            raise OSError("offline")

        monkeypatch.setattr(updater.urllib.request, "urlopen", fake_urlopen)

        report = refresh_tools()

        assert report["trivy"] == "update failed: offline"


class TestPersistState:
    @patch("h4k.api.services.updater.UPDATER_STATE")
    def test_persists_state(self, mock_state):
        mock_path = MagicMock()
        mock_state.parent = mock_path
        mock_path.mkdir = MagicMock()
        mock_state.write_text = MagicMock()

        result = {
            "started": "2024-01-01T00:00:00Z",
            "finished": "2024-01-01T00:01:00Z",
            "tools": {},
            "data": {},
        }
        _persist_state(result)

        mock_state.write_text.assert_called_once()

    @patch("h4k.api.services.updater.UPDATER_STATE")
    def test_persist_state_handles_error(self, mock_state):
        mock_state.parent = MagicMock()
        mock_state.parent.mkdir.side_effect = OSError("read-only")

        result = {"finished": "2024-01-01T00:01:00Z"}
        _persist_state(result)


class TestShouldRun:
    @patch("h4k.api.services.updater.UPDATER_STATE")
    def test_should_run_no_file(self, mock_state):
        mock_state.read_text.side_effect = FileNotFoundError()

        assert should_run() is True

    @patch("h4k.api.services.updater.UPDATER_STATE")
    def test_should_run_invalid_json(self, mock_state):
        mock_state.read_text.return_value = "not json"

        assert should_run() is True

    @patch("h4k.api.services.updater.UPDATER_STATE")
    @patch.dict("os.environ", {}, clear=True)
    def test_should_run_empty_last(self, mock_state):
        mock_state.read_text.return_value = '{"last": ""}'

        assert should_run() is True

    @patch("h4k.api.services.updater.UPDATER_STATE")
    @patch.dict("os.environ", {}, clear=True)
    def test_should_run_within_interval(self, mock_state):
        from datetime import UTC, datetime, timedelta

        now = datetime.now(UTC)
        recent = (now - timedelta(hours=1)).isoformat()
        mock_state.read_text.return_value = json.dumps({"last": recent})

        assert should_run() is False

    @patch("h4k.api.services.updater.UPDATER_STATE")
    @patch.dict("os.environ", {"H4K_UPDATE_INTERVAL": "1"}, clear=True)
    def test_should_run_custom_interval(self, mock_state):
        from datetime import UTC, datetime, timedelta

        now = datetime.now(UTC)
        recent = (now - timedelta(seconds=30)).isoformat()
        mock_state.read_text.return_value = json.dumps({"last": recent})

        assert should_run() is True

    @patch("h4k.api.services.updater.UPDATER_STATE")
    @patch.dict("os.environ", {}, clear=True)
    def test_should_run_after_interval(self, mock_state):
        from datetime import UTC, datetime, timedelta

        now = datetime.now(UTC)
        old = (now - timedelta(hours=10)).isoformat()
        mock_state.read_text.return_value = json.dumps({"last": old})

        assert should_run() is True

    @patch("h4k.api.services.updater.UPDATER_STATE")
    def test_should_run_invalid_timestamp(self, mock_state):
        mock_state.read_text.return_value = '{"last": "not-a-date"}'

        assert should_run() is True


class TestRunUpdate:
    @patch("h4k.api.services.updater._persist_state")
    @patch("h4k.api.services.updater.refresh_cve_data")
    @patch("h4k.api.services.updater.refresh_tools")
    def test_run_update(self, mock_tools, mock_data, mock_persist):
        mock_tools.return_value = {"semgrep": "ok"}
        mock_data.return_value = {"cve_db": {"before": 10, "after": 10}}

        result = run_update()

        assert "started" in result
        assert "finished" in result
        assert "tools" in result
        assert "data" in result
        mock_persist.assert_called_once()
