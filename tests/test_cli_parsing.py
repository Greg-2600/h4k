"""Unit tests for the h4k CLI scripts' argument parsing and error handling.

The operator-facing CLIs (scripts/run_local.py, scripts/sanity_check.py and
the lab helpers) are flat argparse parsers -- no subcommands -- so the error
paths exercised here are argparse's own: unknown options, stray positionals
(the flat-CLI stand-in for an unknown subcommand), missing required arguments
and invalid values for typed options. Every bad invocation must exit with
code 2 and a usage message at parse time, before any server, socket or demo
logic runs. The happy-path tests fake uvicorn; nothing touches the network.
"""

from __future__ import annotations

import os
import sys
import types
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import run_local
import sanity_check
import torrent_seeder
import torrent_tracker
import transmission_rce_demo


def _uvicorn_stub(calls):
    """A fake uvicorn module whose run() records every invocation."""
    stub = types.ModuleType("uvicorn")
    stub.run = lambda *args, **kwargs: calls.append((args, kwargs))
    return stub


# ── run_local.py: the h4k API runner ────────────────────────────────────────


def test_run_local_help_exits_zero(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["run_local.py", "--help"])
    with pytest.raises(SystemExit) as excinfo:
        run_local.main()
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "Run the h4k API on the host" in out
    assert "--port" in out


def test_run_local_rejects_unknown_option(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["run_local.py", "--bogus"])
    with pytest.raises(SystemExit) as excinfo:
        run_local.main()
    assert excinfo.value.code == 2
    assert "unrecognized arguments: --bogus" in capsys.readouterr().err


def test_run_local_rejects_stray_positional(monkeypatch, capsys):
    # A flat CLI has no subcommands: a bare word is an unknown subcommand.
    monkeypatch.setattr(sys, "argv", ["run_local.py", "scan"])
    with pytest.raises(SystemExit) as excinfo:
        run_local.main()
    assert excinfo.value.code == 2
    assert "unrecognized arguments: scan" in capsys.readouterr().err


def test_run_local_rejects_non_integer_port(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["run_local.py", "--port", "abc"])
    with pytest.raises(SystemExit) as excinfo:
        run_local.main()
    assert excinfo.value.code == 2
    assert "invalid int value" in capsys.readouterr().err


def test_run_local_passes_parsed_args_to_uvicorn(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "run_local.py",
            "--sandbox",
            "--port",
            "3199",
            "--data-dir",
            str(tmp_path),
        ],
    )
    with (
        patch.dict(sys.modules, {"uvicorn": _uvicorn_stub(calls)}),
        patch.dict(os.environ, {"API_PORT": "3999"}),
    ):
        assert run_local.main() == 0
        # the parsed flags flow into the process environment
        assert os.environ["H4K_SANDBOX"] == "1"
        assert os.environ["H4K_DATA_DIR"] == str(tmp_path)
    assert calls
    args, kwargs = calls[0]
    assert args == ("main:app",)
    assert kwargs["host"] == "127.0.0.1"
    assert kwargs["port"] == 3199
    assert kwargs["log_level"] == "info"


def test_run_local_port_falls_back_to_api_port_env(monkeypatch):
    calls = []
    monkeypatch.setattr(sys, "argv", ["run_local.py"])
    with (
        patch.dict(sys.modules, {"uvicorn": _uvicorn_stub(calls)}),
        patch.dict(os.environ, {"API_PORT": "3999"}),
    ):
        assert run_local.main() == 0
    assert calls[0][1]["port"] == 3999


# ── sanity_check.py: the deployment sanity checker ──────────────────────────


def test_sanity_check_rejects_unknown_option(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["sanity_check.py", "--bogus"])
    with pytest.raises(SystemExit) as excinfo:
        sanity_check.main()
    assert excinfo.value.code == 2
    assert "unrecognized arguments: --bogus" in capsys.readouterr().err


def test_sanity_check_rejects_missing_option_value(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["sanity_check.py", "--url"])
    with pytest.raises(SystemExit) as excinfo:
        sanity_check.main()
    assert excinfo.value.code == 2
    assert "expected one argument" in capsys.readouterr().err


# ── transmission_rce_demo.py: the lab RCE demo ──────────────────────────────


def test_rce_demo_requires_host_and_tracker(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["transmission_rce_demo.py"])
    with pytest.raises(SystemExit) as excinfo:
        transmission_rce_demo.main()
    assert excinfo.value.code == 2
    err = capsys.readouterr().err
    assert "the following arguments are required" in err
    assert "--host" in err
    assert "--tracker" in err


def test_rce_demo_rejects_non_integer_rpc_port(monkeypatch, capsys):
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "transmission_rce_demo.py",
            "--host",
            "10.0.0.5",
            "--tracker",
            "http://10.0.0.1:6883/announce",
            "--rpc-port",
            "abc",
        ],
    )
    with pytest.raises(SystemExit) as excinfo:
        transmission_rce_demo.main()
    assert excinfo.value.code == 2
    assert "invalid int value" in capsys.readouterr().err


# ── torrent_tracker.py / torrent_seeder.py: the lab torrent helpers ─────────


def test_tracker_rejects_non_integer_port(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["torrent_tracker.py", "--port", "abc"])
    with pytest.raises(SystemExit) as excinfo:
        torrent_tracker.main()
    assert excinfo.value.code == 2
    assert "invalid int value" in capsys.readouterr().err


def test_seeder_requires_payload(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["torrent_seeder.py"])
    with pytest.raises(SystemExit) as excinfo:
        torrent_seeder.main()
    assert excinfo.value.code == 2
    err = capsys.readouterr().err
    assert "the following arguments are required" in err
    assert "--payload" in err


def test_seeder_rejects_non_integer_port(monkeypatch, capsys):
    monkeypatch.setattr(
        sys, "argv", ["torrent_seeder.py", "--payload", "p.bin", "--port", "abc"]
    )
    with pytest.raises(SystemExit) as excinfo:
        torrent_seeder.main()
    assert excinfo.value.code == 2
    assert "invalid int value" in capsys.readouterr().err
