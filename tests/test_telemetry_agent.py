# telemetry-agent/agent.py: offline unit tests for the standalone collector —
# line parsing (malformed / empty / normal records), file tailing (rotation,
# truncation, partial lines), synthetic events, headers, and bounded retries.
# No network: urlopen and time.sleep are always faked.
from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parent.parent
AGENT_PATH = REPO / "telemetry-agent" / "agent.py"

AGENT_ENV = (
    "H4K_URL",
    "H4K_API_KEY",
    "H4K_AGENT_FILES",
    "H4K_AGENT_SOURCE",
    "H4K_AGENT_FROM_START",
    "H4K_AGENT_SYNTHETIC",
    "H4K_AGENT_INTERVAL",
    "H4K_AGENT_ONCE",
)


@pytest.fixture()
def agent(monkeypatch):
    """Load telemetry-agent/agent.py with a clean, deterministic environment."""
    import importlib.util

    for var in AGENT_ENV:
        monkeypatch.delenv(var, raising=False)
    spec = importlib.util.spec_from_file_location("h4k_telemetry_agent", AGENT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# parse_line: empty, malformed, normal
# ---------------------------------------------------------------------------
def test_parse_line_empty_and_blank(agent):
    assert agent.parse_line("") is None
    assert agent.parse_line("   ") is None
    assert agent.parse_line("\t\n") is None


def test_parse_line_malformed_json_becomes_message(agent):
    out = agent.parse_line("{not json at all")
    assert out == {"message": "{not json at all", "source": agent.SOURCE}
    # trailing comma / single quotes are just as malformed
    out = agent.parse_line("{'single': 'quotes',}")
    assert out == {"message": "{'single': 'quotes',}", "source": agent.SOURCE}


def test_parse_line_non_dict_json_becomes_message(agent):
    for raw in ("[1, 2, 3]", "42", '"plain string"', "null", "true"):
        out = agent.parse_line(raw)
        assert out == {"message": raw, "source": agent.SOURCE}


def test_parse_line_normal_record_passes_through(agent):
    event = {"host": "ws01", "event_id": "1", "message": "powershell -enc AAA"}
    out = agent.parse_line(json.dumps(event))
    assert out == event
    # surrounding whitespace is stripped before parsing
    assert agent.parse_line(f"  {json.dumps(event)}  \n") == event
    # nested structures survive intact
    nested = {
        "source": "osquery",
        "event": {"id": "shell_history", "columns": ["a", "b"]},
    }
    assert agent.parse_line(json.dumps(nested)) == nested


# ---------------------------------------------------------------------------
# read_file: missing, empty, normal, partial, truncated
# ---------------------------------------------------------------------------
def test_read_file_missing_reports_rotated(agent, tmp_path):
    events, offset, rotated = agent.read_file(tmp_path / "nope.jsonl", 7)
    assert events == []
    assert offset == 7
    assert rotated is True


def test_read_file_empty_file(agent, tmp_path):
    path = tmp_path / "empty.jsonl"
    path.write_text("", encoding="utf-8")
    assert agent.read_file(path, 0) == ([], 0, False)


def test_read_file_normal_records(agent, tmp_path):
    path = tmp_path / "events.jsonl"
    lines = [
        json.dumps({"host": "h1", "message": "alpha"}),
        json.dumps({"host": "h2", "message": "beta"}),
        "plain text line",  # malformed JSON -> message record
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    events, offset, rotated = agent.read_file(path, 0)
    assert rotated is False
    assert offset == path.stat().st_size
    assert [e["message"] for e in events] == ["alpha", "beta", "plain text line"]


def test_read_file_holds_partial_line(agent, tmp_path):
    path = tmp_path / "events.jsonl"
    first = json.dumps({"host": "h1", "message": "alpha"})
    partial = json.dumps({"host": "h2", "message": "beta"})
    path.write_text(first + "\n" + partial, encoding="utf-8")
    events, offset, rotated = agent.read_file(path, 0)
    assert rotated is False
    assert len(events) == 1  # partial line waits for the writer
    assert offset == len((first + "\n").encode("utf-8"))
    # writer finishes the line: the rest is picked up on the next pass
    with path.open("a", encoding="utf-8") as fh:
        fh.write("\n")
    events2, offset2, _ = agent.read_file(path, offset)
    assert [e["message"] for e in events2] == ["beta"]
    assert offset2 == path.stat().st_size


def test_read_file_truncated_resets_offset(agent, tmp_path):
    path = tmp_path / "events.jsonl"
    line = json.dumps({"host": "h1", "message": "alpha"}) + "\n"
    path.write_text(line, encoding="utf-8")
    # offset beyond the (rotated/truncated) file size -> start over
    events, offset, rotated = agent.read_file(path, 10_000)
    assert rotated is False
    assert offset == len(line.encode("utf-8"))
    assert [e["message"] for e in events] == ["alpha"]


# ---------------------------------------------------------------------------
# synthetic events
# ---------------------------------------------------------------------------
def test_synthetic_cycles_and_labels(agent):
    first = agent.synthetic(0)
    assert first["host"] == "iotlab-agent"
    assert first["event_uid"] == "agent-0"
    assert first["ts"]
    samples = [first["message"]]
    for seq in range(1, 4):
        ev = agent.synthetic(seq)
        assert ev["event_uid"] == f"agent-{seq}"
        samples.append(ev["message"])
    assert len(set(samples)) == 4  # four distinct demo samples
    # seq wraps around the sample list
    assert agent.synthetic(4)["message"] == first["message"]


# ---------------------------------------------------------------------------
# headers + send (network always faked)
# ---------------------------------------------------------------------------
def test_headers_include_api_key_only_when_set(agent):
    assert agent._headers() == {"Content-Type": "application/json"}
    agent.API_KEY = "secret-key"
    assert agent._headers()["X-API-Key"] == "secret-key"


def test_send_empty_batch_skips_network(agent, monkeypatch):
    def _boom(*_a, **_k):
        raise AssertionError("urlopen must not be called for an empty batch")

    monkeypatch.setattr(urllib.request, "urlopen", _boom)
    assert agent.send([]) is True


def test_send_retries_with_backoff_then_succeeds(agent, monkeypatch):
    calls: list[int] = []
    waits: list[int] = []

    class _Resp:
        def read(self) -> bytes:
            return b'{"accepted": 1, "detection_count": 0}'

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

    def _flaky(_req, timeout=None):
        calls.append(timeout)
        if len(calls) < 3:
            raise urllib.error.URLError("connection refused")
        return _Resp()

    monkeypatch.setattr(urllib.request, "urlopen", _flaky)
    monkeypatch.setattr(agent.time, "sleep", waits.append)
    assert agent.send([{"message": "x"}]) is True
    assert len(calls) == 3
    assert waits == [1, 2]  # exponential backoff between attempts


def test_send_gives_up_after_four_attempts(agent, monkeypatch):
    calls = 0

    def _always_fail(_req, timeout=None):
        nonlocal calls
        calls += 1
        raise urllib.error.URLError("down")

    monkeypatch.setattr(urllib.request, "urlopen", _always_fail)
    monkeypatch.setattr(agent.time, "sleep", lambda _s: None)
    assert agent.send([{"message": "x"}]) is False
    assert calls == 4


def test_send_retries_garbage_response_body_then_gives_up(agent, monkeypatch):
    class _Resp:
        def read(self) -> bytes:
            return b"not json"

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

    monkeypatch.setattr(urllib.request, "urlopen", lambda *_a, **_k: _Resp())
    monkeypatch.setattr(agent.time, "sleep", lambda _s: None)
    # ValueError from json.loads is retried like any other failure
    assert agent.send([{"message": "x"}]) is False


# ---------------------------------------------------------------------------
# main loop (ONCE mode; send and sleep are faked)
# ---------------------------------------------------------------------------
def test_main_without_config_returns_2(agent, monkeypatch):
    monkeypatch.setattr(agent, "FILES", [])
    monkeypatch.setattr(agent, "SYNTHETIC", False)
    monkeypatch.setattr(agent, "ONCE", False)
    assert agent.main() == 2


def test_main_once_sends_backlog(agent, monkeypatch, tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text(
        json.dumps({"host": "h1", "message": "alpha"}) + "\n" + "not json\n",
        encoding="utf-8",
    )
    sent: list[list[dict[str, Any]]] = []
    monkeypatch.setattr(agent, "FILES", [str(path)])
    monkeypatch.setattr(agent, "FROM_START", True)
    monkeypatch.setattr(agent, "SYNTHETIC", False)
    monkeypatch.setattr(agent, "ONCE", True)
    monkeypatch.setattr(agent, "send", lambda events: sent.append(events) or True)
    assert agent.main() == 0
    assert sent == [
        [
            {"host": "h1", "message": "alpha"},
            {"message": "not json", "source": agent.SOURCE},
        ]
    ]


def test_main_once_synthetic_emits_demo_event(agent, monkeypatch):
    sent: list[list[dict[str, Any]]] = []
    monkeypatch.setattr(agent, "FILES", [])
    monkeypatch.setattr(agent, "SYNTHETIC", True)
    monkeypatch.setattr(agent, "ONCE", True)
    monkeypatch.setattr(agent, "send", lambda events: sent.append(events) or True)
    assert agent.main() == 0
    assert len(sent) == 1
    assert sent[0][0]["event_uid"] == "agent-0"
