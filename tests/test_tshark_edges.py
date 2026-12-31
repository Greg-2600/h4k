"""Offline edge-case tests for the tshark wrapper."""

import subprocess
from types import SimpleNamespace

import pytest
from services.tshark import TsharkService


@pytest.mark.parametrize(
    ("stdout", "expected"),
    [
        ("", []),
        ("1. eth0\n2. ", [{"id": "1", "name": "eth0"}, {"id": "2", "name": ""}]),
        (
            "not an interface\n1 eth0\n2. wlan0\n",
            [{"id": "2", "name": "wlan0"}],
        ),
    ],
    ids=["empty", "truncated", "malformed"],
)
def test_list_interfaces_handles_edge_output(monkeypatch, stdout, expected):
    monkeypatch.setattr(
        TsharkService,
        "_run",
        lambda self, argv, timeout=300: {"stdout": stdout},
    )

    assert TsharkService().list_interfaces() == expected


def test_run_missing_binary_is_reported_without_execution(monkeypatch):
    def missing_binary(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(subprocess, "run", missing_binary)

    result = TsharkService()._run(["tshark", "-D"])

    assert result == {
        "stdout": "",
        "stderr": "tshark not installed",
        "rc": -1,
        "success": False,
        "timed_out": False,
    }


def test_analyze_pcap_preserves_empty_or_malformed_json_output(monkeypatch):
    outputs = iter(["", "[{not valid json"])
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            stdout=next(outputs), stderr="", returncode=0
        ),
    )
    service = TsharkService()

    assert service.analyze_pcap("fixture.pcap")["stdout"] == ""
    assert service.analyze_pcap("fixture.pcap")["stdout"] == "[{not valid json"
