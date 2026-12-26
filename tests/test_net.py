"""Tests for the passive sniffing endpoints."""

from contextlib import asynccontextmanager

import pytest


@pytest.fixture()
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    import app_state
    import main as main_module

    app_state.msf_client = None

    @asynccontextmanager
    async def _noop(_app):
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


@pytest.fixture()
def no_capture_tools(monkeypatch):
    """Simulate a host without tshark/capinfos: every subprocess call fails
    exactly like the real FileNotFoundError branch in services.tshark, so the
    structured "tool not installed" responses are deterministic everywhere."""
    import subprocess

    def _missing(*args, **kwargs):
        raise FileNotFoundError("tshark")

    monkeypatch.setattr(subprocess, "run", _missing)


def test_sniff_pcap_requires_a_path(client):
    r = client.post("/api/net/sniff/pcap", json={})
    assert r.status_code == 400
    assert r.json() == {"detail": "pcap_file required"}


def test_sniff_pcap_blank_path_is_rejected(client):
    r = client.post("/api/net/sniff/pcap", json={"pcap_file": "   "})
    assert r.status_code == 400
    assert r.json() == {"detail": "pcap_file required"}


def test_sniff_pcap_missing_file_returns_error(client, no_capture_tools):
    # tshark/capinfos are not installed -> the service swallows the tool
    # failure and answers with a structured, empty result; never a 500.
    r = client.post("/api/net/sniff/pcap", json={"pcap_file": "/nope.pcap"})
    assert r.status_code == 200
    body = r.json()
    assert body["pcap_file"] == "/nope.pcap"
    assert body["stats"] == ""
    assert body["parsed_credentials"] == []
    assert body["parsed_hosts"] == []
    assert body["findings"] == []
    assert body["ingestion"] == {"hosts": 0, "credentials": 0, "findings": 0}
    assert isinstance(body["flows"], dict)
    assert isinstance(body["credentials"], dict)
    assert isinstance(body["tls"], dict)
    assert isinstance(body["arp"], dict)
    assert isinstance(body["dns"], dict)
    assert isinstance(body["anomalies"], (dict, list))
    assert isinstance(body["extracted_files"], (dict, list))


def test_sniff_deep_requires_interface_gracefully(client, no_capture_tools):
    # capture tool missing -> structured error body naming the tool, not a 500
    r = client.post("/api/net/sniff/deep", json={"interface": "lo", "duration": 1})
    assert r.status_code == 200
    body = r.json()
    assert body == {"error": "tshark not installed", "pcap": body["pcap"]}
    assert body["pcap"].endswith(".pcap")


def test_interfaces_endpoint(client):
    r = client.get("/api/net/interfaces")
    assert r.status_code == 200
    assert "interfaces" in r.json()
