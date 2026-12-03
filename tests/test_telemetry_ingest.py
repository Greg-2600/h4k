"""Backlog #88: offline NetFlow/Zeek/EVE/Sigma telemetry ingest."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.telemetry_ingest import (
    analyze,
    normalize_eve,
    normalize_netflow,
    normalize_sigma,
    normalize_zeek,
    sandbox_result,
    to_asset_ledger,
    to_ledger,
)

NETFLOW = [
    {
        "src_ip": "10.10.10.12",
        "dstaddr": "10.10.10.20",
        "src_port": 40000,
        "dst_port": 443,
        "ip_proto": "tcp",
        "octets": 900,
        "packets": 7,
        "start": "2026-01-02T03:04:05+00:00",
    },
    {"src": "not-an-ip", "dst": "10.10.10.20"},
]

ZEEK = [
    {
        "ts": 1767323046,
        "id.orig_h": "10.10.10.20",
        "id.resp_h": "10.10.10.30",
        "id.orig_p": 50123,
        "id.resp_p": 53,
        "proto": "udp",
        "service": "dns",
        "uid": "C1",
    },
    {"id.orig_h": "bad", "id.resp_h": "10.10.10.30"},
]

EVE = [
    {
        "timestamp": "2026-01-02T03:04:08+00:00",
        "src_ip": "203.0.113.9",
        "dest_ip": "10.10.10.20",
        "alert": {
            "signature": "ET SCAN potential SYN scan",
            "signature_id": 2010001,
            "severity": 1,
            "category": "Attempted Information Leak",
        },
    },
    {"alert": {}},
]

SIGMA = [
    {
        "timestamp": "2026-01-02T03:04:09+00:00",
        "host": "10.10.10.20",
        "rule": {
            "id": "sigma-1",
            "title": "Suspicious shell execution",
            "level": "high",
            "tags": ["attack.execution", "attack.t1059.004"],
        },
    },
    {},
]


def test_normalize_netflow_aliases_and_skips_invalid() -> None:
    flows = normalize_netflow(NETFLOW)
    assert len(flows) == 1
    assert flows[0] == {
        "src": "10.10.10.12",
        "dst": "10.10.10.20",
        "sport": 40000,
        "dport": 443,
        "protocol": "tcp",
        "bytes": 900,
        "packets": 7,
        "start": "2026-01-02T03:04:05+00:00",
    }


def test_normalize_zeek_service_and_timestamp() -> None:
    rows = normalize_zeek(ZEEK)
    assert len(rows) == 1
    assert rows[0]["service"] == "dns"
    assert rows[0]["sport"] == 50123
    assert rows[0]["dport"] == 53
    assert rows[0]["ts"] == "2026-01-02T03:04:06+00:00"


def test_normalize_eve_and_sigma_severities() -> None:
    leads = normalize_eve(EVE)
    assert len(leads) == 1
    assert leads[0]["severity"] == "HIGH"
    assert leads[0]["host"] == "10.10.10.20"
    findings = normalize_sigma(SIGMA)
    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["techniques"] == ["T1059.004"]
    assert (
        normalize_eve([{"alert": {"severity": 3, "signature": "low"}}])[0]["severity"]
        == "LOW"
    )
    assert (
        normalize_sigma([{"rule": {"title": "x", "level": "odd"}}])[0]["severity"]
        == "MEDIUM"
    )


def test_analyze_assets_summary_and_validation() -> None:
    result = analyze(NETFLOW, ZEEK, EVE, SIGMA)
    assert result["sandbox"] is False
    assert result["assets"] == [
        {"host": "10.10.10.12", "technology": ["netflow"]},
        {"host": "10.10.10.20", "technology": ["netflow", "zeek"]},
        {"host": "10.10.10.30", "technology": ["dns", "zeek"]},
    ]
    assert result["summary"]["netflow_flows"] == 1
    assert result["summary"]["zeek_records"] == 1
    assert result["summary"]["suricata_leads"] == 1
    assert result["summary"]["sigma_findings"] == 1
    assert result["summary"]["records_skipped"] == 4
    assert result["issues"][0]["code"] == "records_skipped"
    with pytest.raises(ValueError):
        analyze()
    with pytest.raises(ValueError):
        analyze(netflow="not a list")
    with pytest.raises(ValueError):
        analyze(netflow=[{"src": "10.0.0.1", "dst": "10.0.0.2", "bytes": "many"}])
    with pytest.raises(ValueError):
        analyze(eve=[{}] * 501)


def test_ledger_rows_are_deduped_and_scope_ready() -> None:
    result = analyze(NETFLOW, ZEEK, EVE, SIGMA)
    assets = to_asset_ledger(result)
    assert assets[0]["host"] == "10.10.10.12"
    assert "netflow" in assets[0]["technology"]
    duplicates = {
        "suricata": result["suricata"] + result["suricata"],
        "sigma": result["sigma"],
    }
    rows = to_ledger("10.10.10.5", duplicates)
    assert len(rows) == 2
    assert all(row["host"] == "10.10.10.5" for row in rows)
    assert all(row["cwe"] == "CWE-778" for row in rows)
    assert all(row["module"] == "telemetry-ingest" for row in rows)
    fallback = to_ledger("h", {"suricata": [{"name": "a", "severity": "nope"}]})
    assert fallback[0]["severity"] == "MEDIUM"


def test_sandbox_result_is_canned_deterministic_and_json_safe() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["summary"]["netflow_flows"] == 2
    assert result["summary"]["assets"] == 4
    assert result["summary"]["suricata_leads"] == 1
    assert result["summary"]["sigma_findings"] == 1
    assert "203.0.113.9" in json.dumps(result)
    assert len(to_ledger("10.10.10.5", result)) == 2
    assert any(a["host"] == "203.0.113.9" for a in to_asset_ledger(result))
    json.dumps(result)


def _client(tmp_path: Any, monkeypatch: Any, sandbox: bool) -> Any:
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "1" if sandbox else "0")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_router_sandbox_ledger_and_scope(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=True)
    response = client.post(
        "/api/source/telemetry-ingest", json={"netflow": [{"src": "10.0.0.1"}]}
    )
    assert response.status_code == 200
    assert response.json()["sandbox"] is True
    assert response.json()["summary"]["assets"] == 4
    assert client.post("/api/source/telemetry-ingest", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/telemetry-ingest",
            json={"netflow": NETFLOW, "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/telemetry-ingest",
        json={
            "netflow": NETFLOW,
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 5
    assert response.json()["skipped_out_of_scope"] == ["203.0.113.9"]
    assets = client.get(f"/api/engagement/{engagement['id']}/assets").json()["assets"]
    assert any(asset["host"] == "10.10.10.30" for asset in assets)
    assert not any(asset["host"] == "203.0.113.9" for asset in assets)

    out_of_scope = client.post(
        "/api/source/telemetry-ingest",
        json={
            "eve": EVE[:1],
            "host": "203.0.113.9",
            "engagement_id": engagement["id"],
        },
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_router_real_analysis_and_validation(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post(
        "/api/source/telemetry-ingest",
        json={"netflow": NETFLOW, "zeek": ZEEK, "eve": EVE, "sigma": SIGMA},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["summary"]["assets"] == 3
    assert body["sigma"][0]["techniques"] == ["T1059.004"]
    assert (
        client.post(
            "/api/source/telemetry-ingest", json={"eve": ["not an object"]}
        ).status_code
        == 400
    )
