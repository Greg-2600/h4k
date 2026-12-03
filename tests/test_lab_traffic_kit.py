"""Backlog #87: offline WireGuard testbed, shaper, sinkhole and flow scrub."""

from __future__ import annotations

import json
import socket
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.lab_traffic_kit import (
    analyze,
    normalize_flows,
    normalize_shapers,
    normalize_sinkhole,
    normalize_wireguard,
    sandbox_result,
    to_ledger,
)

KIT = {
    "wireguard": {
        "listen_port": 51820,
        "peers": [
            {
                "name": "gateway",
                "public_key": "pub-gateway",
                "endpoint": "10.66.0.1:51820",
                "allowed_ips": ["10.66.0.1/32"],
            },
            {
                "name": "target",
                "public_key": "pub-target",
                "endpoint": "8.8.8.8:51820",
                "allowed_ips": ["10.66.0.2/32"],
            },
        ],
    },
    "shapers": [
        {
            "name": "slow-lossy",
            "interface": "wg0",
            "delay_ms": 120,
            "jitter_ms": 30,
            "loss_pct": 2,
            "duplicate_pct": 0.1,
            "corrupt_pct": 0.01,
            "rate_mbit": 10,
        }
    ],
    "sinkhole": {"ip": "10.255.255.1", "domains": ["*.c2.example", "c2.example"]},
    "scrubber": {
        "flows": [
            {
                "src": "10.66.0.2",
                "dst": "10.66.0.1",
                "sport": 443,
                "dport": 51515,
                "protocol": "TCP",
                "bytes": 2048,
                "packets": 8,
                "payload": "GET /secret HTTP/1.1\r\n\r\n",
            },
            {
                "src": "10.66.0.2",
                "dst": "10.66.0.1",
                "protocol": "udp",
                "payload_hex": "00ff10",
            },
        ]
    },
}


def test_normalize_wireguard_defaults_limits_and_errors() -> None:
    plan = normalize_wireguard(
        {
            "listen_port": "51900",
            "peers": [
                {"name": "a", "allowed_ips": ["10.1.0.1/32, 10.1.0.2/32", ""]},
                {},
            ],
        }
    )
    assert plan["listen_port"] == 51900
    assert plan["peers"][0]["allowed_ips"] == ["10.1.0.1/32", "10.1.0.2/32"]
    assert plan["peers"][1]["allowed_ips"] == ["10.66.0.2/32"]
    assert plan["peers"][1]["name"] == "peer-2"

    with pytest.raises(ValueError, match="wireguard must be an object"):
        normalize_wireguard("nope")
    with pytest.raises(ValueError, match="peers must be a list"):
        normalize_wireguard({"peers": "nope"})
    with pytest.raises(ValueError, match="must be an object"):
        normalize_wireguard({"peers": ["nope"]})
    with pytest.raises(ValueError, match="duplicate wireguard peer"):
        normalize_wireguard({"peers": [{"name": "a"}, {"name": "a"}]})
    with pytest.raises(ValueError, match="listen_port must be an integer"):
        normalize_wireguard({"listen_port": 1.5})
    with pytest.raises(ValueError, match="listen_port must be between"):
        normalize_wireguard({"listen_port": 0})
    with pytest.raises(ValueError, match="at most 32"):
        normalize_wireguard({"peers": [{} for _ in range(33)]})
    with pytest.raises(ValueError, match="must be a number"):
        normalize_wireguard({"peers": [{"keepalive": True}]})


def test_analyze_renders_mesh_configs_and_flags_public_endpoint() -> None:
    result = analyze(wireguard=KIT["wireguard"])
    wg = result["wireguard"]
    assert wg["listen_port"] == 51820
    assert [row["peer"] for row in wg["configs"]] == ["gateway", "target"]
    gateway = wg["configs"][0]["config"]
    assert "PrivateKey = <GENERATE_ON_HOST>" in gateway
    assert "PublicKey = pub-target" in gateway
    assert "Endpoint = 8.8.8.8:51820" in gateway
    assert "AllowedIPs = 10.66.0.2/32" in gateway
    assert result["summary"]["peers"] == 2
    assert result["summary"]["links"] == 1
    assert [issue["code"] for issue in result["issues"]] == ["public_endpoint"]
    assert result["issues"][0]["ref"] == "target"


def test_normalize_shapers_validates_and_formats_netem() -> None:
    shapers = normalize_shapers(
        [
            {"name": "plain", "delay_ms": "10"},
            {
                "name": "lossy",
                "interface": "wg1",
                "jitter_ms": 5,
                "loss_pct": 1.5,
                "duplicate_pct": 0.2,
                "corrupt_pct": 0.01,
                "rate_mbit": 5,
            },
        ]
    )
    assert shapers[0]["interface"] == "eth0"
    assert shapers[1]["rate_mbit"] == 5

    result = analyze(shapers=shapers)
    commands = result["shapers"]["commands"]
    assert commands[0] == "tc qdisc replace dev eth0 root netem delay 10ms"
    assert "delay 0ms 5ms" in commands[1]
    assert "loss 1.5%" in commands[1]
    assert "rate 5mbit" in commands[1]
    assert result["shapers"]["profiles"][0]["expected"]["delay_ms"] == 10

    with pytest.raises(ValueError, match="shapers must be a list"):
        normalize_shapers("nope")
    with pytest.raises(ValueError, match="must be an object"):
        normalize_shapers(["nope"])
    with pytest.raises(ValueError, match="duplicate shaper"):
        normalize_shapers([{"name": "a"}, {"name": "a"}])
    with pytest.raises(ValueError, match="not a valid ifname"):
        normalize_shapers([{"interface": "bad/iface"}])
    with pytest.raises(ValueError, match="loss_pct must be between"):
        normalize_shapers([{"loss_pct": 101}])
    with pytest.raises(ValueError, match="rate_mbit must be between"):
        normalize_shapers([{"rate_mbit": 0}])
    with pytest.raises(ValueError, match="at most 16"):
        normalize_shapers([{} for _ in range(17)])


def test_sinkhole_normalizes_domains_and_flags_public_ip() -> None:
    plan = normalize_sinkhole(
        {"ip": "0.0.0.0", "domains": "*.C2.Example., c2.example, c2.example"}
    )
    assert plan == {"ip": "0.0.0.0", "domains": ["*.c2.example", "c2.example"]}

    result = analyze(sinkhole={"ip": "8.8.4.4", "domains": ["bad.example"]})
    assert result["sinkhole"]["hosts"] == ["8.8.4.4 bad.example"]
    assert result["sinkhole"]["dnsmasq"] == ["address=/bad.example/8.8.4.4"]
    assert result["issues"][0]["code"] == "public_sinkhole"

    wildcard = analyze(sinkhole={"domains": ["*.bad.example"]})
    assert wildcard["sinkhole"]["wildcards"] == ["*.bad.example"]
    assert wildcard["sinkhole"]["hosts"] == ["0.0.0.0 bad.example"]

    with pytest.raises(ValueError, match="sinkhole must be an object"):
        normalize_sinkhole("nope")
    with pytest.raises(ValueError, match="not a valid address"):
        normalize_sinkhole({"ip": "nope"})
    with pytest.raises(ValueError, match="not a valid domain"):
        normalize_sinkhole({"domains": ["bad domain"]})
    with pytest.raises(ValueError, match="at most 200"):
        normalize_sinkhole({"domains": [f"d{i}.example" for i in range(201)]})


def test_scrubber_strips_payloads_keeps_metadata_and_hashes() -> None:
    flows = normalize_flows(KIT["scrubber"]["flows"])
    assert flows[0]["protocol"] == "tcp"
    assert flows[0]["payload"] == b"GET /secret HTTP/1.1\r\n\r\n"

    result = analyze(scrubber=KIT["scrubber"])
    first = result["scrubber"]["flows"][0]
    assert "payload" not in first
    assert first["payload_removed"] is True
    assert first["payload_bytes"] == len(b"GET /secret HTTP/1.1\r\n\r\n")
    assert len(first["payload_sha256"]) == 64
    assert first["bytes"] == 2048 and first["packets"] == 8
    assert result["scrubber"]["flows"][1]["payload_bytes"] == 3
    assert result["scrubber"]["summary"] == {
        "flows": 2,
        "payload_flows": 2,
        "payload_bytes": first["payload_bytes"] + 3,
        "payloads_stripped": 2,
        "by_protocol": {
            "tcp": {
                "flows": 1,
                "payload_flows": 1,
                "payload_bytes": first["payload_bytes"],
            },
            "udp": {"flows": 1, "payload_flows": 1, "payload_bytes": 3},
        },
    }
    assert json.dumps(result)

    with pytest.raises(ValueError, match="flows must be a list"):
        normalize_flows("nope")
    with pytest.raises(ValueError, match="must be an object"):
        normalize_flows(["nope"])
    with pytest.raises(ValueError, match="payload_hex is not valid hex"):
        normalize_flows([{"payload_hex": "zz"}])
    with pytest.raises(ValueError, match="sport must be between"):
        normalize_flows([{"sport": 70000}])
    with pytest.raises(ValueError, match="at most 500"):
        normalize_flows([{} for _ in range(501)])
    with pytest.raises(ValueError, match="payload exceeds"):
        normalize_flows([{"payload": b"x" * (1024 * 1024 + 1)}])


def test_public_flow_issue_and_analyze_requires_input() -> None:
    result = analyze(
        scrubber={
            "flows": [
                {"src": "8.8.8.8", "dst": "1.1.1.1", "protocol": "udp"},
            ]
        }
    )
    assert result["issues"][0]["code"] == "public_flow"
    assert result["scrubber"]["summary"]["payload_flows"] == 0

    with pytest.raises(ValueError, match="at least one"):
        analyze()
    with pytest.raises(ValueError, match="at least one"):
        analyze(wireguard={}, shapers=[], sinkhole={}, scrubber={"flows": []})


def test_analyze_never_opens_a_socket(monkeypatch: Any) -> None:
    def no_socket(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", no_socket)
    monkeypatch.setattr(socket, "create_connection", no_socket)
    result = analyze(**KIT)
    assert result["summary"]["issues"] == 1
    assert result["sandbox"] is False


def test_to_ledger_dedups_and_defaults_severity() -> None:
    result = sandbox_result()
    rows = to_ledger("10.10.10.77", result)
    assert [row["name"] for row in rows] == [
        "lab-traffic-kit: public_endpoint: target",
        "lab-traffic-kit: public_sinkhole: 8.8.4.4",
    ]
    assert all(row["module"] == "lab-traffic-kit" for row in rows)
    assert all(row["cwe"] == "CWE-441" for row in rows)

    duplicate = {
        "issues": [
            {"code": "public_flow", "ref": "a", "severity": "nope"},
            {"code": "public_flow", "ref": "a", "severity": "LOW"},
        ]
    }
    rows = to_ledger("h", duplicate)
    assert len(rows) == 1
    assert rows[0]["severity"] == "MEDIUM"


def test_sandbox_result_is_canned_deterministic_and_json_safe() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["summary"]["peers"] == 2
    assert result["summary"]["shapers"] == 1
    assert result["summary"]["sinkhole_domains"] == 2
    assert result["summary"]["flows"] == 1
    assert result["summary"]["issues"] == 2
    assert result["scrubber"]["flows"][0]["payload_removed"] is True
    assert "GET / HTTP" not in json.dumps(result)
    assert len(to_ledger("10.10.10.5", result)) == 2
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


def test_router_sandbox_validation_and_ledger(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=True)
    response = client.post("/api/lab/traffic-kit", json={"shapers": [{}]})
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["summary"]["issues"] == 2
    assert client.post("/api/lab/traffic-kit", json={}).status_code == 400
    assert (
        client.post(
            "/api/lab/traffic-kit",
            json={"shapers": [{}], "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/lab/traffic-kit",
        json={
            "shapers": [{}],
            "host": "10.10.10.77",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 2
    assert "lab-traffic-kit" in str(
        client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    )

    out_of_scope = client.post(
        "/api/lab/traffic-kit",
        json={
            "shapers": [{}],
            "host": "203.0.113.9",
            "engagement_id": engagement["id"],
        },
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_router_real_plan_and_validation(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post("/api/lab/traffic-kit", json=KIT)
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["summary"]["peers"] == 2
    assert body["summary"]["issues"] == 1
    assert body["scrubber"]["flows"][0]["payload_removed"] is True
    assert "payload" not in body["scrubber"]["flows"][0]

    assert (
        client.post(
            "/api/lab/traffic-kit",
            json={"shapers": [{"loss_pct": 101}]},
        ).status_code
        == 400
    )
