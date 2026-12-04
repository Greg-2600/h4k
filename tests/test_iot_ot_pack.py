"""Backlog #90: offline IoT/OT pack (creds + Modbus/S7 + BACnet/MQTT + CoAP/SIP)."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.iot_ot_pack import (
    DEFAULT_CREDENTIALS,
    ProbeRunner,
    analyze,
    match_credentials,
    normalize_bacnet,
    normalize_coap,
    normalize_devices,
    normalize_modbus,
    normalize_mqtt,
    normalize_s7,
    normalize_sip,
    sandbox_result,
    to_ledger,
)

OBS = {
    "devices": [
        {
            "host": "10.10.10.40",
            "vendor": "generic-camera",
            "product": "camera",
            "kind": "Camera",
            "protocols": ["modbus", "HTTP", "modbus"],
            "ports": [502, 80],
            "anonymous": False,
        },
        {
            "ip": "10.10.10.41",
            "vendor": "generic-printer",
            "product": "printer",
            "protocols": "mqtt",
            "anonymous": True,
        },
    ],
    "credentials": [
        {
            "host": "10.10.10.40",
            "username": "admin",
            "password": "admin",
            "success": True,
        },
        {
            "host": "10.10.10.40",
            "username": "root",
            "password": "root",
        },
        {"host": "10.10.10.40", "username": "admin", "password": "wrong"},
        {
            "host": "10.10.10.40",
            "username": "admin",
            "password": "12345",
            "success": False,
        },
        {"password": "x"},
    ],
    "modbus": [
        {"host": "10.10.10.40", "function": 3, "address": 0, "count": 4},
        {"host": "10.10.10.40", "function": 6, "address": 1, "count": 1},
        {"host": "10.10.10.40", "function": 99},
    ],
    "s7": [
        {"host": "10.10.10.42", "area": "db", "db": 1, "start": 0, "length": 2},
        {"host": "10.10.10.42", "area": "I", "write": True},
    ],
    "bacnet": {
        "objects": [
            {"device": 1, "object_type": "analogInput", "instance": 2, "name": "temp"},
            {"name": "raw"},
        ],
        "subscriptions": [{"object_type": "analogInput", "instance": 2}],
    },
    "mqtt": {
        "subscriptions": ["lab/#", {"topic": "plant/+", "qos": 1}],
        "messages": [{"topic": "plant/1", "bytes": 12}],
        "anonymous": True,
    },
    "coap": [
        {"host": "10.10.10.40", "path": "/.well-known/core"},
        {"host": "10.10.10.40", "method": "POST"},
        "10.10.10.44",
    ],
    "sip": {"targets": [{"host": "10.10.10.43"}]},
}


def test_normalizers_accept_aliases_and_skip_empty() -> None:
    devices = normalize_devices(OBS["devices"])
    assert devices[0]["host"] == "10.10.10.40"
    assert devices[0]["protocols"] == ["http", "modbus"]
    assert devices[0]["ports"] == [80, 502]
    assert devices[1]["host"] == "10.10.10.41"
    assert devices[1]["protocols"] == ["mqtt"]
    assert devices[1]["anonymous"] is True


def test_default_credential_matching_is_offline_and_never_echoes_passwords() -> None:
    devices = normalize_devices(OBS["devices"])
    hits, issues = match_credentials(OBS["credentials"], devices)
    assert [row["username"] for row in hits] == ["admin", "root"]
    assert all(row["default"] is True for row in hits)
    assert [issue["code"] for issue in issues] == ["missing_username"]
    assert "12345" not in json.dumps(hits)
    assert "wrong" not in json.dumps(hits)
    assert DEFAULT_CREDENTIALS


def test_modbus_and_s7_read_only_plans_refuse_writes() -> None:
    modbus, modbus_issues = normalize_modbus(OBS["modbus"])
    assert [row["allowed"] for row in modbus] == [True, False, False]
    assert modbus[0]["kind"] == "holding_registers"
    assert modbus[1]["kind"] == "write_single_register"
    assert modbus[2]["kind"] == "unsupported"
    assert [issue["code"] for issue in modbus_issues] == [
        "write_refused",
        "unsupported_function",
    ]

    s7, s7_issues = normalize_s7(OBS["s7"])
    assert [row["allowed"] for row in s7] == [True, False]
    assert s7[0]["area"] == "DB"
    assert s7_issues[0]["code"] == "write_refused"


def test_bacnet_mqtt_coap_and_sip_normalization() -> None:
    bacnet = normalize_bacnet(OBS["bacnet"])
    assert bacnet["passive"] is True
    assert [row["name"] for row in bacnet["objects"]] == ["temp", "raw"]
    assert bacnet["subscriptions"][0]["cov"] is True

    mqtt = normalize_mqtt(OBS["mqtt"])
    assert mqtt["passive"] is True
    assert [row["topic"] for row in mqtt["subscriptions"]] == ["lab/#", "plant/+"]
    assert mqtt["messages"][0]["bytes"] == 12
    assert mqtt["anonymous"] is True

    coap, coap_issues = normalize_coap(OBS["coap"])
    assert [row["method"] for row in coap] == ["GET", "POST", "GET"]
    assert [row["allowed"] for row in coap] == [True, False, True]
    assert coap_issues[0]["code"] == "method_refused"

    sip, sip_issues = normalize_sip(OBS["sip"])
    assert sip["enabled"] is False
    assert sip["targets"][0]["allowed"] is False
    assert sip_issues[0]["code"] == "opt_in_required"

    enabled, enabled_issues = normalize_sip(
        {"enabled": "yes", "targets": ["10.10.10.43"]}
    )
    assert enabled["targets"][0]["allowed"] is True
    assert enabled_issues == []


def test_analyze_is_deterministic_and_counts_protocols() -> None:
    result = analyze(**OBS)
    assert result["sandbox"] is False
    assert result["summary"] == {
        "devices": 2,
        "credentials": 2,
        "modbus_requests": 3,
        "modbus_allowed": 1,
        "s7_requests": 2,
        "s7_allowed": 1,
        "bacnet_objects": 2,
        "bacnet_subscriptions": 1,
        "mqtt_subscriptions": 2,
        "coap_probes": 3,
        "sip_targets": 1,
        "findings": 6,
        "by_severity": {
            "CRITICAL": 0,
            "HIGH": 6,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0,
        },
        "issues": 6,
        "runner_stub": True,
        "packets_sent": 0,
    }
    assert result["runner"]["stub"] is True
    assert all(run["sent"] is False for run in result["runner"]["runs"])
    assert all(run["executed"] is False for run in result["runner"]["runs"])
    assert "admin" in json.dumps(result["credentials"])
    assert "12345" not in json.dumps(result)
    assert "wrong" not in json.dumps(result)
    json.dumps(result)


def test_analyze_validation_and_runner_injection() -> None:
    with pytest.raises(ValueError, match="at least one"):
        analyze()
    with pytest.raises(ValueError, match="devices must be a list"):
        analyze(devices=3)
    with pytest.raises(ValueError, match="must be an object"):
        analyze(devices=["nope"])
    with pytest.raises(ValueError, match="at most 500"):
        analyze(devices=[{} for _ in range(501)])
    with pytest.raises(ValueError, match=r"modbus\.function"):
        analyze(modbus=[{}])
    with pytest.raises(ValueError, match=r"s7\.area"):
        analyze(s7=[{"area": "X"}])
    with pytest.raises(ValueError, match="bacnet must be an object"):
        analyze(bacnet="nope")
    with pytest.raises(ValueError, match="mqtt must be an object"):
        analyze(mqtt="nope")
    with pytest.raises(ValueError, match="sip must be an object"):
        analyze(sip="nope")
    with pytest.raises(ValueError, match="credentials\\[0\\] must be an object"):
        analyze(credentials=["nope"])

    class FakeRunner(ProbeRunner):
        name = "offline-fixture"

        def plan(self, protocol: str, target: dict[str, Any]) -> dict[str, Any]:
            return {
                "protocol": protocol,
                "sent": False,
                "executed": False,
                "status": "fixture",
            }

    injected = analyze(modbus=[{"function": 1}], runner=FakeRunner())
    assert injected["runner"]["name"] == "offline-fixture"
    assert injected["runner"]["runs"][0]["protocol"] == "modbus"


def test_ledger_rows_deduped_cwe_tagged_and_host_scoped() -> None:
    result = analyze(**OBS)
    rows = to_ledger("203.0.113.9", result)
    assert len(rows) == 6
    assert {row["host"] for row in rows} == {
        "10.10.10.40",
        "10.10.10.41",
        "203.0.113.9",
    }
    assert all(row["module"] == "iot-ot" for row in rows)
    assert {row["cwe"] for row in rows} == {"CWE-1392", "CWE-306"}
    duplicate = {"findings": result["findings"] + result["findings"]}
    assert len(to_ledger("host", duplicate)) == 6
    fallback = to_ledger(
        "host", {"findings": [{"kind": "other", "name": "x", "severity": "odd"}]}
    )
    assert fallback[0]["severity"] == "MEDIUM"
    assert fallback[0]["cwe"] == "CWE-306"


def test_sandbox_result_is_canned_deterministic_and_offline() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["summary"]["devices"] == 2
    assert result["summary"]["findings"] == 4
    assert result["summary"]["packets_sent"] == 0
    assert result["sip"]["enabled"] is True
    assert result["mqtt"]["anonymous"] is True
    assert len(to_ledger("10.10.10.40", result)) == 4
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
    assert client.post("/api/source/iot-ot", json={}).status_code == 400
    response = client.post(
        "/api/source/iot-ot", json={"devices": [{"host": "10.10.10.40"}]}
    )
    assert response.status_code == 200
    assert response.json()["sandbox"] is True
    assert response.json()["summary"]["devices"] == 2
    assert response.json()["summary"]["packets_sent"] == 0
    assert (
        client.post(
            "/api/source/iot-ot",
            json={"devices": [{"host": "x"}], "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/iot-ot",
        json={
            "devices": [{"host": "10.10.10.40"}],
            "host": "10.10.10.40",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 4
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("iot-ot:") for row in vulns["vulns"])


def test_router_real_analysis_scope_and_bad_input(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post("/api/source/iot-ot", json=OBS)
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["summary"]["findings"] == 6
    assert body["runner"]["runs"][0]["sent"] is False
    assert "12345" not in response.text
    assert "wrong" not in response.text
    assert (
        client.post("/api/source/iot-ot", json={"devices": ["nope"]}).status_code == 400
    )
    assert (
        client.post(
            "/api/source/iot-ot",
            json={"devices": [{"host": "x"}], "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post(
        "/api/engagement",
        json={"name": "iot-lab", "scope": ["10.10.10.0/24"]},
    ).json()
    response = client.post(
        "/api/source/iot-ot",
        json={**OBS, "host": "10.10.10.40", "engagement_id": engagement["id"]},
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 6
    assert response.json()["skipped_out_of_scope"] == []

    engagement2 = client.post(
        "/api/engagement",
        json={"name": "iot-lab-2", "scope": ["10.10.10.0/24"]},
    ).json()
    out_of_scope = client.post(
        "/api/source/iot-ot",
        json={**OBS, "host": "203.0.113.9", "engagement_id": engagement2["id"]},
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 5
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_normalizer_edge_cases_are_rejected_or_skipped() -> None:
    with pytest.raises(ValueError, match="ports must be an integer"):
        normalize_devices([{"ports": [True]}])
    with pytest.raises(ValueError, match="ports must be non-negative"):
        normalize_devices([{"ports": [-1]}])
    with pytest.raises(ValueError, match="modbus\\[0\\] must be an object"):
        normalize_modbus(["nope"])
    with pytest.raises(ValueError, match="s7\\[0\\] must be an object"):
        normalize_s7(["nope"])
    with pytest.raises(ValueError, match="coap\\[0\\] must be an object"):
        normalize_coap([3])

    bacnet = normalize_bacnet(
        {
            "objects": ["raw", 3],
            "subscriptions": [3, {"object_type": "binaryInput"}],
        }
    )
    assert bacnet["objects"][0]["name"] == "raw"
    assert len(bacnet["objects"]) == 1
    assert len(bacnet["subscriptions"]) == 1

    mqtt = normalize_mqtt(
        {
            "subscriptions": [3, {"topic": ""}, {"topic": "ok", "qos": "1"}],
            "messages": [3, {"topic": "ok"}],
        }
    )
    assert [row["topic"] for row in mqtt["subscriptions"]] == ["ok"]
    assert mqtt["messages"][0]["topic"] == "ok"

    sip, issues = normalize_sip(
        {
            "enabled": True,
            "method": "REGISTER",
            "targets": [3, {"host": ""}, {"host": "10.10.10.43"}],
        }
    )
    assert [row["host"] for row in sip["targets"]] == ["10.10.10.43"]
    assert sip["targets"][0]["allowed"] is False
    assert issues[0]["code"] == "method_refused"

    devices = normalize_devices(
        [{"host": "10.10.10.40", "vendor": "generic-camera", "product": "camera"}]
    )
    hits, _ = match_credentials(
        [
            {
                "host": "10.10.10.40",
                "username": "admin",
                "password": "admin",
                "product": "router",
            }
        ],
        devices,
    )
    assert hits == []


def test_runner_contract_is_checked() -> None:
    class BadRunner(ProbeRunner):
        def plan(self, protocol: str, target: dict[str, Any]) -> Any:
            return "not-a-dict"

    with pytest.raises(ValueError, match="runner result must be an object"):
        analyze(modbus=[{"function": 3}], runner=BadRunner())
