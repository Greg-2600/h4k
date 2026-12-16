"""Next up: offline, receipt-only NTLM relay lab plan."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.ad_tools import ADToolsService
from services.ntlm_relay_plan import (
    MAX_TARGETS,
    RelayRunner,
    analyze,
    normalize_targets,
    sandbox_result,
    to_ledger,
)

BASE = {
    "interface": "eth0",
    "domain": "Lab.Local",
    "dc_ip": "10.10.10.10",
    "targets": ["smb://10.10.10.20", "10.10.10.30:445"],
    "timeout_seconds": 300,
}


def _steps(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {step["id"]: step for step in result["steps"]}


def test_plan_renders_deterministic_steps_targets_and_cancellation() -> None:
    result = analyze(**BASE)
    assert result["interface"] == "eth0"
    assert result["domain"] == "lab.local"
    assert result["dc_ip"] == "10.10.10.10"
    assert result["read_only"] is True
    assert result["sandbox"] is False
    assert result["execution"] == {
        "mode": "receipt-only",
        "executed": False,
        "sent": 0,
        "operator_started": False,
        "requires_operator_opt_in": True,
        "note": "Plan only: no tool is started, no packet is sent and no file is "
        "written; the operator explicitly starts each step on the lab host.",
    }
    assert result["summary"] == {
        "steps": 3,
        "targets": 2,
        "cancel_commands": 3,
        "issues": 0,
        "executed": False,
        "sent": 0,
    }

    steps = _steps(result)
    assert list(steps) == ["mitm6", "ntlmrelayx", "secretsdump"]
    assert steps["mitm6"]["argv"] == ["mitm6", "-i", "eth0", "-d", "lab.local"]
    assert steps["ntlmrelayx"]["argv"][:4] == [
        "impacket-ntlmrelayx",
        "-tf",
        "h4k-ntlmrelay-targets.txt",
        "-smb2support",
    ]
    assert steps["secretsdump"]["argv"] == [
        "impacket-secretsdump",
        "-just-dc-ntlm",
        "-outputfile",
        "h4k-relay-secrets",
        "lab.local/<RELAYED_ACCOUNT>@10.10.10.10",
    ]
    assert all(step["operator_started"] is True for step in steps.values())
    assert all(step["timeout_seconds"] == 300 for step in steps.values())

    artifact = result["artifacts"][0]
    assert artifact["name"] == "h4k-ntlmrelay-targets.txt"
    assert artifact["written"] is False
    assert artifact["content"] == ("smb://10.10.10.20:445\nsmb://10.10.10.30:445\n")
    assert result["targets"] == [
        {"scheme": "smb", "host": "10.10.10.20", "port": 445},
        {"scheme": "smb", "host": "10.10.10.30", "port": 445},
    ]

    assert result["cancel"]["supported"] is True
    assert result["cancel"]["operator_triggered"] is True
    assert result["cancel"]["commands"] == [
        "pkill -INT -x mitm6",
        "pkill -INT -f impacket-ntlmrelayx",
        "pkill -INT -f impacket-secretsdump",
    ]
    assert [step["id"] for step in result["cancel"]["steps"]] == [
        "mitm6",
        "ntlmrelayx",
        "secretsdump",
    ]
    assert result["cancel"]["cleanup"]
    assert analyze(**BASE) == result


def test_targets_sort_dedupe_schemes_ipv6_and_dict_rows() -> None:
    targets, notes = normalize_targets(
        [
            {"host": "10.10.10.10", "scheme": "ldaps"},
            "ldaps://10.10.10.10:636",
            "http://10.10.10.20",
            "https://[fd00::20]:8443",
            "10.10.10.30",
        ]
    )
    assert notes == ["dropped 1 duplicate relay target(s)"]
    assert targets == [
        {"scheme": "http", "host": "10.10.10.20", "port": 80},
        {"scheme": "https", "host": "fd00::20", "port": 8443},
        {"scheme": "ldaps", "host": "10.10.10.10", "port": 636},
        {"scheme": "smb", "host": "10.10.10.30", "port": 445},
    ]
    result = analyze(
        interface="ens3", domain="lab.local", dc_ip="fd00::10", targets=targets
    )
    assert result["dc_ip"] == "fd00::10"
    assert result["artifacts"][0]["content"].startswith("http://10.10.10.20:80\n")
    assert "https://[fd00::20]:8443" in result["artifacts"][0]["content"]
    assert result["steps"][2]["argv"][-1] == "lab.local/<RELAYED_ACCOUNT>@fd00::10"


def test_public_target_and_dc_are_flagged_as_lab_escape() -> None:
    result = analyze(
        domain="lab.local",
        dc_ip="8.8.8.8",
        targets=["smb://8.8.8.4", "smb://10.10.10.20", "dc01.lab.local"],
    )
    codes = [
        (issue["code"], issue["ref"], issue["severity"]) for issue in result["issues"]
    ]
    assert codes == [
        ("public_target", "smb://8.8.8.4:445", "HIGH"),
        ("public_dc", "8.8.8.8", "HIGH"),
    ]
    # Hostnames are not resolved offline and must not be guessed public.
    assert result["issues"][0]["detail"]
    assert result["summary"]["issues"] == 2

    rows = to_ledger("10.10.10.5", result)
    assert [row["name"] for row in rows] == [
        "ntlm-relay-plan: public_target: smb://8.8.8.4:445",
        "ntlm-relay-plan: public_dc: 8.8.8.8",
    ]
    assert all(row["host"] == "10.10.10.5" for row in rows)
    assert all(row["module"] == "ntlm-relay-plan" for row in rows)
    assert all(row["severity"] == "HIGH" for row in rows)
    assert all(row["cwe"] == "CWE-294" for row in rows)
    assert all("T1557.001" in row["reference"] for row in rows)


def test_to_ledger_dedupes_and_filters_bad_shapes() -> None:
    rows = to_ledger(
        "10.0.0.1",
        {
            "issues": [
                {"code": "public_target", "ref": "8.8.8.8", "severity": "LOW"},
                {"code": "public_target", "ref": "8.8.8.8", "severity": "LOW"},
                {"severity": "NOPE"},
            ]
        },
    )
    assert len(rows) == 2
    assert rows[0]["severity"] == "LOW"
    assert rows[1]["severity"] == "HIGH"
    assert rows[1]["detail"] == ""


def test_validation_rejects_bad_plan_inputs() -> None:
    with pytest.raises(ValueError, match="domain is required"):
        analyze(dc_ip="10.0.0.1", targets=["10.0.0.2"])
    with pytest.raises(ValueError, match="domain must be a DNS domain name, not an IP"):
        analyze(domain="10.0.0.1", dc_ip="10.0.0.1", targets=["10.0.0.2"])
    with pytest.raises(ValueError, match="domain must be a valid DNS domain name"):
        analyze(domain="bad domain!", dc_ip="10.0.0.1", targets=["10.0.0.2"])
    with pytest.raises(ValueError, match="dc_ip is required"):
        analyze(domain="lab.local", targets=["10.0.0.2"])
    with pytest.raises(ValueError, match="dc_ip must be an IP address"):
        analyze(domain="lab.local", dc_ip="dc01.lab.local", targets=["10.0.0.2"])
    with pytest.raises(ValueError, match="interface must be"):
        analyze(
            interface="bad iface",
            domain="lab.local",
            dc_ip="10.0.0.1",
            targets=["10.0.0.2"],
        )
    with pytest.raises(ValueError, match="at most 64 relay targets"):
        analyze(
            domain="lab.local",
            dc_ip="10.0.0.1",
            targets=[f"10.0.0.{i}" for i in range(MAX_TARGETS + 1)],
        )
    with pytest.raises(ValueError, match="at least one explicit relay target"):
        analyze(domain="lab.local", dc_ip="10.0.0.1", targets=[])
    with pytest.raises(ValueError, match="targets must be a list"):
        normalize_targets("10.0.0.1")
    with pytest.raises(ValueError, match="must be between 1 and 3600"):
        analyze(**{**BASE, "timeout_seconds": 0})
    with pytest.raises(ValueError, match="must be an integer"):
        analyze(**{**BASE, "timeout_seconds": True})
    with pytest.raises(ValueError, match="must be an integer"):
        analyze(**{**BASE, "timeout_seconds": "soon"})
    with pytest.raises(ValueError, match="must be an integer"):
        analyze(**{**BASE, "timeout_seconds": 1.5})
    with pytest.raises(ValueError, match="at least one explicit relay target"):
        normalize_targets(None)
    with pytest.raises(ValueError, match="at least one explicit relay target"):
        normalize_targets(())

    target_errors = [
        ("", "targets\\[0\\] is required"),
        ("ftp://10.0.0.2", "scheme must be one of"),
        ("smb://10.0.0.2:notaport", "invalid port"),
        ("smb://10.0.0.2:70000", "port must be between"),
        ("smb://bad host", "invalid host characters"),
        ("smb://-bad.example", "not a valid IP address or hostname"),
        ("smb://[fd00::1", "malformed IPv6 brackets"),
        ("smb://[fd00::1]:x", "invalid port"),
        ({"host": ""}, "targets\\[0\\].host is required"),
        ({"host": "10.0.0.2", "scheme": "nope"}, "scheme must be one of"),
        ({"host": "10.0.0.2", "port": 0}, "port must be between"),
        (123, "must be a string or object"),
    ]
    for raw, pattern in target_errors:
        with pytest.raises(ValueError, match=pattern):
            normalize_targets([raw])


def test_relay_runner_is_receipt_only_and_cancel_is_explicit() -> None:
    plan = analyze(**BASE)
    runner = RelayRunner()
    started = runner.start(plan)
    assert started["mode"] == "receipt-only"
    assert started["executed"] is False
    assert started["sent"] == 0
    assert started["started"] == 0
    assert started["steps"] == ["mitm6", "ntlmrelayx", "secretsdump"]
    cancelled = runner.cancel(plan)
    assert cancelled["executed"] is False
    assert cancelled["sent"] == 0
    assert cancelled["cancelled"] is False
    assert cancelled["commands"] == plan["cancel"]["commands"]


def test_ad_tools_relay_chain_delegates_to_offline_plan(monkeypatch: Any) -> None:
    def _boom(*a: Any, **k: Any) -> Any:
        raise AssertionError("relay_chain must not execute external tools")

    monkeypatch.setattr("services.ad_tools.subprocess.run", _boom)
    result = ADToolsService().relay_chain(
        "eth0", "lab.local", "10.10.10.10", "u", "super-secret-password"
    )
    assert [step["id"] for step in result["steps"]] == [
        "mitm6",
        "ntlmrelayx",
        "secretsdump",
    ]
    assert result["execution"]["executed"] is False
    assert result["execution"]["sent"] == 0
    assert "super-secret-password" not in json.dumps(result)
    explicit = ADToolsService().relay_chain(
        "eth0",
        "lab.local",
        "10.10.10.10",
        targets=["smb://10.10.10.20"],
        timeout=120,
    )
    assert explicit["targets"][0]["host"] == "10.10.10.20"
    assert explicit["steps"][0]["timeout_seconds"] == 120


def test_sandbox_result_is_canned_and_deterministic() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["read_only"] is True
    assert result["execution"]["executed"] is False
    assert [step["id"] for step in result["steps"]] == [
        "mitm6",
        "ntlmrelayx",
        "secretsdump",
    ]
    assert result["summary"]["targets"] == 2
    assert result["issues"] == []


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


def test_router_sandbox_validation_and_ignores_secret_inputs(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=True)
    assert client.post("/api/source/ntlm-relay-plan", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/ntlm-relay-plan",
            json={
                "domain": "lab.local",
                "targets": ["10.0.0.2"],
                "dc_ip": "10.0.0.1",
                "engagement_id": "nope",
            },
        ).status_code
        == 404
    )
    response = client.post(
        "/api/source/ntlm-relay-plan",
        json={
            "domain": "lab.local",
            "dc_ip": "10.0.0.1",
            "targets": ["smb://10.0.0.2"],
            "password": "never-echo-this-secret",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["domain"] == "lab.local"
    assert body["execution"]["executed"] is False
    assert body["summary"]["steps"] == 3
    assert "never-echo-this-secret" not in response.text


def test_router_real_plan_scope_validation_and_ledger(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    payload = {
        "interface": "eth0",
        "domain": "lab.local",
        "dc_ip": "10.10.10.10",
        "targets": ["smb://10.10.10.20"],
        "timeout_seconds": 120,
    }
    response = client.post("/api/source/ntlm-relay-plan", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["read_only"] is True
    assert body["execution"] == {
        "mode": "receipt-only",
        "executed": False,
        "sent": 0,
        "operator_started": False,
        "requires_operator_opt_in": True,
        "note": "Plan only: no tool is started, no packet is sent and no file is "
        "written; the operator explicitly starts each step on the lab host.",
    }
    assert body["steps"][0]["argv"] == ["mitm6", "-i", "eth0", "-d", "lab.local"]

    assert (
        client.post(
            "/api/source/ntlm-relay-plan",
            json={**payload, "targets": []},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/ntlm-relay-plan",
            json={**payload, "domain": "not a domain"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/ntlm-relay-plan",
            json={**payload, "dc_ip": "not-an-ip"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/ntlm-relay-plan",
            json={**payload, "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post(
        "/api/engagement", json={"name": "relay-lab", "scope": ["10.10.10.0/24"]}
    ).json()
    ledger_payload = {
        **payload,
        "targets": ["smb://8.8.8.8"],
        "host": "10.10.10.5",
        "engagement_id": engagement["id"],
    }
    response = client.post("/api/source/ntlm-relay-plan", json=ledger_payload)
    assert response.status_code == 200
    assert response.json()["ingested"] == 1
    assert response.json()["skipped_out_of_scope"] == []
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(
        row["name"] == "ntlm-relay-plan: public_target: smb://8.8.8.8:445"
        for row in vulns["vulns"]
    )

    second = client.post(
        "/api/engagement", json={"name": "relay-lab-2", "scope": ["10.10.10.0/24"]}
    ).json()
    out_of_scope = client.post(
        "/api/source/ntlm-relay-plan",
        json={
            **ledger_payload,
            "host": "203.0.113.9",
            "engagement_id": second["id"],
        },
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_ui_exposes_the_ntlm_relay_lab_plan_card() -> None:
    from pathlib import Path

    web = Path(__file__).resolve().parents[1] / "h4k" / "web"
    html = (web / "index.html").read_text(encoding="utf-8")
    js = (web / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-ntlm-relay-plan"' in html
    assert 'data-testid="btn-ntlm-relay-plan"' in html
    for ident in (
        "ntlm-relay-interface",
        "ntlm-relay-domain",
        "ntlm-relay-dc-ip",
        "ntlm-relay-host",
        "ntlm-relay-targets",
        "ntlm-relay-timeout",
        "ntlm-relay-status",
        "ntlm-relay-body",
    ):
        assert f'id="{ident}"' in html
        assert f'data-testid="{ident}"' in html
    assert "nothing is started or written" in html.lower()
    assert "$('btn-ntlm-relay-plan').addEventListener('click', runNtlmRelayPlan)" in js
    assert "'/api/source/ntlm-relay-plan'" in js
    assert 'data-testid="ntlm-relay-result"' in js
    assert 'data-testid="ntlm-relay-step"' in js
    assert 'data-testid="ntlm-relay-issue"' in js
    assert 'data-cmd="ntlmrelay"' in html
    assert "res.execution" in js
    assert "receipt-only" in js
    assert "res.sandbox" in js
    assert "res.issues" in js
    render_js = js.split("function renderNtlmRelayPlan")[1].split(
        "async function runNtlmRelayPlan"
    )[0]
    # Readout shows argv, cancellation and lab-escape issues only — no raw
    # request body, credential fields or secret values.
    assert "password" not in render_js.lower()
    assert "secret" not in render_js.lower()
    assert "payload" not in render_js
