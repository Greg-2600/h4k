"""Backlog #78: SIEM/SOAR handoff pack (offline CEF/LEEF/STIX + stub dispatch)."""

from __future__ import annotations

import json
import socket
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.siem_handoff import (
    CEF_SEVERITY,
    TARGETS,
    analyze,
    cef_lines,
    dispatch,
    leef_lines,
    normalize_findings,
    sandbox_result,
    stix_bundle,
    to_ledger,
)

FINDINGS = [
    {
        "name": "OpenSSH|default creds=bad",
        "severity": "HIGH",
        "host": "10.10.10.5",
        "port": 22,
        "service": "ssh",
        "module": "creds",
        "reference": "CWE-1392",
        "cwe": "1392",
        "detail": "line one\nline two",
    },
    {
        "name": "Outdated Apache",
        "severity": "medium",
        "host": "10.10.10.9",
        "reference": "CVE-2021-44790",
        "detail": "old banner",
    },
]


def test_normalize_dedupes_sorts_and_maps_severity() -> None:
    rows = normalize_findings([*FINDINGS, dict(FINDINGS[0])])
    assert len(rows) == 2
    assert [row["host"] for row in rows] == ["10.10.10.5", "10.10.10.9"]
    assert rows[0]["severity"] == "HIGH"
    assert rows[1]["severity"] == "MEDIUM"
    assert rows[0]["signature_id"] == rows[0]["signature_id"].upper()
    assert len(rows[0]["signature_id"]) == 8

    aliases = normalize_findings(
        [
            {"name": "a", "severity": "informational"},
            {"name": "b", "severity": "crit"},
            {"name": "c", "severity": "not-a-level"},
            {"name": "d", "ip": "192.0.2.1", "title": "name wins over title"},
        ]
    )
    assert [row["severity"] for row in aliases] == [
        "INFO",
        "CRITICAL",
        "UNKNOWN",
        "UNKNOWN",
    ]
    assert aliases[0]["name"] == "a"
    assert aliases[3]["host"] == "192.0.2.1"
    assert normalize_findings([{"title": "from title"}])[0]["name"] == "from title"


def test_normalize_validation() -> None:
    with pytest.raises(ValueError, match="must be a list"):
        normalize_findings({})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="at least one finding"):
        normalize_findings([])
    with pytest.raises(ValueError, match="at most 50 findings"):
        normalize_findings([{"name": str(i)} for i in range(51)])
    with pytest.raises(ValueError, match=r"findings\[0\] must be an object"):
        normalize_findings(["nope"])


def test_cef_lines_escape_delimiters_and_map_severity() -> None:
    rows = normalize_findings([FINDINGS[0]])
    line = cef_lines(rows)[0]
    assert line.startswith("CEF:0|h4k|h4k|1.0|")
    assert f"|OpenSSH\\|default creds\\=bad|{CEF_SEVERITY['HIGH']}|" in line
    assert "src=10.10.10.5" in line
    assert "spt=22" in line
    assert "cs2=CWE-1392" in line
    assert "msg=line one\\nline two" in line
    assert "cs1=creds" in line

    custom = cef_lines(rows, vendor="Acme", product="IDS", version="2")[0]
    assert custom.startswith("CEF:0|Acme|IDS|2|")
    levels = cef_lines(normalize_findings([{"name": "x", "severity": "critical"}]))
    assert "|x|10|" in levels[0]


def test_leef_lines_escape_and_sort_fields() -> None:
    rows = normalize_findings([FINDINGS[0]])
    line = leef_lines(rows)[0]
    assert line.startswith("LEEF:1.0|h4k|h4k|1.0|")
    header, pairs = line.split("\t", 1)
    assert header.endswith(rows[0]["signature_id"])
    keys = [pair.split("=", 1)[0] for pair in pairs.split("\t")]
    assert keys == sorted(keys)
    assert "detail=line one\\nline two" in pairs
    assert "src=10.10.10.5" in pairs
    assert "cwe=1392" in pairs


def test_stix_bundle_is_deterministic_with_stable_ids() -> None:
    rows = normalize_findings(FINDINGS)
    bundle = stix_bundle(rows)
    assert bundle == stix_bundle(rows)
    assert bundle["spec_version"] == "2.1"
    assert bundle["type"] == "bundle"
    assert bundle["id"].startswith("bundle--")
    assert [obj["type"] for obj in bundle["objects"]] == [
        "identity",
        "vulnerability",
        "vulnerability",
    ]
    identity, first, second = bundle["objects"]
    assert identity["name"] == "h4k"
    assert identity["created"] == identity["modified"]
    assert first["id"].startswith("vulnerability--")
    assert first["id"] != second["id"]
    assert first["x_h4k"]["host"] == "10.10.10.5"
    assert first["x_h4k"]["severity"] == "HIGH"
    assert {"source_name": "cwe", "external_id": "CWE-1392"} in first[
        "external_references"
    ]
    assert {"source_name": "cve", "external_id": "CVE-2021-44790"} in second[
        "external_references"
    ]
    assert {"source_name": "cwe", "external_id": "CWE-1104"} in stix_bundle(
        normalize_findings([{"name": "x", "cwe": "1104"}])
    )["objects"][1]["external_references"]
    json.dumps(bundle)


def test_dispatch_targets_are_stubs_and_never_send(
    monkeypatch: Any,
) -> None:
    def no_socket(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", no_socket)
    result = analyze(FINDINGS, target="thehive")
    receipt = result["dispatch"]
    assert receipt["delivered"] is False
    assert receipt["transport"] == "stub"
    assert receipt["status"] == "not_sent"
    assert receipt["target"] == "thehive"
    assert receipt["finding_count"] == 2
    assert "OpenSSH" not in json.dumps(receipt)
    assert set(TARGETS) >= {"misp", "thehive", "ticket", "webhook", "syslog"}
    assert dispatch(None, result)["status"] == "skipped"
    assert dispatch("misp", result) == dispatch("misp", result)
    with pytest.raises(ValueError, match="unknown dispatch target"):
        dispatch("real-internet", result)


def test_analyze_renders_all_formats() -> None:
    result = analyze(FINDINGS)
    assert result["sandbox"] is False
    assert len(result["cef"]) == len(result["leef"]) == 2
    assert result["summary"]["finding_count"] == 2
    assert result["summary"]["stix_objects"] == 3
    assert result["summary"]["dispatch_target"] is None
    assert "no network" in result["limitations"]
    assert "no model" in result["limitations"]
    json.dumps(result)
    assert analyze([{"name": "x", "severity": "HIGH"}])["dispatch"]["status"] == (
        "skipped"
    )


def test_to_ledger_records_counts_only() -> None:
    result = analyze(FINDINGS, target="misp")
    rows = to_ledger("10.10.10.5", result)
    assert len(rows) == 1
    row = rows[0]
    assert row["host"] == "10.10.10.5"
    assert row["severity"] == "INFO"
    assert row["module"] == "siem-handoff"
    assert "finding_count=2" in row["detail"]
    assert "nothing transmitted" in row["detail"]
    assert "OpenSSH" not in row["detail"]
    assert to_ledger("h", {})[0]["detail"].startswith("finding_count=0")


def test_sandbox_result_is_canned_and_deterministic() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["summary"]["finding_count"] == 2
    assert result["dispatch"]["transport"] == "stub"
    assert len(to_ledger("10.10.10.5", result)) == 1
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
    response = client.post("/api/source/siem-handoff", json={"findings": FINDINGS})
    assert response.status_code == 200
    assert response.json()["sandbox"] is True
    assert response.json()["summary"]["finding_count"] == 2
    assert client.post("/api/source/siem-handoff", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/siem-handoff",
            json={
                "findings": FINDINGS,
                "engagement_id": "nope",
            },
        ).status_code
        == 404
    )

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/siem-handoff",
        json={
            "findings": FINDINGS,
            "host": "10.10.10.77",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 1
    assert "siem-handoff" in str(
        client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    )

    out_of_scope = client.post(
        "/api/source/siem-handoff",
        json={
            "findings": FINDINGS,
            "host": "203.0.113.9",
            "engagement_id": engagement["id"],
        },
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_router_real_analysis_without_sandbox(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post(
        "/api/source/siem-handoff",
        json={
            "findings": FINDINGS,
            "target": "webhook",
            "vendor": "Acme",
            "product": "IDS",
            "version": "2",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["cef"][0].startswith("CEF:0|Acme|IDS|2|")
    assert body["leef"][0].startswith("LEEF:1.0|Acme|IDS|2|")
    assert body["stix"]["spec_version"] == "2.1"
    assert body["dispatch"]["delivered"] is False
    assert body["summary"]["dispatch_target"] == "webhook"
    assert (
        client.post(
            "/api/source/siem-handoff",
            json={"findings": FINDINGS, "target": "not-a-stub"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/siem-handoff",
            json={"findings": ["nope"]},
        ).status_code
        == 400
    )
