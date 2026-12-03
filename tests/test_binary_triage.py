"""Backlog #89: offline YARA/AV/Ghidra/capa/firmware binary triage."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.binary_triage import (
    TriageRunner,
    analyze,
    derive_capabilities,
    normalize_av,
    normalize_binary,
    normalize_capa,
    normalize_firmware,
    normalize_yara,
    sandbox_result,
    to_ledger,
)

SAMPLE = {
    "path": "loot/router.bin",
    "sha256": "a" * 64,
    "size": 2048,
    "yara": [
        {
            "rule": "Demo_ELF_Backdoor",
            "namespace": "lab-rules",
            "tags": ["elf", "backdoor", "elf"],
            "severity": "high",
        },
        {"name": "Demo_String_Hit"},
    ],
    "clamav": [
        {
            "signature": "Unix.Malware.Demo-1",
            "category": "malware",
            "severity": "critical",
        }
    ],
    "ghidra": {
        "format": "ELF",
        "arch": "mips",
        "functions": ["main", "main", {"name": "run_persistence"}],
        "imports": ["socket", "connect", "execve", {"name": "ptrace"}],
    },
    "capa": [
        {
            "capability": "create process",
            "namespace": "host-interaction/process/create",
            "attack": ["T1059", "t1059"],
            "severity": "high",
        },
        {
            "capability": "reference anti-VM strings",
            "namespace": "anti-analysis/anti-vm/vm-detection",
            "attack": ["T1497.001"],
        },
    ],
    "firmware": {
        "format": "squashfs",
        "entries": [
            {"offset": "0x1000", "type": "filesystem", "description": "Squashfs"},
            {"start": 8192, "kind": "gzip", "name": "compressed kernel"},
        ],
        "sbom": [
            {
                "name": "dropbear",
                "version": "2019.78",
                "ecosystem": "firmware",
                "license": "MIT",
            },
            {"package": "busybox", "ver": "1.36.0", "type": "firmware"},
        ],
        "secrets": [
            {
                "kind": "private_key",
                "path": "/etc/dropbear/host_key",
                "value": "SECRET-VALUE-MUST-NOT-LEAK",
                "severity": "high",
            }
        ],
    },
}


def test_normalizers_accept_aliases_and_skip_empty() -> None:
    yara = normalize_yara(SAMPLE["yara"])
    assert [row["rule"] for row in yara] == ["Demo_ELF_Backdoor", "Demo_String_Hit"]
    assert yara[0]["tags"] == ["backdoor", "elf"]
    assert yara[1]["severity"] == "MEDIUM"
    av = normalize_av(SAMPLE["clamav"])
    assert av[0]["severity"] == "CRITICAL"
    assert normalize_av("Eicar-Test-Signature")[0]["severity"] == "HIGH"
    capa = normalize_capa(SAMPLE["capa"])
    assert capa[0]["techniques"] == ["T1059"]
    assert capa[1]["severity"] == "MEDIUM"
    binary = normalize_binary(SAMPLE["ghidra"])
    assert binary["functions"] == ["main", "run_persistence"]
    assert binary["imports"] == ["socket", "connect", "execve", "ptrace"]
    assert binary["format"] == "ELF"


def test_normalize_firmware_offsets_sbom_and_secret_values_are_ignored() -> None:
    firmware = normalize_firmware(SAMPLE["firmware"])
    assert [entry["offset"] for entry in firmware["entries"]] == [4096, 8192]
    assert firmware["entries"][0]["type"] == "filesystem"
    assert firmware["sbom"][0]["name"] == "dropbear"
    assert firmware["sbom"][1]["name"] == "busybox"
    assert firmware["secrets"][0]["kind"] == "private_key"
    assert "SECRET-VALUE-MUST-NOT-LEAK" not in json.dumps(firmware)
    assert (
        normalize_firmware({"entries": ["raw string entry"]})["entries"][0][
            "description"
        ]
        == "raw string entry"
    )


def test_derive_capabilities_from_tokens_and_capa_namespaces() -> None:
    caps = derive_capabilities(
        ["socket", "execve"],
        ["main", "sub_ptrace"],
        [
            {
                "capability": "create process",
                "namespace": "host-interaction/process/create",
                "techniques": ["T1059"],
                "severity": "MEDIUM",
            }
        ],
    )
    by_tag = {item["tag"]: item for item in caps}
    assert "network" in by_tag and "import:socket" in by_tag["network"]["sources"]
    assert "process_execution" in by_tag
    assert "anti_analysis" in by_tag
    assert by_tag["anti_analysis"]["severity"] == "HIGH"


def test_analyze_full_sample_dedupes_and_never_echoes_secret_values() -> None:
    result = analyze([SAMPLE])
    assert result["sandbox"] is False
    sample = result["samples"][0]
    assert sample["verdict"] == "malicious"
    assert sample["runner"] == {"name": "stub", "executed": False}
    assert result["runner"]["stub"] is True
    assert result["runner"]["runs"][0]["executed"] is False
    assert result["summary"] == {
        "samples": 1,
        "suspicious_samples": 1,
        "yara_matches": 2,
        "av_detections": 1,
        "capa_capabilities": 2,
        "capability_tags": 3,
        "firmware_entries": 2,
        "sbom_components": 2,
        "firmware_secrets": 1,
        "findings": 7,
        "by_severity": {
            "CRITICAL": 1,
            "HIGH": 4,
            "MEDIUM": 2,
            "LOW": 0,
            "INFO": 0,
        },
        "issues": 0,
        "runner_stub": True,
        "tools_executed": 0,
    }
    assert result["sbom"][0]["name"] == "dropbear"
    assert result["secrets"][0]["kind"] == "private_key"
    assert "SECRET-VALUE-MUST-NOT-LEAK" not in json.dumps(result)
    json.dumps(result)


def test_analyze_issues_validation_and_runner_injection() -> None:
    result = analyze(
        [
            {"path": "empty.bin", "sha256": "not-hex"},
            {"path": "clean.bin", "sha256": "b" * 64},
        ]
    )
    codes = [issue["code"] for issue in result["issues"]]
    assert codes == [
        "bad_sha256",
        "missing_sha256",
        "no_evidence",
        "no_evidence",
    ]
    assert result["samples"][0]["verdict"] == "unknown"
    assert result["samples"][1]["verdict"] == "unknown"

    class FakeRunner(TriageRunner):
        name = "offline-fixture"

        def collect(self, sample: dict[str, Any]) -> dict[str, Any]:
            return {
                "sample": sample["path"],
                "executed": False,
                "status": "fixture",
                "output": {"yara": [{"rule": "Fixture_Rule"}]},
            }

    injected = analyze([{"path": "fixture.bin"}], runner=FakeRunner())
    assert injected["samples"][0]["yara"][0]["rule"] == "Fixture_Rule"
    assert injected["runner"]["name"] == "offline-fixture"

    with pytest.raises(ValueError, match="samples must be a list"):
        analyze("nope")
    with pytest.raises(ValueError, match="at least one sample"):
        analyze([])
    with pytest.raises(ValueError, match="at most 100"):
        analyze([{} for _ in range(101)])
    with pytest.raises(ValueError, match="must be an object"):
        analyze(["nope"])
    with pytest.raises(ValueError, match="ghidra must be an object"):
        analyze([{"ghidra": "nope"}])
    with pytest.raises(ValueError, match="firmware must be an object"):
        analyze([{"firmware": "nope"}])
    with pytest.raises(ValueError, match="yara must be a list"):
        analyze([{"yara": 3}])
    with pytest.raises(ValueError, match="firmware offset must be a number"):
        analyze([{"firmware": {"entries": [{"offset": "bad"}]}}])
    with pytest.raises(ValueError, match="at most 500"):
        analyze([{"yara": [{"rule": "x"}] * 501}])


def test_ledger_rows_deduped_and_cwe_tagged() -> None:
    result = analyze([SAMPLE])
    rows = to_ledger("10.10.10.5", result)
    assert len(rows) == 7
    assert all(row["host"] == "10.10.10.5" for row in rows)
    assert all(row["module"] == "binary-triage" for row in rows)
    assert {row["cwe"] for row in rows} == {
        "CWE-506",
        "CWE-693",
        "CWE-798",
    }
    duplicate = {"findings": result["findings"] + result["findings"]}
    assert len(to_ledger("host", duplicate)) == 7
    fallback = to_ledger(
        "host", {"findings": [{"kind": "other", "name": "x", "severity": "odd"}]}
    )
    assert fallback[0]["severity"] == "MEDIUM"
    assert fallback[0]["cwe"] == "CWE-693"


def test_sandbox_result_is_canned_deterministic_and_redacted() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["summary"]["samples"] == 1
    assert result["summary"]["suspicious_samples"] == 1
    assert result["summary"]["sbom_components"] == 1
    assert result["summary"]["firmware_secrets"] == 1
    assert result["samples"][0]["capabilities"]
    assert "REDACTED-BY-DESIGN" not in json.dumps(result)
    assert len(to_ledger("10.10.10.5", result)) == result["summary"]["findings"]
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


def test_router_sandbox_validation_ledger_and_scope(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=True)
    response = client.post(
        "/api/source/binary-triage", json={"samples": [{"path": "x"}]}
    )
    assert response.status_code == 200
    assert response.json()["sandbox"] is True
    assert response.json()["summary"]["samples"] == 1
    assert client.post("/api/source/binary-triage", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/binary-triage",
            json={"samples": [{"path": "x"}], "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/binary-triage",
        json={
            "samples": [SAMPLE],
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    expected = response.json()["summary"]["findings"]
    assert expected == 6
    assert response.json()["ingested"] == expected
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("binary-triage:") for row in vulns["vulns"])

    out_of_scope = client.post(
        "/api/source/binary-triage",
        json={
            "samples": [SAMPLE],
            "host": "203.0.113.9",
            "engagement_id": engagement["id"],
        },
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_router_real_analysis_and_bad_input(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post("/api/source/binary-triage", json={"samples": [SAMPLE]})
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["samples"][0]["verdict"] == "malicious"
    assert body["runner"]["runs"][0]["executed"] is False
    assert (
        client.post("/api/source/binary-triage", json={"samples": ["nope"]}).status_code
        == 400
    )
