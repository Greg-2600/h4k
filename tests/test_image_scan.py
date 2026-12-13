"""Backlog #46: container image vulnerability ingest (offline trivy JSON)."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.image_scan import (
    LIMITATIONS,
    SEVERITIES,
    analyze,
    sandbox_result,
    to_ledger,
)

TRIVY_REPORT: dict[str, Any] = {
    "SchemaVersion": 2,
    "ArtifactName": "h4k-lab/webapp:1.2.3",
    "ArtifactType": "container_image",
    "Metadata": {
        "ImageID": "sha256:abc",
        "RepoTags": ["h4k-lab/webapp:1.2.3", "h4k-lab/webapp:latest"],
        "OS": "debian",
        "Architecture": "amd64",
    },
    "Results": [
        {
            "Target": "h4k-lab/webapp:1.2.3 (debian 11.6)",
            "Class": "os-pkgs",
            "Type": "debian",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2022-0002",
                    "PkgName": "zlib1g",
                    "InstalledVersion": "1.2.11",
                    "Severity": "MEDIUM",
                    "Title": "zlib issue",
                    "CVSS": {"nvd": {"V3Score": 5.5}},
                },
                {
                    "VulnerabilityID": "CVE-2021-3156",
                    "PkgName": "sudo",
                    "InstalledVersion": "1.9.5p1",
                    "FixedVersion": "1.9.5p2",
                    "Severity": "high",
                    "Title": "sudo overflow",
                    "CVSS": {"nvd": {"V3Score": 7.8}, "redhat": {"V3Score": 8.2}},
                },
                {
                    # duplicate of the sudo finding above
                    "VulnerabilityID": "CVE-2021-3156",
                    "PkgName": "sudo",
                    "InstalledVersion": "1.9.5p1",
                    "FixedVersion": "1.9.5p2",
                    "Severity": "HIGH",
                },
            ],
        },
        {
            "Target": "app/package-lock.json",
            "Class": "lang-pkgs",
            "Type": "npm",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2021-23337",
                    "PkgName": "lodash",
                    "InstalledVersion": "4.17.20",
                    "FixedVersion": "4.17.21",
                    "Severity": "weird",
                    "Title": "lodash command injection",
                    "CVSS": {"nvd": {"V2Score": 6.5}},
                }
            ],
        },
        {
            "Target": "empty",
            "Class": "lang-pkgs",
            "Type": "npm",
            "Vulnerabilities": [],
        },
        {"Target": "malformed", "Vulnerabilities": "not-a-list"},
        "not-a-result",
    ],
}


def test_analyze_dedupes_ranks_and_summarizes() -> None:
    result = analyze(TRIVY_REPORT)
    assert result["image"] == {
        "name": "h4k-lab/webapp:1.2.3",
        "artifact_type": "container_image",
        "image_id": "sha256:abc",
        "repo_tags": ["h4k-lab/webapp:1.2.3", "h4k-lab/webapp:latest"],
        "os": "debian",
        "architecture": "amd64",
    }
    assert result["target_count"] == 2
    assert result["targets"] == [
        "app/package-lock.json",
        "h4k-lab/webapp:1.2.3 (debian 11.6)",
    ]
    assert result["package_count"] == 3
    assert result["vulnerability_count"] == 3
    assert result["fixable_count"] == 2
    assert result["omitted"] == 0
    assert result["severity_counts"] == {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 1,
        "LOW": 0,
        "UNKNOWN": 1,
    }
    # HIGH (8.2) before MEDIUM (5.5) before UNKNOWN (6.5)
    assert [finding["cve"] for finding in result["findings"]] == [
        "CVE-2021-3156",
        "CVE-2022-0002",
        "CVE-2021-23337",
    ]
    sudo = result["findings"][0]
    assert sudo["score"] == 8.2
    assert sudo["fixed"] is True
    assert result["findings"][2]["severity"] == "UNKNOWN"
    assert result["findings"][2]["fixed"] is True
    assert result["limitations"] == LIMITATIONS
    assert result["sandbox"] is False


def test_analyze_accepts_json_text_list_and_caps_findings() -> None:
    from_text = analyze(json.dumps(TRIVY_REPORT))
    assert from_text["vulnerability_count"] == 3

    from_list = analyze(TRIVY_REPORT["Results"])
    assert from_list["vulnerability_count"] == 3
    assert from_list["image"]["name"] == ""

    capped = analyze(TRIVY_REPORT, max_findings=1)
    assert capped["vulnerability_count"] == 3
    assert len(capped["findings"]) == 1
    assert capped["omitted"] == 2
    assert capped["severity_counts"]["HIGH"] == 1


def test_analyze_validation_and_zero_findings() -> None:
    assert analyze({"SchemaVersion": 2, "Results": []})["vulnerability_count"] == 0
    with pytest.raises(ValueError, match="required"):
        analyze("")
    with pytest.raises(ValueError, match="valid JSON"):
        analyze("not json")
    with pytest.raises(ValueError, match="not a trivy"):
        analyze({"hello": "world"})
    with pytest.raises(ValueError, match="Results must be a list"):
        analyze({"Results": "nope"})
    with pytest.raises(ValueError, match="must be >= 1"):
        analyze(TRIVY_REPORT, max_findings=0)


def test_to_ledger_maps_every_finding() -> None:
    rows = to_ledger("10.10.10.77", analyze(TRIVY_REPORT))
    assert len(rows) == 3
    first = rows[0]
    assert first["host"] == "10.10.10.77"
    assert first["name"] == "CVE-2021-3156 sudo 1.9.5p1"
    assert first["severity"] == "HIGH"
    assert first["module"] == "container-image"
    assert first["reference"] == "CVE-2021-3156"
    assert first["cwe"] == "CWE-1395"
    assert "fixed=1.9.5p2" in first["detail"]
    assert "target=h4k-lab/webapp:1.2.3 (debian 11.6)" in first["detail"]


def test_sandbox_result_is_deterministic() -> None:
    result = sandbox_result()
    assert result["sandbox"] is True
    assert result["vulnerability_count"] == 3
    assert result["image"]["name"] == "h4k-lab/webapp:1.2.3"
    assert len(to_ledger("h", result)) == 3
    assert set(result["severity_counts"]) == set(SEVERITIES)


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
    response = client.post(
        "/api/source/container-image-scan",
        json={"report": TRIVY_REPORT},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["vulnerability_count"] == 3
    assert body["ingested"] == 0

    assert client.post("/api/source/container-image-scan", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/container-image-scan",
            json={"report": TRIVY_REPORT, "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/container-image-scan",
        json={
            "report": TRIVY_REPORT,
            "host": "10.10.10.77",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 3
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert "container-image" in str(vulns)
    assert "CVE-2021-3156" in str(vulns)

    out_of_scope = client.post(
        "/api/source/container-image-scan",
        json={
            "report": TRIVY_REPORT,
            "host": "203.0.113.9",
            "engagement_id": engagement["id"],
        },
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_router_real_analysis_and_json_text(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post(
        "/api/source/container-image-scan",
        json={"report_json": json.dumps(TRIVY_REPORT), "max_findings": 2},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["vulnerability_count"] == 3
    assert len(body["findings"]) == 2
    assert body["omitted"] == 1

    bad_json = client.post(
        "/api/source/container-image-scan",
        json={"report_json": "{not-json"},
    )
    assert bad_json.status_code == 400
    not_trivy = client.post(
        "/api/source/container-image-scan",
        json={"report": {"hello": "world"}},
    )
    assert not_trivy.status_code == 400
