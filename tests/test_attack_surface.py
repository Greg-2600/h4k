"""Unit tests for the deterministic per-host attack-surface score.

Fully offline: a tiny in-memory store stands in for the engagement database, so
no clock, network, tool or live Metasploit daemon is involved.
"""

from __future__ import annotations

from typing import Any

from services.attack_surface import (
    CROWN_JEWEL_POINTS,
    MAX_SCORE,
    VERIFIED_CREDENTIAL_POINTS,
    build_attack_surface,
)


class _FakeStore:
    def __init__(
        self,
        *,
        assets: list[dict[str, Any]] | None = None,
        services: list[dict[str, Any]] | None = None,
        vulns: list[dict[str, Any]] | None = None,
        credentials: list[dict[str, Any]] | None = None,
        crown_jewels: list[dict[str, Any]] | None = None,
        shares: list[dict[str, Any]] | None = None,
    ) -> None:
        self._assets = assets or []
        self._services = services or []
        self._vulns = vulns or []
        self._credentials = credentials or []
        self._crown_jewels = crown_jewels or []
        self._shares = shares or []

    def assets(self, engagement_id: str) -> list[dict[str, Any]]:
        return self._assets

    def services(
        self, engagement_id: str, host: str | None = None
    ) -> list[dict[str, Any]]:
        return self._services

    def effective_vulns(self, engagement_id: str) -> list[dict[str, Any]]:
        return self._vulns

    def credentials(self, engagement_id: str) -> list[dict[str, Any]]:
        return self._credentials

    def list_crown_jewels(self, engagement_id: str) -> list[dict[str, Any]]:
        return self._crown_jewels

    def shares(self, engagement_id: str) -> list[dict[str, Any]]:
        return self._shares


def test_empty_engagement_has_no_hosts():
    result = build_attack_surface(_FakeStore(), "eng")
    assert result["hosts"] == []
    assert result["summary"] == {
        "hosts": 0,
        "scored": 0,
        "top": None,
        "top_score": 0,
        "bands": {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
            "none": 0,
        },
    }


def test_ranks_findings_exposure_credentials_objectives_and_shares():
    store = _FakeStore(
        assets=[
            {"host": "10.0.0.5", "hostname": "web01", "os": "linux"},
            {"host": "10.0.0.9", "hostname": "dc01", "os": "windows"},
            {"host": "10.0.0.7", "hostname": "quiet", "os": "linux"},
        ],
        services=[
            {"host": "10.0.0.5", "port": 22, "service": "ssh", "state": "open"},
            {"host": "10.0.0.5", "port": 445, "service": "smb", "state": "open"},
            {"host": "10.0.0.5", "port": 8080, "service": "http", "state": "open"},
            {"host": "10.0.0.9", "port": 22, "service": "ssh", "state": "open"},
            {"host": "10.0.0.9", "port": 3389, "service": "rdp", "state": "open"},
            {"host": "10.0.0.9", "port": 1433, "service": "mssql", "state": "open"},
            {"host": "10.0.0.9", "port": 80, "service": "http", "state": "open"},
            {"host": "10.0.0.7", "port": 22, "service": "ssh", "state": "open"},
        ],
        vulns=[
            {"host": "10.0.0.5", "name": "RCE", "severity": "critical"},
            {"host": "10.0.0.5", "name": "Leak", "severity": "high"},
            {"host": "10.0.0.7", "name": "Banner", "severity": "low"},
        ],
        credentials=[
            {
                "user": "root",
                "password": "not-echoed",
                "verified": True,
                "hosts": [{"host": "10.0.0.5"}],
            },
            {"user": "guest", "password": "no", "verified": False, "hosts": []},
        ],
        crown_jewels=[{"host": "10.0.0.9", "label": "Domain Controller"}],
        shares=[{"host": "10.0.0.9", "share": "SYSVOL"}],
    )

    result = build_attack_surface(store, "eng")

    assert [row["host"] for row in result["hosts"]] == [
        "10.0.0.5",
        "10.0.0.9",
        "10.0.0.7",
    ]
    web, dc, quiet = result["hosts"]
    assert web["score"] == 79
    assert web["band"] == "critical"
    assert web["hostname"] == "web01"
    assert web["open_services"] == 3
    assert {f["name"] for f in web["factors"]} == {
        "findings",
        "open_services",
        "verified_access",
    }

    assert dc["score"] == 57
    assert dc["band"] == "high"
    assert {f["name"] for f in dc["factors"]} == {
        "open_services",
        "crown_jewel",
        "exposed_shares",
    }
    crown = next(f for f in dc["factors"] if f["name"] == "crown_jewel")
    assert crown["points"] == CROWN_JEWEL_POINTS
    assert "Domain Controller" in crown["detail"]

    assert quiet["score"] == 13
    assert quiet["band"] == "low"

    summary = result["summary"]
    assert summary["hosts"] == 3
    assert summary["scored"] == 3
    assert summary["top"] == "10.0.0.5"
    assert summary["top_score"] == 79
    assert summary["bands"] == {
        "critical": 1,
        "high": 1,
        "medium": 0,
        "low": 1,
        "info": 0,
        "none": 0,
    }
    assert "not-echoed" not in str(result)


def test_suppressed_findings_are_ignored():
    store = _FakeStore(
        assets=[{"host": "10.0.0.5"}],
        services=[{"host": "10.0.0.5", "port": 22, "service": "ssh"}],
        vulns=[
            {
                "host": "10.0.0.5",
                "name": "Old",
                "severity": "critical",
                "suppressed": True,
            }
        ],
    )
    row = build_attack_surface(store, "eng")["hosts"][0]
    assert row["score"] == 10
    assert [f["name"] for f in row["factors"]] == ["open_services"]


def test_numeric_cvss_is_used_and_capped():
    store = _FakeStore(
        vulns=[
            {"host": "10.0.0.5", "name": "A", "severity": "critical", "cvss": 9.8},
            {"host": "10.0.0.5", "name": "B", "severity": "high", "cvss": 8.0},
            {"host": "10.0.0.5", "name": "C", "severity": "weird"},
        ],
    )
    row = build_attack_surface(store, "eng")["hosts"][0]
    findings = next(f for f in row["factors"] if f["name"] == "findings")
    assert findings["points"] == 40
    assert "capped" in findings["detail"]
    assert row["raw_score"] == 40
    assert row["score"] == 40


def test_score_is_capped_at_100_and_raw_score_is_kept():
    services = [
        {"host": "10.0.0.5", "port": port, "service": "unknown"}
        for port in (
            22,
            23,
            139,
            445,
            3389,
            5900,
            5985,
            5986,
            3306,
            5432,
            6379,
            80,
            443,
            8080,
            9999,
        )
    ]
    vulns = [
        {"host": "10.0.0.5", "name": f"v{i}", "severity": "critical"} for i in range(10)
    ]
    store = _FakeStore(
        assets=[{"host": "10.0.0.5"}],
        services=services,
        vulns=vulns,
        credentials=[
            {
                "user": "root",
                "password": "x",
                "verified": True,
                "hosts": [{"host": "10.0.0.5"}],
            }
        ],
        crown_jewels=[{"host": "10.0.0.5", "label": "DC"}],
        shares=[{"host": "10.0.0.5", "share": "C$"}],
    )
    row = build_attack_surface(store, "eng")["hosts"][0]
    assert row["raw_score"] > MAX_SCORE
    assert row["score"] == MAX_SCORE
    assert row["band"] == "critical"


def test_closed_services_do_not_add_exposure():
    store = _FakeStore(
        assets=[{"host": "10.0.0.5"}],
        services=[
            {"host": "10.0.0.5", "port": 22, "service": "ssh", "state": "closed"},
            {"host": "10.0.0.5", "port": 3306, "service": "mysql", "state": "filtered"},
        ],
    )
    row = build_attack_surface(store, "eng")["hosts"][0]
    assert row["score"] == 0
    assert row["band"] == "none"
    assert row["open_services"] == 0


def test_assetless_vuln_host_is_still_ranked_and_ties_sort_by_host():
    store = _FakeStore(
        vulns=[
            {"host": "10.0.0.9", "name": "A", "severity": "high"},
            {"host": "10.0.0.2", "name": "B", "severity": "high"},
        ]
    )
    result = build_attack_surface(store, "eng")
    assert [row["host"] for row in result["hosts"]] == ["10.0.0.2", "10.0.0.9"]
    assert all(row["hostname"] is None for row in result["hosts"])
    assert all(row["os"] is None for row in result["hosts"])


def test_verified_credential_factor_constant():
    store = _FakeStore(
        assets=[{"host": "10.0.0.5"}],
        credentials=[
            {
                "user": "root",
                "password": "x",
                "verified": True,
                "hosts": [{"host": "10.0.0.5"}],
            }
        ],
    )
    row = build_attack_surface(store, "eng")["hosts"][0]
    factor = next(f for f in row["factors"] if f["name"] == "verified_access")
    assert factor["points"] == VERIFIED_CREDENTIAL_POINTS
    assert row["score"] == VERIFIED_CREDENTIAL_POINTS
