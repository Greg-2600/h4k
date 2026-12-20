"""Unit tests for the deterministic per-host attack-surface score.

Fully offline: a tiny in-memory store stands in for the engagement database, so
no clock, network, tool or live Metasploit daemon is involved.
"""

from __future__ import annotations

from typing import Any

from services.attack_surface import (
    CROWN_JEWEL_POINTS,
    MAX_DIGEST_ROWS,
    MAX_REPORTED_ERRORS,
    MAX_SCORE,
    VERIFIED_CREDENTIAL_POINTS,
    attack_surface_digest_filename,
    build_attack_surface,
    build_attack_surface_digest,
    render_attack_surface_digest,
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


def test_digest_renders_bands_factors_access_and_crown_jewels():
    store = _FakeStore(
        assets=[
            {"host": "10.0.0.9", "hostname": "dc01|old", "os": "Windows\nServer"},
            {"host": "10.0.0.5", "hostname": "web01", "os": "linux"},
        ],
        services=[
            {"host": "10.0.0.5", "port": 22, "service": "ssh", "state": "open"},
            {"host": "10.0.0.9", "port": 445, "service": "smb", "state": "open"},
        ],
        vulns=[{"host": "10.0.0.5", "name": "RCE", "severity": "critical"}],
        credentials=[
            {
                "user": "root",
                "password": "not-echoed",
                "verified": True,
                "hosts": [{"host": "10.0.0.5"}],
            }
        ],
        crown_jewels=[{"host": "10.0.0.9", "label": "Domain | Controller"}],
    )
    report = build_attack_surface_digest(
        build_attack_surface(store, "eng"),
        engagement_id="eng",
        name="Acme | Lab",
    )
    assert report["read_only"] is True
    assert report["count"] == 2
    assert report["truncated"] is False
    assert report["summary"]["bands"]["critical"] == 0
    assert report["summary"]["bands"]["high"] == 1
    assert report["summary"]["bands"]["medium"] == 1
    assert report["summary"]["top"] == "10.0.0.5"
    rows = {row["host"]: row for row in report["rows"]}
    assert rows["10.0.0.5"]["verified_access"] is True
    assert rows["10.0.0.5"]["crown_jewel"] is False
    assert rows["10.0.0.9"]["verified_access"] is False
    assert rows["10.0.0.9"]["crown_jewel"] is True
    assert {f["name"] for f in rows["10.0.0.5"]["factors"]} == {
        "findings",
        "open_services",
        "verified_access",
    }

    markdown = render_attack_surface_digest(report)
    assert markdown.startswith("# Attack-surface digest — Acme \\| Lab\n")
    assert "- Engagement: `Acme \\| Lab` (`eng`)" in markdown
    assert "- Scale: 0-100" in markdown
    assert "- Hosts: 2 (2 scored)" in markdown
    assert "- Top host: `10.0.0.5`" in markdown
    assert "critical 0, high 1, medium 1, low 0, info 0, none 0" in markdown
    assert "| Rank | Host | Hostname | OS | Score | Band | Verified |" in markdown
    assert "| 1 | 10.0.0.5 | web01 | linux | 50 | high | yes | no |" in markdown
    assert "findings +25: 1 critical; open_services +10:" in markdown
    assert "verified_access +15: a verified login is recorded for this host" in markdown
    assert (
        "| 2 | 10.0.0.9 | dc01\\|old | Windows Server | 30 | medium | no | yes |"
        in markdown
    )
    assert "crown_jewel +20: declared objective: Domain \\| Controller" in markdown
    assert "yes | yes |" not in markdown
    assert "not-echoed" not in markdown
    assert "_Read-only digest" in markdown

    reversed_report = build_attack_surface_digest(
        {"hosts": list(reversed(build_attack_surface(store, "eng")["hosts"]))},
        engagement_id="eng",
        name="Acme | Lab",
    )
    assert render_attack_surface_digest(reversed_report) == markdown


def test_digest_whitelists_drops_stray_credentials_and_sorts():
    source = {
        "hosts": [
            {
                "host": "10.0.0.9",
                "score": 5,
                "band": "info",
                "password": "s3cret-value",
                "user": "alice",
                "token": "tok-123",
                "factors": [
                    {"name": "findings", "points": 5, "detail": "1 info", "raw": "x"}
                ],
            },
            {"host": "10.0.0.5", "score": 20, "band": "low", "factors": []},
        ]
    }
    report = build_attack_surface_digest(source, engagement_id="e1", name="Lab")
    assert [row["host"] for row in report["rows"]] == ["10.0.0.5", "10.0.0.9"]
    assert set(report["rows"][1]) == {
        "host",
        "hostname",
        "os",
        "score",
        "raw_score",
        "band",
        "open_services",
        "verified_access",
        "crown_jewel",
        "factors",
    }
    assert set(report["rows"][1]["factors"][0]) == {"name", "points", "detail"}
    markdown = render_attack_surface_digest(report)
    assert "s3cret-value" not in markdown
    assert "alice" not in markdown
    assert "tok-123" not in markdown


def test_digest_empty_bounded_and_malformed():
    empty = build_attack_surface_digest(None)
    empty_md = render_attack_surface_digest(empty)
    assert "- Top host: none" in empty_md
    assert "## Hosts (0)" in empty_md
    assert "No hosts recorded." in empty_md
    assert "| Rank |" not in empty_md

    many = [
        {"host": f"10.0.0.{i}", "score": 100 - i, "band": "critical", "factors": []}
        for i in range(MAX_DIGEST_ROWS + 5)
    ]
    report = build_attack_surface_digest({"hosts": many})
    assert report["count"] == MAX_DIGEST_ROWS + 5
    assert report["returned"] == MAX_DIGEST_ROWS
    assert report["truncated"] is True
    markdown = render_attack_surface_digest(report)
    assert f"- Shown: {MAX_DIGEST_ROWS} of {MAX_DIGEST_ROWS + 5}" in markdown
    assert "5 more host(s) omitted" in markdown
    assert f"| {MAX_DIGEST_ROWS} | 10.0.0.{MAX_DIGEST_ROWS - 1}" in markdown

    malformed = [
        "not-a-row",
        {"host": "", "score": 1},
        *[{"bad": i} for i in range(MAX_REPORTED_ERRORS)],
    ]
    bad = build_attack_surface_digest({"hosts": malformed})  # type: ignore[arg-type]
    assert bad["count"] == 0
    assert bad["skipped_rows"] == len(malformed)
    assert bad["errors_truncated"] is True
    bad_md = render_attack_surface_digest(bad)
    assert f"## Skipped rows ({len(malformed)})" in bad_md
    assert "more omitted" in bad_md


def test_digest_filename_sanitized():
    assert (
        attack_surface_digest_filename("abc-123_x") == "h4k-attack-surface-abc-123_x.md"
    )
    assert attack_surface_digest_filename("../bad id") == "h4k-attack-surface-badid.md"
    assert attack_surface_digest_filename("") == "h4k-attack-surface-engagement.md"
