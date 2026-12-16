"""Backlog #94: offline endpoint-telemetry pack (Sysmon + Velociraptor + osquery + Wazuh)."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.endpoint_telemetry import (
    TELEMETRY_DIGEST_FILENAME,
    _is_broad_exclusion,
    _outdated,
    _risk,
    analyze,
    build_digest,
    normalize_osquery,
    normalize_sysmon,
    normalize_velociraptor,
    normalize_wazuh,
    render_digest,
    sandbox_result,
    to_ledger,
)

SYSMON_XML = """<Sysmon schemaversion="4.90">
  <HashAlgorithms>sha256</HashAlgorithms>
  <EventFiltering>
    <ProcessCreate onmatch="exclude">
      <Image condition="begin with">C:\\Windows\\</Image>
      <CommandLine condition="is">*</CommandLine>
    </ProcessCreate>
    <NetworkConnect onmatch="include"/>
    <FileCreate onmatch="include"/>
    <DnsQuery onmatch="include"/>
  </EventFiltering>
</Sysmon>"""


def _kinds(findings: list[dict[str, Any]]) -> set[str]:
    return {finding["kind"] for finding in findings}


def test_sysmon_xml_missing_events_broad_exclusions_and_hashing() -> None:
    section, findings, issues = normalize_sysmon({"config_xml": SYSMON_XML})
    assert issues == []
    assert section["configured"] is True
    assert section["events"] == 4
    assert section["hashing"] == "sha256"
    assert set(section["missing_events"]) == {
        "ImageLoad",
        "CreateRemoteThread",
        "ProcessAccess",
        "RegistryEvent",
    }
    assert section["broad_exclusions"] == ["*", "C:\\Windows\\"]
    assert _kinds(findings) == {"sysmon_missing_event", "sysmon_broad_exclusion"}
    broad = next(f for f in findings if f["kind"] == "sysmon_broad_exclusion")
    assert broad["severity"] == "HIGH"
    assert broad["count"] == 1
    assert broad["evidence"]["count"] == 2


def test_sysmon_empty_config_flags_everything() -> None:
    section, findings, issues = normalize_sysmon(
        {"config_xml": "<Sysmon><EventFiltering/></Sysmon>"}
    )
    assert issues == []
    assert section["configured"] is True
    assert section["hashing"] == "none"
    assert section["events"] == 0
    assert len(section["missing_events"]) == 8
    assert _kinds(findings) == {"sysmon_missing_event", "sysmon_hashing_disabled"}
    disabled = next(f for f in findings if f["kind"] == "sysmon_hashing_disabled")
    assert disabled["severity"] == "LOW"


def test_sysmon_structured_events_merge_with_xml() -> None:
    section, findings, issues = normalize_sysmon(
        {
            "config_xml": "<Sysmon><HashAlgorithms>sha256</HashAlgorithms>"
            "<EventFiltering><NetworkConnect onmatch='include'/></EventFiltering></Sysmon>",
            "events": [
                {"name": "ProcessCreate", "onmatch": "exclude", "exclusions": ["*"]},
                {"event_id": "22", "hashing": "none"},
            ],
        }
    )
    assert issues == []
    assert section["events"] == 3
    assert section["hashing"] == "none"
    assert section["broad_exclusions"] == ["*"]
    assert "DnsQuery" not in section["missing_events"]
    assert _kinds(findings) == {
        "sysmon_missing_event",
        "sysmon_broad_exclusion",
        "sysmon_hashing_disabled",
    }


def test_sysmon_bad_rows_and_shapes() -> None:
    section, findings, issues = normalize_sysmon({})
    assert section["configured"] is False
    assert findings == []
    assert issues == []
    _, _, issues = normalize_sysmon(
        {"events": [{"event_id": "nope"}, "bad-row"], "config_xml": "<broken"}
    )
    assert "sysmon.events[0]: unknown event id 'nope'" in issues
    assert "sysmon.events[1]: dropped non-object entry" in issues
    assert any(
        issue.startswith("sysmon.config_xml: could not parse") for issue in issues
    )
    with pytest.raises(ValueError, match="sysmon must be an object"):
        normalize_sysmon(["nope"])
    with pytest.raises(ValueError, match=r"sysmon\.events must be a list of objects"):
        normalize_sysmon({"events": "nope"})
    with pytest.raises(ValueError, match=r"at most 500 sysmon\.events entries"):
        normalize_sysmon({"events": [{}] * 501})


def test_sysmon_event_id_and_xml_edge_cases() -> None:
    _, _, issues = normalize_sysmon(
        {"events": [{"event_id": True}, {"event_id": " "}, {"id": 0}]}
    )
    assert issues == [
        "sysmon.events[0]: unknown event id True",
        "sysmon.events[1]: unknown event id ' '",
        "sysmon.events[2]: unknown event id 0",
    ]
    _, _, issues = normalize_sysmon(
        {"config_xml": "<Sysmon><EventFiltering><RuleGroup/></EventFiltering></Sysmon>"}
    )
    assert issues == []
    _, _, issues = normalize_sysmon({"config_xml": "<Sysmon/>"})
    assert issues == [
        "sysmon.config_xml: could not parse (Sysmon XML has no EventFiltering element)"
    ]
    section, _, _ = normalize_sysmon(
        {
            "events": [
                {"event_id": 1, "onmatch": "exclude", "exclusions": "C:\\Windows\\*"}
            ]
        }
    )
    assert section["broad_exclusions"] == ["C:\\Windows\\*"]


def test_sysmon_structured_only_and_hashing_variants() -> None:
    section, findings, _ = normalize_sysmon(
        {"events": [{"event_id": 1}, {"event": "DnsQuery", "hash_algorithms": "SHA1"}]}
    )
    assert section["events"] == 2
    assert section["hashing"] == "sha1"
    assert section["broad_exclusions"] == []
    assert _kinds(findings) == {"sysmon_missing_event"}

    section, _, _ = normalize_sysmon(
        {
            "config_xml": "<Sysmon><HashAlgorithms>sha256</HashAlgorithms>"
            "<EventFiltering/></Sysmon>",
            "events": [{"event_id": 10}],
        }
    )
    assert section["events"] == 1
    assert section["hashing"] == "sha256"


def test_velociraptor_artifact_plan_and_issues() -> None:
    section, findings, issues = normalize_velociraptor(
        {"artifacts": ["Windows.System.Pslist", "Custom.Unknown", "Windows.NTFS.MFT"]}
    )
    assert findings == []
    assert section["artifacts"] == 3
    assert section["known"] == ["Windows.NTFS.MFT", "Windows.System.Pslist"]
    assert section["unknown"] == ["Custom.Unknown"]
    assert section["executed"] is False
    assert section["mode"] == "offline plan only"
    assert issues == [
        "velociraptor.artifacts: unknown artifact 'Custom.Unknown' (not in curated list)"
    ]

    section, _, issues = normalize_velociraptor({"artifacts": "Windows.System.Pslist"})
    assert section["known"] == ["Windows.System.Pslist"]
    assert issues == []
    _, _, issues = normalize_velociraptor({"artifacts": []})
    assert issues == ["velociraptor: no artifacts supplied"]
    _, _, issues = normalize_velociraptor({"artifacts": ["", "  "]})
    assert issues == [
        "velociraptor.artifacts[0]: dropped empty entry",
        "velociraptor.artifacts[1]: dropped empty entry",
        "velociraptor: no artifacts supplied",
    ]
    section, _, _ = normalize_velociraptor({})
    assert section["artifacts"] == 0
    with pytest.raises(ValueError, match="velociraptor must be an object"):
        normalize_velociraptor("nope")
    with pytest.raises(ValueError, match=r"velociraptor\.artifacts must be a list"):
        normalize_velociraptor({"artifacts": 7})
    with pytest.raises(ValueError, match=r"at most 500 velociraptor\.artifacts"):
        normalize_velociraptor({"artifacts": ["x"] * 501})


def test_osquery_stale_outdated_and_unknown_versions() -> None:
    section, findings, issues = normalize_osquery(
        [
            {"hostname": "WS01", "version": "5.12.1", "last_seen_days": 7},
            {"hostname": "WS02", "version": "4.9.0", "last_seen_days": 8},
            {"host": "WS03", "osquery_version": "5.0.0", "last_seen": 30},
            {"id": "WS04", "last_seen_days": 0},
            "bad-row",
        ],
        stale_after_days=7,
    )
    assert section["agents"] == 4
    assert section["stale"] == ["WS02", "WS03"]
    assert section["outdated"] == ["WS02"]
    assert section["unknown_version"] == ["WS04"]
    assert section["stale_after_days"] == 7
    assert _kinds(findings) == {"osquery_agent_stale", "osquery_agent_outdated"}
    assert "osquery[3]: missing or unparseable agent version" in issues
    assert "osquery[4]: dropped non-object entry" in issues


def test_osquery_bad_shapes_and_quiet_fleet() -> None:
    section, findings, issues = normalize_osquery([])
    assert section["agents"] == 0
    assert findings == []
    assert issues == []
    with pytest.raises(ValueError, match="osquery must be a list of objects"):
        normalize_osquery("nope")
    with pytest.raises(ValueError, match="at most 500 osquery entries"):
        normalize_osquery([{}] * 501)
    with pytest.raises(
        ValueError, match=r"osquery\[0\]\.last_seen_days must be an integer"
    ):
        normalize_osquery([{"last_seen_days": "soon"}])
    with pytest.raises(
        ValueError, match=r"osquery\[0\]\.last_seen_days must be non-negative"
    ):
        normalize_osquery([{"last_seen_days": -1}])


def test_wazuh_status_and_version_flags() -> None:
    section, findings, issues = normalize_wazuh(
        [
            {"id": "001", "name": "WS01", "status": "active", "version": "4.7.3"},
            {"name": "DC01", "status": "Disconnected", "version": "4.7.3"},
            {"name": "APP01", "status": "never connected", "version": "3.13.0"},
            {"name": "APP02", "status": "pending"},
            {"name": "APP03", "status": "mystery"},
            {"name": "APP04", "status": "active", "version": "not-a-version"},
        ]
    )
    assert section["agents"] == 6
    assert section["by_status"] == {
        "active": 2,
        "disconnected": 1,
        "pending": 1,
        "never_connected": 1,
    }
    assert section["disconnected"] == ["DC01"]
    assert section["never_connected"] == ["APP01"]
    assert section["pending"] == ["APP02"]
    assert section["outdated"] == ["APP01"]
    assert _kinds(findings) == {
        "wazuh_agent_disconnected",
        "wazuh_agent_never_connected",
        "wazuh_agent_pending",
        "wazuh_agent_outdated",
    }
    assert "wazuh[4]: unknown agent status 'mystery'" in issues
    assert "wazuh[5]: unparseable agent version" in issues


def test_wazuh_bad_shapes_and_quiet_fleet() -> None:
    section, findings, issues = normalize_wazuh([])
    assert section["agents"] == 0
    assert findings == []
    assert issues == []
    section, findings, issues = normalize_wazuh(
        [{"status": "active", "version": "4.7.3"}]
    )
    assert section["hosts"] == ["wazuh-1"]
    assert findings == []
    assert issues == []
    with pytest.raises(ValueError, match="wazuh must be a list of objects"):
        normalize_wazuh("nope")
    with pytest.raises(ValueError, match="at most 500 wazuh entries"):
        normalize_wazuh([{}] * 501)


def test_analyze_coverage_gap_and_scores() -> None:
    with pytest.raises(
        ValueError, match="at least one endpoint telemetry section is required"
    ):
        analyze()
    result = analyze(
        osquery=[{"hostname": "WS01", "version": "5.12.1", "last_seen_days": 1}],
        wazuh=[
            {"name": "ws01", "status": "active", "version": "4.7.3"},
            {"name": "DC01", "status": "disconnected", "version": "4.7.3"},
        ],
    )
    assert result["read_only"] is True
    assert result["sandbox"] is False
    assert result["coverage"]["gap"] == []
    assert result["risk"] == "medium"
    assert "Offline endpoint-telemetry deployment aid only" in result["limitations"]

    gap = analyze(
        osquery=[
            {"hostname": "WS01", "version": "5.12.1", "last_seen_days": 1},
            {"hostname": "WS02", "version": "5.12.1", "last_seen_days": 1},
        ],
        wazuh=[{"name": "WS01", "status": "active", "version": "4.7.3"}],
    )
    assert gap["coverage"] == {"osquery_hosts": 2, "wazuh_hosts": 1, "gap": ["WS02"]}
    assert "endpoint_coverage_gap" in _kinds(gap["findings"])
    assert gap["risk_score"] >= 15

    with pytest.raises(ValueError, match="stale_after_days must be an integer"):
        analyze(wazuh=[{"status": "active"}], stale_after_days=True)
    with pytest.raises(ValueError, match="stale_after_days must be non-negative"):
        analyze(wazuh=[{"status": "active"}], stale_after_days=-1)


def test_helper_edge_cases() -> None:
    assert _is_broad_exclusion("*") is True
    assert _is_broad_exclusion("C:/Windows/") is True
    assert _is_broad_exclusion("C:\\Windows\\System32\\svchost.exe") is False
    assert _is_broad_exclusion("C:\\Tools\\*") is False
    assert _outdated("5.0.0", "5.0.0") is False
    assert _outdated("4.9", "5.0.0") is True
    assert _outdated("5.0.1", "5.0.0") is False
    assert _outdated("dev", "5.0.0") is None
    assert _outdated("5.0", "dev") is False
    assert _risk([]) == (0, "low")
    assert _risk([{"severity": "HIGH"}]) == (15, "medium")
    assert _risk([{"severity": "HIGH"}, {"severity": "MEDIUM"}]) == (22, "medium")
    assert _risk([{"severity": "HIGH"}, {"severity": "HIGH"}]) == (30, "medium")
    assert _risk(
        [
            {"severity": "HIGH"},
            {"severity": "HIGH"},
            {"severity": "MEDIUM"},
            {"severity": "LOW"},
            {"severity": "CRITICAL"},
        ]
    ) == (64, "critical")
    assert (
        _risk(
            [
                {"severity": "HIGH"},
                {"severity": "HIGH"},
                {"severity": "HIGH"},
                {"severity": "MEDIUM"},
                {"severity": "LOW"},
            ]
        )[1]
        == "high"
    )


def test_to_ledger_dedups_and_never_drops_fields() -> None:
    result = analyze(
        sysmon={"events": [{"event_id": 1, "onmatch": "exclude", "exclusions": ["*"]}]},
        wazuh=[{"name": "DC01", "status": "disconnected"}],
    )
    rows = to_ledger("10.10.10.5", result)
    names = [row["name"] for row in rows]
    assert len(names) == len(set(names))
    assert all(row["host"] == "10.10.10.5" for row in rows)
    assert all(row["module"] == "endpoint-telemetry" for row in rows)
    assert all(row["detail"] for row in rows)
    assert any(
        row["name"] == "endpoint-telemetry: wazuh_agent_disconnected" for row in rows
    )
    rows = to_ledger(
        "10.0.0.1",
        {
            "findings": [
                {"kind": "wazuh_agent_pending", "severity": "NOT-A-SEVERITY"},
                {"kind": "wazuh_agent_pending", "severity": "NOT-A-SEVERITY"},
            ]
        },
    )
    assert len(rows) == 1
    assert rows[0]["severity"] == "MEDIUM"
    assert rows[0]["detail"] == ""
    bare = to_ledger("", {"findings": [{"severity": "HIGH"}]})
    assert bare[0]["host"] == "127.0.0.1"
    assert bare[0]["name"] == "endpoint-telemetry: endpoint-telemetry"
    assert bare[0]["cwe"] == "CWE-778"


def test_sandbox_result_is_canned_and_offline() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["read_only"] is True
    assert result["summary"]["findings"] >= 8
    assert result["coverage"]["gap"] == ["WS02"]
    assert {
        "sysmon_missing_event",
        "sysmon_broad_exclusion",
        "sysmon_hashing_disabled",
        "osquery_agent_stale",
        "osquery_agent_outdated",
        "wazuh_agent_disconnected",
        "wazuh_agent_never_connected",
        "wazuh_agent_pending",
        "wazuh_agent_outdated",
        "endpoint_coverage_gap",
    } <= _kinds(result["findings"])
    assert "Custom.Unknown.Artifact" not in json.dumps(to_ledger("h", result))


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
    assert client.post("/api/source/endpoint-telemetry", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/endpoint-telemetry",
            json={"wazuh": [{"status": "active"}], "engagement_id": "nope"},
        ).status_code
        == 404
    )
    response = client.post(
        "/api/source/endpoint-telemetry", json={"wazuh": [{"status": "active"}]}
    )
    assert response.status_code == 200
    assert response.json()["sandbox"] is True
    assert response.json()["summary"]["findings"] >= 8

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/endpoint-telemetry",
        json={
            "wazuh": [{"name": "DC01", "status": "disconnected"}],
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] >= 8
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("endpoint-telemetry:") for row in vulns["vulns"])


def test_router_real_analysis_scope_and_bad_input(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    payload = {
        "sysmon": {"config_xml": SYSMON_XML},
        "velociraptor": {"artifacts": ["Windows.System.Pslist"]},
        "osquery": [{"hostname": "WS02", "version": "4.9.0", "last_seen_days": 30}],
        "wazuh": [{"name": "DC01", "status": "disconnected"}],
    }
    response = client.post("/api/source/endpoint-telemetry", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["read_only"] is True
    assert body["summary"]["findings"] >= 5
    assert body["velociraptor"]["known"] == ["Windows.System.Pslist"]

    assert (
        client.post(
            "/api/source/endpoint-telemetry", json={"sysmon": ["nope"]}
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/endpoint-telemetry",
            json={"wazuh": [{"status": "active"}], "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post(
        "/api/engagement", json={"name": "endpoint-lab", "scope": ["10.10.10.0/24"]}
    ).json()
    response = client.post(
        "/api/source/endpoint-telemetry",
        json={**payload, "host": "10.10.10.5", "engagement_id": engagement["id"]},
    )
    assert response.status_code == 200
    assert response.json()["ingested"] > 0
    assert response.json()["skipped_out_of_scope"] == []

    second = client.post(
        "/api/engagement", json={"name": "endpoint-lab-2", "scope": ["10.10.10.0/24"]}
    ).json()
    out_of_scope = client.post(
        "/api/source/endpoint-telemetry",
        json={**payload, "host": "203.0.113.9", "engagement_id": second["id"]},
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_digest_from_saved_result_whitelists_and_is_deterministic() -> None:
    result = sandbox_result()
    tampered = json.loads(json.dumps(result))
    tampered["password"] = "hunter2"
    tampered["sysmon"]["config_xml"] = "<Sysmon><Secret>s3cret-xml</Secret></Sysmon>"
    tampered["velociraptor"]["executed"] = True
    tampered["summary"]["executed"] = True
    tampered["summary"]["deployed"] = True
    tampered["summary"]["risk_score"] = 0
    tampered["findings"][0]["evidence"] = {"token": "s3cret-evidence"}
    tampered["findings"][0]["password"] = "hunter2"
    tampered["findings"][0]["title"] = "Tampered | title`x"

    report = build_digest(tampered, label="lab")
    assert report == build_digest(json.dumps(tampered), label="lab")
    assert report["label"] == "lab"
    assert report["sysmon"] == {
        "configured": True,
        "events": 3,
        "hashing": "none",
        "missing_events": {
            "items": sorted(report["sysmon"]["missing_events"]["items"]),
            "count": len(report["sysmon"]["missing_events"]["items"]),
            "returned": len(report["sysmon"]["missing_events"]["items"]),
            "truncated": False,
        },
        "broad_exclusions": {
            "items": ["C:\\Windows\\"],
            "count": 1,
            "returned": 1,
            "truncated": False,
        },
    }
    assert "DnsQuery" in report["sysmon"]["missing_events"]["items"]
    assert "config_xml" not in json.dumps(report)
    assert report["velociraptor"]["artifacts"] == 3
    assert report["velociraptor"]["known"]["items"] == [
        "Windows.NTFS.MFT",
        "Windows.System.Pslist",
    ]
    assert report["velociraptor"]["unknown"]["items"] == ["Custom.Unknown.Artifact"]
    assert report["velociraptor"]["executed"] is False
    assert report["velociraptor"]["mode"] == "offline plan only"
    assert report["osquery"]["agents"] == 2
    assert report["osquery"]["stale"]["items"] == ["WS02"]
    assert report["osquery"]["outdated"]["items"] == ["WS02"]
    assert report["wazuh"]["agents"] == 4
    assert report["wazuh"]["by_status"] == {
        "active": 1,
        "disconnected": 1,
        "pending": 1,
        "never_connected": 1,
    }
    assert report["wazuh"]["disconnected"]["items"] == ["DC01"]
    assert report["wazuh"]["outdated"]["items"] == ["APP01"]
    assert report["coverage"]["osquery_hosts"] == 2
    assert report["coverage"]["wazuh_hosts"] == 4
    assert report["coverage"]["gap"]["items"] == ["WS02"]
    assert report["findings"]["count"] == result["summary"]["findings"]
    assert report["findings"]["returned"] == result["summary"]["findings"]
    assert report["summary"]["findings"] == result["summary"]["findings"]
    assert report["summary"]["risk_score"] == result["summary"]["risk_score"]
    assert report["summary"]["risk"] == result["summary"]["risk"]
    assert report["summary"]["executed"] is False
    assert report["summary"]["deployed"] is False
    assert report["summary"]["issues"] == result["summary"]["issues"]
    assert report["read_only"] is True
    assert report["skipped_rows"] == 0

    markdown = render_digest(report)
    assert markdown == render_digest(report)
    assert markdown.startswith("# Endpoint telemetry digest — lab\n")
    assert "## Sysmon" in markdown
    assert "## Velociraptor" in markdown
    assert "## osquery" in markdown
    assert "## Wazuh" in markdown
    assert "## Coverage" in markdown
    assert "executed no" in markdown
    assert "deployed no" in markdown
    assert "Tampered \\| title'x" in markdown
    assert "Status: active 1, disconnected 1, pending 1, never_connected 1" in markdown
    serialized = json.dumps(report) + markdown
    assert "hunter2" not in serialized
    assert "s3cret" not in serialized


def test_digest_shapes_escaping_errors_and_row_bounds() -> None:
    raw = {
        "sysmon": {
            "configured": True,
            "events": 1,
            "hashing": "SHA256",
            "missing_events": [f"Event{index}" for index in range(45)],
            "broad_exclusions": ["C:\\Windows\\", "*", "*"],
        },
        "velociraptor": {"artifacts": 2, "known": ["A", "B"], "unknown": []},
        "osquery": {
            "agents": 1,
            "stale_after_days": 10,
            "hosts": [f"h{index}" for index in range(45)],
            "stale": ["bad|host`x"],
        },
        "wazuh": {
            "agents": 1,
            "by_status": {"active": 1, "bogus": 9},
            "disconnected": ["DC|01"],
        },
        "coverage": {"osquery_hosts": 1, "wazuh_hosts": 1, "gap": ["bad|gap"]},
        "findings": [
            {
                "kind": "zeta",
                "title": "Z | title",
                "severity": "LOW",
                "category": "coverage",
                "cwe": "CWE-778",
                "technique": "T1562.001",
                "targets": ["b|2", "a`1", "a`1"],
                "detail": "d|1",
                "remediation": "fix|it",
                "evidence": {"secret": "drop-me"},
            },
            {
                "kind": "alpha",
                "severity": "not-a-severity",
                "category": "sysmon",
            },
            {"title": "Title only", "severity": "HIGH"},
            {},
            "bad-row",
        ],
        "issues": ["issue-one", {"nested": "x"}, 7],
        "summary": {"findings": 999},
    }
    report = build_digest(raw, label="lab|`x")
    assert report["label"] == "lab|`x"
    assert report["sysmon"]["hashing"] == "sha256"
    assert report["sysmon"]["missing_events"]["count"] == 45
    assert len(report["sysmon"]["missing_events"]["items"]) == 40
    assert report["sysmon"]["missing_events"]["truncated"] is True
    assert report["sysmon"]["broad_exclusions"]["items"] == ["*", "C:\\Windows\\"]
    assert report["sysmon"]["broad_exclusions"]["count"] == 2
    assert report["osquery"]["stale_after_days"] == 10
    assert report["osquery"]["hosts"]["count"] == 45
    assert report["osquery"]["hosts"]["truncated"] is True
    assert report["wazuh"]["by_status"] == {
        "active": 1,
        "disconnected": 0,
        "pending": 0,
        "never_connected": 0,
    }
    assert report["findings"]["count"] == 3
    assert [row["severity"] for row in report["findings"]["rows"]] == [
        "HIGH",
        "LOW",
        "INFO",
    ]
    assert [row["kind"] for row in report["findings"]["rows"]] == [
        "endpoint-telemetry",
        "zeta",
        "alpha",
    ]
    zeta = report["findings"]["rows"][1]
    assert zeta["targets"] == ["a`1", "b|2"]
    assert zeta["remediation"] == "fix|it"
    assert "evidence" not in zeta
    assert report["summary"]["findings"] == 3
    assert report["summary"]["by_severity"]["HIGH"] == 1
    assert report["summary"]["by_severity"]["LOW"] == 1
    assert report["summary"]["by_severity"]["INFO"] == 1
    assert report["issue_count"] == 3
    assert report["skipped_rows"] == 2
    assert any("findings[3]" in error for error in report["errors"])
    assert any("findings[4]" in error for error in report["errors"])

    markdown = render_digest(report)
    assert markdown.startswith("# Endpoint telemetry digest — lab\\|'x\n")
    assert "Z \\| title" in markdown
    assert "d\\|1" in markdown
    assert "bad\\|host'x" in markdown
    assert "DC\\|01" in markdown
    assert "bad\\|gap" in markdown
    assert "more missing events omitted (showing 40)" in markdown
    assert "more hosts omitted (showing 40)" in markdown
    assert "## Issues (3)" in markdown
    assert "## Skipped rows (2)" in markdown
    assert "drop-me" not in markdown

    many = [
        {"kind": "alpha", "severity": "LOW", "title": f"title-{index}"}
        for index in range(45)
    ]
    bounded = build_digest(
        {"findings": many, "issues": [f"i{index}" for index in range(25)]}
    )
    assert bounded["findings"]["count"] == 45
    assert bounded["findings"]["returned"] == 40
    assert bounded["findings"]["truncated"] is True
    assert "5 more row(s) omitted" in render_digest(bounded)
    assert "## Issues (25)" in render_digest(bounded)
    assert "5 more omitted" in render_digest(bounded)


def test_digest_input_shapes_and_validation() -> None:
    result = sandbox_result()
    from_json = build_digest(json.dumps(result))
    assert from_json["summary"] == build_digest(result)["summary"]
    assert build_digest({"content": result}) == from_json
    assert build_digest({"content": json.dumps(result)}) == from_json
    empty = build_digest(None)
    assert empty["findings"]["count"] == 0
    assert "No findings recorded." in render_digest(empty)
    assert build_digest("").get("summary") == empty["summary"]

    with pytest.raises(ValueError, match="not valid JSON"):
        build_digest("{not json")
    with pytest.raises(ValueError, match="endpoint telemetry audit result"):
        build_digest(123)
    with pytest.raises(ValueError, match="endpoint telemetry audit result"):
        build_digest([])
    with pytest.raises(ValueError, match="endpoint telemetry audit result"):
        build_digest({"content": 123})
    with pytest.raises(ValueError, match="nested too deeply"):
        build_digest(
            {"content": {"content": {"content": {"content": {"content": {}}}}}}
        )
    with pytest.raises(ValueError, match="exceeds"):
        build_digest(" " * (2 * 1024 * 1024 + 1))
    with pytest.raises(ValueError, match="exceeds 5000 rows"):
        build_digest({"findings": [{"kind": "x"}] * 5001})
    with pytest.raises(ValueError, match="exceeds 5000 rows"):
        build_digest({"issues": ["x"] * 5001})
    with pytest.raises(ValueError, match="not valid JSON data"):
        build_digest({"findings": [{"kind": "x", "detail": object()}]})


def test_digest_router(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=True)
    audit = client.post(
        "/api/source/endpoint-telemetry",
        json={"wazuh": [{"name": "DC01", "status": "disconnected"}]},
    )
    assert audit.status_code == 200, audit.text
    saved = audit.json()
    saved["password"] = "hunter2"
    saved["findings"][0]["evidence"] = {"token": "s3cret-evidence"}
    digest = client.post(
        "/api/source/endpoint-telemetry/digest",
        json={"audit": saved, "label": "lab"},
    )
    assert digest.status_code == 200, digest.text
    body = digest.json()
    assert body["fmt"] == "md"
    assert body["filename"] == TELEMETRY_DIGEST_FILENAME
    assert body["label"] == "lab"
    assert body["summary"]["findings"] == saved["summary"]["findings"]
    assert body["summary"]["risk_score"] == saved["summary"]["risk_score"]
    assert body["summary"]["executed"] is False
    assert body["summary"]["deployed"] is False
    assert body["findings"]["count"] == saved["summary"]["findings"]
    assert body["velociraptor"]["executed"] is False
    assert body["coverage"]["gap"]["items"] == ["WS02"]
    assert body["read_only"] is True
    assert "# Endpoint telemetry digest — lab" in body["markdown"]
    assert "s3cret-evidence" not in digest.text
    assert "hunter2" not in digest.text

    content = client.post(
        "/api/source/endpoint-telemetry/digest",
        json={"audit": {"content": json.dumps(saved)}},
    )
    assert content.status_code == 200
    assert content.json()["findings"]["count"] == saved["summary"]["findings"]
    assert (
        client.post(
            "/api/source/endpoint-telemetry/digest", json={"audit": "{not json"}
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/endpoint-telemetry/digest", json={"audit": 123}
        ).status_code
        == 422
    )


def test_ui_exposes_the_endpoint_telemetry_card() -> None:
    from pathlib import Path

    web = Path(__file__).resolve().parents[1] / "h4k" / "web"
    html = (web / "index.html").read_text(encoding="utf-8")
    js = (web / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-endpoint-telemetry"' in html
    assert 'data-testid="btn-endpoint-telemetry"' in html
    assert 'id="btn-endpoint-telemetry-digest"' in html
    assert 'data-testid="btn-endpoint-telemetry-digest"' in html
    for ident in (
        "endpoint-telemetry-host",
        "endpoint-telemetry-stale-days",
        "endpoint-telemetry-sysmon-xml",
        "endpoint-telemetry-sysmon-events",
        "endpoint-telemetry-velociraptor",
        "endpoint-telemetry-osquery",
        "endpoint-telemetry-wazuh",
        "endpoint-telemetry-status",
        "endpoint-telemetry-body",
        "endpoint-telemetry-digest-done",
    ):
        assert f'id="{ident}"' in html
        assert f'data-testid="{ident}"' in html
    assert "nothing is deployed, executed or queried" in html
    assert (
        "$('btn-endpoint-telemetry').addEventListener("
        "'click', runEndpointTelemetry)" in js
    )
    assert (
        "$('btn-endpoint-telemetry-digest').addEventListener("
        "'click', downloadEndpointTelemetryDigest)" in js
    )
    assert "'/api/source/endpoint-telemetry'" in js
    assert "/api/source/endpoint-telemetry/digest" in js
    assert 'data-testid="endpoint-telemetry-result"' in js
    assert 'data-cmd="endpointtelemetry"' in html
    assert 'data-cmd="endpointtelemetrydigest"' in html
    # Readout only renders counts, risk and finding kinds — never raw config
    # XML, evidence or credential values.
    assert "res.sandbox" in js
    assert "coverage.gap" in js
    assert "res.findings" in js
    assert (
        "config_xml"
        not in js.split("function renderEndpointTelemetry")[1].split(
            "async function runEndpointTelemetry"
        )[0]
    )
