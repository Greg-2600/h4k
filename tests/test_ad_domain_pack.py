"""Backlog #93: offline AD domain audit pack (ADCS + tickets + DCSync + LAPS + GPO)."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.ad_domain_pack import (
    AUDIT_DIGEST_FILENAME,
    MAX_DIGEST_ROWS,
    analyze,
    build_digest,
    normalize_adcs,
    normalize_gpo,
    normalize_laps,
    normalize_replication,
    normalize_tickets,
    render_digest,
    sandbox_result,
    to_ledger,
)

ADCS = {
    "templates": [
        {
            "name": "Lab-Web",
            "client_auth": True,
            "enrollee_supplies_subject": True,
            "low_priv_enroll": True,
            "requires_approval": False,
        },
        {"name": "Lab-Any", "eku": ["2.5.29.37.0"]},
        {
            "name": "Lab-Agent",
            "eku": "1.3.6.1.5.5.7.3.1",
            "enrollment_agent": True,
        },
        {"name": "Lab-Writable", "writable_by_low_priv": True},
        {
            "name": "Lab-Safe",
            "client_auth": True,
            "enrollee_supplies_subject": True,
            "requires_approval": True,
        },
    ],
    "cas": [
        {
            "name": "LAB-CA",
            "object_acl_writable": True,
            "subject_alt_name_flag": True,
            "low_priv_manage": True,
            "http_enrollment": True,
            "ntlm_enabled": True,
        }
    ],
}


def _kinds(findings: list[dict[str, Any]]) -> set[str]:
    return {finding["kind"] for finding in findings}


def test_adcs_esc1_to_esc4_and_suppression() -> None:
    section, findings, issues = normalize_adcs(ADCS)
    assert issues == []
    assert section["templates"] == 5
    assert section["cas"] == 1
    assert _kinds(findings) == {
        "adcs_esc1",
        "adcs_esc2",
        "adcs_esc3",
        "adcs_esc4",
        "adcs_esc5",
        "adcs_esc6",
        "adcs_esc7",
        "adcs_esc8",
    }
    esc1 = next(f for f in findings if f["kind"] == "adcs_esc1")
    assert esc1["count"] == 1
    assert esc1["targets"] == ["Lab-Web"]
    assert esc1["severity"] == "CRITICAL"
    assert esc1["cwe"] == "CWE-269"
    # The approval-required template must not be reported.
    assert "Lab-Safe" not in esc1["targets"]
    assert (
        "Lab-Agent" in next(f for f in findings if f["kind"] == "adcs_esc3")["targets"]
    )


def test_adcs_negative_and_invalid_shapes() -> None:
    section, findings, issues = normalize_adcs({})
    assert section == {"templates": 0, "cas": 0, "esc": {}}
    assert findings == []
    assert issues == []
    _, findings, _ = normalize_adcs(
        {
            "templates": [
                {
                    "name": "NoEnroll",
                    "client_auth": True,
                    "enrollee_supplies_subject": True,
                    "low_priv_enroll": False,
                },
                {
                    "name": "AgentNoLow",
                    "enrollment_agent": True,
                    "low_priv_enroll": False,
                },
            ],
            "cas": [{"name": "SafeCA", "http_enrollment": True, "ntlm_enabled": False}],
        }
    )
    assert findings == []
    with pytest.raises(ValueError, match="adcs must be an object"):
        normalize_adcs(["nope"])
    _, _, issues = normalize_adcs({"templates": ["nope"]})
    assert issues == ["adcs.templates[0]: dropped non-object entry"]


def test_ticket_signals_and_thresholds() -> None:
    section, findings, issues = normalize_tickets(
        [
            {"user": "svc-web", "service": "HTTP/web01", "encryption": "RC4-HMAC"},
            {"principal": "lab\\alice", "sid_history": True, "lifetime_hours": 24},
            {
                "user": "lab\\bob",
                "service": "CIFS/dc01",
                "encryption": "aes256",
                "lifetime_hours": 10,
                "policy_lifetime_hours": 10,
            },
        ],
        krbtgt_age_days=181,
    )
    assert issues == []
    assert section["tickets"] == 3
    assert section["krbtgt_age_days"] == 181
    assert _kinds(findings) == {
        "ticket_rc4",
        "ticket_sid_history",
        "ticket_lifetime",
        "ticket_krbtgt_age",
    }
    # Exactly at the policy lifetime and AES are not findings.
    assert "lab\\bob" not in json.dumps(findings)
    _, quiet, _ = normalize_tickets([], krbtgt_age_days=180)
    assert quiet == []


def test_replication_dcsync_pair_partial_and_dc_exemption() -> None:
    section, findings, issues = normalize_replication(
        [
            {
                "principal": "LAB\\helpdesk",
                "rights": [
                    "DS-Replication-Get-Changes",
                    "DS-Replication-Get-Changes-All",
                ],
            },
            {
                "principal": "LAB\\partial",
                "rights": "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
            },
            {
                "principal": "DC01$",
                "rights": "DS-Replication-Get-Changes,DS-Replication-Get-Changes-All",
                "is_domain_controller": True,
            },
        ]
    )
    assert issues == []
    assert section["dcsync_capable"] == ["LAB\\helpdesk"]
    assert section["partial_replication_rights"] == ["LAB\\partial"]
    assert _kinds(findings) == {"dcsync"}
    assert findings[0]["severity"] == "CRITICAL"
    _, direct, _ = normalize_replication([{"principal": "LAB\\sync", "dcsync": True}])
    assert direct[0]["targets"] == ["LAB\\sync"]


def test_laps_disabled_stale_and_broad_readers() -> None:
    section, findings, issues = normalize_laps(
        [
            {"computer": "WEB01", "enabled": False},
            {
                "computer": "DC01",
                "password_age_days": 200,
                "rotation_days": 30,
                "readable_by": ["Domain Users"],
            },
            {
                "computer": "APP01",
                "password_age_days": 10,
                "rotation_days": 30,
                "readable_by": ["LAB\\LAPS-Readers"],
            },
            {
                "computer": "APP02",
                "password_age_days": 90,
                "rotation_days": 30,
                "readable_by_low_priv": True,
            },
        ]
    )
    assert issues == []
    assert section["records"] == 4
    assert _kinds(findings) == {"laps_disabled", "laps_stale", "laps_broad_readers"}
    stale = next(f for f in findings if f["kind"] == "laps_stale")
    assert stale["targets"] == ["DC01"]
    broad = next(f for f in findings if f["kind"] == "laps_broad_readers")
    assert broad["targets"] == ["APP02", "DC01"]


def test_gpo_lint_rules_and_no_secret_echo() -> None:
    secret = "Sup3r-Secret-Password!"
    section, findings, issues = normalize_gpo(
        [
            {
                "name": "Lab-Workstations",
                "settings": {
                    "HKLM\\Winlogon\\DefaultPassword": secret,
                    "HKLM\\Winlogon\\AutoAdminLogon": "1",
                    "HKLM\\Policies\\AlwaysInstallElevated": 1,
                    "HKLM\\WDigest\\UseLogonCredential": "1",
                    "HKLM\\Lsa\\LmCompatibilityLevel": 2,
                    "HKLM\\Lsa\\LockoutBadCount": 0,
                    "HKLM\\Policies\\EnableLUA": 0,
                    "HKLM\\Policies\\System\\SysvolScriptWritable": True,
                },
            },
            {
                "name": "Lab-Preferences",
                "settings": [{"key": "Groups.xml/cpassword", "value": secret}],
            },
        ]
    )
    assert issues == []
    assert section["gpos"] == 2
    assert section["settings"] == 9
    assert _kinds(findings) == {
        "gpo_autologon",
        "gpo_alwaysinstallelevated",
        "gpo_wdigest",
        "gpo_lmcompat",
        "gpo_lockout",
        "gpo_uac",
        "gpo_script_writable",
        "gpo_cpassword",
    }
    assert secret not in json.dumps(findings)


def test_gpo_settings_forms_negative_values_and_issues() -> None:
    section, findings, issues = normalize_gpo(
        [
            {
                "name": "Lab-Safe",
                "settings": [
                    "AutoAdminLogon=0",
                    "LmCompatibilityLevel=5",
                    "LockoutBadCount=5",
                    "EnableLUA=1",
                    "bad-entry",
                ],
            },
            {
                "name": "Lab-BadValues",
                "settings": {
                    "LmCompatibilityLevel": "high",
                    "LockoutBadCount": "many",
                },
            },
            {"name": "Lab-NoSettings"},
            {"name": "Lab-BadSettings", "settings": 7},
            "not-an-object",
        ]
    )
    assert findings == []
    assert section["gpos"] == 4
    assert "gpo Lab-Safe.settings[4]: dropped malformed entry" in issues
    assert "gpo Lab-BadValues.LmCompatibilityLevel: non-integer value ignored" in issues
    assert "gpo Lab-BadValues.LockoutBadCount: non-integer value ignored" in issues
    assert "gpo Lab-BadSettings.settings: expected an object or list" in issues
    assert "gpo[4]: dropped non-object entry" in issues


def test_analyze_requires_a_section_and_scores_findings() -> None:
    with pytest.raises(ValueError, match="at least one AD domain audit section"):
        analyze()
    result = analyze(krbtgt_age_days=365)
    assert result["read_only"] is True
    assert result["sandbox"] is False
    assert result["risk"] == "medium"
    assert result["tickets"]["signals"] == {"ticket_krbtgt_age": ["krbtgt"]}
    assert "Offline AD domain-audit aid only" in result["limitations"]
    assert result["summary"]["by_severity"]["HIGH"] == 1


def test_to_ledger_dedups_and_never_echoes_values() -> None:
    result = analyze(
        adcs=ADCS,
        gpo=[
            {
                "name": "Lab-Workstations",
                "settings": {"DefaultPassword": "hunter2-secret"},
            }
        ],
    )
    rows = to_ledger("10.10.10.5", result)
    kinds = {row["name"] for row in rows}
    assert "ad-domain: adcs_esc1" in kinds
    assert len(kinds) == len(rows)
    assert all(row["host"] == "10.10.10.5" for row in rows)
    assert all(row["module"] == "ad-domain-audit" for row in rows)
    assert all(row["severity"] in ("CRITICAL", "HIGH", "MEDIUM") for row in rows)
    assert all(row["detail"] for row in rows)
    assert "hunter2-secret" not in json.dumps(rows)


def test_sandbox_result_is_canned_and_offline() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["read_only"] is True
    assert result["summary"]["findings"] >= 10
    assert {"adcs_esc1", "dcsync", "laps_disabled"} <= _kinds(result["findings"])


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
    assert client.post("/api/source/ad-domain-audit", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/ad-domain-audit",
            json={"adcs": {"templates": []}, "engagement_id": "nope"},
        ).status_code
        == 404
    )
    response = client.post(
        "/api/source/ad-domain-audit", json={"adcs": {"templates": []}}
    )
    assert response.status_code == 200
    assert response.json()["sandbox"] is True
    assert response.json()["summary"]["findings"] >= 10

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/ad-domain-audit",
        json={
            "gpo": [{"name": "Lab", "settings": {"DefaultPassword": "secret"}}],
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] >= 10
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("ad-domain:") for row in vulns["vulns"])


def test_router_real_analysis_scope_and_bad_input(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    payload = {
        "adcs": ADCS,
        "tickets": [{"user": "svc-web", "service": "HTTP/web", "encryption": "rc4"}],
        "krbtgt_age_days": 200,
        "replication": [{"principal": "LAB\\helpdesk", "dcsync": True}],
    }
    response = client.post("/api/source/ad-domain-audit", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["read_only"] is True
    assert body["summary"]["findings"] >= 8
    assert body["replication"]["dcsync_capable"] == ["LAB\\helpdesk"]

    assert (
        client.post("/api/source/ad-domain-audit", json={"adcs": ["nope"]}).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/ad-domain-audit",
            json={"adcs": {"templates": []}, "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post(
        "/api/engagement", json={"name": "ad-lab", "scope": ["10.10.10.0/24"]}
    ).json()
    response = client.post(
        "/api/source/ad-domain-audit",
        json={**payload, "host": "10.10.10.5", "engagement_id": engagement["id"]},
    )
    assert response.status_code == 200
    assert response.json()["ingested"] > 0
    assert response.json()["skipped_out_of_scope"] == []

    second = client.post(
        "/api/engagement", json={"name": "ad-lab-2", "scope": ["10.10.10.0/24"]}
    ).json()
    out_of_scope = client.post(
        "/api/source/ad-domain-audit",
        json={**payload, "host": "203.0.113.9", "engagement_id": second["id"]},
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_helper_edge_cases_are_rejected_or_ignored() -> None:
    with pytest.raises(ValueError, match=r"tickets\.lifetime_hours must be an integer"):
        normalize_tickets([{"user": "a", "lifetime_hours": True}])
    with pytest.raises(
        ValueError, match=r"tickets\.lifetime_hours must be non-negative"
    ):
        normalize_tickets([{"user": "a", "lifetime_hours": -1}])
    with pytest.raises(ValueError, match=r"tickets\.lifetime_hours must be an integer"):
        normalize_tickets([{"user": "a", "lifetime_hours": "soon"}])
    with pytest.raises(ValueError, match="laps must be a list of objects"):
        normalize_laps("nope")
    with pytest.raises(ValueError, match="at most 500 laps entries"):
        normalize_laps([{"computer": "x"}] * 501)
    _, findings, _ = normalize_adcs({"templates": [{"name": "T", "eku": 7}]})
    assert findings == []
    rows = to_ledger(
        "10.0.0.1",
        {
            "findings": [
                {"kind": "dcsync", "severity": "CRITICAL", "targets": []},
                {"kind": "dcsync", "severity": "CRITICAL", "targets": []},
            ]
        },
    )
    assert len(rows) == 1
    assert rows[0]["name"] == "ad-domain: dcsync"
    assert rows[0]["detail"] == ""


def test_digest_renders_whitelisted_findings_and_hides_secrets() -> None:
    secret = "Sup3r-Secret-Password!"
    result = sandbox_result()
    result["gpo"]["raw_settings"] = {"DefaultPassword": secret}
    result["findings"][0]["password"] = secret
    result["findings"][0]["evidence"] = {"cpassword": secret}
    report = build_digest(result, label="lab|corp")
    assert report["label"] == "lab|corp"
    assert report["count"] == len(result["findings"])
    assert report["count"] >= 10
    assert report["returned"] == report["count"]
    assert report["truncated"] is False
    assert report["read_only"] is True
    assert report["by_severity"]["CRITICAL"] >= 1
    assert sum(report["by_severity"].values()) == report["count"]
    assert sum(report["by_category"].values()) == report["count"]
    assert report["sections"]["adcs_templates"] == 2
    assert report["sections"]["gpos"] == 2
    assert report["risk_score"] > 0
    assert report["risk"] in ("critical", "high", "medium", "low")
    assert secret not in str(report)
    severities = [row["severity"] for row in report["rows"]]
    assert severities == sorted(
        severities, key=lambda s: ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO").index(s)
    )
    assert all(
        set(row)
        == {
            "kind",
            "title",
            "severity",
            "category",
            "cwe",
            "technique",
            "targets",
            "count",
            "detail",
            "remediation",
        }
        for row in report["rows"]
    )

    markdown = render_digest(report)
    assert markdown == render_digest(report)
    assert markdown.startswith("# AD domain audit digest — lab\\|corp\n")
    assert "- Label: `lab\\|corp`" in markdown
    assert f"- Findings: {report['count']}" in markdown
    assert "- Sections: ADCS templates 2, ADCS CAs 1" in markdown
    assert "GPOs 2" in markdown
    assert "| CRITICAL | adcs | adcs_esc1 |" in markdown
    assert (
        "no LDAP/SMB/nmap, file, socket, clock, credential material or model"
        in markdown
    )
    assert secret not in markdown


def test_digest_accepts_all_input_shapes_and_empty() -> None:
    findings = [
        {
            "kind": "dcsync",
            "title": "DCSync-capable replication rights",
            "severity": "CRITICAL",
            "category": "replication",
            "targets": ["LAB\\helpdesk"],
        }
    ]
    for value in (
        findings,
        {"findings": findings},
        json.dumps({"findings": findings}),
        {"content": json.dumps(findings)},
        {"content": {"findings": findings}},
    ):
        report = build_digest(value)
        assert report["count"] == 1
        assert report["by_severity"]["CRITICAL"] == 1
        assert report["rows"][0]["targets"] == ["LAB\\helpdesk"]
        assert report["by_category"] == {"replication": 1}
    empty = build_digest(None)
    assert empty["count"] == 0
    assert empty["risk"] == "low"
    assert "No AD domain findings recorded." in render_digest(empty)
    assert build_digest("")["count"] == 0


def test_digest_reports_malformed_caps_rows_and_issues() -> None:
    rows: list[Any] = [{"kind": ""}, "not-an-object", {"kind": "dcsync"}]
    rows += [
        {
            "kind": f"gpo_test_{i}",
            "title": "GPO finding",
            "severity": "HIGH",
            "category": "gpo",
            "targets": ["x|y`z"],
        }
        for i in range(MAX_DIGEST_ROWS + 5)
    ]
    report = build_digest(
        {"findings": rows, "issues": [f"issue {i}" for i in range(25)]}
    )
    assert report["skipped_rows"] == 2
    assert report["count"] == MAX_DIGEST_ROWS + 6
    assert report["returned"] == MAX_DIGEST_ROWS
    assert report["truncated"] is True
    assert report["issue_count"] == 25
    assert report["issues_truncated"] is True
    markdown = render_digest(report)
    assert "| … | 6 more finding(s) omitted |" in markdown
    assert "## Issues (25)" in markdown
    assert "more omitted" in markdown
    assert "## Skipped rows (2)" in markdown
    assert "findings[0]: kind or title is required" in markdown
    assert "findings[1]: not an object" in markdown
    assert "x\\|y'z" in markdown

    too_many = [f"bad-{i}" for i in range(25)]
    noisy = build_digest(too_many)
    assert noisy["skipped_rows"] == 25
    assert noisy["errors_truncated"] is True


def test_digest_rejects_bad_input() -> None:
    with pytest.raises(ValueError, match="not valid JSON"):
        build_digest("{not json")
    with pytest.raises(ValueError, match="audit result"):
        build_digest(123)
    with pytest.raises(ValueError, match="audit result"):
        build_digest({"rows": []})
    with pytest.raises(ValueError, match="findings must be a list"):
        build_digest({"findings": "bad"})
    with pytest.raises(ValueError, match="exceeds"):
        build_digest(" " * (2 * 1024 * 1024 + 1))
    with pytest.raises(ValueError, match="exceeds 5000 findings"):
        build_digest([{"kind": "x"}] * 5001)


def test_digest_router(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=True)
    audit = client.post(
        "/api/source/ad-domain-audit",
        json={
            "gpo": [
                {
                    "name": "Lab",
                    "settings": {"DefaultPassword": "Sup3r-Secret-Password!"},
                }
            ]
        },
    )
    assert audit.status_code == 200, audit.text
    digest = client.post(
        "/api/source/ad-domain-audit/digest",
        json={"audit": audit.json(), "label": "lab"},
    )
    assert digest.status_code == 200, digest.text
    body = digest.json()
    assert body["fmt"] == "md"
    assert body["filename"] == AUDIT_DIGEST_FILENAME
    assert body["label"] == "lab"
    assert body["count"] == audit.json()["summary"]["findings"]
    assert body["read_only"] is True
    assert body["truncated"] is False
    assert body["by_severity"]["CRITICAL"] >= 1
    assert body["sections"]["gpos"] == 2
    assert "# AD domain audit digest — lab" in body["markdown"]
    assert "Sup3r-Secret-Password!" not in digest.text

    raw = client.post(
        "/api/source/ad-domain-audit/digest",
        json={"audit": [{"kind": "dcsync", "title": "DCSync", "severity": "CRITICAL"}]},
    )
    assert raw.status_code == 200
    assert raw.json()["count"] == 1
    assert (
        client.post(
            "/api/source/ad-domain-audit/digest", json={"audit": "{not json"}
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/ad-domain-audit/digest", json={"audit": 123}
        ).status_code
        == 422
    )


def test_ui_exposes_the_ad_domain_audit_card() -> None:
    from pathlib import Path

    web = Path(__file__).resolve().parents[1] / "h4k" / "web"
    html = (web / "index.html").read_text(encoding="utf-8")
    js = (web / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-ad-domain-audit"' in html
    assert 'data-testid="btn-ad-domain-audit"' in html
    assert 'id="btn-ad-domain-audit-digest"' in html
    assert 'data-testid="btn-ad-domain-audit-digest"' in html
    for ident in (
        "ad-domain-audit-host",
        "ad-domain-audit-krbtgt-days",
        "ad-domain-audit-adcs",
        "ad-domain-audit-tickets",
        "ad-domain-audit-replication",
        "ad-domain-audit-laps",
        "ad-domain-audit-gpo",
        "ad-domain-audit-status",
        "ad-domain-audit-body",
        "ad-domain-audit-digest-done",
    ):
        assert f'id="{ident}"' in html
        assert f'data-testid="{ident}"' in html
    assert "nothing is contacted" in html
    assert "$('btn-ad-domain-audit').addEventListener('click', runAdDomainAudit)" in js
    assert (
        "$('btn-ad-domain-audit-digest').addEventListener("
        "'click', downloadAdDomainAuditDigest)" in js
    )
    assert "'/api/source/ad-domain-audit'" in js
    assert "/api/source/ad-domain-audit/digest" in js
    assert 'data-testid="ad-domain-audit-result"' in js
    assert 'data-cmd="addomainaudit"' in html
    assert 'data-cmd="addomainauditdigest"' in html
    # Readout only renders counts, risk and finding kinds — never raw metadata,
    # GPO settings or password/cpassword values.
    assert "res.sandbox" in js
    assert "res.findings" in js
    render_js = js.split("function renderAdDomainAudit")[1].split(
        "async function runAdDomainAudit"
    )[0]
    assert "DefaultPassword" not in render_js
    assert "cpassword" not in render_js
    assert "settings" not in render_js
