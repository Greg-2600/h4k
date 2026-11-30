"""Backlog #79: GRC tracking (SLA ageing/burndown, risk acceptance, crosswalk)."""

from __future__ import annotations

import json
import socket
from contextlib import asynccontextmanager
from datetime import date, datetime
from typing import Any

import pytest
from services.grc import (
    DEFAULT_SLA_DAYS,
    FRAMEWORKS,
    acceptance_summary,
    analyze,
    burndown,
    compliance_crosswalk,
    normalize_acceptances,
    normalize_findings,
    sandbox_result,
    sla_summary,
    to_ledger,
)

FINDINGS = [
    {
        "id": "F-1",
        "name": "SQL injection",
        "severity": "HIGH",
        "host": "10.10.10.5",
        "cwe": "89",
        "owner": "appsec",
        "opened_at": "2020-01-01",
    },
    {
        "id": "F-2",
        "name": "Reflected XSS",
        "severity": "LOW",
        "host": "10.10.10.9",
        "cwe": "CWE-79",
        "opened_at": "2020-02-25",
    },
    {
        "id": "F-3",
        "name": "Old Apache",
        "severity": "MEDIUM",
        "host": "10.10.10.9",
        "cwe": "1104",
        "opened_at": "2020-01-10",
        "closed_at": "2020-01-15",
    },
]

AS_OF = date(2020, 3, 1)


def test_default_sla_policy_and_derived_as_of() -> None:
    result = analyze(findings=FINDINGS)
    assert result["as_of"] == "2020-02-25"
    assert result["sla"]["policy"] == DEFAULT_SLA_DAYS
    assert result["sandbox"] is False
    assert result["summary"]["findings"] == 3
    assert "calendar arithmetic" in result["limitations"]
    assert analyze(findings=FINDINGS, as_of="2020-03-01")["as_of"] == "2020-03-01"
    assert analyze(cwe_ids=["CWE-89"])["as_of"] == "2020-01-01"
    assert (
        analyze(findings=FINDINGS, as_of=datetime(2020, 3, 1))["as_of"] == "2020-03-01"
    )
    assert analyze(findings=FINDINGS, as_of=AS_OF)["as_of"] == "2020-03-01"
    with pytest.raises(ValueError, match=r"acceptances\[0\] must be an object"):
        analyze(
            acceptances=[
                "nope",
                {
                    "finding": "F-1",
                    "reason": "r",
                    "signer": "s",
                    "accepted_at": "2020-01-05",
                    "expires_at": "2020-12-31",
                },
            ]
        )


def test_normalize_findings_states_and_aliases() -> None:
    rows = normalize_findings(
        [
            {
                "name": "critical open",
                "severity": "crit",
                "opened_at": "2020-02-01",
            },
            {
                "title": "low due soon",
                "severity": "LOW",
                "opened_at": "2020-02-25",
                "status": "open",
            },
            {
                "name": "medium on track",
                "severity": "medium",
                "opened_at": "2020-02-20",
            },
            {
                "name": "closed on time",
                "severity": "HIGH",
                "opened_at": "2020-01-01",
                "closed_at": "2020-01-10",
            },
            {
                "name": "closed late",
                "severity": "CRITICAL",
                "opened_at": "2020-01-01",
                "closed_at": "2020-02-01",
            },
            {
                "name": "status closed",
                "severity": "not-a-level",
                "opened_at": "2020-01-01",
                "status": "fixed",
            },
        ],
        AS_OF,
        sla_days={"LOW": 5, "informational": 200},
    )
    by_name = {row["name"]: row for row in rows}
    assert by_name["critical open"]["state"] == "overdue"
    assert by_name["critical open"]["severity"] == "CRITICAL"
    assert by_name["critical open"]["days_overdue"] == 22
    assert by_name["low due soon"]["state"] == "due_soon"
    assert by_name["low due soon"]["days_left"] == 0
    assert by_name["medium on track"]["state"] == "on_track"
    assert by_name["closed on time"]["state"] == "closed_on_time"
    assert by_name["closed on time"]["closed"] is True
    assert by_name["closed late"]["state"] == "closed_late"
    assert by_name["status closed"]["state"] == "closed_on_time"
    assert by_name["status closed"]["severity"] == "UNKNOWN"
    assert by_name["status closed"]["sla_days"] == 200
    assert by_name["status closed"]["cwe"] == ""
    assert by_name["status closed"]["id"] == "status closed"
    assert by_name["medium on track"]["ageing_bucket"] == "8-30"

    defaults = normalize_findings(
        [{"title": "from title", "target": "192.0.2.1", "first_seen": "2020-01-01"}],
        AS_OF,
    )[0]
    assert defaults["name"] == "from title"
    assert defaults["host"] == "192.0.2.1"
    assert defaults["severity"] == "UNKNOWN"
    assert defaults["sla_days"] == DEFAULT_SLA_DAYS["INFO"]


def test_ageing_buckets_and_sla_summary() -> None:
    rows = normalize_findings(
        [
            {"name": "new", "severity": "HIGH", "opened_at": "2020-02-28"},
            {"name": "week", "severity": "HIGH", "opened_at": "2020-02-20"},
            {"name": "month", "severity": "HIGH", "opened_at": "2020-01-20"},
            {"name": "quarter", "severity": "HIGH", "opened_at": "2019-12-01"},
            {
                "name": "closed",
                "severity": "HIGH",
                "opened_at": "2020-01-01",
                "closed_at": "2020-01-02",
            },
        ],
        AS_OF,
    )
    buckets = {row["name"]: row["ageing_bucket"] for row in rows}
    assert buckets["new"] == "0-7"
    assert buckets["week"] == "8-30"
    assert buckets["month"] == "31-90"
    assert buckets["quarter"] == "90+"
    summary = sla_summary(rows)
    assert summary["total"] == 5
    assert summary["open"] == 4
    assert summary["closed"] == 1
    assert summary["overdue"] == 2
    assert summary["closed_on_time"] == 1
    assert summary["ageing"] == {"0-7": 1, "8-30": 1, "31-90": 1, "90+": 1}


def test_findings_validation() -> None:
    with pytest.raises(ValueError, match="must be a list"):
        normalize_findings({}, AS_OF)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="at most 200 findings"):
        normalize_findings(
            [{"name": str(i), "opened_at": "2020-01-01"} for i in range(201)],
            AS_OF,
        )
    with pytest.raises(ValueError, match=r"findings\[0\] must be an object"):
        normalize_findings(["nope"], AS_OF)
    with pytest.raises(ValueError, match="opened_at is required"):
        normalize_findings([{"name": "x"}], AS_OF)
    with pytest.raises(ValueError, match=r"invalid .*opened_at date"):
        normalize_findings([{"name": "x", "opened_at": "not-a-date"}], AS_OF)
    with pytest.raises(ValueError, match="closed_at is before opened_at"):
        normalize_findings(
            [
                {
                    "name": "x",
                    "opened_at": "2020-02-01",
                    "closed_at": "2020-01-01",
                }
            ],
            AS_OF,
        )


def test_sla_policy_validation() -> None:
    with pytest.raises(ValueError, match="sla_days must be an object"):
        normalize_findings([], AS_OF, sla_days=["nope"])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unknown severity in sla_days"):
        normalize_findings([], AS_OF, sla_days={"nope": 1})
    with pytest.raises(ValueError, match="must be an integer"):
        normalize_findings([], AS_OF, sla_days={"HIGH": "x"})
    with pytest.raises(ValueError, match="between 1 and 3650"):
        normalize_findings([], AS_OF, sla_days={"HIGH": 0})


def test_burndown_series_is_weekly_and_bounded() -> None:
    rows = normalize_findings(FINDINGS, AS_OF)
    series = burndown(rows, AS_OF, 14)
    assert series[0]["date"] == "2020-02-16"
    assert series[-1]["date"] == "2020-03-01"
    assert all("open" in point for point in series)
    assert [point["date"] for point in series] == [
        "2020-02-16",
        "2020-02-23",
        "2020-03-01",
    ]
    assert series[-1]["open"] == 2
    assert burndown([], AS_OF, 7) == [
        {"date": "2020-02-23", "open": 0},
        {"date": "2020-03-01", "open": 0},
    ]
    assert burndown(rows, AS_OF, 1)[0]["date"] == "2020-02-23"


def test_acceptance_states_and_validation() -> None:
    rows = normalize_findings(FINDINGS, AS_OF)
    acceptances = normalize_acceptances(
        [
            {
                "finding_id": "F-1",
                "reason": "WAF compensating control",
                "signer": "alice",
                "accepted_at": "2020-01-05",
                "expires_at": "2020-02-01",
            },
            {
                "finding": "Reflected XSS",
                "reason": "next release",
                "signer": "bob",
                "accepted_at": "2020-02-01",
                "expires_at": "2020-12-31",
            },
            {
                "finding": "Old Apache",
                "reason": "revoked by bool",
                "signer": "carol",
                "accepted_at": "2020-01-01",
                "expires_at": "2020-12-31",
                "revoked": True,
            },
            {
                "finding": "Old Apache",
                "reason": "revoked by status",
                "signer": "dave",
                "accepted_at": "2020-01-01",
                "expires_at": "2020-12-31",
                "status": "revoked",
            },
            {
                "finding": "Old Apache",
                "reason": "future acceptance",
                "signer": "erin",
                "accepted_at": "2020-06-01",
                "expires_at": "2020-12-31",
            },
        ],
        AS_OF,
        rows,
    )
    states = [row["state"] for row in acceptances]
    assert states == ["expired", "revoked", "revoked", "pending", "active"]
    assert acceptances[0]["matched_finding"] == "SQL injection"
    assert acceptances[-1]["matched_finding"] == "Reflected XSS"
    assert acceptances[-1]["days_remaining"] == 305
    assert acceptance_summary(acceptances) == {
        "total": 5,
        "active": 1,
        "expired": 1,
        "revoked": 2,
        "pending": 1,
    }

    with pytest.raises(ValueError, match="acceptances must be a list"):
        normalize_acceptances({}, AS_OF, rows)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="at most 100 acceptances"):
        normalize_acceptances([{}] * 101, AS_OF, rows)
    with pytest.raises(ValueError, match=r"acceptances\[0\] must be an object"):
        normalize_acceptances(["nope"], AS_OF, rows)
    with pytest.raises(ValueError, match="finding is required"):
        normalize_acceptances([{"reason": "r", "signer": "s"}], AS_OF, rows)
    with pytest.raises(ValueError, match="reason is required"):
        normalize_acceptances(
            [
                {
                    "finding": "F-1",
                    "signer": "s",
                    "accepted_at": "2020-01-01",
                    "expires_at": "2020-12-31",
                }
            ],
            AS_OF,
            rows,
        )
    with pytest.raises(ValueError, match="signer is required"):
        normalize_acceptances(
            [
                {
                    "finding": "F-1",
                    "reason": "r",
                    "accepted_at": "2020-01-01",
                    "expires_at": "2020-12-31",
                }
            ],
            AS_OF,
            rows,
        )
    with pytest.raises(ValueError, match="expires_at must be after accepted_at"):
        normalize_acceptances(
            [
                {
                    "finding": "F-1",
                    "reason": "r",
                    "signer": "s",
                    "accepted_at": "2020-01-01",
                    "expires_at": "2020-01-01",
                }
            ],
            AS_OF,
            rows,
        )


def test_compliance_crosswalk_curated_and_unmapped() -> None:
    rows = normalize_findings(FINDINGS, AS_OF)
    crosswalk = compliance_crosswalk(rows, ["CWE-798", "9999"], ["cis", "pci"])
    entries = {entry["cwe"]: entry for entry in crosswalk["entries"]}
    assert set(entries) == {"CWE-79", "CWE-89", "CWE-798", "CWE-1104", "CWE-9999"}
    assert entries["CWE-89"]["title"] == "SQL Injection"
    assert entries["CWE-89"]["mapped"] is True
    assert entries["CWE-89"]["findings"] == ["SQL injection"]
    assert entries["CWE-89"]["controls"]["cis"] == [
        {"id": "16.1", "title": "Application Security"}
    ]
    assert "nist" not in entries["CWE-89"]["controls"]
    assert entries["CWE-9999"]["mapped"] is False
    assert entries["CWE-9999"]["title"] == ""
    summary = crosswalk["summary"]
    assert summary["cwe_count"] == 5
    assert summary["mapped_cwes"] == 4
    assert summary["unmapped_cwes"] == ["CWE-9999"]
    assert summary["frameworks"][0] == {
        "key": "cis",
        "name": FRAMEWORKS["cis"],
        "controls": 4,
        "mapped_cwes": 4,
    }

    assert compliance_crosswalk(rows, None, [])["summary"]["cwe_count"] == 3
    with pytest.raises(ValueError, match="unknown framework"):
        compliance_crosswalk(rows, [], ["soc2"])
    with pytest.raises(ValueError, match="cwe_ids must be a list"):
        compliance_crosswalk(rows, "CWE-89", [])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="at most 50 cwe_ids"):
        compliance_crosswalk(rows, ["CWE-89"] * 51, [])
    with pytest.raises(ValueError, match="invalid cwe id"):
        compliance_crosswalk(rows, ["nope"], [])


def test_analyze_validation_summary_and_json() -> None:
    with pytest.raises(ValueError, match="at least one finding"):
        analyze()
    result = analyze(
        findings=FINDINGS,
        acceptances=[
            {
                "finding_id": "F-1",
                "reason": "temporary",
                "signer": "alice",
                "accepted_at": "2020-01-05",
                "expires_at": "2020-02-01",
            }
        ],
        as_of="2020-03-01",
        burndown_days=14,
    )
    assert result["summary"] == {
        "findings": 3,
        "overdue": 1,
        "active_acceptances": 0,
        "expired_acceptances": 1,
        "mapped_cwes": 3,
    }
    assert result["risk_acceptance"]["summary"]["expired"] == 1
    assert result["sla"]["burndown"][-1]["date"] == "2020-03-01"
    assert len(result["sla"]["items"]) == 3
    json.dumps(result)


def test_to_ledger_records_overdue_and_expired_only() -> None:
    result = analyze(
        findings=FINDINGS,
        acceptances=[
            {
                "finding_id": "F-1",
                "reason": "temporary",
                "signer": "alice",
                "accepted_at": "2020-01-05",
                "expires_at": "2020-02-01",
            },
            {
                "finding_id": "F-2",
                "reason": "still valid",
                "signer": "bob",
                "accepted_at": "2020-02-01",
                "expires_at": "2020-12-31",
            },
        ],
        as_of="2020-03-01",
    )
    rows = to_ledger("10.10.10.5", result)
    assert len(rows) == 2
    sla_rows = [row for row in rows if row["module"] == "grc-sla"]
    risk_rows = [row for row in rows if row["module"] == "grc-risk"]
    assert len(sla_rows) == 1
    assert len(risk_rows) == 1
    assert sla_rows[0]["host"] == "10.10.10.5"
    assert sla_rows[0]["name"].startswith("grc: SLA breach:")
    assert sla_rows[0]["reference"] == "SLA"
    assert risk_rows[0]["severity"] == "MEDIUM"
    assert "acceptance is inert" in risk_rows[0]["detail"]
    assert "alice" in risk_rows[0]["detail"]
    assert to_ledger("h", {}) == []
    assert to_ledger("h", sandbox_result())[0]["module"] == "grc-sla"
    duplicate = {
        "sla": {
            "items": [
                {"name": "same", "state": "overdue", "severity": "NOPE"},
                {"name": "same", "state": "overdue", "severity": "NOPE"},
            ]
        },
        "risk_acceptance": {
            "items": [
                {"finding": "same", "state": "expired"},
                {"finding": "same", "state": "expired"},
            ]
        },
    }
    deduped = to_ledger("h", duplicate)
    assert len(deduped) == 2
    assert deduped[0]["severity"] == "MEDIUM"


def test_sandbox_result_is_canned_and_deterministic() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["as_of"] == "2020-03-01"
    assert result["summary"]["overdue"] == 1
    assert result["risk_acceptance"]["summary"] == {
        "total": 2,
        "active": 1,
        "expired": 1,
        "revoked": 0,
        "pending": 0,
    }
    assert len(to_ledger("10.10.10.5", result)) == 2
    json.dumps(result)


def test_analyze_never_opens_a_socket(monkeypatch: Any) -> None:
    def no_socket(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", no_socket)
    assert analyze(findings=FINDINGS, cwe_ids=["CWE-20"])["summary"]["findings"] == 3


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
    response = client.post("/api/source/grc", json={"findings": FINDINGS})
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["summary"]["overdue"] == 1
    assert client.post("/api/source/grc", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/grc",
            json={"findings": FINDINGS, "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/grc",
        json={
            "findings": FINDINGS,
            "host": "10.10.10.77",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 2
    assert "grc-sla" in str(
        client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    )

    out_of_scope = client.post(
        "/api/source/grc",
        json={
            "findings": FINDINGS,
            "host": "203.0.113.9",
            "engagement_id": engagement["id"],
        },
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_router_real_analysis_and_validation(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post(
        "/api/source/grc",
        json={
            "findings": FINDINGS,
            "acceptances": [
                {
                    "finding_id": "F-1",
                    "reason": "temporary",
                    "signer": "alice",
                    "accepted_at": "2020-01-05",
                    "expires_at": "2020-02-01",
                }
            ],
            "as_of": "2020-03-01",
            "sla_days": {"HIGH": 10},
            "cwe_ids": ["CWE-20"],
            "frameworks": ["nist"],
            "burndown_days": 14,
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["sla"]["policy"]["HIGH"] == 10
    assert body["summary"]["overdue"] == 1
    assert body["compliance"]["summary"]["frameworks"][0]["key"] == "nist"
    assert body["risk_acceptance"]["items"][0]["state"] == "expired"

    assert (
        client.post(
            "/api/source/grc",
            json={"findings": FINDINGS, "frameworks": ["soc2"]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/grc",
            json={"findings": ["nope"]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/grc",
            json={"findings": FINDINGS, "burndown_days": 1},
        ).status_code
        == 422
    )
