"""Backlog #80: executive dashboard, portfolio rollup and role views."""

from __future__ import annotations

import json
import socket
from contextlib import asynccontextmanager
from datetime import date
from typing import Any

import pytest
from services.exec_dashboard import (
    DEFAULT_AS_OF,
    LEDGER_SCORE,
    LIMITATIONS,
    MAX_ENGAGEMENTS,
    MAX_FINDINGS,
    analyze,
    apply_role,
    normalize_engagements,
    risk_trend,
    sandbox_result,
    to_ledger,
)

ENGAGEMENTS = [
    {
        "id": "eng-1",
        "name": "Alpha",
        "findings": [
            {
                "name": "SQL injection",
                "severity": "CRITICAL",
                "host": "10.0.0.5",
                "cwe": "89",
                "opened_at": "2020-01-01",
            },
            {
                "name": "Reflected XSS",
                "severity": "high",
                "host": "10.0.0.9",
                "cwe": "CWE-79",
                "opened_at": "2020-02-20",
            },
            {
                "name": "Old Apache",
                "severity": "LOW",
                "host": "10.0.0.9",
                "cwe": "1104",
                "opened_at": "2020-01-10",
                "closed_at": "2020-01-15",
            },
        ],
        "assets": [{"host": "10.0.0.5"}, "10.0.0.7"],
        "credentials": [{"user": "operator", "password": "never-echo-this"}],
    },
    {
        "id": "eng-2",
        "name": "Beta",
        "findings": [
            {
                "name": "Weak TLS cipher",
                "severity": "MEDIUM",
                "host": "10.0.1.5",
                "cwe": "327",
                "opened_at": "2020-02-01",
            }
        ],
        "assets": ["10.0.1.5"],
        "credentials": [],
    },
]


def test_analyze_exposure_portfolio_and_trend() -> None:
    result = analyze(ENGAGEMENTS, as_of="2020-03-01", trend_days=14)
    assert result["as_of"] == "2020-03-01"
    assert result["role"] == "operator"
    assert result["sandbox"] is False
    assert result["limitations"] == LIMITATIONS
    assert result["exposure"]["score"] == 82
    assert result["exposure"]["band"] == "critical"
    assert result["exposure"]["open_findings"] == 3
    assert result["exposure"]["severity"] == {
        "CRITICAL": 1,
        "HIGH": 1,
        "MEDIUM": 1,
        "LOW": 0,
        "INFO": 0,
    }
    hosts = {row["host"]: row for row in result["exposure"]["hosts"]}
    assert hosts["10.0.0.5"]["score"] == 50
    assert hosts["10.0.0.9"]["band"] == "moderate"
    assert hosts["10.0.1.5"]["score"] == 8

    portfolio = result["portfolio"]
    assert portfolio["engagements"] == 2
    assert portfolio["assets"] == 4
    assert portfolio["credentials"] == 1
    assert portfolio["findings"] == 4
    assert portfolio["open_findings"] == 3
    assert portfolio["exposure_score"] == 82
    assert portfolio["top_risks"][0] == {
        "engagement_id": "eng-1",
        "name": "Alpha",
        "score": 74,
        "band": "critical",
    }
    assert [row["id"] for row in result["engagements"]] == ["eng-1", "eng-2"]
    assert result["engagements"][0]["assets"] == 3
    assert result["engagements"][1]["exposure"]["score"] == 8

    trend = result["trend"]
    assert [point["date"] for point in trend] == [
        "2020-02-16",
        "2020-02-23",
        "2020-03-01",
    ]
    assert trend[0]["open"] == 2
    assert trend[0]["risk"] == 58
    assert trend[-1]["open"] == 3
    assert trend[-1]["risk"] == 82
    json.dumps(result)


def test_as_of_derivation_and_default() -> None:
    assert analyze(ENGAGEMENTS)["as_of"] == "2020-02-20"
    empty_dates = [{"id": "e", "name": "No dates", "findings": []}]
    assert analyze(empty_dates)["as_of"] == DEFAULT_AS_OF.isoformat()
    assert analyze(ENGAGEMENTS, as_of=date(2020, 4, 1))["as_of"] == "2020-04-01"
    with pytest.raises(ValueError, match="invalid as_of date"):
        analyze(ENGAGEMENTS, as_of="not-a-date")


def test_role_views_filter_the_same_result() -> None:
    operator = analyze(ENGAGEMENTS, as_of="2020-03-01", role="operator")
    assert operator["role_view"]["redacted"] == ["finding_dates"]
    finding = operator["engagements"][0]["findings"][0]
    assert "opened_at" not in finding
    assert "closed_at" not in finding
    assert operator["engagements"][0]["assets"] == 3

    viewer = analyze(ENGAGEMENTS, as_of="2020-03-01", role="viewer")
    assert viewer["role_view"]["redacted"] == [
        "finding_detail",
        "host_detail",
        "asset_counts",
        "credential_counts",
    ]
    assert "hosts" not in viewer["exposure"]
    assert viewer["exposure"]["score"] == 82
    assert viewer["engagements"][0] == {
        "id": "eng-1",
        "name": "Alpha",
        "exposure": viewer["engagements"][0]["exposure"],
    }
    assert viewer["engagements"][0]["exposure"]["score"] == 74

    auditor = analyze(ENGAGEMENTS, as_of="2020-03-01", role="auditor")
    assert auditor["role_view"]["redacted"] == []
    assert auditor["engagements"][0]["findings"][0]["opened_at"] == "2020-01-01"
    assert auditor["engagements"][0]["credentials"] == 1

    with pytest.raises(ValueError, match="unknown role"):
        analyze(ENGAGEMENTS, role="root")
    assert apply_role({"exposure": {}, "engagements": []}, "VIEWER")["role"] == "viewer"


def test_normalize_engagements_validation() -> None:
    with pytest.raises(ValueError, match="engagements must be a list"):
        normalize_engagements({}, date(2020, 1, 1))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="at most 100 engagements"):
        normalize_engagements([{}] * (MAX_ENGAGEMENTS + 1), date(2020, 1, 1))
    with pytest.raises(ValueError, match=r"engagements\[0\] must be an object"):
        normalize_engagements(["nope"], date(2020, 1, 1))
    with pytest.raises(ValueError, match="findings must be a list"):
        normalize_engagements([{"findings": {}}], date(2020, 1, 1))
    with pytest.raises(ValueError, match="assets must be a list"):
        normalize_engagements([{"assets": {}}], date(2020, 1, 1))
    with pytest.raises(ValueError, match="credentials must be a list"):
        normalize_engagements([{"credentials": {}}], date(2020, 1, 1))
    with pytest.raises(ValueError, match=r"findings\[0\] must be an object"):
        normalize_engagements([{"findings": ["nope"]}], date(2020, 1, 1))
    with pytest.raises(ValueError, match="opened_at is required"):
        normalize_engagements([{"findings": [{"name": "x"}]}], date(2020, 1, 1))
    with pytest.raises(ValueError, match=r"invalid .*opened_at date"):
        normalize_engagements(
            [{"findings": [{"name": "x", "opened_at": "bad"}]}],
            date(2020, 1, 1),
        )
    with pytest.raises(ValueError, match="closed_at is before opened_at"):
        normalize_engagements(
            [
                {
                    "findings": [
                        {
                            "name": "x",
                            "opened_at": "2020-02-01",
                            "closed_at": "2020-01-01",
                        }
                    ]
                }
            ],
            date(2020, 3, 1),
        )
    with pytest.raises(ValueError, match="at most 2000 findings"):
        normalize_engagements(
            [
                {
                    "findings": [
                        {"name": str(i), "opened_at": "2020-01-01"}
                        for i in range(MAX_FINDINGS + 1)
                    ]
                }
            ],
            date(2020, 1, 1),
        )


def test_normalize_defaults_and_closed_status() -> None:
    rows = normalize_engagements(
        [
            {
                "findings": [
                    {
                        "title": "status closed",
                        "severity": "nope",
                        "target": "192.0.2.10",
                        "opened_at": "2020-02-01",
                        "status": "fixed",
                    }
                ]
            }
        ],
        date(2020, 3, 1),
    )
    assert rows[0]["id"] == rows[0]["name"] == "engagement-1"
    finding = rows[0]["findings"][0]
    assert finding["name"] == "status closed"
    assert finding["severity"] == "UNKNOWN"
    assert finding["host"] == "192.0.2.10"
    assert finding["state"] == "closed"
    assert finding["closed_at"] == "2020-03-01"
    assert rows[0]["assets"] == 1


def test_risk_trend_bounds_and_empty() -> None:
    rows = normalize_engagements(ENGAGEMENTS, date(2020, 3, 1))
    findings = [row for item in rows for row in item["findings"]]
    assert risk_trend(findings, date(2020, 3, 1), 1)[0]["date"] == "2020-02-23"
    assert risk_trend([], date(2020, 3, 1), 7) == [
        {"date": "2020-02-23", "open": 0, "risk": 0},
        {"date": "2020-03-01", "open": 0, "risk": 0},
    ]


def test_to_ledger_only_high_exposure_and_dedup() -> None:
    result = analyze(ENGAGEMENTS, as_of="2020-03-01")
    rows = to_ledger("10.0.0.5", result)
    assert len(rows) == 1
    assert rows[0]["module"] == "exec-exposure"
    assert rows[0]["reference"] == "EXPOSURE"
    assert rows[0]["severity"] == "CRITICAL"
    assert rows[0]["name"] == "exec: high exposure: Alpha"
    assert "score=74" in rows[0]["detail"]
    assert to_ledger("h", {}) == []
    assert to_ledger("h", sandbox_result())[0]["name"] == (
        "exec: high exposure: Alpha HQ"
    )
    duplicate = {
        "engagements": [
            {
                "name": "same",
                "exposure": {
                    "score": LEDGER_SCORE,
                    "band": "high",
                    "open_findings": 2,
                },
            },
            {
                "name": "same",
                "exposure": {"score": LEDGER_SCORE, "band": "high"},
            },
            {
                "name": "bad",
                "exposure": {"score": "not-a-number", "band": "low"},
            },
        ]
    }
    deduped = to_ledger("h", duplicate)
    assert len(deduped) == 1
    assert deduped[0]["severity"] == "HIGH"


def test_sandbox_result_is_canned_deterministic_and_roled() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["as_of"] == "2020-03-01"
    assert result["exposure"]["score"] == 82
    assert result["portfolio"]["engagements"] == 2
    assert len(sandbox_result(role="viewer")["engagements"][0]) == 3
    with pytest.raises(ValueError, match="unknown role"):
        sandbox_result(role="nope")
    json.dumps(result)


def test_analyze_never_opens_a_socket(monkeypatch: Any) -> None:
    def no_socket(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", no_socket)
    assert analyze(ENGAGEMENTS, as_of="2020-03-01")["portfolio"]["engagements"] == 2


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
        "/api/source/exec-dashboard", json={"engagements": ENGAGEMENTS}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["exposure"]["score"] == 82
    assert client.post("/api/source/exec-dashboard", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/exec-dashboard",
            json={"engagements": ENGAGEMENTS, "role": "nope"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/exec-dashboard",
            json={"engagements": ENGAGEMENTS, "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/exec-dashboard",
        json={
            "engagements": ENGAGEMENTS,
            "host": "10.10.10.77",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 1
    assert "exec-exposure" in str(
        client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    )

    out_of_scope = client.post(
        "/api/source/exec-dashboard",
        json={
            "engagements": ENGAGEMENTS,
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
        "/api/source/exec-dashboard",
        json={
            "engagements": ENGAGEMENTS,
            "as_of": "2020-03-01",
            "role": "viewer",
            "trend_days": 14,
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["role"] == "viewer"
    assert "hosts" not in body["exposure"]
    assert "findings" not in body["engagements"][0]
    assert body["trend"][-1]["date"] == "2020-03-01"

    assert (
        client.post(
            "/api/source/exec-dashboard",
            json={"engagements": ENGAGEMENTS, "role": "root"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/exec-dashboard",
            json={"engagements": [{"findings": ["nope"]}]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/exec-dashboard",
            json={"engagements": ENGAGEMENTS, "trend_days": 1},
        ).status_code
        == 422
    )
