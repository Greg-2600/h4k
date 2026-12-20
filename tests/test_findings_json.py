"""Read-only serialized findings JSON export (ROADMAP "Next up").

Pins both the pure renderer (schema version, severity ordering, suppression /
re-score fields, whitelist safety, deterministic content) and the HTTP route
over a real engagement store — offline, no network, clock or model.
"""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from services.findings_json import (
    FINDINGS_JSON_KIND,
    FINDINGS_JSON_SCHEMA_VERSION,
    json_filename,
    render_findings_json,
)

REPO = Path(__file__).resolve().parent.parent
WEB = REPO / "h4k" / "web"


def _vuln(host: str, name: str, severity: str = "high", **kwargs: Any) -> dict:
    row = {
        "host": host,
        "name": name,
        "severity": severity,
        "cwe": "CWE-79",
        "module": "http",
        "reference": "REF-1",
        "first_seen": "2026-12-01T00:00:00+00:00",
    }
    row.update(kwargs)
    return row


def test_schema_version_order_and_deterministic_content() -> None:
    vulns = [
        _vuln("10.0.0.9", "info leak", "info"),
        _vuln("10.0.0.5", "old ssh", "high"),
        _vuln("10.0.0.5", "auth bypass", "critical"),
    ]
    first = render_findings_json(vulns)
    second = render_findings_json(list(reversed(vulns)))

    assert first["fmt"] == "json"
    assert first["schema_version"] == FINDINGS_JSON_SCHEMA_VERSION
    assert first["kind"] == FINDINGS_JSON_KIND
    assert first["count"] == 3
    assert [r["finding"] for r in first["findings"]] == [
        "auth bypass",
        "old ssh",
        "info leak",
    ]
    assert [r["host"] for r in first["findings"]] == [
        "10.0.0.5",
        "10.0.0.5",
        "10.0.0.9",
    ]
    assert first["findings"][0]["suppressed"] is False
    assert first["findings"][0]["rescored"] is False
    assert first["content"] == second["content"]

    doc = json.loads(first["content"])
    assert doc["schema_version"] == FINDINGS_JSON_SCHEMA_VERSION
    assert doc["kind"] == FINDINGS_JSON_KIND
    assert doc["include_suppressed"] is True
    assert doc["count"] == 3
    assert doc["findings"] == first["findings"]


def test_suppression_and_rescore_fields_are_preserved() -> None:
    vuln = _vuln(
        "10.0.0.5",
        "OpenSSH outdated",
        "critical",
        suppressed=True,
        override={
            "original_severity": "high",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "score": 9.8,
            "rationale": "internet-exposed",
            "actor": "alice",
            "created_at": "2026-12-02T00:00:00+00:00",
        },
    )
    suppressions = [
        {
            "host": "10.0.0.5",
            "name": "OpenSSH outdated",
            "reason": "patched upstream",
            "expires_at": "2027-01-01T00:00:00+00:00",
        }
    ]
    row = render_findings_json([vuln], suppressions=suppressions)["findings"][0]

    assert row["severity"] == "critical"
    assert row["suppressed"] is True
    assert row["suppression_reason"] == "patched upstream"
    assert row["suppression_expires_at"] == "2027-01-01T00:00:00+00:00"
    assert row["rescored"] is True
    assert row["original_severity"] == "high"
    assert row["cvss_score"] == 9.8
    assert row["cvss_vector"].startswith("CVSS:3.1/")
    assert row["rescore_actor"] == "alice"
    assert row["rescore_rationale"] == "internet-exposed"
    assert row["rescored_at"] == "2026-12-02T00:00:00+00:00"

    # An unsuppressed finding never inherits stale suppression text.
    stale = _vuln("10.0.0.6", "stale", "low")
    row = render_findings_json([stale], suppressions=suppressions)["findings"][0]
    assert row["suppressed"] is False
    assert row["suppression_reason"] is None
    assert row["suppression_expires_at"] is None


def test_include_suppressed_can_be_disabled() -> None:
    vulns = [
        _vuln("10.0.0.5", "hidden", "high", suppressed=True),
        _vuln("10.0.0.6", "visible", "medium"),
    ]
    out = render_findings_json(vulns, include_suppressed=False)
    assert out["count"] == 1
    assert out["include_suppressed"] is False
    assert [r["finding"] for r in out["findings"]] == ["visible"]
    assert json.loads(out["content"])["include_suppressed"] is False

    assert render_findings_json(vulns)["count"] == 2


def test_only_whitelisted_fields_are_exported() -> None:
    vuln = _vuln(
        "10.0.0.5",
        "leaky row",
        extra_secret="sup3r-secret",
        password="sup3r-secret",
        credentials=[{"password": "sup3r-secret"}],
    )
    out = render_findings_json([vuln])
    assert "sup3r-secret" not in out["content"]
    assert "password" not in out["findings"][0]
    assert "extra_secret" not in out["findings"][0]
    assert set(out["findings"][0]) >= {"host", "finding", "severity", "suppressed"}


def test_empty_malformed_and_odd_scores_are_safe() -> None:
    out = render_findings_json(None)  # type: ignore[arg-type]
    assert out["count"] == 0
    assert out["findings"] == []
    assert json.loads(out["content"])["findings"] == []

    out = render_findings_json(
        [
            _vuln("10.0.0.5", "blank", override={"score": ""}),
            _vuln("10.0.0.6", "odd", override={"score": "unknown"}),
            _vuln("10.0.0.7", "fine", override={"score": "7"}),
            "not-a-row",
        ]
    )  # type: ignore[list-item]
    by_name = {row["finding"]: row for row in out["findings"]}
    assert out["count"] == 3
    assert by_name["blank"]["cvss_score"] is None
    assert by_name["odd"]["cvss_score"] is None
    assert by_name["fine"]["cvss_score"] == 7.0


def test_unknown_severity_sorts_last_and_bad_suppressions_ignored() -> None:
    out = render_findings_json(
        [_vuln("10.0.0.5", "weird", "banana"), _vuln("10.0.0.5", "info", "info")],
        suppressions=["bad", {"host": "10.0.0.5"}],  # type: ignore[list-item]
    )
    assert [row["finding"] for row in out["findings"]] == ["info", "weird"]


def test_json_filename_is_stable_and_safe() -> None:
    assert json_filename("abc123") == "h4k-findings-abc123.json"
    assert json_filename("a/../b") == "h4k-findings-ab.json"
    assert json_filename("") == "h4k-findings-engagement.json"


# ---- HTTP route -----------------------------------------------------------


def _client(tmp_path: Any, monkeypatch: Any) -> Any:
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "1")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))

    from routers import engagement as engagement_router

    monkeypatch.setattr(engagement_router, "_store", None)

    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


V31_CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def test_export_route_returns_versioned_findings_json(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    eng = client.post(
        "/api/engagement", json={"name": "lab", "scope": ["10.0.0.0/24"]}
    ).json()
    report = {
        "hosts": [
            {"address": "10.0.0.5", "services": [{"port": 22, "service": "ssh"}]}
        ],
        "credentials": [
            {
                "host": "10.0.0.5",
                "port": 22,
                "service": "ssh",
                "user": "root",
                "password": "sup3r-secret",
                "verified": True,
            }
        ],
        "vulns": [
            {
                "host": "10.0.0.5",
                "name": "OpenSSH outdated",
                "severity": "high",
                "cwe": "CWE-1104",
            },
            {
                "host": "10.0.0.5",
                "name": "Self-signed TLS",
                "severity": "medium",
                "cwe": "CWE-295",
            },
        ],
    }
    assert (
        client.post(f"/api/engagement/{eng['id']}/ingest", json=report).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/engagement/{eng['id']}/vulns/suppress",
            json={
                "host": "10.0.0.5",
                "name": "Self-signed TLS",
                "reason": "lab cert",
                "days": 30,
            },
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/engagement/{eng['id']}/vulns/override",
            json={
                "host": "10.0.0.5",
                "name": "OpenSSH outdated",
                "vector": V31_CRITICAL,
                "rationale": "internet-exposed",
                "actor": "alice",
            },
        ).status_code
        == 200
    )

    r = client.get(f"/api/engagement/{eng['id']}/vulns/export?fmt=json")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["fmt"] == "json"
    assert body["schema_version"] == FINDINGS_JSON_SCHEMA_VERSION
    assert body["filename"] == f"h4k-findings-{eng['id']}.json"
    assert body["count"] == 2
    assert "sup3r-secret" not in body["content"]

    doc = json.loads(body["content"])
    assert doc["schema_version"] == FINDINGS_JSON_SCHEMA_VERSION
    assert doc["count"] == 2
    rows = {row["finding"]: row for row in doc["findings"]}
    assert rows["OpenSSH outdated"]["severity"] == "critical"
    assert rows["OpenSSH outdated"]["rescored"] is True
    assert rows["OpenSSH outdated"]["rescore_actor"] == "alice"
    assert rows["Self-signed TLS"]["suppressed"] is True
    assert rows["Self-signed TLS"]["suppression_reason"] == "lab cert"

    active = client.get(
        f"/api/engagement/{eng['id']}/vulns/export" "?fmt=json&include_suppressed=false"
    )
    assert active.status_code == 200
    active_body = active.json()
    assert active_body["count"] == 1
    assert active_body["include_suppressed"] is False
    assert "Self-signed TLS" not in active_body["content"]


def test_export_route_rejects_unknown_format_and_unknown_engagement(
    tmp_path, monkeypatch
) -> None:
    client = _client(tmp_path, monkeypatch)
    eng = client.post(
        "/api/engagement", json={"name": "lab", "scope": ["10.0.0.0/24"]}
    ).json()

    bad = client.get(f"/api/engagement/{eng['id']}/vulns/export?fmt=xml")
    assert bad.status_code == 400
    assert "csv or json" in bad.json()["detail"]

    assert (
        client.get("/api/engagement/deadbeef/vulns/export?fmt=json").status_code == 404
    )


def test_ui_exposes_the_json_export() -> None:
    html = (WEB / "index.html").read_text(encoding="utf-8")
    js = (WEB / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-vulns-json"' in html
    assert 'data-testid="btn-vulns-json"' in html
    assert "$('btn-vulns-json').addEventListener('click', downloadFindingsJson)" in js
    assert "/vulns/export?fmt=json" in js
