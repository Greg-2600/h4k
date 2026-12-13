"""Read-only findings CSV export (ROADMAP "Next up").

Two layers are pinned here: the pure renderer (ordering, suppression/re-score
columns, spreadsheet-formula safety) and the HTTP route over a real engagement
store — no network, clock, model or Metasploit daemon.
"""

from __future__ import annotations

import csv
import io
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from services.findings_csv import (
    CSV_COLUMNS,
    csv_filename,
    render_findings_csv,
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


def _rows(content: str) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(content)))


def test_header_columns_and_severity_order() -> None:
    out = render_findings_csv(
        [
            _vuln("10.0.0.9", "info leak", "info"),
            _vuln("10.0.0.5", "old ssh", "high"),
            _vuln("10.0.0.5", "auth bypass", "critical"),
        ]
    )

    assert out["fmt"] == "csv"
    assert out["count"] == 3
    assert out["columns"] == list(CSV_COLUMNS)
    lines = out["content"].splitlines()
    assert lines[0] == ",".join(CSV_COLUMNS)

    rows = _rows(out["content"])
    assert [r["finding"] for r in rows] == ["auth bypass", "old ssh", "info leak"]
    assert rows[0]["host"] == "10.0.0.5"
    assert rows[0]["cwe"] == "CWE-79"
    assert rows[0]["suppressed"] == "no" and rows[0]["rescored"] == "no"


def test_suppression_and_rescore_state_is_explicit() -> None:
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

    row = _rows(render_findings_csv([vuln], suppressions=suppressions)["content"])[0]

    assert row["severity"] == "critical"
    assert row["suppressed"] == "yes"
    assert row["suppression_reason"] == "patched upstream"
    assert row["suppression_expires_at"] == "2027-01-01T00:00:00+00:00"
    assert row["rescored"] == "yes"
    assert row["original_severity"] == "high"
    assert row["cvss_score"] == "9.8"
    assert row["cvss_vector"].startswith("CVSS:3.1/")
    assert row["rescore_actor"] == "alice"

    # An unsuppressed finding never inherits stale suppression text.
    stale = _vuln("10.0.0.6", "stale", "low")
    row = _rows(render_findings_csv([stale], suppressions=suppressions)["content"])[0]
    assert row["suppressed"] == "no"
    assert row["suppression_reason"] == ""
    assert row["suppression_expires_at"] == ""


def test_include_suppressed_can_be_disabled() -> None:
    vulns = [
        _vuln("10.0.0.5", "hidden", "high", suppressed=True),
        _vuln("10.0.0.6", "visible", "medium"),
    ]
    out = render_findings_csv(vulns, include_suppressed=False)
    assert out["count"] == 1
    assert [r["finding"] for r in _rows(out["content"])] == ["visible"]

    assert render_findings_csv(vulns)["count"] == 2


def test_formula_injection_is_neutralised() -> None:
    vuln = _vuln(
        "@evil-host",
        '=HYPERLINK("http://x","click")',
        "high",
        reference="+cmd|' /C calc'!A0",
    )
    content = render_findings_csv([vuln])["content"]
    row = _rows(content)[0]

    assert row["host"].startswith("'@evil-host")
    assert row["finding"].startswith("'=HYPERLINK")
    assert row["reference"].startswith("'+cmd")


def test_embedded_newlines_stay_in_one_csv_record() -> None:
    vuln = _vuln("10.0.0.5", "line one\nline two\r\nline three", "high")
    content = render_findings_csv([vuln])["content"]

    assert len(_rows(content)) == 1
    assert "line one line two line three" in content
    # Header + exactly one physical record (no bare line breaks in a cell).
    assert len(content.splitlines()) == 2


def test_empty_and_malformed_rows_are_safe() -> None:
    out = render_findings_csv(None)  # type: ignore[arg-type]
    assert out["count"] == 0
    assert out["content"].splitlines() == [",".join(CSV_COLUMNS)]

    out = render_findings_csv([_vuln("10.0.0.5", "real"), "not-a-row"])  # type: ignore[list-item]
    assert out["count"] == 1


def test_missing_and_non_numeric_scores_stay_readable() -> None:
    rows = _rows(
        render_findings_csv(
            [
                _vuln("10.0.0.5", "blank", override={"score": "", "vector": ""}),
                _vuln("10.0.0.6", "odd", override={"score": "unknown"}),
                _vuln("10.0.0.7", "fine", override={"score": "7"}),
            ]
        )["content"]
    )
    by_name = {row["finding"]: row for row in rows}
    assert by_name["blank"]["cvss_score"] == ""
    assert by_name["odd"]["cvss_score"] == "unknown"
    assert by_name["fine"]["cvss_score"] == "7.0"


def test_unknown_severity_sorts_last() -> None:
    rows = _rows(
        render_findings_csv(
            [_vuln("10.0.0.5", "weird", "banana"), _vuln("10.0.0.5", "info", "info")]
        )["content"]
    )
    assert [row["finding"] for row in rows] == ["info", "weird"]


def test_non_mapping_suppression_rows_are_ignored() -> None:
    out = render_findings_csv(
        [_vuln("10.0.0.5", "x")], suppressions=["bad", {"host": "10.0.0.5"}]  # type: ignore[list-item]
    )
    assert out["count"] == 1


def test_csv_filename_is_stable_and_safe() -> None:
    assert csv_filename("abc123") == "h4k-findings-abc123.csv"
    assert csv_filename("a/../b") == "h4k-findings-ab.csv"
    assert csv_filename("") == "h4k-findings-engagement.csv"


# ---- HTTP route -----------------------------------------------------------


def _client(tmp_path: Any, monkeypatch: Any) -> Any:
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "1")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))

    # The router caches its store; isolate it from earlier modules' tmp dirs.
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


def test_export_route_returns_effective_findings_csv(tmp_path, monkeypatch) -> None:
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

    r = client.get(f"/api/engagement/{eng['id']}/vulns/export")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["fmt"] == "csv"
    assert body["filename"] == f"h4k-findings-{eng['id']}.csv"
    assert body["count"] == 2
    assert body["columns"] == list(CSV_COLUMNS)
    assert "sup3r-secret" not in body["content"]

    rows = {row["finding"]: row for row in _rows(body["content"])}
    assert rows["OpenSSH outdated"]["severity"] == "critical"
    assert rows["OpenSSH outdated"]["rescored"] == "yes"
    assert rows["Self-signed TLS"]["suppressed"] == "yes"
    assert rows["Self-signed TLS"]["suppression_reason"] == "lab cert"

    active = client.get(
        f"/api/engagement/{eng['id']}/vulns/export?include_suppressed=false"
    )
    assert active.status_code == 200
    assert active.json()["count"] == 1
    assert "Self-signed TLS" not in active.json()["content"]


def test_export_route_unknown_engagement_is_404(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    assert client.get("/api/engagement/deadbeef/vulns/export").status_code == 404


def test_ui_exposes_the_csv_export() -> None:
    html = (WEB / "index.html").read_text(encoding="utf-8")
    js = (WEB / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-vulns-csv"' in html
    assert 'data-testid="btn-vulns-csv"' in html
    assert "$('btn-vulns-csv').addEventListener('click', downloadFindingsCsv)" in js
    assert "/vulns/export" in js
