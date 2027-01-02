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


# ---- Renderer edge cases (empty, missing fields, quoting) ------------------


def test_empty_and_iterable_inputs_render_header_only() -> None:
    for vulns in ([], (), iter([])):
        out = render_findings_csv(vulns)
        assert out["count"] == 0
        assert out["content"].splitlines() == [",".join(CSV_COLUMNS)]

    out = render_findings_csv(iter([_vuln("10.0.0.5", "lazy")]))
    assert out["count"] == 1
    assert _rows(out["content"])[0]["finding"] == "lazy"


def test_values_needing_csv_quoting_round_trip() -> None:
    vuln = _vuln(
        "host, with comma",
        'SSH banner: "OpenSSH 7.4p2", risky',
        "high",
        module='http, "weird"',
    )
    content = render_findings_csv([vuln])["content"]

    # Comma/quote cells are quoted and stay inside a single physical record.
    assert len(content.splitlines()) == 2
    assert '"host, with comma"' in content
    assert '"SSH banner: ""OpenSSH 7.4p2"", risky"' in content

    row = _rows(content)[0]
    assert row["host"] == "host, with comma"
    assert row["finding"] == 'SSH banner: "OpenSSH 7.4p2", risky'
    assert row["module"] == 'http, "weird"'


def test_missing_fields_render_empty_cells() -> None:
    rows = _rows(
        render_findings_csv(
            [
                {},  # no host, no name, nothing else
                {"host": "10.0.0.5"},  # host only
                {"name": "orphan", "severity": None, "cwe": None},
            ]
        )["content"]
    )
    assert len(rows) == 3
    by_key = {(r["host"], r["finding"]): r for r in rows}

    bare = by_key[("", "")]
    for col in ("severity", "cwe", "cvss_score", "cvss_vector"):
        assert bare[col] == "", col
    for col in ("module", "reference", "first_seen"):
        assert bare[col] == "", col
    assert bare["suppressed"] == "no" and bare["rescored"] == "no"
    assert bare["suppression_reason"] == "" and bare["suppression_expires_at"] == ""

    assert by_key[("10.0.0.5", "")]["finding"] == ""
    assert by_key[("", "orphan")]["severity"] == ""
    assert by_key[("", "orphan")]["cwe"] == ""


def test_dash_and_tab_formula_prefixes_are_neutralised() -> None:
    vuln = _vuln(
        "10.0.0.5",
        "plain value",
        "high",
        reference="-cmd|' /C calc'!A0",
        module="\tTabbed banner",
        cwe="CWE-79=inert",  # mid-cell symbols are not a formula
    )
    row = _rows(render_findings_csv([vuln])["content"])[0]

    assert row["reference"] == "'-cmd|' /C calc'!A0"
    assert row["module"] == "'\tTabbed banner"
    assert row["cwe"] == "CWE-79=inert"
    assert row["finding"] == "plain value"


def test_score_edge_cases() -> None:
    missing = {"score": None, "actor": "bob"}
    rows = _rows(
        render_findings_csv(
            [
                _vuln("10.0.0.5", "none-score", override=missing),
                _vuln("10.0.0.6", "zero", override={"score": 0}),
                _vuln("10.0.0.7", "max", override={"score": 10}),
                _vuln("10.0.0.8", "round", override={"score": 9.87}),
                _vuln("10.0.0.9", "list", override={"score": [1, 2]}),
                _vuln("10.0.0.10", "padded", override={"score": " 8.5 "}),
            ]
        )["content"]
    )
    by_name = {row["finding"]: row for row in rows}

    assert by_name["none-score"]["cvss_score"] == ""
    assert by_name["none-score"]["rescored"] == "yes"  # override still counts
    assert by_name["none-score"]["rescore_actor"] == "bob"
    assert by_name["zero"]["cvss_score"] == "0.0"
    assert by_name["max"]["cvss_score"] == "10.0"
    assert by_name["round"]["cvss_score"] == "9.9"
    assert by_name["list"]["cvss_score"] == "[1, 2]"
    assert by_name["padded"]["cvss_score"] == "8.5"


def test_empty_override_dict_is_not_a_rescore() -> None:
    out = render_findings_csv([_vuln("10.0.0.5", "x", override={})])
    row = _rows(out["content"])[0]
    assert row["rescored"] == "no"
    assert row["cvss_score"] == "" and row["cvss_vector"] == ""
    assert row["original_severity"] == "" and row["rescore_actor"] == ""
    assert row["rescored_at"] == ""


def test_suppressed_without_matching_suppression_row() -> None:
    out = render_findings_csv(
        [_vuln("10.0.0.5", "gone", suppressed=True)],
        suppressions=[{"host": "10.0.0.9", "name": "other", "reason": "unrelated"}],
    )
    row = _rows(out["content"])[0]
    assert row["suppressed"] == "yes"
    assert row["suppression_reason"] == ""
    assert row["suppression_expires_at"] == ""


def test_first_duplicate_suppression_row_wins() -> None:
    vuln = _vuln("10.0.0.5", "dup", suppressed=True)
    suppressions = (
        {
            "host": "10.0.0.5",
            "name": "dup",
            "reason": "first",
            "expires_at": "2027-01-01T00:00:00+00:00",
        },
        {
            "host": "10.0.0.5",
            "name": "dup",
            "reason": "second",
            "expires_at": "2028-01-01T00:00:00+00:00",
        },
    )
    out = render_findings_csv([vuln], suppressions=suppressions)
    row = _rows(out["content"])[0]
    assert row["suppression_reason"] == "first"
    assert row["suppression_expires_at"] == "2027-01-01T00:00:00+00:00"


def test_suppression_rows_missing_identity_keys_do_not_match() -> None:
    vuln = _vuln("10.0.0.5", "keyed", suppressed=True)
    suppressions = [
        {"reason": "no host or name"},  # key ("", "")
        {"name": "keyed", "reason": "no host"},  # key ("", "keyed")
    ]
    out = render_findings_csv([vuln], suppressions=suppressions)
    row = _rows(out["content"])[0]
    assert row["suppressed"] == "yes"
    assert row["suppression_reason"] == ""


def test_severity_ranking_and_tie_breaks() -> None:
    vulns = [
        _vuln("b", "upper", "CRITICAL"),
        _vuln("a", "lower", "critical"),
        _vuln("c", "none-sev", "none"),
        _vuln("d", "null-sev", None),
        _vuln("e", "info-sev", "info"),
        _vuln("h", "zeta", "high"),
        _vuln("h", "alpha", "high"),
    ]
    rows = _rows(render_findings_csv(vulns)["content"])
    assert [(r["host"], r["finding"]) for r in rows] == [
        ("a", "lower"),  # critical, host tie-break
        ("b", "upper"),  # CRITICAL matches case-insensitively
        ("h", "alpha"),  # high, finding tie-break
        ("h", "zeta"),
        ("e", "info-sev"),
        ("c", "none-sev"),  # explicit "none" ranks above unknown
        ("d", "null-sev"),  # missing severity sorts last
    ]


def test_include_suppressed_false_keeps_falsy_suppressed_values() -> None:
    vulns = [
        _vuln("10.0.0.5", "false", suppressed=False),
        _vuln("10.0.0.6", "null", suppressed=None),
        _vuln("10.0.0.7", "zero", suppressed=0),
        _vuln("10.0.0.8", "true", suppressed=True),
    ]
    out = render_findings_csv(vulns, include_suppressed=False)
    assert out["count"] == 3
    assert [r["finding"] for r in _rows(out["content"])] == ["false", "null", "zero"]


def test_duplicate_host_name_rows_are_both_rendered() -> None:
    vulns = [
        _vuln("10.0.0.5", "same", "high", cwe="CWE-1"),
        _vuln("10.0.0.5", "same", "high", cwe="CWE-2"),
    ]
    out = render_findings_csv(vulns)
    assert out["count"] == 2
    # Identical sort keys keep input order (stable sort): no silent dedup.
    assert [r["cwe"] for r in _rows(out["content"])] == ["CWE-1", "CWE-2"]


def test_csv_filename_edge_cases() -> None:
    assert csv_filename("a_b-1") == "h4k-findings-a_b-1.csv"
    assert csv_filename(None) == "h4k-findings-engagement.csv"  # type: ignore[arg-type]
    assert csv_filename("!!!") == "h4k-findings-engagement.csv"


def test_safe_cell_none_and_non_string_values() -> None:
    from services.findings_csv import safe_cell

    assert safe_cell(None) == ""
    assert safe_cell(42) == "42"
    assert safe_cell(9.8) == "9.8"
    assert safe_cell("") == ""


# ---- Unicode and column-order stability (issue #354) -----------------------

UNICODE_VALUES = [
    "héllo.example",  # accented Latin
    " hosts 日本 ",  # CJK
    "🔥 ransomware lead",  # non-BMP emoji
    "‮mirror.example",  # bidi override mark
    'café "quoted", comma',  # unicode mixed with comma + quote
]


def test_unicode_values_round_trip_through_csv() -> None:
    values = UNICODE_VALUES
    vulns = [
        _vuln(
            "h1",
            "v0",
            cwe=values[0],
            module=values[1],
            reference=values[2],
            first_seen=values[3],
        ),
        _vuln("h2", values[4]),
    ]
    content = render_findings_csv(vulns)["content"]

    by_host = {row["host"]: row for row in _rows(content)}
    assert by_host["h1"]["cwe"] == values[0]
    assert by_host["h1"]["module"] == values[1]
    assert by_host["h1"]["reference"] == values[2]
    assert by_host["h1"]["first_seen"] == values[3]
    assert by_host["h2"]["finding"] == values[4]
    # Unicode (incl. the comma/quote cell) stays inside physical records:
    # header + exactly two.
    assert len(content.splitlines()) == 3


def test_column_order_is_stable_across_calls_and_inputs() -> None:
    # The exported order is part of the handoff contract: downstream deltas,
    # re-import and human review all index into these positions.
    expected = [
        "host",
        "finding",
        "severity",
        "cwe",
        "cvss_score",
        "cvss_vector",
        "suppressed",
        "suppression_reason",
        "suppression_expires_at",
        "rescored",
        "original_severity",
        "rescore_actor",
        "rescored_at",
        "module",
        "reference",
        "first_seen",
    ]
    assert list(CSV_COLUMNS) == expected

    inputs = [
        [],
        [_vuln("10.0.0.5", "solo")],
        [
            _vuln("10.0.0.5", "b", "critical", suppressed=True),
            _vuln("10.0.0.6", "a", "low", override={"score": 5.1}),
            _vuln("10.0.0.7", "c", None),
        ],
    ]
    header = ",".join(expected)
    for vulns in inputs:
        out = render_findings_csv(vulns, suppressions=[{"host": "x", "name": "y"}])
        assert out["columns"] == expected
        assert out["content"].splitlines()[0] == header
        for row in _rows(out["content"]):
            assert list(row.keys()) == expected


def test_render_is_deterministic_regardless_of_input_order() -> None:
    vulns = [
        _vuln("10.0.0.1", "zeta", "high"),
        _vuln("10.0.0.2", "alpha", "critical"),
        _vuln("10.0.0.3", "mid", "low"),
    ]
    forward = render_findings_csv(vulns)["content"]
    # Unique severity/host/finding keys make the sort total, so the rendered
    # bytes do not depend on input iteration order.
    assert render_findings_csv(list(reversed(vulns)))["content"] == forward
    # Same input, same bytes, twice.
    assert render_findings_csv(vulns)["content"] == forward


def test_carriage_return_prefix_is_normalized_not_escaped() -> None:
    # safe_cell replaces CR/CRLF with spaces *before* the formula-prefix
    # check, so a leading \r can never start a formula; it renders as a
    # leading space instead of gaining an apostrophe.
    vuln = _vuln(
        "10.0.0.5",
        "plain",
        "high",
        module="\rCarriage banner",
        reference="\r\nCRLF banner",
    )
    row = _rows(render_findings_csv([vuln])["content"])[0]
    assert row["module"] == " Carriage banner"
    assert row["reference"] == " CRLF banner"
    assert not row["module"].startswith("'")
    assert not row["reference"].startswith("'")
