"""Findings CSV delta (ROADMAP "Next up") — retest handoff movement.

Two layers are pinned here: the pure diff (added / fixed / changed / unchanged,
severity movement, bounded row errors) and the HTTP route. Everything is
offline and deterministic — no store, clock, network or model.
"""

from __future__ import annotations

import csv
import io
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from services.findings_csv import CSV_COLUMNS
from services.findings_delta import (
    DIGEST_FILENAME,
    MAX_CSV_BYTES,
    MAX_CSV_ROWS,
    MAX_DIGEST_ROWS,
    MAX_REPORTED_ERRORS,
    diff_findings_csv,
    render_digest,
)

REPO = Path(__file__).resolve().parent.parent
WEB = REPO / "h4k" / "web"


def _csv(rows: list[dict[str, Any]], columns: list[str] | None = None) -> str:
    cols = columns or list(CSV_COLUMNS)
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(cols)
    for row in rows:
        writer.writerow([row.get(col, "") for col in cols])
    return buffer.getvalue()


def _finding(
    host: str, name: str, severity: str = "high", **kwargs: Any
) -> dict[str, Any]:
    row = {
        "host": host,
        "name": name,
        "finding": name,
        "severity": severity,
        "cwe": "CWE-79",
        "cvss_score": "",
        "cvss_vector": "",
        "suppressed": "no",
        "suppression_reason": "",
        "suppression_expires_at": "",
        "rescored": "no",
        "original_severity": "",
        "rescore_actor": "",
        "rescored_at": "",
        "module": "http",
        "reference": "REF-1",
        "first_seen": "2026-12-01T00:00:00+00:00",
    }
    row.update(kwargs)
    return row


def test_added_fixed_changed_and_unchanged() -> None:
    before = _csv(
        [
            _finding("10.0.0.5", "OpenSSH outdated", "high"),
            _finding("10.0.0.5", "Self-signed TLS", "medium"),
            _finding("10.0.0.9", "Info leak", "info"),
        ]
    )
    after = _csv(
        [
            _finding("10.0.0.5", "OpenSSH outdated", "critical", rescored="yes"),
            _finding("10.0.0.9", "Info leak", "info"),
            _finding("10.0.0.7", "New RCE", "critical"),
        ]
    )

    out = diff_findings_csv(before, after)

    assert out["fmt"] == "json"
    assert out["before"]["rows"] == 3 and out["after"]["rows"] == 3
    assert out["count_delta"] == 0
    assert out["changed"] is True
    assert out["added_count"] == 1 and out["fixed_count"] == 1
    assert out["changed_count"] == 1 and out["unchanged_count"] == 1

    assert [row["host"] for row in out["added"]] == ["10.0.0.7"]
    assert out["added"][0]["finding"] == "New RCE"
    assert out["added"][0]["row"]["severity"] == "critical"

    assert [row["finding"] for row in out["fixed"]] == ["Self-signed TLS"]
    assert out["fixed"][0]["row"]["severity"] == "medium"

    changed = out["changed_rows"][0]
    assert (changed["host"], changed["finding"]) == ("10.0.0.5", "OpenSSH outdated")
    assert {c["column"] for c in changed["changes"]} == {"severity", "rescored"}
    assert out["severity_changes"] == [
        {
            "host": "10.0.0.5",
            "finding": "OpenSSH outdated",
            "before": "high",
            "after": "critical",
        }
    ]
    assert out["errors"] == [] and out["error_count"] == 0


def test_accepts_export_envelope_and_raw_text() -> None:
    from services.findings_csv import render_findings_csv

    envelope = render_findings_csv(
        [_finding("10.0.0.5", "OpenSSH outdated", suppressed=False)]
    )
    after = _csv([_finding("10.0.0.5", "OpenSSH outdated", suppressed="yes")])

    out = diff_findings_csv({"content": envelope["content"]}, after)

    assert out["added_count"] == 0 and out["fixed_count"] == 0
    assert out["changed_count"] == 1
    assert out["changed_rows"][0]["changes"] == [
        {"column": "suppressed", "before": "no", "after": "yes"}
    ]


def test_empty_sides_are_empty_exports() -> None:
    both = diff_findings_csv(None, None)
    assert both["changed"] is False
    assert both["before"] == {"rows": 0, "columns": []}
    assert both["after"] == {"rows": 0, "columns": []}
    assert both["added_count"] == both["fixed_count"] == 0

    after = _csv([_finding("10.0.0.5", "OpenSSH outdated")])
    added = diff_findings_csv(None, after)
    assert added["added_count"] == 1 and added["fixed_count"] == 0

    fixed = diff_findings_csv(after, None)
    assert fixed["fixed_count"] == 1 and fixed["added_count"] == 0


def test_blank_csv_is_an_empty_export() -> None:
    out = diff_findings_csv(" \r\n\t", _csv([_finding("10.0.0.5", "x")]))
    assert out["before"]["rows"] == 0
    assert out["added_count"] == 1


def test_missing_key_column_is_rejected() -> None:
    with pytest.raises(ValueError, match="missing required column"):
        diff_findings_csv("severity\r\nhigh\r\n", None)
    with pytest.raises(ValueError, match="missing required column"):
        diff_findings_csv(None, "host\r\n10.0.0.5\r\n")


def test_csv_parser_error_is_rejected(monkeypatch) -> None:
    def boom(*_args, **_kwargs):
        raise csv.Error("field larger than field limit")

    monkeypatch.setattr(csv, "DictReader", boom)
    with pytest.raises(ValueError, match="CSV is malformed"):
        diff_findings_csv("host,finding\r\n10.0.0.5,x\r\n", None)


def test_bad_side_shape_is_rejected() -> None:
    with pytest.raises(ValueError, match="CSV text or an object with content"):
        diff_findings_csv(5, None)
    with pytest.raises(ValueError, match="CSV text or an object with content"):
        diff_findings_csv({"entries": []}, None)


def test_byte_and_row_caps_are_rejected() -> None:
    with pytest.raises(ValueError, match="exceeds"):
        diff_findings_csv("x" * (MAX_CSV_BYTES + 1), None)

    rows = [
        _finding(f"10.0.0.{i % 250}", f"finding {i}") for i in range(MAX_CSV_ROWS + 1)
    ]
    with pytest.raises(ValueError, match=f"exceeds {MAX_CSV_ROWS} rows"):
        diff_findings_csv(_csv(rows), None)


def test_duplicate_and_malformed_rows_are_reported_not_fatal() -> None:
    text = "\r\n".join(
        [
            "host,finding,severity",
            "10.0.0.5,dup,high",
            "10.0.0.5,dup,low",
            ",missing,high",
            "10.0.0.6,extra,low,oops",
            "10.0.0.6,valid,low",
        ]
    )
    out = diff_findings_csv(None, text)

    assert out["after"]["rows"] == 2  # dup + valid
    assert out["added_count"] == 2
    assert out["duplicates"]["after"] == {
        "entries": 1,
        "keys": ["10.0.0.5: dup"],
    }
    assert out["error_count"] == 2
    assert any("host and finding required" in e for e in out["errors"])
    assert any("more cells than the header" in e for e in out["errors"])
    assert out["errors_truncated"] is False


def test_error_cap_is_bounded_and_reported() -> None:
    body = "\r\n".join([",missing,high"] * (MAX_REPORTED_ERRORS + 5))
    out = diff_findings_csv(None, "host,finding,severity\r\n" + body)
    assert out["error_count"] == MAX_REPORTED_ERRORS + 5
    assert len(out["errors"]) == MAX_REPORTED_ERRORS
    assert out["errors_truncated"] is True


def test_column_union_and_new_column_change() -> None:
    before = _csv(
        [_finding("10.0.0.5", "OpenSSH outdated")],
        ["host", "finding", "severity"],
    )
    after = _csv(
        [
            _finding(
                "10.0.0.5",
                "OpenSSH outdated",
                suppressed="yes",
                suppression_reason="lab cert",
            )
        ],
        ["host", "finding", "severity", "suppressed", "suppression_reason"],
    )

    out = diff_findings_csv(before, after)

    assert out["changed_count"] == 1
    assert [c["column"] for c in out["changed_rows"][0]["changes"]] == [
        "suppressed",
        "suppression_reason",
    ]
    assert out["severity_changes"] == []


def test_output_is_deterministic_and_sorted() -> None:
    before = _csv(
        [
            _finding("10.0.0.9", "b"),
            _finding("10.0.0.5", "c"),
        ]
    )
    after = _csv(
        [
            _finding("10.0.0.7", "z"),
            _finding("10.0.0.7", "a"),
            _finding("10.0.0.9", "b", severity="critical"),
        ]
    )

    first = diff_findings_csv(before, after)
    second = diff_findings_csv(before, after)
    assert first == second
    assert [(r["host"], r["finding"]) for r in first["added"]] == [
        ("10.0.0.7", "a"),
        ("10.0.0.7", "z"),
    ]
    assert [r["finding"] for r in first["fixed"]] == ["c"]
    assert [r["finding"] for r in first["changed_rows"]] == ["b"]


def _client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))

    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_api_route_returns_delta(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    before = _csv([_finding("10.0.0.5", "OpenSSH outdated")])
    after = _csv([_finding("10.0.0.7", "New RCE", "critical")])

    r = client.post("/api/findings/csv-delta", json={"before": before, "after": after})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["added_count"] == 1
    assert body["fixed_count"] == 1
    assert body["changed"] is True
    assert body["added"][0]["finding"] == "New RCE"


def test_api_route_accepts_envelopes_and_reports_bad_input(
    tmp_path, monkeypatch
) -> None:
    client = _client(tmp_path, monkeypatch)
    content = _csv([_finding("10.0.0.5", "x")])

    r = client.post(
        "/api/findings/csv-delta",
        json={"before": {"content": content}, "after": {"content": content}},
    )
    assert r.status_code == 200, r.text
    assert r.json()["changed"] is False

    bad = client.post(
        "/api/findings/csv-delta",
        json={"before": "severity\r\nhigh\r\n", "after": None},
    )
    assert bad.status_code == 400
    assert "missing required column" in bad.json()["detail"]

    invalid = client.post("/api/findings/csv-delta", json={"before": 5, "after": None})
    assert invalid.status_code == 422


def test_digest_reports_movement() -> None:
    before = _csv(
        [
            _finding("10.0.0.5", "OpenSSH outdated", "high"),
            _finding("10.0.0.5", "Self-signed TLS", "medium"),
            _finding("10.0.0.9", "Info leak", "info"),
        ]
    )
    after = _csv(
        [
            _finding("10.0.0.5", "OpenSSH outdated", "critical", rescored="yes"),
            _finding("10.0.0.9", "Info leak", "info"),
            _finding("10.0.0.7", "New RCE", "critical"),
        ]
    )
    digest = render_digest(diff_findings_csv(before, after))

    assert digest.startswith("# Findings retest digest\n")
    assert "- Before: 3 finding(s)" in digest
    assert "- After: 3 finding(s)" in digest
    assert "- Delta: 0 finding(s)" in digest
    assert "- Added: 1 (only in the retest)" in digest
    assert "- Fixed: 1 (absent from the retest)" in digest
    assert "- Changed: 1" in digest
    assert "- Unchanged: 1" in digest
    assert "- Severity movement: 1" in digest
    assert "- Changed: yes" in digest
    assert "## Severity movement (1)" in digest
    assert "| 10.0.0.5 | OpenSSH outdated | high | critical |" in digest
    assert "## Added (1)" in digest
    assert "| 10.0.0.7 | New RCE | critical |" in digest
    assert "## Fixed (1)" in digest
    assert "| 10.0.0.5 | Self-signed TLS | medium |" in digest
    assert "## Changed (1)" in digest
    assert "| 10.0.0.5 | OpenSSH outdated | severity: high → critical, " in digest
    assert "- Before: 0 duplicate row(s)" in digest
    assert "- After: 0 duplicate row(s)" in digest
    assert "No malformed rows." in digest


def test_digest_for_an_unchanged_export() -> None:
    text = _csv([_finding("10.0.0.5", "OpenSSH outdated")])
    digest = render_digest(diff_findings_csv(text, text))
    assert "- Changed: no" in digest
    assert "- Severity movement: 0" in digest
    assert "No severity movement." in digest
    assert "No findings added." in digest
    assert "No findings fixed." in digest
    assert "No findings changed." in digest


def test_digest_bounds_rows_and_neutralises_cells() -> None:
    before = _csv(
        [
            _finding(f"10.0.0.{i % 250}", f"pipe|name`{i}", "low")
            for i in range(MAX_DIGEST_ROWS + 3)
        ]
    )
    after = _csv(
        [
            _finding(f"10.0.0.{i % 250}", f"pipe|name`{i}", "critical")
            for i in range(MAX_DIGEST_ROWS + 3)
        ]
    )
    report = diff_findings_csv(before, after)
    digest = render_digest(report)
    assert "pipe\\|name'0" in digest
    assert "3 more row(s) omitted" in digest
    assert digest.count("3 more row(s) omitted") == 2  # severity + changed tables
    assert digest == render_digest(diff_findings_csv(before, after))

    added = _csv(
        [
            _finding(f"10.0.0.{i % 250}", f"added {i}")
            for i in range(MAX_DIGEST_ROWS + 2)
        ]
    )
    added_digest = render_digest(diff_findings_csv(None, added))
    assert "## Added (42)" in added_digest
    assert "2 more row(s) omitted" in added_digest


def test_digest_counts_duplicates_and_skipped_rows() -> None:
    text = "\r\n".join(
        [
            "host,finding,severity",
            "10.0.0.5,dup,high",
            "10.0.0.5,dup,low",
            ",missing,high",
            "10.0.0.6,extra,low,oops",
            "10.0.0.6,valid,low",
        ]
    )
    digest = render_digest(diff_findings_csv(None, text))
    assert "- After: 1 duplicate row(s)" in digest
    assert "## Skipped rows (2)" in digest
    assert "after[2]: host and finding required" in digest

    errors = "\r\n".join([",missing,high"] * (MAX_REPORTED_ERRORS + 2))
    truncated = render_digest(
        diff_findings_csv(None, "host,finding,severity\r\n" + errors)
    )
    assert f"## Skipped rows ({MAX_REPORTED_ERRORS + 2})" in truncated
    assert "- … 2 more omitted" in truncated


def test_api_digest_route(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    before = _csv([_finding("10.0.0.5", "OpenSSH outdated", "high")])
    after = _csv(
        [
            _finding("10.0.0.5", "OpenSSH outdated", "critical"),
            _finding("10.0.0.7", "New RCE", "critical"),
        ]
    )

    r = client.post(
        "/api/findings/csv-delta/digest", json={"before": before, "after": after}
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["filename"] == DIGEST_FILENAME == "h4k-findings-delta.md"
    assert body["changed"] is True
    assert body["added_count"] == 1 and body["changed_count"] == 1
    assert body["fixed_count"] == 0
    assert body["severity_changes_count"] == 1
    assert body["count_delta"] == 1
    assert "# Findings retest digest" in body["markdown"]

    bad = client.post(
        "/api/findings/csv-delta/digest",
        json={"before": "severity\r\nhigh\r\n", "after": None},
    )
    assert bad.status_code == 400
    assert "missing required column" in bad.json()["detail"]

    invalid = client.post(
        "/api/findings/csv-delta/digest", json={"before": 5, "after": None}
    )
    assert invalid.status_code == 422


def test_ui_exposes_the_csv_delta() -> None:
    html = (WEB / "index.html").read_text(encoding="utf-8")
    js = (WEB / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-vulns-delta"' in html
    assert 'data-testid="btn-vulns-delta"' in html
    assert 'id="btn-vulns-delta-digest"' in html
    assert 'data-testid="btn-vulns-delta-digest"' in html
    assert 'id="csv-delta-before"' in html and 'id="csv-delta-after"' in html
    assert "$('btn-vulns-delta').addEventListener('click', diffFindingsCsv)" in js
    assert (
        "$('btn-vulns-delta-digest').addEventListener('click', diffFindingsCsvDigest)"
        in js
    )
    assert "/api/findings/csv-delta/digest" in js
    assert "/api/findings/csv-delta" in js
    assert 'data-cmd="findingsdelta"' in html
    assert 'data-cmd="findingsdeltadigest"' in html


def test_bom_prefix_is_stripped() -> None:
    # A UTF-8 BOM must not corrupt the first column name (host).
    text = _csv([_finding("10.0.0.5", "OpenSSH outdated")])
    out = diff_findings_csv("\ufeff" + text, None)
    assert out["before"]["rows"] == 1
    assert out["before"]["columns"] == list(CSV_COLUMNS)
    assert out["fixed_count"] == 1 and out["added_count"] == 0
    assert out["errors"] == []


def test_envelope_with_non_string_content_is_rejected() -> None:
    # An export envelope whose content is not text is as unusable as a bare int.
    for content in (5, None, ["a"], b"raw"):
        with pytest.raises(ValueError, match="CSV text or an object with content"):
            diff_findings_csv({"content": content}, None)


def test_first_duplicate_row_wins() -> None:
    # When a key repeats, the first occurrence is kept and the rest are counted.
    text = "\r\n".join(
        ["host,finding,severity", "10.0.0.5,dup,high", "10.0.0.5,dup,low"]
    )
    out = diff_findings_csv(None, text)
    assert out["after"]["rows"] == 1
    assert out["added"][0]["row"]["severity"] == "high"
    assert out["duplicates"]["after"] == {"entries": 1, "keys": ["10.0.0.5: dup"]}


def test_repeated_duplicate_rows_count_each_extra_occurrence() -> None:
    # Three copies of one key are one row plus two duplicate occurrences.
    text = "\r\n".join(["host,finding,severity"] + ["10.0.0.5,dup,high"] * 3)
    out = diff_findings_csv(None, text)
    assert out["after"]["rows"] == 1
    assert out["duplicates"]["after"]["entries"] == 2
    assert out["duplicates"]["after"]["keys"] == ["10.0.0.5: dup"]


def test_count_delta_can_be_negative() -> None:
    # A retest with fewer findings reports a negative delta and the removal.
    before = _csv([_finding("10.0.0.5", "a"), _finding("10.0.0.5", "b")])
    after = _csv([_finding("10.0.0.5", "a")])
    out = diff_findings_csv(before, after)
    assert out["count_delta"] == -1
    assert out["fixed_count"] == 1 and out["added_count"] == 0
    assert [row["finding"] for row in out["fixed"]] == ["b"]


def test_header_only_csv_keeps_columns_but_no_rows() -> None:
    # A header with no data rows is a real (empty) export, unlike a blank side.
    out = diff_findings_csv("host,finding,severity\r\n", None)
    assert out["before"]["rows"] == 0
    assert out["before"]["columns"] == ["host", "finding", "severity"]
    assert out["error_count"] == 0
    blank = diff_findings_csv("", None)
    assert blank["before"]["columns"] == []


def test_render_digest_handles_empty_report() -> None:
    # An empty/minimal report still renders a complete zero-filled digest.
    digest = render_digest({})
    assert digest.startswith("# Findings retest digest\n")
    assert "- Before: 0 finding(s)" in digest
    assert "- After: 0 finding(s)" in digest
    assert "- Delta: 0 finding(s)" in digest
    assert "- Changed: no" in digest
    assert "No severity movement." in digest
    assert "No findings added." in digest
    assert "No findings fixed." in digest
    assert "No findings changed." in digest
    assert "- Before: 0 duplicate row(s)" in digest
    assert "- After: 0 duplicate row(s)" in digest
    assert "No malformed rows." in digest


def test_cell_truncates_oversized_values() -> None:
    from services.findings_delta import _cell

    assert _cell("y" * 120) == "y" * 120
    assert _cell("y" * 121) == "y" * 120
    assert _cell("") == ""
    assert _cell(None) == ""


def test_whitespace_only_keys_are_skipped_and_padded_keys_stripped() -> None:
    # Blank/whitespace host or finding is a skipped row; padded keys are stripped.
    text = "\r\n".join(
        [
            "host,finding,severity",
            "   ,x,high",
            "10.0.0.5,   ,high",
            "  10.0.0.6 ,  padded  ,low",
        ]
    )
    out = diff_findings_csv(None, text)
    assert out["error_count"] == 2
    assert out["after"]["rows"] == 1
    assert out["added"][0]["host"] == "10.0.0.6"
    assert out["added"][0]["finding"] == "padded"


def test_duplicates_alone_do_not_mark_changed() -> None:
    # Duplicate rows are reported but never count as movement between exports.
    text = "\r\n".join(
        ["host,finding,severity", "10.0.0.5,dup,high", "10.0.0.5,dup,low"]
    )
    out = diff_findings_csv(text, text)
    assert out["changed"] is False
    assert out["added_count"] == out["fixed_count"] == 0
    assert out["changed_count"] == 0
    assert out["unchanged_count"] == 1
    assert out["duplicates"]["before"]["entries"] == 1
    assert out["duplicates"]["after"]["entries"] == 1


def test_short_row_is_tolerated_with_blank_cells() -> None:
    # Fewer cells than the header is not an error; missing values read as blank.
    text = "host,finding,severity,cwe\r\n10.0.0.5,x,high\r\n"
    out = diff_findings_csv(None, text)
    assert out["error_count"] == 0
    assert out["after"]["rows"] == 1
    assert out["added"][0]["row"]["severity"] == "high"
    assert out["added"][0]["row"]["cwe"] == ""


def test_identical_sets_report_no_movement() -> None:
    # The same export on both sides is a clean no-op diff.
    text = _csv(
        [
            _finding("10.0.0.5", "OpenSSH outdated", "high"),
            _finding("10.0.0.9", "Info leak", "info"),
        ]
    )
    out = diff_findings_csv(text, text)
    assert out["changed"] is False
    assert out["count_delta"] == 0
    assert out["added_count"] == out["fixed_count"] == out["changed_count"] == 0
    assert out["unchanged_count"] == 2
    assert out["severity_changes"] == []
    assert out["duplicates"]["before"]["entries"] == 0


def test_empty_string_and_empty_envelope_sides_are_empty() -> None:
    # Empty text and empty envelopes are both valid empty exports.
    both = diff_findings_csv("", "")
    assert both["changed"] is False
    assert both["before"]["rows"] == both["after"]["rows"] == 0
    assert both["count_delta"] == 0

    envelope = diff_findings_csv({"content": ""}, {"content": ""})
    assert envelope["changed"] is False
    assert envelope["before"]["rows"] == 0
    assert envelope["after"]["rows"] == 0
