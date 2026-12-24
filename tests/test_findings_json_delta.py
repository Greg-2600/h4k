"""Findings JSON delta (ROADMAP "Next up") — retest handoff movement.

Two layers are pinned here: the pure diff (added / fixed / changed / unchanged,
native suppression/re-score fields, severity movement, bounded row errors) and
the HTTP route. Everything is offline and deterministic — no store, clock,
network or model.
"""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from services.findings_json import render_findings_json
from services.findings_json_delta import (
    DIGEST_FILENAME,
    MAX_DIGEST_ROWS,
    MAX_JSON_BYTES,
    MAX_JSON_ROWS,
    MAX_REPORTED_ERRORS,
    diff_findings_json,
    render_digest,
)

REPO = Path(__file__).resolve().parent.parent
WEB = REPO / "h4k" / "web"


def _finding(
    host: str, name: str, severity: str = "high", **kwargs: Any
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "host": host,
        "finding": name,
        "severity": severity,
        "cwe": "CWE-79",
        "cvss_score": None,
        "cvss_vector": None,
        "suppressed": False,
        "suppression_reason": None,
        "suppression_expires_at": None,
        "rescored": False,
        "original_severity": None,
        "rescore_actor": None,
        "rescore_rationale": None,
        "rescored_at": None,
        "module": "http",
        "reference": "REF-1",
        "first_seen": "2026-12-01T00:00:00+00:00",
    }
    row.update(kwargs)
    return row


def _document(rows: list[Any], **extra: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema_version": 1,
        "kind": "h4k.findings",
        "include_suppressed": True,
        "count": len(rows),
        "findings": rows,
    }
    doc.update(extra)
    return doc


def _text(rows: list[Any]) -> str:
    return json.dumps(_document(rows), indent=2)


def test_added_fixed_changed_and_unchanged_preserve_fields() -> None:
    before = _text(
        [
            _finding("10.0.0.5", "OpenSSH outdated", "high"),
            _finding("10.0.0.5", "Self-signed TLS", "medium"),
            _finding("10.0.0.9", "Info leak", "info"),
        ]
    )
    after = _text(
        [
            _finding(
                "10.0.0.5",
                "OpenSSH outdated",
                "critical",
                rescored=True,
                original_severity="high",
                cvss_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                rescore_actor="alice",
                rescore_rationale="internet-exposed",
                rescored_at="2026-12-02T00:00:00+00:00",
            ),
            _finding("10.0.0.9", "Info leak", "info"),
            _finding(
                "10.0.0.7",
                "New RCE",
                "critical",
                suppressed=True,
                suppression_reason="lab cert",
                suppression_expires_at="2027-01-01T00:00:00+00:00",
            ),
        ]
    )

    out = diff_findings_json(before, after)

    assert out["fmt"] == "json"
    assert out["before"] == {"rows": 3, "schema_version": 1}
    assert out["after"] == {"rows": 3, "schema_version": 1}
    assert out["count_delta"] == 0
    assert out["changed"] is True
    assert out["added_count"] == 1 and out["fixed_count"] == 1
    assert out["changed_count"] == 1 and out["unchanged_count"] == 1

    assert [row["host"] for row in out["added"]] == ["10.0.0.7"]
    assert out["added"][0]["finding"] == "New RCE"
    added_row = out["added"][0]["row"]
    assert added_row["severity"] == "critical"
    assert added_row["suppressed"] is True
    assert added_row["suppression_reason"] == "lab cert"
    assert added_row["suppression_expires_at"] == "2027-01-01T00:00:00+00:00"

    assert [row["finding"] for row in out["fixed"]] == ["Self-signed TLS"]
    assert out["fixed"][0]["row"]["severity"] == "medium"

    changed = out["changed_rows"][0]
    assert (changed["host"], changed["finding"]) == ("10.0.0.5", "OpenSSH outdated")
    changes = {c["column"]: c for c in changed["changes"]}
    assert {"severity", "rescored", "original_severity", "cvss_score"} <= set(changes)
    assert changes["severity"] == {
        "column": "severity",
        "before": "high",
        "after": "critical",
    }
    assert changes["cvss_score"] == {
        "column": "cvss_score",
        "before": None,
        "after": 9.8,
    }
    assert changes["rescored"]["before"] is False
    assert changes["rescored"]["after"] is True
    assert out["severity_changes"] == [
        {
            "host": "10.0.0.5",
            "finding": "OpenSSH outdated",
            "before": "high",
            "after": "critical",
        }
    ]
    assert out["errors"] == [] and out["error_count"] == 0


def test_accepts_document_envelope_result_and_content() -> None:
    before = render_findings_json(
        [
            {
                "host": "10.0.0.5",
                "name": "OpenSSH outdated",
                "severity": "high",
            }
        ]
    )
    after = _text(
        [
            _finding(
                "10.0.0.5",
                "OpenSSH outdated",
                "high",
                suppressed=True,
                suppression_reason="patched upstream",
                suppression_expires_at="2027-01-01T00:00:00+00:00",
            )
        ]
    )

    for side in (
        before["content"],
        {"content": before["content"]},
        json.dumps({"content": before["content"]}),
        before,
    ):
        out = diff_findings_json(side, after)
        assert out["added_count"] == 0 and out["fixed_count"] == 0
        assert out["changed_count"] == 1
        changes = {c["column"]: c for c in out["changed_rows"][0]["changes"]}
        assert changes["suppressed"] == {
            "column": "suppressed",
            "before": False,
            "after": True,
        }
        assert changes["suppression_reason"]["after"] == "patched upstream"


def test_empty_sides_and_blank_text() -> None:
    both = diff_findings_json(None, None)
    assert both["changed"] is False
    assert both["before"] == {"rows": 0, "schema_version": None}
    assert both["after"] == {"rows": 0, "schema_version": None}
    assert both["added_count"] == both["fixed_count"] == 0
    assert both["unchanged_count"] == 0

    after = _text([_finding("10.0.0.5", "OpenSSH outdated")])
    added = diff_findings_json(" \n\t", after)
    assert added["added_count"] == 1 and added["fixed_count"] == 0
    assert added["before"] == {"rows": 0, "schema_version": None}
    assert added["after"] == {"rows": 1, "schema_version": 1}

    fixed = diff_findings_json(after, None)
    assert fixed["fixed_count"] == 1 and fixed["added_count"] == 0


def test_bad_schema_kind_and_shape_are_rejected() -> None:
    with pytest.raises(ValueError, match="schema_version must be 1"):
        diff_findings_json(
            {"schema_version": 2, "kind": "h4k.findings", "findings": []}, None
        )
    with pytest.raises(ValueError, match=r"kind must be h4k\.findings"):
        diff_findings_json({"schema_version": 1, "kind": "other", "findings": []}, None)
    with pytest.raises(ValueError, match="findings must be a list"):
        diff_findings_json(
            {"schema_version": 1, "kind": "h4k.findings", "findings": {}}, None
        )
    with pytest.raises(ValueError, match="JSON must be an object"):
        diff_findings_json("[]", None)
    with pytest.raises(ValueError, match="JSON is malformed"):
        diff_findings_json("{not json", None)
    with pytest.raises(ValueError, match="findings JSON text"):
        diff_findings_json(5, None)
    with pytest.raises(ValueError, match="findings JSON text"):
        diff_findings_json({"entries": []}, None)
    with pytest.raises(ValueError, match="content must be JSON text"):
        diff_findings_json({"content": 5}, None)
    with pytest.raises(ValueError, match="JSON is malformed"):
        diff_findings_json({"content": "{bad"}, None)


def test_byte_and_row_caps_are_rejected() -> None:
    with pytest.raises(ValueError, match="exceeds"):
        diff_findings_json("{" + "x" * (MAX_JSON_BYTES + 1), None)

    rows = [
        _finding(f"10.0.0.{i % 250}", f"finding {i}") for i in range(MAX_JSON_ROWS + 1)
    ]
    with pytest.raises(ValueError, match=f"exceeds {MAX_JSON_ROWS} rows"):
        diff_findings_json(_document(rows), None)


def test_duplicate_and_malformed_rows_are_reported_not_fatal() -> None:
    doc = _document(
        [
            _finding("10.0.0.5", "dup", "high"),
            _finding("10.0.0.5", "dup", "low"),
            {"host": "", "finding": "missing", "severity": "high"},
            "not-an-object",
            _finding("10.0.0.6", "valid", "low"),
        ]
    )
    out = diff_findings_json(None, doc)

    assert out["after"]["rows"] == 2  # dup + valid
    assert out["added_count"] == 2
    assert out["duplicates"]["after"] == {
        "entries": 1,
        "keys": ["10.0.0.5: dup"],
    }
    assert out["error_count"] == 2
    assert any("host and finding required" in e for e in out["errors"])
    assert any("row must be an object" in e for e in out["errors"])
    assert out["errors_truncated"] is False


def test_error_cap_is_bounded_and_reported() -> None:
    findings: list[Any] = ["bad-row"] * (MAX_REPORTED_ERRORS + 5)
    out = diff_findings_json(None, _document(findings))
    assert out["error_count"] == MAX_REPORTED_ERRORS + 5
    assert len(out["errors"]) == MAX_REPORTED_ERRORS
    assert out["errors_truncated"] is True


def test_field_union_and_absent_field_change() -> None:
    before = {
        "schema_version": 1,
        "kind": "h4k.findings",
        "findings": [{"host": "10.0.0.5", "finding": "OpenSSH outdated"}],
    }
    after = {
        "schema_version": 1,
        "kind": "h4k.findings",
        "findings": [
            {
                "host": "10.0.0.5",
                "finding": "OpenSSH outdated",
                "suppressed": True,
                "suppression_reason": "lab cert",
            }
        ],
    }

    out = diff_findings_json(before, after)

    assert out["changed_count"] == 1
    changes = out["changed_rows"][0]["changes"]
    assert [(c["column"], c["before"], c["after"]) for c in changes] == [
        ("suppressed", None, True),
        ("suppression_reason", None, "lab cert"),
    ]
    assert out["severity_changes"] == []

    reversed_out = diff_findings_json(after, before)
    removed = {c["column"]: c for c in reversed_out["changed_rows"][0]["changes"]}
    assert removed["suppressed"]["before"] is True
    assert removed["suppressed"]["after"] is None


def test_output_is_deterministic_and_sorted() -> None:
    before = _text(
        [
            _finding("10.0.0.9", "b"),
            _finding("10.0.0.5", "c"),
        ]
    )
    after = _text(
        [
            _finding("10.0.0.7", "z"),
            _finding("10.0.0.7", "a"),
            _finding("10.0.0.9", "b", severity="critical"),
        ]
    )

    first = diff_findings_json(before, after)
    second = diff_findings_json(before, after)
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
    before = _text([_finding("10.0.0.5", "OpenSSH outdated")])
    after = _text([_finding("10.0.0.7", "New RCE", "critical")])

    r = client.post("/api/findings/json-delta", json={"before": before, "after": after})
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
    document = _document([_finding("10.0.0.5", "x")])

    r = client.post(
        "/api/findings/json-delta",
        json={"before": {"content": json.dumps(document)}, "after": document},
    )
    assert r.status_code == 200, r.text
    assert r.json()["changed"] is False

    bad = client.post(
        "/api/findings/json-delta",
        json={"before": {"schema_version": 9, "kind": "h4k.findings"}, "after": None},
    )
    assert bad.status_code == 400
    assert "schema_version must be 1" in bad.json()["detail"]

    invalid = client.post("/api/findings/json-delta", json={"before": 5, "after": None})
    assert invalid.status_code == 422


def test_ui_exposes_the_json_delta() -> None:
    html = (WEB / "index.html").read_text(encoding="utf-8")
    js = (WEB / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-vulns-json-delta"' in html
    assert 'data-testid="btn-vulns-json-delta"' in html
    assert 'id="json-delta-before"' in html and 'id="json-delta-after"' in html
    assert "$('btn-vulns-json-delta').addEventListener('click', diffFindingsJson)" in js
    assert "/api/findings/json-delta" in js
    assert 'data-cmd="findingsjsondelta"' in html


def test_digest_covers_severity_suppression_and_rescore_movement() -> None:
    before = _text(
        [
            _finding("10.0.0.5", "OpenSSH outdated", "high"),
            _finding("10.0.0.5", "Self-signed TLS", "medium"),
            _finding("10.0.0.9", "Info leak", "info"),
        ]
    )
    after = _text(
        [
            _finding(
                "10.0.0.5",
                "OpenSSH outdated",
                "critical",
                suppressed=True,
                suppression_reason="lab cert",
                suppression_expires_at="2027-01-01T00:00:00+00:00",
                rescored=True,
                original_severity="high",
                cvss_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                rescore_actor="alice",
                rescore_rationale="internet-exposed",
                rescored_at="2026-12-02T00:00:00+00:00",
            ),
            _finding("10.0.0.9", "Info leak", "info"),
            _finding("10.0.0.7", "New RCE", "critical"),
        ]
    )
    digest = render_digest(diff_findings_json(before, after))

    assert digest.startswith("# Findings retest digest\n")
    assert "- Source: schema-versioned findings JSON export" in digest
    assert "- Schema version: 1 → 1" in digest
    assert "- Before: 3 finding(s)" in digest
    assert "- After: 3 finding(s)" in digest
    assert "- Delta: 0 finding(s)" in digest
    assert "- Added: 1 (only in the retest)" in digest
    assert "- Fixed: 1 (absent from the retest)" in digest
    assert "- Changed: 1" in digest
    assert "- Unchanged: 1" in digest
    assert "- Severity movement: 1" in digest
    assert "- Suppression movement: 3" in digest
    assert "- Re-score movement: 7" in digest
    assert "- Changed: yes" in digest
    assert "## Severity movement (1)" in digest
    assert "| 10.0.0.5 | OpenSSH outdated | high | critical |" in digest
    assert "## Suppression movement (3)" in digest
    assert "| 10.0.0.5 | OpenSSH outdated | suppressed | false | true |" in digest
    assert (
        "| 10.0.0.5 | OpenSSH outdated | suppression_reason | null | lab cert |"
        in digest
    )
    assert "## Re-score movement (7)" in digest
    assert "| 10.0.0.5 | OpenSSH outdated | rescored | false | true |" in digest
    assert "| 10.0.0.5 | OpenSSH outdated | cvss_score | null | 9.8 |" in digest
    assert "| 10.0.0.5 | OpenSSH outdated | original_severity | null | high |" in digest
    assert "## Added (1)" in digest
    assert "| 10.0.0.7 | New RCE | critical |" in digest
    assert "## Fixed (1)" in digest
    assert "| 10.0.0.5 | Self-signed TLS | medium |" in digest
    assert "## Changed (1)" in digest
    assert "| 10.0.0.5 | OpenSSH outdated | severity: high → critical, " in digest
    assert "cvss_score: null → 9.8" in digest
    assert "- Before: 0 duplicate row(s)" in digest
    assert "- After: 0 duplicate row(s)" in digest
    assert "No malformed rows." in digest


def test_digest_for_an_unchanged_export_and_empty_sides() -> None:
    text = _text([_finding("10.0.0.5", "OpenSSH outdated")])
    digest = render_digest(diff_findings_json(text, text))
    assert "- Changed: no" in digest
    assert "- Severity movement: 0" in digest
    assert "- Suppression movement: 0" in digest
    assert "- Re-score movement: 0" in digest
    assert "No severity movement." in digest
    assert "No suppression movement." in digest
    assert "No re-score movement." in digest
    assert "No findings added." in digest
    assert "No findings fixed." in digest
    assert "No findings changed." in digest

    empty = render_digest(diff_findings_json(None, " \n\t"))
    assert "- Schema version: none → none" in empty
    assert "- Before: 0 finding(s)" in empty
    assert "- Changed: no" in empty


def test_digest_bounds_rows_and_neutralises_cells() -> None:
    before = _text(
        [
            _finding(f"10.0.0.{i % 250}", f"pipe|name`{i}", "low")
            for i in range(MAX_DIGEST_ROWS + 3)
        ]
    )
    after = _text(
        [
            _finding(f"10.0.0.{i % 250}", f"pipe|name`{i}", "critical")
            for i in range(MAX_DIGEST_ROWS + 3)
        ]
    )
    report = diff_findings_json(before, after)
    digest = render_digest(report)
    assert "pipe\\|name'0" in digest
    assert "3 more row(s) omitted" in digest
    assert digest.count("3 more row(s) omitted") == 2  # severity + changed tables
    assert digest == render_digest(diff_findings_json(before, after))

    added = _text(
        [
            _finding(f"10.0.0.{i % 250}", f"added {i}")
            for i in range(MAX_DIGEST_ROWS + 2)
        ]
    )
    added_digest = render_digest(diff_findings_json(None, added))
    assert f"## Added ({MAX_DIGEST_ROWS + 2})" in added_digest
    assert "2 more row(s) omitted" in added_digest


def test_digest_bounds_movement_tables() -> None:
    findings = [
        _finding(
            f"10.0.0.{i % 250}",
            f"finding {i}",
            "low",
            suppressed=True,
            suppression_reason="old reason",
        )
        for i in range(MAX_DIGEST_ROWS + 2)
    ]
    before = _text(findings)
    for row in findings:
        row["suppression_reason"] = "new reason"
    after = _text(findings)
    digest = render_digest(diff_findings_json(before, after))
    assert f"## Suppression movement ({MAX_DIGEST_ROWS + 2})" in digest
    assert "2 more row(s) omitted" in digest
    assert (
        "| 10.0.0.0 | finding 0 | suppression_reason | old reason | new reason |"
        in digest
    )


def test_digest_counts_duplicates_and_skipped_rows() -> None:
    doc = _document(
        [
            _finding("10.0.0.5", "dup", "high"),
            _finding("10.0.0.5", "dup", "low"),
            {"host": "", "finding": "missing", "severity": "high"},
            "not-an-object",
            _finding("10.0.0.6", "valid", "low"),
        ]
    )
    digest = render_digest(diff_findings_json(None, json.dumps(doc)))
    assert "- After: 1 duplicate row(s)" in digest
    assert "## Skipped rows (2)" in digest
    assert "- after[2]: host and finding required" in digest
    assert "- after[3]: row must be an object" in digest

    truncated = render_digest(
        diff_findings_json(None, _document(["bad-row"] * (MAX_REPORTED_ERRORS + 2)))
    )
    assert f"## Skipped rows ({MAX_REPORTED_ERRORS + 2})" in truncated
    assert "- … 2 more omitted" in truncated


def test_api_digest_route(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    before = _text([_finding("10.0.0.5", "OpenSSH outdated", "high")])
    after = _text(
        [
            _finding(
                "10.0.0.5",
                "OpenSSH outdated",
                "critical",
                suppressed=True,
                suppression_reason="lab cert",
                rescored=True,
                original_severity="high",
                cvss_score=9.8,
                rescore_actor="alice",
            ),
            _finding("10.0.0.7", "New RCE", "critical"),
        ]
    )

    r = client.post(
        "/api/findings/json-delta/digest", json={"before": before, "after": after}
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["filename"] == DIGEST_FILENAME == "h4k-findings-json-delta.md"
    assert body["changed"] is True
    assert body["added_count"] == 1 and body["changed_count"] == 1
    assert body["fixed_count"] == 0
    assert body["severity_changes_count"] == 1
    assert body["suppression_changes_count"] == 2
    assert body["rescore_changes_count"] == 4
    assert body["count_delta"] == 1
    assert "# Findings retest digest" in body["markdown"]

    bad = client.post(
        "/api/findings/json-delta/digest",
        json={"before": {"schema_version": 9, "kind": "h4k.findings"}, "after": None},
    )
    assert bad.status_code == 400
    assert "schema_version must be 1" in bad.json()["detail"]

    invalid = client.post(
        "/api/findings/json-delta/digest", json={"before": 5, "after": None}
    )
    assert invalid.status_code == 422


def test_ui_exposes_the_json_delta_digest() -> None:
    html = (WEB / "index.html").read_text(encoding="utf-8")
    js = (WEB / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-vulns-json-delta-digest"' in html
    assert 'data-testid="btn-vulns-json-delta-digest"' in html
    assert (
        "$('btn-vulns-json-delta-digest').addEventListener('click', "
        "diffFindingsJsonDigest)" in js
    )
    assert "/api/findings/json-delta/digest" in js
    assert 'data-cmd="findingsjsondeltadigest"' in html


def test_schema_valid_empty_exports_preserve_schema_version() -> None:
    empty_document = _document([])

    out = diff_findings_json(empty_document, _text([]))

    assert out["before"] == {"rows": 0, "schema_version": 1}
    assert out["after"] == {"rows": 0, "schema_version": 1}
    assert out["count_delta"] == 0
    assert out["changed"] is False
    assert out["added_count"] == out["fixed_count"] == 0
    assert out["changed_count"] == out["unchanged_count"] == 0
    assert out["errors"] == []


def test_missing_finding_keys_are_reported_on_before_side() -> None:
    before = _document(
        [
            {"host": "10.0.0.5"},
            {"finding": "missing host"},
            {"host": "10.0.0.6", "finding": "   "},
        ]
    )

    out = diff_findings_json(before, None)

    assert out["before"]["rows"] == 0
    assert out["fixed_count"] == 0
    assert out["error_count"] == 3
    assert out["errors"] == [
        "before[0]: host and finding required",
        "before[1]: host and finding required",
        "before[2]: host and finding required",
    ]


def test_duplicate_keys_are_normalized_and_first_row_wins_on_each_side() -> None:
    before = _document(
        [
            _finding(" 10.0.0.5 ", " dup ", "high"),
            _finding("10.0.0.5", "dup", "low"),
        ]
    )
    after = _document(
        [
            _finding("10.0.0.5", "dup", "critical"),
            _finding(" 10.0.0.5 ", " dup ", "low"),
        ]
    )

    out = diff_findings_json(before, after)

    assert out["before"]["rows"] == out["after"]["rows"] == 1
    assert out["duplicates"] == {
        "before": {"entries": 1, "keys": ["10.0.0.5: dup"]},
        "after": {"entries": 1, "keys": ["10.0.0.5: dup"]},
    }
    assert out["changed_count"] == 1
    assert out["changed_rows"][0]["changes"] == [
        {"column": "severity", "before": "high", "after": "critical"}
    ]
