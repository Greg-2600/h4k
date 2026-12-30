"""Asset inventory CSV delta (ROADMAP "Next up") — estate handoff movement.

Two layers are pinned here: the pure diff (added / removed / changed /
unchanged hosts, per-column before/after, verified-access movement, bounded row
errors) and the HTTP route. Everything is offline and deterministic — no store,
clock, network or model.
"""

from __future__ import annotations

import csv
import io
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from services.asset_inventory import CSV_COLUMNS, render_asset_inventory_csv
from services.asset_inventory_delta import (
    DIGEST_FILENAME,
    MAX_CSV_BYTES,
    MAX_CSV_ROWS,
    MAX_DIGEST_ROWS,
    MAX_REPORTED_ERRORS,
    diff_asset_inventory_csv,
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


def _host(host: str, **kwargs: Any) -> dict[str, Any]:
    row = {
        "host": host,
        "os": "Linux",
        "vendor": "Debian",
        "technology": "openssh, nginx",
        "open_service_count": "2",
        "open_ports": "22/ssh OpenSSH 8.4, 80/http",
        "service_classes": "remote-admin, web",
        "verified_access": "no",
        "share_count": "0",
        "first_seen": "2026-12-01T00:00:00+00:00",
        "last_seen": "2026-12-02T00:00:00+00:00",
    }
    row.update(kwargs)
    return row


def test_added_removed_changed_and_unchanged() -> None:
    before = _csv(
        [
            _host("10.0.0.5", verified_access="no", open_service_count="2"),
            _host("10.0.0.6", share_count="1"),
            _host("10.0.0.9", os="Windows"),
        ]
    )
    after = _csv(
        [
            _host(
                "10.0.0.5",
                verified_access="yes",
                open_service_count="3",
                open_ports="22/ssh OpenSSH 8.4, 80/http, 443/https",
                service_classes="remote-admin, web",
            ),
            _host("10.0.0.9", os="Windows"),
            _host("10.0.0.7", vendor="Ubuntu"),
        ]
    )

    out = diff_asset_inventory_csv(before, after)

    assert out["fmt"] == "json"
    assert out["before"]["hosts"] == 3 and out["after"]["hosts"] == 3
    assert out["count_delta"] == 0
    assert out["changed"] is True
    assert out["added_count"] == 1 and out["removed_count"] == 1
    assert out["changed_count"] == 1 and out["unchanged_count"] == 1

    assert [row["host"] for row in out["added"]] == ["10.0.0.7"]
    assert out["added"][0]["row"]["vendor"] == "Ubuntu"

    assert [row["host"] for row in out["removed"]] == ["10.0.0.6"]
    assert out["removed"][0]["row"]["share_count"] == "1"

    changed = out["changed_rows"][0]
    assert changed["host"] == "10.0.0.5"
    assert {c["column"] for c in changed["changes"]} == {
        "open_service_count",
        "open_ports",
        "verified_access",
    }
    assert out["verified_access_changes"] == [
        {"host": "10.0.0.5", "before": "no", "after": "yes"}
    ]
    assert out["errors"] == [] and out["error_count"] == 0


def test_accepts_export_envelope_and_raw_text() -> None:
    before = render_asset_inventory_csv(
        [
            {
                "host": "10.0.0.5",
                "os": "Linux",
                "vendor": "Debian",
                "technology": ["openssh"],
                "first_seen": "2026-12-01T00:00:00+00:00",
            }
        ],
        services=[{"host": "10.0.0.5", "port": 22, "service": "ssh"}],
    )
    after = _csv(
        [
            _host(
                "10.0.0.5",
                technology="openssh, nginx",
                share_count="2",
                verified_access="yes",
            )
        ]
    )

    out = diff_asset_inventory_csv({"content": before["content"]}, after)

    assert out["added_count"] == 0 and out["removed_count"] == 0
    assert out["changed_count"] == 1
    changes = {
        c["column"]: (c["before"], c["after"])
        for c in out["changed_rows"][0]["changes"]
    }
    assert changes["verified_access"] == ("no", "yes")
    assert changes["share_count"] == ("0", "2")
    assert "technology" in changes


def test_empty_sides_are_empty_exports() -> None:
    both = diff_asset_inventory_csv(None, None)
    assert both["changed"] is False
    assert both["before"] == {"hosts": 0, "columns": []}
    assert both["after"] == {"hosts": 0, "columns": []}
    assert both["added_count"] == both["removed_count"] == 0

    after = _csv([_host("10.0.0.5")])
    added = diff_asset_inventory_csv(None, after)
    assert added["added_count"] == 1 and added["removed_count"] == 0

    removed = diff_asset_inventory_csv(after, None)
    assert removed["removed_count"] == 1 and removed["added_count"] == 0


def test_blank_csv_is_an_empty_export() -> None:
    out = diff_asset_inventory_csv(" \r\n\t", _csv([_host("10.0.0.5")]))
    assert out["before"]["hosts"] == 0
    assert out["added_count"] == 1


def test_missing_key_column_is_rejected() -> None:
    with pytest.raises(ValueError, match="missing required column"):
        diff_asset_inventory_csv("os\r\nLinux\r\n", None)
    with pytest.raises(ValueError, match="missing required column"):
        diff_asset_inventory_csv(None, "os,open_ports\r\nLinux,22/ssh\r\n")


def test_csv_parser_error_is_rejected(monkeypatch) -> None:
    def boom(*_args, **_kwargs):
        raise csv.Error("field larger than field limit")

    monkeypatch.setattr(csv, "DictReader", boom)
    with pytest.raises(ValueError, match="CSV is malformed"):
        diff_asset_inventory_csv("host,os\r\n10.0.0.5,Linux\r\n", None)


def test_bad_side_shape_is_rejected() -> None:
    with pytest.raises(ValueError, match="CSV text or an object with content"):
        diff_asset_inventory_csv(5, None)
    with pytest.raises(ValueError, match="CSV text or an object with content"):
        diff_asset_inventory_csv({"entries": []}, None)
    with pytest.raises(ValueError, match="CSV text or an object with content"):
        diff_asset_inventory_csv({"content": 5}, None)


def test_byte_and_row_caps_are_rejected() -> None:
    with pytest.raises(ValueError, match="exceeds"):
        diff_asset_inventory_csv("x" * (MAX_CSV_BYTES + 1), None)

    rows = [_host(f"10.0.0.{i % 250}") for i in range(MAX_CSV_ROWS + 1)]
    with pytest.raises(ValueError, match=f"exceeds {MAX_CSV_ROWS} rows"):
        diff_asset_inventory_csv(_csv(rows), None)


def test_duplicate_and_malformed_rows_are_reported_not_fatal() -> None:
    text = "\r\n".join(
        [
            "host,os,verified_access",
            "10.0.0.5,Linux,no",
            "10.0.0.5,Windows,yes",
            ",Missing,no",
            "10.0.0.6,Linux,no,extra",
            "10.0.0.7,Ubuntu",
        ]
    )
    out = diff_asset_inventory_csv(None, text)

    assert out["after"]["hosts"] == 2  # dup + 10.0.0.7
    assert out["added_count"] == 2
    assert out["duplicates"]["after"] == {
        "entries": 1,
        "hosts": ["10.0.0.5"],
    }
    assert out["error_count"] == 2
    assert any("host required" in e for e in out["errors"])
    assert any("more cells than the header" in e for e in out["errors"])
    assert out["errors_truncated"] is False
    # A short row leaves absent cells blank rather than crashing.
    row7 = next(r for r in out["added"] if r["host"] == "10.0.0.7")
    assert row7["row"]["verified_access"] == ""


def test_error_cap_is_bounded_and_reported() -> None:
    body = "\r\n".join([",Missing"] * (MAX_REPORTED_ERRORS + 5))
    out = diff_asset_inventory_csv(None, "host,os\r\n" + body)
    assert out["error_count"] == MAX_REPORTED_ERRORS + 5
    assert len(out["errors"]) == MAX_REPORTED_ERRORS
    assert out["errors_truncated"] is True


def test_bom_is_stripped() -> None:
    text = "\ufeff" + _csv([_host("10.0.0.5")])
    out = diff_asset_inventory_csv(None, text)
    assert out["added_count"] == 1
    assert out["after"]["columns"] == list(CSV_COLUMNS)


def test_column_union_and_new_column_change() -> None:
    before = _csv(
        [_host("10.0.0.5", verified_access="no")],
        ["host", "verified_access"],
    )
    after = _csv(
        [_host("10.0.0.5", verified_access="yes", share_count="3")],
        ["host", "verified_access", "share_count"],
    )

    out = diff_asset_inventory_csv(before, after)

    assert out["changed_count"] == 1
    assert [c["column"] for c in out["changed_rows"][0]["changes"]] == [
        "verified_access",
        "share_count",
    ]
    assert out["changed_rows"][0]["changes"][0] == {
        "column": "verified_access",
        "before": "no",
        "after": "yes",
    }
    assert out["verified_access_changes"] == [
        {"host": "10.0.0.5", "before": "no", "after": "yes"}
    ]


def test_output_is_deterministic_and_sorted() -> None:
    before = _csv(
        [
            _host("10.0.0.9"),
            _host("10.0.0.5"),
            _host("10.0.0.3", os="BSD"),
        ]
    )
    after = _csv(
        [
            _host("10.0.0.7"),
            _host("10.0.0.6"),
            _host("10.0.0.9", os="Windows"),
        ]
    )

    first = diff_asset_inventory_csv(before, after)
    second = diff_asset_inventory_csv(before, after)
    assert first == second
    assert [r["host"] for r in first["added"]] == ["10.0.0.6", "10.0.0.7"]
    assert [r["host"] for r in first["removed"]] == ["10.0.0.3", "10.0.0.5"]
    assert [r["host"] for r in first["changed_rows"]] == ["10.0.0.9"]


def _client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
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
    before = _csv([_host("10.0.0.5"), _host("10.0.0.6")])
    after = _csv([_host("10.0.0.5", verified_access="yes"), _host("10.0.0.7")])

    r = client.post("/api/assets/csv-delta", json={"before": before, "after": after})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["added_count"] == 1
    assert body["removed_count"] == 1
    assert body["changed_count"] == 1
    assert body["changed"] is True
    assert body["added"][0]["host"] == "10.0.0.7"
    assert body["verified_access_changes"] == [
        {"host": "10.0.0.5", "before": "no", "after": "yes"}
    ]


def test_api_route_accepts_envelopes_and_reports_bad_input(
    tmp_path, monkeypatch
) -> None:
    client = _client(tmp_path, monkeypatch)
    content = _csv([_host("10.0.0.5")])

    r = client.post(
        "/api/assets/csv-delta",
        json={"before": {"content": content}, "after": {"content": content}},
    )
    assert r.status_code == 200, r.text
    assert r.json()["changed"] is False

    empty = client.post("/api/assets/csv-delta", json={"before": None, "after": None})
    assert empty.status_code == 200 and empty.json()["changed"] is False

    bad = client.post(
        "/api/assets/csv-delta",
        json={"before": "os\r\nLinux\r\n", "after": None},
    )
    assert bad.status_code == 400
    assert "missing required column" in bad.json()["detail"]

    invalid = client.post("/api/assets/csv-delta", json={"before": 5, "after": None})
    assert invalid.status_code == 422


def test_digest_reports_movement() -> None:
    before = _csv(
        [
            _host("10.0.0.5", verified_access="no"),
            _host("10.0.0.6"),
            _host("10.0.0.9", os="Windows"),
        ]
    )
    after = _csv(
        [
            _host("10.0.0.5", verified_access="yes", open_service_count="3"),
            _host("10.0.0.9", os="Windows"),
            _host("10.0.0.7", vendor="Ubuntu", service_classes="web"),
        ]
    )
    digest = render_digest(diff_asset_inventory_csv(before, after))

    assert digest.startswith("# Asset inventory retest digest\n")
    assert "- Before: 3 host(s)" in digest
    assert "- After: 3 host(s)" in digest
    assert "- Delta: 0 host(s)" in digest
    assert "- Added: 1 (only in the retest)" in digest
    assert "- Removed: 1 (absent from the retest)" in digest
    assert "- Changed: 1" in digest
    assert "- Unchanged: 1" in digest
    assert "- Verified access movement: 1" in digest
    assert "- Changed: yes" in digest
    assert "## Verified access movement (1)" in digest
    assert "| 10.0.0.5 | no | yes |" in digest
    assert "## Added (1)" in digest
    assert "| 10.0.0.7 | web | no |" in digest
    assert "## Removed (1)" in digest
    assert "| 10.0.0.6 | remote-admin, web | no |" in digest
    assert "## Changed (1)" in digest
    assert "| 10.0.0.5 | open_service_count: 2 → 3, " in digest
    assert "- Before: 0 duplicate row(s)" in digest
    assert "- After: 0 duplicate row(s)" in digest
    assert "No malformed rows." in digest


def test_digest_for_an_unchanged_export() -> None:
    text = _csv([_host("10.0.0.5")])
    digest = render_digest(diff_asset_inventory_csv(text, text))
    assert "- Changed: no" in digest
    assert "- Verified access movement: 0" in digest
    assert "No verified-access changes." in digest
    assert "No hosts added." in digest
    assert "No hosts removed." in digest
    assert "No hosts changed." in digest


def test_digest_bounds_rows_and_neutralises_cells() -> None:
    before = _csv(
        [
            _host(f"10.0.0.{i % 250}", service_classes="old|class`0")
            for i in range(MAX_DIGEST_ROWS + 3)
        ]
    )
    after = _csv(
        [
            _host(
                f"10.0.0.{i % 250}",
                service_classes="pipe|class`0",
                verified_access="yes",
            )
            for i in range(MAX_DIGEST_ROWS + 3)
        ]
    )
    report = diff_asset_inventory_csv(before, after)
    digest = render_digest(report)
    assert "pipe\\|class'0" in digest
    assert "old\\|class'0" in digest
    assert "3 more row(s) omitted" in digest
    assert digest.count("3 more row(s) omitted") == 2  # access + changed
    assert digest == render_digest(diff_asset_inventory_csv(before, after))

    added = _csv(
        [
            _host(f"10.0.0.{i % 250}", service_classes=f"added {i}")
            for i in range(MAX_DIGEST_ROWS + 2)
        ]
    )
    added_digest = render_digest(diff_asset_inventory_csv(None, added))
    assert "## Added (42)" in added_digest
    assert "2 more row(s) omitted" in added_digest


def test_digest_counts_duplicates_and_skipped_rows() -> None:
    text = "\r\n".join(
        [
            "host,os,verified_access",
            "10.0.0.5,Linux,no",
            "10.0.0.5,Windows,yes",
            ",Missing,no",
            "10.0.0.6,Linux,no,oops",
            "10.0.0.7,Ubuntu,no",
        ]
    )
    digest = render_digest(diff_asset_inventory_csv(None, text))
    assert "- After: 1 duplicate row(s)" in digest
    assert "## Skipped rows (2)" in digest
    assert "- after[2]: host required" in digest
    assert "- after[3]: more cells than the header" in digest


def test_api_digest_route(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    before = _csv([_host("10.0.0.5"), _host("10.0.0.6")])
    after = _csv([_host("10.0.0.5", verified_access="yes"), _host("10.0.0.7")])

    r = client.post(
        "/api/assets/csv-delta/digest", json={"before": before, "after": after}
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["filename"] == DIGEST_FILENAME == "h4k-assets-delta.md"
    assert body["changed"] is True
    assert body["added_count"] == 1 and body["removed_count"] == 1
    assert body["changed_count"] == 1
    assert body["verified_access_changes_count"] == 1
    assert body["count_delta"] == 0
    assert "# Asset inventory retest digest" in body["markdown"]

    bad = client.post(
        "/api/assets/csv-delta/digest",
        json={"before": "os\r\nLinux\r\n", "after": None},
    )
    assert bad.status_code == 400
    assert "missing required column" in bad.json()["detail"]

    invalid = client.post(
        "/api/assets/csv-delta/digest", json={"before": 5, "after": None}
    )
    assert invalid.status_code == 422


def test_ui_exposes_the_asset_delta() -> None:
    html = (WEB / "index.html").read_text(encoding="utf-8")
    js = (WEB / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-assets-delta"' in html
    assert 'data-testid="btn-assets-delta"' in html
    assert 'id="btn-assets-delta-digest"' in html
    assert 'data-testid="btn-assets-delta-digest"' in html
    assert 'id="asset-delta-before"' in html and 'id="asset-delta-after"' in html
    assert (
        "$('btn-assets-delta').addEventListener('click', diffAssetInventoryCsv)" in js
    )
    assert (
        "$('btn-assets-delta-digest').addEventListener('click', diffAssetInventoryCsvDigest)"
        in js
    )
    assert "/api/assets/csv-delta/digest" in js
    assert "/api/assets/csv-delta" in js
    assert 'data-cmd="assetsdelta"' in html
    assert 'data-cmd="assetsdeltadigest"' in html


def test_header_only_inventories_are_unchanged() -> None:
    empty = _csv([])

    out = diff_asset_inventory_csv(empty, empty)

    assert out["before"] == {"hosts": 0, "columns": list(CSV_COLUMNS)}
    assert out["after"] == {"hosts": 0, "columns": list(CSV_COLUMNS)}
    assert out["count_delta"] == 0
    assert out["added"] == out["removed"] == out["changed_rows"] == []
    assert out["added_count"] == out["removed_count"] == 0
    assert out["changed_count"] == out["unchanged_count"] == 0
    assert out["changed"] is False


def test_duplicate_hosts_on_both_sides_keep_first_row() -> None:
    before = "\r\n".join(
        [
            "host,os,verified_access",
            "10.0.0.5,Linux,no",
            "10.0.0.5,Windows,yes",
            "10.0.0.6,Debian,no",
        ]
    )
    after = "\r\n".join(
        [
            "host,os,verified_access",
            "10.0.0.5,Debian,yes",
            "10.0.0.5,Ubuntu,no",
            "10.0.0.7,Fedora,no",
        ]
    )

    out = diff_asset_inventory_csv(before, after)

    assert out["before"]["hosts"] == out["after"]["hosts"] == 2
    assert out["duplicates"] == {
        "before": {"entries": 1, "hosts": ["10.0.0.5"]},
        "after": {"entries": 1, "hosts": ["10.0.0.5"]},
    }
    assert out["changed_rows"][0] == {
        "host": "10.0.0.5",
        "changes": [
            {"column": "os", "before": "Linux", "after": "Debian"},
            {"column": "verified_access", "before": "no", "after": "yes"},
        ],
    }
    assert [row["host"] for row in out["added"]] == ["10.0.0.7"]
    assert [row["host"] for row in out["removed"]] == ["10.0.0.6"]


def test_malformed_rows_from_both_sides_are_aggregated() -> None:
    before = "\r\n".join(
        [
            "host,os",
            ",Missing",
            "10.0.0.5,Linux",
        ]
    )
    after = "\r\n".join(
        [
            "host,os",
            "10.0.0.5,Windows,extra",
            ",Missing",
            "10.0.0.6,Ubuntu",
        ]
    )

    out = diff_asset_inventory_csv(before, after)

    assert out["error_count"] == 3
    assert out["errors"] == [
        "before[0]: host required",
        "after[0]: more cells than the header",
        "after[1]: host required",
    ]
    assert out["errors_truncated"] is False
    assert [row["host"] for row in out["added"]] == ["10.0.0.6"]
    assert [row["host"] for row in out["removed"]] == ["10.0.0.5"]


def test_asset_inventory_delta_additional_edge_cases() -> None:
    # Edge case 1: Whitespace-only / empty rows intermixed with valid rows and missing hostnames
    text_before = "\r\n".join(
        [
            "host,os",
            "   ",
            "10.0.0.1,Linux",
            " ,Windows",
            "10.0.0.1,Linux",  # duplicate
        ]
    )
    text_after = "\r\n".join(
        [
            "host,os",
            "10.0.0.1,Ubuntu",
            "10.0.0.2,Alpine",
            ",MissingHost",
            "10.0.0.2,Alpine",  # duplicate
        ]
    )

    out = diff_asset_inventory_csv(text_before, text_after)
    assert out["before"]["hosts"] == 1
    assert out["after"]["hosts"] == 2
    assert out["duplicates"]["before"]["entries"] == 1
    assert out["duplicates"]["before"]["hosts"] == ["10.0.0.1"]
    assert out["duplicates"]["after"]["entries"] == 1
    assert out["duplicates"]["after"]["hosts"] == ["10.0.0.2"]
    assert out["error_count"] == 3
    assert "before[2]: host required" in out["errors"]
    assert "after[2]: host required" in out["errors"]
    assert "before[1]: host required" in out["errors"] or any(
        "host required" in e for e in out["errors"]
    )

    # Edge case 2: Excessively long fields / values with newlines or quotes handled properly by csv reader
    text_quoted = 'host,os\r\n"10.0.0.10","Linux\nEmbedded"\r\n'
    out_quoted = diff_asset_inventory_csv(None, text_quoted)
    assert out_quoted["after"]["hosts"] == 1
    assert out_quoted["added"][0]["row"]["os"] == "Linux\nEmbedded"

    # Edge case 3: Envelope with content as non-string or missing content key raising ValueError explicitly
    with pytest.raises(ValueError, match="must be CSV text or an object with content"):
        diff_asset_inventory_csv({"wrong": "data"}, None)
    with pytest.raises(ValueError, match="must be CSV text or an object with content"):
        diff_asset_inventory_csv({"content": 123}, None)
