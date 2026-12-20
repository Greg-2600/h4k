"""Backlog #62: offline coverage import (llvm-cov HTML / lcov -> badge)."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from services.coverage_import import (
    DEFAULT_LABEL,
    MAX_FILES,
    MAX_INPUT,
    analyze,
)

REPO = Path(__file__).resolve().parent.parent
WEB = REPO / "h4k" / "web"

LCOV = """TN:
SF:src/b.c
FN:1,main
FNDA:1,main
FNF:1
FNH:1
DA:1,1
DA:2,0
DA:3,1
LF:3
LH:2
BRDA:2,0,0,1
BRDA:2,0,1,-
BRF:2
BRH:1
end_of_record
TN:
SF:src/a.c
DA:1,0
DA:2,0
LF:2
LH:0
end_of_record
"""

HTML = """<html><body>
<table class='coverage-summary'>
<tr>
  <th>Filename</th>
  <th>Function Coverage</th>
  <th>Instantiation Coverage</th>
  <th>Line Coverage</th>
  <th>Region Coverage</th>
  <th>Branch Coverage</th>
</tr>
<tr>
  <td><a href='src/a.c.html'>src/a.c</a></td>
  <td>100.00% (1/1)</td>
  <td>100.00% (2/2)</td>
  <td>50.00% (1/2)</td>
  <td>100.00% (4/4)</td>
  <td>0.00% (0/2)</td>
</tr>
<tr>
  <td><a href='src/b&amp;c.c.html'>src/b&amp;c.c</a></td>
  <td>50.00% (1/2)</td>
  <td>100.00% (1/1)</td>
  <td>75.00% (6/8)</td>
  <td>100.00% (1/1)</td>
  <td>100.00% (3/3)</td>
</tr>
<tr class='light-row-bold'>
  <td>TOTALS</td>
  <td>66.67% (2/3)</td>
  <td>100.00% (3/3)</td>
  <td>70.00% (7/10)</td>
  <td>100.00% (5/5)</td>
  <td>60.00% (3/5)</td>
</tr>
</table>
</body></html>
"""


def test_lcov_totals_files_and_sorting() -> None:
    result = analyze(lcov=LCOV)
    assert result == analyze(lcov=LCOV)
    assert result["sources"] == ["lcov"]
    assert [row["path"] for row in result["files"]] == ["src/a.c", "src/b.c"]
    assert result["totals"]["lines"]["found"] == 5
    assert result["totals"]["lines"]["hit"] == 2
    assert result["totals"]["lines"]["percent"] == 40.0
    assert result["totals"]["functions"]["found"] == 1
    assert result["totals"]["branches"]["found"] == 2
    assert result["totals"]["branches"]["hit"] == 1
    # lcov has no region records; the metric stays n/a rather than 100%.
    assert result["totals"]["regions"]["percent"] is None
    assert result["badge"]["color"] == "red"
    assert result["badge"]["message"] == "40.0%"
    assert result["badge"]["label"] == DEFAULT_LABEL
    assert result["summary"]["worst_file"] == "src/a.c"
    assert result["summary"]["worst_percent"] == 0.0
    assert "no branch coverage in input" not in result["issues"]
    assert result["read_only"] is True


def test_lcov_prefers_explicit_counters() -> None:
    # LF/LH say 9/10 even though only two DA rows exist; the counters win.
    result = analyze(
        lcov="SF:one.c\nDA:1,1\nLF:10\nLH:9\nFNF:2\nFNH:1\nend_of_record\n"
    )
    assert result["totals"]["lines"]["found"] == 10
    assert result["totals"]["lines"]["hit"] == 9
    assert result["totals"]["lines"]["percent"] == 90.0
    assert result["badge"]["color"] == "brightgreen"
    assert result["totals"]["functions"]["percent"] == 50.0


def test_lcov_duplicate_paths_merge() -> None:
    text = (
        "SF:dup.c\nDA:1,1\nLF:1\nLH:1\nend_of_record\n"
        "SF:dup.c\nDA:2,0\nLF:1\nLH:0\nend_of_record\n"
    )
    result = analyze(lcov=text)
    assert len(result["files"]) == 1
    assert result["totals"]["lines"]["found"] == 2
    assert result["totals"]["lines"]["hit"] == 1


def test_html_totals_row_and_cells() -> None:
    result = analyze(html=HTML)
    assert result["sources"] == ["html"]
    assert [row["path"] for row in result["files"]] == ["src/a.c", "src/b&c.c"]
    assert result["totals"]["lines"]["found"] == 10
    assert result["totals"]["lines"]["hit"] == 7
    assert result["totals"]["lines"]["percent"] == 70.0
    assert result["totals"]["functions"]["percent"] == 66.67
    assert result["totals"]["branches"]["percent"] == 60.0
    assert result["totals"]["regions"]["percent"] == 100.0
    assert result["badge"]["color"] == "yellow"
    assert result["summary"]["worst_file"] == "src/a.c"


def test_html_without_totals_sums_rows() -> None:
    html = (
        "<table><tr><th>Filename</th><th>Line Coverage</th></tr>"
        "<tr><td>a.c</td><td>50.00% (1/2)</td></tr>"
        "<tr><td>b.c</td><td>(3/4)</td></tr></table>"
    )
    result = analyze(html=html)
    assert result["totals"]["lines"]["found"] == 6
    assert result["totals"]["lines"]["hit"] == 4
    assert result["totals"]["lines"]["percent"] == 66.67
    assert result["totals"]["functions"]["found"] == 0
    assert result["badge"]["message"] == "66.7%"


def test_html_ignores_unrelated_tables() -> None:
    junk = "<table><tr><td>not coverage</td><td>42</td></tr></table>"
    result = analyze(html=junk + HTML)
    assert [row["path"] for row in result["files"]] == ["src/a.c", "src/b&c.c"]
    assert result["totals"]["lines"]["found"] == 10


def test_gate_pass_fail_and_na() -> None:
    passed = analyze(lcov="SF:a.c\nLF:10\nLH:9\nend_of_record\n", threshold=90)
    assert passed["gate"] == {
        "threshold": 90,
        "metric": "lines",
        "passed": True,
        "reason": "line coverage 90.0% meets the 90% gate",
    }
    failed = analyze(lcov="SF:a.c\nLF:10\nLH:8\nend_of_record\n", threshold=90)
    assert failed["gate"]["passed"] is False
    assert "is below" in failed["gate"]["reason"]
    empty = analyze(lcov="SF:a.c\nLF:0\nLH:0\nend_of_record\n", threshold=50)
    assert empty["gate"]["passed"] is False
    assert empty["badge"] == {
        "schemaVersion": 1,
        "label": "coverage",
        "message": "n/a",
        "color": "lightgrey",
    }
    assert not analyze(lcov="SF:a.c\nLF:1\nLH:1\nend_of_record\n")["gate"]


@pytest.mark.parametrize(
    ("percent", "color"),
    [
        (100.0, "brightgreen"),
        (90.0, "brightgreen"),
        (89.99, "green"),
        (80.0, "green"),
        (79.9, "yellow"),
        (70.0, "yellow"),
        (69.9, "orange"),
        (60.0, "orange"),
        (59.9, "red"),
        (0.0, "red"),
    ],
)
def test_badge_colour_bands(percent: float, color: str) -> None:
    found = 10_000
    hit = int(found * percent / 100)
    result = analyze(lcov=f"SF:a.c\nLF:{found}\nLH:{hit}\nend_of_record\n")
    assert result["badge"]["color"] == color


def test_label_is_trimmed_and_capped() -> None:
    result = analyze(lcov="SF:a.c\nLF:1\nLH:1\nend_of_record\n", label="x" * 90)
    assert result["badge"]["label"] == "x" * 32
    assert (
        analyze(lcov="SF:a.c\nLF:1\nLH:1\nend_of_record\n", label="  ")["badge"][
            "label"
        ]
        == DEFAULT_LABEL
    )


def test_file_cap_emits_issue() -> None:
    rows = "".join(
        f"SF:f{i}.c\nLF:1\nLH:1\nend_of_record\n" for i in range(MAX_FILES + 2)
    )
    result = analyze(lcov=rows)
    assert len(result["files"]) == MAX_FILES
    assert result["summary"]["files"] == MAX_FILES
    assert any("capped" in issue for issue in result["issues"])


def test_bad_inputs_raise_value_error() -> None:
    with pytest.raises(ValueError, match="required"):
        analyze()
    with pytest.raises(ValueError, match="exactly one"):
        analyze(lcov=LCOV, html=HTML)
    with pytest.raises(ValueError, match="no SF"):
        analyze(lcov="TN:\nSF:\nend_of_record\n")
    with pytest.raises(ValueError, match="no llvm-cov summary"):
        analyze(html="<html><body><p>nothing here</p></body></html>")
    with pytest.raises(ValueError, match="larger than"):
        analyze(lcov="SF:a.c\n" + "x" * MAX_INPUT)
    with pytest.raises(ValueError, match="between 0 and 100"):
        analyze(lcov="SF:a.c\nLF:1\nLH:1\nend_of_record\n", threshold=101)
    with pytest.raises(ValueError, match="integer"):
        analyze(lcov="SF:a.c\nLF:1\nLH:1\nend_of_record\n", threshold="high")  # type: ignore[arg-type]


def test_ui_card_and_palette_are_wired() -> None:
    html = (WEB / "index.html").read_text()
    app = (WEB / "app.js").read_text()
    for marker in (
        'id="btn-cov-import"',
        'id="cov-paste"',
        'id="cov-threshold"',
        'id="cov-body"',
    ):
        assert marker in html
    assert 'data-cmd="covbadge"' in html
    assert 'data-btn="btn-cov-import"' in html
    assert "/api/coverage/import" in app
    assert "$('btn-cov-import').addEventListener" in app


def _client(tmp_path: Any, monkeypatch: Any) -> Any:
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "0")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_router_lcov_and_html(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch)
    response = client.post("/api/coverage/import", json={"lcov": LCOV})
    assert response.status_code == 200
    body = response.json()
    assert body["badge"]["color"] == "red"
    assert body["summary"]["files"] == 2

    response = client.post(
        "/api/coverage/import",
        json={"html": HTML, "threshold": 80, "label": "llvm-cov"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["badge"] == {
        "schemaVersion": 1,
        "label": "llvm-cov",
        "message": "70.0%",
        "color": "yellow",
    }
    assert body["gate"]["passed"] is False


def test_router_validation(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch)
    assert client.post("/api/coverage/import", json={}).status_code == 400
    assert (
        client.post(
            "/api/coverage/import", json={"lcov": LCOV, "html": HTML}
        ).status_code
        == 400
    )
    assert (
        client.post("/api/coverage/import", json={"html": "<p>nope</p>"}).status_code
        == 400
    )
    assert client.post("/api/coverage/import", json={"lcov": 42}).status_code == 422
    assert (
        client.post(
            "/api/coverage/import", json={"lcov": LCOV, "threshold": 101}
        ).status_code
        == 422
    )
