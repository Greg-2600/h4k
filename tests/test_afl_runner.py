"""Next up: AFL++ persistent harness — render, stats parse, crash dedup."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from services import crashes
from services.afl_runner import (
    MAX_CRASHES,
    MAX_ERRORS,
    MAX_STATS_BYTES,
    parse_stats,
    plan,
    register_crashes,
    render_harness,
    sandbox_result,
)

REPO = Path(__file__).resolve().parent.parent
WEB = REPO / "h4k" / "web"

TRACE_A = """==1==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x6020
    #0 0x7f3c9a2b1000 in parse_header /src/vulnlab.c:47:10
    #1 0x55d3a2 in vulnlab_parse /src/vulnlab.c:40:5
SUMMARY: AddressSanitizer: stack-buffer-overflow /src/vulnlab.c:47 in parse_header"""

TRACE_B = """==2==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6030
    #0 0x7f3c9a2b2222 in parse_body /src/vulnlab.c:80:3
    #1 0x55d3a2 in vulnlab_parse /src/vulnlab.c:40:5"""


def test_render_harness_is_a_persistent_plan() -> None:
    out = render_harness("vulnlab", iterations=500)

    assert out["mode"] == "persistent-shared-memory"
    assert out["iterations"] == 500
    assert out["sanitizer"] == "address"
    assert "__AFL_FUZZ_INIT();" in out["source"]
    assert "__AFL_INIT();" in out["source"]
    assert "__AFL_LOOP(500)" in out["source"]
    assert "vulnlab_fuzz(buf, len);" in out["source"]
    assert out["compile_argv"][0] == "afl-clang-fast"
    assert "-fsanitize=address" in out["compile_argv"]
    assert out["compile_argv"][-1] == "vulnlab_afl"
    assert out["run_argv"][-1] == "./vulnlab_afl"
    assert "-m" in out["run_argv"]
    assert out["env"]["AFL_USE_ASAN"] == "1"
    assert "abort_on_error=1" in out["env"]["ASAN_OPTIONS"]
    assert any("afl-clang-fast" in note for note in out["notes"])


def test_render_harness_sanitizer_and_validation() -> None:
    plain = render_harness("t", sanitizer="none")
    assert "-fsanitize=address" not in plain["compile_argv"]
    assert "AFL_USE_ASAN" not in plain["env"]
    assert "ASAN_OPTIONS" not in plain["env"]

    ubsan = render_harness("t", sanitizer="undefined")
    assert "-fsanitize=undefined" in ubsan["compile_argv"]
    assert ubsan["env"]["AFL_USE_UBSAN"] == "1"
    assert "halt_on_error=1" in ubsan["env"]["UBSAN_OPTIONS"]

    with pytest.raises(ValueError, match="C identifier"):
        render_harness("bad-target")
    with pytest.raises(ValueError, match="C identifier"):
        render_harness("9lives")
    with pytest.raises(ValueError, match="sanitizer"):
        render_harness("t", sanitizer="memory")
    with pytest.raises(ValueError, match="iterations"):
        render_harness("t", iterations=0)
    with pytest.raises(ValueError, match="iterations"):
        render_harness("t", iterations="many")


SAMPLE_STATS = """# AFL++ fuzzer_stats
afl_banner      : vulnlab
afl_version     : 4.21a
target_mode     : default
command_line    : afl-fuzz -i seeds -o out -- ./vulnlab_afl
start_time      : 1765600000
last_update     : 1765600120
run_time        : 120
execs_done      : 123456
execs_per_sec   : 1028.8
execs_since_crash : 40000
paths_total     : 42
paths_found     : 42
unique_crashes  : 2
unique_hangs    : 1
cycles_done     : 3
bitmap_cvg      : 12.50%
stability       : 99.80%
"""


def test_parse_stats_normalises_known_keys() -> None:
    out = parse_stats(SAMPLE_STATS)

    assert out["stats"]["execs_done"] == 123456
    assert out["stats"]["execs_per_sec"] == 1028.8
    assert out["stats"]["paths_total"] == 42
    assert out["stats"]["unique_crashes"] == 2
    assert out["stats"]["unique_hangs"] == 1
    assert out["stats"]["cycles_done"] == 3
    assert out["stats"]["run_time"] == 120
    assert out["percent"] == {"bitmap_cvg": 12.5, "stability": 99.8}
    assert out["extra"]["afl_banner"] == "vulnlab"
    assert out["extra"]["target_mode"] == "default"
    assert out["extra_truncated"] is False
    assert out["metrics"]["unique_crashes"] == 2
    assert out["metrics"]["bitmap_cvg_pct"] == 12.5
    assert out["metrics"]["stability_pct"] == 99.8
    assert out["errors"] == [] and out["error_count"] == 0
    assert out["line_count"] == 17


def test_parse_stats_reports_bad_lines_and_caps() -> None:
    out = parse_stats("no colon here\nexecs_done : nope\npaths_total : 7\n")
    assert out["stats"] == {"paths_total": 7}
    assert out["error_count"] == 2
    assert out["errors"][0] == "line 1: expected 'key : value'"
    assert out["errors"][1] == "line 2: execs_done is not numeric"

    empty = parse_stats("")
    assert empty["stats"] == {} and empty["metrics"]["execs_done"] is None
    assert empty["line_count"] == 0

    with pytest.raises(ValueError, match="must be a string"):
        parse_stats(None)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="exceeds"):
        parse_stats("x" * (MAX_STATS_BYTES + 1))


def test_parse_stats_reports_error_cap_and_extra_truncation() -> None:
    bad = "\n".join("bad line" for _ in range(MAX_ERRORS + 3))
    out = parse_stats(bad)
    assert out["error_count"] == MAX_ERRORS + 3
    assert len(out["errors"]) == MAX_ERRORS
    assert out["errors_truncated"] is True

    long_line = "command_line : " + "a" * 400
    trimmed = parse_stats(long_line)
    assert trimmed["extra_truncated"] is True
    assert len(trimmed["extra"]["command_line"]) == 300


def test_register_crashes_dedups_and_separates_bugs() -> None:
    out = register_crashes(
        [
            {"repro": "id:000000", "trace": TRACE_A},
            {"repro": "id:000001", "trace": TRACE_A},
            {"repro": "id:000002", "trace": TRACE_B},
        ],
        host="lab.local",
        port=8080,
    )

    assert out["new"] == 2
    assert out["duplicates"] == 1
    assert len(out["crashes"]) == 2
    assert [row["crash_id"] for row in out["crashes"]] == sorted(
        row["crash_id"] for row in out["crashes"]
    )
    assert out["registry"] == {
        "unique_crashes": 2,
        "confirmed_bugs": 2,
        "unconfirmed_leads": 0,
        "total_occurrences": 3,
        "minimized": 0,
    }
    assert all(row["basis"] == crashes.SANITIZER_BASIS for row in out["crashes"])
    assert all(
        row["host"] == "lab.local" and row["port"] == 8080 for row in out["crashes"]
    )


def test_register_crashes_signal_only_is_a_lead() -> None:
    out = register_crashes([{"repro": "hang-01", "signal": "timeout"}])
    assert out["registry"]["confirmed_bugs"] == 0
    assert out["registry"]["unconfirmed_leads"] == 1
    assert out["crashes"][0]["basis"] == crashes.SIGNAL_BASIS

    default = register_crashes([{}])
    assert default["crashes"][0]["signal"] == "afl-crash"

    # A trace with no sanitizer frame is still a lead, not a silent empty row.
    unparsed = register_crashes([{"repro": "id:000003", "trace": "segfault"}])
    assert unparsed["registry"]["confirmed_bugs"] == 0
    assert unparsed["crashes"][0]["signal"] == "afl-crash"


def test_register_crashes_reports_bad_rows_without_failing() -> None:
    out = register_crashes(
        ["not-an-object", {"trace": 5}, {"trace": "x" * 20_000}, {"trace": TRACE_A}]
    )
    assert out["new"] == 1
    assert out["error_count"] == 3
    assert out["errors"][0] == "crashes[0]: not an object"
    assert out["errors"][1] == "crashes[1]: trace must be a string"
    assert out["errors"][2] == "crashes[2]: trace exceeds 16000 bytes"

    with pytest.raises(ValueError, match="must be a list"):
        register_crashes("nope")
    with pytest.raises(ValueError, match="exceeds"):
        register_crashes([{}] * (MAX_CRASHES + 1))


def test_plan_combines_and_is_deterministic() -> None:
    first = plan(
        "vulnlab",
        stats=SAMPLE_STATS,
        crashes=[{"repro": "id:000000", "trace": TRACE_A}],
        host="lab.local",
        port=8080,
    )
    second = plan(
        "vulnlab",
        stats=SAMPLE_STATS,
        crashes=[{"repro": "id:000000", "trace": TRACE_A}],
        host="lab.local",
        port=8080,
    )
    assert first == second
    assert first["sandbox"] is False
    assert first["stats"]["metrics"]["execs_per_sec"] == 1028.8
    assert first["registry"]["confirmed_bugs"] == 1
    assert first["errors"] == []

    no_stats = plan("vulnlab")
    assert no_stats["stats"] is None
    assert no_stats["registry"]["unique_crashes"] == 0

    merged = plan(
        "vulnlab",
        stats="bad line",
        crashes=["bad row"],
    )
    assert merged["error_count"] == 2
    assert merged["errors"] == [
        "line 1: expected 'key : value'",
        "crashes[0]: not an object",
    ]


def test_sandbox_result_is_canned_and_deterministic() -> None:
    first = sandbox_result("vulnlab")
    second = sandbox_result("vulnlab")
    assert first == second
    assert first["sandbox"] is True
    assert first["stats"]["metrics"]["unique_crashes"] == 2
    assert first["stats"]["metrics"]["execs_per_sec"] == 1028.8
    assert first["registry"]["unique_crashes"] == 0


def _client(tmp_path: Any, monkeypatch: Any) -> Any:
    from contextlib import asynccontextmanager

    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "1")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_afl_route(tmp_path: Any, monkeypatch: Any) -> None:
    c = _client(tmp_path, monkeypatch)

    assert c.post("/api/fuzz/afl", json={"target": ""}).status_code == 400
    assert c.post("/api/fuzz/afl", json={"target": "bad-target"}).status_code == 400

    # No stats/crashes in sandbox: canned stats, still a real harness render.
    canned = c.post("/api/fuzz/afl", json={"target": "vulnlab"})
    assert canned.status_code == 200
    body = canned.json()
    assert body["sandbox"] is True
    assert body["stats"]["metrics"]["unique_crashes"] == 2
    assert body["harness"]["compile_argv"][0] == "afl-clang-fast"

    explicit = c.post(
        "/api/fuzz/afl",
        json={
            "target": "vulnlab",
            "stats": SAMPLE_STATS,
            "crashes": [
                {"repro": "id:000000", "trace": TRACE_A},
                {"repro": "id:000001", "trace": TRACE_A},
                {"repro": "id:000002", "trace": TRACE_B},
            ],
            "host": "lab.local",
            "port": 8080,
        },
    )
    assert explicit.status_code == 200
    result = explicit.json()
    assert result["sandbox"] is False
    assert result["stats"]["metrics"]["paths_total"] == 42
    assert result["new_crashes"] == 2
    assert result["duplicate_crashes"] == 1
    assert result["registry"]["confirmed_bugs"] == 2
    assert result["registry"]["total_occurrences"] == 3

    bad_stats = c.post(
        "/api/fuzz/afl",
        json={"target": "vulnlab", "stats": "x" * (MAX_STATS_BYTES + 1)},
    )
    assert bad_stats.status_code == 400

    bad_sanitizer = c.post(
        "/api/fuzz/afl", json={"target": "vulnlab", "sanitizer": "memory"}
    )
    assert bad_sanitizer.status_code == 400

    bad_shape = c.post("/api/fuzz/afl", json={"target": "vulnlab", "crashes": "nope"})
    assert bad_shape.status_code == 422


def test_ui_exposes_the_afl_handoff() -> None:
    html = (WEB / "index.html").read_text(encoding="utf-8")
    js = (WEB / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-afl-plan"' in html
    assert 'data-testid="btn-afl-plan"' in html
    assert 'data-testid="afl-stats"' in html
    assert 'data-testid="afl-crashes"' in html
    assert "$('btn-afl-plan').addEventListener('click', aflHandoff)" in js
    assert "/api/fuzz/afl" in js
