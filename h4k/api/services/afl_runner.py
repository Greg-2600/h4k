"""AFL++ persistent harness — render, parse stats, ingest crashes (Next up).

h4k's own fuzzer is signal-guided and HTTP-shaped; a native target still wants
AFL++'s coverage-guided engine. This module supplies the offline half of that
handoff, so an operator can move a campaign between the two without hand-editing
C or re-deriving numbers from a stats file:

* `render_harness` emits an AFL++ persistent-mode harness (shared-memory
  ``__AFL_LOOP`` shape) plus the exact compile and run argv. The macros only
  exist under ``afl-clang-fast``; a plain compiler will reject them, which the
  notes say rather than pretending the plan is portable.
* `parse_stats` reads the ``fuzzer_stats`` key/value file AFL++ writes and
  normalises the numbers an operator actually quotes (execs/sec, paths, unique
  crashes/hangs, cycles, stability, bitmap coverage) while keeping unknown keys
  verbatim. Malformed lines are reported, never fatal.
* `register_crashes` folds supplied crash-file traces through the existing
  `CrashRegistry`, so thousands of crashing inputs collapse to the distinct
  bugs they are — the same accounting the built-in fuzzer already uses.

Honesty: nothing here runs AFL++, compiles C, starts a target or writes/reads
a file. Inputs are operator-supplied, output is deterministic. A crash row
without a sanitizer trace is registered as an unconfirmed signal lead
(`CrashRegistry` semantics), never as a confirmed bug. No clock, network,
model or dataset is touched.
"""

from __future__ import annotations

import re
from typing import Any

from services import crashes as crash_mod
from services.sanitizer import TRACE_ENV

MAX_STATS_BYTES = 64_000
MAX_CRASHES = 200
MAX_TRACE_BYTES = 16_000
MAX_ERRORS = 20
MAX_ITERATIONS = 1_000_000
MAX_EXTRA_VALUE = 300

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")

_INT_STATS = frozenset(
    {
        "cycles_done",
        "execs_done",
        "execs_since_crash",
        "exec_timeout",
        "last_crash",
        "last_hang",
        "last_path",
        "last_update",
        "paths_found",
        "paths_imported",
        "paths_total",
        "peak_rss_mb",
        "pending_favs",
        "pending_total",
        "run_time",
        "saved_crashes",
        "saved_hangs",
        "start_time",
        "total_crashes",
        "unique_crashes",
        "unique_hangs",
    }
)
_FLOAT_STATS = frozenset({"execs_per_sec"})
_PERCENT_STATS = frozenset({"bitmap_cvg", "stability"})
_METRIC_KEYS = (
    "execs_done",
    "execs_per_sec",
    "paths_total",
    "unique_crashes",
    "unique_hangs",
    "cycles_done",
    "run_time",
)

_SANITIZERS = {
    "address": ("-fsanitize=address", "AFL_USE_ASAN", "ASAN_OPTIONS"),
    "undefined": ("-fsanitize=undefined", "AFL_USE_UBSAN", "UBSAN_OPTIONS"),
    "none": ("", "", ""),
}

_SANDBOX_STATS = """afl_banner : vulnlab-afl (sandbox)
afl_version : 4.21a
target_mode : default
command_line : afl-fuzz -i seeds -o out -- ./vulnlab_afl
start_time : 1765600000
last_update : 1765600120
run_time : 120
execs_done : 123456
execs_per_sec : 1028.8
execs_since_crash : 40000
paths_total : 42
paths_found : 42
unique_crashes : 2
unique_hangs : 1
cycles_done : 3
bitmap_cvg : 12.50%
stability : 99.80%
"""


def _identifier(value: Any, field: str) -> str:
    """A C identifier safe to inline into the generated harness."""
    text = str(value or "").strip()
    if not _IDENT.match(text):
        raise ValueError(f"{field} must be a C identifier (letters, digits, _)")
    return text


def _bounded_iterations(iterations: Any) -> int:
    try:
        value = int(iterations)
    except (TypeError, ValueError):
        raise ValueError("iterations must be an integer") from None
    if not 1 <= value <= MAX_ITERATIONS:
        raise ValueError(f"iterations must be between 1 and {MAX_ITERATIONS}")
    return value


def _harness_source(target: str, iterations: int) -> str:
    return f"""/* Persistent-mode harness generated offline by h4k.
 * Build with afl-clang-fast; implement {target}_fuzz() in {target}.c.
 */
#include <stddef.h>
#include <stdint.h>

int {target}_fuzz(const uint8_t *data, size_t len);

__AFL_FUZZ_INIT();

int main(void) {{
    __AFL_INIT();
    unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;
    while (__AFL_LOOP({iterations})) {{
        size_t len = __AFL_FUZZ_TESTCASE_LEN;
        if (len > 0) {{
            {target}_fuzz(buf, len);
        }}
    }}
    return 0;
}}
"""


def render_harness(
    target: str, iterations: int = 10000, sanitizer: str = "address"
) -> dict[str, Any]:
    """Render a persistent harness plus compile/run argv (nothing executes)."""
    name = _identifier(target, "target")
    loops = _bounded_iterations(iterations)
    flavor = str(sanitizer or "address").strip().lower()
    if flavor not in _SANITIZERS:
        raise ValueError("sanitizer must be address, undefined or none")
    sanitize_flag, afl_env, trace_env = _SANITIZERS[flavor]

    compile_flags = ["-O1", "-g", "-fno-omit-frame-pointer"]
    if sanitize_flag:
        compile_flags.append(sanitize_flag)

    env = {"AFL_SKIP_CPUFREQ": "1", "AFL_NO_AFFINITY": "1"}
    if afl_env:
        env[afl_env] = "1"
    if trace_env:
        env[trace_env] = TRACE_ENV[trace_env]

    return {
        "target": name,
        "mode": "persistent-shared-memory",
        "iterations": loops,
        "sanitizer": flavor,
        "source": _harness_source(name, loops),
        "compile_argv": [
            "afl-clang-fast",
            *compile_flags,
            f"harness_{name}.c",
            f"{name}.c",
            "-o",
            f"{name}_afl",
        ],
        "run_argv": [
            "afl-fuzz",
            "-i",
            "seeds",
            "-o",
            "out",
            "-m",
            "none",
            "--",
            f"./{name}_afl",
        ],
        "env": dict(sorted(env.items())),
        "notes": [
            f"Implement {name}_fuzz(const uint8_t *, size_t) in {name}.c and "
            "rename the two source files to match your tree.",
            "__AFL_FUZZ_INIT/__AFL_INIT/__AFL_LOOP are afl-clang-fast (AFL++) "
            "macros; a plain compiler will not define them.",
            "The memory limit is disabled (-m none) because ASan/UBSan reserve "
            "a large virtual address space.",
            "Crash files land in out/default/crashes; feed their sanitizer "
            "output back as crashes[].trace to dedup them into bugs.",
        ],
    }


def _coerce(key: str, value: str) -> Any:
    if key in _INT_STATS:
        return int(value)
    if key in _FLOAT_STATS:
        return float(value)
    return float(value.rstrip("%"))


def parse_stats(text: str) -> dict[str, Any]:
    """Normalise an AFL++ ``fuzzer_stats`` file; bad lines are reported."""
    if not isinstance(text, str):
        raise ValueError("stats must be a string")
    if len(text.encode("utf-8", "replace")) > MAX_STATS_BYTES:
        raise ValueError(f"stats exceeds {MAX_STATS_BYTES} bytes")

    stats: dict[str, Any] = {}
    percent: dict[str, float] = {}
    extra: dict[str, str] = {}
    errors: list[str] = []
    line_count = 0
    truncated_extra = False

    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line_count += 1
        key, sep, value = line.partition(":")
        key = key.strip()
        if not sep or not key:
            errors.append(f"line {lineno}: expected 'key : value'")
            continue
        value = value.strip()
        known = key in _INT_STATS or key in _FLOAT_STATS or key in _PERCENT_STATS
        if not known:
            if len(value) > MAX_EXTRA_VALUE:
                value = value[:MAX_EXTRA_VALUE]
                truncated_extra = True
            extra[key] = value
            continue
        try:
            number = _coerce(key, value)
        except ValueError:
            errors.append(f"line {lineno}: {key} is not numeric")
            continue
        if key in _PERCENT_STATS:
            percent[key] = number
        else:
            stats[key] = number

    metrics = {key: stats.get(key) for key in _METRIC_KEYS}
    metrics["bitmap_cvg_pct"] = percent.get("bitmap_cvg")
    metrics["stability_pct"] = percent.get("stability")
    return {
        "stats": dict(sorted(stats.items())),
        "percent": dict(sorted(percent.items())),
        "extra": dict(sorted(extra.items())),
        "extra_truncated": truncated_extra,
        "metrics": metrics,
        "errors": errors[:MAX_ERRORS],
        "error_count": len(errors),
        "errors_truncated": len(errors) > MAX_ERRORS,
        "line_count": line_count,
    }


def register_crashes(
    crashes: Any,
    *,
    host: str = "",
    service: str = "native",
    port: int | None = None,
    vector: str = "afl-fuzz",
    registry: crash_mod.CrashRegistry | None = None,
) -> dict[str, Any]:
    """Fold AFL++ crash-file traces into a CrashRegistry (dedup by bug)."""
    if crashes is None:
        crashes = []
    if not isinstance(crashes, list):
        raise ValueError("crashes must be a list")
    if len(crashes) > MAX_CRASHES:
        raise ValueError(f"crashes exceeds {MAX_CRASHES} entries")

    reg = registry or crash_mod.CrashRegistry()
    target_host = str(host or "").strip() or "unknown"
    target_service = str(service or "").strip() or "native"
    target_vector = str(vector or "").strip() or "afl-fuzz"
    new = 0
    duplicates = 0
    errors: list[str] = []

    for idx, item in enumerate(crashes):
        if not isinstance(item, dict):
            errors.append(f"crashes[{idx}]: not an object")
            continue
        trace = item.get("trace") or ""
        if not isinstance(trace, str):
            errors.append(f"crashes[{idx}]: trace must be a string")
            continue
        if len(trace.encode("utf-8", "replace")) > MAX_TRACE_BYTES:
            errors.append(f"crashes[{idx}]: trace exceeds {MAX_TRACE_BYTES} bytes")
            continue
        signal = str(item.get("signal") or "").strip()
        if not signal and not crash_mod.fingerprint(trace):
            signal = "afl-crash"
        repro = str(item.get("repro") or f"id:{idx:06d}").strip()[:200]
        _, is_new = reg.record(
            host=target_host,
            service=target_service,
            port=port,
            vector=target_vector,
            signal=signal,
            repro=repro,
            evidence=str(item.get("evidence") or "").strip()[:400],
            trace=trace,
            seen_at=str(item.get("seen_at") or "").strip()[:32],
            bug_class=str(item.get("bug_class") or "").strip()[:64],
        )
        if is_new:
            new += 1
        else:
            duplicates += 1

    return {
        "crashes": [
            record.to_dict() for record in sorted(reg, key=lambda r: r.crash_id)
        ],
        "new": new,
        "duplicates": duplicates,
        "registry": reg.summary(),
        "errors": errors[:MAX_ERRORS],
        "error_count": len(errors),
        "errors_truncated": len(errors) > MAX_ERRORS,
    }


def plan(
    target: str,
    *,
    stats: str = "",
    crashes: Any = None,
    iterations: int = 10000,
    sanitizer: str = "address",
    host: str = "",
    service: str = "native",
    port: int | None = None,
    vector: str = "afl-fuzz",
) -> dict[str, Any]:
    """Render the harness, parse stats and dedup supplied crashes in one call."""
    harness = render_harness(target, iterations=iterations, sanitizer=sanitizer)
    parsed = parse_stats(stats) if str(stats or "").strip() else None
    registered = register_crashes(
        crashes,
        host=host,
        service=service,
        port=port,
        vector=vector,
    )
    errors = list(parsed["errors"]) if parsed else []
    errors.extend(registered["errors"])
    return {
        "target": harness["target"],
        "harness": harness,
        "stats": parsed,
        "crashes": registered["crashes"],
        "new_crashes": registered["new"],
        "duplicate_crashes": registered["duplicates"],
        "registry": registered["registry"],
        "errors": errors[:MAX_ERRORS],
        "error_count": len(errors),
        "errors_truncated": len(errors) > MAX_ERRORS,
        "sandbox": False,
    }


def sandbox_result(
    target: str = "vulnlab",
    *,
    iterations: int = 10000,
    sanitizer: str = "address",
) -> dict[str, Any]:
    """Canned AFL++ handoff (no compiler, fuzzer, process or file)."""
    result = plan(
        target,
        stats=_SANDBOX_STATS,
        crashes=[],
        iterations=iterations,
        sanitizer=sanitizer,
    )
    result["sandbox"] = True
    return result
