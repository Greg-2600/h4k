"""Offline coverage import: llvm-cov HTML / lcov tracefile -> badge (Backlog #62).

A fuzzing run is only as useful as the coverage it reaches, and the number an
operator wants to show is a badge. This module turns an **operator-supplied**
`llvm-cov show --format=html` index page or an lcov `.info` tracefile into
deterministic totals, a per-file table and a shields.io-shaped badge object.
Nothing is crawled, executed or fetched.

Supported inputs (exactly one per request):

* **lcov** — `SF:` / `DA:` / `FN:` / `FNDA:` / `LF:` / `LH:` / `BRDA:` /
  `BRF:` / `BRH:` records, with explicit summary counters preferred over
  derived counts. Duplicate `SF:` records for the same path are merged.
* **llvm-cov HTML** — the summary table of `index.html` (or a single-file
  report), including the `TOTALS` row. Columns are matched by header name, so
  extra columns (e.g. "Instantiation Coverage") are ignored rather than
  misread.

The badge is computed from **line coverage**: >=90 brightgreen, >=80 green,
>=70 yellow, >=60 orange, else red; no line data is lightgrey. An optional
`threshold` turns the same number into a pass/fail gate.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Any

LIMITATIONS = (
    "Offline coverage import only: the llvm-cov HTML or lcov text is supplied "
    "by the operator. This module does not run llvm-cov/lcov, read a file, "
    "open a socket, start a process, touch the clock, call a model or bundle a "
    "dataset. The badge is derived from line coverage and does not replace the "
    "report itself; percentages are rounded to two decimals and a metric with "
    "zero discovered items is reported as n/a instead of 100%. HTML parsing "
    "reads the summary table only, so a hand-edited or unrelated page yields "
    "no data rather than a guess."
)

MAX_INPUT = 2_000_000
MAX_FILES = 500
MAX_PATH = 300
DEFAULT_LABEL = "coverage"

METRICS = ("lines", "functions", "branches", "regions")
METRIC_ORDER = {name: index for index, name in enumerate(METRICS)}

_PCT_RE = re.compile(r"(\d+(?:\.\d+)?)\s*%\s*\(\s*(\d+)\s*/\s*(\d+)\s*\)")
_RATIO_RE = re.compile(r"\(\s*(\d+)\s*/\s*(\d+)\s*\)")

# Header text (lowercased, whitespace collapsed) -> metric name.
_HEADER_METRICS = (
    ("instantiation", None),  # parsed but not one of our four metrics
    ("function", "functions"),
    ("line", "lines"),
    ("region", "regions"),
    ("branch", "branches"),
)


def _text(value: Any, limit: int = 0) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    return text[:limit] if limit else text


def _percent(hit: int, found: int) -> float | None:
    if found <= 0:
        return None
    return round(100.0 * hit / found, 2)


def _metric(hit: Any, found: Any) -> dict[str, Any]:
    try:
        hit_i = max(0, int(hit))
        found_i = max(0, int(found))
    except (TypeError, ValueError):
        hit_i = found_i = 0
    hit_i = min(hit_i, found_i)
    percent = _percent(hit_i, found_i)
    display = "n/a" if percent is None else f"{percent:.2f}% ({hit_i}/{found_i})"
    return {
        "hit": hit_i,
        "found": found_i,
        "percent": percent,
        "display": display,
    }


def _badge_color(percent: float | None) -> str:
    if percent is None:
        return "lightgrey"
    if percent >= 90:
        return "brightgreen"
    if percent >= 80:
        return "green"
    if percent >= 70:
        return "yellow"
    if percent >= 60:
        return "orange"
    return "red"


def _badge_message(percent: float | None) -> str:
    return "n/a" if percent is None else f"{percent:.1f}%"


def _empty_metric() -> dict[str, Any]:
    return {"hit": 0, "found": 0, "percent": None, "display": "n/a"}


def _sum_metric(target: dict[str, Any], source: dict[str, Any]) -> None:
    target["hit"] += source.get("hit", 0)
    target["found"] += source.get("found", 0)


def _finish_metric(metric: dict[str, Any]) -> dict[str, Any]:
    return _metric(metric.get("hit", 0), metric.get("found", 0))


# ---------------------------------------------------------------------------
# lcov
# ---------------------------------------------------------------------------


def _parse_int(value: str | None) -> int | None:
    try:
        return max(0, int(str(value or "").strip()))
    except (TypeError, ValueError):
        return None


def _apply_lcov_line(current: dict[str, Any], line: str) -> None:
    key, _, value = line.partition(":")
    if key == "DA":
        parts = value.split(",")
        number = _parse_int(parts[0] if parts else None)
        count = _parse_int(parts[1] if len(parts) > 1 else None)
        if number is not None and count is not None:
            current["da"][number] = count
    elif key == "FN":
        parts = value.split(",", 1)
        name = parts[1].strip() if len(parts) > 1 else ""
        if name:
            current["fn"].add(name)
    elif key == "FNDA":
        parts = value.split(",", 1)
        count = _parse_int(parts[0] if parts else None)
        name = parts[1].strip() if len(parts) > 1 else ""
        if name and count is not None:
            current["fnda"][name] = max(current["fnda"].get(name, 0), count)
    elif key == "BRDA":
        parts = value.split(",")
        taken = parts[3].strip() if len(parts) > 3 else "-"
        current["brda"].append(taken)
    elif key in ("LF", "LH", "FNF", "FNH", "BRF", "BRH"):
        number = _parse_int(value)
        if number is not None:
            current["counters"][key] = number


def _lcov_records(text: str) -> list[dict[str, Any]]:
    """Parse lcov text into merged, path-keyed rows."""
    merged: dict[str, dict[str, Any]] = {}
    current = _new_lcov_record()
    seen = False

    def flush() -> None:
        nonlocal current
        if current.get("path"):
            _merge_lcov(merged, current)
        current = _new_lcov_record()

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("TN:"):
            continue
        if line.startswith("SF:"):
            flush()
            current["path"] = _text(line[3:], MAX_PATH)
            seen = True
        elif line == "end_of_record":
            flush()
        elif current.get("path"):
            _apply_lcov_line(current, line)
    flush()
    if not seen or not merged:
        raise ValueError("lcov input has no SF: records")
    return list(merged.values())


def _new_lcov_record() -> dict[str, Any]:
    return {
        "path": "",
        "da": {},
        "fn": set(),
        "fnda": {},
        "brda": [],
        "counters": {},
    }


def _merge_lcov(merged: dict[str, dict[str, Any]], record: dict[str, Any]) -> None:
    path = record["path"]
    target = merged.get(path)
    if target is None:
        merged[path] = record
        return
    for number, count in record["da"].items():
        target["da"][number] = max(target["da"].get(number, 0), count)
    target["fn"].update(record["fn"])
    for name, count in record["fnda"].items():
        target["fnda"][name] = max(target["fnda"].get(name, 0), count)
    target["brda"].extend(record["brda"])
    for name, value in record["counters"].items():
        # Duplicate SF records add their explicit counters.
        target["counters"][name] = target["counters"].get(name, 0) + value


def _lcov_row(record: dict[str, Any]) -> dict[str, Any]:
    counters = record["counters"]
    da = record["da"]
    fired = record["fnda"]

    if "LF" in counters:
        lines = _metric(counters.get("LH", 0), counters["LF"])
    else:
        lines = _metric(sum(1 for count in da.values() if count > 0), len(da))

    if "FNF" in counters:
        functions = _metric(counters.get("FNH", 0), counters["FNF"])
    else:
        functions = _metric(
            sum(1 for count in fired.values() if count > 0), len(record["fn"])
        )

    brda = record["brda"]
    taken = sum(1 for value in brda if value not in ("-", "") and value.isdigit())
    if "BRF" in counters:
        branches = _metric(counters.get("BRH", taken), counters["BRF"])
    else:
        branches = _metric(taken, len(brda))

    return {
        "path": record["path"],
        "source": "lcov",
        "metrics": {
            "lines": lines,
            "functions": functions,
            "branches": branches,
        },
    }


# ---------------------------------------------------------------------------
# llvm-cov HTML
# ---------------------------------------------------------------------------

_CELL_SPLIT = re.compile(r"\s+")


class _SummaryParser(HTMLParser):
    """Collect table rows and remember the first llvm-cov summary table."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tables: list[list[list[str]]] = []
        self._rows: list[list[str]] | None = None
        self._row: list[str] | None = None
        self._cell: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "table":
            self._rows = []
        elif tag == "tr" and self._rows is not None:
            self._row = []
        elif tag in ("td", "th") and self._row is not None:
            self._cell = []

    def handle_endtag(self, tag: str) -> None:
        if tag in ("td", "th") and self._cell is not None and self._row is not None:
            text = " ".join(_CELL_SPLIT.split(" ".join(self._cell))).strip()
            self._row.append(text)
            self._cell = None
        elif tag == "tr" and self._row is not None and self._rows is not None:
            if self._row:
                self._rows.append(self._row)
            self._row = None
        elif tag == "table" and self._rows is not None:
            if self._rows:
                self.tables.append(self._rows)
            self._rows = None

    def handle_data(self, data: str) -> None:
        if self._cell is not None:
            self._cell.append(data)


def _header_columns(row: list[str]) -> dict[str, int]:
    columns: dict[str, int] = {}
    for index, cell in enumerate(row):
        lowered = " ".join(cell.lower().split())
        for token, metric in _HEADER_METRICS:
            if metric and token in lowered and metric not in columns:
                columns[metric] = index
                break
    return columns


def _summary_table(
    tables: list[list[list[str]]],
) -> tuple[list[list[str]], list[str], dict[str, int]]:
    for rows in tables:
        for row in rows:
            columns = _header_columns(row)
            if "lines" in columns:
                return rows, row, columns
    raise ValueError("html input has no llvm-cov summary table")


def _cell_value(cell: str) -> dict[str, Any]:
    match = _PCT_RE.search(cell)
    if match:
        return _metric(int(match.group(2)), int(match.group(3)))
    match = _RATIO_RE.search(cell)
    if match:
        return _metric(int(match.group(1)), int(match.group(2)))
    return _empty_metric()


def _is_totals(cell: str) -> bool:
    return cell.strip().lower().startswith("total")


def _html_rows(
    html: str,
) -> tuple[list[dict[str, Any]], list[str] | None, dict[str, int]]:
    parser = _SummaryParser()
    parser.feed(html)
    parser.close()
    rows, header, columns = _summary_table(parser.tables)

    files: list[dict[str, Any]] = []
    totals_row: list[str] | None = None
    for row in rows:
        if row is header:
            continue
        if not row or not row[0].strip():
            continue
        if _is_totals(row[0]):
            totals_row = row
            continue
        if row[0] == header[0]:
            continue
        metrics: dict[str, Any] = {}
        for metric, index in columns.items():
            if index < len(row):
                metrics[metric] = _cell_value(row[index])
        if metrics:
            files.append(
                {
                    "path": _text(row[0], MAX_PATH),
                    "source": "html",
                    "metrics": metrics,
                }
            )

    if totals_row is None and not files:
        raise ValueError("html input has no coverage rows")
    return files, totals_row, columns


# ---------------------------------------------------------------------------
# analysis
# ---------------------------------------------------------------------------


def _totals(
    files: list[dict[str, Any]],
    totals_row: list[str] | None,
    columns: dict[str, int] | None,
) -> dict[str, Any]:
    totals = {
        "lines": _empty_metric(),
        "functions": _empty_metric(),
        "branches": _empty_metric(),
        "regions": _empty_metric(),
    }
    if totals_row is not None and columns:
        for metric, index in columns.items():
            if index < len(totals_row):
                value = _cell_value(totals_row[index])
                totals[metric] = value
        return {name: totals.get(name, _empty_metric()) for name in METRICS}

    for row in files:
        for metric, value in row["metrics"].items():
            if metric in totals:
                _sum_metric(totals[metric], value)
    return {name: _finish_metric(totals[name]) for name in METRICS}


def _worst(files: list[dict[str, Any]]) -> tuple[str, float | None]:
    worst_path = ""
    worst_percent: float | None = None
    for row in files:
        lines = row["metrics"].get("lines") or {}
        percent = lines.get("percent")
        if percent is None:
            continue
        if worst_percent is None or percent < worst_percent:
            worst_percent = percent
            worst_path = row["path"]
    return worst_path, worst_percent


def analyze(
    lcov: str = "",
    html: str = "",
    threshold: int | None = None,
    label: str = DEFAULT_LABEL,
) -> dict[str, Any]:
    """Turn exactly one coverage input into deterministic totals + a badge."""
    lcov = _text(lcov)
    html = _text(html)
    if not lcov and not html:
        raise ValueError("one of lcov or html is required")
    if lcov and html:
        raise ValueError("supply exactly one of lcov or html")
    if len(lcov) > MAX_INPUT or len(html) > MAX_INPUT:
        raise ValueError(f"coverage input is larger than {MAX_INPUT} characters")
    if threshold is not None:
        try:
            threshold = int(threshold)
        except (TypeError, ValueError) as exc:
            raise ValueError("threshold must be an integer 0-100") from exc
        if not 0 <= threshold <= 100:
            raise ValueError("threshold must be between 0 and 100")

    issues: list[str] = []
    if lcov:
        records = _lcov_records(lcov)
        files = [_lcov_row(record) for record in records]
        files.sort(key=lambda row: row["path"])
        totals = _totals(files, None, None)
        sources = ["lcov"]
    else:
        html_files, totals_row, columns = _html_rows(html)
        html_files.sort(key=lambda row: row["path"])
        files = html_files
        totals = _totals(files, totals_row, columns)
        sources = ["html"]

    if len(files) > MAX_FILES:
        files = files[:MAX_FILES]
        issues.append(f"file list capped at {MAX_FILES} rows")

    lines = totals["lines"]
    overall = lines.get("percent")
    if not lines.get("found"):
        issues.append("no line coverage in input")
    if not totals["branches"].get("found"):
        issues.append("no branch coverage in input")

    worst_path, worst_percent = _worst(files)
    badge = {
        "schemaVersion": 1,
        "label": _text(label, 32) or DEFAULT_LABEL,
        "message": _badge_message(overall),
        "color": _badge_color(overall),
    }

    gate: dict[str, Any] = {}
    if threshold is not None:
        passed = overall is not None and overall >= threshold
        gate = {
            "threshold": threshold,
            "metric": "lines",
            "passed": passed,
            "reason": (
                f"line coverage {_badge_message(overall)} "
                f"{'meets' if passed else 'is below'} the {threshold}% gate"
            ),
        }

    return {
        "sources": sources,
        "files": files,
        "totals": totals,
        "overall_percent": overall,
        "badge": badge,
        "gate": gate,
        "summary": {
            "files": len(files),
            "lines_found": lines.get("found", 0),
            "lines_hit": lines.get("hit", 0),
            "line_percent": overall,
            "worst_file": worst_path,
            "worst_percent": worst_percent,
        },
        "issues": issues,
        "read_only": True,
        "limitations": LIMITATIONS,
    }
