"""Coverage badge card through the real UI (offline)."""

from __future__ import annotations

from typing import Any

from .helpers import click, fill, go_to, wait_text, wait_visible

LCOV = """SF:src/a.c
DA:1,1
DA:2,0
LF:2
LH:1
end_of_record
"""


def test_coverage_badge_card(page: Any, seeded: dict[str, Any]) -> None:
    go_to(page, "exploit")
    fill(page, "cov-paste", LCOV)
    fill(page, "cov-threshold", "90")
    click(page, "btn-cov-import")
    wait_visible(page, "cov-badge", timeout=60)
    wait_text(page, "cov-badge", "coverage: 50.0%", timeout=60)
    wait_text(page, "cov-summary", "gate FAIL", timeout=60)
