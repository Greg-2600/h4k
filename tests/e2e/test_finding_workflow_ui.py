"""Finding workflow board UI card through the real UI (sandbox mode)."""

from __future__ import annotations

import json
from typing import Any

from .helpers import click, fill, find, go_to, wait_text, wait_visible


def test_finding_workflow_card_runs_and_downloads_digest(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "recon")
    for testid in (
        "finding-workflow-host",
        "finding-workflow-as-of",
        "finding-workflow-findings",
        "finding-workflow-operations",
        "finding-workflow-filters",
        "btn-finding-workflow",
        "btn-finding-workflow-digest",
    ):
        assert find(page, testid).is_displayed(), testid

    fill(page, "finding-workflow-host", "10.10.10.25")
    fill(page, "finding-workflow-as-of", "2020-03-01")
    fill(
        page,
        "finding-workflow-findings",
        json.dumps(
            [
                {
                    "id": "F-1",
                    "name": "SQL injection",
                    "severity": "HIGH",
                    "host": "10.10.10.5",
                    "tags": ["web"],
                    "status": "todo",
                    "due_at": "2020-02-01",
                }
            ]
        ),
    )
    fill(
        page,
        "finding-workflow-operations",
        json.dumps([{"action": "assign", "finding_ids": ["F-1"], "value": "bob"}]),
    )
    fill(
        page,
        "finding-workflow-filters",
        json.dumps([{"name": "overdue", "overdue": True}]),
    )

    click(page, "btn-finding-workflow")
    wait_visible(page, "finding-workflow-result", timeout=60)
    wait_text(page, "finding-workflow-result", "finding(s)", timeout=60)
    wait_text(page, "finding-workflow-result", "overdue 2", timeout=60)
    wait_text(page, "finding-workflow-result", "saved filter(s) 2", timeout=60)
    wait_text(page, "finding-workflow-result", "sandbox", timeout=60)
    wait_text(page, "finding-workflow-status", "finding(s)", timeout=60)
    assert "SQL injection" in find(page, "finding-workflow-rows").text
    assert "F-1" in find(page, "finding-workflow-rows").text
    assert "Needs an appsec owner" not in find(page, "finding-workflow-body").text

    click(page, "btn-finding-workflow-digest")
    wait_visible(page, "finding-workflow-digest-done", timeout=60)
    wait_text(
        page,
        "finding-workflow-digest-done",
        "h4k-finding-workflow.md",
        timeout=60,
    )
    wait_text(page, "finding-workflow-digest-done", "finding(s)", timeout=60)
    wait_text(page, "finding-workflow-digest-done", "overdue 2", timeout=60)


def test_finding_workflow_card_guards_bad_json_and_empty_findings(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "recon")
    fill(page, "finding-workflow-findings", "not json")
    click(page, "btn-finding-workflow")
    wait_text(
        page,
        "finding-workflow-body",
        "findings must be valid JSON",
        timeout=60,
    )

    fill(page, "finding-workflow-findings", '[{"id": "F-1"}]')
    fill(page, "finding-workflow-operations", "not json")
    click(page, "btn-finding-workflow")
    wait_text(
        page,
        "finding-workflow-body",
        "operations must be valid JSON",
        timeout=60,
    )

    fill(page, "finding-workflow-findings", "")
    click(page, "btn-finding-workflow-digest")
    wait_text(
        page,
        "finding-workflow-body",
        "findings JSON is required",
        timeout=60,
    )
