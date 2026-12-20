"""Engagement snapshot diff card through the real UI (sandbox mode)."""

from __future__ import annotations

import json
from typing import Any

from .helpers import click, fill, find, go_to, wait_text, wait_visible


def _before() -> dict[str, Any]:
    return {
        "format": "h4k-engagement",
        "version": 1,
        "engagement": {"id": "id-week1", "name": "week1"},
        "assets": [
            {"host": "10.10.10.5", "os": "Linux", "vendor": "Debian"},
            {"host": "10.10.10.6", "os": "Linux", "vendor": "Debian"},
        ],
        "services": [
            {"host": "10.10.10.5", "port": 22, "service": "ssh", "version": "8.0"},
            {"host": "10.10.10.6", "port": 22, "service": "ssh", "version": "8.0"},
        ],
        "vulns": [
            {"host": "10.10.10.5", "name": "Old", "severity": "high"},
            {"host": "10.10.10.5", "name": "Shared", "severity": "low"},
        ],
        "credentials": [
            {
                "user": "root",
                "password": "SuperSecretMarker",
                "service": "ssh",
                "verified": True,
            }
        ],
        "access": [],
        "attempts": [],
        "crown_jewels": [{"host": "10.10.10.6", "label": "DC", "value": 80}],
        "paths": {"summary": {"paths": 1, "best_score": 30, "footholds": 1}},
    }


def _after() -> dict[str, Any]:
    return {
        "format": "h4k-engagement",
        "version": 1,
        "engagement": {"id": "id-week2", "name": "week2"},
        "assets": [
            {"host": "10.10.10.5", "os": "Ubuntu", "vendor": "Canonical"},
            {"host": "10.10.10.7", "os": "Windows", "vendor": "Microsoft"},
        ],
        "services": [
            {"host": "10.10.10.5", "port": 22, "service": "ssh", "version": "9.0"},
            {"host": "10.10.10.7", "port": 80, "service": "http", "version": "2.4"},
        ],
        "vulns": [
            {"host": "10.10.10.5", "name": "Shared", "severity": "medium"},
            {"host": "10.10.10.7", "name": "New", "severity": "critical"},
        ],
        "credentials": [
            {
                "user": "admin",
                "password": "SuperSecretMarker",
                "service": "smb",
                "verified": True,
            }
        ],
        "access": [],
        "attempts": [],
        "crown_jewels": [{"host": "10.10.10.7", "label": "DB", "value": 90}],
        "paths": {"summary": {"paths": 3, "best_score": 70, "footholds": 3}},
    }


def test_snapshot_diff_card_runs_and_downloads_digest(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "recon")
    for testid in (
        "snapshot-diff-before",
        "snapshot-diff-after",
        "btn-snapshot-diff",
        "btn-snapshot-diff-digest",
        "snapshot-diff-status",
    ):
        assert find(page, testid).is_displayed(), testid

    fill(page, "snapshot-diff-before", json.dumps(_before()))
    fill(page, "snapshot-diff-after", json.dumps(_after()))

    click(page, "btn-snapshot-diff")
    wait_visible(page, "snapshot-diff-result", timeout=60)
    wait_text(page, "snapshot-diff-result", "changes found", timeout=60)
    wait_text(page, "snapshot-diff-result", "hosts +1/-1/~1", timeout=60)
    wait_text(
        page, "snapshot-diff-result", "findings +1/cleared 1/re-rated 1", timeout=60
    )
    wait_text(page, "snapshot-diff-result", "paths delta +2", timeout=60)
    wait_text(page, "snapshot-diff-status", "changed", timeout=60)
    wait_text(page, "snapshot-diff-body", "host added 10.10.10.7", timeout=60)
    wait_text(page, "snapshot-diff-body", "finding added New @ 10.10.10.7", timeout=60)
    assert "SuperSecretMarker" not in find(page, "snapshot-diff-body").text

    click(page, "btn-snapshot-diff-digest")
    wait_visible(page, "snapshot-diff-digest-done", timeout=60)
    wait_text(page, "snapshot-diff-digest-done", "h4k-snapshot-diff.md", timeout=60)
    wait_text(page, "snapshot-diff-digest-done", "hosts +1/-1/~1", timeout=60)
    assert "SuperSecretMarker" not in find(page, "snapshot-diff-body").text


def test_snapshot_diff_card_guards_bad_json_and_missing_side(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "recon")
    fill(page, "snapshot-diff-before", "not json")
    fill(page, "snapshot-diff-after", "{}")
    click(page, "btn-snapshot-diff")
    wait_text(
        page,
        "snapshot-diff-body",
        "before snapshot must be valid JSON",
        timeout=60,
    )
    wait_text(page, "snapshot-diff-status", "invalid snapshot", timeout=60)

    fill(page, "snapshot-diff-before", "[1, 2]")
    click(page, "btn-snapshot-diff")
    wait_text(
        page,
        "snapshot-diff-body",
        "before snapshot must be a JSON object",
        timeout=60,
    )

    fill(page, "snapshot-diff-before", "{}")
    fill(page, "snapshot-diff-after", "not json")
    click(page, "btn-snapshot-diff")
    wait_text(
        page, "snapshot-diff-body", "after snapshot must be valid JSON", timeout=60
    )

    fill(page, "snapshot-diff-after", "")
    click(page, "btn-snapshot-diff-digest")
    wait_text(page, "snapshot-diff-body", "paste the after snapshot first", timeout=60)
