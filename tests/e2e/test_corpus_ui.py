"""Shared corpus card through the real UI (sandbox; filesystem-backed)."""

from __future__ import annotations

import json
from typing import Any

from .helpers import click, fill, go_to, wait_text, wait_visible


def test_corpus_share_and_list(page: Any, seeded: dict[str, Any]) -> None:
    go_to(page, "exploit")
    fill(page, "corpus-name", "lab-seed")
    fill(page, "corpus-text", "AAAA-fuzz-seed")
    click(page, "btn-corpus-add")
    wait_text(page, "corpus-status", "seed(s)", timeout=60)
    wait_visible(page, "corpus-output", timeout=60)
    wait_text(page, "corpus-output", "lab-seed", timeout=60)


def test_corpus_diff_against_baseline(page: Any, seeded: dict[str, Any]) -> None:
    go_to(page, "exploit")
    fill(page, "corpus-name", "diff-seed")
    fill(page, "corpus-text", "diff-seed-bytes")
    click(page, "btn-corpus-add")
    wait_text(page, "corpus-output", "diff-seed", timeout=60)
    baseline = json.dumps(
        {"entries": [{"sha": "e" * 64, "size": 7, "name": "old-seed"}]}
    )
    fill(page, "corpus-baseline", baseline)
    click(page, "btn-corpus-diff")
    wait_text(page, "corpus-output", "corpus diff: +", timeout=60)
    wait_text(page, "corpus-output", "old-seed", timeout=60)


def test_corpus_growth_digest(page: Any, seeded: dict[str, Any], api: Any) -> None:
    # The corpus is shared across the session, so take the live manifest as
    # the baseline: adding one seed must then show exactly one added row.
    status, before = api.get("/api/corpus")
    assert status == 200, before
    go_to(page, "exploit")
    fill(page, "corpus-name", "digest-seed")
    fill(page, "corpus-text", "digest-seed-bytes")
    click(page, "btn-corpus-add")
    wait_text(page, "corpus-output", "digest-seed", timeout=60)
    baseline = json.dumps({"entries": before.get("entries", [])})
    fill(page, "corpus-baseline", baseline)
    click(page, "btn-corpus-digest")
    wait_visible(page, "corpus-output", timeout=60)
    wait_text(page, "corpus-output", "# Corpus growth digest", timeout=60)
    wait_text(page, "corpus-output", "## Added (1)", timeout=60)
    wait_text(page, "corpus-output", "digest-seed", timeout=60)


def test_corpus_retention_plan(page: Any, seeded: dict[str, Any]) -> None:
    go_to(page, "exploit")
    baseline = json.dumps(
        {"entries": [{"sha": "e" * 64, "size": 7, "created": 10, "name": "old-seed"}]}
    )
    fill(page, "corpus-baseline", baseline)
    fill(page, "corpus-max-entries", "0")
    click(page, "btn-corpus-retention")
    wait_visible(page, "corpus-output", timeout=60)
    wait_text(page, "corpus-output", "corpus retention", timeout=60)
    wait_text(page, "corpus-output", "old-seed", timeout=60)
    wait_text(page, "corpus-output", "read-only", timeout=60)


def test_corpus_retention_digest(page: Any, seeded: dict[str, Any]) -> None:
    go_to(page, "exploit")
    baseline = json.dumps(
        {"entries": [{"sha": "e" * 64, "size": 7, "created": 10, "name": "old-seed"}]}
    )
    fill(page, "corpus-baseline", baseline)
    fill(page, "corpus-max-entries", "0")
    click(page, "btn-corpus-retention-digest")
    wait_visible(page, "corpus-output", timeout=60)
    wait_text(page, "corpus-output", "# Corpus retention plan", timeout=60)
    wait_text(page, "corpus-output", "## Dropped (1)", timeout=60)
    wait_text(page, "corpus-output", "old-seed", timeout=60)
    wait_text(page, "corpus-output", "nothing is deleted", timeout=60)
