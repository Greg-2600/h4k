"""Cache deception + host-header audit card through the real UI (sandbox mode)."""

from __future__ import annotations

import json
from typing import Any

from .helpers import click, fill, find, go_to, wait_text, wait_visible


def test_cache_host_audit_card_runs_and_renders_findings(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "recon")
    for testid in (
        "cache-host-audit-host",
        "cache-host-audit-url",
        "cache-host-audit-allowed-hosts",
        "cache-host-audit-deception",
        "cache-host-audit-host-header",
        "btn-cache-host-audit",
        "cache-host-audit-status",
    ):
        assert find(page, testid).is_displayed(), testid

    fill(page, "cache-host-audit-host", "10.10.10.50")
    fill(page, "cache-host-audit-url", "https://lab.example/")
    fill(page, "cache-host-audit-allowed-hosts", "lab.example, internal.example")
    fill(
        page,
        "cache-host-audit-deception",
        json.dumps(
            [
                {
                    "path": "/account/profile",
                    "variant_path": "/account/profile.css",
                    "status": 200,
                    "authenticated": True,
                    "cache_status": "HIT",
                    "body_markers": ["DoNotRender-Value"],
                }
            ]
        ),
    )
    fill(
        page,
        "cache-host-audit-host-header",
        json.dumps(
            [
                {
                    "host": "lab.example",
                    "sent_host": "evil.example",
                    "status": 200,
                    "body_contains_host": True,
                    "cache_status": "HIT",
                }
            ]
        ),
    )

    click(page, "btn-cache-host-audit")
    wait_visible(page, "cache-host-audit-result", timeout=60)
    wait_text(page, "cache-host-audit-result", "risk", timeout=60)
    wait_text(page, "cache-host-audit-result", "finding(s)", timeout=60)
    wait_text(page, "cache-host-audit-result", "deception", timeout=60)
    wait_text(page, "cache-host-audit-result", "host header", timeout=60)
    wait_text(page, "cache-host-audit-result", "sandbox", timeout=60)
    wait_text(page, "cache-host-audit-status", "finding(s)", timeout=60)
    wait_text(page, "cache-host-audit-body", "cache_deception", timeout=60)
    wait_text(page, "cache-host-audit-body", "host_header_cache_poison", timeout=60)
    assert "DoNotRender-Value" not in find(page, "cache-host-audit-body").text
    assert "evil.example" not in find(page, "cache-host-audit-body").text


def test_cache_host_audit_card_guards_bad_json_and_empty_payload(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "recon")
    fill(page, "cache-host-audit-deception", "not json")
    click(page, "btn-cache-host-audit")
    wait_text(
        page,
        "cache-host-audit-body",
        "deception observations must be valid JSON",
        timeout=60,
    )

    fill(page, "cache-host-audit-deception", "")
    fill(page, "cache-host-audit-host-header", "not json")
    click(page, "btn-cache-host-audit")
    wait_text(
        page,
        "cache-host-audit-body",
        "host-header observations must be valid JSON",
        timeout=60,
    )

    fill(page, "cache-host-audit-host-header", "")
    click(page, "btn-cache-host-audit")
    wait_text(
        page,
        "cache-host-audit-body",
        "paste at least one cache deception or host-header observation",
        timeout=60,
    )
