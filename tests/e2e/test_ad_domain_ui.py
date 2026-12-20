"""AD domain audit card through the real UI (sandbox mode)."""

from __future__ import annotations

import json
from typing import Any

from .helpers import click, fill, find, go_to, wait_text, wait_visible


def test_ad_domain_audit_card_runs_and_downloads_digest(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "recon")
    for testid in (
        "ad-domain-audit-host",
        "ad-domain-audit-krbtgt-days",
        "ad-domain-audit-adcs",
        "ad-domain-audit-tickets",
        "ad-domain-audit-replication",
        "ad-domain-audit-laps",
        "ad-domain-audit-gpo",
        "btn-ad-domain-audit",
        "btn-ad-domain-audit-digest",
    ):
        assert find(page, testid).is_displayed(), testid

    fill(page, "ad-domain-audit-host", "10.10.10.30")
    fill(page, "ad-domain-audit-krbtgt-days", "240")
    fill(
        page,
        "ad-domain-audit-adcs",
        json.dumps(
            {
                "templates": [
                    {
                        "name": "Lab-Web",
                        "client_auth": True,
                        "enrollee_supplies_subject": True,
                        "low_priv_enroll": True,
                    }
                ]
            }
        ),
    )
    fill(
        page,
        "ad-domain-audit-tickets",
        json.dumps([{"user": "svc-web", "service": "HTTP/web01", "encryption": "rc4"}]),
    )
    fill(
        page,
        "ad-domain-audit-replication",
        json.dumps(
            [
                {
                    "principal": "LAB\\helpdesk",
                    "rights": [
                        "DS-Replication-Get-Changes",
                        "DS-Replication-Get-Changes-All",
                    ],
                }
            ]
        ),
    )
    fill(
        page,
        "ad-domain-audit-laps",
        json.dumps([{"computer": "DC01", "password_age_days": 200}]),
    )
    fill(
        page,
        "ad-domain-audit-gpo",
        json.dumps(
            [
                {
                    "name": "Lab-Workstations",
                    "settings": {
                        "DefaultPassword": "Sup3r-Secret-Password!",
                        "AlwaysInstallElevated": 1,
                    },
                }
            ]
        ),
    )

    click(page, "btn-ad-domain-audit")
    wait_visible(page, "ad-domain-audit-result", timeout=60)
    wait_text(page, "ad-domain-audit-result", "risk", timeout=60)
    wait_text(page, "ad-domain-audit-result", "finding(s)", timeout=60)
    wait_text(page, "ad-domain-audit-result", "sandbox", timeout=60)
    wait_text(page, "ad-domain-audit-result", "template(s)", timeout=60)
    wait_text(page, "ad-domain-audit-status", "finding(s)", timeout=60)
    assert "Sup3r-Secret-Password!" not in find(page, "ad-domain-audit-body").text
    assert "AlwaysInstallElevated" not in find(page, "ad-domain-audit-body").text

    click(page, "btn-ad-domain-audit-digest")
    wait_visible(page, "ad-domain-audit-digest-done", timeout=60)
    wait_text(page, "ad-domain-audit-digest-done", "h4k-ad-domain-audit.md", timeout=60)
    wait_text(page, "ad-domain-audit-digest-done", "finding(s)", timeout=60)
    wait_text(page, "ad-domain-audit-digest-done", "risk", timeout=60)


def test_ad_domain_audit_card_guards_bad_json_and_empty_payload(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "recon")
    fill(page, "ad-domain-audit-adcs", "not json")
    click(page, "btn-ad-domain-audit")
    wait_text(
        page,
        "ad-domain-audit-body",
        "ADCS metadata must be valid JSON",
        timeout=60,
    )

    fill(page, "ad-domain-audit-adcs", "")
    click(page, "btn-ad-domain-audit-digest")
    wait_text(
        page,
        "ad-domain-audit-body",
        "paste at least one AD domain audit section",
        timeout=60,
    )
