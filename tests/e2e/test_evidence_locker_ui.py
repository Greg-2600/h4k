"""Evidence locker UI card through the real UI (sandbox mode)."""

from __future__ import annotations

import json
from typing import Any

from .helpers import click, fill, find, go_to, wait_text, wait_visible


def test_evidence_locker_card_runs_and_reports_integrity(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "recon")
    for testid in (
        "evidence-locker-host",
        "evidence-locker-as-of",
        "evidence-locker-kit",
        "evidence-locker-evidence",
        "evidence-locker-custody",
        "evidence-locker-bundle",
        "btn-evidence-locker",
    ):
        assert find(page, testid).is_displayed(), testid

    fill(page, "evidence-locker-host", "10.10.10.40")
    fill(page, "evidence-locker-as-of", "2020-03-01")
    fill(page, "evidence-locker-kit", "write-blocker, hash-utility")
    fill(
        page,
        "evidence-locker-evidence",
        json.dumps(
            [
                {
                    "id": "pcap-1",
                    "kind": "pcap",
                    "data": {"secret": "DoNotRender-Value"},
                    "collected_at": "2020-02-01",
                }
            ]
        ),
    )
    fill(
        page,
        "evidence-locker-custody",
        json.dumps(
            [
                {
                    "evidence_id": "pcap-1",
                    "ts": "2020-02-01",
                    "action": "collected",
                    "actor": "alice",
                }
            ]
        ),
    )

    click(page, "btn-evidence-locker")
    wait_visible(page, "evidence-locker-result", timeout=60)
    wait_text(page, "evidence-locker-result", "item(s)", timeout=60)
    wait_text(page, "evidence-locker-result", "ledger valid", timeout=60)
    wait_text(page, "evidence-locker-result", "custody", timeout=60)
    wait_text(page, "evidence-locker-result", "attestation valid", timeout=60)
    wait_text(page, "evidence-locker-result", "sandbox", timeout=60)
    wait_text(page, "evidence-locker-result", "kit missing", timeout=60)
    wait_text(page, "evidence-locker-status", "item(s)", timeout=60)
    assert "DoNotRender-Value" not in find(page, "evidence-locker-body").text


def test_evidence_locker_card_guards_bad_json_and_empty_payload(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "recon")
    fill(page, "evidence-locker-evidence", "not json")
    click(page, "btn-evidence-locker")
    wait_text(
        page,
        "evidence-locker-body",
        "evidence must be valid JSON",
        timeout=60,
    )

    fill(page, "evidence-locker-evidence", "")
    fill(page, "evidence-locker-bundle", "not json")
    click(page, "btn-evidence-locker")
    wait_text(
        page,
        "evidence-locker-body",
        "air-gap bundle must be valid JSON",
        timeout=60,
    )

    fill(page, "evidence-locker-bundle", "")
    click(page, "btn-evidence-locker")
    wait_text(
        page,
        "evidence-locker-body",
        "paste evidence, custody, kit or an air-gap bundle",
        timeout=60,
    )
