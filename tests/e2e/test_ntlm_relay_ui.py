"""NTLM relay lab plan card through the real UI (sandbox mode)."""

from __future__ import annotations

from typing import Any

from .helpers import click, fill, find, go_to, wait_text, wait_visible


def test_ntlm_relay_card_renders_plan_and_receipt(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "recon")
    for testid in (
        "ntlm-relay-interface",
        "ntlm-relay-domain",
        "ntlm-relay-dc-ip",
        "ntlm-relay-host",
        "ntlm-relay-targets",
        "ntlm-relay-timeout",
        "btn-ntlm-relay-plan",
    ):
        assert find(page, testid).is_displayed(), testid

    fill(page, "ntlm-relay-interface", "eth0")
    fill(page, "ntlm-relay-domain", "lab.local")
    fill(page, "ntlm-relay-dc-ip", "10.10.10.10")
    fill(page, "ntlm-relay-targets", "smb://10.10.10.20, ldaps://10.10.10.10")
    fill(page, "ntlm-relay-timeout", "300")

    click(page, "btn-ntlm-relay-plan")
    wait_visible(page, "ntlm-relay-result", timeout=60)
    wait_text(page, "ntlm-relay-result", "domain lab.local", timeout=60)
    wait_text(page, "ntlm-relay-result", "3 step(s)", timeout=60)
    wait_text(page, "ntlm-relay-result", "2 target(s)", timeout=60)
    wait_text(page, "ntlm-relay-result", "receipt-only", timeout=60)
    wait_text(page, "ntlm-relay-result", "not executed", timeout=60)
    wait_text(page, "ntlm-relay-result", "sent 0", timeout=60)
    wait_text(page, "ntlm-relay-result", "sandbox", timeout=60)
    wait_text(page, "ntlm-relay-result", "cancel:", timeout=60)
    wait_text(page, "ntlm-relay-status", "3 step(s)", timeout=60)
    wait_text(page, "ntlm-relay-body", "mitm6 -i eth0 -d lab.local", timeout=60)
    wait_text(
        page,
        "ntlm-relay-body",
        "impacket-ntlmrelayx -tf h4k-ntlmrelay-targets.txt",
        timeout=60,
    )
    wait_text(
        page,
        "ntlm-relay-body",
        "impacket-secretsdump -just-dc-ntlm",
        timeout=60,
    )
    assert "SuperSecret" not in find(page, "ntlm-relay-body").text


def test_ntlm_relay_card_guards_missing_domain_and_targets(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "recon")
    fill(page, "ntlm-relay-domain", "")
    fill(page, "ntlm-relay-targets", "")
    click(page, "btn-ntlm-relay-plan")
    wait_text(page, "ntlm-relay-body", "domain is required", timeout=60)

    fill(page, "ntlm-relay-domain", "lab.local")
    click(page, "btn-ntlm-relay-plan")
    wait_text(
        page,
        "ntlm-relay-body",
        "at least one explicit relay target is required",
        timeout=60,
    )
