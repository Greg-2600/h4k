"""TLS fingerprint card through the real UI (sandbox canned probe)."""

from __future__ import annotations

from typing import Any

from .helpers import click, fill, find, go_to, wait_text, wait_visible


def test_tls_fingerprint_renders(page: Any, seeded: dict[str, Any]) -> None:
    go_to(page, "recon")
    fill(page, "tls-target", "10.10.10.5")
    click(page, "btn-tls-run")
    wait_visible(page, "tls-probe", timeout=60)
    wait_text(page, "tls-status", "TLS port(s)", timeout=60)


def test_tls_inventory_card_runs_and_downloads_digest(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "recon")
    for testid in ("tls-inv-targets", "btn-tls-inv", "btn-tls-inv-digest"):
        assert find(page, testid).is_displayed(), testid

    # Digest is offline over the last result: no saved inventory, no probe.
    click(page, "btn-tls-inv-digest")
    wait_text(page, "tls-inv-body", "run cert inventory first", timeout=60)

    fill(page, "tls-inv-targets", "10.10.10.5,10.10.10.6:8443")
    click(page, "btn-tls-inv")
    wait_visible(page, "tls-inv-entry", timeout=60)
    wait_text(page, "tls-inv-summary", "host(s)", timeout=60)
    wait_text(page, "tls-inv-status", "host(s)", timeout=60)
    wait_text(page, "tls-inv-status", "lead(s)", timeout=60)
    body_text = find(page, "tls-inv-body").text
    assert "no TLS services answered" not in body_text
    assert "cert_sha256" not in body_text

    click(page, "btn-tls-inv-digest")
    wait_visible(page, "tls-inv-digest-done", timeout=60)
    wait_text(page, "tls-inv-digest-done", "h4k-tls-inventory.md", timeout=60)
    wait_text(page, "tls-inv-digest-done", "host(s)", timeout=60)
    wait_text(page, "tls-inv-digest-done", "lead(s)", timeout=60)
