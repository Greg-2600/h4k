"""SMB share enumeration through the real UI (sandbox mode)."""

from __future__ import annotations

from typing import Any

from .helpers import click, fill, go_to, wait_text, wait_visible


def test_smb_enum_renders_shares(page: Any, seeded: dict[str, Any]) -> None:
    go_to(page, "recon")
    fill(page, "smb-target", "10.10.10.42")
    click(page, "btn-smb-enum")
    wait_visible(page, "smb-shares", timeout=60)
    wait_text(page, "smb-shares", "3 share(s)", timeout=60)
    wait_text(page, "smb-status", "3 share(s)", timeout=60)


def test_smb_ledger_digest_download(page: Any, seeded: dict[str, Any]) -> None:
    go_to(page, "recon")
    fill(page, "smb-target", "10.10.10.42")
    click(page, "btn-smb-enum")
    wait_text(page, "smb-shares", "3 share(s)", timeout=60)
    click(page, "btn-shares-digest")
    wait_visible(page, "smb-digest-done", timeout=60)
    wait_text(page, "smb-digest-done", "h4k-shares-", timeout=60)
    wait_text(page, "smb-digest-done", "3 share(s) across 1 host(s)", timeout=60)
