"""SMB share enumeration through the real UI (sandbox mode)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from selenium.webdriver.common.by import By

from .helpers import click, fill, go_to, wait_text, wait_visible


def _upload(page: Any, testid: str, path: Path) -> None:
    page.find_element(By.CSS_SELECTOR, f'[data-testid="{testid}"]').send_keys(str(path))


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


def test_smb_delta_and_digest_download(
    page: Any, seeded: dict[str, Any], tmp_path: Path
) -> None:
    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    before.write_text(
        json.dumps(
            {
                "shares": [
                    {"host": "10.10.10.42", "share": "public", "access": "READ ONLY"}
                ]
            }
        ),
        encoding="utf-8",
    )
    after.write_text(
        json.dumps(
            {
                "shares": [
                    {"host": "10.10.10.42", "share": "public", "access": "READ+WRITE"},
                    {"host": "10.10.10.42", "share": "new", "access": "READ"},
                ]
            }
        ),
        encoding="utf-8",
    )
    go_to(page, "recon")
    _upload(page, "smb-delta-before", before)
    _upload(page, "smb-delta-after", after)
    click(page, "btn-smb-delta")
    wait_visible(page, "smb-delta-done", timeout=60)
    wait_text(page, "smb-delta-done", "+1 added", timeout=60)
    wait_text(page, "smb-delta-done", "1 access changed", timeout=60)
    click(page, "btn-smb-delta-digest")
    wait_visible(page, "smb-delta-digest-done", timeout=60)
    wait_text(page, "smb-delta-digest-done", "h4k-shares-delta.md", timeout=60)
    wait_text(page, "smb-delta-digest-done", "+1 added", timeout=60)
