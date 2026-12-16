"""Session post-exploit recon card through the real UI (sandbox mode)."""

from __future__ import annotations

import json
from typing import Any

from .helpers import click, fill, find, go_to, wait_text, wait_visible


def test_session_recon_card_runs_and_downloads_digest(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "pivot")
    for testid in (
        "session-recon-host",
        "session-recon-platform",
        "session-recon-sysinfo",
        "session-recon-getuid",
        "session-recon-env",
        "session-recon-network",
        "session-recon-processes",
        "session-recon-persistence",
        "session-recon-loot",
        "btn-session-recon",
        "btn-session-recon-digest",
    ):
        assert find(page, testid).is_displayed(), testid

    fill(page, "session-recon-host", "10.10.10.25")
    fill(
        page,
        "session-recon-sysinfo",
        "Computer : WIN-WEB01\nOS : Windows Server 2019\nArch : x64",
    )
    fill(page, "session-recon-getuid", "Server username: NT AUTHORITY\\SYSTEM")
    fill(page, "session-recon-env", "PATH=C:\\Windows\nAPI_TOKEN=not-supplied")
    fill(page, "session-recon-network", "IPv4 Address : 10.10.10.25")
    fill(page, "session-recon-processes", "MsMpEng.exe 1234 Services")
    fill(page, "session-recon-persistence", "schtasks /query /fo LIST")
    fill(
        page,
        "session-recon-loot",
        json.dumps(
            [
                {
                    "kind": "credential",
                    "user": "svc-backup",
                    "host": "10.10.10.25",
                    "secret_kind": "password",
                    "at": "2024-01-01T10:00:00Z",
                }
            ]
        ),
    )

    click(page, "btn-session-recon")
    wait_visible(page, "session-recon-result", timeout=60)
    wait_text(page, "session-recon-result", "SYSTEM", timeout=60)
    wait_text(page, "session-recon-result", "WIN-WEB01", timeout=60)
    wait_text(page, "session-recon-result", "signal(s)", timeout=60)
    wait_text(page, "session-recon-result", "loot label(s)", timeout=60)
    wait_text(page, "session-recon-result", "sandbox", timeout=60)
    wait_text(page, "session-recon-status", "finding(s)", timeout=60)
    assert "not-supplied" not in find(page, "session-recon-body").text

    click(page, "btn-session-recon-digest")
    wait_visible(page, "session-recon-digest-done", timeout=60)
    wait_text(page, "session-recon-digest-done", "h4k-session-recon.md", timeout=60)
    wait_text(page, "session-recon-digest-done", "signal(s)", timeout=60)


def test_session_recon_card_rejects_bad_loot_json(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "pivot")
    fill(page, "session-recon-getuid", "uid=0(root)")
    fill(page, "session-recon-loot", "not json")
    click(page, "btn-session-recon")
    wait_text(page, "session-recon-body", "loot labels must be valid JSON", timeout=60)
