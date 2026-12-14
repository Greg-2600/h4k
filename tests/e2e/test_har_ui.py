"""HAR import card through the real UI (offline parse, secrets redacted)."""

from __future__ import annotations

import json
from typing import Any

from .helpers import click, fill, go_to, wait_text, wait_visible


def test_har_import_redacts_and_shows_seeds(page: Any, seeded: dict[str, Any]) -> None:
    go_to(page, "exploit")
    har = json.dumps(
        {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://example.test/api?token=supersecret",
                            "headers": [{"name": "Cookie", "value": "sid=supersecret"}],
                        }
                    }
                ],
            }
        }
    )
    fill(page, "har-paste", har)
    click(page, "btn-har-import")
    wait_text(page, "har-status", "seed(s)", timeout=60)
    wait_visible(page, "har-body", timeout=60)
    wait_text(page, "har-body", "https://example.test/api?token=[REDACTED]", timeout=60)
    assert "supersecret" not in (page.find_element("id", "har-body").text)
