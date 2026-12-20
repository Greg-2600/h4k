"""Docker socket guard snapshot card through the real UI (sandbox mode)."""

from __future__ import annotations

import json
from typing import Any

from .helpers import click, fill, find, go_to, wait_text, wait_visible


def test_docker_guard_card_renders_snapshot_score_and_policy(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "exploit")
    for testid in ("dg-host", "dg-snapshot", "btn-docker-guard", "dg-status"):
        assert find(page, testid).is_displayed(), testid

    fill(page, "dg-host", "10.10.10.5")
    fill(
        page,
        "dg-snapshot",
        json.dumps(
            {
                "sockets": [
                    {
                        "path": "/var/run/docker.sock",
                        "present": True,
                        "is_socket": True,
                        "world_writable": True,
                    }
                ],
                "docker_group_member": True,
                "docker_host": "tcp://deploy:SuperSecret@10.0.0.5:2375",
            }
        ),
    )

    click(page, "btn-docker-guard")
    wait_visible(page, "dg-result", timeout=60)
    wait_text(page, "dg-result", "score", timeout=60)
    wait_text(page, "dg-result", "finding(s)", timeout=60)
    wait_text(page, "dg-result", "severity", timeout=60)
    wait_text(page, "dg-result", "sandbox", timeout=60)
    wait_text(page, "dg-status", "finding(s)", timeout=60)
    wait_text(page, "dg-body", "socket_world_writable", timeout=60)
    wait_text(page, "dg-body", "CWE-732", timeout=60)
    wait_text(page, "dg-body", "Restrict the daemon socket", timeout=60)
    body_text = find(page, "dg-body").text
    assert "SuperSecret" not in body_text
    assert "deploy:" not in body_text


def test_docker_guard_card_guards_bad_snapshot_json(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "exploit")
    fill(page, "dg-snapshot", "not json")
    click(page, "btn-docker-guard")
    wait_text(page, "dg-body", "snapshot must be valid JSON", timeout=60)
    wait_text(page, "dg-status", "invalid snapshot", timeout=60)

    fill(page, "dg-snapshot", "[1, 2]")
    click(page, "btn-docker-guard")
    wait_text(page, "dg-body", "snapshot must be a JSON object", timeout=60)
