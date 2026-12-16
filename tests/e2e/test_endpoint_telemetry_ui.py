"""Endpoint telemetry UI card through the real UI (sandbox mode)."""

from __future__ import annotations

from typing import Any

from .helpers import click, fill, find, go_to, wait_text, wait_visible


def test_endpoint_telemetry_card_runs_and_downloads_digest(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "recon")
    for testid in (
        "endpoint-telemetry-host",
        "endpoint-telemetry-stale-days",
        "endpoint-telemetry-sysmon-xml",
        "endpoint-telemetry-sysmon-events",
        "endpoint-telemetry-velociraptor",
        "endpoint-telemetry-osquery",
        "endpoint-telemetry-wazuh",
        "btn-endpoint-telemetry",
        "btn-endpoint-telemetry-digest",
    ):
        assert find(page, testid).is_displayed(), testid

    fill(page, "endpoint-telemetry-host", "10.10.10.25")
    fill(
        page,
        "endpoint-telemetry-sysmon-xml",
        "<Sysmon><EventFiltering><ProcessCreate onmatch='include'/></EventFiltering></Sysmon>",
    )
    fill(
        page,
        "endpoint-telemetry-sysmon-events",
        '[{"event_id": 1, "onmatch": "include"}]',
    )
    fill(
        page,
        "endpoint-telemetry-velociraptor",
        "Windows.System.Pslist, Windows.NTFS.MFT",
    )
    fill(
        page,
        "endpoint-telemetry-osquery",
        '[{"hostname": "WS02", "version": "4.9.0", "last_seen_days": 30}]',
    )
    fill(
        page,
        "endpoint-telemetry-wazuh",
        '[{"name": "DC01", "status": "disconnected", "version": "4.7.3"}]',
    )

    click(page, "btn-endpoint-telemetry")
    wait_visible(page, "endpoint-telemetry-result", timeout=60)
    wait_text(page, "endpoint-telemetry-result", "risk", timeout=60)
    wait_text(page, "endpoint-telemetry-result", "finding(s)", timeout=60)
    wait_text(page, "endpoint-telemetry-result", "sandbox", timeout=60)
    wait_text(page, "endpoint-telemetry-result", "coverage gap", timeout=60)
    wait_text(page, "endpoint-telemetry-status", "finding(s)", timeout=60)
    assert "ProcessCreate" not in find(page, "endpoint-telemetry-body").text

    click(page, "btn-endpoint-telemetry-digest")
    wait_visible(page, "endpoint-telemetry-digest-done", timeout=60)
    wait_text(
        page,
        "endpoint-telemetry-digest-done",
        "h4k-endpoint-telemetry.md",
        timeout=60,
    )
    wait_text(page, "endpoint-telemetry-digest-done", "finding(s)", timeout=60)
    wait_text(page, "endpoint-telemetry-digest-done", "risk", timeout=60)


def test_endpoint_telemetry_card_guards_bad_json_and_empty_payload(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "recon")
    fill(page, "endpoint-telemetry-osquery", "not json")
    click(page, "btn-endpoint-telemetry")
    wait_text(
        page,
        "endpoint-telemetry-body",
        "osquery rows must be valid JSON",
        timeout=60,
    )

    fill(page, "endpoint-telemetry-osquery", "")
    click(page, "btn-endpoint-telemetry-digest")
    wait_text(
        page,
        "endpoint-telemetry-body",
        "paste at least one endpoint telemetry section",
        timeout=60,
    )
