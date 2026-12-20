"""Nmap XML import card through the real UI (sandbox mode)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from selenium.webdriver.common.by import By

from .helpers import click, fill, find, go_to, wait_text, wait_visible

NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -oX - 10.10.10.0/24">
  <host>
    <status state="up"/>
    <address addr="10.10.10.90" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="SuperSecretMarker"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="203.0.113.9" addrtype="ipv4"/>
  </host>
  <host>
    <status state="down"/>
    <address addr="10.10.10.91" addrtype="ipv4"/>
  </host>
</nmaprun>
"""

FILE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -oX - 10.10.10.92">
  <host>
    <status state="up"/>
    <address addr="10.10.10.92" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def _upload(page: Any, testid: str, path: Path) -> None:
    page.find_element(By.CSS_SELECTOR, f'[data-testid="{testid}"]').send_keys(str(path))


def test_nmap_import_paste_readout_and_non_disclosure(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "recon")
    for testid in (
        "nmap-import-xml",
        "nmap-import-file",
        "btn-nmap-import",
        "nmap-import-status",
    ):
        assert find(page, testid).is_displayed(), testid

    fill(page, "nmap-import-xml", NMAP_XML)
    click(page, "btn-nmap-import")
    wait_visible(page, "nmap-import-result", timeout=60)
    wait_text(page, "nmap-import-result", "parsed 3 host(s)", timeout=60)
    wait_text(page, "nmap-import-result", "+1 asset(s)", timeout=60)
    wait_text(page, "nmap-import-result", "+1 service(s)", timeout=60)
    wait_text(page, "nmap-import-result", "1 out-of-scope", timeout=60)
    wait_text(page, "nmap-import-result", "1 down", timeout=60)
    wait_text(page, "nmap-import-status", "1 skipped", timeout=60)
    body = find(page, "nmap-import-body").text
    assert "skipped out-of-scope 203.0.113.9" in body
    assert "skipped down 10.10.10.91" in body
    assert "SuperSecretMarker" not in body
    assert "nmaprun" not in body


def test_nmap_import_file_upload(
    page: Any, seeded: dict[str, Any], tmp_path: Path
) -> None:
    scan = tmp_path / "scan.xml"
    scan.write_text(FILE_XML, encoding="utf-8")
    go_to(page, "recon")
    fill(page, "nmap-import-xml", "")
    _upload(page, "nmap-import-file", scan)
    click(page, "btn-nmap-import")
    wait_visible(page, "nmap-import-result", timeout=60)
    wait_text(page, "nmap-import-result", "parsed 1 host(s)", timeout=60)
    wait_text(page, "nmap-import-result", "+1 asset(s)", timeout=60)
    wait_text(page, "nmap-import-result", "+1 service(s)", timeout=60)


def test_nmap_import_card_guards_missing_and_bad_xml(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "recon")
    fill(page, "nmap-import-xml", "")
    click(page, "btn-nmap-import")
    wait_text(
        page,
        "nmap-import-body",
        "paste nmap XML or choose a file first",
        timeout=60,
    )
    wait_text(page, "nmap-import-status", "missing XML", timeout=60)

    fill(page, "nmap-import-xml", "<oops")
    click(page, "btn-nmap-import")
    wait_text(page, "nmap-import-body", "nmap import failed", timeout=60)
    wait_text(page, "nmap-import-status", "failed", timeout=60)
