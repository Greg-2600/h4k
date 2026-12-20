"""Roadmap next-up: offline ``nmap -oX`` import into the engagement graph.

All tests are offline — the XML fixture is a string, the store is a temp
SQLite file, and no nmap process, socket or clock is involved.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.engagement import EngagementStore
from services.nmap_import import (
    NmapImportError,
    import_nmap_xml,
    parse_nmap_xml,
)

NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -sV -oX - 10.0.0.0/24" version="7.94">
  <host starttime="1" endtime="2">
    <status state="up" reason="arp-response"/>
    <address addr="" addrtype="ipv4"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <address addr="aa:bb:cc:dd:ee:ff" addrtype="mac" vendor="Acme Corp"/>
    <hostnames><hostname name="web.lab" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="9.6"
                 extrainfo="Ubuntu Linux" method="probed"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="closed" reason="reset"/>
        <service name="http" method="table"/>
      </port>
      <port protocol="tcp" portid="not-a-port">
        <state state="open"/>
      </port>
      <port protocol="tcp" portid="3306">
        <state state="closed"/>
      </port>
      <port protocol="udp" portid="8080">
        <service name="http-alt"/>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 6.5 - 6.8" accuracy="98"/>
      <osclass osfamily="Linux"/>
    </os>
  </host>
  <host starttime="1" endtime="2">
    <status state="up" reason="echo-reply"/>
    <address addr="2001:db8::10" addrtype="ipv6"/>
    <address addr="00:11:22:33:44:55" addrtype="mac"/>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx"/>
      </port>
    </ports>
    <os><osclass osfamily="Linux"/></os>
  </host>
  <host starttime="1" endtime="2">
    <status state="down" reason="no-response"/>
    <address addr="10.0.0.7" addrtype="ipv4"/>
  </host>
  <host starttime="1" endtime="2">
    <status state="up"/>
    <address addr="8.8.8.8" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https"/>
      </port>
    </ports>
  </host>
  <host starttime="1" endtime="2">
    <status state="up"/>
    <address addr="aa:bb:cc:dd:ee:01" addrtype="mac"/>
  </host>
</nmaprun>
"""


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------


def test_parse_nmap_xml_handles_ipv4_details() -> None:
    hosts = parse_nmap_xml(NMAP_XML)
    # the mac-only host has no IP and is dropped; the down host is kept here
    assert [h["ip"] for h in hosts] == [
        "10.0.0.5",
        "2001:db8::10",
        "10.0.0.7",
        "8.8.8.8",
    ]

    web = hosts[0]
    assert web["mac"] == "aa:bb:cc:dd:ee:ff"
    assert web["vendor"] == "Acme Corp"
    assert web["hostname"] == "web.lab"
    assert web["os"] == "Linux 6.5 - 6.8"
    assert web["status"] == "up"

    by_port = {svc["port"]: svc for svc in web["services"]}
    assert by_port[22] == {
        "port": 22,
        "proto": "tcp",
        "state": "open",
        "service": "ssh",
        "version": "OpenSSH 9.6 Ubuntu Linux",
    }
    assert by_port[80]["state"] == "closed"
    # a port with no <service> element yields no version at all
    assert by_port[3306]["service"] is None
    assert by_port[3306]["version"] is None
    # a non-numeric port id is ignored, and a missing state stays unknown
    assert 8080 in by_port
    assert by_port[8080]["state"] == "unknown"
    assert by_port[8080]["service"] == "http-alt"
    assert "not-a-port" not in by_port


def test_parse_nmap_xml_ipv6_and_os_fallback() -> None:
    hosts = parse_nmap_xml(NMAP_XML)
    v6 = hosts[1]
    assert v6["ip"] == "2001:db8::10"
    assert v6["mac"] == "00:11:22:33:44:55"
    assert v6["vendor"] is None
    assert v6["hostname"] is None
    assert v6["os"] == "Linux"
    assert v6["services"] == [
        {
            "port": 443,
            "proto": "tcp",
            "state": "open",
            "service": "https",
            "version": "nginx",
        }
    ]


@pytest.mark.parametrize(
    "xml_text",
    [
        "",
        "   ",
        "<notnmap/>",
        "<nmaprun><host></nmaprun>",
    ],
)
def test_parse_nmap_xml_rejects_unusable_input(xml_text: str) -> None:
    with pytest.raises(NmapImportError):
        parse_nmap_xml(xml_text)


def test_parse_nmap_xml_rejects_entity_declarations() -> None:
    entity = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE nmaprun [<!ENTITY x "boom">]>'
        '<nmaprun><host><address addr="&x;" addrtype="ipv4"/></host></nmaprun>'
    )
    with pytest.raises(NmapImportError, match="entities"):
        parse_nmap_xml(entity)


def test_parse_nmap_xml_size_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    import services.nmap_import as mod

    monkeypatch.setattr(mod, "MAX_XML_BYTES", 10)
    with pytest.raises(NmapImportError, match="limit"):
        parse_nmap_xml(NMAP_XML)


def test_parse_nmap_xml_host_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    import services.nmap_import as mod

    monkeypatch.setattr(mod, "MAX_HOSTS", 1)
    with pytest.raises(NmapImportError, match="host limit"):
        parse_nmap_xml(NMAP_XML)


# ---------------------------------------------------------------------------
# store import
# ---------------------------------------------------------------------------


def _store(tmp_path) -> EngagementStore:
    return EngagementStore(tmp_path / "engagements.db")


def test_import_scopes_skips_down_and_is_idempotent(tmp_path) -> None:
    store = _store(tmp_path)
    eng = store.create_engagement("lab", ["10.0.0.0/24", "2001:db8::/32"])

    first = import_nmap_xml(store, eng["id"], NMAP_XML)
    assert first["parsed_hosts"] == 4
    assert first["added"] == {"assets": 2, "services": 2}
    assert first["skipped_out_of_scope"] == ["8.8.8.8"]
    assert first["skipped_down"] == ["10.0.0.7"]

    assets = {a["host"]: a for a in store.assets(eng["id"])}
    assert set(assets) == {"10.0.0.5", "2001:db8::10"}
    assert assets["10.0.0.5"]["os"] == "Linux 6.5 - 6.8"
    assert assets["10.0.0.5"]["vendor"] == "Acme Corp"
    # only open ports are stored; closed/unknown ones are ignored
    assert [(s["port"], s["service"]) for s in assets["10.0.0.5"]["services"]] == [
        (22, "ssh")
    ]

    second = import_nmap_xml(store, eng["id"], NMAP_XML)
    assert second["added"] == {"assets": 0, "services": 0}


def test_import_unknown_engagement_raises(tmp_path) -> None:
    store = _store(tmp_path)
    with pytest.raises(ValueError, match="unknown engagement"):
        import_nmap_xml(store, "deadbeef", NMAP_XML)


# ---------------------------------------------------------------------------
# HTTP API
# ---------------------------------------------------------------------------


class FakeMsf:
    @property
    def client(self):
        return self

    @property
    def core(self):
        class _Core:
            @property
            def version(self):
                return {"version": "6.5.0"}

        return _Core()

    def hosts(self, *a, **k):
        return []

    def services(self, *a, **k):
        return []

    def vulns(self, *a, **k):
        return []

    def jobs(self, *a, **k):
        return {}

    def sessions(self, *a, **k):
        return {}

    def current_workspace(self, *a, **k):
        return "default"

    def execute(self, *a, **k):
        return {}


@pytest.fixture()
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    import app_state
    import main as main_module
    from routers import engagement as engagement_router

    engagement_router._store = None
    app_state.msf_client = FakeMsf()

    @asynccontextmanager
    async def _noop(_app: Any):
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def _engagement(client) -> dict[str, Any]:
    r = client.post(
        "/api/engagement",
        json={"name": "lab", "scope": ["10.0.0.0/24", "2001:db8::/32"]},
    )
    assert r.status_code == 200, r.text
    return r.json()


def test_api_paste_import(client) -> None:
    eng = _engagement(client)
    r = client.post(f"/api/engagement/{eng['id']}/nmap/import", json={"xml": NMAP_XML})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["added"] == {"assets": 2, "services": 2}
    assert body["skipped_out_of_scope"] == ["8.8.8.8"]

    assets = client.get(f"/api/engagement/{eng['id']}/assets").json()["assets"]
    assert {a["host"] for a in assets} == {"10.0.0.5", "2001:db8::10"}


def test_api_paste_import_rejects_bad_xml(client) -> None:
    eng = _engagement(client)
    r = client.post(f"/api/engagement/{eng['id']}/nmap/import", json={"xml": "<oops"})
    assert r.status_code == 400
    assert "nmap XML" in r.json()["detail"]


def test_api_paste_import_unknown_engagement_is_404(client) -> None:
    r = client.post("/api/engagement/deadbeef/nmap/import", json={"xml": NMAP_XML})
    assert r.status_code == 404


def test_api_upload_import(client) -> None:
    eng = _engagement(client)
    r = client.post(
        f"/api/engagement/{eng['id']}/nmap/import/upload",
        files={"file": ("scan.xml", NMAP_XML.encode(), "application/xml")},
    )
    assert r.status_code == 200, r.text
    assert r.json()["added"] == {"assets": 2, "services": 2}


def test_api_upload_rejects_non_utf8(client) -> None:
    eng = _engagement(client)
    r = client.post(
        f"/api/engagement/{eng['id']}/nmap/import/upload",
        files={"file": ("scan.xml", b"\xff\xfe\x00", "application/xml")},
    )
    assert r.status_code == 400
    assert "UTF-8" in r.json()["detail"]


def test_api_upload_size_limit(client, monkeypatch: pytest.MonkeyPatch) -> None:
    import routers.engagement as engagement_router

    monkeypatch.setattr(engagement_router, "MAX_XML_BYTES", 4)
    eng = _engagement(client)
    r = client.post(
        f"/api/engagement/{eng['id']}/nmap/import/upload",
        files={"file": ("scan.xml", b"<nmaprun/>", "application/xml")},
    )
    assert r.status_code == 400
    assert "too large" in r.json()["detail"]


def test_ui_exposes_the_nmap_import_card() -> None:
    from pathlib import Path

    web = Path(__file__).resolve().parents[1] / "h4k" / "web"
    html = (web / "index.html").read_text(encoding="utf-8")
    js = (web / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-nmap-import"' in html
    assert 'data-testid="btn-nmap-import"' in html
    for ident in (
        "nmap-import-xml",
        "nmap-import-file",
        "nmap-import-status",
        "nmap-import-body",
    ):
        assert f'id="{ident}"' in html
        assert f'data-testid="{ident}"' in html
    assert "raw xml is never rendered" in html.lower()
    assert "$('btn-nmap-import').addEventListener('click', importNmapXml)" in js
    assert "/nmap/import/upload" in js
    assert "/nmap/import" in js
    assert "new Blob(" in js
    assert "multipart/form-data; boundary=" in js
    assert 'data-testid="nmap-import-result"' in js
    assert 'data-testid="nmap-import-row"' in js
    assert "paste nmap XML or choose a file first" in js
    assert 'data-cmd="nmapimport"' in html
    # Readout renders counts plus skipped host addresses only — never raw XML,
    # service product/version strings, scripts or other supplied fields.
    render_js = js.split("function renderNmapImport")[1].split(
        "async function postNmapXmlUpload"
    )[0]
    for forbidden in (
        "xml",
        "product",
        "version",
        "extrainfo",
        "hostname",
        "vendor",
        "mac",
        "script",
    ):
        assert forbidden not in render_js
