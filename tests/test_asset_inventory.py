"""Read-only asset inventory CSV export (ROADMAP "Next up").

Two layers are pinned here: the pure renderer (row order, service/port shaping,
verified-access and share columns, spreadsheet-formula safety) and the HTTP
route over a real engagement store — no network, clock, model or Metasploit
daemon. Credential material must never reach a cell.
"""

from __future__ import annotations

import csv
import io
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from services.asset_inventory import (
    CSV_COLUMNS,
    asset_inventory_filename,
    render_asset_inventory_csv,
)

REPO = Path(__file__).resolve().parent.parent
WEB = REPO / "h4k" / "web"


def _asset(host: str, **kwargs: Any) -> dict:
    row = {
        "host": host,
        "os": "Linux",
        "vendor": "Debian",
        "technology": ["openssh", "nginx"],
        "first_seen": "2026-12-01T00:00:00+00:00",
        "last_seen": "2026-12-02T00:00:00+00:00",
    }
    row.update(kwargs)
    return row


def _service(host: str, port: int, service: str = "", **kwargs: Any) -> dict:
    row = {"host": host, "port": port, "service": service}
    row.update(kwargs)
    return row


def _cred(host: str, *, verified: bool = True) -> dict:
    return {
        "user": "root",
        "password": "sup3r-secret",
        "service": "ssh",
        "verified": verified,
        "hosts": [{"host": host, "port": 22, "verified": True}] if verified else [],
    }


def _rows(content: str) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(content)))


def test_header_columns_ports_and_classes() -> None:
    out = render_asset_inventory_csv(
        [_asset("10.0.0.5"), _asset("10.0.0.6")],
        services=[
            _service("10.0.0.5", 22, "ssh", version="OpenSSH 8.4"),
            _service("10.0.0.5", 8080, "http"),
            _service("10.0.0.6", 5432, "postgres"),
            _service("10.0.0.6", 9000, "closed", state="closed"),
        ],
    )

    assert out["fmt"] == "csv"
    assert out["count"] == 2
    assert out["columns"] == list(CSV_COLUMNS)
    assert out["content"].splitlines()[0] == ",".join(CSV_COLUMNS)

    rows = {r["host"]: r for r in _rows(out["content"])}
    assert rows["10.0.0.5"]["open_service_count"] == "2"
    assert rows["10.0.0.5"]["open_ports"] == "22/ssh OpenSSH 8.4, 8080/http"
    assert rows["10.0.0.5"]["service_classes"] == "remote-admin, web"
    assert rows["10.0.0.5"]["technology"] == "openssh, nginx"
    assert rows["10.0.0.5"]["verified_access"] == "no"

    # A closed port is not inventory.
    assert rows["10.0.0.6"]["open_service_count"] == "1"
    assert rows["10.0.0.6"]["open_ports"] == "5432/postgres"
    assert rows["10.0.0.6"]["service_classes"] == "database"


def test_verified_and_share_state_is_explicit() -> None:
    out = render_asset_inventory_csv(
        [_asset("10.0.0.5"), _asset("10.0.0.6")],
        credentials=[_cred("10.0.0.6")],
        shares=[
            {"host": "10.0.0.6", "share": "public"},
            {"host": "10.0.0.6", "share": "backup"},
            {"host": "10.0.0.5", "share": "ipc$"},
        ],
    )
    rows = {r["host"]: r for r in _rows(out["content"])}

    assert rows["10.0.0.6"]["verified_access"] == "yes"
    assert rows["10.0.0.6"]["share_count"] == "2"
    assert rows["10.0.0.5"]["verified_access"] == "no"
    assert rows["10.0.0.5"]["share_count"] == "1"
    # Only the verified flag leaves the store — never the user or password.
    assert "sup3r-secret" not in out["content"]
    assert "root" not in out["content"]


def test_verified_hosts_sort_first_then_by_service_count() -> None:
    out = render_asset_inventory_csv(
        [_asset("10.0.0.1"), _asset("10.0.0.2"), _asset("10.0.0.3")],
        services=[
            _service("10.0.0.1", 80, "http"),
            _service("10.0.0.2", 80, "http"),
            _service("10.0.0.2", 443, "https"),
            _service("10.0.0.3", 22, "ssh"),
        ],
        credentials=[_cred("10.0.0.3")],
    )
    assert [r["host"] for r in _rows(out["content"])] == [
        "10.0.0.3",  # verified access
        "10.0.0.2",  # two services
        "10.0.0.1",  # one service
    ]


def test_asset_nested_services_are_used_when_no_service_list_is_given() -> None:
    asset = _asset(
        "10.0.0.5",
        services=[
            {"port": 22, "service": "ssh"},
            {"port": 3306, "service": "mysql"},
        ],
    )
    row = _rows(render_asset_inventory_csv([asset])["content"])[0]
    assert row["open_service_count"] == "2"
    assert row["service_classes"] == "remote-admin, database"


def test_host_with_services_but_no_asset_row_is_kept() -> None:
    out = render_asset_inventory_csv([], services=[_service("10.0.0.9", 22, "ssh")])
    assert out["count"] == 1
    row = _rows(out["content"])[0]
    assert row["host"] == "10.0.0.9"
    assert row["os"] == ""
    assert row["open_ports"] == "22/ssh"


def test_formula_injection_is_neutralised() -> None:
    out = render_asset_inventory_csv(
        [
            _asset(
                "@evil-host",
                vendor='=HYPERLINK("http://x","click")',
                technology=["+cmd|' /C calc'!A0"],
            )
        ]
    )
    row = _rows(out["content"])[0]
    assert row["host"].startswith("'@evil-host")
    assert row["vendor"].startswith("'=HYPERLINK")
    assert row["technology"].startswith("'+cmd")


def test_embedded_newlines_stay_in_one_record() -> None:
    out = render_asset_inventory_csv([_asset("10.0.0.5", os="Linux\nDebian\r\n12")])
    assert len(_rows(out["content"])) == 1
    assert len(out["content"].splitlines()) == 2
    assert "Linux Debian 12" in out["content"]


def test_empty_and_malformed_rows_are_safe() -> None:
    out = render_asset_inventory_csv(None)  # type: ignore[arg-type]
    assert out["count"] == 0
    assert out["content"].splitlines() == [",".join(CSV_COLUMNS)]

    out = render_asset_inventory_csv(
        ["not-a-row", {"no_host": "x"}, _asset("10.0.0.5")]  # type: ignore[list-item]
    )
    assert out["count"] == 1

    # Duplicate asset rows collapse to one host.
    out = render_asset_inventory_csv([_asset("10.0.0.5"), _asset("10.0.0.5")])
    assert out["count"] == 1


def test_non_mapping_services_and_shares_are_ignored() -> None:
    out = render_asset_inventory_csv(
        [_asset("10.0.0.5")],
        services=["bad", _service("10.0.0.5", 22, "ssh")],  # type: ignore[list-item]
        shares=["bad", {"host": "10.0.0.5"}],  # type: ignore[list-item]
    )
    row = _rows(out["content"])[0]
    assert row["open_ports"] == "22/ssh"
    assert row["share_count"] == "1"


def test_filename_is_stable_and_safe() -> None:
    assert asset_inventory_filename("abc123") == "h4k-assets-abc123.csv"
    assert asset_inventory_filename("a/../b") == "h4k-assets-ab.csv"
    assert asset_inventory_filename("") == "h4k-assets-engagement.csv"


# ---- HTTP route -----------------------------------------------------------


def _client(tmp_path: Any, monkeypatch: Any) -> Any:
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "1")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))

    # The router caches its store; isolate it from earlier modules' tmp dirs.
    from routers import engagement as engagement_router

    monkeypatch.setattr(engagement_router, "_store", None)

    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_export_route_returns_the_asset_inventory(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    eng = client.post(
        "/api/engagement", json={"name": "lab", "scope": ["10.0.0.0/24"]}
    ).json()
    report = {
        "hosts": [
            {
                "address": "10.0.0.5",
                "os": "Linux",
                "services": [
                    {"port": 22, "service": "ssh", "version": "OpenSSH 8.4"},
                    {"port": 80, "service": "http"},
                    {"port": 9000, "service": "closed", "state": "closed"},
                ],
            },
            {
                "address": "10.0.0.6",
                "services": [{"port": 5432, "service": "postgres"}],
            },
            # Out of scope: must not appear in the export either.
            {"address": "192.168.99.9", "services": [{"port": 22, "service": "ssh"}]},
        ],
        "fingerprints": [
            {"host": "10.0.0.5", "vendor": "Debian", "technology": ["nginx"]}
        ],
        "credentials": [
            {
                "host": "10.0.0.6",
                "port": 5432,
                "service": "postgres",
                "user": "dbadmin",
                "password": "sup3r-secret",
                "verified": True,
            }
        ],
    }
    assert (
        client.post(f"/api/engagement/{eng['id']}/ingest", json=report).status_code
        == 200
    )

    from routers import engagement as engagement_router

    engagement_router.get_store().record_share(
        eng["id"], "10.0.0.6", {"name": "backup"}
    )

    r = client.get(f"/api/engagement/{eng['id']}/assets/export")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["fmt"] == "csv"
    assert body["filename"] == f"h4k-assets-{eng['id']}.csv"
    assert body["count"] == 2
    assert body["columns"] == list(CSV_COLUMNS)
    assert "sup3r-secret" not in body["content"]
    assert "192.168.99.9" not in body["content"]

    rows = {row["host"]: row for row in _rows(body["content"])}
    assert set(rows) == {"10.0.0.5", "10.0.0.6"}
    assert rows["10.0.0.5"]["open_ports"] == "22/ssh OpenSSH 8.4, 80/http"
    assert rows["10.0.0.5"]["service_classes"] == "remote-admin, web"
    assert rows["10.0.0.5"]["technology"] == "nginx"
    assert rows["10.0.0.5"]["verified_access"] == "no"
    assert rows["10.0.0.6"]["verified_access"] == "yes"
    assert rows["10.0.0.6"]["share_count"] == "1"
    assert body["content"].splitlines()[1].startswith("10.0.0.6,")
    assert "dbadmin" not in body["content"]


def test_export_route_unknown_engagement_is_404(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    assert client.get("/api/engagement/deadbeef/assets/export").status_code == 404


def test_ui_exposes_the_asset_csv_export() -> None:
    html = (WEB / "index.html").read_text(encoding="utf-8")
    js = (WEB / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-assets-csv"' in html
    assert 'data-testid="btn-assets-csv"' in html
    assert (
        "$('btn-assets-csv').addEventListener('click', downloadAssetInventoryCsv)" in js
    )
    assert "/assets/export" in js
