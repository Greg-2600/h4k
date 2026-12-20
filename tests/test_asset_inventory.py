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
    INVENTORY_DIGEST_FILENAME,
    asset_inventory_filename,
    build_inventory_digest,
    render_asset_inventory_csv,
    render_inventory_digest,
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


# ---- offline Markdown digest ----------------------------------------------


def test_inventory_digest_from_csv_export_envelope() -> None:
    out = render_asset_inventory_csv(
        [_asset("10.0.0.5"), _asset("10.0.0.6")],
        services=[
            _service("10.0.0.5", 22, "ssh", version="OpenSSH 8.4"),
            _service("10.0.0.5", 80, "http"),
            _service("10.0.0.6", 5432, "postgres"),
        ],
        credentials=[_cred("10.0.0.6")],
        shares=[
            {"host": "10.0.0.6", "share": "backup"},
            {"host": "10.0.0.6", "share": "public"},
            {"host": "10.0.0.5", "share": "ipc$"},
        ],
    )

    report = build_inventory_digest(out, label="acme lab")

    assert report["label"] == "acme lab"
    assert report["count"] == 2
    assert report["verified"] == 1
    assert report["with_services"] == 2
    assert report["open_services"] == 3
    assert report["shared_hosts"] == 2
    assert report["share_count"] == 3
    assert report["read_only"] is True
    assert report["truncated"] is False
    # Same ordering contract as the CSV: verified hosts first.
    assert [row["host"] for row in report["rows"]] == ["10.0.0.6", "10.0.0.5"]

    markdown = render_inventory_digest(report)
    assert markdown.startswith("# Asset inventory digest — acme lab\n")
    assert "| Host | OS | Open services/ports | Service classes |" in markdown
    assert "10.0.0.6" in markdown
    assert "5432/postgres" in markdown
    assert "sup3r-secret" not in markdown
    assert "root" not in markdown
    assert "Read-only digest of a read-only asset inventory" in markdown
    assert render_inventory_digest(report) == markdown


def test_inventory_digest_accepts_rows_drops_stray_fields_and_sorts() -> None:
    rows = [
        {
            "host": "10.0.0.1",
            "os": "Linux",
            "technology": ["openssh", "nginx"],
            "open_service_count": 1,
            "open_ports": "22/ssh",
            "service_classes": "remote-admin",
            "verified_access": "no",
            "share_count": 0,
            "password": "sup3r-secret",
            "user": "root",
        },
        {
            "host": "10.0.0.2",
            "os": "Windows",
            "open_service_count": 2,
            "open_ports": "445/smb, 3389/rdp",
            "service_classes": "remote-admin",
            "verified_access": "yes",
            "share_count": 2,
        },
        {
            "host": "10.0.0.3",
            "open_service_count": 2,
            "open_ports": "80/http, 443/https",
            "service_classes": "web",
            "verified_access": "no",
        },
    ]

    report = build_inventory_digest(rows)

    assert [row["host"] for row in report["rows"]] == [
        "10.0.0.2",
        "10.0.0.3",
        "10.0.0.1",
    ]
    assert report["rows"][0]["verified_access"] is True
    assert report["rows"][2]["technology"] == "openssh, nginx"
    assert "password" not in report["rows"][0]
    assert "user" not in report["rows"][0]
    markdown = render_inventory_digest(report)
    assert "sup3r-secret" not in markdown
    assert "root" not in markdown
    assert "yes" in markdown
    assert report["verified"] == 1
    assert report["open_services"] == 5


def test_inventory_digest_escapes_cells_caps_rows_and_reports_errors() -> None:
    rows = [
        {
            "host": f"10.0.0.{index}",
            "os": "Linux",
            "open_service_count": 1,
            "open_ports": "80/http",
        }
        for index in range(0, 45)
    ]
    rows[0].update(
        {
            "host": "10.0.0.0|bad`host",
            "os": "Line1\nLine2",
            "open_ports": "80/http | `weird` " + "x" * 300,
        }
    )
    report = build_inventory_digest(rows)
    assert report["count"] == 45
    assert report["returned"] == 40
    assert report["truncated"] is True

    markdown = render_inventory_digest(report)
    assert "5 more row(s) omitted" in markdown
    assert "10.0.0.0\\|bad'host" in markdown
    assert "Line1 Line2" in markdown
    assert "Line1\nLine2" not in markdown

    noisy = [
        {"host": "10.0.0.1"},
        {"host": "10.0.0.1"},
        {"os": "Linux"},
        "not-an-object",
    ] + [{"os": "Linux"} for _ in range(25)]
    noisy_report = build_inventory_digest(noisy)
    assert noisy_report["count"] == 1
    assert noisy_report["duplicates"]["entries"] == 1
    assert noisy_report["duplicates"]["hosts"] == ["10.0.0.1"]
    assert noisy_report["skipped_rows"] == 27
    assert noisy_report["errors_truncated"] is True
    assert len(noisy_report["errors"]) == 20
    noisy_md = render_inventory_digest(noisy_report)
    assert "## Skipped rows (27)" in noisy_md
    assert "more omitted" in noisy_md
    assert "not-an-object" not in noisy_md


def test_inventory_digest_extra_csv_cells_are_reported_not_fatal() -> None:
    report = build_inventory_digest("host,os\n10.0.0.5,Linux,extra\n10.0.0.6,Debian\n")
    assert report["count"] == 1
    assert report["skipped_rows"] == 1
    assert report["errors"] == ["rows[0]: more cells than the header"]
    assert report["rows"][0]["host"] == "10.0.0.6"


def test_inventory_digest_empty_and_bad_inputs() -> None:
    empty = build_inventory_digest(None)
    assert empty["count"] == 0
    assert empty["rows"] == []
    assert "No hosts recorded." in render_inventory_digest(empty)
    assert build_inventory_digest("")["count"] == 0

    for bad in (
        {"rows": []},
        123,
        {"content": 123},
        "a,b\n1,2\n",
    ):
        try:
            build_inventory_digest(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected ValueError for {bad!r}")

    try:
        build_inventory_digest(" " * (2 * 1024 * 1024 + 1))
    except ValueError as exc:
        assert "exceeds" in str(exc)
    else:
        raise AssertionError("expected byte cap")
    try:
        build_inventory_digest([{"host": "x"}] * 5001)
    except ValueError as exc:
        assert "exceeds 5000 rows" in str(exc)
    else:
        raise AssertionError("expected row cap")
    try:
        build_inventory_digest("host\n" + "10.0.0.5\n" * 5001)
    except ValueError as exc:
        assert "exceeds 5000 rows" in str(exc)
    else:
        raise AssertionError("expected CSV row cap")


def test_inventory_digest_route_is_offline_and_validates(tmp_path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    out = render_asset_inventory_csv(
        [_asset("10.0.0.5"), _asset("10.0.0.6")],
        services=[
            _service("10.0.0.5", 22, "ssh"),
            _service("10.0.0.6", 5432, "postgres"),
        ],
        credentials=[_cred("10.0.0.6")],
        shares=[{"host": "10.0.0.6", "share": "backup"}],
    )

    response = client.post(
        "/api/assets/digest", json={"inventory": out, "label": "acme"}
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["fmt"] == "md"
    assert body["filename"] == INVENTORY_DIGEST_FILENAME
    assert body["label"] == "acme"
    assert body["count"] == 2
    assert body["verified"] == 1
    assert body["open_services"] == 2
    assert body["share_count"] == 1
    assert body["returned"] == 2
    assert body["truncated"] is False
    assert body["read_only"] is True
    assert body["markdown"].startswith("# Asset inventory digest — acme")
    assert "sup3r-secret" not in body["markdown"]
    assert "root" not in body["markdown"]

    raw = client.post("/api/assets/digest", json={"inventory": out["content"]})
    assert raw.status_code == 200
    assert raw.json()["count"] == 2

    rows = client.post(
        "/api/assets/digest",
        json={"inventory": [{"host": "10.0.0.9", "open_service_count": 1}]},
    )
    assert rows.status_code == 200
    assert rows.json()["count"] == 1

    none = client.post("/api/assets/digest", json={"inventory": None})
    assert none.status_code == 200
    assert none.json()["count"] == 0
    assert "No hosts recorded." in none.json()["markdown"]

    assert (
        client.post("/api/assets/digest", json={"inventory": {"rows": []}}).status_code
        == 400
    )
    assert client.post("/api/assets/digest", json={"inventory": 123}).status_code == 422
