"""Backlog #20: TLS cert inventory (expiry/weak/self-signed)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest
from services.cert_inventory import (
    INVENTORY_DIGEST_FILENAME,
    MAX_DIGEST_ROWS,
    build_inventory_digest,
    cert_leads,
    days_until,
    inventory,
    render_inventory_digest,
    sandbox_inventory,
)


def _probe(**kw: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "host": "10.0.0.5",
        "port": 443,
        "version": "TLSv1.2",
        "cipher": "ECDHE-RSA-AES128-GCM-SHA256",
        "cert_sha256": "ab" * 32,
        "cert": {
            "subject": {"CN": "x"},
            "issuer": {"CN": "y"},
            "self_signed": False,
            "not_after": "",
        },
        "ok": True,
    }
    base.update(kw)
    return base


def test_days_until() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    assert days_until("Jan 11 00:00:00 2026 GMT", now) == 10
    assert days_until("Dec 22 00:00:00 2025 GMT", now) == -10
    assert days_until("garbage", now) is None


def test_cert_leads_expiry_and_weak() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    assert any(
        ld["level"] == "high"
        for ld in cert_leads(
            _probe(
                cert={
                    "subject": {"CN": "x"},
                    "issuer": {"CN": "y"},
                    "self_signed": False,
                    "not_after": "Dec 22 00:00:00 2025 GMT",
                }
            ),
            now,
        )
    )
    soon = cert_leads(
        _probe(
            cert={
                "subject": {"CN": "x"},
                "issuer": {"CN": "y"},
                "self_signed": False,
                "not_after": "Jan 11 00:00:00 2026 GMT",
            }
        ),
        now,
    )
    assert any("expires in 10" in ld["lead"] for ld in soon)
    assert any(
        "self-signed" in ld["lead"]
        for ld in cert_leads(
            _probe(
                cert={
                    "subject": {"CN": "x"},
                    "issuer": {"CN": "x"},
                    "self_signed": True,
                    "not_after": "",
                }
            ),
            now,
        )
    )
    assert cert_leads(_probe(version="TLSv1")) != []
    assert cert_leads({"ok": False}) == []


def test_inventory_parses_host_port(monkeypatch: Any) -> None:
    seen: list[tuple[str, int]] = []

    def fake_probe(host: str, port: int, timeout: float = 10.0) -> dict[str, Any]:
        seen.append((host, port))
        return _probe(host=host, port=port)

    monkeypatch.setattr("services.tls_fingerprint.probe_host", fake_probe)
    out = inventory(["a:8443", "b", "bad:port", ""])
    assert seen == [("a", 8443), ("b", 443), ("bad", 443)]
    assert out["count"] == 3


def test_sandbox_inventory() -> None:
    out = sandbox_inventory(["10.0.0.5", "10.0.0.9:8443"])
    assert out["count"] == 2 and out["sandbox"] is True


def test_inventory_digest_renders_whitelisted_rows_and_leads() -> None:
    result = {
        "targets": ["10.0.0.5", "10.0.0.9"],
        "entries": [
            {
                "host": "10.0.0.9",
                "port": 8443,
                "ok": False,
                "error": "connection refused",
                "leads": [],
                "token": "secret-token-value",
            },
            {
                "host": "10.0.0.5",
                "port": 443,
                "ok": True,
                "version": "TLSv1.2",
                "cipher": "ECDHE-RSA-AES128-GCM-SHA256",
                "cipher_bits": 128,
                "cert": {
                    "subject": {"CN": "web01"},
                    "issuer": {"CN": "Corp | CA"},
                    "self_signed": False,
                    "not_after": "Jan 11 00:00:00 2026 GMT",
                },
                "fingerprint": "fp-abc",
                "leads": [
                    {"level": "high", "lead": "certificate expired"},
                    {"level": "medium", "lead": "weak protocol TLSv1.1"},
                    {"level": "custom", "lead": "odd level normalized"},
                ],
                "password": "should-never-leak",
            },
            {
                "host": "10.0.0.2",
                "port": 443,
                "ok": True,
                "version": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "cipher_bits": 256,
                "cert": {
                    "subject": {"CN": "self.lab"},
                    "issuer": {"CN": "self.lab"},
                    "self_signed": True,
                    "not_after": "",
                },
                "fingerprint": "fp-self",
                "leads": [{"level": "low", "lead": "self-signed certificate"}],
            },
        ],
    }
    report = build_inventory_digest(result, label="acme")
    assert report["label"] == "acme"
    assert report["count"] == 3
    assert report["hosts"] == 3
    assert report["ok"] == 2
    assert report["failed"] == 1
    assert report["lead_count"] == 4
    assert report["lead_levels"] == {"high": 1, "medium": 1, "low": 1, "info": 1}
    assert report["self_signed"] == 1
    assert report["returned"] == 3
    assert report["truncated"] is False
    assert report["read_only"] is True
    assert [row["host"] for row in report["rows"]] == [
        "10.0.0.2",
        "10.0.0.5",
        "10.0.0.9",
    ]
    assert "should-never-leak" not in str(report)
    assert "secret-token-value" not in str(report)
    assert "password" not in str(report)

    markdown = render_inventory_digest(report)
    assert markdown == render_inventory_digest(report)
    assert markdown.startswith("# TLS certificate inventory digest — acme\n")
    assert "- Label: `acme`" in markdown
    assert "- Hosts: 3" in markdown
    assert "- Entries: 3 (2 ok, 1 failed)" in markdown
    assert "- Leads: 4" in markdown
    assert "- Self-signed: 1" in markdown
    assert (
        "| 10.0.0.5 | 443 | ok | TLSv1.2 | ECDHE-RSA-AES128-GCM-SHA256 | 128 "
        "| web01 | Corp \\| CA | no | Jan 11 00:00:00 2026 GMT | fp-abc "
        "| high: certificate expired; medium: weak protocol TLSv1.1; "
        "info: odd level normalized |"
    ) in markdown
    assert "| 10.0.0.9 | 8443 | failed |" in markdown
    assert "| connection refused |" in markdown
    assert "should-never-leak" not in markdown
    assert "secret-token-value" not in markdown
    assert "no live handshake, store write, credential material or clock" in markdown


def test_inventory_digest_accepts_all_input_shapes() -> None:
    entries = [
        {
            "host": "10.0.0.5",
            "port": 443,
            "ok": True,
            "fingerprint": "fp",
            "leads": [],
        }
    ]
    for value in (
        entries,
        {"entries": entries},
        json.dumps({"entries": entries}),
        {"content": json.dumps(entries)},
        {"content": {"entries": entries}},
    ):
        report = build_inventory_digest(value)
        assert report["count"] == 1
        assert report["ok"] == 1
    empty = build_inventory_digest(None)
    assert empty["count"] == 0
    markdown = render_inventory_digest(empty)
    assert "No inventory entries recorded." in markdown
    assert build_inventory_digest("")["count"] == 0


def test_inventory_digest_reports_malformed_and_caps_rows() -> None:
    rows: list[Any] = [{"host": ""}, "not-an-object", {}]
    rows += [
        {"host": f"10.0.1.{i}", "port": 443, "ok": True, "leads": []}
        for i in range(MAX_DIGEST_ROWS + 5)
    ]
    report = build_inventory_digest(rows)
    assert report["skipped_rows"] == 3
    assert report["errors_truncated"] is False
    assert report["count"] == MAX_DIGEST_ROWS + 5
    assert report["returned"] == MAX_DIGEST_ROWS
    assert report["truncated"] is True
    markdown = render_inventory_digest(report)
    assert "## Skipped rows (3)" in markdown
    assert "| … | 5 more row(s) omitted |" in markdown

    too_many_errors = [f"bad-{i}" for i in range(25)]
    noisy = build_inventory_digest(too_many_errors)
    assert noisy["skipped_rows"] == 25
    assert noisy["errors_truncated"] is True
    assert "more omitted" in render_inventory_digest(noisy)


def test_inventory_digest_rejects_bad_input() -> None:
    with pytest.raises(ValueError, match="not valid JSON"):
        build_inventory_digest("{not json")
    with pytest.raises(ValueError, match="inventory result"):
        build_inventory_digest(123)
    with pytest.raises(ValueError, match="inventory result"):
        build_inventory_digest({"rows": []})
    with pytest.raises(ValueError, match="entries must be a list"):
        build_inventory_digest({"entries": "bad"})
    with pytest.raises(ValueError, match="exceeds"):
        build_inventory_digest(" " * (2 * 1024 * 1024 + 1))
    with pytest.raises(ValueError, match="exceeds 5000 entries"):
        build_inventory_digest([{"host": "x"}] * 5001)


def test_inventory_router(tmp_path: Any, monkeypatch: Any) -> None:
    from contextlib import asynccontextmanager

    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "1")
    import main as main_module
    from routers import engagement as eng_router
    from services.engagement import EngagementStore

    store = EngagementStore(tmp_path / "inv.db")
    monkeypatch.setattr(eng_router, "get_store", lambda: store)

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    c = TestClient(main_module.app)
    r = c.post("/api/tls/inventory", json={"targets": ["10.0.0.5"]})
    assert r.status_code == 200, r.text
    inventory_body = r.json()
    assert inventory_body["count"] == 1
    digest = c.post(
        "/api/tls/inventory/digest",
        json={"inventory": inventory_body, "label": "acme"},
    )
    assert digest.status_code == 200, digest.text
    dbody = digest.json()
    assert dbody["fmt"] == "md"
    assert dbody["filename"] == INVENTORY_DIGEST_FILENAME
    assert dbody["label"] == "acme"
    assert dbody["count"] == 1 and dbody["ok"] == 1
    assert dbody["failed"] == 0 and dbody["lead_count"] == 0
    assert dbody["read_only"] is True
    assert dbody["truncated"] is False
    assert "# TLS certificate inventory digest — acme" in dbody["markdown"]
    assert (
        c.post("/api/tls/inventory/digest", json={"inventory": "{not json"}).status_code
        == 400
    )
    assert (
        c.post("/api/tls/inventory/digest", json={"inventory": 123}).status_code == 422
    )
    eid = c.post(
        "/api/engagement", json={"name": "acme", "scope": ["10.10.10.0/24"]}
    ).json()["id"]
    r = c.post(
        "/api/tls/inventory", json={"targets": ["10.0.0.5"], "engagement_id": eid}
    )
    assert r.status_code == 200
    # canned sandbox probes carry no leads: nothing to ledger
    assert r.json()["skipped_out_of_scope"] == []
    assert (
        c.post(
            "/api/tls/inventory", json={"targets": [], "engagement_id": "nope"}
        ).status_code
        == 404
    )


def test_inventory_ledger_scope(tmp_path: Any, monkeypatch: Any) -> None:
    from contextlib import asynccontextmanager

    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "0")

    def fake_probe(host: str, port: int, timeout: float = 10.0) -> dict[str, Any]:
        return {
            "host": host,
            "port": port,
            "version": "TLSv1.2",
            "cipher": "ECDHE-RSA-AES128-GCM-SHA256",
            "cipher_bits": 128,
            "cert_sha256": "x",
            "cert": {
                "subject": {"CN": host},
                "issuer": {"CN": host},
                "self_signed": True,
                "not_after": "",
            },
            "ok": True,
        }

    monkeypatch.setattr("services.tls_fingerprint.probe_host", fake_probe)
    import main as main_module
    from routers import engagement as eng_router
    from services.engagement import EngagementStore

    store = EngagementStore(tmp_path / "inv2.db")
    monkeypatch.setattr(eng_router, "get_store", lambda: store)

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    c = TestClient(main_module.app)
    eid = c.post(
        "/api/engagement", json={"name": "acme", "scope": ["10.0.0.0/24"]}
    ).json()["id"]
    r = c.post(
        "/api/tls/inventory", json={"targets": ["10.0.0.5"], "engagement_id": eid}
    )
    assert r.status_code == 200, r.text
    assert r.json()["ingested"] == 1
    assert r.json()["skipped_out_of_scope"] == []
    assert len(store.vulns(eid)) == 1
    r = c.post(
        "/api/tls/inventory", json={"targets": ["8.8.8.8"], "engagement_id": eid}
    )
    assert r.json()["skipped_out_of_scope"] == ["8.8.8.8"]


def test_ui_exposes_the_tls_inventory_card() -> None:
    from pathlib import Path

    web = Path(__file__).resolve().parents[1] / "h4k" / "web"
    html = (web / "index.html").read_text(encoding="utf-8")
    js = (web / "app.js").read_text(encoding="utf-8")

    for ident in (
        "tls-inv-targets",
        "btn-tls-inv",
        "btn-tls-inv-digest",
        "tls-inv-status",
        "tls-inv-body",
        "tls-inv-digest-done",
    ):
        assert f'id="{ident}"' in html
        assert f'data-testid="{ident}"' in html
    assert "$('btn-tls-inv').addEventListener('click', runTlsInventory)" in js
    assert (
        "$('btn-tls-inv-digest').addEventListener("
        "'click', downloadTlsInventoryDigest)" in js
    )
    assert "'/api/tls/inventory'" in js
    assert "'/api/tls/inventory/digest'" in js
    assert 'data-cmd="tls-inv"' in html
    assert 'data-cmd="tlsinvdigest"' in html
    assert 'data-testid="tls-inv-entry"' in js
    assert 'data-testid="tls-inv-summary"' in js
    assert 'data-testid="tls-inv-omitted"' in js

    render_js = js.split("function renderTlsInventory")[1].split(
        "async function runTlsInventory"
    )[0]
    assert "MAX_TLS_INV_ROWS" in render_js
    assert "slice(0, MAX_TLS_INV_ROWS)" in render_js
    assert ".cert" not in render_js
    assert "cert_sha256" not in render_js

    digest_js = js.split("async function downloadTlsInventoryDigest")[1].split(
        "async function runKevCheck"
    )[0]
    assert "lastTlsInventory" in digest_js
    assert "run cert inventory first" in digest_js
    assert "/api/tls/inventory/digest" in digest_js
    assert "apiOrThrow('/api/tls/inventory'" not in digest_js
    assert "localStorage" not in digest_js
    assert "localStorage" not in render_js
