"""Backlog #36: banner → CPE 2.3 → banner-aware CVE correlation."""

from __future__ import annotations

from typing import Any

from services.cpe import correlate, identify


def test_identify_known_products() -> None:
    out = identify(service="ssh", product="OpenSSH", version="7.4")
    assert out["vendor"] == "openbsd"
    assert out["product"] == "openssh"
    assert out["version"] == "7.4"
    assert out["cpe"] == "cpe:2.3:a:openbsd:openssh:7.4:*:*:*:*:*:*:*"
    assert out["match_product"] == "openssh"

    out = identify(product="Apache httpd", version="2.4.49")
    assert out == {
        "vendor": "apache",
        "product": "httpd",
        "version": "2.4.49",
        "cpe": "cpe:2.3:a:apache:httpd:2.4.49:*:*:*:*:*:*:*",
        "match_product": "apache",
    }

    out = identify(product="MySQL")
    assert out["vendor"] == "oracle"
    assert out["product"] == "mysql"
    assert out["version"] == ""
    assert out["cpe"].endswith(":*:*:*:*:*:*:*")


def test_identify_unknown_falls_back_and_sanitises() -> None:
    out = identify(service="Gopher Server", version="v1.2.3 (Ubuntu)")
    assert out["vendor"] == "gopher_server"
    assert out["product"] == "gopher_server"
    assert out["version"] == "1.2.3"
    assert out["cpe"] == "cpe:2.3:a:gopher_server:gopher_server:1.2.3:*:*:*:*:*:*:*"

    # Empty version is a wildcard, not an invented "0".
    out = identify(product="Something")
    assert out["version"] == ""
    assert "*:*:*:*:*:*:*" in out["cpe"]


def test_identify_explicit_vendor_wins() -> None:
    out = identify(product="openssh", version="9.6p1", vendor="Acme Corp")
    assert out["vendor"] == "acme_corp"
    assert out["product"] == "openssh"
    assert out["match_product"] == "openssh"


def test_correlate_is_version_aware() -> None:
    """Same matcher as the scan pipeline: a patched version is not flagged
    with an old backdoor CVE, and a vulnerable one is verified."""
    patched = correlate(service="ftp", product="vsftpd", version="3.0.3")
    assert patched["cpe"].startswith("cpe:2.3:a:vsftpd:vsftpd:3.0.3:")
    assert "CVE-2011-2523" not in [m["id"] for m in patched["matches"]]

    vulnerable = correlate(service="ftp", product="vsftpd", version="2.3.4")
    hits = {m["id"]: m for m in vulnerable["matches"]}
    assert "CVE-2011-2523" in hits
    assert hits["CVE-2011-2523"]["version_verified"] is True
    assert vulnerable["verified_count"] >= 1


def test_correlate_apache_range_and_openssh() -> None:
    affected = correlate(service="http", product="Apache httpd", version="2.4.49")
    ids = [m["id"] for m in affected["matches"]]
    assert "CVE-2021-41773" in ids
    assert all(m["version_verified"] for m in affected["matches"])

    fixed = correlate(service="http", product="Apache httpd", version="2.4.50")
    assert fixed["match_count"] == 0

    ssh = correlate(service="ssh", product="OpenSSH", version="7.4")
    assert [m["id"] for m in ssh["matches"]] == ["CVE-2018-15473"]


def test_correlate_marks_unversioned_matches_as_leads() -> None:
    out = correlate(service="ssh", product="OpenSSH")
    assert out["match_count"] >= 1
    assert all(m["version_verified"] is False for m in out["matches"])
    assert out["verified_count"] == 0


def test_correlate_uses_injected_db() -> None:
    class FakeDb:
        def __init__(self) -> None:
            self.call: tuple[str, str, str | None, str | None] | None = None

        def match_service(
            self,
            svc: Any,
            version: str | None = None,
            product: str | None = None,
        ) -> list[dict[str, Any]]:
            self.call = (svc.service, svc.info, version, product)
            return [
                {
                    "id": "CVE-TEST-1",
                    "severity": "HIGH",
                    "cvss": "7.5",
                    "title": "test",
                    "_version_verified": True,
                    "_matched_version": version,
                    "_vulnerable_range": "1.0 - 2.0",
                }
            ]

    fake = FakeDb()
    out = correlate(service="http", product="Apache httpd", version="2.4.49", db=fake)
    assert fake.call == ("http apache httpd apache", "2.4.49", "2.4.49", "apache")
    assert out["matches"][0] == {
        "id": "CVE-TEST-1",
        "severity": "HIGH",
        "cvss": 7.5,
        "title": "test",
        "version_verified": True,
        "matched_version": "2.4.49",
        "vulnerable_range": "1.0 - 2.0",
    }


def test_cpe_router(monkeypatch: Any) -> None:
    from contextlib import asynccontextmanager

    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    client = TestClient(main_module.app)
    r = client.get("/api/cpe/correlate?service=ssh&product=OpenSSH&version=7.4")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["cpe"] == "cpe:2.3:a:openbsd:openssh:7.4:*:*:*:*:*:*:*"
    assert body["verified_count"] == 1
    assert body["matches"][0]["id"] == "CVE-2018-15473"

    r = client.get("/api/cpe/correlate")
    assert r.status_code == 400
