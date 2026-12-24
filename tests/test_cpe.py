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


def test_identify_empty_inputs_fall_back_to_unknown() -> None:
    """No banner fields at all: a wildcard "unknown" identity, never a guess."""
    out = identify()
    assert out == {
        "vendor": "unknown",
        "product": "unknown",
        "version": "",
        "cpe": "cpe:2.3:a:unknown:unknown:*:*:*:*:*:*:*:*",
        "match_product": "unknown",
    }

    # Empty and whitespace-only fields behave exactly like missing ones.
    assert identify(product="", service="   ") == out

    # A lone version stays attached to the unknown product.
    out = identify(version="1.2")
    assert out["vendor"] == "unknown"
    assert out["product"] == "unknown"
    assert out["version"] == "1.2"
    assert out["cpe"] == "cpe:2.3:a:unknown:unknown:1.2:*:*:*:*:*:*:*"


def test_identify_case_and_whitespace_are_normalized() -> None:
    out = identify(product="  APACHE   HTTPD  ", version="V2.4.49")
    assert out["vendor"] == "apache"
    assert out["product"] == "httpd"
    assert out["version"] == "2.4.49"
    assert out["match_product"] == "apache"

    # Inner runs of whitespace collapse before the identity lookup.
    out = identify(product="Apache\tHttpd")
    assert out["vendor"] == "apache"
    assert out["product"] == "httpd"

    out = identify(service="SSH", product="OpenSSH")
    assert out["vendor"] == "openbsd"
    assert out["product"] == "openssh"
    assert out["match_product"] == "openssh"


def test_identify_service_only_lookup_and_product_wins() -> None:
    out = identify(service="vsftpd")
    assert out["vendor"] == "vsftpd"
    assert out["product"] == "vsftpd"
    assert out["match_product"] == "vsftpd"

    # Product beats service for the identity lookup.
    out = identify(service="ssh", product="nginx")
    assert out["vendor"] == "nginx"
    assert out["product"] == "nginx"
    assert out["match_product"] == "nginx"

    # An unknown product still consults the service identity.
    out = identify(service="nginx", product="zzz-unknown")
    assert out["vendor"] == "nginx"
    assert out["match_product"] == "nginx"


def test_identify_malformed_strings_are_sanitised() -> None:
    """A pasted CPE name is not parsed as one: it is slugged like any product
    and never split into vendor/product/version components."""
    out = identify(product="cpe:/a:apache:httpd:2.4")
    assert out["vendor"] == "cpeaapachehttpd2.4"
    assert out["product"] == "cpeaapachehttpd2.4"
    assert out["match_product"] == "cpeaapachehttpd2.4"
    assert out["version"] == ""

    out = identify(product="Weird/Prod:Name!", service="  ")
    assert out["vendor"] == "weirdprodname"
    assert out["product"] == "weirdprodname"
    assert out["match_product"] == "weirdprodname"


def test_identify_vendor_edge_cases() -> None:
    # A vendor that sanitises to nothing degrades to the CPE wildcard.
    out = identify(product="openssh", vendor="!!!")
    assert out["vendor"] == "*"
    assert out["product"] == "openssh"
    assert out["match_product"] == "openssh"
    assert out["cpe"] == "cpe:2.3:a:*:openssh:*:*:*:*:*:*:*:*"

    # A whitespace-only vendor is treated as absent, not as an override.
    out = identify(product="openssh", vendor="   ")
    assert out["vendor"] == "openbsd"


def test_version_token_extraction() -> None:
    # Trailing junk after the numeric core is dropped...
    assert identify(product="x", version="1.2.3-beta4")["version"] == "1.2.3"
    # ...but a release suffix glued to the digits is kept.
    assert identify(product="x", version="9.6p1")["version"] == "9.6p1"
    # A leading "v" is not part of the version.
    assert identify(product="x", version="v10")["version"] == "10"
    # No digits at all: the lowercased text is kept as-is (slug-safe).
    assert identify(product="x", version="Builds")["version"] == "builds"
    # Empty and missing versions are wildcards, never an invented "0".
    assert identify(product="x", version="")["version"] == ""
    assert identify(product="x", version=None)["version"] == ""


def test_correlate_empty_inputs_use_unknown_banner() -> None:
    class EmptyDb:
        def __init__(self) -> None:
            self.call: tuple[str, str, str | None, str | None] | None = None

        def match_service(
            self,
            svc: Any,
            version: str | None = None,
            product: str | None = None,
        ) -> list[dict[str, Any]]:
            self.call = (svc.service, svc.info, version, product)
            return []

    fake = EmptyDb()
    out = correlate(db=fake)
    assert fake.call == ("unknown", "", None, "unknown")
    assert out["vendor"] == "unknown"
    assert out["product"] == "unknown"
    assert out["cpe"] == "cpe:2.3:a:unknown:unknown:*:*:*:*:*:*:*:*"
    assert out["matches"] == []
    assert out["match_count"] == 0
    assert out["verified_count"] == 0
    assert out["limitations"]  # the caveat text is always present


def test_correlate_dedupes_banner_tokens() -> None:
    class RecordingDb:
        def __init__(self) -> None:
            self.call: tuple[str, str, str | None, str | None] | None = None

        def match_service(
            self,
            svc: Any,
            version: str | None = None,
            product: str | None = None,
        ) -> list[dict[str, Any]]:
            self.call = (svc.service, svc.info, version, product)
            return []

    fake = RecordingDb()
    correlate(service="apache", product="Apache", version="2.4.49", db=fake)
    assert fake.call is not None
    # Service and product collapse into one token; the version rides in info.
    assert fake.call == ("apache", "2.4.49", "2.4.49", "apache")


def test_correlate_renders_sparse_matches() -> None:
    """A match dict missing optional fields renders with safe defaults
    instead of raising: cvss 0.0, verified False, metadata None."""

    class SparseDb:
        def match_service(
            self,
            svc: Any,
            version: str | None = None,
            product: str | None = None,
        ) -> list[dict[str, Any]]:
            return [{"id": "CVE-SPARSE"}]

    out = correlate(product="vsftpd", version="2.3.4", db=SparseDb())
    assert out["matches"] == [
        {
            "id": "CVE-SPARSE",
            "severity": None,
            "cvss": 0.0,
            "title": None,
            "version_verified": False,
            "matched_version": None,
            "vulnerable_range": None,
        }
    ]
    assert out["match_count"] == 1
    assert out["verified_count"] == 0
