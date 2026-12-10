"""CPE auto-correlate (Backlog #36).

A banner is not an identity. This module turns the fields nmap already
fingerprints — service, product, version and (optionally) vendor — into a
canonical CPE 2.3 name and then reuses the same banner-aware,
version-checked matcher as the scan pipeline (`CveDb.match_service`), so a
patched vsftpd 3.0.3 is never flagged with the 2.3.4 backdoor CVE.

The mapping is curated and deliberately small: the famous products (Apache
HTTP Server, OpenSSH, nginx, vsftpd, PostgreSQL, …) get their real CPE
vendor/product; everything else keeps a slug of the supplied name rather than
guessing an unrelated vendor. A CPE name is an operator aid, not a
vulnerability verdict — matches keep the matcher's `version_verified` flag so
an unversioned banner stays an unconfirmed lead.

No request, socket, process, file, clock, model or dataset is touched here:
the input is already-collected banner data and the CVE database is the
bundled offline snapshot.
"""

from __future__ import annotations

import re
from typing import Any

# (CPE vendor, CPE product, software key used by version_detector's ranges)
IDENTITIES: dict[str, tuple[str, str, str]] = {
    "apache": ("apache", "httpd", "apache"),
    "apache httpd": ("apache", "httpd", "apache"),
    "apache http server": ("apache", "httpd", "apache"),
    "httpd": ("apache", "httpd", "apache"),
    "apache tomcat": ("apache", "tomcat", "tomcat"),
    "tomcat": ("apache", "tomcat", "tomcat"),
    "nginx": ("nginx", "nginx", "nginx"),
    "openssh": ("openbsd", "openssh", "openssh"),
    "ssh": ("openbsd", "openssh", "openssh"),
    "openssl": ("openssl", "openssl", "openssl"),
    "ssl": ("openssl", "openssl", "openssl"),
    "vsftpd": ("vsftpd", "vsftpd", "vsftpd"),
    "proftpd": ("proftpd", "proftpd", "proftpd"),
    "pure-ftpd": ("pure-ftpd", "pure-ftpd", "pure-ftpd"),
    "microsoft iis": ("microsoft", "internet_information_services", "iis"),
    "internet information services": (
        "microsoft",
        "internet_information_services",
        "iis",
    ),
    "iis": ("microsoft", "internet_information_services", "iis"),
    "postgresql": ("postgresql", "postgresql", "postgresql"),
    "postgres": ("postgresql", "postgresql", "postgresql"),
    "mysql": ("oracle", "mysql", "mysql"),
    "mariadb": ("mariadb", "mariadb", "mariadb"),
    "samba": ("samba", "samba", "samba"),
    "php": ("php", "php", "php"),
    "wordpress": ("wordpress", "wordpress", "wordpress"),
    "drupal": ("drupal", "drupal", "drupal"),
    "joomla": ("joomla", "joomla", "joomla"),
    "redis": ("redis", "redis", "redis"),
    "mongodb": ("mongodb", "mongodb", "mongodb"),
    "elasticsearch": ("elastic", "elasticsearch", "elasticsearch"),
    "jenkins": ("jenkins", "jenkins", "jenkins"),
    "gitlab": ("gitlab", "gitlab", "gitlab"),
    "grafana": ("grafana", "grafana", "grafana"),
    "bind": ("isc", "bind", "bind"),
}

LIMITATIONS = (
    "Best-effort CPE mapping over already-fingerprinted banner fields. The "
    "curated vendor/product table covers common products; unknown products "
    "fall back to a slug of the supplied name, which may not match the NVD "
    "CPE dictionary. CVE correlation reuses the bundled offline snapshot and "
    "the scan pipeline's version-aware matcher: matches marked "
    "version_verified=false are leads, not confirmed findings. No network, "
    "process, file, clock or model access."
)

_VERSION_RE = re.compile(r"\d+(?:\.\d+)*(?:[a-z]\d*)*")


def _key(value: str | None) -> str:
    """Normalize a supplied product/service name for the identity table."""
    return re.sub(r"\s+", " ", str(value or "").strip().lower())


def _slug(value: str | None, default: str = "*") -> str:
    """CPE 2.3 formatted-string component (conservative character set)."""
    text = _key(value).replace(" ", "_")
    text = re.sub(r"[^a-z0-9_.~-]", "", text)
    return text or default


def _version(value: str | None) -> str:
    """Extract a clean version token, or `*` when none was supplied."""
    text = str(value or "").strip().lower()
    match = _VERSION_RE.search(text)
    return _slug(match.group(0) if match else text)


def identify(
    service: str | None = None,
    product: str | None = None,
    version: str | None = None,
    vendor: str | None = None,
) -> dict[str, str]:
    """Banner fields → canonical vendor/product/version + CPE 2.3.

    Product wins over service for the identity lookup; an explicit vendor
    overrides the table. Unknown products keep their own slug rather than a
    guessed unrelated vendor.
    """
    product_key = _key(product)
    service_key = _key(service)
    identity = IDENTITIES.get(product_key) or IDENTITIES.get(service_key)
    fallback = product_key or service_key or "unknown"
    if identity:
        cpe_vendor, cpe_product, match_product = identity
    else:
        cpe_vendor = cpe_product = match_product = _slug(fallback)
    canon_vendor = _slug(vendor) if _key(vendor) else cpe_vendor
    canon_version = _version(version)
    cpe = f"cpe:2.3:a:{canon_vendor}:{cpe_product}:{canon_version}:*:*:*:*:*:*:*"
    return {
        "vendor": canon_vendor,
        "product": cpe_product,
        "version": "" if canon_version == "*" else canon_version,
        "cpe": cpe,
        "match_product": match_product,
    }


def correlate(
    service: str | None = None,
    product: str | None = None,
    version: str | None = None,
    vendor: str | None = None,
    db: Any = None,
) -> dict[str, Any]:
    """Canonicalize a fingerprint and return banner-aware CVE matches.

    `db` is an optional `CveDb` for tests; production uses the bundled
    offline snapshot.
    """
    from schemas import Service
    from services.cve_lookup import CveDb

    canon = identify(service, product, version, vendor)

    # The matcher works on a banner string exactly like the scan pipeline:
    # include the service, the supplied product and the canonical match key
    # so CVE product tokens (apache, ssh, ftp, …) are all visible.
    tokens: list[str] = []
    for token in (service, product, canon["match_product"]):
        value = _key(token)
        if value and value not in tokens:
            tokens.append(value)
    cve_db = db if db is not None else CveDb()
    matches = cve_db.match_service(
        Service(port=0, service=" ".join(tokens) or "unknown", info=version or ""),
        version=canon["version"] or None,
        product=canon["match_product"],
    )
    rendered = [
        {
            "id": match.get("id"),
            "severity": match.get("severity"),
            "cvss": float(match.get("cvss") or 0.0),
            "title": match.get("title"),
            "version_verified": bool(match.get("_version_verified")),
            "matched_version": match.get("_matched_version"),
            "vulnerable_range": match.get("_vulnerable_range"),
        }
        for match in matches
    ]
    return {
        "cpe": canon["cpe"],
        "vendor": canon["vendor"],
        "product": canon["product"],
        "version": canon["version"],
        "match_product": canon["match_product"],
        "matches": rendered,
        "match_count": len(rendered),
        "verified_count": sum(1 for match in rendered if match["version_verified"]),
        "limitations": LIMITATIONS,
    }
