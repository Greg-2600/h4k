"""Deterministic offline pytest tests for h4k/api/services/cpe.py (Issue #309).

Covers malformed or short CPE strings, wildcard and NA values, escaped characters,
and version comparison boundaries, with no network.
"""

from __future__ import annotations

from typing import Any

from services.cpe import correlate, identify


def test_cpe_edge_malformed_or_short_strings() -> None:
    """Test malformed, extremely short, or strange inputs to identify()."""
    # Extremely short inputs
    out = identify(product="a")
    assert out["vendor"] == "a"
    assert out["product"] == "a"
    assert out["version"] == ""
    assert out["cpe"] == "cpe:2.3:a:a:a:*:*:*:*:*:*:*:*"

    out = identify(service="x", product="", version="")
    assert out["vendor"] == "x"
    assert out["product"] == "x"

    # Malformed CPE-like strings or syntax injection attempts
    out = identify(product="cpe:2.3:a:malformed:string:::extra")
    assert "cpe2.3amalformedstringextra" in out["vendor"]
    assert out["version"] == ""

    # Special characters and punctuation that get slugged
    out = identify(product="foo@bar#baz$qux", version="1.0!beta")
    assert out["vendor"] == "foobarbazqux"
    assert out["version"] == "1.0"


def test_cpe_edge_wildcard_and_na_values() -> None:
    """Test wildcard (*), NA, 'unknown', and None values across all fields."""
    # Explicit wildcard or NA strings
    out = identify(service="*", product="unknown", version="N/A", vendor="na")
    assert out["vendor"] == "na"
    assert out["product"] == "unknown"
    assert out["version"] == "na"
    assert out["cpe"] == "cpe:2.3:a:na:unknown:na:*:*:*:*:*:*:*"

    # None and empty variants
    out_none = identify(service=None, product=None, version=None, vendor=None)
    out_empty = identify(service="", product="", version="", vendor="")
    assert out_none == out_empty
    assert out_none["vendor"] == "unknown"
    assert out_none["product"] == "unknown"
    assert out_none["version"] == ""
    assert out_none["cpe"] == "cpe:2.3:a:unknown:unknown:*:*:*:*:*:*:*:*"


def test_cpe_edge_escaped_characters() -> None:
    """Test backslashes, quotes, or URI/CPE-escaped characters in product/vendor/version."""
    out = identify(product="product\\name", vendor="vendor\\corp", version="1\\.2")
    assert out["vendor"] == "vendorcorp"
    assert out["product"] == "productname"
    assert out["version"] == "1"

    out_quotes = identify(product='"quoted_product"', version="1.0")
    assert out_quotes["product"] == "quoted_product"
    assert out_quotes["version"] == "1.0"


def test_cpe_edge_version_comparison_boundaries() -> None:
    """Test version extraction and comparison boundary behaviors in correlate()."""

    class VersionBoundaryDb:
        def match_service(
            self,
            svc: Any,
            version: str | None = None,
            product: str | None = None,
        ) -> list[dict[str, Any]]:
            # Return mock matches based on whether version is provided and what it is
            matches_map = {
                "2.4.48": [
                    {
                        "id": "CVE-BOUNDARY-LOW",
                        "severity": "HIGH",
                        "cvss": 8.0,
                        "title": "Below vulnerable range",
                        "_version_verified": True,
                        "_matched_version": version,
                        "_vulnerable_range": "2.4.49 - 2.4.50",
                    }
                ],
                "2.4.49": [
                    {
                        "id": "CVE-BOUNDARY-EXACT-LOW",
                        "severity": "CRITICAL",
                        "cvss": 9.8,
                        "title": "Exact lower bound",
                        "_version_verified": True,
                        "_matched_version": version,
                        "_vulnerable_range": "2.4.49 - 2.4.50",
                    }
                ],
                "2.4.50": [
                    {
                        "id": "CVE-BOUNDARY-EXACT-HIGH",
                        "severity": "CRITICAL",
                        "cvss": 9.8,
                        "title": "Exact upper bound",
                        "_version_verified": True,
                        "_matched_version": version,
                        "_vulnerable_range": "2.4.49 - 2.4.50",
                    }
                ],
                "2.4.51": [
                    {
                        "id": "CVE-BOUNDARY-HIGH",
                        "severity": "MEDIUM",
                        "cvss": 5.0,
                        "title": "Above vulnerable range",
                        "_version_verified": True,
                        "_matched_version": version,
                        "_vulnerable_range": "2.4.49 - 2.4.50",
                    }
                ],
            }
            return matches_map.get(str(version), [])

    db = VersionBoundaryDb()

    # Below range boundary
    res_low = correlate(service="http", product="Apache httpd", version="2.4.48", db=db)
    assert res_low["match_count"] == 1
    assert res_low["matches"][0]["id"] == "CVE-BOUNDARY-LOW"
    assert res_low["matches"][0]["version_verified"] is True

    # Exact lower boundary
    res_exact_low = correlate(
        service="http", product="Apache httpd", version="2.4.49", db=db
    )
    assert res_exact_low["match_count"] == 1
    assert res_exact_low["matches"][0]["id"] == "CVE-BOUNDARY-EXACT-LOW"

    # Exact upper boundary
    res_exact_high = correlate(
        service="http", product="Apache httpd", version="2.4.50", db=db
    )
    assert res_exact_high["match_count"] == 1
    assert res_exact_high["matches"][0]["id"] == "CVE-BOUNDARY-EXACT-HIGH"

    # Above range boundary
    res_high = correlate(
        service="http", product="Apache httpd", version="2.4.51", db=db
    )
    assert res_high["match_count"] == 1
    assert res_high["matches"][0]["id"] == "CVE-BOUNDARY-HIGH"

    # Complex / multi-part version strings with pre-releases or build numbers
    res_complex = correlate(
        service="http", product="Apache httpd", version="2.4.49-rc1+build.123", db=db
    )
    assert res_complex["version"] == "2.4.49"
    assert res_complex["matches"][0]["id"] == "CVE-BOUNDARY-EXACT-LOW"
