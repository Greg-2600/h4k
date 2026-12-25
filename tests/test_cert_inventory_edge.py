"""Edge-case tests for services/cert_inventory.py (complements test_cert_inventory.py).

Covers empty inventories, malformed certificate/lead fields, duplicate
entries, input-envelope edges and defensive Markdown rendering. Pure and
offline: no handshake, store, clock or network.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from services.cert_inventory import (
    MAX_FIELD_CHARS,
    MAX_INVENTORY_BYTES,
    build_inventory_digest,
    cert_leads,
    days_until,
    inventory,
    render_inventory_digest,
)
from services.tls_fingerprint import fingerprint

NOW = datetime(2026, 1, 1, tzinfo=UTC)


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


def test_days_until_malformed_and_padded_inputs() -> None:
    assert days_until(None, NOW) is None
    assert days_until("", NOW) is None
    assert days_until(12345, NOW) is None
    # OpenSSL pads single-digit days with a space; both shapes must parse.
    assert days_until("Nov  4 12:00:00 2026 GMT", NOW) == 307
    assert days_until("Nov 04 12:00:00 2026 GMT", NOW) == 307


def test_cert_leads_expiry_boundaries() -> None:
    base = {
        "ok": True,
        "version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
    }
    # Exactly EXPIRY_SOON_DAYS (30) out still warns; one day past does not.
    assert cert_leads(
        {**base, "cert": {"not_after": "Jan 31 00:00:00 2026 GMT"}}, NOW
    ) == [{"level": "medium", "lead": "certificate expires in 30 day(s)"}]
    assert (
        cert_leads({**base, "cert": {"not_after": "Feb 01 00:00:00 2026 GMT"}}, NOW)
        == []
    )
    # Expiring today (0 days) is still a lead.
    assert cert_leads(
        {**base, "cert": {"not_after": "Jan 01 00:00:00 2026 GMT"}}, NOW
    ) == [{"level": "medium", "lead": "certificate expires in 0 day(s)"}]


def test_cert_leads_missing_or_malformed_cert() -> None:
    base = {
        "ok": True,
        "version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
    }
    assert cert_leads(dict(base), NOW) == []
    assert cert_leads({**base, "cert": None}, NOW) == []
    # A non-string not_after is stringified and simply fails to parse.
    assert cert_leads({**base, "cert": {"not_after": 12345}}, NOW) == []
    # A failed probe never yields cert leads, even with an expired cert.
    failed = {
        "ok": False,
        "error": "handshake failed",
        "cert": {"not_after": "Dec 22 00:00:00 2025 GMT"},
    }
    assert cert_leads(failed, NOW) == []


def test_inventory_empty_and_blank_targets(monkeypatch: Any) -> None:
    seen: list[tuple[str, int]] = []

    def fake_probe(host: str, port: int, timeout: float = 10.0) -> dict[str, Any]:
        seen.append((host, port))
        return _probe(host=host, port=port)

    monkeypatch.setattr("services.tls_fingerprint.probe_host", fake_probe)
    assert inventory([]) == {
        "targets": [],
        "entries": [],
        "count": 0,
        "lead_count": 0,
        "fingerprints": [],
    }
    # Blank/None/non-string targets are skipped without probing.
    out = inventory([None, "", "   ", 0])
    assert seen == []
    assert out["count"] == 0 and out["entries"] == [] and out["targets"] == []


def test_inventory_duplicate_targets(monkeypatch: Any) -> None:
    def fake_probe(host: str, port: int, timeout: float = 10.0) -> dict[str, Any]:
        return _probe(host=host, port=port)

    monkeypatch.setattr("services.tls_fingerprint.probe_host", fake_probe)
    out = inventory(["10.0.0.5", "10.0.0.5", "10.0.0.5:443"])
    # Entries are not deduped, but the fingerprint set is.
    assert len(out["entries"]) == 3
    assert out["count"] == 3
    assert out["targets"] == ["10.0.0.5"] * 3
    assert len(out["fingerprints"]) == 1
    assert {e["fingerprint"] for e in out["entries"]} == set(out["fingerprints"])


def test_inventory_empty_port_defaults_to_443(monkeypatch: Any) -> None:
    seen: list[tuple[str, int]] = []

    def fake_probe(host: str, port: int, timeout: float = 10.0) -> dict[str, Any]:
        seen.append((host, port))
        return _probe(host=host, port=port)

    monkeypatch.setattr("services.tls_fingerprint.probe_host", fake_probe)
    out = inventory(["10.0.0.5:"])
    assert seen == [("10.0.0.5", 443)]
    assert out["entries"][0]["port"] == 443


def test_inventory_watchlist_and_now(monkeypatch: Any) -> None:
    def fake_probe(host: str, port: int, timeout: float = 10.0) -> dict[str, Any]:
        return _probe(
            cert={
                "subject": {"CN": "x"},
                "issuer": {"CN": "y"},
                "self_signed": False,
                "not_after": "Dec 22 00:00:00 2025 GMT",
            }
        )

    monkeypatch.setattr("services.tls_fingerprint.probe_host", fake_probe)
    expected_fp = fingerprint(_probe())
    out = inventory(["10.0.0.5"], watchlist=[expected_fp], now=NOW)
    entry = out["entries"][0]
    assert entry["fingerprint"] == expected_fp
    assert {"level": "high", "lead": "certificate expired"} in entry["leads"]
    assert {"level": "high", "lead": "fingerprint on operator watchlist"} in entry[
        "leads"
    ]
    assert out["lead_count"] == 2
    assert out["fingerprints"] == [expected_fp]


def test_inventory_failed_entry_has_no_fingerprint_or_leads(
    monkeypatch: Any,
) -> None:
    def fake_probe(host: str, port: int, timeout: float = 10.0) -> dict[str, Any]:
        return {"host": host, "port": port, "ok": False, "error": "connection refused"}

    monkeypatch.setattr("services.tls_fingerprint.probe_host", fake_probe)
    out = inventory(["10.0.0.5"])
    entry = out["entries"][0]
    assert entry["ok"] is False
    assert "fingerprint" not in entry
    assert "leads" not in entry
    assert out["count"] == 0
    assert out["lead_count"] == 0
    assert out["fingerprints"] == []
    assert out["targets"] == ["10.0.0.5"]


def test_digest_duplicate_entries_collapse_hosts() -> None:
    entry = {
        "host": "web.lab",
        "port": 443,
        "ok": True,
        "version": "TLSv1.2",
        "cipher": "X",
        "fingerprint": "fp",
        "leads": [],
    }
    report = build_inventory_digest([entry, dict(entry)])
    assert report["count"] == 2
    assert report["hosts"] == 1
    assert report["returned"] == 2
    assert report["truncated"] is False
    assert report["rows"][0] == report["rows"][1]
    # Same host on different ports sorts by port.
    report2 = build_inventory_digest(
        [
            {"host": "web.lab", "port": 8443, "ok": True, "leads": []},
            {"host": "web.lab", "port": 443, "ok": True, "leads": []},
        ]
    )
    assert [row["port"] for row in report2["rows"]] == [443, 8443]


def test_digest_malformed_cert_fields() -> None:
    report = build_inventory_digest(
        [
            {"host": "a", "cert": "not-a-mapping", "ok": True},
            {
                "host": "b",
                "cert": {"subject": "plain-string", "issuer": {"cn": "lower"}},
                "ok": True,
            },
            {"host": "c", "cert": {"subject": {}, "issuer": None}, "ok": True},
        ]
    )
    row_a, row_b, row_c = report["rows"]
    assert row_a["subject_cn"] == ""
    assert row_a["issuer_cn"] == ""
    assert row_a["self_signed"] is False
    assert row_a["not_after"] == ""
    assert row_b["subject_cn"] == "plain-string"
    assert row_b["issuer_cn"] == "lower"
    assert row_c["subject_cn"] == ""
    assert row_c["issuer_cn"] == ""


def test_digest_port_and_cipher_bits_normalization() -> None:
    report = build_inventory_digest(
        [
            {"host": "h1", "port": "8443", "cipher_bits": "128", "ok": True},
            {"host": "h2", "port": "abc", "cipher_bits": "zz", "ok": True},
            {"host": "h3", "ok": True},
            {"host": "h4", "port": 9999.9, "ok": True},
        ]
    )
    rows = {row["host"]: row for row in report["rows"]}
    assert rows["h1"]["port"] == 8443
    assert rows["h1"]["cipher_bits"] == 128
    assert rows["h2"]["port"] == 443
    assert rows["h2"]["cipher_bits"] == 0
    assert rows["h3"]["port"] == 443
    assert rows["h4"]["port"] == 9999


def test_digest_lead_normalization() -> None:
    report = build_inventory_digest(
        [
            {
                "host": "h",
                "ok": True,
                "leads": [
                    {"level": "HIGH", "lead": "  spaced   out  "},
                    {"lead": "no level given"},
                    "not-a-dict",
                    {"level": "low"},
                    {"level": "bogus", "lead": "unknown level"},
                ],
            }
        ]
    )
    assert report["rows"][0]["leads"] == [
        {"level": "high", "lead": "spaced out"},
        {"level": "info", "lead": "no level given"},
        {"level": "info", "lead": "unknown level"},
    ]
    assert report["lead_levels"] == {"high": 1, "medium": 0, "low": 0, "info": 2}
    assert report["lead_count"] == 3


def test_digest_truncates_long_fields() -> None:
    report = build_inventory_digest(
        [
            {
                "host": "y" * 150,
                "ok": True,
                "leads": [{"level": "info", "lead": "z" * 300}],
            }
        ]
    )
    assert len(report["rows"][0]["leads"][0]["lead"]) == MAX_FIELD_CHARS
    markdown = render_inventory_digest(report)
    assert "y" * MAX_FIELD_CHARS in markdown
    assert "y" * (MAX_FIELD_CHARS + 1) not in markdown
    assert "z" * (MAX_FIELD_CHARS + 1) not in markdown


def test_digest_label_is_cell_escaped() -> None:
    report = build_inventory_digest([], label="lab|el `x`")
    assert report["label"] == "lab|el `x`"
    markdown = render_inventory_digest(report)
    assert markdown.startswith("# TLS certificate inventory digest — lab\\|el 'x'\n")
    assert "- Label: `lab\\|el 'x'`" in markdown


def test_render_digest_handles_bad_report_fields() -> None:
    markdown = render_inventory_digest(
        {"label": None, "lead_levels": "bad", "rows": "bad", "count": 0}
    )
    assert markdown.startswith("# TLS certificate inventory digest\n")
    assert "- Lead levels: high 0, medium 0, low 0, info 0" in markdown
    assert "No inventory entries recorded." in markdown


def test_render_failed_row_without_error_says_probe_failed() -> None:
    report = build_inventory_digest([{"host": "h", "ok": False}])
    assert report["rows"][0]["error"] == ""
    markdown = render_inventory_digest(report)
    assert "| h | 443 | failed |" in markdown
    assert "probe failed" in markdown


def test_parse_snapshot_envelope_and_size_edges() -> None:
    entries = [{"host": "10.0.0.5", "ok": True, "leads": []}]
    # Nested content envelopes unwrap recursively.
    assert build_inventory_digest({"content": {"content": entries}})["count"] == 1
    # An explicit entries key wins over a sibling content key.
    assert build_inventory_digest({"entries": entries, "content": 123})["count"] == 1
    # Whitespace-only text is an empty inventory, not an error.
    assert build_inventory_digest("   ")["count"] == 0
    with pytest.raises(ValueError, match="content envelope"):
        build_inventory_digest({"content": 123})
    # A list whose JSON encoding blows the byte cap is rejected even when
    # the entry count is fine.
    with pytest.raises(ValueError, match="exceeds"):
        build_inventory_digest([{"host": "x" * (MAX_INVENTORY_BYTES + 16)}])
    # Non-JSON-serializable rows degrade to skipped rows, never fatal.
    report = build_inventory_digest([object()])
    assert report["count"] == 0
    assert report["skipped_rows"] == 1
    assert report["errors"] == ["entries[0]: not an object"]
