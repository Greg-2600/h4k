"""TLS certificate inventory (Backlog #20).

The fingerprint endpoint answers "who is this server". The inventory
answers "which of my servers' certs are about to hurt me": it probes a
list of host:port targets you own and flags expired certs, certs
expiring within 30 days, self-signed certs, and weak protocol/cipher
negotiations. Findings ledger as vuln leads with `engagement_id`
(scope-enforced). Read-only: handshakes only, no exploitation.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from services import tls_fingerprint as _tls

logger = logging.getLogger("h4k.cert_inventory")

EXPIRY_SOON_DAYS = 30

MAX_DIGEST_ROWS = 40
MAX_FIELD_CHARS = 120
MAX_REPORTED_ERRORS = 20
MAX_INVENTORY_BYTES = 2 * 1024 * 1024
MAX_INVENTORY_ROWS = 5000
LEAD_LEVELS = ("high", "medium", "low", "info")
INVENTORY_DIGEST_FILENAME = "h4k-tls-inventory.md"


def _parse_asn1_time(text: str) -> datetime | None:
    """Parse OpenSSL ASN.1 time ("Nov  4 12:00:00 2026 GMT")."""
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return datetime.strptime(text.strip(), fmt).replace(tzinfo=UTC)
        except (ValueError, AttributeError):
            continue
    return None


def days_until(not_after: str, now: datetime | None = None) -> int | None:
    """Whole days until expiry; negative when expired, None when unparseable."""
    expiry = _parse_asn1_time(not_after)
    if expiry is None:
        return None
    now = now or datetime.now(UTC)
    return int((expiry - now).total_seconds() // 86400)


def cert_leads(
    probe: dict[str, Any], now: datetime | None = None
) -> list[dict[str, str]]:
    """Expiry/self-signed/weak leads for one successful probe."""
    leads: list[dict[str, str]] = list(_tls.flag_probe(probe))
    cert = probe.get("cert") or {}
    if not probe.get("ok"):
        return leads
    remaining = days_until(str(cert.get("not_after") or ""), now)
    if remaining is not None and remaining < 0:
        leads.append({"level": "high", "lead": "certificate expired"})
    elif remaining is not None and remaining <= EXPIRY_SOON_DAYS:
        leads.append(
            {"level": "medium", "lead": f"certificate expires in {remaining} day(s)"}
        )
    return leads


def inventory(
    targets: list[str],
    timeout: float = 10.0,
    watchlist: list[str] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Probe `host` or `host:port` targets (default 443); inventory + leads."""
    entries: list[dict[str, Any]] = []
    for raw in targets:
        text = str(raw or "").strip()
        if not text:
            continue
        host, _, port_s = text.partition(":")
        try:
            port = int(port_s) if port_s else 443
        except ValueError:
            port = 443
        entry = _tls.probe_host(host, port, timeout=timeout)
        if entry.get("ok"):
            from services.tls_fingerprint import fingerprint

            entry["fingerprint"] = fingerprint(entry)
            entry["leads"] = cert_leads(entry, now) + (
                [{"level": "high", "lead": "fingerprint on operator watchlist"}]
                if entry["fingerprint"] in set(watchlist or [])
                else []
            )
        entries.append(entry)
    ok = [e for e in entries if e.get("ok")]
    return {
        "targets": [e["host"] for e in entries],
        "entries": entries,
        "count": len(ok),
        "lead_count": sum(len(e.get("leads", [])) for e in ok),
        "fingerprints": sorted({e["fingerprint"] for e in ok if e.get("fingerprint")}),
    }


def sandbox_inventory(targets: list[str]) -> dict[str, Any]:
    """Deterministic offline stand-in (sandbox/e2e only)."""
    from services.tls_fingerprint import sandbox_scan

    hosts = [str(t or "").strip().split(":")[0] or "sandbox" for t in targets] or [
        "sandbox"
    ]
    entries = []
    for host in hosts:
        result = sandbox_scan(host)
        probe = dict(result["probes"][0])
        probe["leads"] = []
        entries.append(probe)
    return {
        "targets": hosts,
        "entries": entries,
        "count": len(entries),
        "lead_count": 0,
        "fingerprints": sorted({e["fingerprint"] for e in entries}),
        "sandbox": True,
    }


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _cell(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    """One Markdown table cell: whitespace collapsed, pipes/backticks tamed."""
    text = " ".join(str(value or "").split())
    return text.replace("|", "\\|").replace("`", "'")[:limit]


def _parse_inventory_snapshot(value: Any, label: str = "inventory") -> list[Any]:
    """Accept an inventory result, entry list, raw JSON, content envelope or None."""
    if value is None:
        return []
    if isinstance(value, str):
        try:
            size = len(value.encode("utf-8"))
        except (AttributeError, UnicodeError):
            raise ValueError(f"{label} is not valid text") from None
        if size > MAX_INVENTORY_BYTES:
            raise ValueError(f"{label} exceeds {MAX_INVENTORY_BYTES} bytes")
        if not value.strip():
            return []
        try:
            value = json.loads(value)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"{label} is not valid JSON") from exc

    if isinstance(value, Mapping):
        if "content" in value and "entries" not in value:
            inner = value["content"]
            if isinstance(inner, (str, Mapping, list)):
                return _parse_inventory_snapshot(inner, label)
            raise ValueError(
                f"{label} must be an inventory result, entry rows, JSON text "
                "or a content envelope"
            )
        if "entries" in value:
            rows = value["entries"]
        else:
            raise ValueError(
                f"{label} must be an inventory result with entries or a list "
                "of entries"
            )
    elif isinstance(value, list):
        rows = value
    else:
        raise ValueError(
            f"{label} must be an inventory result, a list of entries, JSON "
            "text or a content envelope"
        )

    if not isinstance(rows, list):
        raise ValueError(f"{label} entries must be a list")
    if len(rows) > MAX_INVENTORY_ROWS:
        raise ValueError(f"{label} exceeds {MAX_INVENTORY_ROWS} entries")
    try:
        encoded = json.dumps(rows)
    except (TypeError, ValueError):
        pass
    else:
        if len(encoded.encode("utf-8")) > MAX_INVENTORY_BYTES:
            raise ValueError(f"{label} exceeds {MAX_INVENTORY_BYTES} bytes")
    return rows


def _name_cn(value: Any) -> str:
    if isinstance(value, Mapping):
        return str(value.get("CN") or value.get("cn") or "").strip()
    return str(value or "").strip()


def build_inventory_digest(
    inventory_result: Any,
    *,
    label: str = "",
) -> dict[str, Any]:
    """Summarize a TLS certificate inventory for a bounded Markdown handoff.

    Accepts the saved ``POST /api/tls/inventory`` result (``{"entries": [...]}``),
    a bare entry list, raw JSON text, a content envelope or ``None``. Only
    whitelisted inventory fields leave this function — stray credential or
    token fields on an input row are dropped. Rows are sorted deterministically,
    the rendered table is capped at ``MAX_DIGEST_ROWS`` and malformed rows are
    counted/reported rather than fatal. Pure: no handshake, store, clock or
    network.
    """
    raw_rows = _parse_inventory_snapshot(inventory_result)
    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    for index, raw in enumerate(raw_rows):
        if not isinstance(raw, Mapping):
            errors.append(f"entries[{index}]: not an object")
            continue
        host = str(raw.get("host") or "").strip()
        if not host:
            errors.append(f"entries[{index}]: host is required")
            continue
        cert = raw.get("cert")
        if not isinstance(cert, Mapping):
            cert = {}
        leads: list[dict[str, str]] = []
        raw_leads = raw.get("leads")
        if isinstance(raw_leads, (list, tuple)):
            for lead in raw_leads:
                if not isinstance(lead, Mapping):
                    continue
                text = " ".join(str(lead.get("lead") or "").split())
                if not text:
                    continue
                level = str(lead.get("level") or "info").strip().lower()
                if level not in LEAD_LEVELS:
                    level = "info"
                leads.append({"level": level, "lead": text[:MAX_FIELD_CHARS]})
        port = _as_int(raw.get("port"))
        rows.append(
            {
                "host": host,
                "port": port if port is not None else 443,
                "ok": bool(raw.get("ok")),
                "version": str(raw.get("version") or "").strip(),
                "cipher": str(raw.get("cipher") or "").strip(),
                "cipher_bits": _as_int(raw.get("cipher_bits")) or 0,
                "subject_cn": _name_cn(cert.get("subject")),
                "issuer_cn": _name_cn(cert.get("issuer")),
                "self_signed": bool(cert.get("self_signed")),
                "not_after": str(cert.get("not_after") or "").strip(),
                "fingerprint": str(raw.get("fingerprint") or "").strip(),
                "leads": leads,
                "error": (
                    ""
                    if raw.get("ok")
                    else " ".join(str(raw.get("error") or "").split())
                ),
            }
        )
    rows.sort(
        key=lambda row: (
            row["host"].lower(),
            row["host"],
            row["port"],
            row["version"],
            row["cipher"],
            row["fingerprint"],
            row["subject_cn"].lower(),
            row["not_after"],
        )
    )
    lead_levels = dict.fromkeys(LEAD_LEVELS, 0)
    for row in rows:
        for lead in row["leads"]:
            lead_levels[lead["level"]] += 1
    lead_count = sum(lead_levels.values())
    ok_count = sum(1 for row in rows if row["ok"])
    returned = min(len(rows), MAX_DIGEST_ROWS)
    return {
        "label": str(label or ""),
        "count": len(rows),
        "hosts": len({row["host"] for row in rows}),
        "ok": ok_count,
        "failed": len(rows) - ok_count,
        "lead_count": lead_count,
        "lead_levels": lead_levels,
        "self_signed": sum(1 for row in rows if row["self_signed"]),
        "rows": rows[:returned],
        "returned": returned,
        "truncated": len(rows) > returned,
        "skipped_rows": len(errors),
        "errors": errors[:MAX_REPORTED_ERRORS],
        "errors_truncated": len(errors) > MAX_REPORTED_ERRORS,
        "read_only": True,
    }


def render_inventory_digest(report: Mapping[str, Any]) -> str:
    """Render a ``build_inventory_digest`` report as a bounded Markdown handoff."""
    label = str(report.get("label") or "")
    count = int(report.get("count", 0))
    hosts = int(report.get("hosts", 0))
    ok = int(report.get("ok", 0))
    failed = int(report.get("failed", 0))
    lead_count = int(report.get("lead_count", 0))
    lead_levels = report.get("lead_levels")
    if not isinstance(lead_levels, Mapping):
        lead_levels = {}
    self_signed = int(report.get("self_signed", 0))
    rows = report.get("rows")
    if not isinstance(rows, list):
        rows = []
    returned = int(report.get("returned", len(rows)))
    skipped = int(report.get("skipped_rows", 0))

    title = "# TLS certificate inventory digest"
    if label:
        title += f" — {_cell(label)}"
    lines = [title, ""]
    if label:
        lines.append(f"- Label: `{_cell(label)}`")
    lines += [
        f"- Hosts: {hosts}",
        f"- Entries: {count} ({ok} ok, {failed} failed)",
        f"- Leads: {lead_count}",
        "- Lead levels: "
        + ", ".join(
            f"{level} {int(lead_levels.get(level, 0))}" for level in LEAD_LEVELS
        ),
        f"- Self-signed: {self_signed}",
        f"- Shown: {returned} of {count}",
        "- Read-only: operator-supplied inventory only — no live handshake, "
        "store write, clock or credential material",
        "",
        f"## Certificates ({count})",
        "",
    ]
    if rows:
        lines += [
            "| Host | Port | Status | Version | Cipher | Bits | Subject CN | "
            "Issuer CN | Self-signed | Not after | Fingerprint | Leads / note |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | "
            "--- | --- |",
        ]
        for row in rows[:MAX_DIGEST_ROWS]:
            if row.get("ok"):
                note = (
                    "; ".join(
                        f"{lead.get('level')}: {lead.get('lead')}"
                        for lead in (row.get("leads") or [])
                    )
                    or "none"
                )
            else:
                note = str(row.get("error") or "probe failed")
            lines.append(
                "| "
                + " | ".join(
                    [
                        _cell(row.get("host")),
                        _cell(row.get("port")),
                        "ok" if row.get("ok") else "failed",
                        _cell(row.get("version")),
                        _cell(row.get("cipher")),
                        _cell(row.get("cipher_bits")),
                        _cell(row.get("subject_cn")),
                        _cell(row.get("issuer_cn")),
                        "yes" if row.get("self_signed") else "no",
                        _cell(row.get("not_after")),
                        _cell(row.get("fingerprint")),
                        _cell(note),
                    ]
                )
                + " |"
            )
        if count > returned:
            lines.append(
                "| … | " + f"{count - returned} more row(s) omitted" + " |" + " |" * 10
            )
    else:
        lines.append("No inventory entries recorded.")

    if skipped:
        lines += ["", f"## Skipped rows ({skipped})", ""]
        errors = report.get("errors") or []
        for error in errors[:MAX_REPORTED_ERRORS]:
            lines.append(f"- {_cell(error)}")
        if report.get("errors_truncated"):
            lines.append(f"- … {skipped - MAX_REPORTED_ERRORS} more omitted")
    lines += [
        "",
        "_Read-only digest of a TLS certificate inventory — no live handshake, "
        "store write, credential material or clock._",
    ]
    return "\n".join(lines) + "\n"
