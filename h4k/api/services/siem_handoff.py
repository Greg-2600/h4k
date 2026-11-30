"""SIEM/SOAR handoff pack: offline CEF/LEEF/STIX export + stub dispatch (Backlog #78).

Turns operator-supplied findings into three handoff artifacts, all rendered
locally from the supplied data:

* **CEF lines** — one ArcSight CEF line per finding with the usual severity
  mapping, escaped extension fields and a stable signature id.
* **LEEF lines** — the same findings as tab-separated LEEF key/value lines.
* **STIX 2.1 bundle** — an h4k identity plus one ``vulnerability`` object per
  finding, with stable UUIDv5 ids and h4k-specific values under ``x_h4k``.

Push/dispatch is a pluggable interface with **stub targets only** (named after
the opt-in integrations: MISP, TheHive, ticket, webhook, syslog). A stub
returns a receipt saying nothing was transmitted; it never opens a socket,
imports an SDK or reads a destination from the environment. All timestamps are
fixed so exports are deterministic and can be compared in tests.

No model, network, tool or external dataset is used. Sandbox mode returns
canned data.
"""

from __future__ import annotations

import uuid
from typing import Any, Protocol

LIMITATIONS = (
    "Offline handoff only: CEF/LEEF lines and a STIX 2.1 bundle are rendered "
    "from the findings you supply, with fixed timestamps and deterministic "
    "UUIDv5 ids for reproducible output (re-stamp them yourself if your SIEM "
    "needs real event times). CEF/LEEF escaping covers the usual delimiters "
    "but the field mapping is h4k's own, not a vendor-certified extension "
    "dictionary. Dispatch targets are pluggable stubs that return a receipt "
    "and never transmit anything — no MISP/TheHive/webhook/ticket/syslog "
    "connection, no model, no network and no third-party dataset."
)

MAX_FINDINGS = 50
MAX_NAME = 200
MAX_HOST = 120
MAX_REFERENCE = 120
MAX_DETAIL = 400

VENDOR = "h4k"
PRODUCT = "h4k"
VERSION = "1.0"
STIX_TIME = "2020-01-01T00:00:00.000Z"
_NAMESPACE = uuid.NAMESPACE_DNS

CEF_SEVERITY: dict[str, int] = {
    "UNKNOWN": 0,
    "INFO": 1,
    "LOW": 3,
    "MEDIUM": 5,
    "HIGH": 8,
    "CRITICAL": 10,
}
_SEVERITY_ALIASES = {
    "INFORMATIONAL": "INFO",
    "INFORMATION": "INFO",
    "MED": "MEDIUM",
    "CRIT": "CRITICAL",
    "CRITICAL/HIGH": "CRITICAL",
}


class DispatchTarget(Protocol):
    """Pluggable, offline handoff interface (stubs only; no transport)."""

    name: str

    def dispatch(self, payload: dict[str, Any]) -> dict[str, Any]: ...


class StubDispatchTarget:
    """Receipt-only sink: renders nothing, sends nothing, stores nothing."""

    def __init__(self, name: str) -> None:
        self.name = name

    def dispatch(self, payload: dict[str, Any]) -> dict[str, Any]:
        summary = payload.get("summary") or {}
        return {
            "target": self.name,
            "transport": "stub",
            "delivered": False,
            "status": "not_sent",
            "finding_count": int(summary.get("finding_count") or 0),
            "note": "stub target: nothing transmitted (enable a real sink yourself)",
        }


TARGETS: dict[str, DispatchTarget] = {
    name: StubDispatchTarget(name)
    for name in ("misp", "thehive", "ticket", "webhook", "syslog")
}


def _text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _severity(value: Any) -> str:
    label = str(value or "").strip().upper()
    label = _SEVERITY_ALIASES.get(label, label)
    return label if label in CEF_SEVERITY else "UNKNOWN"


def _uid(key: str) -> str:
    return uuid.uuid5(_NAMESPACE, f"h4k/siem-handoff/{key}").hex


def normalize_findings(findings: list[Any]) -> list[dict[str, Any]]:
    """Validate and flatten findings into a stable, deduplicated row list."""
    if not isinstance(findings, list):
        raise ValueError("findings must be a list")
    if not findings:
        raise ValueError("at least one finding is required")
    if len(findings) > MAX_FINDINGS:
        raise ValueError(f"at most {MAX_FINDINGS} findings allowed")
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for index, item in enumerate(findings):
        if not isinstance(item, dict):
            raise ValueError(f"findings[{index}] must be an object")
        name = _text(item.get("name") or item.get("title"), MAX_NAME) or "h4k finding"
        host = _text(item.get("host") or item.get("ip") or item.get("target"), MAX_HOST)
        reference = _text(item.get("reference") or item.get("cve"), MAX_REFERENCE)
        detail = _text(
            item.get("detail") or item.get("description") or item.get("message"),
            MAX_DETAIL,
        )
        key = (name, host, reference)
        if key in seen:
            continue
        seen.add(key)
        signature = _uid("|".join(key))[:8].upper()
        rows.append(
            {
                "name": name,
                "host": host,
                "port": _text(item.get("port"), 16),
                "service": _text(item.get("service"), 80),
                "module": _text(item.get("module") or item.get("source"), 80),
                "reference": reference,
                "cwe": _text(item.get("cwe"), 40),
                "severity": _severity(item.get("severity")),
                "detail": detail,
                "signature_id": signature,
            }
        )
    rows.sort(key=lambda row: (row["host"], row["name"], row["signature_id"]))
    return rows


def _cef_escape(value: Any) -> str:
    text = str(value if value is not None else "")
    return (
        text.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("=", "\\=")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def _leef_escape(value: Any) -> str:
    text = str(value if value is not None else "")
    return (
        text.replace("\\", "\\\\")
        .replace("\t", "\\t")
        .replace("=", "\\=")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def cef_lines(
    rows: list[dict[str, Any]],
    vendor: str = VENDOR,
    product: str = PRODUCT,
    version: str = VERSION,
) -> list[str]:
    """Render one escaped ArcSight CEF line per normalized finding."""
    lines: list[str] = []
    for row in rows:
        extension = [
            f"rt={_cef_escape(STIX_TIME)}",
            f"src={_cef_escape(row['host'] or 'unknown')}",
            f"cs1={_cef_escape(row['module'])}",
            "cs1Label=module",
            f"cs2={_cef_escape(row['reference'])}",
            "cs2Label=reference",
            f"cs3={_cef_escape(row['cwe'])}",
            "cs3Label=cwe",
            f"cs4={_cef_escape(row['service'])}",
            "cs4Label=service",
            f"msg={_cef_escape(row['detail'])}",
        ]
        if row["port"]:
            extension.append(f"spt={_cef_escape(row['port'])}")
        header = [
            "0",
            _cef_escape(vendor),
            _cef_escape(product),
            _cef_escape(version),
            _cef_escape(row["signature_id"]),
            _cef_escape(row["name"]),
            str(CEF_SEVERITY[row["severity"]]),
        ]
        lines.append("CEF:" + "|".join([*header, " ".join(extension)]))
    return lines


def leef_lines(
    rows: list[dict[str, Any]],
    vendor: str = VENDOR,
    product: str = PRODUCT,
    version: str = VERSION,
) -> list[str]:
    """Render one escaped LEEF 1.0 line per normalized finding."""
    lines: list[str] = []
    for row in rows:
        fields = {
            "name": row["name"],
            "sev": row["severity"],
            "src": row["host"] or "unknown",
            "spt": row["port"],
            "service": row["service"],
            "module": row["module"],
            "reference": row["reference"],
            "cwe": row["cwe"],
            "detail": row["detail"],
        }
        pairs = "\t".join(
            f"{key}={_leef_escape(value)}"
            for key, value in sorted(fields.items())
            if value not in ("", None)
        )
        header = "|".join(
            [
                "LEEF:1.0",
                _leef_escape(vendor),
                _leef_escape(product),
                _leef_escape(version),
                _leef_escape(row["signature_id"]),
            ]
        )
        lines.append(f"{header}\t{pairs}")
    return lines


def stix_bundle(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a deterministic STIX 2.1 bundle with h4k's own extension fields."""
    identity = {
        "type": "identity",
        "spec_version": "2.1",
        "id": f"identity--{_uid('identity')}",
        "created": STIX_TIME,
        "modified": STIX_TIME,
        "name": "h4k",
        "identity_class": "system",
        "description": "h4k offline SIEM/SOAR handoff export",
    }
    objects: list[dict[str, Any]] = [identity]
    for row in rows:
        references = [
            {"source_name": "h4k", "external_id": row["signature_id"]},
        ]
        if row["reference"]:
            source = "cve" if row["reference"].upper().startswith("CVE-") else "h4k-ref"
            references.append({"source_name": source, "external_id": row["reference"]})
        if row["cwe"]:
            cwe_id = (
                row["cwe"]
                if row["cwe"].upper().startswith("CWE-")
                else (f"CWE-{row['cwe']}")
            )
            references.append({"source_name": "cwe", "external_id": cwe_id})
        objects.append(
            {
                "type": "vulnerability",
                "spec_version": "2.1",
                "id": f"vulnerability--{_uid(row['signature_id'])}",
                "created": STIX_TIME,
                "modified": STIX_TIME,
                "name": row["name"],
                "description": row["detail"]
                or f"{row['severity']} finding on {row['host'] or 'unknown host'}",
                "labels": ["h4k-handoff"],
                "external_references": references,
                "x_h4k": {
                    "severity": row["severity"],
                    "host": row["host"],
                    "port": row["port"],
                    "service": row["service"],
                    "module": row["module"],
                    "reference": row["reference"],
                    "signature_id": row["signature_id"],
                },
            }
        )
    return {
        "type": "bundle",
        "id": f"bundle--{_uid('bundle')}",
        "spec_version": "2.1",
        "objects": objects,
    }


def dispatch(target: str | None, result: dict[str, Any]) -> dict[str, Any]:
    """Resolve an opt-in target to a stub receipt; never perform a send."""
    if target is None or not str(target).strip():
        return {
            "target": None,
            "transport": "none",
            "delivered": False,
            "status": "skipped",
            "finding_count": int(
                (result.get("summary") or {}).get("finding_count") or 0
            ),
            "note": "no dispatch target supplied",
        }
    name = str(target).strip().lower()
    sink = TARGETS.get(name)
    if sink is None:
        raise ValueError(
            f"unknown dispatch target {target!r}; choose from "
            + ", ".join(sorted(TARGETS))
        )
    return sink.dispatch(result)


def analyze(
    findings: list[Any],
    target: str | None = None,
    vendor: str = VENDOR,
    product: str = PRODUCT,
    version: str = VERSION,
) -> dict[str, Any]:
    """Render the offline handoff pack from operator-supplied findings."""
    rows = normalize_findings(findings)
    cef = cef_lines(rows, vendor=vendor, product=product, version=version)
    leef = leef_lines(rows, vendor=vendor, product=product, version=version)
    bundle = stix_bundle(rows)
    summary = {
        "finding_count": len(rows),
        "cef_lines": len(cef),
        "leef_lines": len(leef),
        "stix_objects": len(bundle["objects"]),
        "dispatch_target": str(target).strip().lower() if target else None,
    }
    receipt = dispatch(target, {"summary": summary})
    return {
        "cef": cef,
        "leef": leef,
        "stix": bundle,
        "dispatch": receipt,
        "summary": summary,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger the export operation itself (counts only, never finding text)."""
    summary = result.get("summary") or {}
    receipt = result.get("dispatch") or {}
    return [
        {
            "host": host,
            "name": "siem-handoff: offline export prepared",
            "severity": "INFO",
            "module": "siem-handoff",
            "reference": "STIX-2.1",
            "detail": (
                f"finding_count={summary.get('finding_count', 0)} "
                f"cef_lines={summary.get('cef_lines', 0)} "
                f"leef_lines={summary.get('leef_lines', 0)} "
                f"stix_objects={summary.get('stix_objects', 0)} "
                f"dispatch={receipt.get('transport', 'none')} "
                "(nothing transmitted)"
            )[:400],
        }
    ]


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned result for sandbox mode and CI."""
    result = analyze(
        findings=[
            {
                "name": "OpenSSH 7.4 default credentials",
                "severity": "HIGH",
                "host": "10.10.10.5",
                "service": "ssh",
                "reference": "CWE-1392",
                "detail": "Default credentials accepted on the lab host.",
            },
            {
                "name": "Apache 2.4.6 outdated version",
                "severity": "MEDIUM",
                "host": "10.10.10.9",
                "port": 80,
                "service": "http",
                "cwe": "1104",
                "detail": "Outdated web server version flagged by the banner.",
            },
        ],
        target="misp",
    )
    result["sandbox"] = True
    return result
