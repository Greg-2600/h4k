"""Evidence locker, chain of custody and offline field kit (Backlog #82).

Deterministic, offline evidence handling over operator-supplied metadata:

* **Evidence ledger** — normalises pcap/loot/other items, hashes their supplied
  payloads (SHA-256) and folds each item into an append-only hash chain so edits
  or reordering are detectable.
* **Chain of custody** — normalises collect/transfer/access events and chains
  them the same way; events that reference unknown evidence are reported, never
  guessed at.
* **Hash + signer export** — renders a manifest (per-item SHA-256, ledger and
  custody heads) plus a pluggable signer interface. Only a hash-attestation
  signer ships: it seals the manifest with a SHA-256 digest and an explicit
  "not a cryptographic signature" statement. No keys are handled or bundled.
* **Air-gap import bundle** — builds a portable JSON bundle carrying the ledger,
  custody chain, manifest, attestation and optional payloads, then verifies it
  offline on import (digests, both chains, bundle digest and attestation).
* **Offline field kit** — a curated collection checklist compared against an
  operator-supplied kit so missing items are visible before collection starts.

No filesystem writes, network, model, tool execution or wall-clock reads; dates
come from the operator and sandbox mode returns a deterministic canned plan.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from datetime import date, datetime
from typing import Any, Protocol

LIMITATIONS = (
    "Offline evidence locker only: payloads, hashes, custody events and kit "
    "contents are supplied by the operator (dates are never read from the wall "
    "clock), the hash chain detects edits and reordering but is not a digital "
    "signature, the shipped signer is a SHA-256 attestation with no key "
    "material, and nothing is written, deleted, uploaded or sent. Air-gap "
    "bundles are verified on import but are not encrypted; this is an evidence "
    "handling aid, not a certified forensic chain of custody."
)

FORMAT_VERSION = 1
GENESIS_HASH = "0" * 64
MAX_EVIDENCE = 1000
MAX_CUSTODY_EVENTS = 5000
MAX_KIT_ITEMS = 200
MAX_BUNDLE_BYTES = 8_000_000
DEFAULT_AS_OF = date(2020, 1, 1)

KINDS = (
    "pcap",
    "loot",
    "log",
    "memory",
    "disk",
    "screenshot",
    "document",
    "other",
)
CUSTODY_ACTIONS = (
    "collected",
    "registered",
    "hashed",
    "sealed",
    "unsealed",
    "transferred",
    "accessed",
    "verified",
    "archived",
    "destroyed",
    "other",
)

KIT_REQUIRED = (
    {"id": "write-blocker", "label": "Write blocker for disk/USB acquisition"},
    {"id": "hash-utility", "label": "Offline SHA-256 hashing utility"},
    {"id": "evidence-labels", "label": "Tamper-evident evidence labels"},
    {"id": "camera", "label": "Camera for scene and seal photographs"},
    {"id": "custody-forms", "label": "Chain-of-custody forms"},
    {"id": "faraday-bag", "label": "Faraday bag for wireless devices"},
)
FIELD_STEPS = (
    "Photograph the scene and device before touching anything.",
    "Record device identifiers, serials and visible state.",
    "Use the write blocker, then hash the evidence before analysis.",
    "Seal the item, sign the label and log the first custody event.",
    "Export the manifest and air-gap bundle for the receiving side.",
    "Verify both hash chains and the attestation on import.",
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class EvidenceSigner(Protocol):
    """Pluggable manifest signer (the shipped signer handles no keys)."""

    name: str

    def sign(self, manifest: dict[str, Any], signer: str) -> dict[str, Any]: ...

    def verify(self, manifest: dict[str, Any], attestation: dict[str, Any]) -> bool: ...


class HashAttestationSigner:
    """The only shipped signer: SHA-256 attestation, explicitly not crypto."""

    name = "hash-attestation"

    def sign(self, manifest: dict[str, Any], signer: str) -> dict[str, Any]:
        digest = _sha256(manifest)
        return {
            "name": self.name,
            "algorithm": "sha256",
            "signer": _text(signer, 120) or "operator",
            "digest": digest,
            "signature": digest,
            "cryptographic": False,
            "statement": (
                "Operator hash attestation: this digest seals the supplied "
                "manifest but is not a cryptographic signature."
            ),
        }

    def verify(self, manifest: dict[str, Any], attestation: dict[str, Any]) -> bool:
        if not isinstance(attestation, dict):
            return False
        if attestation.get("algorithm") != "sha256":
            return False
        digest = _sha256(manifest)
        return (
            attestation.get("digest") == digest
            and attestation.get("signature") == digest
        )


SIGNERS: dict[str, EvidenceSigner] = {
    HashAttestationSigner.name: HashAttestationSigner()
}


def register_signer(signer: EvidenceSigner) -> None:
    """Register an opt-in manifest signer; h4k bundles no key material."""
    label = (getattr(signer, "name", "") or "").strip().lower()
    if not label or label == HashAttestationSigner.name:
        raise ValueError("signer must have a non-empty name other than the built-in")
    SIGNERS[label] = signer


def _text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _to_date(value: Any, field: str) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    text = _text(value, 40)
    if not text:
        raise ValueError(f"{field} is required")
    try:
        return date.fromisoformat(text[:10])
    except ValueError as exc:
        raise ValueError(f"invalid {field} date {text!r}") from exc


def _to_bytes(value: Any, field: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{field} must be a non-negative integer")
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be a non-negative integer") from exc
    if number < 0:
        raise ValueError(f"{field} must be a non-negative integer")
    return number


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _digest(payload: str, previous: str) -> str:
    return hashlib.sha256((previous + "\n" + payload).encode("utf-8")).hexdigest()


def _safe_path(value: Any, index: int) -> str:
    path = _text(value, 300)
    if not path:
        return ""
    parts = path.replace("\\", "/").split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"evidence[{index}].path contains an unsafe segment")
    return "/".join(parts)


def _as_list(value: Any, field: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{field} must be a list")
    return value


def _normalize_evidence(raw: Any, index: int) -> tuple[dict[str, Any], Any, bool]:
    if not isinstance(raw, dict):
        raise ValueError(f"evidence[{index}] must be an object")
    evidence_id = (
        _text(raw.get("id") or raw.get("name"), 160) or f"evidence-{index + 1}"
    )
    kind = _text(raw.get("kind") or raw.get("type"), 40).lower() or "other"
    if kind not in KINDS:
        kind = "other"
    payload_present = "data" in raw or "payload" in raw
    payload = raw.get("data", raw.get("payload"))
    computed = _sha256(payload) if payload_present else ""
    declared = _text(raw.get("sha256") or raw.get("hash"), 128).lower()
    if declared and not _SHA256_RE.match(declared):
        raise ValueError(f"evidence[{index}].sha256 must be 64 hex characters")
    if not declared and not computed:
        raise ValueError(f"evidence[{index}] requires data or sha256")
    digest = computed or declared
    size = raw.get("bytes", raw.get("size"))
    if size is None:
        size = len(_canonical(payload).encode("utf-8")) if payload_present else 0
    tags = raw.get("tags") or []
    if not isinstance(tags, list):
        raise ValueError(f"evidence[{index}].tags must be a list")
    row = {
        "id": evidence_id,
        "kind": kind,
        "engagement_id": _text(raw.get("engagement_id") or raw.get("engagement"), 120)
        or "unassigned",
        "sha256": digest,
        "declared_sha256": declared,
        "computed_sha256": computed,
        "hash_ok": not (computed and declared) or computed == declared,
        "has_payload": payload_present,
        "bytes": _to_bytes(size, f"evidence[{index}].bytes"),
        "collected_at": _to_date(
            raw.get("collected_at") or raw.get("collected") or raw.get("ts"),
            f"evidence[{index}].collected_at",
        ).isoformat(),
        "custodian": _text(raw.get("custodian") or raw.get("owner"), 120) or "operator",
        "source": _text(raw.get("source") or raw.get("host"), 160),
        "path": _safe_path(raw.get("path") or raw.get("location"), index),
        "description": _text(raw.get("description") or raw.get("detail"), 400),
        "tags": sorted({_text(tag, 60) for tag in tags if _text(tag, 60)}),
        "sealed": bool(raw.get("sealed", False)),
    }
    return row, payload, payload_present


def _normalize_items(
    evidence: list[Any],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    payloads: dict[str, Any] = {}
    seen: set[str] = set()
    total = 0
    for index, raw in enumerate(evidence):
        row, payload, payload_present = _normalize_evidence(raw, index)
        if row["id"] in seen:
            raise ValueError(f"duplicate evidence id {row['id']!r}")
        seen.add(row["id"])
        if payload_present:
            payloads[row["id"]] = payload
            total += len(_canonical(payload).encode("utf-8"))
        rows.append(row)
    if total > MAX_BUNDLE_BYTES:
        raise ValueError(f"evidence payloads exceed {MAX_BUNDLE_BYTES} bytes")
    return rows, payloads


def _chain_body(row: dict[str, Any], keys: tuple[str, ...], seq: int) -> dict[str, Any]:
    return {"seq": seq, **{key: row[key] for key in keys}}


def _seal_chain(
    rows: list[dict[str, Any]], keys: tuple[str, ...]
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    previous = GENESIS_HASH
    for seq, row in enumerate(rows, start=1):
        body = _chain_body(row, keys, seq)
        digest = _digest(_canonical(body), previous)
        entries.append({**body, "prev_hash": previous, "hash": digest})
        previous = digest
    return entries


def verify_chain(entries: list[Any]) -> dict[str, Any]:
    """Recompute a hash chain; report the first row that fails."""
    if not isinstance(entries, list):
        raise ValueError("entries must be a list")
    previous = GENESIS_HASH
    first_bad: int | None = None
    checked = 0
    for position, entry in enumerate(entries):
        if not isinstance(entry, dict):
            first_bad = position
            break
        body = {
            key: value
            for key, value in entry.items()
            if key not in ("prev_hash", "hash")
        }
        expected = _digest(_canonical(body), previous)
        if entry.get("prev_hash") != previous or entry.get("hash") != expected:
            first_bad = position
            break
        previous = expected
        checked += 1
    return {
        "valid": first_bad is None,
        "checked": checked,
        "first_bad": first_bad,
        "head": previous,
    }


_LEDGER_KEYS = (
    "id",
    "kind",
    "engagement_id",
    "sha256",
    "has_payload",
    "bytes",
    "collected_at",
    "custodian",
    "source",
    "path",
    "sealed",
)
_CUSTODY_KEYS = (
    "evidence_id",
    "ts",
    "action",
    "actor",
    "from_custodian",
    "to_custodian",
    "location",
    "note",
)


def _ledger_from_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    ordered = sorted(rows, key=lambda row: (row["id"], row["collected_at"]))
    entries = _seal_chain(ordered, _LEDGER_KEYS)
    verification = verify_chain(entries)
    return {
        "items": ordered,
        "entries": entries,
        "count": len(ordered),
        "head": verification["head"],
        "verification": verification,
        "json": _canonical(entries),
        "markdown": render_ledger_markdown(ordered, entries),
    }


def build_ledger(evidence: list[Any]) -> dict[str, Any]:
    """Normalise evidence and fold it into an append-only SHA-256 hash chain."""
    evidence = _as_list(evidence, "evidence")
    if len(evidence) > MAX_EVIDENCE:
        raise ValueError(f"at most {MAX_EVIDENCE} evidence items allowed")
    rows, _ = _normalize_items(evidence)
    return _ledger_from_rows(rows)


def render_ledger_markdown(
    items: list[dict[str, Any]], entries: list[dict[str, Any]]
) -> str:
    """Render the evidence ledger as a stable Markdown manifest."""
    head = entries[-1]["hash"] if entries else GENESIS_HASH
    lines = [
        "# h4k evidence ledger",
        "",
        f"- items: {len(items)}",
        f"- head: `{head}`",
        "",
        "| seq | id | kind | sha256 | bytes | collected_at | custodian | sealed |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    by_id = {entry["id"]: entry for entry in entries}
    for item in items:
        entry = by_id.get(item["id"], {})
        cells = [
            str(entry.get("seq", "")),
            _text(item.get("id"), 160),
            _text(item.get("kind"), 40),
            _text(item.get("sha256"), 64),
            str(item.get("bytes", "")),
            _text(item.get("collected_at"), 40),
            _text(item.get("custodian"), 120),
            "yes" if item.get("sealed") else "no",
        ]
        escaped = [cell.replace("|", "\\|") for cell in cells]
        lines.append("| " + " | ".join(escaped) + " |")
    return "\n".join(lines) + "\n"


def _normalize_custody(raw: Any, index: int) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError(f"custody[{index}] must be an object")
    evidence_id = _text(raw.get("evidence_id") or raw.get("item") or raw.get("id"), 160)
    if not evidence_id:
        raise ValueError(f"custody[{index}].evidence_id is required")
    action = _text(raw.get("action") or raw.get("event"), 40).lower() or "other"
    if action not in CUSTODY_ACTIONS:
        action = "other"
    return {
        "evidence_id": evidence_id,
        "ts": _to_date(
            raw.get("ts") or raw.get("timestamp") or raw.get("at"),
            f"custody[{index}].ts",
        ).isoformat(),
        "action": action,
        "actor": _text(raw.get("actor") or raw.get("user"), 120) or "operator",
        "from_custodian": _text(raw.get("from_custodian") or raw.get("from"), 120),
        "to_custodian": _text(raw.get("to_custodian") or raw.get("to"), 120),
        "location": _text(raw.get("location") or raw.get("where"), 160),
        "note": _text(raw.get("note") or raw.get("detail"), 400),
    }


def build_custody(
    custody: list[Any], evidence_ids: set[str] | None = None
) -> dict[str, Any]:
    """Normalise chain-of-custody events into a SHA-256 hash chain."""
    custody = _as_list(custody, "custody")
    if len(custody) > MAX_CUSTODY_EVENTS:
        raise ValueError(f"at most {MAX_CUSTODY_EVENTS} custody events allowed")
    rows = [_normalize_custody(raw, index) for index, raw in enumerate(custody)]
    ordered = sorted(
        rows,
        key=lambda row: (row["ts"], row["evidence_id"], row["action"], row["actor"]),
    )
    entries = _seal_chain(ordered, _CUSTODY_KEYS)
    verification = verify_chain(entries)
    known = evidence_ids if evidence_ids is not None else set()
    referenced = sorted({row["evidence_id"] for row in rows})
    missing = sorted({item for item in referenced if item not in known})
    by_action: dict[str, int] = {}
    for row in rows:
        by_action[row["action"]] = by_action.get(row["action"], 0) + 1
    return {
        "events": ordered,
        "entries": entries,
        "count": len(ordered),
        "head": verification["head"],
        "verification": verification,
        "referenced": referenced,
        "referenced_missing": missing,
        "by_action": by_action,
        "json": _canonical(entries),
        "markdown": render_custody_markdown(ordered),
    }


def render_custody_markdown(events: list[dict[str, Any]]) -> str:
    """Render the custody chain as a stable Markdown table."""
    lines = [
        "# h4k chain of custody",
        "",
        f"- events: {len(events)}",
        "",
        "| seq | ts | evidence | action | actor | from | to | location |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for seq, event in enumerate(events, start=1):
        cells = [
            str(seq),
            _text(event.get("ts"), 40),
            _text(event.get("evidence_id"), 160),
            _text(event.get("action"), 40),
            _text(event.get("actor"), 120),
            _text(event.get("from_custodian"), 120),
            _text(event.get("to_custodian"), 120),
            _text(event.get("location"), 160),
        ]
        escaped = [cell.replace("|", "\\|") for cell in cells]
        lines.append("| " + " | ".join(escaped) + " |")
    return "\n".join(lines) + "\n"


def _select_signer(label: Any) -> EvidenceSigner:
    name = _text(label, 60).lower() or HashAttestationSigner.name
    signer = SIGNERS.get(name)
    if signer is None:
        raise ValueError(
            f"unsupported signer {name!r}; shipped signer is 'hash-attestation' "
            "(custom signers are an opt-in pluggable interface, no keys bundled)"
        )
    return signer


def _build_export(
    ledger: dict[str, Any],
    custody: dict[str, Any],
    as_of: str,
    engagement_id: str,
    signer_label: str,
    signer_name: str,
) -> dict[str, Any]:
    signer = _select_signer(signer_label)
    manifest = {
        "format": "h4k-evidence-manifest",
        "version": FORMAT_VERSION,
        "as_of": as_of,
        "engagement_id": engagement_id,
        "items": [
            {
                "id": row["id"],
                "kind": row["kind"],
                "sha256": row["sha256"],
                "bytes": row["bytes"],
                "collected_at": row["collected_at"],
                "custodian": row["custodian"],
                "sealed": row["sealed"],
            }
            for row in ledger["items"]
        ],
        "ledger_head": ledger["head"],
        "ledger_entries": ledger["count"],
        "custody_head": custody["head"],
        "custody_entries": custody["count"],
    }
    attestation = signer.sign(manifest, signer_name)
    verified = signer.verify(manifest, attestation)
    return {
        "manifest": manifest,
        "attestation": attestation,
        "verified": verified,
        "json": _canonical({"manifest": manifest, "attestation": attestation}),
        "markdown": render_export_markdown(manifest, attestation),
    }


def render_export_markdown(
    manifest: dict[str, Any], attestation: dict[str, Any]
) -> str:
    """Render the signed evidence manifest as Markdown."""
    lines = [
        "# h4k evidence manifest",
        "",
        f"- as_of: {manifest['as_of']}",
        f"- engagement: {manifest['engagement_id'] or 'unassigned'}",
        f"- items: {len(manifest['items'])}",
        f"- ledger head: `{manifest['ledger_head']}`",
        f"- custody head: `{manifest['custody_head']}`",
        f"- signer: {attestation.get('signer', '')} ({attestation.get('name', '')})",
        f"- attestation digest: `{attestation.get('digest', '')}`",
        "",
        "| id | kind | sha256 | bytes | collected_at | custodian |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for item in manifest["items"]:
        cells = [
            _text(item.get("id"), 160),
            _text(item.get("kind"), 40),
            _text(item.get("sha256"), 64),
            str(item.get("bytes", "")),
            _text(item.get("collected_at"), 40),
            _text(item.get("custodian"), 120),
        ]
        escaped = [cell.replace("|", "\\|") for cell in cells]
        lines.append("| " + " | ".join(escaped) + " |")
    lines.extend(["", "_Hash attestation only; not a cryptographic signature._", ""])
    return "\n".join(lines)


def _bundle_digest(
    ledger_entries: list[dict[str, Any]],
    custody_entries: list[dict[str, Any]],
    items: list[dict[str, Any]],
) -> str:
    return _sha256(
        {
            "ledger": ledger_entries,
            "custody": custody_entries,
            "items": items,
        }
    )


def build_bundle(
    ledger: dict[str, Any],
    custody: dict[str, Any],
    export: dict[str, Any],
    as_of: str,
    engagement_id: str,
    payloads: dict[str, Any],
    include_payloads: bool = True,
) -> dict[str, Any]:
    """Build a portable air-gap evidence bundle with integrity metadata."""
    items = export["manifest"]["items"]
    included = dict(payloads) if include_payloads else {}
    digest = _bundle_digest(ledger["entries"], custody["entries"], items)
    return {
        "format": "h4k-evidence-bundle",
        "version": FORMAT_VERSION,
        "as_of": as_of,
        "engagement_id": engagement_id,
        "ledger": ledger["entries"],
        "custody": custody["entries"],
        "items": items,
        "payloads": included,
        "manifest": export["manifest"],
        "attestation": export["attestation"],
        "bundle_sha256": digest,
    }


def _verify_bundle_items(
    ledger_entries: list[Any], items: list[Any], payloads: dict[str, Any]
) -> tuple[list[str], list[str], int]:
    """Check bundle item metadata and payload digests against the ledger."""
    by_id = {
        entry.get("id"): entry
        for entry in ledger_entries
        if isinstance(entry, dict) and entry.get("id")
    }
    missing_payloads: list[str] = []
    mismatched: list[str] = []
    checked = 0
    for item in items:
        if not isinstance(item, dict):
            mismatched.append("item")
            continue
        evidence_id = _text(item.get("id"), 160)
        entry = by_id.get(evidence_id)
        if entry is None:
            mismatched.append(evidence_id or "item")
            continue
        if item.get("sha256") != entry.get("sha256"):
            mismatched.append(evidence_id)
            continue
        if entry.get("has_payload"):
            if evidence_id not in payloads:
                missing_payloads.append(evidence_id)
                continue
            if _sha256(payloads[evidence_id]) != entry.get("sha256"):
                mismatched.append(evidence_id)
                continue
        checked += 1
    return missing_payloads, mismatched, checked


def verify_import_bundle(bundle: Any) -> dict[str, Any]:
    """Verify an air-gap evidence bundle offline: chains, digests, attestation."""
    if not isinstance(bundle, dict):
        raise ValueError("bundle must be an object")
    if (
        bundle.get("format") != "h4k-evidence-bundle"
        or bundle.get("version") != FORMAT_VERSION
    ):
        raise ValueError("unsupported evidence bundle format or version")
    ledger_entries = bundle.get("ledger")
    custody_entries = bundle.get("custody")
    items = bundle.get("items")
    payloads = bundle.get("payloads", {})
    if not isinstance(ledger_entries, list):
        raise ValueError("bundle ledger missing or malformed")
    if not isinstance(custody_entries, list):
        raise ValueError("bundle custody missing or malformed")
    if not isinstance(items, list) or not isinstance(payloads, dict):
        raise ValueError("bundle items/payloads missing or malformed")
    ledger_verification = verify_chain(ledger_entries)
    custody_verification = verify_chain(custody_entries)
    missing_payloads, mismatched, checked = _verify_bundle_items(
        ledger_entries, items, payloads
    )
    expected_bundle = _bundle_digest(ledger_entries, custody_entries, items)
    bundle_ok = bundle.get("bundle_sha256") == expected_bundle
    manifest = bundle.get("manifest")
    attestation = bundle.get("attestation")
    attestation_ok = False
    if isinstance(manifest, dict) and isinstance(attestation, dict):
        try:
            signer = _select_signer(attestation.get("name"))
            attestation_ok = signer.verify(manifest, attestation)
        except ValueError:
            attestation_ok = False
    return {
        "valid": (
            ledger_verification["valid"]
            and custody_verification["valid"]
            and not missing_payloads
            and not mismatched
            and bundle_ok
            and attestation_ok
        ),
        "as_of": _text(bundle.get("as_of"), 40),
        "engagement_id": _text(bundle.get("engagement_id"), 120),
        "checked": checked,
        "ledger": ledger_verification,
        "custody": custody_verification,
        "missing_payloads": sorted(missing_payloads),
        "mismatched": sorted(mismatched),
        "bundle_sha256_ok": bundle_ok,
        "attestation_ok": attestation_ok,
        "items": items,
    }


def field_kit(available: list[Any] | None = None) -> dict[str, Any]:
    """Compare an operator-supplied kit against the offline collection checklist."""
    provided = _as_list(available, "kit")
    if len(provided) > MAX_KIT_ITEMS:
        raise ValueError(f"at most {MAX_KIT_ITEMS} kit items allowed")
    ids: set[str] = set()
    for index, raw in enumerate(provided):
        if isinstance(raw, dict):
            label = _text(raw.get("id") or raw.get("name"), 80).lower()
        elif isinstance(raw, str):
            label = _text(raw, 80).lower()
        else:
            raise ValueError(f"kit[{index}] must be a string or object")
        if label:
            ids.add(label)
    required_ids = {item["id"] for item in KIT_REQUIRED}
    missing = [item for item in KIT_REQUIRED if item["id"] not in ids]
    extra = sorted(ids - required_ids)
    return {
        "required": [dict(item) for item in KIT_REQUIRED],
        "available": sorted(ids),
        "missing": missing,
        "extra": extra,
        "steps": list(FIELD_STEPS),
        "ready": not missing,
    }


def _default_as_of(
    rows: list[dict[str, Any]], custody: dict[str, Any], explicit: Any
) -> date:
    if explicit:
        return _to_date(explicit, "as_of")
    candidates = [date.fromisoformat(row["collected_at"]) for row in rows]
    candidates.extend(
        date.fromisoformat(event["ts"]) for event in custody.get("events") or []
    )
    return max(candidates) if candidates else DEFAULT_AS_OF


def analyze(
    evidence: list[Any] | None = None,
    custody: list[Any] | None = None,
    import_bundle: Any = None,
    kit: list[Any] | None = None,
    as_of: Any = None,
    signer: str = HashAttestationSigner.name,
    signer_name: str = "operator",
    include_payloads: bool = True,
    engagement_id: str = "",
) -> dict[str, Any]:
    """Build evidence, custody, signed export, air-gap bundle and field kit."""
    evidence = _as_list(evidence, "evidence")
    custody = _as_list(custody, "custody")
    if not evidence and not custody and import_bundle is None and not kit:
        raise ValueError("evidence, custody, import_bundle or kit required")
    if len(evidence) > MAX_EVIDENCE:
        raise ValueError(f"at most {MAX_EVIDENCE} evidence items allowed")
    rows, payloads = _normalize_items(evidence)
    ledger = _ledger_from_rows(rows)
    evidence_ids = {row["id"] for row in rows}
    custody_result = build_custody(custody, evidence_ids)
    as_of_date = _default_as_of(rows, custody_result, as_of)
    for row in rows:
        if row["collected_at"] > as_of_date.isoformat():
            raise ValueError(f"evidence {row['id']!r} collected_at is after as_of")
    export = (
        _build_export(
            ledger,
            custody_result,
            as_of_date.isoformat(),
            engagement_id,
            signer,
            signer_name,
        )
        if rows or custody
        else None
    )
    bundle = (
        build_bundle(
            ledger,
            custody_result,
            export,
            as_of_date.isoformat(),
            engagement_id,
            payloads,
            include_payloads=include_payloads,
        )
        if export
        else None
    )
    imported = (
        verify_import_bundle(import_bundle) if import_bundle is not None else None
    )
    kit_result = field_kit(kit)
    mismatches = [row["id"] for row in rows if not row["hash_ok"]]
    return {
        "as_of": as_of_date.isoformat(),
        "ledger": ledger,
        "custody": custody_result,
        "export": export or {},
        "bundle": bundle,
        "imported": imported,
        "field_kit": kit_result,
        "summary": {
            "evidence_items": ledger["count"],
            "evidence_bytes": sum(row["bytes"] for row in rows),
            "ledger_valid": ledger["verification"]["valid"],
            "hash_mismatches": len(mismatches),
            "mismatched_items": mismatches,
            "custody_events": custody_result["count"],
            "custody_valid": custody_result["verification"]["valid"],
            "custody_missing_refs": len(custody_result["referenced_missing"]),
            "signer": _text(signer, 60) or HashAttestationSigner.name,
            "attestation_valid": bool((export or {}).get("verified", False)),
            "bundle_bytes": len(_canonical(bundle)) if bundle else 0,
            "import_valid": (imported or {}).get("valid"),
            "kit_missing": len(kit_result["missing"]),
            "kit_ready": kit_result["ready"],
        },
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger evidence/custody integrity failures and field-kit gaps."""
    rows: list[dict[str, Any]] = []
    summary = result.get("summary") or {}
    ledger = result.get("ledger") or {}
    if ledger and not (ledger.get("verification") or {}).get("valid", True):
        rows.append(
            {
                "host": host,
                "name": "evidence: hash chain failed verification",
                "severity": "HIGH",
                "cwe": "",
                "module": "evidence-locker",
                "reference": "EVIDENCE",
                "detail": (
                    "first_bad="
                    f"{(ledger.get('verification') or {}).get('first_bad')}"
                ),
            }
        )
    mismatches = summary.get("mismatched_items") or []
    if mismatches:
        rows.append(
            {
                "host": host,
                "name": f"evidence: {len(mismatches)} item digest mismatches",
                "severity": "HIGH",
                "cwe": "",
                "module": "evidence-locker",
                "reference": "EVIDENCE-HASH",
                "detail": "ids=" + ",".join(mismatches[:10]),
            }
        )
    custody = result.get("custody") or {}
    if custody and not (custody.get("verification") or {}).get("valid", True):
        rows.append(
            {
                "host": host,
                "name": "custody: hash chain failed verification",
                "severity": "HIGH",
                "cwe": "",
                "module": "evidence-custody",
                "reference": "CUSTODY",
                "detail": (
                    "first_bad="
                    f"{(custody.get('verification') or {}).get('first_bad')}"
                ),
            }
        )
    missing_refs = custody.get("referenced_missing") or []
    if missing_refs:
        rows.append(
            {
                "host": host,
                "name": f"custody: {len(missing_refs)} events reference unknown evidence",
                "severity": "MEDIUM",
                "cwe": "",
                "module": "evidence-custody",
                "reference": "CUSTODY-REF",
                "detail": "ids=" + ",".join(missing_refs[:10]),
            }
        )
    imported = result.get("imported") or {}
    if imported and not imported.get("valid", True):
        rows.append(
            {
                "host": host,
                "name": "evidence: air-gap bundle verification failed",
                "severity": "HIGH",
                "cwe": "",
                "module": "evidence-bundle",
                "reference": "EVIDENCE-BUNDLE",
                "detail": (
                    f"missing_payloads={len(imported.get('missing_payloads') or [])} "
                    f"mismatched={len(imported.get('mismatched') or [])} "
                    f"attestation_ok={imported.get('attestation_ok')}"
                ),
            }
        )
    kit = result.get("field_kit") or {}
    missing_kit = kit.get("missing") or []
    if missing_kit:
        rows.append(
            {
                "host": host,
                "name": f"field-kit: {len(missing_kit)} required items missing",
                "severity": "LOW",
                "cwe": "",
                "module": "evidence-field-kit",
                "reference": "FIELD-KIT",
                "detail": "ids=" + ",".join(item["id"] for item in missing_kit[:10]),
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned evidence locker result for CI and demos."""
    evidence = [
        {
            "id": "pcap-1",
            "kind": "pcap",
            "engagement_id": "eng-demo",
            "data": {"frames": 120, "capture": "demo"},
            "collected_at": "2020-02-01",
            "custodian": "operator",
            "source": "10.10.10.5",
            "sealed": True,
        },
        {
            "id": "loot-1",
            "kind": "loot",
            "engagement_id": "eng-demo",
            "data": {"flags": ["demo-flag"], "creds": 1},
            "collected_at": "2020-02-02",
            "custodian": "operator",
            "source": "10.10.10.9",
            "sealed": True,
        },
    ]
    custody = [
        {
            "evidence_id": "pcap-1",
            "ts": "2020-02-01",
            "action": "collected",
            "actor": "operator",
            "to_custodian": "operator",
            "location": "lab",
        },
        {
            "evidence_id": "pcap-1",
            "ts": "2020-02-03",
            "action": "transferred",
            "actor": "operator",
            "from_custodian": "operator",
            "to_custodian": "analyst",
            "location": "vault",
        },
        {
            "evidence_id": "loot-1",
            "ts": "2020-02-04",
            "action": "sealed",
            "actor": "analyst",
            "location": "vault",
        },
    ]
    result = analyze(
        evidence=evidence,
        custody=custody,
        kit=["write-blocker", "hash-utility", "camera", "custody-forms"],
        as_of="2020-03-01",
        engagement_id="eng-demo",
    )
    result["sandbox"] = True
    return result


# ---- offline Markdown digest ------------------------------------------------
MAX_DIGEST_ROWS = 40
MAX_DIGEST_FIELD_CHARS = 120
MAX_REPORTED_ERRORS = 20
MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024
MAX_SNAPSHOT_ROWS = 5000
EVIDENCE_DIGEST_FILENAME = "h4k-evidence-locker.md"
LOCKER_DIGEST_FILENAME = EVIDENCE_DIGEST_FILENAME
_KIT_LABELS = {item["id"]: item["label"] for item in KIT_REQUIRED}
_KIT_REQUIRED_IDS = {item["id"] for item in KIT_REQUIRED}
_LOCKER_MARKERS = (
    "ledger",
    "custody",
    "export",
    "bundle",
    "imported",
    "field_kit",
    "summary",
    "as_of",
    "limitations",
    "sandbox",
    "ingested",
    "skipped_out_of_scope",
    "evidence",
    "kit",
    "host",
    "label",
    "read_only",
)


def _as_non_negative_int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0
    return max(number, 0)


def _as_bool(value: Any) -> bool:
    return value if isinstance(value, bool) else False


def _optional_bool(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _optional_index(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if number >= 0 else None


def _hex64(value: Any) -> str:
    text = _text(value, 128).lower()
    return text if _SHA256_RE.match(text) else ""


def _cell(value: Any, limit: int = MAX_DIGEST_FIELD_CHARS) -> str:
    """One Markdown table cell: whitespace collapsed, pipes/backticks tamed."""
    text = " ".join(str("" if value is None else value).split())
    return text.replace("|", "\\|").replace("`", "'")[:limit]


def _yes_no(value: Any) -> str:
    return "yes" if _as_bool(value) else "no"


def _parse_locker_snapshot(
    value: Any, label: str = "locker", depth: int = 0
) -> Mapping[str, Any]:
    """Accept a saved evidence-locker result, raw JSON text or content envelope."""
    if depth > 4:
        raise ValueError(f"{label} content envelope is nested too deeply")
    if value is None:
        return {}
    if isinstance(value, str):
        try:
            size = len(value.encode("utf-8"))
        except (AttributeError, UnicodeError):
            raise ValueError(f"{label} is not valid text") from None
        if size > MAX_SNAPSHOT_BYTES:
            raise ValueError(f"{label} exceeds {MAX_SNAPSHOT_BYTES} bytes")
        if not value.strip():
            return {}
        try:
            value = json.loads(value)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"{label} is not valid JSON") from exc

    if isinstance(value, Mapping):
        if "content" in value and not any(key in value for key in _LOCKER_MARKERS):
            inner = value["content"]
            if isinstance(inner, (str, Mapping)):
                return _parse_locker_snapshot(inner, label, depth + 1)
            raise ValueError(
                f"{label} must be an evidence locker result, JSON text or a "
                "content envelope"
            )
        try:
            encoded = json.dumps(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{label} is not valid JSON data") from exc
        if len(encoded.encode("utf-8")) > MAX_SNAPSHOT_BYTES:
            raise ValueError(f"{label} exceeds {MAX_SNAPSHOT_BYTES} bytes")
        return value
    raise ValueError(
        f"{label} must be an evidence locker result, JSON text or a content " "envelope"
    )


def _mapping_field(
    data: Mapping[str, Any], key: str, errors: list[str]
) -> Mapping[str, Any]:
    value = data.get(key)
    if value is None:
        return {}
    if isinstance(value, Mapping):
        return value
    errors.append(f"{key}: must be an object")
    return {}


def _list_field(
    data: Mapping[str, Any], key: str, errors: list[str], *, prefix: str = ""
) -> list[Any]:
    value = data.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        errors.append(f"{prefix}{key}: must be a list")
        return []
    if len(value) > MAX_SNAPSHOT_ROWS:
        raise ValueError(f"{prefix}{key} exceeds {MAX_SNAPSHOT_ROWS} rows")
    return value


def _bounded_names(
    value: Any, *, field: str = "", errors: list[str] | None = None
) -> dict[str, Any]:
    if value is None:
        value = []
    if not isinstance(value, (list, tuple)):
        if errors is not None:
            errors.append(f"{field}: must be a list")
        value = []
    names: list[str] = []
    for raw in value[:MAX_SNAPSHOT_ROWS]:
        if not isinstance(raw, str):
            continue
        text = _text(raw, 160)
        if text and text not in names:
            names.append(text)
    names.sort()
    returned = names[:MAX_DIGEST_ROWS]
    return {
        "items": returned,
        "count": len(names),
        "returned": len(returned),
        "truncated": len(names) > len(returned),
    }


def _digest_ledger(ledger_in: Mapping[str, Any], errors: list[str]) -> dict[str, Any]:
    if not ledger_in:
        return {
            "present": False,
            "count": 0,
            "total_bytes": 0,
            "valid": False,
            "checked": 0,
            "first_bad": None,
            "head": "",
            "mismatched_count": 0,
            "mismatched_items": [],
            "mismatched_truncated": False,
            "rows": [],
            "returned": 0,
            "truncated": False,
        }
    items_raw = _list_field(ledger_in, "items", errors, prefix="ledger.")
    _list_field(ledger_in, "entries", errors, prefix="ledger.")
    verification_in = _mapping_field(ledger_in, "verification", errors)
    rows: list[dict[str, Any]] = []
    for index, raw in enumerate(items_raw):
        if not isinstance(raw, Mapping):
            errors.append(f"ledger.items[{index}]: not an object")
            continue
        evidence_id = _text(raw.get("id") or raw.get("name"), 160)
        if not evidence_id:
            errors.append(f"ledger.items[{index}]: id is required")
            continue
        kind = _text(raw.get("kind") or raw.get("type"), 40).lower() or "other"
        if kind not in KINDS:
            kind = "other"
        hash_ok_raw = raw.get("hash_ok")
        if isinstance(hash_ok_raw, bool):
            hash_ok = hash_ok_raw
        else:
            declared = _text(raw.get("declared_sha256"), 128).lower()
            computed = _text(raw.get("computed_sha256"), 128).lower()
            hash_ok = not (declared and computed) or declared == computed
        rows.append(
            {
                "id": evidence_id,
                "kind": kind,
                "sha256": _hex64(raw.get("sha256")),
                "bytes": _as_non_negative_int(raw.get("bytes", raw.get("size"))),
                "collected_at": _text(raw.get("collected_at"), 40),
                "sealed": _as_bool(raw.get("sealed")),
                "hash_ok": hash_ok,
            }
        )
    rows.sort(key=lambda row: (row["id"], row["collected_at"]))
    mismatched = sorted({row["id"] for row in rows if not row["hash_ok"]})
    returned = min(len(rows), MAX_DIGEST_ROWS)
    verification_out = {
        "valid": _as_bool(verification_in.get("valid")),
        "checked": _as_non_negative_int(verification_in.get("checked")),
        "first_bad": _optional_index(verification_in.get("first_bad")),
        "head": _hex64(verification_in.get("head") or ledger_in.get("head")),
    }
    return {
        "present": True,
        "count": len(rows),
        "total_bytes": sum(row["bytes"] for row in rows),
        "valid": verification_out["valid"],
        "checked": verification_out["checked"],
        "first_bad": verification_out["first_bad"],
        "head": verification_out["head"],
        "mismatched_count": len(mismatched),
        "mismatched_items": mismatched[:MAX_DIGEST_ROWS],
        "mismatched_truncated": len(mismatched) > MAX_DIGEST_ROWS,
        "rows": rows[:returned],
        "returned": returned,
        "truncated": len(rows) > returned,
    }


def _digest_custody(custody_in: Mapping[str, Any], errors: list[str]) -> dict[str, Any]:
    if not custody_in:
        return {
            "present": False,
            "count": 0,
            "valid": False,
            "checked": 0,
            "first_bad": None,
            "head": "",
            "by_action": dict.fromkeys(CUSTODY_ACTIONS, 0),
            "referenced_missing": {
                "items": [],
                "count": 0,
                "returned": 0,
                "truncated": False,
            },
        }
    events = _list_field(custody_in, "events", errors, prefix="custody.")
    _list_field(custody_in, "entries", errors, prefix="custody.")
    verification_in = _mapping_field(custody_in, "verification", errors)
    count = (
        len(events)
        if "events" in custody_in
        else _as_non_negative_int(custody_in.get("count"))
    )
    by_action_in = _mapping_field(custody_in, "by_action", errors)
    by_action = {
        action: _as_non_negative_int(by_action_in.get(action))
        for action in CUSTODY_ACTIONS
    }
    missing = _bounded_names(
        custody_in.get("referenced_missing"),
        field="custody.referenced_missing",
        errors=errors,
    )
    return {
        "present": True,
        "count": count,
        "valid": _as_bool(verification_in.get("valid")),
        "checked": _as_non_negative_int(verification_in.get("checked")),
        "first_bad": _optional_index(verification_in.get("first_bad")),
        "head": _hex64(verification_in.get("head") or custody_in.get("head")),
        "by_action": by_action,
        "referenced_missing": missing,
    }


def _digest_attestation(
    export_in: Mapping[str, Any], errors: list[str]
) -> dict[str, Any]:
    if not export_in:
        return {
            "present": False,
            "valid": False,
            "signer": "",
            "name": "",
            "algorithm": "",
            "cryptographic": False,
            "digest": "",
            "manifest_items": 0,
        }
    raw_attestation = export_in.get("attestation")
    if raw_attestation is None:
        attestation_in: Mapping[str, Any] = {}
    elif isinstance(raw_attestation, Mapping):
        attestation_in = raw_attestation
    else:
        errors.append("export.attestation: must be an object")
        attestation_in = {}
    manifest_in = _mapping_field(export_in, "manifest", errors)
    manifest_items = manifest_in.get("items")
    manifest_count = 0
    if manifest_items is not None:
        if not isinstance(manifest_items, list):
            errors.append("export.manifest.items: must be a list")
        elif len(manifest_items) > MAX_SNAPSHOT_ROWS:
            raise ValueError(f"export.manifest.items exceeds {MAX_SNAPSHOT_ROWS} rows")
        else:
            manifest_count = len(manifest_items)
    return {
        "present": bool(attestation_in),
        "valid": _as_bool(export_in.get("verified")),
        "signer": _text(attestation_in.get("signer"), 120),
        "name": _text(attestation_in.get("name"), 60).lower(),
        "algorithm": _text(attestation_in.get("algorithm"), 40).lower(),
        "cryptographic": False,
        "digest": _hex64(attestation_in.get("digest")),
        "manifest_items": manifest_count,
    }


def _digest_import(imported_in: Any, errors: list[str]) -> dict[str, Any]:
    if imported_in is None:
        return {
            "present": False,
            "valid": None,
            "as_of": "",
            "engagement_id": "",
            "checked": 0,
            "ledger_valid": False,
            "custody_valid": False,
            "ledger_first_bad": None,
            "custody_first_bad": None,
            "missing_payloads": {
                "items": [],
                "count": 0,
                "returned": 0,
                "truncated": False,
            },
            "mismatched": {
                "items": [],
                "count": 0,
                "returned": 0,
                "truncated": False,
            },
            "bundle_sha256_ok": False,
            "attestation_ok": False,
            "items_count": 0,
        }
    if not isinstance(imported_in, Mapping):
        errors.append("imported: must be an object")
        return {
            "present": False,
            "valid": None,
            "as_of": "",
            "engagement_id": "",
            "checked": 0,
            "ledger_valid": False,
            "custody_valid": False,
            "ledger_first_bad": None,
            "custody_first_bad": None,
            "missing_payloads": {
                "items": [],
                "count": 0,
                "returned": 0,
                "truncated": False,
            },
            "mismatched": {
                "items": [],
                "count": 0,
                "returned": 0,
                "truncated": False,
            },
            "bundle_sha256_ok": False,
            "attestation_ok": False,
            "items_count": 0,
        }
    ledger_v = _mapping_field(imported_in, "ledger", errors)
    custody_v = _mapping_field(imported_in, "custody", errors)
    items_raw = imported_in.get("items")
    items_count = 0
    if items_raw is not None:
        if not isinstance(items_raw, list):
            errors.append("imported.items: must be a list")
        elif len(items_raw) > MAX_SNAPSHOT_ROWS:
            raise ValueError(f"imported.items exceeds {MAX_SNAPSHOT_ROWS} rows")
        else:
            items_count = len(items_raw)
    return {
        "present": True,
        "valid": _optional_bool(imported_in.get("valid")),
        "as_of": _text(imported_in.get("as_of"), 40),
        "engagement_id": _text(imported_in.get("engagement_id"), 120),
        "checked": _as_non_negative_int(imported_in.get("checked")),
        "ledger_valid": _as_bool(ledger_v.get("valid")),
        "custody_valid": _as_bool(custody_v.get("valid")),
        "ledger_first_bad": _optional_index(ledger_v.get("first_bad")),
        "custody_first_bad": _optional_index(custody_v.get("first_bad")),
        "missing_payloads": _bounded_names(
            imported_in.get("missing_payloads"),
            field="imported.missing_payloads",
            errors=errors,
        ),
        "mismatched": _bounded_names(
            imported_in.get("mismatched"),
            field="imported.mismatched",
            errors=errors,
        ),
        "bundle_sha256_ok": _as_bool(imported_in.get("bundle_sha256_ok")),
        "attestation_ok": _as_bool(imported_in.get("attestation_ok")),
        "items_count": items_count,
    }


def _count_unique_items(value: Any, field: str, errors: list[str]) -> int:
    if value is None:
        return 0
    if not isinstance(value, list):
        errors.append(f"{field}: must be a list")
        return 0
    if len(value) > MAX_SNAPSHOT_ROWS:
        raise ValueError(f"{field} exceeds {MAX_SNAPSHOT_ROWS} rows")
    names: set[str] = set()
    for raw in value:
        if isinstance(raw, Mapping):
            text = _text(raw.get("id") or raw.get("name"), 80).lower()
        elif isinstance(raw, str):
            text = _text(raw, 80).lower()
        else:
            text = ""
        if text:
            names.add(text)
    return len(names)


def _digest_field_kit(kit_in: Mapping[str, Any], errors: list[str]) -> dict[str, Any]:
    empty_missing = {
        "items": [],
        "count": 0,
        "returned": 0,
        "truncated": False,
    }
    if not kit_in:
        return {
            "present": False,
            "ready": False,
            "required_count": len(KIT_REQUIRED),
            "available_count": 0,
            "extra_count": 0,
            "missing_count": 0,
            "missing": empty_missing,
        }
    raw_missing = kit_in.get("missing")
    if raw_missing is None:
        raw_missing = []
    if not isinstance(raw_missing, list):
        errors.append("field_kit.missing: must be a list")
        raw_missing = []
    elif len(raw_missing) > MAX_SNAPSHOT_ROWS:
        raise ValueError(f"field_kit.missing exceeds {MAX_SNAPSHOT_ROWS} rows")
    missing_ids: list[str] = []
    for index, raw in enumerate(raw_missing):
        if isinstance(raw, Mapping):
            item_id = _text(raw.get("id") or raw.get("name"), 80).lower()
        elif isinstance(raw, str):
            item_id = _text(raw, 80).lower()
        else:
            errors.append(f"field_kit.missing[{index}]: must be a string or object")
            continue
        if not item_id:
            errors.append(f"field_kit.missing[{index}]: id is required")
            continue
        if item_id not in _KIT_REQUIRED_IDS:
            errors.append(f"field_kit.missing[{index}]: unknown required item")
            continue
        if item_id not in missing_ids:
            missing_ids.append(item_id)
    missing = _bounded_names(missing_ids)
    return {
        "present": True,
        "ready": _as_bool(kit_in.get("ready")),
        "required_count": len(KIT_REQUIRED),
        "available_count": _count_unique_items(
            kit_in.get("available"), "field_kit.available", errors
        ),
        "extra_count": _count_unique_items(
            kit_in.get("extra"), "field_kit.extra", errors
        ),
        "missing_count": missing["count"],
        "missing": missing,
    }


def build_digest(locker_result: Any, *, label: str = "") -> dict[str, Any]:
    """Summarize a saved offline evidence-locker result for Markdown handoff.

    Accepts a saved ``POST /api/source/evidence-locker`` result, raw JSON text,
    a content envelope or ``None``. Only whitelisted fields leave this
    function: raw payloads, paths, descriptions, tags, custody event values
    and stray credential fields are dropped. Evidence rows carry identifiers
    and safe integrity metadata only, chains are re-validated from supplied
    booleans/first-bad indexes, cryptographic signing is forced false, and
    rendered tables are capped at ``MAX_DIGEST_ROWS`` with malformed rows
    counted/reported rather than fatal. Pure: no filesystem write, socket,
    clock, process, network or model.
    """
    data = _parse_locker_snapshot(locker_result)
    errors: list[str] = []
    ledger_in = _mapping_field(data, "ledger", errors)
    custody_in = _mapping_field(data, "custody", errors)
    export_in = _mapping_field(data, "export", errors)
    kit_in = _mapping_field(data, "field_kit", errors)
    ledger = _digest_ledger(ledger_in, errors)
    custody = _digest_custody(custody_in, errors)
    attestation = _digest_attestation(export_in, errors)
    imported = _digest_import(data.get("imported"), errors)
    kit = _digest_field_kit(kit_in, errors)

    bundle = data.get("bundle")
    bundle_bytes = 0
    if isinstance(bundle, Mapping):
        try:
            bundle_bytes = len(_canonical(bundle).encode("utf-8"))
        except (TypeError, ValueError):
            errors.append("bundle: not valid JSON data")

    engagement_id = _text(data.get("engagement_id"), 120)
    if not engagement_id:
        for source in (
            export_in.get("manifest"),
            bundle,
            data.get("imported"),
        ):
            if isinstance(source, Mapping) and source.get("engagement_id"):
                engagement_id = _text(source.get("engagement_id"), 120)
                if engagement_id:
                    break
    sandbox = _as_bool(data.get("sandbox"))
    summary = {
        "evidence_items": ledger["count"],
        "evidence_bytes": ledger["total_bytes"],
        "ledger_valid": ledger["valid"],
        "hash_mismatches": ledger["mismatched_count"],
        "mismatched_items": ledger["mismatched_items"],
        "custody_events": custody["count"],
        "custody_valid": custody["valid"],
        "custody_missing_refs": custody["referenced_missing"]["count"],
        "signer": attestation["name"] or HashAttestationSigner.name,
        "attestation_valid": attestation["valid"],
        "bundle_bytes": bundle_bytes,
        "import_valid": imported["valid"],
        "kit_missing": kit["missing_count"],
        "kit_ready": kit["ready"],
        "sandbox": sandbox,
        "read_only": True,
    }
    return {
        "label": str(label or ""),
        "as_of": _text(data.get("as_of"), 40),
        "engagement_id": engagement_id,
        "ledger": ledger,
        "custody": custody,
        "attestation": attestation,
        "import": imported,
        "field_kit": kit,
        "summary": summary,
        "skipped_rows": len(errors),
        "errors": errors[:MAX_REPORTED_ERRORS],
        "errors_truncated": len(errors) > MAX_REPORTED_ERRORS,
        "sandbox": sandbox,
        "read_only": True,
    }


def _section(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _render_names(
    section: Mapping[str, Any], label: str, *, empty: str = "none"
) -> list[str]:
    items = section.get("items")
    item_list = items if isinstance(items, list) else []
    count = _as_non_negative_int(section.get("count", len(item_list)))
    if not item_list:
        return [f"- {label}: {empty}"]
    text = ", ".join(_cell(item, 80) for item in item_list[:MAX_DIGEST_ROWS])
    lines = [f"- {label} ({count}): {text}"]
    if _as_bool(section.get("truncated")):
        lines.append(f"- … more {label.lower()} omitted (showing {MAX_DIGEST_ROWS})")
    return lines


def render_digest(report: Mapping[str, Any]) -> str:
    """Render a ``build_digest`` report as a bounded Markdown handoff."""
    label = str(report.get("label") or "")
    as_of = str(report.get("as_of") or "")
    engagement_id = str(report.get("engagement_id") or "")
    summary = _section(report.get("summary"))
    ledger = _section(report.get("ledger"))
    custody = _section(report.get("custody"))
    attestation = _section(report.get("attestation"))
    imported = _section(report.get("import"))
    kit = _section(report.get("field_kit"))

    title = "# Evidence locker digest"
    if label:
        title += f" — {_cell(label)}"
    lines = [title, ""]
    if label:
        lines.append(f"- Label: `{_cell(label)}`")
    if as_of:
        lines.append(f"- As of: {_cell(as_of, 40)}")
    lines.append(f"- Engagement: {_cell(engagement_id, 120) or 'unassigned'}")
    lines += [
        f"- Evidence: {_as_non_negative_int(summary.get('evidence_items'))} "
        f"item(s), {_as_non_negative_int(summary.get('evidence_bytes'))} bytes; "
        f"ledger valid {_yes_no(summary.get('ledger_valid'))}, hash mismatches "
        f"{_as_non_negative_int(summary.get('hash_mismatches'))}",
        f"- Custody: {_as_non_negative_int(summary.get('custody_events'))} "
        f"event(s); chain valid {_yes_no(summary.get('custody_valid'))}, "
        f"missing references {_as_non_negative_int(summary.get('custody_missing_refs'))}",
    ]
    if _as_bool(attestation.get("present")):
        lines.append(
            f"- Attestation: valid {_yes_no(attestation.get('valid'))} "
            f"({_cell(attestation.get('name') or 'none', 60)} by "
            f"{_cell(attestation.get('signer') or 'operator', 120)})"
        )
    else:
        lines.append("- Attestation: not supplied")
    if _as_bool(imported.get("present")):
        import_valid = imported.get("valid")
        import_label = "unknown" if import_valid is None else _yes_no(import_valid)
        lines.append(f"- Air-gap import: valid {import_label}")
    else:
        lines.append("- Air-gap import: not supplied")
    lines.append(
        f"- Field kit: {'ready' if _as_bool(kit.get('ready')) else 'not ready'} "
        f"({_as_non_negative_int(summary.get('kit_missing'))} missing)"
    )
    lines.append(
        "- Read-only: operator-supplied evidence metadata only — no filesystem "
        "write, payload, custody event value, clock, network, model or "
        "credential material"
    )

    lines += ["", "## Ledger", ""]
    if not _as_bool(ledger.get("present")):
        lines.append("Ledger not supplied.")
    else:
        first_bad = ledger.get("first_bad")
        first_bad_text = "none" if first_bad is None else str(first_bad)
        head = _cell(ledger.get("head"), 64)
        lines += [
            f"- Valid: {_yes_no(ledger.get('valid'))} "
            f"(checked {_as_non_negative_int(ledger.get('checked'))}, "
            f"first bad {first_bad_text})",
            f"- Head: `{head}`" if head else "- Head: none",
            f"- Items: {_as_non_negative_int(ledger.get('count'))} "
            f"(returned {_as_non_negative_int(ledger.get('returned'))}, "
            f"truncated {_yes_no(ledger.get('truncated'))})",
        ]
        rows = ledger.get("rows")
        row_list = rows if isinstance(rows, list) else []
        if not row_list:
            lines.append("No evidence items recorded.")
        else:
            headers = (
                "id",
                "kind",
                "sha256",
                "bytes",
                "collected_at",
                "sealed",
            )
            lines.append("| " + " | ".join(headers) + " |")
            lines.append("| " + " | ".join("---" for _ in headers) + " |")
            for row in row_list[:MAX_DIGEST_ROWS]:
                if not isinstance(row, Mapping):
                    continue
                cells = [
                    _cell(row.get("id"), 160),
                    _cell(row.get("kind"), 40),
                    _cell(row.get("sha256"), 64),
                    str(_as_non_negative_int(row.get("bytes"))),
                    _cell(row.get("collected_at"), 40),
                    _yes_no(row.get("sealed")),
                ]
                lines.append("| " + " | ".join(cells) + " |")
            count = _as_non_negative_int(ledger.get("count"))
            returned = _as_non_negative_int(ledger.get("returned"))
            if count > returned:
                lines.append(f"- … {count - returned} more item(s) omitted")
        mismatches = _section(ledger)
        mismatch_count = _as_non_negative_int(mismatches.get("mismatched_count"))
        if mismatch_count:
            mismatch_items = mismatches.get("mismatched_items")
            mismatch_list = mismatch_items if isinstance(mismatch_items, list) else []
            text = ", ".join(_cell(item, 80) for item in mismatch_list)
            if text:
                lines.append(f"- Mismatched items ({mismatch_count}): {text}")
            if _as_bool(mismatches.get("mismatched_truncated")):
                lines.append("- … more mismatched items omitted")

    lines += ["", "## Custody", ""]
    if not _as_bool(custody.get("present")):
        lines.append("Custody chain not supplied.")
    else:
        first_bad = custody.get("first_bad")
        first_bad_text = "none" if first_bad is None else str(first_bad)
        head = _cell(custody.get("head"), 64)
        lines += [
            f"- Valid: {_yes_no(custody.get('valid'))} "
            f"(checked {_as_non_negative_int(custody.get('checked'))}, "
            f"first bad {first_bad_text})",
            f"- Head: `{head}`" if head else "- Head: none",
            f"- Events: {_as_non_negative_int(custody.get('count'))}",
        ]
        by_action = _section(custody.get("by_action"))
        action_text = ", ".join(
            f"{action} {_as_non_negative_int(by_action.get(action))}"
            for action in CUSTODY_ACTIONS
            if _as_non_negative_int(by_action.get(action)) > 0
        )
        lines.append(f"- By action: {action_text or 'none'}")
        lines += _render_names(
            _section(custody.get("referenced_missing")),
            "Missing references",
        )

    lines += ["", "## Attestation", ""]
    if not _as_bool(attestation.get("present")):
        lines.append("Attestation not supplied.")
    else:
        digest = _cell(attestation.get("digest"), 64)
        lines += [
            f"- Valid: {_yes_no(attestation.get('valid'))}",
            f"- Signer: {_cell(attestation.get('signer') or 'operator', 120)}",
            f"- Name: {_cell(attestation.get('name') or 'none', 60)}",
            f"- Algorithm: {_cell(attestation.get('algorithm') or 'none', 40)}",
            "- Cryptographic signature: no",
            f"- Manifest items: {_as_non_negative_int(attestation.get('manifest_items'))}",
            f"- Digest: `{digest}`" if digest else "- Digest: none",
        ]

    lines += ["", "## Air-gap import", ""]
    if not _as_bool(imported.get("present")):
        lines.append("No imported bundle was verified.")
    else:
        import_valid = imported.get("valid")
        import_label = "unknown" if import_valid is None else _yes_no(import_valid)
        lines += [
            f"- Valid: {import_label}",
            f"- Checked items: {_as_non_negative_int(imported.get('checked'))}",
            f"- Ledger valid: {_yes_no(imported.get('ledger_valid'))}, "
            f"custody valid: {_yes_no(imported.get('custody_valid'))}",
            f"- Bundle digest ok: {_yes_no(imported.get('bundle_sha256_ok'))}, "
            f"attestation ok: {_yes_no(imported.get('attestation_ok'))}",
        ]
        import_as_of = _text(imported.get("as_of"), 40)
        if import_as_of:
            lines.append(f"- Imported as of: {_cell(import_as_of, 40)}")
        import_engagement = _text(imported.get("engagement_id"), 120)
        if import_engagement:
            lines.append(f"- Imported engagement: {_cell(import_engagement, 120)}")
        lines += _render_names(
            _section(imported.get("missing_payloads")),
            "Missing payloads",
        )
        lines += _render_names(
            _section(imported.get("mismatched")),
            "Mismatched items",
        )

    lines += ["", "## Field kit", ""]
    if not _as_bool(kit.get("present")):
        lines.append("Field kit not supplied.")
    else:
        lines += [
            f"- Ready: {_yes_no(kit.get('ready'))}",
            f"- Required: {_as_non_negative_int(kit.get('required_count'))}, "
            f"available: {_as_non_negative_int(kit.get('available_count'))}, "
            f"extra: {_as_non_negative_int(kit.get('extra_count'))}",
        ]
        missing = _section(kit.get("missing"))
        items = missing.get("items")
        item_list = items if isinstance(items, list) else []
        missing_count = _as_non_negative_int(missing.get("count", len(item_list)))
        if not item_list:
            lines.append("- Missing: none")
        else:
            parts = []
            for item in item_list[:MAX_DIGEST_ROWS]:
                item_id = str(item)
                label_text = _KIT_LABELS.get(item_id, "")
                rendered = _cell(item_id, 80)
                if label_text:
                    rendered += f" ({_cell(label_text, 80)})"
                parts.append(rendered)
            lines.append(f"- Missing ({missing_count}): " + ", ".join(parts))
            if _as_bool(missing.get("truncated")):
                lines.append(
                    f"- … more missing items omitted (showing {MAX_DIGEST_ROWS})"
                )

    skipped = _as_non_negative_int(report.get("skipped_rows"))
    if skipped:
        lines += ["", f"## Skipped rows ({skipped})", ""]
        errors = report.get("errors") or []
        for error in errors[:MAX_REPORTED_ERRORS]:
            lines.append(f"- {_cell(error)}")
        if report.get("errors_truncated"):
            lines.append(f"- … {skipped - MAX_REPORTED_ERRORS} more omitted")

    return "\n".join(lines).rstrip() + "\n"
