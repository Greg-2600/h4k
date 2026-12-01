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
