"""Audit log, backup/restore and retention/GC planner (Backlog #81).

Deterministic, offline data-hygiene helpers over operator-supplied records:

* **Audit log** — normalises events into a SHA-256 hash chain (each row commits
  to the previous hash), verifies an existing chain to detect edits/reordering,
  and exports JSON or Markdown. Timestamps come from the operator, never the
  wall clock.
* **Backup/restore** — builds a portable manifest with per-record SHA-256
  digests plus a bundle digest, and verifies a restored bundle for missing,
  mismatched or tampered records. Bundle encryption is a pluggable codec
  interface; only the identity codec ships (no key handling, no crypto claims).
* **Retention/GC** — applies age expiry, per-kind byte quotas, a per-engagement
  byte cap and a global record cap to a supplied artifact inventory, producing
  an explicit keep/prune plan with reasons and freed bytes. Nothing is deleted
  from disk.

No filesystem writes, network, model, tool execution or wall-clock reads;
sandbox mode returns a deterministic canned plan.
"""

from __future__ import annotations

import hashlib
import json
from datetime import date, datetime
from typing import Any, Protocol

LIMITATIONS = (
    "Offline audit/backup/retention planner only: events, records and artifact "
    "metadata are supplied by the operator (dates are never read from the wall "
    "clock), the audit chain is an integrity seal rather than a signature, "
    "backup bundles are integrity-checked but not encrypted in the shipped "
    "identity codec (encryption is an opt-in pluggable codec with no bundled "
    "keys), and the retention plan never deletes files. This is a data-hygiene "
    "aid, not a certified forensic chain of custody."
)

FORMAT_VERSION = 1
GENESIS_HASH = "0" * 64
MAX_EVENTS = 2000
MAX_RECORDS = 2000
MAX_ARTIFACTS = 5000
MAX_BUNDLE_BYTES = 4_000_000
DEFAULT_AS_OF = date(2020, 1, 1)
DEFAULT_RETAIN_DAYS = 30
DEFAULT_ENGAGEMENT_CAP = 200_000_000
DEFAULT_KIND_QUOTAS = {
    "pcap": 50_000_000,
    "corpus": 20_000_000,
    "fuzz": 100_000_000,
    "other": 50_000_000,
}
KINDS = tuple(DEFAULT_KIND_QUOTAS)
AUDIT_OUTCOMES = ("success", "failed", "denied", "info", "warning", "other")
LEDGER_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


class BundleCodec(Protocol):
    """Pluggable backup bundle codec (identity ships; no keys handled)."""

    name: str

    def encode(self, bundle: dict[str, Any]) -> dict[str, Any]: ...

    def decode(self, bundle: dict[str, Any]) -> dict[str, Any]: ...


class IdentityCodec:
    """The only shipped codec: integrity only, explicitly not encryption."""

    name = "none"

    def encode(self, bundle: dict[str, Any]) -> dict[str, Any]:
        return bundle

    def decode(self, bundle: dict[str, Any]) -> dict[str, Any]:
        return bundle


CIPHERS: dict[str, BundleCodec] = {"none": IdentityCodec()}


def register_codec(codec: BundleCodec) -> None:
    """Register an opt-in bundle codec; h4k bundles no key material."""
    label = (getattr(codec, "name", "") or "").strip().lower()
    if not label or label == "none":
        raise ValueError("codec must have a non-empty name other than 'none'")
    CIPHERS[label] = codec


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


def _digest(payload: str, previous: str) -> str:
    return hashlib.sha256((previous + "\n" + payload).encode("utf-8")).hexdigest()


def _normalize_event(raw: Any, index: int) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError(f"events[{index}] must be an object")
    action = _text(raw.get("action") or raw.get("event"), 80)
    if not action:
        raise ValueError(f"events[{index}].action is required")
    outcome = _text(raw.get("outcome") or raw.get("result"), 40).lower() or "info"
    if outcome not in AUDIT_OUTCOMES:
        outcome = "other"
    return {
        "ts": _to_date(
            raw.get("ts") or raw.get("timestamp") or raw.get("at"),
            f"events[{index}].ts",
        ).isoformat(),
        "actor": _text(raw.get("actor") or raw.get("user"), 120) or "operator",
        "action": action,
        "target": _text(raw.get("target") or raw.get("host"), 160),
        "outcome": outcome,
        "detail": _text(raw.get("detail") or raw.get("message"), 400),
    }


def build_audit(events: list[Any]) -> dict[str, Any]:
    """Normalise events into an append-only SHA-256 hash chain."""
    if not isinstance(events, list):
        raise ValueError("events must be a list")
    if len(events) > MAX_EVENTS:
        raise ValueError(f"at most {MAX_EVENTS} events allowed")
    entries: list[dict[str, Any]] = []
    previous = GENESIS_HASH
    for index, raw in enumerate(events):
        body = {"seq": index + 1, **_normalize_event(raw, index)}
        digest = _digest(_canonical(body), previous)
        entries.append({**body, "prev_hash": previous, "hash": digest})
        previous = digest
    verification = verify_audit(entries)
    return {
        "entries": entries,
        "count": len(entries),
        "head": previous,
        "verification": verification,
        "json": _canonical(entries),
        "markdown": render_audit_markdown(entries),
    }


def verify_audit(entries: list[Any]) -> dict[str, Any]:
    """Recompute the hash chain; report the first row that fails."""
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


def render_audit_markdown(entries: list[dict[str, Any]]) -> str:
    """Render an audit chain as a stable Markdown table."""
    lines = [
        "# h4k audit log",
        "",
        f"- records: {len(entries)}",
        f"- head: `{entries[-1]['hash'] if entries else GENESIS_HASH}`",
        "",
        "| seq | ts | actor | action | target | outcome | hash |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for entry in entries:
        cells = [
            str(entry.get("seq", "")),
            _text(entry.get("ts"), 40),
            _text(entry.get("actor"), 120),
            _text(entry.get("action"), 80),
            _text(entry.get("target"), 160),
            _text(entry.get("outcome"), 40),
            _text(entry.get("hash"), 64)[:16],
        ]
        escaped = [cell.replace("|", "\\|") for cell in cells]
        lines.append("| " + " | ".join(escaped) + " |")
    return "\n".join(lines) + "\n"


def _safe_name(value: Any, index: int) -> str:
    name = _text(value, 200)
    if not name:
        raise ValueError(f"records[{index}].name is required")
    parts = name.replace("\\", "/").split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"records[{index}].name contains an unsafe path segment")
    return "/".join(parts)


def _normalize_record(raw: Any, index: int) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError(f"records[{index}] must be an object")
    name = _safe_name(raw.get("name") or raw.get("path") or raw.get("id"), index)
    payload = raw.get("data", raw.get("payload"))
    if payload is None:
        payload = {
            key: value
            for key, value in raw.items()
            if key not in ("name", "path", "id", "data", "payload")
        }
    blob = _canonical(payload)
    encoded = blob.encode("utf-8")
    return {
        "name": name,
        "payload": payload,
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "bytes": len(encoded),
    }


def _select_codec(cipher: Any) -> BundleCodec:
    label = _text(cipher, 40).lower() or "none"
    codec = CIPHERS.get(label)
    if codec is None:
        raise ValueError(
            f"unsupported bundle cipher {label!r}; shipped codec is 'none' "
            "(encrypted bundles are an opt-in pluggable codec, no keys bundled)"
        )
    return codec


def build_backup(
    records: list[Any],
    engagement_id: str = "",
    created_at: Any = None,
    cipher: Any = "none",
) -> dict[str, Any]:
    """Build an integrity-checked bundle manifest from supplied records."""
    if not isinstance(records, list):
        raise ValueError("records must be a list")
    if len(records) > MAX_RECORDS:
        raise ValueError(f"at most {MAX_RECORDS} records allowed")
    codec = _select_codec(cipher)
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    total = 0
    for index, raw in enumerate(records):
        row = _normalize_record(raw, index)
        if row["name"] in seen:
            raise ValueError(f"duplicate record name {row['name']!r}")
        seen.add(row["name"])
        total += row["bytes"]
        if total > MAX_BUNDLE_BYTES:
            raise ValueError(f"backup exceeds {MAX_BUNDLE_BYTES} bytes")
        rows.append(row)
    rows.sort(key=lambda item: item["name"])
    manifest = [
        {"name": row["name"], "sha256": row["sha256"], "bytes": row["bytes"]}
        for row in rows
    ]
    bundle = {
        "format": "h4k-backup",
        "version": FORMAT_VERSION,
        "engagement_id": _text(engagement_id, 120),
        "created_at": (
            _to_date(created_at, "created_at").isoformat()
            if created_at
            else DEFAULT_AS_OF.isoformat()
        ),
        "cipher": codec.name,
        "encrypted": False,
        "manifest": manifest,
        "payloads": {row["name"]: row["payload"] for row in rows},
        "bundle_sha256": hashlib.sha256(
            _canonical(manifest).encode("utf-8")
        ).hexdigest(),
    }
    sealed = codec.encode(bundle)
    verification = restore_backup(sealed, codec=codec)
    return {
        "bundle": sealed,
        "manifest": manifest,
        "records": len(rows),
        "bytes": total,
        "bundle_sha256": bundle["bundle_sha256"],
        "cipher": codec.name,
        "encrypted": False,
        "verification": verification,
    }


def restore_backup(bundle: Any, codec: BundleCodec | None = None) -> dict[str, Any]:
    """Verify a bundle manifest and return its records plus integrity errors."""
    if not isinstance(bundle, dict):
        raise ValueError("bundle must be an object")
    selected = codec or _select_codec(bundle.get("cipher", "none"))
    opened = selected.decode(bundle)
    if not isinstance(opened, dict):
        raise ValueError("bundle codec did not return an object")
    if opened.get("format") != "h4k-backup" or opened.get("version") != FORMAT_VERSION:
        raise ValueError("unsupported backup bundle format or version")
    manifest = opened.get("manifest")
    payloads = opened.get("payloads")
    if not isinstance(manifest, list) or not isinstance(payloads, dict):
        raise ValueError("bundle manifest/payloads missing or malformed")
    missing: list[str] = []
    mismatched: list[str] = []
    records: list[dict[str, Any]] = []
    for position, entry in enumerate(manifest):
        if not isinstance(entry, dict):
            mismatched.append(f"manifest[{position}]")
            continue
        name = _text(entry.get("name"), 200)
        if not name or name not in payloads:
            missing.append(name or f"manifest[{position}]")
            continue
        blob = _canonical(payloads[name]).encode("utf-8")
        digest = hashlib.sha256(blob).hexdigest()
        if digest != entry.get("sha256"):
            mismatched.append(name)
            continue
        records.append({"name": name, "sha256": digest, "payload": payloads[name]})
    expected_bundle = hashlib.sha256(_canonical(manifest).encode("utf-8")).hexdigest()
    bundle_ok = opened.get("bundle_sha256") == expected_bundle
    return {
        "valid": not missing and not mismatched and bundle_ok,
        "checked": len(manifest),
        "missing": sorted(missing),
        "mismatched": sorted(mismatched),
        "bundle_sha256_ok": bundle_ok,
        "records": records,
    }


def _normalize_artifact(raw: Any, index: int, as_of: date) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError(f"artifacts[{index}] must be an object")
    artifact_id = _text(raw.get("id") or raw.get("name"), 160)
    if not artifact_id:
        artifact_id = f"artifact-{index + 1}"
    kind = _text(raw.get("kind") or raw.get("type"), 40).lower() or "other"
    if kind not in KINDS:
        kind = "other"
    created = _to_date(
        raw.get("created_at") or raw.get("created") or raw.get("ts"),
        f"artifacts[{index}].created_at",
    )
    if created > as_of:
        raise ValueError(f"artifacts[{index}].created_at is after as_of")
    return {
        "id": artifact_id,
        "engagement_id": _text(raw.get("engagement_id") or raw.get("engagement"), 120)
        or "unassigned",
        "kind": kind,
        "bytes": _to_bytes(
            raw.get("bytes", raw.get("size", 0)), f"artifacts[{index}].bytes"
        ),
        "created_at": created.isoformat(),
        "age_days": (as_of - created).days,
        "pinned": bool(raw.get("pinned", False)),
    }


def _apply_group_cap(
    rows: list[dict[str, Any]],
    keep: dict[int, str],
    group_key: str,
    cap: int,
    reason: str,
) -> None:
    groups: dict[str, list[int]] = {}
    for position, row in enumerate(rows):
        if not keep[position].startswith("keep"):
            continue
        groups.setdefault(str(row[group_key]), []).append(position)
    for positions in groups.values():
        used = sum(rows[pos]["bytes"] for pos in positions)
        for pos in sorted(
            positions, key=lambda p: (rows[p]["created_at"], rows[p]["id"])
        ):
            if used <= cap:
                break
            if rows[pos]["pinned"]:
                continue
            keep[pos] = reason
            used -= rows[pos]["bytes"]


def _retention_as_of(artifacts: list[Any], as_of: Any) -> date:
    if as_of:
        return _to_date(as_of, "as_of")
    candidates = [
        _to_date(
            item.get("created_at") or item.get("created") or item.get("ts"),
            f"artifacts[{index}].created_at",
        )
        for index, item in enumerate(artifacts)
        if isinstance(item, dict)
    ]
    return max(candidates) if candidates else DEFAULT_AS_OF


def _retention_quotas(kind_quotas: dict[str, Any] | None) -> dict[str, int]:
    if kind_quotas is not None and not isinstance(kind_quotas, dict):
        raise ValueError("kind_quotas must be an object of kind -> bytes")
    quotas = dict(DEFAULT_KIND_QUOTAS)
    for kind, value in (kind_quotas or {}).items():
        label = _text(kind, 40).lower()
        if label not in KINDS:
            raise ValueError(f"unknown artifact kind {kind!r}")
        quotas[label] = _to_bytes(value, f"kind_quotas.{label}")
    return quotas


def _apply_kind_quotas(
    rows: list[dict[str, Any]], keep: dict[int, str], quotas: dict[str, int]
) -> None:
    for kind in KINDS:
        positions = [
            position
            for position, row in enumerate(rows)
            if row["kind"] == kind and keep[position].startswith("keep")
        ]
        used = sum(rows[pos]["bytes"] for pos in positions)
        for pos in positions:
            if used <= quotas[kind]:
                break
            if rows[pos]["pinned"]:
                continue
            keep[pos] = f"prune (kind quota {kind} {quotas[kind]}B)"
            used -= rows[pos]["bytes"]


def _retention_summary(
    rows: list[dict[str, Any]], keep: dict[int, str]
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    planned: list[dict[str, Any]] = []
    by_kind: dict[str, dict[str, int]] = {}
    for position, row in enumerate(rows):
        action = keep[position]
        pruned = action.startswith("prune")
        planned.append({**row, "action": action, "pruned": pruned})
        bucket = by_kind.setdefault(
            row["kind"], {"kept": 0, "pruned": 0, "kept_bytes": 0, "freed_bytes": 0}
        )
        if pruned:
            bucket["pruned"] += 1
            bucket["freed_bytes"] += row["bytes"]
        else:
            bucket["kept"] += 1
            bucket["kept_bytes"] += row["bytes"]
    pruned_rows = [row for row in planned if row["pruned"]]
    kept_rows = [row for row in planned if not row["pruned"]]
    return planned, {
        "artifacts": len(planned),
        "kept": len(kept_rows),
        "pruned": len(pruned_rows),
        "kept_bytes": sum(row["bytes"] for row in kept_rows),
        "freed_bytes": sum(row["bytes"] for row in pruned_rows),
        "by_kind": by_kind,
    }


def plan_retention(
    artifacts: list[Any],
    as_of: Any = None,
    retain_days: int = DEFAULT_RETAIN_DAYS,
    kind_quotas: dict[str, Any] | None = None,
    per_engagement_cap_bytes: int = DEFAULT_ENGAGEMENT_CAP,
    max_artifacts: int = MAX_ARTIFACTS,
) -> dict[str, Any]:
    """Compute a deterministic keep/prune plan for an artifact inventory."""
    if not isinstance(artifacts, list):
        raise ValueError("artifacts must be a list")
    if not artifacts:
        raise ValueError("at least one artifact is required")
    if len(artifacts) > MAX_ARTIFACTS:
        raise ValueError(f"at most {MAX_ARTIFACTS} artifacts allowed")
    if not isinstance(retain_days, int) or not 0 <= retain_days <= 3650:
        raise ValueError("retain_days must be between 0 and 3650")
    as_of_date = _retention_as_of(artifacts, as_of)
    rows = [
        _normalize_artifact(item, index, as_of_date)
        for index, item in enumerate(artifacts)
    ]
    rows.sort(key=lambda row: (row["created_at"], row["engagement_id"], row["id"]))
    keep: dict[int, str] = {}
    for position, row in enumerate(rows):
        if row["pinned"]:
            keep[position] = "keep (pinned)"
        elif row["age_days"] > retain_days:
            keep[position] = f"prune (expired > {retain_days}d)"
        else:
            keep[position] = "keep"

    quotas = _retention_quotas(kind_quotas)
    _apply_kind_quotas(rows, keep, quotas)
    cap = _to_bytes(per_engagement_cap_bytes, "per_engagement_cap_bytes")
    _apply_group_cap(rows, keep, "engagement_id", cap, f"prune (engagement cap {cap}B)")

    if not isinstance(max_artifacts, int) or not 1 <= max_artifacts <= MAX_ARTIFACTS:
        raise ValueError(f"max_artifacts must be between 1 and {MAX_ARTIFACTS}")
    kept_positions = [
        pos for pos in range(len(rows)) if not keep[pos].startswith("prune")
    ]
    if len(kept_positions) > max_artifacts:
        for pos in kept_positions[: len(kept_positions) - max_artifacts]:
            if rows[pos]["pinned"]:
                continue
            keep[pos] = f"prune (global cap {max_artifacts} artifacts)"

    planned, summary = _retention_summary(rows, keep)
    return {
        "as_of": as_of_date.isoformat(),
        "policy": {
            "retain_days": retain_days,
            "kind_quotas": quotas,
            "per_engagement_cap_bytes": cap,
            "max_artifacts": max_artifacts,
        },
        "items": planned,
        "summary": summary,
    }


def analyze(
    events: list[Any] | None = None,
    records: list[Any] | None = None,
    artifacts: list[Any] | None = None,
    restore_bundle: Any = None,
    as_of: Any = None,
    retain_days: int = DEFAULT_RETAIN_DAYS,
    kind_quotas: dict[str, Any] | None = None,
    per_engagement_cap_bytes: int = DEFAULT_ENGAGEMENT_CAP,
    max_artifacts: int = MAX_ARTIFACTS,
    cipher: Any = "none",
    engagement_id: str = "",
) -> dict[str, Any]:
    """Build audit, backup/restore and retention sections from supplied data."""
    events = events or []
    records = records or []
    artifacts = artifacts or []
    if not events and not records and not artifacts and not restore_bundle:
        raise ValueError("events, records, artifacts or restore_bundle required")
    audit = build_audit(events) if events else build_audit([])
    backup = build_backup(records, engagement_id, as_of, cipher) if records else None
    restore = restore_backup(restore_bundle) if restore_bundle is not None else None
    retention = (
        plan_retention(
            artifacts,
            as_of=as_of,
            retain_days=retain_days,
            kind_quotas=kind_quotas,
            per_engagement_cap_bytes=per_engagement_cap_bytes,
            max_artifacts=max_artifacts,
        )
        if artifacts
        else None
    )
    return {
        "as_of": (retention or {}).get("as_of")
        or (
            _to_date(as_of, "as_of").isoformat()
            if as_of
            else (backup or {})
            .get("bundle", {})
            .get("created_at", DEFAULT_AS_OF.isoformat())
        ),
        "audit": audit,
        "backup": backup,
        "restore": restore,
        "retention": retention,
        "summary": {
            "audit_events": audit["count"],
            "audit_valid": audit["verification"]["valid"],
            "backup_records": (backup or {}).get("records", 0),
            "backup_bytes": (backup or {}).get("bytes", 0),
            "restore_valid": (restore or {}).get("valid", True),
            "artifacts": (retention or {}).get("summary", {}).get("artifacts", 0),
            "artifacts_kept": (retention or {}).get("summary", {}).get("kept", 0),
            "artifacts_pruned": (retention or {}).get("summary", {}).get("pruned", 0),
            "freed_bytes": (retention or {}).get("summary", {}).get("freed_bytes", 0),
        },
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger tamper/integrity failures and prunable-artifact housekeeping."""
    rows: list[dict[str, Any]] = []
    audit = result.get("audit") or {}
    verification = audit.get("verification") or {}
    if verification and not verification.get("valid", True):
        rows.append(
            {
                "host": host,
                "name": "audit: hash chain failed verification",
                "severity": "HIGH",
                "cwe": "",
                "module": "audit-log",
                "reference": "AUDIT",
                "detail": f"first_bad={verification.get('first_bad')}",
            }
        )
    restore = result.get("restore") or {}
    if restore and not restore.get("valid", True):
        rows.append(
            {
                "host": host,
                "name": "backup: restore integrity check failed",
                "severity": "HIGH",
                "cwe": "",
                "module": "backup",
                "reference": "BACKUP",
                "detail": (
                    f"missing={len(restore.get('missing') or [])} "
                    f"mismatched={len(restore.get('mismatched') or [])}"
                ),
            }
        )
    retention = result.get("retention") or {}
    summary = retention.get("summary") or {}
    pruned = int(summary.get("pruned") or 0)
    if pruned:
        rows.append(
            {
                "host": host,
                "name": f"retention: {pruned} artifacts eligible for pruning",
                "severity": "LOW",
                "cwe": "",
                "module": "retention-gc",
                "reference": "RETENTION",
                "detail": f"freed_bytes={summary.get('freed_bytes', 0)}",
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned audit/backup/retention plan for CI and demos."""
    events = [
        {
            "ts": "2020-02-01",
            "actor": "operator",
            "action": "scan.start",
            "target": "10.10.10.5",
            "outcome": "info",
        },
        {
            "ts": "2020-02-02",
            "actor": "operator",
            "action": "credential.verify",
            "target": "10.10.10.9",
            "outcome": "success",
        },
        {
            "ts": "2020-02-03",
            "actor": "policy",
            "action": "scope.deny",
            "target": "203.0.113.9",
            "outcome": "denied",
        },
    ]
    records = [
        {"name": "engagement.json", "data": {"id": "eng-demo", "assets": 3}},
        {
            "name": "findings.json",
            "data": [{"name": "demo finding", "severity": "LOW"}],
        },
    ]
    artifacts = [
        {
            "id": "pcap-1",
            "engagement_id": "eng-demo",
            "kind": "pcap",
            "bytes": 2_000_000,
            "created_at": "2020-01-01",
        },
        {
            "id": "corpus-1",
            "engagement_id": "eng-demo",
            "kind": "corpus",
            "bytes": 1_000_000,
            "created_at": "2020-02-20",
        },
        {
            "id": "fuzz-1",
            "engagement_id": "eng-demo",
            "kind": "fuzz",
            "bytes": 500_000,
            "created_at": "2020-02-25",
        },
    ]
    result = analyze(
        events=events,
        records=records,
        artifacts=artifacts,
        as_of="2020-03-01",
        retain_days=30,
        engagement_id="eng-demo",
    )
    result["sandbox"] = True
    return result
