"""Corpus retention plan — deterministic keep/drop plan from a manifest.

A fuzz campaign outgrows its caps and wants to know what a prune *would* do
before deleting anything. This module turns a corpus manifest (``GET
/api/corpus`` or the same bare/manifest shapes accepted by ``corpus_diff``)
plus ``max_entries`` / ``max_bytes`` caps into a read-only plan: which seeds
would be kept, which would be dropped (and why), the bytes that would be
freed, and the overage that triggered the cap.

It is pure and offline: it never opens the corpus store, reads a seed blob,
deletes anything, contacts a target or reads the wall clock, so identical
input always produces identical output. Duplicate manifest rows are counted
once (by SHA) and reported separately; malformed rows are skipped and
reported in ``errors`` (bounded), never fatal.
"""

from __future__ import annotations

import math
from typing import Any

MAX_MANIFEST_ENTRIES = 5000
MAX_REPORTED_ERRORS = 20
ORDERS = ("oldest", "newest")


def _entries(manifest: Any) -> list[Any]:
    entries = manifest.get("entries") if isinstance(manifest, dict) else manifest
    if isinstance(manifest, dict) and "entries" not in manifest:
        raise ValueError("manifest must be a list or an object with entries")
    if not isinstance(entries, list):
        raise ValueError("manifest entries must be a list")
    if len(entries) > MAX_MANIFEST_ENTRIES:
        raise ValueError(f"manifest exceeds {MAX_MANIFEST_ENTRIES} entries")
    return entries


def _clean_sha(value: Any) -> str:
    clean = str(value or "").strip().lower()
    if len(clean) != 64 or any(c not in "0123456789abcdef" for c in clean):
        raise ValueError("sha must be a 64-char hex digest")
    return clean


def _clean_int(value: Any, label: str, *, allow_none: bool = False) -> int | None:
    if value is None and allow_none:
        return None
    if isinstance(value, bool) or value is None:
        raise ValueError(f"{label} must be a non-negative integer")
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{label} must be a non-negative integer") from None
    if number < 0:
        raise ValueError(f"{label} must be a non-negative integer")
    return number


def _clean_created(value: Any) -> float:
    if value is None:
        return 0.0
    if isinstance(value, bool):
        raise ValueError("created must be a finite number")
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ValueError("created must be a finite number") from None
    if not math.isfinite(number):
        raise ValueError("created must be a finite number")
    return number


def _index(
    manifest: Any,
) -> tuple[list[dict[str, Any]], int, list[str], list[str]]:
    """Parse rows into unique entries (by SHA), counting duplicates/errors."""
    by_sha: dict[str, dict[str, Any]] = {}
    duplicates = 0
    duplicate_shas: set[str] = set()
    errors: list[str] = []
    for idx, entry in enumerate(_entries(manifest)):
        if not isinstance(entry, dict):
            errors.append(f"manifest[{idx}]: not an object")
            continue
        try:
            sha = _clean_sha(entry.get("sha"))
            size = _clean_int(entry.get("size", 0), "size") or 0
            created = _clean_created(entry.get("created"))
        except ValueError as exc:
            errors.append(f"manifest[{idx}]: {exc}")
            continue
        name = entry.get("name")
        name = str(name)[:128] if name else ""
        if sha in by_sha:
            duplicates += 1
            duplicate_shas.add(sha)
            continue
        by_sha[sha] = {"sha": sha, "name": name, "size": size, "created": created}
    return list(by_sha.values()), duplicates, sorted(duplicate_shas), errors


def plan_retention(
    manifest: Any,
    max_entries: int | None = None,
    max_bytes: int | None = None,
    order: str = "oldest",
) -> dict[str, Any]:
    """Build a read-only keep/drop plan for a corpus manifest.

    ``order`` is the eviction order: ``"oldest"`` (default) drops the oldest
    entries first and keeps the newest; ``"newest"`` drops the newest first
    and keeps the oldest. Entries are ordered chronologically by ``created``
    (ties broken by SHA) so the plan is deterministic. At least one of
    ``max_entries`` / ``max_bytes`` must be set.
    """
    cap_entries = _clean_int(max_entries, "max_entries", allow_none=True)
    cap_bytes = _clean_int(max_bytes, "max_bytes", allow_none=True)
    if cap_entries is None and cap_bytes is None:
        raise ValueError("max_entries or max_bytes required")
    clean_order = str(order or "oldest").strip().lower()
    if clean_order not in ORDERS:
        raise ValueError("order must be 'oldest' or 'newest'")

    entries, duplicates, duplicate_shas, errors = _index(manifest)
    # Chronological ascending, deterministic same-timestamp tie-break by SHA.
    chronological = sorted(entries, key=lambda e: (e["created"], e["sha"]))
    # Keep-priority is the reverse of eviction order.
    keep_priority = (
        list(reversed(chronological)) if clean_order == "oldest" else chronological
    )

    keep: list[dict[str, Any]] = []
    drop: list[dict[str, Any]] = []
    kept_bytes = 0
    for idx, entry in enumerate(keep_priority):
        if cap_entries is not None and idx >= cap_entries:
            drop.append({**entry, "reason": "max_entries"})
            continue
        if cap_bytes is not None and kept_bytes + entry["size"] > cap_bytes:
            overflow = kept_bytes + entry["size"] - cap_bytes
            drop.append({**entry, "reason": "max_bytes", "overflow_bytes": overflow})
            continue
        keep.append(entry)
        kept_bytes += entry["size"]

    total_count = len(entries)
    total_bytes = sum(e["size"] for e in entries)
    dropped_bytes = sum(e["size"] for e in drop)
    over_entries = max(0, total_count - cap_entries) if cap_entries is not None else 0
    over_bytes = max(0, total_bytes - cap_bytes) if cap_bytes is not None else 0
    return {
        "caps": {
            "max_entries": cap_entries,
            "max_bytes": cap_bytes,
            "order": clean_order,
        },
        "before": {"count": total_count, "bytes": total_bytes},
        "kept": {"count": len(keep), "bytes": kept_bytes},
        "dropped": {"count": len(drop), "bytes": dropped_bytes},
        "keep": keep,
        "drop": drop,
        "freed_bytes": dropped_bytes,
        "over_cap": {"entries": over_entries, "bytes": over_bytes},
        "duplicates": {"entries": duplicates, "shas": duplicate_shas},
        "changed": bool(drop),
        "read_only": True,
        "errors": errors[:MAX_REPORTED_ERRORS],
        "error_count": len(errors),
        "errors_truncated": len(errors) > MAX_REPORTED_ERRORS,
    }
