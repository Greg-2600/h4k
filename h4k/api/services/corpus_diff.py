"""Corpus snapshot diff — compare two manifests without reading seed bytes.

A fuzz campaign wants to show corpus growth between runs: which content
hashes appeared, disappeared or changed size, and how many bytes that moved.
`GET /api/corpus` already returns a manifest (`entries` + totals), so two
saved manifests are enough. This module is pure: it never opens the corpus
store, reads a blob, contacts a target or reads the clock, so identical
input always produces identical output.

Accepted manifests are the ``GET /api/corpus`` envelope (``{"entries": [...]}``)
or a bare list of entry dicts. Each entry needs a 64-char hex ``sha``;
``size`` and ``name`` are optional. Malformed rows are reported in ``errors``
and skipped (bounded), never fatal. The store is content-addressed, so a
resized hash is a corrupt/stale-manifest signal worth surfacing.
"""

from __future__ import annotations

from typing import Any

MAX_MANIFEST_ENTRIES = 5000
MAX_REPORTED_ERRORS = 20


def _manifest_entries(manifest: Any, label: str) -> list[Any]:
    """The entry list from a manifest envelope or a bare list."""
    if manifest is None:
        return []
    entries = manifest.get("entries") if isinstance(manifest, dict) else manifest
    if isinstance(manifest, dict) and "entries" not in manifest:
        raise ValueError(f"{label} manifest must be a list or an object with entries")
    if not isinstance(entries, list):
        raise ValueError(f"{label} manifest entries must be a list")
    if len(entries) > MAX_MANIFEST_ENTRIES:
        raise ValueError(f"{label} manifest exceeds {MAX_MANIFEST_ENTRIES} entries")
    return entries


def _clean_sha(value: Any) -> str:
    clean = str(value or "").strip().lower()
    if len(clean) != 64 or any(c not in "0123456789abcdef" for c in clean):
        raise ValueError("sha must be a 64-char hex digest")
    return clean


def _clean_size(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, bool):
        raise ValueError("size must be a non-negative integer")
    try:
        size = int(value)
    except (TypeError, ValueError):
        raise ValueError("size must be a non-negative integer") from None
    if size < 0:
        raise ValueError("size must be a non-negative integer")
    return size


def _index(
    manifest: Any, label: str
) -> tuple[dict[str, dict[str, Any]], int, list[str], list[str]]:
    """Index one manifest by SHA, counting duplicate rows and bad entries."""
    entries = _manifest_entries(manifest, label)
    by_sha: dict[str, dict[str, Any]] = {}
    duplicates = 0
    duplicate_shas: set[str] = set()
    errors: list[str] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"{label}[{idx}]: not an object")
            continue
        try:
            sha = _clean_sha(entry.get("sha"))
            size = _clean_size(entry.get("size", 0))
        except ValueError as exc:
            errors.append(f"{label}[{idx}]: {exc}")
            continue
        name = entry.get("name")
        name = str(name)[:128] if name else ""
        if sha in by_sha:
            duplicates += 1
            duplicate_shas.add(sha)
            continue
        by_sha[sha] = {"sha": sha, "name": name, "size": size}
    return by_sha, duplicates, sorted(duplicate_shas), errors


def _summary(entries: dict[str, dict[str, Any]]) -> dict[str, int]:
    return {
        "count": len(entries),
        "bytes": sum(int(entry["size"]) for entry in entries.values()),
    }


def diff_manifests(before: Any, after: Any) -> dict[str, Any]:
    """Diff two corpus manifests: added / removed / resized / unchanged.

    ``before`` and ``after`` may be ``None`` (an empty manifest), a bare list
    of entries or a ``{"entries": [...]}`` envelope. Raises ``ValueError`` for
    an unusable manifest shape or an over-cap manifest; per-row problems are
    returned in ``errors`` instead.
    """
    before_entries, before_dups, before_dup_shas, before_errors = _index(
        before, "before"
    )
    after_entries, after_dups, after_dup_shas, after_errors = _index(after, "after")

    before_shas = set(before_entries)
    after_shas = set(after_entries)
    added = [dict(after_entries[sha]) for sha in sorted(after_shas - before_shas)]
    removed = [dict(before_entries[sha]) for sha in sorted(before_shas - after_shas)]

    resized: list[dict[str, Any]] = []
    for sha in sorted(before_shas & after_shas):
        old = before_entries[sha]
        new = after_entries[sha]
        if old["size"] != new["size"]:
            resized.append(
                {
                    "sha": sha,
                    "name": new["name"] or old["name"],
                    "before_size": old["size"],
                    "after_size": new["size"],
                    "delta": new["size"] - old["size"],
                }
            )

    before_summary = _summary(before_entries)
    after_summary = _summary(after_entries)
    errors = before_errors + after_errors
    return {
        "before": before_summary,
        "after": after_summary,
        "count_delta": after_summary["count"] - before_summary["count"],
        "bytes_delta": after_summary["bytes"] - before_summary["bytes"],
        "added": added,
        "removed": removed,
        "resized": resized,
        "added_bytes": sum(int(entry["size"]) for entry in added),
        "removed_bytes": sum(int(entry["size"]) for entry in removed),
        "resized_bytes": sum(int(entry["delta"]) for entry in resized),
        "unchanged": len(before_shas & after_shas) - len(resized),
        "changed": bool(added or removed or resized),
        "duplicates": {
            "before": {"entries": before_dups, "shas": before_dup_shas},
            "after": {"entries": after_dups, "shas": after_dup_shas},
        },
        "errors": errors[:MAX_REPORTED_ERRORS],
        "error_count": len(errors),
        "errors_truncated": len(errors) > MAX_REPORTED_ERRORS,
    }
