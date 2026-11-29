"""Vulnerability intel: Exploit-DB mirror search + MSF delta + tech->CVE (Backlog #73).

Three offline helpers for the intelligence half of an assessment:

* **Exploit-DB mirror search** reads an operator-supplied local mirror in the
  upstream ``files_exploits.csv`` format (path in the request or
  ``H4K_EXPLOITDB_CSV``). h4k bundles no Exploit-DB data and never fetches it;
  without a configured mirror the search returns an empty result plus a hint.
* **MSF module delta** compares operator-supplied current and baseline module
  lists to name what is new since the last update and links modules the
  curated CVE table already maps.
* **Technology -> CVE auto-link** takes WhatWeb/Wappalyzer-style fingerprints
  (name + optional version) and reuses the offline CVE matcher and version
  ranges, so a version outside every known range is *not* reported.

Everything is deliberately offline and honest. Nothing runs Metasploit, scans
a host or contacts Exploit-DB. Sandbox mode returns canned data without
reading input or the environment.
"""

from __future__ import annotations

import csv
import os
import re
from pathlib import Path
from typing import Any

from schemas import Service
from services.cve_lookup import CveDb

LIMITATIONS = (
    "Offline intel only: Exploit-DB results come from an operator-supplied "
    "local files_exploits.csv mirror (h4k bundles and fetches none), "
    "Metasploit is never run and the module delta is computed only from the "
    "lists you paste, and technology->CVE links reuse the curated CVE table "
    "plus simplified version ranges. Treat every hit as a review lead: "
    "absence of a result is not proof that no exploit or CVE exists."
)

EXPLOITDB_ENV = "H4K_EXPLOITDB_CSV"
MIRROR_FORMAT = "files_exploits.csv"
NO_MIRROR_HINT = (
    "No Exploit-DB mirror configured. Set H4K_EXPLOITDB_CSV or pass "
    "exploitdb_csv pointing at an operator-supplied files_exploits.csv; h4k "
    "does not bundle or fetch Exploit-DB data."
)

_WORD_RE = re.compile(r"[a-z0-9]+")
_CVE_RE = re.compile(r"^(?:CVE[-_ ]?)?(\d{4})[-_ ]?(\d{4,7})$", re.IGNORECASE)
_CVE_TOKEN_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_VERIFIED_TRUE = {"1", "true", "yes", "y", "verified"}
_CANON_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")

_CVE_DB: CveDb | None = None


def _cve_db() -> CveDb:
    global _CVE_DB
    if _CVE_DB is None:
        _CVE_DB = CveDb()
    return _CVE_DB


def _normalize_cve(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    match = _CVE_RE.match(text)
    if match:
        return f"CVE-{match.group(1)}-{match.group(2)}"
    return text.upper()


def _normalize_header(name: str) -> str:
    return str(name or "").strip().lower().lstrip("\ufeff").replace(" ", "_")


def _column(row: dict[str, Any], *names: str) -> str:
    for name in names:
        value = row.get(name)
        if value is not None:
            return str(value).strip()
    return ""


def _cves_from(value: str) -> list[str]:
    found: list[str] = []
    for token in _CVE_TOKEN_RE.findall(value or ""):
        cve = token.upper()
        if cve not in found:
            found.append(cve)
    return found


def _normalize_id(raw: str) -> tuple[str, int]:
    text = raw.strip()
    if text.upper().startswith("EDB-"):
        text = text[4:]
    if text.isdigit():
        number = int(text)
        return f"EDB-{number}", number
    return (f"EDB-{text}" if text else ""), 0


def _entry_from_row(row: dict[str, Any]) -> dict[str, Any] | None:
    entry_id, edb_id = _normalize_id(_column(row, "id", "edb_id"))
    title = _column(row, "description", "title")
    if not entry_id or not title:
        return None
    codes = _column(row, "codes", "cve", "cves")
    return {
        "id": entry_id,
        "edb_id": edb_id,
        "title": title,
        "platform": _column(row, "platform"),
        "type": _column(row, "type", "exploit_type"),
        "date": _column(row, "date_published", "date", "published"),
        "verified": _column(row, "verified").lower() in _VERIFIED_TRUE,
        "author": _column(row, "author"),
        "cves": _cves_from(codes),
        "tags": _column(row, "tags"),
        "file": _column(row, "file"),
    }


def _resolve_path(csv_path: str | None) -> str:
    explicit = str(csv_path or "").strip()
    if explicit:
        return explicit
    return os.environ.get(EXPLOITDB_ENV, "").strip()


def load_mirror(csv_path: str | None = None) -> tuple[list[dict[str, Any]] | None, str]:
    """Load an operator-supplied Exploit-DB mirror; ``None`` when unconfigured."""
    path_text = _resolve_path(csv_path)
    if not path_text:
        return None, ""
    path = Path(path_text).expanduser()
    if not path.is_file():
        raise ValueError(f"Exploit-DB mirror not found: {path_text}")
    try:
        with path.open(encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames:
                raise ValueError("missing header row")
            rows = [
                {_normalize_header(key): value for key, value in row.items()}
                for row in reader
            ]
    except (OSError, UnicodeError, csv.Error) as exc:
        raise ValueError(f"could not read Exploit-DB mirror: {exc}") from exc
    entries = [entry for entry in (_entry_from_row(row) for row in rows) if entry]
    return entries, str(path)


def _limit(value: Any, default: int = 10) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("limit must be an integer") from exc
    if not 1 <= number <= 50:
        raise ValueError("limit must be between 1 and 50")
    return number


def _entry_public(
    entry: dict[str, Any], score: int = 0, matched: list[str] | None = None
) -> dict[str, Any]:
    public = {
        "id": entry.get("id", ""),
        "edb_id": entry.get("edb_id", 0),
        "title": entry.get("title", ""),
        "platform": entry.get("platform", ""),
        "type": entry.get("type", ""),
        "date": entry.get("date", ""),
        "verified": bool(entry.get("verified")),
        "author": entry.get("author", ""),
        "cves": list(entry.get("cves") or []),
        "tags": entry.get("tags", ""),
        "file": entry.get("file", ""),
    }
    public["score"] = score
    public["matched_on"] = sorted(set(matched or []))
    return public


def _search_entries(
    entries: list[dict[str, Any]],
    query: str,
    cve: str,
    platform: str,
    etype: str,
    limit: int,
    verified_only: bool,
) -> list[tuple[int, dict[str, Any]]]:
    text = str(query or "").strip().lower()
    cve_key = _normalize_cve(cve)
    platform_key = str(platform or "").strip().lower()
    type_key = str(etype or "").strip().lower()
    tokens = set(_WORD_RE.findall(text))

    scored: list[tuple[int, dict[str, Any]]] = []
    for entry in entries:
        cves = [str(item).upper() for item in entry.get("cves") or []]
        if cve_key and cve_key not in cves:
            continue
        if platform_key and platform_key != str(entry.get("platform") or "").lower():
            continue
        if type_key and type_key != str(entry.get("type") or "").lower():
            continue
        if verified_only and not entry.get("verified"):
            continue

        score = 0
        matched: list[str] = []
        title = str(entry.get("title") or "").lower()
        edb_id = str(entry.get("id") or "").lower()
        if cve_key and cve_key in cves:
            score += 100
            matched.append("cve")
        if text:
            if text == edb_id or text == str(entry.get("edb_id") or ""):
                score += 120
                matched.append("id")
            if text in title:
                score += 40
                matched.append("title")
            for token in tokens:
                if token in title:
                    score += 8
                    matched.append("title-token")
                elif token in str(entry.get("platform") or "").lower():
                    score += 3
                    matched.append("platform-token")
                elif token in str(entry.get("type") or "").lower():
                    score += 2
                    matched.append("type-token")
                elif token in str(entry.get("tags") or "").lower():
                    score += 2
                    matched.append("tag-token")
            if not score:
                continue
        scored.append((score, _entry_public(entry, score, matched)))

    scored.sort(key=lambda item: (-item[0], int(item[1]["edb_id"] or 0)))
    return scored


def search_exploits(
    query: str = "",
    cve: str = "",
    platform: str = "",
    etype: str = "",
    limit: int = 10,
    verified_only: bool = False,
    csv_path: str | None = None,
) -> dict[str, Any]:
    """Search an operator-supplied Exploit-DB mirror; empty query browses it."""
    limit_value = _limit(limit)
    entries, path = load_mirror(csv_path)
    cve_key = _normalize_cve(cve)
    base: dict[str, Any] = {
        "query": str(query or ""),
        "cve": cve_key,
        "platform": str(platform or ""),
        "type": str(etype or ""),
        "verified_only": bool(verified_only),
        "mirror": {
            "configured": entries is not None,
            "path": path,
            "format": MIRROR_FORMAT,
            "rows": len(entries or []),
        },
        "total": 0,
        "count": 0,
        "entries": [],
        "hint": "",
    }
    if entries is None:
        base["hint"] = NO_MIRROR_HINT
        return base
    scored = _search_entries(
        entries, query, cve, platform, etype, limit_value, verified_only
    )
    total = len(scored)
    base["total"] = total
    base["count"] = min(total, limit_value)
    base["entries"] = [entry for _, entry in scored[:limit_value]]
    if not total:
        base["hint"] = (
            f"No matching entries in the configured mirror ({len(entries)} rows)."
        )
    return base


def _parse_technology(raw: Any) -> tuple[str, str]:
    if isinstance(raw, dict):
        name = (
            raw.get("name")
            or raw.get("tech")
            or raw.get("product")
            or raw.get("software")
        )
        version = raw.get("version") or raw.get("ver") or ""
        return str(name or "").strip(), str(version or "").strip()
    if not isinstance(raw, str):
        raise ValueError("technologies must be strings or objects")
    text = raw.strip()
    if not text:
        return "", ""
    parts = text.split()
    if len(parts) >= 2 and re.match(r"^v?\d", parts[1]):
        return parts[0], parts[1].lstrip("vV")
    return text, ""


def _cve_public(
    cve: dict[str, Any], entries: list[dict[str, Any]] | None
) -> dict[str, Any]:
    public = dict(cve)
    public.setdefault("_version_verified", False)
    if entries is None:
        public["exploits"] = []
    else:
        matches = _search_entries(
            entries, "", str(cve.get("id") or ""), "", "", 5, False
        )
        public["exploits"] = [entry["id"] for _, entry in matches]
    return public


def tech_to_cve(
    technologies: list[Any], csv_path: str | None = None
) -> list[dict[str, Any]]:
    """Link WhatWeb/Wappalyzer fingerprints to curated CVEs (version-aware)."""
    if not isinstance(technologies, list):
        raise ValueError("technologies must be a list")
    try:
        entries, _ = load_mirror(csv_path)
    except ValueError:
        entries = None
    db = _cve_db()
    results: list[dict[str, Any]] = []
    for raw in technologies:
        name, version = _parse_technology(raw)
        if not name:
            continue
        svc = Service(port=0, service=name, info=version)
        hits = db.match_service(svc, version=version or None, product=name)
        public: list[dict[str, Any]] = []
        seen: set[str] = set()
        for cve in hits:
            cve_id = str(cve.get("id") or "").upper()
            if cve_id in seen:
                continue
            seen.add(cve_id)
            public.append(_cve_public(cve, entries))
        results.append(
            {
                "name": name,
                "version": version,
                "cve_count": len(public),
                "exploit_count": sum(
                    len(item.get("exploits") or []) for item in public
                ),
                "cves": public,
            }
        )
    return results


def _module_name(raw: Any) -> str:
    if isinstance(raw, dict):
        raw = raw.get("name") or raw.get("module") or raw.get("fullname") or ""
    if not isinstance(raw, str):
        raise ValueError("modules must be strings or objects")
    return raw.strip()


def _module_map(items: list[Any]) -> dict[str, str]:
    if not isinstance(items, list):
        raise ValueError("modules must be a list")
    mapping: dict[str, str] = {}
    for raw in items:
        name = _module_name(raw)
        if not name:
            continue
        mapping.setdefault(name.lower(), name)
    return mapping


def msf_delta(
    modules: list[Any], baseline_modules: list[Any] | None = None
) -> dict[str, Any]:
    """Compare current Metasploit modules with a baseline list (offline)."""
    current = _module_map(modules)
    baseline = _module_map(baseline_modules or [])
    added_keys = sorted(set(current) - set(baseline))
    removed_keys = sorted(set(baseline) - set(current))
    persisted = len(set(current) & set(baseline))
    module_cves: dict[str, list[str]] = {}
    for cve in _cve_db().cves:
        module = str(cve.get("msf_module") or "").lower()
        reference = str(cve.get("id") or "")
        if not module or not _CANON_CVE_RE.match(reference):
            continue
        refs = module_cves.setdefault(module, [])
        if reference not in refs:
            refs.append(reference)
    added = [current[key] for key in added_keys]
    removed = [baseline[key] for key in removed_keys]
    linked = [
        {"module": current[key], "cve": reference}
        for key in added_keys
        for reference in module_cves.get(key, [])
    ]
    return {
        "baseline_provided": baseline_modules is not None,
        "current_count": len(current),
        "baseline_count": len(baseline),
        "added_count": len(added),
        "removed_count": len(removed),
        "persisted_count": persisted,
        "added": added,
        "removed": removed,
        "added_with_cve": linked,
    }


def analyze(
    exploit_query: str = "",
    cve: str = "",
    platform: str = "",
    etype: str = "",
    verified_only: bool = False,
    exploit_limit: int = 10,
    technologies: list[Any] | None = None,
    modules: list[Any] | None = None,
    baseline_modules: list[Any] | None = None,
    exploitdb_csv: str | None = None,
) -> dict[str, Any]:
    """Build whichever exploit/CVE/delta sections the request asked for."""
    technologies = technologies or []
    modules = modules or []
    if not isinstance(technologies, list):
        raise ValueError("technologies must be a list")
    if not isinstance(modules, list):
        raise ValueError("modules must be a list")
    if baseline_modules is not None and not isinstance(baseline_modules, list):
        raise ValueError("baseline_modules must be a list")

    wants_search = bool(
        str(exploit_query or "").strip()
        or str(cve or "").strip()
        or str(platform or "").strip()
        or str(etype or "").strip()
    )
    wants_delta = bool(modules or baseline_modules)
    if not (wants_search or wants_delta or technologies):
        raise ValueError("exploit query, cve, technologies or modules required")

    exploits = None
    if wants_search:
        exploits = search_exploits(
            query=exploit_query,
            cve=cve,
            platform=platform,
            etype=etype,
            limit=exploit_limit,
            verified_only=verified_only,
            csv_path=exploitdb_csv,
        )

    delta = msf_delta(modules, baseline_modules) if wants_delta else None
    linked = tech_to_cve(technologies, csv_path=exploitdb_csv) if technologies else []
    if exploits is not None:
        mirror = exploits["mirror"]
    else:
        path = _resolve_path(exploitdb_csv)
        entries: list[dict[str, Any]] | None = None
        if technologies:
            try:
                entries, path = load_mirror(exploitdb_csv)
            except ValueError:
                entries = None
        mirror = {
            "configured": entries is not None if technologies else bool(path),
            "path": path,
            "format": MIRROR_FORMAT,
            "rows": len(entries or []),
        }
    summary = {
        "exploit_matches": exploits["count"] if exploits else 0,
        "technologies": len(linked),
        "technology_cves": sum(item["cve_count"] for item in linked),
        "technology_exploits": sum(item["exploit_count"] for item in linked),
        "msf_added": delta["added_count"] if delta else 0,
        "msf_added_with_cve": len(delta["added_with_cve"]) if delta else 0,
    }
    return {
        "mirror": mirror,
        "exploits": exploits,
        "msf_delta": delta,
        "technologies": linked,
        "summary": summary,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Map linked technology CVEs and new MSF modules to engagement rows."""
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for tech in result.get("technologies") or []:
        name = str(tech.get("name") or "").strip()
        version = str(tech.get("version") or "").strip()
        for cve in tech.get("cves") or []:
            reference = str(cve.get("id") or "").strip()
            key = (name.lower(), reference.upper())
            if not reference or key in seen:
                continue
            seen.add(key)
            rows.append(
                {
                    "host": host,
                    "name": f"{reference} {name} {version}".strip()[:220],
                    "severity": str(cve.get("severity") or "MEDIUM").upper(),
                    "module": "vuln-intel",
                    "reference": reference,
                    "cwe": "CWE-1104",
                    "detail": (
                        f"tech={name} version={version or 'unknown'} "
                        f"version_verified={bool(cve.get('_version_verified'))} "
                        f"exploits={','.join(cve.get('exploits') or [])} "
                        f"{cve.get('title', '')}"
                    ).strip()[:400],
                }
            )
    for item in (result.get("msf_delta") or {}).get("added_with_cve") or []:
        reference = str(item.get("cve") or "").strip()
        module = str(item.get("module") or "").strip()
        key = (module.lower(), reference.upper())
        if not reference or key in seen:
            continue
        seen.add(key)
        rows.append(
            {
                "host": host,
                "name": f"{reference} MSF {module}"[:220],
                "severity": "MEDIUM",
                "module": "msf-delta",
                "reference": reference,
                "cwe": "CWE-1104",
                "detail": f"new module since baseline: {module}"[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned intel result for sandbox mode and CI."""
    exploit = {
        "id": "EDB-900001",
        "edb_id": 900001,
        "title": "Synthetic Demo RCE (fixture)",
        "platform": "linux",
        "type": "remote",
        "date": "2000-01-01",
        "verified": True,
        "author": "fixture",
        "cves": ["CVE-2099-0001"],
        "tags": "demo",
        "file": "exploits/linux/remote/900001.py",
        "score": 100,
        "matched_on": ["cve", "title"],
    }
    cve = {
        "id": "CVE-2099-0001",
        "title": "Synthetic demo issue (fixture)",
        "severity": "HIGH",
        "cvss": 7.5,
        "_version_verified": False,
        "exploits": ["EDB-900001"],
    }
    delta = {
        "baseline_provided": True,
        "current_count": 2,
        "baseline_count": 1,
        "added_count": 1,
        "removed_count": 0,
        "persisted_count": 1,
        "added": ["exploit/demo/synthetic_rce"],
        "removed": [],
        "added_with_cve": [
            {"module": "exploit/demo/synthetic_rce", "cve": "CVE-2099-0001"}
        ],
    }
    technologies = [
        {
            "name": "demoapp",
            "version": "1.0",
            "cve_count": 1,
            "exploit_count": 1,
            "cves": [cve],
        }
    ]
    return {
        "mirror": {
            "configured": True,
            "path": "<sandbox>",
            "format": MIRROR_FORMAT,
            "rows": 1,
        },
        "exploits": {
            "query": "demo",
            "cve": "",
            "platform": "",
            "type": "",
            "verified_only": False,
            "mirror": {
                "configured": True,
                "path": "<sandbox>",
                "format": MIRROR_FORMAT,
                "rows": 1,
            },
            "total": 1,
            "count": 1,
            "entries": [exploit],
            "hint": "",
        },
        "msf_delta": delta,
        "technologies": technologies,
        "summary": {
            "exploit_matches": 1,
            "technologies": 1,
            "technology_cves": 1,
            "technology_exploits": 1,
            "msf_added": 1,
            "msf_added_with_cve": 1,
        },
        "limitations": LIMITATIONS,
        "sandbox": True,
    }
