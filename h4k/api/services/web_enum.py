"""Dedicated ffuf + wpscan web-enumeration endpoints (ROADMAP Next up).

Promotes the opt-in deepattack steps to explicit ``POST /api/ffuf`` and
``POST /api/wpscan`` endpoints. Both reuse the argv builders in
``services.toolkit`` (curated ffuf wordlist ``data/ffuf-words.txt`` plus the
default WPScan enumeration set), run through ``ToolkitRunner`` so the approval
gate and sandbox stand-ins still apply, parse the tool output deterministically
and map notable results to scope-checked engagement findings.

The endpoints refuse an out-of-scope target *before* running anything when
``engagement_id`` is supplied. Sandbox mode returns canned results without
spawning a process.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

MAX_DISCOVERIES = 500
MAX_LEDGER_ROWS = 60
MAX_TEXT_LINES = 2000

LIMITATIONS = (
    "Opt-in active enumeration of one web surface you own. ffuf/wpscan output "
    "is parsed as reported by the tool; a non-matching status code or a "
    "filtered WAF response can hide a path, and WPScan vulnerability matches "
    "without an API token are limited to locally detectable/known data. "
    "Findings are review leads, not proof of exploitability."
)

_SENSITIVE_HIGH = (
    ".git",
    ".env",
    "backup",
    ".bak",
    ".sql",
    "wp-config",
    "config",
)
_SENSITIVE_MEDIUM = (
    "admin",
    "phpmyadmin",
    "server-status",
    "debug",
    "actuator",
    "swagger",
    "graphql",
    "console",
    "manager",
)
_FFUF_LINE_RE = re.compile(
    r"^(?P<url>\S.*?)\s+\[Status:\s*(?P<status>\d+)"
    r"(?:,\s*Size:\s*(?P<size>\d+))?"
    r"(?:,\s*Words:\s*(?P<words>\d+))?"
    r"(?:,\s*Lines:\s*(?P<lines>\d+))?"
)


def normalize_target(target: str) -> tuple[str, str]:
    """Validate a target URL/host; return (base_url, host). Raises ValueError."""
    raw = (target or "").strip()
    if not raw:
        raise ValueError("target required")
    if any(ch.isspace() for ch in raw):
        raise ValueError("target must not contain whitespace")
    if "://" not in raw:
        raw = f"http://{raw}"
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https"):
        raise ValueError("target must be an http(s) URL or host")
    if parts.username or parts.password:
        raise ValueError("target must not include credentials")
    if not parts.hostname:
        raise ValueError("target must include a host")
    if parts.port is not None and not 0 < parts.port < 65536:
        raise ValueError("target port out of range")
    netloc = parts.netloc
    path = parts.path.rstrip("/")
    base = f"{parts.scheme}://{netloc}{path}"
    return base, parts.hostname.lower()


def _path_from_url(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        return "/"
    if "://" in raw:
        parsed = urlsplit(raw)
        path = parsed.path or "/"
        return path if path.startswith("/") else f"/{path}"
    return raw if raw.startswith("/") else f"/{raw}"


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_ffuf(stdout: str) -> list[dict[str, Any]]:
    """Parse ffuf silent text or JSON output into deterministic discovery rows."""
    text = (stdout or "").strip()
    if not text:
        return []
    rows: list[dict[str, Any]] = []
    parsed_json = False
    if text.startswith("{") or text.startswith("["):
        try:
            payload = json.loads(text)
            if isinstance(payload, dict):
                items = payload.get("results") or []
            elif isinstance(payload, list):
                items = payload
            else:
                items = []
            if isinstance(items, list):
                parsed_json = True
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    url = str(item.get("url") or "")
                    if not url:
                        continue
                    path = _path_from_url(url)
                    rows.append(
                        {
                            "path": path,
                            "url": url or path,
                            "status": _int_or_none(item.get("status")),
                            "size": _int_or_none(item.get("length")),
                            "words": _int_or_none(item.get("words")),
                            "lines": _int_or_none(item.get("lines")),
                        }
                    )
        except (json.JSONDecodeError, ValueError):
            parsed_json = False
    if not parsed_json:
        for line in text.splitlines()[:MAX_TEXT_LINES]:
            match = _FFUF_LINE_RE.match(line.strip())
            if not match:
                continue
            url = match.group("url").strip()
            rows.append(
                {
                    "path": _path_from_url(url),
                    "url": url,
                    "status": _int_or_none(match.group("status")),
                    "size": _int_or_none(match.group("size")),
                    "words": _int_or_none(match.group("words")),
                    "lines": _int_or_none(match.group("lines")),
                }
            )
    seen: set[tuple[str, int | None]] = set()
    deduped: list[dict[str, Any]] = []
    for row in sorted(rows, key=lambda r: (r["path"], r["status"] or 0)):
        key = (row["path"], row["status"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(row)
        if len(deduped) >= MAX_DISCOVERIES:
            break
    return deduped


def _severity_for_path(path: str) -> str:
    low = (path or "").lower()
    if any(token in low for token in _SENSITIVE_HIGH):
        return "HIGH"
    if any(token in low for token in _SENSITIVE_MEDIUM):
        return "MEDIUM"
    return "LOW"


def run_ffuf(
    target: str,
    wordlist: str | None = None,
    extensions: str | None = None,
    match_codes: str | None = None,
    threads: int = 10,
    timeout: int = 600,
    runner: Any = None,
) -> dict[str, Any]:
    """Run one opt-in ffuf content-discovery pass and parse its output."""
    from services.toolkit import ToolkitRunner, ffuf_argv, ffuf_wordlist

    base, host = normalize_target(target)
    argv = ffuf_argv(
        base,
        wordlist=wordlist,
        extensions=extensions,
        match_codes=match_codes,
        threads=threads,
    )
    tool = (runner or ToolkitRunner()).run_tool("ffuf", argv, timeout=timeout)
    discoveries = parse_ffuf(tool.get("stdout") or "")
    return {
        "target": base,
        "host": host,
        "wordlist": wordlist or ffuf_wordlist(),
        "extensions": extensions or "",
        "match_codes": match_codes or argv[argv.index("-mc") + 1],
        "discoveries": discoveries,
        "discovery_count": len(discoveries),
        "tool": tool,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def _normalize_vuln(entry: Any) -> dict[str, Any]:
    if not isinstance(entry, dict):
        return {
            "title": str(entry)[:200],
            "fixed_in": None,
            "cvss": None,
            "references": {},
        }
    cvss = entry.get("cvss")
    score: float | None = None
    if isinstance(cvss, dict):
        score = cvss.get("score")
        if not isinstance(score, (int, float)):
            score = None
    elif isinstance(cvss, (int, float)):
        score = float(cvss)
    refs = entry.get("references")
    if not isinstance(refs, dict):
        refs = {}
    # Keep references bounded and string-only.
    safe_refs = {
        str(k): [str(v) for v in (vals or [])][:5]
        for k, vals in list(refs.items())[:5]
        if isinstance(vals, (list, tuple))
    }
    return {
        "title": str(entry.get("title") or "known vulnerability")[:200],
        "fixed_in": (
            str(entry.get("fixed_in")) if entry.get("fixed_in") is not None else None
        ),
        "cvss": score,
        "references": safe_refs,
    }


def _parse_wpscan_json(data: dict[str, Any]) -> dict[str, Any]:
    version_raw = data.get("version")
    version = None
    if isinstance(version_raw, dict):
        number = version_raw.get("number")
        version = str(number) if number else None

    def _components(key: str) -> list[dict[str, Any]]:
        raw = data.get(key)
        out: list[dict[str, Any]] = []
        if not isinstance(raw, dict):
            return out
        for slug in sorted(raw):
            item = raw[slug]
            if not isinstance(item, dict):
                item = {}
            ver = item.get("version")
            if isinstance(ver, dict):
                ver = ver.get("number")
            vulns = [
                _normalize_vuln(v)
                for v in (item.get("vulnerabilities") or [])
                if isinstance(v, dict)
            ]
            out.append(
                {
                    "slug": str(slug),
                    "version": str(ver) if ver else None,
                    "latest_version": (
                        str(item.get("latest_version"))
                        if item.get("latest_version")
                        else None
                    ),
                    "vulnerabilities": vulns,
                }
            )
        return out

    plugins = _components("plugins")
    themes = _components("themes")

    users_raw = data.get("users")
    users: list[str] = []
    if isinstance(users_raw, (dict, list)):
        users = sorted(str(name) for name in users_raw)

    interesting: list[dict[str, Any]] = []
    raw_findings = data.get("interesting_findings")
    if isinstance(raw_findings, list):
        for entry in raw_findings:
            if not isinstance(entry, dict):
                continue
            interesting.append(
                {
                    "type": str(entry.get("type") or "finding")[:80],
                    "title": str(entry.get("to_s") or entry.get("title") or "")[:200],
                    "url": str(entry.get("url") or "")[:300],
                    "found_by": str(entry.get("found_by") or "")[:120],
                }
            )

    vulnerabilities: list[dict[str, Any]] = []
    for kind, rows in (("plugin", plugins), ("theme", themes)):
        for row in rows:
            for vuln in row["vulnerabilities"]:
                vulnerabilities.append({"component": kind, "slug": row["slug"], **vuln})

    return {
        "version": version,
        "plugins": plugins,
        "themes": themes,
        "users": users,
        "interesting_findings": interesting,
        "vulnerabilities": vulnerabilities,
    }


def _parse_wpscan_text(stdout: str) -> dict[str, Any]:
    interesting: list[dict[str, Any]] = []
    for line in (stdout or "").splitlines()[:MAX_TEXT_LINES]:
        stripped = line.strip()
        if not stripped.startswith(("[+]", "[!]", "[i]")):
            continue
        body = stripped[3:].strip()
        if not body:
            continue
        low = body.lower()
        ftype = "finding"
        if "xml-rpc" in low or "xmlrpc" in low:
            ftype = "xmlrpc"
        elif "readme" in low:
            ftype = "readme"
        elif "upload" in low:
            ftype = "upload_directory_listing"
        elif "user" in low:
            ftype = "user_enumeration"
        interesting.append(
            {
                "type": ftype,
                "title": body[:200],
                "url": "",
                "found_by": "text output",
            }
        )
    return {
        "version": None,
        "plugins": [],
        "themes": [],
        "users": [],
        "interesting_findings": interesting[:MAX_LEDGER_ROWS],
        "vulnerabilities": [],
    }


def parse_wpscan(stdout: str) -> dict[str, Any]:
    """Parse WPScan JSON (preferred) or human CLI output."""
    text = (stdout or "").strip()
    if not text:
        return _parse_wpscan_json({})
    try:
        payload = json.loads(text)
        if isinstance(payload, dict):
            return _parse_wpscan_json(payload)
    except (json.JSONDecodeError, ValueError):
        pass
    return _parse_wpscan_text(text)


def run_wpscan(
    target: str,
    enumerate_categories: str | None = None,
    threads: int = 5,
    plugins_detection: str | None = None,
    timeout: int = 600,
    runner: Any = None,
) -> dict[str, Any]:
    """Run one opt-in WPScan pass and parse its output."""
    from services.toolkit import ToolkitRunner, wpscan_argv

    base, host = normalize_target(target)
    argv = wpscan_argv(
        base,
        enumerate_categories=enumerate_categories,
        threads=threads,
        plugins_detection=plugins_detection,
    )
    tool = (runner or ToolkitRunner()).run_tool("wpscan", argv, timeout=timeout)
    parsed = parse_wpscan(tool.get("stdout") or "")
    return {
        "target": base,
        "host": host,
        "enumerate": (
            enumerate_categories
            if enumerate_categories is not None
            else argv[argv.index("--enumerate") + 1]
        ),
        "plugins_detection": plugins_detection or "passive",
        **parsed,
        "plugin_count": len(parsed["plugins"]),
        "theme_count": len(parsed["themes"]),
        "user_count": len(parsed["users"]),
        "interesting_count": len(parsed["interesting_findings"]),
        "vulnerability_count": len(parsed["vulnerabilities"]),
        "tool": tool,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger_ffuf(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Map ffuf discoveries to deduped engagement vuln rows."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in result.get("discoveries") or []:
        path = str(item.get("path") or "/")
        if path in seen:
            continue
        seen.add(path)
        status = item.get("status")
        severity = _severity_for_path(path)
        size = item.get("size")
        rows.append(
            {
                "host": host,
                "name": f"ffuf path {path} ({status if status is not None else '?'})"[
                    :220
                ],
                "severity": severity,
                "module": "ffuf",
                "reference": str(item.get("url") or path)[:200],
                "cwe": "CWE-200",
                "detail": (
                    f"status={status} size={size if size is not None else '?'} "
                    f"path={path}"
                )[:400],
            }
        )
        if len(rows) >= MAX_LEDGER_ROWS:
            break
    return rows


def _wpsev(cvss: Any) -> str:
    if isinstance(cvss, (int, float)):
        if cvss >= 9.0:
            return "CRITICAL"
        if cvss >= 7.0:
            return "HIGH"
        if cvss >= 4.0:
            return "MEDIUM"
    return "MEDIUM"


_INTERESTING_SEVERITY = {
    "xmlrpc": "MEDIUM",
    "config_backup": "HIGH",
    "backup": "HIGH",
    "upload_directory_listing": "MEDIUM",
    "debug_log": "MEDIUM",
    "readme": "LOW",
    "user_enumeration": "LOW",
    "registration_enabled": "LOW",
}


def to_ledger_wpscan(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Map WPScan vulnerabilities + interesting findings to engagement rows."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for vuln in result.get("vulnerabilities") or []:
        slug = str(vuln.get("slug") or "component")
        title = str(vuln.get("title") or "known vulnerability")
        component = str(vuln.get("component") or "plugin")
        name = f"wpscan {component} {slug}: {title}"[:220]
        if name in seen:
            continue
        seen.add(name)
        fixed = vuln.get("fixed_in")
        rows.append(
            {
                "host": host,
                "name": name,
                "severity": _wpsev(vuln.get("cvss")),
                "module": "wpscan",
                "reference": f"{component}/{slug}"[:200],
                "cwe": "CWE-1395",
                "detail": f"fixed_in={fixed or 'unknown'} cvss={vuln.get('cvss')}",
            }
        )
        if len(rows) >= MAX_LEDGER_ROWS:
            return rows
    for finding in result.get("interesting_findings") or []:
        ftype = str(finding.get("type") or "finding")
        title = str(finding.get("title") or ftype)
        name = f"wpscan {ftype}: {title}"[:220]
        if name in seen:
            continue
        seen.add(name)
        rows.append(
            {
                "host": host,
                "name": name,
                "severity": _INTERESTING_SEVERITY.get(ftype, "LOW"),
                "module": "wpscan",
                "reference": str(finding.get("url") or "")[:200],
                "cwe": "CWE-200",
                "detail": str(title)[:400],
            }
        )
        if len(rows) >= MAX_LEDGER_ROWS:
            return rows
    if result.get("user_count", 0) > 0:
        rows.append(
            {
                "host": host,
                "name": f"wpscan user enumeration ({result.get('user_count')} user(s))"[
                    :220
                ],
                "severity": "LOW",
                "module": "wpscan",
                "reference": "",
                "cwe": "CWE-200",
                "detail": "usernames enumerated by WPScan",
            }
        )
    return rows


def sandbox_ffuf(target: str = "http://lab.local") -> dict[str, Any]:
    """Canned ffuf result (no process spawned)."""
    base, host = normalize_target(target)
    discoveries = [
        {
            "path": "/.env",
            "url": f"{base}/.env",
            "status": 200,
            "size": 128,
            "words": 2,
            "lines": 4,
        },
        {
            "path": "/admin/",
            "url": f"{base}/admin/",
            "status": 301,
            "size": 310,
            "words": 20,
            "lines": 10,
        },
    ]
    return {
        "target": base,
        "host": host,
        "wordlist": "(sandbox curated ffuf list)",
        "extensions": "",
        "match_codes": "200,204,301,302,307,401,403",
        "discoveries": discoveries,
        "discovery_count": len(discoveries),
        "tool": {
            "tool": "ffuf",
            "stdout": "admin/ [Status: 301, Size: 310, Words: 20, Lines: 10]\n"
            ".env [Status: 200, Size: 128, Words: 2, Lines: 4]",
            "stderr": "",
            "rc": 0,
            "timed_out": False,
            "status": "ok",
        },
        "limitations": LIMITATIONS,
        "sandbox": True,
    }


def sandbox_wpscan(target: str = "http://lab.local") -> dict[str, Any]:
    """Canned WPScan result (no process spawned)."""
    base, host = normalize_target(target)
    vuln = {
        "title": "Contact Form 7 < 5.3.2 - Unrestricted File Upload",
        "fixed_in": "5.3.2",
        "cvss": 8.8,
        "references": {},
    }
    plugins = [
        {
            "slug": "contact-form-7",
            "version": "5.3",
            "latest_version": None,
            "vulnerabilities": [dict(vuln)],
        }
    ]
    vulnerabilities = [{"component": "plugin", "slug": "contact-form-7", **vuln}]
    interesting = [
        {
            "type": "xmlrpc",
            "title": "XML-RPC seems to be enabled",
            "url": f"{base}/xmlrpc.php",
            "found_by": "sandbox",
        }
    ]
    return {
        "target": base,
        "host": host,
        "enumerate": "vp,vt,u",
        "plugins_detection": "passive",
        "version": "6.4.2",
        "plugins": plugins,
        "themes": [],
        "users": ["admin"],
        "interesting_findings": interesting,
        "vulnerabilities": vulnerabilities,
        "plugin_count": 1,
        "theme_count": 0,
        "user_count": 1,
        "interesting_count": 1,
        "vulnerability_count": 1,
        "tool": {
            "tool": "wpscan",
            "stdout": "(sandbox canned JSON)",
            "stderr": "",
            "rc": 0,
            "timed_out": False,
            "status": "ok",
        },
        "limitations": LIMITATIONS,
        "sandbox": True,
    }
