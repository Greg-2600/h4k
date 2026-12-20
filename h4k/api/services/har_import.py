"""Offline HAR import -> deterministic, redacted HTTP fuzz seeds.

An operator who captured traffic in a browser should be able to turn a HAR
export into reviewable fuzz seeds without hand-copying requests. This module
reads an **operator-supplied** HAR 1.2 JSON document and emits stable, sorted,
deduplicated request seeds: method, URL (credentials stripped and sensitive
query parameters redacted), a small allowlist of non-sensitive headers, and a
redacted body template.

It is a planning step only. Nothing is fetched, no URL is replayed, no file,
socket, process, clock, model or dataset is touched. Cookie/Authorization
header values, URL userinfo, sensitive query/form/JSON fields and common
token shapes in raw bodies are scrubbed before anything is returned — and
secret values are never echoed in issues or metadata.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

LIMITATIONS = (
    "Offline HAR import only: the HAR text is supplied by the operator. "
    "Nothing is fetched, replayed, re-requested or sent; no socket, process, "
    "file, clock, model or dataset is touched. Only http/https request "
    "entries are kept — data/blob/ws and malformed entries are skipped and "
    "reported by index. Only a safe header allowlist (accept, "
    "accept-language, cache-control, content-type, origin, pragma, user-agent, "
    "x-requested-with) is retained; Cookie/Authorization and other credential "
    "headers are dropped. URL userinfo, fragment, sensitive query/form/JSON "
    "fields and common bearer/JWT/key=value shapes are redacted, so a seed "
    "is a replayable *template* rather than captured credentials."
)

MAX_INPUT = 2_000_000
MAX_ENTRIES = 5000
MAX_SEEDS = 500
DEFAULT_MAX_SEEDS = 100
MAX_BODY = 64 * 1024
MAX_HEADER_VALUE = 512
MAX_URL = 4096
MAX_ISSUES = 20
MAX_DEPTH = 20
REDACTED = "[REDACTED]"

SAFE_HEADERS = frozenset(
    {
        "accept",
        "accept-language",
        "cache-control",
        "content-type",
        "origin",
        "pragma",
        "user-agent",
        "x-requested-with",
    }
)

_SENSITIVE_EXACT = frozenset(
    {
        "auth",
        "authorization",
        "bearer",
        "code",
        "cookie",
        "credential",
        "credentials",
        "cvv",
        "jwt",
        "key",
        "otp",
        "pass",
        "passwd",
        "password",
        "pin",
        "privatekey",
        "pwd",
        "session",
        "sessionid",
        "sid",
        "sig",
        "signature",
        "ssn",
        "token",
    }
)
_SENSITIVE_PARTS = (
    "accesskey",
    "apikey",
    "authorization",
    "bearer",
    "cardnumber",
    "cookie",
    "credential",
    "creditcard",
    "cvv",
    "password",
    "passwd",
    "privatekey",
    "secret",
    "session",
    "signature",
    "ssn",
    "token",
)
_SENSITIVE_SUFFIXES = ("pass", "pwd")

_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
_KV_RE = re.compile(
    r"(?i)(\b[A-Za-z0-9_.-]*"
    r"(?:password|passwd|pass|secret|token|api[_-]?key|authorization|cookie|"
    r"session|credential|bearer|private[_-]?key)"
    r"[A-Za-z0-9_.-]*\s*[=:]\s*)"
    r"((?!\[REDACTED\]|Bearer\s+\[REDACTED\]|Basic\s+\[REDACTED\])"
    r"[^&\s,;\"'}]+)"
)
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _normalize_key(name: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def _is_sensitive_key(name: Any) -> bool:
    norm = _normalize_key(name)
    if not norm:
        return False
    if norm in _SENSITIVE_EXACT:
        return True
    if any(part in norm for part in _SENSITIVE_PARTS):
        return True
    return norm.endswith(_SENSITIVE_SUFFIXES)


def _text(value: Any, limit: int = 0) -> str:
    if value is None:
        return ""
    out = str(value).strip()
    return out[:limit] if limit else out


def _redact_text_patterns(text: str) -> tuple[str, list[str]]:
    """Scrub common secret shapes from free-form text; return hit names only."""
    names: list[str] = []

    def _jwt(match: re.Match[str]) -> str:
        names.append("jwt")
        return REDACTED

    def _bearer(match: re.Match[str]) -> str:
        names.append(match.group(1).lower())
        return f"{match.group(1)} {REDACTED}"

    def _kv(match: re.Match[str]) -> str:
        key = match.group(1).strip().rstrip("=: ")
        names.append(_normalize_key(key) or "secret")
        return f"{match.group(1)}{REDACTED}"

    text = _JWT_RE.sub(_jwt, text)
    text = _BEARER_RE.sub(_bearer, text)
    text = _KV_RE.sub(_kv, text)
    return text, names


def _redact_value(
    value: Any,
    redacted: set[str],
    *,
    depth: int = 0,
    key: str | None = None,
) -> Any:
    if key is not None and _is_sensitive_key(key):
        redacted.add(key)
        return REDACTED
    if depth > MAX_DEPTH:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        return {
            str(k): _redact_value(v, redacted, depth=depth + 1, key=str(k))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_value(item, redacted, depth=depth + 1) for item in value]
    if isinstance(value, str):
        cleaned, names = _redact_text_patterns(value)
        redacted.update(names)
        return cleaned
    return value


def _redact_json_text(text: str, redacted: set[str]) -> str:
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        cleaned, names = _redact_text_patterns(text)
        redacted.update(names)
        return cleaned
    cleaned_value = _redact_value(parsed, redacted)
    return json.dumps(
        cleaned_value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def _redact_form_text(text: str, redacted: set[str]) -> str:
    pairs: list[tuple[str, str]] = []
    for key, value in parse_qsl(text, keep_blank_values=True):
        if _is_sensitive_key(key):
            redacted.add(key)
            value = REDACTED
        else:
            value, names = _redact_text_patterns(value)
            redacted.update(names)
        pairs.append((key, value))
    return urlencode(pairs, safe="[]")


def _redact_url(raw: Any, redacted_query: set[str]) -> tuple[str, str, str, bool, bool]:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("missing URL")
    text = raw.strip()
    if len(text) > MAX_URL:
        raise ValueError("URL exceeds length cap")
    try:
        parts = urlsplit(text)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise ValueError("invalid URL") from None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme {scheme[:16] or 'none'}")
    if not host:
        raise ValueError("missing URL host")
    had_userinfo = parts.username is not None or parts.password is not None
    had_fragment = bool(parts.fragment)
    host = host.lower()
    netloc_host = f"[{host}]" if ":" in host else host
    netloc = netloc_host + (f":{port}" if port is not None else "")
    path = parts.path or "/"
    pairs: list[tuple[str, str]] = []
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if _is_sensitive_key(key):
            redacted_query.add(key)
            value = REDACTED
        else:
            value, names = _redact_text_patterns(value)
            redacted_query.update(names)
        pairs.append((key, value))
    query = urlencode(pairs, safe="[]")
    url = urlunsplit((scheme, netloc, path, query, ""))
    return url, host, path, had_userinfo, had_fragment


def _selected_headers(raw_headers: Any, redacted_headers: set[str]) -> dict[str, str]:
    selected: dict[str, str] = {}
    if not isinstance(raw_headers, list):
        return selected
    for item in raw_headers:
        if not isinstance(item, dict):
            continue
        name = _text(item.get("name")).lower()
        if not name:
            continue
        if name in SAFE_HEADERS:
            value = _CONTROL_RE.sub(" ", str(item.get("value") or "")).strip()
            selected[name] = value[:MAX_HEADER_VALUE]
        elif _is_sensitive_key(name):
            redacted_headers.add(name)
    return {name: selected[name] for name in sorted(selected)}


def _body_template(
    post_data: Any,
    content_type: str,
) -> tuple[str, str, set[str], bool]:
    """Return (body, content_type, redacted_body_names, truncated)."""
    redacted: set[str] = set()
    if not isinstance(post_data, dict):
        return "", content_type, redacted, False
    mime = _text(post_data.get("mimeType")).split(";", 1)[0].strip().lower()[:100]
    if not content_type and mime:
        content_type = mime
    raw_text = post_data.get("text")
    if isinstance(raw_text, str) and raw_text:
        text = raw_text
        lowered = content_type.lower()
        if "json" in lowered or text.lstrip().startswith(("{", "[")):
            body = _redact_json_text(text, redacted)
        elif "x-www-form-urlencoded" in lowered:
            body = _redact_form_text(text, redacted)
        else:
            body, names = _redact_text_patterns(text)
            redacted.update(names)
    else:
        params = post_data.get("params")
        if isinstance(params, list) and params:
            pairs: list[tuple[str, str]] = []
            for param in params:
                if not isinstance(param, dict):
                    continue
                name = str(param.get("name") or "")
                if not name:
                    continue
                value = param.get("value")
                value = "" if value is None else str(value)
                if _is_sensitive_key(name):
                    redacted.add(name)
                    value = REDACTED
                else:
                    value, names = _redact_text_patterns(value)
                    redacted.update(names)
                pairs.append((name, value))
            body = urlencode(pairs, safe="[]")
            if not content_type:
                content_type = "application/x-www-form-urlencoded"
        else:
            body = ""
    truncated = len(body) > MAX_BODY
    return body[:MAX_BODY], content_type, redacted, truncated


def _load_har(har: Any) -> tuple[dict[str, Any], list[Any]]:
    if not isinstance(har, str) or not har.strip():
        raise ValueError("har is empty")
    if len(har) > MAX_INPUT:
        raise ValueError(f"har exceeds {MAX_INPUT} bytes")
    try:
        root = json.loads(har)
    except json.JSONDecodeError:
        raise ValueError("har is not valid JSON") from None
    if not isinstance(root, dict):
        raise ValueError("har root must be an object")
    log = root.get("log")
    if not isinstance(log, dict):
        raise ValueError("har must contain a log object")
    entries = log.get("entries")
    if not isinstance(entries, list):
        raise ValueError("log.entries must be a list")
    if len(entries) > MAX_ENTRIES:
        raise ValueError(f"har exceeds {MAX_ENTRIES} entries")
    return log, entries


def _canonical_digest(seed: dict[str, Any]) -> str:
    payload = {
        "method": seed["method"],
        "url": seed["url"],
        "headers": seed["headers"],
        "body": seed["body"],
    }
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _build_seed(
    entry: Any, idx: int, issues: list[str]
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    if not isinstance(entry, dict):
        issues.append(f"entries[{idx}]: not an object")
        return None
    request = entry.get("request")
    if not isinstance(request, dict):
        issues.append(f"entries[{idx}]: missing request object")
        return None
    method = _text(request.get("method") or "GET").upper()
    if not re.fullmatch(r"[A-Z]{1,16}", method):
        issues.append(f"entries[{idx}]: invalid method")
        return None
    query_redacted: set[str] = set()
    try:
        url, host, path, had_userinfo, had_fragment = _redact_url(
            request.get("url"), query_redacted
        )
    except ValueError as exc:
        issues.append(f"entries[{idx}]: {exc}")
        return None
    header_redacted: set[str] = set()
    headers = _selected_headers(request.get("headers"), header_redacted)
    content_type = headers.get("content-type", "").split(";")[0].strip().lower()
    content_type = content_type[:100]
    body, content_type, body_redacted, body_truncated = _body_template(
        request.get("postData"), content_type
    )
    seed = {
        "method": method,
        "url": url,
        "host": host,
        "path": path,
        "content_type": content_type,
        "headers": headers,
        "body": body,
        "has_body": bool(body),
        "body_truncated": body_truncated,
    }
    seed["sha256"] = _canonical_digest(seed)
    redactions = {
        "headers": header_redacted,
        "query": query_redacted,
        "body": body_redacted,
        "userinfo": had_userinfo,
        "fragment": had_fragment,
    }
    return seed, redactions


def _merge_redactions(target: dict[str, Any], incoming: dict[str, Any]) -> None:
    for key in ("headers", "query", "body"):
        target[key].update(incoming[key])
    target["userinfo"] = bool(target["userinfo"] or incoming["userinfo"])
    target["fragment"] = bool(target["fragment"] or incoming["fragment"])


def _public_redactions(redactions: dict[str, Any]) -> dict[str, Any]:
    return {
        "headers": sorted(redactions["headers"]),
        "query": sorted(redactions["query"]),
        "body": sorted(redactions["body"]),
        "userinfo": bool(redactions["userinfo"]),
        "fragment": bool(redactions["fragment"]),
    }


def _empty_redactions() -> dict[str, Any]:
    return {
        "headers": set(),
        "query": set(),
        "body": set(),
        "userinfo": False,
        "fragment": False,
    }


def analyze(har: str, max_seeds: int = DEFAULT_MAX_SEEDS) -> dict[str, Any]:
    """Parse a HAR export offline into deterministic, redacted fuzz seeds."""
    if isinstance(max_seeds, bool) or not isinstance(max_seeds, int):
        raise ValueError("max_seeds must be an integer")
    if max_seeds < 1 or max_seeds > MAX_SEEDS:
        raise ValueError(f"max_seeds must be between 1 and {MAX_SEEDS}")
    log, entries = _load_har(har)
    issues: list[str] = []
    by_sha: dict[str, dict[str, Any]] = {}
    redactions_by_sha: dict[str, dict[str, Any]] = {}
    duplicates = 0
    usable_entries = 0
    for idx, entry in enumerate(entries):
        built = _build_seed(entry, idx, issues)
        if built is None:
            continue
        seed, redactions = built
        usable_entries += 1
        digest = seed["sha256"]
        if digest in by_sha:
            duplicates += 1
            _merge_redactions(redactions_by_sha[digest], redactions)
            continue
        by_sha[digest] = seed
        redactions_by_sha[digest] = redactions
    if not by_sha:
        raise ValueError("har has no usable http(s) request entries")

    unique = sorted(
        by_sha.values(), key=lambda item: (item["method"], item["url"], item["sha256"])
    )
    omitted = max(0, len(unique) - max_seeds)
    selected = unique[:max_seeds]
    seeds: list[dict[str, Any]] = []
    for seed in selected:
        public = dict(seed)
        public["redacted"] = _public_redactions(redactions_by_sha[seed["sha256"]])
        seeds.append(public)

    method_counts = Counter(seed["method"] for seed in seeds)
    redaction_totals = {
        "headers": sum(len(seed["redacted"]["headers"]) for seed in seeds),
        "query": sum(len(seed["redacted"]["query"]) for seed in seeds),
        "body": sum(len(seed["redacted"]["body"]) for seed in seeds),
        "userinfo": sum(1 for seed in seeds if seed["redacted"]["userinfo"]),
    }
    skipped = len(entries) - usable_entries
    version = log.get("version")
    creator = log.get("creator")
    creator_name = ""
    creator_version = ""
    if isinstance(creator, dict):
        creator_name = _text(creator.get("name"), 100)
        creator_version = _text(creator.get("version"), 50)
    return {
        "seeds": seeds,
        "summary": {
            "har_version": _text(version, 50),
            "creator": {"name": creator_name, "version": creator_version},
            "entries": len(entries),
            "usable_entries": usable_entries,
            "seeds": len(seeds),
            "unique_seeds": len(unique),
            "duplicates": duplicates,
            "skipped": skipped,
            "omitted": omitted,
            "truncated": bool(omitted),
            "methods": {key: method_counts[key] for key in sorted(method_counts)},
            "hosts": len({seed["host"] for seed in seeds}),
            "with_body": sum(1 for seed in seeds if seed["has_body"]),
            "redactions": redaction_totals,
        },
        "issues": issues[:MAX_ISSUES],
        "issue_count": len(issues),
        "issues_truncated": len(issues) > MAX_ISSUES,
        "read_only": True,
        "limitations": LIMITATIONS,
    }
