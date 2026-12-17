"""Offline fuzz workbench: dictionaries, encoders and a regex tester (#99).

Three deterministic, side-effect-free helpers used while authoring a fuzz run:

* **dictionary builder** — merge operator-supplied entries and newline text
  with a small curated preset set, dedupe, cap and return a ready-to-use
  dictionary (sorted, so the same input always yields the same wordlist);
* **encoder** — base64/base64url/URL/hex/HTML/unicode/JSON transforms, applied
  independently or chained, plus a JWT segment builder (unsigned or HMAC
  signed). The signing key is never echoed;
* **regex tester** — compile an operator-supplied pattern with named flags and
  report matches, capture groups and highlight spans over sample text and/or
  dictionary entries.

Nothing here sends a request, opens a socket, launches a process, reads a
file, touches the clock, calls a model or bundles a dataset. It is pure
string handling over data the operator already typed; sandbox mode is
therefore identical to normal mode. All output is deterministic and order is
stable. Payload strings are returned because that is the product; secrets
(JWT signing keys, HMAC material) are never included in a response.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import re
import urllib.parse
from collections.abc import Mapping
from typing import Any

LIMITATIONS = (
    "Offline string workbench only: entries, text, patterns and JWT segments "
    "are supplied by the operator and are processed in memory. This module "
    "does not send a request, open a socket, start a process, read or write a "
    "file, touch the clock, call a model or bundle a dataset. Dictionary "
    "presets are generic boundary markers, not a claim of target-specific "
    "coverage. A regex is executed with the standard library and bounded by "
    "input/match caps, not a backtracking timeout, so keep untrusted patterns "
    "out of shared automation. JWT signing keys are used only to compute a "
    "signature and are never returned, logged or stored."
)

MAX_ENTRIES = 500
MAX_ENTRY = 512
MAX_TOTAL_BYTES = 64 * 1024
MAX_TEXT = 20_000
MAX_MATCHES = 200
MAX_DIGEST_ROWS = 40
MAX_DIGEST_FIELD_CHARS = 200
MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024
MAX_SNAPSHOT_ROWS = 5000
MAX_REPORTED_ERRORS = 20
DIGEST_FILENAME = "h4k-fuzz-workbench.md"
_WORKBENCH_MARKERS = (
    "entries",
    "encoded",
    "token",
    "pattern",
    "stats",
    "chain",
    "matches",
    "presets",
)

# Small, generic boundary dictionaries. They exercise classes of parsing
# mistakes (quoting, metacharacters, length, path handling), not a specific
# product's vulnerability.
PRESETS: dict[str, tuple[str, ...]] = {
    "boundary": (
        "",
        " ",
        "0",
        "-1",
        "2147483647",
        "4294967295",
        "999999999999999999999999",
    ),
    "command": (
        ";id",
        "|id",
        "&&id",
        "`id`",
        "$(id)",
        "\nid\n",
    ),
    "format": (
        "%s",
        "%n",
        "%x%x%x%x",
        "%99999999s",
        "%1$s",
        "{0}",
        "{{7*7}}",
    ),
    "path": (
        "../",
        "..\\",
        "....//",
        "%2e%2e%2f",
        "%252e%252e%252f",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "file:///etc/passwd",
    ),
    "sql": (
        "'",
        '"',
        "' OR '1'='1",
        "' OR 1=1--",
        "1' AND SLEEP(0)--",
        '" OR ""="',
        "admin'--",
    ),
    "xml": (
        '<?xml version="1.0"?>',
        '<!DOCTYPE x [<!ENTITY x SYSTEM "file:///etc/passwd">]>',
        "<x>&x;</x>",
        "]]>",
        "<![CDATA[",
    ),
    "xss": (
        "<script>alert(1)</script>",
        '"><img src=x onerror=alert(1)>',
        "javascript:alert(1)",
        "<svg/onload=alert(1)>",
        "'-alert(1)-'",
        "{{constructor.constructor('alert(1)')()}}",
    ),
}

ENCODINGS: dict[str, str] = {
    "base64": "standard base64 with padding",
    "base64url": "URL-safe base64 without padding",
    "hex": "lowercase hexadecimal bytes",
    "html": "HTML entity escaping (&, <, >, quotes)",
    "identity": "return the input unchanged",
    "json": "JSON string literal",
    "unicode": "ASCII unicode-escape representation",
    "url": "percent-encoding with every reserved byte escaped",
}

FLAG_NAMES: dict[str, int] = {
    "i": re.IGNORECASE,
    "ignorecase": re.IGNORECASE,
    "m": re.MULTILINE,
    "multiline": re.MULTILINE,
    "s": re.DOTALL,
    "dotall": re.DOTALL,
    "x": re.VERBOSE,
    "verbose": re.VERBOSE,
    "a": re.ASCII,
    "ascii": re.ASCII,
}

JWT_ALGORITHMS = ("HS256", "HS384", "HS512", "none")
_JWT_DIGESTS = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    return str(value)[:limit]


def _lines(raw: Any) -> list[str]:
    """Split a newline blob into stripped, non-empty dictionary entries."""
    if raw in (None, ""):
        return []
    if isinstance(raw, str):
        raw = raw.splitlines()
    if not isinstance(raw, (list, tuple)):
        return []
    return [line.strip("\r") for line in raw if str(line).strip("\r")]


def preset_catalog() -> list[dict[str, Any]]:
    """Return the curated preset sets in stable name order."""
    return [
        {"name": name, "count": len(PRESETS[name]), "entries": list(PRESETS[name])}
        for name in sorted(PRESETS)
    ]


def build_dictionary(
    entries: Any = None,
    text: Any = "",
    presets: Any = None,
    max_entries: int = 200,
) -> dict[str, Any]:
    """Merge entries, newline text and presets into one deterministic set.

    Sorted unique output, a hard entry/byte cap and explicit `duplicates`,
    `rejected`, `truncated` counters keep a wordlist reproducible and bounded.
    """
    if isinstance(max_entries, bool) or not isinstance(max_entries, int):
        raise ValueError("max_entries must be an integer")
    if not 1 <= max_entries <= MAX_ENTRIES:
        raise ValueError(f"max_entries must be between 1 and {MAX_ENTRIES}")

    provided = _lines(entries) + _lines(text)
    for name in _lines(presets):
        key = name.lower()
        if key not in PRESETS:
            raise ValueError(f"unknown preset: {name}")
        provided.extend(PRESETS[key])
    if not provided:
        raise ValueError("at least one entry, text or preset is required")

    unique: dict[str, None] = {}
    rejected = 0
    blank = 0
    for item in provided:
        if not item:
            blank += 1
            continue
        if len(item) > MAX_ENTRY:
            rejected += 1
            continue
        unique.setdefault(item, None)

    ordered = sorted(unique)
    truncated = False
    selected: list[str] = []
    used = 0
    for item in ordered:
        cost = len(item.encode("utf-8")) + 1
        if len(selected) >= max_entries or used + cost > MAX_TOTAL_BYTES:
            truncated = True
            break
        selected.append(item)
        used += cost
    body = "\n".join(selected)
    return {
        "entries": selected,
        "text": f"{body}\n" if body else "",
        "count": len(selected),
        "stats": {
            "provided": len(provided),
            "unique": len(ordered),
            "duplicates": len(provided) - len(ordered) - rejected - blank,
            "blank": blank,
            "rejected": rejected,
            "truncated": truncated,
            "bytes": used,
            "max_entries": max_entries,
            "order": "sorted",
        },
        "read_only": True,
        "limitations": LIMITATIONS,
    }


def encode_value(value: str, encoding: str) -> str:
    """Apply one named encoding to a string (raises ValueError if unknown)."""
    name = _text(encoding, 40).lower()
    raw = _text(value).encode("utf-8")
    if name == "identity":
        return _text(value)
    if name == "base64":
        return base64.b64encode(raw).decode("ascii")
    if name == "base64url":
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    if name == "url":
        return urllib.parse.quote(_text(value), safe="")
    if name == "hex":
        return raw.hex()
    if name == "html":
        return html.escape(_text(value), quote=True)
    if name == "unicode":
        return _text(value).encode("unicode_escape").decode("ascii")
    if name == "json":
        return json.dumps(_text(value))
    raise ValueError(f"unknown encoding: {encoding}")


def encode(
    payload: str,
    encodings: Any = None,
    chain: Any = None,
) -> dict[str, Any]:
    """Encode a payload independently under each encoding, or as one chain."""
    value = _text(payload)
    chain_names = [_text(item, 40).lower() for item in _lines(chain)]
    if len(chain_names) > 16:
        raise ValueError("at most 16 encodings may be chained")
    if chain_names:
        steps: list[dict[str, str]] = []
        current = value
        for name in chain_names:
            current = encode_value(current, name)
            steps.append({"encoding": name, "value": current})
        return {
            "input": value,
            "encoded": current,
            "chain": [step["encoding"] for step in steps],
            "steps": steps,
            "count": len(steps),
            "read_only": True,
            "limitations": LIMITATIONS,
        }

    names = [_text(item, 40).lower() for item in _lines(encodings)]
    if not names:
        names = ["base64", "base64url", "url", "hex"]
    if len(names) > 32:
        raise ValueError("at most 32 encodings may be requested")
    result: dict[str, str] = {}
    for name in names:
        result[name] = encode_value(value, name)
    return {
        "input": value,
        "encoded": result,
        "chain": [],
        "steps": [],
        "count": len(result),
        "read_only": True,
        "limitations": LIMITATIONS,
    }


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def build_jwt(
    header: Any = None,
    payload: Any = None,
    key: str = "",
    algorithm: str = "HS256",
) -> dict[str, Any]:
    """Build a JWT from a JSON header/payload; sign only when asked.

    The supplied `key` is used for the HMAC computation and is never included
    in the result. `algorithm` overrides any caller-supplied `alg`.
    """
    alg = _text(algorithm, 10).upper() or "HS256"
    if alg.lower() == "none":
        alg = "none"
    if alg not in JWT_ALGORITHMS:
        raise ValueError(f"algorithm must be one of {', '.join(JWT_ALGORITHMS)}")
    head = dict(header) if isinstance(header, dict) else {}
    body = dict(payload) if isinstance(payload, dict) else {}
    head["alg"] = alg
    head.setdefault("typ", "JWT")

    secret = _text(key)
    if alg != "none" and not secret:
        raise ValueError(f"a key is required to sign {alg}")
    if alg == "none" and secret:
        raise ValueError("algorithm none does not accept a key")

    segments = [
        _b64url(json.dumps(head, separators=(",", ":"), sort_keys=True).encode()),
        _b64url(json.dumps(body, separators=(",", ":"), sort_keys=True).encode()),
    ]
    signing_input = ".".join(segments).encode("ascii")
    if alg == "none":
        signature = ""
    else:
        digest = hmac.new(secret.encode(), signing_input, _JWT_DIGESTS[alg]).digest()
        signature = _b64url(digest)
    token = f"{segments[0]}.{segments[1]}.{signature}"
    return {
        "token": token,
        "header": head,
        "payload": body,
        "algorithm": alg,
        "signed": alg != "none",
        "segments": {
            "header": segments[0],
            "payload": segments[1],
            "signature": signature,
        },
        "read_only": True,
        "limitations": LIMITATIONS,
    }


def _flags(names: Any) -> tuple[int, list[str]]:
    value = 0
    used: list[str] = []
    for name in _lines(names):
        key = name.lower()
        if key not in FLAG_NAMES:
            raise ValueError(f"unknown regex flag: {name}")
        value |= FLAG_NAMES[key]
        if key not in used:
            used.append(key)
    return value, sorted(used)


def _match_rows(matches: Any, limit: int) -> tuple[list[dict[str, Any]], bool]:
    rows: list[dict[str, Any]] = []
    truncated = False
    for match in matches:
        if len(rows) >= limit:
            truncated = True
            break
        rows.append(
            {
                "start": match.start(),
                "end": match.end(),
                "text": match.group(0)[:200],
                "groups": [
                    item[:200] if item is not None else None for item in match.groups()
                ],
                "named": {
                    k: v[:200] for k, v in match.groupdict().items() if v is not None
                },
            }
        )
    return rows, truncated


def regex_check(
    pattern: str,
    text: Any = None,
    entries: Any = None,
    flags: Any = None,
    max_matches: int = 100,
) -> dict[str, Any]:
    """Run a pattern over sample text and/or dictionary entries, with spans.

    Returns match offsets for highlighting, capture groups and a per-entry
    match count. Invalid patterns raise ValueError; counts are capped.
    """
    if not _text(pattern):
        raise ValueError("a regex pattern is required")
    if isinstance(max_matches, bool) or not isinstance(max_matches, int):
        raise ValueError("max_matches must be an integer")
    if not 1 <= max_matches <= MAX_MATCHES:
        raise ValueError(f"max_matches must be between 1 and {MAX_MATCHES}")
    compiled, used_flags = _flags(flags)
    try:
        regex = re.compile(_text(pattern), compiled)
    except re.error as exc:
        raise ValueError(f"invalid regex: {exc}") from exc

    sample = text if text is not None else ""
    if not isinstance(sample, str):
        raise ValueError("text must be a string")
    sample = sample[:MAX_TEXT]
    rows, truncated = _match_rows(regex.finditer(sample), max_matches)

    entry_rows: list[dict[str, Any]] = []
    for entry in _lines(entries)[:MAX_ENTRIES]:
        hits, entry_truncated = _match_rows(
            regex.finditer(entry[:MAX_ENTRY]), max_matches
        )
        entry_rows.append(
            {
                "entry": entry[:MAX_ENTRY],
                "match_count": len(hits),
                "spans": [[hit["start"], hit["end"]] for hit in hits],
                "truncated": entry_truncated,
            }
        )
    if not sample and not entry_rows:
        raise ValueError("sample text or at least one dictionary entry is required")

    return {
        "pattern": _text(pattern),
        "flags": used_flags,
        "match_count": len(rows),
        "matches": rows,
        "highlights": [{"start": row["start"], "end": row["end"]} for row in rows],
        "entries": entry_rows,
        "entry_matches": sum(row["match_count"] for row in entry_rows),
        "truncated": truncated,
        "read_only": True,
        "limitations": LIMITATIONS,
    }


def catalog() -> dict[str, Any]:
    """Return presets, encodings, regex flags and caps (no execution)."""
    return {
        "presets": preset_catalog(),
        "encodings": [
            {"name": name, "description": ENCODINGS[name]} for name in sorted(ENCODINGS)
        ],
        "jwt_algorithms": list(JWT_ALGORITHMS),
        "regex_flags": sorted(FLAG_NAMES),
        "limits": {
            "entries": MAX_ENTRIES,
            "entry_length": MAX_ENTRY,
            "total_bytes": MAX_TOTAL_BYTES,
            "text": MAX_TEXT,
            "matches": MAX_MATCHES,
        },
        "read_only": True,
        "limitations": LIMITATIONS,
    }


def _as_bool(value: Any) -> bool:
    return value if isinstance(value, bool) else False


def _as_non_negative_int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return max(value, 0)


def _cell(value: Any, limit: int = MAX_DIGEST_FIELD_CHARS) -> str:
    """One Markdown table cell: whitespace collapsed, pipes/backticks tamed."""
    text = " ".join(str("" if value is None else value).split())
    return text.replace("|", "\\|").replace("`", "'")[:limit]


def _yes_no(value: Any) -> str:
    return "yes" if _as_bool(value) else "no"


def _parse_workbench_snapshot(
    value: Any, label: str = "result", depth: int = 0
) -> Mapping[str, Any]:
    """Accept a saved workbench result, raw JSON text or a content envelope."""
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
        if "content" in value and not any(key in value for key in _WORKBENCH_MARKERS):
            inner = value["content"]
            if isinstance(inner, (str, Mapping)):
                return _parse_workbench_snapshot(inner, label, depth + 1)
            raise ValueError(
                f"{label} must be a fuzz workbench result, JSON text or a "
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
        f"{label} must be a fuzz workbench result, JSON text or a content envelope"
    )


def _mapping_field(
    data: Mapping[str, Any], key: str, errors: list[str], *, name: str | None = None
) -> Mapping[str, Any]:
    value = data.get(key)
    if value is None:
        return {}
    if isinstance(value, Mapping):
        return value
    errors.append(f"{name or key}: must be an object")
    return {}


def _list_field(
    data: Mapping[str, Any], key: str, errors: list[str], *, name: str | None = None
) -> list[Any]:
    value = data.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        errors.append(f"{name or key}: must be a list")
        return []
    if len(value) > MAX_SNAPSHOT_ROWS:
        raise ValueError(f"{name or key} exceeds {MAX_SNAPSHOT_ROWS} rows")
    return value


def _digest_dictionary(data: Mapping[str, Any], errors: list[str]) -> dict[str, Any]:
    entries = _list_field(data, "entries", errors, name="dictionary.entries")
    stats = _mapping_field(data, "stats", errors, name="dictionary.stats")
    if isinstance(data.get("entries"), list):
        count = len(entries)
    else:
        count = _as_non_negative_int(data.get("count"))
    return {
        "present": bool(data),
        "count": count,
        "stats": {
            "provided": _as_non_negative_int(stats.get("provided")),
            "unique": _as_non_negative_int(stats.get("unique")),
            "duplicates": _as_non_negative_int(stats.get("duplicates")),
            "blank": _as_non_negative_int(stats.get("blank")),
            "rejected": _as_non_negative_int(stats.get("rejected")),
            "truncated": _as_bool(stats.get("truncated")),
            "bytes": _as_non_negative_int(stats.get("bytes")),
            "max_entries": _as_non_negative_int(stats.get("max_entries")),
            "order": _text(stats.get("order"), 20) or "sorted",
        },
    }


def _digest_encode(data: Mapping[str, Any], errors: list[str]) -> dict[str, Any]:
    chain_in = _list_field(data, "chain", errors, name="encode.chain")
    chain = [_text(item, 40) for item in chain_in if _text(item, 40)]
    rows_all: list[dict[str, str]] = []
    steps = _list_field(data, "steps", errors, name="encode.steps")
    if steps:
        for step in steps:
            if not isinstance(step, Mapping):
                errors.append("encode.steps: malformed row")
                continue
            name = _text(step.get("encoding"), 40)
            if not name:
                errors.append("encode.steps: missing encoding")
                continue
            rows_all.append({"encoding": name, "value": _text(step.get("value"), 300)})
    else:
        encoded = data.get("encoded")
        if isinstance(encoded, Mapping):
            for name in sorted(encoded, key=str):
                rows_all.append(
                    {
                        "encoding": _text(name, 40),
                        "value": _text(encoded[name], 300),
                    }
                )
        elif isinstance(encoded, str) and encoded:
            rows_all.append(
                {
                    "encoding": "chain" if chain else "encoded",
                    "value": _text(encoded, 300),
                }
            )
        elif encoded is not None:
            errors.append("encode.encoded: must be an object or string")
    returned = min(len(rows_all), MAX_DIGEST_ROWS)
    count = len(rows_all) if rows_all else _as_non_negative_int(data.get("count"))
    return {
        "present": bool(data),
        "input": _text(data.get("input"), MAX_DIGEST_FIELD_CHARS),
        "chain": chain[:MAX_DIGEST_ROWS],
        "count": count,
        "rows": rows_all[:returned],
        "returned": returned,
        "truncated": len(rows_all) > returned,
    }


def _digest_jwt(data: Mapping[str, Any], errors: list[str]) -> dict[str, Any]:
    header = _mapping_field(data, "header", errors, name="jwt.header")
    payload = _mapping_field(data, "payload", errors, name="jwt.payload")
    segments = _mapping_field(data, "segments", errors, name="jwt.segments")
    token = data.get("token")
    if token is not None and not isinstance(token, str):
        errors.append("jwt.token: must be a string")
        token = ""
    token_text = token if isinstance(token, str) else ""
    if segments:
        lengths = {
            key: len(_text(segments.get(key), MAX_SNAPSHOT_BYTES))
            for key in ("header", "payload", "signature")
        }
    elif token_text:
        parts = token_text.split(".")
        lengths = {
            "header": len(parts[0]) if len(parts) > 0 else 0,
            "payload": len(parts[1]) if len(parts) > 1 else 0,
            "signature": len(parts[2]) if len(parts) > 2 else 0,
        }
    else:
        lengths = {"header": 0, "payload": 0, "signature": 0}
    header_keys = sorted(_text(key, 60) for key in header)
    payload_keys = sorted(_text(key, 60) for key in payload)
    return {
        "present": bool(data),
        "algorithm": _text(data.get("algorithm"), 20) or "unknown",
        "signed": _as_bool(data.get("signed")),
        "token_length": len(token_text),
        "segment_lengths": lengths,
        "header_keys": header_keys[:MAX_DIGEST_ROWS],
        "header_keys_count": len(header_keys),
        "header_keys_truncated": len(header_keys) > MAX_DIGEST_ROWS,
        "payload_keys": payload_keys[:MAX_DIGEST_ROWS],
        "payload_keys_count": len(payload_keys),
        "payload_keys_truncated": len(payload_keys) > MAX_DIGEST_ROWS,
    }


def _digest_regex(data: Mapping[str, Any], errors: list[str]) -> dict[str, Any]:
    flags_in = _list_field(data, "flags", errors, name="regex.flags")
    flags = sorted({_text(item, 20) for item in flags_in if _text(item, 20)})
    match_rows: list[dict[str, Any]] = []
    for row in _list_field(data, "matches", errors, name="regex.matches"):
        if not isinstance(row, Mapping):
            errors.append("regex.matches: malformed row")
            continue
        match_rows.append(
            {
                "start": _as_non_negative_int(row.get("start")),
                "end": _as_non_negative_int(row.get("end")),
                "text": _text(row.get("text"), MAX_DIGEST_FIELD_CHARS),
            }
        )
    entry_rows: list[dict[str, Any]] = []
    for row in _list_field(data, "entries", errors, name="regex.entries"):
        if not isinstance(row, Mapping):
            errors.append("regex.entries: malformed row")
            continue
        spans = row.get("spans")
        span_count = len(spans) if isinstance(spans, list) else 0
        entry_rows.append(
            {
                "entry": _text(row.get("entry"), MAX_DIGEST_FIELD_CHARS),
                "match_count": _as_non_negative_int(row.get("match_count")),
                "span_count": span_count,
                "truncated": _as_bool(row.get("truncated")),
            }
        )
    entry_matches = sum(row["match_count"] for row in entry_rows)
    match_returned = min(len(match_rows), MAX_DIGEST_ROWS)
    entry_returned = min(len(entry_rows), MAX_DIGEST_ROWS)
    return {
        "present": bool(data),
        "pattern": _text(data.get("pattern"), MAX_DIGEST_FIELD_CHARS),
        "flags": flags,
        "match_count": len(match_rows),
        "matches": {
            "count": len(match_rows),
            "rows": match_rows[:match_returned],
            "returned": match_returned,
            "truncated": len(match_rows) > match_returned,
        },
        "entry_matches": entry_matches,
        "entries": {
            "count": len(entry_rows),
            "rows": entry_rows[:entry_returned],
            "returned": entry_returned,
            "truncated": len(entry_rows) > entry_returned,
        },
        "result_truncated": _as_bool(data.get("truncated")),
    }


def build_digest(
    dictionary: Any = None,
    encode_result: Any = None,
    jwt_result: Any = None,
    regex_result: Any = None,
    *,
    label: str = "",
) -> dict[str, Any]:
    """Summarize saved offline fuzz-workbench results for a Markdown handoff.

    Each section accepts a saved workbench response, raw JSON text, a content
    envelope or ``None``. Only whitelisted fields leave this function:
    dictionary entries (stats only), encoded values, JWT metadata (algorithm,
    signed flag, segment lengths and header/payload key names — never the
    token, header/payload values or any key material) and regex match/entry
    summaries. Rows are capped at ``MAX_DIGEST_ROWS`` with malformed rows
    counted rather than fatal. Pure: no request, socket, file, store, clock,
    network, model or secret echo.
    """
    errors: list[str] = []
    dictionary_doc = _digest_dictionary(
        _parse_workbench_snapshot(dictionary, "dictionary"), errors
    )
    encode_doc = _digest_encode(
        _parse_workbench_snapshot(encode_result, "encode"), errors
    )
    jwt_doc = _digest_jwt(_parse_workbench_snapshot(jwt_result, "jwt"), errors)
    regex_doc = _digest_regex(_parse_workbench_snapshot(regex_result, "regex"), errors)
    sections = ("dictionary", "encode", "jwt", "regex")
    present = {
        "dictionary": dictionary_doc["present"],
        "encode": encode_doc["present"],
        "jwt": jwt_doc["present"],
        "regex": regex_doc["present"],
    }
    summary = {
        **present,
        "sections": sum(1 for name in sections if present[name]),
        "dictionary_count": dictionary_doc["count"] if present["dictionary"] else 0,
        "encode_count": encode_doc["count"] if present["encode"] else 0,
        "jwt_signed": jwt_doc["signed"] if present["jwt"] else False,
        "regex_matches": regex_doc["match_count"] if present["regex"] else 0,
        "regex_entry_matches": (regex_doc["entry_matches"] if present["regex"] else 0),
        "read_only": True,
    }
    return {
        "label": str(label or ""),
        "dictionary": dictionary_doc,
        "encode": encode_doc,
        "jwt": jwt_doc,
        "regex": regex_doc,
        "summary": summary,
        "skipped_rows": len(errors),
        "errors": errors[:MAX_REPORTED_ERRORS],
        "errors_truncated": len(errors) > MAX_REPORTED_ERRORS,
        "read_only": True,
    }


def _section(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _render_keys(section: Mapping[str, Any], label: str) -> list[str]:
    keys = section.get("items")
    key_list = keys if isinstance(keys, list) else []
    count = _as_non_negative_int(section.get("count", len(key_list)))
    text = ", ".join(_cell(key, 60) for key in key_list[:MAX_DIGEST_ROWS])
    lines = [f"- {label} ({count}): {text or 'none'}"]
    if _as_bool(section.get("truncated")):
        lines.append(f"- … more {label.lower()} omitted (showing {MAX_DIGEST_ROWS})")
    return lines


def render_digest(report: Mapping[str, Any]) -> str:
    """Render a ``build_digest`` report as a bounded Markdown handoff."""
    label = str(report.get("label") or "")
    summary = _section(report.get("summary"))
    dictionary = _section(report.get("dictionary"))
    encoded = _section(report.get("encode"))
    jwt = _section(report.get("jwt"))
    regex = _section(report.get("regex"))

    title = "# Fuzz workbench digest"
    if label:
        title += f" — {_cell(label)}"
    lines = [title, ""]
    if label:
        lines.append(f"- Label: `{_cell(label)}`")
    lines += [
        "- Summary: "
        + f"sections {_as_non_negative_int(summary.get('sections'))}/4, "
        + f"dictionary {_as_non_negative_int(summary.get('dictionary_count'))} "
        + "entr(y/ies), "
        + f"encode {_as_non_negative_int(summary.get('encode_count'))} value(s), "
        + f"JWT {_cell(jwt.get('algorithm') or 'none', 20)} "
        + f"({'signed' if _as_bool(summary.get('jwt_signed')) else 'unsigned'}), "
        + f"regex {_as_non_negative_int(summary.get('regex_matches'))} match(es) "
        + f"({_as_non_negative_int(summary.get('regex_entry_matches'))} entry)",
        "- Read-only: operator-supplied offline workbench results only — no request, "
        "socket, file, store, clock, network, model or signing key material",
    ]

    lines += ["", "## Dictionary", ""]
    if not _as_bool(dictionary.get("present")):
        lines.append("Dictionary result not supplied.")
    else:
        stats = _section(dictionary.get("stats"))
        lines += [
            f"- Entries: {_as_non_negative_int(dictionary.get('count'))}",
            "- Stats: "
            + f"provided {_as_non_negative_int(stats.get('provided'))}, "
            + f"unique {_as_non_negative_int(stats.get('unique'))}, "
            + f"duplicates {_as_non_negative_int(stats.get('duplicates'))}, "
            + f"blank {_as_non_negative_int(stats.get('blank'))}, "
            + f"rejected {_as_non_negative_int(stats.get('rejected'))}, "
            + f"truncated {_yes_no(stats.get('truncated'))}",
            f"- Bytes: {_as_non_negative_int(stats.get('bytes'))}, "
            + f"max entries: {_as_non_negative_int(stats.get('max_entries'))}, "
            + f"order: {_cell(stats.get('order') or 'sorted', 20)}",
        ]

    lines += ["", "## Encode", ""]
    if not _as_bool(encoded.get("present")):
        lines.append("Encode result not supplied.")
    else:
        input_text = _cell(encoded.get("input"))
        if input_text:
            lines.append(f"- Input: `{input_text}`")
        chain = encoded.get("chain")
        chain_items = chain if isinstance(chain, list) else []
        if chain_items:
            chain_text = " -> ".join(_cell(item, 40) for item in chain_items)
            lines.append(f"- Chain: {chain_text}")
        rows = encoded.get("rows")
        row_list = rows if isinstance(rows, list) else []
        count = _as_non_negative_int(encoded.get("count", len(row_list)))
        if not row_list:
            lines.append(f"- Values: none recorded (count {count})")
        else:
            lines.append(f"- Values ({count}):")
            lines.append("| encoding | value |")
            lines.append("| --- | --- |")
            for row in row_list[:MAX_DIGEST_ROWS]:
                if not isinstance(row, Mapping):
                    continue
                lines.append(
                    "| "
                    + _cell(row.get("encoding"), 40)
                    + " | "
                    + _cell(row.get("value"), 300)
                    + " |"
                )
            if _as_bool(encoded.get("truncated")) or count > len(row_list):
                omitted = max(count - len(row_list), 0)
                lines.append(
                    f"- … more value(s) omitted (showing {len(row_list)}; {omitted} omitted)"
                )

    lines += ["", "## JWT", ""]
    if not _as_bool(jwt.get("present")):
        lines.append("JWT result not supplied.")
    else:
        lengths = _section(jwt.get("segment_lengths"))
        lines += [
            f"- Algorithm: {_cell(jwt.get('algorithm') or 'unknown', 20)}",
            f"- Signed: {_yes_no(jwt.get('signed'))}",
            f"- Token: {_as_non_negative_int(jwt.get('token_length'))} char(s) "
            + f"(header {_as_non_negative_int(lengths.get('header'))}, "
            + f"payload {_as_non_negative_int(lengths.get('payload'))}, "
            + f"signature {_as_non_negative_int(lengths.get('signature'))})",
        ]
        for key, label_text in (
            ("header_keys", "Header keys"),
            ("payload_keys", "Payload keys"),
        ):
            keys = jwt.get(key)
            count_key = f"{key}_count"
            lines += _render_keys(
                {
                    "items": keys if isinstance(keys, list) else [],
                    "count": jwt.get(count_key, 0),
                    "truncated": jwt.get(f"{key}_truncated", False),
                },
                label_text,
            )
        lines.append("- Key material: never included")

    lines += ["", "## Regex", ""]
    if not _as_bool(regex.get("present")):
        lines.append("Regex result not supplied.")
    else:
        flags = regex.get("flags")
        flag_list = flags if isinstance(flags, list) else []
        lines += [
            f"- Pattern: `{_cell(regex.get('pattern'))}`",
            f"- Flags: {', '.join(_cell(item, 20) for item in flag_list) or 'none'}",
            f"- Matches: {_as_non_negative_int(regex.get('match_count'))} "
            + f"(result truncated {_yes_no(regex.get('result_truncated'))})",
            f"- Entry matches: {_as_non_negative_int(regex.get('entry_matches'))}",
        ]
        matches = _section(regex.get("matches"))
        match_rows = matches.get("rows")
        match_list = match_rows if isinstance(match_rows, list) else []
        if match_list:
            lines += ["", "| start | end | text |", "| --- | --- | --- |"]
            for row in match_list[:MAX_DIGEST_ROWS]:
                if not isinstance(row, Mapping):
                    continue
                lines.append(
                    "| "
                    + str(_as_non_negative_int(row.get("start")))
                    + " | "
                    + str(_as_non_negative_int(row.get("end")))
                    + " | "
                    + _cell(row.get("text"), 200)
                    + " |"
                )
            if _as_bool(matches.get("truncated")):
                lines.append(f"- … more match(es) omitted (showing {MAX_DIGEST_ROWS})")
        else:
            lines.append("- No sample-text matches recorded.")
        entries = _section(regex.get("entries"))
        entry_rows = entries.get("rows")
        entry_list = entry_rows if isinstance(entry_rows, list) else []
        if entry_list:
            lines += [
                "",
                "| entry | matches | spans | truncated |",
                "| --- | --- | --- | --- |",
            ]
            for row in entry_list[:MAX_DIGEST_ROWS]:
                if not isinstance(row, Mapping):
                    continue
                lines.append(
                    "| "
                    + _cell(row.get("entry"), 200)
                    + " | "
                    + str(_as_non_negative_int(row.get("match_count")))
                    + " | "
                    + str(_as_non_negative_int(row.get("span_count")))
                    + " | "
                    + _yes_no(row.get("truncated"))
                    + " |"
                )
            if _as_bool(entries.get("truncated")):
                lines.append(
                    f"- … more entry row(s) omitted (showing {MAX_DIGEST_ROWS})"
                )
    return "\n".join(lines).rstrip() + "\n"
