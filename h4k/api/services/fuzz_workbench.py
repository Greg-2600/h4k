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
