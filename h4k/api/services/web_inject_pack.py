"""Offline web injection pack: SSTI + XXE + deser index + SSRF + allowlist (#96).

Five classic web-injection findings are often decided from evidence a lab
proxy or browser already captured. This module turns operator-supplied
observations into deterministic findings without attacking anything:

* **SSTI** — a rendered arithmetic marker, an out-of-band callback, a timing
  delta or a leaked template-engine error;
* **XXE** — an in-band file marker, an out-of-band callback, a parser error or
  an accepted `DOCTYPE`;
* **insecure deserialization** — a curated sink index for a stated stack (hints
  only, no payloads) plus magic-prefix and format evidence from supplied input;
* **SSRF → RCE** — metadata/internal reachability markers, followed redirects
  and dangerous URL schemes;
* **allowlist tester** — static evaluation of candidate URLs against a stated
  host allowlist, flagging userinfo, suffix/prefix, encoding and numeric-IP
  confusions a naive `contains`/`endswith` check would accept.

Every payload, response flag, marker and URL is pasted by the operator; this
module never sends a request, opens a socket, launches a process, reads a file,
touches the clock, calls a model or bundles a dataset. It returns hints and
leads, not proof: the operator confirms each finding against the real target.
Ledger rows record findings on the labeled host only when engagement scope
allows it. Sandbox mode returns a canned result.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import unquote

LIMITATIONS = (
    "Offline injection audit only: payloads, response flags, body markers, "
    "statuses and candidate URLs are supplied by the operator from "
    "already-collected evidence. This module does not send a request, open a "
    "socket, start a process, read a file, touch the clock, call a model or "
    "bundle a dataset. A marker, callback or timing delta is a lead, not proof: "
    "replay the case against the real target before reporting it. The "
    "deserialization index returns hints only and ships no gadget or payload. "
    "Body content is represented by operator flags/markers, never captured or "
    "echoed. Ledger entries are recorded on the labeled host only when it is in "
    "scope."
)

MAX_ITEMS = 200
MAX_TEXT = 4000
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_ORDER = {name: index for index, name in enumerate(VALID_SEVERITIES)}
SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 2, "INFO": 0}

# Engine error signatures are matched case-insensitively against the
# operator-supplied error excerpt only; the excerpt itself is never echoed.
TEMPLATE_ENGINES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("jinja2", ("jinja2", "undefinederror", "templatesyntaxerror")),
    ("django", ("templatedoesnotexist", "django.template")),
    ("twig", ("twig\\error", "twig_error", "twig\\compilererror")),
    ("freemarker", ("freemarker.core", "freemarker template error")),
    ("velocity", ("org.apache.velocity", "velocity exception")),
    ("smarty", ("smartycompilerexception", "smarty error")),
    ("mako", ("mako.exceptions", "mako runtime error")),
    ("thymeleaf", ("org.thymeleaf", "thymeleaf exception")),
    ("erb", ("erb::", "erb (erubis)")),
    ("handlebars", ("handlebars", "each is not a function")),
)

XML_ERROR_SIGNATURES = (
    "doctype",
    "dtd",
    "external entity",
    "entityref",
    "saxparseexception",
    "xmlreader",
    "undeclared entity",
    "system literal",
    "no protocol",
    "parameter entity",
)

# Curated sink index. Hints and sink class only — deliberately no gadget names,
# no payloads and no exploit steps.
DESER_INDEX: tuple[dict[str, Any], ...] = (
    {
        "language": "java",
        "format": "java-serialization",
        "sinks": "ObjectInputStream.readObject, XStream, Kryo, Hessian",
        "risk": "HIGH",
        "hint": "Treat untrusted bytes as native serialized data; prefer a "
        "data-only format and a strict class allowlist.",
    },
    {
        "language": "python",
        "format": "pickle",
        "sinks": "pickle.loads, dill, cloudpickle, torch.load, joblib",
        "risk": "HIGH",
        "hint": "Pickle executes on load; never unpickle untrusted input and "
        "prefer JSON or a signed, versioned envelope.",
    },
    {
        "language": "php",
        "format": "php-serialize",
        "sinks": "unserialize(), phar:// metadata, session deserialization",
        "risk": "HIGH",
        "hint": "Use json_decode for untrusted input; gate unserialize behind "
        "allowed_classes and never parse phar metadata from uploads.",
    },
    {
        "language": "dotnet",
        "format": "binaryformatter",
        "sinks": "BinaryFormatter, LosFormatter, NetDataContractSerializer",
        "risk": "HIGH",
        "hint": "BinaryFormatter is unsafe by design; migrate to "
        "System.Text.Json or DataContractSerializer with known types.",
    },
    {
        "language": "ruby",
        "format": "marshal",
        "sinks": "Marshal.load, YAML.load, Oj.load(mode: :object)",
        "risk": "HIGH",
        "hint": "Use JSON or YAML.safe_load; Marshal.load on untrusted bytes "
        "is equivalent to code execution.",
    },
    {
        "language": "node",
        "format": "node-serialize",
        "sinks": "node-serialize unserialize, funcster, cryo",
        "risk": "HIGH",
        "hint": "Avoid IIFE-serializing libraries; parse JSON and validate "
        "the shape before use.",
    },
    {
        "language": "yaml",
        "format": "yaml-unsafe",
        "sinks": "yaml.load without SafeLoader, PyYAML FullLoader",
        "risk": "MEDIUM",
        "hint": "Load with SafeLoader and reject custom tags on untrusted "
        "documents.",
    },
)

STACK_ALIASES: dict[str, tuple[str, ...]] = {
    "java": ("java", "jvm", "spring", "xstream", "kryo", "hessian"),
    "python": ("python", "django", "flask", "fastapi", "pytorch", "torch"),
    "php": ("php", "laravel", "symfony", "wordpress", "drupal"),
    "dotnet": ("dotnet", ".net", "asp.net", "c#", "csharp", "wcf"),
    "ruby": ("ruby", "rails", "sinatra"),
    "node": ("node", "nodejs", "express", "nestjs"),
    "yaml": ("yaml", "pyyaml", "ruamel"),
}

# Magic prefixes are lowercase hex. A match is an INFO lead, because the
# operator must still show that the sink actually consumed the bytes.
DESER_MAGICS: dict[str, str] = {
    "aced0005": "java-serialization",
    "8004": "binaryformatter",
    "0408": "marshal",
}

UNSAFE_FORMATS = {
    "java-serialization": "java",
    "pickle": "python",
    "php-serialize": "php",
    "binaryformatter": "dotnet",
    "marshal": "ruby",
    "node-serialize": "node",
    "yaml-unsafe": "yaml",
}

METADATA_MARKERS = (
    "ami-id",
    "instance-id",
    "security-credentials",
    "metadata-flavor",
    "computemetadata",
    "metadata.google.internal",
    "169.254.169.254",
)

DANGEROUS_SCHEMES = ("file", "gopher", "dict", "ftp", "ldap", "jar")

CWE_BY_KIND = {
    "ssti_confirmed": "CWE-1336",
    "ssti_blind": "CWE-1336",
    "ssti_engine_disclosure": "CWE-209",
    "xxe_file_disclosure": "CWE-611",
    "xxe_oob_callback": "CWE-611",
    "xxe_error_disclosure": "CWE-611",
    "xxe_doctype_accepted": "CWE-611",
    "unsafe_deserialization": "CWE-502",
    "deser_magic": "CWE-502",
    "ssrf_metadata_reachable": "CWE-918",
    "ssrf_internal_reachable": "CWE-918",
    "ssrf_redirect_followed": "CWE-918",
    "ssrf_scheme_allowed": "CWE-918",
    "allowlist_bypass": "CWE-183",
    "allowlist_wildcard": "CWE-183",
    "allowlist_missing": "CWE-183",
}

# kind -> (title, severity, category, detail, remediation, ATT&CK technique)
FINDING_META: dict[str, tuple[str, str, str, str, str, str]] = {
    "ssti_confirmed": (
        "Template injection evaluated",
        "HIGH",
        "ssti",
        "The supplied payload arithmetic/string marker was evaluated by the "
        "template engine (or produced an out-of-band callback), so user input "
        "reaches template evaluation.",
        "Render user input as data, never as template source; use a sandboxed "
        "engine and an allowlist of variables.",
        "T1190",
    ),
    "ssti_blind": (
        "Blind template injection timing lead",
        "MEDIUM",
        "ssti",
        "A payload response was at least three times (and 2s or more) slower "
        "than its baseline, a blind-injection lead that still needs a "
        "repeatable control comparison.",
        "Re-test with a sleep/arithmetic control pair; fix by keeping input "
        "out of template evaluation.",
        "T1190",
    ),
    "ssti_engine_disclosure": (
        "Template engine disclosed in an error",
        "LOW",
        "ssti",
        "The supplied error excerpt names a template engine, giving an "
        "attacker the exact syntax family to target.",
        "Return generic error pages and log engine detail server-side only.",
        "T1592",
    ),
    "xxe_file_disclosure": (
        "XML external entity file disclosure",
        "CRITICAL",
        "xxe",
        "A supplied file marker proves an external entity resolved to local "
        "content, the in-band XXE impact.",
        "Disable external entity and DTD processing in the XML parser.",
        "T1190",
    ),
    "xxe_oob_callback": (
        "Blind XXE out-of-band callback",
        "HIGH",
        "xxe",
        "The parser contacted an operator-controlled listener, proving "
        "external entity expansion even without in-band output.",
        "Disable external entity resolution and egress from the parser host.",
        "T1190",
    ),
    "xxe_error_disclosure": (
        "XML parser error exposes entity handling",
        "MEDIUM",
        "xxe",
        "The supplied parser error mentions DTD/entity handling, revealing "
        "that external entities are processed and how failures surface.",
        "Disable DTDs and return generic XML errors.",
        "T1190",
    ),
    "xxe_doctype_accepted": (
        "DOCTYPE accepted by the XML parser",
        "LOW",
        "xxe",
        "The endpoint accepted a document containing a DOCTYPE, a "
        "precondition for entity-based attacks.",
        "Reject DOCTYPE declarations unless the document format requires them.",
        "T1190",
    ),
    "unsafe_deserialization": (
        "Untrusted data reaches a native deserializer",
        "HIGH",
        "deserialization",
        "The supplied evidence says a native object format was accepted by a "
        "deserialization sink; with a gadget on the classpath this is remote "
        "code execution.",
        "Replace native serialization with a data-only format and validate "
        "the schema; never deserialize untrusted bytes.",
        "T1190",
    ),
    "deser_magic": (
        "Native serialization magic observed",
        "INFO",
        "deserialization",
        "The supplied input prefix matches a native serialization magic "
        "number, so the endpoint may accept object streams.",
        "Confirm the consumer and migrate it to a data-only format.",
        "T1190",
    ),
    "ssrf_metadata_reachable": (
        "Cloud metadata reachable through the target",
        "HIGH",
        "ssrf",
        "A supplied marker shows the target fetched cloud metadata "
        "(instance/role credentials), the SSRF-to-cloud-credential path.",
        "Block link-local/metadata ranges at the fetcher and require an "
        "egress allowlist.",
        "T1552.005",
    ),
    "ssrf_internal_reachable": (
        "Internal service reachable through the target",
        "HIGH",
        "ssrf",
        "The target reached an internal-only host/service supplied as a "
        "marker, giving a pivot into the internal network.",
        "Resolve and validate the destination against an allowlist before "
        "any server-side fetch; block private ranges.",
        "T1190",
    ),
    "ssrf_redirect_followed": (
        "Server-side fetch follows redirects",
        "MEDIUM",
        "ssrf",
        "A supplied redirect target was followed, letting an allowlisted "
        "URL bounce to an attacker-chosen destination.",
        "Disable automatic redirects or re-validate every hop.",
        "T1190",
    ),
    "ssrf_scheme_allowed": (
        "Dangerous URL scheme allowed",
        "MEDIUM",
        "ssrf",
        "The fetcher accepted a non-HTTP scheme (file/gopher/dict/...), "
        "widening SSRF impact to local files or arbitrary protocol traffic.",
        "Allow only http/https after parsing and re-serialising the URL.",
        "T1190",
    ),
    "allowlist_bypass": (
        "Host allowlist bypassable by URL confusion",
        "HIGH",
        "allowlist",
        "A candidate URL passes a naive substring/endsWith allowlist check "
        "while its canonical host is not allowlisted (userinfo, suffix, "
        "encoding or numeric-IP confusion).",
        "Parse the URL, canonicalise the host, and compare exact hostnames "
        "against the allowlist; reject userinfo and non-canonical IP forms.",
        "T1190",
    ),
    "allowlist_wildcard": (
        "Allowlist contains a wildcard host",
        "MEDIUM",
        "allowlist",
        "The stated allowlist includes `*`, which disables host restriction "
        "for the fetcher/redirect check.",
        "Replace wildcards with exact hostnames or a narrow suffix rule.",
        "T1190",
    ),
    "allowlist_missing": (
        "No host allowlist supplied",
        "INFO",
        "allowlist",
        "The tester was given candidates without an allowlist, so only the "
        "confusion analysis ran.",
        "Define an explicit host allowlist before trusting fetched URLs.",
        "T1190",
    ),
}


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return _text(value).lower() in ("1", "true", "yes", "on")


def _ms(value: Any) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _finding(kind: str, targets: list[str], *, evidence: Any = None) -> dict[str, Any]:
    title, severity, category, detail, remediation, technique = FINDING_META[kind]
    unique = sorted({_text(target, 200) for target in targets if _text(target, 200)})
    return {
        "kind": kind,
        "title": title,
        "severity": severity,
        "category": category,
        "cwe": CWE_BY_KIND.get(kind, "CWE-119"),
        "technique": technique,
        "targets": unique[:20],
        "count": len(unique),
        "detail": detail,
        "remediation": remediation,
        "evidence": evidence if isinstance(evidence, dict) else {},
    }


def _sort_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        findings,
        key=lambda item: (SEVERITY_ORDER.get(item["severity"], 99), item["kind"]),
    )


def _rows(raw: Any, label: str) -> list[dict[str, Any]]:
    if raw in (None, ""):
        return []
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"{label} must be a list of observations")
    if len(raw) > MAX_ITEMS:
        raise ValueError(f"at most {MAX_ITEMS} {label} observations are accepted")
    return [item for item in raw if isinstance(item, dict)]


def _markers(raw: Any) -> list[str]:
    if isinstance(raw, (list, tuple)):
        return [_text(item, 200).lower() for item in raw if _text(item, 200)]
    text = _text(raw, 400).lower()
    return [text] if text else []


def _engine(error: str) -> str:
    lowered = error.lower()
    for engine, signatures in TEMPLATE_ENGINES:
        if any(signature in lowered for signature in signatures):
            return engine
    return ""


def _xml_error(error: str) -> bool:
    lowered = error.lower()
    return any(signature in lowered for signature in XML_ERROR_SIGNATURES)


def audit_ssti(rows: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Check supplied SSTI observations (rendered marker, callback, timing)."""
    observations = _rows(rows, "ssti")
    confirmed: list[str] = []
    blind: list[str] = []
    disclosed: list[str] = []
    engines: set[str] = set()
    for raw in observations:
        label = (
            _text(raw.get("parameter") or raw.get("path") or raw.get("url"), 200)
            or "parameter"
        )
        evaluated = _bool(raw.get("evaluated") or raw.get("body_evaluated"))
        callback = _bool(raw.get("callback_received"))
        error = _text(raw.get("error_excerpt"))
        engine = _engine(error) or _text(raw.get("engine"), 40).lower()
        if engine:
            engines.add(engine)
            disclosed.append(label)
        if evaluated or callback:
            confirmed.append(label)
            continue
        baseline = _ms(raw.get("baseline_ms"))
        elapsed = _ms(raw.get("elapsed_ms"))
        if baseline and elapsed >= max(baseline * 3, baseline + 2000):
            blind.append(label)

    findings: list[dict[str, Any]] = []
    if confirmed:
        findings.append(_finding("ssti_confirmed", confirmed))
    if blind:
        findings.append(_finding("ssti_blind", blind))
    if disclosed:
        findings.append(
            _finding(
                "ssti_engine_disclosure",
                disclosed,
                evidence={"engines": sorted(engines)},
            )
        )
    section = {
        "observations": len(observations),
        "confirmed": sorted(set(confirmed)),
        "blind_leads": sorted(set(blind)),
        "engine_disclosure": sorted(set(disclosed)),
        "engines": sorted(engines),
    }
    return section, findings


def audit_xxe(rows: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Check supplied XXE observations (file marker, callback, error, DOCTYPE)."""
    observations = _rows(rows, "xxe")
    file_disclosure: list[str] = []
    oob: list[str] = []
    error_leak: list[str] = []
    doctype: list[str] = []
    for raw in observations:
        label = (
            _text(raw.get("endpoint") or raw.get("path") or raw.get("url"), 200)
            or "xml-endpoint"
        )
        if _bool(raw.get("file_marker") or raw.get("file_read")):
            file_disclosure.append(label)
        if _bool(raw.get("callback_received")):
            oob.append(label)
        if _xml_error(_text(raw.get("error_excerpt"))):
            error_leak.append(label)
        if _bool(raw.get("doctype_accepted")):
            doctype.append(label)

    findings: list[dict[str, Any]] = []
    if file_disclosure:
        findings.append(_finding("xxe_file_disclosure", file_disclosure))
    if oob:
        findings.append(_finding("xxe_oob_callback", oob))
    if error_leak:
        findings.append(_finding("xxe_error_disclosure", error_leak))
    if doctype:
        findings.append(_finding("xxe_doctype_accepted", doctype))
    section = {
        "observations": len(observations),
        "file_disclosure": sorted(set(file_disclosure)),
        "oob_callback": sorted(set(oob)),
        "error_disclosure": sorted(set(error_leak)),
        "doctype_accepted": sorted(set(doctype)),
    }
    return section, findings


def deser_index(stack: Any) -> list[dict[str, Any]]:
    """Map a stated stack to curated deserialization sink hints (no payloads)."""
    terms = [_text(item, 80).lower() for item in (stack or []) if _text(item, 80)]
    matched: list[dict[str, Any]] = []
    seen: set[str] = set()
    for term in terms:
        for entry in DESER_INDEX:
            if entry["format"] in seen:
                continue
            aliases = STACK_ALIASES.get(entry["language"], (entry["language"],))
            if term in aliases or term == entry["format"]:
                matched.append(
                    {
                        "language": entry["language"],
                        "format": entry["format"],
                        "sinks": entry["sinks"],
                        "risk": entry["risk"],
                        "hint": entry["hint"],
                    }
                )
                seen.add(entry["format"])
    return sorted(matched, key=lambda item: (item["language"], item["format"]))


def audit_deserialization(
    rows: Any, stack: Any = None
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Check supplied deserialization evidence and resolve stack hints."""
    observations = _rows(rows, "deserialization")
    unsafe: list[str] = []
    magic: list[str] = []
    formats: set[str] = set()
    unmatched: list[str] = []
    for raw in observations:
        label = (
            _text(raw.get("endpoint") or raw.get("parameter") or raw.get("path"), 200)
            or "input"
        )
        fmt = _text(raw.get("format"), 80).lower()
        prefix = _text(raw.get("sample_prefix") or raw.get("magic"), 80)
        prefix = prefix.lower().removeprefix("0x").replace(" ", "")
        detected = DESER_MAGICS.get(prefix[:8]) or DESER_MAGICS.get(prefix[:4])
        if fmt in UNSAFE_FORMATS:
            formats.add(fmt)
        elif fmt:
            unmatched.append(fmt)
        if detected:
            formats.add(detected)
            magic.append(label)
        if fmt in UNSAFE_FORMATS and _bool(raw.get("accepted")):
            unsafe.append(label)

    hints = deser_index(stack)
    hinted = {hint["format"] for hint in hints}
    findings: list[dict[str, Any]] = []
    if unsafe:
        findings.append(
            _finding(
                "unsafe_deserialization",
                unsafe,
                evidence={"formats": sorted(formats), "hinted_formats": sorted(hinted)},
            )
        )
    if magic:
        findings.append(
            _finding("deser_magic", magic, evidence={"detected": sorted(formats)})
        )
    section = {
        "observations": len(observations),
        "formats": sorted(formats),
        "unmatched_formats": sorted(set(unmatched)),
        "unsafe_accepted": sorted(set(unsafe)),
        "magic_observed": sorted(set(magic)),
        "index": hints,
    }
    return section, findings


def audit_ssrf(rows: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Check supplied SSRF observations (metadata/internal/redirect/scheme)."""
    observations = _rows(rows, "ssrf")
    metadata: list[str] = []
    internal: list[str] = []
    redirects: list[str] = []
    schemes: list[str] = []
    for raw in observations:
        label = _text(raw.get("url") or raw.get("endpoint"), 2000) or "fetch"
        markers = _markers(raw.get("body_markers"))
        blocked = _bool(raw.get("blocked"))
        marker_hit = any(
            token in marker for marker in markers for token in METADATA_MARKERS
        )
        if _bool(raw.get("metadata_reachable")) or marker_hit:
            metadata.append(label)
        if _bool(raw.get("internal_reachable")):
            internal.append(label)
        redirect = _text(raw.get("redirect_to") or raw.get("redirect"), 2000)
        if redirect and not blocked:
            redirects.append(label)
        scheme = _text(raw.get("scheme"), 20).lower()
        if scheme in DANGEROUS_SCHEMES and not blocked:
            schemes.append(f"{label} ({scheme})")

    findings: list[dict[str, Any]] = []
    if metadata:
        findings.append(_finding("ssrf_metadata_reachable", metadata))
    if internal:
        findings.append(_finding("ssrf_internal_reachable", internal))
    if redirects:
        findings.append(_finding("ssrf_redirect_followed", redirects))
    if schemes:
        findings.append(_finding("ssrf_scheme_allowed", schemes))
    section = {
        "observations": len(observations),
        "metadata_reachable": sorted(set(metadata)),
        "internal_reachable": sorted(set(internal)),
        "redirect_followed": sorted(set(redirects)),
        "dangerous_scheme": sorted(set(schemes)),
    }
    return section, findings


def _authority(value: str) -> str:
    text = _text(value, 2000)
    if "://" in text:
        text = text.split("://", 1)[1]
    return text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].split("\\", 1)[0]


def _octets(value: int) -> str:
    return f"{(value >> 24) & 0xFF}.{(value >> 16) & 0xFF}.{(value >> 8) & 0xFF}.{value & 0xFF}"


def _numeric_ipv4(host: str) -> str:
    """Canonicalise decimal/octal/hex IPv4 spellings; return "" if not numeric."""
    parts = host.split(".")
    if not parts or len(parts) > 4 or not all(parts):
        return ""
    values: list[int] = []
    for part in parts:
        try:
            if part.lower().startswith("0x"):
                values.append(int(part, 16))
            elif len(part) > 1 and part.startswith("0"):
                values.append(int(part, 8))
            elif part.isdigit():
                values.append(int(part, 10))
            else:
                return ""
        except ValueError:
            return ""
    if len(values) == 1:
        return _octets(values[0]) if values[0] <= 0xFFFFFFFF else ""
    if values[0] > 255:
        return ""
    if len(values) == 2:
        if values[1] > 0xFFFFFF:
            return ""
        tail = _octets(values[1]).split(".", 1)[1]
        return f"{values[0]}.{tail}"
    if len(values) == 3:
        if values[1] > 255 or values[2] > 0xFFFF:
            return ""
        return f"{values[0]}.{values[1]}.{(values[2] >> 8) & 0xFF}.{values[2] & 0xFF}"
    if any(value > 255 for value in values):
        return ""
    return ".".join(str(value) for value in values)


def canonical_host(value: str) -> str:
    """Best-effort canonical host for allowlist comparison (no DNS, no network)."""
    authority = _authority(value)
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    authority = (
        authority.replace("\u3002", ".").replace("\uff0e", ".").replace("\uff61", ".")
    )
    authority = unquote(authority)
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    if authority.startswith("["):
        host = authority.split("]", 1)[0].lstrip("[").lower()
    else:
        host = authority.split(":", 1)[0].rstrip(".").lower()
    if not host:
        return ""
    numeric = _numeric_ipv4(host)
    return numeric or host


def _confusion(candidate: str, allowed: list[str]) -> str:
    authority = _authority(candidate)
    if "@" in authority:
        return "userinfo"
    if "%" in authority:
        return "percent-encoding"
    if any(char in authority for char in ("\u3002", "\uff0e", "\uff61")):
        return "unicode-dot"
    if "\\" in candidate.split("://", 1)[-1]:
        return "backslash"
    if _numeric_ipv4(_authority(candidate).split(":", 1)[0].rstrip(".").lower()):
        return "numeric-ip"
    host = canonical_host(candidate)
    for item in allowed:
        if host != item and host.endswith("." + item):
            return "subdomain"
        if host != item and host.startswith(item):
            return "prefix"
    return "substring"


def test_allowlist(
    allowed_hosts: Any, candidates: Any
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Statically test candidate URLs against a stated host allowlist."""
    allowed = [canonical_host(item) for item in (allowed_hosts or []) if _text(item)]
    allowed = sorted({item for item in allowed if item})
    rows = _rows(candidates, "allowlist")
    wildcard = any(item == "*" for item in allowed)
    results: list[dict[str, Any]] = []
    bypassed: list[str] = []
    for raw in rows:
        candidate = _text(raw.get("url") or raw.get("candidate"), 2000)
        if not candidate:
            continue
        host = canonical_host(candidate)
        naive = any(item in candidate.lower() for item in allowed)
        is_allowed = bool(host) and not wildcard and host in allowed
        bypass = naive and not is_allowed and not wildcard
        if bypass:
            bypassed.append(candidate)
        results.append(
            {
                "candidate": candidate,
                "host": host,
                "naive_pass": naive,
                "allowed": is_allowed,
                "bypass": bypass,
                "reason": _confusion(candidate, allowed) if bypass else "",
            }
        )

    findings: list[dict[str, Any]] = []
    if bypassed:
        findings.append(_finding("allowlist_bypass", bypassed))
    if wildcard:
        findings.append(_finding("allowlist_wildcard", allowed))
    if rows and not allowed:
        findings.append(
            _finding(
                "allowlist_missing",
                [row["candidate"] for row in results],
            )
        )
    section = {
        "observations": len(results),
        "allowed_hosts": allowed,
        "wildcard": wildcard,
        "bypassed": sorted(set(bypassed)),
        "results": results,
    }
    return section, findings


def _risk(findings: list[dict[str, Any]]) -> tuple[int, str]:
    score = min(100, sum(SEVERITY_WEIGHT.get(item["severity"], 0) for item in findings))
    level = (
        "critical"
        if score >= 60
        else "high" if score >= 35 else "medium" if score >= 15 else "low"
    )
    return score, level


def analyze(
    ssti: Any = None,
    xxe: Any = None,
    deserialization: Any = None,
    ssrf: Any = None,
    allowlist: Any = None,
    stack: Any = None,
    url: str = "",
) -> dict[str, Any]:
    """Audit supplied injection observations offline."""
    if not any((ssti, xxe, deserialization, ssrf, allowlist)):
        raise ValueError(
            "at least one ssti, xxe, deserialization, ssrf or allowlist section "
            "is required"
        )
    ssti_section, ssti_findings = audit_ssti(ssti)
    xxe_section, xxe_findings = audit_xxe(xxe)
    deser_section, deser_findings = audit_deserialization(deserialization, stack)
    ssrf_section, ssrf_findings = audit_ssrf(ssrf)
    allow = allowlist if isinstance(allowlist, dict) else {}
    allow_section, allow_findings = test_allowlist(
        allow.get("allowed_hosts"), allow.get("candidates")
    )
    findings = _sort_findings(
        ssti_findings + xxe_findings + deser_findings + ssrf_findings + allow_findings
    )
    counts = dict.fromkeys(VALID_SEVERITIES, 0)
    for finding in findings:
        counts[finding["severity"]] += 1
    score, risk = _risk(findings)
    return {
        "url": _text(url, 2000),
        "ssti": ssti_section,
        "xxe": xxe_section,
        "deserialization": deser_section,
        "ssrf": ssrf_section,
        "allowlist": allow_section,
        "findings": findings,
        "summary": {
            "findings": len(findings),
            "by_severity": counts,
            "risk_score": score,
            "risk": risk,
        },
        "risk_score": score,
        "risk": risk,
        "read_only": True,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger web-injection findings on the labeled host (caller scopes)."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in result.get("findings") or []:
        kind = _text(finding.get("kind"), 60) or "web-inject-audit"
        name = f"web-inject-audit: {kind}"[:200]
        if name in seen:
            continue
        seen.add(name)
        severity = finding.get("severity")
        targets = [str(target) for target in finding.get("targets") or []]
        detail = _text(finding.get("detail"), 320)
        if targets:
            detail = f"{detail} Affected: {', '.join(targets[:5])}"
        rows.append(
            {
                "host": _text(host, 100) or "127.0.0.1",
                "name": name,
                "severity": severity if severity in VALID_SEVERITIES else "MEDIUM",
                "cwe": _text(finding.get("cwe"), 20)
                or CWE_BY_KIND.get(kind, "CWE-119"),
                "module": "web-inject-audit",
                "reference": "https://attack.mitre.org/techniques/"
                + _text(finding.get("technique"), 40),
                "detail": detail[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned injection result for sandbox mode/CI."""
    result = analyze(
        url="https://lab.example/search",
        ssti=[
            {
                "parameter": "q",
                "payload": "{{7*7}}",
                "evaluated": True,
            },
            {
                "parameter": "name",
                "payload": "${7*7}",
                "error_excerpt": "freemarker.core.InvalidReferenceException",
            },
        ],
        xxe=[
            {
                "endpoint": "/api/import",
                "file_marker": True,
                "doctype_accepted": True,
            },
            {
                "endpoint": "/api/preview",
                "callback_received": True,
            },
        ],
        deserialization=[
            {
                "endpoint": "/api/session",
                "format": "java-serialization",
                "sample_prefix": "aced0005",
                "accepted": True,
            }
        ],
        ssrf=[
            {
                "url": "https://lab.example/fetch?url=",
                "body_markers": ["ami-id", "security-credentials"],
            },
            {
                "url": "https://lab.example/proxy?url=",
                "scheme": "gopher",
            },
        ],
        allowlist={
            "allowed_hosts": ["api.lab.example"],
            "candidates": [
                {"url": "https://api.lab.example.evil.test/x"},
                {"url": "https://api.lab.example@evil.test/x"},
                {"url": "https://api.lab.example/ok"},
            ],
        },
        stack=["java", "spring"],
    )
    result["sandbox"] = True
    return result
