"""DNS mail-record hygiene (Next up).

Offline, read-only audit over the SPF, DKIM, DMARC and CAA records an operator
supplies — for example TXT rows copied out of a zone file, a DNS console or a
previous ``dig`` capture. Nothing here resolves a name, queries a resolver,
opens a socket or writes a file.

What it answers:

* **SPF** — missing, duplicated or permissive sender policy. ``+all`` (or a
  bare ``all``) authorises the whole internet and is CRITICAL; a missing
  mechanism, ``?all`` or ``~all`` is weaker and graded accordingly; more than
  ten DNS-querying mechanisms risks a ``permerror``; ``ptr`` is obsolete; a
  ``redirect=`` next to an ``all`` is ignored.
* **DKIM** — a missing selector set, a revoked key (empty ``p=``), an RSA key
  that decodes to under 1024 bits, a missing ``v=DKIM1`` tag and a selector
  left in testing mode (``t=y``).
* **DMARC** — missing or duplicated policy, ``p=none`` (monitor only), a
  missing/invalid policy tag, a weaker subdomain policy, ``pct`` below 100 and
  no aggregate-report address.
* **CAA** — a missing record set (any CA may issue), or a set with no
  ``issue``/``issuewild`` property.

Record *values* are never echoed into verdicts, findings or ledger rows: a
finding names the domain, the check and the selector (for DKIM), plus counts.
DKIM public-key material, SPF includes, DMARC report addresses and CAA values
stay out of the output. The audit is deterministic: it reads only the supplied
structure and never the wall clock. Sandbox mode returns a canned result
without parsing the request.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any

LIMITATIONS = (
    "Offline record audit only: verdicts reflect the SPF/DKIM/DMARC/CAA records "
    "the operator supplied. No resolver is queried, so a missing record may have "
    "been added since the capture and a stale record may no longer be live. "
    "SPF flattening, macro expansion and full RFC 7208 evaluation are not "
    "modelled, DKIM signatures are not verified (only key shape is checked) and "
    "DMARC alignment is inferred from the domain alone. Treat findings as review "
    "leads and confirm with a resolver before changing policy."
)

MAX_DOMAINS = 200
MAX_RECORDS = 50
MAX_RECORD_CHARS = 4096
SPF_MAX_LOOKUPS = 10

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_SEVERITY_ORDER = {name: rank for rank, name in enumerate(SEVERITIES)}
_SEVERITY_RANK = {name: len(SEVERITIES) - rank for rank, name in enumerate(SEVERITIES)}
_SEVERITY_PENALTY = {"CRITICAL": 30, "HIGH": 15, "MEDIUM": 8, "LOW": 3}

_DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$")
_SPF_LOOKUP_PREFIXES = ("include:", "exists:", "redirect=")
_DMARC_POLICY_ORDER = {"none": 0, "quarantine": 1, "reject": 2}

RECOMMENDATIONS = (
    "Publish exactly one SPF record ending in -all; use ~all only while "
    "migrating, and keep DNS-querying mechanisms at ten or fewer.",
    "Sign outbound mail with DKIM and publish a 2048-bit RSA key (or Ed25519); "
    "remove revoked selectors instead of leaving an empty p= tag.",
    "Publish one DMARC record with p=reject (or quarantine during rollout), "
    "pct=100, a subdomain policy at least as strict as the parent and a rua "
    "reporting address.",
    "Publish CAA records naming the CAs you actually use; an empty CAA set lets "
    "any certificate authority issue for the domain.",
)


def _text(value: Any, field: str, limit: int = MAX_RECORD_CHARS) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string")
    text = value.strip()
    if len(text) > limit:
        raise ValueError(f"{field} exceeds {limit} characters")
    return text


def _record_list(value: Any, field: str) -> list[str]:
    """Accept a list of record strings (or one newline-joined string)."""
    if value is None:
        return []
    if isinstance(value, str):
        items: list[Any] = [line for line in value.splitlines() if line.strip()]
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        raise ValueError(f"{field} must be a list of strings")
    if len(items) > MAX_RECORDS:
        raise ValueError(f"{field} exceeds {MAX_RECORDS} records")
    records = [_text(item, field) for item in items]
    return [record for record in records if record]


def _normalize_domain(value: Any) -> str:
    domain = _text(value, "domain", 253).lower().rstrip(".")
    if not domain or not _DOMAIN_RE.match(domain):
        raise ValueError(f"invalid domain: {value!r}")
    return domain


def _normalize_dkim(value: Any) -> list[dict[str, str]]:
    if value is None:
        return []
    if isinstance(value, dict):
        rows: list[Any] = [
            {"selector": selector, "record": record}
            for selector, record in value.items()
        ]
    elif isinstance(value, (list, tuple)):
        rows = list(value)
    else:
        raise ValueError("dkim must be a list of {selector, record} rows")
    if len(rows) > MAX_RECORDS:
        raise ValueError(f"dkim exceeds {MAX_RECORDS} records")
    records: list[dict[str, str]] = []
    for row in rows:
        if isinstance(row, str):
            records.append({"selector": "", "record": _text(row, "dkim record")})
            continue
        if not isinstance(row, dict):
            raise ValueError("dkim rows must be objects or strings")
        selector = _text(row.get("selector") or "", "dkim selector", 128).lower()
        if selector and not _DOMAIN_RE.match(selector.replace("_", "-")):
            raise ValueError(f"invalid dkim selector: {selector!r}")
        record = _text(row.get("record") or row.get("value") or "", "dkim record")
        records.append({"selector": selector, "record": record})
    return records


def normalize_domains(domains: Any) -> list[dict[str, Any]]:
    """Validate the operator-supplied record structure (raises ValueError)."""
    if not isinstance(domains, (list, tuple)):
        raise ValueError("domains must be a list")
    if not domains:
        raise ValueError("domains required")
    if len(domains) > MAX_DOMAINS:
        raise ValueError(f"domains exceeds {MAX_DOMAINS} entries")
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in domains:
        if not isinstance(item, dict):
            raise ValueError("each domain entry must be an object")
        domain = _normalize_domain(item.get("domain"))
        if domain in seen:
            continue  # first entry for a domain wins; duplicates add nothing
        seen.add(domain)
        normalized.append(
            {
                "domain": domain,
                "txt": _record_list(item.get("txt"), "txt"),
                "dmarc": _record_list(item.get("dmarc"), "dmarc"),
                "dkim": _normalize_dkim(item.get("dkim")),
                "caa": _record_list(item.get("caa"), "caa"),
            }
        )
    return normalized


def _finding(
    domain: str, check: str, category: str, severity: str, cwe: str, detail: str
) -> dict[str, Any]:
    return {
        "domain": domain,
        "check": check,
        "category": category,
        "severity": severity,
        "cwe": cwe,
        "detail": detail,
    }


def _spf_records(records: list[str]) -> list[str]:
    return [row for row in records if row.strip().lower().startswith("v=spf1")]


def _spf_findings(domain: str, records: list[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    spf = _spf_records(records)
    if not spf:
        findings.append(
            _finding(
                domain,
                "spf_missing",
                "spf",
                "HIGH",
                "CWE-290",
                "No SPF record: receiving servers cannot tell authorised senders "
                "from forged ones.",
            )
        )
        return findings
    if len(spf) > 1:
        findings.append(
            _finding(
                domain,
                "spf_multiple",
                "spf",
                "HIGH",
                "CWE-290",
                f"{len(spf)} SPF records: RFC 7208 requires exactly one, so "
                "receivers treat the policy as a permanent error.",
            )
        )
    tokens = spf[0].split()[1:]
    lowered = [token.lower() for token in tokens]
    all_tokens = {"all", "+all", "-all", "~all", "?all"}
    has_all = any(token in all_tokens for token in lowered)
    if any(token in ("all", "+all") for token in lowered):
        findings.append(
            _finding(
                domain,
                "spf_allow_all",
                "spf",
                "CRITICAL",
                "CWE-290",
                "+all authorises every host on the internet to send as this domain.",
            )
        )
    elif "?all" in lowered:
        findings.append(
            _finding(
                domain,
                "spf_neutral_all",
                "spf",
                "MEDIUM",
                "CWE-290",
                "?all asserts nothing, so forged mail receives no SPF penalty.",
            )
        )
    elif "~all" in lowered:
        findings.append(
            _finding(
                domain,
                "spf_softfail",
                "spf",
                "LOW",
                "CWE-290",
                "~all marks forged senders as a soft fail; -all is the strict "
                "policy.",
            )
        )
    elif not has_all and not any(tok.startswith("redirect=") for tok in lowered):
        findings.append(
            _finding(
                domain,
                "spf_no_all",
                "spf",
                "MEDIUM",
                "CWE-290",
                "No all mechanism: SPF defaults to neutral when nothing matches.",
            )
        )
    redirect = [tok for tok in lowered if tok.startswith("redirect=")]
    if redirect and has_all:
        findings.append(
            _finding(
                domain,
                "spf_redirect_ignored",
                "spf",
                "MEDIUM",
                "CWE-290",
                "redirect= is ignored when an all mechanism is also present.",
            )
        )
    if "ptr" in lowered or any(tok.startswith("ptr:") for tok in lowered):
        findings.append(
            _finding(
                domain,
                "spf_ptr_deprecated",
                "spf",
                "LOW",
                "CWE-290",
                "The ptr mechanism is deprecated, slow and unreliable.",
            )
        )
    lookups = sum(
        1
        for tok in lowered
        if tok in ("a", "mx", "ptr") or tok.startswith(_SPF_LOOKUP_PREFIXES)
    )
    if lookups > SPF_MAX_LOOKUPS:
        findings.append(
            _finding(
                domain,
                "spf_lookup_limit",
                "spf",
                "MEDIUM",
                "CWE-290",
                f"{lookups} DNS-querying mechanisms: RFC 7208 caps evaluation at "
                f"{SPF_MAX_LOOKUPS}, so receivers return permerror.",
            )
        )
    return findings


def _dmarc_tags(record: str) -> list[tuple[str, str]]:
    tags: list[tuple[str, str]] = []
    for chunk in record.split(";"):
        if "=" not in chunk:
            continue
        key, _, value = chunk.partition("=")
        key = key.strip().lower()
        if key:
            tags.append((key, value.strip()))
    return tags


def _dmarc_records(records: list[str]) -> list[str]:
    """Rows that carry a v=DMARC1 tag, wherever the tag appears."""
    found: list[str] = []
    for row in records:
        tags = _dmarc_tags(row)
        if any(key == "v" and value.upper() == "DMARC1" for key, value in tags):
            found.append(row)
    return found


def _dmarc_findings(domain: str, records: list[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    dmarc = _dmarc_records(records)
    if not dmarc:
        findings.append(
            _finding(
                domain,
                "dmarc_missing",
                "dmarc",
                "HIGH",
                "CWE-290",
                "No DMARC record: receivers have no policy for failed "
                "authentication and no reporting signal.",
            )
        )
        return findings
    if len(dmarc) > 1:
        findings.append(
            _finding(
                domain,
                "dmarc_multiple",
                "dmarc",
                "HIGH",
                "CWE-290",
                f"{len(dmarc)} DMARC records: exactly one policy is valid.",
            )
        )
    tags = _dmarc_tags(dmarc[0])
    if not tags or tags[0][0] != "v":
        findings.append(
            _finding(
                domain,
                "dmarc_version_not_first",
                "dmarc",
                "MEDIUM",
                "CWE-290",
                "v=DMARC1 must be the first tag or the record is ignored.",
            )
        )
    values = dict(tags)
    policy = values.get("p", "").lower()
    if not policy:
        findings.append(
            _finding(
                domain,
                "dmarc_policy_missing",
                "dmarc",
                "HIGH",
                "CWE-290",
                "No p= policy tag: the record cannot enforce anything.",
            )
        )
    elif policy == "none":
        findings.append(
            _finding(
                domain,
                "dmarc_policy_none",
                "dmarc",
                "MEDIUM",
                "CWE-290",
                "p=none only monitors; failed mail is still delivered.",
            )
        )
    elif policy == "quarantine":
        findings.append(
            _finding(
                domain,
                "dmarc_policy_quarantine",
                "dmarc",
                "LOW",
                "CWE-290",
                "p=quarantine sends failed mail to spam; p=reject is stronger.",
            )
        )
    subdomain = values.get("sp", "").lower()
    if (
        subdomain in _DMARC_POLICY_ORDER
        and policy in _DMARC_POLICY_ORDER
        and _DMARC_POLICY_ORDER[subdomain] < _DMARC_POLICY_ORDER[policy]
    ):
        findings.append(
            _finding(
                domain,
                "dmarc_subdomain_weaker",
                "dmarc",
                "MEDIUM",
                "CWE-290",
                f"sp={subdomain} is weaker than p={policy}, so subdomains are "
                "easier to spoof.",
            )
        )
    pct = values.get("pct", "")
    if pct:
        try:
            percent = int(pct)
        except ValueError:
            findings.append(
                _finding(
                    domain,
                    "dmarc_pct_invalid",
                    "dmarc",
                    "MEDIUM",
                    "CWE-290",
                    "pct is not an integer, so the policy percentage is invalid.",
                )
            )
        else:
            if percent < 100:
                findings.append(
                    _finding(
                        domain,
                        "dmarc_partial_pct",
                        "dmarc",
                        "LOW",
                        "CWE-290",
                        f"pct={percent}: only that share of failed mail is "
                        "subject to the policy.",
                    )
                )
    if not values.get("rua"):
        findings.append(
            _finding(
                domain,
                "dmarc_no_reporting",
                "dmarc",
                "LOW",
                "CWE-290",
                "No rua= address: aggregate reports (the rollout feedback loop) "
                "are not requested.",
            )
        )
    return findings


def _dkim_tags(record: str) -> tuple[dict[str, str], bool]:
    """Return (tags, version_tag_present)."""
    tags: dict[str, str] = {}
    version_present = False
    for chunk in record.split(";"):
        if "=" not in chunk:
            continue
        key, _, value = chunk.partition("=")
        key = key.strip().lower()
        if key == "v":
            version_present = True
        if key:
            tags[key] = value.strip()
    return tags, version_present


def _rsa_bits(encoded: str) -> int | None:
    """Approximate RSA key size from a base64 SPKI value (None if unreadable)."""
    compact = "".join(encoded.split())
    if not compact:
        return None
    padded = compact + "=" * (-len(compact) % 4)
    try:
        raw = base64.b64decode(padded, validate=False)
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None
    return len(raw) * 8


def _dkim_findings(domain: str, records: list[dict[str, str]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not records:
        findings.append(
            _finding(
                domain,
                "dkim_missing",
                "dkim",
                "MEDIUM",
                "CWE-345",
                "No DKIM selector supplied: nothing shows outbound mail is "
                "cryptographically signed.",
            )
        )
        return findings
    for row in records:
        selector = row.get("selector") or "(no selector)"
        record = row.get("record") or ""
        tags, version_present = _dkim_tags(record)
        if not version_present:
            findings.append(
                _finding(
                    domain,
                    "dkim_version_missing",
                    "dkim",
                    "LOW",
                    "CWE-345",
                    f"Selector {selector} has no v=DKIM1 tag.",
                )
            )
        key_type = (tags.get("k") or "rsa").lower()
        public_key = tags.get("p")
        if public_key is None or not public_key.strip():
            findings.append(
                _finding(
                    domain,
                    "dkim_revoked_key",
                    "dkim",
                    "HIGH",
                    "CWE-345",
                    f"Selector {selector} publishes an empty p= tag, which "
                    "revokes the key.",
                )
            )
        elif key_type == "rsa":
            bits = _rsa_bits(public_key)
            if bits is None:
                findings.append(
                    _finding(
                        domain,
                        "dkim_invalid_key",
                        "dkim",
                        "HIGH",
                        "CWE-345",
                        f"Selector {selector} p= is not decodable base64.",
                    )
                )
            elif bits < 1024:
                findings.append(
                    _finding(
                        domain,
                        "dkim_weak_key",
                        "dkim",
                        "HIGH",
                        "CWE-345",
                        f"Selector {selector} RSA key is under 1024 bits.",
                    )
                )
        if (tags.get("t") or "").lower() == "y":
            findings.append(
                _finding(
                    domain,
                    "dkim_testing_mode",
                    "dkim",
                    "LOW",
                    "CWE-345",
                    f"Selector {selector} is in testing mode (t=y).",
                )
            )
    return findings


_CAA_RE = re.compile(r'^\s*\d+\s+(?P<tag>[A-Za-z0-9]+)\s+"?(?P<value>[^"]*)"?\s*$')


def _caa_tags(record: str) -> list[tuple[str, str]]:
    tags: list[tuple[str, str]] = []
    for line in record.splitlines():
        match = _CAA_RE.match(line)
        if match:
            tags.append((match.group("tag").lower(), match.group("value").strip()))
    return tags


def _caa_findings(domain: str, records: list[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not records:
        findings.append(
            _finding(
                domain,
                "caa_missing",
                "caa",
                "LOW",
                "CWE-295",
                "No CAA record: any certificate authority may issue for the domain.",
            )
        )
        return findings
    tags = [tag for row in records for tag in _caa_tags(row)]
    keys = {key for key, _ in tags}
    if not keys & {"issue", "issuewild"}:
        findings.append(
            _finding(
                domain,
                "caa_no_issue",
                "caa",
                "MEDIUM",
                "CWE-295",
                "CAA set has no issue/issuewild property, so issuance is not "
                "restricted to named authorities.",
            )
        )
    empty_issue = any(key == "issue" and not value for key, value in tags)
    if empty_issue:
        findings.append(
            _finding(
                domain,
                "caa_empty_issue",
                "caa",
                "MEDIUM",
                "CWE-295",
                'An empty issue property is not an ";" forbiddance; it is an '
                "invalid CAA row.",
            )
        )
    return findings


def _severity_max(findings: list[dict[str, Any]]) -> str | None:
    if not findings:
        return None
    return min((f["severity"] for f in findings), key=lambda s: _SEVERITY_ORDER[s])


def _score(findings: list[dict[str, Any]]) -> int:
    penalty = sum(_SEVERITY_PENALTY.get(f["severity"], 3) for f in findings)
    return max(0, 100 - penalty)


def analyze(domains: Any) -> dict[str, Any]:
    """Audit supplied mail records; deterministic and offline."""
    normalized = normalize_domains(domains)
    summaries: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for entry in normalized:
        domain = entry["domain"]
        domain_findings = (
            _spf_findings(domain, entry["txt"])
            + _dmarc_findings(domain, entry["dmarc"])
            + _dkim_findings(domain, entry["dkim"])
            + _caa_findings(domain, entry["caa"])
        )
        findings.extend(domain_findings)
        spf = _spf_records(entry["txt"])
        spf_all = ""
        if spf:
            lowered = [tok.lower() for tok in spf[0].split()[1:]]
            spf_all = next(
                (
                    tok
                    for tok in lowered
                    if tok in ("all", "+all", "-all", "~all", "?all")
                ),
                "",
            ) or ("redirect" if any(t.startswith("redirect=") for t in lowered) else "")
        dmarc = _dmarc_records(entry["dmarc"])
        summaries.append(
            {
                "domain": domain,
                "spf_records": len(spf),
                "spf_all": spf_all,
                "dmarc_records": len(dmarc),
                "dmarc_policy": (
                    dict(_dmarc_tags(dmarc[0])).get("p", "").lower() if dmarc else ""
                ),
                "dkim_records": len(entry["dkim"]),
                "dkim_selectors": sorted(
                    {row["selector"] or "(none)" for row in entry["dkim"]}
                ),
                "caa_records": len(entry["caa"]),
                "finding_count": len(domain_findings),
                "max_severity": _severity_max(domain_findings),
            }
        )
    findings.sort(
        key=lambda f: (_SEVERITY_ORDER[f["severity"]], f["domain"], f["check"])
    )
    by_severity = dict.fromkeys(SEVERITIES, 0)
    for finding in findings:
        by_severity[finding["severity"]] += 1
    return {
        "domains": summaries,
        "domain_count": len(summaries),
        "findings": findings,
        "finding_count": len(findings),
        "by_severity": by_severity,
        "score": _score(findings),
        "recommendations": list(RECOMMENDATIONS),
        "read_only": True,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Map findings to engagement vuln rows (deterministic, deduped)."""
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for finding in result.get("findings") or []:
        domain = str(finding.get("domain") or "unknown")
        check = str(finding.get("check") or "finding")
        marker = (domain, check)
        if marker in seen:
            continue
        seen.add(marker)
        severity = str(finding.get("severity") or "LOW").upper()
        if severity not in _SEVERITY_RANK:
            severity = "LOW"
        rows.append(
            {
                "host": host,
                "name": f"DNS {check} on {domain}"[:220],
                "severity": severity,
                "module": "dns-mail",
                "reference": domain,
                "cwe": str(finding.get("cwe") or "CWE-290"),
                "detail": str(finding.get("detail") or "")[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Canned mail-hygiene result for sandbox mode."""
    result = analyze(
        domains=[
            {
                "domain": "good.example.test",
                "txt": ["v=spf1 include:_spf.example.test -all"],
                "dmarc": [
                    "v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc@example.test"
                ],
                "dkim": [
                    {
                        "selector": "mail",
                        "record": "v=DKIM1; k=rsa; p=" + ("A" * 392),
                    }
                ],
                "caa": ['0 issue "letsencrypt.org"'],
            },
            {
                "domain": "bad.example.test",
                "txt": ["v=spf1 +all"],
                "dmarc": [],
                "dkim": [{"selector": "old", "record": "v=DKIM1; k=rsa; p="}],
                "caa": [],
            },
        ]
    )
    result["sandbox"] = True
    return result
