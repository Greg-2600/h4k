"""Offline SNMP community and walk hygiene audit (Backlog #33).

Operators paste observations they already collected — a community string, the
access mode, and numeric MIB rows — and this module scores the
misconfigurations. It does not open a socket, run ``snmpwalk``, guess
communities, or send a SET.

Factory community names are reported because those names *are* the finding.
Any other community, SNMPv3 username, or varbind value is dropped before a
result, finding, or ledger row is built. Sandbox mode returns a canned result.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

logger = logging.getLogger("h4k.snmp_audit")

LIMITATIONS = (
    "Offline SNMP hygiene audit only: communities, access mode and numeric "
    "MIB rows are supplied by the operator. No UDP packet is sent, no "
    "snmpwalk or similar tool is run, and no community is guessed. Factory "
    "community names are reported because the name is the misconfiguration; "
    "every other community, SNMPv3 username and varbind value is discarded "
    "and never echoed, hashed or ledgered. Named MIB labels (IF-MIB::) are "
    "skipped — paste numeric OIDs. The line form is space-separated; use "
    "JSON when a field contains spaces. Findings are review leads for an "
    "agent you already queried, not a sweep of a network."
)

MAX_TEXT = 200_000
MAX_OBSERVATIONS = 50
MAX_VARBINDS = 2_000
MAX_ISSUES = 30
MAX_FIELD = 128

# Vendor-documented factory SNMP community strings. Compared only with a
# value the operator already pasted; never transmitted.
FACTORY_COMMUNITIES = frozenset(
    {
        "public",
        "private",
        "manager",
        "admin",
        "cisco",
        "community",
        "snmp",
        "default",
        "monitor",
        "read",
        "write",
    }
)

_VERSIONS = {
    "1": "1",
    "v1": "1",
    "snmpv1": "1",
    "2": "2c",
    "v2": "2c",
    "2c": "2c",
    "v2c": "2c",
    "snmpv2": "2c",
    "snmpv2c": "2c",
    "3": "3",
    "v3": "3",
    "snmpv3": "3",
}
_ACCESS = {
    "ro": "read-only",
    "read": "read-only",
    "readonly": "read-only",
    "read-only": "read-only",
    "r": "read-only",
    "rw": "read-write",
    "readwrite": "read-write",
    "read-write": "read-write",
    "write": "read-write",
    "w": "read-write",
    "notify": "notify",
    "trap": "notify",
    "none": "none",
}
_LEVELS = {
    "noauthnopriv": "noAuthNoPriv",
    "noauth": "noAuthNoPriv",
    "none": "noAuthNoPriv",
    "authnopriv": "authNoPriv",
    "auth": "authNoPriv",
    "authpriv": "authPriv",
    "priv": "authPriv",
}
_CLEARTEXT = frozenset({"1", "2c"})
_SEVERITY_PENALTY = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
_WRITE_ACCESS = frozenset({"rw", "read-write", "readwrite", "write", "w"})

# Longest-prefix match. Values are (class, severity, plain label).
_MIB: tuple[tuple[str, str, str, str], ...] = (
    ("1.3.6.1.6.3.18", "community-table", "HIGH", "SNMP community table"),
    ("1.3.6.1.6.3.15.1.2", "usm-user", "HIGH", "SNMPv3 user table"),
    ("1.3.6.1.6.3.16", "vacm", "HIGH", "SNMP access-control table"),
    ("1.3.6.1.2.1.25.4", "process-table", "MEDIUM", "process table"),
    ("1.3.6.1.2.1.4.21", "routing-table", "MEDIUM", "IP routing table"),
    ("1.3.6.1.2.1.4.24", "routing-table", "MEDIUM", "IP forwarding table"),
    ("1.3.6.1.2.1.6.13", "tcp-connections", "MEDIUM", "TCP connection table"),
    ("1.3.6.1.2.1.6.20", "tcp-listeners", "LOW", "TCP listener table"),
    ("1.3.6.1.2.1.25.2", "storage", "LOW", "storage table"),
    ("1.3.6.1.2.1.1.1", "sys-descr", "LOW", "system description"),
    ("1.3.6.1.2.1.1.4", "sys-contact", "LOW", "system contact"),
    ("1.3.6.1.2.1.1.5", "sys-name", "LOW", "system name"),
    ("1.3.6.1.2.1.1.6", "sys-location", "LOW", "system location"),
    ("1.3.6.1.2.1.2", "interfaces", "LOW", "interface table"),
)

_CWE = {
    "default-community": "CWE-1392",
    "writable-community": "CWE-732",
    "cleartext-snmp": "CWE-319",
    "snmpv3-no-auth": "CWE-306",
    "snmpv3-no-priv": "CWE-311",
    "custom-community": "CWE-522",
    "writable-oid": "CWE-732",
}

RECOMMENDATIONS = (
    "Disable SNMPv1 and SNMPv2c. Those versions send the community in the clear.",
    "Remove factory communities (public, private, and the other well-known "
    "defaults) and do not reuse them.",
    "Prefer SNMPv3 authPriv with a unique user. noAuthNoPriv is unauthenticated.",
    "Remove write access. An SNMP SET changes device configuration.",
    "Restrict UDP/161 to the management network.",
    "Do not leave process, routing, user, or access-control tables readable.",
)

_OID_RE = re.compile(r"^\.?(?P<oid>(?:\d+\.){4,40}\d+)$")
_OID_FLAG_RE = re.compile(
    r"^\.?(?P<oid>(?:\d+\.){4,40}\d+)\s+(?P<flag>writable|w)$",
    re.IGNORECASE,
)
_WALK_RE = re.compile(r"^\.?(?P<oid>(?:\d+\.){4,40}\d+)\s*=\s*(?P<rest>.*)$")
_NAMED_RE = re.compile(r"^[A-Za-z][\w-]*::")


def is_blank(raw: Any) -> bool:
    """True when the operator sent nothing to audit."""
    if raw is None:
        return True
    if isinstance(raw, str):
        return not raw.strip()
    if isinstance(raw, (list, dict)):
        return len(raw) == 0
    return False


def _text(value: Any, limit: int = MAX_FIELD) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _canon(table: dict[str, str], value: Any) -> tuple[str, str | None]:
    text = _text(value, 32).casefold().replace(" ", "").replace("_", "")
    if not text:
        return "", None
    mapped = table.get(text)
    if mapped is None:
        return "", "not recognized"
    return mapped, None


def _classify_community(value: Any) -> tuple[str, str | None, str | None]:
    """Return (class, factory name or None, issue or None).

    The raw community is never returned. Factory names are the curated
    identifiers above; everything else is ``custom`` with no residue.
    """
    if value is None:
        return "absent", None, None
    if not isinstance(value, str):
        return "absent", None, "community must be a string"
    cleaned = value.strip()
    if not cleaned:
        return "absent", None, None
    key = cleaned.casefold()[:MAX_FIELD]
    if key in FACTORY_COMMUNITIES:
        return "factory", key, None
    return "custom", None, None


def _match_mib(oid: str) -> tuple[str, str, str] | None:
    best: tuple[str, str, str] | None = None
    best_len = -1
    for prefix, kind, severity, label in _MIB:
        matched = oid == prefix or oid.startswith(prefix + ".")
        if matched and len(prefix) > best_len:
            best = (kind, severity, label)
            best_len = len(prefix)
    return best


def _one_varbind(item: Any) -> dict[str, Any] | None:
    had_value = False
    writable = False
    oid_raw = ""
    if isinstance(item, str):
        oid_raw = item.strip()
    elif isinstance(item, dict):
        oid_raw = _text(item.get("oid") or item.get("name") or "", 160)
        if oid_raw.startswith("."):
            oid_raw = oid_raw[1:]
        access = _text(item.get("access"), 32).casefold()
        writable = bool(item.get("writable")) or access in _WRITE_ACCESS
        had_value = bool(item.get("had_value")) or "value" in item or "val" in item
    else:
        return None
    oid_raw = oid_raw[1:] if oid_raw.startswith(".") else oid_raw
    if not _OID_RE.match(oid_raw):
        return None
    return {"oid": oid_raw, "writable": writable, "had_value": had_value}


def _dedupe_varbinds(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for row in rows:
        current = merged.get(row["oid"])
        if current is None:
            merged[row["oid"]] = dict(row)
            continue
        current["writable"] = bool(current["writable"] or row["writable"])
        current["had_value"] = bool(current["had_value"] or row["had_value"])
    return [merged[oid] for oid in sorted(merged)]


def _header_pairs(line: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for token in line.split():
        if "=" not in token:
            continue
        key, value = token.split("=", 1)
        key = key.strip().casefold()
        if key in {"version", "ver", "access", "community", "comm", "level", "user"}:
            found[key] = value.strip().strip("\"'")
    return found


def _parse_block(block: str) -> dict[str, Any] | None:
    obs: dict[str, Any] = {"varbinds": [], "issues": []}
    saw = False
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        saw = True
        flagged = _OID_FLAG_RE.match(line)
        if flagged:
            obs["varbinds"].append(
                {
                    "oid": flagged.group("oid").lstrip("."),
                    "writable": True,
                    "had_value": False,
                }
            )
            continue
        walked = _WALK_RE.match(line)
        if walked:
            obs["varbinds"].append(
                {
                    "oid": walked.group("oid").lstrip("."),
                    "writable": False,
                    "had_value": bool(walked.group("rest").strip()),
                }
            )
            continue
        bare = _OID_RE.match(line)
        if bare:
            obs["varbinds"].append(
                {
                    "oid": bare.group("oid").lstrip("."),
                    "writable": False,
                    "had_value": False,
                }
            )
            continue
        if _NAMED_RE.match(line):
            obs["issues"].append("skipped a named OID; paste numeric OIDs")
            continue
        if "=" in line and not line[0].isdigit():
            obs.update(_header_pairs(line))
            continue
        obs["issues"].append("skipped an unrecognized line")
    if not saw:
        return None
    return obs


_HEADER_KEYS = {"version", "ver", "access", "community", "comm", "level", "user"}


def _block_useful(obs: dict[str, Any]) -> bool:
    if obs["varbinds"]:
        return True
    return any(key in obs for key in _HEADER_KEYS)


def _parse_text(text: str) -> list[Any]:
    blocks = re.split(r"(?m)^---\s*$", text)
    parsed = [
        block
        for block in (_parse_block(item) for item in blocks)
        if block is not None and _block_useful(block)
    ]
    if not parsed:
        raise ValueError("observations required")
    return parsed


def _struct_items(raw: Any) -> list[Any]:
    if isinstance(raw, list):
        return raw
    if isinstance(raw, dict):
        if "observations" in raw:
            inner = raw["observations"]
            if isinstance(inner, str):
                return _parse_text(inner) if inner.strip() else []
            if not isinstance(inner, list):
                raise ValueError("observations must be a list or object")
            return inner
        return [raw]
    raise ValueError("observations must be a list or object")


def _normalize_one(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise ValueError("observation must be an object")
    issues = [str(note) for note in item.get("issues") or []]
    version, v_err = _canon(_VERSIONS, item.get("version", item.get("ver")))
    if v_err:
        issues.append("version not recognized")
    access, a_err = _canon(_ACCESS, item.get("access"))
    if a_err:
        issues.append("access not recognized")
    level, l_err = _canon(_LEVELS, item.get("level"))
    if l_err:
        issues.append("level not recognized")
    community_class, factory, c_err = _classify_community(
        item.get("community", item.get("comm"))
    )
    if c_err:
        issues.append(c_err)
    user_present = bool(_text(item.get("user") or item.get("username")))
    if version == "3" and not level:
        issues.append("snmpv3 level missing; auth check skipped")
    if community_class != "absent" and not access:
        issues.append("access not supplied")
    rows: list[dict[str, Any]] = []
    skipped = 0
    raw_rows = item.get("varbinds")
    if raw_rows is None:
        raw_rows = item.get("oids") or item.get("walk") or []
    if isinstance(raw_rows, dict):
        raw_rows = [
            {"oid": key, "value": value, "writable": False}
            for key, value in raw_rows.items()
        ]
    if not isinstance(raw_rows, list):
        raise ValueError("varbinds must be a list")
    for entry in raw_rows:
        parsed = _one_varbind(entry)
        if parsed is None:
            skipped += 1
            continue
        rows.append(parsed)
    if skipped:
        issues.append(f"skipped {skipped} varbind(s) with an unrecognized OID")
    if not version and (community_class != "absent" or rows):
        issues.append("version missing; cleartext check skipped")
    return {
        "version": version,
        "access": access,
        "level": level,
        "community_class": community_class,
        "factory_community": factory,
        "user_present": user_present,
        "varbinds": _dedupe_varbinds(rows),
        "issues": issues,
    }


def normalize_observations(raw: Any) -> list[dict[str, Any]]:
    """Parse operator text or JSON into community-free observation rows."""
    if isinstance(raw, str):
        if len(raw) > MAX_TEXT:
            raise ValueError("observations exceed the size cap")
        text = raw.strip()
        if not text:
            raise ValueError("observations required")
        if text[0] in "[{":
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError("observations JSON is invalid") from exc
            items = _struct_items(parsed)
        else:
            items = _parse_text(text)
    else:
        items = _struct_items(raw)
    if not items:
        raise ValueError("observations required")
    if len(items) > MAX_OBSERVATIONS:
        raise ValueError("too many observations")
    normalized = [_normalize_one(item) for item in items]
    total = sum(len(row["varbinds"]) for row in normalized)
    if total > MAX_VARBINDS:
        raise ValueError("too many varbinds")
    return normalized


def _finding(
    kind: str,
    severity: str,
    title: str,
    detail: str,
    index: int,
    *,
    cwe: str | None = None,
) -> dict[str, Any]:
    return {
        "kind": kind,
        "severity": severity,
        "title": title,
        "detail": detail,
        "cwe": cwe or _CWE.get(kind.split(":", 1)[0], "CWE-200"),
        "observation": index,
    }


def _community_findings(obs: dict[str, Any], index: int) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    version = obs["version"]
    access = obs["access"]
    if obs["community_class"] == "factory":
        severity = "CRITICAL" if access == "read-write" else "HIGH"
        name = obs["factory_community"]
        found.append(
            _finding(
                "default-community",
                severity,
                "Factory SNMP community",
                f"Factory community '{name}' is configured"
                + (" with write access." if access == "read-write" else "."),
                index,
            )
        )
    elif obs["community_class"] == "custom" and version in _CLEARTEXT:
        found.append(
            _finding(
                "custom-community",
                "LOW",
                "Non-default community on cleartext SNMP",
                "A non-default community was supplied and was not recorded. "
                "SNMPv1/v2c still send it in the clear.",
                index,
            )
        )
    if access == "read-write":
        found.append(
            _finding(
                "writable-community",
                "CRITICAL",
                "SNMP community is writable",
                "This community can SET objects, which changes device configuration.",
                index,
            )
        )
    if version in _CLEARTEXT and obs["community_class"] != "absent":
        found.append(
            _finding(
                "cleartext-snmp",
                "MEDIUM",
                "SNMP community travels in the clear",
                f"SNMPv{version} sends the community on the wire without encryption.",
                index,
            )
        )
    if version == "3" and obs["level"] == "noAuthNoPriv":
        found.append(
            _finding(
                "snmpv3-no-auth",
                "HIGH",
                "SNMPv3 has no authentication",
                "noAuthNoPriv accepts queries without proving who sent them.",
                index,
            )
        )
    elif version == "3" and obs["level"] == "authNoPriv":
        found.append(
            _finding(
                "snmpv3-no-priv",
                "LOW",
                "SNMPv3 has no privacy",
                "authNoPriv authenticates the user but does not encrypt the PDU.",
                index,
            )
        )
    return found


def _mib_findings(obs: dict[str, Any], index: int) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    writable: list[str] = []
    writable_high = False
    for row in obs["varbinds"]:
        matched = _match_mib(row["oid"])
        if matched is not None:
            kind, severity, label = matched
            if kind not in seen:
                seen.add(kind)
                found.append(
                    _finding(
                        f"sensitive-mib:{kind}",
                        severity,
                        "Sensitive SNMP data is readable",
                        f"The walk includes the {label}. Values were not recorded.",
                        index,
                    )
                )
        if row["writable"]:
            writable.append(row["oid"])
            if matched is not None and matched[1] == "HIGH":
                writable_high = True
    if writable:
        shown = ", ".join(writable[:5])
        extra = len(writable) - 5
        suffix = f" (+{extra} more)" if extra > 0 else ""
        found.append(
            _finding(
                "writable-oid",
                "CRITICAL" if writable_high else "HIGH",
                "SNMP object is writable",
                f"Writable object(s): {shown}{suffix}.",
                index,
            )
        )
    return found


def _summary(obs: dict[str, Any], index: int) -> dict[str, Any]:
    row: dict[str, Any] = {
        "index": index,
        "version": obs["version"],
        "access": obs["access"],
        "level": obs["level"],
        "community_class": obs["community_class"],
        "user_present": obs["user_present"],
        "varbinds": len(obs["varbinds"]),
    }
    if obs["factory_community"]:
        row["factory_community"] = obs["factory_community"]
    return row


def _cap_issues(issues: list[str]) -> list[str]:
    if len(issues) <= MAX_ISSUES:
        return issues
    trimmed = issues[:MAX_ISSUES]
    trimmed.append("further notes omitted")
    return trimmed


def analyze(raw: Any) -> dict[str, Any]:
    """Score supplied SNMP observations. Never echoes secrets."""
    observations = normalize_observations(raw)
    findings: list[dict[str, Any]] = []
    summaries: list[dict[str, Any]] = []
    issues: list[str] = []
    values_ignored = 0
    unclassified = 0
    for index, obs in enumerate(observations):
        findings.extend(_community_findings(obs, index))
        findings.extend(_mib_findings(obs, index))
        summaries.append(_summary(obs, index))
        for note in obs["issues"]:
            issues.append(f"observation {index}: {note}")
        for row in obs["varbinds"]:
            if row["had_value"]:
                values_ignored += 1
            if _match_mib(row["oid"]) is None:
                unclassified += 1
    findings.sort(
        key=lambda item: (
            _SEVERITY_ORDER[item["severity"]],
            item["kind"],
            item["observation"],
        )
    )
    by_severity = dict.fromkeys(_SEVERITY_ORDER, 0)
    penalty = 0
    for finding in findings:
        by_severity[finding["severity"]] += 1
        penalty += _SEVERITY_PENALTY[finding["severity"]]
    logger.debug(
        "snmp audit: %d observation(s), %d finding(s)",
        len(observations),
        len(findings),
    )
    return {
        "observations": len(observations),
        "varbinds": sum(row["varbinds"] for row in summaries),
        "values_ignored": values_ignored,
        "unclassified_oids": unclassified,
        "summaries": summaries,
        "findings": findings,
        "finding_count": len(findings),
        "by_severity": by_severity,
        "score": max(0, 100 - penalty),
        "hardened": not findings,
        "recommendations": list(RECOMMENDATIONS),
        "issues": _cap_issues(issues),
        "read_only": True,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Map findings to engagement vuln rows. One row per kind."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    label = str(host or "127.0.0.1").strip()[:100] or "127.0.0.1"
    for finding in result.get("findings") or []:
        kind = str(finding.get("kind") or "finding")[:80]
        name = f"snmp-audit: {kind}"[:200]
        if name in seen:
            continue
        seen.add(name)
        severity = str(finding.get("severity") or "LOW").upper()
        if severity not in _SEVERITY_PENALTY:
            severity = "LOW"
        kind_base = kind.split(":", 1)[0]
        cwe = str(finding.get("cwe") or _CWE.get(kind_base) or "CWE-200")[:20]
        rows.append(
            {
                "host": label,
                "name": name,
                "severity": severity,
                "module": "snmp-audit",
                "reference": kind[:200],
                "cwe": cwe,
                "detail": str(finding.get("detail") or "")[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Canned factory-community walk for sandbox mode and CI."""
    result = analyze(
        [
            {
                "version": "2c",
                "community": "public",
                "access": "read-write",
                "varbinds": [
                    {"oid": "1.3.6.1.2.1.1.1.0"},
                    {"oid": "1.3.6.1.2.1.25.4.2.1.2.1"},
                ],
            }
        ]
    )
    result["sandbox"] = True
    return result
