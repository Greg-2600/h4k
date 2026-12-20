"""Offline AD domain audit pack: ADCS + ticket-forge + DCSync + LAPS + GPO (#93).

Backlog #93 also ships a live, read-only LDAP audit (:mod:`services.ad_audit`).
This module is its deterministic offline counterpart: the operator pastes the
metadata a lab collector (certipy, BloodHound, AD ACL exports, LAPS/GPO
reports) already produced and h4k turns it into findings without contacting a
domain controller.

* **ADCS ESC1-8** — template/CA flags from supplied metadata (enrollee-supplied
  subject, Any Purpose EKU, enrollment agent, writable template/CA objects,
  EDITF_ATTRIBUTESUBJECTALTNAME2, CA management rights, HTTP+NTLM enrollment);
* **ticket-forge signals** — RC4 service tickets, SID history, anomalous
  ticket lifetimes and an aged krbtgt account (golden/silver-ticket window);
* **DCSync replication rights** — principals holding both
  DS-Replication-Get-Changes and DS-Replication-Get-Changes-All who are not
  domain controllers;
* **LAPS** — disabled/stale password rotation and over-broad readers;
* **GPO lint** — autologon credentials, `cpassword`, AlwaysInstallElevated,
  WDigest, LM compatibility, disabled lockout/UAC and writable logon scripts.

There is no LDAP/SMB call, no nmap, no file read, no clock and no model: every
record is operator-supplied. Passwords and `cpassword` values are compared or
detected but never echoed or ledgered. Ledger rows flag each finding on the
labeled host only when the engagement scope allows it. Sandbox mode returns a
canned result.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

LIMITATIONS = (
    "Offline AD domain-audit aid only: certificate templates, CA settings, "
    "tickets, ACLs, LAPS records and GPO settings are supplied by the operator "
    "as already-collected metadata. This module does not bind to LDAP, contact "
    "a domain controller, read SYSVOL, run certipy/BloodHound/nmap, open a "
    "socket, read a file, touch the clock, call a model or bundle a dataset. "
    "ESC/ACL/GPO verdicts are only as complete as the supplied metadata and are "
    "not proof of exploitability; password and cpassword values are never "
    "echoed, returned or ledgered. Ledger entries are recorded on the labeled "
    "host only when it is in scope."
)

MAX_ITEMS = 500
MAX_TEXT = 200
MAX_DIGEST_ROWS = 40
MAX_FIELD_CHARS = 120
MAX_REPORTED_ERRORS = 20
MAX_AUDIT_BYTES = 2 * 1024 * 1024
MAX_AUDIT_ROWS = 5000
AUDIT_DIGEST_FILENAME = "h4k-ad-domain-audit.md"
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_ORDER = {name: index for index, name in enumerate(VALID_SEVERITIES)}
SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 2, "INFO": 0}
MAX_KRBTGT_AGE_DAYS = 180
EKU_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
EKU_ANY_PURPOSE = "2.5.29.37.0"
EKU_ENROLLMENT_AGENT = "1.3.6.1.5.5.7.3.1"
REPLICATION_GET_CHANGES = (
    "ds-replication-get-changes",
    "replication-get-changes",
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
)
REPLICATION_GET_CHANGES_ALL = (
    "ds-replication-get-changes-all",
    "replication-get-changes-all",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
)
BROAD_READERS = {
    "authenticated users",
    "domain users",
    "domain computers",
    "everyone",
}

CWE_BY_KIND = {
    "adcs_esc1": "CWE-269",
    "adcs_esc2": "CWE-269",
    "adcs_esc3": "CWE-269",
    "adcs_esc4": "CWE-732",
    "adcs_esc5": "CWE-732",
    "adcs_esc6": "CWE-269",
    "adcs_esc7": "CWE-269",
    "adcs_esc8": "CWE-294",
    "ticket_rc4": "CWE-327",
    "ticket_sid_history": "CWE-269",
    "ticket_lifetime": "CWE-294",
    "ticket_krbtgt_age": "CWE-263",
    "dcsync": "CWE-269",
    "laps_disabled": "CWE-522",
    "laps_stale": "CWE-522",
    "laps_broad_readers": "CWE-522",
    "gpo_autologon": "CWE-522",
    "gpo_cpassword": "CWE-522",
    "gpo_alwaysinstallelevated": "CWE-269",
    "gpo_wdigest": "CWE-522",
    "gpo_lmcompat": "CWE-327",
    "gpo_lockout": "CWE-307",
    "gpo_uac": "CWE-269",
    "gpo_script_writable": "CWE-732",
}

# kind -> (title, severity, category, detail, remediation, ATT&CK technique)
FINDING_META: dict[str, tuple[str, str, str, str, str, str]] = {
    "adcs_esc1": (
        "ADCS ESC1: enrollee supplies subject",
        "CRITICAL",
        "adcs",
        "The template lets a low-privileged principal supply the subject/SAN, "
        "allows client authentication and needs no manager approval.",
        "Require manager approval, remove ENROLLEE_SUPPLIES_SUBJECT and "
        "restrict enrollment permissions.",
        "T1649",
    ),
    "adcs_esc2": (
        "ADCS ESC2: Any Purpose / no EKU",
        "HIGH",
        "adcs",
        "An Any Purpose (or missing) EKU lets the certificate act as a client "
        "authentication or code-signing credential.",
        "Replace Any Purpose with the minimum required EKUs and require approval.",
        "T1649",
    ),
    "adcs_esc3": (
        "ADCS ESC3: enrollment agent",
        "HIGH",
        "adcs",
        "An enrollment-agent template enrollable by low-privileged users lets "
        "them request certificates on behalf of other accounts.",
        "Remove the enrollment-agent EKU unless the workflow is required; "
        "require approval and audit requests.",
        "T1649",
    ),
    "adcs_esc4": (
        "ADCS ESC4: writable certificate template",
        "CRITICAL",
        "adcs",
        "A low-privileged principal can modify the template's ACL/attributes "
        "and then turn it into an ESC1-style template.",
        "Remove write rights from non-tier-0 principals and monitor template "
        "object changes (event 4899).",
        "T1649",
    ),
    "adcs_esc5": (
        "ADCS ESC5: writable CA object",
        "HIGH",
        "adcs",
        "A low-privileged principal can modify the CA object, its containers or "
        "related PKI objects.",
        "Restrict write rights on CA/PKI objects to tier-0 and monitor AD "
        "changes under the Public Key Services container.",
        "T1649",
    ),
    "adcs_esc6": (
        "ADCS ESC6: EDITF_ATTRIBUTESUBJECTALTNAME2",
        "CRITICAL",
        "adcs",
        "The CA honours a requester-supplied SAN on any template, so any "
        "enrollable certificate can be issued for an arbitrary identity.",
        "Clear EDITF_ATTRIBUTESUBJECTALTNAME2 "
        "(`certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2`) "
        "and restart the CA service.",
        "T1649",
    ),
    "adcs_esc7": (
        "ADCS ESC7: CA management rights delegated",
        "CRITICAL",
        "adcs",
        "A low-privileged principal holds Manage CA or Manage Certificates, "
        "which can be abused to approve requests or change CA policy.",
        "Remove Manage CA/Manage Certificates from non-tier-0 principals and "
        "audit CA role changes.",
        "T1649",
    ),
    "adcs_esc8": (
        "ADCS ESC8: HTTP enrollment accepts NTLM",
        "CRITICAL",
        "adcs",
        "The CA exposes HTTP enrollment (Web Enrollment/CEP) with NTLM, making "
        "it a relay target for domain-controller authentication.",
        "Enable EPA/HTTPS-only enrollment, disable NTLM on the endpoint and "
        "require SMB/LDAP signing elsewhere.",
        "T1557.001",
    ),
    "ticket_rc4": (
        "Kerberos service tickets use RC4",
        "MEDIUM",
        "tickets",
        "RC4-HMAC service tickets crack far faster than AES; a downgrade also "
        "signals weak account configuration or an attacker-requested ticket.",
        "Disable RC4 for privileged/service accounts, prefer AES and rotate "
        "weak service-account passwords.",
        "T1558.003",
    ),
    "ticket_sid_history": (
        "Tickets carry SID history",
        "HIGH",
        "tickets",
        "SID history on a ticket is a classic forged/extra-SID injection "
        "signal; legitimate cross-forest migration should be documented.",
        "Verify the SID history against an approved migration list and alert on "
        "tickets with unexpected extra SIDs.",
        "T1134.005",
    ),
    "ticket_lifetime": (
        "Ticket lifetime exceeds policy",
        "MEDIUM",
        "tickets",
        "A ticket valid longer than the domain's maximum lifetime is a forged-"
        "ticket indicator or a policy gap.",
        "Align MaxTicketAge/MaxServiceAge with policy and alert on out-of-range "
        "ticket lifetimes.",
        "T1558",
    ),
    "ticket_krbtgt_age": (
        "krbtgt password is stale",
        "HIGH",
        "tickets",
        "An old krbtgt password keeps any stolen golden ticket valid; rotation "
        "twice is required to invalidate prior keys.",
        "Rotate the krbtgt password twice (with replication waits) and record "
        "the rotation date.",
        "T1558.001",
    ),
    "dcsync": (
        "DCSync-capable replication rights",
        "CRITICAL",
        "replication",
        "A non-domain-controller principal holds both replication rights, so it "
        "can replicate password hashes (DCSync).",
        "Remove DS-Replication-Get-Changes(-All) from non-DC principals, then "
        "rotate exposed krbtgt and privileged account secrets.",
        "T1003.006",
    ),
    "laps_disabled": (
        "LAPS is not enabled",
        "MEDIUM",
        "laps",
        "Local administrator passwords are not managed by LAPS, so they are "
        "likely shared or static across hosts.",
        "Deploy Windows LAPS (or Legacy LAPS) and rotate every local admin "
        "password once.",
        "T1078.003",
    ),
    "laps_stale": (
        "LAPS password is stale",
        "HIGH",
        "laps",
        "The managed local-admin password is older than its rotation policy, "
        "extending the window in which a leaked password stays valid.",
        "Fix the LAPS rotation schedule/permissions and force a password reset "
        "on affected hosts.",
        "T1078.003",
    ),
    "laps_broad_readers": (
        "LAPS password readable by broad principals",
        "HIGH",
        "laps",
        "A broad group can read the managed local-admin password, defeating the "
        "point of per-host rotation.",
        "Restrict LAPS readExtendedRights to a dedicated helpdesk/tier group and "
        "audit password reads (event 4662).",
        "T1555",
    ),
    "gpo_autologon": (
        "GPO stores autologon credentials",
        "CRITICAL",
        "gpo",
        "A GPO configures automatic logon and/or a default password; the value "
        "is redacted here but is readable by anyone who can read the GPO.",
        "Remove autologon credentials from GPOs, rotate the exposed account and "
        "use a managed service identity instead.",
        "T1552.006",
    ),
    "gpo_cpassword": (
        "GPO contains a cpassword",
        "CRITICAL",
        "gpo",
        "A `cpassword` value (Groups.xml/Preferences) is present; the AES key "
        "is public, so the embedded credential is effectively plaintext.",
        "Remove the preference item, rotate the credential and restrict GPO "
        "read access.",
        "T1552.006",
    ),
    "gpo_alwaysinstallelevated": (
        "GPO enables AlwaysInstallElevated",
        "HIGH",
        "gpo",
        "Users can install MSI packages with SYSTEM privileges, a well-known "
        "local privilege-escalation path.",
        "Set AlwaysInstallElevated to 0 in both user and computer policy.",
        "T1548.002",
    ),
    "gpo_wdigest": (
        "GPO enables WDigest credential caching",
        "HIGH",
        "gpo",
        "UseLogonCredential=1 keeps cleartext credentials in LSASS memory for "
        "any process that can read it.",
        "Set UseLogonCredential to 0 and rotate credentials on affected hosts.",
        "T1003.001",
    ),
    "gpo_lmcompat": (
        "GPO allows weak LM/NTLM compatibility",
        "MEDIUM",
        "gpo",
        "An LmCompatibilityLevel below 3 permits LM/NTLMv1 responses that are "
        "trivially cracked or relayed.",
        "Set LmCompatibilityLevel to 5 (send NTLMv2 only, refuse LM/NTLM).",
        "T1557",
    ),
    "gpo_lockout": (
        "GPO disables account lockout",
        "MEDIUM",
        "gpo",
        "A lockout threshold of 0 removes the main brake on online password "
        "guessing.",
        "Set LockoutBadCount to 5-10 with a 15+ minute observation window.",
        "T1110.003",
    ),
    "gpo_uac": (
        "GPO disables UAC",
        "HIGH",
        "gpo",
        "EnableLUA=0 removes the consent prompt and admin-approval boundary for "
        "elevation.",
        "Set EnableLUA to 1 and keep the default consent behaviour.",
        "T1548.002",
    ),
    "gpo_script_writable": (
        "GPO logon script path is writable",
        "HIGH",
        "gpo",
        "A logon/startup script referenced by a GPO is writable by non-"
        "administrators, so it can be replaced with attacker code.",
        "Restrict write access to the SYSVOL script path and monitor script "
        "changes.",
        "T1037.001",
    ),
}


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _bool(value: Any, default: bool = False) -> bool:
    if value in (None, ""):
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on", "enabled")


def _int(value: Any, field: str, default: int | None = None) -> int | None:
    if value in (None, ""):
        return default
    if isinstance(value, bool):
        raise ValueError(f"{field} must be an integer")
    try:
        number = int(str(value).strip(), 10)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be an integer") from exc
    if number < 0:
        raise ValueError(f"{field} must be non-negative")
    return number


def _as_list(value: Any) -> list[str]:
    if value in (None, ""):
        return []
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


def _records(value: Any, field: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Validate a list-of-objects section, reporting bad entries as issues."""
    if value in (None, ""):
        return [], []
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{field} must be a list of objects")
    if len(value) > MAX_ITEMS:
        raise ValueError(f"at most {MAX_ITEMS} {field} entries are accepted")
    rows: list[dict[str, Any]] = []
    issues: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            issues.append(f"{field}[{index}]: dropped non-object entry")
            continue
        rows.append(dict(item))
    return rows, issues


def _name(item: dict[str, Any], field: str, index: int) -> str:
    return _text(item.get("name") or item.get("id") or item.get(field)) or (
        f"{field}-{index + 1}"
    )


def _finding(kind: str, targets: list[str], *, evidence: Any = None) -> dict[str, Any]:
    title, severity, category, detail, remediation, technique = FINDING_META[kind]
    unique = sorted({_text(target, 200) for target in targets if _text(target, 200)})
    return {
        "kind": kind,
        "title": title,
        "severity": severity,
        "category": category,
        "cwe": CWE_BY_KIND.get(kind, "CWE-269"),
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


# ---- AD CS (ESC1-ESC8) ------------------------------------------------------
def normalize_adcs(raw: Any) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    """Derive ADCS ESC findings from supplied template/CA metadata."""
    if raw in (None, ""):
        return {"templates": 0, "cas": 0, "esc": {}}, [], []
    if not isinstance(raw, dict):
        raise ValueError("adcs must be an object with templates and/or cas")
    templates, issues = _records(raw.get("templates"), "adcs.templates")
    cas, ca_issues = _records(raw.get("cas"), "adcs.cas")
    issues.extend(ca_issues)
    hits: dict[str, list[str]] = {}

    def hit(kind: str, target: str) -> None:
        hits.setdefault(kind, []).append(target)

    for index, template in enumerate(templates):
        name = _name(template, "template", index)
        eku = _as_list(template.get("eku"))
        client_auth = _bool(template.get("client_auth")) or EKU_CLIENT_AUTH in eku
        any_purpose = _bool(template.get("any_purpose")) or EKU_ANY_PURPOSE in eku
        agent = _bool(template.get("enrollment_agent")) or (EKU_ENROLLMENT_AGENT in eku)
        low_priv = _bool(template.get("low_priv_enroll"), True)
        approval = _bool(template.get("requires_approval"))
        if (
            low_priv
            and not approval
            and _bool(template.get("enrollee_supplies_subject"))
            and client_auth
        ):
            hit("adcs_esc1", name)
        if any_purpose:
            hit("adcs_esc2", name)
        if agent and low_priv and not approval:
            hit("adcs_esc3", name)
        if _bool(template.get("writable_by_low_priv")) or _bool(
            template.get("template_acl_writable")
        ):
            hit("adcs_esc4", name)

    for index, ca in enumerate(cas):
        name = _name(ca, "ca", index)
        if _bool(ca.get("object_acl_writable")) or _bool(
            ca.get("writable_by_low_priv")
        ):
            hit("adcs_esc5", name)
        if _bool(ca.get("subject_alt_name_flag")) or _bool(
            ca.get("editf_attributesubjectaltname2")
        ):
            hit("adcs_esc6", name)
        if _bool(ca.get("low_priv_manage")):
            hit("adcs_esc7", name)
        if _bool(ca.get("http_enrollment")) and _bool(ca.get("ntlm_enabled"), True):
            hit("adcs_esc8", name)

    findings = [_finding(kind, targets) for kind, targets in hits.items()]
    section = {
        "templates": len(templates),
        "cas": len(cas),
        "esc": {kind: sorted(targets) for kind, targets in sorted(hits.items())},
    }
    return section, _sort_findings(findings), issues


# ---- ticket-forge signals ---------------------------------------------------
def normalize_tickets(
    raw: Any, krbtgt_age_days: Any = None
) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    """Derive forged/weak-ticket signals from supplied ticket metadata."""
    tickets, issues = _records(raw, "tickets")
    age = _int(krbtgt_age_days, "krbtgt_age_days")
    hits: dict[str, list[str]] = {}

    def hit(kind: str, target: str) -> None:
        hits.setdefault(kind, []).append(target)

    for index, ticket in enumerate(tickets):
        label = _text(ticket.get("user") or ticket.get("principal")) or (
            f"ticket-{index + 1}"
        )
        service = _text(ticket.get("service") or ticket.get("spn"))
        encryption = _text(ticket.get("encryption") or ticket.get("etype")).lower()
        if encryption in ("rc4", "rc4-hmac", "rc4_hmac", "0x17", "23") and service:
            hit("ticket_rc4", f"{label} -> {service}")
        if _bool(ticket.get("sid_history")) or _as_list(ticket.get("extra_sids")):
            hit("ticket_sid_history", label)
        lifetime = _int(ticket.get("lifetime_hours"), "tickets.lifetime_hours")
        policy = _int(
            ticket.get("policy_lifetime_hours"),
            "tickets.policy_lifetime_hours",
            10,
        )
        if lifetime is not None and policy is not None and lifetime > policy:
            hit("ticket_lifetime", label)

    if age is not None and age > MAX_KRBTGT_AGE_DAYS:
        hit("ticket_krbtgt_age", "krbtgt")

    findings = [_finding(kind, targets) for kind, targets in hits.items()]
    section = {
        "tickets": len(tickets),
        "krbtgt_age_days": age,
        "signals": {kind: sorted(targets) for kind, targets in sorted(hits.items())},
    }
    return section, _sort_findings(findings), issues


# ---- DCSync replication rights ---------------------------------------------
def _rights(value: Any) -> set[str]:
    keys: set[str] = set()
    for right in _as_list(value):
        keys.add(re.sub(r"[\s_]+", "-", right.strip().lower()))
    return keys


def normalize_replication(
    raw: Any,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    """Flag non-DC principals holding both AD replication rights (DCSync)."""
    acls, issues = _records(raw, "replication")
    hits: list[str] = []
    partial: list[str] = []
    for index, acl in enumerate(acls):
        principal = _text(acl.get("principal") or acl.get("trustee")) or (
            f"principal-{index + 1}"
        )
        rights = _rights(acl.get("rights"))
        direct = _bool(acl.get("dcsync"))
        has_changes = direct or bool(rights & set(REPLICATION_GET_CHANGES))
        has_all = direct or bool(rights & set(REPLICATION_GET_CHANGES_ALL))
        is_dc = _bool(acl.get("is_domain_controller")) or _bool(acl.get("is_dc"))
        if has_changes and has_all and not is_dc:
            hits.append(principal)
        elif has_changes != has_all and not is_dc:
            partial.append(principal)
    findings = [_finding("dcsync", hits)] if hits else []
    section = {
        "acls": len(acls),
        "dcsync_capable": sorted({_text(name) for name in hits if _text(name)}),
        "partial_replication_rights": sorted(
            {_text(name) for name in partial if _text(name)}
        ),
    }
    return section, _sort_findings(findings), issues


# ---- LAPS -------------------------------------------------------------------
def normalize_laps(raw: Any) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    """Flag disabled/stale LAPS rotation and over-broad password readers."""
    records, issues = _records(raw, "laps")
    hits: dict[str, list[str]] = {}

    def hit(kind: str, target: str) -> None:
        hits.setdefault(kind, []).append(target)

    for index, record in enumerate(records):
        computer = _text(record.get("computer") or record.get("host")) or (
            f"computer-{index + 1}"
        )
        if not _bool(record.get("enabled"), True):
            hit("laps_disabled", computer)
            continue
        rotation = _int(record.get("rotation_days"), "laps.rotation_days", 30)
        age = _int(record.get("password_age_days"), "laps.password_age_days")
        if age is not None and rotation is not None and age > max(rotation * 2, 90):
            hit("laps_stale", computer)
        readers = {reader.lower() for reader in _as_list(record.get("readable_by"))}
        if _bool(record.get("readable_by_low_priv")) or readers & BROAD_READERS:
            hit("laps_broad_readers", computer)

    findings = [_finding(kind, targets) for kind, targets in hits.items()]
    section = {
        "records": len(records),
        "signals": {kind: sorted(targets) for kind, targets in sorted(hits.items())},
    }
    return section, _sort_findings(findings), issues


# ---- GPO lint ---------------------------------------------------------------
def _settings(settings: Any, gpo: str, issues: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if settings in (None, ""):
        return out
    if isinstance(settings, dict):
        for key, value in settings.items():
            out[_text(key, 300)] = value
        return out
    if isinstance(settings, list):
        for index, item in enumerate(settings):
            if isinstance(item, dict) and (item.get("key") or item.get("name")):
                out[_text(item.get("key") or item.get("name"), 300)] = item.get("value")
            elif isinstance(item, str) and "=" in item:
                key, value = item.split("=", 1)
                out[_text(key, 300)] = value.strip()
            else:
                issues.append(f"gpo {gpo}.settings[{index}]: dropped malformed entry")
        return out
    issues.append(f"gpo {gpo}.settings: expected an object or list")
    return out


def _last_key(key: str) -> str:
    last = re.split(r"[\\/]", key.strip().lower())[-1]
    return re.sub(r"[^a-z0-9]", "", last)


def normalize_gpo(raw: Any) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    """Lint supplied GPO settings for credential and privilege footguns."""
    gpos, issues = _records(raw, "gpo")
    hits: dict[str, list[str]] = {}

    def hit(kind: str, target: str) -> None:
        hits.setdefault(kind, []).append(target)

    for index, gpo in enumerate(gpos):
        name = _name(gpo, "gpo", index)
        settings = _settings(gpo.get("settings"), name, issues)
        for full_key, value in settings.items():
            key = _last_key(full_key)
            if (key == "defaultpassword" and _text(value)) or (
                key == "autoadminlogon" and _bool(value)
            ):
                hit("gpo_autologon", name)
            elif key == "cpassword":
                hit("gpo_cpassword", name)
            elif key == "alwaysinstallelevated" and _bool(value):
                hit("gpo_alwaysinstallelevated", name)
            elif key == "uselogoncredential" and _bool(value):
                hit("gpo_wdigest", name)
            elif key == "lmcompatibilitylevel":
                try:
                    level = int(str(value).strip(), 10)
                except (TypeError, ValueError):
                    issues.append(f"gpo {name}.{full_key}: non-integer value ignored")
                    continue
                if level < 3:
                    hit("gpo_lmcompat", name)
            elif key in ("lockoutbadcount", "lockoutthreshold"):
                try:
                    threshold = int(str(value).strip(), 10)
                except (TypeError, ValueError):
                    issues.append(f"gpo {name}.{full_key}: non-integer value ignored")
                    continue
                if threshold == 0:
                    hit("gpo_lockout", name)
            elif key == "enablelua" and not _bool(value, True):
                hit("gpo_uac", name)
            elif key in ("scriptwritable", "sysvolscriptwritable") and _bool(value):
                hit("gpo_script_writable", name)
        # `cpassword` can appear as a raw substring in a preference blob.
        if any("cpassword" in key.lower() for key in settings):
            hit("gpo_cpassword", name)

    findings = [_finding(kind, targets) for kind, targets in hits.items()]
    section = {
        "gpos": len(gpos),
        "settings": sum(
            len(_settings(gpo.get("settings"), _name(gpo, "gpo", index), []))
            for index, gpo in enumerate(gpos)
        ),
        "signals": {kind: sorted(targets) for kind, targets in sorted(hits.items())},
    }
    return section, _sort_findings(findings), issues


# ---- orchestration ----------------------------------------------------------
def _risk(findings: list[dict[str, Any]]) -> tuple[int, str]:
    score = min(100, sum(SEVERITY_WEIGHT.get(item["severity"], 0) for item in findings))
    level = (
        "critical"
        if score >= 60
        else "high" if score >= 35 else "medium" if score >= 15 else "low"
    )
    return score, level


def analyze(
    adcs: Any = None,
    tickets: Any = None,
    krbtgt_age_days: Any = None,
    replication: Any = None,
    laps: Any = None,
    gpo: Any = None,
) -> dict[str, Any]:
    """Normalize supplied AD domain metadata offline; nothing is contacted."""
    if not any((adcs, tickets, replication, laps, gpo)) and krbtgt_age_days in (
        None,
        "",
    ):
        raise ValueError("at least one AD domain audit section is required")
    adcs_section, adcs_findings, issues = normalize_adcs(adcs)
    ticket_section, ticket_findings, ticket_issues = normalize_tickets(
        tickets, krbtgt_age_days
    )
    replicate_section, replicate_findings, replicate_issues = normalize_replication(
        replication
    )
    laps_section, laps_findings, laps_issues = normalize_laps(laps)
    gpo_section, gpo_findings, gpo_issues = normalize_gpo(gpo)
    issues.extend(ticket_issues)
    issues.extend(replicate_issues)
    issues.extend(laps_issues)
    issues.extend(gpo_issues)

    findings = _sort_findings(
        adcs_findings
        + ticket_findings
        + replicate_findings
        + laps_findings
        + gpo_findings
    )
    counts = dict.fromkeys(VALID_SEVERITIES, 0)
    for finding in findings:
        counts[finding["severity"]] += 1
    score, risk = _risk(findings)
    return {
        "adcs": adcs_section,
        "tickets": ticket_section,
        "replication": replicate_section,
        "laps": laps_section,
        "gpo": gpo_section,
        "findings": findings,
        "issues": issues,
        "summary": {
            "findings": len(findings),
            "by_severity": counts,
            "risk_score": score,
            "risk": risk,
            "issues": len(issues),
        },
        "risk_score": score,
        "risk": risk,
        "read_only": True,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger AD domain findings on the labeled host (scope-checked by caller)."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in result.get("findings") or []:
        kind = _text(finding.get("kind"), 60) or "ad-domain"
        name = f"ad-domain: {kind}"[:200]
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
                or CWE_BY_KIND.get(kind, "CWE-269"),
                "module": "ad-domain-audit",
                "reference": "https://attack.mitre.org/techniques/"
                + _text(finding.get("technique"), 40),
                "detail": detail[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned AD domain audit for sandbox mode and CI."""
    result = analyze(
        adcs={
            "templates": [
                {
                    "name": "Lab-WebServer",
                    "client_auth": True,
                    "enrollee_supplies_subject": True,
                    "low_priv_enroll": True,
                    "requires_approval": False,
                },
                {"name": "Lab-AnyPurpose", "any_purpose": True},
            ],
            "cas": [
                {
                    "name": "LAB-CA",
                    "subject_alt_name_flag": True,
                    "http_enrollment": True,
                    "ntlm_enabled": True,
                }
            ],
        },
        tickets=[
            {
                "user": "svc-web",
                "service": "HTTP/web01.lab.local",
                "encryption": "rc4",
            },
            {"user": "lab\\alice", "sid_history": True, "lifetime_hours": 24},
        ],
        krbtgt_age_days=240,
        replication=[
            {
                "principal": "LAB\\helpdesk",
                "rights": [
                    "DS-Replication-Get-Changes",
                    "DS-Replication-Get-Changes-All",
                ],
            }
        ],
        laps=[
            {"computer": "WEB01", "enabled": False},
            {
                "computer": "DC01",
                "enabled": True,
                "password_age_days": 200,  # nosec B105 - sandbox fixture metadata
                "rotation_days": 30,
                "readable_by": ["Domain Users"],
            },
        ],
        gpo=[
            {
                "name": "Lab-Workstations",
                "settings": {
                    "HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\DefaultPassword": "x"
                },
            },
            {"name": "Lab-Security", "settings": {"AlwaysInstallElevated": 1}},
        ],
    )
    result["sandbox"] = True
    return result


# ---- offline Markdown digest ------------------------------------------------
def _as_non_negative_int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0
    return max(number, 0)


def _cell(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    """One Markdown table cell: whitespace collapsed, pipes/backticks tamed."""
    text = " ".join(str(value or "").split())
    return text.replace("|", "\\|").replace("`", "'")[:limit]


def _parse_audit_snapshot(
    value: Any, label: str = "audit"
) -> tuple[list[Any], Mapping[str, Any] | None]:
    """Accept an audit result, finding list, raw JSON, content envelope or None."""
    if value is None:
        return [], None
    if isinstance(value, str):
        try:
            size = len(value.encode("utf-8"))
        except (AttributeError, UnicodeError):
            raise ValueError(f"{label} is not valid text") from None
        if size > MAX_AUDIT_BYTES:
            raise ValueError(f"{label} exceeds {MAX_AUDIT_BYTES} bytes")
        if not value.strip():
            return [], None
        try:
            value = json.loads(value)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"{label} is not valid JSON") from exc

    meta: Mapping[str, Any] | None = None
    if isinstance(value, Mapping):
        if "content" in value and "findings" not in value:
            inner = value["content"]
            if isinstance(inner, (str, Mapping, list)):
                return _parse_audit_snapshot(inner, label)
            raise ValueError(
                f"{label} must be an audit result, finding rows, JSON text "
                "or a content envelope"
            )
        if "findings" in value:
            rows = value["findings"]
        else:
            raise ValueError(
                f"{label} must be an audit result with findings or a list "
                "of findings"
            )
        meta = value
    elif isinstance(value, list):
        rows = value
    else:
        raise ValueError(
            f"{label} must be an audit result, a list of findings, JSON "
            "text or a content envelope"
        )

    if not isinstance(rows, list):
        raise ValueError(f"{label} findings must be a list")
    if len(rows) > MAX_AUDIT_ROWS:
        raise ValueError(f"{label} exceeds {MAX_AUDIT_ROWS} findings")
    try:
        encoded = json.dumps(value)
    except (TypeError, ValueError):
        pass
    else:
        if len(encoded.encode("utf-8")) > MAX_AUDIT_BYTES:
            raise ValueError(f"{label} exceeds {MAX_AUDIT_BYTES} bytes")
    return rows, meta


def _meta_sections(meta: Mapping[str, Any] | None) -> dict[str, int]:
    if not isinstance(meta, Mapping):
        meta = {}
    adcs = meta.get("adcs")
    if not isinstance(adcs, Mapping):
        adcs = {}
    tickets = meta.get("tickets")
    if not isinstance(tickets, Mapping):
        tickets = {}
    replication = meta.get("replication")
    if not isinstance(replication, Mapping):
        replication = {}
    laps = meta.get("laps")
    if not isinstance(laps, Mapping):
        laps = {}
    gpo = meta.get("gpo")
    if not isinstance(gpo, Mapping):
        gpo = {}
    return {
        "adcs_templates": _as_non_negative_int(adcs.get("templates")),
        "adcs_cas": _as_non_negative_int(adcs.get("cas")),
        "tickets": _as_non_negative_int(tickets.get("tickets")),
        "replication_acls": _as_non_negative_int(replication.get("acls")),
        "laps_records": _as_non_negative_int(laps.get("records")),
        "gpos": _as_non_negative_int(gpo.get("gpos")),
    }


def build_digest(audit_result: Any, *, label: str = "") -> dict[str, Any]:
    """Summarize an offline AD domain audit for a bounded Markdown handoff.

    Accepts the saved ``POST /api/source/ad-domain-audit`` result
    (``{"findings": [...]}``), a bare finding list, raw JSON text, a content
    envelope or ``None``. Only whitelisted finding fields leave this function —
    stray credential fields, raw GPO settings, passwords and cpassword values
    are dropped. Rows are sorted deterministically, the rendered table is capped
    at ``MAX_DIGEST_ROWS`` and malformed rows are counted/reported rather than
    fatal. Pure: no LDAP/SMB/nmap, file, socket, clock or network.
    """
    raw_rows, meta = _parse_audit_snapshot(audit_result)
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    for index, raw in enumerate(raw_rows):
        if not isinstance(raw, Mapping):
            errors.append(f"findings[{index}]: not an object")
            continue
        kind = _text(raw.get("kind"), 80)
        title = _text(raw.get("title"), MAX_FIELD_CHARS)
        if not kind and not title:
            errors.append(f"findings[{index}]: kind or title is required")
            continue
        kind = kind or "ad-domain"
        title = title or kind
        severity = _text(raw.get("severity"), 20).upper()
        if severity not in VALID_SEVERITIES:
            severity = "INFO"
        category = _text(raw.get("category"), 40)
        if not category:
            category = FINDING_META.get(kind, ("", "", "other"))[2]
        targets: list[str] = []
        raw_targets = raw.get("targets")
        if isinstance(raw_targets, (list, tuple)):
            for target in raw_targets:
                text = _text(target, MAX_FIELD_CHARS)
                if text and text not in targets:
                    targets.append(text)
                if len(targets) >= 20:
                    break
        findings.append(
            {
                "kind": kind,
                "title": title,
                "severity": severity,
                "category": category or "other",
                "cwe": _text(raw.get("cwe"), 20),
                "technique": _text(raw.get("technique"), 40),
                "targets": targets,
                "count": len(targets),
                "detail": _text(raw.get("detail"), 320),
                "remediation": _text(raw.get("remediation"), 320),
            }
        )
    findings.sort(
        key=lambda item: (
            SEVERITY_ORDER.get(item["severity"], 99),
            item["category"].lower(),
            item["kind"].lower(),
            item["title"].lower(),
            tuple(target.lower() for target in item["targets"]),
        )
    )
    by_severity = dict.fromkeys(VALID_SEVERITIES, 0)
    by_category: dict[str, int] = {}
    for finding in findings:
        by_severity[finding["severity"]] += 1
        category = finding["category"]
        by_category[category] = by_category.get(category, 0) + 1
    score, risk = _risk(findings)

    issues: list[str] = []
    raw_issues = meta.get("issues") if isinstance(meta, Mapping) else None
    if isinstance(raw_issues, (list, tuple)):
        for item in raw_issues[:MAX_AUDIT_ROWS]:
            text = _text(item, MAX_FIELD_CHARS)
            if text:
                issues.append(text)
    returned = min(len(findings), MAX_DIGEST_ROWS)
    return {
        "label": str(label or ""),
        "count": len(findings),
        "by_severity": by_severity,
        "by_category": dict(sorted(by_category.items())),
        "risk_score": score,
        "risk": risk,
        "sections": _meta_sections(meta),
        "issue_count": len(issues),
        "issues": issues[:MAX_REPORTED_ERRORS],
        "issues_truncated": len(issues) > MAX_REPORTED_ERRORS,
        "rows": findings[:returned],
        "returned": returned,
        "truncated": len(findings) > returned,
        "skipped_rows": len(errors),
        "errors": errors[:MAX_REPORTED_ERRORS],
        "errors_truncated": len(errors) > MAX_REPORTED_ERRORS,
        "read_only": True,
    }


def render_digest(report: Mapping[str, Any]) -> str:
    """Render a ``build_digest`` report as a bounded Markdown handoff."""
    label = str(report.get("label") or "")
    count = _as_non_negative_int(report.get("count"))
    by_severity = report.get("by_severity")
    if not isinstance(by_severity, Mapping):
        by_severity = {}
    risk_score = _as_non_negative_int(report.get("risk_score"))
    risk = str(report.get("risk") or "low")
    sections = report.get("sections")
    if not isinstance(sections, Mapping):
        sections = {}
    rows = report.get("rows")
    if not isinstance(rows, list):
        rows = []
    returned = _as_non_negative_int(report.get("returned", len(rows)))
    skipped = _as_non_negative_int(report.get("skipped_rows"))
    issue_count = _as_non_negative_int(report.get("issue_count"))

    title = "# AD domain audit digest"
    if label:
        title += f" — {_cell(label)}"
    lines = [title, ""]
    if label:
        lines.append(f"- Label: `{_cell(label)}`")
    lines += [
        f"- Findings: {count}",
        "- Severity: "
        + ", ".join(
            f"{name} {_as_non_negative_int(by_severity.get(name, 0))}"
            for name in VALID_SEVERITIES
        ),
        f"- Risk: {risk_score} ({_cell(risk)})",
        "- Sections: "
        + f"ADCS templates {_as_non_negative_int(sections.get('adcs_templates'))}, "
        + f"ADCS CAs {_as_non_negative_int(sections.get('adcs_cas'))}, "
        + f"tickets {_as_non_negative_int(sections.get('tickets'))}, "
        + f"replication ACLs {_as_non_negative_int(sections.get('replication_acls'))}, "
        + f"LAPS records {_as_non_negative_int(sections.get('laps_records'))}, "
        + f"GPOs {_as_non_negative_int(sections.get('gpos'))}",
        f"- Shown: {returned} of {count}",
        "- Read-only: operator-supplied AD metadata only — no LDAP/SMB/nmap, "
        "file, socket, clock, model or credential material",
        "",
        f"## Findings ({count})",
        "",
    ]
    if rows:
        lines += [
            "| Severity | Category | Kind | Title | Targets | CWE | ATT&CK | "
            "Detail | Remediation |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for row in rows[:MAX_DIGEST_ROWS]:
            targets = row.get("targets")
            target_text = (
                ", ".join(str(target)[:80] for target in targets[:10])
                if isinstance(targets, (list, tuple))
                else ""
            )
            lines.append(
                "| "
                + " | ".join(
                    [
                        _cell(row.get("severity")),
                        _cell(row.get("category")),
                        _cell(row.get("kind")),
                        _cell(row.get("title")),
                        _cell(target_text) or "—",
                        _cell(row.get("cwe")),
                        _cell(row.get("technique")),
                        _cell(row.get("detail")),
                        _cell(row.get("remediation")),
                    ]
                )
                + " |"
            )
        if count > returned:
            lines.append(
                "| … | "
                + f"{count - returned} more finding(s) omitted"
                + " |"
                + " |" * 7
            )
    else:
        lines.append("No AD domain findings recorded.")

    if issue_count:
        lines += ["", f"## Issues ({issue_count})", ""]
        issues = report.get("issues") or []
        for issue in issues[:MAX_REPORTED_ERRORS]:
            lines.append(f"- {_cell(issue)}")
        if report.get("issues_truncated"):
            lines.append(f"- … {issue_count - MAX_REPORTED_ERRORS} more omitted")
    if skipped:
        lines += ["", f"## Skipped rows ({skipped})", ""]
        errors = report.get("errors") or []
        for error in errors[:MAX_REPORTED_ERRORS]:
            lines.append(f"- {_cell(error)}")
        if report.get("errors_truncated"):
            lines.append(f"- … {skipped - MAX_REPORTED_ERRORS} more omitted")
    lines += [
        "",
        "_Read-only digest of an AD domain audit — no LDAP/SMB/nmap, file, "
        "socket, clock, credential material or model._",
    ]
    return "\n".join(lines) + "\n"
