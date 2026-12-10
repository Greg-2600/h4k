"""IAM access-key hygiene (Backlog #50).

Offline, read-only audit over access-key metadata the operator supplies (for
example the merged output of ``aws iam list-access-keys`` and
``aws iam get-access-key-last-used``). Nothing here calls an IAM endpoint,
assumes a role, downloads a credential report or writes a file.

What it answers:

* **Rotation age** — active keys older than ``max_age_days`` (default 90) are
  reported, because a long-lived key is a long-lived blast radius.
* **Idle keys** — active keys never used, or last used more than
  ``unused_days`` ago, are reported so they can be removed rather than ignored.
* **Inactive residue** — disabled keys still present are a cheap cleanup win.
* **Root account keys** — an access key on the root account is the highest-risk
  finding regardless of age; the recommendation is to delete it and use roles.

Only metadata is accepted: a key id is treated as an identifier and always
masked to ``first4••••last4`` in verdicts, findings, ledger rows and logs.
Secret access keys, session tokens and passwords are never fields this module
reads; a supplied ``secret``/``token``/``password`` value is ignored.

The audit is deterministic: every age/idle calculation is relative to the
caller-supplied ``as_of`` timestamp, never the wall clock. Sandbox mode returns
a canned result without parsing the request.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

logger = logging.getLogger("h4k.iam_key_hygiene")

LIMITATIONS = (
    "Offline hygiene audit only: age and idle calculations use the caller's "
    "as_of timestamp and the supplied access-key metadata. No IAM/STS/CloudTrail "
    "endpoint is contacted, no credential report is downloaded and policy "
    "permissions are not evaluated. Key ids are masked and secret values are "
    "never accepted or stored. Findings are review leads, not proof of misuse."
)

MAX_KEYS = 2000
DEFAULT_MAX_AGE_DAYS = 90
DEFAULT_UNUSED_DAYS = 90
VALID_STATUSES = ("active", "inactive")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_SEVERITY_RANK = {name: len(SEVERITIES) - rank for rank, name in enumerate(SEVERITIES)}
_SEVERITY_PENALTY = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}
_SECRET_FIELDS = ("secret", "secret_access_key", "secret_key", "token", "password")

RECOMMENDATIONS = (
    "Rotate active access keys at least every 90 days and delete the old key "
    "once the new one is verified.",
    "Keep at most one active key per user outside an active rotation window.",
    "Delete inactive keys instead of leaving them for later.",
    "Remove access keys from the root account; use roles and temporary "
    "credentials (STS) instead.",
    "Investigate never-used and long-idle keys before deleting them, in case "
    "they back an undocumented workload.",
)

_ROOT_USERS = frozenset({"<root_account>", "root", "root_account"})


def mask_key_id(value: str | None) -> str:
    """Mask an access-key id to first4/last4 (identifiers stay usable)."""
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) <= 8:
        return "•" * max(8, len(text))
    return f"{text[:4]}••••{text[-4:]}"


def _pick(entry: dict[str, Any], *names: str) -> Any:
    for name in names:
        if name in entry and entry[name] not in (None, ""):
            return entry[name]
    return None


def _parse_dt(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        text = str(value).strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = f"{text[:-1]}+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y"}
    return bool(value)


def _text(value: Any, field: str, limit: int = 128) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string")
    text = value.strip()
    if not text:
        raise ValueError(f"{field} required")
    if len(text) > limit:
        raise ValueError(f"{field} too long")
    return text


def normalize_keys(keys: Any) -> list[dict[str, Any]]:
    """Validate and normalize supplied access-key metadata (deduped by id)."""
    if not isinstance(keys, list):
        raise ValueError("keys must be a list")
    if len(keys) > MAX_KEYS:
        raise ValueError(f"at most {MAX_KEYS} keys")
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in keys:
        if not isinstance(entry, dict):
            raise ValueError("each key must be an object")
        entry = {
            name: value for name, value in entry.items() if name not in _SECRET_FIELDS
        }
        user = _text(
            _pick(entry, "user_name", "user", "username", "UserName"),
            "user_name",
        )
        key_id = _text(
            _pick(entry, "access_key_id", "key_id", "AccessKeyId", "id"),
            "access_key_id",
            256,
        )
        status = str(_pick(entry, "status", "Status") or "active").strip().lower()
        if status not in VALID_STATUSES:
            raise ValueError("status must be active or inactive")
        created = _parse_dt(_pick(entry, "create_date", "created", "CreateDate"))
        if created is None:
            raise ValueError("create_date required (ISO timestamp)")
        last_used = _parse_dt(
            _pick(entry, "last_used_date", "last_used", "LastUsedDate")
        )
        if last_used is not None and last_used < created:
            raise ValueError("last_used_date is before create_date")
        masked = mask_key_id(key_id)
        if key_id in seen:
            continue
        seen.add(key_id)
        root = _bool(_pick(entry, "root", "is_root")) or user.lower() in _ROOT_USERS
        service = _pick(entry, "last_used_service", "service", "service_name")
        normalized.append(
            {
                "user": user,
                "key_id_masked": masked,
                "status": status,
                "root": root,
                "created": created,
                "last_used": last_used,
                "last_used_service": str(service or "")[:128],
            }
        )
    return normalized


def _finding(
    key: dict[str, Any],
    kind: str,
    severity: str,
    title: str,
    detail: str,
    recommendation: str,
    cwe: str,
    age_days: int,
    idle_days: int | None,
) -> dict[str, Any]:
    return {
        "kind": kind,
        "severity": severity,
        "user": key["user"],
        "key": key["key_id_masked"],
        "status": key["status"],
        "root": key["root"],
        "age_days": age_days,
        "idle_days": idle_days,
        "title": title,
        "detail": detail,
        "recommendation": recommendation,
        "cwe": cwe,
    }


def _findings_for(
    key: dict[str, Any],
    age_days: int,
    idle_days: int | None,
    max_age_days: int,
    unused_days: int,
) -> list[dict[str, Any]]:
    """Build finding dicts for one normalized key (single source of truth)."""
    findings: list[dict[str, Any]] = []
    if key["root"]:
        findings.append(
            _finding(
                key,
                "root_access_key",
                "CRITICAL",
                "Root account has an access key",
                f"root access key {key['key_id_masked']} is "
                f"{key['status']} and {age_days} days old",
                "Delete the root access key and use roles/temporary credentials.",
                "CWE-269",
                age_days,
                idle_days,
            )
        )
    if key["status"] == "inactive":
        findings.append(
            _finding(
                key,
                "inactive_key",
                "LOW",
                "Inactive access key still exists",
                f"inactive key {key['key_id_masked']} is {age_days} days old",
                "Delete inactive keys once no rollback window is needed.",
                "CWE-613",
                age_days,
                idle_days,
            )
        )
    elif age_days > max_age_days:
        findings.append(
            _finding(
                key,
                "stale_active_key",
                "HIGH",
                "Active access key is past the rotation window",
                f"active key {key['key_id_masked']} is {age_days} days old "
                f"(policy {max_age_days} days)",
                "Create a replacement key, verify it, then delete this one.",
                "CWE-613",
                age_days,
                idle_days,
            )
        )
    if key["status"] == "active":
        if key["last_used"] is None and age_days > unused_days:
            findings.append(
                _finding(
                    key,
                    "unused_active_key",
                    "MEDIUM",
                    "Active access key has never been used",
                    f"active key {key['key_id_masked']} has no last-used date "
                    f"after {age_days} days",
                    "Confirm no workload depends on it, then delete it.",
                    "CWE-613",
                    age_days,
                    idle_days,
                )
            )
        elif idle_days is not None and idle_days > unused_days:
            findings.append(
                _finding(
                    key,
                    "unused_active_key",
                    "MEDIUM",
                    "Active access key has been idle",
                    f"active key {key['key_id_masked']} last used "
                    f"{idle_days} days ago (policy {unused_days} days)",
                    "Confirm no workload depends on it, then delete it.",
                    "CWE-613",
                    age_days,
                    idle_days,
                )
            )
    return findings


def _audit_key(
    key: dict[str, Any],
    as_of: datetime,
    max_age_days: int,
    unused_days: int,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    age_days = max(0, (as_of - key["created"]).days)
    idle_days = max(0, (as_of - key["last_used"]).days) if key["last_used"] else None
    findings = _findings_for(key, age_days, idle_days, max_age_days, unused_days)
    severity = ""
    if findings:
        severity = max(
            (finding["severity"] for finding in findings),
            key=lambda name: _SEVERITY_RANK[name],
        )
    verdict = {
        "user": key["user"],
        "key_id_masked": key["key_id_masked"],
        "status": key["status"],
        "root": key["root"],
        "age_days": age_days,
        "idle_days": idle_days,
        "last_used_service": key["last_used_service"],
        "severity": severity,
        "findings": [finding["kind"] for finding in findings],
    }
    return verdict, findings


def analyze(
    keys: Any,
    as_of: str = "",
    max_age_days: int = DEFAULT_MAX_AGE_DAYS,
    unused_days: int = DEFAULT_UNUSED_DAYS,
) -> dict[str, Any]:
    """Audit supplied access-key metadata against an explicit as_of time."""
    if not keys:
        raise ValueError("keys required")
    if max_age_days < 1:
        raise ValueError("max_age_days must be positive")
    if unused_days < 1:
        raise ValueError("unused_days must be positive")
    as_of_dt = _parse_dt(as_of)
    if as_of_dt is None:
        raise ValueError("as_of timestamp required (ISO date)")
    normalized = normalize_keys(keys)
    if not normalized:
        raise ValueError("keys required")
    for key in normalized:
        if as_of_dt < key["created"]:
            raise ValueError(f"as_of is before create_date for {key['key_id_masked']}")

    verdicts: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for key in normalized:
        verdict, rows = _audit_key(key, as_of_dt, max_age_days, unused_days)
        verdicts.append(verdict)
        findings.extend(rows)
    findings.sort(
        key=lambda finding: (
            -_SEVERITY_RANK[finding["severity"]],
            finding["user"],
            finding["kind"],
            finding["key"],
        )
    )
    by_severity = dict.fromkeys(SEVERITIES, 0)
    for finding in findings:
        by_severity[finding["severity"]] += 1
    score = max(0, 100 - sum(_SEVERITY_PENALTY[f["severity"]] for f in findings))
    return {
        "keys": verdicts,
        "key_count": len(normalized),
        "user_count": len({key["user"] for key in normalized}),
        "users": sorted({key["user"] for key in normalized}),
        "active_count": sum(key["status"] == "active" for key in normalized),
        "inactive_count": sum(key["status"] == "inactive" for key in normalized),
        "root_count": sum(key["root"] for key in normalized),
        "stale_count": sum(
            "stale_active_key" in verdict["findings"] for verdict in verdicts
        ),
        "unused_count": sum(
            "unused_active_key" in verdict["findings"] for verdict in verdicts
        ),
        "findings": findings,
        "findings_count": len(findings),
        "by_severity": by_severity,
        "score": score,
        "oldest_key_age_days": max(verdict["age_days"] for verdict in verdicts),
        "policy": {
            "max_age_days": max_age_days,
            "unused_days": unused_days,
            "as_of": as_of_dt.date().isoformat(),
        },
        "recommendations": list(RECOMMENDATIONS),
        "read_only": True,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Map findings to engagement vuln rows (deterministic, deduped)."""
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for finding in result.get("findings") or []:
        key = str(finding.get("key") or "")
        kind = str(finding.get("kind") or "finding")
        user = str(finding.get("user") or "unknown")
        marker = (kind, user, key)
        if marker in seen:
            continue
        seen.add(marker)
        severity = str(finding.get("severity") or "LOW").upper()
        if severity not in _SEVERITY_RANK:
            severity = "LOW"
        rows.append(
            {
                "host": host,
                "name": f"IAM {kind} for {user} ({key})"[:220],
                "severity": severity,
                "module": "iam-key",
                "reference": key,
                "cwe": str(finding.get("cwe") or "CWE-613"),
                "detail": (
                    f"status={finding.get('status', '')} "
                    f"age_days={finding.get('age_days', '')} "
                    f"idle_days={finding.get('idle_days', '')} "
                    f"{finding.get('detail', '')}"
                ).strip()[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Canned access-key hygiene result for sandbox mode."""
    result = analyze(
        keys=[
            {
                "user_name": "<root_account>",
                "access_key_id": "AKIAROOTEXAMPLE0001",
                "status": "Active",
                "create_date": "2024-01-01T00:00:00Z",
                "last_used_date": "2026-11-01T00:00:00Z",
            },
            {
                "user_name": "alice",
                "access_key_id": "AKIAALICEEXAMPLE01",
                "status": "Active",
                "create_date": "2026-09-01T00:00:00Z",
                "last_used_date": "2026-11-20T00:00:00Z",
            },
            {
                "user_name": "bob",
                "access_key_id": "AKIABOBEXAMPLE0002",
                "status": "Active",
                "create_date": "2024-06-01T00:00:00Z",
            },
            {
                "user_name": "carol",
                "access_key_id": "AKIACAROLEEXAMPLE3",
                "status": "Inactive",
                "create_date": "2024-06-01T00:00:00Z",
                "last_used_date": "2024-07-01T00:00:00Z",
            },
        ],
        as_of="2026-11-27",
        max_age_days=DEFAULT_MAX_AGE_DAYS,
        unused_days=DEFAULT_UNUSED_DAYS,
    )
    result["sandbox"] = True
    return result
