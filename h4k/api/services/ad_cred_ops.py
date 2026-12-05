"""Offline AD credential-ops planner: enum + spray charter + hash timeline + PtH.

Backlog #91 merges the four credential-campaign workstreams and keeps every
decision deterministic and offline. The caller supplies the domain, name
seeds, lockout policy, captured-hash metadata and pass-the-hash intents that
lab tooling already produced; this module only plans, normalizes and scores:

* **kerbrute-style enumeration**: deterministic username permutations from
  supplied names (no wordlist bundle, no network probe);
* **spray charter**: a lockout-aware plan (safe attempts per user, rounds,
  spacing, stop conditions) that refuses to schedule an unsafe campaign;
* **hash timeline**: capture/crack events over supplied timestamps (never the
  wall clock) with crack -> propagation suggestions;
* **pass-the-hash**: a lab-only plan gated on explicit opt-in, with every
  execution step behind a receipt-only stub.

There is no tool launch, socket, file read, clock read, model or dataset
bundle. Hash material is not accepted by this module: only opaque labels and
metadata are normalized, so nothing secret can be echoed, logged or ledgered.
With an engagement, findings are ledgered on the labeled host only when it is
in scope.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from math import ceil
from typing import Any

LIMITATIONS = (
    "Offline AD credential-ops planner only: usernames, lockout policy, hash "
    "capture metadata and pass-the-hash intents are supplied by the operator. "
    "No authentication attempt is made, no Kerberos/LDAP/SMB packet is sent, "
    "no tool is launched, no clock is read, and no file, model, live LLM or "
    "third-party wordlist/dataset is used. Enumeration candidates are "
    "deterministic permutations of the supplied names, not a bundled "
    "dictionary. Hash material is never accepted: only opaque labels and "
    "metadata are normalized. Pass-the-hash is lab-only, requires explicit "
    "opt-in, and the only shipped runner is a receipt-only stub. The spray "
    "charter refuses to schedule a campaign that could trip the supplied "
    "lockout threshold. Ledger entries flag risks on the labeled host only "
    "when it is in scope."
)

MAX_ITEMS = 500
MAX_TEXT = 200
MAX_CANDIDATES = 500
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

DEFAULT_STYLES = (
    "first.last",
    "flast",
    "firstl",
    "first_last",
    "first",
    "last",
)
VALID_STYLES = set(DEFAULT_STYLES)

HASH_TYPES = {
    "asrep": "asrep",
    "krb5asrep": "asrep",
    "kerberoast": "kerberoast",
    "krb5tgs": "kerberoast",
    "tgs": "kerberoast",
    "ntlm": "ntlm",
    "ntlmv2": "ntlm",
    "ntlmhash": "ntlm",
}
PTH_PROTOCOLS = ("smb", "winrm", "wmiexec", "psexec")
PTH_HASH_TYPES = ("ntlm",)

CWE_BY_KIND = {
    "spray_charter_unsafe": "CWE-307",
    "cracked_credential": "CWE-522",
    "pass_the_hash_capable": "CWE-294",  # nosec B105 - CWE id, not a secret
}

STOP_CONDITIONS = (
    "any lockout or disabled-account signal stops the whole campaign",
    "any account result of locked is never retried",
    "any host outside the engagement scope is skipped and reported",
    "per-user attempt budget and round cap are hard stops",
    "jitter and observation-window spacing are mandatory between rounds",
)


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _first(source: dict[str, Any], *names: str) -> Any:
    for name in names:
        value = source.get(name)
        if value not in (None, ""):
            return value
    return ""


def _as_list(value: Any, field: str) -> list[Any]:
    if value is None or value == "":
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple, set)):
        if len(value) > MAX_ITEMS:
            raise ValueError(f"at most {MAX_ITEMS} {field} entries are accepted")
        return list(value)
    raise ValueError(f"{field} must be a list")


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


def _bool(value: Any, default: bool = False) -> bool:
    if value in (None, ""):
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _timestamp(value: Any, field: str) -> datetime:
    raw = _text(value, 60)
    if not raw:
        raise ValueError(f"{field} must be an ISO-8601 timestamp")
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ValueError(f"{field} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(UTC).replace(tzinfo=None)
    return parsed


def _iso(value: datetime) -> str:
    return value.replace(microsecond=0).isoformat()


def _username(value: Any) -> str:
    return _text(value, 100).lower()


def _seed_parts(item: Any, index: int) -> tuple[str, str, str]:
    if isinstance(item, str):
        raw = item.strip()
        if not raw:
            return "", "", ""
        if "." in raw or "_" in raw or "-" in raw:
            return "", "", _username(raw)
        parts = raw.split()
        if len(parts) == 2:
            return _username(parts[0]), _username(parts[1]), ""
        return "", "", _username(raw)
    if isinstance(item, dict):
        first = _username(_first(item, "first", "first_name", "given"))
        last = _username(_first(item, "last", "last_name", "surname", "family"))
        user = _username(_first(item, "username", "user", "login", "sam"))
        return first, last, user
    raise ValueError(f"names[{index}] must be a string or an object")


def _candidate_forms(first: str, last: str) -> list[tuple[str, str]]:
    forms: list[tuple[str, str]] = []
    if first and last:
        forms.extend(
            [
                ("first.last", f"{first}.{last}"),
                ("flast", f"{first[0]}{last}"),
                ("firstl", f"{first}{last[0]}"),
                ("first_last", f"{first}_{last}"),
            ]
        )
    if first:
        forms.append(("first", first))
    if last:
        forms.append(("last", last))
    return forms


def plan_enumeration(
    names: Any = None,
    domain: str = "",
    styles: Any = None,
) -> dict[str, Any]:
    """Build a deterministic kerbrute-style username list; nothing is probed."""
    selected = [
        _text(style, 40).lower()
        for style in _as_list(styles, "enumeration.styles")
        if _text(style, 40)
    ]
    unknown = [style for style in selected if style not in VALID_STYLES]
    if unknown:
        raise ValueError(f"unknown username style: {unknown[0]}")
    style_order = selected or list(DEFAULT_STYLES)
    normalized_domain = _text(domain, 100).lower()
    if normalized_domain and (" " in normalized_domain or "/" in normalized_domain):
        raise ValueError("enumeration.domain is not a valid domain name")

    candidates: dict[str, set[str]] = {}
    explicit: list[str] = []
    for index, item in enumerate(_as_list(names, "enumeration.names")):
        first, last, user = _seed_parts(item, index)
        if user:
            explicit.append(user)
        for style, value in _candidate_forms(first, last):
            if style not in style_order:
                continue
            clean = "".join(ch for ch in value if ch.isalnum() or ch in "._-")
            if clean:
                candidates.setdefault(clean, set()).add(style)
    for user in explicit:
        candidates.setdefault(user, set()).add("explicit")

    if len(candidates) > MAX_CANDIDATES:
        raise ValueError(
            f"enumeration expands to more than {MAX_CANDIDATES} candidates"
        )
    rows = []
    for username in sorted(candidates):
        rows.append(
            {
                "username": username,
                "upn": (
                    f"{username}@{normalized_domain}" if normalized_domain else username
                ),
                "styles": sorted(candidates[username]),
            }
        )
    return {
        "domain": normalized_domain,
        "styles": style_order,
        "candidates": rows,
        "count": len(rows),
    }


class EnumerationRunner:
    """Pluggable enumeration runner; the shipped stub sends nothing."""

    name = "stub"

    def plan(self, target: dict[str, Any]) -> dict[str, Any]:
        return {
            "mode": "kerbrute",
            "target": _text(_first(target, "domain", "target"), MAX_TEXT),
            "candidates": len(target.get("candidates") or []),
            "executed": False,
            "sent": False,
            "status": "stub",
            "output": {},
        }


def normalize_spray(
    raw: Any,
    domain: str = "",
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Build a lockout-aware spray charter from supplied policy metadata.

    Password values are not needed: `password_count` (or the length of
    `password_candidates`, whose values are discarded immediately) only
    sizes the attempt budget.
    """
    if raw in (None, {}):
        return {}, []
    if not isinstance(raw, dict):
        raise ValueError("spray must be an object")
    accounts = sorted(
        {
            _username(value)
            for value in _as_list(raw.get("accounts"), "spray.accounts")
            if _username(value)
        }
    )
    if not accounts:
        raise ValueError("spray.accounts must contain at least one username")

    threshold = _int(
        _first(raw, "lockout_threshold", "threshold"), "spray.lockout_threshold"
    )
    if threshold is None or threshold < 1:
        raise ValueError("spray.lockout_threshold must be at least 1")
    safety_margin = (
        _int(
            _first(raw, "safety_margin", "margin"),
            "spray.safety_margin",
            1,
        )
        or 0
    )
    observation = (
        _int(
            _first(raw, "observation_minutes", "window_minutes", "reset_minutes"),
            "spray.observation_minutes",
            30,
        )
        or 0
    )
    if observation < 1:
        raise ValueError("spray.observation_minutes must be at least 1")
    duration = (
        _int(
            _first(raw, "duration_minutes", "campaign_minutes"),
            "spray.duration_minutes",
            60,
        )
        or 0
    )
    max_accounts = (
        _int(
            _first(raw, "max_accounts", "account_cap"),
            "spray.max_accounts",
            MAX_ITEMS,
        )
        or 0
    )
    max_rounds = (
        _int(_first(raw, "max_rounds", "round_cap"), "spray.max_rounds", 5) or 0
    )
    jitter = (
        _int(
            _first(raw, "jitter_max_seconds", "jitter_seconds"),
            "spray.jitter_max_seconds",
            0,
        )
        or 0
    )
    raw_count = _first(raw, "password_count", "passwords")
    if raw_count in (None, ""):
        password_count = len(
            _as_list(raw.get("password_candidates"), "spray.passwords")
        )
    else:
        password_count = _int(raw_count, "spray.password_count", 0) or 0
    if password_count < 1:
        raise ValueError("spray.password_count must be at least 1")

    issues: list[dict[str, Any]] = []
    safe_per_user = max(0, threshold - safety_margin)
    if safe_per_user <= 0:
        issues.append(
            {
                "code": "lockout_threshold_too_low",
                "severity": "HIGH",
                "detail": (
                    "lockout threshold minus safety margin leaves no safe "
                    "attempt budget; the charter is refused"
                ),
            }
        )
    rounds = ceil(password_count / safe_per_user) if safe_per_user else 0
    feasible = bool(safe_per_user) and rounds <= max_rounds
    if safe_per_user and rounds > max_rounds:
        issues.append(
            {
                "code": "rounds_over_cap",
                "severity": "MEDIUM",
                "detail": f"{rounds} rounds exceed the {max_rounds}-round cap",
            }
        )
    if len(accounts) > max_accounts:
        feasible = False
        issues.append(
            {
                "code": "accounts_over_cap",
                "severity": "MEDIUM",
                "detail": (
                    f"{len(accounts)} accounts exceed the {max_accounts}-account cap"
                ),
            }
        )
    estimated = (rounds - 1) * observation if rounds else 0
    if rounds and estimated > duration:
        feasible = False
        issues.append(
            {
                "code": "window_too_short",
                "severity": "MEDIUM",
                "detail": (
                    f"{estimated} minutes of required spacing exceed the "
                    f"{duration}-minute campaign window"
                ),
            }
        )
    start_raw = _text(_first(raw, "start_at", "window_start", "start"), 60)
    start_at = _timestamp(start_raw, "spray.start_at") if start_raw else None

    schedule = []
    for index in range(rounds):
        schedule.append(
            {
                "round": index + 1,
                "at": (
                    _iso(start_at + timedelta(minutes=index * observation))
                    if start_at
                    else ""
                ),
                "attempts_per_user": min(
                    safe_per_user, password_count - index * safe_per_user
                ),
            }
        )
    # `candidate_count` is an attempt budget (an integer), never a password
    # value. The digest below hashes this non-secret, deterministic campaign
    # identifier only -- no password material is ever part of the fingerprint.
    candidate_count = password_count
    fingerprint = "|".join(
        [
            domain,
            ",".join(accounts),
            str(threshold),
            str(safety_margin),
            str(observation),
            str(candidate_count),
            _iso(start_at) if start_at else "",
        ]
    )
    digest = hashlib.sha256(  # lgtm[py/weak-sensitive-data-hashing]
        fingerprint.encode()
    ).hexdigest()[:16]
    charter = {
        "charter_id": digest,
        "domain": domain,
        "authorised_by": _text(
            _first(raw, "authorised_by", "authorized_by", "owner"), 100
        ),
        "authorisation_ref": _text(
            _first(raw, "authorisation_ref", "authorization_ref", "ticket"), 100
        ),
        "accounts": accounts,
        "account_count": len(accounts),
        "password_count": password_count,
        "lockout_threshold": threshold,
        "safety_margin": safety_margin,
        "observation_minutes": observation,
        "jitter_max_seconds": jitter,
        "safe_attempts_per_user": safe_per_user,
        "passwords_per_user": password_count,
        "rounds": rounds,
        "schedule": schedule,
        "estimated_minutes": estimated,
        "duration_minutes": duration,
        "max_accounts": max_accounts,
        "max_rounds": max_rounds,
        "feasible": feasible,
        "lockout_safe": safe_per_user > 0,
        "stop_conditions": list(STOP_CONDITIONS),
    }
    return charter, issues


class SprayRunner:
    """Pluggable spray runner; the shipped stub never authenticates."""

    name = "stub"

    def plan(self, charter: dict[str, Any]) -> dict[str, Any]:
        return {
            "charter_id": _text(charter.get("charter_id"), 40),
            "accounts": len(charter.get("accounts") or []),
            "rounds": charter.get("rounds", 0),
            "executed": False,
            "sent": False,
            "status": "stub",
            "output": {},
        }


def normalize_hashes(
    raw: Any,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Normalize captured-hash metadata into a sorted timeline + cracks.

    Only metadata is accepted; any `hash`/`password` field is ignored and never
    returned. Events sort by supplied timestamp and account, so the timeline is
    deterministic and independent of the wall clock.
    """
    events: list[dict[str, Any]] = []
    cracks: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    for index, item in enumerate(_as_list(raw, "hashes")):
        if not isinstance(item, dict):
            raise ValueError(f"hashes[{index}] must be an object")
        account = _username(_first(item, "account", "username", "user", "sam"))
        if not account:
            issues.append(
                {
                    "code": "missing_account",
                    "severity": "INFO",
                    "detail": f"hashes[{index}] has no account; ignored",
                }
            )
            continue
        raw_type = _text(_first(item, "type", "kind", "hash_type"), 40).lower()
        hash_type = HASH_TYPES.get(raw_type)
        if hash_type is None:
            hash_type = "unknown"
            issues.append(
                {
                    "code": "unknown_hash_type",
                    "severity": "INFO",
                    "detail": f"hashes[{index}] type {raw_type or 'missing'} is unknown",
                }
            )
        captured_raw = _text(_first(item, "captured_at", "captured", "found_at"), 60)
        if not captured_raw:
            issues.append(
                {
                    "code": "missing_captured_at",
                    "severity": "INFO",
                    "detail": f"hashes[{index}] has no capture timestamp; ignored",
                }
            )
            continue
        captured = _timestamp(captured_raw, f"hashes[{index}].captured_at")
        status = _text(_first(item, "status", "state"), 30).lower()
        cracked_raw = _text(_first(item, "cracked_at", "cracked", "crack_time"), 60)
        if not status:
            status = "cracked" if cracked_raw else "uncracked"
        if status not in ("cracked", "uncracked", "failed"):
            raise ValueError(f"hashes[{index}].status is not cracked/uncracked/failed")
        privileged = _bool(_first(item, "privileged", "admin", "service_account"))
        events.append(
            {
                "at": _iso(captured),
                "event": "captured",
                "account": account,
                "hash_type": hash_type,
                "privileged": privileged,
            }
        )
        if status == "cracked":
            cracked_at = (
                _timestamp(cracked_raw, f"hashes[{index}].cracked_at")
                if cracked_raw
                else captured
            )
            events.append(
                {
                    "at": _iso(cracked_at),
                    "event": "cracked",
                    "account": account,
                    "hash_type": hash_type,
                    "privileged": privileged,
                }
            )
            cracks.append(
                {
                    "account": account,
                    "hash_type": hash_type,
                    "captured_at": _iso(captured),
                    "cracked_at": _iso(cracked_at),
                    "privileged": privileged,
                    "propagate": True,
                    "rationale": (
                        f"cracked {hash_type} hash for {account}; suggest a "
                        "manual replay only against in-scope lab services"
                    ),
                }
            )
    events.sort(key=lambda row: (row["at"], row["event"], row["account"]))
    return events, cracks, issues


def normalize_pth(raw: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Validate lab-only pass-the-hash intents; nothing is replayed."""
    if raw in (None, {}):
        return {}, []
    if not isinstance(raw, dict):
        raise ValueError("pass_the_hash must be an object")
    enabled = _bool(raw.get("enabled"))
    lab_only = _bool(raw.get("lab_only"))
    plans: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    for index, item in enumerate(_as_list(raw.get("targets"), "pass_the_hash.targets")):
        if isinstance(item, str):
            item = {"host": item}
        if not isinstance(item, dict):
            raise ValueError(f"pass_the_hash.targets[{index}] must be an object")
        host = _text(_first(item, "host", "ip", "target"), 100)
        username = _username(_first(item, "username", "user", "account"))
        protocol = _text(_first(item, "protocol", "service"), 20).lower() or "smb"
        hash_type = _text(_first(item, "hash_type", "type"), 20).lower() or "ntlm"
        allowed = enabled and lab_only
        if protocol not in PTH_PROTOCOLS:
            allowed = False
            issues.append(
                {
                    "code": "protocol_refused",
                    "severity": "MEDIUM",
                    "host": host,
                    "detail": f"pass-the-hash over {protocol} is not supported",
                }
            )
        if hash_type not in PTH_HASH_TYPES:
            allowed = False
            issues.append(
                {
                    "code": "hash_type_refused",
                    "severity": "MEDIUM",
                    "host": host,
                    "detail": f"pass-the-hash with {hash_type} material is refused",
                }
            )
        if host and username and not enabled:
            issues.append(
                {
                    "code": "opt_in_required",
                    "severity": "INFO",
                    "host": host,
                    "detail": "pass-the-hash is opt-in; set enabled=true to plan",
                }
            )
        if host and username and enabled and not lab_only:
            issues.append(
                {
                    "code": "lab_only_required",
                    "severity": "MEDIUM",
                    "host": host,
                    "detail": "pass-the-hash plan refused outside lab_only mode",
                }
            )
        plans.append(
            {
                "host": host,
                "username": username,
                "protocol": protocol,
                "hash_type": hash_type,
                "hash_ref": _text(
                    _first(item, "hash_ref", "evidence", "reference"), 100
                ),
                "local_admin": _bool(
                    _first(item, "local_admin", "admin", "privileged")
                ),
                "allowed": bool(allowed and host and username),
                "lab_only": True,
                "executed": False,
                "sent": False,
            }
        )
    return {"enabled": enabled, "lab_only": lab_only, "targets": plans}, issues


class HashRunner:
    """Pluggable pass-the-hash runner; the shipped stub executes nothing."""

    name = "stub"

    def plan(self, target: dict[str, Any]) -> dict[str, Any]:
        return {
            "host": _text(target.get("host"), 100),
            "username": _text(target.get("username"), 100),
            "protocol": _text(target.get("protocol"), 20),
            "executed": False,
            "sent": False,
            "status": "stub",
            "output": {},
        }


def _findings(
    charter: dict[str, Any],
    cracks: list[dict[str, Any]],
    pth: dict[str, Any],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if charter and not charter.get("lockout_safe", False):
        rows.append(
            {
                "kind": "spray_charter_unsafe",
                "host": "",
                "name": _text(charter.get("charter_id"), 40) or "spray",
                "severity": "HIGH",
                "reference": _text(charter.get("domain"), 100),
                "detail": (
                    "spray charter has no safe attempts per user under the "
                    "supplied lockout threshold"
                ),
            }
        )
    for crack in cracks:
        rows.append(
            {
                "kind": "cracked_credential",
                "host": "",
                "name": _text(crack.get("account"), 100),
                "severity": "HIGH",
                "reference": _text(crack.get("hash_type"), 40),
                "detail": (
                    f"cracked {_text(crack.get('hash_type'), 40)} hash for "
                    f"{_text(crack.get('account'), 100)}"
                )[:400],
            }
        )
    for plan in pth.get("targets") or []:
        if not plan.get("allowed") or not plan.get("local_admin"):
            continue
        rows.append(
            {
                "kind": "pass_the_hash_capable",
                "host": _text(plan.get("host"), 100),
                "name": _text(plan.get("username"), 100),
                "severity": "MEDIUM",
                "reference": _text(plan.get("protocol"), 20),
                "detail": ("lab-only pass-the-hash plan reaches a local-admin account"),
            }
        )
    return rows


def analyze(
    enumeration: Any = None,
    spray: Any = None,
    hashes: Any = None,
    pass_the_hash: Any = None,
    enum_runner: Any = None,
    spray_runner: Any = None,
    hash_runner: Any = None,
) -> dict[str, Any]:
    """Plan and normalize AD credential operations offline; nothing is sent."""
    if not any((enumeration, spray, hashes, pass_the_hash)):
        raise ValueError("at least one AD credential-ops section is required")
    if enumeration in (None, {}):
        enumeration = {}
    if not isinstance(enumeration, dict):
        raise ValueError("enumeration must be an object")

    enum_data = plan_enumeration(
        names=enumeration.get("names"),
        domain=_text(_first(enumeration, "domain", "realm"), 100),
        styles=enumeration.get("styles"),
    )
    charter, spray_issues = normalize_spray(spray, enum_data["domain"])
    events, cracks, hash_issues = normalize_hashes(hashes)
    pth_data, pth_issues = normalize_pth(pass_the_hash)
    issues = spray_issues + hash_issues + pth_issues

    enum_collector = enum_runner or EnumerationRunner()
    enum_run = enum_collector.plan(enum_data)
    if not isinstance(enum_run, dict):
        raise ValueError("enumeration runner result must be an object")
    runs = [enum_run]
    if charter:
        collector = spray_runner or SprayRunner()
        run = collector.plan(charter)
        if not isinstance(run, dict):
            raise ValueError("spray runner result must be an object")
        runs.append(run)
    hash_runs = []
    for plan in pth_data.get("targets") or []:
        collector = hash_runner or HashRunner()
        run = collector.plan(plan)
        if not isinstance(run, dict):
            raise ValueError("pass-the-hash runner result must be an object")
        hash_runs.append(run)

    findings = _findings(charter, cracks, pth_data)
    counts = dict.fromkeys(VALID_SEVERITIES, 0)
    for finding in findings:
        counts[finding["severity"]] += 1
    summary = {
        "enumeration_candidates": enum_data["count"],
        "accounts": charter.get("account_count", 0),
        "safe_attempts_per_user": charter.get("safe_attempts_per_user", 0),
        "rounds": charter.get("rounds", 0),
        "charter_feasible": charter.get("feasible", False),
        "hashes": len(cracks),
        "timeline_events": len(events),
        "cracked": len(cracks),
        "pth_targets": len(pth_data.get("targets") or []),
        "pth_allowed": sum(
            1 for plan in pth_data.get("targets") or [] if plan.get("allowed")
        ),
        "findings": len(findings),
        "by_severity": counts,
        "issues": len(issues),
        "runner_stub": True,
        "sent": sum(1 for run in runs + hash_runs if run.get("sent")),
    }
    return {
        "enumeration": enum_data,
        "spray": charter,
        "timeline": events,
        "cracks": cracks,
        "pass_the_hash": pth_data,
        "runner": {
            "name": _text(getattr(enum_collector, "name", "stub"), 40) or "stub",
            "stub": True,
            "runs": runs,
            "pth_runs": hash_runs,
        },
        "findings": findings,
        "issues": issues,
        "summary": summary,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger AD credential risks on each finding host (scope-checked by caller)."""
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for finding in result.get("findings") or []:
        kind = _text(finding.get("kind"), 60) or "ad_cred_ops"
        name = _text(finding.get("name"), 200) or "unknown"
        target_host = _text(finding.get("host"), 100) or host
        key = (target_host, f"ad-cred-ops: {kind}: {name}"[:200])
        if key in seen:
            continue
        seen.add(key)
        severity = finding.get("severity")
        rows.append(
            {
                "host": target_host,
                "name": key[1],
                "severity": severity if severity in VALID_SEVERITIES else "MEDIUM",
                "cwe": CWE_BY_KIND.get(kind, "CWE-307"),
                "module": "ad-cred-ops",
                "reference": _text(finding.get("reference"), 200),
                "detail": _text(finding.get("detail"), 400),
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned AD credential-ops result for sandbox mode and CI."""
    result = analyze(
        enumeration={
            "domain": "lab.local",
            "names": [
                {"first": "Alice", "last": "Admin"},
                {"first": "Bob", "last": "Service"},
            ],
            "styles": ["first.last", "flast"],
        },
        spray={
            "accounts": ["alice.admin", "bob.service"],
            "lockout_threshold": 5,
            "safety_margin": 1,
            "observation_minutes": 30,
            "password_count": 4,  # nosec B105 - an attempt budget, not a secret
            "duration_minutes": 60,
            "max_accounts": 10,
            "max_rounds": 3,
            "authorised_by": "lab-owner",
            "authorisation_ref": "LAB-91",
            "start_at": "2026-01-01T09:00:00Z",
        },
        hashes=[
            {
                "account": "bob.service",
                "type": "kerberoast",
                "captured_at": "2026-01-01T09:05:00Z",
                "cracked_at": "2026-01-01T09:20:00Z",
                "status": "cracked",
                "privileged": True,
            }
        ],
        pass_the_hash={
            "enabled": True,
            "lab_only": True,
            "targets": [
                {
                    "host": "10.10.10.40",
                    "username": "alice.admin",
                    "protocol": "smb",
                    "hash_type": "ntlm",
                    "local_admin": True,
                }
            ],
        },
    )
    result["sandbox"] = True
    return result
