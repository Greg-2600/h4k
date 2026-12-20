"""S3 bucket policy linter (Backlog #51).

Offline, read-only audit over bucket policies and ACLs the operator supplies —
for example the JSON from ``aws s3api get-bucket-policy`` and
``get-bucket-acl`` captured during an authorized review. Nothing here calls an
S3 endpoint, lists a bucket, downloads an object or writes a file.

What it answers:

* **Anonymous exposure** — an ``Allow`` statement whose ``Principal`` is ``*``
  grants anyone on the internet the listed S3 actions. Read actions are HIGH;
  write/delete (or ``s3:*``/``*``) are CRITICAL.
* **Any-AWS-account exposure** — ``Principal: {"AWS": "*"}`` grants every AWS
  account, one notch below anonymous but still a public-data finding.
* **Public ACLs** — grants to the ``AllUsers`` group are public; grants to
  ``AuthenticatedUsers`` are open to any AWS account.
* **Condition quality** — ``aws:SourceVpce``/``aws:SourceVpc``,
  ``aws:PrincipalOrgID``/``aws:PrincipalAccount``/``aws:PrincipalArn`` and a
  specific ``IpAddress``/``aws:SourceIp`` range genuinely restrict a statement.
  A ``0.0.0.0/0`` range, or ``aws:SecureTransport`` alone, does not: the
  statement is still anonymous exposure.
* **Public access block** — the four account/bucket switches are honoured.
  Exposure that is currently blocked is reported as a LOW informational finding
  (remove the policy anyway) instead of a live public-bucket finding.

Policy bodies are never echoed: findings name the bucket, the principal class,
the action class and how many statements matched. Conditions, account ids and
object paths are not copied into verdicts, findings or ledger rows.

The audit is deterministic: it reads only the supplied structure and never the
wall clock. Sandbox mode returns a canned result without parsing the request.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import logging
from typing import Any

logger = logging.getLogger("h4k.s3_policy_lint")

LIMITATIONS = (
    "Offline policy lint only: verdicts reflect the supplied bucket policy, ACL "
    "and public-access-block configuration. No S3/STS/IAM endpoint is contacted, "
    "no bucket is listed and no object is read. Effective permissions can also "
    "come from IAM identity policies, bucket-owner-enforced object ownership and "
    "account-level S3 Block Public Access, none of which are modelled here. "
    "Findings are review leads: confirm with get-bucket-policy-status before "
    "changing anything."
)

MAX_BUCKETS = 500
MAX_POLICY_BYTES = 128_000
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_SEVERITY_RANK = {name: len(SEVERITIES) - rank for rank, name in enumerate(SEVERITIES)}
_SEVERITY_PENALTY = {"CRITICAL": 30, "HIGH": 15, "MEDIUM": 8, "LOW": 3}

PAB_FLAGS = (
    "blockpublicacls",
    "ignorepublicacls",
    "blockpublicpolicy",
    "restrictpublicbuckets",
)

RECOMMENDATIONS = (
    "Remove anonymous principals from bucket policies; grant named roles or "
    "accounts instead.",
    "Use aws:SourceVpce/aws:SourceVpc or aws:PrincipalOrgID conditions when a "
    "workload genuinely needs broad access, and verify them with "
    "get-bucket-policy-status.",
    "Replace public ACLs with bucket-owner-enforced ownership and policy-based "
    "access; the AllUsers and AuthenticatedUsers groups have no place on a "
    "private bucket.",
    "Enable all four S3 Block Public Access switches at the bucket and account "
    "level as a backstop.",
    "Keep aws:SecureTransport denies — they protect data in transit but do not "
    "make an otherwise public statement private.",
)

_ACL_GROUP_URIS = {
    "http://acs.amazonaws.com/groups/global/allusers": "allusers",
    "http://acs.amazonaws.com/groups/global/authenticatedusers": "authenticatedusers",
    "allusers": "allusers",
    "everyone": "allusers",
    "authenticatedusers": "authenticatedusers",
}

_ACL_ALIASES = {
    "all": "allusers",
    "allusers": "allusers",
    "everyone": "allusers",
    "public": "allusers",
    "any": "allusers",
    "authenticated": "authenticatedusers",
    "authenticatedusers": "authenticatedusers",
    "anyawsaccount": "authenticatedusers",
}

_WRITE_ACL_PERMISSIONS = frozenset({"WRITE", "WRITE_ACP", "FULL_CONTROL"})
_VALID_ACL_PERMISSIONS = frozenset(
    {"READ", "WRITE", "READ_ACP", "WRITE_ACP", "FULL_CONTROL"}
)

_WRITE_ACTION_PATTERNS = (
    "s3:put*",
    "s3:delete*",
    "s3:create*",
    "s3:restore*",
    "s3:replicate*",
    "s3:update*",
    "s3:abortmultipartupload",
    "s3:bypassgovernanceretention",
)
_WILDCARD_ACTIONS = frozenset({"*", "s3:*"})

_RESTRICTING_KEYS = frozenset(
    {
        "aws:sourcevpce",
        "aws:sourcevpc",
        "aws:principalorgid",
        "aws:principalaccount",
        "aws:principalarn",
    }
)
_POSITIVE_OPERATORS = frozenset(
    {"stringequals", "stringlike", "arnequals", "arnlike", "ipaddress"}
)


def _get(mapping: dict[str, Any], name: str) -> Any:
    """Case-insensitive key lookup for AWS-shaped policy documents."""
    wanted = name.lower()
    for key, value in mapping.items():
        if str(key).lower() == wanted:
            return value
    return None


def _bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y"}
    return bool(value)


def _text(value: Any, field: str, limit: int = 255) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string")
    text = value.strip()
    if not text:
        raise ValueError(f"{field} required")
    if len(text) > limit:
        raise ValueError(f"{field} too long")
    return text


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value if isinstance(item, (str, int))]
    return []


def _cidr_allows_all(value: str) -> bool:
    """True when a source-IP entry does not restrict access (fail open)."""
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return True
    return network.prefixlen == 0


def _is_restricted(condition: Any) -> bool:
    """True only for conditions that genuinely narrow who can use a statement."""
    if not isinstance(condition, dict):
        return False
    for operator, entries in condition.items():
        if not isinstance(entries, dict):
            continue
        op = str(operator).rsplit(":", maxsplit=1)[-1].strip().lower()
        if op not in _POSITIVE_OPERATORS:
            continue
        for key, values in entries.items():
            lowered = str(key).lower()
            if lowered in _RESTRICTING_KEYS:
                return True
            if lowered == "aws:sourceip" and op == "ipaddress":
                cidrs = _string_list(values)
                if cidrs and not any(_cidr_allows_all(cidr) for cidr in cidrs):
                    return True
    return False


def _principal_class(statement: dict[str, Any]) -> str:
    """Classify a statement principal: anonymous, any_aws, specific or none."""
    principal = _get(statement, "principal")
    if principal is None or principal == {} or principal == []:
        return "none"
    if isinstance(principal, str):
        return "anonymous" if principal.strip() == "*" else "specific"
    if isinstance(principal, dict):
        for key, value in principal.items():
            values = value if isinstance(value, list) else [value]
            if any(str(item).strip() == "*" for item in values):
                return "any_aws" if str(key).lower() == "aws" else "anonymous"
    return "specific"


def _action_class(actions: Any) -> str:
    """Return read or write for an Allow statement's action list."""
    names = _string_list(actions)
    if not names:
        return "read"
    for name in names:
        lowered = name.strip().lower()
        if lowered in _WILDCARD_ACTIONS:
            return "write"
        if any(fnmatch.fnmatch(lowered, pattern) for pattern in _WRITE_ACTION_PATTERNS):
            return "write"
    return "read"


def _load_policy(value: Any) -> dict[str, Any] | None:
    if value in (None, ""):
        return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if len(text.encode("utf-8")) > MAX_POLICY_BYTES:
            raise ValueError("policy too large")
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"policy is not valid JSON: {exc.msg}") from exc
    else:
        parsed = value
    if not isinstance(parsed, dict):
        raise ValueError("policy must be a JSON object")
    return parsed


def _policy_statements(policy: dict[str, Any]) -> list[dict[str, Any]]:
    statements = _get(policy, "statement")
    if statements is None:
        raise ValueError("policy.Statement required")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        raise ValueError("policy.Statement must be an object or list")
    result: list[dict[str, Any]] = []
    for statement in statements:
        if not isinstance(statement, dict):
            raise ValueError("each policy statement must be an object")
        result.append(statement)
    return result


def _acl_grants(value: Any) -> list[dict[str, Any]]:
    if value in (None, ""):
        return []
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError as exc:
            raise ValueError("acl must be a list of grants") from exc
    if isinstance(value, dict):
        value = _get(value, "grants") or []
    if not isinstance(value, list):
        raise ValueError("acl must be a list of grants")
    grants: list[dict[str, Any]] = []
    for grant in value:
        if not isinstance(grant, dict):
            raise ValueError("each ACL grant must be an object")
        grants.append(grant)
    for grant in grants:
        _grant_permission(grant)
    return grants


def _grant_class(grant: dict[str, Any]) -> str:
    grantee = _get(grant, "grantee")
    raw: list[str] = []
    if isinstance(grantee, dict):
        for name in ("URI", "uri", "Group", "group", "DisplayName", "display_name"):
            found = _get(grantee, name)
            if isinstance(found, str):
                raw.append(found)
        grantee_type = _get(grantee, "Type") or _get(grantee, "type")
        if isinstance(grantee_type, str):
            raw.append(grantee_type)
    elif isinstance(grantee, str):
        raw.append(grantee)
    for name in ("uri", "group", "type", "name"):
        found = _get(grant, name)
        if isinstance(found, str):
            raw.append(found)
    for item in raw:
        lowered = item.strip().lower()
        if lowered in _ACL_GROUP_URIS:
            return _ACL_GROUP_URIS[lowered]
        compact = lowered.replace(" ", "").replace("-", "").replace("_", "")
        if compact in _ACL_ALIASES:
            return _ACL_ALIASES[compact]
    return "specific"


def _grant_permission(grant: dict[str, Any]) -> str:
    value = _get(grant, "permission")
    if not isinstance(value, str):
        raise ValueError("ACL grant permission must be a string")
    permission = value.strip().upper()
    if permission not in _VALID_ACL_PERMISSIONS:
        raise ValueError(f"unknown ACL permission {permission}")
    return permission


def normalize_buckets(buckets: Any) -> list[dict[str, Any]]:
    """Validate and normalize supplied bucket descriptions (deduped by name)."""
    if not isinstance(buckets, list):
        raise ValueError("buckets must be a list")
    if len(buckets) > MAX_BUCKETS:
        raise ValueError(f"at most {MAX_BUCKETS} buckets")
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in buckets:
        if not isinstance(entry, dict):
            raise ValueError("each bucket must be an object")
        name = _text(_get(entry, "name") or _get(entry, "bucket"), "name")
        if name in seen:
            continue
        seen.add(name)
        policy = _load_policy(_get(entry, "policy"))
        statements = _policy_statements(policy) if policy is not None else []
        grants = _acl_grants(_get(entry, "acl") or _get(entry, "grants"))
        pab = _get(entry, "public_access_block")
        if pab is None:
            pab = _get(entry, "publicAccessBlock")
        if pab in (None, ""):
            pab = {}
        elif isinstance(pab, str):
            try:
                pab = json.loads(pab)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"public_access_block is not valid JSON: {exc.msg}"
                ) from exc
        if not isinstance(pab, dict):
            raise ValueError("public_access_block must be an object")
        flags = {flag: _bool(_get(pab, flag)) for flag in PAB_FLAGS}
        normalized.append(
            {
                "name": name,
                "statements": statements,
                "grants": grants,
                "block_public_acls": flags["blockpublicacls"]
                or flags["ignorepublicacls"],
                "block_public_policy": flags["blockpublicpolicy"]
                or flags["restrictpublicbuckets"],
            }
        )
    return normalized


def _finding(
    bucket: str,
    kind: str,
    severity: str,
    title: str,
    detail: str,
    recommendation: str,
    counts: dict[str, Any],
) -> dict[str, Any]:
    payload = {
        "bucket": bucket,
        "kind": kind,
        "severity": severity,
        "title": title,
        "detail": detail,
        "recommendation": recommendation,
        "cwe": "CWE-732",
    }
    payload.update(counts)
    return payload


def _policy_findings(bucket: dict[str, Any]) -> list[dict[str, Any]]:
    """Aggregate unrestricted Allow statements into one finding per class."""
    anonymous: dict[str, int] = {}
    any_aws: dict[str, int] = {}
    not_principal = 0
    for statement in bucket["statements"]:
        effect = str(_get(statement, "effect") or "Allow").strip().lower()
        if effect != "allow":
            continue
        actions = _get(statement, "action") or _get(statement, "notaction")
        principal = _principal_class(statement)
        if principal in {"none", "specific"}:
            if _get(statement, "notprincipal") is not None:
                not_principal += 1
            continue
        if _is_restricted(_get(statement, "condition")):
            continue
        action_class = _action_class(actions)
        target = anonymous if principal == "anonymous" else any_aws
        target[action_class] = target.get(action_class, 0) + 1

    findings: list[dict[str, Any]] = []
    for action_class, count in sorted(anonymous.items()):
        severity = "CRITICAL" if action_class == "write" else "HIGH"
        verb = "write" if action_class == "write" else "read"
        findings.append(
            _finding(
                bucket["name"],
                "public_policy",
                severity,
                "Bucket policy grants anonymous access",
                f"{count} unrestricted Allow statement(s) grant public {verb} "
                "access",
                "Remove the anonymous principal or add a VPC/org restriction.",
                {"action_class": action_class, "statements": count},
            )
        )
    for action_class, count in sorted(any_aws.items()):
        severity = "HIGH" if action_class == "write" else "MEDIUM"
        verb = "write" if action_class == "write" else "read"
        findings.append(
            _finding(
                bucket["name"],
                "cross_account_policy",
                severity,
                "Bucket policy grants every AWS account access",
                f"{count} unrestricted Allow statement(s) grant any AWS account "
                f"{verb} access",
                "Replace AWS '*' with named account ids, roles or an org condition.",
                {"action_class": action_class, "statements": count},
            )
        )
    if not_principal:
        findings.append(
            _finding(
                bucket["name"],
                "not_principal_allow",
                "MEDIUM",
                "Allow statement uses NotPrincipal",
                f"{not_principal} Allow statement(s) rely on NotPrincipal, which "
                "can grant everyone outside the exclusion",
                "Use Principal with an explicit allow-list and a separate Deny.",
                {"statements": not_principal},
            )
        )
    return findings


def _acl_findings(bucket: dict[str, Any]) -> list[dict[str, Any]]:
    counts: dict[tuple[str, str], int] = {}
    for grant in bucket["grants"]:
        grantee = _grant_class(grant)
        if grantee == "specific":
            continue
        permission = _grant_permission(grant)
        counts[(grantee, permission)] = counts.get((grantee, permission), 0) + 1

    findings: list[dict[str, Any]] = []
    for (grantee, permission), count in sorted(counts.items()):
        write = permission in _WRITE_ACL_PERMISSIONS
        if grantee == "allusers":
            severity = "CRITICAL" if write else "HIGH"
            kind = "public_acl"
            title = "Bucket ACL grants public access"
            subject = "anonymous users"
        else:
            severity = "HIGH" if write else "MEDIUM"
            kind = "authenticated_users_acl"
            title = "Bucket ACL grants every AWS account access"
            subject = "authenticated AWS accounts"
        findings.append(
            _finding(
                bucket["name"],
                kind,
                severity,
                title,
                f"{count} ACL grant(s) give {subject} {permission} access",
                "Replace the public/authenticated ACL with policy-based access "
                "and enable Object Ownership.",
                {"permission": permission, "grants": count},
            )
        )
    return findings


def _audit_bucket(
    bucket: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    policy_findings = _policy_findings(bucket)
    acl_findings = _acl_findings(bucket)
    findings: list[dict[str, Any]] = []
    blocked = False

    if policy_findings:
        if bucket["block_public_policy"]:
            blocked = True
            findings.append(
                _finding(
                    bucket["name"],
                    "blocked_public_policy",
                    "LOW",
                    "Public bucket policy is blocked by public access block",
                    "A public policy statement exists but BlockPublicPolicy/"
                    "RestrictPublicBuckets currently neutralizes it",
                    "Delete the public statement rather than relying on the block.",
                    {"statements": len(policy_findings)},
                )
            )
        else:
            findings.extend(policy_findings)
    if acl_findings:
        if bucket["block_public_acls"]:
            blocked = True
            findings.append(
                _finding(
                    bucket["name"],
                    "blocked_public_acl",
                    "LOW",
                    "Public ACL is blocked by public access block",
                    "A public ACL grant exists but BlockPublicAcls/"
                    "IgnorePublicAcls currently neutralizes it",
                    "Remove the grant and enable Object Ownership.",
                    {"grants": len(acl_findings)},
                )
            )
        else:
            findings.extend(acl_findings)

    public = any(
        finding["kind"]
        in {
            "public_policy",
            "cross_account_policy",
            "not_principal_allow",
            "public_acl",
            "authenticated_users_acl",
        }
        for finding in findings
    )
    severity = ""
    if findings:
        severity = max(
            (finding["severity"] for finding in findings),
            key=lambda name: _SEVERITY_RANK[name],
        )
    verdict = {
        "bucket": bucket["name"],
        "public": public,
        "blocked": blocked and not public,
        "severity": severity,
        "findings": [finding["kind"] for finding in findings],
    }
    return verdict, findings


def analyze(buckets: Any) -> dict[str, Any]:
    """Lint supplied bucket policies, ACLs and public-access-block flags."""
    if not buckets:
        raise ValueError("buckets required")
    normalized = normalize_buckets(buckets)
    if not normalized:
        raise ValueError("buckets required")

    verdicts: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for bucket in normalized:
        verdict, rows = _audit_bucket(bucket)
        verdicts.append(verdict)
        findings.extend(rows)
    findings.sort(
        key=lambda finding: (
            -_SEVERITY_RANK[finding["severity"]],
            finding["bucket"],
            finding["kind"],
        )
    )

    by_severity = dict.fromkeys(SEVERITIES, 0)
    for finding in findings:
        by_severity[finding["severity"]] += 1
    unblocked = [
        finding for finding in findings if not finding["kind"].startswith("blocked_")
    ]
    score = max(0, 100 - sum(_SEVERITY_PENALTY[f["severity"]] for f in unblocked))

    def flagged(*kinds: str) -> int:
        return sum(
            any(kind in verdict["findings"] for kind in kinds) for verdict in verdicts
        )

    return {
        "buckets": verdicts,
        "bucket_count": len(normalized),
        "public_count": sum(verdict["public"] for verdict in verdicts),
        "public_policy_count": flagged("public_policy"),
        "public_acl_count": flagged("public_acl"),
        "cross_account_count": flagged("cross_account_policy"),
        "blocked_count": sum(verdict["blocked"] for verdict in verdicts),
        "findings": findings,
        "findings_count": len(findings),
        "by_severity": by_severity,
        "score": score,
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
        bucket = str(finding.get("bucket") or "unknown")
        kind = str(finding.get("kind") or "finding")
        marker = (
            bucket,
            kind,
            str(finding.get("action_class") or finding.get("permission") or ""),
        )
        if marker in seen:
            continue
        seen.add(marker)
        severity = str(finding.get("severity") or "LOW").upper()
        if severity not in _SEVERITY_RANK:
            severity = "LOW"
        rows.append(
            {
                "host": host,
                "name": f"S3 {kind} on {bucket}"[:220],
                "severity": severity,
                "module": "s3-policy",
                "reference": bucket,
                "cwe": str(finding.get("cwe") or "CWE-732"),
                "detail": str(finding.get("detail") or "")[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Canned bucket-policy lint result for sandbox mode."""
    result = analyze(
        buckets=[
            {
                "name": "demo-public-read",
                "policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "s3:GetObject",
                            "Resource": "arn:aws:s3:::demo-public-read/*",
                        }
                    ],
                },
            },
            {
                "name": "demo-public-write",
                "policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "s3:*",
                            "Resource": "arn:aws:s3:::demo-public-write/*",
                        }
                    ],
                },
            },
            {
                "name": "demo-acl",
                "acl": [
                    {
                        "grantee": "AllUsers",
                        "permission": "READ",
                    }
                ],
            },
            {
                "name": "demo-private",
                "public_access_block": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            },
        ]
    )
    result["sandbox"] = True
    return result
