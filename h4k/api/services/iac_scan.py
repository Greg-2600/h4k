"""Offline IaC/Terraform misconfiguration scan (Backlog #49).

Infrastructure-as-code is where a lab's real exposure is declared: a world-open
security group, a public bucket ACL, an unencrypted database or a wildcard IAM
policy. This module audits **operator-supplied** Terraform/HCL (and `.tf.json`)
text and never plans, applies or contacts a provider.

Checks (line-oriented so heredocs and interpolations do not break parsing):

* **network exposure** — `0.0.0.0/0` / `::/0` ingress on a security group
  (admin ports and "all traffic" are CRITICAL);
* **storage exposure** — public-read/public-write S3 ACLs, disabled
  public-access-block switches, publicly accessible databases, explicitly
  unencrypted volumes/databases and public IP association;
* **identity exposure** — wildcard IAM `Action` and wildcard `Principal`;
* **hardening** — disabled deletion protection and literal secrets in
  secret-style attributes.

Secret *values* are never accepted, echoed, hashed or stored: findings carry
the key name and file/line only. Findings ledger as engagement vulns on the
labeled host when `engagement_id` is given (scope-enforced). Sandbox mode
returns a canned result. There is no planner, provider call, socket, process
launch, file read, clock, model or dataset bundle.
"""

from __future__ import annotations

import re
from typing import Any

LIMITATIONS = (
    "Offline IaC audit only: Terraform/HCL files are supplied by the operator "
    "as text. This module does not run `terraform plan/apply`, resolve "
    "variables, modules or data sources, contact a provider, open a socket, "
    "start a process, read a file, touch the clock, call a model or bundle a "
    "dataset. Matching is line-oriented, so a value assembled across several "
    "lines or produced by a function/loop is not resolved and the real plan "
    "can still differ from what these files appear to say. Port and CIDR "
    "context is inferred from nearby lines, so an unusual block layout can "
    "change the reported severity. Secret values are never accepted, echoed, "
    "hashed or stored — findings report the key name and file/line only. "
    "Ledger entries are recorded on the labeled host only when it is in scope."
)

MAX_FILES = 100
MAX_CONTENT = 200_000
MAX_PATH = 300
MAX_TARGETS = 20

VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_ORDER = {name: index for index, name in enumerate(VALID_SEVERITIES)}
SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 2, "INFO": 0}

_BUNDLE_RE = re.compile(r"^===\s*(.+?)\s*===$")
_RESOURCE_RE = re.compile(r'^\s*(resource|data|module)\s+"([^"]+)"(?:\s+"([^"]+)")?')
_KV_RE = re.compile(r'^\s*"?([A-Za-z0-9_.\-/]+)"?\s*[:=]\s*(.+?)\s*$')
_OPEN_CIDR_RE = re.compile(r"(?:^|[\[\s\"',])(0\.0\.0\.0/0|::/0)(?:$|[\]\s\"',])")
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")
_CREDENTIAL_URL_RE = re.compile(r"[a-z][a-z0-9+.\-]*://[^\s:@/]+:[^\s@/]+@")
_PORT_RE = re.compile(r"\b(?:from_port|to_port|port)\s*[:=]\s*(\d{1,5})\b")
_PROTOCOL_RE = re.compile(r'\bprotocol\s*[:=]\s*"?(-1|all)"?', re.IGNORECASE)

SECRET_WORDS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "privatekey",
    "clientsecret",
    "credential",
    "authkey",
    "signingkey",
    "encryptionkey",
    "licensekey",
)
# A key that merely *references* a secret (or points at where one lives) is
# not a hardcoded secret.
REFERENCE_SUFFIXES = (
    "name",
    "ref",
    "refs",
    "arn",
    "id",
    "ids",
    "path",
    "file",
    "version",
    "policy",
    "type",
    "provider",
    "endpoint",
    "url",
    "uri",
)
# Values shaped like a reference/expression are resolved at plan time, not
# committed literals.
_REFERENCE_PREFIXES = (
    "var.",
    "local.",
    "module.",
    "data.",
    "each.",
    "count.",
    "path.",
    "terraform.",
    "self.",
)

# kind -> (title, severity, category, detail, remediation, ATT&CK, CWE)
FINDING_META: dict[str, tuple[str, str, str, str, str, str, str]] = {
    "open_ingress": (
        "Security group allows world ingress",
        "HIGH",
        "network",
        "An ingress rule accepts traffic from `0.0.0.0/0` or `::/0`, so the "
        "service is reachable from the internet (or any peer on the network).",
        "Restrict the CIDR to known management ranges or front the service "
        "with an authenticated proxy.",
        "T1190",
        "CWE-284",
    ),
    "open_ingress_admin": (
        "Security group exposes an admin/all-ports service to the world",
        "CRITICAL",
        "network",
        "A world-open ingress rule includes an administrative port (SSH/RDP) "
        "or permits all protocols/ports, giving anyone a direct brute-force "
        "or exploit path.",
        "Restrict the CIDR immediately, allow only the required port and "
        "require a bastion/VPN for administration.",
        "T1133",
        "CWE-284",
    ),
    "public_acl": (
        "Bucket ACL grants public read",
        "HIGH",
        "storage",
        "The bucket ACL grants `AllUsers` read access, so objects can be "
        "listed/downloaded without authentication.",
        "Use `private` and serve objects through an authenticated "
        "distribution or signed URLs.",
        "T1530",
        "CWE-732",
    ),
    "public_acl_write": (
        "Bucket ACL grants public write",
        "CRITICAL",
        "storage",
        "The bucket ACL grants `AllUsers` write access, so anyone can "
        "overwrite or poison objects served from it.",
        "Set the ACL to `private` and block public ACLs at the account level.",
        "T1530",
        "CWE-732",
    ),
    "public_access_block_disabled": (
        "S3 public access block switch is disabled",
        "MEDIUM",
        "storage",
        "A public-access-block switch is explicitly `false`, so future "
        "policies/ACLs can expose the bucket even if it is private today.",
        "Enable all four public-access-block switches unless there is a "
        "documented exception.",
        "T1530",
        "CWE-732",
    ),
    "publicly_accessible_database": (
        "Database is publicly accessible",
        "HIGH",
        "storage",
        "`publicly_accessible = true` assigns a public endpoint, exposing the "
        "database to internet scanning and credential attacks.",
        "Set `publicly_accessible = false` and reach the database through the "
        "private network.",
        "T1133",
        "CWE-284",
    ),
    "unencrypted_storage": (
        "Storage encryption is explicitly disabled",
        "MEDIUM",
        "storage",
        "`storage_encrypted = false` / `encrypted = false` means data at rest "
        "is readable from a stolen snapshot or disk.",
        "Enable provider-managed or customer-managed encryption at rest.",
        "T1530",
        "CWE-311",
    ),
    "public_ip": (
        "Instance/subnet assigns public IPs",
        "MEDIUM",
        "network",
        "`associate_public_ip_address` / `map_public_ip_on_launch` is `true`, "
        "so every instance gets an internet-routable address.",
        "Disable automatic public IPs and use a load balancer or NAT gateway.",
        "T1133",
        "CWE-284",
    ),
    "wildcard_iam_action": (
        "IAM policy allows a wildcard action",
        "HIGH",
        "identity",
        'An IAM policy grants `Action: "*"`, so a compromised principal has '
        "every API permission on the account.",
        "Enumerate the required actions and grant least privilege.",
        "T1078.004",
        "CWE-269",
    ),
    "wildcard_principal": (
        "IAM policy trusts a wildcard principal",
        "HIGH",
        "identity",
        'A resource/trust policy allows `Principal: "*"`, so any AWS account '
        "or anonymous caller can assume/use the resource.",
        "Replace the wildcard with explicit account, role or service "
        "principals (and conditions).",
        "T1078.004",
        "CWE-269",
    ),
    "hardcoded_secret": (
        "Secret is hardcoded in infrastructure code",
        "HIGH",
        "secrets",
        "A password/token/key-style attribute is a literal in the IaC, so "
        "anyone with repository access has the credential and every apply "
        "ships it unchanged.",
        "Source the value from a secret manager/variable and rotate the "
        "exposed credential.",
        "T1552.001",
        "CWE-798",
    ),
    "deletion_protection_disabled": (
        "Deletion protection is disabled",
        "LOW",
        "hardening",
        "`deletion_protection`/`enable_deletion_protection` is `false`, so an "
        "accidental or malicious destroy permanently removes the resource.",
        "Enable deletion protection for stateful resources.",
        "T1485",
        "CWE-693",
    ),
}


def _text(value: Any, limit: int = MAX_CONTENT) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _scalar(value: str) -> str:
    """Return a stripped scalar with comments, punctuation and quotes removed."""
    text = value.strip()
    for marker in (" #", "\t#", " //", "\t//"):
        if marker in text:
            text = text.split(marker, 1)[0]
    return text.strip().rstrip(",").strip().strip("'\"").strip()


def _literal(value: str) -> bool:
    """True when a scalar is a concrete value, not a reference/expression."""
    text = _scalar(value)
    if not text:
        return False
    if any(token in text for token in ("${", "{{", "}}", "%{")):
        return False
    if text.startswith(_REFERENCE_PREFIXES):
        return False
    if re.match(r"^[A-Za-z_][A-Za-z0-9_-]*\.", text):
        return False
    lowered = text.lower()
    return lowered not in ("", "~", "null", "none", "true", "false", "[]", "{}")


def _normalized_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _secret_key(key: str) -> bool:
    normalized = _normalized_key(key)
    if not normalized:
        return False
    if any(normalized.endswith(suffix) for suffix in REFERENCE_SUFFIXES):
        return False
    return any(word in normalized for word in SECRET_WORDS)


def _file_kind(path: str) -> str:
    lowered = path.lower()
    if lowered.endswith(".tf.json"):
        return "terraform-json"
    if lowered.endswith((".tf", ".tfvars", ".hcl")):
        return "terraform"
    if lowered.endswith(".json"):
        return "json"
    return "other"


def _resource_label(kind: str, rtype: str, rname: str) -> str:
    if kind == "resource":
        return f"{rtype}.{rname}" if rname else rtype
    return f"{kind}.{rtype}"


def _cidrs(value: str) -> list[str]:
    return sorted(set(_OPEN_CIDR_RE.findall(value)))


def _tokens(value: str) -> set[str]:
    """Split a scalar/list/JSON value into bare tokens (`"*"`, `"s3:*"`)."""
    cleaned = value.strip().strip("[]")
    return {
        token.strip().strip("'\"").strip()
        for token in re.split(r"[,\s]+", cleaned)
        if token.strip().strip("'\"")
    }


def parse_bundle(bundle: str) -> list[dict[str, str]]:
    """Split a pasted bundle into `[{path, content}]` on `=== path ===` lines."""
    files: list[dict[str, str]] = []
    current: list[str] = []
    path = "main.tf"
    seen_header = False
    for line in (bundle or "").splitlines():
        match = _BUNDLE_RE.match(line.strip())
        if match:
            if seen_header or "\n".join(current).strip():
                files.append({"path": path, "content": "\n".join(current)})
            path = match.group(1).strip() or "main.tf"
            current = []
            seen_header = True
        else:
            current.append(line)
    if seen_header or "\n".join(current).strip():
        files.append({"path": path, "content": "\n".join(current)})
    return [entry for entry in files if entry["content"].strip()]


def normalize_files(
    files: Any = None, bundle: str = ""
) -> tuple[list[dict[str, str]], list[str]]:
    """Normalize a pasted bundle and/or structured `{path, content}` rows."""
    entries: list[dict[str, str]] = []
    issues: list[str] = []
    if bundle:
        entries.extend(parse_bundle(bundle))
    if files:
        if not isinstance(files, (list, tuple)):
            raise ValueError("files must be a list of {path, content} objects")
        for index, item in enumerate(files):
            if not isinstance(item, dict):
                issues.append(f"files[{index}]: dropped non-object entry")
                continue
            path = _text(item.get("path") or item.get("name"), MAX_PATH)
            content = item.get("content", item.get("text", ""))
            if content is None:
                content = ""
            if not isinstance(content, (str, bytes)):
                issues.append(f"files[{index}]: dropped non-text content")
                continue
            entries.append(
                {
                    "path": path or f"file-{index}",
                    "content": (
                        content.decode("utf-8", "replace")
                        if isinstance(content, bytes)
                        else content
                    ),
                }
            )
    if len(entries) > MAX_FILES:
        raise ValueError(f"at most {MAX_FILES} IaC files are accepted")
    normalized: list[dict[str, str]] = []
    for entry in entries:
        path = _text(entry.get("path") or "file", MAX_PATH) or "file"
        content = str(entry.get("content") or "")
        if len(content) > MAX_CONTENT:
            issues.append(f"{path}: truncated at {MAX_CONTENT} characters")
            content = content[:MAX_CONTENT]
        if not content.strip():
            issues.append(f"{path}: dropped empty file")
            continue
        normalized.append({"path": path, "content": content})
    if not normalized:
        raise ValueError("at least one non-empty IaC file is required")
    return normalized, issues


def _record(
    records: list[dict[str, Any]],
    kind: str,
    path: str,
    line: int,
    *,
    key: str = "",
    extra: dict[str, Any] | None = None,
) -> None:
    records.append(
        {
            "kind": kind,
            "path": path,
            "line": line,
            "key": key,
            "extra": extra or {},
        }
    )


def _window(lines: list[str], number: int, radius: int = 12) -> str:
    start = max(0, number - 1 - radius)
    end = min(len(lines), number - 1 + radius)
    return "\n".join(lines[start:end])


def _ingress_severity(context: str) -> str:
    """CRITICAL for admin ports, all-protocol or a full port range."""
    ports = {int(value) for value in _PORT_RE.findall(context) if int(value) <= 65535}
    if ports & {22, 3389, 5985, 5986}:
        return "open_ingress_admin"
    if 0 in ports and 65535 in ports:
        return "open_ingress_admin"
    if _PROTOCOL_RE.search(context):
        return "open_ingress_admin"
    return "open_ingress"


def _scan_file(path: str, content: str) -> list[dict[str, Any]]:
    """Line-oriented checks over Terraform/HCL text."""
    records: list[dict[str, Any]] = []
    lines = content.splitlines()
    resource = ""
    for number, raw in enumerate(lines, 1):
        line = raw.rstrip("\r\n")
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue

        match = _RESOURCE_RE.match(line)
        if match:
            resource = _resource_label(
                match.group(1), match.group(2), match.group(3) or ""
            )
            continue

        if _PRIVATE_KEY_RE.search(line):
            _record(records, "hardcoded_secret", path, number, key="private_key")
            continue
        if "{{" not in line and _CREDENTIAL_URL_RE.search(line):
            _record(
                records,
                "hardcoded_secret",
                path,
                number,
                key="credential_url",
            )
            continue

        key_match = _KV_RE.match(line)
        if not key_match:
            continue
        key = key_match.group(1)
        value = key_match.group(2)
        lowered_key = key.lower()
        scalar = _scalar(value)
        lowered_scalar = scalar.lower()
        token_set = _tokens(value)

        # Network exposure. `cidr_block` is shared with VPC/route resources,
        # so it only counts inside a security group.
        network_keys = {"cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"}
        if lowered_key in network_keys or (
            lowered_key == "cidr_block" and "security_group" in resource.lower()
        ):
            found = _cidrs(value)
            if found:
                context = _window(lines, number)
                kind = _ingress_severity(context)
                ports = sorted(
                    {
                        int(port)
                        for port in _PORT_RE.findall(context)
                        if int(port) <= 65535
                    }
                )
                _record(
                    records,
                    kind,
                    path,
                    number,
                    key=key,
                    extra={
                        "resource": resource,
                        "cidrs": found,
                        "ports": ports,
                    },
                )

        # Storage exposure.
        if lowered_key == "acl":
            if lowered_scalar == "public-read-write":
                _record(
                    records,
                    "public_acl_write",
                    path,
                    number,
                    key=key,
                    extra={"resource": resource},
                )
            elif lowered_scalar in ("public-read", "website"):
                _record(
                    records,
                    "public_acl",
                    path,
                    number,
                    key=key,
                    extra={"resource": resource},
                )
        elif lowered_key in (
            "block_public_acls",
            "block_public_policy",
            "ignore_public_acls",
            "restrict_public_buckets",
        ):
            if lowered_scalar == "false":
                _record(
                    records,
                    "public_access_block_disabled",
                    path,
                    number,
                    key=key,
                    extra={"resource": resource},
                )
        elif lowered_key == "publicly_accessible" and lowered_scalar == "true":
            _record(
                records,
                "publicly_accessible_database",
                path,
                number,
                key=key,
                extra={"resource": resource},
            )
        elif lowered_key in ("storage_encrypted", "encrypted"):
            if lowered_scalar == "false":
                _record(
                    records,
                    "unencrypted_storage",
                    path,
                    number,
                    key=key,
                    extra={"resource": resource},
                )
        elif (
            lowered_key in ("associate_public_ip_address", "map_public_ip_on_launch")
            and lowered_scalar == "true"
        ):
            _record(
                records,
                "public_ip",
                path,
                number,
                key=key,
                extra={"resource": resource},
            )

        # Identity exposure.
        if lowered_key in ("action", "actions") and "*" in token_set:
            _record(
                records,
                "wildcard_iam_action",
                path,
                number,
                key=key,
                extra={"resource": resource},
            )
        elif lowered_key in ("principal", "aws") and "*" in token_set:
            _record(
                records,
                "wildcard_principal",
                path,
                number,
                key=key,
                extra={"resource": resource},
            )

        # Hardening switches.
        if (
            lowered_key in ("deletion_protection", "enable_deletion_protection")
            and lowered_scalar == "false"
        ):
            _record(
                records,
                "deletion_protection_disabled",
                path,
                number,
                key=key,
                extra={"resource": resource},
            )

        # Direct `password: literal` style attribute.
        if _secret_key(key) and _literal(value):
            _record(
                records,
                "hardcoded_secret",
                path,
                number,
                key=key,
                extra={"resource": resource},
            )

    return records


def _risk(findings: list[dict[str, Any]]) -> tuple[int, str]:
    score = min(100, sum(SEVERITY_WEIGHT.get(item["severity"], 0) for item in findings))
    level = (
        "critical"
        if score >= 60
        else "high" if score >= 35 else "medium" if score >= 15 else "low"
    )
    return score, level


def _build_findings(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    buckets: dict[str, dict[str, Any]] = {}
    for record in records:
        kind = record["kind"]
        bucket = buckets.setdefault(
            kind,
            {
                "targets": set(),
                "keys": set(),
                "files": set(),
                "resources": set(),
                "ports": set(),
                "cidrs": set(),
            },
        )
        bucket["targets"].add(f"{record['path']}:{record['line']}")
        bucket["files"].add(record["path"])
        if record["key"]:
            bucket["keys"].add(record["key"])
        extra = record["extra"]
        if extra.get("resource"):
            bucket["resources"].add(str(extra["resource"]))
        bucket["ports"].update(extra.get("ports") or [])
        bucket["cidrs"].update(extra.get("cidrs") or [])

    findings: list[dict[str, Any]] = []
    for kind in sorted(buckets):
        meta = FINDING_META.get(kind)
        if meta is None:
            continue
        title, severity, category, detail, remediation, technique, cwe = meta
        bucket = buckets[kind]
        targets = sorted(bucket["targets"])
        evidence: dict[str, Any] = {"files": sorted(bucket["files"])}
        if bucket["resources"]:
            evidence["resources"] = sorted(bucket["resources"])
        if bucket["keys"]:
            evidence["keys"] = sorted(bucket["keys"])
        if bucket["ports"]:
            evidence["ports"] = sorted(bucket["ports"])
        if bucket["cidrs"]:
            evidence["cidrs"] = sorted(bucket["cidrs"])
        findings.append(
            {
                "kind": kind,
                "title": title,
                "severity": severity,
                "category": category,
                "cwe": cwe,
                "technique": technique,
                "targets": targets[:MAX_TARGETS],
                "count": len(targets),
                "detail": detail,
                "remediation": remediation,
                "evidence": evidence,
            }
        )
    return sorted(
        findings,
        key=lambda item: (SEVERITY_ORDER.get(item["severity"], 99), item["kind"]),
    )


def analyze(files: Any = None, bundle: str = "") -> dict[str, Any]:
    """Audit supplied IaC text offline and return deterministic findings."""
    normalized, issues = normalize_files(files=files, bundle=bundle)
    records: list[dict[str, Any]] = []
    scanned: list[dict[str, Any]] = []
    for entry in normalized:
        path = entry["path"]
        content = entry["content"]
        scanned.append(
            {
                "path": path,
                "kind": _file_kind(path),
                "lines": len(content.splitlines()),
            }
        )
        records.extend(_scan_file(path, content))
    findings = _build_findings(records)
    counts = dict.fromkeys(VALID_SEVERITIES, 0)
    for finding in findings:
        counts[finding["severity"]] += 1
    score, risk = _risk(findings)
    return {
        "files": scanned,
        "findings": findings,
        "issues": issues,
        "summary": {
            "files": len(scanned),
            "terraform_files": sum(
                1 for entry in scanned if entry["kind"] == "terraform"
            ),
            "json_files": sum(
                1 for entry in scanned if entry["kind"] in ("terraform-json", "json")
            ),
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
    """Ledger IaC findings on the labeled host (caller enforces scope)."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in result.get("findings") or []:
        kind = _text(finding.get("kind"), 60) or "iac-scan"
        name = f"iac-scan: {kind}"[:200]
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
                "cwe": _text(finding.get("cwe"), 20) or "CWE-284",
                "module": "iac-scan",
                "reference": "https://attack.mitre.org/techniques/"
                + _text(finding.get("technique"), 40),
                "detail": detail[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned IaC result for sandbox mode/CI."""
    result = analyze(
        bundle=(
            "=== main.tf ===\n"
            'resource "aws_security_group" "web" {\n'
            "  ingress {\n"
            "    from_port = 22\n"
            "    to_port = 22\n"
            '    cidr_blocks = ["0.0.0.0/0"]\n'
            "  }\n"
            "}\n"
            'resource "aws_s3_bucket" "assets" {\n'
            '  acl = "public-read"\n'
            "}\n"
            'resource "aws_db_instance" "db" {\n'
            "  publicly_accessible = true\n"
            "  storage_encrypted = false\n"
            '  password = "REPLACE_ME"\n'
            "  deletion_protection = false\n"
            "}\n"
            'resource "aws_iam_policy" "admin" {\n'
            "  policy = <<POLICY\n"
            "  {\n"
            '    "Action": "*",\n'
            '    "Resource": "*"\n'
            "  }\n"
            "  POLICY\n"
            "}\n"
        )
    )
    result["sandbox"] = True
    return result
