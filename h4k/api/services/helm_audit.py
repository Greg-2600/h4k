"""Offline Helm chart SAST — templating + secret checks (Backlog #48).

Helm charts ship the manifests that become a cluster's workloads, so a chart
is a security boundary: a committed password in `values.yaml`, a
`:latest` image, `privileged: true` or a `hostPath` mount all weaken every
release. This module audits **operator-supplied** chart files and never
touches a cluster.

Checks (line-oriented so `{{ ... }}` templates do not break parsing):

* **secrets** — literal values assigned to password/token/key-style keys,
  literal env `value:` blocks whose `name:` is a secret, `kind: Secret`
  `data`/`stringData` literals, PEM private-key blocks and credential URLs;
* **templating** — unpinned images (`:latest` or no tag/digest), an unquoted
  `{{ ... }}` used as a scalar, chart `apiVersion: v1` and plaintext
  dependency repositories;
* **workload hardening** — privileged containers, privilege escalation,
  host namespaces (network/PID/IPC), `hostPath` volumes, running as root,
  a writable root filesystem and dangerous added capabilities.

Secret *values* are never accepted, echoed, hashed or stored: findings carry
the key name and file/line only. Findings ledger as engagement vulns on the
labeled host when `engagement_id` is given (scope-enforced). Sandbox mode
returns a canned result. There is no renderer, cluster client, socket,
process launch, file read, clock, model or dataset bundle.
"""

from __future__ import annotations

import re
from typing import Any

LIMITATIONS = (
    "Offline Helm chart audit only: chart files are supplied by the operator "
    "as text. This module does not render templates, contact a cluster or the "
    "Helm registry, open a socket, start a process, read a file, touch the "
    "clock, call a model or bundle a dataset. Matching is line-oriented, so a "
    "value assembled across several YAML lines or produced by `include`/`tpl` "
    "helpers is not resolved; the chart's rendered output can still differ "
    "from what these files appear to say. Secret values are never accepted, "
    "echoed, hashed or stored — findings report the key name and file/line "
    "only. Ledger entries are recorded on the labeled host only when it is in "
    "scope."
)

MAX_FILES = 100
MAX_CONTENT = 200_000
MAX_PATH = 300
MAX_TARGETS = 20

VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_ORDER = {name: index for index, name in enumerate(VALID_SEVERITIES)}
SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 2, "INFO": 0}

_BUNDLE_RE = re.compile(r"^===\s*(.+?)\s*===$")
_KEY_VALUE_RE = re.compile(r"^\s*(?:-\s+)?([A-Za-z0-9_.\-/]+)\s*:\s*(.*)$")
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")
_CREDENTIAL_URL_RE = re.compile(r"[a-z][a-z0-9+.\-]*://[^\s:@/]+:[^\s@/]+@")
_UNQUOTED_TEMPLATE_RE = re.compile(r"^\s*(?:value|image|command|args?)\s*:\s*\{\{")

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
# A key that merely *references* a secret (or configures where one lives) is
# not a hardcoded secret.
REFERENCE_SUFFIXES = (
    "name",
    "ref",
    "refs",
    "keyref",
    "keyrefs",
    "path",
    "file",
    "dir",
    "mount",
    "class",
    "enabled",
    "required",
    "policy",
    "provider",
    "type",
    "id",
    "length",
)

DANGEROUS_CAPABILITIES = {
    "ALL",
    "SYS_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "NET_ADMIN",
    "NET_RAW",
    "DAC_READ_SEARCH",
    "DAC_OVERRIDE",
    "SETUID",
    "SETGID",
}

# kind -> (title, severity, category, detail, remediation, ATT&CK, CWE)
FINDING_META: dict[str, tuple[str, str, str, str, str, str, str]] = {
    "hardcoded_secret": (
        "Hardcoded secret in chart values",
        "HIGH",
        "secrets",
        "A password/token/key-style value is a literal in the chart, so "
        "anyone with repository access has the credential and every release "
        "ships it unchanged.",
        "Move the value to a Secret/ExternalSecret and reference it via "
        "`secretKeyRef` or `valueFrom`.",
        "T1552.001",
        "CWE-798",
    ),
    "secret_literal": (
        "Secret manifest stores a literal value",
        "HIGH",
        "secrets",
        "A `kind: Secret` resource sets `data`/`stringData` to a literal, so "
        "the credential is committed to the chart instead of supplied at "
        "deploy time.",
        "Render the value from an existing Secret or an external secret "
        "store; never commit it.",
        "T1552.001",
        "CWE-798",
    ),
    "private_key_material": (
        "Private key committed in chart",
        "CRITICAL",
        "secrets",
        "A PEM private-key block is present in the chart, so the key is "
        "compromised for every place the repository is cloned.",
        "Remove and rotate the key immediately; mount it from a Secret.",
        "T1552.004",
        "CWE-798",
    ),
    "credential_url": (
        "Credential embedded in a URL",
        "HIGH",
        "secrets",
        "A connection string carries a username and password in its URL, so "
        "the credential is committed with the chart and often logged.",
        "Split the credential out and reference a Secret at deploy time.",
        "T1552.001",
        "CWE-798",
    ),
    "unpinned_image": (
        "Container image is not pinned",
        "MEDIUM",
        "templating",
        "The chart uses `:latest` or omits a tag/digest, so a release can "
        "silently pull different code and supply-chain review proves nothing.",
        "Pin an immutable tag or `@sha256:` digest.",
        "T1525",
        "CWE-829",
    ),
    "unquoted_template": (
        "Template expression is unquoted",
        "LOW",
        "templating",
        "A `{{ ... }}` expression is used as an unquoted YAML scalar; a value "
        "with YAML metacharacters can change the document structure or fail "
        "the render.",
        'Quote the expression (`"{{ ... }}"`) or use `toYaml`/`quote`.',
        "T1195",
        "CWE-1287",
    ),
    "deprecated_chart_api": (
        "Deprecated Helm chart API version",
        "LOW",
        "templating",
        "`Chart.yaml` still declares `apiVersion: v1` (Helm 2), which is "
        "unsupported by current Helm and misses newer packaging guarantees.",
        "Migrate the chart to `apiVersion: v2`.",
        "T1195",
        "CWE-1104",
    ),
    "insecure_dependency_repo": (
        "Dependency repository uses plaintext HTTP",
        "MEDIUM",
        "templating",
        "A chart dependency is fetched over `http://`, so its contents can be "
        "tampered with in transit before it is installed.",
        "Use an `https://` repository (and pin the version).",
        "T1195.001",
        "CWE-494",
    ),
    "privileged_container": (
        "Container runs privileged",
        "CRITICAL",
        "workload",
        "`privileged: true` gives the container almost all host capabilities "
        "and device access, turning a workload compromise into a node "
        "compromise.",
        "Remove `privileged` and grant only the specific capabilities needed.",
        "T1611",
        "CWE-250",
    ),
    "privilege_escalation": (
        "Container allows privilege escalation",
        "HIGH",
        "workload",
        "`allowPrivilegeEscalation: true` lets a process gain more privileges "
        "than its parent (for example via setuid binaries).",
        "Set `allowPrivilegeEscalation: false`.",
        "T1548",
        "CWE-250",
    ),
    "host_namespace": (
        "Pod shares a host namespace",
        "HIGH",
        "workload",
        "`hostNetwork`/`hostPID`/`hostIPC` exposes host interfaces, processes "
        "or IPC to the pod, weakening the container boundary.",
        "Disable the host namespace unless the workload genuinely needs it.",
        "T1611",
        "CWE-250",
    ),
    "host_path_mount": (
        "Pod mounts a host path",
        "HIGH",
        "workload",
        "A `hostPath` volume binds a node directory into the container, which "
        "can read or overwrite host files and reach the container runtime.",
        "Use a PVC/emptyDir, or a tightly-scoped read-only path if unavoidable.",
        "T1611",
        "CWE-250",
    ),
    "runs_as_root": (
        "Container runs as root",
        "MEDIUM",
        "workload",
        "`runAsUser: 0`, `runAsGroup: 0` or `runAsNonRoot: false` runs the "
        "container as root, so a compromise starts with the highest local "
        "privilege.",
        "Run as a non-zero UID and set `runAsNonRoot: true`.",
        "T1078",
        "CWE-250",
    ),
    "writable_root_filesystem": (
        "Container root filesystem is writable",
        "MEDIUM",
        "workload",
        "`readOnlyRootFilesystem: false` lets a compromised process modify its "
        "own image files, easing persistence inside the pod.",
        "Set `readOnlyRootFilesystem: true` and mount writable paths explicitly.",
        "T1222",
        "CWE-732",
    ),
    "added_capabilities": (
        "Container adds dangerous capabilities",
        "MEDIUM",
        "workload",
        "The container adds a broad Linux capability (`ALL`, `SYS_ADMIN`, "
        "`SYS_PTRACE`, …), which can break out of the container boundary.",
        "Drop `ALL` and add only the minimum capability required.",
        "T1611",
        "CWE-250",
    ),
}


def _text(value: Any, limit: int = MAX_CONTENT) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _literal(value: str) -> bool:
    """True when a YAML scalar is a concrete value, not a template/reference."""
    text = value.strip()
    if not text:
        return False
    if "{{" in text or "}}" in text:
        return False
    if text.startswith(("$", "!", "&", "*")):
        return False
    lowered = text.lower().strip("'\"")
    return lowered not in ("", "~", "null", "none", "true", "false")


def _normalized_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def _secret_key(key: str) -> bool:
    normalized = _normalized_key(key)
    if not normalized:
        return False
    if any(normalized.endswith(suffix) for suffix in REFERENCE_SUFFIXES):
        return False
    return any(word in normalized for word in SECRET_WORDS)


def _is_chart(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].lower()
    return name in ("chart.yaml", "chart.yml")


def _is_values(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].lower()
    return name in ("values.yaml", "values.yml") or name.startswith("values-")


def _file_kind(path: str) -> str:
    if _is_chart(path):
        return "chart"
    if _is_values(path):
        return "values"
    lowered = path.lower()
    if "/templates/" in f"/{lowered}" or lowered.startswith("templates/"):
        return "template"
    return "other"


def parse_bundle(bundle: str) -> list[dict[str, str]]:
    """Split a pasted bundle into `[{path, content}]` on `=== path ===` lines."""
    files: list[dict[str, str]] = []
    current: list[str] = []
    path = "templates/resource.yaml"
    seen_header = False
    for line in (bundle or "").splitlines():
        match = _BUNDLE_RE.match(line.strip())
        if match:
            if seen_header or "\n".join(current).strip():
                files.append({"path": path, "content": "\n".join(current)})
            path = match.group(1).strip() or "templates/resource.yaml"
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
        raise ValueError(f"at most {MAX_FILES} chart files are accepted")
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
        raise ValueError("at least one non-empty Helm chart file is required")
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


def _scan_file(path: str, content: str) -> list[dict[str, Any]]:
    """Line-oriented checks that tolerate `{{ ... }}` Helm templates."""
    records: list[dict[str, Any]] = []
    lines = content.splitlines()
    chart = _is_chart(path)
    values = _is_values(path)
    in_secret = False
    secret_data_indent: int | None = None
    caps_add_indent: int | None = None
    pending_secret_env: str | None = None

    for number, raw in enumerate(lines, 1):
        line = raw.rstrip("\r\n")
        stripped = line.strip()
        if stripped == "---":
            in_secret = False
            secret_data_indent = None
            caps_add_indent = None
            pending_secret_env = None
            continue
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        match = _KEY_VALUE_RE.match(line)
        key = match.group(1) if match else ""
        value = match.group(2).strip() if match else ""
        lowered_key = key.lower()

        if lowered_key == "kind" and value.strip("'\"").lower() == "secret":
            in_secret = True

        if _PRIVATE_KEY_RE.search(line):
            _record(records, "private_key_material", path, number)
            continue
        if "{{" not in line and _CREDENTIAL_URL_RE.search(line):
            _record(records, "credential_url", path, number)
            continue

        # `kind: Secret` data/stringData literals.
        if in_secret and lowered_key in ("data", "stringdata"):
            secret_data_indent = indent
            continue
        if secret_data_indent is not None:
            if indent <= secret_data_indent and not stripped.startswith("-"):
                secret_data_indent = None
            elif key and _literal(value):
                _record(records, "secret_literal", path, number, key=key)
                continue

        # Dangerous capabilities: inline list or an `add:` block.
        if lowered_key == "add" and value.startswith("["):
            tokens = {
                token.strip().strip("'\"").upper()
                for token in value.strip("[]").split(",")
                if token.strip()
            }
            added = sorted(tokens & DANGEROUS_CAPABILITIES)
            if added:
                _record(
                    records,
                    "added_capabilities",
                    path,
                    number,
                    extra={"capabilities": added},
                )
        elif lowered_key == "add" and not value:
            caps_add_indent = indent
        elif caps_add_indent is not None:
            if stripped.startswith("-") and indent > caps_add_indent:
                token = stripped[1:].strip().strip("'\"").upper()
                if token in DANGEROUS_CAPABILITIES:
                    _record(
                        records,
                        "added_capabilities",
                        path,
                        number,
                        extra={"capabilities": [token]},
                    )
            elif indent <= caps_add_indent and not stripped.startswith("-"):
                caps_add_indent = None

        # Workload hardening switches.
        literal_lowered = value.strip("'\"").lower()
        if lowered_key == "privileged" and literal_lowered == "true":
            _record(records, "privileged_container", path, number)
        elif lowered_key == "allowprivilegeescalation" and literal_lowered == "true":
            _record(records, "privilege_escalation", path, number)
        elif (
            lowered_key in ("hostnetwork", "hostpid", "hostipc")
            and literal_lowered == "true"
        ):
            _record(records, "host_namespace", path, number, key=key)
        elif lowered_key == "hostpath":
            _record(records, "host_path_mount", path, number)
        elif (
            lowered_key in ("runasuser", "runasgroup")
            and literal_lowered in ("0", '"0"')
        ) or (lowered_key == "runasnonroot" and literal_lowered == "false"):
            _record(records, "runs_as_root", path, number, key=key)
        elif lowered_key == "readonlyrootfilesystem" and literal_lowered == "false":
            _record(records, "writable_root_filesystem", path, number)

        # Image pinning and templating.
        if lowered_key == "image" and _literal(value):
            image = value.strip().strip("'\"")
            last = image.rsplit("/", 1)[-1]
            if "@sha256:" not in image and (
                ":" not in last or last.rsplit(":", 1)[1].lower() == "latest"
            ):
                _record(
                    records,
                    "unpinned_image",
                    path,
                    number,
                    extra={"image": image[:200]},
                )
        elif values and lowered_key == "tag" and literal_lowered == "latest":
            _record(
                records,
                "unpinned_image",
                path,
                number,
                extra={"image": "tag=latest"},
            )

        if _UNQUOTED_TEMPLATE_RE.match(line):
            _record(records, "unquoted_template", path, number)

        if chart and lowered_key == "apiversion" and literal_lowered == "v1":
            _record(records, "deprecated_chart_api", path, number)
        if (
            chart
            and lowered_key in ("repository", "repourl")
            and value.strip("'\"").lower().startswith("http://")
        ):
            _record(records, "insecure_dependency_repo", path, number)

        # Environment entries: `- name: DB_PASSWORD` followed by literal `value:`.
        if lowered_key == "name" and _literal(value):
            env_name = value.strip("'\"")
            pending_secret_env = env_name if _secret_key(env_name) else None
        elif lowered_key == "value":
            if pending_secret_env and _literal(value):
                _record(
                    records,
                    "hardcoded_secret",
                    path,
                    number,
                    key=pending_secret_env,
                )
            pending_secret_env = None

        # Direct `password: literal` style key assignment.
        if (
            key
            and lowered_key not in ("value", "name")
            and secret_data_indent is None
            and _secret_key(key)
            and _literal(value)
        ):
            _record(records, "hardcoded_secret", path, number, key=key)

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
                "images": set(),
                "capabilities": set(),
            },
        )
        bucket["targets"].add(f"{record['path']}:{record['line']}")
        bucket["files"].add(record["path"])
        if record["key"]:
            bucket["keys"].add(record["key"])
        extra = record["extra"]
        if extra.get("image"):
            bucket["images"].add(str(extra["image"]))
        for capability in extra.get("capabilities") or []:
            bucket["capabilities"].add(str(capability))

    findings: list[dict[str, Any]] = []
    for kind in sorted(buckets):
        meta = FINDING_META.get(kind)
        if meta is None:
            continue
        title, severity, category, detail, remediation, technique, cwe = meta
        bucket = buckets[kind]
        targets = sorted(bucket["targets"])
        evidence: dict[str, Any] = {"files": sorted(bucket["files"])}
        if bucket["keys"]:
            evidence["keys"] = sorted(bucket["keys"])
        if bucket["images"]:
            evidence["images"] = sorted(bucket["images"])
        if bucket["capabilities"]:
            evidence["capabilities"] = sorted(bucket["capabilities"])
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
    """Audit supplied Helm chart files offline and return deterministic findings."""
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
            "templates": sum(1 for entry in scanned if entry["kind"] == "template"),
            "values": sum(1 for entry in scanned if entry["kind"] == "values"),
            "chart_metadata": sum(1 for entry in scanned if entry["kind"] == "chart"),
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
    """Ledger Helm chart findings on the labeled host (caller enforces scope)."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in result.get("findings") or []:
        kind = _text(finding.get("kind"), 60) or "helm-audit"
        name = f"helm-audit: {kind}"[:200]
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
                "cwe": _text(finding.get("cwe"), 20) or "CWE-250",
                "module": "helm-audit",
                "reference": "https://attack.mitre.org/techniques/"
                + _text(finding.get("technique"), 40),
                "detail": detail[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned Helm chart result for sandbox mode/CI."""
    result = analyze(
        files=[
            {
                "path": "Chart.yaml",
                "content": "apiVersion: v1\nname: lab\nversion: 0.1.0\n",
            },
            {
                "path": "values.yaml",
                "content": (
                    "image:\n"
                    "  repository: lab/app\n"
                    "  tag: latest\n"
                    "db:\n"
                    "  password: REPLACE_ME\n"
                    "  url: postgres://app:REPLACE_ME@db:5432/app\n"
                ),
            },
            {
                "path": "templates/deployment.yaml",
                "content": (
                    "apiVersion: apps/v1\n"
                    "kind: Deployment\n"
                    "spec:\n"
                    "  template:\n"
                    "    spec:\n"
                    "      hostNetwork: true\n"
                    "      containers:\n"
                    "        - name: app\n"
                    "          image: lab/app:latest\n"
                    "          securityContext:\n"
                    "            privileged: true\n"
                    "            runAsUser: 0\n"
                    "          env:\n"
                    "            - name: DB_PASSWORD\n"
                    "              value: REPLACE_ME\n"
                    "          volumeMounts:\n"
                    "            - mountPath: /host\n"
                    "              name: host\n"
                    "      volumes:\n"
                    "        - name: host\n"
                    "          hostPath:\n"
                    "            path: /\n"
                ),
            },
        ]
    )
    result["sandbox"] = True
    return result
