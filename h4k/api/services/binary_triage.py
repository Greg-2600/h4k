"""Offline binary triage: YARA, AV, functions/imports, capa and firmware (#89).

Backlog #89 keeps the analysis half of binary triage deterministic and
offline. A caller supplies sample metadata already collected by the lab
tooling, and this module normalizes it into one triage record per sample:

* YARA match metadata (rule, namespace, tags, severity);
* ClamAV/AV detection metadata (signature, category, severity);
* Ghidra-style format/architecture with function and import lists;
* capa capability records with optional ATT&CK technique tags;
* binwalk-style firmware entries plus supplied SBOM components and secret
  findings (secret values are never read, echoed or ledgered).

It also derives coarse capability tags from imports, functions and capa
namespaces using the small curated table below. Tool execution lives behind a
pluggable :class:`TriageRunner`; the only shipped runner is a receipt-only stub
that never runs a tool or touches a file, socket or clock. Sandbox mode returns
a canned result. Ledger entries cover suspicious samples (YARA/AV hits,
high-signal capabilities, firmware secrets) on the labeled host only when it is
in scope.
"""

from __future__ import annotations

import re
from typing import Any

LIMITATIONS = (
    "Offline binary triage aid only: sample metadata (YARA matches, AV "
    "detections, Ghidra function/import lists, capa capabilities, binwalk-style "
    "firmware entries, SBOM components and secret findings) is supplied by the "
    "operator. No YARA/ClamAV/Ghidra/capa/binwalk process is launched, no "
    "sample is read or executed, no file is written, no socket or clock is "
    "touched and no model or third-party dataset is used. Capability tags come "
    "from the small curated import/function table below and are heuristic, not "
    "a verdict. Secret values are never read or echoed; only kind/path metadata "
    "is recorded. Ledger entries flag suspicious samples on the labeled host "
    "only when it is in scope."
)

MAX_SAMPLES = 100
MAX_LIST = 500
DEFAULT_SEVERITY = "MEDIUM"
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

SEVERITY_ALIASES = {
    "critical": "CRITICAL",
    "crit": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "med": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
    "informational": "INFO",
    "none": "INFO",
}

CWE_BY_KIND = {
    "yara": "CWE-506",
    "av": "CWE-506",
    "capa": "CWE-693",
    "capability": "CWE-693",
    "firmware_material": "CWE-798",
}

CAPABILITY_SEVERITY = {
    "credential_access": "HIGH",
    "persistence": "HIGH",
    "anti_analysis": "HIGH",
    "evasion": "MEDIUM",
    "process_execution": "MEDIUM",
    "service_control": "MEDIUM",
    "registry": "MEDIUM",
    "discovery": "LOW",
    "network": "LOW",
    "crypto": "LOW",
    "file_io": "INFO",
}

# Small curated token table authored for this project - not a scraped dataset.
# Tokens are matched case-insensitively against import/function names.
CAPABILITY_TOKENS: dict[str, tuple[str, ...]] = {
    "process_execution": (
        "execve",
        "execl",
        "execvp",
        "system",
        "popen",
        "fork",
        "clone",
        "createprocess",
        "shellexecute",
        "winexec",
        "posix_spawn",
    ),
    "network": (
        "socket",
        "connect",
        "bind",
        "listen",
        "accept",
        "recv",
        "send",
        "wsastartup",
        "internetopen",
        "curl_easy",
        "getaddrinfo",
    ),
    "file_io": (
        "fopen",
        "openat",
        "unlink",
        "remove",
        "createfile",
        "writefile",
        "deletefile",
        "rename",
    ),
    "registry": (
        "regopenkey",
        "regsetvalue",
        "regcreatekey",
        "regqueryvalue",
    ),
    "crypto": (
        "cryptencrypt",
        "cryptdecrypt",
        "evp_encrypt",
        "aes_encrypt",
        "bcryptencrypt",
        "sha256",
    ),
    "persistence": (
        "createservice",
        "schtasks",
        "startservice",
        "regsetvalueex",
    ),
    "evasion": (
        "virtualprotect",
        "isdebuggerpresent",
        "checkremotedebuggerpresent",
        "ntqueryinformationprocess",
        "sleep",
    ),
    "anti_analysis": (
        "isdebuggerpresent",
        "ptrace",
        "virtualbox",
        "vmware",
        "cpuid",
    ),
    "discovery": (
        "getcomputername",
        "getusername",
        "getsysinfo",
        "netuserenum",
        "wmiquery",
    ),
    "credential_access": (
        "lsaopenpolicy",
        "credread",
        "minidumpwritedump",
        "samqueryinformationuser",
    ),
    "service_control": (
        "openscmanager",
        "createservice",
        "startservice",
    ),
}

CAPA_NAMESPACE_MAP: tuple[tuple[str, str], ...] = (
    ("anti-analysis", "anti_analysis"),
    ("defense-evasion", "evasion"),
    ("process", "process_execution"),
    ("thread", "process_execution"),
    ("communication", "network"),
    ("network", "network"),
    ("http", "network"),
    ("socket", "network"),
    ("file-system", "file_io"),
    ("registry", "registry"),
    ("crypto", "crypto"),
    ("encrypt", "crypto"),
    ("persistence", "persistence"),
    ("credential", "credential_access"),
    ("discovery", "discovery"),
    ("service", "service_control"),
)

_HASH_RE = re.compile(r"^[a-f0-9]{64}$")


def _text(value: Any, limit: int) -> str:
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
        if len(value) > MAX_LIST:
            raise ValueError(f"at most {MAX_LIST} {field} entries are accepted")
        return list(value)
    raise ValueError(f"{field} must be a list")


def _severity(value: Any, default: str) -> str:
    label = _text(value, 40).lower()
    if not label:
        return default
    return SEVERITY_ALIASES.get(label, default)


def _samples(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        raise ValueError("samples must be a list")
    if not raw:
        raise ValueError("at least one sample is required")
    if len(raw) > MAX_SAMPLES:
        raise ValueError(f"at most {MAX_SAMPLES} samples are accepted")
    rows: list[dict[str, Any]] = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(f"samples[{index}] must be an object")
        rows.append(item)
    return rows


def normalize_yara(raw: Any) -> list[dict[str, Any]]:
    """Normalize operator-supplied YARA match metadata (never rule bytes)."""
    matches: list[dict[str, Any]] = []
    for item in _as_list(raw, "yara"):
        if isinstance(item, str):
            item = {"rule": item}
        if not isinstance(item, dict):
            continue
        rule = _text(_first(item, "rule", "name", "identifier"), 200)
        if not rule:
            continue
        tags = [
            _text(tag, 80)
            for tag in _as_list(item.get("tags"), "yara.tags")
            if _text(tag, 80)
        ]
        matches.append(
            {
                "rule": rule,
                "namespace": _text(_first(item, "namespace", "ns"), 100),
                "tags": sorted(set(tags)),
                "severity": _severity(item.get("severity"), DEFAULT_SEVERITY),
            }
        )
    return matches


def normalize_av(raw: Any) -> list[dict[str, Any]]:
    """Normalize ClamAV/AV detection metadata; no quarantine or file access."""
    detections: list[dict[str, Any]] = []
    for item in _as_list(raw, "clamav"):
        if isinstance(item, str):
            item = {"signature": item}
        if not isinstance(item, dict):
            continue
        signature = _text(_first(item, "signature", "name", "detection"), 200)
        if not signature:
            continue
        detections.append(
            {
                "signature": signature,
                "category": _text(_first(item, "category", "type"), 100),
                "severity": _severity(item.get("severity"), "HIGH"),
            }
        )
    return detections


def normalize_capa(raw: Any) -> list[dict[str, Any]]:
    """Normalize capa capability records and their optional ATT&CK tags."""
    capabilities: list[dict[str, Any]] = []
    for item in _as_list(raw, "capa"):
        if isinstance(item, str):
            item = {"capability": item}
        if not isinstance(item, dict):
            continue
        name = _text(_first(item, "capability", "name", "rule"), 200)
        if not name:
            continue
        techniques = [
            _text(tag, 40).upper()
            for tag in _as_list(_first(item, "attack", "techniques"), "capa.attack")
            if _text(tag, 40)
        ]
        capabilities.append(
            {
                "capability": name,
                "namespace": _text(item.get("namespace"), 200),
                "techniques": sorted(set(techniques)),
                "severity": _severity(item.get("severity"), "MEDIUM"),
            }
        )
    return capabilities


def normalize_binary(raw: Any) -> dict[str, Any]:
    """Normalize Ghidra-style format/architecture/function/import metadata."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("ghidra must be an object")
    functions: list[str] = []
    for item in _as_list(_first(raw, "functions", "function_list"), "ghidra.functions"):
        name = _text(item.get("name") if isinstance(item, dict) else item, 200)
        if name and name not in functions:
            functions.append(name)
    imports: list[str] = []
    for item in _as_list(_first(raw, "imports", "import_list"), "ghidra.imports"):
        name = _text(item.get("name") if isinstance(item, dict) else item, 200)
        if name and name not in imports:
            imports.append(name)
    return {
        "format": _text(_first(raw, "format", "file_format", "type"), 80),
        "arch": _text(_first(raw, "arch", "architecture", "processor"), 80),
        "functions": functions,
        "imports": imports,
    }


def _offset(value: Any) -> int | None:
    if value in (None, ""):
        return None
    if isinstance(value, bool):
        raise ValueError("firmware offset must be a number")
    text = _text(value, 32).lower()
    try:
        number = int(text, 16) if text.startswith("0x") else int(text, 10)
    except (TypeError, ValueError) as exc:
        raise ValueError("firmware offset must be a number") from exc
    if number < 0:
        raise ValueError("firmware offset must be non-negative")
    return number


def normalize_firmware(raw: Any) -> dict[str, Any]:
    """Normalize binwalk-style entries plus supplied SBOM/secrets.

    A secret entry may carry a value in the input; it is deliberately ignored
    so no secret material can enter the result.
    """
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("firmware must be an object")
    raw_entries = _first(raw, "entries", "binwalk")
    entries: list[dict[str, Any]] = []
    for index, item in enumerate(_as_list(raw_entries, "firmware.entries")):
        if isinstance(item, str):
            item = {"description": item}
        if not isinstance(item, dict):
            raise ValueError(f"firmware.entries[{index}] must be an object")
        entries.append(
            {
                "offset": _offset(_first(item, "offset", "start")),
                "type": _text(_first(item, "type", "kind"), 80),
                "description": _text(_first(item, "description", "name"), 200),
            }
        )
    sbom: list[dict[str, Any]] = []
    for item in _as_list(raw.get("sbom"), "firmware.sbom"):
        if isinstance(item, str):
            item = {"name": item}
        if not isinstance(item, dict):
            continue
        name = _text(_first(item, "name", "package", "component"), 200)
        if not name:
            continue
        sbom.append(
            {
                "name": name,
                "version": _text(_first(item, "version", "ver"), 100),
                "ecosystem": _text(_first(item, "ecosystem", "type"), 60),
                "license": _text(item.get("license"), 100),
            }
        )
    secrets: list[dict[str, Any]] = []
    for item in _as_list(raw.get("secrets"), "firmware.secrets"):
        if isinstance(item, str):
            item = {"kind": item}
        if not isinstance(item, dict):
            continue
        kind = _text(_first(item, "kind", "type"), 80)
        if not kind:
            continue
        secrets.append(
            {
                "kind": kind,
                "path": _text(_first(item, "path", "file"), 200),
                "line": _text(item.get("line"), 20),
                "severity": _severity(item.get("severity"), "HIGH"),
            }
        )
    return {
        "format": _text(_first(raw, "format", "filesystem"), 80),
        "entries": entries,
        "sbom": sbom,
        "secrets": secrets,
    }


def _capa_tags(capabilities: list[dict[str, Any]]) -> dict[str, set[str]]:
    tags: dict[str, set[str]] = {}
    for record in capabilities:
        haystack = f"{record['namespace']} {record['capability']}".lower()
        for needle, tag in CAPA_NAMESPACE_MAP:
            if needle in haystack:
                tags.setdefault(tag, set()).add(f"capa:{record['capability']}"[:220])
    return tags


def derive_capabilities(
    imports: list[str],
    functions: list[str],
    capabilities: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Derive coarse capability tags from imports, functions and capa records."""
    tags = _capa_tags(capabilities)
    for source, names in (("import", imports), ("function", functions)):
        for name in names:
            lowered = name.lower()
            for tag, tokens in CAPABILITY_TOKENS.items():
                if any(token in lowered for token in tokens):
                    tags.setdefault(tag, set()).add(f"{source}:{name}"[:220])
    return [
        {
            "tag": tag,
            "severity": CAPABILITY_SEVERITY.get(tag, "INFO"),
            "sources": sorted(tags[tag]),
        }
        for tag in sorted(tags)
    ]


def _findings(sample: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    path = sample["path"]
    for match in sample["yara"]:
        rows.append(
            {
                "kind": "yara",
                "name": match["rule"],
                "severity": match["severity"],
                "reference": match["namespace"] or match["rule"],
                "detail": f"YARA rule {match['rule']} matched on {path}"[:400],
                "sample": path,
            }
        )
    for detection in sample["av"]:
        rows.append(
            {
                "kind": "av",
                "name": detection["signature"],
                "severity": detection["severity"],
                "reference": detection["category"] or "clamav",
                "detail": f"AV detection {detection['signature']} on {path}"[:400],
                "sample": path,
            }
        )
    for capability in sample["capabilities"]:
        if capability["severity"] not in ("CRITICAL", "HIGH", "MEDIUM"):
            continue
        rows.append(
            {
                "kind": "capability",
                "name": capability["tag"],
                "severity": capability["severity"],
                "reference": "capability",
                "detail": (
                    f"{capability['tag']} capability on {path} via "
                    + ", ".join(capability["sources"][:5])
                )[:400],
                "sample": path,
            }
        )
    for secret in sample["firmware"]["secrets"]:
        location = secret["path"] or path
        rows.append(
            {
                "kind": "firmware_material",
                "name": secret["kind"],
                "severity": secret["severity"],
                "reference": location,
                "detail": f"firmware secret {secret['kind']} at {location}"[:400],
                "sample": path,
            }
        )
    for capability in sample["capa"]:
        if capability["severity"] not in ("CRITICAL", "HIGH"):
            continue
        rows.append(
            {
                "kind": "capa",
                "name": capability["capability"],
                "severity": capability["severity"],
                "reference": ",".join(capability["techniques"])
                or capability["namespace"],
                "detail": (
                    f"capa capability {capability['capability']} on {path} "
                    f"({capability['namespace'] or 'no namespace'})"
                )[:400],
                "sample": path,
            }
        )
    return rows


def _verdict(sample: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    if sample["av"]:
        return "malicious"
    if sample["yara"] or sample["firmware"]["secrets"]:
        return "suspicious"
    severities = {row["severity"] for row in findings}
    if "CRITICAL" in severities or "HIGH" in severities:
        return "suspicious"
    if "MEDIUM" in severities:
        return "review"
    if any(
        (
            sample["format"],
            sample["arch"],
            sample["imports"],
            sample["functions"],
            sample["capa"],
            sample["firmware"]["entries"],
        )
    ):
        return "clean"
    return "unknown"


class TriageRunner:
    """Pluggable tool runner; the shipped stub never executes anything."""

    name = "stub"
    tools = ("yara", "clamav", "ghidra", "capa", "binwalk")

    def collect(self, sample: dict[str, Any]) -> dict[str, Any]:
        return {
            "sample": sample["path"],
            "tools": list(self.tools),
            "executed": False,
            "status": "stub",
            "output": {},
        }


def analyze(samples: Any = None, runner: Any = None) -> dict[str, Any]:
    """Normalize supplied sample metadata offline; no tool or file is touched."""
    rows = _samples(samples)
    collector = runner or TriageRunner()
    normalized: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    sbom: list[dict[str, Any]] = []
    secrets: list[dict[str, Any]] = []
    runner_runs: list[dict[str, Any]] = []
    for index, raw in enumerate(rows):
        path = _text(_first(raw, "path", "name", "file"), 255) or f"sample-{index + 1}"
        run = collector.collect({**raw, "path": path})
        if not isinstance(run, dict):
            raise ValueError(f"samples[{index}] runner result must be an object")
        runner_runs.append(run)
        raw_output = run.get("output")
        output: dict[str, Any] = raw_output if isinstance(raw_output, dict) else {}
        hash_value = _text(raw.get("sha256"), 80).lower()
        if hash_value and not _HASH_RE.match(hash_value):
            issues.append(
                {
                    "code": "bad_sha256",
                    "severity": "INFO",
                    "sample": path,
                    "detail": "sha256 is not 64 lowercase hex characters; ignored",
                }
            )
            hash_value = ""
        sample: dict[str, Any] = {
            "path": path,
            "sha256": hash_value,
            "size": raw.get("size") if isinstance(raw.get("size"), int) else 0,
            "format": "",
            "arch": "",
            "imports": [],
            "functions": [],
            "yara": normalize_yara(raw.get("yara", output.get("yara"))),
            "av": normalize_av(raw.get("clamav", output.get("clamav"))),
            "capa": normalize_capa(raw.get("capa", output.get("capa"))),
            "firmware": normalize_firmware(raw.get("firmware", output.get("firmware"))),
            "capabilities": [],
            "verdict": "unknown",
            "runner": {
                "name": _text(run.get("status") or collector.name, 40)
                or collector.name,
                "executed": bool(run.get("executed")),
            },
            "findings": [],
        }
        binary = normalize_binary(raw.get("ghidra", output.get("ghidra")))
        sample.update(
            {
                "format": binary["format"],
                "arch": binary["arch"],
                "imports": binary["imports"],
                "functions": binary["functions"],
            }
        )
        sample["capabilities"] = derive_capabilities(
            sample["imports"], sample["functions"], sample["capa"]
        )
        sample["findings"] = _findings(sample)
        findings.extend(sample["findings"])
        sample["verdict"] = _verdict(sample, sample["findings"])
        if not hash_value:
            issues.append(
                {
                    "code": "missing_sha256",
                    "severity": "INFO",
                    "sample": path,
                    "detail": "no usable sha256 supplied for correlation",
                }
            )
        if not any(
            (
                sample["yara"],
                sample["av"],
                sample["capa"],
                sample["imports"],
                sample["functions"],
                sample["firmware"]["entries"],
                sample["firmware"]["sbom"],
                sample["firmware"]["secrets"],
            )
        ):
            issues.append(
                {
                    "code": "no_evidence",
                    "severity": "INFO",
                    "sample": path,
                    "detail": "no tool metadata supplied for this sample",
                }
            )
        for component in sample["firmware"]["sbom"]:
            sbom.append({**component, "sample": path})
        for secret in sample["firmware"]["secrets"]:
            secrets.append({**secret, "sample": path})
        normalized.append(sample)
    deduped_sbom: list[dict[str, Any]] = []
    seen_components: set[tuple[str, str, str]] = set()
    for component in sbom:
        key = (
            component["name"],
            component["version"],
            component["ecosystem"],
        )
        if key in seen_components:
            continue
        seen_components.add(key)
        deduped_sbom.append(component)
    counts = dict.fromkeys(VALID_SEVERITIES, 0)
    for finding in findings:
        counts[finding["severity"]] += 1
    summary = {
        "samples": len(normalized),
        "suspicious_samples": sum(
            1 for item in normalized if item["verdict"] in ("malicious", "suspicious")
        ),
        "yara_matches": sum(len(item["yara"]) for item in normalized),
        "av_detections": sum(len(item["av"]) for item in normalized),
        "capa_capabilities": sum(len(item["capa"]) for item in normalized),
        "capability_tags": sum(len(item["capabilities"]) for item in normalized),
        "firmware_entries": sum(
            len(item["firmware"]["entries"]) for item in normalized
        ),
        "sbom_components": len(deduped_sbom),
        "firmware_secrets": len(secrets),
        "findings": len(findings),
        "by_severity": counts,
        "issues": len(issues),
        "runner_stub": True,
        "tools_executed": sum(1 for run in runner_runs if run.get("executed")),
    }
    return {
        "samples": normalized,
        "findings": findings,
        "sbom": deduped_sbom,
        "secrets": secrets,
        "runner": {
            "name": _text(getattr(collector, "name", "stub"), 40) or "stub",
            "stub": True,
            "runs": runner_runs,
        },
        "issues": issues,
        "summary": summary,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger suspicious-sample findings on the labeled host (scope-checked)."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in result.get("findings") or []:
        kind = _text(finding.get("kind"), 40) or "binary"
        name = _text(finding.get("name"), 200) or "unknown"
        ledger_name = f"binary-triage: {kind}: {name}"[:200]
        if ledger_name in seen:
            continue
        seen.add(ledger_name)
        severity = finding.get("severity")
        rows.append(
            {
                "host": host,
                "name": ledger_name,
                "severity": severity if severity in VALID_SEVERITIES else "MEDIUM",
                "cwe": CWE_BY_KIND.get(kind, "CWE-693"),
                "module": "binary-triage",
                "reference": _text(finding.get("reference"), 200),
                "detail": _text(finding.get("detail"), 400),
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned binary triage result for sandbox mode and CI."""
    result = analyze(
        samples=[
            {
                "path": "loot/demo-firmware.bin",
                "sha256": "a" * 64,
                "size": 4096,
                "yara": [
                    {
                        "rule": "Demo_Malware_Family",
                        "namespace": "lab-rules",
                        "tags": ["mirai", "elf"],
                        "severity": "high",
                    }
                ],
                "clamav": [
                    {
                        "signature": "Win.Test.EICAR_HDB-1",
                        "category": "malware",
                        "severity": "high",
                    }
                ],
                "ghidra": {
                    "format": "ELF",
                    "arch": "x86-64",
                    "functions": ["main", "run_persistence"],
                    "imports": ["socket", "connect", "execve"],
                },
                "capa": [
                    {
                        "capability": "create process",
                        "namespace": "host-interaction/process/create",
                        "attack": ["T1059"],
                        "severity": "medium",
                    },
                    {
                        "capability": "reference anti-VM strings",
                        "namespace": "anti-analysis/anti-vm/vm-detection",
                        "attack": ["T1497.001"],
                        "severity": "high",
                    },
                ],
                "firmware": {
                    "format": "squashfs",
                    "entries": [
                        {
                            "offset": "0x1000",
                            "type": "filesystem",
                            "description": "Squashfs filesystem",
                        }
                    ],
                    "sbom": [
                        {
                            "name": "dropbear",
                            "version": "2019.78",
                            "ecosystem": "firmware",
                            "license": "MIT",
                        }
                    ],
                    "secrets": [
                        {
                            "kind": "private_key",
                            "path": "/etc/dropbear/dropbear_rsa_host_key",
                            "value": "REDACTED-BY-DESIGN",
                            "severity": "high",
                        }
                    ],
                },
            }
        ]
    )
    result["sandbox"] = True
    return result
