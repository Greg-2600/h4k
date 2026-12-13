"""Container image vulnerability ingest (Backlog #46).

Turns an operator-supplied ``trivy image --format json`` report into a
deduplicated, severity-ranked finding list that can be ledgered on an
engagement as container-image vulnerabilities.

Everything is deliberately offline: nothing pulls an image, talks to a
registry, runs ``trivy``, or verifies a signature. Absence of a finding is not
proof that an image is patched — it only means the supplied report did not
contain one. Sandbox mode returns canned data without parsing the request.
"""

from __future__ import annotations

import json
import logging
from typing import Any

logger = logging.getLogger("h4k.image_scan")

LIMITATIONS = (
    "Offline ingest only: the supplied trivy JSON report is parsed locally. "
    "No image is pulled, no registry or advisory feed is contacted, trivy is "
    "not run, and signatures are NOT verified. Treat findings as review "
    "leads; absence of a finding is not proof that the image is patched."
)

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
_SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}


def _text(value: Any) -> str:
    return str(value or "").strip()


def _severity(value: Any) -> str:
    name = _text(value).upper()
    return name if name in _SEVERITY_RANK else "UNKNOWN"


def _score(vulnerability: dict[str, Any]) -> float:
    """Best CVSS base score from trivy's per-vendor ``CVSS`` map."""
    cvss = vulnerability.get("CVSS")
    if not isinstance(cvss, dict):
        return 0.0
    best = 0.0
    for vendor in cvss.values():
        if not isinstance(vendor, dict):
            continue
        for key in ("V3Score", "V2Score"):
            try:
                best = max(best, float(vendor.get(key) or 0))
            except (TypeError, ValueError):
                continue
    return round(best, 1)


def _report_dict(report: Any) -> dict[str, Any]:
    """Coerce a pasted JSON string / list of results / report object."""
    if isinstance(report, str):
        text = report.strip()
        if not text:
            raise ValueError("trivy report required")
        try:
            report = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError("report is not valid JSON") from exc
    if isinstance(report, list):
        return {"Results": report}
    if not isinstance(report, dict):
        raise ValueError("report must be a trivy JSON object, list or string")
    if "Results" not in report and "SchemaVersion" not in report:
        raise ValueError("not a trivy JSON report (missing Results)")
    results = report.get("Results")
    if results is not None and not isinstance(results, list):
        raise ValueError("trivy Results must be a list")
    return report


def _image_metadata(report: dict[str, Any]) -> dict[str, Any]:
    metadata = report.get("Metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    repo_tags = metadata.get("RepoTags")
    if not isinstance(repo_tags, list):
        repo_tags = []
    image_name = _text(metadata.get("ImageName")) or _text(report.get("ArtifactName"))
    return {
        "name": image_name,
        "artifact_type": _text(report.get("ArtifactType")),
        "image_id": _text(metadata.get("ImageID")),
        "repo_tags": sorted({_text(tag) for tag in repo_tags if _text(tag)}),
        "os": _text(metadata.get("OS")),
        "architecture": _text(metadata.get("Architecture")),
    }


def analyze(report: Any, *, max_findings: int = 500) -> dict[str, Any]:
    """Normalize a trivy image report into sorted, deduped findings.

    Raises ``ValueError`` for empty, invalid-JSON or non-trivy input. A valid
    report with no vulnerabilities is a zero-finding result, not an error.
    """
    if max_findings < 1:
        raise ValueError("max_findings must be >= 1")
    data = _report_dict(report)
    results = data.get("Results") or []

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    packages: set[tuple[str, str]] = set()
    targets: set[str] = set()

    for result in results:
        if not isinstance(result, dict):
            continue
        target = _text(result.get("Target"))
        result_type = _text(result.get("Type"))
        result_class = _text(result.get("Class"))
        vulnerabilities = result.get("Vulnerabilities")
        if not isinstance(vulnerabilities, list):
            continue
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                continue
            cve = _text(vulnerability.get("VulnerabilityID"))
            package = _text(vulnerability.get("PkgName"))
            installed = _text(vulnerability.get("InstalledVersion"))
            if not cve:
                continue
            key = (cve, package, installed, target)
            if key in seen:
                continue
            seen.add(key)
            if target:
                targets.add(target)
            if package:
                packages.add((package, installed))
            fixed = _text(vulnerability.get("FixedVersion"))
            findings.append(
                {
                    "cve": cve,
                    "package": package,
                    "installed_version": installed,
                    "fixed_version": fixed,
                    "severity": _severity(vulnerability.get("Severity")),
                    "score": _score(vulnerability),
                    "title": _text(vulnerability.get("Title")),
                    "target": target,
                    "type": result_type,
                    "class": result_class,
                    "fixed": bool(fixed),
                }
            )

    findings.sort(
        key=lambda item: (
            _SEVERITY_RANK.get(item["severity"], len(SEVERITIES)),
            -float(item["score"]),
            item["cve"],
            item["package"],
            item["installed_version"],
        )
    )
    total = len(findings)
    severity_counts = dict.fromkeys(SEVERITIES, 0)
    for finding in findings:
        severity_counts[finding["severity"]] += 1

    return {
        "image": _image_metadata(data),
        "target_count": len(targets),
        "targets": sorted(targets),
        "package_count": len(packages),
        "vulnerability_count": total,
        "fixable_count": sum(1 for finding in findings if finding["fixed"]),
        "omitted": max(0, total - max_findings),
        "severity_counts": severity_counts,
        "findings": findings[:max_findings],
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Map container-image findings to scope-enforced engagement rows."""
    rows: list[dict[str, Any]] = []
    for finding in result.get("findings") or []:
        rows.append(
            {
                "host": host,
                "name": (
                    f"{finding.get('cve', '?')} {finding.get('package', '?')} "
                    f"{finding.get('installed_version', '')}"
                )[:220].strip(),
                "severity": str(finding.get("severity") or "UNKNOWN").upper(),
                "module": "container-image",
                "reference": str(finding.get("cve") or ""),
                "cwe": "CWE-1395",
                "detail": (
                    f"target={finding.get('target', '')} "
                    f"type={finding.get('type', '')} "
                    f"fixed={finding.get('fixed_version', '')} "
                    f"score={finding.get('score', '')} "
                    f"{finding.get('title', '')}"
                ).strip()[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Canned container-image result for sandbox mode."""
    report = {
        "SchemaVersion": 2,
        "ArtifactName": "h4k-lab/webapp:1.2.3",
        "ArtifactType": "container_image",
        "Metadata": {
            "ImageID": "sha256:0000000000000000000000000000000000000000000000",
            "RepoTags": ["h4k-lab/webapp:1.2.3"],
            "OS": "debian",
            "Architecture": "amd64",
        },
        "Results": [
            {
                "Target": "h4k-lab/webapp:1.2.3 (debian 11.6)",
                "Class": "os-pkgs",
                "Type": "debian",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2021-3156",
                        "PkgName": "sudo",
                        "InstalledVersion": "1.9.5p1",
                        "FixedVersion": "1.9.5p2",
                        "Severity": "HIGH",
                        "Title": "sudo heap buffer overflow",
                        "CVSS": {"nvd": {"V3Score": 7.8}},
                    },
                    {
                        "VulnerabilityID": "CVE-2022-0778",
                        "PkgName": "libssl1.1",
                        "InstalledVersion": "1.1.1m",
                        "FixedVersion": "1.1.1n",
                        "Severity": "HIGH",
                        "Title": "OpenSSL BN_mod_sqrt denial of service",
                        "CVSS": {"nvd": {"V3Score": 7.5}},
                    },
                ],
            },
            {
                "Target": "app/package-lock.json",
                "Class": "lang-pkgs",
                "Type": "npm",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2021-23337",
                        "PkgName": "lodash",
                        "InstalledVersion": "4.17.20",
                        "FixedVersion": "4.17.21",
                        "Severity": "CRITICAL",
                        "Title": "lodash command injection",
                        "CVSS": {"nvd": {"V3Score": 7.2}},
                    }
                ],
            },
        ],
    }
    result = analyze(report)
    result["sandbox"] = True
    return result
