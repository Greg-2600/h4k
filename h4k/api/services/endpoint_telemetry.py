"""Offline endpoint-telemetry pack: Sysmon + Velociraptor + osquery + Wazuh (#94).

Endpoint visibility is only as good as its deployment: a Sysmon config that
forgets DNS or process-access events, a collector that is never run, stale
osquery agents and disconnected Wazuh agents all look like "we have telemetry"
until an incident. This module turns operator-supplied deployment metadata into
deterministic findings without touching a host.

* **Sysmon config lint** — parses an operator-pasted config (XML or a
  structured event list), reports missing high-value event IDs, broad
  exclusions (`*`, whole `C:\\Windows\\*` / `C:\\Program Files\\*` trees) and
  disabled hashing;
* **Velociraptor artifacts** — validates a requested artifact set against a
  curated list and returns a plan that is *never executed*;
* **osquery fleet** — normalizes supplied agent rows and flags stale agents and
  out-of-date osquery versions;
* **Wazuh agents** — normalizes agent status rows and flags disconnected,
  never-connected, pending and out-of-date agents;
* **coverage gap** — hosts present in the osquery inventory but missing from the
  Wazuh fleet.

There is no file read, socket, process launch, clock or model: every record is
operator-supplied, staleness uses supplied day counts (never the wall clock).
Ledger rows flag each finding on the labeled host only when engagement scope
allows it. Sandbox mode returns a canned result.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET  # nosec B405 - operator-pasted local lab config
from collections.abc import Mapping
from typing import Any

LIMITATIONS = (
    "Offline endpoint-telemetry deployment aid only: the Sysmon config, "
    "collector artifact list, osquery inventory and Wazuh agent rows are all "
    "supplied by the operator as already-collected metadata. This module does "
    "not deploy Sysmon, run Velociraptor, query osquery, contact Wazuh, read a "
    "file, open a socket, start a process, touch the clock, call a model or "
    "bundle a dataset. Staleness uses supplied day counts, never the wall "
    "clock. Findings describe deployment gaps only; they are not proof that an "
    "endpoint is compromised. Ledger entries are recorded on the labeled host "
    "only when it is in scope."
)

MAX_ITEMS = 500
MAX_TEXT = 200
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_ORDER = {name: index for index, name in enumerate(VALID_SEVERITIES)}
SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 2, "INFO": 0}
DEFAULT_STALE_AFTER_DAYS = 7
MIN_OSQUERY_VERSION = "5.0.0"
MIN_WAZUH_VERSION = "4.0.0"

SYSMON_EVENT_IDS = {
    "ProcessCreate": 1,
    "FileCreateTime": 2,
    "NetworkConnect": 3,
    "ProcessTerminate": 5,
    "DriverLoad": 6,
    "ImageLoad": 7,
    "CreateRemoteThread": 8,
    "RawAccessRead": 9,
    "ProcessAccess": 10,
    "FileCreate": 11,
    "RegistryEvent": 13,
    "FileCreateStreamHash": 15,
    "PipeEvent": 17,
    "WmiEvent": 19,
    "DnsQuery": 22,
    "FileDelete": 23,
    "ClipboardChange": 24,
    "ProcessTampering": 25,
    "FileDeleteDetected": 26,
}
SYSMON_NAMES = {event_id: name for name, event_id in SYSMON_EVENT_IDS.items()}
CRITICAL_SYSMON_EVENTS = (1, 3, 7, 8, 10, 11, 13, 22)
BROAD_EXCLUSION_TREES = (
    "c:\\windows\\",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
    "c:\\users\\",
    "c:\\programdata\\",
)

KNOWN_ARTIFACTS = {
    "Generic.Client.Info",
    "Linux.Network.Netstat",
    "Linux.Processes",
    "Linux.Sys.Users",
    "MacOS.System.Profile",
    "Windows.C.ClearsPagefile",
    "Windows.Detection.Yara.NTFS",
    "Windows.Detection.Yara.Process",
    "Windows.EventLogs.Evtx",
    "Windows.EventLogs.PowershellScriptblock",
    "Windows.NTFS.MFT",
    "Windows.Network.Netstat",
    "Windows.Network.NetstatEnriched",
    "Windows.Persistence.PermanentWMIEvents",
    "Windows.Registry.Persistence",
    "Windows.System.Pslist",
    "Windows.System.Services",
}
WAZUH_STATUSES = ("active", "disconnected", "pending", "never_connected")

CWE_BY_KIND = {
    "sysmon_missing_event": "CWE-778",
    "sysmon_broad_exclusion": "CWE-778",
    "sysmon_hashing_disabled": "CWE-778",
    "osquery_agent_stale": "CWE-778",
    "osquery_agent_outdated": "CWE-1104",
    "wazuh_agent_disconnected": "CWE-778",
    "wazuh_agent_never_connected": "CWE-778",
    "wazuh_agent_pending": "CWE-778",
    "wazuh_agent_outdated": "CWE-1104",
    "endpoint_coverage_gap": "CWE-778",
}

# kind -> (title, severity, category, detail, remediation, ATT&CK technique)
FINDING_META: dict[str, tuple[str, str, str, str, str, str]] = {
    "sysmon_missing_event": (
        "Sysmon config omits high-value events",
        "MEDIUM",
        "sysmon",
        "The supplied Sysmon configuration does not enable high-value events "
        "(process create, network connect, image load, remote thread, process "
        "access, file create, registry and DNS), leaving common attacker "
        "behaviour invisible.",
        "Enable the missing event IDs and re-apply the lab-only config.",
        "T1562.001",
    ),
    "sysmon_broad_exclusion": (
        "Sysmon config excludes a broad path",
        "HIGH",
        "sysmon",
        "A broad exclusion (`*` or an entire Windows/Program Files/Users tree) "
        "suppresses most endpoint activity and is a common way to blind "
        "detection.",
        "Replace broad excludes with specific, reviewed paths and monitor "
        "config changes.",
        "T1562.001",
    ),
    "sysmon_hashing_disabled": (
        "Sysmon hashing disabled",
        "LOW",
        "sysmon",
        "No `HashAlgorithms` value is configured (or it is set to `none`), so "
        "events lack image hashes needed for reputation and hunting.",
        "Configure SHA256 (and optionally MD5/IMPHASH) hashing.",
        "T1562.001",
    ),
    "osquery_agent_stale": (
        "osquery agent is stale",
        "MEDIUM",
        "osquery",
        "The agent has not reported within the configured staleness window, so "
        "its host inventory and query results are no longer trustworthy.",
        "Restore the osquery service and confirm scheduled queries resume.",
        "T1562.001",
    ),
    "osquery_agent_outdated": (
        "osquery agent is out of date",
        "MEDIUM",
        "osquery",
        "The supplied osquery version is below the supported floor, missing "
        "fixes and table improvements relied on by the fleet.",
        "Upgrade the osquery agent to a supported release.",
        "T1195",
    ),
    "wazuh_agent_disconnected": (
        "Wazuh agent disconnected",
        "HIGH",
        "wazuh",
        "The agent is enrolled but not currently connected, so its security "
        "events are not reaching the manager.",
        "Restore connectivity, check the agent service and manager allow-list.",
        "T1562.001",
    ),
    "wazuh_agent_never_connected": (
        "Wazuh agent never connected",
        "MEDIUM",
        "wazuh",
        "The agent is registered but has never checked in, so the host has no "
        "effective telemetry despite appearing enrolled.",
        "Confirm the agent key, network path and service installation.",
        "T1562.001",
    ),
    "wazuh_agent_pending": (
        "Wazuh agent pending",
        "LOW",
        "wazuh",
        "The agent is waiting to be accepted by the manager and is not "
        "reporting yet.",
        "Approve or remove the pending agent and verify enrollment.",
        "T1562.001",
    ),
    "wazuh_agent_outdated": (
        "Wazuh agent is out of date",
        "MEDIUM",
        "wazuh",
        "The supplied Wazuh agent version is below the supported floor, missing "
        "fixes and log-collection improvements.",
        "Upgrade the Wazuh agent to a supported release.",
        "T1195",
    ),
    "endpoint_coverage_gap": (
        "Endpoint coverage gap between inventories",
        "HIGH",
        "coverage",
        "Hosts present in the osquery inventory have no matching Wazuh agent, "
        "so coverage differs from what either source claims.",
        "Reconcile the two fleets and enroll missing hosts in both.",
        "T1562.001",
    ),
}


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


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
    return (
        _text(
            item.get("hostname")
            or item.get("host")
            or item.get("name")
            or item.get("id")
        )
        or f"{field}-{index + 1}"
    )


def _finding(kind: str, targets: list[str], *, evidence: Any = None) -> dict[str, Any]:
    title, severity, category, detail, remediation, technique = FINDING_META[kind]
    unique = sorted({_text(target, 200) for target in targets if _text(target, 200)})
    return {
        "kind": kind,
        "title": title,
        "severity": severity,
        "category": category,
        "cwe": CWE_BY_KIND.get(kind, "CWE-778"),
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


def _version_tuple(value: Any) -> tuple[int, ...] | None:
    parts = re.findall(r"\d+", _text(value))
    if not parts:
        return None
    return tuple(int(part) for part in parts[:4])


def _outdated(version: Any, minimum: str) -> bool | None:
    """True/False when both versions parse, None when the version is unknown."""
    parsed = _version_tuple(version)
    if parsed is None:
        return None
    floor = _version_tuple(minimum) or ()
    width = max(len(parsed), len(floor))
    return parsed + (0,) * (width - len(parsed)) < floor + (0,) * (width - len(floor))


# ---- Sysmon -----------------------------------------------------------------
def _is_broad_exclusion(value: str) -> bool:
    text = value.strip().lower().replace("/", "\\")
    if text in ("*", "?", "c:\\*"):
        return True
    for tree in BROAD_EXCLUSION_TREES:
        if text in (tree, tree + "*", tree.rstrip("\\")):
            return True
    return False


def _sysmon_event_id(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    text = _text(value)
    if not text:
        return None
    if text.isdigit():
        return int(text)
    for name, event_id in SYSMON_EVENT_IDS.items():
        if name.lower() == text.lower():
            return event_id
    return None


def _xml_event_exclusions(element: ET.Element) -> list[str]:
    if (element.get("onmatch") or "").strip().lower() != "exclude":
        return []
    values: list[str] = []
    for rule in element.iter():
        if rule is element:
            continue
        text = (rule.text or "").strip()
        if text:
            values.append(text)
    return values


def _normalize_sysmon_xml(config_xml: str) -> dict[str, Any]:
    root = ET.fromstring(config_xml)  # nosec B314 - operator-pasted local lab config
    filtering = root if root.tag == "EventFiltering" else root.find(".//EventFiltering")
    if filtering is None:
        raise ValueError("Sysmon XML has no EventFiltering element")
    hashing = "none"
    hash_element = root.find(".//HashAlgorithms")
    if hash_element is not None and (hash_element.text or "").strip():
        hashing = _text(hash_element.text).lower()
    event_ids: set[int] = set()
    exclusions: list[str] = []
    for child in filtering:
        event_id = _sysmon_event_id(child.tag)
        if event_id is None:
            continue
        event_ids.add(event_id)
        exclusions.extend(_xml_event_exclusions(child))
    return {"event_ids": event_ids, "hashing": hashing, "exclusions": exclusions}


def _normalize_sysmon_events(
    rows: list[dict[str, Any]], issues: list[str]
) -> dict[str, Any]:
    event_ids: set[int] = set()
    exclusions: list[str] = []
    hashing = "unknown"
    for index, row in enumerate(rows):
        raw_id = row.get("event_id", row.get("id", row.get("event", row.get("name"))))
        event_id = _sysmon_event_id(raw_id)
        if event_id is None:
            issues.append(f"sysmon.events[{index}]: unknown event id {raw_id!r}")
            continue
        event_ids.add(event_id)
        if (row.get("onmatch") or "").strip().lower() == "exclude":
            values = (
                row.get("exclusions") or row.get("rules") or row.get("values") or []
            )
            if isinstance(values, str):
                values = [values]
            if isinstance(values, (list, tuple)):
                exclusions.extend(_text(value) for value in values if _text(value))
        if "hashing" in row:
            hashing = _text(row.get("hashing")).lower() or "none"
        if "hash_algorithms" in row:
            hashing = _text(row.get("hash_algorithms")).lower() or "none"
    return {"event_ids": event_ids, "hashing": hashing, "exclusions": exclusions}


def normalize_sysmon(
    raw: Any,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    """Lint a supplied Sysmon config for missing events, exclusions and hashing."""
    if raw in (None, ""):
        return (
            {
                "configured": False,
                "events": 0,
                "hashing": "unknown",
                "missing_events": [],
                "broad_exclusions": [],
            },
            [],
            [],
        )
    if not isinstance(raw, dict):
        raise ValueError("sysmon must be an object")
    issues: list[str] = []
    events, event_issues = _records(raw.get("events"), "sysmon.events")
    issues.extend(event_issues)
    config_xml = _text(raw.get("config_xml"), 200_000)
    parsed: dict[str, Any] | None = None
    if config_xml:
        try:
            parsed = _normalize_sysmon_xml(config_xml)
        except (ET.ParseError, ValueError) as exc:
            issues.append(f"sysmon.config_xml: could not parse ({exc})")
    if events:
        structured = _normalize_sysmon_events(events, issues)
        if parsed:
            parsed["event_ids"] |= structured["event_ids"]
            parsed["exclusions"].extend(structured["exclusions"])
            if structured["hashing"] not in ("unknown", ""):
                parsed["hashing"] = structured["hashing"]
        else:
            parsed = structured
    if parsed is None:
        return (
            {
                "configured": False,
                "events": 0,
                "hashing": "unknown",
                "missing_events": [],
                "broad_exclusions": [],
            },
            [],
            issues,
        )

    event_ids: set[int] = parsed["event_ids"]
    hashing = parsed["hashing"]
    exclusions = [value for value in parsed["exclusions"] if value]
    broad = sorted({value for value in exclusions if _is_broad_exclusion(value)})
    missing = [
        SYSMON_NAMES[event_id]
        for event_id in CRITICAL_SYSMON_EVENTS
        if event_id not in event_ids
    ]
    findings: list[dict[str, Any]] = []
    if missing:
        findings.append(
            _finding("sysmon_missing_event", missing, evidence={"missing": missing})
        )
    if broad:
        findings.append(
            _finding(
                "sysmon_broad_exclusion",
                ["Sysmon"],
                evidence={"exclusions": broad[:20], "count": len(broad)},
            )
        )
    if hashing in ("none", "", "disabled", "off"):
        findings.append(_finding("sysmon_hashing_disabled", ["Sysmon"]))
    section = {
        "configured": True,
        "events": len(event_ids),
        "hashing": hashing or "none",
        "missing_events": missing,
        "broad_exclusions": broad,
    }
    return section, findings, issues


# ---- Velociraptor -----------------------------------------------------------
def normalize_velociraptor(
    raw: Any,
) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    """Validate a requested Velociraptor artifact set; never execute it."""
    if raw in (None, ""):
        return (
            {
                "artifacts": 0,
                "known": [],
                "unknown": [],
                "executed": False,
                "mode": "offline plan only",
            },
            [],
            [],
        )
    if not isinstance(raw, dict):
        raise ValueError("velociraptor must be an object")
    artifacts: list[str] = []
    issues: list[str] = []
    value = raw.get("artifacts")
    if value in (None, ""):
        value = []
    elif isinstance(value, str):
        value = [part.strip() for part in value.split(",") if part.strip()]
    if not isinstance(value, (list, tuple)):
        raise ValueError("velociraptor.artifacts must be a list")
    if len(value) > MAX_ITEMS:
        raise ValueError(
            f"at most {MAX_ITEMS} velociraptor.artifacts entries are accepted"
        )
    for index, item in enumerate(value):
        name = _text(item)
        if not name:
            issues.append(f"velociraptor.artifacts[{index}]: dropped empty entry")
            continue
        artifacts.append(name)
    known = sorted({name for name in artifacts if name in KNOWN_ARTIFACTS})
    unknown = sorted({name for name in artifacts if name not in KNOWN_ARTIFACTS})
    for name in unknown:
        issues.append(
            f"velociraptor.artifacts: unknown artifact {name!r} (not in curated list)"
        )
    if not artifacts:
        issues.append("velociraptor: no artifacts supplied")
    section = {
        "artifacts": len(artifacts),
        "known": known,
        "unknown": unknown,
        "executed": False,
        "mode": "offline plan only",
    }
    return section, [], issues


# ---- osquery ----------------------------------------------------------------
def normalize_osquery(
    raw: Any, stale_after_days: int = DEFAULT_STALE_AFTER_DAYS
) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    """Normalize supplied osquery agent rows and flag stale/outdated agents."""
    rows, issues = _records(raw, "osquery")
    stale: list[str] = []
    outdated: list[str] = []
    unknown_version: list[str] = []
    hosts: list[str] = []
    for index, row in enumerate(rows):
        name = _name(row, "osquery", index)
        hosts.append(name)
        seen = _int(
            row.get("last_seen_days", row.get("last_seen")),
            f"osquery[{index}].last_seen_days",
        )
        if seen is not None and seen > stale_after_days:
            stale.append(name)
        state = _outdated(
            row.get("version", row.get("osquery_version")), MIN_OSQUERY_VERSION
        )
        if state is None:
            unknown_version.append(name)
            issues.append(f"osquery[{index}]: missing or unparseable agent version")
        elif state:
            outdated.append(name)
    findings: list[dict[str, Any]] = []
    if stale:
        findings.append(_finding("osquery_agent_stale", stale))
    if outdated:
        findings.append(_finding("osquery_agent_outdated", outdated))
    section = {
        "agents": len(rows),
        "hosts": sorted(set(hosts)),
        "stale": sorted(stale),
        "outdated": sorted(outdated),
        "unknown_version": sorted(unknown_version),
        "stale_after_days": stale_after_days,
    }
    return section, findings, issues


# ---- Wazuh ------------------------------------------------------------------
def normalize_wazuh(raw: Any) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    """Normalize supplied Wazuh agent rows and flag status/version problems."""
    rows, issues = _records(raw, "wazuh")
    by_status = dict.fromkeys(WAZUH_STATUSES, 0)
    disconnected: list[str] = []
    never_connected: list[str] = []
    pending: list[str] = []
    outdated: list[str] = []
    hosts: list[str] = []
    for index, row in enumerate(rows):
        name = _name(row, "wazuh", index)
        hosts.append(name)
        status = _text(row.get("status")).lower().replace(" ", "_").replace("-", "_")
        if status not in WAZUH_STATUSES:
            issues.append(f"wazuh[{index}]: unknown agent status {row.get('status')!r}")
        else:
            by_status[status] += 1
            if status == "disconnected":
                disconnected.append(name)
            elif status == "never_connected":
                never_connected.append(name)
            elif status == "pending":
                pending.append(name)
        state = _outdated(row.get("version"), MIN_WAZUH_VERSION)
        if state:
            outdated.append(name)
        elif state is None and row.get("version") not in (None, ""):
            issues.append(f"wazuh[{index}]: unparseable agent version")
    findings: list[dict[str, Any]] = []
    if disconnected:
        findings.append(_finding("wazuh_agent_disconnected", disconnected))
    if never_connected:
        findings.append(_finding("wazuh_agent_never_connected", never_connected))
    if pending:
        findings.append(_finding("wazuh_agent_pending", pending))
    if outdated:
        findings.append(_finding("wazuh_agent_outdated", outdated))
    section = {
        "agents": len(rows),
        "hosts": sorted(set(hosts)),
        "by_status": by_status,
        "disconnected": sorted(disconnected),
        "never_connected": sorted(never_connected),
        "pending": sorted(pending),
        "outdated": sorted(outdated),
    }
    return section, findings, issues


def _coverage_gap(
    osquery: dict[str, Any], wazuh: dict[str, Any]
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    inventory: dict[str, str] = {}
    for name in osquery.get("hosts") or []:
        inventory.setdefault(name.lower(), name)
    covered = {name.lower() for name in wazuh.get("hosts") or []}
    gap = sorted(inventory[key] for key in inventory if key not in covered)
    if not gap:
        return {
            "osquery_hosts": len(inventory),
            "wazuh_hosts": len(covered),
            "gap": [],
        }, []
    return (
        {
            "osquery_hosts": len(inventory),
            "wazuh_hosts": len(covered),
            "gap": gap,
        },
        [_finding("endpoint_coverage_gap", gap)],
    )


def _risk(findings: list[dict[str, Any]]) -> tuple[int, str]:
    score = min(100, sum(SEVERITY_WEIGHT.get(item["severity"], 0) for item in findings))
    level = (
        "critical"
        if score >= 60
        else "high" if score >= 35 else "medium" if score >= 15 else "low"
    )
    return score, level


def analyze(
    sysmon: Any = None,
    velociraptor: Any = None,
    osquery: Any = None,
    wazuh: Any = None,
    stale_after_days: Any = None,
) -> dict[str, Any]:
    """Normalize supplied endpoint-telemetry metadata offline; nothing is run."""
    if not any((sysmon, velociraptor, osquery, wazuh)):
        raise ValueError("at least one endpoint telemetry section is required")
    stale = _int(stale_after_days, "stale_after_days", DEFAULT_STALE_AFTER_DAYS)
    stale = DEFAULT_STALE_AFTER_DAYS if stale is None else stale
    sysmon_section, sysmon_findings, issues = normalize_sysmon(sysmon)
    raptor_section, _, raptor_issues = normalize_velociraptor(velociraptor)
    osquery_section, osquery_findings, osquery_issues = normalize_osquery(
        osquery, stale
    )
    wazuh_section, wazuh_findings, wazuh_issues = normalize_wazuh(wazuh)
    issues.extend(raptor_issues)
    issues.extend(osquery_issues)
    issues.extend(wazuh_issues)
    coverage, coverage_findings = _coverage_gap(osquery_section, wazuh_section)
    findings = _sort_findings(
        sysmon_findings + osquery_findings + wazuh_findings + coverage_findings
    )
    counts = dict.fromkeys(VALID_SEVERITIES, 0)
    for finding in findings:
        counts[finding["severity"]] += 1
    score, risk = _risk(findings)
    return {
        "sysmon": sysmon_section,
        "velociraptor": raptor_section,
        "osquery": osquery_section,
        "wazuh": wazuh_section,
        "coverage": coverage,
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
    """Ledger endpoint-telemetry findings on the labeled host (caller scope-checks)."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in result.get("findings") or []:
        kind = _text(finding.get("kind"), 60) or "endpoint-telemetry"
        name = f"endpoint-telemetry: {kind}"[:200]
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
                or CWE_BY_KIND.get(kind, "CWE-778"),
                "module": "endpoint-telemetry",
                "reference": "https://attack.mitre.org/techniques/"
                + _text(finding.get("technique"), 40),
                "detail": detail[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned endpoint-telemetry result for sandbox mode and CI."""
    result = analyze(
        sysmon={
            "config_xml": (
                "<Sysmon><HashAlgorithms>none</HashAlgorithms>"
                "<EventFiltering><ProcessCreate onmatch='exclude'>"
                "<Image condition='begin with'>C:\\Windows\\</Image>"
                "</ProcessCreate><NetworkConnect onmatch='include'/>"
                "</EventFiltering></Sysmon>"
            ),
            "events": [{"event_id": 11}],
        },
        velociraptor={
            "artifacts": [
                "Windows.System.Pslist",
                "Windows.NTFS.MFT",
                "Custom.Unknown.Artifact",
            ]
        },
        osquery=[
            {"hostname": "WS01", "version": "5.12.1", "last_seen_days": 1},
            {"hostname": "WS02", "version": "4.9.0", "last_seen_days": 30},
        ],
        wazuh=[
            {"id": "001", "name": "WS01", "status": "active", "version": "4.7.3"},
            {"id": "002", "name": "DC01", "status": "disconnected", "version": "4.7.3"},
            {"id": "003", "name": "APP01", "status": "pending", "version": "3.13.0"},
            {"id": "004", "name": "APP02", "status": "never connected"},
        ],
    )
    result["sandbox"] = True
    return result


# ---- offline Markdown digest ------------------------------------------------
MAX_DIGEST_ROWS = 40
MAX_DIGEST_FIELD_CHARS = 120
MAX_REPORTED_ERRORS = 20
MAX_TELEMETRY_BYTES = 2 * 1024 * 1024
MAX_TELEMETRY_ROWS = 5000
TELEMETRY_DIGEST_FILENAME = "h4k-endpoint-telemetry.md"
_TELEMETRY_MARKERS = (
    "sysmon",
    "velociraptor",
    "osquery",
    "wazuh",
    "coverage",
    "findings",
    "issues",
    "summary",
    "risk_score",
    "risk",
    "read_only",
    "limitations",
    "sandbox",
    "host",
    "label",
)


def _as_non_negative_int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0
    return max(number, 0)


def _as_bool(value: Any) -> bool:
    return value if isinstance(value, bool) else False


def _cell(value: Any, limit: int = MAX_DIGEST_FIELD_CHARS) -> str:
    """One Markdown table cell: whitespace collapsed, pipes/backticks tamed."""
    text = " ".join(str("" if value is None else value).split())
    return text.replace("|", "\\|").replace("`", "'")[:limit]


def _parse_telemetry_snapshot(
    value: Any, label: str = "audit", depth: int = 0
) -> Mapping[str, Any]:
    """Accept a saved audit result, raw JSON text, content envelope or None."""
    if depth > 4:
        raise ValueError(f"{label} content envelope is nested too deeply")
    if value is None:
        return {}
    if isinstance(value, str):
        try:
            size = len(value.encode("utf-8"))
        except (AttributeError, UnicodeError):
            raise ValueError(f"{label} is not valid text") from None
        if size > MAX_TELEMETRY_BYTES:
            raise ValueError(f"{label} exceeds {MAX_TELEMETRY_BYTES} bytes")
        if not value.strip():
            return {}
        try:
            value = json.loads(value)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"{label} is not valid JSON") from exc

    if isinstance(value, Mapping):
        if "content" in value and not any(key in value for key in _TELEMETRY_MARKERS):
            inner = value["content"]
            if isinstance(inner, (str, Mapping)):
                return _parse_telemetry_snapshot(inner, label, depth + 1)
            raise ValueError(
                f"{label} must be an endpoint telemetry audit result, JSON text "
                "or a content envelope"
            )
        try:
            encoded = json.dumps(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{label} is not valid JSON data") from exc
        if len(encoded.encode("utf-8")) > MAX_TELEMETRY_BYTES:
            raise ValueError(f"{label} exceeds {MAX_TELEMETRY_BYTES} bytes")
        return value
    raise ValueError(
        f"{label} must be an endpoint telemetry audit result, JSON text or a "
        "content envelope"
    )


def _mapping_field(
    data: Mapping[str, Any], key: str, errors: list[str]
) -> Mapping[str, Any]:
    value = data.get(key)
    if value is None:
        return {}
    if isinstance(value, Mapping):
        return value
    errors.append(f"{key}: must be an object")
    return {}


def _list_field(data: Mapping[str, Any], key: str, errors: list[str]) -> list[Any]:
    value = data.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        errors.append(f"{key}: must be a list")
        return []
    if len(value) > MAX_TELEMETRY_ROWS:
        raise ValueError(f"{key} exceeds {MAX_TELEMETRY_ROWS} rows")
    return value


def _bounded_names(value: Any) -> dict[str, Any]:
    if not isinstance(value, (list, tuple)):
        return {
            "items": [],
            "count": 0,
            "returned": 0,
            "truncated": False,
        }
    names: list[str] = []
    for item in value[:MAX_TELEMETRY_ROWS]:
        text = _text(item, MAX_DIGEST_FIELD_CHARS)
        if text and text not in names:
            names.append(text)
    names.sort()
    returned = names[:MAX_DIGEST_ROWS]
    return {
        "items": returned,
        "count": len(names),
        "returned": len(returned),
        "truncated": len(names) > len(returned),
    }


def _digest_findings(raw_rows: list[Any], errors: list[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for index, raw in enumerate(raw_rows):
        if not isinstance(raw, Mapping):
            errors.append(f"findings[{index}]: not an object")
            continue
        kind = _text(raw.get("kind"), 80)
        title = _text(raw.get("title"), 200)
        if not kind and not title:
            errors.append(f"findings[{index}]: kind or title is required")
            continue
        kind = kind or "endpoint-telemetry"
        title = title or kind
        severity = _text(raw.get("severity"), 20).upper()
        if severity not in VALID_SEVERITIES:
            severity = "INFO"
        targets: list[str] = []
        raw_targets = raw.get("targets")
        if isinstance(raw_targets, (list, tuple)):
            for target in raw_targets[:20]:
                text = _text(target, MAX_DIGEST_FIELD_CHARS)
                if text and text not in targets:
                    targets.append(text)
        targets.sort()
        findings.append(
            {
                "kind": kind,
                "title": title,
                "severity": severity,
                "category": _text(raw.get("category"), 40),
                "cwe": _text(raw.get("cwe"), 40),
                "technique": _text(raw.get("technique"), 40),
                "targets": targets,
                "detail": _text(raw.get("detail"), 300),
                "remediation": _text(raw.get("remediation"), 300),
            }
        )
    findings.sort(
        key=lambda row: (
            SEVERITY_ORDER.get(row["severity"], 99),
            row["kind"].lower(),
            row["title"].lower(),
            row["category"].lower(),
        )
    )
    return findings


def _digest_issues(data: Mapping[str, Any], errors: list[str]) -> list[str]:
    raw_issues = data.get("issues")
    if raw_issues is None:
        return []
    if not isinstance(raw_issues, list):
        errors.append("issues: must be a list")
        return []
    if len(raw_issues) > MAX_TELEMETRY_ROWS:
        raise ValueError(f"issues exceeds {MAX_TELEMETRY_ROWS} rows")
    issues: list[str] = []
    for raw in raw_issues:
        text = _text(raw, MAX_DIGEST_FIELD_CHARS)
        if text:
            issues.append(text)
    return issues


def build_digest(audit_result: Any, *, label: str = "") -> dict[str, Any]:
    """Summarize an offline endpoint-telemetry result for a Markdown handoff.

    Accepts a saved ``POST /api/source/endpoint-telemetry`` result, raw JSON
    text, a content envelope or ``None``. Only whitelisted fields leave this
    function: raw Sysmon XML and free-form finding evidence are dropped (for
    example broad exclusion paths are reported as the bounded, already-flagged
    list), Velociraptor execution is forced false, findings are sorted
    severity-first and rendered tables are capped at ``MAX_DIGEST_ROWS`` with
    malformed rows counted/reported rather than fatal. Pure: no deploy,
    collector, query, file, socket, clock or model.
    """
    data = _parse_telemetry_snapshot(audit_result)
    errors: list[str] = []
    findings_all = _digest_findings(_list_field(data, "findings", errors), errors)
    issues_all = _digest_issues(data, errors)

    sysmon_in = _mapping_field(data, "sysmon", errors)
    sysmon = {
        "configured": _as_bool(sysmon_in.get("configured")),
        "events": _as_non_negative_int(sysmon_in.get("events")),
        "hashing": _text(sysmon_in.get("hashing"), 40).lower() or "unknown",
        "missing_events": _bounded_names(sysmon_in.get("missing_events")),
        "broad_exclusions": _bounded_names(sysmon_in.get("broad_exclusions")),
    }

    raptor_in = _mapping_field(data, "velociraptor", errors)
    raptor = {
        "artifacts": _as_non_negative_int(raptor_in.get("artifacts")),
        "known": _bounded_names(raptor_in.get("known")),
        "unknown": _bounded_names(raptor_in.get("unknown")),
        "executed": False,
        "mode": _text(raptor_in.get("mode"), 80) or "offline plan only",
    }

    osquery_in = _mapping_field(data, "osquery", errors)
    stale_after = osquery_in.get("stale_after_days")
    osquery = {
        "agents": _as_non_negative_int(osquery_in.get("agents")),
        "stale_after_days": (
            _as_non_negative_int(stale_after)
            if stale_after is not None
            else DEFAULT_STALE_AFTER_DAYS
        ),
        "hosts": _bounded_names(osquery_in.get("hosts")),
        "stale": _bounded_names(osquery_in.get("stale")),
        "outdated": _bounded_names(osquery_in.get("outdated")),
        "unknown_version": _bounded_names(osquery_in.get("unknown_version")),
    }

    wazuh_in = _mapping_field(data, "wazuh", errors)
    raw_by_status = wazuh_in.get("by_status")
    if raw_by_status is not None and not isinstance(raw_by_status, Mapping):
        errors.append("wazuh.by_status: must be an object")
        raw_by_status = {}
    by_status = {
        status: _as_non_negative_int((raw_by_status or {}).get(status))
        for status in WAZUH_STATUSES
    }
    wazuh = {
        "agents": _as_non_negative_int(wazuh_in.get("agents")),
        "hosts": _bounded_names(wazuh_in.get("hosts")),
        "by_status": by_status,
        "disconnected": _bounded_names(wazuh_in.get("disconnected")),
        "never_connected": _bounded_names(wazuh_in.get("never_connected")),
        "pending": _bounded_names(wazuh_in.get("pending")),
        "outdated": _bounded_names(wazuh_in.get("outdated")),
    }

    coverage_in = _mapping_field(data, "coverage", errors)
    coverage = {
        "osquery_hosts": _as_non_negative_int(coverage_in.get("osquery_hosts")),
        "wazuh_hosts": _as_non_negative_int(coverage_in.get("wazuh_hosts")),
        "gap": _bounded_names(coverage_in.get("gap")),
    }

    by_severity = dict.fromkeys(VALID_SEVERITIES, 0)
    for finding in findings_all:
        by_severity[finding["severity"]] += 1
    score, risk = _risk(findings_all)
    returned = min(len(findings_all), MAX_DIGEST_ROWS)
    summary = {
        "findings": len(findings_all),
        "by_severity": by_severity,
        "risk_score": score,
        "risk": risk,
        "issues": len(issues_all),
        "executed": False,
        "deployed": False,
        "read_only": True,
    }

    return {
        "label": str(label or ""),
        "sysmon": sysmon,
        "velociraptor": raptor,
        "osquery": osquery,
        "wazuh": wazuh,
        "coverage": coverage,
        "findings": {
            "count": len(findings_all),
            "rows": findings_all[:returned],
            "returned": returned,
            "truncated": len(findings_all) > returned,
        },
        "summary": summary,
        "issue_count": len(issues_all),
        "issues": issues_all[:MAX_REPORTED_ERRORS],
        "issues_truncated": len(issues_all) > MAX_REPORTED_ERRORS,
        "skipped_rows": len(errors),
        "errors": errors[:MAX_REPORTED_ERRORS],
        "errors_truncated": len(errors) > MAX_REPORTED_ERRORS,
        "read_only": True,
    }


def _section(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _render_names(section: Mapping[str, Any], label: str) -> list[str]:
    names = section.get("items")
    name_list = names if isinstance(names, list) else []
    count = _as_non_negative_int(section.get("count", len(name_list)))
    text = ", ".join(_cell(name, 80) for name in name_list[:MAX_DIGEST_ROWS])
    lines = [f"- {label} ({count}): {text or 'none'}"]
    if _as_bool(section.get("truncated")):
        lines.append(f"- … more {label.lower()} omitted (showing {MAX_DIGEST_ROWS})")
    return lines


def render_digest(report: Mapping[str, Any]) -> str:
    """Render a ``build_digest`` report as a bounded Markdown handoff."""
    label = str(report.get("label") or "")
    summary = _section(report.get("summary"))
    sysmon = _section(report.get("sysmon"))
    raptor = _section(report.get("velociraptor"))
    osquery = _section(report.get("osquery"))
    wazuh = _section(report.get("wazuh"))
    coverage = _section(report.get("coverage"))

    title = "# Endpoint telemetry digest"
    if label:
        title += f" — {_cell(label)}"
    lines = [title, ""]
    if label:
        lines.append(f"- Label: `{_cell(label)}`")
    lines += [
        f"- Risk: {_cell(summary.get('risk') or 'low', 20)} "
        f"({_as_non_negative_int(summary.get('risk_score'))}/100)",
        "- Summary: "
        + f"findings {_as_non_negative_int(summary.get('findings'))}, "
        + f"issues {_as_non_negative_int(summary.get('issues'))}, "
        + f"executed {'yes' if _as_bool(summary.get('executed')) else 'no'}, "
        + f"deployed {'yes' if _as_bool(summary.get('deployed')) else 'no'}",
        "- Read-only: operator-supplied deployment metadata only — no deploy, "
        "collector, query, file, socket, clock, model or credential material",
        "",
        "## Sysmon",
        "",
        f"- Configured: {'yes' if _as_bool(sysmon.get('configured')) else 'no'}",
        f"- Events enabled: {_as_non_negative_int(sysmon.get('events'))}",
        f"- Hashing: {_cell(sysmon.get('hashing') or 'unknown', 40)}",
    ]
    lines += _render_names(_section(sysmon.get("missing_events")), "Missing events")
    lines += _render_names(_section(sysmon.get("broad_exclusions")), "Broad exclusions")

    lines += ["", "## Velociraptor", ""]
    lines += [
        f"- Requested artifacts: {_as_non_negative_int(raptor.get('artifacts'))}",
        f"- Executed: {'yes' if _as_bool(raptor.get('executed')) else 'no'}",
        f"- Mode: {_cell(raptor.get('mode') or 'offline plan only', 80)}",
    ]
    lines += _render_names(_section(raptor.get("known")), "Known")
    lines += _render_names(_section(raptor.get("unknown")), "Unknown")

    lines += ["", "## osquery", ""]
    lines.append(
        f"- Agents: {_as_non_negative_int(osquery.get('agents'))} "
        f"(stale after {_as_non_negative_int(osquery.get('stale_after_days'))} days)"
    )
    for key, text in (
        ("hosts", "Hosts"),
        ("stale", "Stale agents"),
        ("outdated", "Outdated agents"),
        ("unknown_version", "Unknown agent version"),
    ):
        lines += _render_names(_section(osquery.get(key)), text)

    lines += ["", "## Wazuh", ""]
    by_status = _section(wazuh.get("by_status"))
    status_text = ", ".join(
        f"{status} {_as_non_negative_int(by_status.get(status))}"
        for status in WAZUH_STATUSES
    )
    lines += [
        f"- Agents: {_as_non_negative_int(wazuh.get('agents'))}",
        f"- Status: {status_text}",
    ]
    for key, text in (
        ("hosts", "Hosts"),
        ("disconnected", "Disconnected agents"),
        ("never_connected", "Never-connected agents"),
        ("pending", "Pending agents"),
        ("outdated", "Outdated agents"),
    ):
        lines += _render_names(_section(wazuh.get(key)), text)

    lines += ["", "## Coverage", ""]
    lines.append(
        f"- osquery hosts: {_as_non_negative_int(coverage.get('osquery_hosts'))}, "
        f"Wazuh hosts: {_as_non_negative_int(coverage.get('wazuh_hosts'))}"
    )
    lines += _render_names(_section(coverage.get("gap")), "Coverage gaps")

    findings = _section(report.get("findings"))
    rows = findings.get("rows")
    row_list = rows if isinstance(rows, list) else []
    count = _as_non_negative_int(findings.get("count", len(row_list)))
    returned = _as_non_negative_int(findings.get("returned", len(row_list)))
    lines += ["", f"## Findings ({count})", ""]
    if not row_list:
        lines.append("No findings recorded.")
    else:
        headers = (
            "Severity",
            "Kind",
            "Title",
            "Category",
            "CWE",
            "Technique",
            "Targets",
            "Detail",
        )
        lines.append("| " + " | ".join(headers) + " |")
        lines.append("| " + " | ".join("---" for _ in headers) + " |")
        for row in row_list[:MAX_DIGEST_ROWS]:
            if not isinstance(row, Mapping):
                continue
            targets = row.get("targets")
            target_text = ", ".join(
                _cell(target, 80)
                for target in (targets if isinstance(targets, list) else [])[:20]
            )
            cells = [
                _cell(row.get("severity")),
                _cell(row.get("kind")),
                _cell(row.get("title")),
                _cell(row.get("category")),
                _cell(row.get("cwe")),
                _cell(row.get("technique")),
                _cell(target_text),
                _cell(row.get("detail")),
            ]
            lines.append("| " + " | ".join(cells) + " |")
        if count > returned:
            lines.append(f"- … {count - returned} more row(s) omitted")

    issue_count = _as_non_negative_int(report.get("issue_count"))
    if issue_count:
        lines += ["", f"## Issues ({issue_count})", ""]
        issues = report.get("issues") or []
        for issue in issues[:MAX_REPORTED_ERRORS]:
            lines.append(f"- {_cell(issue)}")
        if report.get("issues_truncated"):
            lines.append(f"- … {issue_count - MAX_REPORTED_ERRORS} more omitted")
    skipped = _as_non_negative_int(report.get("skipped_rows"))
    if skipped:
        lines += ["", f"## Skipped rows ({skipped})", ""]
        errors = report.get("errors") or []
        for error in errors[:MAX_REPORTED_ERRORS]:
            lines.append(f"- {_cell(error)}")
        if report.get("errors_truncated"):
            lines.append(f"- … {skipped - MAX_REPORTED_ERRORS} more omitted")

    lines += [
        "",
        "_Read-only digest of an offline endpoint-telemetry audit — no deploy, "
        "collector, query, file, socket, clock, model or credential material._",
    ]
    return "\n".join(lines) + "\n"
