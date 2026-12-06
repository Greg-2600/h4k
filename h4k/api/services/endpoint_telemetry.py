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

import re
import xml.etree.ElementTree as ET  # nosec B405 - operator-pasted local lab config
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
