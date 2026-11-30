"""Purple-team pack: D3FEND map, tabletop, deception and replay (Backlog #77).

A small, deterministic bridge from an observed ATT&CK technique to the
defender's side of the house:

* **D3FEND map** attaches curated MITRE D3FEND countermeasure references to
  each technique (with a generic fallback for techniques outside h4k's curated
  subset).
* **Tabletop generator** builds a repeatable detect/contain/eradicate/recover
  scenario from the supplied techniques and their expected detections.
* **Deception suggestions** name honeypots, canaries and decoys that would
  surface the technique, with a placement and detection signal.
* **Replay check** compares each technique's expected telemetry (log sources
  and event IDs from ``services.attck``) with operator-supplied observed
  telemetry and reports covered / gap / not_checked. Detection gaps are the
  only rows that may be ledgered, on the labeled host and only when telemetry
  was supplied.

Nothing here runs an attack, executes a tool, calls a model or touches the
network. It is a planning/analysis aid, not an automated red-team replay.
Sandbox mode returns canned data.
"""

from __future__ import annotations

import re
from typing import Any

from services import attck

LIMITATIONS = (
    "Offline, deterministic purple-team planning only: the D3FEND map is a "
    "curated subset (unknown techniques fall back to generic countermeasures), "
    "tabletop injects and deception ideas are templates to adapt, and the "
    "replay check only compares expected log sources/event IDs with the "
    "telemetry strings the operator supplied — it does not run an attack, "
    "query a SIEM or prove that a detection fires. No network, model or tool "
    "is invoked, and only detection gaps are persisted (scope-checked)."
)

MAX_ITEMS = 50
MAX_TELEMETRY = 200
MAX_TEXT = 400

_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)

# Curated D3FEND countermeasure references (a small, honest subset of the
# public ontology; descriptions are h4k's own one-liners).
D3FEND: dict[str, dict[str, str]] = {
    "D3-AL": {
        "id": "D3-AL",
        "name": "Account Locking",
        "description": "Lock an account after repeated failed authentication.",
    },
    "D3-MFA": {
        "id": "D3-MFA",
        "name": "Multi-factor Authentication",
        "description": "Require a second factor for account authentication.",
    },
    "D3-UBA": {
        "id": "D3-UBA",
        "name": "User Behavior Analysis",
        "description": "Baseline and alert on anomalous user or host behavior.",
    },
    "D3-NTA": {
        "id": "D3-NTA",
        "name": "Network Traffic Analysis",
        "description": "Inspect network flows for anomalous or malicious patterns.",
    },
    "D3-IPI": {
        "id": "D3-IPI",
        "name": "Inbound Traffic Inspection",
        "description": "Inspect inbound requests before they reach the service.",
    },
    "D3-OTA": {
        "id": "D3-OTA",
        "name": "Outbound Traffic Analysis",
        "description": "Inspect outbound connections for unwanted destinations.",
    },
    "D3-NS": {
        "id": "D3-NS",
        "name": "Network Segmentation",
        "description": "Restrict which hosts and services can reach each other.",
    },
    "D3-NI": {
        "id": "D3-NI",
        "name": "Network Isolation",
        "description": "Cut a compromised host off from the network.",
    },
    "D3-EAL": {
        "id": "D3-EAL",
        "name": "Executable Allowlisting",
        "description": "Only permit approved executables to run.",
    },
    "D3-EDL": {
        "id": "D3-EDL",
        "name": "Executable Denylisting",
        "description": "Block known-bad executables or command patterns.",
    },
    "D3-FAPA": {
        "id": "D3-FAPA",
        "name": "File Access Pattern Analysis",
        "description": "Alert on unusual file read patterns or bulk access.",
    },
    "D3-RAPA": {
        "id": "D3-RAPA",
        "name": "Resource Access Pattern Analysis",
        "description": "Alert on unusual access to sensitive resources.",
    },
    "D3-FIM": {
        "id": "D3-FIM",
        "name": "File Integrity Monitoring",
        "description": "Detect unexpected changes to protected files.",
    },
    "D3-PSA": {
        "id": "D3-PSA",
        "name": "Process Spawn Analysis",
        "description": "Inspect process lineage and unusual parent/child pairs.",
    },
    "D3-SCA": {
        "id": "D3-SCA",
        "name": "System Call Analysis",
        "description": "Inspect system calls for escape or abuse primitives.",
    },
    "D3-CH": {
        "id": "D3-CH",
        "name": "Credential Hardening",
        "description": "Harden stored and transmitted credentials.",
    },
    "D3-PM": {
        "id": "D3-PM",
        "name": "Patch Management",
        "description": "Track and remediate known vulnerable software.",
    },
}

TECHNIQUE_D3FEND: dict[str, tuple[str, ...]] = {
    "T1016": ("D3-NTA", "D3-UBA"),
    "T1018": ("D3-NTA", "D3-IPI"),
    "T1046": ("D3-NTA", "D3-IPI"),
    "T1110": ("D3-AL", "D3-MFA", "D3-UBA"),
    "T1078": ("D3-MFA", "D3-CH", "D3-UBA"),
    "T1021": ("D3-NS", "D3-NTA", "D3-UBA"),
    "T1190": ("D3-IPI", "D3-EDL", "D3-PM"),
    "T1611": ("D3-SCA", "D3-EAL", "D3-NI"),
    "T1499": ("D3-OTA", "D3-NTA"),
    "T1059": ("D3-PSA", "D3-EAL", "D3-SCA"),
    "T1005": ("D3-FAPA", "D3-RAPA", "D3-FIM"),
}

GENERIC_D3FEND: tuple[str, ...] = ("D3-NTA", "D3-UBA", "D3-PM")

TECHNIQUE_DECEPTION: dict[str, tuple[dict[str, str], ...]] = {
    "T1016": (
        {
            "kind": "decoy",
            "name": "Decoy network services",
            "placement": "A low-interaction host on a monitored segment.",
            "detection_signal": "Any connection to the decoy host or its services.",
        },
    ),
    "T1018": (
        {
            "kind": "honeypot",
            "name": "Honey host",
            "placement": "An unused address in the server VLAN.",
            "detection_signal": "ARP/ICMP/ping sweeps or SMB probes to the honey host.",
        },
    ),
    "T1046": (
        {
            "kind": "honeypot",
            "name": "Honey ports",
            "placement": "Closed decoy ports on a monitored host.",
            "detection_signal": "SYN or connect attempts to ports that should stay closed.",
        },
    ),
    "T1110": (
        {
            "kind": "honeypot",
            "name": "Decoy SSH login",
            "placement": "A low-interaction SSH service with a fake banner.",
            "detection_signal": "Repeated failed logins against the decoy account.",
        },
        {
            "kind": "canary",
            "name": "Honey credential",
            "placement": "A password-store entry that is never used by real users.",
            "detection_signal": "Any authentication attempt with the honey credential.",
        },
    ),
    "T1078": (
        {
            "kind": "canary",
            "name": "Canary service account",
            "placement": "An unused service account with a monitored login.",
            "detection_signal": "Any successful login to the canary account.",
        },
        {
            "kind": "decoy",
            "name": "Decoy admin account",
            "placement": "A non-privileged account named like an administrator.",
            "detection_signal": "Enumeration or login attempts against the decoy admin.",
        },
    ),
    "T1021": (
        {
            "kind": "honeypot",
            "name": "Honey SMB share",
            "placement": "A read-only share on a decoy file server.",
            "detection_signal": "Share enumeration or reads of the canary files.",
        },
        {
            "kind": "canary",
            "name": "Canary file on a share",
            "placement": "A uniquely named document in a shared directory.",
            "detection_signal": "File open/read events for the canary document.",
        },
    ),
    "T1190": (
        {
            "kind": "honeypot",
            "name": "Web honeypot",
            "placement": "A decoy virtual host behind the same WAF.",
            "detection_signal": "Exploit-shaped requests to the decoy virtual host.",
        },
        {
            "kind": "canary",
            "name": "Canary URL",
            "placement": "A link that only a crawler or attacker would follow.",
            "detection_signal": "Requests to the canary URL with a unique token.",
        },
    ),
    "T1611": (
        {
            "kind": "decoy",
            "name": "Decoy container socket",
            "placement": "A monitored socket path with no real runtime behind it.",
            "detection_signal": "Access attempts to the decoy socket path.",
        },
        {
            "kind": "canary",
            "name": "Canary host file",
            "placement": "A sentinel file outside the container's expected mount.",
            "detection_signal": "Reads of the sentinel file from inside a container.",
        },
    ),
    "T1499": (
        {
            "kind": "honeypot",
            "name": "Canary endpoint",
            "placement": "A cheap decoy endpoint with a rate-limit alarm.",
            "detection_signal": "Sustained load or crash-shaped input on the decoy.",
        },
    ),
    "T1059": (
        {
            "kind": "decoy",
            "name": "Decoy script",
            "placement": "A script that logs any invocation and exits.",
            "detection_signal": "Execution of the decoy script or its wrapper.",
        },
    ),
    "T1005": (
        {
            "kind": "canary",
            "name": "Honey document",
            "placement": "A file with a unique marker in a sensitive directory.",
            "detection_signal": "Open/read events or exfiltration of the honey document.",
        },
    ),
}

GENERIC_DECEPTION: tuple[dict[str, str], ...] = (
    {
        "kind": "canary",
        "name": "Canary token",
        "placement": "A token embedded in a plausible but unused resource.",
        "detection_signal": "Any use of the token from an unexpected source.",
    },
)

_DIFFICULTY_ROUNDS = {
    "light": ("Detect", "Contain", "Lessons learned"),
    "standard": ("Detect", "Contain", "Eradicate", "Recover"),
    "deep": ("Detect", "Contain", "Eradicate", "Recover", "Lessons learned"),
}


def _norm(value: Any) -> str:
    return " ".join(str(value or "").lower().split())


def _as_list(value: Any, name: str, limit: int = MAX_ITEMS) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{name} must be a list")
    if len(value) > limit:
        raise ValueError(f"at most {limit} {name} allowed")
    return value


def _text(value: Any, name: str, limit: int = MAX_TEXT) -> str:
    text = str(value or "").strip()
    if len(text) > limit:
        raise ValueError(f"{name} too large (max {limit} characters)")
    return text


def _technique_id(raw: Any, index: int) -> str:
    if isinstance(raw, dict):
        raw = raw.get("id") or raw.get("technique")
    tid = str(raw or "").strip().upper()
    if not tid:
        raise ValueError(f"techniques[{index}] must include an id")
    if not _TECHNIQUE_RE.match(tid):
        raise ValueError(f"techniques[{index}] is not a valid ATT&CK id: {tid}")
    return tid


def _countermeasures(technique_id: str) -> list[dict[str, str]]:
    ids = TECHNIQUE_D3FEND.get(technique_id, GENERIC_D3FEND)
    return [dict(D3FEND[item]) for item in ids]


def _deception(technique_id: str) -> list[dict[str, str]]:
    ideas = TECHNIQUE_DECEPTION.get(technique_id, GENERIC_DECEPTION)
    return [dict(item) for item in ideas]


def _expected_telemetry(detection: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for key in ("log_sources", "event_ids"):
        for item in detection.get(key) or []:
            text = str(item).strip()
            if text and text not in out:
                out.append(text)
    return out


def _match_telemetry(expected: list[str], telemetry: list[str]) -> list[str]:
    matched: list[str] = []
    for item in expected:
        needle = _norm(item)
        for supplied in telemetry:
            hay = _norm(supplied)
            if hay and (hay in needle or needle in hay):
                matched.append(item)
                break
    return matched


def _resolve_techniques(
    techniques: list[Any], actions: list[Any], findings: list[Any]
) -> list[str]:
    ids: set[str] = set()
    for index, raw in enumerate(techniques):
        ids.add(_technique_id(raw, index))
    for index, raw in enumerate(actions):
        if not isinstance(raw, str):
            raise ValueError(f"actions[{index}] must be a string")
        ids.update(attck.techniques_for_action(raw))
    for index, raw in enumerate(findings):
        if not isinstance(raw, dict):
            raise ValueError(f"findings[{index}] must be an object")
        ids.update(attck.techniques_for_finding(raw))
    return sorted(ids)


def build_tabletop(
    rows: list[dict[str, Any]], scenario: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Build a deterministic tabletop from the resolved technique rows."""
    scenario = scenario or {}
    if not isinstance(scenario, dict):
        raise ValueError("scenario must be an object")
    difficulty = _text(scenario.get("difficulty") or "standard", "difficulty", 40)
    difficulty = difficulty.lower()
    if difficulty not in _DIFFICULTY_ROUNDS:
        raise ValueError("difficulty must be light, standard or deep")
    tactics = sorted({row["tactic"] for row in rows if row.get("tactic")})
    default_name = "Purple-team tabletop"
    if tactics:
        default_name += ": " + " / ".join(tactics[:2])
    name = _text(scenario.get("name") or default_name, "scenario name", 120)
    participants = scenario.get("participants")
    if participants is None:
        participants = [
            "SOC analyst",
            "Detection engineer",
            "Incident responder",
            "Blue-team lead",
            "Red-team operator",
        ]
    participants = _as_list(participants, "participants")
    participants = [_text(item, "participant", 80) for item in participants]
    focus = [row["id"] for row in rows]
    names = ", ".join(f"{row['id']} {row['name']}" for row in rows)
    detections = sorted(
        {
            item
            for row in rows
            for item in (row.get("replay") or {}).get("expected_telemetry") or []
        }
    )
    rounds: list[dict[str, Any]] = []
    for phase in _DIFFICULTY_ROUNDS[difficulty]:
        if phase == "Detect":
            inject = f"Telemetry shows activity consistent with {names}."
            questions = [
                "Which signal fires first, and on which sensor?",
                "What is the expected false-positive rate?",
            ]
        elif phase == "Contain":
            inject = "The activity is confirmed; the affected host is still reachable."
            questions = [
                "What is the least-disruptive containment step?",
                "How do we keep evidence while isolating the host?",
            ]
        elif phase == "Eradicate":
            inject = "Containment is in place; the root cause must be removed."
            questions = [
                "Which countermeasure closes the technique for good?",
                "What regression check proves it stays closed?",
            ]
        elif phase == "Recover":
            inject = "The technique is blocked; normal operations must resume."
            questions = [
                "What is the safe restore order?",
                "Which detections stay armed after recovery?",
            ]
        else:
            inject = "The exercise is complete; capture what to change."
            questions = [
                "Which detection or countermeasure was missing?",
                "Who owns the follow-up and by when?",
            ]
        rounds.append(
            {
                "phase": phase,
                "inject": inject,
                "questions": questions,
                "expected_detections": detections,
            }
        )
    return {
        "name": name,
        "difficulty": difficulty,
        "participants": participants,
        "focus_techniques": focus,
        "rounds": rounds,
        "success_criteria": [
            "Every focus technique has at least one expected detection.",
            "Each gap has a named owner and a follow-up date.",
            "Containment is reversible and preserves evidence.",
        ],
        "facilitator_notes": [
            "Keep the injects hypothetical; do not run attacks during the tabletop.",
            "Record decisions and gaps, not just the narrative.",
        ],
    }


def analyze(
    techniques: list[Any] | None = None,
    actions: list[Any] | None = None,
    findings: list[Any] | None = None,
    telemetry: list[Any] | None = None,
    scenario: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Map techniques to countermeasures, a tabletop, deception and replay."""
    raw_techniques = _as_list(techniques, "techniques")
    raw_actions = _as_list(actions, "actions")
    raw_findings = _as_list(findings, "findings")
    supplied = _as_list(telemetry, "telemetry", MAX_TELEMETRY)
    telemetry_text = [_text(item, "telemetry item", 200) for item in supplied]
    if not raw_techniques and not raw_actions and not raw_findings:
        raise ValueError("at least one technique, action or finding required")
    ids = _resolve_techniques(raw_techniques, raw_actions, raw_findings)
    if not ids:
        raise ValueError("no ATT&CK techniques resolved from the supplied input")
    rows: list[dict[str, Any]] = []
    for tid in ids:
        meta = attck.detection_for(tid)
        detection = meta.get("detection") or {}
        expected = _expected_telemetry(detection)
        matched = _match_telemetry(expected, telemetry_text)
        if not telemetry_text:
            status = "not_checked"
        elif matched:
            status = "covered"
        else:
            status = "gap"
        replay = {
            "technique": tid,
            "name": meta.get("name") or "Unknown",
            "expected_log_sources": list(detection.get("log_sources") or []),
            "expected_event_ids": list(detection.get("event_ids") or []),
            "expected_telemetry": expected,
            "matched_telemetry": matched,
            "missing_telemetry": [item for item in expected if item not in matched],
            "status": status,
            "notes": str(detection.get("notes") or ""),
            "steps": [
                f"Replay {tid} {meta.get('name') or 'activity'} in an isolated lab.",
                "Confirm the expected log source/event ID is present.",
                "Map the alert to the technique and record the detection gap.",
            ],
        }
        rows.append(
            {
                "id": tid,
                "name": meta.get("name") or "Unknown",
                "tactic": meta.get("tactic") or "Unknown",
                "countermeasures": _countermeasures(tid),
                "deception": _deception(tid),
                "replay": replay,
            }
        )
    tabletop = build_tabletop(rows, scenario)
    deception: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for row in rows:
        for idea in row["deception"]:
            key = (idea["kind"], idea["name"])
            if key in seen:
                for existing in deception:
                    if (existing["kind"], existing["name"]) == key:
                        existing["techniques"].append(row["id"])
                        break
                continue
            seen.add(key)
            deception.append({**idea, "techniques": [row["id"]]})
    d3fend_ids = sorted({cm["id"] for row in rows for cm in row["countermeasures"]})
    statuses = [row["replay"]["status"] for row in rows]
    return {
        "techniques": rows,
        "d3fend": [dict(D3FEND[item]) for item in d3fend_ids],
        "tabletop": tabletop,
        "deception": deception,
        "replay": [row["replay"] for row in rows],
        "summary": {
            "technique_count": len(rows),
            "countermeasure_count": len(d3fend_ids),
            "deception_count": len(deception),
            "tabletop_rounds": len(tabletop["rounds"]),
            "telemetry_supplied": bool(telemetry_text),
            "covered": statuses.count("covered"),
            "gaps": statuses.count("gap"),
            "not_checked": statuses.count("not_checked"),
        },
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger detection gaps only; covered/not-checked techniques stay quiet."""
    rows: list[dict[str, Any]] = []
    for row in result.get("techniques") or []:
        replay = row.get("replay") or {}
        if replay.get("status") != "gap":
            continue
        expected = ", ".join(replay.get("expected_telemetry") or [])[:300]
        rows.append(
            {
                "host": host,
                "name": (
                    f"purple-team: detection gap for {row.get('id')} "
                    f"{row.get('name')}"
                )[:200],
                "severity": "MEDIUM",
                "module": "purple-team",
                "reference": str(row.get("id") or ""),
                "detail": (
                    "no supplied telemetry matched the expected sources: "
                    f"{expected or 'none recorded'}"
                )[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned result for sandbox mode and CI."""
    result = analyze(
        techniques=["T1110", "T1190", "T1021"],
        telemetry=[
            "Linux auth.log failed password",
            "WAF alerts",
        ],
        scenario={"name": "Sandbox purple-team tabletop", "difficulty": "standard"},
    )
    result["sandbox"] = True
    return result
