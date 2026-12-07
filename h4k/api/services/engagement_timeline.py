"""Engagement timeline: scan → credentials → access → objectives (#31).

An engagement store accumulates hosts, services, credentials, access, vulns,
shares, coverage and crown jewels, but each read is a *snapshot*. An operator
still has to answer the question a report reviewer asks first: **when did
this happen, and in what order?**

This module turns the store's existing timestamps into one deterministic
chronology and a markdown handoff. It adds no storage and no wall clock:

* **events** — one normalized record per store fact (engagement created, host
  or service first seen, credential recorded, credential verified on a host,
  login attempt result, finding, share, coverage pass, crown jewel declared);
* **phases** — recon / access / lateral / objective / review buckets with
  counts and first/last timestamps;
* **milestones** — the first event of each phase (the story beats);
* **gaps** — the longest quiet periods between consecutive events.

Credential *passwords* are never copied into a timeline event, a count, an
export or a log line: only the user, service, host and verdict are emitted.
Everything is read-only and offline — no request, socket, process, file,
clock, model or dataset bundle.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

LIMITATIONS = (
    "Read-only chronology over facts already stored in the engagement: host and "
    "service first-seen timestamps, credential and access records, attempt "
    "ledger rows, findings, shares, coverage updates and declared crown "
    "jewels. It does not record or replay anything, send a request, open a "
    "socket, start a process, read a file, touch the clock, call a model or "
    "bundle a dataset, and it never copies a credential password into an "
    "event or an export. Timestamps have second resolution, so events that "
    "happened in the same second share a stable, kind-ordered position rather "
    "than a claimed ordering. A sparse timeline is honest: missing phases mean "
    "the store has no evidence for them, not that nothing happened."
)

MAX_EVENTS = 2000
DEFAULT_LIMIT = 500
MAX_TEXT = 400

# Ordering rank only breaks ties inside the same second; it is not a claim
# that, say, every host was seen before every service.
EVENT_KINDS = (
    "engagement",
    "scan",
    "host",
    "service",
    "credential",
    "access",
    "attempt",
    "vuln",
    "share",
    "objective",
    "coverage",
    "path",
    "note",
)
KIND_RANK = {kind: rank for rank, kind in enumerate(EVENT_KINDS)}

# phase -> kinds that belong to it, in display order.
PHASE_ORDER = ("recon", "access", "lateral", "objective", "review")
PHASE_KINDS = {
    "recon": ("engagement", "scan", "host", "service", "vuln", "share"),
    "access": ("credential", "attempt"),
    "lateral": ("access",),
    "objective": ("objective", "path"),
    "review": ("coverage", "note"),
}
KIND_PHASE = {kind: phase for phase in PHASE_ORDER for kind in PHASE_KINDS[phase]}

# The first event per kind that tells the engagement's story.
MILESTONE_KINDS = (
    "engagement",
    "scan",
    "host",
    "service",
    "credential",
    "access",
    "vuln",
    "objective",
)


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    text = " ".join(str(value).split())
    return text[:limit]


def _parse_at(value: Any) -> datetime:
    """Parse an ISO-8601 timestamp into an aware UTC datetime.

    Naive values are treated as UTC (the store writes UTC), and a trailing
    ``Z`` is accepted so hand-pasted events from other tools work. Invalid or
    missing timestamps raise ValueError rather than inventing ``now``.
    """
    if isinstance(value, datetime):
        parsed = value
    else:
        text = _text(value, 64)
        if not text:
            raise ValueError("event timestamp required (ISO-8601)")
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _iso(value: datetime) -> str:
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def normalize_event(raw: Any) -> dict[str, Any]:
    """Validate one event. Unknown kinds are rejected, not silently guessed."""
    if not isinstance(raw, dict):
        raise ValueError("each timeline event must be an object")
    kind = _text(raw.get("kind"), 32).lower().replace(" ", "_")
    if kind not in EVENT_KINDS:
        raise ValueError(
            f"unknown timeline event kind {kind!r}; expected one of "
            + ", ".join(EVENT_KINDS)
        )
    summary = _text(raw.get("summary"))
    if not summary:
        raise ValueError("timeline event summary required")
    at = _parse_at(raw.get("at"))
    return {
        "at": _iso(at),
        "kind": kind,
        "phase": KIND_PHASE.get(kind, "review"),
        "summary": summary,
        "host": _text(raw.get("host"), 120),
        "actor": _text(raw.get("actor"), 80),
        "reference": _text(raw.get("reference") or raw.get("ref"), 160),
    }


def _sort_key(event: dict[str, Any]) -> tuple:
    at = _parse_at(event["at"])
    return (
        at,
        KIND_RANK[event["kind"]],
        event["summary"],
        event["host"],
        event["reference"],
    )


def build_timeline(
    events: list[Any] | tuple[Any, ...],
    *,
    engagement_id: str = "",
    name: str = "",
    limit: int = DEFAULT_LIMIT,
) -> dict[str, Any]:
    """Sort, bucket and summarize events without touching a clock.

    When more than ``limit`` events exist the newest ``limit`` are kept (the
    recent story), and the response says how many were dropped. The output is
    deterministic for the same input.
    """
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = DEFAULT_LIMIT
    limit = max(1, min(MAX_EVENTS, limit))

    normalized = [normalize_event(event) for event in events or []]
    normalized.sort(key=_sort_key)
    total = len(normalized)
    if total > limit:
        normalized = normalized[-limit:]
    for position, event in enumerate(normalized, start=1):
        event["n"] = position

    counts_by_kind = dict.fromkeys(EVENT_KINDS, 0)
    hosts: set[str] = set()
    for event in normalized:
        counts_by_kind[event["kind"]] += 1
        if event["host"]:
            hosts.add(event["host"])

    phases: list[dict[str, Any]] = []
    for phase in PHASE_ORDER:
        phase_events = [e for e in normalized if e["phase"] == phase]
        phases.append(
            {
                "phase": phase,
                "count": len(phase_events),
                "kinds": list(PHASE_KINDS[phase]),
                "starts_at": phase_events[0]["at"] if phase_events else None,
                "ends_at": phase_events[-1]["at"] if phase_events else None,
            }
        )

    milestones: dict[str, Any] = {}
    for kind in MILESTONE_KINDS:
        first = next((e for e in normalized if e["kind"] == kind), None)
        milestones[kind] = (
            {
                "at": first["at"],
                "summary": first["summary"],
                "host": first["host"],
            }
            if first
            else None
        )

    gaps: list[dict[str, Any]] = []
    previous: dict[str, Any] | None = None
    for event in normalized:
        if previous is not None:
            seconds = int(
                (_parse_at(event["at"]) - _parse_at(previous["at"])).total_seconds()
            )
            if seconds > 0:
                gaps.append(
                    {
                        "after": previous["at"],
                        "before": event["at"],
                        "seconds": seconds,
                        "from": previous["summary"],
                        "to": event["summary"],
                    }
                )
        previous = event
    gaps.sort(key=lambda gap: (-gap["seconds"], gap["after"], gap["before"]))

    starts_at = normalized[0]["at"] if normalized else None
    ends_at = normalized[-1]["at"] if normalized else None
    span_seconds = (
        int((_parse_at(ends_at) - _parse_at(starts_at)).total_seconds())
        if starts_at and ends_at
        else 0
    )

    return {
        "engagement_id": engagement_id,
        "name": name,
        "read_only": True,
        "limitations": LIMITATIONS,
        "event_count": total,
        "returned": len(normalized),
        "truncated": total > len(normalized),
        "starts_at": starts_at,
        "ends_at": ends_at,
        "span_seconds": span_seconds,
        "hosts": sorted(hosts),
        "counts_by_kind": counts_by_kind,
        "counts_by_phase": {p["phase"]: p["count"] for p in phases},
        "phases": phases,
        "milestones": milestones,
        "gaps": gaps[:5],
        "events": normalized,
    }


def events_from_store(store: Any, engagement_id: str) -> list[dict[str, Any]]:
    """Project the engagement store into events. Password values are dropped."""
    engagement = store.get_engagement(engagement_id)
    if not engagement:
        raise ValueError("engagement not found")

    events: list[dict[str, Any]] = []

    def add(
        at: Any,
        kind: str,
        summary: str,
        host: str = "",
        reference: str = "",
    ) -> None:
        if not at:
            return
        events.append(
            {
                "at": at,
                "kind": kind,
                "summary": summary,
                "host": host,
                "reference": reference,
            }
        )

    add(
        engagement.get("created_at"),
        "engagement",
        f"Engagement created: {_text(engagement.get('name')) or engagement_id}",
        reference=engagement_id,
    )

    for asset in store.assets(engagement_id):
        host = _text(asset.get("host"), 120)
        add(
            asset.get("first_seen"),
            "host",
            f"Host {host} first seen",
            host=host,
        )
        for service in asset.get("services") or []:
            port = service.get("port")
            label = _text(service.get("service") or service.get("name") or "service")
            version = _text(service.get("version"), 80)
            name = f"{port}/{label}" if port else label
            add(
                service.get("first_seen"),
                "service",
                f"Service {name} on {host}" + (f" ({version})" if version else ""),
                host=host,
                reference=name,
            )

    for credential in store.credentials(engagement_id):
        user = _text(credential.get("user"), 120)
        service = _text(credential.get("service"), 40) or "any"
        verified = "verified" if credential.get("verified") else "recorded"
        # Password is deliberately not read.
        add(
            credential.get("first_seen"),
            "credential",
            f"Credential {user} {verified} ({service})",
            reference=user,
        )

    for access in store.access(engagement_id):
        if not access.get("verified"):
            continue
        host = _text(access.get("host"), 120)
        user = _text(access.get("user"), 120)
        service = _text(access.get("service"), 40) or "any"
        port = access.get("port") or 0
        add(
            access.get("first_seen"),
            "access",
            f"Credential {user} works on {host}:{port} ({service})",
            host=host,
            reference=user,
        )

    for attempt in store.attempts(engagement_id):
        host = _text(attempt.get("host"), 120)
        user = _text(attempt.get("user"), 120)
        service = _text(attempt.get("service"), 40) or "any"
        result = _text(attempt.get("result"), 40) or "unknown"
        port = attempt.get("port") or 0
        add(
            attempt.get("at"),
            "attempt",
            f"Login attempt {user} on {host}:{port} ({service}) → {result}",
            host=host,
            reference=user,
        )

    for vuln in store.vulns(engagement_id):
        host = _text(vuln.get("host"), 120)
        severity = _text(vuln.get("severity"), 20) or "unknown"
        name = _text(vuln.get("name"), 160)
        add(
            vuln.get("first_seen"),
            "vuln",
            f"{severity} finding on {host}: {name}",
            host=host,
            reference=name,
        )

    for share in store.shares(engagement_id):
        host = _text(share.get("host"), 120)
        name = _text(share.get("share"), 160)
        add(
            share.get("first_seen"),
            "share",
            f"Share {name} enumerated on {host}",
            host=host,
            reference=name,
        )

    for jewel in store.list_crown_jewels(engagement_id):
        host = _text(jewel.get("host"), 120)
        label = _text(jewel.get("label"), 160) or host
        add(
            jewel.get("created_at"),
            "objective",
            f"Crown jewel declared: {label} ({host})",
            host=host,
            reference=label,
        )

    for row in store.coverage(engagement_id):
        host = _text(row.get("host"), 120)
        area = _text(row.get("risk_area"), 80) or "coverage"
        outcome = _text(row.get("outcome"), 40) or "unknown"
        add(
            row.get("updated_at"),
            "coverage",
            f"Coverage {area} on {host}: {outcome}",
            host=host,
            reference=area,
        )

    return events


def render_markdown(timeline: dict[str, Any]) -> str:
    """Render a timeline as a deterministic markdown handoff."""
    title = timeline.get("name") or timeline.get("engagement_id") or "engagement"
    lines = [f"# Engagement timeline — {title}", ""]
    lines.append(
        f"{timeline.get('event_count', 0)} event(s) · "
        f"{timeline.get('starts_at') or 'no start'} → "
        f"{timeline.get('ends_at') or 'no end'} · "
        f"{timeline.get('span_seconds', 0)}s span"
    )
    if timeline.get("truncated"):
        lines.append(
            f"> Showing the newest {timeline.get('returned')} of "
            f"{timeline.get('event_count')} events."
        )
    lines.extend(["", "## Phases", ""])
    for phase in timeline.get("phases") or []:
        lines.append(
            f"- **{phase['phase']}**: {phase['count']} event(s)"
            + (
                f" ({phase['starts_at']} → {phase['ends_at']})"
                if phase.get("starts_at")
                else ""
            )
        )
    lines.extend(["", "## Chronology", ""])
    for event in timeline.get("events") or []:
        host = f" `{event['host']}`" if event.get("host") else ""
        lines.append(f"- **{event['at']}** `{event['kind']}` {event['summary']}{host}")
    milestones = timeline.get("milestones") or {}
    reached = [kind for kind in MILESTONE_KINDS if milestones.get(kind)]
    lines.extend(["", "## Milestones", ""])
    if reached:
        for kind in reached:
            milestone = milestones[kind]
            lines.append(f"- `{kind}` — {milestone['at']}: {milestone['summary']}")
    else:
        lines.append("- none recorded")
    lines.extend(["", "## Longest gaps", ""])
    if timeline.get("gaps"):
        for gap in timeline["gaps"]:
            lines.append(f"- {gap['seconds']}s — {gap['after']} → {gap['before']}")
    else:
        lines.append("- none")
    lines.extend(["", f"> {LIMITATIONS}", ""])
    return "\n".join(lines)


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned chronology for sandbox demos (no store read)."""
    events = [
        {
            "at": "2026-01-02T09:00:00Z",
            "kind": "engagement",
            "summary": "Engagement created: sandbox lab",
            "reference": "sandbox",
        },
        {
            "at": "2026-01-02T09:01:00Z",
            "kind": "host",
            "summary": "Host 10.10.10.5 first seen",
            "host": "10.10.10.5",
        },
        {
            "at": "2026-01-02T09:01:30Z",
            "kind": "service",
            "summary": "Service 22/ssh on 10.10.10.5 (OpenSSH 8.4)",
            "host": "10.10.10.5",
            "reference": "22/ssh",
        },
        {
            "at": "2026-01-02T09:03:00Z",
            "kind": "credential",
            "summary": "Credential lab-admin verified (ssh)",
            "reference": "lab-admin",
        },
        {
            "at": "2026-01-02T09:04:00Z",
            "kind": "access",
            "summary": "Credential lab-admin works on 10.10.10.5:22 (ssh)",
            "host": "10.10.10.5",
            "reference": "lab-admin",
        },
        {
            "at": "2026-01-02T09:06:00Z",
            "kind": "vuln",
            "summary": "high finding on 10.10.10.5: OpenSSH outdated",
            "host": "10.10.10.5",
            "reference": "OpenSSH outdated",
        },
        {
            "at": "2026-01-02T09:08:00Z",
            "kind": "objective",
            "summary": "Crown jewel declared: Domain controller (10.10.10.10)",
            "host": "10.10.10.10",
            "reference": "Domain controller",
        },
    ]
    result = build_timeline(events, engagement_id="sandbox", name="sandbox lab")
    result["sandbox"] = True
    return result
