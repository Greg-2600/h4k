"""One-click 5-minute talk seed (Backlog #100, demo-seeder half).

Backlog #100 has two halves: a nightly autopilot (cron + run ledger, already
shipped in `services/nightly.py`) and a one-click talk seed. This module is the
second half: it creates a deterministic demo engagement from the sandbox
fixtures and returns a timed run sheet that walks an operator through the five
minutes without inventing anything.

HONESTY / SAFETY
----------------
- It only ever writes the canned sandbox estate (`services.sandbox`), never a
  live target, network or subprocess. The API route refuses to run unless
  `H4K_SANDBOX=1`, so a live deployment cannot silently acquire fake findings.
- The run sheet is static data: no wall clock, no model, no request, no socket.
- Credential *values* are never copied into the plan; the seeded engagement's
  credentials stay in the store, and the response only carries counts.
"""

from __future__ import annotations

from typing import Any

TALK_NAME = "h4k 5-minute talk"
TALK_SECONDS = 300

# Each step points at a real UI control (checked by tests) so the run sheet
# cannot rot as the console changes. `at` is the offset in seconds.
TALK_STEPS: tuple[dict[str, Any], ...] = (
    {
        "at": 0,
        "title": "Seed the talk",
        "tab": "ops",
        "phase": "nightly",
        "testid": "btn-nt-demo",
        "action": "Operations → Nightly → Seed 5-min demo",
        "expect": "A sandbox engagement with 3 hosts, 2 verified credentials and a crown jewel.",
    },
    {
        "at": 30,
        "title": "Show the authorized scope and estate",
        "tab": "discover",
        "phase": "",
        "testid": "scope-summary",
        "action": "Discover → point at the seeded scope",
        "expect": "10.10.10.0/24: three lab hosts, services and the active scope.",
    },
    {
        "at": 90,
        "title": "Show the lateral path",
        "tab": "pivot",
        "phase": "",
        "testid": "btn-hygiene",
        "action": "Pivot → Hygiene report",
        "expect": (
            "The backup credential reaches the DB and the DC, so this is a real "
            "pivot, not a guess."
        ),
    },
    {
        "at": 150,
        "title": "Score paths to the crown jewel",
        "tab": "score",
        "phase": "",
        "testid": "compute-paths",
        "action": "Score → Compute paths",
        "expect": (
            "An evidence-backed path to the domain controller, ranked above an "
            "isolated high CVE."
        ),
    },
    {
        "at": 210,
        "title": "Render the attack graph",
        "tab": "score",
        "phase": "",
        "testid": "load-canvas",
        "action": "Score → Render canvas → PNG",
        "expect": "Hosts, services, credentials and the pivot edge on one exportable canvas.",
    },
    {
        "at": 255,
        "title": "Speak the defender's language",
        "tab": "score",
        "phase": "",
        "testid": "load-attck",
        "action": "Score → ATT&CK & detection → Load",
        "expect": "Technique IDs plus the log source and event ID that would have caught the path.",
    },
    {
        "at": 285,
        "title": "Ship the report",
        "tab": "ops",
        "phase": "report",
        "testid": "btn-ops-session-report",
        "action": "Operations → Report → One-click assessment",
        "expect": "A merged report with passwords masked.",
    },
    {
        "at": 300,
        "title": "Hand it to the scheduler",
        "tab": "ops",
        "phase": "nightly",
        "testid": "btn-nt-create",
        "action": "Operations → Nightly → Add schedule",
        "expect": "The same scope-gated autopilot on a cron, with a run ledger and history.",
    },
)


def _clock(seconds: int) -> str:
    return f"{seconds // 60}:{seconds % 60:02d}"


def talk_plan(engagement_id: str | None = None) -> dict[str, Any]:
    """Return the deterministic five-minute run sheet.

    Steps are copied so a caller cannot mutate the module-level template.
    """
    steps = []
    for step in TALK_STEPS:
        item = dict(step)
        item["clock"] = _clock(int(item["at"]))
        steps.append(item)
    return {
        "name": TALK_NAME,
        "duration_seconds": TALK_SECONDS,
        "duration_clock": _clock(TALK_SECONDS),
        "engagement_id": engagement_id or "",
        "step_count": len(steps),
        "steps": steps,
        "notes": [
            "Sandbox mode only (H4K_SANDBOX=1): the seed never invents data in a live engagement.",
            "Credential values stay in the engagement store; this run sheet carries counts only.",
            "Every step maps to a real UI control, so the demo follows the shipped product.",
        ],
    }


def render_markdown(plan: dict[str, Any]) -> str:
    """Render a plan as a copy/paste run sheet (no secrets, no timestamps)."""
    step_count = int(plan.get("step_count") or 0)
    lines = [
        f"# {plan.get('name') or TALK_NAME}",
        "",
        f"{plan.get('duration_clock') or _clock(TALK_SECONDS)} · {step_count} steps",
        "",
    ]
    for step in plan.get("steps") or []:
        where = f"{step.get('tab', '')}"
        if step.get("phase"):
            where += f"/{step['phase']}"
        lines.append(
            f"- **{step.get('clock', '')}** — {step.get('title', '')} "
            f"(`{step.get('testid', '')}`)"
        )
        lines.append(f"  - {step.get('action', '')}")
        lines.append(f"  - expect: {step.get('expect', '')}")
        lines.append(f"  - workspace: {where}")
    lines.append("")
    for note in plan.get("notes") or []:
        lines.append(f"> {note}")
    return "\n".join(lines) + "\n"


def seed(store: Any, name: str | None = None) -> dict[str, Any]:
    """Seed the canned estate and return the engagement, counts and run sheet.

    Reuses `services.sandbox.seed_engagement` so there is exactly one demo
    fixture, not a second, divergent one. The caller (the API route) is
    responsible for checking sandbox mode.
    """
    from services import sandbox

    engagement = sandbox.seed_engagement(store, name=(name or "").strip() or TALK_NAME)
    engagement_id = str(engagement.get("id") or "")
    return {
        "engagement": engagement,
        "summary": store.summary(engagement_id),
        "plan": talk_plan(engagement_id),
    }
