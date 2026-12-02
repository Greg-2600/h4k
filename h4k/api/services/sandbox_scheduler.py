"""Offline sandbox job planning: profiles, caps, fair-share and a preempt queue.

Backlog #86 keeps the planning half of sandbox orchestration deterministic and
offline. It reuses the existing :mod:`services.sandbox_exec` profiles as the
upper bound for each job, then:

* clamps requested CPU/memory/process/file/runtime limits to the profile and an
  optional operator policy, reporting every field it had to cap;
* emits a per-job seccomp allowlist and AppArmor hint matching the profile's
  network/tool posture;
* allocates worker slots across priorities with a largest-remainder fair share;
* simulates a priority queue with arrival times and deterministic preemption of
  lower-priority running jobs;
* plans remote worker placement through a pluggable dispatcher whose only
  shipped implementation is a receipt-only stub (``sent`` is always false).

Nothing here launches a tool, opens a socket, reads the wall clock or persists
state. Sandbox mode returns a canned plan. Ledger entries cover isolation risks
(privileged jobs, extra capabilities, host mounts), not the normal queue itself.
"""

from __future__ import annotations

from typing import Any

from services import sandbox_exec

LIMITATIONS = (
    "Offline sandbox planning aid only: job profiles, requests and arrival "
    "times are supplied by the operator, and the result is a what-if plan. "
    "Nothing is launched, no worker is contacted, no wall clock is read and no "
    "state is persisted. Seccomp/AppArmor values are deterministic review "
    "hints, not a verified kernel policy, and remote dispatch is a receipt-only "
    "stub that never sends anything. Ledger entries flag isolation risks seen "
    "in the supplied requests."
)

MAX_JOBS = 200
MAX_REMOTE_WORKERS = 32
DEFAULT_WORKER_SLOTS = 2
MAX_WORKER_SLOTS = 32
EPSILON = 1e-9

PROFILES = {
    "recon": "recon",
    "scan": "recon",
    "web": "web",
    "http": "web",
    "creds": "creds",
    "cred": "creds",
    "ad": "ad",
    "active-directory": "ad",
    "fuzz": "fuzz",
    "fuzzing": "fuzz",
    "lab": "lab",
    "iot": "lab",
    "ot": "lab",
    "full": "full",
    "generic": "recon",
}

PRIORITY_RANK = {"critical": 0, "high": 1, "normal": 2, "low": 3}
PRIORITY_WEIGHT = {"critical": 4, "high": 3, "normal": 2, "low": 1}
PRIORITY_ALIASES = {
    "urgent": "critical",
    "crit": "critical",
    "p0": "critical",
    "p1": "high",
    "p2": "normal",
    "p3": "low",
    "medium": "normal",
    "med": "normal",
}

CAP_FIELDS = ("cpu_seconds", "memory_mb", "processes", "file_mb", "runtime_s")

_BASE_SYSCALLS = (
    "read",
    "write",
    "openat",
    "close",
    "fstat",
    "mmap",
    "mprotect",
    "munmap",
    "brk",
    "rt_sigaction",
    "rt_sigprocmask",
    "ioctl",
    "pread64",
    "pwrite64",
    "readv",
    "writev",
    "access",
    "pipe2",
    "wait4",
    "clone",
    "execve",
    "exit",
    "exit_group",
    "fcntl",
    "getdents64",
    "getpid",
    "getppid",
    "gettid",
    "getuid",
    "geteuid",
    "getgid",
    "getegid",
    "clock_gettime",
    "nanosleep",
    "futex",
    "sched_yield",
    "prlimit64",
    "getrandom",
    "statx",
)
_NETWORK_SYSCALLS = (
    "socket",
    "connect",
    "recvfrom",
    "sendto",
    "bind",
    "listen",
    "accept4",
    "setsockopt",
    "getsockopt",
    "epoll_create1",
    "epoll_ctl",
    "epoll_wait",
)
_APPARMOR_DENY = (
    "deny /proc/sys/** wklx",
    "deny /sys/** wklx",
    "deny /dev/mem rwklx",
    "deny /dev/kmem rwklx",
)

_TRUE = {"1", "true", "yes", "y", "on"}


def _text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _num(value: float) -> float | int:
    return int(value) if float(value).is_integer() else round(float(value), 3)


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return _text(value, 20).lower() in _TRUE


def _as_list(value: Any, field: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        parts: list[Any] = value.split(",")
    elif isinstance(value, (list, tuple, set)):
        parts = list(value)
    else:
        raise ValueError(f"{field} must be a list or comma-separated string")
    result: list[str] = []
    for part in parts:
        text = _text(part, 200)
        if text and text not in result:
            result.append(text)
    return result


def _positive_int(value: Any, field: str, default: int) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        raise ValueError(f"{field} must be an integer")
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be an integer") from exc
    if number < 1:
        raise ValueError(f"{field} must be at least 1")
    return number


def normalize_policy(raw: Any) -> dict[str, int | None]:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("policy must be an object")
    worker_slots = _positive_int(
        raw.get("worker_slots"), "policy.worker_slots", DEFAULT_WORKER_SLOTS
    )
    worker_slots = min(worker_slots, MAX_WORKER_SLOTS)
    policy: dict[str, int | None] = {"worker_slots": worker_slots}
    for field in CAP_FIELDS:
        value = raw.get(f"max_{field}")
        policy[f"max_{field}"] = (
            None
            if value in (None, "")
            else _positive_int(value, f"policy.max_{field}", 1)
        )
    return policy


def _priority(value: Any) -> str:
    label = _text(value, 40).lower()
    if not label:
        return "normal"
    label = PRIORITY_ALIASES.get(label, label)
    if label not in PRIORITY_RANK:
        raise ValueError(f"unknown priority {label!r}")
    return label


def _profile_name(value: Any) -> str:
    label = _text(value, 60).lower()
    if not label:
        return "recon"
    name = PROFILES.get(label)
    if name is None:
        raise ValueError(f"unknown profile {label!r}")
    return name


def _arrival(value: Any) -> float:
    if value in (None, ""):
        return 0.0
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("arrival_s must be a number") from exc
    if number < 0:
        raise ValueError("arrival_s must be non-negative")
    return number


def normalize_jobs(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        raise ValueError("jobs must be a list")
    if not raw:
        raise ValueError("at least one job is required")
    if len(raw) > MAX_JOBS:
        raise ValueError(f"at most {MAX_JOBS} jobs are accepted")
    jobs: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(f"jobs[{index}] must be an object")
        job_id = _text(item.get("id") or f"job-{index + 1}", 80)
        if job_id in seen:
            raise ValueError(f"duplicate job id {job_id!r}")
        seen.add(job_id)
        profile = _profile_name(item.get("profile") or item.get("kind"))
        job: dict[str, Any] = {
            "id": job_id,
            "profile": profile,
            "priority": _priority(item.get("priority")),
            "arrival_s": _arrival(item.get("arrival_s")),
            "requested": {},
            "privileged": _as_bool(item.get("privileged")),
            "cap_add": _as_list(item.get("cap_add"), f"jobs[{index}].cap_add"),
            "mounts": _as_list(item.get("mounts"), f"jobs[{index}].mounts"),
            "image": _text(item.get("image"), 200),
            "preempted": 0,
            "runs": 0,
            "_remaining": 0.0,
        }
        for field in CAP_FIELDS:
            value = item.get(field)
            if value not in (None, ""):
                job["requested"][field] = _positive_int(
                    value, f"jobs[{index}].{field}", 1
                )
        jobs.append(job)
    return jobs


def _effective_caps(
    job: dict[str, Any], profile: sandbox_exec.SandboxProfile, policy: dict[str, Any]
) -> dict[str, int]:
    caps: dict[str, int] = {}
    capped: list[str] = []
    for field in CAP_FIELDS:
        base = int(getattr(profile, field))
        requested = job["requested"].get(field)
        value = base if requested is None else min(base, requested)
        policy_max = policy.get(f"max_{field}")
        if policy_max is not None:
            value = min(value, int(policy_max))
        if requested is not None and requested > value:
            capped.append(field)
        caps[field] = max(1, value)
    job["capped_fields"] = capped
    return caps


def _isolation(profile: sandbox_exec.SandboxProfile) -> dict[str, Any]:
    allowed = list(_BASE_SYSCALLS)
    if profile.network:
        allowed.extend(_NETWORK_SYSCALLS)
    return {
        "seccomp": {
            "default_action": "SCMP_ACT_ERRNO",
            "allowed_syscalls": sorted(set(allowed)),
        },
        "apparmor": {
            "mode": "enforce",
            "profile_name": f"h4k-{profile.name}-v1",
            "deny": list(_APPARMOR_DENY),
        },
        "read_only_root": True,
        "no_new_privileges": True,
        "drop_capabilities": ["ALL"],
        "network": bool(profile.network),
    }


def _issues(job: dict[str, Any]) -> list[dict[str, str]]:
    issues: list[dict[str, str]] = []
    if job["privileged"]:
        issues.append(
            {
                "code": "privileged",
                "severity": "HIGH",
                "detail": "job asks for a privileged container",
            }
        )
    if job["cap_add"]:
        severity = "HIGH" if "SYS_ADMIN" in job["cap_add"] else "MEDIUM"
        issues.append(
            {
                "code": "cap_add",
                "severity": severity,
                "detail": "extra capabilities: " + ", ".join(job["cap_add"]),
            }
        )
    if job["mounts"]:
        issues.append(
            {
                "code": "host_mount",
                "severity": "HIGH",
                "detail": "host mount requested: " + ", ".join(job["mounts"]),
            }
        )
    if job["profile"] == "full":
        issues.append(
            {
                "code": "full_profile",
                "severity": "MEDIUM",
                "detail": "full profile exposes every allowlisted tool",
            }
        )
    return issues


def _largest_remainder(
    counts: dict[str, int], worker_slots: int
) -> dict[str, dict[str, Any]]:
    present = [name for name in PRIORITY_RANK if counts.get(name)]
    total_weight = sum(PRIORITY_WEIGHT[name] * counts[name] for name in present)
    shares: dict[str, dict[str, Any]] = {}
    remainder: list[tuple[float, int, str]] = []
    assigned = 0
    for name in present:
        weight = PRIORITY_WEIGHT[name] * counts[name]
        raw = (worker_slots * weight) / total_weight if total_weight else 0.0
        slots = int(raw)
        assigned += slots
        shares[name] = {
            "jobs": counts[name],
            "weight": weight,
            "slots": slots,
            "share_pct": (
                round(100.0 * weight / total_weight, 2) if total_weight else 0.0
            ),
        }
        remainder.append((raw - slots, PRIORITY_RANK[name], name))
    leftover = worker_slots - assigned
    for _fraction, _rank, name in sorted(remainder, key=lambda x: (-x[0], x[1]))[
        : max(0, leftover)
    ]:
        shares[name]["slots"] += 1
    if worker_slots >= len(present):
        for name in present:
            if shares[name]["slots"] == 0:
                donor = max(
                    (n for n in present if shares[n]["slots"] > 1),
                    key=lambda n: (shares[n]["slots"], -PRIORITY_RANK[n]),
                    default=None,
                )
                if donor is not None:
                    shares[donor]["slots"] -= 1
                    shares[name]["slots"] += 1
    return shares


def _queue(jobs: list[dict[str, Any]], worker_slots: int) -> dict[str, Any]:
    pending = sorted(
        jobs,
        key=lambda job: (
            job["arrival_s"],
            PRIORITY_RANK[job["priority"]],
            job["id"],
        ),
    )
    for job in pending:
        job["_remaining"] = float(job["caps"]["runtime_s"])
    workers: list[dict[str, Any]] = [
        {"index": index, "free_at": 0.0, "job": None} for index in range(worker_slots)
    ]
    running: list[dict[str, Any]] = []
    segments: list[dict[str, Any]] = []
    completed: list[str] = []
    now = 0.0
    guard = 0

    while pending or running:
        guard += 1
        if guard > (MAX_JOBS * 50) + 1000:
            raise ValueError("queue simulation did not converge")

        released: list[dict[str, Any]] = []
        for item in running:
            if item["finish"] <= now + EPSILON:
                completed.append(item["job"]["id"])
                item["worker"]["job"] = None
                item["worker"]["free_at"] = item["finish"]
            else:
                released.append(item)
        running = released

        if not pending:
            if running:
                now = min(item["finish"] for item in running)
                continue
            break

        next_arrival = pending[0]["arrival_s"]
        if next_arrival > now + EPSILON:
            if running:
                now = min(next_arrival, min(item["finish"] for item in running))
            else:
                now = next_arrival
            continue

        arrived = [job for job in pending if job["arrival_s"] <= now + EPSILON]
        job = min(arrived, key=lambda row: (PRIORITY_RANK[row["priority"]], row["id"]))
        idle = next(
            (
                worker
                for worker in workers
                if worker["job"] is None and worker["free_at"] <= now + EPSILON
            ),
            None,
        )
        if idle is not None:
            pending.remove(job)
            running.append(_start(job, idle, now, segments))
            continue

        lower = [
            item
            for item in running
            if PRIORITY_RANK[item["job"]["priority"]] > PRIORITY_RANK[job["priority"]]
        ]
        if lower:
            pending.remove(job)
            victim = max(
                lower,
                key=lambda item: (
                    PRIORITY_RANK[item["job"]["priority"]],
                    item["finish"],
                    item["job"]["id"],
                ),
            )
            elapsed = now - victim["start"]
            remaining = victim["job"]["_remaining"] - elapsed
            if remaining <= EPSILON:
                now = victim["finish"]
                continue
            victim["job"]["_remaining"] = remaining
            victim["job"]["preempted"] += 1
            victim["segment"]["finish"] = _num(now)
            victim["segment"]["duration"] = _num(elapsed)
            victim["segment"]["preempted"] = True
            running.remove(victim)
            victim["worker"]["job"] = None
            victim["worker"]["free_at"] = now
            pending.append(victim["job"])
            pending.sort(
                key=lambda row: (
                    row["arrival_s"],
                    PRIORITY_RANK[row["priority"]],
                    row["id"],
                )
            )
            running.append(_start(job, victim["worker"], now, segments))
            continue

        next_finish = min(item["finish"] for item in running)
        future = [
            item["arrival_s"] for item in pending if item["arrival_s"] > now + EPSILON
        ]
        now = min([next_finish, *future])

    makespan = max((segment["finish"] for segment in segments), default=0.0)
    order = sorted(segments, key=lambda s: (s["start"], s["worker"], s["job_id"]))
    return {
        "worker_slots": worker_slots,
        "segments": order,
        "completed": completed,
        "makespan_s": _num(makespan),
        "preemptions": sum(job["preempted"] for job in jobs),
    }


def _start(
    job: dict[str, Any],
    worker: dict[str, Any],
    now: float,
    segments: list[dict[str, Any]],
) -> dict[str, Any]:
    duration = job["_remaining"]
    segment = {
        "job_id": job["id"],
        "priority": job["priority"],
        "worker": worker["index"],
        "start": _num(now),
        "finish": _num(now + duration),
        "duration": _num(duration),
        "preempted": False,
    }
    segments.append(segment)
    job["runs"] += 1
    worker["job"] = job
    worker["free_at"] = now + duration
    return {
        "job": job,
        "worker": worker,
        "start": now,
        "finish": now + duration,
        "segment": segment,
    }


class RemoteDispatcher:
    """Opt-in remote placement interface; the shipped stub never sends."""

    name = "stub"

    def dispatch(self, job_id: str, worker: str) -> dict[str, Any]:
        return {
            "job_id": job_id,
            "worker": worker,
            "transport": self.name,
            "sent": False,
            "status": "stub",
        }


def plan_remote(jobs: list[dict[str, Any]], worker_labels: Any) -> dict[str, Any]:
    labels = _as_list(worker_labels, "remote_workers")[:MAX_REMOTE_WORKERS]
    if not labels:
        return {
            "workers": [],
            "assignments": [],
            "receipts": [],
            "sent": 0,
            "stub": True,
        }
    dispatcher = RemoteDispatcher()
    ordered = sorted(jobs, key=lambda job: (PRIORITY_RANK[job["priority"]], job["id"]))
    loads = dict.fromkeys(labels, 0)
    assignments: list[dict[str, Any]] = []
    receipts: list[dict[str, Any]] = []
    for job in ordered:
        worker = min(labels, key=lambda label: (loads[label], label))
        loads[worker] += 1
        assignments.append(
            {
                "job_id": job["id"],
                "worker": worker,
                "priority": job["priority"],
                "profile": job["profile"],
            }
        )
        receipts.append(dispatcher.dispatch(job["id"], worker))
    return {
        "workers": [
            {"id": label, "jobs": loads[label], "transport": dispatcher.name}
            for label in labels
        ],
        "assignments": assignments,
        "receipts": receipts,
        "sent": sum(1 for receipt in receipts if receipt["sent"]),
        "stub": True,
    }


def analyze(
    jobs: list[Any] | None = None,
    policy: Any = None,
    remote_workers: Any = None,
) -> dict[str, Any]:
    """Plan sandbox jobs offline; no tool, worker or socket is touched."""
    normalized = normalize_jobs(jobs or [])
    normalized_policy = normalize_policy(policy)
    public_jobs: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    counts = dict.fromkeys(PRIORITY_RANK, 0)
    for job in normalized:
        profile = sandbox_exec.PROFILES[job["profile"]]
        caps = _effective_caps(job, profile, normalized_policy)
        job["caps"] = caps
        job["issues"] = _issues(job)
        for issue in job["issues"]:
            issues.append({"job_id": job["id"], **issue})
        counts[job["priority"]] += 1
        public_jobs.append(
            {
                "id": job["id"],
                "profile": job["profile"],
                "priority": job["priority"],
                "arrival_s": _num(job["arrival_s"]),
                "image": job["image"],
                "caps": dict(caps),
                "capped_fields": list(job["capped_fields"]),
                "max_concurrent": profile.max_concurrent,
                "isolation": _isolation(profile),
                "issues": job["issues"],
            }
        )
    raw_slots = normalized_policy["worker_slots"]
    worker_slots = raw_slots if isinstance(raw_slots, int) else DEFAULT_WORKER_SLOTS
    queue = _queue(normalized, worker_slots)
    fair_share = _largest_remainder(counts, worker_slots)
    remote = plan_remote(normalized, remote_workers)
    summary = {
        "jobs": len(public_jobs),
        "by_priority": {name: counts[name] for name in PRIORITY_RANK},
        "capped_jobs": sum(1 for job in public_jobs if job["capped_fields"]),
        "isolated_jobs": sum(1 for job in public_jobs if job["issues"]),
        "issues": len(issues),
        "worker_slots": worker_slots,
        "makespan_s": queue["makespan_s"],
        "preemptions": queue["preemptions"],
        "remote_workers": len(remote["workers"]),
        "remote_sent": remote["sent"],
    }
    return {
        "jobs": public_jobs,
        "policy": normalized_policy,
        "queue": queue,
        "fair_share": fair_share,
        "remote": remote,
        "issues": issues,
        "summary": summary,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger only isolation risks from the supplied job requests."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for issue in result.get("issues") or []:
        code = issue.get("code", "isolation")
        job_id = issue.get("job_id", "")
        name = f"sandbox-profiles: {code}: {job_id}"[:200]
        if name in seen:
            continue
        seen.add(name)
        severity = issue.get("severity")
        rows.append(
            {
                "host": host,
                "name": name,
                "severity": (
                    severity
                    if severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
                    else "MEDIUM"
                ),
                "cwe": "CWE-250",
                "module": "sandbox-profiles",
                "reference": "SANDBOX",
                "detail": str(issue.get("detail", ""))[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned plan for sandbox mode and CI."""
    result = analyze(
        jobs=[
            {
                "id": "job-1",
                "profile": "recon",
                "priority": "normal",
                "arrival_s": 0,
                "runtime_s": 30,
            },
            {
                "id": "job-2",
                "profile": "fuzz",
                "priority": "high",
                "arrival_s": 5,
                "runtime_s": 60,
            },
            {
                "id": "job-3",
                "profile": "web",
                "priority": "critical",
                "arrival_s": 10,
                "runtime_s": 20,
                "privileged": True,
                "cap_add": ["SYS_ADMIN"],
                "mounts": ["/var/run/docker.sock"],
                "image": "lab/webscan:latest",
            },
        ],
        policy={"worker_slots": 1},
        remote_workers=["worker-a", "worker-b"],
    )
    result["sandbox"] = True
    return result
