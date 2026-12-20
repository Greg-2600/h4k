# Hydra tuning profiles + resumable chunks for the opt-in password attack.
#
# A hydra sweep against a real wordlist is slow: 30 users x 10 000 passwords is
# 300 000 attempts, and one process often outlives the job timeout. Two knobs
# make that manageable without changing what hydra does:
#
#   * a tuning profile (parallel tasks, inter-attempt wait, per-chunk timeout)
#     so the same job can be polite in a shared lab or aggressive in your own,
#   * chunked password lists with a checkpoint, so an interrupted or resumed
#     job never re-tests a chunk that already finished.
#
# The checkpoint is deliberately boring: counts, chunk indices and a
# fingerprint of the wordlist *shapes* only. No usernames, passwords or found
# credentials are written -- found creds stay in the neighbor DB, exactly where
# the rest of the platform keeps them.
#
# Everything in this module is pure/deterministic (no clock, network or
# subprocess); the router owns execution.
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

DEFAULT_PROFILE = "balanced"


@dataclass(frozen=True)
class TuneProfile:
    """How a hydra run is tuned. `tasks`/`wait` map straight to -t/-W."""

    name: str
    label: str
    tasks: int
    wait: float
    chunk_size: int
    timeout: int
    stop_on_first: bool = True


PROFILES: dict[str, TuneProfile] = {
    "polite": TuneProfile(
        name="polite",
        label="Polite (shared lab)",
        tasks=2,
        wait=2.0,
        chunk_size=250,
        timeout=900,
    ),
    "balanced": TuneProfile(
        name="balanced",
        label="Balanced",
        tasks=6,
        wait=0.0,
        chunk_size=1000,
        timeout=900,
    ),
    "aggressive": TuneProfile(
        name="aggressive",
        label="Aggressive (owned lab)",
        tasks=16,
        wait=0.0,
        chunk_size=2000,
        timeout=900,
    ),
}

_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


class TuneError(ValueError):
    """A profile/chunk request that cannot be honoured."""


def _as_int(value: Any, default: int = 0) -> int:
    """Best-effort int for checkpoint fields written by older/odd versions."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def profile(name: str | None = None) -> TuneProfile:
    """Resolve a profile name, defaulting to `balanced`. Unknown names raise."""
    key = str(name or DEFAULT_PROFILE).strip().lower()
    if key not in PROFILES:
        raise TuneError(
            f"unknown hydra profile: {key or '(empty)'} "
            f"(expected one of {', '.join(PROFILES)})"
        )
    return PROFILES[key]


def catalog() -> dict[str, Any]:
    """The profile catalog the UI renders (no secrets, stable order)."""
    return {
        "default": DEFAULT_PROFILE,
        "profiles": [asdict(p) for p in PROFILES.values()],
    }


def job_dir(base: str | Path, host: str, service: str, port: int) -> Path:
    """Deterministic per-target run dir: chunk files + the checkpoint live here.

    Keyed by host/port/service so resuming the same attack finds its
    checkpoint, and two different targets can never share one.
    """
    label = f"{host}-{int(port)}-{service}"
    # Dots are fine (IP labels), but a ".." segment inside a filename is not.
    safe = _SAFE.sub("_", label).replace("..", "_")
    return Path(base) / "passattack" / safe


def chunk_sizes(pass_count: int, size: int) -> list[int]:
    """Fixed-size chunk lengths for `pass_count` candidates."""
    size = max(1, int(size))
    count = max(0, int(pass_count))
    full, rest = divmod(count, size)
    return [size] * full + ([rest] if rest else [])


def chunks(lines: list[str], size: int) -> list[list[str]]:
    """Split a password list into fixed-size chunks."""
    size = max(1, int(size))
    return [lines[i : i + size] for i in range(0, len(lines), size)]


def fingerprint(user_count: int, pass_count: int, tune: TuneProfile) -> str:
    """Identify the *shape* of a run so a changed wordlist restarts cleanly.

    Deliberately excludes the tune knobs: changing tasks/wait keeps the chunk
    boundaries, so progress is still valid.
    """
    raw = f"{int(user_count)}:{int(pass_count)}:{int(tune.chunk_size)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def new_state(
    user_count: int, pass_count: int, tune: TuneProfile, total_chunks: int
) -> dict[str, Any]:
    return {
        "version": 1,
        "profile": tune.name,
        "fingerprint": fingerprint(user_count, pass_count, tune),
        "user_count": int(user_count),
        "pass_count": int(pass_count),
        "total_chunks": int(total_chunks),
        "completed": [],
        "attempts_done": 0,
        "found": 0,
        "complete": False,
    }


def checkpoint_path(run_dir: str | Path) -> Path:
    return Path(run_dir) / "checkpoint.json"


def load_state(run_dir: str | Path) -> dict[str, Any] | None:
    """Read a checkpoint, tolerating a missing or corrupt file."""
    try:
        raw = checkpoint_path(run_dir).read_text(encoding="utf-8")
    except OSError:
        return None
    try:
        state = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(state, dict) or not isinstance(state.get("completed"), list):
        return None
    state["attempts_done"] = _as_int(state.get("attempts_done", 0))
    state["found"] = _as_int(state.get("found", 0))
    state["complete"] = bool(state.get("complete", False))
    return state


def save_state(run_dir: str | Path, state: dict[str, Any]) -> Path:
    """Atomically persist a checkpoint (0600, created dir is 0700)."""
    path = checkpoint_path(run_dir)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, sort_keys=True), encoding="utf-8")
    with contextlib.suppress(OSError):
        tmp.chmod(0o600)
    os.replace(tmp, path)
    return path


def clear_chunks(run_dir: str | Path) -> int:
    """Delete candidate chunk files (never the checkpoint), return the count."""
    removed = 0
    for path in sorted(Path(run_dir).glob("passwords-*.txt")):
        with contextlib.suppress(OSError):
            path.unlink()
            removed += 1
    return removed


def completed_chunks(state: dict[str, Any] | None, total: int) -> set[int]:
    """Chunk indices a resume may skip (everything else is (re)run)."""
    if not state:
        return set()
    done: set[int] = set()
    for item in state.get("completed", []):
        index = _as_int(item, -1)
        if 0 <= index < int(total):
            done.add(index)
    return done


def resume_view(
    state: dict[str, Any] | None,
    user_count: int,
    pass_count: int,
    tune: TuneProfile,
    total_chunks: int,
) -> dict[str, Any]:
    """Describe what a resume would do, without touching anything."""
    expected = fingerprint(user_count, pass_count, tune)
    prefix: dict[str, Any] = {
        "profile": tune.name,
        "user_count": int(user_count),
        "pass_count": int(pass_count),
        "total_chunks": int(total_chunks),
        "attempts_total": int(user_count) * int(pass_count),
    }
    sizes = chunk_sizes(pass_count, tune.chunk_size)
    if not total_chunks:
        return {
            **prefix,
            "state": "empty",
            "completed_chunks": 0,
            "remaining_chunks": 0,
            "attempts_remaining": 0,
            "found": 0,
            "percent": 0,
        }
    if not state or state.get("fingerprint") != expected:
        return {
            **prefix,
            "state": "stale" if state else "fresh",
            "completed_chunks": 0,
            "remaining_chunks": int(total_chunks),
            "attempts_remaining": prefix["attempts_total"],
            "found": 0,
            "percent": 0,
        }
    done = completed_chunks(state, total_chunks)
    remaining_passwords = sum(
        size for index, size in enumerate(sizes) if index not in done
    )
    return {
        **prefix,
        "state": "complete" if not remaining_passwords else "resumable",
        "completed_chunks": len(done),
        "remaining_chunks": int(total_chunks) - len(done),
        "attempts_remaining": remaining_passwords * int(user_count),
        "found": _as_int(state.get("found", 0)),
        "percent": round(100 * len(done) / total_chunks),
    }


def plan(
    *,
    base: str | Path,
    host: str,
    service: str,
    port: int,
    users: int,
    passwords: int,
    profile_name: str | None = None,
) -> dict[str, Any]:
    """An offline run plan: profile, chunk counts and resume state."""
    tune = profile(profile_name)
    sizes = chunk_sizes(passwords, tune.chunk_size)
    run_dir = job_dir(base, host, service, port)
    view = resume_view(load_state(run_dir), users, passwords, tune, len(sizes))
    warnings: list[str] = []
    if int(users) <= 0 or int(passwords) <= 0:
        warnings.append("empty wordlist: nothing to try")
    if int(users) * int(passwords) > 10000:
        warnings.append("large attempt budget: expect hours, use chunks/resume")
    return {
        "host": host,
        "service": service,
        "port": int(port),
        "profile": asdict(tune),
        "chunk_size": tune.chunk_size,
        "total_chunks": len(sizes),
        "attempts_total": view["attempts_total"],
        "run_dir": str(run_dir),
        "checkpoint": str(checkpoint_path(run_dir)),
        "resume": view,
        "warnings": warnings,
    }


def record_chunk(
    state: dict[str, Any], index: int, attempts: int, found: int, total: int
) -> dict[str, Any]:
    """Mark one chunk complete in-place and return the updated state."""
    done = completed_chunks(state, total)
    done.add(int(index))
    state["completed"] = sorted(i for i in done if 0 <= i < int(total))
    state["attempts_done"] = _as_int(state.get("attempts_done", 0)) + int(attempts)
    state["found"] = _as_int(state.get("found", 0)) + int(found)
    state["complete"] = len(state["completed"]) >= int(total)
    return state


def read_lines(path: str | Path) -> list[str]:
    """Read a candidate list, skipping blank lines. Missing file -> []."""
    try:
        return [
            line.strip()
            for line in Path(path).read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    except OSError:
        return []


def count_lines(path: str | Path) -> int:
    return len(read_lines(path))


def write_chunk(run_dir: str | Path, index: int, lines: Iterable[str]) -> Path:
    """Write one candidate chunk (0600) inside the run dir."""
    path = Path(run_dir) / f"passwords-{int(index):04d}.txt"
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with contextlib.suppress(OSError):
        path.chmod(0o600)
    return path
