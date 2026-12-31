"""Issue #315: deterministic offline edge-case tests for PropagationService.

Covers empty inputs, duplicate targets, and boundary values of
`services/propagate.py` — plan/run/pair-up/origin — using in-memory fakes
and monkeypatching only. No network, no Metasploit, no real tool run, no
on-disk state.
"""

from __future__ import annotations

from typing import Any

import pytest
from services.propagate import (
    MAX_ATTEMPTS,
    PROPAGATE_SERVICES,
    PropagationService,
    _origin_of,
)

# ---- fakes ------------------------------------------------------------------


class FakeArchive:
    """Stands in for CredArchive: every service gets a fixed login module."""

    def __init__(self, module: str = "auxiliary/scanner/ssh/ssh_login") -> None:
        self.module = module

    def module_for_service(self, svc: Any) -> str | None:
        return self.module


class FakeStore:
    """In-memory EngagementStore surface PropagationService actually touches."""

    def __init__(
        self,
        creds: list[dict[str, Any]] | None = None,
        services: list[dict[str, Any]] | None = None,
        attempted: set[tuple[str, int, str, str, str]] | None = None,
        attempts: list[dict[str, Any]] | None = None,
        out_of_scope: set[str] | None = None,
    ) -> None:
        # attribute names differ from the store methods they back so neither
        # shadows the other on the instance
        self.cred_rows = creds or []
        self.svc_rows = services or []
        self.attempted = attempted or set()
        self.attempt_rows = attempts or []
        self.out_of_scope = out_of_scope or set()
        self.recorded_creds: list[dict[str, Any]] = []
        self.recorded_attempts: list[dict[str, Any]] = []
        self.touched: list[str] = []

    def verified_credentials(self, engagement_id: str) -> list[dict[str, Any]]:
        return [dict(c) for c in self.cred_rows]

    def services(self, engagement_id: str) -> list[dict[str, Any]]:
        return [dict(s) for s in self.svc_rows]

    def in_scope(self, engagement_id: str, host: str) -> bool:
        return host not in self.out_of_scope

    def attempted_pairs(
        self, engagement_id: str
    ) -> set[tuple[str, int, str, str, str]]:
        return set(self.attempted)

    def attempts(self, engagement_id: str) -> list[dict[str, Any]]:
        return list(self.attempt_rows)

    def record_credential(self, engagement_id: str, **kw: Any) -> None:
        self.recorded_creds.append({"engagement_id": engagement_id, **kw})

    def record_attempt(self, engagement_id: str, **kw: Any) -> None:
        self.recorded_attempts.append({"engagement_id": engagement_id, **kw})

    def touch(self, engagement_id: str) -> None:
        self.touched.append(engagement_id)


class FakeMsf:
    """Records execute() calls; never talks to anything."""

    def __init__(self, good: set[str] | None = None, error: str | None = None) -> None:
        self.good = good or set()
        self.error = error
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def execute(self, kind: str, module: str, opts: dict[str, Any]) -> bool:
        self.calls.append((kind, module, dict(opts)))
        if self.error is not None:
            raise RuntimeError(self.error)
        return opts["RHOSTS"] in self.good


def _svc(host: str, port: int, service: str = "ssh", **extra: Any) -> dict[str, Any]:
    row = {"host": host, "port": port, "service": service}
    row.update(extra)
    return row


def _cred(
    user: str = "root",
    password: str = "toor",
    origin: str = "10.0.0.5",
    port: int = 22,
    service: str = "ssh",
    eid: str = "eng1",
    **extra: Any,
) -> dict[str, Any]:
    cred = {
        "engagement_id": eid,
        "user": user,
        "password": password,
        "service": service,
        "hosts": [{"host": origin, "port": port, "verified": True}],
    }
    cred.update(extra)
    return cred


def _service_with_archive(
    store: FakeStore, module: str = "auxiliary/scanner/ssh/ssh_login"
) -> PropagationService:
    svc = PropagationService(FakeMsf(), store)
    svc._archive = FakeArchive(module)  # type: ignore[assignment]
    return svc


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep runs fast and hermetic even if a jitter path is reachable."""
    monkeypatch.setattr("services.propagate.time.sleep", lambda s: None)


# ---- empty inputs -----------------------------------------------------------


def test_origin_of_empty_and_missing_hosts() -> None:
    assert _origin_of({}) is None
    assert _origin_of({"hosts": None}) is None
    assert _origin_of({"hosts": []}) is None
    assert _origin_of({"hosts": [{"host": "10.0.0.5"}]}) == "10.0.0.5"


def test_pair_up_with_empty_inputs() -> None:
    svc = _service_with_archive(FakeStore())
    assert svc._pair_up([], []) == []
    assert svc._pair_up([_cred()], []) == []
    assert svc._pair_up([], [_svc("10.0.0.9", 22)]) == []


def test_plan_with_no_credentials_and_no_services() -> None:
    svc = _service_with_archive(FakeStore())
    plan = svc.plan("eng1")
    assert plan["credentials"] == 0
    assert plan["targets"] == 0
    assert plan["attempts"] == 0
    assert plan["pairs"] == []
    assert plan["capped"] is False
    assert plan["held_locked"] == 0
    assert plan["held_capped"] == 0
    assert plan["locked_users"] == []
    assert plan["per_user"] == {}


def test_run_with_nothing_planned_is_a_noop() -> None:
    msf = FakeMsf()
    store = FakeStore()
    svc = PropagationService(msf, store)
    svc._archive = FakeArchive()  # type: ignore[assignment]
    res = svc.run("eng1")
    assert res["planned"] == 0
    assert res["attempted"] == 0
    assert res["verified"] == 0
    assert res["failed"] == 0
    assert res["locked"] == 0
    assert res["lateral_moves"] == 0
    assert res["reached"] == []
    assert res["attempts"] == []
    assert res["capped"] is False
    assert msf.calls == []
    assert store.touched == ["eng1"]


def test_candidate_targets_skip_blank_and_unknown_services() -> None:
    store = FakeStore(
        services=[
            _svc("10.0.0.9", 22, ""),
            _svc("10.0.0.10", 8443, None),
            _svc("10.0.0.11", 1337, "super-custom-daemon"),
        ]
    )
    svc = _service_with_archive(store)
    assert svc._candidate_targets("eng1", svc._archive) == []


def test_unknown_service_names_are_not_propagate_targets() -> None:
    # one known + one unknown: only the known name becomes a target
    store = FakeStore(
        services=[
            _svc("10.0.0.9", 22, "ssh"),
            _svc("10.0.0.10", 9999, "irc"),
        ]
    )
    svc = _service_with_archive(store)
    targets = svc._candidate_targets("eng1", svc._archive)
    assert [t["host"] for t in targets] == ["10.0.0.9"]
    assert "irc" not in PROPAGATE_SERVICES


# ---- duplicate targets ------------------------------------------------------


def test_duplicate_target_rows_collapse_to_one_pair() -> None:
    # the same service recorded twice (double ingest) must not double-attack
    dup = _svc("10.0.0.9", 22, "ssh")
    store = FakeStore(creds=[_cred()], services=[dup, dict(dup)])
    svc = _service_with_archive(store)
    plan = svc.plan("eng1")
    assert plan["targets"] == 2  # raw rows, unfiltered
    assert plan["attempts"] == 1
    assert plan["pairs"] == [
        {
            "host": "10.0.0.9",
            "port": 22,
            "service": "ssh",
            "module": "auxiliary/scanner/ssh/ssh_login",
            "user": "root",
            "password": "toor",
            "origin_host": "10.0.0.5",
        }
    ]


def test_duplicate_verified_cred_rows_do_not_duplicate_pairs() -> None:
    # a repeated ledger row for the same credential is cross-producted once
    cred = _cred()
    store = FakeStore(creds=[dict(cred), dict(cred)], services=[_svc("10.0.0.9", 22)])
    svc = _service_with_archive(store)
    plan = svc.plan("eng1")
    assert plan["credentials"] == 2
    assert plan["attempts"] == 1


def test_same_host_and_service_on_different_ports_stay_distinct() -> None:
    # the dedupe key includes the port: 22 and 2222 are two real targets
    store = FakeStore(
        creds=[_cred()],
        services=[_svc("10.0.0.9", 22, "ssh"), _svc("10.0.0.9", 2222, "ssh")],
    )
    svc = _service_with_archive(store)
    plan = svc.plan("eng1")
    assert plan["attempts"] == 2
    assert sorted(p["port"] for p in plan["pairs"]) == [22, 2222]


def test_ledgered_pairs_are_not_replanned() -> None:
    # a previously attempted (and failed) pair is suppressed; the rest survive
    store = FakeStore(
        creds=[_cred()],
        services=[_svc("10.0.0.9", 22), _svc("10.0.0.10", 22)],
        attempted={("10.0.0.9", 22, "ssh", "root", "toor")},
    )
    svc = _service_with_archive(store)
    plan = svc.plan("eng1")
    assert [p["host"] for p in plan["pairs"]] == ["10.0.0.10"]


def test_ledger_dedupe_key_is_exact() -> None:
    # a ledger hit for a *different* user/password/port must not suppress
    store = FakeStore(
        creds=[_cred()],
        services=[_svc("10.0.0.9", 22)],
        attempted={("10.0.0.9", 22, "ssh", "root", "wrongpw")},
    )
    svc = _service_with_archive(store)
    assert svc.plan("eng1")["attempts"] == 1


# ---- boundary values --------------------------------------------------------


def test_plan_truncates_pairs_at_max_attempts() -> None:
    # two users x 501 in-scope targets, per-user cap maxed out: the policy
    # keeps 1000 pairs, the hard bound truncates to MAX_ATTEMPTS
    targets = [_svc(f"10.0.1.{i}", 22) for i in range(501)]
    store = FakeStore(creds=[_cred(user="root"), _cred(user="admin")], services=targets)
    svc = _service_with_archive(store)
    plan = svc.plan("eng1", max_per_user=500)
    assert plan["attempts"] == 1000
    assert plan["capped"] is True
    assert len(plan["pairs"]) == MAX_ATTEMPTS
    # the overflow target is dropped, deterministically the tail
    assert "10.0.1.500" not in {p["host"] for p in plan["pairs"]}


def test_plan_just_under_the_hard_cap_is_not_capped() -> None:
    # two users x 250 targets = exactly MAX_ATTEMPTS pairs: at the bound,
    # not over it, so nothing is capped
    targets = [_svc(f"10.0.2.{i}", 22) for i in range(250)]
    store = FakeStore(creds=[_cred(user="root"), _cred(user="admin")], services=targets)
    svc = _service_with_archive(store)
    plan = svc.plan("eng1", max_per_user=500)
    assert plan["attempts"] == MAX_ATTEMPTS
    assert plan["capped"] is False
    assert len(plan["pairs"]) == MAX_ATTEMPTS


def test_run_max_attempts_floor_is_one() -> None:
    # 0 (and negatives) clamp up to one attempt rather than zero or a crash
    for bad in (0, -5):
        store = FakeStore(
            creds=[_cred()],
            services=[_svc("10.0.0.9", 22), _svc("10.0.0.10", 22)],
        )
        svc = _service_with_archive(store)
        res = svc.run("eng1", max_attempts=bad)
        assert res["attempted"] == 1
        assert res["capped"] is True
        assert len(store.recorded_attempts) == 1


def test_run_max_attempts_equal_to_pairs_is_not_capped() -> None:
    store = FakeStore(
        creds=[_cred()],
        services=[_svc("10.0.0.9", 22), _svc("10.0.0.10", 22)],
    )
    svc = _service_with_archive(store)
    res = svc.run("eng1", max_attempts=2)
    assert res["attempted"] == 2
    assert res["capped"] is False


def test_run_max_attempts_above_pairs_is_a_noop_bound() -> None:
    store = FakeStore(creds=[_cred()], services=[_svc("10.0.0.9", 22)])
    svc = _service_with_archive(store)
    res = svc.run("eng1", max_attempts=10_000)
    assert res["attempted"] == 1
    assert res["capped"] is False


def test_plan_per_user_cap_boundary_holds_the_second_pair() -> None:
    store = FakeStore(
        creds=[_cred()],
        services=[_svc("10.0.0.9", 22), _svc("10.0.0.10", 22)],
    )
    svc = _service_with_archive(store)
    plan = svc.plan("eng1", max_per_user=1)
    assert plan["attempts"] == 1
    assert plan["held_capped"] == 1
    assert plan["held_locked"] == 0
    assert plan["policy"]["max_per_user"] == 1


def test_plan_locked_user_boundary_never_plans_for_them() -> None:
    store = FakeStore(
        creds=[_cred(user="svc-backup")],
        services=[_svc("10.0.0.9", 22), _svc("10.0.0.10", 22)],
        attempts=[
            {"user": "svc-backup", "result": "locked"},
            {"user": "other", "result": "failed"},
        ],
    )
    svc = _service_with_archive(store)
    plan = svc.plan("eng1")
    assert plan["attempts"] == 0
    assert plan["held_locked"] == 2
    assert plan["locked_users"] == ["svc-backup"]
    assert plan["per_user"] == {"svc-backup": 1, "other": 1}


def test_run_jitter_off_by_default_never_sleeps() -> None:
    store = FakeStore(
        creds=[_cred()],
        services=[_svc("10.0.0.9", 22), _svc("10.0.0.10", 22)],
    )
    svc = _service_with_archive(store)
    res = svc.run("eng1")  # default jitter_max=0.0
    assert res["attempted"] == 2


def test_run_jitter_pauses_land_between_attempts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = FakeStore(
        creds=[_cred()],
        services=[_svc("10.0.0.9", 22), _svc("10.0.0.10", 22), _svc("10.0.0.11", 22)],
    )
    svc = _service_with_archive(store)
    slept: list[float] = []
    monkeypatch.setattr("services.propagate.time.sleep", slept.append)
    monkeypatch.setattr("services.propagate.jitter_delay", lambda policy: 0.25)
    monkeypatch.setattr("services.sandbox.enabled", lambda: False)
    res = svc.run("eng1", jitter_max=2.0)
    assert res["attempted"] == 3
    assert slept == [0.25, 0.25]  # one pause per gap, none before the first


def test_out_of_scope_host_is_dropped_at_plan_time() -> None:
    store = FakeStore(
        creds=[_cred()],
        services=[_svc("10.0.0.9", 22), _svc("192.168.9.9", 22)],
        out_of_scope={"192.168.9.9"},
    )
    svc = _service_with_archive(store)
    plan = svc.plan("eng1")
    assert [p["host"] for p in plan["pairs"]] == ["10.0.0.9"]


def test_service_name_matching_is_case_insensitive() -> None:
    store = FakeStore(
        creds=[_cred(service="SSH")],
        services=[_svc("10.0.0.9", 22, "SSH")],
    )
    svc = _service_with_archive(store)
    plan = svc.plan("eng1")
    assert plan["attempts"] == 1
    assert plan["pairs"][0]["service"] == "ssh"


def test_run_records_every_outcome_exactly_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("services.sandbox.enabled", lambda: True)
    store = FakeStore(
        creds=[_cred()],
        services=[_svc("10.0.0.9", 22), _svc("10.0.0.10", 22)],
    )
    msf = FakeMsf(good={"10.0.0.9"})
    svc = PropagationService(msf, store)
    svc._archive = FakeArchive()  # type: ignore[assignment]
    res = svc.run("eng1")
    assert res["verified"] == 1
    assert res["failed"] == 1
    # one ledger row per attempt, one new credential for the verified hit
    assert len(store.recorded_attempts) == 2
    assert len(store.recorded_creds) == 1
    assert store.recorded_creds[0]["origin_host"] == "10.0.0.9"


def test_try_maps_errors_to_lockout_boundary() -> None:
    store = FakeStore()
    svc = _service_with_archive(store)
    pair = {
        "host": "10.0.0.9",
        "port": 22,
        "service": "ssh",
        "module": "auxiliary/scanner/ssh/ssh_login",
        "user": "root",
        "password": "toor",
        "origin_host": "10.0.0.5",
    }
    svc.msf = FakeMsf(good={"10.0.0.9"})
    assert svc._try(pair, open_sessions=False) == (True, False)
    svc.msf = FakeMsf()
    assert svc._try({**pair, "host": "10.9.9.9"}, open_sessions=False) == (
        False,
        False,
    )
    boom = FakeMsf(error="Account locked out: too many failures")
    svc.msf = boom
    assert svc._try(pair, open_sessions=False) == (False, True)
    boom = FakeMsf(error="")
    svc.msf = boom
    assert svc._try(pair, open_sessions=False) == (False, False)


def test_try_option_boundaries() -> None:
    store = FakeStore()
    svc = _service_with_archive(store)
    base = {
        "host": "10.0.0.9",
        "port": 22,
        "service": "ssh",
        "module": "auxiliary/scanner/ssh/ssh_login",
        "user": "root",
        "password": "toor",
        "origin_host": "10.0.0.5",
    }
    msf = FakeMsf(good={"10.0.0.9"})
    svc.msf = msf
    svc._try(base, open_sessions=False)
    opts = msf.calls[0][2]
    assert "CreateSession" not in opts
    assert "URI" not in opts  # ssh module, not http_login
    assert opts["StopOnSuccess"] is True
    svc._try(base, open_sessions=True)
    assert msf.calls[1][2]["CreateSession"] is True
    http_pair = {**base, "module": "auxiliary/scanner/http/http_login"}
    svc._try(http_pair, open_sessions=False)
    assert msf.calls[2][2]["URI"] == "/"
