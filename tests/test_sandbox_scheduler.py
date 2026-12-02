"""Backlog #86: offline sandbox profiles, caps, fair-share and preempt queue."""

from __future__ import annotations

import json
import socket
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.sandbox_scheduler import (
    analyze,
    normalize_jobs,
    normalize_policy,
    plan_remote,
    sandbox_result,
    to_ledger,
)

JOBS = [
    {
        "id": "job-1",
        "profile": "recon",
        "priority": "normal",
        "arrival_s": 0,
        "runtime_s": 30,
    },
    {
        "id": "job-2",
        "kind": "fuzzing",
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
    },
]


def test_normalize_jobs_aliases_defaults_and_limits() -> None:
    jobs = normalize_jobs(
        [
            {"id": "A", "kind": "scan", "priority": "urgent", "arrival_s": "2.5"},
            {"id": "B", "profile": "fuzzing", "priority": "p3"},
            {"profile": "iot"},
        ]
    )
    assert jobs[0]["profile"] == "recon"
    assert jobs[0]["priority"] == "critical"
    assert jobs[0]["arrival_s"] == 2.5
    assert jobs[1]["profile"] == "fuzz"
    assert jobs[1]["priority"] == "low"
    assert jobs[2]["id"] == "job-3"
    assert jobs[2]["profile"] == "lab"

    with pytest.raises(ValueError, match="jobs must be a list"):
        normalize_jobs("nope")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="at least one job is required"):
        normalize_jobs([])
    with pytest.raises(ValueError, match=r"jobs\[0\] must be an object"):
        normalize_jobs(["nope"])
    with pytest.raises(ValueError, match="duplicate job id"):
        normalize_jobs([{"id": "A"}, {"id": "A"}])
    with pytest.raises(ValueError, match="unknown profile"):
        normalize_jobs([{"id": "A", "profile": "nope"}])
    with pytest.raises(ValueError, match="unknown priority"):
        normalize_jobs([{"id": "A", "priority": "whenever"}])
    with pytest.raises(ValueError, match="arrival_s must be non-negative"):
        normalize_jobs([{"id": "A", "arrival_s": -1}])
    with pytest.raises(ValueError, match="memory_mb must be at least 1"):
        normalize_jobs([{"id": "A", "memory_mb": 0}])
    with pytest.raises(ValueError, match="at most 200 jobs"):
        normalize_jobs([{"id": f"j{i}"} for i in range(201)])


def test_policy_and_caps_clamp_to_profile_and_operator_maximum() -> None:
    with pytest.raises(ValueError, match="at least 1"):
        normalize_policy({"worker_slots": 0})
    with pytest.raises(ValueError, match="policy must be an object"):
        normalize_policy("nope")
    with pytest.raises(ValueError, match="must be an integer"):
        normalize_policy({"max_memory_mb": "lots"})

    result = analyze(
        jobs=[
            {
                "id": "recon-1",
                "profile": "recon",
                "cpu_seconds": 9999,
                "memory_mb": 99999,
                "processes": 9999,
            }
        ],
        policy={
            "worker_slots": 2,
            "max_cpu_seconds": 60,
            "max_memory_mb": 256,
            "max_processes": 16,
        },
    )
    job = result["jobs"][0]
    assert job["caps"]["cpu_seconds"] == 60
    assert job["caps"]["memory_mb"] == 256
    assert job["caps"]["processes"] == 16
    assert job["capped_fields"] == ["cpu_seconds", "memory_mb", "processes"]
    assert result["summary"]["capped_jobs"] == 1
    assert result["policy"]["worker_slots"] == 2


def test_profiles_emit_seccomp_apparmor_and_network_hints() -> None:
    result = analyze(jobs=[{"id": "web-1", "profile": "web"}])
    isolation = result["jobs"][0]["isolation"]
    assert isolation["seccomp"]["default_action"] == "SCMP_ACT_ERRNO"
    assert "socket" in isolation["seccomp"]["allowed_syscalls"]
    assert isolation["apparmor"]["profile_name"] == "h4k-web-v1"
    assert isolation["apparmor"]["mode"] == "enforce"
    assert isolation["no_new_privileges"] is True
    assert isolation["drop_capabilities"] == ["ALL"]
    assert isolation["network"] is True


def test_queue_preempts_lower_priority_on_arrival_and_fair_share() -> None:
    result = analyze(jobs=JOBS, policy={"worker_slots": 1})
    segments = result["queue"]["segments"]
    assert [
        (row["job_id"], row["start"], row["finish"], row["preempted"])
        for row in segments
    ] == [
        ("job-1", 0, 5, True),
        ("job-2", 5, 10, True),
        ("job-3", 10, 30, False),
        ("job-2", 30, 85, False),
        ("job-1", 85, 110, False),
    ]
    assert result["queue"]["completed"] == ["job-3", "job-2", "job-1"]
    assert result["queue"]["makespan_s"] == 110
    assert result["queue"]["preemptions"] == 2
    assert result["summary"]["by_priority"] == {
        "critical": 1,
        "high": 1,
        "normal": 1,
        "low": 0,
    }
    assert result["fair_share"]["critical"]["slots"] == 1
    assert result["fair_share"]["critical"]["share_pct"] == 44.44


def test_remote_worker_plan_uses_receipt_only_stub() -> None:
    result = analyze(
        jobs=JOBS,
        policy={"worker_slots": 3},
        remote_workers=["worker-b", "worker-a"],
    )
    remote = result["remote"]
    assert remote["stub"] is True
    assert remote["sent"] == 0
    assert [row["id"] for row in remote["workers"]] == ["worker-b", "worker-a"]
    assert len(remote["assignments"]) == 3
    assert all(receipt["sent"] is False for receipt in remote["receipts"])
    assert all(receipt["status"] == "stub" for receipt in remote["receipts"])

    planned = plan_remote(normalize_jobs(JOBS), "one, two")
    assert planned["sent"] == 0
    assert [row["jobs"] for row in planned["workers"]] == [2, 1]


def test_analyze_never_opens_a_socket(monkeypatch: Any) -> None:
    def no_socket(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", no_socket)
    result = analyze(jobs=JOBS, remote_workers=["worker-a"])
    assert result["summary"]["jobs"] == 3
    assert result["remote"]["sent"] == 0


def test_to_ledger_only_isolation_risks_and_dedups() -> None:
    result = sandbox_result()
    rows = to_ledger("10.10.10.77", result)
    assert [row["name"] for row in rows] == [
        "sandbox-profiles: privileged: job-3",
        "sandbox-profiles: cap_add: job-3",
        "sandbox-profiles: host_mount: job-3",
    ]
    assert all(row["module"] == "sandbox-profiles" for row in rows)
    assert all(row["cwe"] == "CWE-250" for row in rows)
    assert rows[0]["severity"] == "HIGH"

    duplicate = {
        "issues": [
            {"job_id": "J", "code": "privileged", "severity": "HIGH"},
            {"job_id": "J", "code": "privileged", "severity": "HIGH"},
        ]
    }
    assert len(to_ledger("h", duplicate)) == 1


def test_sandbox_result_is_canned_deterministic_and_json_safe() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["summary"]["makespan_s"] == 110
    assert result["summary"]["preemptions"] == 2
    assert result["summary"]["issues"] == 3
    assert result["summary"]["remote_sent"] == 0
    assert len(result["queue"]["segments"]) == 5
    assert len(to_ledger("10.10.10.5", result)) == 3
    json.dumps(result)


def _client(tmp_path: Any, monkeypatch: Any, sandbox: bool) -> Any:
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "1" if sandbox else "0")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_router_sandbox_validation_and_ledger(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=True)
    response = client.post("/api/sandbox/plan", json={"jobs": JOBS})
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["summary"]["issues"] == 3
    assert client.post("/api/sandbox/plan", json={}).status_code == 400
    assert (
        client.post(
            "/api/sandbox/plan", json={"jobs": JOBS, "engagement_id": "nope"}
        ).status_code
        == 404
    )

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/sandbox/plan",
        json={
            "jobs": JOBS,
            "host": "10.10.10.77",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 3
    assert "sandbox-profiles" in str(
        client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    )

    out_of_scope = client.post(
        "/api/sandbox/plan",
        json={
            "jobs": JOBS,
            "host": "203.0.113.9",
            "engagement_id": engagement["id"],
        },
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_router_real_plan_and_validation(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post(
        "/api/sandbox/plan",
        json={
            "jobs": JOBS,
            "policy": {"worker_slots": 1},
            "remote_workers": ["worker-a", "worker-b"],
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["queue"]["makespan_s"] == 110
    assert body["remote"]["sent"] == 0
    assert body["summary"]["isolated_jobs"] == 1

    assert (
        client.post(
            "/api/sandbox/plan",
            json={"jobs": [{"id": "bad", "profile": "nope"}]},
        ).status_code
        == 400
    )
