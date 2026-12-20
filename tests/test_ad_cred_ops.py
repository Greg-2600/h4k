"""Backlog #91: offline AD credential ops (enum + spray charter + timeline + PtH)."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services import ad_cred_ops
from services.ad_cred_ops import (
    HashRunner,
    analyze,
    normalize_hashes,
    normalize_pth,
    normalize_spray,
    plan_enumeration,
    sandbox_result,
    to_ledger,
)

OBS = {
    "enumeration": {
        "domain": "LAB.local",
        "names": [
            {"first": "Alice", "last": "Admin"},
            {"first": "Bob", "last": "Service"},
            "Carol.Example",
            {"username": "svc_backup"},
        ],
        "styles": ["first.last", "flast", "firstl"],
    },
    "spray": {
        "accounts": ["bob.service", "alice.admin", "alice.admin"],
        "password_count": 6,
        "lockout_threshold": 5,
        "safety_margin": 1,
        "observation_minutes": 30,
        "duration_minutes": 90,
        "max_accounts": 10,
        "max_rounds": 3,
        "jitter_max_seconds": 5,
        "authorised_by": "lab-owner",
        "authorisation_ref": "LAB-91",
        "start_at": "2026-01-02T09:00:00Z",
    },
    "hashes": [
        {
            "account": "Bob.Service",
            "type": "krb5tgs",
            "captured_at": "2026-01-02T10:00:00Z",
            "cracked_at": "2026-01-02T10:30:00Z",
            "status": "cracked",
            "privileged": True,
        },
        {
            "account": "alice.admin",
            "type": "asrep",
            "captured_at": "2026-01-02T09:30:00Z",
            "status": "failed",
        },
    ],
    "pass_the_hash": {
        "enabled": True,
        "lab_only": True,
        "targets": [
            {
                "host": "10.10.10.40",
                "username": "alice.admin",
                "protocol": "SMB",
                "hash_type": "ntlm",
                "hash_ref": "evidence-17",
                "local_admin": True,
            },
            {
                "host": "10.10.10.40",
                "username": "bob.service",
                "protocol": "ldap",
            },
        ],
    },
}


def test_enumeration_is_deterministic_and_uses_only_supplied_names() -> None:
    first = plan_enumeration(
        names=OBS["enumeration"]["names"],
        domain=OBS["enumeration"]["domain"],
        styles=OBS["enumeration"]["styles"],
    )
    second = plan_enumeration(
        names=OBS["enumeration"]["names"],
        domain=OBS["enumeration"]["domain"],
        styles=OBS["enumeration"]["styles"],
    )
    assert first == second
    assert first["domain"] == "lab.local"
    usernames = [row["username"] for row in first["candidates"]]
    assert usernames == sorted(usernames)
    assert "alice.admin" in usernames
    assert "aadmin" in usernames
    assert "alicea" in usernames
    assert "bob.service" in usernames
    assert "carol.example" in usernames
    assert "svc_backup" in usernames
    alice = next(row for row in first["candidates"] if row["username"] == "alice.admin")
    assert alice["upn"] == "alice.admin@lab.local"
    assert alice["styles"] == ["first.last"]


def test_enumeration_rejects_unknown_styles_and_bad_domains() -> None:
    with pytest.raises(ValueError, match="unknown username style"):
        plan_enumeration(names=["alice"], domain="lab.local", styles=["nickname"])
    with pytest.raises(ValueError, match="not a valid domain"):
        plan_enumeration(names=["alice"], domain="lab local")
    with pytest.raises(ValueError, match="names\\[0\\] must be a string or an object"):
        plan_enumeration(names=[3])
    assert plan_enumeration()["count"] == 0


def test_spray_charter_is_lockout_aware_and_never_echoes_passwords() -> None:
    charter, issues = normalize_spray(
        {
            **OBS["spray"],
            "password_candidates": ["Summer2026!", "Winter2026!"],
        },
        domain="lab.local",
    )
    assert issues == []
    assert (
        charter["charter_id"]
        == normalize_spray(
            {**OBS["spray"], "password_candidates": ["a", "b"]}, domain="lab.local"
        )[0]["charter_id"]
    )
    assert charter["accounts"] == ["alice.admin", "bob.service"]
    assert charter["safe_attempts_per_user"] == 4
    assert charter["rounds"] == 2
    assert [row["attempts_per_user"] for row in charter["schedule"]] == [4, 2]
    assert [row["at"] for row in charter["schedule"]] == [
        "2026-01-02T09:00:00",
        "2026-01-02T09:30:00",
    ]
    assert charter["estimated_minutes"] == 30
    assert charter["feasible"] is True
    assert charter["lockout_safe"] is True
    assert charter["stop_conditions"]
    assert "Summer2026!" not in json.dumps(charter)
    assert "Winter2026!" not in json.dumps(charter)


def test_spray_charter_refuses_unsafe_or_over_budget_campaigns() -> None:
    unsafe, issues = normalize_spray(
        {
            "accounts": ["alice"],
            "password_count": 2,
            "lockout_threshold": 1,
        }
    )
    assert unsafe["lockout_safe"] is False
    assert unsafe["feasible"] is False
    assert unsafe["rounds"] == 0
    assert [issue["code"] for issue in issues] == ["lockout_threshold_too_low"]

    capped, issues = normalize_spray(
        {
            "accounts": ["a", "b"],
            "password_count": 9,
            "lockout_threshold": 3,
            "safety_margin": 1,
            "max_accounts": 1,
            "max_rounds": 2,
            "observation_minutes": 30,
            "duration_minutes": 10,
        }
    )
    assert capped["feasible"] is False
    codes = [issue["code"] for issue in issues]
    assert "accounts_over_cap" in codes
    assert "window_too_short" in codes

    with pytest.raises(ValueError, match="at least one username"):
        normalize_spray({"password_count": 1})
    with pytest.raises(ValueError, match="at least 1"):
        normalize_spray(
            {"accounts": ["a"], "password_count": 0, "lockout_threshold": 3}
        )
    with pytest.raises(ValueError, match=r"spray\.lockout_threshold"):
        normalize_spray({"accounts": ["a"], "password_count": 1})
    with pytest.raises(ValueError, match="observation_minutes"):
        normalize_spray(
            {
                "accounts": ["a"],
                "password_count": 1,
                "lockout_threshold": 3,
                "observation_minutes": 0,
            }
        )
    with pytest.raises(ValueError, match="ISO-8601"):
        normalize_spray(
            {
                "accounts": ["a"],
                "password_count": 1,
                "lockout_threshold": 3,
                "start_at": "yesterday",
            }
        )


def test_hash_timeline_sorts_events_and_suggests_propagation() -> None:
    events, cracks, issues = normalize_hashes(
        [
            {
                "account": "Bob.Service",
                "type": "krb5tgs",
                "captured_at": "2026-01-02T10:00:00Z",
                "cracked_at": "2026-01-02T10:30:00Z",
                "status": "cracked",
                "privileged": True,
                # Hash material is accepted only as ignored metadata.
                "hash": "$krb5tgs$should-never-be-echoed",
                "password": "should-never-be-echoed",
            },
            {
                "account": "alice.admin",
                "type": "asrep",
                "captured_at": "2026-01-02T09:30:00Z",
                "status": "failed",
            },
            {
                "account": "svc",
                "type": "mystery",
                "captured_at": "2026-01-02T09:00:00Z",
            },
            {"account": "missing-time", "type": "ntlm"},
            {"captured_at": "2026-01-02T08:00:00Z"},
        ]
    )
    assert [row["at"] for row in events] == [
        "2026-01-02T09:00:00",
        "2026-01-02T09:30:00",
        "2026-01-02T10:00:00",
        "2026-01-02T10:30:00",
    ]
    assert [row["event"] for row in events] == [
        "captured",
        "captured",
        "captured",
        "cracked",
    ]
    assert cracks[0]["account"] == "bob.service"
    assert cracks[0]["hash_type"] == "kerberoast"
    assert cracks[0]["propagate"] is True
    assert cracks[0]["privileged"] is True
    codes = [issue["code"] for issue in issues]
    assert "unknown_hash_type" in codes
    assert "missing_captured_at" in codes
    assert "missing_account" in codes
    assert "should-never-be-echoed" not in json.dumps(events)
    assert "should-never-be-echoed" not in json.dumps(cracks)

    with pytest.raises(ValueError, match="must be an object"):
        normalize_hashes(["nope"])
    with pytest.raises(ValueError, match="cracked/uncracked/failed"):
        normalize_hashes(
            [
                {
                    "account": "a",
                    "captured_at": "2026-01-02T09:00:00Z",
                    "status": "maybe",
                }
            ]
        )


def test_pass_the_hash_is_lab_only_opt_in_and_never_executes() -> None:
    pth, issues = normalize_pth(
        {
            "enabled": True,
            "lab_only": True,
            "targets": [
                {"host": "10.10.10.40", "username": "Admin", "local_admin": True},
                {"host": "10.10.10.41", "username": "bob", "protocol": "rdp"},
                {"host": "10.10.10.42", "username": "eve", "hash_type": "aes"},
            ],
        }
    )
    assert pth["targets"][0]["allowed"] is True
    assert pth["targets"][0]["username"] == "admin"
    assert pth["targets"][0]["executed"] is False
    assert pth["targets"][0]["sent"] is False
    assert [target["allowed"] for target in pth["targets"]] == [True, False, False]
    codes = [issue["code"] for issue in issues]
    assert codes == ["protocol_refused", "hash_type_refused"]

    disabled, issues = normalize_pth(
        {"targets": [{"host": "10.10.10.40", "username": "admin"}]}
    )
    assert disabled["targets"][0]["allowed"] is False
    assert [issue["code"] for issue in issues] == ["opt_in_required"]

    enabled_but_not_lab, issues = normalize_pth(
        {
            "enabled": True,
            "lab_only": False,
            "targets": [{"host": "10.10.10.40", "username": "admin"}],
        }
    )
    assert enabled_but_not_lab["targets"][0]["allowed"] is False
    assert [issue["code"] for issue in issues] == ["lab_only_required"]

    with pytest.raises(ValueError, match="must be an object"):
        normalize_pth({"targets": [3]})


def test_analyze_is_deterministic_and_summarizes_findings() -> None:
    first = analyze(
        enumeration=OBS["enumeration"],
        spray=OBS["spray"],
        hashes=OBS["hashes"],
        pass_the_hash=OBS["pass_the_hash"],
    )
    second = analyze(
        enumeration=OBS["enumeration"],
        spray=OBS["spray"],
        hashes=OBS["hashes"],
        pass_the_hash=OBS["pass_the_hash"],
    )
    assert first == second
    assert first["sandbox"] is False
    assert first["enumeration"]["count"] == 8
    assert first["spray"]["rounds"] == 2
    assert first["summary"]["hashes"] == 1
    assert first["summary"]["timeline_events"] == 3
    assert first["summary"]["pth_targets"] == 2
    assert first["summary"]["pth_allowed"] == 1
    assert first["summary"]["findings"] == 2
    assert first["summary"]["sent"] == 0
    assert first["runner"]["stub"] is True
    assert all(run["sent"] is False for run in first["runner"]["runs"])
    assert all(run["sent"] is False for run in first["runner"]["pth_runs"])


def test_analyze_validation_and_runner_injection() -> None:
    with pytest.raises(ValueError, match="at least one AD credential-ops section"):
        analyze()
    with pytest.raises(ValueError, match="enumeration must be an object"):
        analyze(enumeration=["nope"])

    class BadRunner(HashRunner):
        def plan(self, target: dict[str, Any]) -> Any:
            return "not-a-dict"

    class BadEnumRunner(ad_cred_ops.EnumerationRunner):
        def plan(self, target: dict[str, Any]) -> Any:
            return "not-a-dict"

    class BadSprayRunner(ad_cred_ops.SprayRunner):
        def plan(self, charter: dict[str, Any]) -> Any:
            return "not-a-dict"

    with pytest.raises(ValueError, match="enumeration runner result"):
        analyze(enumeration={"names": ["alice"]}, enum_runner=BadEnumRunner())
    with pytest.raises(ValueError, match="spray runner result"):
        analyze(
            spray={"accounts": ["alice"], "password_count": 1, "lockout_threshold": 3},
            spray_runner=BadSprayRunner(),
        )

    with pytest.raises(ValueError, match="pass-the-hash runner result"):
        analyze(
            pass_the_hash={
                "enabled": True,
                "lab_only": True,
                "targets": [{"host": "10.10.10.40", "username": "alice"}],
            },
            hash_runner=BadRunner(),
        )


def test_ledger_rows_are_deduped_cwe_tagged_and_host_scoped() -> None:
    result = analyze(
        spray={
            "accounts": ["alice"],
            "password_count": 1,
            "lockout_threshold": 1,
        },
        hashes=OBS["hashes"],
        pass_the_hash=OBS["pass_the_hash"],
    )
    rows = to_ledger("10.10.10.40", result)
    assert len(rows) == 3
    by_name = {row["name"]: row for row in rows}
    assert by_name["ad-cred-ops: cracked_credential: bob.service"]["host"] == (
        "10.10.10.40"
    )
    assert by_name["ad-cred-ops: cracked_credential: bob.service"]["cwe"] == "CWE-522"
    assert (
        by_name["ad-cred-ops: pass_the_hash_capable: alice.admin"]["host"]
        == "10.10.10.40"
    )
    assert (
        by_name["ad-cred-ops: pass_the_hash_capable: alice.admin"]["cwe"] == "CWE-294"
    )
    unsafe = next(
        row for row in rows if row["name"].startswith("ad-cred-ops: spray_charter")
    )
    assert unsafe["cwe"] == "CWE-307"
    assert unsafe["severity"] == "HIGH"
    assert to_ledger("10.10.10.40", result) == rows

    fallback = to_ledger(
        "host", {"findings": [{"kind": "other", "name": "x", "severity": "odd"}]}
    )
    assert fallback[0]["severity"] == "MEDIUM"
    assert fallback[0]["cwe"] == "CWE-307"


def test_sandbox_result_is_canned_deterministic_and_offline() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["summary"]["enumeration_candidates"] == 4
    assert result["summary"]["cracked"] == 1
    assert result["summary"]["sent"] == 0
    assert result["summary"]["by_severity"]["HIGH"] == 1
    assert len(to_ledger("10.10.10.40", result)) == 2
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
    assert client.post("/api/source/ad-cred-ops", json={}).status_code == 400
    response = client.post(
        "/api/source/ad-cred-ops",
        json={"enumeration": {"names": ["alice"], "domain": "lab.local"}},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["summary"]["sent"] == 0
    assert (
        client.post(
            "/api/source/ad-cred-ops",
            json={"enumeration": {"names": ["alice"]}, "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/ad-cred-ops",
        json={
            "enumeration": {"names": ["alice"]},
            "host": "10.10.10.40",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 2
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("ad-cred-ops:") for row in vulns["vulns"])


def test_router_real_analysis_scope_and_bad_input(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post("/api/source/ad-cred-ops", json=OBS)
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["summary"]["findings"] == 2
    assert body["summary"]["sent"] == 0
    assert "should-never-be-echoed" not in response.text
    assert (
        client.post(
            "/api/source/ad-cred-ops", json={"enumeration": {"styles": ["bogus"]}}
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/ad-cred-ops",
            json={"enumeration": {"names": ["alice"]}, "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post(
        "/api/engagement",
        json={"name": "ad-cred-lab", "scope": ["10.10.10.0/24"]},
    ).json()
    response = client.post(
        "/api/source/ad-cred-ops",
        json={
            **OBS,
            "host": "10.10.10.40",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 2
    assert response.json()["skipped_out_of_scope"] == []

    engagement2 = client.post(
        "/api/engagement",
        json={"name": "ad-cred-lab-2", "scope": ["10.10.10.0/24"]},
    ).json()
    out_of_scope = client.post(
        "/api/source/ad-cred-ops",
        json={**OBS, "host": "203.0.113.9", "engagement_id": engagement2["id"]},
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 1
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_helpers_and_edge_cases_are_bounded() -> None:
    assert plan_enumeration(names="Alice Admin", domain="lab.local")["count"] == 6
    assert plan_enumeration(names=[""], domain="lab.local")["count"] == 0
    with pytest.raises(ValueError, match="more than 500 candidates"):
        plan_enumeration(
            names=[{"first": f"first{i}", "last": f"last{i}"} for i in range(100)]
        )
    with pytest.raises(ValueError, match="at most 500"):
        normalize_spray(
            {
                "accounts": [f"user{i}" for i in range(501)],
                "password_count": 1,
                "lockout_threshold": 3,
            }
        )

    charter, _ = normalize_spray(
        {
            "accounts": ["alice"],
            "password_candidates": ["a", "b"],
            "lockout_threshold": 5,
        }
    )
    assert charter["password_count"] == 2

    with pytest.raises(ValueError, match="devices must be a list"):
        ad_cred_ops._as_list(3, "devices")
    assert ad_cred_ops._as_list("one", "devices") == ["one"]
    with pytest.raises(ValueError, match="must be an integer"):
        ad_cred_ops._int(True, "x")
    with pytest.raises(ValueError, match="must be an integer"):
        ad_cred_ops._int("nope", "x")
    with pytest.raises(ValueError, match="non-negative"):
        ad_cred_ops._int("-1", "x")
    assert ad_cred_ops._bool("yes") is True
    with pytest.raises(ValueError, match="spray must be an object"):
        normalize_spray("nope")
    with pytest.raises(ValueError, match="pass_the_hash must be an object"):
        normalize_pth("nope")

    pth, _ = normalize_pth(
        {
            "enabled": True,
            "lab_only": True,
            "targets": ["10.10.10.40"],
        }
    )
    assert pth["targets"][0]["host"] == "10.10.10.40"
    assert pth["targets"][0]["username"] == ""
    assert pth["targets"][0]["allowed"] is False

    with pytest.raises(ValueError, match="ISO-8601"):
        ad_cred_ops._timestamp("", "x")
    with pytest.raises(ValueError, match="ISO-8601"):
        normalize_hashes([{"account": "a", "captured_at": "nope"}])

    duplicate = to_ledger(
        "10.0.0.1",
        {
            "findings": [
                {"kind": "x", "name": "same", "host": "10.0.0.2"},
                {"kind": "x", "name": "same", "host": "10.0.0.2"},
            ]
        },
    )
    assert len(duplicate) == 1
