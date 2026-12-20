"""Backlog #50: offline IAM access-key hygiene audit."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

import pytest
from services.iam_key_hygiene import (
    MAX_KEYS,
    analyze,
    mask_key_id,
    normalize_keys,
    sandbox_result,
    to_ledger,
)

AS_OF = "2026-11-27"

RECENT_KEY = {
    "user_name": "alice",
    "access_key_id": "AKIAALICEEXAMPLE01",
    "status": "Active",
    "create_date": "2026-09-01T00:00:00Z",
    "last_used_date": "2026-11-20T00:00:00Z",
}

STALE_KEY = {
    "user_name": "bob",
    "access_key_id": "AKIABOBEXAMPLE0002",
    "status": "Active",
    "create_date": "2026-06-01T00:00:00Z",
    "last_used_date": "2026-11-20T00:00:00Z",
}


def test_mask_key_id_keeps_identity_but_hides_middle() -> None:
    assert mask_key_id("AKIA1234567890ABCD") == "AKIA••••ABCD"
    assert mask_key_id("short") == "•" * 8
    assert mask_key_id(None) == ""
    assert mask_key_id("") == ""


def test_normalize_keys_validates_and_dedupes() -> None:
    keys = normalize_keys([RECENT_KEY, dict(RECENT_KEY)])
    assert len(keys) == 1
    assert keys[0]["status"] == "active"
    assert keys[0]["root"] is False
    assert keys[0]["key_id_masked"] == "AKIA••••LE01"

    with pytest.raises(ValueError, match="keys must be a list"):
        normalize_keys("nope")
    with pytest.raises(ValueError, match=f"at most {MAX_KEYS} keys"):
        normalize_keys([RECENT_KEY] * (MAX_KEYS + 1))
    with pytest.raises(ValueError, match="each key must be an object"):
        normalize_keys(["nope"])
    with pytest.raises(ValueError, match="user_name"):
        normalize_keys([{**RECENT_KEY, "user_name": ""}])
    with pytest.raises(ValueError, match="user_name must be a string"):
        normalize_keys([{**RECENT_KEY, "user_name": 42}])
    with pytest.raises(ValueError, match="access_key_id"):
        normalize_keys([{**RECENT_KEY, "access_key_id": ""}])
    with pytest.raises(ValueError, match="status must be active or inactive"):
        normalize_keys([{**RECENT_KEY, "status": "disabled"}])
    with pytest.raises(ValueError, match="create_date required"):
        normalize_keys([{k: v for k, v in RECENT_KEY.items() if k != "create_date"}])
    with pytest.raises(ValueError, match="create_date required"):
        normalize_keys([{**RECENT_KEY, "create_date": "not-a-date"}])
    with pytest.raises(ValueError, match="last_used_date is before create_date"):
        normalize_keys([{**RECENT_KEY, "last_used_date": "2026-01-01T00:00:00Z"}])
    with pytest.raises(ValueError, match="user_name too long"):
        normalize_keys([{**RECENT_KEY, "user_name": "x" * 129}])
    with pytest.raises(ValueError, match="access_key_id too long"):
        normalize_keys([{**RECENT_KEY, "access_key_id": "x" * 257}])

    typed = normalize_keys(
        [
            {
                "user_name": "alice",
                "access_key_id": "AKIATYPEDEXAMPLE01",
                "create_date": datetime(2026, 1, 1, tzinfo=UTC),
                "last_used_date": "",
            }
        ]
    )
    assert typed[0]["created"].year == 2026
    assert typed[0]["last_used"] is None


def test_normalize_keys_accepts_aliases_root_and_ignores_secrets() -> None:
    keys = normalize_keys(
        [
            {
                "user": "root",
                "key_id": "AKIAROOTEXAMPLE0001",
                "create_date": "2024-01-01",
                "secret_access_key": "never-store-me",
                "token": "never-store-me",
            }
        ]
    )
    assert keys[0]["root"] is True
    assert keys[0]["status"] == "active"
    assert "never-store-me" not in str(keys)
    flagged = normalize_keys(
        [
            {
                "user_name": "svc",
                "access_key_id": "AKIASVCEXAMPLE00001",
                "create_date": "2026-01-01T00:00:00Z",
                "root": "true",
            }
        ]
    )
    assert flagged[0]["root"] is True


def test_stale_active_key_is_high_and_counts() -> None:
    result = analyze([STALE_KEY], as_of=AS_OF)
    assert result["key_count"] == 1
    assert result["stale_count"] == 1
    assert result["unused_count"] == 0
    assert result["findings_count"] == 1
    finding = result["findings"][0]
    assert finding["kind"] == "stale_active_key"
    assert finding["severity"] == "HIGH"
    assert finding["age_days"] == 179
    assert finding["idle_days"] == 7
    assert finding["cwe"] == "CWE-613"
    assert result["keys"][0]["severity"] == "HIGH"
    assert result["by_severity"] == {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 0,
        "LOW": 0,
    }
    assert result["score"] == 85
    assert result["policy"] == {
        "max_age_days": 90,
        "unused_days": 90,
        "as_of": AS_OF,
    }


def test_root_key_is_critical_and_outranks_staleness() -> None:
    result = analyze(
        [
            {
                "user_name": "<root_account>",
                "access_key_id": "AKIAROOTEXAMPLE0001",
                "create_date": "2024-01-01T00:00:00Z",
                "last_used_date": "2026-11-01T00:00:00Z",
            }
        ],
        as_of=AS_OF,
    )
    kinds = [finding["kind"] for finding in result["findings"]]
    assert kinds[0] == "root_access_key"
    assert result["findings"][0]["severity"] == "CRITICAL"
    assert "stale_active_key" in kinds
    assert result["root_count"] == 1
    assert result["keys"][0]["severity"] == "CRITICAL"


def test_never_used_and_idle_active_keys_are_reported() -> None:
    never_used = {
        "user_name": "carol",
        "access_key_id": "AKIACAROLEEXAMPLE3",
        "create_date": "2026-01-01T00:00:00Z",
    }
    idle = {
        "user_name": "dave",
        "access_key_id": "AKIADAVEEXAMPLE004",
        "create_date": "2026-01-01T00:00:00Z",
        "last_used_date": "2026-06-01T00:00:00Z",
    }
    result = analyze([never_used, idle], as_of=AS_OF)
    by_kind = {}
    for finding in result["findings"]:
        by_kind.setdefault(finding["user"], []).append(finding)
    carol_kinds = {f["kind"] for f in by_kind["carol"]}
    assert "unused_active_key" in carol_kinds
    assert "stale_active_key" in carol_kinds
    carol_unused = next(f for f in by_kind["carol"] if f["kind"] == "unused_active_key")
    assert carol_unused["idle_days"] is None
    dave_unused = next(f for f in by_kind["dave"] if f["kind"] == "unused_active_key")
    assert dave_unused["kind"] == "unused_active_key"
    assert dave_unused["idle_days"] == 179
    assert result["unused_count"] == 2


def test_recent_inactive_and_threshold_edges() -> None:
    fresh = analyze([RECENT_KEY], as_of=AS_OF)
    assert fresh["findings"] == []
    assert fresh["score"] == 100

    inactive = analyze(
        [
            {
                "user_name": "eve",
                "access_key_id": "AKIAEVEEXAMPLE00005",
                "status": "Inactive",
                "create_date": "2024-01-01T00:00:00Z",
            }
        ],
        as_of=AS_OF,
    )
    assert [f["kind"] for f in inactive["findings"]] == ["inactive_key"]
    assert inactive["findings"][0]["severity"] == "LOW"
    assert inactive["stale_count"] == 0

    exactly_90 = analyze(
        [
            {
                "user_name": "frank",
                "access_key_id": "AKIAFRANKEXAMPLE006",
                "create_date": "2026-08-29T00:00:00Z",
                "last_used_date": "2026-11-20T00:00:00Z",
            }
        ],
        as_of=AS_OF,
    )
    assert exactly_90["findings"] == []


def test_analyze_validation_and_score_floor() -> None:
    with pytest.raises(ValueError, match="keys required"):
        analyze([], as_of=AS_OF)
    with pytest.raises(ValueError, match="as_of timestamp required"):
        analyze([RECENT_KEY])
    with pytest.raises(ValueError, match="as_of timestamp required"):
        analyze([RECENT_KEY], as_of="not-a-date")
    with pytest.raises(ValueError, match="max_age_days must be positive"):
        analyze([RECENT_KEY], as_of=AS_OF, max_age_days=0)
    with pytest.raises(ValueError, match="unused_days must be positive"):
        analyze([RECENT_KEY], as_of=AS_OF, unused_days=0)
    with pytest.raises(ValueError, match="as_of is before create_date"):
        analyze([RECENT_KEY], as_of="2026-01-01")

    root_keys = [
        {
            "user_name": "<root_account>",
            "access_key_id": f"AKIAROOTEXAMPLE{i:04d}",
            "create_date": "2020-01-01T00:00:00Z",
            "last_used_date": "2020-01-02T00:00:00Z",
        }
        for i in range(6)
    ]
    result = analyze(root_keys, as_of=AS_OF)
    assert result["score"] == 0
    assert len(result["recommendations"]) >= 4
    assert result["read_only"] is True
    assert result["sandbox"] is False
    assert result["oldest_key_age_days"] > 2000


def test_findings_are_sorted_by_severity_then_user() -> None:
    result = analyze(
        [
            STALE_KEY,
            {
                "user_name": "carol",
                "access_key_id": "AKIACAROLEEXAMPLE3",
                "status": "Inactive",
                "create_date": "2024-01-01T00:00:00Z",
            },
            {
                "user_name": "<root_account>",
                "access_key_id": "AKIAROOTEXAMPLE0001",
                "create_date": "2024-01-01T00:00:00Z",
            },
        ],
        as_of=AS_OF,
    )
    severities = [finding["severity"] for finding in result["findings"]]
    assert severities == sorted(
        severities, key=lambda name: ["CRITICAL", "HIGH", "MEDIUM", "LOW"].index(name)
    )
    assert severities[0] == "CRITICAL"
    assert severities[-1] == "LOW"


def test_to_ledger_maps_dedupes_and_falls_back() -> None:
    result = analyze([STALE_KEY], as_of=AS_OF)
    rows = to_ledger("10.0.0.5", result)
    assert len(rows) == 1
    assert rows[0]["host"] == "10.0.0.5"
    assert rows[0]["module"] == "iam-key"
    assert rows[0]["severity"] == "HIGH"
    assert rows[0]["cwe"] == "CWE-613"
    assert rows[0]["reference"] == "AKIA••••0002"
    assert "AKIA••••0002" in rows[0]["name"]
    assert "AKIABOBEXAMPLE0002" not in json.dumps(rows)

    duplicate = {"findings": result["findings"] + result["findings"]}
    assert len(to_ledger("10.0.0.5", duplicate)) == 1
    fallback = to_ledger("host", {"findings": [{"severity": "odd"}]})
    assert fallback[0]["severity"] == "LOW"
    assert fallback[0]["cwe"] == "CWE-613"


def test_sandbox_result_is_canned_and_deterministic() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["key_count"] == 4
    assert result["root_count"] == 1
    assert result["by_severity"]["CRITICAL"] == 1
    assert result["findings_count"] == len(to_ledger("10.10.10.5", result))
    assert len(to_ledger("10.10.10.5", result)) == 5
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
    assert client.post("/api/source/iam-key-hygiene", json={}).status_code == 400

    response = client.post(
        "/api/source/iam-key-hygiene",
        json={"keys": [RECENT_KEY], "as_of": AS_OF},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["findings_count"] == 5

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/iam-key-hygiene",
        json={
            "keys": [RECENT_KEY],
            "as_of": AS_OF,
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 5
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("IAM root_access_key") for row in vulns["vulns"])
    assert (
        client.post(
            "/api/source/iam-key-hygiene",
            json={"keys": [RECENT_KEY], "as_of": AS_OF, "engagement_id": "nope"},
        ).status_code
        == 404
    )


def test_router_real_analysis_validation_and_scope(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post(
        "/api/source/iam-key-hygiene",
        json={"keys": [STALE_KEY, RECENT_KEY], "as_of": AS_OF},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["key_count"] == 2
    assert body["findings_count"] == 1
    assert "AKIABOBEXAMPLE0002" not in response.text
    assert body["keys"][0]["key_id_masked"].startswith("AKIA")

    assert (
        client.post(
            "/api/source/iam-key-hygiene",
            json={"keys": [STALE_KEY]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/iam-key-hygiene",
            json={"keys": "nope", "as_of": AS_OF},
        ).status_code
        == 400
    )

    engagement = client.post(
        "/api/engagement", json={"name": "scope", "scope": ["10.0.0.0/24"]}
    ).json()
    response = client.post(
        "/api/source/iam-key-hygiene",
        json={
            "keys": [STALE_KEY],
            "as_of": AS_OF,
            "host": "10.0.0.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 1

    response = client.post(
        "/api/source/iam-key-hygiene",
        json={
            "keys": [STALE_KEY],
            "as_of": AS_OF,
            "host": "192.0.2.9",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 0
    assert response.json()["skipped_out_of_scope"] == ["192.0.2.9"]
