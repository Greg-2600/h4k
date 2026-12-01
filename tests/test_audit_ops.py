"""Backlog #81: audit log, backup/restore and retention/GC."""

from __future__ import annotations

import json
import socket
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.audit_ops import (
    DEFAULT_AS_OF,
    GENESIS_HASH,
    LIMITATIONS,
    MAX_ARTIFACTS,
    MAX_BUNDLE_BYTES,
    MAX_EVENTS,
    MAX_RECORDS,
    analyze,
    build_audit,
    build_backup,
    plan_retention,
    register_codec,
    restore_backup,
    sandbox_result,
    to_ledger,
    verify_audit,
)

EVENTS = [
    {
        "ts": "2020-02-01",
        "actor": "operator",
        "action": "scan.start",
        "target": "10.0.0.5",
        "outcome": "info",
    },
    {
        "ts": "2020-02-02",
        "actor": "operator",
        "action": "credential.verify",
        "target": "10.0.0.9",
        "outcome": "success",
        "detail": "login ok",
    },
    {
        "ts": "2020-02-03",
        "action": "scope.deny",
        "target": "203.0.113.9",
        "outcome": "denied",
    },
]

RECORDS = [
    {"name": "engagement.json", "data": {"id": "eng-1", "assets": 2}},
    {"name": "evidence/findings.json", "data": [{"name": "demo", "severity": "LOW"}]},
    {"name": "notes.txt", "message": "keep this"},
]

ARTIFACTS = [
    {
        "id": "pcap-old",
        "engagement_id": "eng-1",
        "kind": "pcap",
        "bytes": 100,
        "created_at": "2020-01-01",
    },
    {
        "id": "corpus-new",
        "engagement_id": "eng-1",
        "kind": "corpus",
        "bytes": 50,
        "created_at": "2020-02-20",
    },
    {
        "id": "fuzz-new",
        "engagement_id": "eng-1",
        "kind": "fuzz",
        "bytes": 80,
        "created_at": "2020-02-25",
    },
    {
        "id": "pcap-pinned",
        "engagement_id": "eng-1",
        "kind": "pcap",
        "bytes": 10,
        "created_at": "2020-01-01",
        "pinned": True,
    },
]


def test_audit_hash_chain_and_export() -> None:
    audit = build_audit(EVENTS)
    assert audit["count"] == 3
    assert audit["verification"] == {
        "valid": True,
        "checked": 3,
        "first_bad": None,
        "head": audit["head"],
    }
    assert audit["entries"][0]["prev_hash"] == GENESIS_HASH
    assert audit["entries"][1]["prev_hash"] == audit["entries"][0]["hash"]
    assert audit["entries"][2]["actor"] == "operator"
    assert audit["entries"][2]["outcome"] == "denied"
    assert audit["entries"][0]["ts"] == "2020-02-01"
    assert json.loads(audit["json"]) == audit["entries"]
    assert "# h4k audit log" in audit["markdown"]
    assert audit["head"] in audit["markdown"]
    assert "scope.deny" in audit["markdown"]
    json.dumps(audit)


def test_audit_tamper_detection_and_validation() -> None:
    audit = build_audit(EVENTS)
    tampered = json.loads(audit["json"])
    tampered[1]["action"] = "credential.erase"
    verdict = verify_audit(tampered)
    assert verdict["valid"] is False
    assert verdict["first_bad"] == 1
    assert verdict["checked"] == 1

    reordered = list(reversed(audit["entries"]))
    assert verify_audit(reordered)["first_bad"] == 0
    assert verify_audit([{"seq": 1}])["valid"] is False
    assert verify_audit([])["head"] == GENESIS_HASH

    with pytest.raises(ValueError, match="events must be a list"):
        build_audit({})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="at most 2000 events"):
        build_audit([{"action": "x", "ts": "2020-01-01"}] * (MAX_EVENTS + 1))
    with pytest.raises(ValueError, match=r"events\[0\] must be an object"):
        build_audit(["nope"])
    with pytest.raises(ValueError, match=r"events\[0\]\.action is required"):
        build_audit([{"ts": "2020-01-01"}])
    with pytest.raises(ValueError, match=r"events\[0\]\.ts is required"):
        build_audit([{"action": "scan.start"}])
    with pytest.raises(ValueError, match=r"invalid .*ts date"):
        build_audit([{"action": "x", "ts": "bad"}])

    unknown = build_audit([{"action": "x", "ts": "2020-01-01", "outcome": "weird"}])
    assert unknown["entries"][0]["outcome"] == "other"


def test_backup_restore_roundtrip_and_tamper() -> None:
    backup = build_backup(RECORDS, engagement_id="eng-1", created_at="2020-03-01")
    assert backup["records"] == 3
    assert backup["encrypted"] is False
    assert backup["cipher"] == "none"
    assert [row["name"] for row in backup["manifest"]] == [
        "engagement.json",
        "evidence/findings.json",
        "notes.txt",
    ]
    assert backup["verification"]["valid"] is True
    assert backup["bundle"]["created_at"] == "2020-03-01"
    assert backup["bundle"]["engagement_id"] == "eng-1"

    restored = restore_backup(backup["bundle"])
    assert restored["valid"] is True
    assert restored["checked"] == 3
    assert len(restored["records"]) == 3
    assert restored["records"][0]["payload"] == {"assets": 2, "id": "eng-1"}

    tampered = json.loads(json.dumps(backup["bundle"]))
    tampered["payloads"]["notes.txt"] = {"message": "changed"}
    bad = restore_backup(tampered)
    assert bad["valid"] is False
    assert bad["mismatched"] == ["notes.txt"]

    missing = json.loads(json.dumps(backup["bundle"]))
    del missing["payloads"]["engagement.json"]
    gone = restore_backup(missing)
    assert gone["valid"] is False
    assert gone["missing"] == ["engagement.json"]

    manifest_tampered = json.loads(json.dumps(backup["bundle"]))
    manifest_tampered["bundle_sha256"] = "0" * 64
    assert restore_backup(manifest_tampered)["bundle_sha256_ok"] is False


def test_backup_validation_and_codec_plugin() -> None:
    with pytest.raises(ValueError, match="records must be a list"):
        build_backup({})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="at most 2000 records"):
        build_backup([{"name": f"r{i}", "data": i} for i in range(MAX_RECORDS + 1)])
    with pytest.raises(ValueError, match=r"records\[0\] must be an object"):
        build_backup(["nope"])
    with pytest.raises(ValueError, match=r"records\[0\]\.name is required"):
        build_backup([{"data": "x"}])
    with pytest.raises(ValueError, match="unsafe path segment"):
        build_backup([{"name": "../escape", "data": "x"}])
    with pytest.raises(ValueError, match="duplicate record name"):
        build_backup(
            [
                {"name": "same", "data": 1},
                {"name": "same", "data": 2},
            ]
        )
    with pytest.raises(ValueError, match="backup exceeds"):
        build_backup([{"name": "big", "data": "x" * MAX_BUNDLE_BYTES}])
    with pytest.raises(ValueError, match="unsupported bundle cipher"):
        build_backup(RECORDS, cipher="rot13")
    with pytest.raises(ValueError, match="bundle must be an object"):
        restore_backup([])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unsupported backup bundle"):
        restore_backup({"format": "other", "version": 1})
    with pytest.raises(ValueError, match="manifest/payloads missing"):
        restore_backup({"format": "h4k-backup", "version": 1})
    with pytest.raises(ValueError, match="non-empty name"):
        register_codec(type("C", (), {"name": "none"})())
    with pytest.raises(ValueError, match="must have a non-empty name"):
        register_codec(type("C", (), {"name": ""})())


def test_backup_custom_codec_roundtrip() -> None:
    class PrefixCodec:
        name = "prefix"

        def encode(self, bundle: dict[str, Any]) -> dict[str, Any]:
            return {**bundle, "cipher": self.name, "prefixed": True}

        def decode(self, bundle: dict[str, Any]) -> dict[str, Any]:
            return {key: value for key, value in bundle.items() if key != "prefixed"}

    register_codec(PrefixCodec())
    backup = build_backup(RECORDS, cipher="prefix", created_at="2020-03-01")
    assert backup["cipher"] == "prefix"
    assert backup["bundle"]["prefixed"] is True
    assert backup["verification"]["valid"] is True
    assert restore_backup(backup["bundle"])["valid"] is True


def test_retention_expiry_keep_pinned_and_summary() -> None:
    plan = plan_retention(ARTIFACTS, as_of="2020-03-01", retain_days=30)
    by_id = {row["id"]: row for row in plan["items"]}
    assert by_id["pcap-old"]["pruned"] is True
    assert by_id["pcap-old"]["action"].startswith("prune (expired")
    assert by_id["pcap-pinned"]["pruned"] is False
    assert by_id["pcap-pinned"]["action"] == "keep (pinned)"
    assert by_id["corpus-new"]["pruned"] is False
    assert plan["summary"] == {
        "artifacts": 4,
        "kept": 3,
        "pruned": 1,
        "kept_bytes": 140,
        "freed_bytes": 100,
        "by_kind": {
            "pcap": {"kept": 1, "pruned": 1, "kept_bytes": 10, "freed_bytes": 100},
            "corpus": {"kept": 1, "pruned": 0, "kept_bytes": 50, "freed_bytes": 0},
            "fuzz": {"kept": 1, "pruned": 0, "kept_bytes": 80, "freed_bytes": 0},
        },
    }
    assert plan["as_of"] == "2020-03-01"
    assert plan["policy"]["retain_days"] == 30
    assert plan_retention(ARTIFACTS)["as_of"] == "2020-02-25"
    json.dumps(plan)


def test_retention_quotas_caps_and_validation() -> None:
    rows = [
        {
            "id": "a",
            "engagement_id": "e1",
            "kind": "corpus",
            "bytes": 60,
            "created_at": "2020-02-01",
        },
        {
            "id": "b",
            "engagement_id": "e1",
            "kind": "corpus",
            "bytes": 60,
            "created_at": "2020-02-02",
        },
        {
            "id": "c",
            "engagement_id": "e1",
            "kind": "corpus",
            "bytes": 60,
            "created_at": "2020-02-03",
        },
    ]
    quota = plan_retention(rows, as_of="2020-02-10", kind_quotas={"corpus": 120})
    by_id = {row["id"]: row for row in quota["items"]}
    assert by_id["a"]["pruned"] is True
    assert by_id["b"]["pruned"] is False
    assert by_id["c"]["pruned"] is False
    assert sum(row["bytes"] for row in quota["items"] if not row["pruned"]) == 120

    capped = plan_retention(
        [
            *rows[:1],
            {
                "id": "d",
                "engagement_id": "e1",
                "kind": "corpus",
                "bytes": 60,
                "created_at": "2020-02-04",
            },
            {
                "id": "e",
                "engagement_id": "e1",
                "kind": "corpus",
                "bytes": 60,
                "created_at": "2020-02-05",
            },
        ],
        as_of="2020-02-10",
        per_engagement_cap_bytes=100,
    )
    assert [row["id"] for row in capped["items"] if row["pruned"]] == ["a", "d"]
    assert capped["summary"]["kept_bytes"] == 60

    pinned = plan_retention(
        [
            {
                "id": "pin",
                "engagement_id": "e1",
                "kind": "fuzz",
                "bytes": 200,
                "created_at": "2020-02-01",
                "pinned": True,
            },
            {
                "id": "b",
                "engagement_id": "e1",
                "kind": "fuzz",
                "bytes": 60,
                "created_at": "2020-02-02",
            },
            {
                "id": "c",
                "engagement_id": "e1",
                "kind": "fuzz",
                "bytes": 60,
                "created_at": "2020-02-03",
            },
        ],
        as_of="2020-02-10",
        per_engagement_cap_bytes=100,
    )
    pinned_ids = {row["id"]: row for row in pinned["items"]}
    assert pinned_ids["pin"]["pruned"] is False
    assert pinned_ids["b"]["pruned"] is True
    assert pinned_ids["c"]["pruned"] is True

    limited = plan_retention(rows, as_of="2020-02-10", max_artifacts=2)
    assert limited["summary"]["pruned"] == 1

    with pytest.raises(ValueError, match="artifacts must be a list"):
        plan_retention({})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="at least one artifact"):
        plan_retention([])
    with pytest.raises(ValueError, match="at most 5000 artifacts"):
        plan_retention([{}] * (MAX_ARTIFACTS + 1))
    with pytest.raises(ValueError, match="retain_days must be between"):
        plan_retention(rows, as_of="2020-02-10", retain_days=-1)
    with pytest.raises(ValueError, match="kind_quotas must be an object"):
        plan_retention(rows, as_of="2020-02-10", kind_quotas=[])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unknown artifact kind"):
        plan_retention(rows, as_of="2020-02-10", kind_quotas={"bad": 1})
    with pytest.raises(ValueError, match="non-negative integer"):
        plan_retention(rows, as_of="2020-02-10", kind_quotas={"corpus": -1})
    with pytest.raises(ValueError, match="max_artifacts must be between"):
        plan_retention(rows, as_of="2020-02-10", max_artifacts=0)
    with pytest.raises(ValueError, match=r"artifacts\[0\] must be an object"):
        plan_retention(["nope"], as_of="2020-02-10")
    with pytest.raises(ValueError, match=r"artifacts\[0\]\.created_at is after as_of"):
        plan_retention(rows, as_of="2020-01-01")
    with pytest.raises(ValueError, match="invalid as_of date"):
        plan_retention(rows, as_of="bad")
    with pytest.raises(ValueError, match="must be a non-negative integer"):
        plan_retention(
            [{"id": "x", "kind": "corpus", "bytes": -1, "created_at": "2020-02-01"}],
            as_of="2020-02-10",
        )


def test_analyze_sections_to_ledger_and_sandbox() -> None:
    result = analyze(
        events=EVENTS,
        records=RECORDS,
        artifacts=ARTIFACTS,
        as_of="2020-03-01",
        engagement_id="eng-1",
    )
    assert result["sandbox"] is False
    assert result["limitations"] == LIMITATIONS
    assert result["as_of"] == "2020-03-01"
    assert result["summary"]["audit_valid"] is True
    assert result["summary"]["backup_records"] == 3
    assert result["summary"]["artifacts_pruned"] == 1
    assert result["summary"]["freed_bytes"] == 100

    tampered = json.loads(json.dumps(result["audit"]["entries"]))
    tampered[0]["actor"] = "root"
    ledger = to_ledger(
        "10.0.0.5", {**result, "audit": {"verification": verify_audit(tampered)}}
    )
    assert ledger[0]["module"] == "audit-log"
    assert ledger[0]["severity"] == "HIGH"
    assert ledger[-1]["module"] == "retention-gc"
    assert ledger[-1]["severity"] == "LOW"
    assert to_ledger("h", {}) == []

    backup = build_backup(RECORDS, created_at="2020-03-01")
    bad_bundle = json.loads(json.dumps(backup["bundle"]))
    bad_bundle["payloads"]["notes.txt"] = {"message": "tampered"}
    restore = restore_backup(bad_bundle)
    backup_ledger = to_ledger("h", {"restore": restore})
    assert backup_ledger[0]["module"] == "backup"

    with pytest.raises(ValueError, match="required"):
        analyze()
    assert analyze(events=EVENTS)["as_of"] == DEFAULT_AS_OF.isoformat()
    assert analyze(records=RECORDS)["backup"]["records"] == 3

    canned = sandbox_result()
    assert canned == sandbox_result()
    assert canned["sandbox"] is True
    assert canned["summary"]["audit_events"] == 3
    assert canned["summary"]["artifacts_pruned"] == 1
    json.dumps(canned)


def test_analyze_never_opens_a_socket(monkeypatch: Any) -> None:
    def no_socket(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", no_socket)
    result = analyze(
        events=EVENTS, records=RECORDS, artifacts=ARTIFACTS, as_of="2020-03-01"
    )
    assert result["summary"]["artifacts_pruned"] == 1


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
    response = client.post("/api/source/audit-ops", json={"events": EVENTS})
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["audit"]["count"] == 3
    assert client.post("/api/source/audit-ops", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/audit-ops",
            json={"events": EVENTS, "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/audit-ops",
        json={
            "events": EVENTS,
            "artifacts": ARTIFACTS,
            "as_of": "2020-03-01",
            "host": "10.10.10.77",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 1
    assert "retention-gc" in str(
        client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    )

    out_of_scope = client.post(
        "/api/source/audit-ops",
        json={
            "events": EVENTS,
            "artifacts": ARTIFACTS,
            "as_of": "2020-03-01",
            "host": "203.0.113.9",
            "engagement_id": engagement["id"],
        },
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_router_real_analysis_restore_and_validation(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post(
        "/api/source/audit-ops",
        json={
            "events": EVENTS,
            "records": RECORDS,
            "artifacts": ARTIFACTS,
            "as_of": "2020-03-01",
            "retain_days": 30,
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["audit"]["verification"]["valid"] is True
    assert body["backup"]["verification"]["valid"] is True
    assert body["retention"]["summary"]["pruned"] == 1
    bundle = body["backup"]["bundle"]

    restored = client.post(
        "/api/source/audit-ops",
        json={"restore_bundle": bundle},
    )
    assert restored.status_code == 200
    assert restored.json()["restore"]["valid"] is True
    assert restored.json()["restore"]["checked"] == 3

    tampered = json.loads(json.dumps(bundle))
    tampered["payloads"]["notes.txt"] = {"message": "changed"}
    bad = client.post("/api/source/audit-ops", json={"restore_bundle": tampered})
    assert bad.status_code == 200
    assert bad.json()["restore"]["valid"] is False

    assert (
        client.post(
            "/api/source/audit-ops",
            json={"records": RECORDS, "cipher": "rot13"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/audit-ops",
            json={"events": [{"action": "x"}]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/audit-ops",
            json={"artifacts": [{"created_at": "bad"}]},
        ).status_code
        == 400
    )
