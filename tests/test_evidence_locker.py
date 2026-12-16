"""Backlog #82: evidence locker, custody, signed export and field kit."""

from __future__ import annotations

import hashlib
import json
import socket
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.evidence_locker import (
    GENESIS_HASH,
    KIT_REQUIRED,
    MAX_BUNDLE_BYTES,
    MAX_CUSTODY_EVENTS,
    MAX_EVIDENCE,
    MAX_KIT_ITEMS,
    analyze,
    build_bundle,
    build_custody,
    build_ledger,
    field_kit,
    register_signer,
    sandbox_result,
    to_ledger,
    verify_chain,
    verify_import_bundle,
)

EVIDENCE = [
    {
        "id": "pcap-1",
        "kind": "pcap",
        "data": {"frames": 10, "capture": "lab"},
        "collected_at": "2020-02-01",
        "custodian": "alice",
        "source": "10.0.0.5",
        "path": "pcaps/a.pcap",
        "tags": ["network", "NETWORK"],
        "sealed": True,
    },
    {
        "id": "loot-1",
        "kind": "loot",
        "sha256": "b" * 64,
        "bytes": 12,
        "collected_at": "2020-02-02",
    },
    {
        "id": "log-1",
        "kind": "weird-kind",
        "data": {"lines": 2},
        "sha256": "a" * 64,
        "collected_at": "2020-02-03",
        "description": "declared digest does not match the payload",
    },
]

CUSTODY = [
    {
        "evidence_id": "pcap-1",
        "ts": "2020-02-01",
        "action": "collected",
        "actor": "alice",
        "to_custodian": "alice",
        "location": "lab",
    },
    {
        "evidence_id": "pcap-1",
        "ts": "2020-02-04",
        "action": "transferred",
        "actor": "alice",
        "from_custodian": "alice",
        "to_custodian": "bob",
        "location": "vault",
    },
    {
        "evidence_id": "missing-1",
        "ts": "2020-02-05",
        "action": "not-a-real-action",
        "actor": "bob",
    },
]


def test_build_ledger_hashes_sorts_and_renders() -> None:
    ledger = build_ledger(EVIDENCE)
    assert ledger["count"] == 3
    assert [row["id"] for row in ledger["items"]] == ["log-1", "loot-1", "pcap-1"]
    assert ledger["entries"][0]["prev_hash"] == GENESIS_HASH
    assert ledger["entries"][1]["prev_hash"] == ledger["entries"][0]["hash"]
    assert ledger["verification"]["valid"] is True
    assert ledger["head"] == ledger["entries"][-1]["hash"]
    assert json.loads(ledger["json"]) == ledger["entries"]
    assert "# h4k evidence ledger" in ledger["markdown"]
    assert "pcap-1" in ledger["markdown"]
    assert ledger["head"] in ledger["markdown"]

    by_id = {row["id"]: row for row in ledger["items"]}
    assert by_id["pcap-1"]["tags"] == ["NETWORK", "network"]
    assert by_id["pcap-1"]["kind"] == "pcap"
    assert by_id["loot-1"]["hash_ok"] is True
    assert by_id["loot-1"]["has_payload"] is False
    assert by_id["log-1"]["kind"] == "other"
    assert by_id["log-1"]["hash_ok"] is False
    assert by_id["log-1"]["sha256"] == by_id["log-1"]["computed_sha256"]


def test_build_ledger_validation() -> None:
    with pytest.raises(ValueError, match="evidence must be a list"):
        build_ledger({})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="at most 1000 evidence"):
        build_ledger([{}] * (MAX_EVIDENCE + 1))
    with pytest.raises(ValueError, match=r"evidence\[0\] must be an object"):
        build_ledger(["nope"])
    with pytest.raises(ValueError, match="requires data or sha256"):
        build_ledger([{"id": "x", "collected_at": "2020-01-01"}])
    with pytest.raises(ValueError, match="must be 64 hex"):
        build_ledger([{"id": "x", "sha256": "short"}])
    with pytest.raises(ValueError, match="duplicate evidence id"):
        build_ledger(
            [
                {"id": "x", "data": {}, "collected_at": "2020-01-01"},
                {"id": "x", "data": {}, "collected_at": "2020-01-02"},
            ]
        )
    with pytest.raises(ValueError, match="unsafe segment"):
        build_ledger(
            [{"id": "x", "data": {}, "collected_at": "2020-01-01", "path": "../x"}]
        )
    with pytest.raises(ValueError, match="tags must be a list"):
        build_ledger(
            [{"id": "x", "data": {}, "collected_at": "2020-01-01", "tags": "x"}]
        )
    with pytest.raises(ValueError, match="non-negative integer"):
        build_ledger(
            [{"id": "x", "data": {}, "collected_at": "2020-01-01", "bytes": -1}]
        )
    with pytest.raises(ValueError, match="collected_at is required"):
        build_ledger([{"id": "x", "data": {}}])
    with pytest.raises(ValueError, match=r"invalid .* date"):
        build_ledger([{"id": "x", "data": {}, "collected_at": "bad"}])

    big = {
        "id": "x",
        "data": "x" * (MAX_BUNDLE_BYTES + 10),
        "collected_at": "2020-01-01",
    }
    with pytest.raises(ValueError, match="payloads exceed"):
        build_ledger([big])


def test_custody_chain_missing_refs_and_validation() -> None:
    custody = build_custody(CUSTODY, {"pcap-1"})
    assert custody["count"] == 3
    assert custody["verification"]["valid"] is True
    assert custody["referenced_missing"] == ["missing-1"]
    assert custody["by_action"]["other"] == 1
    assert "# h4k chain of custody" in custody["markdown"]
    assert json.loads(custody["json"]) == custody["entries"]
    assert custody["entries"][0]["prev_hash"] == GENESIS_HASH

    with pytest.raises(ValueError, match="custody must be a list"):
        build_custody({})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="at most 5000 custody"):
        build_custody([{}] * (MAX_CUSTODY_EVENTS + 1))
    with pytest.raises(ValueError, match=r"custody\[0\] must be an object"):
        build_custody(["x"])
    with pytest.raises(ValueError, match="evidence_id is required"):
        build_custody([{"ts": "2020-01-01"}])
    with pytest.raises(ValueError, match="ts is required"):
        build_custody([{"evidence_id": "x"}])


def test_verify_chain_detects_edits_and_reordering() -> None:
    ledger = build_ledger(EVIDENCE)
    tampered = json.loads(ledger["json"])
    tampered[0]["sha256"] = "c" * 64
    verdict = verify_chain(tampered)
    assert verdict["valid"] is False
    assert verdict["first_bad"] == 0
    assert verify_chain(list(reversed(ledger["entries"])))["first_bad"] == 0
    assert verify_chain([{"seq": 1}])["valid"] is False
    assert verify_chain([])["head"] == GENESIS_HASH
    with pytest.raises(ValueError, match="entries must be a list"):
        verify_chain({})  # type: ignore[arg-type]


def test_export_signer_bundle_and_import_verification() -> None:
    result = analyze(
        evidence=EVIDENCE,
        custody=CUSTODY,
        kit=["write-blocker"],
        as_of="2020-03-01",
        signer_name="alice",
        engagement_id="eng-1",
    )
    assert result["sandbox"] is False
    assert result["ledger"]["verification"]["valid"] is True
    assert result["custody"]["verification"]["valid"] is True
    assert result["summary"]["hash_mismatches"] == 1
    assert result["summary"]["custody_missing_refs"] == 1
    assert result["summary"]["kit_missing"] == len(KIT_REQUIRED) - 1

    export = result["export"]
    assert export["verified"] is True
    assert len(export["manifest"]["items"]) == 3
    assert export["manifest"]["ledger_head"] == result["ledger"]["head"]
    assert export["attestation"]["signer"] == "alice"
    assert export["attestation"]["cryptographic"] is False
    assert len(export["attestation"]["digest"]) == 64
    assert "# h4k evidence manifest" in export["markdown"]
    assert "not a cryptographic signature" in export["markdown"]

    bundle = result["bundle"]
    assert bundle["format"] == "h4k-evidence-bundle"
    assert set(bundle["payloads"]) == {"pcap-1", "log-1"}
    assert len(bundle["bundle_sha256"]) == 64
    imported = verify_import_bundle(bundle)
    assert imported["valid"] is True
    assert imported["checked"] == 3
    assert imported["ledger"]["valid"] is True
    assert imported["custody"]["valid"] is True
    assert imported["attestation_ok"] is True
    assert imported["bundle_sha256_ok"] is True

    tampered_payload = json.loads(json.dumps(bundle))
    tampered_payload["payloads"]["pcap-1"] = {"frames": 11}
    bad = verify_import_bundle(tampered_payload)
    assert bad["valid"] is False
    assert bad["mismatched"] == ["pcap-1"]

    tampered_ledger = json.loads(json.dumps(bundle))
    tampered_ledger["ledger"][0]["sha256"] = "d" * 64
    assert verify_import_bundle(tampered_ledger)["valid"] is False

    tampered_digest = json.loads(json.dumps(bundle))
    tampered_digest["bundle_sha256"] = "e" * 64
    assert verify_import_bundle(tampered_digest)["bundle_sha256_ok"] is False

    tampered_attestation = json.loads(json.dumps(bundle))
    tampered_attestation["attestation"]["digest"] = "f" * 64
    assert verify_import_bundle(tampered_attestation)["attestation_ok"] is False

    missing_payload = json.loads(json.dumps(bundle))
    del missing_payload["payloads"]["pcap-1"]
    missing = verify_import_bundle(missing_payload)
    assert missing["missing_payloads"] == ["pcap-1"]
    assert missing["valid"] is False

    no_payloads = analyze(
        evidence=EVIDENCE,
        custody=CUSTODY,
        as_of="2020-03-01",
        include_payloads=False,
    )
    assert no_payloads["bundle"]["payloads"] == {}
    assert verify_import_bundle(no_payloads["bundle"])["valid"] is False

    with pytest.raises(ValueError, match="bundle must be an object"):
        verify_import_bundle("nope")
    with pytest.raises(ValueError, match="unsupported evidence bundle"):
        verify_import_bundle({"format": "other", "version": 1})
    with pytest.raises(ValueError, match="ledger missing"):
        verify_import_bundle(
            {
                "format": "h4k-evidence-bundle",
                "version": 1,
                "custody": [],
                "items": [],
                "payloads": {},
            }
        )
    with pytest.raises(ValueError, match="custody missing"):
        verify_import_bundle(
            {
                "format": "h4k-evidence-bundle",
                "version": 1,
                "ledger": [],
                "items": [],
                "payloads": {},
            }
        )
    with pytest.raises(ValueError, match="items/payloads missing"):
        verify_import_bundle(
            {
                "format": "h4k-evidence-bundle",
                "version": 1,
                "ledger": [],
                "custody": [],
            }
        )


def test_import_only_and_bundle_tamper_helpers() -> None:
    result = analyze(evidence=EVIDENCE, custody=CUSTODY, as_of="2020-03-01")
    imported = analyze(import_bundle=result["bundle"])
    assert imported["imported"]["valid"] is True
    assert imported["bundle"] is None
    assert imported["export"] == {}

    bundle = result["bundle"]
    items = [{"id": "pcap-1", "sha256": "0" * 64}]
    forged = build_bundle(
        result["ledger"],
        result["custody"],
        result["export"],
        "2020-03-01",
        "eng-1",
        result["bundle"]["payloads"],
    )
    forged["items"] = items
    verdict = verify_import_bundle(forged)
    assert verdict["valid"] is False
    assert "pcap-1" in verdict["mismatched"]

    unknown_signer = json.loads(json.dumps(bundle))
    unknown_signer["attestation"]["name"] = "unknown"
    assert verify_import_bundle(unknown_signer)["attestation_ok"] is False


def test_register_signer_and_custom_signer_path() -> None:
    class CustomSigner:
        name = "test-signer"

        def sign(self, manifest: dict[str, Any], signer: str) -> dict[str, Any]:
            digest = hashlib.sha256(
                json.dumps(manifest, sort_keys=True).encode()
            ).hexdigest()
            return {
                "name": self.name,
                "algorithm": "sha256",
                "signer": signer,
                "digest": digest,
                "signature": digest,
            }

        def verify(self, manifest: dict[str, Any], attestation: dict[str, Any]) -> bool:
            return self.sign(manifest, attestation.get("signer", "")) == attestation

    class NamelessSigner:
        name = ""

    with pytest.raises(ValueError, match="non-empty name"):
        register_signer(NamelessSigner())
    register_signer(CustomSigner())
    result = analyze(
        evidence=EVIDENCE,
        as_of="2020-03-01",
        signer="test-signer",
        signer_name="bob",
    )
    assert result["summary"]["attestation_valid"] is True
    assert verify_import_bundle(result["bundle"])["valid"] is True


def test_analyze_defaults_validation_and_kit_only() -> None:
    with pytest.raises(ValueError, match="evidence, custody, import_bundle or kit"):
        analyze()
    only_kit = analyze(kit=["write-blocker"])
    assert only_kit["bundle"] is None
    assert only_kit["export"] == {}
    assert only_kit["field_kit"]["ready"] is False

    result = analyze(evidence=EVIDENCE, as_of="2020-03-01")
    assert result["as_of"] == "2020-03-01"
    assert analyze(evidence=EVIDENCE)["as_of"] == "2020-02-03"

    with pytest.raises(ValueError, match="collected_at is after as_of"):
        analyze(evidence=EVIDENCE, as_of="2020-02-01")
    with pytest.raises(ValueError, match="unsupported signer"):
        analyze(evidence=EVIDENCE, as_of="2020-03-01", signer="missing")
    with pytest.raises(ValueError, match="evidence must be a list"):
        analyze(evidence={})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="custody must be a list"):
        analyze(custody={})  # type: ignore[arg-type]


def test_field_kit_compare_and_validation() -> None:
    empty = field_kit()
    assert empty["ready"] is False
    assert len(empty["missing"]) == len(KIT_REQUIRED)
    assert empty["steps"]
    partial = field_kit(["write-blocker", {"id": "HASH-UTILITY"}, "custom"])
    assert partial["available"] == ["custom", "hash-utility", "write-blocker"]
    assert partial["extra"] == ["custom"]
    assert [item["id"] for item in partial["missing"]] == [
        "evidence-labels",
        "camera",
        "custody-forms",
        "faraday-bag",
    ]
    with pytest.raises(ValueError, match="kit must be a list"):
        field_kit({})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=r"kit\[0\] must be a string or object"):
        field_kit([1])
    with pytest.raises(ValueError, match="at most 200 kit"):
        field_kit(["x"] * (MAX_KIT_ITEMS + 1))


def test_sandbox_result_and_to_ledger() -> None:
    sandbox = sandbox_result()
    assert sandbox["sandbox"] is True
    assert sandbox["summary"]["evidence_items"] == 2
    assert sandbox["summary"]["ledger_valid"] is True
    assert sandbox["summary"]["import_valid"] is None
    assert len(sandbox["field_kit"]["missing"]) == 2

    result = analyze(evidence=EVIDENCE, custody=CUSTODY, kit=[])
    rows = to_ledger("10.0.0.5", result)
    references = {row["reference"] for row in rows}
    assert "EVIDENCE-HASH" in references
    assert "CUSTODY-REF" in references
    assert "FIELD-KIT" in references
    assert all(row["host"] == "10.0.0.5" for row in rows)

    result["ledger"]["verification"]["valid"] = False
    result["custody"]["verification"]["valid"] = False
    result["imported"] = {"valid": False, "missing_payloads": ["x"], "mismatched": []}
    references = {row["reference"] for row in to_ledger("h", result)}
    assert "EVIDENCE" in references
    assert "CUSTODY" in references
    assert "EVIDENCE-BUNDLE" in references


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


def test_analyze_never_opens_a_socket(monkeypatch: Any) -> None:
    def no_socket(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("network access is not allowed")

    monkeypatch.setattr(socket, "socket", no_socket)
    result = analyze(evidence=EVIDENCE, custody=CUSTODY, as_of="2020-03-01", kit=[])
    assert result["ledger"]["verification"]["valid"] is True
    assert result["bundle"]["format"] == "h4k-evidence-bundle"


def test_router_sandbox_validation_and_ledger(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=True)
    response = client.post(
        "/api/source/evidence-locker",
        json={"evidence": EVIDENCE, "custody": CUSTODY, "kit": ["write-blocker"]},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["ledger"]["count"] == 2
    assert client.post("/api/source/evidence-locker", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/evidence-locker",
            json={"evidence": EVIDENCE, "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/evidence-locker",
        json={
            "evidence": EVIDENCE,
            "host": "10.10.10.77",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 1
    assert "field-kit" in str(
        client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    )

    out_of_scope = client.post(
        "/api/source/evidence-locker",
        json={
            "evidence": EVIDENCE,
            "host": "203.0.113.9",
            "engagement_id": engagement["id"],
        },
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_router_real_analysis_import_and_validation(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post(
        "/api/source/evidence-locker",
        json={
            "evidence": EVIDENCE,
            "custody": CUSTODY,
            "kit": ["write-blocker"],
            "as_of": "2020-03-01",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["ledger"]["verification"]["valid"] is True
    assert body["export"]["verified"] is True
    bundle = body["bundle"]

    imported = client.post(
        "/api/source/evidence-locker", json={"import_bundle": bundle}
    )
    assert imported.status_code == 200
    assert imported.json()["imported"]["valid"] is True
    assert imported.json()["imported"]["checked"] == 3

    assert (
        client.post(
            "/api/source/evidence-locker",
            json={"import_bundle": {"format": "other", "version": 1}},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/evidence-locker",
            json={"evidence": [{"id": "x", "collected_at": "bad"}]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/evidence-locker",
            json={"evidence": EVIDENCE, "as_of": "2020-02-01"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/evidence-locker",
            json={"evidence": EVIDENCE, "signer": "missing"},
        ).status_code
        == 400
    )


def test_ui_exposes_the_evidence_locker_card() -> None:
    from pathlib import Path

    web = Path(__file__).resolve().parents[1] / "h4k" / "web"
    html = (web / "index.html").read_text(encoding="utf-8")
    js = (web / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-evidence-locker"' in html
    assert 'data-testid="btn-evidence-locker"' in html
    for ident in (
        "evidence-locker-host",
        "evidence-locker-as-of",
        "evidence-locker-kit",
        "evidence-locker-evidence",
        "evidence-locker-custody",
        "evidence-locker-bundle",
        "evidence-locker-status",
        "evidence-locker-body",
    ):
        assert f'id="{ident}"' in html
        assert f'data-testid="{ident}"' in html
    assert "nothing is written" in html.lower()
    assert "$('btn-evidence-locker').addEventListener('click', runEvidenceLocker)" in js
    assert "'/api/source/evidence-locker'" in js
    assert 'data-testid="evidence-locker-result"' in js
    assert 'data-cmd="evidencelocker"' in html
    # Readout only renders counts and integrity flags — never the raw evidence
    # payloads, ledger item rows or custody event values.
    render_js = js.split("function renderEvidenceLocker")[1].split(
        "async function runEvidenceLocker"
    )[0]
    assert "payload" not in render_js
    assert "res.ledger.items" not in render_js
    assert "res.custody.events" not in render_js
    assert "custody.missing" not in render_js
