"""Backlog #33: offline SNMP community + walk hygiene audit."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.snmp_audit import (
    analyze,
    is_blank,
    normalize_observations,
    sandbox_result,
    to_ledger,
)

WEB_HTML = "h4k/web/index.html"
WEB_JS = "h4k/web/app.js"
SECRET = "s3cr3t-community-value"
WALK_VALUE = "SENTINEL-WALK-VALUE-XYZ"
USER_SECRET = "snmp-user-do-not-echo"

_MIB_ROWS = (
    ("1.3.6.1.6.3.18.1.1.1.2", "community-table", "HIGH"),
    ("1.3.6.1.6.3.15.1.2.2.1.3.1", "usm-user", "HIGH"),
    ("1.3.6.1.6.3.16.1.4.1.4", "vacm", "HIGH"),
    ("1.3.6.1.2.1.25.4.2.1.2.1", "process-table", "MEDIUM"),
    ("1.3.6.1.2.1.4.21.1.1.1", "routing-table", "MEDIUM"),
    ("1.3.6.1.2.1.4.24.4.1.1.1", "routing-table", "MEDIUM"),
    ("1.3.6.1.2.1.6.13.1.1.1", "tcp-connections", "MEDIUM"),
    ("1.3.6.1.2.1.6.20.1.4.1", "tcp-listeners", "LOW"),
    ("1.3.6.1.2.1.25.2.3.1.3.1", "storage", "LOW"),
    ("1.3.6.1.2.1.1.1.0", "sys-descr", "LOW"),
    ("1.3.6.1.2.1.1.4.0", "sys-contact", "LOW"),
    ("1.3.6.1.2.1.1.5.0", "sys-name", "LOW"),
    ("1.3.6.1.2.1.1.6.0", "sys-location", "LOW"),
    ("1.3.6.1.2.1.2.2.1.2.1", "interfaces", "LOW"),
)


def _kinds(result: dict[str, Any]) -> set[str]:
    return {finding["kind"] for finding in result["findings"]}


def _dump(result: dict[str, Any]) -> str:
    import json

    return json.dumps(result)


def test_blank_detection() -> None:
    assert is_blank(None) is True
    assert is_blank("") is True
    assert is_blank("  \n") is True
    assert is_blank([]) is True
    assert is_blank({}) is True
    assert is_blank(0) is False
    assert is_blank("version=2c") is False


def test_factory_writable_community_and_walk_values_are_dropped() -> None:
    text = (
        "version=2c access=read-write community=public\n"
        f"1.3.6.1.2.1.1.1.0 = STRING: {WALK_VALUE}\n"
        "1.3.6.1.2.1.25.4.2.1.2.1\n"
        "1.3.6.1.2.1.1.3.0 = Timeticks: 12\n"
    )
    result = analyze(text)
    dumped = _dump(result)
    assert WALK_VALUE not in dumped
    assert result["values_ignored"] == 2
    assert result["unclassified_oids"] == 1
    assert result["hardened"] is False
    assert result["read_only"] is True
    assert "default-community" in _kinds(result)
    assert "writable-community" in _kinds(result)
    assert "cleartext-snmp" in _kinds(result)
    assert "sensitive-mib:sys-descr" in _kinds(result)
    assert "sensitive-mib:process-table" in _kinds(result)
    factory = next(f for f in result["findings"] if f["kind"] == "default-community")
    assert factory["severity"] == "CRITICAL"
    assert "public" in factory["detail"]
    assert result["summaries"][0]["factory_community"] == "public"
    assert result["summaries"][0]["community_class"] == "factory"
    assert result["score"] < 100
    assert result["recommendations"]
    assert result["limitations"]


def test_custom_community_is_not_echoed() -> None:
    result = analyze(
        {
            "version": "1",
            "access": "ro",
            "community": SECRET,
            "user": USER_SECRET,
            "varbinds": [{"oid": "1.3.6.1.2.1.1.5.0", "value": WALK_VALUE}],
        }
    )
    dumped = _dump(result)
    assert SECRET not in dumped
    assert USER_SECRET not in dumped
    assert WALK_VALUE not in dumped
    assert result["values_ignored"] == 1
    assert result["summaries"][0]["community_class"] == "custom"
    assert "factory_community" not in result["summaries"][0]
    assert result["summaries"][0]["user_present"] is True
    assert "custom-community" in _kinds(result)
    assert "cleartext-snmp" in _kinds(result)
    assert "default-community" not in _kinds(result)
    assert "writable-community" not in _kinds(result)
    ledger = to_ledger("10.1.1.1", result)
    assert SECRET not in _dump({"rows": ledger})
    assert all(row["module"] == "snmp-audit" for row in ledger)


def test_snmpv3_levels() -> None:
    open_auth = analyze({"version": "3", "level": "noAuthNoPriv", "user": USER_SECRET})
    assert "snmpv3-no-auth" in _kinds(open_auth)
    assert USER_SECRET not in _dump(open_auth)
    assert open_auth["findings"][0]["severity"] == "HIGH"

    no_priv = analyze({"version": "SNMPv3", "level": "authNoPriv", "access": "ro"})
    assert _kinds(no_priv) == {"snmpv3-no-priv"}
    assert no_priv["findings"][0]["severity"] == "LOW"

    hardened = analyze({"version": "v3", "level": "authPriv", "access": "read-only"})
    assert hardened["hardened"] is True
    assert hardened["score"] == 100
    assert hardened["finding_count"] == 0
    assert hardened["by_severity"]["CRITICAL"] == 0


def test_every_mib_class_and_writable_oid() -> None:
    rows = [
        {"oid": oid, "writable": oid.startswith("1.3.6.1.6.3.15")}
        for oid, _, _ in _MIB_ROWS
    ]
    result = analyze({"version": "3", "level": "authPriv", "varbinds": rows})
    for _oid, kind, severity in _MIB_ROWS:
        finding = next(
            item
            for item in result["findings"]
            if item["kind"] == f"sensitive-mib:{kind}"
        )
        assert finding["severity"] == severity
    writable = next(
        item for item in result["findings"] if item["kind"] == "writable-oid"
    )
    assert writable["severity"] == "CRITICAL"
    assert "1.3.6.1.6.3.15.1.2.2.1.3.1" in writable["detail"]


def test_writable_unclassified_oid_is_high_not_critical() -> None:
    result = analyze(
        {
            "version": "2c",
            "access": "read-only",
            "community": "Public",
            "varbinds": [{"oid": "1.3.6.1.2.1.1.3.0", "writable": True}],
        }
    )
    assert result["summaries"][0]["factory_community"] == "public"
    writable = next(
        item for item in result["findings"] if item["kind"] == "writable-oid"
    )
    assert writable["severity"] == "HIGH"
    factory = next(
        item for item in result["findings"] if item["kind"] == "default-community"
    )
    assert factory["severity"] == "HIGH"


def test_text_blocks_aliases_and_named_oids() -> None:
    text = (
        "# lab notes\n"
        "ver=v2c access=Read Write comm=private user=ops\n"
        "IF-MIB::ifDescr.1 = STRING: eth0\n"
        "not a row\n"
        "---\n"
        "version=3 level=none\n"
        ".1.3.6.1.2.1.1.1.0 writable\n"
    )
    result = analyze(text)
    assert result["observations"] == 2
    assert "default-community" in _kinds(result)
    assert "snmpv3-no-auth" in _kinds(result)
    assert "writable-oid" in _kinds(result)
    assert any("named OID" in note for note in result["issues"])
    assert any("unrecognized line" in note for note in result["issues"])
    assert "eth0" not in _dump(result)
    assert "ops" not in _dump(result)


def test_json_string_walk_dict_and_duplicates() -> None:
    import json

    payload = {
        "observations": [
            {
                "version": "2c",
                "community": "monitor",
                "access": "rw",
                "walk": {
                    "1.3.6.1.2.1.1.1.0": WALK_VALUE,
                    ".1.3.6.1.2.1.1.1.0": "again",
                },
            }
        ]
    }
    result = analyze(json.dumps(payload))
    assert result["observations"] == 1
    assert result["varbinds"] == 1
    assert result["values_ignored"] == 1
    assert WALK_VALUE not in _dump(result)
    assert "sensitive-mib:sys-descr" in _kinds(result)
    assert result["summaries"][0]["access"] == "read-write"


def test_score_floors_at_zero() -> None:
    observations = [
        {
            "version": "2c",
            "community": "private",
            "access": "read-write",
            "varbinds": [
                {"oid": "1.3.6.1.6.3.16.1.1.1", "writable": True},
                {"oid": "1.3.6.1.2.1.25.4.2.1.2.1"},
            ],
        }
        for _ in range(4)
    ]
    result = analyze(observations)
    assert result["score"] == 0
    assert result["finding_count"] > 4
    ledger = to_ledger("", result)
    assert ledger[0]["host"] == "127.0.0.1"
    assert len(ledger) == len({row["name"] for row in ledger})


def test_issues_and_parser_edges() -> None:
    notes = "\n".join(f"garbage-{index}" for index in range(40))
    text = "version=2c community=cisco access=ro\n" + notes
    result = analyze(text)
    assert result["issues"][-1] == "further notes omitted"
    assert len(result["issues"]) == 31

    skipped = analyze(
        {
            "version": "nope",
            "access": "sideways",
            "level": "weird",
            "community": 5,
            "oids": ["1.2.3", {"oid": "not-an-oid"}, 7, "1.3.6.1.2.1.1.4.0"],
        }
    )
    joined = " ".join(skipped["issues"])
    assert "version not recognized" in joined
    assert "access not recognized" in joined
    assert "level not recognized" in joined
    assert "community must be a string" in joined
    assert "unrecognized OID" in joined
    assert "sensitive-mib:sys-contact" in _kinds(skipped)

    missing = analyze({"community": "default", "varbinds": []})
    assert any("version missing" in note for note in missing["issues"])
    assert any("access not supplied" in note for note in missing["issues"])

    v3 = analyze({"version": "3", "community": "snmp"})
    assert any("snmpv3 level missing" in note for note in v3["issues"])
    assert "default-community" in _kinds(v3)


def test_normalize_rejects_bad_input() -> None:
    with pytest.raises(ValueError, match="required"):
        normalize_observations("   ")
    with pytest.raises(ValueError, match="required"):
        normalize_observations("# only a comment")
    with pytest.raises(ValueError, match="size cap"):
        normalize_observations("x" * 200_001)
    with pytest.raises(ValueError, match="JSON is invalid"):
        normalize_observations("{nope")
    with pytest.raises(ValueError, match="list or object"):
        normalize_observations(3)
    with pytest.raises(ValueError, match="list or object"):
        normalize_observations('{"observations": 1}')
    with pytest.raises(ValueError, match="must be an object"):
        normalize_observations(["version=2c"])
    with pytest.raises(ValueError, match="too many observations"):
        normalize_observations([{"version": "3", "level": "authPriv"}] * 51)
    with pytest.raises(ValueError, match="too many varbinds"):
        normalize_observations(
            [{"oids": [f"1.3.6.1.2.1.1.1.{index}" for index in range(2001)]}]
        )
    with pytest.raises(ValueError, match="varbinds must be a list"):
        normalize_observations({"version": "2c", "varbinds": "1.3.6.1.2.1.1.1.0"})
    with pytest.raises(ValueError, match="required"):
        normalize_observations({"observations": []})
    with pytest.raises(ValueError, match="required"):
        normalize_observations("null")

    wrapped = normalize_observations(
        {"observations": "version=2c access=ro community=read\n1.3.6.1.2.1.2.2.1.2.1"}
    )
    assert wrapped[0]["factory_community"] == "read"
    assert wrapped[0]["varbinds"][0]["oid"] == "1.3.6.1.2.1.2.2.1.2.1"


def test_extra_writable_oids_are_counted() -> None:
    rows = [
        {"oid": f"1.3.6.1.2.1.1.3.{index}", "access": "write"} for index in range(7)
    ]
    result = analyze({"version": "3", "level": "authPriv", "varbinds": rows})
    writable = next(
        item for item in result["findings"] if item["kind"] == "writable-oid"
    )
    assert "(+2 more)" in writable["detail"]
    assert result["unclassified_oids"] == 7


def test_notify_access_and_empty_community() -> None:
    result = analyze({"version": "2c", "access": "notify", "community": "   "})
    assert result["summaries"][0]["access"] == "notify"
    assert result["summaries"][0]["community_class"] == "absent"
    assert result["hardened"] is True


def test_to_ledger_falls_back() -> None:
    rows = to_ledger("  ", {"findings": [{"severity": "nope", "detail": "x" * 500}]})
    assert rows[0]["name"] == "snmp-audit: finding"
    assert rows[0]["severity"] == "LOW"
    assert rows[0]["host"] == "127.0.0.1"
    assert rows[0]["cwe"] == "CWE-200"
    assert len(rows[0]["detail"]) == 400
    assert to_ledger("10.0.0.1", {}) == []
    again = to_ledger(
        "10.0.0.1",
        {"findings": [{"kind": "cleartext-snmp", "severity": "MEDIUM"}] * 2},
    )
    assert len(again) == 1
    assert again[0]["cwe"] == "CWE-319"


def test_sandbox_result_is_canned() -> None:
    result = sandbox_result()
    assert result["sandbox"] is True
    assert result["hardened"] is False
    assert "default-community" in _kinds(result)
    assert "writable-community" in _kinds(result)
    assert "sensitive-mib:process-table" in _kinds(result)


def test_ui_card_and_palette_are_wired() -> None:
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    html = (root / WEB_HTML).read_text()
    app = (root / WEB_JS).read_text()
    for marker in (
        'id="btn-snmp-audit"',
        'id="snmp-host"',
        'id="snmp-obs"',
        'id="snmp-body"',
    ):
        assert marker in html
    assert 'data-cmd="snmpaudit"' in html
    assert 'data-btn="btn-snmp-audit"' in html
    assert "/api/snmp/audit" in app
    assert "$('btn-snmp-audit').addEventListener" in app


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
    assert (
        client.post("/api/snmp/audit", json={"observations": "{nope"}).status_code
        == 400
    )
    assert (
        client.post("/api/snmp/audit", json={"engagement_id": "nope"}).status_code
        == 404
    )

    response = client.post("/api/snmp/audit", json={})
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["hardened"] is False
    assert body["host"] == "127.0.0.1"
    assert body["port"] == 161
    assert body["read_only"] is True

    canned = client.post(
        "/api/snmp/audit",
        json={"host": "   ", "observations": "version=3 level=authPriv"},
    )
    assert canned.status_code == 200
    assert canned.json()["sandbox"] is True
    assert canned.json()["hardened"] is False
    assert canned.json()["host"] == "127.0.0.1"

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/snmp/audit",
        json={"host": "10.10.10.5", "engagement_id": engagement["id"]},
    )
    assert response.status_code == 200
    assert response.json()["ingested"] >= 3
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("snmp-audit:") for row in vulns["vulns"])

    assert client.post("/api/snmp/audit", json={"port": 0}).status_code == 422


def test_router_real_analysis_scope_and_bad_input(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    assert client.post("/api/snmp/audit", json={}).status_code == 400
    payload = {
        "observations": [
            {
                "version": "2c",
                "community": SECRET,
                "access": "read-write",
                "varbinds": [{"oid": "1.3.6.1.2.1.4.21.1.1.1", "value": WALK_VALUE}],
            }
        ]
    }
    response = client.post("/api/snmp/audit", json={**payload, "host": "10.10.10.5"})
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["finding_count"] >= 3
    assert SECRET not in response.text
    assert WALK_VALUE not in response.text
    assert "writable-community" in {item["kind"] for item in body["findings"]}

    assert (
        client.post(
            "/api/snmp/audit",
            json={**payload, "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post(
        "/api/engagement", json={"name": "snmp-lab", "scope": ["10.10.10.0/24"]}
    ).json()
    stored = client.post(
        "/api/snmp/audit",
        json={**payload, "host": "10.10.10.5", "engagement_id": engagement["id"]},
    )
    assert stored.status_code == 200
    assert stored.json()["ingested"] >= 3
    assert stored.json()["skipped_out_of_scope"] == []
    assert SECRET not in stored.text

    second = client.post(
        "/api/engagement", json={"name": "snmp-lab-2", "scope": ["10.10.10.0/24"]}
    ).json()
    out_of_scope = client.post(
        "/api/snmp/audit",
        json={**payload, "host": "203.0.113.9", "engagement_id": second["id"]},
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]
