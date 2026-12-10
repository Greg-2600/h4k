"""Backlog #30: offline session post-exploit recon pack."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.session_recon import (
    analyze,
    normalize_loot,
    normalize_sections,
    sandbox_result,
    to_ledger,
)

WINDOWS_SECTIONS = {
    "sysinfo": (
        "Computer        : WIN-WEB01\n"
        "OS              : Windows Server 2019 (10.0 Build 17763).\n"
        "Arch            : x64\n"
        "Domain          : LAB.LOCAL\n"
    ),
    "getuid": "Server username: NT AUTHORITY\\SYSTEM\n",
    "env": "PATH=C:\\Windows\\system32\nAPI_TOKEN=abc123\nDB_PASSWORD=hunter2\n",
    "ipconfig": "IPv4 Address. . . : 10.10.10.25\n",
    "arp": "10.10.10.1          00-11-22-33-44-55     dynamic\n",
    "tasklist": "MsMpEng.exe 1234 Services 0 12,345 K\n",
    "persistence": "schtasks /query /fo LIST\n",
}

WINDOWS_LOOT = [
    {
        "kind": "credential",
        "user": "svc-backup",
        "host": "10.10.10.25",
        "secret_kind": "password",
        "at": "2024-01-01T10:00:00Z",
    },
    {
        "kind": "hash",
        "user": "svc-backup",
        "host": "10.10.10.25",
        "secret_kind": "ntlm",
        "at": "2024-01-01T10:01:00Z",
    },
]


def test_normalize_sections_merges_aliases_and_validates() -> None:
    assert normalize_sections() == {}
    assert normalize_sections({"SysInfo": "a", "sysinfo": "b"}) == {"sysinfo": "a\nb"}
    assert normalize_sections([{"name": " GetUID ", "text": "uid=0"}]) == {
        "getuid": "uid=0"
    }
    with pytest.raises(ValueError, match="sections must be an object or a list"):
        normalize_sections("nope")
    with pytest.raises(ValueError, match="each section must be an object"):
        normalize_sections([1])
    with pytest.raises(ValueError, match="needs a command name"):
        normalize_sections([{"output": "x"}])
    with pytest.raises(ValueError, match="must be a string"):
        normalize_sections([{"command": "sysinfo", "output": object()}])
    with pytest.raises(ValueError, match="at most 32 sections"):
        normalize_sections({f"c{i}": "x" for i in range(33)})
    with pytest.raises(ValueError, match="too large"):
        normalize_sections({"env": "x" * 200_001})


def test_windows_session_normalizes_facts_loot_and_timeline() -> None:
    result = analyze(
        WINDOWS_SECTIONS, WINDOWS_LOOT, host="10.10.10.25", platform="windows"
    )
    assert result["platform"] == "windows"
    assert result["identity"] == {
        "user": "SYSTEM",
        "domain": "NT AUTHORITY",
        "uid": None,
        "kind": "system",
        "privileged": True,
    }
    assert result["system"]["hostname"] == "WIN-WEB01"
    assert result["system"]["domain"] == "LAB.LOCAL"
    assert result["system"]["arch"] == "x64"
    assert result["network"]["addresses"] == ["10.10.10.25"]
    assert result["network"]["peers"] == ["10.10.10.1"]
    assert result["network"]["peer_count"] == 1
    assert result["processes"]["endpoint_agent_observed"] is True
    assert result["env"]["secret_keys"] == ["API_TOKEN", "DB_PASSWORD"]
    assert result["env"]["secret_key_count"] == 2
    assert result["loot"]["count"] == 2
    assert result["loot"]["by_kind"]["credential"] == 1
    assert result["loot"]["by_kind"]["hash"] == 1
    assert all(item["masked"] is True for item in result["loot"]["items"])

    names = {finding["name"] for finding in result["findings"]}
    assert "Credential material observed in a session" in names
    assert "Credential hash observed in a session" in names
    assert "Secrets exposed through environment variables" in names
    assert "Persistence locations observed on the host" in names
    assert "No known endpoint agent observed in the process list" not in names

    assert [event["at"] for event in result["timeline"][:2]] == [
        "2024-01-01T10:00:00Z",
        "2024-01-01T10:01:00Z",
    ]
    assert [event["seq"] for event in result["timeline"]] == list(
        range(len(result["timeline"]))
    )
    assert result["summary"] == {
        "sections": 7,
        "platform": "windows",
        "privileged": True,
        "loot": 2,
        "signals": 3,
        "findings": 4,
        "timeline": len(result["timeline"]),
        "addresses": 1,
        "peers": 1,
        "process_lines": 1,
        "endpoint_agent_observed": True,
        "secret_env_keys": 2,
        "persistence_hits": 1,
        "executed": False,
        "sent": False,
    }
    assert result["read_only"] is True
    assert result["sandbox"] is False
    serialized = json.dumps(result)
    assert "abc123" not in serialized
    assert "hunter2" not in serialized


def test_linux_session_root_and_missing_edr_lead() -> None:
    result = analyze(
        {
            "sysinfo": "Computer : ubuntu\nOS : Linux ubuntu 5.15.0\nArch : x64\n",
            "getuid": "uid=0(root) gid=0(root) groups=0(root)\n",
            "ps": "root 1 0.0 0.1 1234 5678 ? Ss 00:00 0:00 /usr/sbin/sshd\n",
            "cron": "*/5 * * * * /opt/beacon\n",
            "ip addr": "inet 192.0.2.10/24 brd 192.0.2.255\n",
        },
        host="192.0.2.10",
    )
    assert result["platform"] == "linux"
    assert result["identity"]["user"] == "root"
    assert result["identity"]["uid"] == 0
    assert result["identity"]["kind"] == "root"
    assert result["identity"]["privileged"] is True
    assert result["processes"]["endpoint_agent_observed"] is False
    assert result["network"]["addresses"] == ["192.0.2.10"]
    assert {signal["code"] for signal in result["signals"]} == {
        "edr_not_observed",
        "persistence_observed",
    }
    names = {finding["name"] for finding in result["findings"]}
    assert "No known endpoint agent observed in the process list" in names
    assert result["loot"] == {
        "items": [],
        "count": 0,
        "by_kind": dict.fromkeys(
            ("credential", "hash", "key", "token", "flag", "share", "note"), 0
        ),
    }


def test_loot_never_accepts_or_echoes_a_secret_value() -> None:
    rows, issues = normalize_loot(
        [
            {"kind": "credential", "value": "s3cret", "user": "bob"},
            {"kind": "bogus", "password": "hunter2"},
            {"kind": "credential", "value": "s3cret", "user": "bob"},
        ]
    )
    assert [row["kind"] for row in rows] == ["credential", "note"]
    assert {issue["code"] for issue in issues} == {
        "secret_value_ignored",
        "unknown_loot_kind",
    }
    assert "s3cret" not in str(rows) and "hunter2" not in str(issues)

    with pytest.raises(ValueError, match="loot must be a list"):
        normalize_loot("nope")
    with pytest.raises(ValueError, match="at most 500"):
        normalize_loot([{"kind": "note"} for _ in range(501)])
    _, bad = normalize_loot(["not-an-object"])
    assert bad == [{"code": "loot_not_object", "detail": ""}]


def test_analyze_validation_and_loot_only_path() -> None:
    with pytest.raises(ValueError, match="at least one section or loot row"):
        analyze()
    with pytest.raises(ValueError, match="sections must be an object or a list"):
        analyze(sections=3)
    result = analyze(loot=[{"kind": "flag", "host": "10.0.0.9", "at": "t2"}])
    assert result["loot"]["count"] == 1
    assert result["summary"]["sections"] == 0
    assert result["findings"] == []
    assert result["timeline"][0]["summary"].startswith("loot: flag")


def test_to_ledger_tags_and_dedups() -> None:
    result = analyze(WINDOWS_SECTIONS, WINDOWS_LOOT)
    rows = to_ledger("10.10.10.5", result)
    assert len(rows) == 4
    assert {row["host"] for row in rows} == {"10.10.10.5"}
    assert {row["module"] for row in rows} == {"session-recon"}
    assert {row["cwe"] for row in rows} == {"CWE-522", "CWE-526", "CWE-284"}
    duplicate = {"findings": result["findings"] + result["findings"]}
    assert len(to_ledger("10.10.10.5", duplicate)) == 4
    fallback = to_ledger("host", {"findings": [{"severity": "odd"}]})
    assert fallback[0]["severity"] == "LOW"


def test_sandbox_result_is_canned_and_offline() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["summary"]["executed"] is False
    assert result["summary"]["sent"] is False
    assert result["identity"]["privileged"] is True
    assert result["loot"]["count"] == 2
    assert len(to_ledger("10.10.10.5", result)) == 4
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
    assert client.post("/api/source/session-recon", json={}).status_code == 400

    response = client.post(
        "/api/source/session-recon",
        json={"sections": {"getuid": "Server username: NT AUTHORITY\\SYSTEM"}},
    )
    assert response.status_code == 200
    assert response.json()["sandbox"] is True
    assert response.json()["summary"]["executed"] is False

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/session-recon",
        json={
            "sections": {"getuid": "uid=0(root)"},
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 4
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(
        row["name"] == "Secrets exposed through environment variables"
        for row in vulns["vulns"]
    )
    assert (
        client.post(
            "/api/source/session-recon",
            json={"sections": {"getuid": "x"}, "engagement_id": "nope"},
        ).status_code
        == 404
    )


def test_router_real_analysis_and_scope(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post(
        "/api/source/session-recon",
        json={"sections": WINDOWS_SECTIONS, "loot": WINDOWS_LOOT},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["summary"]["findings"] == 4
    assert "hunter2" not in response.text

    assert (
        client.post("/api/source/session-recon", json={"sections": "nope"}).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/session-recon",
            json={"loot": "nope"},
        ).status_code
        == 400
    )

    engagement = client.post(
        "/api/engagement", json={"name": "scope", "scope": ["10.0.0.0/24"]}
    ).json()
    response = client.post(
        "/api/source/session-recon",
        json={
            "sections": {
                "getuid": "uid=0(root)",
                "env": "API_TOKEN=not-supplied\n",
            },
            "host": "192.0.2.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 0
    assert response.json()["skipped_out_of_scope"] == ["192.0.2.5"]
