"""Backlog #30: offline session post-exploit recon pack."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.session_recon import (
    RECON_DIGEST_FILENAME,
    analyze,
    build_digest,
    normalize_loot,
    normalize_sections,
    render_digest,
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


def test_digest_from_saved_result_whitelists_and_is_deterministic() -> None:
    result = analyze(
        WINDOWS_SECTIONS, WINDOWS_LOOT, host="10.10.10.25", platform="windows"
    )
    tampered = json.loads(json.dumps(result))
    tampered["password"] = "hunter2"
    tampered["identity"]["token"] = "s3cret-token"
    tampered["loot"]["items"][0]["value"] = "s3cret"
    tampered["loot"]["items"][0]["password"] = "hunter2"
    tampered["summary"]["executed"] = True
    tampered["summary"]["sent"] = True

    report = build_digest(tampered, label="lab")
    assert report == build_digest(json.dumps(tampered), label="lab")
    assert report["label"] == "lab"
    assert report["host"] == "10.10.10.25"
    assert report["platform"] == "windows"
    assert report["identity"] == {
        "user": "SYSTEM",
        "domain": "NT AUTHORITY",
        "uid": None,
        "kind": "system",
        "privileged": True,
    }
    assert report["system"]["hostname"] == "WIN-WEB01"
    assert report["system"]["domain"] == "LAB.LOCAL"
    assert report["network"]["addresses"] == ["10.10.10.25"]
    assert report["network"]["peers"] == ["10.10.10.1"]
    assert report["network"]["peers_count"] == 1
    assert report["processes"]["endpoint_agent_observed"] is True
    assert report["processes"]["notable"] == [
        {"name": "msmpeng", "class": "endpoint_agent"}
    ]
    assert report["env"]["secret_keys"] == ["API_TOKEN", "DB_PASSWORD"]
    assert report["env"]["secret_key_count"] == 2
    assert report["loot"]["count"] == 2
    assert report["loot"]["by_kind"]["credential"] == 1
    assert report["loot"]["by_kind"]["hash"] == 1
    assert all(row["masked"] is True for row in report["loot"]["rows"])
    assert [row["at"] for row in report["loot"]["rows"]] == [
        "2024-01-01T10:00:00Z",
        "2024-01-01T10:01:00Z",
    ]
    assert report["signals"]["count"] == 3
    assert report["findings"]["count"] == 4
    assert report["timeline"]["count"] == result["summary"]["timeline"]
    assert report["summary"]["executed"] is False
    assert report["summary"]["sent"] is False
    assert report["summary"]["loot"] == 2
    assert report["summary"]["findings"] == 4
    assert report["read_only"] is True
    assert report["skipped_rows"] == 0

    markdown = render_digest(report)
    assert markdown == render_digest(report)
    assert markdown.startswith("# Session recon digest — lab\n")
    assert "| credential | svc-backup | 10.10.10.25 | password |" in markdown
    assert "## Masked loot labels (2)" in markdown
    assert "## Signals (3)" in markdown
    assert "## Findings (4)" in markdown
    assert "Loot kinds: credential 1, hash 1" in markdown
    serialized = json.dumps(report) + markdown
    assert "hunter2" not in serialized
    assert "s3cret" not in serialized


def test_digest_shapes_escaping_errors_and_row_bounds() -> None:
    raw = {
        "host": "10.0.0.5",
        "platform": "Linux",
        "identity": {
            "user": "root",
            "domain": "bad|domain",
            "uid": 0,
            "kind": "root",
            "privileged": True,
        },
        "system": {"hostname": "box", "os": "Linux"},
        "network": {
            "addresses": [f"10.0.0.{index}" for index in range(45)],
            "peers": ["10.0.0.1"],
            "route_lines": 2,
        },
        "processes": {"lines": 3, "endpoint_agent_observed": False},
        "env": {
            "count": 45,
            "secret_keys": [f"SECRET_{index}" for index in range(45)],
        },
        "loot": {
            "items": [
                {
                    "kind": "credential",
                    "user": "bad|user`x",
                    "host": "h",
                    "secret_kind": "password",
                    "source": "s",
                    "at": "t2",
                    "masked": False,
                    "value": "s3cret",
                },
                {"kind": "extraordinary", "user": "bob", "at": "t1"},
                "not-an-object",
            ]
        },
        "signals": [
            {"code": "zeta", "severity": "odd", "detail": "d|1"},
            {"code": "alpha", "severity": "HIGH", "detail": "d`2"},
            {"detail": "missing code"},
            "bad-row",
        ],
        "findings": [
            {"kind": "secret_env", "severity": "HIGH", "name": "Exposed | secret"},
            {"name": "Fallback kind", "severity": "LOW"},
            {},
            7,
        ],
        "timeline": [
            {"seq": 2, "at": "t2", "kind": "loot", "summary": "later"},
            {"seq": 0, "at": "", "kind": "system", "summary": "first"},
            {"seq": 1, "kind": "x"},
            None,
        ],
        "issues": [
            {"code": "secret_value_ignored", "detail": "ignored"},
            "plain-issue",
            {"code": "", "detail": ""},
        ],
        "summary": {"sections": 4, "persistence_hits": 1},
    }
    report = build_digest(raw, label="lab|`x")
    assert report["label"] == "lab|`x"
    assert report["platform"] == "linux"
    assert report["identity"]["uid"] == 0
    assert report["network"]["addresses_count"] == 45
    assert len(report["network"]["addresses"]) == 40
    assert report["network"]["addresses_truncated"] is True
    assert report["env"]["secret_keys_count"] == 45
    assert len(report["env"]["secret_keys"]) == 40
    assert report["env"]["secret_keys_truncated"] is True
    assert report["loot"]["count"] == 2
    assert report["loot"]["by_kind"]["note"] == 1
    assert len(report["loot"]["rows"]) == 2
    assert all(row["masked"] is True for row in report["loot"]["rows"])
    assert [row["code"] for row in report["signals"]["rows"]] == [
        "alpha",
        "zeta",
    ]
    assert [row["severity"] for row in report["signals"]["rows"]] == [
        "HIGH",
        "INFO",
    ]
    assert report["findings"]["rows"][0]["kind"] == "secret_env"
    assert report["findings"]["rows"][1]["kind"] == "session-recon"
    assert [row["seq"] for row in report["timeline"]["rows"]] == [0, 2]
    assert report["issue_count"] == 2
    assert report["skipped_rows"] == 7
    assert any("loot[2]" in error for error in report["errors"])
    assert any("signals[2]: code is required" in error for error in report["errors"])
    assert any("findings[2]" in error for error in report["errors"])
    assert any("timeline[3]" in error for error in report["errors"])

    markdown = render_digest(report)
    assert markdown.startswith("# Session recon digest — lab\\|`x\n".replace("`", "'"))
    assert "bad\\|domain\\root" in markdown
    assert "bad\\|user'x" in markdown
    assert "Exposed \\| secret" in markdown
    assert "d\\|1" in markdown
    assert "d'2" in markdown
    assert "more addresses omitted (showing 40)" in markdown
    assert "more secret-marker names omitted (showing 40)" in markdown
    assert "## Issues (2)" in markdown
    assert "## Skipped rows (7)" in markdown
    assert "s3cret" not in markdown

    many = [{"kind": "note", "user": f"u{index}"} for index in range(45)]
    bounded = build_digest({"loot": {"items": many}})
    assert bounded["loot"]["count"] == 45
    assert bounded["loot"]["returned"] == 40
    assert bounded["loot"]["truncated"] is True
    assert "5 more row(s) omitted" in render_digest(bounded)


def test_digest_input_shapes_and_validation() -> None:
    result = sandbox_result()
    from_json = build_digest(json.dumps(result))
    assert from_json["loot"]["count"] == result["loot"]["count"]
    assert from_json["identity"]["user"] == "SYSTEM"
    assert build_digest({"content": result}) == from_json
    assert build_digest({"content": json.dumps(result)}) == from_json
    empty = build_digest(None)
    assert empty["loot"]["count"] == 0
    assert "No loot labels recorded." in render_digest(empty)
    assert build_digest("").get("summary") == empty["summary"]

    with pytest.raises(ValueError, match="not valid JSON"):
        build_digest("{not json")
    with pytest.raises(ValueError, match="session recon result"):
        build_digest(123)
    with pytest.raises(ValueError, match="session recon result"):
        build_digest([])
    with pytest.raises(ValueError, match="session recon result"):
        build_digest({"content": 123})
    with pytest.raises(ValueError, match="exceeds"):
        build_digest(" " * (2 * 1024 * 1024 + 1))
    with pytest.raises(ValueError, match="exceeds 5000 rows"):
        build_digest({"loot": {"items": [{"kind": "note"}] * 5001}})
    with pytest.raises(ValueError, match="exceeds 5000 rows"):
        build_digest({"signals": [{"code": "x"}] * 5001})
    with pytest.raises(ValueError, match="not valid JSON data"):
        build_digest({"identity": {"user": object()}})


def test_digest_router(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=True)
    recon = client.post(
        "/api/source/session-recon",
        json={"sections": {"getuid": "Server username: NT AUTHORITY\\SYSTEM"}},
    )
    assert recon.status_code == 200, recon.text
    saved = recon.json()
    saved["loot"]["items"][0]["value"] = "s3cret-value"
    digest = client.post(
        "/api/source/session-recon/digest",
        json={"recon": saved, "label": "lab"},
    )
    assert digest.status_code == 200, digest.text
    body = digest.json()
    assert body["fmt"] == "md"
    assert body["filename"] == RECON_DIGEST_FILENAME
    assert body["label"] == "lab"
    assert body["host"] == saved["host"]
    assert body["platform"] == saved["platform"]
    assert body["summary"]["loot"] == saved["summary"]["loot"]
    assert body["summary"]["findings"] == saved["summary"]["findings"]
    assert body["summary"]["executed"] is False
    assert body["loot"]["count"] == saved["summary"]["loot"]
    assert body["signals"]["count"] == saved["summary"]["signals"]
    assert body["findings"]["count"] == saved["summary"]["findings"]
    assert body["timeline"]["count"] == saved["summary"]["timeline"]
    assert body["read_only"] is True
    assert "# Session recon digest — lab" in body["markdown"]
    assert "not-supplied" not in digest.text
    assert "s3cret-value" not in digest.text

    content = client.post(
        "/api/source/session-recon/digest",
        json={"recon": {"content": json.dumps(saved)}},
    )
    assert content.status_code == 200
    assert content.json()["loot"]["count"] == saved["summary"]["loot"]
    assert (
        client.post(
            "/api/source/session-recon/digest", json={"recon": "{not json"}
        ).status_code
        == 400
    )
    assert (
        client.post("/api/source/session-recon/digest", json={"recon": 123}).status_code
        == 422
    )


def test_ui_exposes_the_session_recon_card() -> None:
    from pathlib import Path

    web = Path(__file__).resolve().parents[1] / "h4k" / "web"
    html = (web / "index.html").read_text(encoding="utf-8")
    js = (web / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-session-recon"' in html
    assert 'data-testid="btn-session-recon"' in html
    assert 'id="btn-session-recon-digest"' in html
    assert 'data-testid="btn-session-recon-digest"' in html
    for ident in (
        "session-recon-host",
        "session-recon-platform",
        "session-recon-sysinfo",
        "session-recon-getuid",
        "session-recon-env",
        "session-recon-network",
        "session-recon-processes",
        "session-recon-persistence",
        "session-recon-loot",
        "session-recon-body",
        "session-recon-digest-done",
    ):
        assert f'id="{ident}"' in html
        assert f'data-testid="{ident}"' in html
    assert "labels only, never secret values" in html
    assert "$('btn-session-recon').addEventListener('click', runSessionRecon)" in js
    assert (
        "$('btn-session-recon-digest').addEventListener("
        "'click', downloadSessionReconDigest)" in js
    )
    assert "/api/source/session-recon/digest" in js
    assert "'/api/source/session-recon'" in js
    assert 'data-testid="session-recon-result"' in js
    assert 'data-cmd="sessionrecon"' in html
    assert 'data-cmd="sessionrecondigest"' in html
    # The card renders identity/facts/counts/signal codes only, never raw
    # section output, environment values or loot values.
    assert "res.identity" in js and "res.sandbox" in js
    assert "summary.loot" in js
    assert "res.loot.items" not in js
    assert "res.env.keys" not in js
