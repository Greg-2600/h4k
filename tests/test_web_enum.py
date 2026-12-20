"""Next up: dedicated ffuf + wpscan endpoints with curated wordlists,
scope checks and engagement-ledger output."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.toolkit import (
    FFUF_MATCH_CODES,
    WPSCAN_ENUMERATE,
    ffuf_argv,
    ffuf_wordlist,
    wpscan_argv,
)
from services.web_enum import (
    normalize_target,
    parse_ffuf,
    parse_wpscan,
    run_ffuf,
    run_wpscan,
    sandbox_ffuf,
    sandbox_wpscan,
    to_ledger_ffuf,
    to_ledger_wpscan,
)


def test_normalize_target() -> None:
    assert normalize_target("http://10.0.0.5/path/") == (
        "http://10.0.0.5/path",
        "10.0.0.5",
    )
    assert normalize_target("https://Example.test") == (
        "https://Example.test",
        "example.test",
    )
    assert normalize_target("10.0.0.5") == ("http://10.0.0.5", "10.0.0.5")
    for bad in ("", "   ", "ftp://x", "http://", "http://u:p@x/", "http://x/a b"):
        with pytest.raises(ValueError):
            normalize_target(bad)


def test_curated_argv_builders() -> None:
    assert ffuf_wordlist().endswith("ffuf-words.txt")
    argv = ffuf_argv("http://10.0.0.5", extensions="php,html", threads=25)
    assert argv[0] == "ffuf"
    assert argv[argv.index("-u") + 1] == "http://10.0.0.5/FUZZ"
    assert ffuf_wordlist() == argv[argv.index("-w") + 1]
    assert argv[argv.index("-mc") + 1] == FFUF_MATCH_CODES
    assert argv[argv.index("-e") + 1] == ".php,.html"
    assert argv[argv.index("-t") + 1] == "25"
    # Existing FUZZ keyword is not doubled and shell metacharacters stay data.
    assert ffuf_argv("http://x/FUZZ")[2] == "http://x/FUZZ"
    wps = wpscan_argv("http://10.0.0.5")
    assert wps[0] == "wpscan"
    assert wps[wps.index("--url") + 1] == "http://10.0.0.5/"
    assert wps[wps.index("--enumerate") + 1] == WPSCAN_ENUMERATE
    assert wps[wps.index("--format") + 1] == "json"
    assert (
        wpscan_argv(
            "http://x", enumerate_categories="", plugins_detection="bogus"
        ).count("--enumerate")
        == 0
    )
    assert (
        wpscan_argv("http://x", plugins_detection="bogus")[
            wpscan_argv("http://x").index("--plugins-detection") + 1
        ]
        == "passive"
    )


def test_parse_ffuf_text_and_json() -> None:
    text = (
        "admin/                   [Status: 301, Size: 310, Words: 20, Lines: 10, Duration: 12ms]\n"
        "index.php                [Status: 200, Size: 1234, Words: 80, Lines: 42]\n"
        "not-a-result line\n"
    )
    rows = parse_ffuf(text)
    assert [r["path"] for r in rows] == ["/admin/", "/index.php"]
    assert rows[0]["status"] == 301 and rows[0]["size"] == 310
    payload = {
        "results": [
            {
                "url": "http://x/.env",
                "status": 200,
                "length": 128,
                "words": 2,
                "lines": 4,
            },
            {"url": "http://x/.env", "status": 200, "length": 128},
        ]
    }
    rows = parse_ffuf(json.dumps(payload))
    assert rows == [
        {
            "path": "/.env",
            "url": "http://x/.env",
            "status": 200,
            "size": 128,
            "words": 2,
            "lines": 4,
        }
    ]
    assert parse_ffuf("") == []


def test_parse_wpscan_json_and_text() -> None:
    payload = {
        "version": {"number": "6.4.2"},
        "plugins": {
            "contact-form-7": {
                "version": {"number": "5.3"},
                "vulnerabilities": [
                    {
                        "title": "CF7 upload",
                        "fixed_in": "5.3.2",
                        "cvss": {"score": 8.8},
                        "references": {"wpscan": ["https://example.test/cf7"]},
                    }
                ],
            }
        },
        "themes": {},
        "users": {"admin": {"id": 1}},
        "interesting_findings": [
            {
                "type": "xmlrpc",
                "to_s": "XML-RPC seems to be enabled",
                "url": "http://x/xmlrpc.php",
            }
        ],
    }
    parsed = parse_wpscan(json.dumps(payload))
    assert parsed["version"] == "6.4.2"
    assert parsed["plugins"][0]["slug"] == "contact-form-7"
    assert parsed["plugins"][0]["version"] == "5.3"
    assert parsed["vulnerabilities"][0]["cvss"] == 8.8
    assert parsed["users"] == ["admin"]
    assert parsed["interesting_findings"][0]["type"] == "xmlrpc"

    text = parse_wpscan("[+] XML-RPC seems to be enabled: http://x/xmlrpc.php\nnoise\n")
    assert text["interesting_findings"][0]["type"] == "xmlrpc"
    assert parse_wpscan("")["plugins"] == []


def test_parse_edge_cases_and_caps() -> None:
    with pytest.raises(ValueError):
        normalize_target("http://x:99999/")
    # Invalid JSON starting with { falls back to text parsing.
    rows = parse_ffuf("{bad\nadmin/ [Status: 200, Size: 10]\n")
    assert rows and rows[0]["path"] == "/admin/"
    list_rows = parse_ffuf(
        json.dumps([{"url": "http://x/a", "status": "nope"}, "skip", {"url": ""}])
    )
    assert list_rows[0]["status"] is None and list_rows[0]["path"] == "/a"
    assert parse_ffuf("{}") == []
    assert parse_ffuf('{"results": [{}]}') == []
    assert parse_ffuf("[]") == []

    parsed = parse_wpscan(
        json.dumps(
            {
                "plugins": {
                    "p1": "not-a-dict",
                    "p2": {
                        "version": "1.0",
                        "vulnerabilities": [
                            "not-a-dict",
                            {
                                "title": "Critical bug",
                                "cvss": 9.5,
                                "references": "bad",
                            },
                            {"title": "Dict score", "cvss": {"score": "bad"}},
                        ],
                    },
                },
                "themes": {"t1": {"vulnerabilities": [{"title": "Theme bug"}]}},
                "interesting_findings": ["skip", {"type": "debug_log"}],
                "users": ["b", "a"],
            }
        )
    )
    assert parsed["users"] == ["a", "b"]
    assert len(parsed["interesting_findings"]) == 1
    assert any(v["cvss"] == 9.5 for v in parsed["vulnerabilities"])
    assert any(v["title"] == "Theme bug" for v in parsed["vulnerabilities"])

    text = parse_wpscan(
        "[!] Readme found\n[+] Upload directory listing enabled\n"
        "[i] User enumeration possible\n[+] Something else\n[+]   \nnoise\n"
    )
    types = [f["type"] for f in text["interesting_findings"]]
    assert types == [
        "readme",
        "upload_directory_listing",
        "user_enumeration",
        "finding",
    ]

    # Ledger caps and dedup keep rows bounded.
    many = {"discoveries": [{"path": f"/p{i}", "status": 200} for i in range(80)]}
    assert len(to_ledger_ffuf("h", many)) == 60
    dup = {"discoveries": [{"path": "/a"}, {"path": "/a"}]}
    assert len(to_ledger_ffuf("h", dup)) == 1
    many_vulns = {
        "vulnerabilities": [
            {"slug": f"p{i}", "title": "bug", "cvss": 4.5} for i in range(80)
        ]
    }
    assert len(to_ledger_wpscan("h", many_vulns)) == 60
    many_findings = {
        "interesting_findings": [{"type": f"t{i}", "title": "x"} for i in range(80)]
    }
    assert len(to_ledger_wpscan("h", many_findings)) == 60
    dup_wp = {
        "vulnerabilities": [{"slug": "p", "title": "bug"}],
        "interesting_findings": [{"type": "xmlrpc", "title": "x"}] * 2,
    }
    rows_wp = to_ledger_wpscan("h", dup_wp)
    assert sum(1 for r in rows_wp if "xmlrpc" in r["name"]) == 1
    sev = to_ledger_wpscan(
        "h",
        {
            "vulnerabilities": [
                {"slug": "crit", "title": "a", "cvss": 9.5},
                {"slug": "high", "title": "b", "cvss": 8.0},
                {"slug": "low", "title": "c", "cvss": 2.0},
            ]
        },
    )
    assert [r["severity"] for r in sev] == ["CRITICAL", "HIGH", "MEDIUM"]


def test_run_ffuf_and_wpscan_parse_runner_output() -> None:
    class _Runner:
        def __init__(self, stdout: str) -> None:
            self.stdout = stdout
            self.argv: list[str] = []

        def run_tool(self, tool: str, argv: list[str], timeout: int = 300) -> dict:
            self.argv = argv
            return {"tool": tool, "stdout": self.stdout, "status": "ok"}

    ffuf_runner = _Runner("admin/ [Status: 301, Size: 310]\n")
    res = run_ffuf(
        "http://10.0.0.5",
        extensions="php",
        threads=7,
        runner=ffuf_runner,
    )
    assert res["host"] == "10.0.0.5" and res["discovery_count"] == 1
    assert res["sandbox"] is False
    assert "-e" in ffuf_runner.argv and "--max-threads" not in ffuf_runner.argv

    wp_runner = _Runner(
        json.dumps(
            {
                "version": {"number": "6.4.2"},
                "plugins": {},
                "themes": {},
                "users": {},
                "interesting_findings": [],
            }
        )
    )
    res = run_wpscan("http://10.0.0.5", plugins_detection="mixed", runner=wp_runner)
    assert res["version"] == "6.4.2" and res["sandbox"] is False
    assert res["plugins_detection"] == "mixed"
    assert wp_runner.argv[wp_runner.argv.index("--plugins-detection") + 1] == "mixed"


def test_ledger_mapping_and_sandbox_results() -> None:
    ff = sandbox_ffuf("http://10.0.0.5")
    assert ff["sandbox"] is True and ff["discovery_count"] == 2
    rows = to_ledger_ffuf("10.0.0.5", ff)
    assert [r["severity"] for r in rows] == ["HIGH", "MEDIUM"]
    assert rows[0]["module"] == "ffuf"
    assert all(r["host"] == "10.0.0.5" for r in rows)
    assert to_ledger_ffuf("h", {"discoveries": []}) == []

    wp = sandbox_wpscan("http://10.0.0.5")
    assert wp["sandbox"] is True and wp["vulnerability_count"] == 1
    rows = to_ledger_wpscan("10.0.0.5", wp)
    names = [r["name"] for r in rows]
    assert any("contact-form-7" in n for n in names)
    assert any("xmlrpc" in n for n in names)
    assert any("user enumeration" in n for n in names)
    assert any(r["severity"] == "HIGH" for r in rows)
    assert to_ledger_wpscan("h", {}) == []


def _client(tmp_path: Any, monkeypatch: Any, sandbox: bool = True) -> Any:
    from routers import engagement as engagement_router

    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "1" if sandbox else "0")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    engagement_router._store = None
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_ffuf_wpscan_http_sandbox_and_ledger(tmp_path: Any, monkeypatch: Any) -> None:
    c = _client(tmp_path, monkeypatch, sandbox=True)
    r = c.post("/api/ffuf", json={"target": "http://10.10.10.77"})
    assert r.status_code == 200
    body = r.json()
    assert body["sandbox"] is True and body["discovery_count"] == 2
    assert body["ingested"] == 0

    r = c.post("/api/wpscan", json={"target": "http://10.10.10.77"})
    assert r.status_code == 200
    body = r.json()
    assert body["version"] == "6.4.2" and body["vulnerability_count"] == 1

    # Bad target is 400 even in sandbox; unknown engagement is 404.
    assert c.post("/api/ffuf", json={"target": "  "}).status_code == 400
    assert (
        c.post(
            "/api/wpscan",
            json={"target": "http://10.10.10.77", "engagement_id": "nope"},
        ).status_code
        == 404
    )

    eng = c.post("/api/engagement/sandbox-seed").json()["engagement"]
    eid = eng["id"]
    r = c.post(
        "/api/ffuf",
        json={"target": "http://10.10.10.77", "engagement_id": eid},
    )
    assert r.status_code == 200
    assert r.json()["ingested"] == 2
    r = c.post(
        "/api/wpscan",
        json={"target": "http://10.10.10.77", "engagement_id": eid},
    )
    assert r.status_code == 200
    assert r.json()["ingested"] == 3
    vulns = c.get(f"/api/engagement/{eid}/vulns/effective").json()
    text = str(vulns)
    assert "ffuf path /.env" in text
    assert "contact-form-7" in text

    # Out-of-scope target is refused before anything runs.
    r = c.post(
        "/api/ffuf",
        json={"target": "http://192.0.2.9", "engagement_id": eid},
    )
    assert r.status_code == 403
    assert "outside the authorized scope" in r.json()["detail"]
    r = c.post(
        "/api/wpscan",
        json={"target": "http://192.0.2.9", "engagement_id": eid},
    )
    assert r.status_code == 403


def test_ffuf_wpscan_live_path_and_scope_gate(tmp_path: Any, monkeypatch: Any) -> None:
    import services.toolkit as toolkit

    calls: list[list[str]] = []

    def _fake_run(self, tool, argv, timeout=300):
        calls.append([tool, *argv])
        if tool == "ffuf":
            return {
                "tool": tool,
                "stdout": "backup.zip [Status: 200, Size: 900]\n",
                "status": "ok",
            }
        return {
            "tool": tool,
            "stdout": json.dumps(
                {
                    "version": {"number": "6.5"},
                    "plugins": {},
                    "themes": {},
                    "users": {"admin": {}},
                    "interesting_findings": [],
                }
            ),
            "status": "ok",
        }

    monkeypatch.setattr(toolkit.ToolkitRunner, "run_tool", _fake_run)
    c = _client(tmp_path, monkeypatch, sandbox=False)
    r = c.post(
        "/api/ffuf",
        json={
            "target": "http://10.10.10.77",
            "extensions": "zip",
            "match_codes": "200",
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["sandbox"] is False
    assert body["match_codes"] == "200"
    assert body["discoveries"][0]["path"] == "/backup.zip"
    assert calls and calls[0][0] == "ffuf" and "-e" in calls[0]

    r = c.post("/api/wpscan", json={"target": "10.10.10.77", "threads": 3})
    assert r.status_code == 200
    assert r.json()["version"] == "6.5" and r.json()["user_count"] == 1
    assert calls[-1][0] == "wpscan"

    # Scope gate refuses out-of-scope before invoking the tool at all.
    eng = c.post(
        "/api/engagement",
        json={"name": "live scope", "scope": ["10.10.10.0/24"]},
    ).json()
    before = len(calls)
    r = c.post(
        "/api/ffuf",
        json={"target": "http://192.0.2.9", "engagement_id": eng["id"]},
    )
    assert r.status_code == 403
    assert len(calls) == before
