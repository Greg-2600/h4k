"""Backlog #7: read-only SMB share enumerator + asset-graph ledger."""

from __future__ import annotations

import json
from typing import Any

import pytest
from services.smb_shares import (
    DELTA_DIGEST_FILENAME,
    MAX_DELTA_ROWS,
    MAX_DIGEST_ROWS,
    MAX_REPORTED_ERRORS,
    MAX_SNAPSHOT_ROWS,
    _merge,
    build_shares_digest,
    diff_shares,
    enumerate_shares,
    parse_smbclient,
    parse_smbmap,
    render_delta_digest,
    render_digest,
    sandbox_shares,
    share_access_flags,
    shares_digest_filename,
)
from services.toolkit import ToolkitRunner


def test_parse_smbclient_table() -> None:
    out = parse_smbclient(
        "\n".join(
            [
                "noise before the table is ignored",
                "\tSharename       Type      Comment",
                "\t---------       ----      -------",
                "\tpublic          Disk      lab drop",
                "\tIPC$            IPC       IPC Service",
                "",
                "Server               Comment",
                "---------            -------",
            ]
        )
    )
    assert [s["name"] for s in out] == ["public", "IPC$"]
    assert out[0]["comment"] == "lab drop"


def test_parse_smbmap_rows() -> None:
    out = parse_smbmap(
        "\n".join(
            [
                "READ ONLY\tpublic\tlab drop",
                "NO ACCESS\tC$\tDefault share",
                "[+] Working on it...",
                "single-column-line",
                "READ+WRITE\tbadaccess",
                "READ ONLY\tshare\tduplicate header",
                "READ ONLY\tfolder/name\tpath-like name",
            ]
        )
    )
    assert [(s["name"], s["access"]) for s in out] == [
        ("public", "READ ONLY"),
        ("C$", "NO ACCESS"),
    ]


def test_merge_prefers_first_nonempty() -> None:
    merged = _merge(
        [{"name": "public", "type": "Disk", "comment": "", "access": ""}],
        [
            {"name": "public", "type": "", "comment": "lab", "access": "READ ONLY"},
            {"name": "home", "type": "Disk", "comment": "users", "access": "READ"},
        ],
    )
    assert merged[0] == {
        "name": "home",
        "type": "Disk",
        "comment": "users",
        "access": "READ",
    }
    assert merged[1] == {
        "name": "public",
        "type": "Disk",
        "comment": "lab",
        "access": "READ ONLY",
    }


def test_enumerate_shares_null_session(monkeypatch: Any) -> None:
    calls: list[tuple[str, list[str], int]] = []

    def fake_run_tool(
        self: Any, tool: str, argv: list[str], timeout: int = 300
    ) -> dict[str, Any]:
        calls.append((tool, argv, timeout))
        if tool == "smbclient":
            return {
                "tool": tool,
                "status": "ok",
                "stdout": "\n".join(
                    [
                        "\tSharename       Type      Comment",
                        "\t---------       ----      -------",
                        "\tpublic          Disk      lab drop",
                    ]
                ),
            }
        return {
            "tool": tool,
            "status": "ok",
            "stdout": "READ ONLY\tpublic\tlab drop",
        }

    monkeypatch.setattr(ToolkitRunner, "run_tool", fake_run_tool)
    result = enumerate_shares("10.0.0.5")
    assert result["target"] == "10.0.0.5"
    assert result["success"] is True
    assert result["count"] == 1
    assert result["shares"][0]["access"] == "READ ONLY"
    assert [c[0] for c in calls] == ["smbclient", "smbmap"]
    assert calls[0][1] == ["smbclient", "-L", "//10.0.0.5", "-N", "-g"]
    assert calls[1][1] == ["smbmap", "-H", "10.0.0.5", "-u", "anonymous"]
    assert calls[0][2] == calls[1][2] == 60


def test_enumerate_shares_with_credentials(monkeypatch: Any) -> None:
    calls: list[tuple[str, list[str]]] = []

    def fake_run_tool(
        self: Any, tool: str, argv: list[str], timeout: int = 300
    ) -> dict[str, Any]:
        calls.append((tool, argv))
        return {"tool": tool, "status": "ok", "stdout": ""}

    monkeypatch.setattr(ToolkitRunner, "run_tool", fake_run_tool)
    result = enumerate_shares("fileserver", user="alice", password="s3cret")
    assert result["count"] == 0
    assert calls[0][1] == [
        "smbclient",
        "-L",
        "//fileserver",
        "-U",
        "alice%s3cret",
        "-g",
    ]
    assert calls[1][1] == [
        "smbmap",
        "-H",
        "fileserver",
        "-u",
        "alice",
        "-p",
        "s3cret",
    ]


def test_enumerate_shares_user_without_password(monkeypatch: Any) -> None:
    calls: list[tuple[str, list[str]]] = []

    def fake_run_tool(
        self: Any, tool: str, argv: list[str], timeout: int = 300
    ) -> dict[str, Any]:
        calls.append((tool, argv))
        return {"tool": tool, "status": "ok", "stdout": ""}

    monkeypatch.setattr(ToolkitRunner, "run_tool", fake_run_tool)
    enumerate_shares("fileserver", user="alice")
    assert calls[0][1] == ["smbclient", "-L", "//fileserver", "-U", "alice", "-g"]
    assert calls[1][1] == ["smbmap", "-H", "fileserver", "-u", "alice"]


def test_enumerate_shares_partial_tool_failure(monkeypatch: Any) -> None:
    def fake_run_tool(
        self: Any, tool: str, argv: list[str], timeout: int = 300
    ) -> dict[str, Any]:
        if tool == "smbclient":
            return {"tool": tool, "status": "error", "stdout": ""}
        return {
            "tool": tool,
            "status": "ok",
            "stdout": "READ ONLY\tpublic\tlab drop",
        }

    monkeypatch.setattr(ToolkitRunner, "run_tool", fake_run_tool)
    result = enumerate_shares("10.0.0.5")
    assert result["success"] is True
    assert [s["name"] for s in result["shares"]] == ["public"]
    assert [t["status"] for t in result["tools"]] == ["error", "ok"]


def test_enumerate_shares_total_failure(monkeypatch: Any) -> None:
    def fake_run_tool(
        self: Any, tool: str, argv: list[str], timeout: int = 300
    ) -> dict[str, Any]:
        return {"tool": tool, "status": "error", "stdout": ""}

    monkeypatch.setattr(ToolkitRunner, "run_tool", fake_run_tool)
    result = enumerate_shares("10.0.0.5")
    assert result["success"] is False
    assert result["shares"] == []
    assert result["count"] == 0
    assert len(result["tools"]) == 2


def test_sandbox_shares_deterministic() -> None:
    a = sandbox_shares("10.10.10.42")
    assert a["count"] == 3 and a["success"] is True
    assert a["sandbox"] is True


def test_share_access_flags_classification() -> None:
    assert share_access_flags("READ ONLY") == ["read"]
    assert share_access_flags("READ+WRITE") == ["read", "write"]
    assert share_access_flags("write only") == ["write"]
    assert share_access_flags("NO ACCESS") == ["no_access"]
    assert share_access_flags("  none ") == ["no_access"]
    assert share_access_flags("") == ["unknown"]
    assert share_access_flags("weird") == ["unknown"]
    assert share_access_flags("R") == ["read"]
    assert share_access_flags("RW") == ["read", "write"]


def test_shares_digest_whitelists_sorts_escapes_and_summarizes() -> None:
    shares = [
        {
            "host": "10.0.0.9",
            "share": "SYSVOL|old`s",
            "type": "Disk\nshare",
            "comment": "line1\nline2 | pipe",
            "access": "READ ONLY",
            "first_seen": "2026-01-01T00:00:00Z",
            "password": "s3cret-value",
            "user": "alice",
            "token": "tok-123",
        },
        {
            "host": "10.0.0.5",
            "share": "public",
            "type": "Disk",
            "comment": "lab drop",
            "access": "READ+WRITE",
            "first_seen": "2026-01-02T00:00:00Z",
        },
        {
            "host": "10.0.0.5",
            "share": "C$",
            "type": "Disk",
            "comment": "Default share",
            "access": "NO ACCESS",
            "first_seen": "2026-01-03T00:00:00Z",
        },
        {
            "host": "10.0.0.5",
            "share": "hidden",
            "type": "Disk",
            "comment": "",
            "access": "",
            "first_seen": "",
        },
    ]
    report = build_shares_digest(shares, engagement_id="e1", name="Acme | Lab")
    assert report["count"] == 4
    assert report["host_count"] == 2
    assert report["access"] == {
        "readable": 2,
        "writable": 1,
        "no_access": 1,
        "unknown": 1,
    }
    assert report["truncated"] is False
    assert set(report["rows"][0]) == {
        "host",
        "share",
        "type",
        "comment",
        "access",
        "flags",
        "first_seen",
    }
    markdown = render_digest(report)
    assert markdown.startswith("# SMB share ledger digest — Acme \\| Lab\n")
    assert "- Engagement: `Acme \\| Lab` (`e1`)" in markdown
    assert "- Hosts: 2" in markdown
    assert "- Shares: 4" in markdown
    assert "- Readable: 2" in markdown
    assert "- Writable: 1" in markdown
    assert "- No access: 1" in markdown
    assert "- Unknown access: 1" in markdown
    assert "- Scope-safe:" in markdown
    assert "s3cret-value" not in markdown
    assert "alice" not in markdown
    assert "tok-123" not in markdown
    assert (
        "| 10.0.0.5 | C$ | Disk | NO ACCESS | no_access | Default share |" in markdown
    )
    assert (
        "| 10.0.0.9 | SYSVOL\\|old's | Disk share | READ ONLY | read | line1 line2 \\| pipe |"
        in markdown
    )
    # Input order must not change output.
    reversed_report = build_shares_digest(
        list(reversed(shares)), engagement_id="e1", name="Acme | Lab"
    )
    assert render_digest(reversed_report) == markdown


def test_shares_digest_empty_and_bounded_and_malformed() -> None:
    empty = build_shares_digest([])
    empty_md = render_digest(empty)
    assert "## Shares (0)" in empty_md
    assert "No shares recorded." in empty_md
    assert empty["host_count"] == 0

    many = [
        {
            "host": f"10.0.0.{i // 10}",
            "share": f"share-{i:02d}",
            "type": "Disk",
            "comment": "",
            "access": "READ ONLY",
            "first_seen": "",
        }
        for i in range(MAX_DIGEST_ROWS + 5)
    ]
    report = build_shares_digest(many)
    assert report["count"] == MAX_DIGEST_ROWS + 5
    assert report["returned"] == MAX_DIGEST_ROWS
    assert report["truncated"] is True
    markdown = render_digest(report)
    assert f"- Shown: {MAX_DIGEST_ROWS} of {MAX_DIGEST_ROWS + 5}" in markdown
    assert "5 more row(s) omitted" in markdown
    assert (
        f"| 10.0.0.{MAX_DIGEST_ROWS // 10} | share-{MAX_DIGEST_ROWS:02d}"
        not in markdown
    )

    malformed = [
        "not-a-row",
        {"host": "", "share": "x"},
        {"host": "10.0.0.5"},
        *[{"bad": i} for i in range(MAX_REPORTED_ERRORS)],
    ]
    bad = build_shares_digest(malformed)  # type: ignore[arg-type]
    assert bad["count"] == 0
    assert bad["skipped_rows"] == len(malformed)
    assert bad["errors_truncated"] is True
    bad_md = render_digest(bad)
    assert f"## Skipped rows ({len(malformed)})" in bad_md
    assert "more omitted" in bad_md


def test_shares_digest_filename_sanitized() -> None:
    assert shares_digest_filename("abc-123_x") == "h4k-shares-abc-123_x.md"
    assert shares_digest_filename("../bad id") == "h4k-shares-badid.md"
    assert shares_digest_filename("") == "h4k-shares-engagement.md"


def test_shares_delta_added_removed_access_changed_and_whitelist() -> None:
    before = [
        {
            "host": "10.0.0.5",
            "share": "public",
            "type": "Disk",
            "comment": "lab drop",
            "access": "READ ONLY",
            "first_seen": "2026-01-01T00:00:00Z",
            "password": "s3cret-value",
            "user": "alice",
        },
        {
            "host": "10.0.0.5",
            "share": "C$",
            "type": "Disk",
            "comment": "Default share",
            "access": "NO ACCESS",
        },
        {
            "host": "10.0.0.9",
            "share": "old",
            "type": "Disk",
            "comment": "gone",
            "access": "READ",
            "token": "tok-123",
        },
    ]
    after = [
        {
            "host": "10.0.0.5",
            "share": "public",
            "type": "Disk",
            "comment": "lab drop",
            "access": "READ+WRITE",
        },
        {
            "host": "10.0.0.5",
            "share": "c$",
            "type": "Disk",
            "comment": "Default share",
            "access": "NO ACCESS",
        },
        {
            "host": "10.0.0.6",
            "share": "drop",
            "type": "Disk",
            "comment": "",
            "access": "WRITE ONLY",
            "credential": "never-echo-me",
        },
    ]
    report = diff_shares(before, after)
    assert report["fmt"] == "json"
    assert report["read_only"] is True
    assert report["before"]["shares"] == 3
    assert report["after"]["shares"] == 3
    assert report["count_delta"] == 0
    assert report["added_count"] == 1
    assert report["removed_count"] == 1
    assert report["access_changed_count"] == 1
    assert report["unchanged_count"] == 1
    assert report["changed"] is True
    assert report["truncated"] is False
    assert report["added"] == [
        {
            "host": "10.0.0.6",
            "share": "drop",
            "type": "Disk",
            "comment": "",
            "access": "WRITE ONLY",
            "flags": ["write"],
        }
    ]
    assert report["removed"] == [
        {
            "host": "10.0.0.9",
            "share": "old",
            "type": "Disk",
            "comment": "gone",
            "access": "READ",
            "flags": ["read"],
        }
    ]
    assert report["access_changed"] == [
        {
            "host": "10.0.0.5",
            "share": "public",
            "before_access": "READ ONLY",
            "after_access": "READ+WRITE",
            "before_flags": ["read"],
            "after_flags": ["read", "write"],
        }
    ]
    text = str(report)
    for secret in ("s3cret-value", "alice", "tok-123", "never-echo-me"):
        assert secret not in text
    # Input order must not change the report.
    reversed_report = diff_shares(list(reversed(before)), list(reversed(after)))
    assert reversed_report == report


def test_shares_delta_accepts_envelopes_json_and_empty() -> None:
    before_rows = [
        {"host": "10.0.0.5", "share": "public", "access": "READ"},
    ]
    after_rows = [
        {"host": "10.0.0.5", "share": "public", "access": "READ ONLY"},
        {"host": "10.0.0.5", "share": "new", "access": "READ WRITE"},
    ]
    base = diff_shares(before_rows, after_rows)
    variants = [
        diff_shares({"shares": before_rows}, {"shares": after_rows}),
        diff_shares({"rows": before_rows}, {"rows": after_rows}),
        diff_shares(json.dumps(before_rows), json.dumps(after_rows)),
        diff_shares(
            {"content": json.dumps(before_rows)},
            {"content": json.dumps(after_rows)},
        ),
    ]
    for variant in variants:
        assert variant == base
    # READ vs READ ONLY normalize to the same flags.
    assert base["access_changed_count"] == 0
    assert base["added_count"] == 1
    assert base["unchanged_count"] == 1

    empty = diff_shares(None, "  ")
    assert empty["before"]["shares"] == 0
    assert empty["after"]["shares"] == 0
    assert empty["changed"] is False
    assert empty["added"] == [] and empty["removed"] == []
    assert empty["access_changed"] == []


def test_shares_delta_duplicates_malformed_and_bounds() -> None:
    before = [
        {"host": "10.0.0.5", "share": "dup", "access": "READ"},
        {"host": "10.0.0.5", "share": "DUP", "access": "WRITE"},
        "not-an-object",
        {"host": "", "share": "missing-host"},
        {"host": "10.0.0.5"},
    ]
    report = diff_shares(before, [])
    assert report["before"]["shares"] == 1
    assert report["before"]["duplicates"] == 1
    assert report["before"]["duplicate_shares"] == ["10.0.0.5\\dup"]
    assert report["error_count"] == 3
    assert "not-an-object" not in str(report)
    assert report["removed_count"] == 1
    assert report["changed"] is True

    many = [
        {"host": "10.0.0.5", "share": f"share-{i:03d}", "access": "READ"}
        for i in range(MAX_DELTA_ROWS + 5)
    ]
    bounded = diff_shares([], many)
    assert bounded["added_count"] == MAX_DELTA_ROWS + 5
    assert len(bounded["added"]) == MAX_DELTA_ROWS
    assert bounded["returned"]["added"] == MAX_DELTA_ROWS
    assert bounded["truncated"] is True
    assert bounded["added"][0]["share"] == "share-000"
    assert bounded["added"][-1]["share"] == f"share-{MAX_DELTA_ROWS - 1:03d}"

    many_errors = [{"host": "", "share": f"s{i}"} for i in range(25)]
    bad = diff_shares(many_errors, [])
    assert bad["error_count"] == 25
    assert len(bad["errors"]) == MAX_REPORTED_ERRORS
    assert bad["errors_truncated"] is True

    too_many = [
        {"host": "10.0.0.5", "share": f"s{i}", "access": "READ"}
        for i in range(MAX_SNAPSHOT_ROWS + 1)
    ]
    with pytest.raises(ValueError, match="exceeds"):
        diff_shares(too_many, [])
    with pytest.raises(ValueError, match="valid JSON"):
        diff_shares("{not json", [])
    with pytest.raises(ValueError, match="list of shares"):
        diff_shares(42, [])
    with pytest.raises(ValueError, match="object with shares"):
        diff_shares({"unrelated": []}, [])
    with pytest.raises(ValueError, match="must be a list"):
        diff_shares({"shares": "nope"}, [])
    with pytest.raises(ValueError, match="content envelope"):
        diff_shares({"content": 3}, [])


def test_shares_delta_digest_renders_movement() -> None:
    before = [
        {
            "host": "10.0.0.5",
            "share": "public",
            "type": "Disk",
            "comment": "lab drop",
            "access": "READ ONLY",
            "password": "s3cret-value",
        },
        {
            "host": "10.0.0.5",
            "share": "C$",
            "type": "Disk",
            "comment": "Default share",
            "access": "NO ACCESS",
            "user": "alice",
        },
        {
            "host": "10.0.0.9",
            "share": "old",
            "type": "Disk",
            "comment": "gone",
            "access": "READ",
            "token": "tok-123",
        },
    ]
    after = [
        {
            "host": "10.0.0.5",
            "share": "public",
            "type": "Disk",
            "comment": "lab drop",
            "access": "READ+WRITE",
        },
        {
            "host": "10.0.0.5",
            "share": "c$",
            "type": "Disk",
            "comment": "Default share",
            "access": "NO ACCESS",
        },
        {
            "host": "10.0.0.6",
            "share": "drop",
            "type": "Disk",
            "comment": "",
            "access": "WRITE ONLY",
            "credential": "never-echo-me",
        },
    ]
    report = diff_shares(before, after)
    digest = render_delta_digest(report)
    assert digest.startswith("# SMB share ledger retest digest\n")
    assert "- Before: 3 share(s)" in digest
    assert "- After: 3 share(s)" in digest
    assert "- Delta: 0 share(s)" in digest
    assert "- Added: 1 (only in the retest)" in digest
    assert "- Removed: 1 (absent from the retest)" in digest
    assert "- Access changed: 1" in digest
    assert "- Unchanged: 1" in digest
    assert "- Changed: yes" in digest
    assert "## Added (1)" in digest
    assert "| 10.0.0.6 | drop | Disk | WRITE ONLY | write |  |" in digest
    assert "## Removed (1)" in digest
    assert "| 10.0.0.9 | old | Disk | READ | read | gone |" in digest
    assert "## Access changed (1)" in digest
    assert (
        "| 10.0.0.5 | public | READ ONLY | READ+WRITE | read | read, write |" in digest
    )
    assert "No malformed rows." in digest
    for secret in ("s3cret-value", "alice", "tok-123", "never-echo-me"):
        assert secret not in digest
    # Input order must not change the rendered digest.
    reversed_report = diff_shares(list(reversed(before)), list(reversed(after)))
    assert render_delta_digest(reversed_report) == digest


def test_shares_delta_digest_unchanged_and_empty() -> None:
    rows = [{"host": "10.0.0.5", "share": "public", "access": "READ"}]
    digest = render_delta_digest(diff_shares(rows, rows))
    assert "- Changed: no" in digest
    assert "- Added: 0 (only in the retest)" in digest
    assert "- Removed: 0 (absent from the retest)" in digest
    assert "- Access changed: 0" in digest
    assert "No shares added." in digest
    assert "No shares removed." in digest
    assert "No access changes." in digest

    empty = render_delta_digest(diff_shares(None, ""))
    assert "- Before: 0 share(s)" in empty
    assert "- After: 0 share(s)" in empty
    assert "- Changed: no" in empty


def test_shares_delta_digest_bounds_escapes_and_reports_errors() -> None:
    before = [
        {
            "host": "10.0.0.5",
            "share": f"old|name`{i}",
            "type": "Disk|Server",
            "comment": "pipe|comment`x",
            "access": "READ",
        }
        for i in range(MAX_DIGEST_ROWS + 2)
    ]
    after = [
        {
            "host": "10.0.0.6",
            "share": f"new|name`{i}",
            "type": "Disk",
            "comment": "fresh",
            "access": "WRITE",
        }
        for i in range(MAX_DIGEST_ROWS + 3)
    ]
    digest = render_delta_digest(diff_shares(before, after))
    assert "old\\|name'0" in digest
    assert "Disk\\|Server" in digest
    assert "pipe\\|comment'x" in digest
    assert "new\\|name'0" in digest
    assert "2 more row(s) omitted" in digest  # removed table (42 -> 40)
    assert "3 more row(s) omitted" in digest  # added table (43 -> 40)

    many_errors = [{"host": "", "share": f"s{i}"} for i in range(25)]
    bad = render_delta_digest(
        diff_shares(
            [
                {"host": "10.0.0.5", "share": "dup", "access": "READ"},
                {"host": "10.0.0.5", "share": "DUP", "access": "WRITE"},
                *many_errors,
            ],
            [],
        )
    )
    assert "- Before: 1 duplicate row(s)" in bad
    assert "- Before duplicate keys: `10.0.0.5\\dup`" in bad
    assert "## Skipped rows (25)" in bad
    assert "- … 5 more omitted" in bad


def test_shares_delta_snapshot_size_cap(monkeypatch: Any) -> None:
    monkeypatch.setattr("services.smb_shares.MAX_SNAPSHOT_BYTES", 40)
    with pytest.raises(ValueError, match="exceeds 40 bytes"):
        diff_shares(" " * 41, [])
    with pytest.raises(ValueError, match="exceeds 40 bytes"):
        diff_shares([{"host": "10.0.0.5", "share": "x", "access": "READ"}], [])
    with pytest.raises(ValueError, match="not JSON-serializable"):
        diff_shares([{"host": "10.0.0.5", "share": "x", "bad": {1, 2}}], [])


def test_smb_router_ledger_and_scope(tmp_path: Any, monkeypatch: Any) -> None:
    from contextlib import asynccontextmanager

    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "1")
    import main as main_module
    from routers import engagement as eng_router
    from services.engagement import EngagementStore

    store = EngagementStore(tmp_path / "smb.db")
    monkeypatch.setattr(eng_router, "get_store", lambda: store)

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    c = TestClient(main_module.app)
    eid = c.post(
        "/api/engagement", json={"name": "acme", "scope": ["10.0.0.0/24"]}
    ).json()["id"]
    r = c.post("/api/smb/shares", json={"target": "10.0.0.5", "engagement_id": eid})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["count"] == 3
    assert body["ingested"] == 3
    assert len(store.shares(eid)) == 3
    assert len(c.get(f"/api/engagement/{eid}/graph").json()["shares"]) == 3
    assert len(c.get(f"/api/engagement/{eid}/shares").json()["shares"]) == 3

    before_shares = store.shares(eid)
    digest = c.get(f"/api/engagement/{eid}/shares/digest")
    assert digest.status_code == 200, digest.text
    body = digest.json()
    assert body["fmt"] == "md"
    assert body["engagement_id"] == eid
    assert body["filename"] == f"h4k-shares-{eid}.md"
    assert body["count"] == 3
    assert body["host_count"] == 1
    assert body["access"] == {
        "readable": 1,
        "writable": 0,
        "no_access": 2,
        "unknown": 0,
    }
    assert body["truncated"] is False and body["read_only"] is True
    markdown = body["markdown"]
    assert markdown.startswith("# SMB share ledger digest — acme\n")
    assert "| 10.0.0.5 | public | Disk | READ ONLY | read | lab drop |" in markdown
    assert (
        "| 10.0.0.5 | C$ | Disk | NO ACCESS | no_access | Default share |" in markdown
    )
    # Read-only: rendering the digest must not alter the ledger.
    assert store.shares(eid) == before_shares

    after_shares = [dict(row) for row in before_shares]
    for row in after_shares:
        if row["share"] == "public":
            row["access"] = "READ+WRITE"
    after_shares.append(
        {"host": "10.0.0.5", "share": "new", "access": "WRITE", "password": "pw"}
    )
    delta = c.post(
        "/api/smb/shares/delta",
        json={"before": {"shares": before_shares}, "after": {"shares": after_shares}},
    )
    assert delta.status_code == 200, delta.text
    dbody = delta.json()
    assert dbody["added_count"] == 1
    assert dbody["access_changed_count"] == 1
    assert dbody["removed_count"] == 0
    assert dbody["read_only"] is True
    assert "pw" not in str(dbody)
    assert store.shares(eid) == before_shares
    assert (
        c.post(
            "/api/smb/shares/delta", json={"before": "{not json", "after": []}
        ).status_code
        == 400
    )
    assert (
        c.post("/api/smb/shares/delta", json={"before": 123, "after": []}).status_code
        == 422
    )

    delta_digest = c.post(
        "/api/smb/shares/delta/digest",
        json={"before": {"shares": before_shares}, "after": {"shares": after_shares}},
    )
    assert delta_digest.status_code == 200, delta_digest.text
    dd = delta_digest.json()
    assert dd["fmt"] == "md"
    assert dd["filename"] == DELTA_DIGEST_FILENAME == "h4k-shares-delta.md"
    assert dd["changed"] is True
    assert dd["before_shares"] == 3
    assert dd["after_shares"] == 4
    assert dd["count_delta"] == 1
    assert dd["added_count"] == 1
    assert dd["removed_count"] == 0
    assert dd["access_changed_count"] == 1
    assert dd["unchanged_count"] == 2
    assert dd["read_only"] is True
    assert dd["truncated"] is False
    assert "pw" not in str(dd)
    assert "# SMB share ledger retest digest" in dd["markdown"]
    assert (
        "| 10.0.0.5 | public | READ ONLY | READ+WRITE | read | read, write |"
        in dd["markdown"]
    )
    assert store.shares(eid) == before_shares
    assert (
        c.post(
            "/api/smb/shares/delta/digest",
            json={"before": "{not json", "after": []},
        ).status_code
        == 400
    )
    assert (
        c.post(
            "/api/smb/shares/delta/digest", json={"before": 123, "after": []}
        ).status_code
        == 422
    )

    r = c.post("/api/smb/shares", json={"target": "8.8.8.8", "engagement_id": eid})
    assert r.status_code == 200
    assert r.json()["skipped_out_of_scope"] == ["8.8.8.8"]
    assert len(store.shares(eid)) == 3

    assert c.get("/api/engagement/nope/shares").status_code == 404
    assert c.get("/api/engagement/nope/shares/digest").status_code == 404
    assert (
        c.post(
            "/api/smb/shares", json={"target": "10.0.0.5", "engagement_id": "nope"}
        ).status_code
        == 404
    )


def test_ui_exposes_the_share_delta() -> None:
    from pathlib import Path

    web = Path(__file__).resolve().parents[1] / "h4k" / "web"
    html = (web / "index.html").read_text(encoding="utf-8")
    js = (web / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-smb-delta"' in html
    assert 'data-testid="btn-smb-delta"' in html
    assert 'id="btn-smb-delta-digest"' in html
    assert 'data-testid="btn-smb-delta-digest"' in html
    assert 'id="smb-delta-before"' in html and 'id="smb-delta-after"' in html
    assert 'id="smb-delta-body"' in html
    assert "$('btn-smb-delta').addEventListener('click', diffSmbShares)" in js
    assert (
        "$('btn-smb-delta-digest').addEventListener('click', diffSmbSharesDigest)" in js
    )
    assert "/api/smb/shares/delta/digest" in js
    assert "/api/smb/shares/delta" in js
    assert 'data-cmd="sharesdelta"' in html
    assert 'data-cmd="sharesdeltadigest"' in html
