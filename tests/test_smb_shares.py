"""Backlog #7: read-only SMB share enumerator + asset-graph ledger."""

from __future__ import annotations

from typing import Any

from services.smb_shares import (
    MAX_DIGEST_ROWS,
    MAX_REPORTED_ERRORS,
    _merge,
    build_shares_digest,
    enumerate_shares,
    parse_smbclient,
    parse_smbmap,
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
