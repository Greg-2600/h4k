"""Backlog #40: SQLmap tamper flow — dump → ledger, explicit only."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from unittest.mock import patch

from services.sqlmap_flow import (
    TAMPERS,
    dump_tables,
    extract_creds,
    extract_flags,
    ledger,
    parse_dump_tables,
    run_tamper_scan,
    sandbox_dump,
)

REPO = Path(__file__).resolve().parent.parent
WEB_HTML = REPO / "h4k" / "web" / "index.html"
WEB_JS = REPO / "h4k" / "web" / "app.js"

_DUMP = (
    "Database: labdb Table: users [2 entries]\n"
    "+----+-------+----------+\n| id | user  | password |\n+----+-------+----------+\n"
    "| 1  | admin | s3cret!  |\n| 2  | bob   | hunter2  |\n+----+-------+----------+\n"
    "Database: labdb Table: flags [1 entry]\n"
    "+----+------------+\n| id | value      |\n+----+------------+\n"
    "| 1  | CTF{sq1m4p} |\n+----+------------+\n"
)

_MULTILINE_DUMP = (
    "Database: labdb\n"
    "Table: users\n"
    "[2 entries]\n"
    "+----+-------+----------+\n"
    "| id | user  | password |\n"
    "+----+-------+----------+\n"
    "| 1  | admin | s3cret!  |\n"
    "| 2  | bob   | hunter2  |\n"
    "+----+-------+----------+\n"
)


def test_tamper_list_curated() -> None:
    assert "space2comment" in TAMPERS and len(TAMPERS) >= 5


def test_rejects_unknown_tamper() -> None:
    for call in (
        lambda: run_tamper_scan("http://x/?id=1", ["nope"]),
        lambda: dump_tables("http://x/?id=1", tampers=["nope"]),
    ):
        try:
            call()
        except ValueError as exc:
            assert "unknown tamper" in str(exc)
        else:  # pragma: no cover - defensive
            raise AssertionError("unknown tamper must raise")


def test_parse_dump_tables_compact_and_multiline() -> None:
    tables = parse_dump_tables(_DUMP)
    assert [(table["table"], len(table["rows"])) for table in tables] == [
        ("users", 2),
        ("flags", 1),
    ]
    assert tables[0]["columns"] == ["id", "user", "password"]

    multiline = parse_dump_tables(_MULTILINE_DUMP)
    assert len(multiline) == 1
    assert multiline[0]["database"] == "labdb"
    assert multiline[0]["rows"][1] == {"id": "2", "user": "bob", "password": "hunter2"}
    assert parse_dump_tables("nothing here") == []
    assert parse_dump_tables("") == []


def test_extract_flags_and_creds() -> None:
    tables = parse_dump_tables(_DUMP)
    flags = extract_flags(tables)
    assert [flag["value"] for flag in flags] == ["CTF{sq1m4p}"]
    creds = extract_creds(tables)
    assert [(cred["user"], cred["password"]) for cred in creds] == [
        ("admin", "s3cret!"),
        ("bob", "hunter2"),
    ]


def test_extract_creds_skips_placeholders_and_duplicates() -> None:
    tables = [
        {
            "table": "logins",
            "columns": ["username", "passwd"],
            "rows": [
                {"username": "alice", "passwd": "wonderland"},
                {"username": "alice", "passwd": "wonderland"},
                {"username": "<blank>", "passwd": "x"},
                {"username": "bob", "passwd": "NULL"},
            ],
        },
        {"table": "notes", "columns": ["body"], "rows": [{"body": "x"}]},
    ]
    assert extract_creds(tables) == [
        {"user": "alice", "password": "wonderland", "table": "logins"}
    ]
    assert extract_flags(tables) == []


def test_sandbox_dump() -> None:
    out = sandbox_dump()
    assert out["success"] is True and len(out["tables"]) == 2
    assert [flag["value"] for flag in extract_flags(out["tables"])] == ["CTF{sq1m4p}"]


def test_run_tamper_scan_builds_tamper_argv() -> None:
    with patch("services.sqlmap.SQLMapService._run") as mock_run:
        mock_run.return_value = {"stdout": "", "stderr": "", "success": True}
        run_tamper_scan("http://x/?id=1", ["space2comment", "between"], timeout=10)
    argv = mock_run.call_args[0][0]
    assert argv[:4] == ["sqlmap", "-u", "http://x/?id=1", "--tamper"]
    assert argv[4] == "space2comment,between"
    assert "--batch" in argv
    assert mock_run.call_args[1]["timeout"] == 70


def test_dump_tables_builds_dump_argv_and_parses() -> None:
    with patch("services.sqlmap.SQLMapService._run") as mock_run:
        mock_run.return_value = {
            "stdout": _DUMP,
            "stderr": "",
            "success": True,
        }
        out = dump_tables(
            "http://x/?id=1",
            tampers=["between"],
            database="labdb",
            tables=["users", "flags"],
            timeout=10,
        )
    argv = mock_run.call_args[0][0]
    assert argv[:4] == ["sqlmap", "-u", "http://x/?id=1", "--dump"]
    assert "--tamper" in argv and "between" in argv
    assert "-D" in argv and "labdb" in argv
    assert "-T" in argv and "users,flags" in argv
    assert [table["table"] for table in out["tables"]] == ["users", "flags"]


def test_ledger_flags_and_unverified_creds(tmp_path: Any, monkeypatch: Any) -> None:
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    from services.engagement import EngagementStore
    from services.flags import FlagStore

    store = EngagementStore(tmp_path / "sq.db")
    eng = store.create_engagement("acme", ["10.0.0.0/24"])
    out = ledger(store, eng["id"], "10.0.0.5", parse_dump_tables(_DUMP))
    assert out == {
        "tables": 2,
        "flags": 1,
        "credentials": 2,
        "flag_values": ["CTF{sq1m4p}"],
    }
    assert FlagStore().list_flags(eng["id"])[0]["value"] == "CTF{sq1m4p}"
    creds = store.credentials(eng["id"])
    assert len(creds) == 2
    assert all(cred["verified"] is False for cred in creds)
    try:
        ledger(store, "nope", "10.0.0.5", [])
    except ValueError:
        pass
    else:  # pragma: no cover - defensive
        raise AssertionError("unknown engagement must raise")


def test_ui_contract() -> None:
    html = WEB_HTML.read_text()
    app = WEB_JS.read_text()
    for marker in (
        'id="sql-url"',
        'id="sql-tamper"',
        'id="btn-sql-dump"',
        'id="sql-status"',
        'id="sql-body"',
    ):
        assert marker in html, f"missing UI marker {marker!r}"
    assert 'data-cmd="sqldump"' in html
    assert 'data-btn="btn-sql-dump"' in html
    assert "/api/sqlmap/dump" in app
    assert 'data-testid="sql-dump"' in app
    assert "$('btn-sql-dump').addEventListener" in app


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


def _store(tmp_path: Any, monkeypatch: Any) -> Any:
    from routers import engagement as eng_router
    from services.engagement import EngagementStore

    store = EngagementStore(tmp_path / "sq-router.db")
    monkeypatch.setattr(eng_router, "get_store", lambda: store)
    return store


def test_router_sandbox_tampers_and_dump(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=True)
    store = _store(tmp_path, monkeypatch)

    response = client.get("/api/sqlmap/tampers")
    assert response.status_code == 200 and response.json()["count"] >= 5

    response = client.post(
        "/api/sqlmap/tamper", json={"url": "http://x/?id=1", "tampers": ["nope"]}
    )
    assert response.status_code == 400
    response = client.post(
        "/api/sqlmap/tamper",
        json={"url": "http://x/?id=1", "tampers": ["space2comment"]},
    )
    assert response.status_code == 200 and response.json()["success"] is True

    eng = store.create_engagement("acme", ["10.0.0.0/24"])
    response = client.post(
        "/api/sqlmap/dump",
        json={
            "url": "http://10.0.0.5/vuln.php?id=1",
            "engagement_id": eng["id"],
            "host": "10.0.0.5",
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["tables"] and body["ingested"] == {"flags": 1, "credentials": 2}
    assert body["flags"] == ["CTF{sq1m4p}"]
    assert len(body["credentials"]) == 2
    assert body["sandbox"] is True


def test_router_dump_scope_and_unknown_engagement(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=True)
    store = _store(tmp_path, monkeypatch)
    eng = store.create_engagement("acme", ["10.0.0.0/24"])

    response = client.post(
        "/api/sqlmap/dump",
        json={
            "url": "http://10.0.0.5/vuln.php?id=1",
            "engagement_id": eng["id"],
            "host": "8.8.8.8",
        },
    )
    assert response.status_code == 200
    assert response.json()["skipped_out_of_scope"] == ["8.8.8.8"]
    assert response.json()["ingested"] == {"flags": 0, "credentials": 0}

    response = client.post(
        "/api/sqlmap/dump",
        json={"url": "http://x/", "engagement_id": "nope"},
    )
    assert response.status_code == 404

    response = client.post(
        "/api/sqlmap/dump", json={"url": "http://x/", "tampers": ["nope"]}
    )
    assert response.status_code == 400
    response = client.post("/api/sqlmap/dump", json={"url": "http://x/", "timeout": 0})
    assert response.status_code == 422


def test_router_non_sandbox_dump_runs_tool(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    with patch("services.sqlmap_flow.dump_tables") as mock_dump:
        mock_dump.return_value = {
            "stdout": _DUMP,
            "stderr": "",
            "rc": 0,
            "success": True,
            "timed_out": False,
            "tables": parse_dump_tables(_DUMP),
        }
        response = client.post(
            "/api/sqlmap/dump",
            json={"url": "http://10.0.0.5/vuln.php?id=1", "tampers": ["between"]},
        )
    assert response.status_code == 200, response.text
    assert response.json()["sandbox"] is False
    assert len(response.json()["tables"]) == 2
    mock_dump.assert_called_once()
