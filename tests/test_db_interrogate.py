"""Edge-path coverage for the offline DB/secret interrogation helpers.

Every case is deterministic and local: SQLite files live in ``tmp_path`` and
the HTTP helpers are monkeypatched, so nothing opens a socket or touches a
real service.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from services import db_interrogate
from services.db_interrogate import DBInterrogate


def test_dump_sqlite_reads_tables_that_need_identifier_quoting(
    tmp_path: Path,
) -> None:
    """Regression: table names with spaces or reserved words were skipped.

    The old query interpolated the raw name (``SELECT * FROM user data``),
    which is a syntax error, so a perfectly readable table silently vanished
    from the dump.
    """
    db = tmp_path / "quoted.db"
    conn = sqlite3.connect(db)
    conn.execute('CREATE TABLE "user data" (id INTEGER, val TEXT)')
    conn.execute('CREATE TABLE "order" (id INTEGER)')
    conn.execute('INSERT INTO "user data" VALUES (1, "FLAG{quoted}")')
    conn.execute('INSERT INTO "order" VALUES (7)')
    conn.commit()
    conn.close()

    out = DBInterrogate._dump_sqlite(db)

    assert set(out["tables"]) == {"user data", "order"}
    assert out["data"]["user data"][0]["val"] == "FLAG{quoted}"
    assert out["data"]["order"][0]["id"] == 7


def test_dump_sqlite_skips_a_table_it_cannot_read(tmp_path: Path) -> None:
    """One unreadable table must not abort the rest of the database dump."""
    db = tmp_path / "broken-table.db"
    conn = sqlite3.connect(db)
    conn.create_function("labfn", 1, lambda x: x, deterministic=True)
    conn.execute("CREATE TABLE good (id INTEGER)")
    conn.execute("CREATE TABLE generated (x INTEGER, y AS (labfn(x)))")
    conn.execute("INSERT INTO good VALUES (1)")
    conn.commit()
    conn.close()

    out = DBInterrogate._dump_sqlite(db)

    assert set(out["tables"]) == {"good", "generated"}
    assert out["data"]["good"][0]["id"] == 1
    # The generated column references a function that only existed while the
    # table was created; the read fails and is skipped, not raised.
    assert "generated" not in out["data"]


def test_dump_sqlite_reports_a_non_database_file(tmp_path: Path) -> None:
    bad = tmp_path / "not-a-db.db"
    bad.write_text("this is not sqlite", encoding="utf-8")

    out = DBInterrogate._dump_sqlite(bad)

    assert "error" in out
    assert "tables" not in out


def test_iter_candidate_files_stops_at_the_cap(
    tmp_path: Path, monkeypatch: Any
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "a.json").write_text("{}", encoding="utf-8")
    (root / "b.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(db_interrogate, "MAX_FILES", 1)

    found = DBInterrogate(search_roots=[str(root)])._iter_candidate_files({".json"})

    assert len(found) == 1


def test_iter_candidate_files_skips_files_over_the_size_cap(
    tmp_path: Path, monkeypatch: Any
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "small.json").write_text("{}", encoding="utf-8")
    (root / "large.json").write_text("0123456789", encoding="utf-8")
    monkeypatch.setattr(db_interrogate, "MAX_FILE_BYTES", 5)

    found = DBInterrogate(search_roots=[str(root)])._iter_candidate_files({".json"})

    assert [p.name for p in found] == ["small.json"]


def test_iter_candidate_files_dedupes_the_same_resolved_file(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "only.json").write_text("{}", encoding="utf-8")

    # The same root twice must not produce the same file twice.
    found = DBInterrogate(search_roots=[str(root), str(root)])._iter_candidate_files(
        {".json"}
    )

    assert [p.name for p in found] == ["only.json"]


def test_iter_candidate_files_skips_stat_failures(
    tmp_path: Path, monkeypatch: Any
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "bad.json").write_text("{}", encoding="utf-8")
    (root / "ok.json").write_text("{}", encoding="utf-8")
    real_stat = Path.stat

    def flaky_stat(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self.name == "bad.json":
            raise OSError("permission denied")
        return real_stat(self, *args, **kwargs)

    # is_file() normally swallows the OSError; force the explicit stat() path.
    monkeypatch.setattr(Path, "is_file", lambda _self: True)
    monkeypatch.setattr(Path, "stat", flaky_stat)

    found = DBInterrogate(search_roots=[str(root)])._iter_candidate_files({".json"})

    assert [p.name for p in found] == ["ok.json"]


def test_interrogate_zhc3_returns_every_endpoint_and_isolates_failures(
    monkeypatch: Any,
) -> None:
    di = DBInterrogate()

    def fake_http(url: str, timeout: int = 3) -> dict[str, Any]:
        if url.endswith("/suggestions"):
            raise OSError("orchestrator down")
        return {"url": url}

    monkeypatch.setattr(di, "_http_json", fake_http)
    out = di.interrogate_zhc3("http://10.0.0.5:4546")

    assert set(out) == {
        "/inventions",
        "/system/state",
        "/system/db_status",
        "/metrics/quality_trends",
        "/suggestions",
    }
    assert out["/inventions"] == {"url": "http://10.0.0.5:4546/inventions"}
    assert "error" in out["/suggestions"]
