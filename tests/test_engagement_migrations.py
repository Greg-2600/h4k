# Tests for the engagement-store schema migration runner (TD-11).
# Fully offline: every database is a tmp_path SQLite file, and the only clock
# use is the store's existing timestamp writer (never asserted on).
import sqlite3

from services.engagement import SCHEMA_VERSION, EngagementStore

LEGACY_ENGAGEMENTS = """
CREATE TABLE engagements (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    scope      TEXT NOT NULL DEFAULT '[]',
    notes      TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE crown_jewels (
    id            TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    host          TEXT NOT NULL,
    label         TEXT NOT NULL,
    value         INTEGER NOT NULL DEFAULT 50,
    created_at    TEXT NOT NULL
);
"""


def _seed_legacy(path, *, with_watch_columns: bool = False) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(LEGACY_ENGAGEMENTS)
    if with_watch_columns:
        # A database that already replayed the watch migration but predates
        # the objective migration: the runner must skip v1 and apply v2.
        conn.executescript("""
            ALTER TABLE engagements ADD COLUMN watch_mode TEXT NOT NULL DEFAULT 'notable';
            ALTER TABLE engagements ADD COLUMN watch_retain INTEGER NOT NULL DEFAULT 30;
            ALTER TABLE engagements ADD COLUMN watch_interval INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE engagements ADD COLUMN watch_last_scheduled REAL;
            CREATE TABLE schema_version (
                id         INTEGER PRIMARY KEY CHECK (id = 1),
                version    INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL DEFAULT ''
            );
            INSERT INTO schema_version (id, version, updated_at) VALUES (1, 1, 'then');
            """)
    conn.execute(
        "INSERT INTO engagements (id, name, scope, created_at, updated_at)"
        " VALUES ('eng1', 'legacy lab', '[\"10.0.0.0/24\"]', 'then', 'then')"
    )
    conn.execute(
        "INSERT INTO crown_jewels (id, engagement_id, host, label, value, created_at)"
        " VALUES ('j1', 'eng1', '10.0.0.5', 'DC', 90, 'then')"
    )
    conn.commit()
    conn.close()


def test_fresh_database_is_stamped_with_current_schema_version(tmp_path) -> None:
    store = EngagementStore(tmp_path / "fresh.db")

    assert SCHEMA_VERSION >= 2
    assert store.schema_version == SCHEMA_VERSION


def test_legacy_database_migrates_in_place_and_keeps_rows(tmp_path) -> None:
    path = tmp_path / "legacy.db"
    _seed_legacy(path)

    store = EngagementStore(path)

    assert store.schema_version == SCHEMA_VERSION
    eng = store.get_engagement("eng1")
    assert eng and eng["name"] == "legacy lab"
    assert store.get_watch_config("eng1")["mode"] == "notable"
    jewels = store.list_crown_jewels("eng1")
    assert [j["label"] for j in jewels] == ["DC"]
    assert jewels[0]["kind"] == "host"
    assert jewels[0]["criticality"] == "critical"


def test_runner_skips_already_applied_migrations(tmp_path) -> None:
    path = tmp_path / "partial.db"
    _seed_legacy(path, with_watch_columns=True)

    store = EngagementStore(path)

    assert store.schema_version == SCHEMA_VERSION
    jewels = store.list_crown_jewels("eng1")
    assert jewels[0]["kind"] == "host"
    # The v1 marker row is updated in place, never duplicated.
    with sqlite3.connect(path) as conn:
        rows = conn.execute("SELECT version FROM schema_version").fetchall()
    assert rows == [(SCHEMA_VERSION,)]


def test_reopen_is_idempotent(tmp_path) -> None:
    path = tmp_path / "reopen.db"
    first = EngagementStore(path)
    second = EngagementStore(path)

    assert first.schema_version == second.schema_version == SCHEMA_VERSION


def test_newer_database_is_left_alone(tmp_path, caplog) -> None:
    path = tmp_path / "future.db"
    EngagementStore(path)
    future = SCHEMA_VERSION + 5
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE schema_version SET version=? WHERE id=1", (future,))

    reopened = EngagementStore(path)

    assert reopened.schema_version == future
    assert "newer than this build" in caplog.text
