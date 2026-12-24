# Persistent engagement store: the memory h4k was missing.
#
# A scan is per-target and dies with the process. A real engagement spans hours
# and hundreds of assets, and the operator needs the accumulated picture:
# every host, every service, every credential, and — critically — *where each
# credential came from and where it also works*. That provenance is what turns
# a list of vulns into a set of attack paths.
#
# Scope is enforced here, not in the UI: an engagement declares the CIDRs it is
# authorized for, and every write/read path filters through it. Nothing outside
# scope can be recorded or replayed, so a mistyped target in the UI cannot
# silently widen the engagement.
import ipaddress
import json
import logging
import re
import sqlite3
import threading
import uuid
from collections.abc import Callable, Iterable
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger("h4k.engagement")

DB_NAME = "engagements.db"

OBJECTIVE_KINDS = ("host", "service", "data", "account")
CRITICALITIES = ("critical", "high", "medium", "low")
SEVERITY_BANDS = ("none", "low", "medium", "high", "critical")
COVERAGE_OUTCOMES = (
    "reported",
    "no_issue_found",
    "ruled_out",
    "not_applicable",
    "needs_follow_up",
    "not_tested",
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS engagements (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    scope       TEXT NOT NULL DEFAULT '[]',
    notes       TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS assets (
    engagement_id TEXT NOT NULL,
    host          TEXT NOT NULL,
    os            TEXT,
    vendor        TEXT,
    technology    TEXT NOT NULL DEFAULT '[]',
    first_seen    TEXT NOT NULL,
    last_seen     TEXT NOT NULL,
    PRIMARY KEY (engagement_id, host)
);
CREATE TABLE IF NOT EXISTS services (
    engagement_id TEXT NOT NULL,
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL,
    service       TEXT,
    version       TEXT,
    first_seen    TEXT NOT NULL,
    last_seen     TEXT NOT NULL,
    PRIMARY KEY (engagement_id, host, port, service)
);
CREATE TABLE IF NOT EXISTS credentials (
    engagement_id TEXT NOT NULL,
    user          TEXT NOT NULL,
    password      TEXT NOT NULL,
    service       TEXT NOT NULL DEFAULT '',
    first_seen    TEXT NOT NULL,
    last_verified TEXT,
    PRIMARY KEY (engagement_id, user, password, service)
);
-- Where each credential actually grants access. Separate from `credentials`
-- because one credential usually works on *many* hosts, and that fan-out is
-- the lateral-movement picture. `credentials` alone cannot hold it: its key is
-- (user, password, service), so a second host would overwrite the first.
CREATE TABLE IF NOT EXISTS cred_access (
    engagement_id TEXT NOT NULL,
    user          TEXT NOT NULL,
    password      TEXT NOT NULL,
    service       TEXT NOT NULL DEFAULT '',
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL,
    verified      INTEGER NOT NULL DEFAULT 0,
    first_seen    TEXT NOT NULL,
    last_verified TEXT,
    PRIMARY KEY (engagement_id, user, password, service, host, port)
);
CREATE TABLE IF NOT EXISTS vulns (
    engagement_id TEXT NOT NULL,
    host          TEXT NOT NULL,
    name          TEXT NOT NULL,
    severity      TEXT,
    cwe           TEXT,
    module        TEXT,
    reference     TEXT,
    first_seen    TEXT NOT NULL,
    PRIMARY KEY (engagement_id, host, name)
);
-- CVSS re-scores: append-only so a severity change keeps its audit trail
-- (who changed what, from which vector/score, and why). The `vulns` row is
-- never edited; effective_vulns applies the newest override per finding.
CREATE TABLE IF NOT EXISTS vuln_overrides (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id TEXT NOT NULL,
    host          TEXT NOT NULL,
    name          TEXT NOT NULL,
    old_severity  TEXT NOT NULL DEFAULT '',
    new_severity  TEXT NOT NULL,
    vector        TEXT NOT NULL,
    score         REAL NOT NULL,
    rationale     TEXT NOT NULL,
    actor         TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vuln_overrides_eng
    ON vuln_overrides(engagement_id, host, name);
-- False-positive suppressions: hide a finding until it expires, with a
-- reason on record. Expired rows are inert but kept for the audit trail.
CREATE TABLE IF NOT EXISTS vuln_suppressions (
    engagement_id TEXT NOT NULL,
    host          TEXT NOT NULL,
    name          TEXT NOT NULL,
    reason        TEXT NOT NULL DEFAULT '',
    expires_at    TEXT,
    actor         TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL,
    PRIMARY KEY (engagement_id, host, name)
);
-- SMB share inventory (read-only enumeration). Separate from `services`
-- because shares are not ports; the asset-graph payload includes them so
-- the operator sees shares alongside hosts and services.
CREATE TABLE IF NOT EXISTS shares (
    engagement_id TEXT NOT NULL,
    host          TEXT NOT NULL,
    share         TEXT NOT NULL,
    type          TEXT NOT NULL DEFAULT '',
    comment       TEXT NOT NULL DEFAULT '',
    access        TEXT NOT NULL DEFAULT '',
    first_seen    TEXT NOT NULL,
    PRIMARY KEY (engagement_id, host, share)
);
-- Attempt ledger. Deliberately NOT the credentials table: a failed login is
-- not a credential, and recording it as one would put a bogus credential edge
-- in the graph and inflate the credential count.
CREATE TABLE IF NOT EXISTS attempts (
    engagement_id TEXT NOT NULL,
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL,
    service       TEXT NOT NULL,
    user          TEXT NOT NULL,
    password      TEXT NOT NULL,
    result        TEXT NOT NULL,
    module        TEXT,
    at            TEXT NOT NULL,
    PRIMARY KEY (engagement_id, host, port, service, user, password)
);
CREATE INDEX IF NOT EXISTS idx_assets_eng ON assets(engagement_id);
CREATE INDEX IF NOT EXISTS idx_services_eng ON services(engagement_id);
CREATE INDEX IF NOT EXISTS idx_creds_eng ON credentials(engagement_id);
CREATE INDEX IF NOT EXISTS idx_access_eng ON cred_access(engagement_id);
CREATE INDEX IF NOT EXISTS idx_vulns_eng ON vulns(engagement_id);
CREATE INDEX IF NOT EXISTS idx_attempts_eng ON attempts(engagement_id);
CREATE TABLE IF NOT EXISTS crown_jewels (
    id            TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    host          TEXT NOT NULL,
    label         TEXT NOT NULL,
    value         INTEGER NOT NULL DEFAULT 50,
    kind          TEXT NOT NULL DEFAULT 'host',
    criticality   TEXT NOT NULL DEFAULT 'high',
    created_at    TEXT NOT NULL,
    UNIQUE(engagement_id, host, label)
);
CREATE INDEX IF NOT EXISTS idx_crown_jewels_eng ON crown_jewels(engagement_id);
-- Coverage ledger: what was tested, including honest negatives.
CREATE TABLE IF NOT EXISTS coverage (
    engagement_id TEXT NOT NULL,
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL DEFAULT 0,
    risk_area     TEXT NOT NULL,
    outcome       TEXT NOT NULL,
    reason        TEXT NOT NULL DEFAULT '',
    evidence_id   TEXT NOT NULL DEFAULT '',
    worker        TEXT NOT NULL DEFAULT '',
    updated_at    TEXT NOT NULL,
    PRIMARY KEY (engagement_id, host, port, risk_area)
);
CREATE INDEX IF NOT EXISTS idx_coverage_eng ON coverage(engagement_id);
-- Lab Watch: versioned estate snapshots + per-pass diffs. Snapshots are
-- scope-filtered at record time (out-of-scope hosts never enter the series),
-- so a wide auto-scan cannot poison an engagement's change history.
CREATE TABLE IF NOT EXISTS watch_snapshots (
    id            TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    source        TEXT NOT NULL DEFAULT 'auto',
    created_at    TEXT NOT NULL,
    snapshot_json TEXT NOT NULL DEFAULT '{}',
    diff_json     TEXT NOT NULL DEFAULT '{}',
    change_count  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_watch_eng ON watch_snapshots(engagement_id);
-- Applied migration number, so the store can upgrade a database in place
-- instead of relying on a growing pile of idempotent ALTERs at every open.
-- A database created before this table existed reads as version 0 and replays
-- the migrations below (each one is safe to re-run).
CREATE TABLE IF NOT EXISTS schema_version (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    version    INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL DEFAULT ''
);
INSERT OR IGNORE INTO schema_version (id, version, updated_at) VALUES (1, 0, '');
"""


# ---- schema migrations ----------------------------------------------------
# A migration is a version, a human name and a callable that upgrades a
# connection from the previous version. Each callable MUST tolerate being run
# against a database that already has its change: legacy databases start at
# version 0 and replay every migration once.


def _migrate_watch_preferences(conn: sqlite3.Connection) -> None:
    """Lab Watch preferences (phase 2): columns added after the base schema."""
    for sql in (
        "ALTER TABLE engagements ADD COLUMN watch_mode TEXT NOT NULL"
        " DEFAULT 'notable'",
        "ALTER TABLE engagements ADD COLUMN watch_retain INTEGER NOT NULL DEFAULT 30",
        "ALTER TABLE engagements ADD COLUMN watch_interval INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE engagements ADD COLUMN watch_last_scheduled REAL",
    ):
        with suppress(sqlite3.OperationalError):  # duplicate column
            conn.execute(sql)


def _migrate_crown_jewel_objectives(conn: sqlite3.Connection) -> None:
    """crown_jewels gained kind/criticality and per-label uniqueness."""
    columns = {row[1] for row in conn.execute("PRAGMA table_info(crown_jewels)")}
    if "kind" in columns:
        return
    conn.executescript("""
        ALTER TABLE crown_jewels RENAME TO crown_jewels_legacy;
        CREATE TABLE crown_jewels (
            id            TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            host          TEXT NOT NULL,
            label         TEXT NOT NULL,
            value         INTEGER NOT NULL DEFAULT 50,
            kind          TEXT NOT NULL DEFAULT 'host',
            criticality   TEXT NOT NULL DEFAULT 'high',
            created_at    TEXT NOT NULL,
            UNIQUE(engagement_id, host, label)
        );
        INSERT INTO crown_jewels
            (id, engagement_id, host, label, value, kind,
             criticality, created_at)
        SELECT id, engagement_id, host, label, value, 'host',
            CASE
                WHEN value >= 80 THEN 'critical'
                WHEN value >= 60 THEN 'high'
                WHEN value >= 35 THEN 'medium'
                ELSE 'low'
            END,
            created_at
        FROM crown_jewels_legacy;
        DROP TABLE crown_jewels_legacy;
        CREATE INDEX IF NOT EXISTS idx_crown_jewels_eng
            ON crown_jewels(engagement_id);
        """)


# (version, name, apply) — append new migrations here and bump SCHEMA_VERSION.
MIGRATIONS: tuple[tuple[int, str, Callable[[sqlite3.Connection], None]], ...] = (
    (1, "watch preferences", _migrate_watch_preferences),
    (2, "crown jewel objectives", _migrate_crown_jewel_objectives),
)
SCHEMA_VERSION = MIGRATIONS[-1][0]


def _schema_version(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT version FROM schema_version WHERE id = 1").fetchone()
    return int(row[0]) if row else 0


def _set_schema_version(conn: sqlite3.Connection, version: int) -> None:
    conn.execute(
        "INSERT INTO schema_version (id, version, updated_at) VALUES (1, ?, ?)"
        " ON CONFLICT(id) DO UPDATE SET version=excluded.version,"
        " updated_at=excluded.updated_at",
        (version, _now()),
    )


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


_CRITICALITY_VALUE = {"critical": 90, "high": 70, "medium": 40, "low": 20}


def _criticality_value(criticality: str) -> int:
    return _CRITICALITY_VALUE.get(criticality, 70)


def _text(value: Any, limit: int = 0) -> str:
    text = str(value or "")
    return text[:limit] if limit else text


def db_path() -> Path:
    """Runtime data dir in the container, repo data dir on the host."""
    from paths import data_dir

    return data_dir() / DB_NAME


class ScopeError(ValueError):
    """Raised when a host falls outside the engagement's authorized scope."""


class EngagementStore:
    """Thread-safe SQLite store. One connection per call, serialized by a lock
    because the scan pipeline runs in FastAPI's threadpool."""

    def __init__(self, path: Path | str | None = None):
        self.path = Path(path) if path else db_path()
        self._lock = threading.RLock()
        self._init_db()

    # ---- plumbing ----------------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(SCHEMA)
            version = _schema_version(conn)
            if version > SCHEMA_VERSION:
                # Newer database, older code: never rewrite it, just report.
                logger.warning(
                    "engagements schema v%s is newer than this build (v%s);"
                    " continuing without migrations",
                    version,
                    SCHEMA_VERSION,
                )
            for number, name, migrate in MIGRATIONS:
                if number <= version:
                    continue
                migrate(conn)
                _set_schema_version(conn, number)
                logger.debug(
                    "applied engagements schema migration %s (%s)", number, name
                )
        with suppress(OSError):  # non-POSIX / read-only fs
            self.path.chmod(0o600)  # holds verified credentials

    @property
    def schema_version(self) -> int:
        """Highest migration applied to this database (0 = pre-versioning)."""
        with self._lock, self._connect() as conn:
            return _schema_version(conn)

    def _query(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock, self._connect() as conn:
            return list(conn.execute(sql, args).fetchall())

    def _write(self, sql: str, args: tuple = ()) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(sql, args)
            conn.commit()

    def _exists(self, sql: str, args: tuple = ()) -> bool:
        with self._lock, self._connect() as conn:
            return conn.execute(sql, args).fetchone() is not None

    def _scalar(self, sql: str, args: tuple = ()) -> Any:
        with self._lock, self._connect() as conn:
            row = conn.execute(sql, args).fetchone()
        return row[0] if row else None

    # ---- engagements -------------------------------------------------------

    def create_engagement(
        self, name: str, scope: list[str] | None = None, notes: str = ""
    ) -> dict[str, Any]:
        name = (name or "").strip()
        if not name:
            raise ValueError("name required")
        scope_list = _normalize_scope(scope)
        if not scope_list:
            raise ValueError("scope required: list at least one IP or CIDR")
        for net in scope_list:
            if not isinstance(net, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                raise ValueError(f"scope entry is not an IP/CIDR: {net}")
        eid = uuid.uuid4().hex[:12]
        ts = _now()
        self._write(
            "INSERT INTO engagements (id, name, scope, notes, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?)",
            (eid, name, json.dumps([str(n) for n in scope_list]), notes, ts, ts),
        )
        return self.get_engagement(eid)  # type: ignore[return-value]

    def list_engagements(self) -> list[dict[str, Any]]:
        rows = self._query("SELECT * FROM engagements ORDER BY created_at DESC")
        return [self._row_to_engagement(r) for r in rows]

    def get_engagement(self, engagement_id: str) -> dict[str, Any] | None:
        rows = self._query("SELECT * FROM engagements WHERE id=?", (engagement_id,))
        return self._row_to_engagement(rows[0]) if rows else None

    def delete_engagement(self, engagement_id: str) -> bool:
        # Explicit statements rather than an f-string over a table name: the
        # table list is fixed, so there is no reason to assemble SQL at all.
        for sql in (
            "DELETE FROM assets WHERE engagement_id=?",
            "DELETE FROM services WHERE engagement_id=?",
            "DELETE FROM credentials WHERE engagement_id=?",
            "DELETE FROM cred_access WHERE engagement_id=?",
            "DELETE FROM vulns WHERE engagement_id=?",
            "DELETE FROM attempts WHERE engagement_id=?",
            "DELETE FROM crown_jewels WHERE engagement_id=?",
            "DELETE FROM coverage WHERE engagement_id=?",
        ):
            self._write(sql, (engagement_id,))
        before = self._scalar(
            "SELECT COUNT(*) FROM engagements WHERE id=?", (engagement_id,)
        )
        self._write("DELETE FROM engagements WHERE id=?", (engagement_id,))
        return bool(before)

    @staticmethod
    def _row_to_engagement(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["scope"] = json.loads(d.get("scope") or "[]")
        return d

    # ---- scope enforcement -------------------------------------------------

    def scope_of(self, engagement_id: str) -> list[str]:
        eng = self.get_engagement(engagement_id)
        return list(eng["scope"]) if eng else []

    def in_scope(self, engagement_id: str, host: str) -> bool:
        """True if `host` is covered by the engagement's authorized scope."""
        for entry in self.scope_of(engagement_id):
            try:
                net = ipaddress.ip_network(entry, strict=False)
                addr = ipaddress.ip_address(host)
            except ValueError:
                continue
            if addr.version == net.version and addr in net:
                return True
        return False

    def _require_scope(self, engagement_id: str, host: str) -> None:
        if not self.in_scope(engagement_id, host):
            raise ScopeError(
                f"{host} is outside the authorized scope of engagement "
                f"{engagement_id}"
            )

    # ---- ingest ------------------------------------------------------------

    def ingest_scan(self, engagement_id: str, report: dict[str, Any]) -> dict[str, Any]:
        """Absorb a scan report into the engagement graph.

        Out-of-scope hosts are skipped (not raised) so one wide scan target
        cannot poison an engagement; the count is reported so the operator can
        see that it happened.
        """
        if not self.get_engagement(engagement_id):
            raise ValueError("unknown engagement")
        added = {"assets": 0, "services": 0, "credentials": 0, "vulns": 0}
        skipped: list[str] = []

        fps = {f.get("host"): f for f in report.get("fingerprints") or []}
        for host in report.get("hosts") or []:
            addr = host.get("address")
            if not addr or not self.in_scope(engagement_id, addr):
                if addr:
                    skipped.append(addr)
                continue
            fp = fps.get(addr, {})
            added["assets"] += self.upsert_asset(
                engagement_id,
                addr,
                os=fp.get("os") or host.get("os"),
                vendor=fp.get("vendor"),
                technology=fp.get("technology") or [],
            )
            for svc in host.get("services") or []:
                if str(svc.get("state") or "open").lower() != "open":
                    continue
                if self.upsert_service(engagement_id, addr, svc):
                    added["services"] += 1

        for cred in report.get("credentials") or []:
            addr = cred.get("host")
            if not addr or not self.in_scope(engagement_id, addr):
                continue
            if self.record_credential(
                engagement_id,
                user=cred.get("user", ""),
                password=cred.get("password", ""),
                service=cred.get("service"),
                origin_host=addr,
                origin_port=cred.get("port"),
                verified=bool(cred.get("verified")),
            ):
                added["credentials"] += 1

        for vuln in report.get("vulns") or []:
            addr = vuln.get("host")
            if not addr or not self.in_scope(engagement_id, addr):
                continue
            if self.record_vuln(engagement_id, addr, vuln):
                added["vulns"] += 1

        self._touch(engagement_id)
        return {"added": added, "skipped_out_of_scope": sorted(set(skipped))}

    def upsert_asset(
        self,
        engagement_id: str,
        host: str,
        os: str | None = None,
        vendor: str | None = None,
        technology: Iterable[str] = (),
    ) -> int:
        self._require_scope(engagement_id, host)
        ts = _now()
        is_new = not self._exists(
            "SELECT 1 FROM assets WHERE engagement_id=? AND host=?",
            (engagement_id, host),
        )
        self._write(
            "INSERT INTO assets (engagement_id, host, os, vendor, technology,"
            " first_seen, last_seen) VALUES (?,?,?,?,?,?,?)"
            " ON CONFLICT(engagement_id, host) DO UPDATE SET"
            " os=COALESCE(excluded.os, assets.os),"
            " vendor=COALESCE(excluded.vendor, assets.vendor),"
            " technology=CASE WHEN excluded.technology='[]' THEN assets.technology"
            " ELSE excluded.technology END,"
            " last_seen=excluded.last_seen",
            (
                engagement_id,
                host,
                os,
                vendor,
                json.dumps(list(technology)),
                ts,
                ts,
            ),
        )
        return int(is_new)

    def upsert_service(self, engagement_id: str, host: str, svc: dict[str, Any]) -> int:
        self._require_scope(engagement_id, host)
        port = int(svc.get("port") or 0)
        if not port:
            return 0
        ts = _now()
        is_new = not self._exists(
            "SELECT 1 FROM services WHERE engagement_id=? AND host=? AND port=?"
            " AND service IS ?",
            (engagement_id, host, port, svc.get("service")),
        )
        self._write(
            "INSERT INTO services (engagement_id, host, port, service, version,"
            " first_seen, last_seen) VALUES (?,?,?,?,?,?,?)"
            " ON CONFLICT(engagement_id, host, port, service) DO UPDATE SET"
            " version=COALESCE(excluded.version, services.version),"
            " last_seen=excluded.last_seen",
            (
                engagement_id,
                host,
                port,
                svc.get("service"),
                svc.get("version"),
                ts,
                ts,
            ),
        )
        return int(is_new)

    def record_credential(
        self,
        engagement_id: str,
        user: str,
        password: str,
        service: str | None = None,
        origin_host: str | None = None,
        origin_port: int | None = None,
        verified: bool = False,
    ) -> int:
        """Record a credential and, when known, one host it grants access to.

        The credential and the access are separate upserts: a password that
        works on five hosts is one credential and five access rows, which is what
        lets `graph()` report real lateral movement instead of guessing.
        """
        if not user or password is None:
            return 0
        if origin_host:
            self._require_scope(engagement_id, origin_host)
        svc = service or ""
        ts = _now()
        is_new = not self._exists(
            "SELECT 1 FROM credentials WHERE engagement_id=? AND user=? AND password=?"
            " AND service=?",
            (engagement_id, user, password, svc),
        )
        self._write(
            "INSERT INTO credentials (engagement_id, user, password, service,"
            " first_seen, last_verified) VALUES (?,?,?,?,?,?)"
            " ON CONFLICT(engagement_id, user, password, service) DO UPDATE SET"
            " last_verified=COALESCE(excluded.last_verified,"
            " credentials.last_verified)",
            (engagement_id, user, password, svc, ts, ts if verified else None),
        )
        if origin_host:
            self._write(
                "INSERT INTO cred_access (engagement_id, user, password, service,"
                " host, port, verified, first_seen, last_verified)"
                " VALUES (?,?,?,?,?,?,?,?,?)"
                " ON CONFLICT(engagement_id, user, password, service, host, port)"
                " DO UPDATE SET verified=MAX(cred_access.verified, excluded.verified),"
                " last_verified=COALESCE(excluded.last_verified,"
                " cred_access.last_verified)",
                (
                    engagement_id,
                    user,
                    password,
                    svc,
                    origin_host,
                    int(origin_port or 0),
                    int(verified),
                    ts,
                    ts if verified else None,
                ),
            )
        return int(is_new)

    def record_vuln(self, engagement_id: str, host: str, vuln: dict[str, Any]) -> int:
        self._require_scope(engagement_id, host)
        name = vuln.get("name") or vuln.get("title") or "unknown"
        is_new = not self._exists(
            "SELECT 1 FROM vulns WHERE engagement_id=? AND host=? AND name=?",
            (engagement_id, host, name),
        )
        self._write(
            "INSERT INTO vulns (engagement_id, host, name, severity, cwe, module,"
            " reference, first_seen) VALUES (?,?,?,?,?,?,?,?)"
            " ON CONFLICT(engagement_id, host, name) DO UPDATE SET"
            " severity=COALESCE(excluded.severity, vulns.severity)",
            (
                engagement_id,
                host,
                name,
                vuln.get("severity"),
                vuln.get("cwe"),
                vuln.get("module"),
                vuln.get("reference"),
                _now(),
            ),
        )
        return int(is_new)

    def suppress_vuln(
        self,
        engagement_id: str,
        host: str,
        name: str,
        reason: str,
        days: int = 30,
        actor: str = "",
    ) -> dict[str, Any]:
        """Suppress a finding until expiry, with a reason on record."""
        from datetime import UTC, datetime, timedelta

        self._require_scope(engagement_id, host)
        if not (name or "").strip():
            raise ValueError("name required")
        if not (reason or "").strip():
            raise ValueError("reason required")
        try:
            days_n = int(days)
        except (TypeError, ValueError) as exc:
            raise ValueError("days must be an integer 1-3650") from exc
        if not 1 <= days_n <= 3650:
            raise ValueError("days must be an integer 1-3650")
        expires = (datetime.now(UTC) + timedelta(days=days_n)).isoformat()
        self._write(
            "INSERT INTO vuln_suppressions (engagement_id, host, name, reason,"
            " expires_at, actor, created_at) VALUES (?,?,?,?,?,?,?)"
            " ON CONFLICT(engagement_id, host, name) DO UPDATE SET"
            " reason=excluded.reason, expires_at=excluded.expires_at,"
            " actor=excluded.actor, created_at=excluded.created_at",
            (engagement_id, host, name, reason, expires, actor, _now()),
        )
        return {
            "host": host,
            "name": name,
            "reason": reason,
            "expires_at": expires,
            "actor": actor,
        }

    def unsuppress_vuln(self, engagement_id: str, host: str, name: str) -> bool:
        """Lift a suppression early (the lift is itself logged by deletion)."""
        self._require_scope(engagement_id, host)
        before = self._scalar(
            "SELECT COUNT(*) FROM vuln_suppressions WHERE engagement_id=? AND host=? AND name=?",
            (engagement_id, host, name),
        )
        self._write(
            "DELETE FROM vuln_suppressions WHERE engagement_id=? AND host=? AND name=?",
            (engagement_id, host, name),
        )
        return bool(before)

    def list_suppressions(self, engagement_id: str) -> list[dict[str, Any]]:
        rows = self._query(
            "SELECT host, name, reason, expires_at, actor, created_at"
            " FROM vuln_suppressions WHERE engagement_id=?"
            " ORDER BY created_at DESC, rowid DESC",
            (engagement_id,),
        )
        return [dict(r) for r in rows]

    def record_override(
        self,
        engagement_id: str,
        host: str,
        name: str,
        new_severity: str,
        vector: str,
        score: float,
        rationale: str,
        actor: str = "",
    ) -> dict[str, Any]:
        """Append one CVSS re-score with its audit trail (scope-enforced).

        The override is a new row, never an edit: the finding's original
        severity stays intact and every re-score is preserved in order.
        """
        self._require_scope(engagement_id, host)
        name = (name or "").strip()
        if not name:
            raise ValueError("name required")
        if new_severity not in SEVERITY_BANDS:
            raise ValueError(f"severity must be one of {', '.join(SEVERITY_BANDS)}")
        if not (vector or "").strip():
            raise ValueError("vector required")
        if not (rationale or "").strip():
            raise ValueError("rationale required")
        try:
            score_n = float(score)
        except (TypeError, ValueError) as exc:
            raise ValueError("score must be a number 0-10") from exc
        if not 0.0 <= score_n <= 10.0:
            raise ValueError("score must be a number 0-10")
        current = self._scalar(
            "SELECT severity FROM vulns WHERE engagement_id=? AND host=? AND name=?",
            (engagement_id, host, name),
        )
        if current is None:
            raise ValueError(f"unknown finding: {host} {name}")
        self._write(
            "INSERT INTO vuln_overrides (engagement_id, host, name, old_severity,"
            " new_severity, vector, score, rationale, actor, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                engagement_id,
                host,
                name,
                str(current),
                new_severity,
                vector.strip(),
                score_n,
                rationale.strip(),
                actor or "operator",
                _now(),
            ),
        )
        row = self._query(
            "SELECT * FROM vuln_overrides WHERE engagement_id=? AND host=?"
            " AND name=? ORDER BY id DESC LIMIT 1",
            (engagement_id, host, name),
        )
        return dict(row[0]) if row else {}

    def list_overrides(self, engagement_id: str) -> list[dict[str, Any]]:
        """Every re-score for the engagement, newest first (full history)."""
        rows = self._query(
            "SELECT * FROM vuln_overrides WHERE engagement_id=?"
            " ORDER BY created_at DESC, id DESC",
            (engagement_id,),
        )
        return [dict(r) for r in rows]

    def record_share(self, engagement_id: str, host: str, share: dict[str, Any]) -> int:
        """Record one enumerated SMB share (scope-enforced, read-only data)."""
        self._require_scope(engagement_id, host)
        name = str(share.get("name") or "").strip()
        if not name:
            return 0
        is_new = not self._exists(
            "SELECT 1 FROM shares WHERE engagement_id=? AND host=? AND share=?",
            (engagement_id, host, name),
        )
        self._write(
            "INSERT INTO shares (engagement_id, host, share, type, comment,"
            " access, first_seen) VALUES (?,?,?,?,?,?,?)"
            " ON CONFLICT(engagement_id, host, share) DO UPDATE SET"
            " comment=COALESCE(excluded.comment, shares.comment),"
            " access=COALESCE(excluded.access, shares.access)",
            (
                engagement_id,
                host,
                name,
                str(share.get("type") or ""),
                str(share.get("comment") or ""),
                str(share.get("access") or ""),
                _now(),
            ),
        )
        return int(is_new)

    def shares(self, engagement_id: str) -> list[dict[str, Any]]:
        rows = self._query(
            "SELECT host, share, type, comment, access, first_seen FROM shares"
            " WHERE engagement_id=? ORDER BY host, share",
            (engagement_id,),
        )
        return [dict(r) for r in rows]

    def suppressed_keys(
        self, engagement_id: str, now: str | None = None
    ) -> set[tuple[str, str]]:
        """(host, name) pairs with a live suppression as of `now`."""
        from datetime import UTC, datetime

        stamp = now or datetime.now(UTC).isoformat()
        rows = self._query(
            "SELECT host, name FROM vuln_suppressions"
            " WHERE engagement_id=? AND created_at <= ?"
            " AND (expires_at IS NULL OR expires_at > ?)",
            (engagement_id, stamp, stamp),
        )
        return {(r["host"], r["name"]) for r in rows}

    def effective_vulns(self, engagement_id: str) -> list[dict[str, Any]]:
        """Findings with live suppressions and the newest CVSS re-score applied."""
        hidden = self.suppressed_keys(engagement_id)
        latest: dict[tuple[str, str], dict[str, Any]] = {}
        for row in self._query(
            "SELECT * FROM vuln_overrides WHERE engagement_id=? ORDER BY id",
            (engagement_id,),
        ):
            latest[(row["host"], row["name"])] = dict(row)
        out = []
        for v in self.vulns(engagement_id):
            d = dict(v)
            key = (d.get("host"), d.get("name"))
            d["suppressed"] = key in hidden
            if key in latest:
                override = latest[key]
                d["original_severity"] = d.get("severity")
                d["severity"] = override["new_severity"]
                d["override"] = {
                    "original_severity": override["old_severity"],
                    "vector": override["vector"],
                    "score": override["score"],
                    "rationale": override["rationale"],
                    "actor": override["actor"],
                    "created_at": override["created_at"],
                }
            out.append(d)
        return sorted(out, key=lambda v: (v.get("host") or "", v.get("name") or ""))

    def _touch(self, engagement_id: str) -> None:
        self._write(
            "UPDATE engagements SET updated_at=? WHERE id=?", (_now(), engagement_id)
        )

    def touch(self, engagement_id: str) -> None:
        self._touch(engagement_id)

    # ---- attempt ledger ----------------------------------------------------

    def record_attempt(
        self,
        engagement_id: str,
        host: str,
        port: int,
        service: str,
        user: str,
        password: str,
        result: str,
        module: str | None = None,
    ) -> None:
        """Log one login attempt (hit or miss) so it is never repeated."""
        self._require_scope(engagement_id, host)
        self._write(
            "INSERT INTO attempts (engagement_id, host, port, service, user,"
            " password, result, module, at) VALUES (?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(engagement_id, host, port, service, user, password)"
            " DO UPDATE SET result=excluded.result, at=excluded.at",
            (
                engagement_id,
                host,
                int(port or 0),
                service or "",
                user,
                password,
                result,
                module,
                _now(),
            ),
        )

    def attempted_pairs(
        self, engagement_id: str
    ) -> set[tuple[str, int, str, str, str]]:
        rows = self._query(
            "SELECT host, port, service, user, password FROM attempts"
            " WHERE engagement_id=?",
            (engagement_id,),
        )
        return {
            (r["host"], r["port"], r["service"], r["user"], r["password"]) for r in rows
        }

    def attempts(self, engagement_id: str) -> list[dict[str, Any]]:
        rows = self._query(
            "SELECT * FROM attempts WHERE engagement_id=? ORDER BY at DESC",
            (engagement_id,),
        )
        return [dict(r) for r in rows]

    # ---- reads -------------------------------------------------------------

    def assets(self, engagement_id: str) -> list[dict[str, Any]]:
        rows = self._query(
            "SELECT * FROM assets WHERE engagement_id=? ORDER BY host", (engagement_id,)
        )
        out = []
        for r in rows:
            d = dict(r)
            d["technology"] = json.loads(d.get("technology") or "[]")
            d["services"] = self.services(engagement_id, d["host"])
            out.append(d)
        return out

    def services(
        self, engagement_id: str, host: str | None = None
    ) -> list[dict[str, Any]]:
        if host:
            rows = self._query(
                "SELECT * FROM services WHERE engagement_id=? AND host=?"
                " ORDER BY port",
                (engagement_id, host),
            )
        else:
            rows = self._query(
                "SELECT * FROM services WHERE engagement_id=? ORDER BY host, port",
                (engagement_id,),
            )
        return [dict(r) for r in rows]

    def credentials(self, engagement_id: str) -> list[dict[str, Any]]:
        rows = self._query(
            "SELECT * FROM credentials WHERE engagement_id=? ORDER BY first_seen",
            (engagement_id,),
        )
        out = []
        for r in rows:
            d = dict(r)
            d["verified"] = bool(self.store_has_access(engagement_id, d))
            d["hosts"] = self.access_hosts(
                engagement_id, d["user"], d["password"], d["service"]
            )
            out.append(d)
        return out

    def store_has_access(self, engagement_id: str, cred: dict[str, Any]) -> bool:
        return bool(
            self._scalar(
                "SELECT COUNT(*) FROM cred_access WHERE engagement_id=? AND user=?"
                " AND password=? AND service=? AND verified=1",
                (
                    engagement_id,
                    cred["user"],
                    cred["password"],
                    cred.get("service") or "",
                ),
            )
        )

    def access(self, engagement_id: str) -> list[dict[str, Any]]:
        """Every (credential, host) access pair — the lateral-movement ledger."""
        rows = self._query(
            "SELECT * FROM cred_access WHERE engagement_id=? ORDER BY first_seen",
            (engagement_id,),
        )
        return [dict(r) for r in rows]

    def access_hosts(
        self, engagement_id: str, user: str, password: str, service: str
    ) -> list[dict[str, Any]]:
        rows = self._query(
            "SELECT host, port, verified FROM cred_access WHERE engagement_id=?"
            " AND user=? AND password=? AND service=? AND verified=1"
            " ORDER BY first_seen",
            (engagement_id, user, password, service or ""),
        )
        return [dict(r) for r in rows]

    def verified_credentials(self, engagement_id: str) -> list[dict[str, Any]]:
        return [c for c in self.credentials(engagement_id) if c.get("verified")]

    def vulns(self, engagement_id: str) -> list[dict[str, Any]]:
        rows = self._query(
            "SELECT * FROM vulns WHERE engagement_id=? ORDER BY host, name",
            (engagement_id,),
        )
        return [dict(r) for r in rows]

    def summary(self, engagement_id: str) -> dict[str, Any]:
        creds = self.credentials(engagement_id)
        verified = [c for c in creds if c.get("verified")]
        access = [a for a in self.access(engagement_id) if a.get("verified")]
        return {
            "engagement_id": engagement_id,
            "assets": int(
                self._scalar(
                    "SELECT COUNT(*) FROM assets WHERE engagement_id=?",
                    (engagement_id,),
                )
                or 0
            ),
            "services": int(
                self._scalar(
                    "SELECT COUNT(*) FROM services WHERE engagement_id=?",
                    (engagement_id,),
                )
                or 0
            ),
            "vulns": int(
                self._scalar(
                    "SELECT COUNT(*) FROM vulns WHERE engagement_id=?", (engagement_id,)
                )
                or 0
            ),
            "credentials": len(creds),
            "verified_credentials": len(verified),
            "access_grants": len(access),
            # a credential reaching more than one host is the lateral-movement
            # signal; a single-host fan-out is just a login.
            "pivotable_credentials": sum(1 for c in verified if len(c["hosts"]) > 1),
            "pivot_hosts": len(
                {a["host"] for c in verified for a in c["hosts"]}
                - {c["hosts"][0]["host"] for c in verified if c["hosts"]}
            ),
            "objectives": int(
                self._scalar(
                    "SELECT COUNT(*) FROM crown_jewels WHERE engagement_id=?",
                    (engagement_id,),
                )
                or 0
            ),
            "coverage_entries": int(
                self._scalar(
                    "SELECT COUNT(*) FROM coverage WHERE engagement_id=?",
                    (engagement_id,),
                )
                or 0
            ),
        }

    def graph(self, engagement_id: str) -> dict[str, Any]:
        """hosts -> services, plus credential-access edges with provenance.

        Every `credential` edge below is backed by a login we actually verified
        and recorded in `cred_access`. Nothing here is inferred from "these hosts
        both run ssh" — a host appears in `reaches` only because the credential
        was accepted there. Unverified fan-out would be a guess, and this tool
        does not report guesses as reachability.
        """
        assets = self.assets(engagement_id)
        nodes = [
            {
                "id": a["host"],
                "label": a["host"],
                "type": "host",
                "os": a.get("os"),
                "vendor": a.get("vendor"),
                "service_count": len(a["services"]),
            }
            for a in assets
        ]
        edges = [
            {
                "source": s["host"],
                "target": f"{s['host']}:{s['port']}",
                "type": "service",
                "port": s["port"],
                "service": s.get("service"),
            }
            for s in self.services(engagement_id)
        ]
        for cred in self.credentials(engagement_id):
            if not cred.get("verified") or not cred["hosts"]:
                continue
            hosts = cred["hosts"]
            origin = hosts[0]["host"]
            label = f"{cred['user']}@{cred.get('service') or 'any'}"
            for access in hosts:
                edges.append(
                    {
                        "source": access["host"],
                        "target": label,
                        "type": "credential",
                        "user": cred["user"],
                        "service": cred.get("service"),
                        "verified": True,
                    }
                )
            if len(hosts) > 1:
                edges.append(
                    {
                        "source": origin,
                        "target": label,
                        "type": "pivot",
                        "user": cred["user"],
                        "service": cred.get("service"),
                        "reaches": sorted(h["host"] for h in hosts[1:]),
                        "verified": True,
                    }
                )
        return {
            "nodes": nodes,
            "edges": edges,
            "shares": self.shares(engagement_id),
            "summary": self.summary(engagement_id),
        }

    # ---- crown jewels / attack objectives ---------------------------------

    # ---- objectives (the documented, typed view of crown jewels) ----------

    def add_objective(
        self,
        engagement_id: str,
        host: str,
        *,
        label: str = "",
        kind: str = "host",
        criticality: str = "high",
    ) -> dict[str, Any]:
        """Declare an objective. It must be inside the authorized scope."""
        if not self.get_engagement(engagement_id):
            raise ValueError("unknown engagement")
        host = str(host or "").strip()
        if not host:
            raise ValueError("objective host is required")
        self._require_scope(engagement_id, host)
        kind = str(kind or "host").lower()
        if kind not in OBJECTIVE_KINDS:
            raise ValueError(f"kind must be one of {', '.join(OBJECTIVE_KINDS)}")
        criticality = str(criticality or "high").lower()
        if criticality not in CRITICALITIES:
            raise ValueError(f"criticality must be one of {', '.join(CRITICALITIES)}")
        label = str(label or "").strip() or host
        self._write(
            "INSERT INTO crown_jewels "
            "(id, engagement_id, host, label, value, kind, criticality, created_at) "
            "VALUES (?,?,?,?,?,?,?,?) "
            "ON CONFLICT(engagement_id, host, label) DO UPDATE SET "
            "kind=excluded.kind, criticality=excluded.criticality, "
            "value=excluded.value",
            (
                uuid.uuid4().hex[:12],
                engagement_id,
                host,
                label,
                _criticality_value(criticality),
                kind,
                criticality,
                _now(),
            ),
        )
        rows = self._query(
            "SELECT * FROM crown_jewels WHERE engagement_id=? AND host=? AND label=?",
            (engagement_id, host, label),
        )
        return dict(rows[0]) if rows else {}

    def objectives(self, engagement_id: str) -> list[dict[str, Any]]:
        rows = self._query(
            "SELECT * FROM crown_jewels WHERE engagement_id=? "
            "ORDER BY criticality, host, label",
            (engagement_id,),
        )
        return [dict(r) for r in rows]

    def delete_objective(self, engagement_id: str, host: str, label: str = "") -> bool:
        if label:
            sql = (
                "DELETE FROM crown_jewels WHERE engagement_id=? AND host=? AND label=?"
            )
            args: tuple[Any, ...] = (engagement_id, host, label)
            exists_sql = (
                "SELECT 1 FROM crown_jewels "
                "WHERE engagement_id=? AND host=? AND label=?"
            )
        else:
            sql = "DELETE FROM crown_jewels WHERE engagement_id=? AND host=?"
            args = (engagement_id, host)
            exists_sql = "SELECT 1 FROM crown_jewels WHERE engagement_id=? AND host=?"
        if not self._exists(exists_sql, args):
            return False
        self._write(sql, args)
        return True

    # ---- coverage ledger ---------------------------------------------------

    def record_coverage(
        self,
        engagement_id: str,
        host: str,
        risk_area: str,
        outcome: str,
        *,
        port: int = 0,
        reason: str = "",
        evidence_id: str = "",
        worker: str = "",
    ) -> dict[str, Any]:
        """Record what was actually tested — including a clean negative."""
        if not self.get_engagement(engagement_id):
            raise ValueError("unknown engagement")
        host = str(host or "").strip()
        if not host:
            raise ValueError("coverage host is required")
        self._require_scope(engagement_id, host)
        risk_area = str(risk_area or "").strip()
        if not risk_area:
            raise ValueError("risk_area is required")
        outcome = str(outcome or "").lower()
        if outcome not in COVERAGE_OUTCOMES:
            raise ValueError(f"outcome must be one of {', '.join(COVERAGE_OUTCOMES)}")
        port = int(port or 0)
        self._write(
            "INSERT INTO coverage "
            "(engagement_id, host, port, risk_area, outcome, reason, evidence_id, "
            "worker, updated_at) VALUES (?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(engagement_id, host, port, risk_area) DO UPDATE SET "
            "outcome=excluded.outcome, reason=excluded.reason, "
            "evidence_id=excluded.evidence_id, worker=excluded.worker, "
            "updated_at=excluded.updated_at",
            (
                engagement_id,
                host,
                port,
                risk_area,
                outcome,
                _text(reason, 2000),
                _text(evidence_id, 120),
                _text(worker, 80),
                _now(),
            ),
        )
        rows = self._query(
            "SELECT * FROM coverage WHERE engagement_id=? AND host=? AND port=? "
            "AND risk_area=?",
            (engagement_id, host, port, risk_area),
        )
        return dict(rows[0]) if rows else {}

    def coverage(self, engagement_id: str, host: str = "") -> list[dict[str, Any]]:
        if host:
            rows = self._query(
                "SELECT * FROM coverage WHERE engagement_id=? AND host=? "
                "ORDER BY host, port, risk_area",
                (engagement_id, host),
            )
        else:
            rows = self._query(
                "SELECT * FROM coverage WHERE engagement_id=? "
                "ORDER BY host, port, risk_area",
                (engagement_id,),
            )
        return [dict(r) for r in rows]

    def add_crown_jewel(
        self,
        engagement_id: str,
        host: str,
        label: str | None = None,
        value: int = 50,
    ) -> dict[str, Any]:
        eng = self.get_engagement(engagement_id)
        if not eng:
            raise ValueError("engagement not found")
        host = (host or "").strip()
        if not host:
            raise ValueError("host required")
        try:
            value = int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError("value must be an integer") from exc
        value = max(1, min(100, value))
        self._require_scope(engagement_id, host)
        label = (label or host).strip() or host
        cid = uuid.uuid4().hex[:12]
        ts = _now()
        try:
            self._write(
                "INSERT INTO crown_jewels (id, engagement_id, host, label, value, created_at)"
                " VALUES (?,?,?,?,?,?)",
                (cid, engagement_id, host, label, value, ts),
            )
        except Exception as exc:  # sqlite integrity error -> duplicate host
            raise ValueError(f"crown jewel already declared for {host}: {exc}") from exc
        rows = self._query("SELECT * FROM crown_jewels WHERE id=?", (cid,))
        return (
            dict(rows[0])
            if rows
            else {
                "id": cid,
                "engagement_id": engagement_id,
                "host": host,
                "label": label,
                "value": value,
                "created_at": ts,
            }
        )

    def list_crown_jewels(self, engagement_id: str) -> list[dict[str, Any]]:
        rows = self._query(
            "SELECT * FROM crown_jewels WHERE engagement_id=? ORDER BY created_at",
            (engagement_id,),
        )
        return [dict(r) for r in rows]

    def get_crown_jewel(
        self, engagement_id: str, crown_id: str
    ) -> dict[str, Any] | None:
        rows = self._query(
            "SELECT * FROM crown_jewels WHERE engagement_id=? AND id=?",
            (engagement_id, crown_id),
        )
        return dict(rows[0]) if rows else None

    def delete_crown_jewel(self, engagement_id: str, crown_id: str) -> bool:
        before = self._scalar(
            "SELECT COUNT(*) FROM crown_jewels WHERE engagement_id=? AND id=?",
            (engagement_id, crown_id),
        )
        self._write(
            "DELETE FROM crown_jewels WHERE engagement_id=? AND id=?",
            (engagement_id, crown_id),
        )
        return bool(before)

    # ---- lab watch ------------------------------------------------------

    def record_watch_snapshot(
        self,
        engagement_id: str,
        report: dict[str, Any] | None,
        source: str = "auto",
        retain: int | None = None,
    ) -> dict[str, Any]:
        """Snapshot the in-scope estate and diff it against the previous one.

        Out-of-scope hosts are dropped before canonicalizing, mirroring
        ingest_scan: a wide scan can never widen an engagement's history.
        Returns {snapshot_id, diff, summary, notable}.
        """
        from services import watch as watch_mod

        if not self.get_engagement(engagement_id):
            raise ValueError("unknown engagement")
        report = report or {}
        in_scope_hosts = [
            h
            for h in (report.get("hosts") or [])
            if h.get("address") and self.in_scope(engagement_id, h["address"])
        ]
        in_scope_vulns = [
            v
            for v in (report.get("vulns") or [])
            if v.get("host") and self.in_scope(engagement_id, v["host"])
        ]
        snap = watch_mod.canonicalize(
            {"hosts": in_scope_hosts, "vulns": in_scope_vulns}
        )
        prev_rows = self._query(
            "SELECT snapshot_json FROM watch_snapshots WHERE engagement_id=? ORDER BY created_at DESC, rowid DESC LIMIT 1",
            (engagement_id,),
        )
        prev = (
            watch_mod._restore_snapshot(json.loads(prev_rows[0]["snapshot_json"]))
            if prev_rows
            else None
        )
        diff = watch_mod.diff_snapshots(prev, snap)
        snap_id = uuid.uuid4().hex[:12]
        self._write(
            "INSERT INTO watch_snapshots (id, engagement_id, source, created_at, snapshot_json, diff_json, change_count)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                snap_id,
                engagement_id,
                source,
                _now(),
                json.dumps(watch_mod._jsonable_snapshot(snap)),
                json.dumps(diff),
                int(diff.get("change_count", 0)),
            ),
        )
        if retain is None:
            try:
                retain = self.get_watch_config(engagement_id)["retain"]
            except ValueError:
                retain = 30
        self._write(
            "DELETE FROM watch_snapshots WHERE id IN (SELECT id FROM watch_snapshots"
            " WHERE engagement_id=? ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?)",
            (engagement_id, retain),
        )
        self._touch(engagement_id)
        return {
            "snapshot_id": snap_id,
            "diff": diff,
            "summary": watch_mod.summarize(diff),
            "notable": bool(diff.get("notable")),
        }

    def watch_changes(
        self, engagement_id: str, limit: int = 20
    ) -> list[dict[str, Any]]:
        rows = self._query(
            "SELECT id, source, created_at, diff_json, change_count FROM watch_snapshots"
            " WHERE engagement_id=? ORDER BY created_at DESC, rowid DESC LIMIT ?",
            (engagement_id, limit),
        )
        out = []
        for r in rows:
            diff = json.loads(r["diff_json"] or "{}")
            if diff.get("first_baseline"):
                summary = "baseline recorded"
            else:
                summary = self._watch_summary(diff)
            out.append(
                {
                    "snapshot_id": r["id"],
                    "source": r["source"],
                    "created_at": r["created_at"],
                    "change_count": r["change_count"],
                    "summary": summary,
                    "diff": diff,
                }
            )
        return out

    @staticmethod
    def _watch_summary(diff: dict[str, Any]) -> str:
        from services import watch as watch_mod

        return watch_mod.summarize(diff)

    def watch_status(self, engagement_id: str) -> dict[str, Any]:
        total = self._scalar(
            "SELECT COUNT(*) FROM watch_snapshots WHERE engagement_id=?",
            (engagement_id,),
        )
        last = self._query(
            "SELECT created_at, source FROM watch_snapshots WHERE engagement_id=?"
            " ORDER BY created_at DESC, rowid DESC LIMIT 1",
            (engagement_id,),
        )
        changed = self._query(
            "SELECT created_at, diff_json FROM watch_snapshots WHERE engagement_id=?"
            " AND change_count > 0 ORDER BY created_at DESC, rowid DESC LIMIT 1",
            (engagement_id,),
        )
        last_change = None
        if changed:
            last_change = {
                "created_at": changed[0]["created_at"],
                "summary": self._watch_summary(
                    json.loads(changed[0]["diff_json"] or "{}")
                ),
            }
        return {
            "snapshots": total or 0,
            "last_pass_at": last[0]["created_at"] if last else None,
            "last_source": last[0]["source"] if last else None,
            "last_change": last_change,
            "config": self.get_watch_config(engagement_id),
        }

    WATCH_MODES = ("all", "notable", "off")
    DEFAULT_WATCH_RETAIN = 30

    def get_watch_config(self, engagement_id: str) -> dict[str, Any]:
        rows = self._query(
            "SELECT watch_mode, watch_retain, watch_interval, watch_last_scheduled"
            " FROM engagements WHERE id=?",
            (engagement_id,),
        )
        if not rows:
            raise ValueError("unknown engagement")
        mode = rows[0]["watch_mode"] or "notable"
        retain = rows[0]["watch_retain"] or self.DEFAULT_WATCH_RETAIN
        if mode not in self.WATCH_MODES:
            mode = "notable"
        try:
            retain = max(1, min(365, int(retain)))
        except (TypeError, ValueError):
            retain = self.DEFAULT_WATCH_RETAIN
        try:
            interval = max(0, min(86400, int(rows[0]["watch_interval"] or 0)))
        except (TypeError, ValueError):
            interval = 0
        last = rows[0]["watch_last_scheduled"]
        try:
            last = float(last) if last else None
        except (TypeError, ValueError):
            last = None
        return {
            "mode": mode,
            "retain": retain,
            "interval": interval,
            "last_scheduled": last,
        }

    def set_watch_config(
        self,
        engagement_id: str,
        mode: str | None = None,
        retain: int | None = None,
        interval: int | None = None,
    ) -> dict[str, Any]:
        if not self.get_engagement(engagement_id):
            raise ValueError("unknown engagement")
        cfg = self.get_watch_config(engagement_id)
        if mode is not None:
            if mode not in self.WATCH_MODES:
                raise ValueError(f"mode must be one of {list(self.WATCH_MODES)}")
            cfg["mode"] = mode
        if retain is not None:
            try:
                cfg["retain"] = max(1, min(365, int(retain)))
            except (TypeError, ValueError) as exc:
                raise ValueError(
                    "retain must be an integer number of snapshots"
                ) from exc
        if interval is not None:
            try:
                cfg["interval"] = max(0, min(86400, int(interval)))
            except (TypeError, ValueError) as exc:
                raise ValueError(
                    "interval must be an integer number of seconds (0 disables)"
                ) from exc
        self._write(
            "UPDATE engagements SET watch_mode=?, watch_retain=?, watch_interval=?"
            " WHERE id=?",
            (cfg["mode"], cfg["retain"], cfg["interval"], engagement_id),
        )
        self.prune_watch_snapshots(engagement_id, cfg["retain"])
        return cfg

    def record_scheduled_pass(self, engagement_id: str, when: float) -> None:
        self._write(
            "UPDATE engagements SET watch_last_scheduled=? WHERE id=?",
            (float(when), engagement_id),
        )

    def prune_watch_snapshots(self, engagement_id: str, retain: int) -> int:
        before = self._scalar(
            "SELECT COUNT(*) FROM watch_snapshots WHERE engagement_id=?",
            (engagement_id,),
        )
        self._write(
            "DELETE FROM watch_snapshots WHERE id IN (SELECT id FROM watch_snapshots"
            " WHERE engagement_id=? ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?)",
            (engagement_id, retain),
        )
        after = self._scalar(
            "SELECT COUNT(*) FROM watch_snapshots WHERE engagement_id=?",
            (engagement_id,),
        )
        return int(before or 0) - int(after or 0)

    def watch_trends(self, engagement_id: str, limit: int = 100) -> dict[str, Any]:
        """First-seen / last-seen timelines per host and service.

        Walks stored snapshots oldest-first; a host/service counts as present
        from its first snapshot appearance to its latest. Current presence
        comes from the newest snapshot.
        """
        from services import watch as watch_mod

        rows = self._query(
            "SELECT created_at, snapshot_json FROM watch_snapshots WHERE engagement_id=?"
            " ORDER BY created_at ASC, rowid ASC LIMIT ?",
            (engagement_id, limit),
        )
        hosts: dict[str, Any] = {}
        latest: set = set()
        for row in rows:
            snap = watch_mod._restore_snapshot(json.loads(row["snapshot_json"] or "{}"))
            at = row["created_at"]
            latest = set(snap.get("hosts", {}))
            for addr, host in snap.get("hosts", {}).items():
                h = hosts.setdefault(
                    addr, {"first_seen": at, "last_seen": at, "services": {}}
                )
                h["last_seen"] = at
                for (port, proto), svc in (host.get("services") or {}).items():
                    key = f"{port}/{proto}"
                    s = h["services"].setdefault(
                        key,
                        {
                            "first_seen": at,
                            "last_seen": at,
                            "service": svc.get("service"),
                        },
                    )
                    s["last_seen"] = at
        for addr, host in hosts.items():
            host["present"] = addr in latest
        return {"hosts": hosts, "snapshots_considered": len(rows)}


def _normalize_scope(scope: list[str] | None) -> list[Any]:
    """Accept bare IPs and CIDRs; return networks. Deduped, order-stable."""
    out: list[Any] = []
    for entry in scope or []:
        entry = str(entry).strip()
        if not entry:
            continue
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            # hostname entries are not enforceable as a network; keep them out
            # of the numeric scope but let the caller notice via validation
            continue
        if net not in out:
            out.append(net)
    return out


def parse_scope(text: str) -> list[str]:
    """Parse a human-entered scope string into a normalised CIDR list.

    Tokens split on commas and whitespace. Each one is parsed with
    ``ipaddress.ip_network(..., strict=False)``: a bare IPv4 address becomes
    ``/32``, a bare IPv6 address becomes ``/128``, and host bits inside a
    prefix are masked. Duplicate networks are dropped, keeping the first
    occurrence. An empty or whitespace-only string returns an empty list. A
    token that is not an IP or CIDR raises ``ValueError``.
    """
    seen: list[Any] = []
    for token in re.split(r"[,\s]+", text.strip()):
        if not token:
            continue
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError as exc:
            raise ValueError(f"scope entry is not an IP/CIDR: {token}") from exc
        if net not in seen:
            seen.append(net)
    return [str(net) for net in seen]


# ---- snapshot export / import ---------------------------------------------


def export_snapshot(store: EngagementStore, engagement_id: str) -> dict[str, Any]:
    """A portable snapshot of an engagement.

    Everything an engagement knows, in one JSON document: the engagement
    itself, the asset graph, credentials (and where they work), findings,
    the attempt ledger and the crown jewels. It is deliberately plain data so
    it can be diffed, archived, or handed to another operator.
    """
    engagement = store.get_engagement(engagement_id) or {}
    return {
        "format": "h4k-engagement",
        "version": 1,
        "exported_at": _now(),
        "engagement": {
            "name": engagement.get("name"),
            "scope": engagement.get("scope") or [],
            "notes": engagement.get("notes") or "",
        },
        "assets": store.assets(engagement_id),
        "services": store.services(engagement_id),
        "credentials": store.credentials(engagement_id),
        "access": store.access(engagement_id),
        "vulns": store.vulns(engagement_id),
        "attempts": store.attempts(engagement_id),
        "crown_jewels": store.list_crown_jewels(engagement_id),
    }


def import_snapshot(
    store: EngagementStore, engagement_id: str, snapshot: dict[str, Any]
) -> dict[str, Any]:
    """Merge a snapshot into an engagement, scope-checking every host.

    Hosts outside the engagement's authorized scope are skipped and reported
    rather than silently dropped or silently imported.
    """
    if not isinstance(snapshot, dict):
        raise ValueError("snapshot must be an object")
    if snapshot.get("format") not in (None, "h4k-engagement"):
        raise ValueError(f"unsupported snapshot format: {snapshot.get('format')}")

    added: dict[str, int] = {"assets": 0, "services": 0, "credentials": 0, "vulns": 0}
    skipped: list[str] = []

    for asset in snapshot.get("assets") or []:
        host = str(asset.get("host") or "")
        if not host:
            continue
        if not store.in_scope(engagement_id, host):
            skipped.append(host)
            continue
        try:
            store.upsert_asset(
                engagement_id,
                host,
                os=asset.get("os"),
                vendor=asset.get("vendor"),
                technology=asset.get("technology") or [],
            )
        except ScopeError:
            skipped.append(host)
            continue
        added["assets"] += 1

    for svc in snapshot.get("services") or []:
        host = str(svc.get("host") or "")
        port = svc.get("port")
        if not host or port is None:
            continue
        if not store.in_scope(engagement_id, host):
            skipped.append(host)
            continue
        store.upsert_service(
            engagement_id,
            host,
            {
                "port": int(port),
                "proto": svc.get("proto") or "tcp",
                "service": svc.get("service") or "",
                "state": svc.get("state") or "open",
                "info": svc.get("info") or "",
            },
        )
        added["services"] += 1

    for cred in snapshot.get("credentials") or []:
        user = str(cred.get("user") or "")
        password = str(cred.get("password") or "")
        service = cred.get("service") or ""
        if not user or not password:
            continue
        hosts = []
        for access in snapshot.get("access") or []:
            if (
                str(access.get("user")) == user
                and str(access.get("password")) == password
                and str(access.get("service") or "") == service
            ):
                hosts.append((str(access.get("host")), int(access.get("port") or 0)))
        if not hosts:
            hosts = (
                [(str(cred.get("host")), int(cred.get("port") or 0))]
                if cred.get("host")
                else []
            )
        for host, port in hosts:
            if not host or not store.in_scope(engagement_id, host):
                if host:
                    skipped.append(host)
                continue
            store.record_credential(
                engagement_id,
                user,
                password,
                service,
                origin_host=host,
                origin_port=port,
                verified=bool(cred.get("verified")),
            )
            added["credentials"] += 1

    for vuln in snapshot.get("vulns") or []:
        host = str(vuln.get("host") or "")
        name = str(vuln.get("name") or "")
        if not host or not name:
            continue
        if not store.in_scope(engagement_id, host):
            skipped.append(host)
            continue
        store.record_vuln(
            engagement_id,
            host,
            {
                "name": name,
                "severity": vuln.get("severity"),
                "cwe": vuln.get("cwe"),
                "module": vuln.get("module"),
                "reference": vuln.get("reference"),
            },
        )
        added["vulns"] += 1

    for jewel in snapshot.get("crown_jewels") or []:
        host = str(jewel.get("host") or "")
        if not host:
            continue
        if not store.in_scope(engagement_id, host):
            skipped.append(host)
            continue
        with suppress(ValueError):
            # already declared -> keep the existing one
            store.add_crown_jewel(
                engagement_id,
                host,
                jewel.get("label"),
                int(jewel.get("value") or 50),
            )

    return {
        "imported": added,
        "skipped_out_of_scope": sorted(set(skipped)),
    }
