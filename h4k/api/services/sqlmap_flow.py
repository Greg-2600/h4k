"""SQLmap tamper flow — dump → ledger (Backlog #40, explicit only).

A tamper-aware scan (``--tamper``) plus a dump whose tables are parsed
into rows, not left as a wall of text. Flag-shaped values become flag
leads; user/password-looking column pairs become *unverified*
credentials (the propagation engine only replays verified ones, so a
dump can never widen access by itself). Every step is explicit:
nothing scans, dumps or records without the operator pressing its
button.
"""

from __future__ import annotations

import logging
import re
from typing import Any

logger = logging.getLogger("h4k.sqlmap_flow")

# Curated tamper scripts (sqlmap's own names). Offered as a checklist,
# never applied implicitly.
TAMPERS = [
    "space2comment",
    "between",
    "randomcase",
    "charencode",
    "equaltolike",
    "space2plus",
    "unmagicquotes",
    "apostrophemask",
    "appendnullbyte",
    "base64encode",
]

_FLAG_RE = re.compile(r"(?:CTF|FLAG|flag)\{[^}\s]{1,200}\}")
_PLACEHOLDERS = {"", "<blank>", "null", "none", "n/a"}


def parse_dump_tables(stdout: str) -> list[dict[str, Any]]:
    """Parse ``sqlmap --dump`` table blocks into ``{database, table, rows}``.

    sqlmap prints ``Database: X`` and ``Table: Y [N entries]`` headers
    followed by a bordered header row and one bordered row per record.
    It also sometimes puts both headers on one line, so both shapes are
    accepted.
    """
    tables: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    pending_db = ""
    columns: list[str] = []
    for line in (stdout or "").splitlines():
        match = re.match(r"Database:\s*(\S+)\s+Table:\s*(\S+)", line)
        if match:
            pending_db = match.group(1)
            current = {
                "database": match.group(1),
                "table": match.group(2).strip("[]"),
                "columns": [],
                "rows": [],
            }
            tables.append(current)
            columns = []
            continue
        match = re.match(r"Database:\s*(\S+)\s*$", line)
        if match:
            pending_db = match.group(1)
            continue
        match = re.match(r"Table:\s*(\S+)", line)
        if match:
            current = {
                "database": pending_db,
                "table": match.group(1).strip("[]"),
                "columns": [],
                "rows": [],
            }
            tables.append(current)
            columns = []
            continue
        if current is None:
            continue
        stripped = line.strip()
        if not stripped or stripped[0] not in "+|":
            continue
        if stripped[0] == "+":
            continue  # border row
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if not columns:
            columns = cells
            current["columns"] = list(columns)
        elif len(cells) == len(columns):
            current["rows"].append(dict(zip(columns, cells, strict=True)))
    return [table for table in tables if table.get("rows")]


def extract_flags(tables: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Flag-shaped values hiding in dumped rows."""
    found: list[dict[str, str]] = []
    for table in tables:
        for row in table.get("rows", []):
            for key, value in row.items():
                for match in _FLAG_RE.findall(str(value)):
                    found.append(
                        {
                            "value": match,
                            "column": str(key),
                            "table": str(table.get("table", "")),
                        }
                    )
    return found


def extract_creds(tables: list[dict[str, Any]]) -> list[dict[str, str]]:
    """User/password-looking column pairs (returned UNVERIFIED)."""
    found: list[dict[str, str]] = []
    for table in tables:
        cols = {str(column).lower(): str(column) for column in table["columns"]}
        user_col = next(
            (
                cols[key]
                for key in cols
                if key in ("user", "username", "login", "name", "email")
            ),
            None,
        )
        pass_col = next(
            (
                cols[key]
                for key in cols
                if key in ("password", "passwd", "pass", "pwd", "secret")
            ),
            None,
        )
        if not user_col or not pass_col:
            continue
        seen: set[tuple[str, str]] = set()
        for row in table.get("rows", []):
            user = str(row.get(user_col, "") or "").strip()
            password = str(row.get(pass_col, "") or "").strip()
            if (
                user.lower() not in _PLACEHOLDERS
                and password.lower() not in _PLACEHOLDERS
                and (user, password) not in seen
            ):
                seen.add((user, password))
                found.append(
                    {
                        "user": user,
                        "password": password,
                        "table": str(table.get("table", "")),
                    }
                )
    return found


def ledger(
    store: Any, engagement_id: str, host: str, tables: list[dict[str, Any]]
) -> dict[str, Any]:
    """Record dump loot: flags as flags, creds as UNVERIFIED credentials."""
    if not store.get_engagement(engagement_id):
        raise ValueError("unknown engagement")
    from services.flags import FlagStore

    flags = extract_flags(tables)
    creds = extract_creds(tables)
    before = len(FlagStore().list_flags(engagement_id))
    for flag in flags:
        try:
            FlagStore().record(
                engagement_id,
                flag["value"],
                host=host,
                note=f"sqlmap dump:{flag['table']}.{flag['column']}",
            )
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("flag ledger failed: %s", exc)
    recorded_flags = len(FlagStore().list_flags(engagement_id)) - before
    recorded_creds = 0
    for cred in creds:
        try:
            recorded_creds += store.record_credential(
                engagement_id,
                cred["user"],
                cred["password"],
                "dumped",
                origin_host=host,
                verified=False,
            )
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("cred ledger failed: %s", exc)
            break
    return {
        "tables": len(tables),
        "flags": recorded_flags,
        "credentials": recorded_creds,
        "flag_values": [flag["value"] for flag in flags],
    }


def sandbox_dump() -> dict[str, Any]:
    """Deterministic offline stand-in (sandbox/e2e only)."""
    stdout = (
        "Database: labdb\nTable: users [2 entries]\n"
        "+----+-------+----------+\n| id | user  | password |\n+----+-------+----------+\n"
        "| 1  | admin | s3cret!  |\n| 2  | bob   | hunter2  |\n+----+-------+----------+\n"
        "Database: labdb\nTable: flags [1 entry]\n"
        "+----+------------+\n| id | value      |\n+----+------------+\n"
        "| 1  | CTF{sq1m4p} |\n+----+------------+\n"
    )
    tables = parse_dump_tables(stdout)
    return {
        "stdout": stdout,
        "stderr": "",
        "rc": 0,
        "success": True,
        "timed_out": False,
        "tables": tables,
        "sandbox": True,
    }


def run_tamper_scan(url: str, tampers: list[str], **kwargs: Any) -> dict[str, Any]:
    """Explicit tamper-aware sqlmap scan (validates tamper names)."""
    from services.sqlmap import SQLMapService

    unknown = [tamper for tamper in tampers if tamper not in TAMPERS]
    if unknown:
        raise ValueError(f"unknown tamper script(s): {', '.join(unknown)}")
    argv = ["sqlmap", "-u", url]
    if tampers:
        argv += ["--tamper", ",".join(tampers)]
    argv.append("--batch")
    return SQLMapService()._run(  # pylint: disable=protected-access
        argv, timeout=int(kwargs.get("timeout", 300)) + 60
    )


def dump_tables(url: str, **kwargs: Any) -> dict[str, Any]:
    """Explicit tamper-aware dump; returns the raw run plus parsed tables."""
    from services.sqlmap import SQLMapService

    tampers = list(kwargs.get("tampers") or [])
    unknown = [tamper for tamper in tampers if tamper not in TAMPERS]
    if unknown:
        raise ValueError(f"unknown tamper script(s): {', '.join(unknown)}")
    argv = ["sqlmap", "-u", url, "--dump", "--batch"]
    if tampers:
        argv += ["--tamper", ",".join(tampers)]
    if kwargs.get("database"):
        argv += ["-D", str(kwargs["database"])]
    if kwargs.get("tables"):
        argv += ["-T", ",".join(str(t) for t in kwargs["tables"])]
    result = SQLMapService()._run(  # pylint: disable=protected-access
        argv, timeout=int(kwargs.get("timeout", 300)) + 60
    )
    return {
        **result,
        "tables": parse_dump_tables(result.get("stdout", "")),
    }
