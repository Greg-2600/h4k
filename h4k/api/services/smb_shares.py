"""SMB share enumerator (Backlog #7).

Read-only share/ACL inventory for a host you own: null-session
`smbclient -L` plus `smbmap` when available, parsed into structured
shares. With `engagement_id` the shares are recorded per host
(scope-enforced) and surfaced in the asset-graph payload.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable, Mapping
from typing import Any

logger = logging.getLogger("h4k.smb_shares")

MAX_DIGEST_ROWS = 40
MAX_FIELD_CHARS = 120
MAX_REPORTED_ERRORS = 20


def shares_digest_filename(engagement_id: str) -> str:
    """Stable Markdown download name; the id is already a hex token."""
    safe = "".join(c for c in str(engagement_id or "") if c.isalnum() or c in "-_")
    return f"h4k-shares-{safe or 'engagement'}.md"


def share_access_flags(access: Any) -> list[str]:
    """Classify a stored ``access`` string into read/write/no_access/unknown."""
    text = " ".join(str(access or "").upper().split())
    if not text:
        return ["unknown"]
    if "NO ACCESS" in text or text in ("NONE", "N/A", "NO"):
        return ["no_access"]
    flags: list[str] = []
    if "READ" in text or text in ("R", "RO", "RW"):
        flags.append("read")
    if "WRITE" in text or text in ("W", "RW"):
        flags.append("write")
    return flags or ["unknown"]


def build_shares_digest(
    shares: Iterable[Mapping[str, Any]] | None,
    *,
    engagement_id: str = "",
    name: str = "",
) -> dict[str, Any]:
    """Summarize stored SMB share ledger rows for a Markdown handoff.

    Only whitelisted inventory fields leave this function — a stray credential
    field on an input row is ignored. Rows are sorted deterministically, the
    rendered table is capped at ``MAX_DIGEST_ROWS`` and malformed rows are
    counted/reported rather than fatal. Pure: no store, clock or network.
    """
    rows: list[dict[str, Any]] = []
    errors: list[str] = []
    for index, share in enumerate(shares or ()):
        if not isinstance(share, Mapping):
            errors.append(f"shares[{index}]: not an object")
            continue
        host = str(share.get("host") or "").strip()
        share_name = str(share.get("share") or "").strip()
        if not host or not share_name:
            errors.append(f"shares[{index}]: host and share are required")
            continue
        access = str(share.get("access") or "").strip()
        rows.append(
            {
                "host": host,
                "share": share_name,
                "type": str(share.get("type") or "").strip(),
                "comment": str(share.get("comment") or "").strip(),
                "access": access,
                "flags": share_access_flags(access),
                "first_seen": str(share.get("first_seen") or "").strip(),
            }
        )
    rows.sort(
        key=lambda row: (
            row["host"].lower(),
            row["host"],
            row["share"].lower(),
            row["share"],
            row["type"].lower(),
            row["access"].lower(),
            row["comment"].lower(),
            row["first_seen"],
        )
    )
    access_summary = {
        "readable": sum(1 for row in rows if "read" in row["flags"]),
        "writable": sum(1 for row in rows if "write" in row["flags"]),
        "no_access": sum(1 for row in rows if row["flags"] == ["no_access"]),
        "unknown": sum(1 for row in rows if row["flags"] == ["unknown"]),
    }
    returned = min(len(rows), MAX_DIGEST_ROWS)
    return {
        "engagement_id": str(engagement_id or ""),
        "name": str(name or ""),
        "count": len(rows),
        "host_count": len({row["host"] for row in rows}),
        "access": access_summary,
        "rows": rows[:returned],
        "returned": returned,
        "truncated": len(rows) > returned,
        "skipped_rows": len(errors),
        "errors": errors[:MAX_REPORTED_ERRORS],
        "errors_truncated": len(errors) > MAX_REPORTED_ERRORS,
        "read_only": True,
    }


def _cell(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    """One Markdown table cell: whitespace collapsed, pipes/backticks tamed."""
    text = " ".join(str(value or "").split())
    return text.replace("|", "\\|").replace("`", "'")[:limit]


def render_digest(report: Mapping[str, Any]) -> str:
    """Render a ``build_shares_digest`` report as a bounded Markdown handoff."""
    engagement_id = str(report.get("engagement_id") or "")
    name = str(report.get("name") or "")
    count = int(report.get("count", 0))
    host_count = int(report.get("host_count", 0))
    access = report.get("access") or {}
    rows = report.get("rows") or []
    returned = int(report.get("returned", len(rows)))
    skipped = int(report.get("skipped_rows", 0))

    title = "# SMB share ledger digest"
    label = name or engagement_id
    if label:
        title += f" — {_cell(label)}"
    lines = [title, ""]
    if engagement_id or name:
        if name and engagement_id:
            lines.append(f"- Engagement: `{_cell(name)}` (`{_cell(engagement_id)}`)")
        else:
            lines.append(f"- Engagement: `{_cell(label)}`")
    lines += [
        f"- Hosts: {host_count}",
        f"- Shares: {count}",
        f"- Readable: {int(access.get('readable', 0))}",
        f"- Writable: {int(access.get('writable', 0))}",
        f"- No access: {int(access.get('no_access', 0))}",
        f"- Unknown access: {int(access.get('unknown', 0))}",
        f"- Shown: {returned} of {count}",
        "- Scope-safe: stored, scope-enforced ledger rows only — no credential material",
        "",
        f"## Shares ({count})",
        "",
    ]
    if rows:
        lines += [
            "| Host | Share | Type | Access | Flags | Comment | First seen |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
        for row in rows[:MAX_DIGEST_ROWS]:
            flags = ", ".join(str(flag) for flag in (row.get("flags") or []))
            lines.append(
                "| "
                + " | ".join(
                    [
                        _cell(row.get("host")),
                        _cell(row.get("share")),
                        _cell(row.get("type")),
                        _cell(row.get("access")),
                        _cell(flags),
                        _cell(row.get("comment")),
                        _cell(row.get("first_seen")),
                    ]
                )
                + " |"
            )
        if count > returned:
            lines.append(f"| … | {count - returned} more row(s) omitted | | | | | |")
    else:
        lines.append("No shares recorded.")

    if skipped:
        lines += ["", f"## Skipped rows ({skipped})", ""]
        errors = report.get("errors") or []
        for error in errors[:MAX_REPORTED_ERRORS]:
            lines.append(f"- {_cell(error)}")
        if report.get("errors_truncated"):
            lines.append(f"- … {skipped - MAX_REPORTED_ERRORS} more omitted")
    lines += [
        "",
        "_Read-only digest of the stored SMB share ledger — no credential "
        "material, no live calls, no clock._",
    ]
    return "\n".join(lines) + "\n"


def parse_smbclient(stdout: str) -> list[dict[str, str]]:
    """Parse `smbclient -L` share-table rows."""
    shares: list[dict[str, str]] = []
    in_table = False
    for line in (stdout or "").splitlines():
        if re.match(r"^\s*Sharename\s+Type\s+Comment", line):
            in_table = True
            continue
        if not in_table:
            continue
        if re.match(r"^\s*[-_ ]{3,}", line) or not line.strip():
            continue
        if re.match(
            r"^(Server|Workgroup|SMB|session|Anonymous|Enter|Connection|Reconnecting|protocol|OS=|Domain=|\s*$)",
            line,
        ):
            break
        parts = re.split(r"\s{2,}|\t+", line.strip(), maxsplit=2)
        if len(parts) >= 2 and parts[0] not in ("Sharename",):
            shares.append(
                {
                    "name": parts[0],
                    "type": parts[1] if len(parts) > 1 else "",
                    "comment": parts[2] if len(parts) > 2 else "",
                }
            )
    return shares


def parse_smbmap(stdout: str) -> list[dict[str, str]]:
    """Parse `smbmap -H` share rows (permission + name columns)."""
    shares: list[dict[str, str]] = []
    for line in (stdout or "").splitlines():
        if not line.strip() or line.lstrip().startswith(("[", "+", "-", "=")):
            continue
        parts = re.split(r"\t+|\s{2,}", line.strip(), maxsplit=2)
        if len(parts) < 2:
            continue
        access, name = parts[0].strip(), parts[1].strip()
        if not re.fullmatch(r"[A-Za-z\-? ]+", access):
            continue
        if name.lower() in (
            "share",
            "name",
            "permissions",
            "comment",
            "disk",
            "working",
            "----",
            "-----------",
        ):
            continue
        if "/" in name or "\\" in name or "." in name:
            continue
        shares.append(
            {
                "name": name,
                "type": "Disk",
                "comment": parts[2].strip() if len(parts) > 2 else "",
                "access": access,
            }
        )
    return shares


def _merge(
    base: list[dict[str, str]], extra: list[dict[str, str]]
) -> list[dict[str, str]]:
    by_name = {s["name"]: dict(s) for s in base}
    for s in extra:
        if s["name"] in by_name:
            for key, val in s.items():
                if val and not by_name[s["name"]].get(key):
                    by_name[s["name"]][key] = val
        else:
            by_name[s["name"]] = dict(s)
    return sorted(by_name.values(), key=lambda s: s["name"])


def enumerate_shares(  # nosec B107 - user/password are optional operator args, never baked-in secrets
    target: str, user: str = "", password: str = ""
) -> dict[str, Any]:
    """Enumerate SMB shares on one host (read-only, null session default)."""
    from services.toolkit import ToolkitRunner

    runner = ToolkitRunner()
    tools: list[dict[str, Any]] = []
    all_shares: list[dict[str, str]] = []

    smb_argv = ["smbclient", "-L", f"//{target}", "-N", "-g"]
    if user:
        smb_argv = [
            "smbclient",
            "-L",
            f"//{target}",
            "-U",
            f"{user}%{password}" if password else user,
            "-g",
        ]
    out = runner.run_tool("smbclient", smb_argv, timeout=60)
    tools.append(out)
    if out.get("status") == "ok":
        all_shares = _merge(all_shares, parse_smbclient(out.get("stdout", "")))

    map_argv = ["smbmap", "-H", target]
    if user:
        map_argv += ["-u", user] + (["-p", password] if password else [])
    else:
        map_argv += ["-u", "anonymous"]
    out = runner.run_tool("smbmap", map_argv, timeout=60)
    tools.append(out)
    if out.get("status") == "ok":
        all_shares = _merge(all_shares, parse_smbmap(out.get("stdout", "")))

    ok = any(t.get("status") == "ok" for t in tools)
    return {
        "target": target,
        "shares": all_shares,
        "count": len(all_shares),
        "tools": tools,
        "success": ok,
    }


def sandbox_shares(target: str) -> dict[str, Any]:
    """Deterministic offline stand-in (sandbox/e2e only)."""
    shares = [
        {
            "name": "ADMIN$",
            "type": "Disk",
            "comment": "Remote Admin",
            "access": "NO ACCESS",
        },
        {
            "name": "C$",
            "type": "Disk",
            "comment": "Default share",
            "access": "NO ACCESS",
        },
        {
            "name": "public",
            "type": "Disk",
            "comment": "lab drop",
            "access": "READ ONLY",
        },
    ]
    return {
        "target": target,
        "shares": shares,
        "count": len(shares),
        "tools": [{"tool": "smbclient", "status": "sandbox"}],
        "success": True,
        "sandbox": True,
    }
