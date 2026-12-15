"""Finding workflow: bulk ops, tags, saved filters, threads and kanban (Backlog #84).

Deterministic, offline workflow helpers over findings an engagement already
holds. The service never persists anything and never reads the wall clock:
findings, operations, filters and comments are all supplied by the operator in
one request, and the response is the resulting board plus per-operation results.

* **Bulk operations** — tag/untag, suppress/unsuppress, assign, move status and
  set a due date across N finding ids in one ordered pass, with per-finding
  changed fields and errors for unknown ids.
* **Saved filters** — named criteria (tags/status/severity/owner/host/text/
  suppressed/overdue) evaluated against the final findings.
* **Per-finding threads** — normalised comments with author/ts/body, appended by
  a ``comment`` operation; timestamps default to the derived ``as_of`` date.
* **Owner + due dates + kanban** — todo/doing/done columns sorted by severity,
  due date and id, with overdue/unassigned counts.

Sandbox mode returns a deterministic canned board. No network, model, tool,
filesystem write or external dataset is used.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import date, datetime
from typing import Any

LIMITATIONS = (
    "Offline finding-workflow aid only: findings, operations, filters and "
    "comments are supplied by the operator and nothing is persisted, so this "
    "is a what-if board rather than a ticketing system. Dates are calendar "
    "arithmetic over supplied values (never the wall clock), comments are "
    "returned as operator text without secret redaction, and no network, "
    "model, tool, external dataset or wall-clock read is used."
)

MAX_FINDINGS = 2000
MAX_OPERATIONS = 500
MAX_FILTERS = 100
MAX_COMMENTS = 2000
MAX_TAGS = 50
MAX_TAG_LEN = 40
MAX_COMMENT_BODY = 4000
MAX_DIGEST_ROWS = 40
DIGEST_FILENAME = "h4k-finding-workflow.md"
DEFAULT_AS_OF = date(2020, 1, 1)

STATUSES = ("todo", "doing", "done")
STATUS_LABELS = {"todo": "To do", "doing": "Doing", "done": "Done"}
STATUS_ALIASES = {
    "open": "todo",
    "new": "todo",
    "backlog": "todo",
    "to_do": "todo",
    "to-do": "todo",
    "todo": "todo",
    "in_progress": "doing",
    "in-progress": "doing",
    "progress": "doing",
    "doing": "doing",
    "closed": "done",
    "fixed": "done",
    "resolved": "done",
    "mitigated": "done",
    "done": "done",
}

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
SEVERITY_RANK = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
    "UNKNOWN": 5,
}
SEVERITY_ALIASES = {
    "INFORMATIONAL": "INFO",
    "INFORMATION": "INFO",
    "MED": "MEDIUM",
    "CRIT": "CRITICAL",
}

ACTIONS = (
    "tag",
    "untag",
    "suppress",
    "unsuppress",
    "assign",
    "status",
    "due",
    "comment",
)

_TAG_RE = re.compile(r"[^a-z0-9._:-]+")
_TRUE = {"1", "true", "yes", "y", "on", "suppressed"}


def _text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _to_date(value: Any, field: str) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    text = _text(value, 40)
    if not text:
        raise ValueError(f"{field} is required")
    try:
        return date.fromisoformat(text[:10])
    except ValueError as exc:
        raise ValueError(f"invalid {field} date {text!r}") from exc


def _to_ts(value: Any, default: date) -> str:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    text = _text(value, 40)
    if not text:
        return default.isoformat()
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).isoformat()
    except ValueError:
        try:
            return date.fromisoformat(text[:10]).isoformat()
        except ValueError as exc:
            raise ValueError(f"invalid comment timestamp {text!r}") from exc


def _severity(value: Any) -> str:
    label = _text(value, 40).upper()
    label = SEVERITY_ALIASES.get(label, label)
    return label if label in SEVERITIES else "UNKNOWN"


def _status(value: Any, *, strict: bool) -> str:
    label = _text(value, 40).lower()
    if not label:
        return "todo"
    if label in STATUS_ALIASES:
        return STATUS_ALIASES[label]
    if strict:
        raise ValueError(f"unknown status {label!r}")
    return "todo"


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return _text(value, 20).lower() in _TRUE


def _parse_tags(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        parts: list[Any] = value.split(",")
    elif isinstance(value, (list, tuple, set)):
        parts = list(value)
    else:
        raise ValueError("tags must be a list or a comma-separated string")
    tags: list[str] = []
    for part in parts:
        tag = _TAG_RE.sub("-", _text(part, MAX_TAG_LEN * 2).lower()).strip("-")
        tag = tag[:MAX_TAG_LEN].strip("-")
        if tag and tag not in tags:
            tags.append(tag)
    return tags[:MAX_TAGS]


def _normalize_comment(value: Any, default: date) -> dict[str, str]:
    if isinstance(value, str):
        body = _text(value, MAX_COMMENT_BODY)
        author = ""
        ts = _to_ts(None, default)
    elif isinstance(value, dict):
        body = _text(
            value.get("body") or value.get("text") or value.get("comment"),
            MAX_COMMENT_BODY,
        )
        author = _text(value.get("author") or value.get("owner"), 120)
        ts = _to_ts(value.get("ts") or value.get("at"), default)
    else:
        raise ValueError("comment must be an object or string")
    if not body:
        raise ValueError("comment body is required")
    return {"author": author, "ts": ts, "body": body}


def _normalize_comments(value: Any, default: date) -> list[dict[str, str]]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValueError("comments must be a list")
    if len(value) > MAX_COMMENTS:
        raise ValueError(f"at most {MAX_COMMENTS} comments are accepted")
    return [_normalize_comment(item, default) for item in value]


def _raw_as_of(findings: list[Any]) -> date:
    candidates: list[date] = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        for key in ("due_at", "due", "opened_at", "created_at", "updated_at"):
            raw = item.get(key)
            if not raw:
                continue
            try:
                candidates.append(_to_date(raw, key))
            except ValueError:
                continue
        comments = item.get("comments") or item.get("thread") or []
        if isinstance(comments, (list, tuple)):
            for comment in comments:
                if not isinstance(comment, dict):
                    continue
                raw = comment.get("ts") or comment.get("at")
                if not raw:
                    continue
                try:
                    candidates.append(_to_date(raw, "comment ts"))
                except ValueError:
                    continue
    return max(candidates) if candidates else DEFAULT_AS_OF


def _finding_id(item: dict[str, Any], index: int) -> str:
    for key in ("id", "finding_id", "key"):
        value = _text(item.get(key), 120)
        if value:
            return value
    return f"F-{index + 1}"


def normalize_findings(findings: list[Any], as_of: date) -> list[dict[str, Any]]:
    if not isinstance(findings, list):
        raise ValueError("findings must be a list")
    if len(findings) > MAX_FINDINGS:
        raise ValueError(f"at most {MAX_FINDINGS} findings are accepted")
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(findings):
        if not isinstance(item, dict):
            raise ValueError(f"findings[{index}] must be an object")
        fid = _finding_id(item, index)
        if fid in seen:
            raise ValueError(f"duplicate finding id {fid!r}")
        seen.add(fid)
        raw_status = _text(item.get("status"), 40).lower()
        suppressed = _as_bool(item.get("suppressed"))
        if raw_status == "suppressed":
            suppressed = True
        status = _status(item.get("status"), strict=False)
        due = ""
        raw_due = item.get("due_at") or item.get("due")
        if raw_due:
            due = _to_date(raw_due, "due_at").isoformat()
        opened = ""
        raw_opened = item.get("opened_at") or item.get("created_at")
        if raw_opened:
            opened = _to_date(raw_opened, "opened_at").isoformat()
        reason = _text(
            item.get("suppression_reason") or item.get("reason") if suppressed else "",
            400,
        )
        rows.append(
            {
                "id": fid,
                "name": _text(
                    item.get("name")
                    or item.get("title")
                    or item.get("rule")
                    or item.get("detail"),
                    200,
                )
                or fid,
                "severity": _severity(item.get("severity")),
                "host": _text(item.get("host"), 200),
                "cwe": _text(item.get("cwe"), 40),
                "tags": _parse_tags(item.get("tags")),
                "status": status,
                "owner": _text(item.get("owner") or item.get("assignee"), 120),
                "due_at": due,
                "opened_at": opened,
                "suppressed": suppressed,
                "suppression_reason": reason,
                "comments": _normalize_comments(
                    item.get("comments") or item.get("thread"), as_of
                ),
            }
        )
    return rows


def _target_ids(operation: dict[str, Any], all_ids: list[str]) -> list[str]:
    if _as_bool(operation.get("all")):
        return list(all_ids)
    raw = (
        operation.get("finding_ids") or operation.get("ids") or operation.get("targets")
    )
    if raw is None:
        return []
    if isinstance(raw, str):
        return [_text(raw, 120)] if _text(raw, 120) else []
    if isinstance(raw, (list, tuple, set)):
        return [text for text in (_text(v, 120) for v in raw) if text]
    raise ValueError("finding_ids must be a list or string")


def _apply_operation(
    finding: dict[str, Any],
    action: str,
    operation: dict[str, Any],
    as_of: date,
) -> list[str]:
    value = operation.get("value")
    changed: list[str] = []
    if action in {"tag", "untag"}:
        tags = _parse_tags(value if value is not None else operation.get("tags"))
        if not tags:
            raise ValueError(f"{action} requires a tag value")
        if action == "tag":
            for tag in tags:
                if tag not in finding["tags"]:
                    finding["tags"].append(tag)
                    changed.append("tags")
        else:
            before = list(finding["tags"])
            finding["tags"] = [tag for tag in finding["tags"] if tag not in tags]
            if finding["tags"] != before:
                changed.append("tags")
    elif action == "suppress":
        finding["suppressed"] = True
        reason = _text(operation.get("reason") or value, 400)
        if reason:
            finding["suppression_reason"] = reason
        changed.append("suppressed")
    elif action == "unsuppress":
        finding["suppressed"] = False
        finding["suppression_reason"] = ""
        changed.append("suppressed")
    elif action == "assign":
        raw = value if value is not None else operation.get("owner")
        owner = _text(raw, 120)
        if finding["owner"] != owner:
            finding["owner"] = owner
            changed.append("owner")
    elif action == "status":
        status = _status(
            value if value is not None else operation.get("status"), strict=True
        )
        if finding["status"] != status:
            finding["status"] = status
            changed.append("status")
    elif action == "due":
        raw = value if value is not None else operation.get("due_at")
        due = _to_date(raw, "due_at").isoformat() if raw else ""
        if finding["due_at"] != due:
            finding["due_at"] = due
            changed.append("due_at")
    elif action == "comment":
        comment = _normalize_comment(
            {
                "body": value if value is not None else operation.get("body"),
                "author": operation.get("author"),
                "ts": operation.get("ts"),
            },
            as_of,
        )
        finding["comments"].append(comment)
        changed.append("comments")
    return sorted(set(changed))


def apply_operations(
    findings: list[dict[str, Any]], operations: list[Any], as_of: date
) -> dict[str, Any]:
    if not isinstance(operations, list):
        raise ValueError("operations must be a list")
    if len(operations) > MAX_OPERATIONS:
        raise ValueError(f"at most {MAX_OPERATIONS} operations are accepted")
    by_id = {finding["id"]: finding for finding in findings}
    all_ids = [finding["id"] for finding in findings]
    results: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    changed_ids: list[str] = []
    applied = 0
    for index, operation in enumerate(operations):
        if not isinstance(operation, dict):
            raise ValueError(f"operations[{index}] must be an object")
        action = _text(operation.get("action"), 40).lower()
        if action not in ACTIONS:
            raise ValueError(f"operations[{index}] has unknown action {action!r}")
        ids = _target_ids(operation, all_ids)
        if not ids:
            errors.append(
                {
                    "index": index,
                    "action": action,
                    "error": "no finding_ids supplied",
                }
            )
            continue
        changed_here: list[str] = []
        failed_here = 0
        for fid in ids:
            finding = by_id.get(fid)
            if finding is None:
                failed_here += 1
                errors.append(
                    {
                        "index": index,
                        "action": action,
                        "finding_id": fid,
                        "error": "unknown finding",
                    }
                )
                continue
            changed = _apply_operation(finding, action, operation, as_of)
            if changed:
                changed_here.append(fid)
                if fid not in changed_ids:
                    changed_ids.append(fid)
        if changed_here:
            applied += 1
        if failed_here and not changed_here:
            continue
        results.append(
            {
                "index": index,
                "action": action,
                "finding_ids": ids,
                "changed": changed_here,
            }
        )
    return {
        "operations": len(operations),
        "applied": applied,
        "failed": len(errors),
        "changed_findings": changed_ids,
        "results": results,
        "errors": errors,
    }


def _is_overdue(finding: dict[str, Any], as_of: date) -> bool:
    if finding["status"] == "done" or finding["suppressed"] or not finding["due_at"]:
        return False
    return date.fromisoformat(finding["due_at"]) < as_of


def _criteria(raw: dict[str, Any]) -> dict[str, Any]:
    criteria: dict[str, Any] = {}
    if raw.get("tags") is not None:
        criteria["tags"] = _parse_tags(raw.get("tags"))
    if raw.get("status") is not None:
        values = raw.get("status")
        if isinstance(values, str):
            values = [values]
        if not isinstance(values, (list, tuple, set)):
            raise ValueError("filter status must be a list or string")
        criteria["status"] = [_status(v, strict=True) for v in values]
    if raw.get("severity") is not None:
        values = raw.get("severity")
        if isinstance(values, str):
            values = [values]
        if not isinstance(values, (list, tuple, set)):
            raise ValueError("filter severity must be a list or string")
        criteria["severity"] = [_severity(v) for v in values]
    if raw.get("owner") is not None:
        criteria["owner"] = _text(raw.get("owner"), 120).lower()
    if raw.get("host") is not None:
        criteria["host"] = _text(raw.get("host"), 200).lower()
    if raw.get("text") is not None:
        criteria["text"] = _text(raw.get("text"), 200).lower()
    if raw.get("suppressed") is not None:
        criteria["suppressed"] = _as_bool(raw.get("suppressed"))
    if raw.get("overdue") is not None:
        criteria["overdue"] = _as_bool(raw.get("overdue"))
    return criteria


def _matches(finding: dict[str, Any], criteria: dict[str, Any], as_of: date) -> bool:
    if "tags" in criteria and any(
        tag not in finding["tags"] for tag in criteria["tags"]
    ):
        return False
    if "status" in criteria and finding["status"] not in criteria["status"]:
        return False
    if "severity" in criteria and finding["severity"] not in criteria["severity"]:
        return False
    if "owner" in criteria and finding["owner"].lower() != criteria["owner"]:
        return False
    if "host" in criteria and finding["host"].lower() != criteria["host"]:
        return False
    if "suppressed" in criteria and finding["suppressed"] != criteria["suppressed"]:
        return False
    if "overdue" in criteria and _is_overdue(finding, as_of) != criteria["overdue"]:
        return False
    if "text" in criteria:
        haystack = " ".join(
            [finding["name"], finding["owner"], " ".join(finding["tags"])]
            + [comment["body"] for comment in finding["comments"]]
        ).lower()
        if criteria["text"] not in haystack:
            return False
    return True


def evaluate_filters(
    findings: list[dict[str, Any]], filters: list[Any], as_of: date
) -> list[dict[str, Any]]:
    if not isinstance(filters, list):
        raise ValueError("filters must be a list")
    if len(filters) > MAX_FILTERS:
        raise ValueError(f"at most {MAX_FILTERS} filters are accepted")
    rows: list[dict[str, Any]] = []
    for index, item in enumerate(filters):
        if not isinstance(item, dict):
            raise ValueError(f"filters[{index}] must be an object")
        name = _text(item.get("name") or item.get("id"), 120) or f"filter-{index + 1}"
        criteria = _criteria(item)
        ids = [
            finding["id"] for finding in findings if _matches(finding, criteria, as_of)
        ]
        rows.append(
            {
                "name": name,
                "criteria": criteria,
                "count": len(ids),
                "finding_ids": ids,
            }
        )
    return rows


def build_threads(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    threads: list[dict[str, Any]] = []
    for finding in findings:
        if not finding["comments"]:
            continue
        comments = sorted(
            finding["comments"],
            key=lambda comment: (
                comment["ts"],
                comment["author"],
                comment["body"],
            ),
        )
        threads.append(
            {
                "finding_id": finding["id"],
                "name": finding["name"],
                "count": len(comments),
                "comments": comments,
            }
        )
    return threads


def _card_key(finding: dict[str, Any]) -> tuple[int, str, str]:
    due = finding["due_at"] or "9999-12-31"
    return (SEVERITY_RANK.get(finding["severity"], 5), due, finding["id"])


def kanban_board(findings: list[dict[str, Any]]) -> dict[str, Any]:
    columns: list[dict[str, Any]] = []
    by_status: dict[str, int] = {}
    for status in STATUSES:
        items = [finding for finding in findings if finding["status"] == status]
        items.sort(key=_card_key)
        ids = [finding["id"] for finding in items]
        by_status[status] = len(ids)
        columns.append(
            {
                "status": status,
                "label": STATUS_LABELS[status],
                "count": len(ids),
                "finding_ids": ids,
            }
        )
    return {
        "columns": columns,
        "by_status": by_status,
        "suppressed": sum(1 for finding in findings if finding["suppressed"]),
    }


def analyze(
    findings: list[Any] | None = None,
    operations: list[Any] | None = None,
    filters: list[Any] | None = None,
    as_of: Any = None,
) -> dict[str, Any]:
    """Compute the offline workflow board from operator-supplied inputs."""
    raw_findings = findings or []
    operations = operations or []
    filters = filters or []
    if not raw_findings:
        raise ValueError("at least one finding is required")
    as_of_date = _to_date(as_of, "as_of") if as_of else _raw_as_of(raw_findings)
    rows = normalize_findings(raw_findings, as_of_date)
    bulk = apply_operations(rows, operations, as_of_date)
    filter_rows = evaluate_filters(rows, filters, as_of_date)
    threads = build_threads(rows)
    board = kanban_board(rows)
    overdue = [finding["id"] for finding in rows if _is_overdue(finding, as_of_date)]
    summary = {
        "findings": len(rows),
        "by_status": board["by_status"],
        "suppressed": board["suppressed"],
        "overdue": len(overdue),
        "overdue_ids": overdue,
        "unassigned": sum(1 for finding in rows if not finding["owner"]),
        "tagged": sum(1 for finding in rows if finding["tags"]),
        "threads": len(threads),
        "comments": sum(len(finding["comments"]) for finding in rows),
        "changed": len(bulk["changed_findings"]),
        "errors": bulk["failed"],
    }
    return {
        "as_of": as_of_date.isoformat(),
        "findings": rows,
        "board": board,
        "bulk": bulk,
        "filters": filter_rows,
        "threads": threads,
        "summary": summary,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def _cell(value: Any, limit: int = 120) -> str:
    """One Markdown table cell: whitespace collapsed, pipes/backticks tamed."""
    text = " ".join(str(value or "").split())
    return text.replace("|", "\\|").replace("`", "'")[:limit]


def _row_table(rows: list[dict[str, Any]], columns: tuple[str, ...]) -> list[str]:
    lines = [
        "| " + " | ".join(columns) + " |",
        "| " + " | ".join("---" for _ in columns) + " |",
    ]
    for row in rows[:MAX_DIGEST_ROWS]:
        lines.append("| " + " | ".join(_cell(row.get(c)) for c in columns) + " |")
    if len(rows) > MAX_DIGEST_ROWS:
        lines.append(
            "| "
            + " | ".join(
                ["…"]
                + [f"{len(rows) - MAX_DIGEST_ROWS} more row(s) omitted"]
                + [""] * (len(columns) - 2)
            )
            + " |"
        )
    return lines


def _format_criteria(criteria: Mapping[str, Any]) -> str:
    parts: list[str] = []
    for key in sorted(criteria):
        value = criteria[key]
        if isinstance(value, (list, tuple)):
            rendered = ", ".join(str(item) for item in value)
        elif isinstance(value, bool):
            rendered = "true" if value else "false"
        else:
            rendered = str(value)
        parts.append(f"{key}={rendered}")
    return "; ".join(parts) or "any"


def render_digest(result: Mapping[str, Any]) -> str:
    """Render a finding-workflow board result as a bounded Markdown handoff.

    The digest is intentionally compact: as-of date and summary counts, the
    todo/doing/done columns in severity/due-date order, the overdue active
    list and the saved-filter summary. It is pure — the board it reads is
    already computed from operator-supplied inputs, so nothing is persisted,
    no wall clock or store is read and identical input renders identical
    Markdown.
    """
    summary = result.get("summary") or {}
    board = result.get("board") or {}
    by_status = summary.get("by_status") or board.get("by_status") or {}
    findings = result.get("findings") or []
    by_id: dict[str, dict[str, Any]] = {}
    for item in findings:
        if isinstance(item, Mapping) and item.get("id") is not None:
            by_id[str(item.get("id"))] = dict(item)
    overdue_ids = summary.get("overdue_ids") or []
    filters = result.get("filters") or []

    lines = [
        "# Finding workflow board",
        "",
        "- Source: offline finding-workflow board",
        f"- As of: {_cell(result.get('as_of'))}",
        f"- Findings: {int(summary.get('findings', len(findings)))}",
        f"- To do: {int(by_status.get('todo', 0))}",
        f"- Doing: {int(by_status.get('doing', 0))}",
        f"- Done: {int(by_status.get('done', 0))}",
        f"- Overdue active: {int(summary.get('overdue', len(overdue_ids)))}",
        f"- Suppressed: {int(summary.get('suppressed', 0))}",
        f"- Unassigned: {int(summary.get('unassigned', 0))}",
        f"- Saved filters: {len(filters)}",
        "",
    ]

    columns = board.get("columns") or [
        {"status": status, "label": STATUS_LABELS[status], "finding_ids": []}
        for status in STATUSES
    ]
    for column in columns:
        status = str(column.get("status") or "")
        label = str(column.get("label") or STATUS_LABELS.get(status, status))
        ids = [str(fid) for fid in (column.get("finding_ids") or [])]
        rows = []
        for fid in ids:
            finding = by_id.get(fid)
            if finding is None:
                continue
            rows.append(
                {
                    "id": finding.get("id"),
                    "severity": finding.get("severity"),
                    "finding": finding.get("name"),
                    "host": finding.get("host"),
                    "owner": finding.get("owner") or "unassigned",
                    "due": finding.get("due_at") or "",
                    "tags": ", ".join(finding.get("tags") or []),
                }
            )
        lines += ["", f"## {_cell(label)} ({len(ids)})", ""]
        if rows:
            lines += _row_table(
                rows,
                ("id", "severity", "finding", "host", "owner", "due", "tags"),
            )
        else:
            lines.append("No findings.")

    overdue_rows: list[dict[str, Any]] = []
    for fid in overdue_ids:
        finding = by_id.get(str(fid))
        if finding is None:
            continue
        overdue_rows.append(finding)
    overdue_rows.sort(key=_card_key)
    lines += ["", f"## Overdue ({len(overdue_ids)})", ""]
    if overdue_rows:
        lines += _row_table(
            [
                {
                    "id": finding.get("id"),
                    "severity": finding.get("severity"),
                    "finding": finding.get("name"),
                    "owner": finding.get("owner") or "unassigned",
                    "due": finding.get("due_at") or "",
                }
                for finding in overdue_rows
            ],
            ("id", "severity", "finding", "owner", "due"),
        )
    else:
        lines.append("No overdue active findings.")

    lines += ["", f"## Saved filters ({len(filters)})", ""]
    if filters:
        lines += _row_table(
            [
                {
                    "name": item.get("name"),
                    "matches": item.get("count"),
                    "criteria": _format_criteria(item.get("criteria") or {}),
                }
                for item in filters
                if isinstance(item, Mapping)
            ],
            ("name", "matches", "criteria"),
        )
    else:
        lines.append("No saved filters.")
    return "\n".join(lines) + "\n"


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger active findings whose workflow due date has slipped."""
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    as_of = date.fromisoformat(result["as_of"])
    for item in result.get("findings") or []:
        if not _is_overdue(item, as_of):
            continue
        name = f"finding-workflow: overdue: {item.get('name', item.get('id', ''))}"[
            :200
        ]
        key = (name, "finding-workflow")
        if key in seen:
            continue
        seen.add(key)
        rows.append(
            {
                "host": host,
                "name": name,
                "severity": (
                    item.get("severity")
                    if item.get("severity") in SEVERITIES[:-2]
                    else "MEDIUM"
                ),
                "cwe": item.get("cwe") or "",
                "module": "finding-workflow",
                "reference": "WORKFLOW",
                "detail": (
                    f"status={item.get('status', 'todo')} "
                    f"owner={item.get('owner') or 'unassigned'} "
                    f"due={item.get('due_at', '')} (as_of {result['as_of']})"
                )[:400],
            }
        )
    return rows


def sandbox_result() -> dict[str, Any]:
    """Deterministic canned result for sandbox mode and CI."""
    result = analyze(
        as_of="2020-03-01",
        findings=[
            {
                "id": "F-1",
                "name": "SQL injection in login form",
                "severity": "HIGH",
                "host": "10.10.10.5",
                "cwe": "89",
                "tags": ["web"],
                "status": "todo",
                "due_at": "2020-02-01",
                "comments": [
                    {
                        "author": "triage",
                        "ts": "2020-02-02",
                        "body": "Needs an appsec owner before the sprint ends.",
                    }
                ],
            },
            {
                "id": "F-2",
                "name": "Reflected XSS in search",
                "severity": "LOW",
                "host": "10.10.10.9",
                "cwe": "CWE-79",
                "tags": ["web", "xss"],
                "status": "doing",
                "owner": "alice",
                "due_at": "2020-02-25",
            },
            {
                "id": "F-3",
                "name": "Outdated Apache",
                "severity": "MEDIUM",
                "host": "10.10.10.9",
                "cwe": "1104",
                "tags": ["infra"],
                "status": "done",
                "owner": "bob",
                "due_at": "2020-01-15",
            },
        ],
        operations=[
            {"action": "tag", "finding_ids": ["F-1", "F-2"], "value": "sprint-7"},
            {"action": "assign", "finding_ids": ["F-1"], "value": "bob"},
            {
                "action": "comment",
                "finding_ids": ["F-1"],
                "value": "Assigned to bob for the current sprint.",
                "author": "triage",
                "ts": "2020-02-03",
            },
        ],
        filters=[
            {"name": "web-active", "tags": ["web"], "status": ["todo", "doing"]},
            {"name": "overdue", "overdue": True},
        ],
    )
    result["sandbox"] = True
    return result
