"""Backlog #84: finding workflow (bulk ops, filters, threads, kanban)."""

from __future__ import annotations

import json
import socket
from contextlib import asynccontextmanager
from datetime import date
from typing import Any

import pytest
from services.finding_workflow import (
    DIGEST_FILENAME,
    MAX_DIGEST_ROWS,
    STATUSES,
    analyze,
    apply_operations,
    build_threads,
    evaluate_filters,
    kanban_board,
    normalize_findings,
    render_digest,
    sandbox_result,
    to_ledger,
)

FINDINGS = [
    {
        "id": "F-1",
        "name": "SQL injection",
        "severity": "high",
        "host": "10.10.10.5",
        "cwe": "89",
        "tags": "web, auth",
        "status": "open",
        "due_at": "2020-02-01",
        "comments": [
            {
                "author": "triage",
                "ts": "2020-01-02",
                "body": "Triage note.",
            }
        ],
    },
    {
        "id": "F-2",
        "title": "Reflected XSS",
        "severity": "LOW",
        "host": "10.10.10.9",
        "tags": ["web"],
        "status": "doing",
        "owner": "alice",
        "due_at": "2020-02-25",
    },
    {
        "id": "F-3",
        "name": "Old Apache",
        "severity": "MEDIUM",
        "host": "10.10.10.9",
        "tags": ["infra"],
        "status": "fixed",
        "owner": "bob",
        "due_at": "2020-01-15",
    },
]

AS_OF = date(2020, 3, 1)


def test_normalize_findings_aliases_defaults_and_dates() -> None:
    rows = normalize_findings(FINDINGS, AS_OF)
    by_id = {row["id"]: row for row in rows}
    assert by_id["F-1"]["status"] == "todo"
    assert by_id["F-1"]["severity"] == "HIGH"
    assert by_id["F-1"]["tags"] == ["web", "auth"]
    assert by_id["F-2"]["status"] == "doing"
    assert by_id["F-2"]["name"] == "Reflected XSS"
    assert by_id["F-3"]["status"] == "done"
    assert by_id["F-1"]["comments"][0]["body"] == "Triage note."
    assert analyze(findings=FINDINGS)["as_of"] == "2020-02-25"
    assert analyze(findings=FINDINGS, as_of="2020-03-01")["as_of"] == "2020-03-01"
    assert analyze(findings=[{"id": "X"}])["as_of"] == "2020-01-01"


def test_normalize_findings_validation() -> None:
    with pytest.raises(ValueError, match="findings must be a list"):
        normalize_findings("nope", AS_OF)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=r"findings\[0\] must be an object"):
        normalize_findings(["nope"], AS_OF)
    with pytest.raises(ValueError, match="duplicate finding id"):
        normalize_findings([{"id": "X"}, {"id": "X"}], AS_OF)
    with pytest.raises(ValueError, match="tags must be"):
        normalize_findings([{"id": "X", "tags": 5}], AS_OF)
    with pytest.raises(ValueError, match="invalid due_at date"):
        normalize_findings([{"id": "X", "due_at": "not-a-date"}], AS_OF)
    with pytest.raises(ValueError, match="comments must be a list"):
        normalize_findings([{"id": "X", "comments": "nope"}], AS_OF)
    with pytest.raises(ValueError, match=r"comment must be an object or string"):
        normalize_findings([{"id": "X", "comments": [5]}], AS_OF)
    with pytest.raises(ValueError, match="comment body is required"):
        normalize_findings([{"id": "X", "comments": [{"ts": "2020-01-01"}]}], AS_OF)
    with pytest.raises(ValueError, match="invalid comment timestamp"):
        normalize_findings(
            [{"id": "X", "comments": [{"body": "x", "ts": "never"}]}], AS_OF
        )
    many = [{"id": f"F-{i}"} for i in range(2001)]
    with pytest.raises(ValueError, match="at most 2000 findings"):
        normalize_findings(many, AS_OF)


def test_bulk_operations_change_findings_and_report_errors() -> None:
    rows = normalize_findings(FINDINGS, AS_OF)
    operations = [
        {"action": "tag", "finding_ids": ["F-1", "F-2"], "value": "sprint-7"},
        {"action": "untag", "finding_ids": ["F-1"], "value": "auth"},
        {"action": "suppress", "finding_ids": ["F-2"], "reason": "accepted"},
        {"action": "assign", "finding_ids": ["F-1"], "value": "bob"},
        {"action": "status", "finding_ids": ["F-1"], "value": "in_progress"},
        {"action": "due", "finding_ids": ["F-1"], "value": "2020-03-10"},
        {
            "action": "comment",
            "finding_ids": ["F-1"],
            "value": "Looking into it.",
            "author": "bob",
            "ts": "2020-02-10",
        },
        {"action": "unsuppress", "finding_ids": ["F-2"]},
        {"action": "status", "finding_ids": ["F-3"], "value": "done"},
        {"action": "assign", "finding_ids": ["F-9"], "value": "nobody"},
    ]
    bulk = apply_operations(rows, operations, AS_OF)
    by_id = {row["id"]: row for row in rows}
    assert bulk["applied"] == 8
    assert bulk["failed"] == 1
    assert bulk["changed_findings"] == ["F-1", "F-2"]
    assert bulk["errors"] == [
        {
            "index": 9,
            "action": "assign",
            "finding_id": "F-9",
            "error": "unknown finding",
        }
    ]
    assert by_id["F-1"]["status"] == "doing"
    assert by_id["F-1"]["owner"] == "bob"
    assert by_id["F-1"]["due_at"] == "2020-03-10"
    assert by_id["F-1"]["tags"] == ["web", "sprint-7"]
    assert by_id["F-2"]["suppressed"] is False
    assert by_id["F-2"]["suppression_reason"] == ""
    assert by_id["F-1"]["comments"][-1]["body"] == "Looking into it."


def test_bulk_operations_all_and_validation() -> None:
    rows = normalize_findings(FINDINGS, AS_OF)
    bulk = apply_operations(
        rows,
        [{"action": "tag", "all": True, "value": "tracked"}],
        AS_OF,
    )
    assert bulk["applied"] == 1
    assert bulk["changed_findings"] == ["F-1", "F-2", "F-3"]
    assert all("tracked" in row["tags"] for row in rows)

    empty = apply_operations(
        normalize_findings(FINDINGS, AS_OF),
        [{"action": "assign", "value": "x"}],
        AS_OF,
    )
    assert empty["failed"] == 1
    assert empty["errors"][0]["error"] == "no finding_ids supplied"

    with pytest.raises(ValueError, match="operations must be a list"):
        apply_operations([], "nope", AS_OF)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=r"operations\[0\] must be an object"):
        apply_operations([], ["nope"], AS_OF)
    with pytest.raises(ValueError, match="unknown action"):
        apply_operations([], [{"action": "explode"}], AS_OF)
    with pytest.raises(ValueError, match="finding_ids must be"):
        apply_operations([], [{"action": "tag", "finding_ids": 5}], AS_OF)
    with pytest.raises(ValueError, match="tag requires a tag value"):
        apply_operations([{"id": "F-1"}], [{"action": "tag", "all": True}], AS_OF)
    with pytest.raises(ValueError, match="unknown status"):
        apply_operations(
            [{"id": "F-1"}],
            [{"action": "status", "all": True, "value": "limbo"}],
            AS_OF,
        )
    with pytest.raises(ValueError, match="invalid due_at date"):
        apply_operations(
            [{"id": "F-1"}],
            [{"action": "due", "all": True, "value": "never"}],
            AS_OF,
        )


def test_saved_filters_and_validation() -> None:
    rows = normalize_findings(FINDINGS, AS_OF)
    filters = [
        {"name": "web-active", "tags": ["web"], "status": ["todo", "doing"]},
        {"name": "alice", "owner": "ALICE"},
        {"name": "by-host", "host": "10.10.10.9"},
        {"name": "triage-text", "text": "triage"},
        {"name": "overdue", "overdue": True},
        {"name": "unsuppressed", "suppressed": False},
    ]
    result = {row["name"]: row for row in evaluate_filters(rows, filters, AS_OF)}
    assert result["web-active"]["finding_ids"] == ["F-1", "F-2"]
    assert result["alice"]["finding_ids"] == ["F-2"]
    assert result["by-host"]["finding_ids"] == ["F-2", "F-3"]
    assert result["triage-text"]["finding_ids"] == ["F-1"]
    assert result["overdue"]["finding_ids"] == ["F-1", "F-2"]
    assert result["unsuppressed"]["count"] == 3
    assert result["web-active"]["criteria"]["status"] == ["todo", "doing"]

    with pytest.raises(ValueError, match="filters must be a list"):
        evaluate_filters(rows, "nope", AS_OF)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=r"filters\[0\] must be an object"):
        evaluate_filters(rows, ["nope"], AS_OF)
    with pytest.raises(ValueError, match="unknown status"):
        evaluate_filters(rows, [{"status": ["limbo"]}], AS_OF)
    with pytest.raises(ValueError, match="filter status must be"):
        evaluate_filters(rows, [{"status": {"todo": 1}}], AS_OF)
    with pytest.raises(ValueError, match="filter severity must be"):
        evaluate_filters(rows, [{"severity": {"HIGH": 1}}], AS_OF)


def test_threads_and_kanban_are_sorted_deterministically() -> None:
    rows = normalize_findings(FINDINGS, AS_OF)
    rows[0]["comments"].append(
        {"author": "alice", "ts": "2020-01-01", "body": "Earlier note."}
    )
    threads = build_threads(rows)
    assert [thread["finding_id"] for thread in threads] == ["F-1"]
    assert [comment["body"] for comment in threads[0]["comments"]] == [
        "Earlier note.",
        "Triage note.",
    ]

    board = kanban_board(rows)
    assert [column["status"] for column in board["columns"]] == list(STATUSES)
    assert board["by_status"] == {"todo": 1, "doing": 1, "done": 1}
    assert board["columns"][0]["label"] == "To do"
    assert board["columns"][0]["finding_ids"] == ["F-1"]
    assert board["suppressed"] == 0

    critical = normalize_findings(
        [
            {"id": "F-9", "name": "low", "severity": "LOW", "due_at": "2020-01-01"},
            {"id": "F-8", "name": "crit", "severity": "CRITICAL"},
            {"id": "F-7", "name": "high", "severity": "HIGH", "due_at": "2020-01-02"},
        ],
        AS_OF,
    )
    assert kanban_board(critical)["columns"][0]["finding_ids"] == [
        "F-8",
        "F-7",
        "F-9",
    ]


def test_analyze_bulk_filter_threads_and_summary() -> None:
    result = analyze(
        findings=FINDINGS,
        operations=[
            {"action": "tag", "all": True, "value": "sprint-7"},
            {"action": "suppress", "finding_ids": ["F-3"], "reason": "accepted"},
        ],
        filters=[
            {"name": "overdue", "overdue": True},
            {"name": "tagged", "tags": ["sprint-7"], "status": ["todo", "doing"]},
        ],
        as_of="2020-03-01",
    )
    assert result["sandbox"] is False
    assert result["as_of"] == "2020-03-01"
    assert result["summary"]["findings"] == 3
    assert result["summary"]["overdue"] == 2
    assert result["summary"]["overdue_ids"] == ["F-1", "F-2"]
    assert result["summary"]["suppressed"] == 1
    assert result["summary"]["changed"] == 3
    assert result["bulk"]["applied"] == 2
    assert result["filters"][0]["finding_ids"] == ["F-1", "F-2"]
    assert result["filters"][1]["finding_ids"] == ["F-1", "F-2"]
    assert result["board"]["by_status"] == {"todo": 1, "doing": 1, "done": 1}
    assert "Offline finding-workflow" in result["limitations"]

    with pytest.raises(ValueError, match="at least one finding is required"):
        analyze(operations=[{"action": "tag", "all": True, "value": "x"}])


def test_to_ledger_only_overdue_active_findings_and_dedup() -> None:
    result = analyze(findings=FINDINGS, as_of="2020-03-01")
    rows = to_ledger("10.10.10.77", result)
    assert [row["name"] for row in rows] == [
        "finding-workflow: overdue: SQL injection",
        "finding-workflow: overdue: Reflected XSS",
    ]
    assert all(row["module"] == "finding-workflow" for row in rows)
    assert rows[0]["severity"] == "HIGH"
    duplicate = analyze(
        findings=[
            {"id": "F-1", "name": "same", "severity": "INFO", "due_at": "2020-01-01"},
            {"id": "F-2", "name": "same", "severity": "INFO", "due_at": "2020-01-01"},
        ],
        as_of="2020-03-01",
    )
    deduped = to_ledger("h", duplicate)
    assert len(deduped) == 1
    assert deduped[0]["severity"] == "MEDIUM"


def test_sandbox_result_is_canned_deterministic_and_json_safe() -> None:
    result = sandbox_result()
    assert result == sandbox_result()
    assert result["sandbox"] is True
    assert result["as_of"] == "2020-03-01"
    assert result["summary"]["overdue"] == 2
    assert result["bulk"]["applied"] == 3
    assert result["board"]["by_status"] == {"todo": 1, "doing": 1, "done": 1}
    assert result["threads"][0]["finding_id"] == "F-1"
    assert len(to_ledger("10.10.10.5", result)) == 2
    json.dumps(result)


def test_render_digest_board_overdue_filters_and_escaping() -> None:
    findings = [
        {
            "id": "F-1",
            "name": "SQL injection",
            "severity": "HIGH",
            "host": "10.10.10.5",
            "tags": ["web", "auth"],
            "status": "todo",
            "due_at": "2020-02-01",
        },
        {
            "id": "F-2",
            "name": "Reflected XSS",
            "severity": "LOW",
            "host": "10.10.10.9",
            "status": "doing",
            "owner": "alice",
            "due_at": "2020-02-25",
        },
        {
            "id": "F-3",
            "name": "Old Apache",
            "severity": "MEDIUM",
            "status": "done",
            "owner": "bob",
        },
        {
            "id": "F-4",
            "name": "Pipe | and `tick`",
            "severity": "CRITICAL",
            "status": "todo",
            "owner": "carol",
        },
    ]
    result = analyze(
        findings=findings,
        filters=[
            {"name": "web-active", "tags": ["web"], "status": ["todo", "doing"]},
            {"name": "pipe|filter", "overdue": True},
        ],
        operations=[{"action": "tag", "finding_ids": ["F-2"], "value": "sprint-7"}],
        as_of="2020-03-01",
    )
    digest = render_digest(result)
    assert digest == render_digest(result)
    assert digest.endswith("\n")
    assert digest.startswith("# Finding workflow board\n")
    assert "- As of: 2020-03-01" in digest
    assert "- Findings: 4" in digest
    assert "- To do: 2" in digest
    assert "- Doing: 1" in digest
    assert "- Done: 1" in digest
    assert "- Overdue active: 2" in digest
    assert "- Saved filters: 2" in digest
    assert "## To do (2)" in digest
    assert "## Doing (1)" in digest
    assert "## Done (1)" in digest
    assert "## Overdue (2)" in digest
    assert "## Saved filters (2)" in digest
    # Severity ordering inside the todo column and the overdue list.
    assert digest.index("F-4") < digest.index("F-1")
    assert digest.index("F-1") < digest.index("F-2", digest.index("## Overdue"))
    assert "Pipe \\| and 'tick'" in digest
    assert "pipe\\|filter" in digest
    assert "status=todo, doing; tags=web" in digest
    assert "overdue=true" in digest
    assert "No findings." not in digest


def test_render_digest_empty_sections_and_bounds() -> None:
    many = [
        {
            "id": f"F-{i:03d}",
            "name": f"Finding {i}",
            "severity": "HIGH",
            "status": "todo",
            "due_at": "2020-01-01",
        }
        for i in range(MAX_DIGEST_ROWS + 5)
    ]
    result = analyze(
        findings=many,
        filters=[{"name": f"filter-{i}", "status": ["todo"]} for i in range(5)],
        as_of="2020-03-01",
    )
    digest = render_digest(result)
    assert "| … | 5 more row(s) omitted |" in digest
    assert "F-044" not in digest
    assert "## Doing (0)\n\nNo findings." in digest
    assert "## Done (0)\n\nNo findings." in digest
    assert "## Saved filters (5)" in digest
    assert "status=todo" in digest

    sparse = render_digest(
        {
            "as_of": "2020-03-01",
            "findings": [],
            "summary": {
                "findings": 0,
                "by_status": {"todo": 0, "doing": 0, "done": 0},
                "overdue": 0,
                "overdue_ids": [],
            },
            "board": {"columns": []},
            "filters": [],
        }
    )
    assert "No overdue active findings." in sparse
    assert "No saved filters." in sparse
    assert "No findings." in sparse


def test_analyze_never_opens_a_socket(monkeypatch: Any) -> None:
    def no_socket(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", no_socket)
    assert analyze(findings=FINDINGS)["summary"]["findings"] == 3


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


def test_router_sandbox_validation_and_ledger(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=True)
    response = client.post("/api/source/finding-workflow", json={"findings": FINDINGS})
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["summary"]["overdue"] == 2
    assert client.post("/api/source/finding-workflow", json={}).status_code == 400
    assert (
        client.post(
            "/api/source/finding-workflow",
            json={"findings": FINDINGS, "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/source/finding-workflow",
        json={
            "findings": FINDINGS,
            "host": "10.10.10.77",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 2
    assert "finding-workflow" in str(
        client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    )

    out_of_scope = client.post(
        "/api/source/finding-workflow",
        json={
            "findings": FINDINGS,
            "host": "203.0.113.9",
            "engagement_id": engagement["id"],
        },
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]


def test_router_real_analysis_and_validation(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post(
        "/api/source/finding-workflow",
        json={
            "findings": FINDINGS,
            "operations": [
                {"action": "tag", "finding_ids": ["F-1"], "value": "sprint-7"},
                {"action": "status", "finding_ids": ["F-1"], "value": "doing"},
            ],
            "filters": [{"name": "sprint", "tags": ["sprint-7"]}],
            "as_of": "2020-03-01",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["bulk"]["changed_findings"] == ["F-1"]
    assert body["filters"][0]["finding_ids"] == ["F-1"]
    assert body["findings"][0]["status"] == "doing"

    assert (
        client.post(
            "/api/source/finding-workflow",
            json={
                "findings": FINDINGS,
                "operations": [{"action": "explode", "all": True}],
            },
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/finding-workflow",
            json={"findings": ["nope"]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/finding-workflow",
            json={"operations": [{"action": "tag", "all": True, "value": "x"}]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/finding-workflow",
            json={"findings": FINDINGS, "as_of": 5},
        ).status_code
        == 422
    )


def test_ui_exposes_the_finding_workflow_card() -> None:
    from pathlib import Path

    web = Path(__file__).resolve().parents[1] / "h4k" / "web"
    html = (web / "index.html").read_text(encoding="utf-8")
    js = (web / "app.js").read_text(encoding="utf-8")

    assert 'id="btn-finding-workflow"' in html
    assert 'data-testid="btn-finding-workflow"' in html
    assert 'id="btn-finding-workflow-digest"' in html
    assert 'data-testid="btn-finding-workflow-digest"' in html
    for ident in (
        "finding-workflow-host",
        "finding-workflow-as-of",
        "finding-workflow-findings",
        "finding-workflow-operations",
        "finding-workflow-filters",
        "finding-workflow-status",
        "finding-workflow-body",
        "finding-workflow-digest-done",
    ):
        assert f'id="{ident}"' in html
        assert f'data-testid="{ident}"' in html
    assert "nothing is persisted, no wall clock or network is read" in html
    assert (
        "$('btn-finding-workflow').addEventListener("
        "'click', runFindingWorkflow)" in js
    )
    assert (
        "$('btn-finding-workflow-digest').addEventListener("
        "'click', downloadFindingWorkflowDigest)" in js
    )
    assert "'/api/source/finding-workflow'" in js
    assert "'/api/source/finding-workflow/digest'" in js
    assert 'data-testid="finding-workflow-result"' in js
    assert 'data-testid="finding-workflow-row"' in js
    assert 'data-cmd="findingworkflow"' in html
    assert 'data-cmd="findingworkflowdigest"' in html
    # The readout renders only whitelisted summary/finding row fields, never
    # raw comment bodies.
    render_fn = js.split("function renderFindingWorkflow")[1].split(
        "async function runFindingWorkflow"
    )[0]
    assert "res.sandbox" in render_fn
    assert "summary.overdue" in render_fn
    assert "res.findings" in render_fn
    assert "comments" not in render_fn


def test_digest_router_sandbox_and_real_are_offline(
    tmp_path: Any, monkeypatch: Any
) -> None:
    sandbox_client = _client(tmp_path, monkeypatch, sandbox=True)
    response = sandbox_client.post(
        "/api/source/finding-workflow/digest", json={"findings": FINDINGS}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["filename"] == DIGEST_FILENAME
    assert body["as_of"] == "2020-03-01"
    assert body["findings"] == 3
    assert body["by_status"] == {"todo": 1, "doing": 1, "done": 1}
    assert body["overdue"] == 2
    assert body["filters"] == 2
    assert "# Finding workflow board" in body["markdown"]
    assert (
        sandbox_client.post("/api/source/finding-workflow/digest", json={}).status_code
        == 400
    )

    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post(
        "/api/source/finding-workflow/digest",
        json={
            "findings": FINDINGS,
            "operations": [
                {"action": "status", "finding_ids": ["F-1"], "value": "doing"}
            ],
            "filters": [{"name": "overdue", "overdue": True}],
            "as_of": "2020-03-01",
            # Deliberately unknown and ignored: the digest never opens the store.
            "engagement_id": "nope",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["filename"] == DIGEST_FILENAME
    assert body["changed_findings"] == 1
    assert body["filters"] == 1
    assert "## Doing (2)" in body["markdown"]
    assert (
        client.post(
            "/api/source/finding-workflow/digest",
            json={
                "findings": FINDINGS,
                "operations": [{"action": "explode", "all": True}],
            },
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/source/finding-workflow/digest",
            json={"findings": FINDINGS, "as_of": 5},
        ).status_code
        == 422
    )
