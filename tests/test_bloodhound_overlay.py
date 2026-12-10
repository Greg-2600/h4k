"""Backlog #92: offline BloodHound collector packaging + shortest-path overlay."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
from services.bloodhound_overlay import (
    analyze,
    analyze_collection,
    build_overlay,
    normalize_edges,
    normalize_methods,
    normalize_nodes,
    package_collection,
    plan_collection,
    sandbox_collection_result,
    sandbox_overlay_result,
    shortest_paths,
    to_ledger,
)

GRAPH = {
    "nodes": [
        {"id": "LAB\\alice", "kind": "User"},
        {"id": "WEB01.LAB.LOCAL", "kind": "Computer"},
        {"id": "DOMAIN ADMINS@LAB.LOCAL", "kind": "Group", "highvalue": True},
        {"id": "DC01.LAB.LOCAL", "kind": "Computer", "highvalue": True},
    ],
    "edges": [
        {"source": "LAB\\alice", "target": "WEB01.LAB.LOCAL", "type": "AdminTo"},
        {
            "source": "WEB01.LAB.LOCAL",
            "target": "DOMAIN ADMINS@LAB.LOCAL",
            "type": "MemberOf",
        },
        {
            "source": "DOMAIN ADMINS@LAB.LOCAL",
            "target": "DC01.LAB.LOCAL",
            "type": "AdminTo",
        },
        {
            "source": "LAB\\alice",
            "target": "DC01.LAB.LOCAL",
            "type": "Blocked",
            "traversable": False,
        },
    ],
}

COLLECTION_FILES = [
    {"name": "users.json", "bytes": 10, "sha256": "a" * 64},
    {"name": "computers.json", "bytes": 20},
    {"name": "../escape.json", "bytes": 1},
    {"name": "users.json", "bytes": 10},
    {"name": "bad.json", "bytes": 5, "sha256": "nope"},
    "not-an-object",
]


def test_plan_collection_builds_argv_without_a_password() -> None:
    plan = plan_collection(
        "LAB.LOCAL",
        username="alice",
        dc_ip="10.10.10.10",
        methods=["All", "Session", "session"],
        output_dir="/tmp/h4k-bh",
        nameserver="10.10.10.53",
    )
    assert plan["collector"] == "bloodhound-python"
    assert plan["methods"] == ["all", "session"]
    assert plan["argv"][:4] == ["bloodhound-python", "-d", "LAB.LOCAL", "-c"]
    assert "-p" in plan["argv"]
    assert plan["argv"][plan["argv"].index("-p") + 1] == "<password>"
    assert "--zip" in plan["argv"]
    assert plan["executed"] is False
    assert plan["sent"] is False

    sharp = plan_collection("LAB.LOCAL", collector="sharp-hound", zip_output=False)
    assert sharp["collector_label"] == "SharpHound"
    assert sharp["argv"][0] == "SharpHound.exe"
    assert "--ZipFilename" not in sharp["argv"]


def test_plan_collection_validation() -> None:
    with pytest.raises(ValueError, match="domain is required"):
        plan_collection("")
    with pytest.raises(ValueError, match="unknown collector"):
        plan_collection("LAB.LOCAL", collector="nmap")
    with pytest.raises(ValueError, match="unknown collection method"):
        plan_collection("LAB.LOCAL", methods=["everything"])
    with pytest.raises(ValueError, match="methods must be a list"):
        plan_collection("LAB.LOCAL", methods=3)
    assert normalize_methods("All, Session") == ["all", "session"]
    assert normalize_methods([]) == ["all"]


def test_package_collection_manifest_reports_issues_and_digest() -> None:
    package = package_collection(COLLECTION_FILES)
    assert [row["name"] for row in package["files"]] == [
        "bad.json",
        "computers.json",
        "users.json",
    ]
    assert package["count"] == 3
    assert package["bytes"] == 35
    assert (
        package["bundle_sha256"]
        == package_collection(COLLECTION_FILES)["bundle_sha256"]
    )
    assert {issue["code"] for issue in package["issues"]} == {
        "unsafe_name",
        "duplicate_name",
        "invalid_sha256",
        "file_not_object",
    }
    assert package_collection() == {
        "files": [],
        "count": 0,
        "bytes": 0,
        "bundle_sha256": "",
        "issues": [],
    }
    with pytest.raises(ValueError, match="files must be a list"):
        package_collection("users.json")
    with pytest.raises(ValueError, match="at most 500"):
        package_collection([{} for _ in range(501)])


def test_analyze_collection_is_deterministic_and_offline() -> None:
    kwargs = {
        "username": "alice",
        "methods": ["session"],
        "files": [{"name": "users.json", "bytes": 10}],
    }
    result = analyze_collection("LAB.LOCAL", **kwargs)
    assert result == analyze_collection("LAB.LOCAL", **kwargs)
    assert result["summary"] == {
        "collector": "bloodhound-python",
        "methods": 1,
        "argv": len(result["collector"]["argv"]),
        "files": 1,
        "bytes": 10,
        "issues": 0,
        "executed": False,
        "sent": False,
    }
    assert result["manifest"]["count"] == 1
    assert result["sandbox"] is False
    json.dumps(result)


def test_normalize_nodes_and_edges_accept_aliases_and_skip_bad_rows() -> None:
    nodes = normalize_nodes(
        [
            {"name": "B", "type": "Computer", "high_value": True},
            {"id": "A", "label": "Alice", "kind": "User"},
            {"id": "A", "kind": "Group"},
            {"id": ""},
            "nope",
        ]
    )
    assert [row["id"] for row in nodes] == ["A", "B"]
    assert nodes[0]["type"] == "user"
    assert nodes[1]["highvalue"] is True
    assert nodes[0]["label"] == "Alice"

    edges = normalize_edges(
        [
            {"from": "A", "to": "B", "relation": "MemberOf"},
            {"source": "A", "target": "B", "type": "memberof"},
            {"source": "", "target": "B"},
            {"source": "B", "target": "A", "allowed": False},
        ]
    )
    assert edges == [
        {
            "source": "A",
            "target": "B",
            "type": "memberof",
            "traversable": True,
        },
        {
            "source": "B",
            "target": "A",
            "type": "edge",
            "traversable": False,
        },
    ]
    with pytest.raises(ValueError, match="nodes must be a list"):
        normalize_nodes("nope")
    with pytest.raises(ValueError, match="edges must be a list"):
        normalize_edges("nope")
    with pytest.raises(ValueError, match="at most 1000"):
        normalize_nodes([{} for _ in range(1001)])
    with pytest.raises(ValueError, match="at most 5000"):
        normalize_edges([{} for _ in range(5001)])


def test_shortest_paths_uses_defaults_and_skips_blocked_edges() -> None:
    paths = shortest_paths(**GRAPH)
    assert [path["target"] for path in paths] == [
        "DOMAIN ADMINS@LAB.LOCAL",
        "DC01.LAB.LOCAL",
    ]
    assert paths[0]["hops"] == 2
    assert paths[1]["hops"] == 3
    assert paths[1]["nodes"] == [
        "LAB\\alice",
        "WEB01.LAB.LOCAL",
        "DOMAIN ADMINS@LAB.LOCAL",
        "DC01.LAB.LOCAL",
    ]
    assert all(path["source"] == "LAB\\alice" for path in paths)
    assert paths == shortest_paths(**GRAPH)

    direct = shortest_paths(
        **GRAPH, sources=["LAB\\alice"], targets=["DOMAIN ADMINS@LAB.LOCAL"]
    )
    assert len(direct) == 1
    assert direct[0]["hops"] == 2
    assert [edge["type"] for edge in direct[0]["edges"]] == ["adminto", "memberof"]


def test_shortest_paths_validation_and_caps() -> None:
    with pytest.raises(ValueError, match="unknown source node"):
        shortest_paths(**GRAPH, sources=["missing"])
    with pytest.raises(ValueError, match="unknown target node"):
        shortest_paths(**GRAPH, targets=["missing"])
    with pytest.raises(ValueError, match="max_hops must be between"):
        shortest_paths(**GRAPH, max_hops=0)
    with pytest.raises(ValueError, match="max_paths must be between"):
        shortest_paths(**GRAPH, max_paths=0)
    assert (
        shortest_paths(
            **GRAPH,
            sources=["LAB\\alice"],
            targets=["DOMAIN ADMINS@LAB.LOCAL"],
            max_hops=1,
        )
        == []
    )
    assert len(shortest_paths(**GRAPH, max_paths=1)) == 1


def test_analyze_builds_findings_and_highlights_paths() -> None:
    result = analyze(**GRAPH)
    assert result["summary"]["nodes"] == 4
    assert result["summary"]["edges"] == 4
    assert result["summary"]["paths"] == 2
    assert result["summary"]["highvalue_paths"] == 2
    assert result["summary"]["by_severity"]["CRITICAL"] == 1
    assert result["summary"]["by_severity"]["HIGH"] == 1
    assert result["summary"]["executed"] is False
    assert result["summary"]["sent"] is False
    assert result["graph"]["highlight"]["nodes"] == [
        "DC01.LAB.LOCAL",
        "DOMAIN ADMINS@LAB.LOCAL",
        "LAB\\alice",
        "WEB01.LAB.LOCAL",
    ]
    assert {
        (edge["source"], edge["target"])
        for edge in result["graph"]["highlight"]["edges"]
    } == {
        ("LAB\\alice", "WEB01.LAB.LOCAL"),
        ("WEB01.LAB.LOCAL", "DOMAIN ADMINS@LAB.LOCAL"),
        ("DOMAIN ADMINS@LAB.LOCAL", "DC01.LAB.LOCAL"),
    }
    assert all(finding["kind"] == "privilege_path" for finding in result["findings"])
    with pytest.raises(ValueError, match="at least one node or edge"):
        analyze()


def test_non_highvalue_targets_are_not_findings() -> None:
    result = analyze(
        nodes=[{"id": "A", "kind": "user"}, {"id": "B", "kind": "computer"}],
        edges=[{"source": "A", "target": "B"}],
        sources=["A"],
        targets=["B"],
    )
    assert result["paths"][0]["hops"] == 1
    assert result["findings"] == []
    overlay = build_overlay(result["graph"]["nodes"], result["graph"]["edges"], [])
    assert overlay["highlight"] == {"nodes": [], "edges": []}


def test_to_ledger_dedups_and_tags_privilege_paths() -> None:
    result = analyze(**GRAPH)
    rows = to_ledger("10.10.10.5", result)
    assert len(rows) == 2
    assert {row["host"] for row in rows} == {"10.10.10.5"}
    assert {row["cwe"] for row in rows} == {"CWE-269"}
    assert {row["module"] for row in rows} == {"bloodhound-overlay"}
    duplicate = {"findings": result["findings"] + result["findings"]}
    assert len(to_ledger("10.10.10.5", duplicate)) == 2
    fallback = to_ledger("host", {"findings": [{"kind": "other", "severity": "odd"}]})
    assert fallback[0]["severity"] == "MEDIUM"


def test_sandbox_results_are_canned_and_offline() -> None:
    collection = sandbox_collection_result()
    assert collection == sandbox_collection_result()
    assert collection["sandbox"] is True
    assert collection["summary"]["executed"] is False
    assert collection["summary"]["sent"] is False
    assert collection["collector"]["executed"] is False

    overlay = sandbox_overlay_result()
    assert overlay == sandbox_overlay_result()
    assert overlay["sandbox"] is True
    assert overlay["summary"]["highvalue_paths"] == 2
    assert len(to_ledger("10.10.10.5", overlay)) == 2
    json.dumps(collection)
    json.dumps(overlay)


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
    assert client.post("/api/bloodhound/collector-plan", json={}).status_code == 400
    assert client.post("/api/bloodhound/overlay", json={}).status_code == 400

    collector = client.post(
        "/api/bloodhound/collector-plan", json={"domain": "LAB.LOCAL"}
    )
    assert collector.status_code == 200
    assert collector.json()["sandbox"] is True
    assert collector.json()["summary"]["executed"] is False

    overlay = client.post("/api/bloodhound/overlay", json={"nodes": [{"id": "A"}]})
    assert overlay.status_code == 200
    assert overlay.json()["sandbox"] is True
    assert overlay.json()["summary"]["highvalue_paths"] == 2
    assert (
        client.post(
            "/api/bloodhound/overlay",
            json={"nodes": [{"id": "A"}], "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/bloodhound/overlay",
        json={
            "nodes": [{"id": "A"}],
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 2
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("BloodHound path:") for row in vulns["vulns"])


def test_router_real_analysis_scope_and_bad_input(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post("/api/bloodhound/overlay", json=GRAPH)
    assert response.status_code == 200
    assert response.json()["sandbox"] is False
    assert response.json()["summary"]["highvalue_paths"] == 2
    assert (
        client.post("/api/bloodhound/overlay", json={"nodes": ["nope"]}).status_code
        == 400
    )
    assert (
        client.post(
            "/api/bloodhound/overlay",
            json={"nodes": [{"id": "A"}], "sources": ["missing"]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/bloodhound/collector-plan",
            json={"domain": "LAB.LOCAL", "methods": ["bogus"]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/bloodhound/collector-plan",
            json={"domain": "LAB.LOCAL", "collector": "nmap"},
        ).status_code
        == 400
    )
    collector = client.post(
        "/api/bloodhound/collector-plan",
        json={
            "domain": "LAB.LOCAL",
            "username": "alice",
            "files": [{"name": "users.json", "bytes": 10}],
        },
    )
    assert collector.status_code == 200
    assert collector.json()["summary"]["files"] == 1
    assert "<password>" in collector.text
    assert "alice" in collector.text

    engagement = client.post(
        "/api/engagement",
        json={"name": "bh-lab", "scope": ["10.10.10.0/24"]},
    ).json()
    response = client.post(
        "/api/bloodhound/overlay",
        json={**GRAPH, "host": "10.10.10.5", "engagement_id": engagement["id"]},
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 2
    assert response.json()["skipped_out_of_scope"] == []

    out_of_scope = client.post(
        "/api/bloodhound/overlay",
        json={**GRAPH, "host": "203.0.113.9", "engagement_id": engagement["id"]},
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["203.0.113.9"]
