"""Backlog #38: offline SharpHound JSON ingest -> graph overlay."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

import pytest
import services.bloodhound_ingest as ingest
from services.bloodhound_ingest import (
    analyze_documents,
    normalize_documents,
    sandbox_ingest_result,
    to_ledger,
)

USER_ID = "S-1-5-21-1-2-3-1105"
ADMIN_ID = "S-1-5-21-1-2-3-1106"
WEB_ID = "S-1-5-21-1-2-3-1107"
DC_ID = "S-1-5-21-1-2-3-1000"
GROUP_ID = "S-1-5-21-1-2-3-512"
OU_ID = "S-1-5-21-1-2-3-555"

GRAPH_DOCUMENTS = [
    {
        "meta": {"type": "users"},
        "data": [
            {
                "ObjectIdentifier": USER_ID,
                "Properties": {"name": "ALICE@LAB.LOCAL"},
            }
        ],
    },
    {
        "meta": {"type": "computers"},
        "data": [
            {
                "ObjectIdentifier": WEB_ID,
                "Properties": {"name": "WEB01.LAB.LOCAL"},
                "Sessions": [{"UserSID": USER_ID, "ComputerSID": WEB_ID}],
                "MemberOf": [{"ObjectIdentifier": GROUP_ID}],
            },
            {
                "ObjectIdentifier": DC_ID,
                "Properties": {"name": "DC01.LAB.LOCAL", "isdc": True},
                "LocalAdmins": [{"ObjectIdentifier": GROUP_ID}],
            },
        ],
    },
    {
        "meta": {"type": "groups"},
        "data": [
            {
                "ObjectIdentifier": GROUP_ID,
                "Properties": {"name": "DOMAIN ADMINS@LAB.LOCAL"},
            }
        ],
    },
]


def test_normalize_envelope_builds_nodes_edges_and_highvalue() -> None:
    documents = [
        {
            "meta": {"type": "users"},
            "data": [
                {
                    "ObjectIdentifier": USER_ID,
                    "Properties": {
                        "name": "ALICE@LAB.LOCAL",
                        "samaccountname": "alice",
                    },
                    "MemberOf": [{"ObjectIdentifier": GROUP_ID}],
                    "AllowedToDelegate": [{"ObjectIdentifier": WEB_ID}],
                },
                {
                    "ObjectIdentifier": ADMIN_ID,
                    "Properties": {"name": "ADMIN@LAB.LOCAL", "admincount": 1},
                },
            ],
        },
        {
            "meta": {"type": "computers"},
            "data": [
                {
                    "ObjectIdentifier": WEB_ID,
                    "Properties": {"name": "WEB01.LAB.LOCAL"},
                    "Sessions": [{"UserSID": USER_ID, "ComputerSID": WEB_ID}],
                    "PrimaryGroup": {"ObjectIdentifier": GROUP_ID},
                    "ContainedBy": {"ObjectIdentifier": OU_ID},
                    "Aces": [
                        {
                            "PrincipalSID": USER_ID,
                            "RightName": "GenericAll",
                            "AceType": "AccessAllowed",
                        },
                        {
                            "PrincipalSID": USER_ID,
                            "RightName": "ReadProperty",
                            "AceType": "AccessAllowed",
                        },
                        {
                            "PrincipalSID": USER_ID,
                            "RightName": "GenericAll",
                            "AceType": "AccessDenied",
                        },
                    ],
                },
                {
                    "ObjectIdentifier": DC_ID,
                    "Properties": {"name": "DC01.LAB.LOCAL", "isdc": True},
                    "LocalAdmins": [{"ObjectIdentifier": GROUP_ID}],
                    "RemoteDesktopUsers": [{"ObjectIdentifier": ADMIN_ID}],
                    "PSRemoteUsers": [{"ObjectIdentifier": ADMIN_ID}],
                    "DcomUsers": [{"ObjectIdentifier": ADMIN_ID}],
                },
            ],
        },
        {
            "meta": {"type": "groups"},
            "data": [
                {
                    "ObjectIdentifier": GROUP_ID,
                    "Properties": {
                        "name": "DOMAIN ADMINS@LAB.LOCAL",
                        "admincount": 1,
                    },
                }
            ],
        },
        {
            "meta": {"type": "ous"},
            "data": [
                {
                    "ObjectIdentifier": OU_ID,
                    "Properties": {"name": "DOMAIN CONTROLLERS"},
                }
            ],
        },
    ]

    result = normalize_documents(documents)
    nodes = {node["id"]: node for node in result["nodes"]}
    assert nodes[USER_ID]["type"] == "user"
    assert nodes[WEB_ID]["type"] == "computer"
    assert nodes[GROUP_ID]["highvalue"] is True
    assert nodes[DC_ID]["highvalue"] is True
    assert nodes[ADMIN_ID]["highvalue"] is True
    assert nodes[OU_ID]["highvalue"] is True
    assert result["documents"] == 4
    assert result["rows"] == 6
    assert result["objects"] == 6
    assert result["by_type"] == {
        "computer": 2,
        "group": 1,
        "ou": 1,
        "user": 2,
    }

    edges = {
        (edge["source"], edge["target"], edge["type"]): edge for edge in result["edges"]
    }
    assert (USER_ID, GROUP_ID, "memberof") in edges
    assert (USER_ID, WEB_ID, "allowedtodelegate") in edges
    assert (WEB_ID, GROUP_ID, "memberof") in edges
    assert (OU_ID, WEB_ID, "contains") in edges
    assert (USER_ID, WEB_ID, "hassession") in edges
    assert (USER_ID, WEB_ID, "genericall") in edges
    assert edges[(USER_ID, WEB_ID, "readproperty")]["traversable"] is False
    assert (GROUP_ID, DC_ID, "adminsto") in edges
    assert (ADMIN_ID, DC_ID, "canrdp") in edges
    assert (ADMIN_ID, DC_ID, "canpsremote") in edges
    assert (ADMIN_ID, DC_ID, "candcom") in edges
    assert not any(edge["type"] == "accessdenied" for edge in result["edges"])


def test_keyed_documents_relation_files_and_inference() -> None:
    documents = [
        {"users": [{"ObjectIdentifier": USER_ID, "Properties": {"name": "alice"}}]},
        {
            "computers": [
                {
                    "ObjectIdentifier": WEB_ID,
                    "Properties": {"name": "WEB01.LAB.LOCAL"},
                }
            ]
        },
        {"sessions.json": [{"UserSID": USER_ID, "ComputerSID": WEB_ID}]},
        {"localadmins": [{"ObjectIdentifier": USER_ID, "ComputerSID": WEB_ID}]},
        {"remoteDesktopUsers": [{"ObjectIdentifier": USER_ID, "ComputerSID": WEB_ID}]},
        {"psremoteusers": [{"ObjectIdentifier": USER_ID, "ComputerSID": WEB_ID}]},
        {"dcom_users": [{"ObjectIdentifier": USER_ID, "ComputerSID": WEB_ID}]},
        # No meta/type: infer sessions from the row shape.
        {"data": [{"UserSID": USER_ID, "ComputerSID": WEB_ID}]},
        # No meta/type: infer local admins from the row shape.
        {
            "data": [
                {
                    "ObjectIdentifier": USER_ID,
                    "ComputerSID": WEB_ID,
                }
            ]
        },
    ]
    result = normalize_documents(documents)
    types = {edge["type"] for edge in result["edges"]}
    assert {
        "hassession",
        "adminsto",
        "canrdp",
        "canpsremote",
        "candcom",
    } <= types
    assert result["documents"] == 9
    assert result["rows"] == 9
    assert result["relations"] == 5


def test_invalid_documents_report_issues_without_inventing_objects() -> None:
    with pytest.raises(ValueError, match="at least one SharpHound document"):
        normalize_documents()
    with pytest.raises(ValueError, match="documents must be a list"):
        normalize_documents(3)
    with pytest.raises(ValueError, match="at most 20 documents"):
        normalize_documents([{}] * 21)

    result = normalize_documents(
        [
            3,
            {"data": "not-a-list"},
            {"users": "not-a-list"},
            {"mystery": [{"foo": "bar"}]},
            {"meta": {"type": "mystery"}, "data": [{"foo": "bar"}]},
            {
                "meta": {"type": "users"},
                "data": [
                    1,
                    {"Properties": {"enabled": True}},
                    {"ObjectIdentifier": USER_ID, "Properties": {"name": "alice"}},
                ],
            },
        ]
    )
    assert [node["id"] for node in result["nodes"]] == [USER_ID]
    codes = {issue["code"] for issue in result["issues"]}
    assert {
        "document_not_object",
        "no_collection",
        "collection_not_list",
        "unknown_collection",
        "row_not_object",
        "missing_object_id",
    } <= codes

    with pytest.raises(ValueError, match="no SharpHound objects or relationships"):
        normalize_documents([{"mystery": [{"foo": "bar"}]}])


def test_row_and_edge_caps_are_enforced(monkeypatch: Any) -> None:
    monkeypatch.setattr(ingest, "MAX_ROWS", 1)
    with pytest.raises(ValueError, match="at most 1 rows"):
        normalize_documents(
            [
                {
                    "meta": {"type": "users"},
                    "data": [
                        {"ObjectIdentifier": "U1"},
                        {"ObjectIdentifier": "U2"},
                    ],
                }
            ]
        )

    monkeypatch.setattr(ingest, "MAX_EDGES", 0)
    with pytest.raises(ValueError, match="more than 0 relationships"):
        normalize_documents(
            [
                {
                    "users": [
                        {
                            "ObjectIdentifier": USER_ID,
                            "MemberOf": [{"ObjectIdentifier": GROUP_ID}],
                        }
                    ]
                }
            ]
        )


def test_domain_highvalue_and_invalid_relation_shapes() -> None:
    result = normalize_documents(
        {
            "domains": [
                {"ObjectIdentifier": "D1", "Properties": {"name": "LAB.LOCAL"}}
            ],
            "users": [
                {
                    "ObjectIdentifier": USER_ID,
                    "Properties": {"name": "alice", "highvalue": "yes"},
                    "MemberOf": [1.5],
                    "AllowedToDelegate": 1.5,
                    "Aces": [
                        {"RightName": "GenericAll"},
                        {"PrincipalSID": USER_ID},
                    ],
                }
            ],
        }
    )
    nodes = {node["id"]: node for node in result["nodes"]}
    assert nodes["D1"]["type"] == "domain"
    assert nodes["D1"]["highvalue"] is True
    assert nodes[USER_ID]["highvalue"] is True
    assert result["edges"] == []

    issues = normalize_documents(
        [
            {"data": ["not-a-row"]},
            {"data": [{"foo": "bar"}]},
            {"meta": {"type": "users"}, "data": [1]},
            {"users": [{"ObjectIdentifier": USER_ID, "Properties": {"name": "u"}}]},
        ]
    )
    assert {issue["code"] for issue in issues["issues"]} >= {
        "unknown_collection",
        "row_not_object",
    }


def test_analyze_documents_builds_highvalue_paths_and_ledger() -> None:
    result = analyze_documents(GRAPH_DOCUMENTS)
    assert result["sandbox"] is False
    assert result["summary"]["documents"] == 3
    assert result["summary"]["objects"] == 4
    assert result["summary"]["relations"] == 3
    assert result["summary"]["highvalue_nodes"] == 2
    assert result["summary"]["highvalue_paths"] == 2
    assert result["summary"]["executed"] is False
    assert result["summary"]["sent"] is False
    assert all(finding["kind"] == "privilege_path" for finding in result["findings"])
    assert result["graph"]["highlight"]["nodes"]

    rows = to_ledger("10.10.10.5", result)
    assert len(rows) == 2
    assert {row["module"] for row in rows} == {"bloodhound-ingest"}
    assert {row["cwe"] for row in rows} == {"CWE-269"}
    duplicate = {"findings": result["findings"] + result["findings"]}
    assert len(to_ledger("10.10.10.5", duplicate)) == 2
    fallback = to_ledger("host", {"findings": [{"kind": "other", "severity": "odd"}]})
    assert fallback[0]["severity"] == "MEDIUM"

    limited = analyze_documents(
        GRAPH_DOCUMENTS, sources=[USER_ID], targets=[DC_ID], max_hops=2
    )
    assert limited["paths"] == []
    with pytest.raises(ValueError, match="unknown source node"):
        analyze_documents(GRAPH_DOCUMENTS, sources=["missing"])
    with pytest.raises(ValueError, match="max_hops must be between"):
        analyze_documents(GRAPH_DOCUMENTS, max_hops=0)


def test_sandbox_ingest_is_deterministic_and_offline() -> None:
    first = sandbox_ingest_result()
    assert first == sandbox_ingest_result()
    assert first["sandbox"] is True
    assert first["summary"]["highvalue_paths"] == 2
    assert first["summary"]["executed"] is False
    assert first["summary"]["sent"] is False
    assert len(to_ledger("10.10.10.5", first)) == 2
    json.dumps(first)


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
    assert client.post("/api/bloodhound/ingest", json={}).status_code == 400

    response = client.post(
        "/api/bloodhound/ingest",
        json={"documents": [{"users": []}]},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is True
    assert body["summary"]["highvalue_paths"] == 2
    assert (
        client.post(
            "/api/bloodhound/ingest",
            json={"documents": [{"users": []}], "engagement_id": "nope"},
        ).status_code
        == 404
    )

    engagement = client.post("/api/engagement/sandbox-seed").json()["engagement"]
    response = client.post(
        "/api/bloodhound/ingest",
        json={
            "documents": [{"users": []}],
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 2
    vulns = client.get(f"/api/engagement/{engagement['id']}/vulns/effective").json()
    assert any(row["name"].startswith("BloodHound path:") for row in vulns["vulns"])


def test_router_real_ingest_scope_and_bad_input(
    tmp_path: Any, monkeypatch: Any
) -> None:
    client = _client(tmp_path, monkeypatch, sandbox=False)
    response = client.post(
        "/api/bloodhound/ingest", json={"documents": GRAPH_DOCUMENTS}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["sandbox"] is False
    assert body["summary"]["highvalue_paths"] == 2
    assert body["summary"]["documents"] == 3

    assert (
        client.post(
            "/api/bloodhound/ingest",
            json={"documents": [{"mystery": [{"foo": "bar"}]}]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/bloodhound/ingest",
            json={"documents": GRAPH_DOCUMENTS, "sources": ["missing"]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/bloodhound/ingest",
            json={"documents": GRAPH_DOCUMENTS, "max_hops": 0},
        ).status_code
        == 400
    )

    engagement = client.post(
        "/api/engagement",
        json={"name": "sharphound-lab", "scope": ["10.10.10.0/24"]},
    ).json()
    response = client.post(
        "/api/bloodhound/ingest",
        json={
            "documents": GRAPH_DOCUMENTS,
            "host": "10.10.10.5",
            "engagement_id": engagement["id"],
        },
    )
    assert response.status_code == 200
    assert response.json()["ingested"] == 2

    out_of_scope = client.post(
        "/api/bloodhound/ingest",
        json={
            "documents": GRAPH_DOCUMENTS,
            "host": "192.0.2.9",
            "engagement_id": engagement["id"],
        },
    )
    assert out_of_scope.status_code == 200
    assert out_of_scope.json()["ingested"] == 0
    assert out_of_scope.json()["skipped_out_of_scope"] == ["192.0.2.9"]
