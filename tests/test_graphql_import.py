"""Backlog #54: offline GraphQL introspection import -> deterministic probes."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from services.graphql_import import (
    LIMITATIONS,
    MAX_DEPTH,
    MAX_INPUT,
    MAX_TARGETS,
    analyze,
)

REPO = Path(__file__).resolve().parent.parent
WEB = REPO / "h4k" / "web"


def _type(kind: str, name: str | None = None, of_type: Any = None) -> dict[str, Any]:
    return {"kind": kind, "name": name, "ofType": of_type}


def _nonnull(ref: Any) -> dict[str, Any]:
    return _type("NON_NULL", None, ref)


def _list(ref: Any) -> dict[str, Any]:
    return _type("LIST", None, ref)


def _field(
    name: str,
    ref: Any,
    args: list[dict[str, Any]] | None = None,
    deprecated: bool = False,
) -> dict[str, Any]:
    return {
        "name": name,
        "type": ref,
        "args": args or [],
        "isDeprecated": deprecated,
        "deprecationReason": "old" if deprecated else None,
    }


def _arg(name: str, ref: Any) -> dict[str, Any]:
    return {"name": name, "type": ref}


SCHEMA = {
    "data": {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation"},
            "subscriptionType": {"name": "Subscription"},
            "types": [
                {
                    "kind": "OBJECT",
                    "name": "Query",
                    "fields": [
                        _field("health", _type("ENUM", "Health")),
                        _field("legacyUser", _type("OBJECT", "User"), deprecated=True),
                        _field(
                            "node",
                            _type("INTERFACE", "Node"),
                            [_arg("id", _nonnull(_type("SCALAR", "ID")))],
                        ),
                        _field(
                            "search",
                            _nonnull(_list(_nonnull(_type("UNION", "SearchResult")))),
                            [_arg("term", _nonnull(_type("SCALAR", "String")))],
                        ),
                        _field(
                            "user",
                            _type("OBJECT", "User"),
                            [_arg("id", _nonnull(_type("SCALAR", "ID")))],
                        ),
                        _field(
                            "users",
                            _nonnull(_list(_nonnull(_type("OBJECT", "User")))),
                            [_arg("first", _type("SCALAR", "Int"))],
                        ),
                        _field(
                            "withEnum",
                            _type("ENUM", "Health"),
                            [_arg("state", _type("ENUM", "Health"))],
                        ),
                    ],
                },
                {
                    "kind": "OBJECT",
                    "name": "Mutation",
                    "fields": [
                        _field(
                            "createUser",
                            _nonnull(_type("OBJECT", "User")),
                            [
                                _arg(
                                    "input",
                                    _nonnull(_type("INPUT_OBJECT", "UserInput")),
                                )
                            ],
                        )
                    ],
                },
                {
                    "kind": "OBJECT",
                    "name": "Subscription",
                    "fields": [_field("userChanged", _type("OBJECT", "User"))],
                },
                {
                    "kind": "OBJECT",
                    "name": "User",
                    "fields": [
                        _field("id", _nonnull(_type("SCALAR", "ID"))),
                        _field("name", _type("SCALAR", "String")),
                        _field("email", _type("SCALAR", "String")),
                        _field("friends", _list(_type("OBJECT", "User"))),
                        _field(
                            "posts",
                            _nonnull(_list(_nonnull(_type("OBJECT", "Post")))),
                            [_arg("first", _nonnull(_type("SCALAR", "Int")))],
                        ),
                    ],
                },
                {
                    "kind": "OBJECT",
                    "name": "Post",
                    "fields": [
                        _field("id", _nonnull(_type("SCALAR", "ID"))),
                        _field("title", _type("SCALAR", "String")),
                    ],
                },
                {
                    "kind": "INTERFACE",
                    "name": "Node",
                    "fields": [_field("id", _nonnull(_type("SCALAR", "ID")))],
                    "possibleTypes": [{"name": "User"}],
                },
                {
                    "kind": "UNION",
                    "name": "SearchResult",
                    "possibleTypes": [{"name": "User"}],
                },
                {
                    "kind": "ENUM",
                    "name": "Health",
                    "enumValues": [{"name": "OK"}, {"name": "DEGRADED"}],
                },
                {
                    "kind": "ENUM",
                    "name": "Role",
                    "enumValues": [{"name": "USER"}, {"name": "ADMIN"}],
                },
                {
                    "kind": "INPUT_OBJECT",
                    "name": "UserInput",
                    "inputFields": [
                        _arg("name", _nonnull(_type("SCALAR", "String"))),
                        _arg("age", _type("SCALAR", "Int")),
                        _arg("role", _type("ENUM", "Role")),
                    ],
                },
            ],
        }
    }
}


def _schema_text(data: dict[str, Any] | None = None) -> str:
    return json.dumps(data if data is not None else SCHEMA)


def _find(result: dict[str, Any], operation: str, field: str) -> dict[str, Any]:
    for target in result["targets"]:
        if target["operation_type"] == operation and target["field"] == field:
            return target
    raise AssertionError(f"missing {operation} {field}")


def test_introspection_targets_documents_and_variables() -> None:
    result = analyze(_schema_text())

    assert result["read_only"] is True
    assert result["limitations"] == LIMITATIONS
    assert [target["field"] for target in result["targets"]] == [
        "health",
        "legacyUser",
        "node",
        "search",
        "user",
        "users",
        "withEnum",
        "createUser",
        "userChanged",
    ]
    summary = result["summary"]
    assert summary["source_format"] == "data"
    assert summary["types"] == 10
    assert summary["root_fields"] == 9
    assert summary["targets"] == 9
    assert summary["arguments"] == 6
    assert summary["deprecated_fields"] == 1
    assert summary["depth"] == 2
    assert summary["operation_types"] == {
        "query": 7,
        "mutation": 1,
        "subscription": 1,
    }
    assert summary["endpoint"] == ""
    assert summary["endpoint_known"] is False

    user = _find(result, "query", "user")
    assert user["document"] == (
        "query H4K_Query_user($id: ID!) { user(id: $id) "
        "{ email friends { __typename } id name posts(first: 0) { id title } } }"
    )
    assert user["variables"] == {"id": ""}
    assert user["arguments"] == [{"name": "id", "type": "ID!"}]
    assert user["mutation_points"] == ["arg:id", "field:user.posts.first"]
    assert user["returns_list"] is False
    assert user["url"] == ""
    assert user["url_resolved"] is False

    users = _find(result, "query", "users")
    assert users["returns_list"] is True
    assert users["document"].startswith("query H4K_Query_users($first: Int)")
    assert users["variables"] == {"first": 0}

    health = _find(result, "query", "health")
    assert health["document"] == "query H4K_Query_health { health }"
    assert health["selection"] == ""

    enum_arg = _find(result, "query", "withEnum")
    assert enum_arg["variables"] == {"state": "DEGRADED"}
    assert enum_arg["arguments"] == [{"name": "state", "type": "Health"}]

    created = _find(result, "mutation", "createUser")
    assert created["document"] == (
        "mutation H4K_Mutation_createUser($input: UserInput!) "
        "{ createUser(input: $input) { email friends { __typename } id name "
        "posts(first: 0) { id title } } }"
    )
    assert created["variables"] == {"input": {"age": 0, "name": "", "role": "ADMIN"}}

    assert _find(result, "subscription", "userChanged")["returns_list"] is False
    assert _find(result, "query", "legacyUser")["deprecated"] is True

    node = _find(result, "query", "node")
    assert node["document"].startswith(
        "query H4K_Query_node($id: ID!) { node(id: $id) { __typename ... on User {"
    )
    search = _find(result, "query", "search")
    assert search["document"].startswith(
        "query H4K_Query_search($term: String!) { search(term: $term) "
        "{ __typename ... on User {"
    )
    assert search["returns_list"] is True


def test_depth_shapes_selection_and_nested_arguments() -> None:
    flat = analyze(
        _schema_text(),
        depth=1,
        include_types=["query"],
        base_url="https://gql.example.test/v1/",
    )
    user = _find(flat, "query", "user")
    assert user["document"] == (
        "query H4K_Query_user($id: ID!) { user(id: $id) { email id name } }"
    )
    assert user["mutation_points"] == ["arg:id"]
    assert user["url"] == "https://gql.example.test/v1"
    assert user["url_resolved"] is True
    assert flat["summary"]["targets"] == 7
    assert flat["summary"]["operation_types"] == {"query": 7}
    assert all(target["url_resolved"] for target in flat["targets"])

    deep = analyze(_schema_text(), depth=4, include_types=["query"])
    baseline = analyze(_schema_text(), include_types=["query"])
    assert (
        _find(deep, "query", "user")["document"]
        == _find(baseline, "query", "user")["document"]
    )


def test_deprecated_recursion_and_endpoint_issues() -> None:
    result = analyze(_schema_text())
    issues = result["issues"]
    assert any("deprecated root field" in issue for issue in issues)
    assert any("recursive type(s) stopped" in issue for issue in issues)
    assert any("no GraphQL endpoint supplied" in issue for issue in issues)


def test_target_cap_and_omitted_count() -> None:
    result = analyze(_schema_text(), max_targets=2)
    assert result["summary"]["targets"] == 2
    assert result["summary"]["omitted"] == 7
    assert result["summary"]["truncated"] is True
    assert [target["field"] for target in result["targets"]] == ["health", "legacyUser"]
    assert any("omitted at max_targets=2" in issue for issue in result["issues"])


def test_bare_schema_envelope_and_default_root_names() -> None:
    raw = SCHEMA["data"]["__schema"]
    plain = {"__schema": raw}
    result = analyze(_schema_text(plain))
    assert result["summary"]["source_format"] == "schema"
    assert result["summary"]["root_fields"] == 9

    no_roots = {"data": {"__schema": {"types": [{"kind": "OBJECT", "name": "Empty"}]}}}
    with pytest.raises(ValueError, match="no supported root fields"):
        analyze(_schema_text(no_roots))


def test_typed_root_object_and_unknown_type_are_honest() -> None:
    schema = {
        "__schema": {
            "queryType": {"name": "Query"},
            "types": [
                {
                    "kind": "OBJECT",
                    "name": "Query",
                    "fields": [
                        _field("ghost", _type("OBJECT", "Missing")),
                        _field("broken", {}),
                    ],
                }
            ],
        }
    }
    result = analyze(_schema_text(schema), base_url="http://127.0.0.1:8080/graphql")
    ghost = _find(result, "query", "ghost")
    assert ghost["document"] == ("query H4K_Query_ghost { ghost { __typename } }")
    assert ghost["url_resolved"] is True
    assert any(
        "unresolved type/argument reference" in issue for issue in result["issues"]
    )
    assert any("Missing" in issue for issue in result["issues"])


def test_missing_root_type_and_invalid_field_names() -> None:
    schema = {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation"},
            "types": [
                {
                    "kind": "OBJECT",
                    "name": "Query",
                    "fields": [
                        _field("ok", _type("SCALAR", "String")),
                        _field("9bad", _type("SCALAR", "String")),
                    ],
                }
            ],
        }
    }
    result = analyze(_schema_text(schema))
    assert [target["field"] for target in result["targets"]] == ["ok"]
    assert any("root type 'Mutation' is missing" in issue for issue in result["issues"])
    assert any("invalid query field name" in issue for issue in result["issues"])


def test_edge_types_missing_lists_and_invalid_args() -> None:
    schema = {
        "__schema": {
            "queryType": {"name": "Query"},
            "types": [
                {
                    "kind": "OBJECT",
                    "name": "Query",
                    "fields": [
                        _field(
                            "booleans",
                            _type("SCALAR", "Boolean"),
                            [_arg("flag", _type("SCALAR", "Boolean"))],
                        ),
                        _field(
                            "floats",
                            _type("SCALAR", "Float"),
                            [_arg("ratio", _type("SCALAR", "Float"))],
                        ),
                        _field(
                            "custom",
                            _type("SCALAR", "DateTime"),
                            [_arg("blob", _type("SCALAR", "DateTime"))],
                        ),
                        _field(
                            "ids",
                            _list(_type("SCALAR", "ID")),
                            [
                                _arg(
                                    "ids",
                                    _nonnull(_list(_nonnull(_type("SCALAR", "ID")))),
                                )
                            ],
                        ),
                        _field(
                            "pick",
                            _type("ENUM", "Color"),
                            [_arg("color", _type("ENUM", "Color"))],
                        ),
                        _field(
                            "node",
                            _type("OBJECT", "Node"),
                            [
                                _arg("preview", _type("SCALAR", "Boolean")),
                                _arg("ratio", _type("SCALAR", "Float")),
                                _arg("blob", _type("SCALAR", "DateTime")),
                            ],
                        ),
                        _field("tag", _type("OBJECT", "Tag")),
                        _field("bag", _type("OBJECT", "Bag"), args="nope"),  # type: ignore[arg-type]
                        _field(
                            "badarg",
                            _type("OBJECT", "Bag"),
                            ["x", {"name": 1}, {"name": "ok", "type": {}}],  # type: ignore[list-item]
                        ),
                        _field("empty", _type("OBJECT", "Empty")),
                        _field("weird", _type("OBJECT", "NoFields")),
                        _field("unionless", _type("UNION", "MissingUnion")),
                        _field("iface", _type("INTERFACE", "Iface")),
                    ],
                },
                {
                    "kind": "OBJECT",
                    "name": "Node",
                    "fields": [
                        _field("text", _type("SCALAR", "String")),
                        _field(
                            "child",
                            _type("OBJECT", "Leaf"),
                            [
                                _arg("flag", _type("SCALAR", "Boolean")),
                                _arg("color", _type("ENUM", "Color")),
                                _arg("ids", _list(_type("SCALAR", "ID"))),
                                _arg("obj", _type("INPUT_OBJECT", "TagInput")),
                            ],
                        ),
                    ],
                },
                {
                    "kind": "OBJECT",
                    "name": "Leaf",
                    "fields": [_field("id", _nonnull(_type("SCALAR", "ID")))],
                },
                {
                    "kind": "OBJECT",
                    "name": "Tag",
                    "fields": [_field("bad-name", _type("SCALAR", "String"))],
                },
                {"kind": "OBJECT", "name": "Bag", "fields": "nope"},
                {"kind": "OBJECT", "name": "Empty", "fields": []},
                {"kind": "OBJECT", "name": "NoFields"},
                {"kind": "INTERFACE", "name": "Iface"},
                {"kind": "ENUM", "name": "Color", "enumValues": []},
                {
                    "kind": "INPUT_OBJECT",
                    "name": "TagInput",
                    "inputFields": [
                        _arg("colors", _list(_type("ENUM", "Color"))),
                        _arg("flag", _type("SCALAR", "Boolean")),
                        _arg("ratio", _type("SCALAR", "Float")),
                        _arg("when", _type("SCALAR", "DateTime")),
                        _arg("9bad", _type("SCALAR", "String")),
                    ],
                },
            ],
        }
    }
    result = analyze(_schema_text(schema))
    assert _find(result, "query", "booleans")["variables"] == {"flag": False}
    assert _find(result, "query", "floats")["variables"] == {"ratio": 0.0}
    assert _find(result, "query", "custom")["variables"] == {"blob": ""}
    ids = _find(result, "query", "ids")
    assert ids["variables"] == {"ids": []}
    assert ids["returns_list"] is True
    assert _find(result, "query", "pick")["variables"] == {"color": ""}

    node = _find(result, "query", "node")
    assert node["variables"] == {"preview": False, "ratio": 0.0, "blob": ""}
    assert "text" in node["document"]
    assert "child(flag: false, color: null, ids: [], obj: {" in node["document"]
    assert "}) { id }" in node["document"]
    assert "field:node.child.flag" in node["mutation_points"]
    assert "field:node.child.obj.colors" not in node["mutation_points"]

    for name in ("tag", "bag", "empty", "weird", "unionless", "iface"):
        assert _find(result, "query", name)["document"].endswith("{ __typename } }")
    assert _find(result, "query", "badarg")["document"] == (
        "query H4K_Query_badarg { badarg { __typename } }"
    )
    assert any(
        "unresolved type/argument reference" in issue for issue in result["issues"]
    )


@pytest.mark.parametrize(
    ("schema", "match"),
    [
        ("", "empty"),
        ("  ", "empty"),
        ("null", "object"),
        ("[1, 2]", "object"),
        ("not json", "valid JSON"),
        ('{"data": {}}', "__schema"),
        ('{"__schema": {"types": "nope"}}', "types list"),
        ('{"__schema": {"types": []}}', "no types"),
    ],
)
def test_invalid_introspection(schema: str, match: str) -> None:
    with pytest.raises(ValueError, match=match):
        analyze(schema)


def test_invalid_options() -> None:
    with pytest.raises(ValueError, match="between 1"):
        analyze(_schema_text(), depth=0)
    with pytest.raises(ValueError, match="between 1"):
        analyze(_schema_text(), depth=MAX_DEPTH + 1)
    with pytest.raises(ValueError, match="integer"):
        analyze(_schema_text(), depth=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="between 1"):
        analyze(_schema_text(), max_targets=0)
    with pytest.raises(ValueError, match="between 1"):
        analyze(_schema_text(), max_targets=MAX_TARGETS + 1)
    with pytest.raises(ValueError, match="integer"):
        analyze(_schema_text(), max_targets=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unsupported operation type"):
        analyze(_schema_text(), include_types=["fetch"])
    with pytest.raises(ValueError, match="http"):
        analyze(_schema_text(), base_url="ftp://example.test")
    with pytest.raises(ValueError, match="exceeds"):
        analyze("{" + " " * MAX_INPUT + "}")


def test_ui_card_and_palette_are_wired() -> None:
    html = (WEB / "index.html").read_text()
    app = (WEB / "app.js").read_text()
    for marker in (
        'id="btn-gql-import"',
        'id="gql-schema"',
        'id="gql-base"',
        'id="gql-body"',
    ):
        assert marker in html
    assert 'data-cmd="gqlspec"' in html
    assert 'data-btn="btn-gql-import"' in html
    assert "/api/graphql/import" in app
    assert "$('btn-gql-import').addEventListener" in app


def _client(tmp_path: Any, monkeypatch: Any) -> Any:
    monkeypatch.setenv("H4K_REFRESH_CVE", "0")
    monkeypatch.setenv("H4K_SANDBOX", "0")
    monkeypatch.setenv("H4K_DATA_DIR", str(tmp_path))
    import main as main_module

    @asynccontextmanager
    async def _noop(_app: Any) -> Any:
        yield

    main_module.app.router.lifespan_context = _noop
    from fastapi.testclient import TestClient

    return TestClient(main_module.app)


def test_router_import_and_validation(tmp_path: Any, monkeypatch: Any) -> None:
    client = _client(tmp_path, monkeypatch)
    response = client.post(
        "/api/graphql/import",
        json={
            "schema_text": _schema_text(),
            "base_url": "https://gql.example.test/graphql",
            "max_targets": 3,
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["summary"]["targets"] == 3
    assert body["read_only"] is True
    assert body["limitations"]
    assert body["targets"][0]["url_resolved"] is True

    assert client.post("/api/graphql/import", json={}).status_code == 400
    assert (
        client.post("/api/graphql/import", json={"schema_text": "nope"}).status_code
        == 400
    )
    assert (
        client.post(
            "/api/graphql/import",
            json={"schema_text": _schema_text(), "depth": 0},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/graphql/import",
            json={"schema_text": _schema_text(), "max_targets": 0},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/graphql/import",
            json={"schema_text": _schema_text(), "include_types": ["fetch"]},
        ).status_code
        == 400
    )
