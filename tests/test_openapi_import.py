"""Backlog #55: offline OpenAPI/Swagger import -> deterministic fuzz targets."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from services.openapi_import import (
    LIMITATIONS,
    MAX_INPUT,
    MAX_TARGETS,
    analyze,
)

REPO = Path(__file__).resolve().parent.parent
WEB = REPO / "h4k" / "web"

OPENAPI_SPEC = {
    "openapi": "3.1.0",
    "info": {"title": "Pet API", "version": "1.2.3"},
    "servers": [{"url": "https://api.example.test/v1/"}],
    "security": [{"bearerAuth": []}],
    "components": {
        "parameters": {
            "Page": {
                "name": "page",
                "in": "query",
                "required": False,
                "schema": {"type": "integer"},
            }
        },
        "schemas": {
            "Pet": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": {"type": "string"},
                    "age": {"type": "integer"},
                    "tags": {"type": "array", "items": {"type": "string"}},
                    "owner": {
                        "type": "object",
                        "properties": {"id": {"type": "integer"}},
                    },
                },
            }
        },
        "requestBodies": {
            "PetBody": {
                "required": True,
                "content": {
                    "application/json": {"schema": {"$ref": "#/components/schemas/Pet"}}
                },
            }
        },
    },
    "paths": {
        "/pets/{petId}": {
            "parameters": [
                {
                    "name": "petId",
                    "in": "path",
                    "required": True,
                    "schema": {"type": "integer"},
                }
            ],
            "get": {
                "operationId": "getPet",
                "summary": "Fetch one pet",
                "tags": ["pets"],
                "security": [],
                "parameters": [{"$ref": "#/components/parameters/Page"}],
                "responses": {"200": {}, "404": {}},
            },
        },
        "/pets": {
            "post": {
                "operationId": "createPet",
                "summary": "Create a pet",
                "tags": ["pets", "write"],
                "requestBody": {"$ref": "#/components/requestBodies/PetBody"},
                "responses": {"201": {}},
            }
        },
        "/health": {
            "get": {
                "security": [],
                "responses": {"200": {}},
            }
        },
    },
}

SWAGGER_YAML = """swagger: "2.0"
info:
  title: User API
  version: "2.1"
host: api.example.test
schemes: [http, https]
basePath: /v2
security:
  - basicAuth: []
paths:
  /users/{id}:
    get:
      operationId: getUser
      parameters:
        - name: id
          in: path
          required: true
          type: integer
        - name: verbose
          in: query
          type: boolean
      responses:
        "200": {}
  /users:
    post:
      operationId: createUser
      consumes:
        - application/json
      parameters:
        - name: body
          in: body
          required: true
          schema:
            type: object
            required: [name]
            properties:
              name:
                type: string
              age:
                type: integer
      responses:
        "201": {}
"""


def _spec(data: dict[str, Any]) -> str:
    return json.dumps(data)


def _find(result: dict[str, Any], method: str, path: str) -> dict[str, Any]:
    for target in result["targets"]:
        if target["method"] == method and target["path"] == path:
            return target
    raise AssertionError(f"missing {method} {path}")


def test_openapi_json_targets_and_refs() -> None:
    result = analyze(_spec(OPENAPI_SPEC))

    assert result["read_only"] is True
    assert result["limitations"] == LIMITATIONS
    summary = result["summary"]
    assert summary["title"] == "Pet API"
    assert summary["api_version"] == "1.2.3"
    assert summary["spec_version"] == "3.1.0"
    assert summary["source_format"] == "json"
    assert summary["base_url"] == "https://api.example.test/v1"
    assert summary["paths"] == 3
    assert summary["operations"] == 3
    assert summary["targets"] == 3
    assert summary["parameters"] == 2
    assert summary["body_operations"] == 1
    assert summary["auth_operations"] == 1
    assert summary["mutating_operations"] == 1
    assert summary["resolved_urls"] == 3
    assert summary["methods"] == {"get": 2, "post": 1}

    fetched = _find(result, "GET", "/pets/{petId}")
    assert fetched["url"] == "https://api.example.test/v1/pets/1"
    assert fetched["auth_required"] is False
    assert fetched["summary"] == "Fetch one pet"
    assert fetched["tags"] == ["pets"]
    assert fetched["response_codes"] == ["200", "404"]
    assert fetched["parameters"] == [
        {"name": "page", "in": "query", "required": False, "type": "integer"},
        {"name": "petId", "in": "path", "required": True, "type": "integer"},
    ]
    assert fetched["mutation_points"] == ["query:page", "path:petId"]

    created = _find(result, "POST", "/pets")
    assert created["auth_required"] is True
    assert created["auth_schemes"] == ["bearerAuth"]
    assert created["content_type"] == "application/json"
    assert created["body_required"] is True
    assert created["body"] == {
        "age": 0,
        "name": "",
        "owner": {"id": 0},
        "tags": [],
    }
    assert created["body_fields"] == [
        {"name": "age", "type": "integer", "required": False},
        {"name": "name", "type": "string", "required": True},
        {"name": "owner", "type": "object", "required": False},
        {"name": "tags", "type": "array", "required": False},
    ]
    assert created["mutation_points"] == [
        "body:age",
        "body:name",
        "body:owner",
        "body:tags",
    ]

    health = _find(result, "GET", "/health")
    assert health["operation_id"] == "get_health"
    assert health["url_resolved"] is True


def test_swagger_yaml_base_path_and_body() -> None:
    result = analyze(SWAGGER_YAML)

    summary = result["summary"]
    assert summary["source_format"] == "yaml"
    assert summary["spec_version"] == "2.0"
    assert summary["base_url"] == "https://api.example.test/v2"
    assert summary["targets"] == 2

    fetched = _find(result, "GET", "/users/{id}")
    assert fetched["url"] == "https://api.example.test/v2/users/1"
    assert fetched["auth_required"] is True
    assert fetched["auth_schemes"] == ["basicAuth"]
    assert fetched["parameters"] == [
        {"name": "id", "in": "path", "required": True, "type": "integer"},
        {"name": "verbose", "in": "query", "required": False, "type": "boolean"},
    ]

    created = _find(result, "POST", "/users")
    assert created["content_type"] == "application/json"
    assert created["body"] == {"age": 0, "name": ""}
    assert created["body_fields"] == [
        {"name": "age", "type": "integer", "required": False},
        {"name": "name", "type": "string", "required": True},
    ]


def test_base_url_override_and_method_filter() -> None:
    result = analyze(
        _spec(OPENAPI_SPEC),
        base_url="http://127.0.0.1:8080/lab/",
        include_methods=["POST"],
    )
    assert [target["method"] for target in result["targets"]] == ["POST"]
    assert result["targets"][0]["url"] == "http://127.0.0.1:8080/lab/pets"
    assert result["summary"]["methods"] == {"post": 1}
    assert result["summary"]["operations"] == 1


def test_target_cap_and_missing_base_url() -> None:
    spec = {
        "openapi": "3.0.0",
        "info": {"title": "Many", "version": "1"},
        "paths": {
            "/a": {"get": {}},
            "/b": {"get": {}},
            "/c": {"get": {}},
        },
    }
    result = analyze(_spec(spec), max_targets=2)
    assert result["summary"]["targets"] == 2
    assert result["summary"]["omitted"] == 1
    assert result["summary"]["truncated"] is True
    assert result["targets"][0]["url"] == "/a"
    assert result["targets"][0]["url_resolved"] is False
    assert any("no server/base URL" in issue for issue in result["issues"])
    assert any("omitted at max_targets=2" in issue for issue in result["issues"])


def test_template_server_and_unresolved_refs_are_honest() -> None:
    spec = {
        "openapi": "3.0.0",
        "info": {"title": "T", "version": "1"},
        "servers": [{"url": "https://{region}.example.test"}],
        "paths": {
            "/items": {
                "get": {
                    "parameters": [{"$ref": "#/components/parameters/Missing"}],
                }
            },
            "not-a-path": {"get": {}},
        },
    }
    result = analyze(_spec(spec))
    target = _find(result, "GET", "/items")
    assert target["url"] == "https://{region}.example.test/items"
    assert target["url_resolved"] is False
    assert any("template placeholders" in issue for issue in result["issues"])
    assert any("unresolved $ref" in issue for issue in result["issues"])
    assert any("non-path key" in issue for issue in result["issues"])


def test_schema_shapes_and_resolver_edge_cases() -> None:
    spec = {
        "openapi": "3.0.0",
        "info": {"title": "Shapes", "version": "1"},
        "x-list": [{"name": "listed", "in": "cookie", "type": "string"}],
        "paths": {
            "/typed": {
                "post": {
                    "parameters": [
                        "not-a-parameter",
                        {"$ref": "https://example.test/remote.json"},
                        {"$ref": "#/x-list/0"},
                        {"$ref": "#/x-list/9"},
                        {
                            "name": "h",
                            "in": "header",
                            "schema": {"type": ["string", "null"]},
                        },
                        {"name": "bad", "in": "nonsense", "type": "string"},
                        {"name": "num", "in": "query", "schema": {"type": "number"}},
                        {"name": "bool", "in": "query", "schema": {"type": "boolean"}},
                        {
                            "name": "arr",
                            "in": "query",
                            "schema": {"items": {"type": "string"}},
                        },
                        {"name": "bad-schema", "in": "query", "schema": []},
                        {
                            "name": "props-only",
                            "in": "query",
                            "schema": {"properties": {"k": {"type": "string"}}},
                        },
                        {
                            "name": "allof-only",
                            "in": "query",
                            "schema": {"allOf": [{"type": "object"}]},
                        },
                    ],
                    "requestBody": {"required": True},
                }
            },
            "/allof": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/problem+json": {
                                "schema": {
                                    "allOf": [
                                        {
                                            "type": "object",
                                            "properties": {"a": {"type": "integer"}},
                                        },
                                        {"properties": {"b": {"type": "boolean"}}},
                                    ]
                                }
                            }
                        }
                    }
                }
            },
            "/oneof": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "oneOf": [
                                        {
                                            "type": "object",
                                            "properties": {"x": {"type": "number"}},
                                        }
                                    ]
                                }
                            }
                        }
                    }
                }
            },
            "/bare": {
                "put": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"type": "object"},
                            }
                        }
                    }
                }
            },
            "/list-schema": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"items": {"type": "string"}},
                            }
                        }
                    }
                }
            },
            "/no-schema": {
                "post": {
                    "requestBody": {
                        "content": {"application/json": {}},
                    }
                }
            },
            "/bad-item": "not-an-object",
        },
    }
    result = analyze(_spec(spec))
    assert any("not an object" in issue for issue in result["issues"])
    typed = _find(result, "POST", "/typed")
    assert typed["body"] is None
    assert typed["body_required"] is True
    assert typed["parameters"] == [
        {"name": "allof-only", "in": "query", "required": False, "type": "object"},
        {"name": "arr", "in": "query", "required": False, "type": "array"},
        {"name": "bad-schema", "in": "query", "required": False, "type": "unknown"},
        {"name": "bool", "in": "query", "required": False, "type": "boolean"},
        {"name": "h", "in": "header", "required": False, "type": "string|null"},
        {"name": "listed", "in": "cookie", "required": False, "type": "string"},
        {"name": "num", "in": "query", "required": False, "type": "number"},
        {"name": "props-only", "in": "query", "required": False, "type": "object"},
    ]
    assert typed["mutation_points"] == [
        "query:allof-only",
        "query:arr",
        "query:bad-schema",
        "query:bool",
        "header:h",
        "cookie:listed",
        "query:num",
        "query:props-only",
    ]
    assert any("example.test/remote.json" in ref for ref in result["issues"])

    allof = _find(result, "POST", "/allof")
    assert allof["content_type"] == "application/problem+json"
    assert allof["body"] == {"a": 0, "b": False}
    assert _find(result, "POST", "/oneof")["body"] == {"x": 0.0}
    assert _find(result, "PUT", "/bare")["body"] == {}
    assert _find(result, "POST", "/list-schema")["body"] == []
    assert _find(result, "POST", "/no-schema")["body"] is None


def test_swagger_without_host_and_base_path_without_slash() -> None:
    schema = {
        "swagger": "2.0",
        "info": {"title": "No host", "version": "1"},
        "paths": {"/x": {"get": {}}},
    }
    result = analyze(_spec(schema))
    assert result["summary"]["base_url"] == ""
    assert result["summary"]["base_url_known"] is False

    schema["host"] = "api.example.test"
    schema["basePath"] = "v3"
    result = analyze(_spec(schema))
    assert result["summary"]["base_url"] == "https://api.example.test/v3"
    assert result["targets"][0]["url"] == "https://api.example.test/v3/x"


def test_missing_version_declaration() -> None:
    with pytest.raises(ValueError, match="must declare"):
        analyze(_spec({"info": {"title": "T", "version": "1"}, "paths": {"/x": {}}}))


def test_fields_and_body_depth_are_capped() -> None:
    deep: dict[str, Any] = {"type": "string"}
    for index in range(7):
        deep = {"type": "object", "properties": {f"n{index}": deep}}
    properties = {f"p{index}": {"type": "string"} for index in range(55)}
    spec = {
        "openapi": "3.0.0",
        "info": {"title": "Caps", "version": "1"},
        "paths": {
            "/many": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": properties,
                                }
                            }
                        }
                    }
                }
            },
            "/deep": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {"schema": deep},
                        }
                    }
                }
            },
        },
    }
    result = analyze(_spec(spec))
    many = _find(result, "POST", "/many")
    assert len(many["body_fields"]) == 50
    assert len(many["body"]) == 55
    assert _find(result, "POST", "/deep")["body"] is not None


def test_duplicate_operation_ids_and_cyclic_ref() -> None:
    spec = {
        "openapi": "3.0.0",
        "info": {"title": "D", "version": "1"},
        "components": {
            "schemas": {
                "Loop": {"$ref": "#/components/schemas/Loop"},
            }
        },
        "paths": {
            "/a": {"get": {"operationId": "same", "responses": {}}},
            "/b": {"get": {"operationId": "same", "responses": {}}},
            "/c": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/Loop"}
                            }
                        }
                    }
                }
            },
        },
    }
    result = analyze(_spec(spec))
    assert any("duplicate operationId" in issue for issue in result["issues"])
    assert any("cyclic $ref" in issue for issue in result["issues"])
    assert _find(result, "POST", "/c")["body"] is None


@pytest.mark.parametrize(
    ("spec", "match"),
    [
        ("", "empty"),
        ("  ", "empty"),
        ("null", "object"),
        ("[1, 2]", "object"),
        ("not: [valid", "valid JSON or YAML"),
        ('{"openapi": "4.0.0", "paths": {"/x": {"get": {}}}}', "unsupported"),
        ('{"swagger": "1.2", "paths": {"/x": {"get": {}}}}', "unsupported"),
        ('{"openapi": "3.0.0"}', "no paths"),
        ('{"openapi": "3.0.0", "paths": {}}', "no paths"),
        ('{"openapi": "3.0.0", "paths": {"/x": {}}}', "no supported"),
    ],
)
def test_invalid_specs(spec: str, match: str) -> None:
    with pytest.raises(ValueError, match=match):
        analyze(spec)


def test_invalid_options() -> None:
    with pytest.raises(ValueError, match="between 1"):
        analyze(_spec(OPENAPI_SPEC), max_targets=0)
    with pytest.raises(ValueError, match="between 1"):
        analyze(_spec(OPENAPI_SPEC), max_targets=MAX_TARGETS + 1)
    with pytest.raises(ValueError, match="integer"):
        analyze(_spec(OPENAPI_SPEC), max_targets=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unsupported HTTP method"):
        analyze(_spec(OPENAPI_SPEC), include_methods=["fetch"])
    with pytest.raises(ValueError, match="http"):
        analyze(_spec(OPENAPI_SPEC), base_url="ftp://example.test")
    with pytest.raises(ValueError, match="exceeds"):
        analyze("{" + " " * MAX_INPUT + "}")


def test_ui_card_and_palette_are_wired() -> None:
    html = (WEB / "index.html").read_text()
    app = (WEB / "app.js").read_text()
    for marker in (
        'id="btn-oa-import"',
        'id="oa-spec"',
        'id="oa-base"',
        'id="oa-body"',
        'id="oa-status"',
    ):
        assert marker in html
    assert 'data-cmd="oaspec"' in html
    assert 'data-btn="btn-oa-import"' in html
    assert "raw spec, body templates and examples are never rendered" in html.lower()
    assert "/api/openapi/import" in app
    assert "$('btn-oa-import').addEventListener" in app
    assert 'data-testid="oa-target-row"' in app
    assert 'data-testid="oa-mutations"' in app
    assert 'data-testid="oa-omitted"' in app
    assert "paste an OpenAPI / Swagger spec first" in app

    render_js = app.split("async function openapiImport()")[1].split(
        "async function graphqlImport()"
    )[0]
    assert "t.mutation_points" in render_js
    assert "'missing spec'" in render_js
    assert "'failed'" in render_js
    # Method/URL rows, flags and mutation points only — never the raw spec,
    # body template, operation summary/tags or example values.
    for forbidden in ("t.body", "t.summary", "t.tags", "res.limitations"):
        assert forbidden not in render_js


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
        "/api/openapi/import",
        json={"spec": _spec(OPENAPI_SPEC), "max_targets": 10},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["summary"]["targets"] == 3
    assert body["read_only"] is True
    assert body["limitations"]

    assert client.post("/api/openapi/import", json={}).status_code == 400
    assert client.post("/api/openapi/import", json={"spec": "nope"}).status_code == 400
    assert (
        client.post(
            "/api/openapi/import",
            json={"spec": _spec(OPENAPI_SPEC), "max_targets": 0},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/openapi/import",
            json={"spec": _spec(OPENAPI_SPEC), "include_methods": ["fetch"]},
        ).status_code
        == 400
    )
