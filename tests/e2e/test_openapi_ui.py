"""OpenAPI import card through the real UI (offline parse, bounded readout)."""

from __future__ import annotations

import json
from typing import Any

from .helpers import all_of, click, fill, go_to, wait_text, wait_visible

SPEC = {
    "openapi": "3.1.0",
    "info": {
        "title": "PrivateTitleMarker",
        "description": "SuperSecretSpecMarker",
        "version": "1.2.3",
    },
    "servers": [{"url": "https://api.example.test/v1/"}],
    "security": [{"bearerAuth": []}],
    "components": {
        "schemas": {
            "Pet": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "SuperSecretDescriptionMarker",
                        "example": "SuperSecretExampleMarker",
                    },
                    "tags": {"type": "array", "items": {"type": "string"}},
                },
            }
        }
    },
    "paths": {
        "/pets/{petId}": {
            "get": {
                "operationId": "getPet",
                "summary": "SuperSecretSummaryMarker",
                "security": [],
                "parameters": [
                    {
                        "name": "petId",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "integer"},
                    },
                    {
                        "name": "page",
                        "in": "query",
                        "schema": {"type": "integer"},
                    },
                ],
                "responses": {"200": {}},
            }
        },
        "/pets": {
            "post": {
                "operationId": "createPet",
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/Pet"}
                        }
                    }
                },
                "responses": {"201": {}},
            }
        },
        "/health": {"get": {"security": [], "responses": {"200": {}}}},
    },
}


def _spec(data: dict[str, Any]) -> str:
    return json.dumps(data)


def test_openapi_import_rows_mutations_and_non_disclosure(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "exploit")
    for testid in (
        "oa-spec",
        "oa-base",
        "btn-oa-import",
        "oa-body",
    ):
        assert wait_visible(page, testid, timeout=60).is_displayed(), testid

    fill(page, "oa-base", "")
    fill(page, "oa-spec", _spec(SPEC))
    click(page, "btn-oa-import")
    wait_text(page, "oa-status", "3 target(s)", timeout=60)
    wait_text(page, "oa-summary", "3 operation(s)", timeout=60)
    wait_text(page, "oa-summary", "1 mutating", timeout=60)
    wait_text(page, "oa-summary", "3/3 URL resolved", timeout=60)
    wait_text(page, "oa-body", "GET https://api.example.test/v1/pets/1", timeout=60)
    wait_text(
        page, "oa-body", "POST https://api.example.test/v1/pets [auth]", timeout=60
    )
    wait_text(page, "oa-mutations", "mutation points (4)", timeout=60)
    wait_text(page, "oa-mutations", "body:name", timeout=60)
    wait_text(page, "oa-mutations", "body:tags", timeout=60)
    wait_text(page, "oa-mutations", "path:petId", timeout=60)
    wait_text(page, "oa-mutations", "query:page", timeout=60)
    rows = all_of(page, "oa-target-row")
    assert len(rows) == 3
    assert any(
        "POST https://api.example.test/v1/pets [auth]" in row.text for row in rows
    )
    body = page.find_element("id", "oa-body").text
    assert "SuperSecret" not in body
    assert "PrivateTitleMarker" not in body
    assert "bearerAuth" not in body


def test_openapi_import_base_override_and_bounded_rows(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "exploit")
    paths: dict[str, Any] = {
        f"/p{index}": {"get": {"responses": {"200": {}}}} for index in range(15)
    }
    spec = {
        "openapi": "3.0.0",
        "info": {"title": "Many", "version": "1"},
        "paths": paths,
    }
    fill(page, "oa-base", "http://127.0.0.1:8080/lab")
    fill(page, "oa-spec", _spec(spec))
    click(page, "btn-oa-import")
    wait_text(page, "oa-status", "15 target(s)", timeout=60)
    wait_text(page, "oa-body", "GET http://127.0.0.1:8080/lab/p0", timeout=60)
    wait_text(page, "oa-omitted", "+3 more target(s) omitted", timeout=60)
    wait_text(page, "oa-mutations", "mutation points (0): none", timeout=60)
    assert len(all_of(page, "oa-target-row")) == 12


def test_openapi_import_card_guards_missing_and_bad_spec(
    page: Any, seeded: dict[str, Any]
) -> None:
    go_to(page, "exploit")
    fill(page, "oa-spec", "")
    click(page, "btn-oa-import")
    wait_text(
        page,
        "oa-body",
        "paste an OpenAPI / Swagger spec first",
        timeout=60,
    )
    wait_text(page, "oa-status", "missing spec", timeout=60)

    fill(page, "oa-spec", "not: [valid")
    click(page, "btn-oa-import")
    wait_text(page, "oa-body", "OpenAPI import failed", timeout=60)
    wait_text(page, "oa-status", "failed", timeout=60)
