"""Backlog #53: offline gRPC descriptor import -> method targets + payload shapes."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from services.grpc_import import (
    LIMITATIONS,
    MAX_DEPTH,
    MAX_INPUT,
    MAX_TARGETS,
    analyze,
)

REPO = Path(__file__).resolve().parent.parent
WEB = REPO / "h4k" / "web"


def _field(
    name: str,
    number: int,
    kind: str = "TYPE_STRING",
    *,
    repeated: bool = False,
    type_name: str = "",
    json_name: str = "",
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "name": name,
        "number": number,
        "label": "LABEL_REPEATED" if repeated else "LABEL_OPTIONAL",
        "type": kind,
    }
    if type_name:
        row["typeName"] = type_name
    if json_name:
        row["jsonName"] = json_name
    return row


DESCRIPTOR = {
    "file": [
        {
            "name": "greeter.proto",
            "package": "greeter.v1",
            "syntax": "proto3",
            "messageType": [
                {
                    "name": "HelloRequest",
                    "field": [
                        _field("name", 1),
                        _field("count", 2, "TYPE_INT32"),
                        _field("enabled", 3, "TYPE_BOOL"),
                        _field("tags", 4, repeated=True),
                        _field(
                            "filter",
                            5,
                            "TYPE_MESSAGE",
                            type_name=".greeter.v1.Filter",
                        ),
                        _field(
                            "labels",
                            6,
                            "TYPE_MESSAGE",
                            repeated=True,
                            type_name=".greeter.v1.LabelsEntry",
                        ),
                        _field(
                            "retired",
                            7,
                            "TYPE_STRING",
                            repeated=True,
                        ),
                        _field("payload", 8, "TYPE_BYTES"),
                    ],
                },
                {
                    "name": "Filter",
                    "field": [
                        _field(
                            "mood",
                            1,
                            "TYPE_ENUM",
                            type_name=".greeter.v1.Mood",
                        ),
                        _field("max_results", 2, "TYPE_UINT32"),
                    ],
                },
                {
                    "name": "LabelsEntry",
                    "options": {"mapEntry": True},
                    "field": [
                        _field("key", 1),
                        _field("value", 2),
                    ],
                },
                {
                    "name": "HelloReply",
                    "field": [_field("message", 1)],
                },
                {
                    "name": "Outer",
                    "nestedType": [
                        {
                            "name": "Inner",
                            "field": [_field("deep", 1)],
                        }
                    ],
                },
            ],
            "enumType": [
                {
                    "name": "Mood",
                    "value": [
                        {"name": "MOOD_UNSPECIFIED", "number": 0},
                        {"name": "HAPPY", "number": 1},
                    ],
                }
            ],
            "service": [
                {
                    "name": "Greeter",
                    "method": [
                        {
                            "name": "SayHello",
                            "inputType": ".greeter.v1.HelloRequest",
                            "outputType": ".greeter.v1.HelloReply",
                        },
                        {
                            "name": "Chat",
                            "inputType": ".greeter.v1.HelloRequest",
                            "outputType": ".greeter.v1.HelloReply",
                            "clientStreaming": True,
                            "serverStreaming": True,
                        },
                    ],
                }
            ],
        }
    ]
}


def _descriptor() -> str:
    return json.dumps(DESCRIPTOR)


def test_analyze_builds_sorted_method_targets() -> None:
    result = analyze(_descriptor(), target="lab.local:50051")

    assert result["read_only"] is True
    assert result["limitations"] == LIMITATIONS
    assert [target["path"] for target in result["targets"]] == [
        "/greeter.v1.Greeter/Chat",
        "/greeter.v1.Greeter/SayHello",
    ]
    chat = result["targets"][0]
    assert chat["service"] == "greeter.v1.Greeter"
    assert chat["method"] == "Chat"
    assert chat["client_streaming"] is True
    assert chat["server_streaming"] is True
    assert chat["request_type"] == "greeter.v1.HelloRequest"
    assert chat["response_type"] == "greeter.v1.HelloReply"
    assert chat["target"] == "lab.local:50051"
    assert chat["target_resolved"] is True

    # Type-shaped template only; zero/empty values are never samples.
    assert chat["request"] == {
        "name": "",
        "count": 0,
        "enabled": False,
        "tags": [],
        "filter": {"mood": "MOOD_UNSPECIFIED", "maxResults": 0},
        "labels": {},
        "retired": [],
        "payload": "",
    }
    assert "filter.mood" in chat["mutation_points"]
    assert "filter.maxResults" in chat["mutation_points"]
    assert "labels" not in chat["mutation_points"]
    fields = {row["json_name"]: row for row in chat["fields"]}
    assert fields["filter"]["fields"][0]["enum_values"] == [
        "MOOD_UNSPECIFIED",
        "HAPPY",
    ]
    assert fields["labels"]["map"] is True
    assert fields["labels"]["type_name"] == "greeter.v1.LabelsEntry"

    summary = result["summary"]
    assert summary["source_format"] == "file_descriptor_set"
    assert summary["files"] == 1
    assert summary["packages"] == ["greeter.v1"]
    assert summary["services"] == 1
    assert summary["services_matched"] == 1
    assert summary["methods"] == 2
    assert summary["targets"] == 2
    assert summary["messages"] == 6
    assert summary["enums"] == 1
    assert summary["streaming_methods"] == 1
    assert summary["target_resolved"] is True
    assert any("streaming" in issue for issue in result["issues"])


def test_accepts_bare_file_list_envelope_and_single_file() -> None:
    files = DESCRIPTOR["file"]
    assert analyze(json.dumps(files))["summary"]["services"] == 1
    assert analyze(json.dumps({"fileDescriptorSet": DESCRIPTOR}))["targets"]
    assert analyze(json.dumps(files[0]))["summary"]["source_format"] == "single_file"
    # A single file with only messages is rejected, not silently empty.
    with pytest.raises(ValueError, match="no gRPC services"):
        analyze(json.dumps({"file": [{"name": "empty.proto"}]}))


def test_package_relative_refs_and_nested_types_resolve() -> None:
    descriptor = {
        "file": [
            {
                "package": "acme",
                "messageType": [
                    {
                        "name": "Req",
                        "field": [
                            _field("inner", 1, "TYPE_MESSAGE", type_name="Outer.Inner"),
                            _field(
                                "unknown", 2, "TYPE_MESSAGE", type_name=".acme.Missing"
                            ),
                        ],
                    },
                    {
                        "name": "Outer",
                        "nestedType": [
                            {
                                "name": "Inner",
                                "field": [_field("deep", 1)],
                            }
                        ],
                    },
                ],
                "service": [
                    {
                        "name": "Svc",
                        "method": [
                            {
                                "name": "Do",
                                "inputType": "Req",
                                "outputType": "Outer.Inner",
                            }
                        ],
                    }
                ],
            }
        ]
    }
    result = analyze(json.dumps(descriptor))
    target = result["targets"][0]
    assert target["path"] == "/acme.Svc/Do"
    assert target["request"]["inner"] == {"deep": ""}
    assert target["request"]["unknown"] == {}
    assert any("unresolved" in issue for issue in result["issues"])
    assert "acme.Missing" in " ".join(result["issues"])


def test_numeric_and_lowercase_types_are_normalized() -> None:
    descriptor = {
        "file": [
            {
                "messageType": [
                    {
                        "name": "Req",
                        "field": [
                            {"name": "a", "number": 1, "type": 9},
                            {"name": "b", "number": 2, "type": "int32"},
                            {"name": "c", "number": 3, "type": 11, "typeName": ".Pkg"},
                        ],
                    },
                    {
                        "name": "Pkg",
                        "field": [{"name": "x", "number": 1, "type": "bool"}],
                    },
                ],
                "service": [
                    {
                        "name": "S",
                        "method": [
                            {
                                "name": "M",
                                "inputType": ".Req",
                                "outputType": ".Pkg",
                            }
                        ],
                    }
                ],
            }
        ]
    }
    target = analyze(json.dumps(descriptor))["targets"][0]
    assert target["request"] == {"a": "", "b": 0, "c": {"x": False}}


def test_repeated_message_exposes_element_shape() -> None:
    descriptor = {
        "file": [
            {
                "messageType": [
                    {
                        "name": "Req",
                        "field": [
                            _field(
                                "items",
                                1,
                                "TYPE_MESSAGE",
                                repeated=True,
                                type_name=".Item",
                            )
                        ],
                    },
                    {"name": "Item", "field": [_field("id", 1)]},
                ],
                "service": [
                    {
                        "name": "S",
                        "method": [
                            {"name": "M", "inputType": ".Req", "outputType": ".Item"}
                        ],
                    }
                ],
            }
        ]
    }
    target = analyze(json.dumps(descriptor))["targets"][0]
    assert target["request"] == {"items": []}
    row = target["fields"][0]
    assert row["element"] == {"id": ""}
    assert row["element_fields"][0]["json_name"] == "id"
    assert "items" in target["mutation_points"]


def test_recursive_message_uses_cycle_guard() -> None:
    descriptor = {
        "file": [
            {
                "messageType": [
                    {
                        "name": "Node",
                        "field": [
                            _field("child", 1, "TYPE_MESSAGE", type_name=".Node"),
                            _field("value", 2),
                        ],
                    }
                ],
                "service": [
                    {
                        "name": "S",
                        "method": [
                            {"name": "M", "inputType": ".Node", "outputType": ".Node"}
                        ],
                    }
                ],
            }
        ]
    }
    shallow = analyze(json.dumps(descriptor), depth=1)["targets"][0]
    assert shallow["request"] == {"child": {}, "value": ""}
    deep = analyze(json.dumps(descriptor), depth=5)["targets"][0]
    # A message that contains itself is stopped at the first cycle, not unrolled.
    assert deep["request"] == {"child": {}, "value": ""}


def test_include_services_and_max_targets() -> None:
    two = json.loads(_descriptor())
    file_entry = two["file"][0]
    file_entry["service"].append(
        {
            "name": "Admin",
            "method": [
                {
                    "name": "Ping",
                    "inputType": ".greeter.v1.HelloRequest",
                    "outputType": ".greeter.v1.HelloReply",
                }
            ],
        }
    )
    text = json.dumps(two)
    only = analyze(text, include_services=["Admin"])
    assert [t["path"] for t in only["targets"]] == ["/greeter.v1.Admin/Ping"]
    assert only["summary"]["services_matched"] == 1
    full = analyze(text, include_services=["greeter.v1.Admin"])
    assert [t["path"] for t in full["targets"]] == ["/greeter.v1.Admin/Ping"]

    capped = analyze(text, max_targets=1)
    assert len(capped["targets"]) == 1
    assert capped["summary"]["omitted"] == 2
    assert capped["summary"]["truncated"] is True
    assert any("omitted" in issue for issue in capped["issues"])


def test_invalid_input_is_rejected() -> None:
    with pytest.raises(ValueError, match="empty"):
        analyze("")
    with pytest.raises(ValueError, match="exceeds"):
        analyze("{" + " " * MAX_INPUT + "}")
    with pytest.raises(ValueError, match="valid JSON"):
        analyze("nope")
    with pytest.raises(ValueError, match="root must be"):
        analyze("42")
    with pytest.raises(ValueError, match="file list"):
        analyze("{}")
    with pytest.raises(ValueError, match="no files"):
        analyze('{"file": []}')
    with pytest.raises(ValueError, match="must be objects"):
        analyze('{"file": [1]}')
    with pytest.raises(ValueError, match="no gRPC services"):
        analyze(json.dumps({"file": [{"messageType": []}]}))
    with pytest.raises(ValueError, match="no supported methods"):
        analyze(json.dumps({"file": [{"service": [{"name": "S", "method": []}]}]}))
    with pytest.raises(ValueError, match="matched no service"):
        analyze(_descriptor(), include_services=["Nope"])
    with pytest.raises(ValueError, match="unsupported service name"):
        analyze(_descriptor(), include_services=["../x"])
    with pytest.raises(ValueError, match="target must be"):
        analyze(_descriptor(), target="http://example.test")
    with pytest.raises(ValueError, match="integer"):
        analyze(_descriptor(), depth=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="between 1"):
        analyze(_descriptor(), depth=MAX_DEPTH + 1)
    with pytest.raises(ValueError, match="integer"):
        analyze(_descriptor(), max_targets=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="between 1"):
        analyze(_descriptor(), max_targets=MAX_TARGETS + 1)


def test_invalid_names_are_skipped_with_issues() -> None:
    descriptor = {
        "file": [
            {
                "messageType": [
                    {"name": "Req", "field": [_field("ok", 1)]},
                ],
                "service": [
                    {"name": "bad name", "method": [{"name": "M"}]},
                    {
                        "name": "S",
                        "method": [
                            {"name": "good", "inputType": ".Req", "outputType": ".Req"},
                            {"name": "1bad", "inputType": ".Req"},
                        ],
                    },
                ],
            }
        ]
    }
    result = analyze(json.dumps(descriptor))
    assert [t["method"] for t in result["targets"]] == ["good"]
    assert any("invalid gRPC service" in issue for issue in result["issues"])
    assert any("invalid method" in issue for issue in result["issues"])


def test_ui_card_and_palette_are_wired() -> None:
    html = (WEB / "index.html").read_text()
    app = (WEB / "app.js").read_text()
    for marker in (
        'id="btn-grpc-import"',
        'id="grpc-target"',
        'id="grpc-desc"',
        'id="grpc-body"',
    ):
        assert marker in html
    assert 'data-cmd="grpcspec"' in html
    assert 'data-btn="btn-grpc-import"' in html
    assert "/api/grpc/import" in app
    assert "$('btn-grpc-import').addEventListener" in app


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
        "/api/grpc/import",
        json={
            "descriptor_text": _descriptor(),
            "target": "lab.local:50051",
            "max_targets": 1,
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["summary"]["targets"] == 1
    assert body["read_only"] is True
    assert body["limitations"]
    assert body["targets"][0]["target_resolved"] is True

    assert client.post("/api/grpc/import", json={}).status_code == 400
    assert (
        client.post("/api/grpc/import", json={"descriptor_text": "nope"}).status_code
        == 400
    )
    assert (
        client.post(
            "/api/grpc/import",
            json={"descriptor_text": _descriptor(), "depth": 0},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/grpc/import",
            json={"descriptor_text": _descriptor(), "max_targets": 0},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/grpc/import",
            json={"descriptor_text": _descriptor(), "include_services": ["Nope"]},
        ).status_code
        == 400
    )
