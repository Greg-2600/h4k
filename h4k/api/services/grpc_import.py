"""Offline gRPC reflection import -> deterministic method targets + payload shapes
(Backlog #53).

A server that exposes the gRPC reflection service hands over the same
`FileDescriptorSet` the toolchain compiles from `.proto` files. An operator who
dumps that descriptor set (the reflection reply decoded to protobuf JSON) should
not have to hand-write one request shape per RPC. This module reads an
**operator-supplied** descriptor set and turns it into a stable, sorted list of
method targets: fully-qualified service/method, the `/package.Service/Method`
path, request/response types, streaming flags, a type-shaped JSON request
template and the exact field paths an operator can mutate.

It is a planning step only. Nothing is fetched, no reflection request is sent,
no channel is opened, no `.proto` or file is read and no model or clock is
involved; the operator still decides which method to send explicitly.
"""

from __future__ import annotations

import json
import re
from typing import Any

LIMITATIONS = (
    "Offline gRPC descriptor import only: the FileDescriptorSet JSON is supplied "
    "by the operator (the reflection reply decoded to protobuf JSON, or "
    "`protoc --decode` output converted to JSON). This module does not call the "
    "reflection service, open a channel, send an RPC, read a file, start a "
    "process, touch the clock, call a model or bundle a dataset. It produces a "
    "reviewable method/payload plan, not a scan. Request templates are "
    "type-shaped (zero/empty values), never example values, so an operator still "
    "supplies required literal payloads. Message refs that are not in the "
    "supplied descriptor set stay `{}` and are reported, never invented."
)

MAX_INPUT = 2_000_000
MAX_TARGETS = 500
MAX_DEPTH = 5
MAX_FIELDS = 100

_NAME_RE = re.compile(r"^[_A-Za-z][_0-9A-Za-z]*$")
_TARGET_RE = re.compile(r"^(?:grpcs?://)?[A-Za-z0-9._\-\[\]:]{1,255}$")

# proto FieldDescriptorProto.Type enum -> JSON scalar template.
SCALAR_TYPES: dict[str, Any] = {
    "TYPE_DOUBLE": 0.0,
    "TYPE_FLOAT": 0.0,
    "TYPE_INT64": 0,
    "TYPE_UINT64": 0,
    "TYPE_INT32": 0,
    "TYPE_FIXED64": 0,
    "TYPE_FIXED32": 0,
    "TYPE_BOOL": False,
    "TYPE_STRING": "",
    "TYPE_BYTES": "",
    "TYPE_UINT32": 0,
    "TYPE_SFIXED32": 0,
    "TYPE_SFIXED64": 0,
    "TYPE_SINT32": 0,
    "TYPE_SINT64": 0,
}
# protobuf JSON allows the enum value as a name or its number; accept both
# spellings in operator-supplied descriptors and normalize to the name.
_TYPE_ALIASES = {
    "double": "TYPE_DOUBLE",
    "float": "TYPE_FLOAT",
    "int64": "TYPE_INT64",
    "uint64": "TYPE_UINT64",
    "int32": "TYPE_INT32",
    "fixed64": "TYPE_FIXED64",
    "fixed32": "TYPE_FIXED32",
    "bool": "TYPE_BOOL",
    "string": "TYPE_STRING",
    "group": "TYPE_GROUP",
    "message": "TYPE_MESSAGE",
    "bytes": "TYPE_BYTES",
    "uint32": "TYPE_UINT32",
    "enum": "TYPE_ENUM",
    "sfixed32": "TYPE_SFIXED32",
    "sfixed64": "TYPE_SFIXED64",
    "sint32": "TYPE_SINT32",
    "sint64": "TYPE_SINT64",
}
# FieldDescriptorProto.Type numeric enum values.
_TYPE_NUMBERS = {
    1: "TYPE_DOUBLE",
    2: "TYPE_FLOAT",
    3: "TYPE_INT64",
    4: "TYPE_UINT64",
    5: "TYPE_INT32",
    6: "TYPE_FIXED64",
    7: "TYPE_FIXED32",
    8: "TYPE_BOOL",
    9: "TYPE_STRING",
    10: "TYPE_GROUP",
    11: "TYPE_MESSAGE",
    12: "TYPE_BYTES",
    13: "TYPE_UINT32",
    14: "TYPE_ENUM",
    15: "TYPE_SFIXED32",
    16: "TYPE_SFIXED64",
    17: "TYPE_SINT32",
    18: "TYPE_SINT64",
}
_MESSAGE_TYPES = frozenset({"TYPE_MESSAGE", "TYPE_GROUP"})


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: Any, limit: int = 0) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    return text[:limit] if limit else text


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _field_type(field: dict[str, Any]) -> str:
    """Normalize the FieldDescriptorProto `type` enum (name or number)."""
    raw = field.get("type")
    if isinstance(raw, bool):
        return ""
    if isinstance(raw, int):
        return _TYPE_NUMBERS.get(raw, "")
    if isinstance(raw, str):
        text = raw.strip()
        if text.upper() in SCALAR_TYPES or text.upper() in _MESSAGE_TYPES:
            return text.upper()
        if text.upper() == "TYPE_ENUM":
            return "TYPE_ENUM"
        return _TYPE_ALIASES.get(text.lower(), text.upper() if text else "")
    return ""


def _load_files(text: str) -> tuple[list[dict[str, Any]], str]:
    """Accept a FileDescriptorSet envelope, a bare file list or one file."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("descriptor set is empty")
    if len(text) > MAX_INPUT:
        raise ValueError(f"descriptor set exceeds {MAX_INPUT} bytes")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("descriptor set is not valid JSON") from exc

    source = "file_descriptor_set"
    if isinstance(data, list):
        files = data
        source = "file_list"
    elif isinstance(data, dict):
        if isinstance(data.get("fileDescriptorSet"), dict):
            data = data["fileDescriptorSet"]
            source = "envelope"
        if isinstance(data.get("file"), list):
            files = data["file"]
        elif isinstance(data.get("files"), list):
            files = data["files"]
            source = "file_list"
        elif any(key in data for key in ("messageType", "service", "enumType")):
            files = [data]
            source = "single_file"
        else:
            raise ValueError("descriptor set must carry a file list")
    else:
        raise ValueError("descriptor set root must be an object or list")

    if not files:
        raise ValueError("descriptor set has no files")
    normalized: list[dict[str, Any]] = []
    for entry in files:
        if not isinstance(entry, dict):
            raise ValueError("descriptor set files must be objects")
        normalized.append(entry)
    return normalized, source


def _normalize_ref(ref: Any, package: str, known: dict[str, Any]) -> str:
    """Resolve a fully-qualified, leading-dot-free or package-relative type ref."""
    name = _text(ref)
    if name.startswith("."):
        name = name[1:]
    if name in known:
        return name
    if package and f"{package}.{name}" in known:
        return f"{package}.{name}"
    return name


class _Registry:
    """Indexed messages/enums/services plus honest unresolved-type reporting."""

    def __init__(self, files: list[dict[str, Any]]) -> None:
        self.messages: dict[str, dict[str, Any]] = {}
        self.enums: dict[str, dict[str, Any]] = {}
        self.services: list[tuple[str, dict[str, Any]]] = []
        self.files = len(files)
        self.packages: set[str] = set()
        self.unresolved: set[str] = set()
        for entry in files:
            package = _text(entry.get("package"))
            if package:
                self.packages.add(package)
            self._index_message_list(_list(entry.get("messageType")), package, ())
            self._index_enum_list(_list(entry.get("enumType")), package, ())
            for service in _list(entry.get("service")):
                if isinstance(service, dict):
                    self.services.append((package, service))

    def _index_message_list(
        self, messages: list[Any], package: str, parents: tuple[str, ...]
    ) -> None:
        for message in messages:
            if not isinstance(message, dict):
                continue
            name = _text(message.get("name"))
            if not name or not _NAME_RE.match(name):
                continue
            path = (*parents, name)
            qualified = ".".join((package, *path)) if package else ".".join(path)
            self.messages[qualified] = message
            self._index_message_list(_list(message.get("nestedType")), package, path)
            self._index_enum_list(_list(message.get("enumType")), package, path)

    def _index_enum_list(
        self, enums: list[Any], package: str, parents: tuple[str, ...]
    ) -> None:
        for enum in enums:
            if not isinstance(enum, dict):
                continue
            name = _text(enum.get("name"))
            if not name or not _NAME_RE.match(name):
                continue
            path = (*parents, name)
            qualified = ".".join((package, *path)) if package else ".".join(path)
            self.enums[qualified] = enum

    def message(self, ref: Any, package: str) -> dict[str, Any] | None:
        name = _normalize_ref(ref, package, self.messages)
        entry = self.messages.get(name)
        if entry is None and name:
            self.unresolved.add(name)
        return entry

    def enum_values(self, ref: Any, package: str) -> list[str]:
        name = _normalize_ref(ref, package, self.enums)
        entry = self.enums.get(name)
        if entry is None:
            if name:
                self.unresolved.add(name)
            return []
        names = [
            _text(value.get("name"))
            for value in sorted(
                (item for item in _list(entry.get("value")) if isinstance(item, dict)),
                key=lambda item: (
                    (
                        item.get("number")
                        if isinstance(item.get("number"), int)
                        else 2**31
                    ),
                    _text(item.get("name")),
                ),
            )
            if _text(value.get("name"))
        ]
        return names

    def is_map(self, field: dict[str, Any], package: str) -> bool:
        name = _normalize_ref(field.get("typeName"), package, self.messages)
        entry = self.messages.get(name)
        if entry is None:
            return False
        return _mapping(entry.get("options")).get("mapEntry") is True


def _json_name(field: dict[str, Any]) -> str:
    explicit = _text(field.get("jsonName"))
    if explicit and _NAME_RE.match(explicit):
        return explicit
    name = _text(field.get("name"))
    if not name or not _NAME_RE.match(name):
        return ""
    # proto3 JSON default: lowerCamelCase the field name.
    parts = name.split("_")
    return parts[0] + "".join(part[:1].upper() + part[1:] for part in parts[1:])


def _template(
    registry: _Registry,
    ref: Any,
    package: str,
    depth: int,
    type_path: tuple[str, ...],
    mutation_points: list[str],
    prefix: str,
    field_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build one type-shaped JSON request body for a message reference."""
    name = _normalize_ref(ref, package, registry.messages)
    if name in type_path:
        return {}
    entry = registry.messages.get(name)
    if entry is None:
        if name:
            registry.unresolved.add(name)
        return {}
    if depth <= 0:
        return {}
    type_path = (*type_path, name)
    body: dict[str, Any] = {}
    for field in sorted(
        (item for item in _list(entry.get("field")) if isinstance(item, dict)),
        key=lambda item: (_text(item.get("number")).zfill(8), _text(item.get("name"))),
    ):
        if len(body) >= MAX_FIELDS:
            break
        json_name = _json_name(field)
        proto_name = _text(field.get("name"))
        if not json_name:
            continue
        row: dict[str, Any] = {
            "name": proto_name,
            "json_name": json_name,
            "number": field.get("number"),
            "type": _field_type(field) or "TYPE_UNKNOWN",
            "repeated": _text(field.get("label")).upper() == "LABEL_REPEATED",
            "map": False,
        }
        type_name = _text(field.get("typeName"))
        if type_name:
            row["type_name"] = _normalize_ref(type_name, package, registry.messages)
        field_kind = _field_type(field)
        map_field = registry.is_map(field, package)
        if map_field:
            row["map"] = True
            body[json_name] = {}
            field_rows.append(row)
            continue
        if _text(field.get("label")).upper() == "LABEL_REPEATED":
            body[json_name] = []
            # A repeated message still exposes its element shape for the plan.
            if field_kind in _MESSAGE_TYPES or (
                not field_kind and type_name in registry.messages
            ):
                element_rows: list[dict[str, Any]] = []
                element = _template(
                    registry,
                    type_name,
                    package,
                    depth - 1,
                    type_path,
                    mutation_points,
                    f"{prefix}{json_name}[].",
                    element_rows,
                )
                row["element"] = element
                row["element_fields"] = element_rows
            field_rows.append(row)
            mutation_points.append(f"{prefix}{json_name}")
            continue
        if field_kind == "TYPE_ENUM" or (
            not field_kind and type_name in registry.enums
        ):
            values = registry.enum_values(type_name, package)
            row["enum_values"] = values
            body[json_name] = values[0] if values else ""
        elif type_name or field_kind in _MESSAGE_TYPES:
            nested_rows: list[dict[str, Any]] = []
            nested = _template(
                registry,
                type_name,
                package,
                depth - 1,
                type_path,
                mutation_points,
                f"{prefix}{json_name}.",
                nested_rows,
            )
            body[json_name] = nested
            row["fields"] = nested_rows
            if type_name:
                row["type_name"] = _normalize_ref(type_name, package, registry.messages)
                if row["type_name"] not in registry.messages:
                    registry.unresolved.add(row["type_name"])
        elif field_kind in SCALAR_TYPES:
            body[json_name] = SCALAR_TYPES[field_kind]
        else:
            row["type"] = "TYPE_UNKNOWN"
            body[json_name] = None
        field_rows.append(row)
        mutation_points.append(f"{prefix}{json_name}")
    return body


def _field_rows(
    registry: _Registry, ref: Any, package: str, depth: int
) -> tuple[list[dict[str, Any]], list[str], dict[str, Any]]:
    points: list[str] = []
    rows: list[dict[str, Any]] = []
    body = _template(registry, ref, package, depth, (), points, "", rows)
    return rows, sorted(points), body


def _target(value: str) -> tuple[str, bool]:
    text = _text(value).rstrip("/")
    if not text:
        return "", False
    if not _TARGET_RE.match(text):
        raise ValueError("target must be host:port or a grpc(s):// authority")
    return text, True


def _service_filter(include: list[str] | None) -> set[str]:
    selected: set[str] = set()
    for raw in include or []:
        name = _text(raw)
        if not name or not re.match(r"^[A-Za-z_][_0-9A-Za-z.]*$", name):
            raise ValueError(f"unsupported service name {name!r}")
        selected.add(name)
    return selected


def analyze(
    descriptor_text: str,
    target: str = "",
    depth: int = 2,
    include_services: list[str] | None = None,
    max_targets: int = 100,
) -> dict[str, Any]:
    """Parse one FileDescriptorSet into deterministic gRPC method targets."""
    if not isinstance(depth, int) or isinstance(depth, bool):
        raise ValueError("depth must be an integer")
    if depth < 1 or depth > MAX_DEPTH:
        raise ValueError(f"depth must be between 1 and {MAX_DEPTH}")
    if not isinstance(max_targets, int) or isinstance(max_targets, bool):
        raise ValueError("max_targets must be an integer")
    if max_targets < 1 or max_targets > MAX_TARGETS:
        raise ValueError(f"max_targets must be between 1 and {MAX_TARGETS}")

    selected = _service_filter(include_services)
    files, source_format = _load_files(descriptor_text)
    registry = _Registry(files)
    endpoint, endpoint_known = _target(target)

    issues: list[str] = []
    targets: list[dict[str, Any]] = []
    omitted = 0
    fields_total = 0
    streaming = 0
    method_total = 0
    matched_services = 0

    for package, service in registry.services:
        service_name = _text(service.get("name"))
        if not service_name or not _NAME_RE.match(service_name):
            issues.append("skipped invalid gRPC service name")
            continue
        full_service = f"{package}.{service_name}" if package else service_name
        short_names = {full_service, service_name}
        if selected and not selected & short_names:
            continue
        matched_services += 1
        for method in sorted(
            (item for item in _list(service.get("method")) if isinstance(item, dict)),
            key=lambda item: _text(item.get("name")),
        ):
            method_name = _text(method.get("name"))
            if not method_name or not _NAME_RE.match(method_name):
                issues.append(f"skipped invalid method name in {full_service}")
                continue
            method_total += 1
            client_streaming = bool(
                method.get("clientStreaming", method.get("client_streaming", False))
            )
            server_streaming = bool(
                method.get("serverStreaming", method.get("server_streaming", False))
            )
            if client_streaming or server_streaming:
                streaming += 1
            input_type = _normalize_ref(
                method.get("inputType"), package, registry.messages
            )
            output_type = _normalize_ref(
                method.get("outputType"), package, registry.messages
            )
            rows, points, body = _field_rows(registry, input_type, package, depth)
            fields_total += len(rows)
            targets.append(
                {
                    "service": full_service,
                    "method": method_name,
                    "path": f"/{full_service}/{method_name}",
                    "request_type": input_type,
                    "response_type": output_type,
                    "client_streaming": client_streaming,
                    "server_streaming": server_streaming,
                    "request": body,
                    "fields": rows,
                    "mutation_points": points,
                    "target": endpoint,
                    "target_resolved": endpoint_known,
                }
            )

    targets.sort(key=lambda item: (item["service"], item["method"]))
    if len(targets) > max_targets:
        omitted = len(targets) - max_targets
        targets = targets[:max_targets]
    mutation_total = sum(len(target["mutation_points"]) for target in targets)
    if not registry.services:
        raise ValueError("descriptor set has no gRPC services")
    if selected and not matched_services:
        raise ValueError("include_services matched no service in the descriptor set")
    if not method_total:
        raise ValueError("descriptor set has no supported methods")

    if omitted:
        issues.append(f"{omitted} method(s) omitted at max_targets={max_targets}")
    if streaming:
        issues.append(f"{streaming} streaming method(s) flagged, not executed")
    if registry.unresolved:
        names = sorted(registry.unresolved)
        issues.append(
            f"{len(names)} unresolved message/enum reference(s): "
            + ", ".join(names[:10])
            + ("…" if len(names) > 10 else "")
        )
    if not endpoint_known:
        issues.append(
            "no gRPC target supplied; set target (host:port) before sending a method"
        )

    return {
        "targets": targets,
        "summary": {
            "source_format": source_format,
            "files": registry.files,
            "packages": sorted(registry.packages),
            "services": len(registry.services),
            "services_matched": matched_services,
            "methods": method_total,
            "targets": len(targets),
            "omitted": omitted,
            "truncated": bool(omitted),
            "messages": len(registry.messages),
            "enums": len(registry.enums),
            "fields": fields_total,
            "mutation_points": mutation_total,
            "streaming_methods": streaming,
            "depth": depth,
            "target": endpoint,
            "target_resolved": endpoint_known,
        },
        "issues": issues,
        "read_only": True,
        "limitations": LIMITATIONS,
    }
