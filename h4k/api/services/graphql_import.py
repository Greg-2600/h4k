"""Offline GraphQL introspection import -> deterministic probe targets
(Backlog #54).

A GraphQL API that answers introspection hands over its whole field graph. An
operator should not have to hand-write a probe for every operation. This module
reads an **operator-supplied** introspection result (the usual
`{"data": {"__schema": ...}}` envelope, a bare `{"__schema": ...}`, or the raw
`__schema` object) and turns it into a stable, sorted list of probe targets:
operation type, field, a valid operation document with a nested selection set,
typed variable defaults, inline nested arguments and the exact mutation points
(arguments and nested fields) the operator can mutate.

It is a planning step only. Nothing is fetched, no endpoint is called, no
introspection query is sent, no file is read and no model or clock is involved;
the operator still decides which target to run explicitly.
"""

from __future__ import annotations

import json
import re
from typing import Any

LIMITATIONS = (
    "Offline GraphQL introspection import only: the introspection result is "
    "supplied by the operator. This module does not send an introspection "
    "query, call any endpoint, open a socket, read a file, start a process, "
    "touch the clock, call a model or bundle a dataset. It produces a "
    "reviewable probe plan, not a scan. Selection sets are type-shaped "
    "templates built from the schema; abstract types use the first declared "
    "possible type, unions/interfaces without one fall back to `__typename`, "
    "and recursive types stop at the depth limit. It never invents a host: "
    "supply `base_url` (the GraphQL endpoint) before running a target."
)

MAX_INPUT = 2_000_000
MAX_TARGETS = 500
MAX_DEPTH = 5
MAX_FIELDS = 50

OPERATION_TYPES = ("query", "mutation", "subscription")
ROOT_KEY = {
    "query": "queryType",
    "mutation": "mutationType",
    "subscription": "subscriptionType",
}
BUILTIN_SCALARS = frozenset({"String", "Int", "Float", "Boolean", "ID"})
_NAME_RE = re.compile(r"^[_A-Za-z][_0-9A-Za-z]*$")
_HTTP_URL_RE = re.compile(r"^https?://[^\s]+$")


def _text(value: Any, limit: int = 0) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    return text[:limit] if limit else text


def _named(ref: Any) -> tuple[str, str]:
    """Unwrap NON_NULL/LIST wrappers to the underlying kind + name."""
    node = ref
    for _ in range(20):
        if not isinstance(node, dict):
            return "UNKNOWN", ""
        kind = node.get("kind")
        if kind in {"NON_NULL", "LIST"}:
            node = node.get("ofType")
            continue
        name = node.get("name")
        return (
            str(kind) if isinstance(kind, str) and kind else "UNKNOWN",
            str(name) if isinstance(name, str) and name else "",
        )
    return "UNKNOWN", ""


def _is_list(ref: Any) -> bool:
    node = ref
    for _ in range(20):
        if not isinstance(node, dict):
            return False
        kind = node.get("kind")
        if kind == "NON_NULL":
            node = node.get("ofType")
            continue
        return kind == "LIST"
    return False


def _type_text(ref: Any, budget: int = 20) -> str:
    """Render a GraphQL type reference (`ID!`, `[User!]!`)."""
    if not isinstance(ref, dict) or budget <= 0:
        return ""
    kind = ref.get("kind")
    if kind == "NON_NULL":
        inner = _type_text(ref.get("ofType"), budget - 1)
        return f"{inner}!" if inner else ""
    if kind == "LIST":
        inner = _type_text(ref.get("ofType"), budget - 1)
        return f"[{inner}]" if inner else ""
    name = ref.get("name")
    return str(name) if isinstance(name, str) and name else ""


class _Schema:
    """Indexed introspection types plus honest unresolved/cycle ledgers."""

    def __init__(self, schema: dict[str, Any]) -> None:
        self.raw = schema
        self.types: dict[str, dict[str, Any]] = {}
        for entry in schema.get("types") or []:
            if isinstance(entry, dict):
                name = entry.get("name")
                if isinstance(name, str) and name:
                    self.types[name] = entry
        self.unresolved: set[str] = set()
        self.cycles: set[str] = set()

    def type_def(self, name: str) -> dict[str, Any] | None:
        if name in BUILTIN_SCALARS:
            return {"kind": "SCALAR", "name": name}
        entry = self.types.get(name)
        if entry is None:
            if name:
                self.unresolved.add(name)
            return None
        return entry

    def root_type(self, operation: str) -> str:
        root = self.raw.get(ROOT_KEY[operation])
        if isinstance(root, dict):
            name = root.get("name")
            if isinstance(name, str) and name:
                return name
        return ""

    def fields(self, name: str) -> list[dict[str, Any]]:
        entry = self.type_def(name)
        if entry is None:
            return []
        raw = entry.get("fields")
        if not isinstance(raw, list):
            return []
        return [field for field in raw if isinstance(field, dict)]


def _load_introspection(text: str) -> tuple[dict[str, Any], str]:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("schema is empty")
    if len(text) > MAX_INPUT:
        raise ValueError(f"schema exceeds {MAX_INPUT} bytes")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("schema is not valid JSON introspection output") from exc
    if not isinstance(data, dict):
        raise ValueError("schema root must be an object")
    schema: Any = None
    if isinstance(data.get("__schema"), dict):
        schema = data["__schema"]
        source = "schema"
    else:
        wrapped = data.get("data")
        if isinstance(wrapped, dict) and isinstance(wrapped.get("__schema"), dict):
            schema = wrapped["__schema"]
            source = "data"
        else:
            raise ValueError("schema must contain __schema (introspection output)")
    if not isinstance(schema.get("types"), list):
        raise ValueError("__schema must carry a types list")
    return schema, source


def _endpoint(override: str) -> tuple[str, bool]:
    value = _text(override).rstrip("/")
    if not value:
        return "", False
    if not _HTTP_URL_RE.match(value):
        raise ValueError("base_url must be an http(s) URL")
    return value, True


def _sample(schema: _Schema, ref: Any, depth: int = 0) -> Any:
    """A deterministic type-shaped variable value; never an example value."""
    if not isinstance(ref, dict) or depth > 3:
        return None
    kind = ref.get("kind")
    if kind == "NON_NULL":
        return _sample(schema, ref.get("ofType"), depth)
    if kind == "LIST":
        return []
    name = ref.get("name")
    if not isinstance(name, str) or not name:
        return None
    if kind == "ENUM":
        entry = schema.type_def(name) or {}
        enum_values = entry.get("enumValues")
        if isinstance(enum_values, list):
            names = sorted(
                str(value["name"])
                for value in enum_values
                if isinstance(value, dict) and isinstance(value.get("name"), str)
            )
            if names:
                return names[0]
        return ""
    if kind == "INPUT_OBJECT":
        entry = schema.type_def(name) or {}
        raw_fields = entry.get("inputFields")
        if not isinstance(raw_fields, list):
            return {}
        input_values: dict[str, Any] = {}
        for field in sorted(
            (item for item in raw_fields if isinstance(item, dict)),
            key=lambda item: str(item.get("name")),
        ):
            field_name = field.get("name")
            if (
                isinstance(field_name, str)
                and _NAME_RE.match(field_name)
                and len(input_values) < MAX_FIELDS
            ):
                input_values[field_name] = _sample(schema, field.get("type"), depth + 1)
        return input_values
    if kind == "SCALAR":
        if name == "Int":
            return 0
        if name == "Float":
            return 0.0
        if name == "Boolean":
            return False
        return ""
    return None


def _literal(ref: Any, value: Any, depth: int = 0) -> str:
    """Render a variable value as a GraphQL literal for nested arguments."""
    kind, _name = _named(ref)
    if kind == "ENUM":
        if isinstance(value, str) and _NAME_RE.match(value):
            return value
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, (int, float)):
        return json.dumps(value)
    if isinstance(value, list):
        return "[]"
    if isinstance(value, dict) and depth < 3:
        parts = [
            f"{key}: {_literal({}, value[key], depth + 1)}"
            for key in sorted(value)
            if _NAME_RE.match(key)
        ]
        return "{" + ", ".join(parts) + "}"
    return "null"


def _arguments(
    schema: _Schema,
    field: dict[str, Any],
    as_variables: bool,
    prefix: str,
    mutation_points: list[str],
) -> tuple[list[str], list[str], dict[str, Any]]:
    """Build argument strings, variable definitions and sample values."""
    raw_args = field.get("args")
    if not isinstance(raw_args, list):
        return [], [], {}
    parts: list[str] = []
    definitions: list[str] = []
    values: dict[str, Any] = {}
    for arg in raw_args:
        if not isinstance(arg, dict):
            continue
        name = arg.get("name")
        if not isinstance(name, str) or not _NAME_RE.match(name):
            continue
        type_text = _type_text(arg.get("type"))
        if not type_text:
            schema.unresolved.add(str(name))
            continue
        if as_variables:
            parts.append(f"{name}: ${name}")
            definitions.append(f"${name}: {type_text}")
            values[name] = _sample(schema, arg.get("type"))
        else:
            sample = _sample(schema, arg.get("type"))
            parts.append(f"{name}: {_literal(arg.get('type'), sample)}")
        mutation_points.append(f"{prefix}{name}")
    return parts, definitions, values


def _selection(
    schema: _Schema,
    ref: Any,
    level: int,
    type_path: tuple[str, ...],
    field_path: tuple[str, ...],
    mutation_points: list[str],
    leaves: list[str],
) -> str:
    """Build one type-shaped selection set at the remaining nesting level."""
    kind, name = _named(ref)
    if kind in {"OBJECT", "INTERFACE", "UNION"} and name in type_path:
        schema.cycles.add(name)
        return "{ __typename }"
    if kind in {"UNION", "INTERFACE"}:
        possible = _possible_types(schema.type_def(name))
        if not possible or level <= 1:
            return "{ __typename }"
        inner = _object_selection(
            schema,
            possible[0],
            level,
            type_path,
            field_path,
            mutation_points,
            leaves,
        )
        return f"{{ __typename ... on {possible[0]} {inner} }}"
    if kind != "OBJECT":
        return ""
    return _object_selection(
        schema, name, level, type_path, field_path, mutation_points, leaves
    )


def _possible_types(entry: dict[str, Any] | None) -> list[str]:
    if not isinstance(entry, dict):
        return []
    raw = entry.get("possibleTypes")
    if not isinstance(raw, list):
        return []
    names = {
        str(item["name"])
        for item in raw
        if isinstance(item, dict)
        and isinstance(item.get("name"), str)
        and _NAME_RE.match(str(item["name"]))
    }
    return sorted(names)


def _object_selection(
    schema: _Schema,
    name: str,
    level: int,
    type_path: tuple[str, ...],
    field_path: tuple[str, ...],
    mutation_points: list[str],
    leaves: list[str],
) -> str:
    if name in type_path:
        schema.cycles.add(name)
        return "{ __typename }"
    if schema.type_def(name) is None:
        return "{ __typename }"
    type_path = (*type_path, name)
    parts: list[str] = []
    for field in sorted(schema.fields(name), key=lambda item: str(item.get("name"))):
        field_name = field.get("name")
        if not isinstance(field_name, str) or not _NAME_RE.match(field_name):
            continue
        if len(parts) >= MAX_FIELDS:
            break
        field_kind, _field_name = _named(field.get("type"))
        if field_kind in {"SCALAR", "ENUM"}:
            parts.append(field_name)
            leaves.append(".".join((*field_path, field_name)))
            continue
        if field_kind not in {"OBJECT", "INTERFACE", "UNION"} or level <= 1:
            continue
        args, _definitions, _values = _arguments(
            schema,
            field,
            as_variables=False,
            prefix=f"field:{'.'.join((*field_path, field_name))}.",
            mutation_points=mutation_points,
        )
        arg_text = f"({', '.join(args)})" if args else ""
        inner = _selection(
            schema,
            field.get("type"),
            level - 1,
            type_path,
            (*field_path, field_name),
            mutation_points,
            leaves,
        )
        parts.append(f"{field_name}{arg_text} {inner}")
    if not parts:
        return "{ __typename }"
    return "{ " + " ".join(parts) + " }"


def _operation_name(operation: str, field_name: str) -> str:
    slug = re.sub(r"[^0-9A-Za-z_]", "_", field_name)
    return f"H4K_{operation.capitalize()}_{slug}"


def analyze(
    schema_text: str,
    base_url: str = "",
    depth: int = 2,
    include_types: list[str] | None = None,
    max_targets: int = 100,
) -> dict[str, Any]:
    """Parse one introspection result into deterministic GraphQL probe targets."""
    if not isinstance(depth, int) or isinstance(depth, bool):
        raise ValueError("depth must be an integer")
    if depth < 1 or depth > MAX_DEPTH:
        raise ValueError(f"depth must be between 1 and {MAX_DEPTH}")
    if not isinstance(max_targets, int) or isinstance(max_targets, bool):
        raise ValueError("max_targets must be an integer")
    if max_targets < 1 or max_targets > MAX_TARGETS:
        raise ValueError(f"max_targets must be between 1 and {MAX_TARGETS}")

    operations: set[str] = set()
    for raw in include_types or []:
        name = str(raw).strip().lower()
        if name not in OPERATION_TYPES:
            raise ValueError(f"unsupported operation type {name!r}")
        operations.add(name)
    if not operations:
        operations = set(OPERATION_TYPES)

    raw_schema, source_format = _load_introspection(schema_text)
    schema = _Schema(raw_schema)
    endpoint, endpoint_known = _endpoint(base_url)

    issues: list[str] = []
    targets: list[dict[str, Any]] = []
    omitted = 0
    argument_total = 0
    deprecated_fields = 0
    type_counts: dict[str, int] = dict.fromkeys(OPERATION_TYPES, 0)
    leaves: list[str] = []

    if not schema.types:
        raise ValueError("__schema has no types")

    for operation in OPERATION_TYPES:
        if operation not in operations:
            continue
        root_name = schema.root_type(operation)
        if not root_name:
            continue
        if schema.type_def(root_name) is None:
            issues.append(
                f"{operation} root type {root_name!r} is missing from __schema.types"
            )
            continue
        for field in sorted(
            schema.fields(root_name), key=lambda item: str(item.get("name"))
        ):
            field_name = field.get("name")
            if not isinstance(field_name, str) or not _NAME_RE.match(field_name):
                issues.append(f"skipped invalid {operation} field name")
                continue
            type_counts[operation] += 1
            if field.get("isDeprecated") is True:
                deprecated_fields += 1
            mutation_points: list[str] = []
            args, definitions, values = _arguments(
                schema,
                field,
                as_variables=True,
                prefix="arg:",
                mutation_points=mutation_points,
            )
            argument_total += len(args)
            selection = _selection(
                schema,
                field.get("type"),
                depth,
                (),
                (field_name,),
                mutation_points,
                leaves,
            )
            arg_text = f"({', '.join(args)})" if args else ""
            header = f"{operation} {_operation_name(operation, field_name)}"
            if definitions:
                header += f"({', '.join(definitions)})"
            body = f"{field_name}{arg_text}"
            if selection:
                body = f"{body} {selection}"
            document = f"{header} {{ {body} }}"
            if len(targets) >= max_targets:
                omitted += 1
                continue
            targets.append(
                {
                    "operation_type": operation,
                    "field": field_name,
                    "operation_name": _operation_name(operation, field_name),
                    "document": document,
                    "variables": values,
                    "selection": selection,
                    "arguments": [
                        {
                            "name": arg["name"],
                            "type": _type_text(arg.get("type")),
                        }
                        for arg in field.get("args") or []
                        if isinstance(arg, dict)
                        and isinstance(arg.get("name"), str)
                        and _NAME_RE.match(arg["name"])
                    ],
                    "mutation_points": sorted(mutation_points),
                    "returns_list": _is_list(field.get("type")),
                    "deprecated": bool(field.get("isDeprecated")),
                    "url": endpoint,
                    "url_resolved": endpoint_known,
                }
            )

    if not targets:
        raise ValueError("schema has no supported root fields")

    if omitted:
        issues.append(f"{omitted} field(s) omitted at max_targets={max_targets}")
    if deprecated_fields:
        issues.append(f"{deprecated_fields} deprecated root field(s) included")
    if schema.unresolved:
        names = sorted(schema.unresolved)
        issues.append(
            f"{len(names)} unresolved type/argument reference(s): "
            + ", ".join(names[:10])
            + ("…" if len(names) > 10 else "")
        )
    if schema.cycles:
        names = sorted(schema.cycles)
        issues.append(
            f"{len(names)} recursive type(s) stopped at the depth limit: "
            + ", ".join(names[:10])
            + ("…" if len(names) > 10 else "")
        )
    if not endpoint_known:
        issues.append(
            "no GraphQL endpoint supplied; set base_url before running a target"
        )

    return {
        "targets": targets,
        "summary": {
            "source_format": source_format,
            "endpoint": endpoint,
            "endpoint_known": endpoint_known,
            "types": len(schema.types),
            "root_fields": sum(type_counts.values()),
            "targets": len(targets),
            "omitted": omitted,
            "truncated": bool(omitted),
            "depth": depth,
            "arguments": argument_total,
            "deprecated_fields": deprecated_fields,
            "leaf_fields": len(leaves),
            "operation_types": {
                name: count for name, count in type_counts.items() if count
            },
        },
        "issues": issues,
        "read_only": True,
        "limitations": LIMITATIONS,
    }
