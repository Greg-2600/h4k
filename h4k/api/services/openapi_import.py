"""Offline OpenAPI/Swagger import -> deterministic fuzz targets (Backlog #55).

An operator who already has a spec should not have to hand-copy endpoints into a
fuzzer. This module reads an **operator-supplied** OpenAPI 3.x or Swagger 2.0
document (JSON or YAML) and turns it into a stable, sorted list of fuzz targets:
method, URL, content type, a type-derived body template, authentication
requirements and the exact mutation points (query/header/path/cookie/body
fields) the existing HTTP fuzzer and stateful flow runner understand.

It is a planning step only. Nothing is fetched, no URL is called, no file is
read and no model or clock is involved; the operator still decides which target
to fuzz explicitly.
"""

from __future__ import annotations

import json
import re
from typing import Any

import yaml

LIMITATIONS = (
    "Offline OpenAPI import only: the spec text is supplied by the operator. "
    "This module does not fetch a spec URL, call any endpoint, read a file, "
    "open a socket, start a process, touch the clock, call a model or bundle a "
    "dataset. It produces a reviewable fuzz plan, not a scan. Only local "
    "`#/...` $refs are followed (one cycle guard); remote refs stay unresolved. "
    "Bodies are type-derived templates, never example values, so an operator "
    "still supplies any required literal payload. Server template variables "
    "are left in place and the target is marked unresolved instead of inventing "
    "a host; the operator must supply `base_url` or edit the URL before use."
)

MAX_INPUT = 2_000_000
MAX_TARGETS = 500
MAX_FIELDS = 50

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
MUTATING_METHODS = frozenset({"post", "put", "patch", "delete"})

_PLACEHOLDER_RE = re.compile(r"\{([^{}]+)\}")
_PATH_PART_RE = re.compile(r"^/(?:[^/]+/)*[^/]*$")


class _Resolver:
    """Follow local JSON-pointer $refs with an unresolved/cycle ledger."""

    def __init__(self, root: dict[str, Any]) -> None:
        self.root = root
        self.unresolved: set[str] = set()
        self.cycles: set[str] = set()

    def resolve(self, node: Any) -> Any:
        seen: set[str] = set()
        while isinstance(node, dict) and isinstance(node.get("$ref"), str):
            ref = node["$ref"]
            if not ref.startswith("#/"):
                self.unresolved.add(ref)
                return {}
            if ref in seen:
                self.cycles.add(ref)
                return {}
            seen.add(ref)
            target: Any = self.root
            for raw_part in ref[2:].split("/"):
                part = raw_part.replace("~1", "/").replace("~0", "~")
                if isinstance(target, dict) and part in target:
                    target = target[part]
                elif isinstance(target, list) and part.isdigit():
                    index = int(part)
                    if index >= len(target):
                        self.unresolved.add(ref)
                        return {}
                    target = target[index]
                else:
                    self.unresolved.add(ref)
                    return {}
            node = target
        return node


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: Any, limit: int = 0) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    return text[:limit] if limit else text


def _load_spec(spec: str) -> tuple[dict[str, Any], str]:
    if not isinstance(spec, str) or not spec.strip():
        raise ValueError("spec is empty")
    if len(spec) > MAX_INPUT:
        raise ValueError(f"spec exceeds {MAX_INPUT} bytes")
    source = "json"
    try:
        data = json.loads(spec)
    except json.JSONDecodeError:
        source = "yaml"
        try:
            data = yaml.safe_load(spec)
        except yaml.YAMLError as exc:
            raise ValueError("spec is not valid JSON or YAML") from exc
    if not isinstance(data, dict):
        raise ValueError("spec root must be an object")
    return data, source


def _spec_kind(root: dict[str, Any]) -> tuple[int, str]:
    openapi = root.get("openapi")
    if isinstance(openapi, str) and openapi.strip():
        version = openapi.strip()
        if not (version.startswith("3.0") or version.startswith("3.1")):
            raise ValueError(f"unsupported OpenAPI version {version!r}")
        return 3, version
    swagger = root.get("swagger")
    if isinstance(swagger, str) and swagger.strip():
        version = swagger.strip()
        if version != "2.0":
            raise ValueError(f"unsupported Swagger version {version!r}")
        return 2, version
    raise ValueError("spec must declare openapi (3.0/3.1) or swagger 2.0")


def _base_url(root: dict[str, Any], kind: int, override: str) -> tuple[str, bool]:
    if override.strip():
        value = override.strip().rstrip("/")
        if not re.match(r"^https?://[^\s]+$", value):
            raise ValueError("base_url must be an http(s) URL")
        return value, True
    if kind == 3:
        servers = root.get("servers")
        if isinstance(servers, list):
            for server in servers:
                if isinstance(server, dict) and isinstance(server.get("url"), str):
                    return _text(server["url"]).rstrip("/"), True
        return "", False
    host = _text(root.get("host"))
    if not host:
        return "", False
    schemes = root.get("schemes")
    scheme = "https"
    if isinstance(schemes, list) and schemes:
        values = [str(item) for item in schemes if isinstance(item, str)]
        scheme = "https" if "https" in values else (values[0] if values else "https")
    base_path = _text(root.get("basePath"))
    if base_path and not base_path.startswith("/"):
        base_path = "/" + base_path
    return f"{scheme}://{host}{base_path}".rstrip("/"), True


def _schema_type(resolver: _Resolver, schema: Any) -> str:
    resolved = resolver.resolve(schema)
    if not isinstance(resolved, dict):
        return "unknown"
    value = resolved.get("type")
    if isinstance(value, list):
        names = [str(item) for item in value if isinstance(item, str)]
        return "|".join(names) if names else "unknown"
    if isinstance(value, str) and value:
        return value
    if isinstance(resolved.get("properties"), dict):
        return "object"
    if "items" in resolved:
        return "array"
    for key in ("allOf", "oneOf", "anyOf"):
        if isinstance(resolved.get(key), list) and resolved[key]:
            return "object"
    return "unknown"


def _sample(resolver: _Resolver, schema: Any, depth: int = 0) -> Any:
    """A deterministic type-shaped body template; never an example value."""
    resolved = resolver.resolve(schema)
    if not isinstance(resolved, dict) or depth > 4:
        return None
    if isinstance(resolved.get("allOf"), list):
        merged: dict[str, Any] = {}
        for item in resolved["allOf"]:
            sample = _sample(resolver, item, depth + 1)
            if isinstance(sample, dict):
                merged.update(sample)
        return merged
    for key in ("oneOf", "anyOf"):
        options = resolved.get(key)
        if isinstance(options, list) and options:
            return _sample(resolver, options[0], depth + 1)
    properties = resolved.get("properties")
    if isinstance(properties, dict):
        return {
            str(name): _sample(resolver, properties[name], depth + 1)
            for name in sorted(properties)
            if isinstance(name, str)
        }
    kind = _schema_type(resolver, resolved)
    if kind == "object":
        return {}
    if kind == "array":
        return []
    if kind == "integer":
        return 0
    if kind == "number":
        return 0.0
    if kind == "boolean":
        return False
    if kind == "string":
        return ""
    return None


def _fields(resolver: _Resolver, schema: Any) -> list[dict[str, Any]]:
    resolved = resolver.resolve(schema)
    if not isinstance(resolved, dict):
        return []
    properties = resolved.get("properties")
    if not isinstance(properties, dict):
        return []
    required = {
        str(name) for name in (resolved.get("required") or []) if isinstance(name, str)
    }
    fields: list[dict[str, Any]] = []
    for name in sorted(properties):
        if len(fields) >= MAX_FIELDS:
            break
        fields.append(
            {
                "name": str(name),
                "type": _schema_type(resolver, properties[name]),
                "required": str(name) in required,
            }
        )
    return fields


def _parameter_value(resolver: _Resolver, param: dict[str, Any]) -> str:
    schema = param.get("schema")
    if not isinstance(schema, dict):
        schema = param
    kind = _schema_type(resolver, schema)
    if kind in {"integer", "number"}:
        return "1"
    if kind == "boolean":
        return "false"
    if kind == "string":
        return "x"
    return "1"


def _parameters(
    resolver: _Resolver,
    path_item: dict[str, Any],
    operation: dict[str, Any],
) -> dict[tuple[str, str], dict[str, Any]]:
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for source in (path_item.get("parameters"), operation.get("parameters")):
        if not isinstance(source, list):
            continue
        for raw in source:
            param = resolver.resolve(raw)
            if not isinstance(param, dict):
                continue
            name = param.get("name")
            location = param.get("in")
            if not isinstance(name, str) or not name:
                continue
            if location not in {
                "query",
                "header",
                "path",
                "cookie",
                "formData",
                "body",
            }:
                continue
            schema = param.get("schema")
            merged[(name, str(location))] = {
                "name": name,
                "in": str(location),
                "required": bool(param.get("required")) or location == "path",
                "type": _schema_type(resolver, schema if schema is not None else param),
                "sample": _parameter_value(resolver, param),
            }
    return merged


def _security(root: dict[str, Any], operation: dict[str, Any]) -> list[str]:
    raw = operation.get("security", root.get("security"))
    if not isinstance(raw, list) or not raw:
        return []
    names: set[str] = set()
    for requirement in raw:
        if isinstance(requirement, dict):
            names.update(str(key) for key in requirement)
    return sorted(names)


def _request_body(
    resolver: _Resolver,
    operation: dict[str, Any],
    kind: int,
) -> tuple[str, Any, list[dict[str, Any]], bool]:
    """Return (content type, body template, body fields, required)."""
    if kind == 2:
        for raw in operation.get("parameters") or []:
            param = resolver.resolve(raw)
            if not isinstance(param, dict) or param.get("in") != "body":
                continue
            schema = resolver.resolve(param.get("schema"))
            consumes = operation.get("consumes")
            content_type = "application/json"
            if isinstance(consumes, list) and consumes:
                content_type = str(consumes[0])
            return (
                content_type,
                _sample(resolver, schema),
                _fields(resolver, schema),
                bool(param.get("required")),
            )
        return "", None, [], False
    request_body = resolver.resolve(operation.get("requestBody"))
    if not isinstance(request_body, dict):
        return "", None, [], False
    content = request_body.get("content")
    if not isinstance(content, dict) or not content:
        return "", None, [], bool(request_body.get("required"))
    names = sorted(str(name) for name in content)
    preferred = next(
        (name for name in names if name == "application/json"),
        next((name for name in names if name.endswith("+json")), names[0]),
    )
    media = resolver.resolve(content[preferred])
    schema = _mapping(media).get("schema")
    return (
        preferred,
        _sample(resolver, schema),
        _fields(resolver, schema),
        bool(request_body.get("required")),
    )


def _fill_path(path: str, values: dict[str, str]) -> str:
    def _replace(match: re.Match[str]) -> str:
        return str(values.get(match.group(1), "x"))

    return _PLACEHOLDER_RE.sub(_replace, path)


def _operation_id(method: str, path: str, operation: dict[str, Any]) -> str:
    declared = operation.get("operationId")
    if isinstance(declared, str) and declared.strip():
        return declared.strip()
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", path.strip("/")) or "root"
    return f"{method}_{slug}"


def analyze(
    spec: str,
    base_url: str = "",
    include_methods: list[str] | None = None,
    max_targets: int = 100,
) -> dict[str, Any]:
    """Parse one OpenAPI/Swagger document into deterministic fuzz targets."""
    if not isinstance(max_targets, int) or isinstance(max_targets, bool):
        raise ValueError("max_targets must be an integer")
    if max_targets < 1 or max_targets > MAX_TARGETS:
        raise ValueError(f"max_targets must be between 1 and {MAX_TARGETS}")

    methods: set[str] = set()
    for raw in include_methods or []:
        name = str(raw).strip().lower()
        if name not in HTTP_METHODS:
            raise ValueError(f"unsupported HTTP method {name!r}")
        methods.add(name)

    root, source_format = _load_spec(spec)
    kind, spec_version = _spec_kind(root)
    resolver = _Resolver(root)
    base, base_known = _base_url(root, kind, base_url)
    paths = root.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise ValueError("spec has no paths")

    issues: list[str] = []
    targets: list[dict[str, Any]] = []
    operation_ids: dict[str, int] = {}
    method_counts: dict[str, int] = dict.fromkeys(HTTP_METHODS, 0)
    operations = 0
    auth_operations = 0
    mutating = 0
    param_total = 0
    body_operations = 0
    omitted = 0

    for path in sorted(str(name) for name in paths):
        if not _PATH_PART_RE.match(path) or not path.startswith("/"):
            issues.append(f"skipped non-path key {path!r}")
            continue
        path_item = resolver.resolve(paths.get(path))
        if not isinstance(path_item, dict):
            issues.append(f"skipped path {path!r}: not an object")
            continue
        found = False
        for method in HTTP_METHODS:
            if methods and method not in methods:
                continue
            operation = resolver.resolve(path_item.get(method))
            if not isinstance(operation, dict):
                continue
            found = True
            operations += 1
            method_counts[method] += 1
            op_id = _operation_id(method, path, operation)
            operation_ids[op_id] = operation_ids.get(op_id, 0) + 1
            params = _parameters(resolver, path_item, operation)
            param_total += len(params)
            path_values = {
                name: param["sample"]
                for (name, location), param in params.items()
                if location == "path"
            }
            filled = _fill_path(path, path_values)
            security = _security(root, operation)
            if security:
                auth_operations += 1
            content_type, body, body_fields, body_required = _request_body(
                resolver, operation, kind
            )
            if content_type or body is not None:
                body_operations += 1
            if method in MUTATING_METHODS:
                mutating += 1

            target_url = f"{base}{filled}" if base else filled
            url_resolved = bool(base) and not _PLACEHOLDER_RE.search(target_url)
            mutation_points = [
                f"{param['in']}:{name}"
                for (name, _location), param in sorted(params.items())
                if param["in"] != "body"
            ] + [f"body:{field['name']}" for field in body_fields]

            if len(targets) >= max_targets:
                omitted += 1
                continue
            tags = operation.get("tags")
            responses = operation.get("responses")
            targets.append(
                {
                    "operation_id": op_id,
                    "method": method.upper(),
                    "path": path,
                    "url": target_url,
                    "url_resolved": url_resolved,
                    "content_type": content_type,
                    "body": body,
                    "body_required": body_required,
                    "body_fields": body_fields,
                    "parameters": [
                        {key: value for key, value in param.items() if key != "sample"}
                        for _key, param in sorted(params.items())
                    ],
                    "mutation_points": mutation_points,
                    "auth_required": bool(security),
                    "auth_schemes": security,
                    "deprecated": bool(operation.get("deprecated")),
                    "summary": _text(operation.get("summary"), 200),
                    "tags": (
                        sorted(str(tag) for tag in tags)
                        if isinstance(tags, list)
                        else []
                    ),
                    "response_codes": (
                        sorted(
                            str(code)
                            for code in responses
                            if isinstance(responses, dict)
                        )[:20]
                        if isinstance(responses, dict)
                        else []
                    ),
                }
            )
        if not found:
            issues.append(f"path {path!r} has no supported operations")

    if not targets:
        raise ValueError("spec has no supported operations")

    duplicates = sorted(name for name, count in operation_ids.items() if count > 1)
    if duplicates:
        issues.append(
            "duplicate operationId(s): "
            + ", ".join(duplicates[:10])
            + ("…" if len(duplicates) > 10 else "")
        )
    if resolver.unresolved:
        refs = sorted(resolver.unresolved)
        issues.append(
            f"{len(refs)} unresolved $ref(s): "
            + ", ".join(refs[:10])
            + ("…" if len(refs) > 10 else "")
        )
    if resolver.cycles:
        issues.append(f"{len(resolver.cycles)} cyclic $ref(s) stopped")
    if not base_known:
        issues.append("no server/base URL in the spec; supply base_url before fuzzing")
    if any(not target["url_resolved"] for target in targets):
        issues.append("some URLs keep template placeholders (unresolved server/var)")
    if omitted:
        issues.append(f"{omitted} operation(s) omitted at max_targets={max_targets}")

    return {
        "targets": targets,
        "summary": {
            "title": (
                _text(root.get("info", {}).get("title"), 200)
                if isinstance(root.get("info"), dict)
                else ""
            ),
            "api_version": (
                _text(root.get("info", {}).get("version"), 100)
                if isinstance(root.get("info"), dict)
                else ""
            ),
            "spec_version": spec_version,
            "source_format": source_format,
            "base_url": base,
            "base_url_known": base_known,
            "paths": len(paths),
            "operations": operations,
            "targets": len(targets),
            "omitted": omitted,
            "truncated": bool(omitted),
            "parameters": param_total,
            "body_operations": body_operations,
            "auth_operations": auth_operations,
            "mutating_operations": mutating,
            "resolved_urls": sum(1 for target in targets if target["url_resolved"]),
            "methods": {name: count for name, count in method_counts.items() if count},
        },
        "issues": issues,
        "read_only": True,
        "limitations": LIMITATIONS,
    }
