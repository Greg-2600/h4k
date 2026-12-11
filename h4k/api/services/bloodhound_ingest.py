"""Offline SharpHound JSON ingest (#38).

Backlog #38 turns raw SharpHound/BloodHound collector output into the same
node/edge shape the graph overlay already understands, so an operator can paste
an exported collection and get a deterministic path view without standing up
BloodHound CE.

The module accepts already-decoded JSON documents (never a file path or a
network call). It understands the two common collector shapes:

* an envelope such as ``{"meta": {"type": "users"}, "data": [...]}``; and
* a category-keyed mapping such as ``{"users": [...], "computers": [...]}``.

Objects become nodes (user/computer/group/OU/GPO/domain/container) and the
common relationships become directed edges (membership, sessions, local
admin/remote access, containment, delegation and ACL grants). The normalized
graph is handed to :mod:`services.bloodhound_overlay` for BFS paths, so this
module adds ingest only -- it never duplicates path logic.

Everything is offline and deterministic: no collector, BloodHound CE/Neo4j
call, file read, socket or clock. Values are never written to disk; findings
ledger only path names/sources/targets on the labeled host when the engagement
scope allows it.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from services.bloodhound_overlay import (
    MAX_EDGES,
    analyze as overlay_analyze,
)

LIMITATIONS = (
    "Offline SharpHound ingest only: documents are supplied by the operator as "
    "already-decoded JSON. This module does not run a collector, call BloodHound "
    "CE or Neo4j, read an export file, open a socket, touch the wall clock, or "
    "use a model/dataset bundle. It normalizes the common SharpHound object and "
    "relationship fields (Membership, sessions, local admin/RDP/PS/DCOM access, "
    "containment, delegation and ACL grants); ACL inheritance/delegation "
    "semantics and GPO link evaluation are not modelled beyond the supplied "
    "edges. Paths are plain deterministic BFS over those edges and only as "
    "complete as the collection. Ledger rows are recorded on the labeled host "
    "only when it is in scope. No password, secret or token is accepted, "
    "echoed or hashed by this module."
)

MAX_DOCUMENTS = 20
MAX_ROWS = 20000
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
CWE_BY_KIND = {"privilege_path": "CWE-269"}

CATEGORY_ALIASES = {
    "user": "users",
    "users": "users",
    "computer": "computers",
    "computers": "computers",
    "group": "groups",
    "groups": "groups",
    "ou": "ous",
    "ous": "ous",
    "gpo": "gpos",
    "gpos": "gpos",
    "domain": "domains",
    "domains": "domains",
    "container": "containers",
    "containers": "containers",
    "session": "sessions",
    "sessions": "sessions",
    "localadmin": "localadmins",
    "localadmins": "localadmins",
    "remotedesktopuser": "remotedesktopusers",
    "remotedesktopusers": "remotedesktopusers",
    "psremoteuser": "psremoteusers",
    "psremoteusers": "psremoteusers",
    "dcomuser": "dcomusers",
    "dcomusers": "dcomusers",
}

CATEGORY_TYPES = {
    "users": "user",
    "computers": "computer",
    "groups": "group",
    "ous": "ou",
    "gpos": "gpo",
    "domains": "domain",
    "containers": "container",
}

RELATION_EDGES = {
    "sessions": "hassession",
    "localadmins": "adminsto",
    "remotedesktopusers": "canrdp",
    "psremoteusers": "canpsremote",
    "dcomusers": "candcom",
}

HIGHVALUE_GROUPS = frozenset(
    {
        "account operators",
        "administrators",
        "backup operators",
        "cert publishers",
        "dnsadmins",
        "domain admins",
        "domain controllers",
        "enterprise admins",
        "enterprise key admins",
        "exchange trusted subsystem",
        "key admins",
        "print operators",
        "protected users",
        "replicator",
        "schema admins",
        "server operators",
    }
)

READONLY_RIGHTS = frozenset(
    {
        "genericread",
        "readallproperties",
        "readcontrol",
        "readproperty",
    }
)


def _text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _lookup(source: Any, *names: str) -> Any:
    """Case-insensitive lookup over a JSON object."""
    if not isinstance(source, dict):
        return ""
    lowered = {str(key).lower(): value for key, value in source.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value not in (None, ""):
            return value
    return ""


def _bool(value: Any, default: bool = False) -> bool:
    if value in (None, ""):
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in ("1", "true", "yes", "on", "enabled")


def _canonical_category(raw: Any) -> str:
    value = re.sub(r"\.json$", "", str(raw or "").strip().lower())
    value = re.sub(r"[^a-z0-9]+", "", value)
    return CATEGORY_ALIASES.get(value, value)


def _infer_category(rows: Any) -> str:
    """Infer sessions/local admin files that omit their meta type."""
    if not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
        return ""
    first = rows[0]
    if _lookup(first, "UserSID", "UserId") and _lookup(
        first, "ComputerSID", "ComputerId"
    ):
        return "sessions"
    if _lookup(first, "ComputerSID", "ComputerId") and _lookup(
        first, "ObjectIdentifier", "PrincipalSID"
    ):
        return "localadmins"
    return ""


def _split_document(
    doc: dict[str, Any], index: int
) -> tuple[list[tuple[str, Any]], list[dict[str, Any]]]:
    """Return (category, rows) collections plus any structural issues."""
    issues: list[dict[str, Any]] = []
    rows = doc.get("data")
    if isinstance(rows, list):
        meta = doc.get("meta") if isinstance(doc.get("meta"), dict) else {}
        category = _canonical_category(
            _lookup(meta, "type", "category")
            or _lookup(doc, "type", "category", "collection", "kind")
        )
        if not category:
            category = _infer_category(rows)
        return [(category, rows)], issues

    collections: list[tuple[str, Any]] = []
    for key, value in doc.items():
        category = _canonical_category(key)
        if category in CATEGORY_TYPES or category in RELATION_EDGES:
            collections.append((category, value))
    if not collections:
        issues.append(
            {
                "code": "no_collection",
                "index": index,
                "detail": "document has no data rows or known collection keys",
            }
        )
    return collections, issues


def _ref_id(value: Any) -> str:
    if isinstance(value, (str, int)):
        return _text(value, 256)
    if isinstance(value, dict):
        return _text(
            _lookup(
                value,
                "ObjectIdentifier",
                "objectid",
                "id",
                "sid",
                "name",
            ),
            256,
        )
    return ""


def _refs(source: dict[str, Any], *names: str) -> list[Any]:
    found = _lookup(source, *names)
    if isinstance(found, list):
        return found
    if isinstance(found, (str, int, dict)):
        return [found]
    return []


def _properties(raw: dict[str, Any]) -> dict[str, Any]:
    props = _lookup(raw, "Properties")
    return props if isinstance(props, dict) else raw


def _object_id(raw: dict[str, Any], props: dict[str, Any]) -> str:
    return _text(
        _lookup(raw, "ObjectIdentifier", "objectid", "id", "sid"),
        256,
    ) or _text(
        _lookup(props, "objectid", "distinguishedname", "name", "samaccountname"),
        256,
    )


def _label(props: dict[str, Any], object_id: str) -> str:
    return (
        _text(
            _lookup(props, "name", "samaccountname", "displayname"),
            200,
        )
        or object_id
    )


def _highvalue(kind: str, props: dict[str, Any], label: str) -> bool:
    if _bool(_lookup(props, "highvalue", "high-value")):
        return True
    if kind == "domain":
        return True
    if kind in ("user", "group") and _bool(_lookup(props, "admincount")):
        return True
    if kind == "computer" and _bool(
        _lookup(props, "isdc", "domaincontroller", "isdomaincontroller")
    ):
        return True
    if kind == "group":
        base = label.split("@", 1)[0].strip().lower()
        if base in HIGHVALUE_GROUPS:
            return True
    return bool(kind == "ou" and "domain controllers" in label.lower())


class _Graph:
    """Small ordered accumulator that rejects runaway input."""

    def __init__(self) -> None:
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[tuple[str, str, str], dict[str, Any]] = {}

    def add_node(self, kind: str, raw: dict[str, Any]) -> bool:
        props = _properties(raw)
        object_id = _object_id(raw, props)
        if not object_id:
            return False
        label = _label(props, object_id)
        self.nodes[object_id] = {
            "id": object_id,
            "label": label,
            "type": kind,
            "highvalue": _highvalue(kind, props, label),
        }
        return True

    def add_edge(
        self,
        source: Any,
        target: Any,
        edge_type: str,
        *,
        traversable: bool = True,
    ) -> bool:
        src = _ref_id(source)
        dst = _ref_id(target)
        kind = _canonical_category(edge_type) or "edge"
        if not src or not dst or src == dst:
            return False
        key = (src, dst, kind)
        if key in self.edges:
            return True
        if len(self.edges) >= MAX_EDGES:
            raise ValueError(f"more than {MAX_EDGES} relationships are accepted")
        self.edges[key] = {
            "source": src,
            "target": dst,
            "type": kind,
            "traversable": bool(traversable),
        }
        return True


def _add_object_relations(graph: _Graph, object_id: str, raw: dict[str, Any]) -> None:
    for member in _refs(raw, "MemberOf", "memberof"):
        graph.add_edge(object_id, member, "memberof")
    for group in _refs(raw, "PrimaryGroup", "primarygroup"):
        graph.add_edge(object_id, group, "memberof")
    for container in _refs(raw, "ContainedBy", "containedby"):
        graph.add_edge(container, object_id, "contains")
    for delegate in _refs(raw, "AllowedToDelegate", "allowedtodelegate"):
        graph.add_edge(object_id, delegate, "allowedtodelegate")

    for session in _refs(raw, "Sessions", "sessions"):
        if isinstance(session, dict):
            user = _lookup(session, "UserSID", "UserId", "user")
            computer = _lookup(session, "ComputerSID", "ComputerId", "computer")
            graph.add_edge(user, computer or object_id, "hassession")
    for admin in _refs(raw, "LocalAdmins", "localadmins"):
        graph.add_edge(admin, object_id, "adminsto")
    for user in _refs(raw, "RemoteDesktopUsers", "remotedesktopusers"):
        graph.add_edge(user, object_id, "canrdp")
    for user in _refs(raw, "PSRemoteUsers", "psremoteusers"):
        graph.add_edge(user, object_id, "canpsremote")
    for user in _refs(raw, "DcomUsers", "dcomusers"):
        graph.add_edge(user, object_id, "candcom")

    for ace in _refs(raw, "Aces", "aces"):
        if not isinstance(ace, dict):
            continue
        principal = _lookup(ace, "PrincipalSID", "PrincipalId", "principal")
        right = _lookup(ace, "RightName", "rightname", "right")
        ace_type = _lookup(ace, "AceType", "acetype", "type")
        if not principal or not right:
            continue
        if _canonical_category(ace_type) in ("accessdenied", "deny"):
            continue
        edge_type = _canonical_category(right) or "ace"
        graph.add_edge(
            principal,
            object_id,
            edge_type,
            traversable=edge_type not in READONLY_RIGHTS,
        )


def _add_relation_row(graph: _Graph, category: str, raw: dict[str, Any]) -> None:
    edge_type = RELATION_EDGES[category]
    computer = _lookup(raw, "ComputerSID", "ComputerId", "TargetSID", "target")
    if category == "sessions":
        principal = _lookup(raw, "UserSID", "UserId", "user", "ObjectIdentifier")
    else:
        principal = _lookup(
            raw,
            "ObjectIdentifier",
            "PrincipalSID",
            "UserSID",
            "principal",
        )
    graph.add_edge(principal, computer, edge_type)


def normalize_documents(documents: Any = None) -> dict[str, Any]:
    """Normalize supplied SharpHound documents into nodes + directed edges."""
    if documents in (None, "", []):
        raise ValueError("at least one SharpHound document is required")
    if isinstance(documents, dict):
        documents = [documents]
    if not isinstance(documents, (list, tuple)):
        raise ValueError("documents must be a list")
    if len(documents) > MAX_DOCUMENTS:
        raise ValueError(f"at most {MAX_DOCUMENTS} documents are accepted")

    graph = _Graph()
    issues: list[dict[str, Any]] = []
    by_type: Counter[str] = Counter()
    document_count = 0
    row_count = 0

    for index, doc in enumerate(documents):
        if not isinstance(doc, dict):
            issues.append(
                {"code": "document_not_object", "index": index, "detail": "skipped"}
            )
            continue
        collections, structural = _split_document(doc, index)
        issues.extend(structural)
        if not collections:
            continue
        document_count += 1
        for category, rows in collections:
            if not isinstance(rows, list):
                issues.append(
                    {
                        "code": "collection_not_list",
                        "index": index,
                        "type": category,
                        "detail": "skipped",
                    }
                )
                continue
            if row_count + len(rows) > MAX_ROWS:
                raise ValueError(f"at most {MAX_ROWS} rows are accepted")
            row_count += len(rows)
            if category not in CATEGORY_TYPES and category not in RELATION_EDGES:
                issues.append(
                    {
                        "code": "unknown_collection",
                        "index": index,
                        "type": category or "unknown",
                        "detail": "skipped",
                    }
                )
                continue
            for row_index, raw in enumerate(rows):
                if not isinstance(raw, dict):
                    issues.append(
                        {
                            "code": "row_not_object",
                            "index": index,
                            "row": row_index,
                            "type": category,
                            "detail": "skipped",
                        }
                    )
                    continue
                if category in RELATION_EDGES:
                    _add_relation_row(graph, category, raw)
                    by_type[category] += 1
                    continue
                kind = CATEGORY_TYPES[category]
                if not graph.add_node(kind, raw):
                    issues.append(
                        {
                            "code": "missing_object_id",
                            "index": index,
                            "row": row_index,
                            "type": category,
                            "detail": "skipped",
                        }
                    )
                    continue
                by_type[kind] += 1
                object_id = _object_id(raw, _properties(raw))
                _add_object_relations(graph, object_id, raw)

    nodes = sorted(graph.nodes.values(), key=lambda row: row["id"])
    edges = sorted(
        graph.edges.values(),
        key=lambda row: (row["source"], row["target"], row["type"]),
    )
    if not nodes and not edges:
        raise ValueError("no SharpHound objects or relationships were found")
    return {
        "nodes": nodes,
        "edges": edges,
        "issues": issues,
        "documents": document_count,
        "rows": row_count,
        "objects": len(nodes),
        "relations": len(edges),
        "highvalue_nodes": sum(1 for node in nodes if node["highvalue"]),
        "by_type": dict(sorted(by_type.items())),
    }


def analyze_documents(
    documents: Any = None,
    *,
    sources: Any = None,
    targets: Any = None,
    max_hops: Any = 6,
    max_paths: Any = 50,
) -> dict[str, Any]:
    """Ingest documents and overlay deterministic paths on the normalized graph."""
    normalized = normalize_documents(documents)
    overlay = overlay_analyze(
        nodes=normalized["nodes"],
        edges=normalized["edges"],
        sources=sources,
        targets=targets,
        max_hops=max_hops,
        max_paths=max_paths,
    )
    summary = dict(overlay["summary"])
    summary.update(
        {
            "documents": normalized["documents"],
            "rows": normalized["rows"],
            "objects": normalized["objects"],
            "relations": normalized["relations"],
            "highvalue_nodes": normalized["highvalue_nodes"],
            "issues": len(normalized["issues"]),
            "by_type": normalized["by_type"],
            "executed": False,
            "sent": False,
        }
    )
    return {
        "graph": overlay["graph"],
        "paths": overlay["paths"],
        "findings": overlay["findings"],
        "issues": normalized["issues"],
        "summary": summary,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger high-value paths on the labeled host (scope-checked by caller)."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in result.get("findings") or []:
        name = _text(finding.get("name"), 200) or "SharpHound path"
        if name in seen:
            continue
        seen.add(name)
        severity = finding.get("severity")
        rows.append(
            {
                "host": host,
                "name": name,
                "severity": (severity if severity in VALID_SEVERITIES else "MEDIUM"),
                "cwe": CWE_BY_KIND.get(_text(finding.get("kind"), 60), "CWE-269"),
                "module": "bloodhound-ingest",
                "reference": _text(finding.get("reference"), 200),
                "detail": _text(finding.get("detail"), 400),
            }
        )
    return rows


def sandbox_ingest_result() -> dict[str, Any]:
    """Deterministic canned SharpHound ingest for sandbox mode and CI."""
    user_id = "S-1-5-21-1004336348-1177238915-682003330-1105"
    web_id = "S-1-5-21-1004336348-1177238915-682003330-1106"
    group_id = "S-1-5-21-1004336348-1177238915-682003330-512"
    dc_id = "S-1-5-21-1004336348-1177238915-682003330-1000"
    documents = [
        {
            "meta": {"type": "users"},
            "data": [
                {
                    "ObjectIdentifier": user_id,
                    "Properties": {
                        "name": "ALICE@LAB.LOCAL",
                        "samaccountname": "alice",
                        "admincount": 0,
                    },
                }
            ],
        },
        {
            "meta": {"type": "computers"},
            "data": [
                {
                    "ObjectIdentifier": web_id,
                    "Properties": {"name": "WEB01.LAB.LOCAL"},
                    "Sessions": [{"UserSID": user_id, "ComputerSID": web_id}],
                    "MemberOf": [{"ObjectIdentifier": group_id}],
                },
                {
                    "ObjectIdentifier": dc_id,
                    "Properties": {"name": "DC01.LAB.LOCAL", "isdc": True},
                    "LocalAdmins": [{"ObjectIdentifier": group_id}],
                },
            ],
        },
        {
            "meta": {"type": "groups"},
            "data": [
                {
                    "ObjectIdentifier": group_id,
                    "Properties": {
                        "name": "DOMAIN ADMINS@LAB.LOCAL",
                        "admincount": 1,
                    },
                }
            ],
        },
    ]
    result = analyze_documents(documents)
    result["sandbox"] = True
    return result
