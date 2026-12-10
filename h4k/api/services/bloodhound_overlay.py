"""Offline BloodHound collector packaging + shortest-path overlay (#92).

Backlog #92 joins the two halves of a BloodHound CE engagement:

* **collector run packaging** — turn an operator's domain/collection choices
  into a reviewable command line and a manifest of the files a real collector
  run would produce. Nothing is executed and no credential is stored;
* **shortest-path overlay** — compute deterministic shortest paths over an
  operator-supplied BloodHound-shaped graph (nodes + directed edges) and
  highlight them on the graph, so a path to a high-value target is evidence,
  not a screenshot.

Everything here is offline: no BloodHound CE call, no Neo4j driver, no
collector process, no file read, no socket and no clock. Ledger rows flag
shortest paths that reach a high-value node; the router records them on the
labeled host only when the engagement scope allows it. Sandbox mode returns a
canned, deterministic result.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

LIMITATIONS = (
    "Offline BloodHound CE aid only: the collector command and file manifest "
    "are receipts, never executed; graph nodes and edges are supplied by the "
    "operator as already-normalized BloodHound shapes. This module does not "
    "call BloodHound CE or Neo4j, run bloodhound-python/SharpHound, read an "
    "export, open a socket, touch a file or clock, or use a model or dataset "
    "bundle. Shortest paths are plain deterministic BFS over the supplied "
    "directed edges (traversable only), capped by max_hops; they are only as "
    "complete as the supplied graph. Ledger rows are recorded on the labeled "
    "host only when it is in scope. No password, secret or token is accepted, "
    "echoed or hashed by this module."
)

MAX_NODES = 1000
MAX_EDGES = 5000
MAX_FILES = 500
MAX_PATHS = 200
MAX_HOPS = 12
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
CWE_BY_KIND = {"privilege_path": "CWE-269"}

COLLECTORS = {
    "bloodhound-python": "BloodHound.py",
    "sharp-hound": "SharpHound",
}
COLLECTION_METHODS = (
    "all",
    "group",
    "session",
    "loggedon",
    "trusts",
    "acl",
    "objectprops",
    "container",
    "dcom",
    "rdp",
    "psremote",
    "localadmin",
    "default",
    "certservices",
)
HIGHVALUE_KINDS = ("group", "domain", "gpo", "ou")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _first(source: dict[str, Any], *names: str) -> Any:
    for name in names:
        value = source.get(name)
        if value not in (None, ""):
            return value
    return ""


def _bool(value: Any, default: bool = False) -> bool:
    if value in (None, ""):
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _int(value: Any, field: str, default: int | None = None) -> int:
    if value in (None, "") and default is not None:
        return default
    if isinstance(value, bool):
        raise ValueError(f"{field} must be an integer")
    try:
        number = int(str(value).strip(), 10)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be an integer") from exc
    if number < 0:
        raise ValueError(f"{field} must be non-negative")
    return number


def _id_list(value: Any, field: str) -> list[str]:
    if value in (None, ""):
        return []
    if not isinstance(value, (list, tuple, set)):
        raise ValueError(f"{field} must be a list")
    if len(value) > MAX_NODES:
        raise ValueError(f"at most {MAX_NODES} {field} entries are accepted")
    out: list[str] = []
    for item in value:
        node_id = _text(item, 256)
        if node_id and node_id not in out:
            out.append(node_id)
    return sorted(out)


# ---- collector run packaging ---------------------------------------------


def normalize_methods(methods: Any = None) -> list[str]:
    """Validate and order collection methods; an empty request means All."""
    if methods in (None, ""):
        return ["all"]
    if isinstance(methods, str):
        methods = [part for part in methods.split(",") if part.strip()]
    if not isinstance(methods, (list, tuple, set)):
        raise ValueError("methods must be a list")
    if len(methods) > len(COLLECTION_METHODS):
        raise ValueError(f"at most {len(COLLECTION_METHODS)} methods are accepted")
    selected: list[str] = []
    for item in methods:
        method = _text(item, 40).lower()
        if not method:
            continue
        if method not in COLLECTION_METHODS:
            raise ValueError(f"unknown collection method: {method}")
        if method not in selected:
            selected.append(method)
    return selected or ["all"]


def plan_collection(
    domain: str,
    *,
    username: str = "",
    dc_ip: str = "",
    methods: Any = None,
    collector: str = "bloodhound-python",
    output_dir: str = "",
    zip_output: bool = True,
    nameserver: str = "",
) -> dict[str, Any]:
    """Package a collector run as a reviewable, never-executed plan.

    No password is accepted. The password slot in the printed argv is a fixed
    placeholder so the plan is useful without handling a secret.
    """
    domain_name = _text(domain, 255)
    if not domain_name:
        raise ValueError("domain is required")
    name = _text(collector, 40).lower() or "bloodhound-python"
    if name not in COLLECTORS:
        raise ValueError(
            f"unknown collector: {name} (choices: {', '.join(sorted(COLLECTORS))})"
        )
    selected = normalize_methods(methods)
    user = _text(username, 128)
    dc = _text(dc_ip, 128)
    ns = _text(nameserver, 128)
    out = _text(output_dir, 255)

    if name == "bloodhound-python":
        argv = ["bloodhound-python", "-d", domain_name, "-c", ",".join(selected)]
        if user:
            argv += ["-u", user, "-p", "<password>"]
        if dc:
            argv += ["-dc", dc]
        if ns:
            argv += ["-ns", ns]
        if out:
            argv += ["--output-directory", out]
        if zip_output:
            argv += ["--zip"]
    else:
        argv = ["SharpHound.exe", "-d", domain_name, "-c", ",".join(selected)]
        if dc:
            argv += ["--DomainController", dc]
        if out:
            argv += ["--OutputDirectory", out]
        if zip_output:
            argv += ["--ZipFilename", "h4k-collection.zip"]

    return {
        "collector": name,
        "collector_label": COLLECTORS[name],
        "domain": domain_name,
        "methods": selected,
        "argv": argv,
        "credentials": "supplied at run time; password is a placeholder only",
        "executed": False,
        "sent": False,
        "notes": [
            "Review the argv, then run the collector yourself on an authorized host.",
            "h4k never executes this command and never stores the password.",
        ],
    }


def package_collection(files: Any = None) -> dict[str, Any]:
    """Build a content manifest for a collector output, without reading files.

    Entries are operator-supplied `{name, bytes, sha256?}` records. The bundle
    digest covers only names, sizes and supplied file digests; it never sees a
    credential. Unsafe paths are rejected as issues rather than opened.
    """
    if files in (None, ""):
        return {
            "files": [],
            "count": 0,
            "bytes": 0,
            "bundle_sha256": "",
            "issues": [],
        }
    if not isinstance(files, (list, tuple)):
        raise ValueError("files must be a list")
    if len(files) > MAX_FILES:
        raise ValueError(f"at most {MAX_FILES} files are accepted")

    manifest: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, raw in enumerate(files):
        if not isinstance(raw, dict):
            issues.append(
                {"code": "file_not_object", "index": index, "detail": "skipped"}
            )
            continue
        name = _text(_first(raw, "name", "path", "file"), 255)
        if not name:
            issues.append({"code": "missing_name", "index": index, "detail": "skipped"})
            continue
        if name.startswith(("/", "\\")) or ".." in name.split("/"):
            issues.append({"code": "unsafe_name", "index": index, "name": name[:255]})
            continue
        if name in seen:
            issues.append(
                {"code": "duplicate_name", "index": index, "name": name[:255]}
            )
            continue
        seen.add(name)
        size = _int(_first(raw, "bytes", "size"), f"files[{index}].bytes", default=0)
        digest = _text(raw.get("sha256"), 64).lower()
        if digest and not _SHA256_RE.match(digest):
            issues.append(
                {"code": "invalid_sha256", "index": index, "name": name[:255]}
            )
            digest = ""
        manifest.append({"name": name, "bytes": size, "sha256": digest})

    manifest.sort(key=lambda row: row["name"])
    joined = "\n".join(
        f"{row['name']}:{row['bytes']}:{row['sha256']}" for row in manifest
    )
    return {
        "files": manifest,
        "count": len(manifest),
        "bytes": sum(row["bytes"] for row in manifest),
        "bundle_sha256": (
            hashlib.sha256(joined.encode("utf-8")).hexdigest() if manifest else ""
        ),
        "issues": issues,
    }


def analyze_collection(
    domain: str,
    *,
    username: str = "",
    dc_ip: str = "",
    methods: Any = None,
    collector: str = "bloodhound-python",
    output_dir: str = "",
    zip_output: bool = True,
    nameserver: str = "",
    files: Any = None,
) -> dict[str, Any]:
    """Package a collector plan and its output manifest; nothing is executed."""
    plan = plan_collection(
        domain,
        username=username,
        dc_ip=dc_ip,
        methods=methods,
        collector=collector,
        output_dir=output_dir,
        zip_output=zip_output,
        nameserver=nameserver,
    )
    package = package_collection(files)
    issues = list(package["issues"])
    return {
        "collector": plan,
        "manifest": {
            "files": package["files"],
            "count": package["count"],
            "bytes": package["bytes"],
            "bundle_sha256": package["bundle_sha256"],
        },
        "issues": issues,
        "summary": {
            "collector": plan["collector"],
            "methods": len(plan["methods"]),
            "argv": len(plan["argv"]),
            "files": package["count"],
            "bytes": package["bytes"],
            "issues": len(issues),
            "executed": False,
            "sent": False,
        },
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


# ---- shortest-path overlay -----------------------------------------------


def normalize_nodes(nodes: Any = None) -> list[dict[str, Any]]:
    """Normalize BloodHound-style nodes; malformed rows are skipped."""
    if nodes in (None, ""):
        return []
    if not isinstance(nodes, (list, tuple)):
        raise ValueError("nodes must be a list")
    if len(nodes) > MAX_NODES:
        raise ValueError(f"at most {MAX_NODES} nodes are accepted")
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in nodes:
        if not isinstance(raw, dict):
            continue
        node_id = _text(_first(raw, "id", "name", "objectid"), 256)
        if not node_id or node_id in seen:
            continue
        seen.add(node_id)
        node_type = _text(_first(raw, "kind", "type"), 40).lower() or "unknown"
        label = _text(_first(raw, "label", "name"), 200) or node_id
        out.append(
            {
                "id": node_id,
                "label": label,
                "type": node_type,
                "highvalue": _bool(
                    _first(raw, "highvalue", "high_value", "high-value")
                ),
            }
        )
    return sorted(out, key=lambda row: row["id"])


def normalize_edges(edges: Any = None) -> list[dict[str, Any]]:
    """Normalize directed BloodHound-style edges; malformed rows are skipped."""
    if edges in (None, ""):
        return []
    if not isinstance(edges, (list, tuple)):
        raise ValueError("edges must be a list")
    if len(edges) > MAX_EDGES:
        raise ValueError(f"at most {MAX_EDGES} edges are accepted")
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for raw in edges:
        if not isinstance(raw, dict):
            continue
        source = _text(_first(raw, "source", "from", "start"), 256)
        target = _text(_first(raw, "target", "to", "end"), 256)
        if not source or not target:
            continue
        edge_type = _text(_first(raw, "kind", "type", "relation"), 60).lower()
        edge_type = edge_type or "edge"
        key = (source, target, edge_type)
        if key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "source": source,
                "target": target,
                "type": edge_type,
                "traversable": _bool(_first(raw, "traversable", "allowed"), True),
            }
        )
    return sorted(out, key=lambda row: (row["source"], row["target"], row["type"]))


def _all_nodes(
    nodes: list[dict[str, Any]], edges: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    known = {node["id"]: dict(node) for node in nodes}
    for edge in edges:
        for key in ("source", "target"):
            node_id = edge[key]
            if node_id not in known:
                known[node_id] = {
                    "id": node_id,
                    "label": node_id,
                    "type": "unknown",
                    "highvalue": False,
                }
    return [known[node_id] for node_id in sorted(known)]


def shortest_paths(
    nodes: Any = None,
    edges: Any = None,
    sources: Any = None,
    targets: Any = None,
    *,
    max_hops: Any = 6,
    max_paths: Any = 50,
) -> list[dict[str, Any]]:
    """Deterministic BFS shortest paths over the supplied directed graph.

    Missing targets default to high-value nodes; missing sources default to
    entry-like nodes (user/computer/group with no inbound traversable edge).
    Explicit ids must exist in the graph so a typo fails loudly.
    """
    hops_limit = _int(max_hops, "max_hops", default=6)
    if not 1 <= hops_limit <= MAX_HOPS:
        raise ValueError(f"max_hops must be between 1 and {MAX_HOPS}")
    paths_limit = _int(max_paths, "max_paths", default=50)
    if not 1 <= paths_limit <= MAX_PATHS:
        raise ValueError(f"max_paths must be between 1 and {MAX_PATHS}")

    normalized_nodes = normalize_nodes(nodes)
    normalized_edges = normalize_edges(edges)
    all_nodes = _all_nodes(normalized_nodes, normalized_edges)
    by_id = {node["id"]: node for node in all_nodes}

    source_ids = _id_list(sources, "sources")
    target_ids = _id_list(targets, "targets")
    if not target_ids:
        target_ids = sorted(node["id"] for node in all_nodes if node.get("highvalue"))
    if not source_ids:
        inbound = {edge["target"] for edge in normalized_edges if edge["traversable"]}
        source_ids = sorted(
            node["id"]
            for node in all_nodes
            if node["id"] not in target_ids
            and node["type"] in ("user", "computer", "group")
            and node["id"] not in inbound
        )
        if not source_ids:
            source_ids = sorted(
                node["id"] for node in all_nodes if node["id"] not in target_ids
            )[:20]
    for node_id in source_ids:
        if node_id not in by_id:
            raise ValueError(f"unknown source node: {node_id}")
    for node_id in target_ids:
        if node_id not in by_id:
            raise ValueError(f"unknown target node: {node_id}")

    adjacency: dict[str, list[dict[str, Any]]] = {}
    for edge in normalized_edges:
        if edge["traversable"]:
            adjacency.setdefault(edge["source"], []).append(edge)
    for rows in adjacency.values():
        rows.sort(key=lambda row: (row["target"], row["type"]))

    target_set = set(target_ids)
    paths: list[dict[str, Any]] = []
    for source in source_ids:
        parents: dict[str, tuple[str, dict[str, Any]] | None] = {source: None}
        frontier = [source]
        remaining = set(target_set)
        for _ in range(hops_limit):
            if not frontier or not remaining:
                break
            next_frontier: list[str] = []
            for current in frontier:
                for edge in adjacency.get(current, []):
                    nxt = edge["target"]
                    if nxt in parents:
                        continue
                    parents[nxt] = (current, edge)
                    next_frontier.append(nxt)
            frontier = next_frontier
            found_now = [node_id for node_id in frontier if node_id in remaining]
            for node_id in sorted(found_now):
                remaining.discard(node_id)
                if len(paths) >= paths_limit:
                    return paths
                path_nodes = [node_id]
                path_edges: list[dict[str, Any]] = []
                cursor = node_id
                while cursor != source:
                    parent, edge = parents[cursor]  # type: ignore[misc]
                    path_edges.append(dict(edge))
                    path_nodes.append(parent)
                    cursor = parent
                path_nodes.reverse()
                path_edges.reverse()
                target = by_id.get(node_id, {})
                paths.append(
                    {
                        "source": source,
                        "target": node_id,
                        "found": True,
                        "hops": len(path_edges),
                        "nodes": path_nodes,
                        "edges": path_edges,
                        "highvalue": bool(target.get("highvalue")),
                        "target_type": target.get("type", "unknown"),
                    }
                )
    return paths


def build_overlay(
    nodes: Any = None, edges: Any = None, paths: Any = None
) -> dict[str, Any]:
    """Return the full graph plus the nodes/edges to highlight as paths."""
    normalized_nodes = normalize_nodes(nodes)
    normalized_edges = normalize_edges(edges)
    path_rows = list(paths or [])
    highlight_nodes = sorted(
        {node_id for path in path_rows for node_id in path.get("nodes") or []}
    )
    highlight_edges: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for path in path_rows:
        for edge in path.get("edges") or []:
            key = (edge["source"], edge["target"], edge["type"])
            if key in seen:
                continue
            seen.add(key)
            highlight_edges.append(
                {
                    "source": edge["source"],
                    "target": edge["target"],
                    "type": edge["type"],
                }
            )
    highlight_edges.sort(key=lambda row: (row["source"], row["target"], row["type"]))
    return {
        "nodes": _all_nodes(normalized_nodes, normalized_edges),
        "edges": normalized_edges,
        "highlight": {"nodes": highlight_nodes, "edges": highlight_edges},
    }


def _severity_for(hops: int) -> str:
    if hops <= 2:
        return "CRITICAL"
    if hops <= 4:
        return "HIGH"
    return "MEDIUM"


def analyze(
    nodes: Any = None,
    edges: Any = None,
    sources: Any = None,
    targets: Any = None,
    *,
    max_hops: Any = 6,
    max_paths: Any = 50,
) -> dict[str, Any]:
    """Normalize a supplied BloodHound graph and overlay shortest paths."""
    normalized_nodes = normalize_nodes(nodes)
    normalized_edges = normalize_edges(edges)
    if not normalized_nodes and not normalized_edges:
        raise ValueError("at least one node or edge is required")
    paths = shortest_paths(
        normalized_nodes,
        normalized_edges,
        sources,
        targets,
        max_hops=max_hops,
        max_paths=max_paths,
    )
    by_id = {
        node["id"]: node for node in _all_nodes(normalized_nodes, normalized_edges)
    }
    findings: list[dict[str, Any]] = []
    for path in paths:
        target = by_id.get(path["target"], {})
        if not target.get("highvalue"):
            continue
        edge_types = ",".join(edge["type"] for edge in path["edges"][:8])
        findings.append(
            {
                "kind": "privilege_path",
                "source": path["source"],
                "target": path["target"],
                "hops": path["hops"],
                "severity": _severity_for(path["hops"]),
                "name": f"BloodHound path: {path['source']} -> {path['target']}",
                "reference": "bloodhound-shortest-path",
                "detail": f"{path['hops']} hop(s) via {edge_types}"[:400],
            }
        )
    counts = dict.fromkeys(VALID_SEVERITIES, 0)
    for finding in findings:
        counts[finding["severity"]] += 1
    summary = {
        "nodes": len(by_id),
        "edges": len(normalized_edges),
        "paths": len(paths),
        "highvalue_paths": len(findings),
        "findings": len(findings),
        "by_severity": counts,
        "issues": 0,
        "executed": False,
        "sent": False,
    }
    return {
        "graph": build_overlay(normalized_nodes, normalized_edges, paths),
        "paths": paths,
        "findings": findings,
        "issues": [],
        "summary": summary,
        "limitations": LIMITATIONS,
        "sandbox": False,
    }


def to_ledger(host: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    """Ledger high-value shortest paths on the labeled host (scope-checked)."""
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for finding in result.get("findings") or []:
        name = _text(finding.get("name"), 200) or "bloodhound path"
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
                "module": "bloodhound-overlay",
                "reference": _text(finding.get("reference"), 200),
                "detail": _text(finding.get("detail"), 400),
            }
        )
    return rows


def sandbox_collection_result() -> dict[str, Any]:
    """Deterministic canned collector plan for sandbox mode and CI."""
    result = analyze_collection(
        "LAB.LOCAL",
        username="alice",
        dc_ip="10.10.10.10",
        methods=["all", "session"],
        collector="bloodhound-python",
        output_dir="collections",
        files=[
            {
                "name": "users.json",
                "bytes": 2048,
                "sha256": "a" * 64,
            },
            {"name": "computers.json", "bytes": 4096},
        ],
    )
    result["sandbox"] = True
    return result


def sandbox_overlay_result() -> dict[str, Any]:
    """Deterministic canned shortest-path overlay for sandbox mode and CI."""
    result = analyze(
        nodes=[
            {"id": "LAB\\alice", "kind": "user"},
            {"id": "WEB01.LAB.LOCAL", "kind": "computer"},
            {"id": "DOMAIN ADMINS@LAB.LOCAL", "kind": "group", "highvalue": True},
            {"id": "DC01.LAB.LOCAL", "kind": "computer", "highvalue": True},
        ],
        edges=[
            {"source": "LAB\\alice", "target": "WEB01.LAB.LOCAL", "type": "adminsto"},
            {
                "source": "WEB01.LAB.LOCAL",
                "target": "DOMAIN ADMINS@LAB.LOCAL",
                "type": "memberof",
            },
            {
                "source": "DOMAIN ADMINS@LAB.LOCAL",
                "target": "DC01.LAB.LOCAL",
                "type": "adminsto",
            },
        ],
        sources=["LAB\\alice"],
        targets=["DOMAIN ADMINS@LAB.LOCAL", "DC01.LAB.LOCAL"],
    )
    result["sandbox"] = True
    return result
