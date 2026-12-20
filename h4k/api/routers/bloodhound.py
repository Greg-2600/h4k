# BloodHound CE endpoints (#92): login, collect, upload, analyze, Cypher.
#
# The client is stateful only in its bearer token. For a single-operator console
# a process-wide client is the right shape; credentials come from env or the
# explicit body and are never written to disk.
import logging
import threading
from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, HTTPException
from schemas import (
    BloodHoundCollectorRequest,
    BloodHoundCollectorResult,
    BloodHoundIngestRequest,
    BloodHoundIngestResult,
    BloodHoundOverlayRequest,
    BloodHoundOverlayResult,
)
from services.bloodhound_ce import QUERIES, BloodHoundClient, BloodHoundError

logger = logging.getLogger("h4k.routers.bloodhound")

router = APIRouter(prefix="/api/bloodhound")

_client: BloodHoundClient | None = None
_lock = threading.Lock()


def get_client(body: dict[str, Any] | None = None) -> BloodHoundClient:
    global _client
    body = body or {}
    with _lock:
        if _client is None or body.get("base_url") or body.get("username"):
            _client = BloodHoundClient(
                base_url=str(body.get("base_url") or ""),
                username=str(body.get("username") or ""),
                password=str(body.get("password") or ""),
                token=str(body.get("token") or ""),
            )
        return _client


def reset_client() -> None:
    global _client
    with _lock:
        _client = None


def _call(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    try:
        return fn(*args, **kwargs)
    except BloodHoundError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _demand_engagement() -> None:
    """Collection uses domain credentials, so require an authorized engagement."""
    try:
        from routers.scan import _active_scope

        engagement_id, _store = _active_scope()
    except Exception:  # pragma: no cover - flat tests
        return
    if engagement_id is None:
        raise HTTPException(
            status_code=403,
            detail="BloodHound collection requires an active engagement scope",
        )


@router.get("/queries")
def bloodhound_queries() -> dict[str, Any]:
    return {"queries": {name: {"cypher": query} for name, query in QUERIES.items()}}


@router.get("/status")
def bloodhound_status() -> dict[str, Any]:
    return get_client().status()


@router.post("/login")
def bloodhound_login(body: dict[str, Any]) -> dict[str, Any]:
    client = get_client(body)
    return _call(client.login)


@router.post("/collect")
def bloodhound_collect(body: dict[str, Any]) -> dict[str, Any]:
    client = get_client(body)
    domain = str(body.get("domain") or "")
    username = str(body.get("username") or client.username)
    password = str(body.get("password") or client.password)
    if not domain or not username or not password:
        raise HTTPException(
            status_code=400, detail="domain, username and password are required"
        )
    _demand_engagement()
    return _call(
        client.collect,
        domain,
        username,
        password,
        dc_ip=str(body.get("dc_ip") or ""),
        method=str(body.get("method") or "All"),
    )


@router.post("/upload")
def bloodhound_upload(body: dict[str, Any]) -> dict[str, Any]:
    client = get_client(body)
    path = str(body.get("path") or "")
    if not path:
        raise HTTPException(
            status_code=400, detail="path to a collected zip is required"
        )
    return _call(client.upload_zip, path)


@router.post("/analyze")
def bloodhound_analyze(body: dict[str, Any]) -> dict[str, Any]:
    client = get_client(body)
    if body.get("wait"):
        return _call(
            client.wait_for_analysis,
            timeout=float(body.get("timeout") or 180),
            interval=float(body.get("interval") or 3),
        )
    return _call(client.start_analysis)


@router.get("/analysis")
def bloodhound_analysis_status() -> dict[str, Any]:
    return _call(get_client().analysis_status)


@router.post("/query")
def bloodhound_query(body: dict[str, Any]) -> dict[str, Any]:
    client = get_client(body)
    name = str(body.get("name") or "")
    if name:
        return _call(client.named_query, name)
    query = str(body.get("query") or "")
    if not query:
        raise HTTPException(status_code=400, detail="query or name is required")
    return _call(
        client.cypher, query, include_properties=bool(body.get("include_properties"))
    )


@router.post("/shortest-path")
def bloodhound_shortest_path(body: dict[str, Any]) -> dict[str, Any]:
    client = get_client(body)
    source = str(body.get("from") or body.get("source") or "")
    target = str(body.get("to") or body.get("target") or "")
    if not source or not target:
        raise HTTPException(status_code=400, detail="from and to are required")
    return _call(client.shortest_path, source, target)


@router.post("/collector-plan", response_model=BloodHoundCollectorResult)
def bloodhound_collector_plan(
    req: BloodHoundCollectorRequest,
) -> BloodHoundCollectorResult:
    """Package a collector run offline (#92): argv + output manifest only.

    No collector process runs, no file is read and no password is accepted.
    Sandbox returns a canned plan.
    """
    from services import sandbox as sandbox_mode
    from services.bloodhound_overlay import (
        analyze_collection,
        sandbox_collection_result,
    )

    if not (req.domain or "").strip():
        raise HTTPException(status_code=400, detail="domain is required")
    if sandbox_mode.enabled():
        result = sandbox_collection_result()
    else:
        try:
            result = analyze_collection(
                req.domain,
                username=req.username,
                dc_ip=req.dc_ip,
                methods=req.methods,
                collector=req.collector,
                output_dir=req.output_dir,
                zip_output=req.zip_output,
                nameserver=req.nameserver,
                files=req.files,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    return BloodHoundCollectorResult(**result)


@router.post("/overlay", response_model=BloodHoundOverlayResult)
def bloodhound_overlay(req: BloodHoundOverlayRequest) -> BloodHoundOverlayResult:
    """Overlay deterministic shortest paths on a supplied BloodHound graph (#92).

    Paths reaching a high-value node are ledgered on `host` only when the
    engagement scope allows it; out-of-scope hosts are skipped and reported.
    Sandbox returns a canned overlay.
    """
    from services import sandbox as sandbox_mode
    from services.bloodhound_overlay import (
        analyze,
        sandbox_overlay_result,
        to_ledger as to_vuln_ledger,
    )

    if not req.nodes and not req.edges:
        raise HTTPException(
            status_code=400, detail="at least one node or edge is required"
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_overlay_result()
    else:
        try:
            result = analyze(
                nodes=req.nodes,
                edges=req.edges,
                sources=req.sources,
                targets=req.targets,
                max_hops=req.max_hops,
                max_paths=req.max_paths,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    ingested = 0
    skipped: list[str] = []
    if req.engagement_id:
        from routers.engagement import get_store
        from services.engagement import ScopeError

        store = get_store()
        if not store.get_engagement(req.engagement_id):
            raise HTTPException(status_code=404, detail="engagement not found")
        for entry in to_vuln_ledger(host, result):
            try:
                ingested += store.record_vuln(req.engagement_id, entry["host"], entry)
            except ScopeError:
                if entry["host"] not in skipped:
                    skipped.append(entry["host"])
    return BloodHoundOverlayResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/ingest", response_model=BloodHoundIngestResult)
def bloodhound_ingest(req: BloodHoundIngestRequest) -> BloodHoundIngestResult:
    """Ingest supplied SharpHound JSON offline (#38) and overlay paths.

    The collector output is pasted as already-decoded JSON; nothing is read
    from disk and no collector/BloodHound CE call is made. High-value paths
    are ledgered on `host` only when the engagement scope allows it; sandbox
    returns a canned ingest.
    """
    from services import sandbox as sandbox_mode
    from services.bloodhound_ingest import (
        analyze_documents,
        sandbox_ingest_result,
        to_ledger as to_vuln_ledger,
    )

    if not req.documents:
        raise HTTPException(status_code=400, detail="documents are required")
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_ingest_result()
    else:
        try:
            result = analyze_documents(
                req.documents,
                sources=req.sources,
                targets=req.targets,
                max_hops=req.max_hops,
                max_paths=req.max_paths,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    ingested = 0
    skipped: list[str] = []
    if req.engagement_id:
        from routers.engagement import get_store
        from services.engagement import ScopeError

        store = get_store()
        if not store.get_engagement(req.engagement_id):
            raise HTTPException(status_code=404, detail="engagement not found")
        for entry in to_vuln_ledger(host, result):
            try:
                ingested += store.record_vuln(req.engagement_id, entry["host"], entry)
            except ScopeError:
                if entry["host"] not in skipped:
                    skipped.append(entry["host"])
    return BloodHoundIngestResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/collect-upload-analyze")
def bloodhound_full_loop(body: dict[str, Any]) -> dict[str, Any]:
    client = get_client(body)
    domain = str(body.get("domain") or "")
    username = str(body.get("username") or client.username)
    password = str(body.get("password") or client.password)
    if not domain or not username or not password:
        raise HTTPException(
            status_code=400, detail="domain, username and password are required"
        )
    _demand_engagement()
    return _call(
        client.collect_upload_analyze,
        domain,
        username,
        password,
        dc_ip=str(body.get("dc_ip") or ""),
        method=str(body.get("method") or "All"),
    )
