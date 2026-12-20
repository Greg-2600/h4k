# Engagement endpoints: persistent per-engagement memory (hosts, services,
# credentials, vulns) and opt-in credential propagation.
#
# The scan router is deliberately stateless; this router is where a multi-hour
# engagement accumulates. Scope is enforced in the store, so these routes can
# only ever read or write hosts the engagement is authorized for.
import logging
from typing import Any

from fastapi import APIRouter, File, HTTPException, UploadFile
from schemas import (
    EngagementQueryRequest,
    EngagementQueryResult,
    EngagementRequest,
    EngagementSnapshotDiffRequest,
    NmapImportRequest,
    PropagateRequest,
    SimilarBugRequest,
    SimilarBugResult,
)
from services.engagement import (
    COVERAGE_OUTCOMES,
    CRITICALITIES,
    OBJECTIVE_KINDS,
    EngagementStore,
    ScopeError,
    parse_scope,
)
from services.nmap_import import MAX_XML_BYTES, NmapImportError, import_nmap_xml
from services.propagate import MAX_ATTEMPTS, PropagationService

logger = logging.getLogger("h4k.routers.engagement")

router = APIRouter(prefix="/api/engagement")

_store: EngagementStore | None = None


def get_store() -> EngagementStore:
    global _store
    if _store is None:
        _store = EngagementStore()
    return _store


def _msf() -> Any:
    from app_state import msf_client

    return msf_client


@router.post("")
def create_engagement(req: EngagementRequest) -> dict[str, Any]:
    store = get_store()
    try:
        return store.create_engagement(req.name, req.scope, req.notes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("")
def list_engagements() -> dict[str, Any]:
    store = get_store()
    return {
        "engagements": [
            {**e, "summary": store.summary(e["id"])} for e in store.list_engagements()
        ]
    }


@router.post("/parse-scope")
def parse_scope_endpoint(body: dict[str, Any]) -> dict[str, Any]:
    """Turn a human-typed scope string into a validated CIDR list, so the UI
    can reject a bad scope before an engagement is created.

    Bare IPv4 addresses become ``/32`` and bare IPv6 addresses become
    ``/128``. An invalid token is rejected with HTTP 400. Nothing is stored.
    """
    text = str((body or {}).get("text") or "")
    try:
        return {"scope": parse_scope(text)}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/snapshot-diff")
def snapshot_diff(req: EngagementSnapshotDiffRequest) -> dict[str, Any]:
    """Offline diff of two exported engagement snapshots (nothing is stored).

    Reports the same added/cleared/changed host, service, finding, verified
    credential and objective sections as the live compare endpoint, plus
    attack-path count/score deltas when supplied. No engagement store, clock,
    network or password is involved.
    """
    from services.engagement_snapshot_diff import diff_offline_snapshots

    try:
        return diff_offline_snapshots(
            req.before, req.after, req.before_paths, req.after_paths
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/snapshot-diff/digest")
def snapshot_diff_digest(req: EngagementSnapshotDiffRequest) -> dict[str, Any]:
    """Render the offline snapshot diff as a bounded Markdown handoff.

    Same inputs as ``POST /api/engagement/snapshot-diff``, but returns a
    compact Markdown digest (from/to labels, summary counts, bounded
    added/removed/changed host/service/finding/credential/objective tables and
    attack-path count/score deltas) plus the report counts. Nothing is stored,
    and no engagement store, clock, network, model or password is involved.
    """
    from services.engagement_snapshot_diff import (
        DIGEST_FILENAME,
        diff_offline_snapshots,
        render_digest,
    )

    try:
        report = diff_offline_snapshots(
            req.before, req.after, req.before_paths, req.after_paths
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "markdown": render_digest(report),
        "filename": DIGEST_FILENAME,
        "changed": report["changed"],
        "from": report["from"],
        "to": report["to"],
        "summary": report["summary"],
        "paths": report["paths"],
    }


@router.get("/{engagement_id}")
def get_engagement(engagement_id: str) -> dict[str, Any]:
    store = get_store()
    eng = store.get_engagement(engagement_id)
    if not eng:
        raise HTTPException(status_code=404, detail="engagement not found")
    return {**eng, "summary": store.summary(engagement_id)}


@router.delete("/{engagement_id}")
def delete_engagement(engagement_id: str) -> dict[str, Any]:
    if not get_store().delete_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    return {"deleted": engagement_id}


@router.post("/{engagement_id}/ingest")
def ingest_scan(engagement_id: str, body: dict[str, Any]) -> dict[str, Any]:
    """Absorb a scan report. Accepts a raw report dict, or `{"job_id": ...}` to
    pull a finished scan job's report."""
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    report = body or {}
    if "job_id" in report and "hosts" not in report:
        from routers.scan import JOBS

        job = JOBS.get(str(report["job_id"]))
        if not job:
            raise HTTPException(status_code=404, detail="job not found")
        found = job.get("report")
        if found is None:
            raise HTTPException(status_code=404, detail="report not ready")
        # A finished job stores a pydantic Report, not a dict -- the old
        # isinstance(dict) check rejected every real job. Normalise first.
        if hasattr(found, "model_dump"):
            found = found.model_dump()
        report = found
    if not isinstance(report, dict) or "hosts" not in report:
        raise HTTPException(status_code=400, detail="report with 'hosts' required")
    try:
        return store.ingest_scan(engagement_id, report)
    except ScopeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _nmap_import(engagement_id: str, xml_text: str) -> dict[str, Any]:
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    try:
        return import_nmap_xml(store, engagement_id, xml_text)
    except NmapImportError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/{engagement_id}/nmap/import")
def import_nmap(engagement_id: str, req: NmapImportRequest) -> dict[str, Any]:
    """Fold a pasted ``nmap -oX`` export into the engagement asset graph.

    Offline: the XML is parsed locally and upserted through the store, so
    out-of-scope hosts are skipped and reported just like a live scan ingest.
    """
    return _nmap_import(engagement_id, req.xml)


@router.post("/{engagement_id}/nmap/import/upload")
async def import_nmap_upload(
    engagement_id: str,
    file: UploadFile = File(...),  # noqa: B008 - FastAPI idiom for a required upload
) -> dict[str, Any]:
    """Same as ``/nmap/import`` for an uploaded ``nmap -oX`` file."""
    data = await file.read(MAX_XML_BYTES + 1)
    if len(data) > MAX_XML_BYTES:
        raise HTTPException(status_code=400, detail="nmap XML is too large")
    try:
        xml_text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=400, detail="nmap XML must be UTF-8 text"
        ) from exc
    return _nmap_import(engagement_id, xml_text)


@router.post("/{engagement_id}/watch/baseline")
def watch_baseline(engagement_id: str, body: dict[str, Any]) -> dict[str, Any]:
    """Snapshot the in-scope estate now and diff it against the previous one.

    Accepts a raw report dict, or `{"job_id": ...}` to snapshot a finished
    scan job's report. Out-of-scope hosts are dropped before snapshotting.
    """
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    report = body or {}
    if "job_id" in report and "hosts" not in report:
        from routers.scan import JOBS

        job = JOBS.get(str(report["job_id"]))
        if not job:
            raise HTTPException(status_code=404, detail="job not found")
        found = job.get("report")
        if found is None:
            raise HTTPException(status_code=404, detail="report not ready")
        if hasattr(found, "model_dump"):
            found = found.model_dump()
        report = found
    if not isinstance(report, dict) or "hosts" not in report:
        raise HTTPException(status_code=400, detail="report with 'hosts' required")
    return store.record_watch_snapshot(engagement_id, report, source="manual")


@router.get("/{engagement_id}/watch/changes")
def watch_changes(engagement_id: str, limit: int = 20) -> dict[str, Any]:
    if not get_store().get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    return {"changes": get_store().watch_changes(engagement_id, limit=limit)}


@router.get("/{engagement_id}/watch/status")
def watch_status(engagement_id: str) -> dict[str, Any]:
    if not get_store().get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    return get_store().watch_status(engagement_id)


@router.get("/{engagement_id}/watch/config")
def watch_config(engagement_id: str) -> dict[str, Any]:
    store = get_store()
    try:
        return store.get_watch_config(engagement_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="engagement not found") from None


@router.post("/{engagement_id}/watch/config")
def watch_config_set(engagement_id: str, body: dict[str, Any]) -> dict[str, Any]:
    store = get_store()
    try:
        return store.set_watch_config(
            engagement_id,
            mode=(body or {}).get("mode"),
            retain=(body or {}).get("retain"),
            interval=(body or {}).get("interval"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/{engagement_id}/rescan")
def scheduled_rescan_now(engagement_id: str) -> dict[str, Any]:
    """Run a recon-only scheduled-style pass for one engagement now.

    Same pass the cadence scheduler runs (recon only, no credentials, no
    exploitation); records the snapshot and stamps the cadence clock.
    """
    import time

    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    now = time.time()
    from services.auto_scan import _run_one_pass

    totals = {"hosts": 0, "services": 0, "vulns": 0}
    eng = store.get_engagement(engagement_id)
    for cidr in (eng or {}).get("scope") or []:
        if not cidr or ":" in cidr:
            continue
        summary = _run_one_pass(cidr, engagement_id)
        for key in totals:
            totals[key] += int(summary.get(key, 0))
    store.record_scheduled_pass(engagement_id, now)
    return {"engagement_id": engagement_id, **totals}


@router.get("/{engagement_id}/watch/digest")
def watch_digest(
    engagement_id: str, limit: int = 10, fmt: str = "md"
) -> dict[str, Any]:
    """Lab Watch changes as a markdown alert digest (`fmt=json` for data)."""
    from services.rescan import digest_markdown

    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    if fmt.lower() in ("json",):
        return {
            "changes": store.watch_changes(engagement_id, limit=limit),
            "summary": store.watch_status(engagement_id),
        }
    return {
        "fmt": "md",
        "content": digest_markdown(store, engagement_id, limit=limit),
        "summary": store.watch_status(engagement_id),
    }


@router.get("/{engagement_id}/watch/trends")
def watch_trends(engagement_id: str, limit: int = 100) -> dict[str, Any]:
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    return store.watch_trends(engagement_id, limit=limit)


@router.post("/{engagement_id}/watch/verify")
def watch_verify(
    engagement_id: str, body: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Verify-fix: snapshot the freshest finished scan data and diff it.

    Run a scan first (scan button, autopilot, or auto-scan), then verify:
    the newest finished scan job covering `host` (or any finished job) is
    snapshotted with source "verify" and diffed against the previous pass.
    A cleared finding after your patch shows up as cleared_vulns.
    """
    from routers.scan import JOBS

    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    host = ((body or {}).get("host") or "").strip() or None
    best_key: str | None = None
    best_found: dict[str, Any] | None = None
    best_created = ""
    for key, job in JOBS.items():
        if not isinstance(job, dict) or job.get("status") not in ("done", "completed"):
            continue
        found = job.get("report")
        if found is None:
            continue
        if hasattr(found, "model_dump"):
            found = found.model_dump()
        if not isinstance(found, dict) or "hosts" not in found:
            continue
        if host and not any(h.get("address") == host for h in found.get("hosts") or []):
            continue
        created = str(job.get("created_at", ""))
        if best_found is None or created > best_created:
            best_key, best_found, best_created = key, found, created
    if best_found is None:
        raise HTTPException(
            status_code=400,
            detail="no finished scan to verify against — run a scan first",
        )
    job_id, report = best_key, best_found
    res = store.record_watch_snapshot(engagement_id, report, source="verify")
    res["job_id"] = job_id
    return res


@router.get("/{engagement_id}/assets")
def list_assets(engagement_id: str) -> dict[str, Any]:
    return {"assets": get_store().assets(engagement_id)}


@router.get("/{engagement_id}/assets/export")
def export_asset_inventory_csv(engagement_id: str) -> dict[str, Any]:
    """One read-only spreadsheet handoff of the engagement asset graph.

    One row per host with its recorded OS/vendor/technology, open services and
    ports, coarse service classes, whether a verified login exists and how many
    SMB shares were enumerated. Credential material never enters a row — only
    the verified-access flag. No live calls, no clock.
    """
    from services.asset_inventory import (
        asset_inventory_filename,
        render_asset_inventory_csv,
    )

    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    result = render_asset_inventory_csv(
        store.assets(engagement_id),
        services=store.services(engagement_id),
        credentials=store.credentials(engagement_id),
        shares=store.shares(engagement_id),
    )
    result["filename"] = asset_inventory_filename(engagement_id)
    return result


@router.get("/{engagement_id}/credentials")
def list_credentials(engagement_id: str) -> dict[str, Any]:
    """Credentials with every host each one was verified against — the
    lateral-movement picture."""
    return {
        "credentials": get_store().credentials(engagement_id),
        "access": get_store().access(engagement_id),
    }


@router.get("/{engagement_id}/vault")
def loot_vault(engagement_id: str, reveal: bool = False) -> dict[str, Any]:
    """Masked loot vault: verified creds, flags, shares. reveal=true unmasks."""
    from services.loot_vault import vault_summary

    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    try:
        return vault_summary(store, engagement_id, reveal=reveal)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/{engagement_id}/vault/export")
def loot_vault_export(
    engagement_id: str, fmt: str = "md", reveal: bool = False
) -> dict[str, Any]:
    """Masked vault export for handoff/reporting (json or markdown)."""
    from services.loot_vault import vault_markdown, vault_summary

    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    try:
        if fmt.lower() in ("json",):
            return vault_summary(store, engagement_id, reveal=reveal)
        return {
            "fmt": "md",
            "content": vault_markdown(store, engagement_id, reveal=reveal),
        }
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/{engagement_id}/shares")
def list_shares(engagement_id: str) -> dict[str, Any]:
    """Enumerated SMB shares recorded for this engagement."""
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    return {"shares": store.shares(engagement_id)}


@router.get("/{engagement_id}/shares/digest")
def shares_ledger_digest(engagement_id: str) -> dict[str, Any]:
    """Read-only Markdown handoff of the stored SMB share ledger.

    Renders the share inventory recorded for the engagement as a bounded
    Markdown digest (host, share, type, stored access flags, comment and
    first-seen) with no credential material, no store writes, no live calls
    and no clock read. An unknown engagement is 404.
    """
    from services.smb_shares import (
        build_shares_digest,
        render_digest,
        shares_digest_filename,
    )

    store = get_store()
    engagement = store.get_engagement(engagement_id)
    if not engagement:
        raise HTTPException(status_code=404, detail="engagement not found")
    report = build_shares_digest(
        store.shares(engagement_id),
        engagement_id=engagement_id,
        name=str(engagement.get("name") or ""),
    )
    return {
        "fmt": "md",
        "engagement_id": engagement_id,
        "markdown": render_digest(report),
        "filename": shares_digest_filename(engagement_id),
        "count": report["count"],
        "host_count": report["host_count"],
        "access": report["access"],
        "returned": report["returned"],
        "truncated": report["truncated"],
        "read_only": True,
    }


@router.get("/{engagement_id}/timeline")
def engagement_timeline(
    engagement_id: str, limit: int = 500, fmt: str = "json"
) -> dict[str, Any]:
    """Chronology of what the engagement store already knows (#31).

    Read-only: hosts/services, credential and access records, attempts,
    findings, shares, coverage and crown jewels are sorted by their stored
    timestamps, bucketed into phases and rendered as JSON or markdown.
    Credential passwords are never included. `fmt=md` returns the handoff
    document; an unknown engagement is 404.
    """
    from services.engagement_timeline import (
        build_timeline,
        events_from_store,
        render_markdown,
    )

    store = get_store()
    engagement = store.get_engagement(engagement_id)
    if not engagement:
        raise HTTPException(status_code=404, detail="engagement not found")
    try:
        timeline = build_timeline(
            events_from_store(store, engagement_id),
            engagement_id=engagement_id,
            name=str(engagement.get("name") or ""),
            limit=limit,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if fmt.lower() in ("md", "markdown"):
        return {
            "fmt": "md",
            "engagement_id": engagement_id,
            "content": render_markdown(timeline),
            "event_count": timeline["event_count"],
            "returned": timeline["returned"],
            "truncated": timeline["truncated"],
        }
    return timeline


@router.get("/{engagement_id}/hygiene")
def credential_hygiene(engagement_id: str) -> dict[str, Any]:
    """Reuse/weak/default summary of verified credentials (read-only)."""
    from services.hygiene import hygiene_report

    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    return hygiene_report(store, engagement_id)


@router.post("/{engagement_id}/vulns/suppress")
def suppress_vuln(engagement_id: str, body: dict[str, Any]) -> dict[str, Any]:
    """Suppress a finding until expiry, with a reason on record."""
    from services.engagement import ScopeError

    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    try:
        return store.suppress_vuln(
            engagement_id,
            str((body or {}).get("host") or "").strip(),
            str((body or {}).get("name") or "").strip(),
            str((body or {}).get("reason") or ""),
            days=(body or {}).get("days", 30),
            actor=str((body or {}).get("actor") or "operator"),
        )
    except (ValueError, ScopeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/{engagement_id}/vulns/suppress")
def unsuppress_vuln(engagement_id: str, body: dict[str, Any]) -> dict[str, Any]:
    """Lift a suppression early."""
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    ok = store.unsuppress_vuln(
        engagement_id,
        str((body or {}).get("host") or "").strip(),
        str((body or {}).get("name") or "").strip(),
    )
    if not ok:
        raise HTTPException(status_code=404, detail="no such suppression")
    return {"unsuppressed": True}


@router.get("/{engagement_id}/vulns/suppressions")
def list_suppressions(engagement_id: str) -> dict[str, Any]:
    """Active + expired suppressions with reasons (audit trail)."""
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    return {"suppressions": store.list_suppressions(engagement_id)}


@router.post("/{engagement_id}/vulns/override")
def override_vuln(engagement_id: str, body: dict[str, Any]) -> dict[str, Any]:
    """Re-score a finding with a CVSS vector + rationale (audit-trailed).

    v3.1 is scored exactly; v4.0 needs an asserted score. Never edits the vuln.
    """
    from services.cvss import score_vector, severity_for

    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    payload = body or {}
    host = str(payload.get("host") or "").strip()
    name = str(payload.get("name") or "").strip()
    vector = str(payload.get("vector") or "").strip()
    rationale = str(payload.get("rationale") or "").strip()
    if not host or not name or not vector or not rationale:
        raise HTTPException(
            status_code=400, detail="host, name, vector and rationale required"
        )
    try:
        scored = score_vector(vector, payload.get("asserted_score"))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        return store.record_override(
            engagement_id,
            host,
            name,
            new_severity=severity_for(float(scored["score"])),
            vector=vector,
            score=float(scored["score"]),
            rationale=rationale,
            actor=str(payload.get("actor") or "operator"),
        )
    except (ValueError, ScopeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/{engagement_id}/vulns/overrides")
def list_overrides(engagement_id: str) -> dict[str, Any]:
    """Every CVSS re-score for the engagement, newest first (audit trail)."""
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    return {"overrides": store.list_overrides(engagement_id)}


@router.get("/{engagement_id}/vulns/effective")
def effective_vulns(
    engagement_id: str, hide_suppressed: bool = False
) -> dict[str, Any]:
    """Findings with live suppressions + newest CVSS re-score applied."""
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    vulns = store.effective_vulns(engagement_id)
    if hide_suppressed:
        vulns = [v for v in vulns if not v.get("suppressed")]
    return {"vulns": vulns, "count": len(vulns)}


@router.get("/{engagement_id}/vulns/export")
def export_findings(
    engagement_id: str,
    include_suppressed: bool = True,
    fmt: str = "csv",
) -> dict[str, Any]:
    """One read-only handoff of the effective findings (CSV or JSON).

    Each row is one finding with its effective severity, CWE, CVSS score and
    vector, and explicit suppression/re-score state. Suppressed rows are kept
    by default so the export shows what was hidden and why; pass
    ``include_suppressed=false`` for an active-only export. ``fmt=json``
    returns a schema-versioned, password-free JSON document (the default
    ``fmt=csv`` is the spreadsheet handoff). No passwords, unrelated
    engagement data or live calls are involved.
    """
    from services.findings_csv import csv_filename, render_findings_csv

    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    eff = store.effective_vulns(engagement_id)
    suppressions = store.list_suppressions(engagement_id)
    kind = (fmt or "csv").strip().lower()
    if kind == "json":
        from services.findings_json import json_filename, render_findings_json

        result = render_findings_json(
            eff,
            suppressions=suppressions,
            include_suppressed=include_suppressed,
        )
        result["filename"] = json_filename(engagement_id)
        return result
    if kind not in ("csv", "text/csv"):
        raise HTTPException(status_code=400, detail="fmt must be csv or json")
    result = render_findings_csv(
        eff,
        suppressions=suppressions,
        include_suppressed=include_suppressed,
    )
    result["filename"] = csv_filename(engagement_id)
    return result


@router.get("/{engagement_id}/graph")
def engagement_graph(engagement_id: str) -> dict[str, Any]:
    return get_store().graph(engagement_id)


@router.get("/{engagement_id}/objectives")
def list_objectives(engagement_id: str) -> dict[str, Any]:
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    return {
        "objectives": store.objectives(engagement_id),
        "kinds": list(OBJECTIVE_KINDS),
        "criticalities": list(CRITICALITIES),
    }


@router.post("/{engagement_id}/objectives")
def add_objective(
    engagement_id: str, body: dict[str, Any] | None = None
) -> dict[str, Any]:
    data = body or {}
    try:
        return get_store().add_objective(
            engagement_id,
            str(data.get("host") or ""),
            label=str(data.get("label") or ""),
            kind=str(data.get("kind") or "host"),
            criticality=str(data.get("criticality") or "high"),
        )
    except ScopeError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/{engagement_id}/objectives")
def delete_objective(
    engagement_id: str, host: str = "", label: str = ""
) -> dict[str, Any]:
    if not get_store().delete_objective(engagement_id, host, label):
        raise HTTPException(status_code=404, detail="objective not found")
    return {"status": "deleted", "host": host, "label": label}


@router.get("/{engagement_id}/coverage")
def list_coverage(engagement_id: str, host: str = "") -> dict[str, Any]:
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    return {
        "coverage": store.coverage(engagement_id, host),
        "outcomes": list(COVERAGE_OUTCOMES),
    }


@router.post("/{engagement_id}/coverage")
def record_coverage(
    engagement_id: str, body: dict[str, Any] | None = None
) -> dict[str, Any]:
    data = body or {}
    try:
        return get_store().record_coverage(
            engagement_id,
            str(data.get("host") or ""),
            str(data.get("risk_area") or ""),
            str(data.get("outcome") or ""),
            port=int(data.get("port") or 0),
            reason=str(data.get("reason") or ""),
            evidence_id=str(data.get("evidence_id") or ""),
            worker=str(data.get("worker") or ""),
        )
    except ScopeError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/{engagement_id}/paths")
def objective_paths(engagement_id: str, from_host: str = "") -> dict[str, Any]:
    from services.attack_plan import AttackPathService

    starts = [h for h in from_host.split(",") if h.strip()] or None
    try:
        return AttackPathService(get_store()).evaluate(engagement_id, starts)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/{engagement_id}/paths/report")
def attack_paths_report(engagement_id: str, fmt: str = "md") -> dict[str, Any]:
    from services.attack_plan import AttackPathService

    try:
        service = AttackPathService(get_store())
        if fmt.lower() == "json":
            return {"fmt": "json", "report": service.evaluate(engagement_id)}
        return {
            "fmt": "md",
            "content": "# Attack paths & coverage\n\n"
            + service.report_section(engagement_id),
        }
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/{engagement_id}/graph/canvas")
def engagement_graph_canvas(engagement_id: str) -> dict[str, Any]:
    """Canvas-ready layout of the asset graph (feature 1: interactive canvas).

    Same topology as ``graph`` plus deterministic x/y per node so the UI
    can render pan/zoom SVG without a physics engine. Read-only.
    """
    from services.graph_canvas import layout_graph

    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    return layout_graph(store.graph(engagement_id))


def _query_context(store: EngagementStore, engagement_id: str) -> dict[str, Any]:
    from services.nl_query import build_context

    return build_context(
        store.graph(engagement_id),
        vulns=store.vulns(engagement_id),
        objectives=store.list_crown_jewels(engagement_id),
        scope=store.scope_of(engagement_id),
    )


@router.post("/{engagement_id}/query", response_model=EngagementQueryResult)
def engagement_query(
    engagement_id: str, req: EngagementQueryRequest
) -> EngagementQueryResult:
    """Answer a read-only natural-language question about the graph.

    Deterministic intent/entity heuristics only — no model, no network and no
    writes. Credential passwords are never included in an answer. Unsupported
    questions return a low-confidence response that lists the supported shapes.
    """
    from services import sandbox as sandbox_mode
    from services.nl_query import answer_question, sandbox_answer

    question = (req.question or "").strip()
    if not question:
        raise HTTPException(status_code=400, detail="question required")
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    if sandbox_mode.enabled():
        return EngagementQueryResult(**sandbox_answer())
    try:
        result = answer_question(
            question, _query_context(store, engagement_id), limit=req.limit
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return EngagementQueryResult(**result)


@router.post("/{engagement_id}/similar", response_model=SimilarBugResult)
def similar_bugs(engagement_id: str, req: SimilarBugRequest) -> SimilarBugResult:
    """Rank candidate findings by similarity to a target finding.

    Uses the engagement's vuln inventory when ``candidates`` is empty. The
    score is a deterministic hashed bag-of-words embedding plus transparent
    metadata signals (CWE/host/service/severity), not a model. Read-only.
    """
    from services import sandbox as sandbox_mode
    from services.nl_query import find_similar, sandbox_similar

    if not req.finding:
        raise HTTPException(status_code=400, detail="finding required")
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    if sandbox_mode.enabled():
        return SimilarBugResult(**sandbox_similar())
    candidates = list(req.candidates) or store.vulns(engagement_id)
    try:
        result = find_similar(
            req.finding,
            candidates,
            limit=req.limit,
            threshold=req.threshold,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return SimilarBugResult(**result)


@router.post("/{engagement_id}/crown-jewels")
def add_crown_jewel(engagement_id: str, body: dict[str, Any]) -> dict[str, Any]:
    """Declare a crown jewel / objective for this engagement."""
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    host = str((body or {}).get("host") or "").strip()
    label = (body or {}).get("label")
    value = (body or {}).get("value", 50)
    try:
        return store.add_crown_jewel(engagement_id, host, label, value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/sandbox-seed")
def sandbox_seed() -> dict[str, Any]:
    """Seed a demo engagement (sandbox mode only).

    Creates an engagement over the fixed lab estate, ingests a canned scan
    report, records two verified credentials that pivot across hosts, and
    declares the domain controller as a crown jewel. Used by the class demo
    and by the Selenium suite so both see identical data.
    """
    from services.sandbox import enabled as sandbox_enabled, seed_engagement

    if not sandbox_enabled():
        raise HTTPException(
            status_code=404, detail="sandbox mode is off (set H4K_SANDBOX=1)"
        )
    store = get_store()
    eng = seed_engagement(store)
    return {"engagement": eng, "summary": store.summary(eng["id"])}


@router.get("/{engagement_id}/crown-jewels")
def list_crown_jewels(engagement_id: str) -> dict[str, Any]:
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    return {"crown_jewels": store.list_crown_jewels(engagement_id)}


@router.delete("/{engagement_id}/crown-jewels/{crown_id}")
def delete_crown_jewel(engagement_id: str, crown_id: str) -> dict[str, Any]:
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    if not store.delete_crown_jewel(engagement_id, crown_id):
        raise HTTPException(status_code=404, detail="crown jewel not found")
    return {"deleted": crown_id}


@router.get("/{engagement_id}/attack-paths")
def attack_paths(
    engagement_id: str,
    crown_jewel_id: str | None = None,
    max_depth: int = 6,
    limit: int = 25,
    fmt: str = "json",
) -> dict[str, Any]:
    """Compute evidence-backed paths from plausible footholds to crown jewels.

    `fmt=md` returns a markdown writeup instead of JSON (for the report and
    for pasting into a delivery note).
    """
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    from services.attack_paths import compute_attack_paths, paths_to_markdown

    result = compute_attack_paths(
        store,
        engagement_id,
        crown_jewel_id=crown_jewel_id,
        max_depth=max_depth,
        limit=limit,
    )
    if fmt.lower() in ("md", "markdown"):
        return {
            "fmt": "md",
            "content": paths_to_markdown(result),
            "summary": result.get("summary", {}),
        }
    return result


@router.get("/{engagement_id}/flag-paths")
def flag_paths(
    engagement_id: str,
    max_depth: int = 6,
    limit: int = 25,
    fmt: str = "json",
) -> dict[str, Any]:
    """Evidence-backed paths from footholds to the hosts where flags fell.

    Same engine as attack-paths, but the objectives are the captured flags:
    one synthetic objective per flag host, with the flags attached to each
    path's final hop. Unplaced flags (no host recorded) are reported but
    cannot be pathed to. `fmt=md` returns a markdown writeup.
    """
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    from services.flag_paths import compute_flag_paths, flag_paths_to_markdown

    result = compute_flag_paths(store, engagement_id, max_depth=max_depth, limit=limit)
    if fmt.lower() in ("md", "markdown"):
        return {
            "fmt": "md",
            "content": flag_paths_to_markdown(result),
            "summary": result.get("summary", {}),
        }
    return result


@router.get("/{engagement_id}/export")
def export_engagement(engagement_id: str) -> dict[str, Any]:
    """Export the whole engagement as a portable snapshot.

    The snapshot can be handed to a colleague (or archived) and imported into
    another engagement with `POST /{id}/import`.
    """
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    from services.engagement import export_snapshot

    return export_snapshot(store, engagement_id)


@router.post("/{engagement_id}/import")
def import_engagement(engagement_id: str, body: dict[str, Any]) -> dict[str, Any]:
    """Merge a snapshot into an engagement.

    Every host in the snapshot is scope-checked: anything outside the
    engagement's authorized CIDRs is skipped and reported, never recorded.
    """
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    from services.engagement import import_snapshot

    try:
        return import_snapshot(store, engagement_id, body or {})
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/{engagement_id}/compare/{other_id}")
def compare_engagement(
    engagement_id: str, other_id: str, fmt: str = "json"
) -> dict[str, Any]:
    """Diff two engagement runs: hosts, services, vulns, credentials, paths.

    Read-only on both engagements. Credentials are reported as account +
    service only (never a password), and attack paths are reduced to summary
    counts. ``fmt=md`` returns a handoff-ready Markdown note.
    """
    from services.engagement_compare import compare_engagements, compare_markdown

    try:
        result = compare_engagements(get_store(), engagement_id, other_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if fmt.lower() == "md":
        return {"fmt": "md", "content": compare_markdown(result)}
    return result


@router.get("/{engagement_id}/flags")
def list_flags(engagement_id: str) -> dict[str, Any]:
    """All captured flags for this engagement."""
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    from services.flags import FlagStore

    fs = FlagStore()
    return {"flags": fs.list_flags(engagement_id), "count": fs.count(engagement_id)}


@router.post("/{engagement_id}/flags")
def record_flag(engagement_id: str, body: dict[str, Any]) -> dict[str, Any]:
    """Record a captured flag."""
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    from services.flags import FlagStore

    value = str((body or {}).get("value") or "").strip()
    if not value:
        raise HTTPException(status_code=400, detail="value required")
    fs = FlagStore()
    try:
        flag = fs.record(
            engagement_id,
            value,
            host=(body or {}).get("host"),
            path=(body or {}).get("path"),
            method=(body or {}).get("method"),
            note=str((body or {}).get("note") or ""),
            auto=False,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"flag": flag, "total": fs.count(engagement_id)}


@router.post("/{engagement_id}/flags/detect")
def detect_flags(engagement_id: str, body: dict[str, Any]) -> dict[str, Any]:
    """Scan text (session recon output, file dumps, ...) for flag-shaped strings
    and record any new ones as auto-detected flags."""
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    text = str((body or {}).get("text") or "")
    if not text:
        raise HTTPException(status_code=400, detail="text required")
    from services.flags import FlagStore

    fs = FlagStore()
    new_flags = []
    for value in FlagStore.detect(text):
        flag = fs.record(engagement_id, value, auto=True)
        new_flags.append(flag)
    return {
        "detected": new_flags,
        "count": len(new_flags),
        "total": fs.count(engagement_id),
    }


@router.delete("/{engagement_id}/flags/{flag_id}")
def delete_flag(engagement_id: str, flag_id: str) -> dict[str, Any]:
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    from services.flags import FlagStore

    fs = FlagStore()
    if not fs.delete(flag_id):
        raise HTTPException(status_code=404, detail="flag not found")
    return {"deleted": flag_id, "total": fs.count(engagement_id)}


@router.get("/{engagement_id}/attack-surface")
def attack_surface_endpoint(engagement_id: str) -> dict[str, Any]:
    """Rank hosts by a deterministic 0-100 attack-surface score."""
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    from services.attack_surface import build_attack_surface

    return build_attack_surface(store, engagement_id)


@router.get("/{engagement_id}/attack-surface/digest")
def attack_surface_digest_endpoint(engagement_id: str) -> dict[str, Any]:
    """Read-only Markdown handoff of the per-host attack-surface score.

    Renders the stored ranking as a bounded Markdown digest (bands, named
    factors, verified access and crown-jewel exposure) with no credential
    material, no store writes, no live calls and no clock read. An unknown
    engagement is 404.
    """
    from services.attack_surface import (
        attack_surface_digest_filename,
        build_attack_surface,
        build_attack_surface_digest,
        render_attack_surface_digest,
    )

    store = get_store()
    engagement = store.get_engagement(engagement_id)
    if not engagement:
        raise HTTPException(status_code=404, detail="engagement not found")
    report = build_attack_surface_digest(
        build_attack_surface(store, engagement_id),
        engagement_id=engagement_id,
        name=str(engagement.get("name") or ""),
    )
    summary = report["summary"]
    return {
        "fmt": "md",
        "engagement_id": engagement_id,
        "markdown": render_attack_surface_digest(report),
        "filename": attack_surface_digest_filename(engagement_id),
        "count": report["count"],
        "scored": summary["scored"],
        "top": summary["top"],
        "top_score": summary["top_score"],
        "bands": summary["bands"],
        "returned": report["returned"],
        "truncated": report["truncated"],
        "skipped_rows": report["skipped_rows"],
        "read_only": True,
    }


@router.get("/{engagement_id}/next-move")
def next_move_endpoint(engagement_id: str) -> dict[str, Any]:
    """The ranked 'next move' queue for this engagement."""
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    from services.next_move import build_next_move

    return build_next_move(store, engagement_id)


@router.get("/{engagement_id}/attck")
def engagement_attck(engagement_id: str) -> dict[str, Any]:
    """Map an engagement's findings to ATT&CK techniques + detection guidance."""
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    from services.attck import enrich_engagement

    return enrich_engagement(store, engagement_id)


@router.get("/attck/techniques")
def attck_techniques() -> dict[str, Any]:
    from services.attck import TECHNIQUES

    return {"techniques": list(TECHNIQUES.values())}


@router.get("/{engagement_id}/handoff/navigator")
def handoff_navigator(engagement_id: str) -> dict[str, Any]:
    """ATT&CK Navigator layer for this engagement's observed techniques."""
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    from services import blue_team
    from services.attck import enrich_engagement

    eng = store.get_engagement(engagement_id) or {}
    return blue_team.build_navigator_layer(
        enrich_engagement(store, engagement_id), eng.get("name", engagement_id)
    )


@router.get("/{engagement_id}/handoff/sigma")
def handoff_sigma(engagement_id: str) -> dict[str, Any]:
    """Experimental Sigma detections for observed techniques (tune before use)."""
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    from services import blue_team
    from services.attck import enrich_engagement

    eng = store.get_engagement(engagement_id) or {}
    enriched = enrich_engagement(store, engagement_id)
    rules = blue_team.build_sigma_bundle(enriched, eng.get("name", engagement_id))
    return {
        "format": "sigma-yaml",
        "count": len(rules),
        "rules": rules,
        "yaml": blue_team.rules_to_yaml(rules),
    }


@router.get("/{engagement_id}/handoff/summary")
def handoff_summary(engagement_id: str) -> dict[str, Any]:
    """Written defender handoff (markdown) for this engagement."""
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    from services import blue_team
    from services.attck import enrich_engagement

    eng = store.get_engagement(engagement_id) or {}
    return {
        "markdown": blue_team.defender_summary(
            enrich_engagement(store, engagement_id), eng.get("name", engagement_id)
        )
    }


@router.get("/{engagement_id}/propagate/plan")
def propagation_plan(
    engagement_id: str, max_per_user: int = 25, jitter_max: float = 0.0
) -> dict[str, Any]:
    """Dry run: blast radius before authorizing anything. No network calls."""
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    msf = _msf()
    if msf is None:
        raise HTTPException(status_code=503, detail="metasploit client unavailable")
    return PropagationService(msf, store).plan(
        engagement_id, max_per_user=max_per_user, jitter_max=jitter_max
    )


@router.post("/{engagement_id}/propagate")
def propagate(engagement_id: str, req: PropagateRequest) -> dict[str, Any]:
    """OPT-IN: replay verified engagement credentials across in-scope services."""
    store = get_store()
    if not store.get_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="engagement not found")
    msf = _msf()
    if msf is None:
        raise HTTPException(status_code=503, detail="metasploit client unavailable")
    svc = PropagationService(msf, store)
    cap = max(1, min(req.max_attempts, MAX_ATTEMPTS))
    return svc.run(
        engagement_id,
        open_sessions=req.open_sessions,
        max_attempts=cap,
        max_per_user=req.max_per_user,
        jitter_max=req.jitter_max,
    )
