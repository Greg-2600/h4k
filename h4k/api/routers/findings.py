# Evidence-bound finding ledger endpoints.
#
# A finding is a claim; evidence is the proof; a retest is the verdict. These
# routes let the UI/API attach request/response/command evidence and record a
# reproduced/fixed/inconclusive retest that cites it. Reads are viewer-level,
# writes are operator-level (the default role rule for POST/PATCH/DELETE).
import ipaddress
import logging
from typing import Any

from fastapi import APIRouter, HTTPException
from schemas import FindingsCsvDeltaRequest, FindingsJsonDeltaRequest
from services.findings import FindingError, FindingNotFound, FindingStore

logger = logging.getLogger("h4k.routers.findings")

router = APIRouter(prefix="/api/findings")

_store: FindingStore | None = None


def get_store() -> FindingStore:
    global _store
    if _store is None:
        _store = FindingStore()
    return _store


def reset_store() -> None:
    global _store
    _store = None


def _check_scope(engagement_id: str, host: str) -> None:
    """When an engagement is supplied, its CIDRs still constrain findings."""
    if not engagement_id:
        return
    try:
        from services.engagement import EngagementStore

        store = EngagementStore()
        engagements = store.list_engagements()
    except Exception:  # pragma: no cover - partial test environments
        return
    if not any(e["id"] == engagement_id for e in engagements):
        raise HTTPException(status_code=404, detail="engagement not found")
    if not host:
        return
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return  # hostname: scope is enforced on the resolved IP at scan time
    if not store.in_scope(engagement_id, host):
        raise HTTPException(
            status_code=403,
            detail=f"{host} is outside the engagement's authorized scope",
        )


def _body(body: dict[str, Any] | None) -> dict[str, Any]:
    return body or {}


@router.get("")
def list_findings(
    engagement_id: str = "",
    status: str = "",
    severity: str = "",
    q: str = "",
    limit: int = 200,
) -> dict[str, Any]:
    store = get_store()
    findings = store.list_findings(
        engagement_id=engagement_id,
        status=status,
        severity=severity,
        q=q,
        limit=limit,
    )
    return {
        "findings": findings,
        "count": len(findings),
        "summary": store.summary(engagement_id),
    }


@router.post("")
def create_finding(body: dict[str, Any] | None = None) -> dict[str, Any]:
    data = _body(body)
    engagement_id = str(data.get("engagement_id") or "")
    _check_scope(engagement_id, str(data.get("host") or ""))
    try:
        return get_store().create_finding(
            str(data.get("title") or ""),
            severity=str(data.get("severity") or "info"),
            status=str(data.get("status") or "open"),
            source=str(data.get("source") or "manual"),
            engagement_id=engagement_id,
            host=str(data.get("host") or ""),
            port=data.get("port"),
            service=str(data.get("service") or ""),
            cwe=str(data.get("cwe") or ""),
            technique=str(data.get("technique") or ""),
            description=str(data.get("description") or ""),
        )
    except FindingError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"invalid port: {exc}") from exc


@router.get("/summary")
def findings_summary(engagement_id: str = "") -> dict[str, Any]:
    return get_store().summary(engagement_id)


@router.post("/csv-delta")
def findings_csv_delta(req: FindingsCsvDeltaRequest) -> dict[str, Any]:
    """Offline diff of two findings CSV exports (nothing is stored).

    Rows only in `after` are new, rows only in `before` are fixed (the retest
    convention — the supplied exports are the only evidence) and rows in both
    with any changed column are reported with per-column before/after values.
    No engagement store, clock, network or password is involved.
    """
    from services.findings_delta import diff_findings_csv

    try:
        return diff_findings_csv(req.before, req.after)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/csv-delta/digest")
def findings_csv_delta_digest(req: FindingsCsvDeltaRequest) -> dict[str, Any]:
    """Offline Markdown digest of a findings CSV delta (nothing is stored).

    Same inputs as ``POST /api/findings/csv-delta``, but returns a short
    Markdown retest handoff (counts, severity movement and bounded
    added/fixed/changed tables) so movement can be pasted into a report
    without opening both sheets. No engagement store, clock, network or
    password is involved.
    """
    from services.findings_delta import (
        DIGEST_FILENAME,
        diff_findings_csv,
        render_digest,
    )

    try:
        report = diff_findings_csv(req.before, req.after)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "markdown": render_digest(report),
        "filename": DIGEST_FILENAME,
        "changed": report["changed"],
        "added_count": report["added_count"],
        "fixed_count": report["fixed_count"],
        "changed_count": report["changed_count"],
        "severity_changes_count": len(report["severity_changes"]),
        "count_delta": report["count_delta"],
    }


@router.post("/json-delta")
def findings_json_delta(req: FindingsJsonDeltaRequest) -> dict[str, Any]:
    """Offline diff of two schema-versioned findings JSON exports.

    Rows only in `after` are new, rows only in `before` are fixed (the retest
    convention — the supplied exports are the only evidence) and rows in both
    with any changed field are reported with per-field before/after values,
    preserving suppression and re-score fields. No engagement store, clock,
    network or password is involved.
    """
    from services.findings_json_delta import diff_findings_json

    try:
        return diff_findings_json(req.before, req.after)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/json-delta/digest")
def findings_json_delta_digest(req: FindingsJsonDeltaRequest) -> dict[str, Any]:
    """Offline Markdown digest of a findings JSON delta (nothing is stored).

    Same inputs as ``POST /api/findings/json-delta``, but returns a short
    Markdown retest handoff (counts, severity/suppression/re-score movement
    and bounded added/fixed/changed tables) so movement can be pasted into a
    report without opening both exports. No engagement store, clock, network
    or password is involved.
    """
    from services.findings_json_delta import (
        DIGEST_FILENAME,
        RESCORE_COLUMNS,
        SUPPRESSION_COLUMNS,
        diff_findings_json,
        render_digest,
    )

    try:
        report = diff_findings_json(req.before, req.after)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    def movement_count(columns: tuple[str, ...]) -> int:
        wanted = set(columns)
        return sum(
            1
            for row in report["changed_rows"]
            for change in row["changes"]
            if change["column"] in wanted
        )

    return {
        "markdown": render_digest(report),
        "filename": DIGEST_FILENAME,
        "changed": report["changed"],
        "added_count": report["added_count"],
        "fixed_count": report["fixed_count"],
        "changed_count": report["changed_count"],
        "severity_changes_count": len(report["severity_changes"]),
        "suppression_changes_count": movement_count(SUPPRESSION_COLUMNS),
        "rescore_changes_count": movement_count(RESCORE_COLUMNS),
        "count_delta": report["count_delta"],
    }


@router.get("/report")
def findings_report(engagement_id: str = "", fmt: str = "md") -> dict[str, Any]:
    store = get_store()
    if fmt.lower() == "json":
        return {
            "fmt": "json",
            "summary": store.summary(engagement_id),
            "findings": store.list_findings(engagement_id=engagement_id, limit=500),
        }
    return {
        "fmt": "md",
        "content": store.report_markdown(engagement_id),
    }


@router.get("/{finding_id}")
def get_finding(finding_id: str) -> dict[str, Any]:
    try:
        return get_store().get_finding(finding_id)
    except FindingNotFound as exc:
        raise HTTPException(status_code=404, detail="finding not found") from exc


@router.patch("/{finding_id}")
def update_finding(
    finding_id: str, body: dict[str, Any] | None = None
) -> dict[str, Any]:
    try:
        return get_store().update_finding(finding_id, _body(body))
    except FindingNotFound as exc:
        raise HTTPException(status_code=404, detail="finding not found") from exc
    except FindingError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/{finding_id}")
def delete_finding(finding_id: str) -> dict[str, Any]:
    if not get_store().delete_finding(finding_id):
        raise HTTPException(status_code=404, detail="finding not found")
    return {"status": "deleted", "id": finding_id}


@router.post("/{finding_id}/evidence")
def add_evidence(finding_id: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    data = _body(body)
    metadata = data.get("metadata") or {}
    if not isinstance(metadata, dict):
        raise HTTPException(status_code=400, detail="metadata must be an object")
    try:
        return get_store().add_evidence(
            finding_id,
            content=data.get("content"),
            kind=str(data.get("kind") or "note"),
            label=str(data.get("label") or ""),
            metadata=metadata,
            captured_by=str(data.get("captured_by") or "operator"),
        )
    except FindingNotFound as exc:
        raise HTTPException(status_code=404, detail="finding not found") from exc
    except FindingError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/{finding_id}/evidence")
def list_evidence(finding_id: str) -> dict[str, Any]:
    try:
        evidence = get_store().evidence(finding_id)
    except FindingNotFound as exc:
        raise HTTPException(status_code=404, detail="finding not found") from exc
    return {"evidence": evidence, "count": len(evidence)}


@router.post("/{finding_id}/retest")
def record_retest(
    finding_id: str, body: dict[str, Any] | None = None
) -> dict[str, Any]:
    data = _body(body)
    evidence_ids = data.get("evidence_ids") or []
    if not isinstance(evidence_ids, list):
        raise HTTPException(status_code=400, detail="evidence_ids must be a list")
    try:
        return get_store().record_retest(
            finding_id,
            verdict=str(data.get("verdict") or ""),
            summary=str(data.get("summary") or ""),
            evidence_ids=[str(e) for e in evidence_ids],
            inline_evidence=data.get("inline_evidence"),
            method=str(data.get("method") or "manual"),
            tested_by=str(data.get("tested_by") or "operator"),
        )
    except FindingNotFound as exc:
        raise HTTPException(status_code=404, detail="finding not found") from exc
    except FindingError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/{finding_id}/retests")
def list_retests(finding_id: str) -> dict[str, Any]:
    try:
        retests = get_store().retests(finding_id)
    except FindingNotFound as exc:
        raise HTTPException(status_code=404, detail="finding not found") from exc
    return {"retests": retests, "count": len(retests)}
