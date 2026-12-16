# Read-only asset-inventory handoff endpoints.
#
# The inventory export is a spreadsheet; these routes diff two saved exports
# offline so a retest can show hosts added, removed or changed without the
# engagement store, clock, network or any credential material.
import logging
from typing import Any

from fastapi import APIRouter, HTTPException
from schemas import AssetInventoryDeltaRequest, AssetInventoryDigestRequest

logger = logging.getLogger("h4k.routers.assets")

router = APIRouter(prefix="/api/assets")


@router.post("/csv-delta")
def asset_inventory_csv_delta(req: AssetInventoryDeltaRequest) -> dict[str, Any]:
    """Offline diff of two asset-inventory CSV exports (nothing is stored).

    Hosts only in `after` are added, hosts only in `before` are removed and
    hosts in both with any changed column are reported with per-column
    before/after values. No engagement store, clock, network or password is
    involved.
    """
    from services.asset_inventory_delta import diff_asset_inventory_csv

    try:
        return diff_asset_inventory_csv(req.before, req.after)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/csv-delta/digest")
def asset_inventory_csv_delta_digest(req: AssetInventoryDeltaRequest) -> dict[str, Any]:
    """Offline Markdown digest of an asset-inventory CSV delta (nothing is stored).

    Same inputs as ``POST /api/assets/csv-delta``, but returns a short Markdown
    handoff (host counts, verified-access movement and bounded
    added/removed/changed tables) so estate movement can be pasted into a report
    without opening both sheets. No engagement store, clock, network or password
    is involved.
    """
    from services.asset_inventory_delta import (
        DIGEST_FILENAME,
        diff_asset_inventory_csv,
        render_digest,
    )

    try:
        report = diff_asset_inventory_csv(req.before, req.after)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "markdown": render_digest(report),
        "filename": DIGEST_FILENAME,
        "changed": report["changed"],
        "added_count": report["added_count"],
        "removed_count": report["removed_count"],
        "changed_count": report["changed_count"],
        "verified_access_changes_count": len(report["verified_access_changes"]),
        "count_delta": report["count_delta"],
    }


@router.post("/digest")
def asset_inventory_digest(req: AssetInventoryDigestRequest) -> dict[str, Any]:
    """Offline Markdown digest of an asset-inventory export (nothing is stored).

    Accepts the saved `GET /api/engagement/{id}/assets/export` envelope, raw
    CSV text, a list of per-host row objects or `None`, and returns a bounded,
    pastable Markdown handoff of the per-host inventory. No engagement store,
    clock, network or credential material is involved.
    """
    from services.asset_inventory import (
        INVENTORY_DIGEST_FILENAME,
        build_inventory_digest,
        render_inventory_digest,
    )

    try:
        report = build_inventory_digest(req.inventory, label=req.label)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "fmt": "md",
        "markdown": render_inventory_digest(report),
        "filename": INVENTORY_DIGEST_FILENAME,
        "label": report["label"],
        "count": report["count"],
        "verified": report["verified"],
        "with_services": report["with_services"],
        "open_services": report["open_services"],
        "shared_hosts": report["shared_hosts"],
        "share_count": report["share_count"],
        "returned": report["returned"],
        "truncated": report["truncated"],
        "skipped_rows": report["skipped_rows"],
        "duplicates": report["duplicates"],
        "read_only": True,
    }
