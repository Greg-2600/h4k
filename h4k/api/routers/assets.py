# Read-only asset-inventory handoff endpoints.
#
# The inventory export is a spreadsheet; these routes diff two saved exports
# offline so a retest can show hosts added, removed or changed without the
# engagement store, clock, network or any credential material.
import logging
from typing import Any

from fastapi import APIRouter, HTTPException
from schemas import AssetInventoryDeltaRequest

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
