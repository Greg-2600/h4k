# Sandbox endpoints: inspect profiles and run an allowlisted tool inside one.
#
# Running arbitrary argv is deliberately admin-only and still constrained by the
# profile's allowlist and resource caps. This is not a shell: there is no
# interpreter wrapper, no inherited environment, and no implicit network.
import logging
from typing import Any

from fastapi import APIRouter, HTTPException
from schemas import SandboxPlanRequest, SandboxPlanResult
from services import approval, sandbox_exec as sandbox

logger = logging.getLogger("h4k.routers.sandbox")

router = APIRouter(prefix="/api/sandbox")


@router.get("/profiles")
def list_profiles() -> dict[str, Any]:
    return {
        "profiles": sandbox.profiles(),
        "sidecar": sandbox.SandboxRunner("recon").status()["mode"],
    }


@router.get("/status")
def sandbox_status(profile: str = "recon") -> dict[str, Any]:
    try:
        runner = sandbox.SandboxRunner(profile)
    except sandbox.SandboxError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return {**runner.status(), "active_profiles": sandbox.active_count()}


@router.get("/active")
def sandbox_active() -> dict[str, Any]:
    return {"active": sandbox.active_count()}


@router.post("/run")
def sandbox_run(body: dict[str, Any]) -> dict[str, Any]:
    """Run a tool under a profile. Body: {profile, argv, timeout_s?, stdin?, env?}."""
    profile = str((body or {}).get("profile") or "")
    argv = (body or {}).get("argv") or []
    if not isinstance(argv, list):
        raise HTTPException(status_code=400, detail="argv must be a list")
    timeout = (body or {}).get("timeout_s")
    try:
        runner = sandbox.SandboxRunner(profile)
        result = runner.run(
            [str(x) for x in argv],
            timeout=float(timeout) if timeout else None,
            stdin=str((body or {}).get("stdin") or ""),
            env=dict((body or {}).get("env") or {}),
            approval_id=str((body or {}).get("approval_id") or ""),
        )
    except approval.ApprovalRequired as exc:
        raise HTTPException(
            status_code=409,
            detail={
                "message": "approval required before this command can run",
                "request_id": exc.request_id,
                "decision": exc.decision,
            },
        ) from exc
    except approval.ApprovalDenied as exc:
        raise HTTPException(
            status_code=403,
            detail={
                "message": "command denied by approval policy",
                "decision": exc.decision,
            },
        ) from exc
    except sandbox.SandboxError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=400, detail=f"invalid run request: {exc}"
        ) from exc
    logger.info(
        "sandbox run profile=%s tool=%s rc=%s timed_out=%s",
        result.get("profile"),
        result.get("tool"),
        result.get("rc"),
        result.get("timed_out"),
    )
    return result


@router.post("/plan", response_model=SandboxPlanResult)
def sandbox_plan(req: SandboxPlanRequest) -> SandboxPlanResult:
    """Plan sandbox jobs offline: caps, fair-share, preempt queue, remote stubs.

    The response is a deterministic what-if plan; no tool is launched, no
    worker is contacted and nothing is persisted. Ledger entries cover
    isolation risks in the supplied requests (privileged jobs, extra caps and
    host mounts), scope-enforced when `engagement_id` is set. Sandbox mode
    returns a canned plan.
    """
    from services import sandbox as sandbox_mode
    from services.sandbox_scheduler import analyze, sandbox_result, to_ledger

    if not req.jobs:
        raise HTTPException(status_code=400, detail="at least one job is required")
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                jobs=req.jobs,
                policy=req.policy,
                remote_workers=req.remote_workers,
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
        for entry in to_ledger(host, result):
            try:
                ingested += store.record_vuln(req.engagement_id, entry["host"], entry)
            except ScopeError:
                if entry["host"] not in skipped:
                    skipped.append(entry["host"])
    return SandboxPlanResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )
