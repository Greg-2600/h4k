# Endpoints for source analysis (SAST) and PoC/disclosure-skeleton generation.
# The operator uploads an archive or a git URL of software THEY are entitled to
# analyze; we scan its source for dangerous patterns. Exploit output is a
# minimal proof-of-concept scaffold intended for responsible disclosure and
# patching on systems you own — never a weapon to deploy against others.
import json
import logging
import os
import shutil
from pathlib import Path
from typing import Any

from fastapi import APIRouter, File, HTTPException, UploadFile
from schemas import (
    AdCredOpsRequest,
    AdCredOpsResult,
    AdDomainAuditDigestRequest,
    AdDomainAuditPackRequest,
    AdDomainAuditPackResult,
    AiLoopResult,
    AiRequest,
    AiResult,
    AuditOpsRequest,
    AuditOpsResult,
    BinaryTriageRequest,
    BinaryTriageResult,
    CacheHostAuditRequest,
    CacheHostAuditResult,
    CiGateRequest,
    CiGateResult,
    ContainerImageScanRequest,
    ContainerImageScanResult,
    CustomRuleRequest,
    DisclosurePackRequest,
    DisclosurePackResult,
    DnsMailHygieneRequest,
    DnsMailHygieneResult,
    EndpointTelemetryDigestRequest,
    EndpointTelemetryPackRequest,
    EndpointTelemetryPackResult,
    EvidenceLockerDigestRequest,
    EvidenceLockerRequest,
    EvidenceLockerResult,
    ExecDashboardRequest,
    ExecDashboardResult,
    FindingWorkflowDigestResult,
    FindingWorkflowRequest,
    FindingWorkflowResult,
    GrcRequest,
    GrcResult,
    HelmAuditRequest,
    HelmAuditResult,
    IacScanRequest,
    IacScanResult,
    IamKeyHygieneRequest,
    IamKeyHygieneResult,
    IotOtPackRequest,
    IotOtPackResult,
    MultilangScanRequest,
    MultilangScanResult,
    NtlmRelayPlanRequest,
    NtlmRelayPlanResult,
    OsPackageAuditRequest,
    OsPackageAuditResult,
    PatchReviewRequest,
    PatchReviewResult,
    PromptGuardRequest,
    PromptGuardResult,
    PurpleTeamRequest,
    PurpleTeamResult,
    ReachabilityRequest,
    ReachabilityResult,
    RemediationPackRequest,
    RemediationPackResult,
    S3PolicyLintRequest,
    S3PolicyLintResult,
    SanitizerDiffRequest,
    SanitizerDiffResult,
    SarifExportRequest,
    SarifImportRequest,
    SarifImportResult,
    SastDeltaRequest,
    SastDeltaResult,
    ScaResult,
    SecretsScanRequest,
    SecretsScanResult,
    SessionReconDigestRequest,
    SessionReconRequest,
    SessionReconResult,
    SiemHandoffRequest,
    SiemHandoffResult,
    SourceExploitRequest,
    SourceFinding,
    SourceScanRequest,
    SourceScanResult,
    SupplyChainPolicyRequest,
    SupplyChainPolicyResult,
    SupplyChainRequest,
    SupplyChainResult,
    SuppressMatchRequest,
    SuppressMatchResult,
    TaintScanRequest,
    TaintScanResult,
    TelemetryIngestRequest,
    TelemetryIngestResult,
    TriageRequest,
    TriageResult,
    VerifyFixRequest,
    VerifyFixResult,
    VulnIntelRequest,
    VulnIntelResult,
    VulnVexRequest,
    VulnVexResult,
    WebHeadersAuditRequest,
    WebHeadersAuditResult,
    WebInjectAuditRequest,
    WebInjectAuditResult,
    WebLogicAuditRequest,
    WebLogicAuditResult,
    XssLabRequest,
    XssLabResult,
)
from services import (
    ai as ai_service,
    ai_budget,
    ingest,
    merged_report,
    rules as rules_service,
    sast,
    sca as sca_service,
    semgrep,
    triage as triage_service,
)

logger = logging.getLogger("h4k.routers.source")

router = APIRouter(prefix="/api/source")

# job store for long-running clones/scans
_source_jobs: dict[str, dict[str, Any]] = {}


@router.post("/scan", response_model=SourceScanResult)
async def scan_source(req: SourceScanRequest) -> SourceScanResult:
    """Scan a source project by git URL. (For archive upload use /scan/upload.)"""
    if not req.git_url:
        raise HTTPException(status_code=400, detail="git_url required")
    work = ingest.make_workdir()
    try:
        ingest.clone_git(req.git_url, work)
        root = ingest.find_source_root(work)
        scanner = sast.SASTScanner()
        findings = scanner.scan_dir(root)
        return _to_result(req.name, work, findings)
    except ingest.IngestError as exc:
        shutil.rmtree(work, ignore_errors=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/scan/upload", response_model=SourceScanResult)
async def scan_upload(
    file: UploadFile = File(...),  # noqa: B008 - FastAPI idiom for a required upload
) -> SourceScanResult:
    """Scan an uploaded source archive (.zip/.tar/.tar.gz)."""
    fname = file.filename or "source.bin"
    if not ingest.is_archive(fname):
        raise HTTPException(status_code=400, detail="must be .zip/.tar/.tar.gz")
    data = await file.read()
    work = ingest.make_workdir()
    try:
        ingest.extract_archive(data, fname, work)
        root = ingest.find_source_root(work)
        scanner = sast.SASTScanner()
        findings = scanner.scan_dir(root)
        return _to_result(ingest.normalize_source_name(fname), work, findings)
    except ingest.IngestError as exc:
        shutil.rmtree(work, ignore_errors=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/sanitizer/diff", response_model=SanitizerDiffResult)
def sanitizer_diff(req: SanitizerDiffRequest) -> SanitizerDiffResult:
    """Compare ASan vs UBSan vs MSan on one pasted report (offline).

    Classifies the report, states per-family would-detect verdicts from
    a coverage table, names the blind spots, and recommends the single
    best confirming rebuild. Sandbox returns a canned diff.
    """
    from services import sandbox as sandbox_mode
    from services.sanitizer_diff import diff_report, sandbox_result

    try:
        if not (req.report or "").strip():
            raise ValueError("report required (paste sanitizer output)")
        result = sandbox_result() if sandbox_mode.enabled() else diff_report(req.report)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return SanitizerDiffResult(
        bug_class=result.get("class", "unknown"),
        **{k: v for k, v in result.items() if k != "class"},
    )


@router.post("/sarif/export")
def sarif_export(req: SarifExportRequest) -> dict[str, Any]:
    """Export pasted h4k findings to SARIF 2.1.0 (offline).

    Severities map critical|high→error, medium→warning, low→note,
    info→none; CWEs ride in rule properties. Sandbox returns a canned
    round-trip.
    """
    from services import sandbox as sandbox_mode
    from services.sarif_exchange import h4k_to_sarif, sandbox_roundtrip

    if not isinstance(req.findings, list) or not req.findings:
        raise HTTPException(
            status_code=400, detail="findings required (paste h4k findings JSON)"
        )
    sarif = sandbox_roundtrip()["sarif"] if sandbox_mode.enabled() else None
    if sarif is None:
        try:
            sarif = h4k_to_sarif(req.findings, tool_name=req.tool_name or "h4k-sast")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"sarif": sarif}


@router.post("/sarif/import", response_model=SarifImportResult)
def sarif_import(req: SarifImportRequest) -> SarifImportResult:
    """Import outside SARIF (e.g. Semgrep `--sarif`) into h4k findings.

    Rules resolve against each run's driver for names + CWEs; the
    producing tool is noted, never relabeled. Malformed results are
    reported per index, never silently dropped. Sandbox returns canned
    findings.
    """
    import json as json_lib

    from services import sandbox as sandbox_mode
    from services.sarif_exchange import sandbox_roundtrip, sarif_to_h4k

    doc = req.sarif
    if isinstance(doc, str):
        if not doc.strip():
            raise HTTPException(
                status_code=400, detail="sarif required (paste SARIF JSON)"
            )
        try:
            doc = json_lib.loads(doc)
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail=f"sarif is not JSON: {exc}"
            ) from exc
    if not isinstance(doc, dict) or not doc:
        raise HTTPException(status_code=400, detail="sarif required (paste SARIF JSON)")
    if sandbox_mode.enabled():
        doc = {"version": "2.1.0", "runs": sandbox_roundtrip()["sarif"]["runs"]}
    try:
        result = sarif_to_h4k(doc)
    except (ValueError, AttributeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    findings: list[SourceFinding] = []
    for finding in result.get("findings", []):
        try:
            findings.append(SourceFinding(**finding))
        except ValueError:
            continue
    return SarifImportResult(
        findings=findings,
        finding_count=len(findings),
        skipped=result.get("skipped", 0),
        errors=result.get("errors", []),
        tool=result.get("tool", ""),
    )


@router.post("/secrets/scan", response_model=SecretsScanResult)
def secrets_scan(req: SecretsScanRequest) -> SecretsScanResult:
    """Scan pasted sources for hardcoded secrets, minus the noise.

    Findings already in `baseline` (fingerprints or finding dicts)
    are reported, not repeated; `allowlist` regexes suppress matches
    with the matching pattern recorded. Only `new` findings ledger as
    vulns on the labeled host when `engagement_id` is set
    (scope-enforced). Sandbox returns a canned new/baselined/
    allowlisted split.
    """
    from services import sandbox as sandbox_mode
    from services.secret_baseline import (
        audit,
        sandbox_result,
        to_ledger,
        validate_allowlist,
    )

    files = list(req.files or [])
    if req.bundle and req.bundle.strip():
        from services.taint_pack import parse_bundle

        files.extend(parse_bundle(req.bundle))
    if not files:
        raise HTTPException(status_code=400, detail="bundle or files required")
    try:
        validate_allowlist(req.allowlist)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = audit(files, baseline=req.baseline, allowlist=req.allowlist)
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
        for entry in to_ledger(host, "secrets-baseline", result.get("new") or []):
            try:
                ingested += store.record_vuln(req.engagement_id, entry["host"], entry)
            except ScopeError:
                if entry["host"] not in skipped:
                    skipped.append(entry["host"])
    return SecretsScanResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/taint/scan", response_model=TaintScanResult)
def taint_scan(req: TaintScanRequest) -> TaintScanResult:
    """Run the taint rules pack over pasted sources (offline).

    `bundle` (=== path === blocks) or `files` — both stay server-side
    for this call only. `engagement_id` ledgers findings as vulns on
    the labeled host (scope-enforced). Sandbox returns canned findings.
    """
    from services import sandbox as sandbox_mode
    from services.taint_pack import parse_bundle, sandbox_result, scan_files, to_ledger

    files = list(req.files or [])
    if req.bundle and req.bundle.strip():
        files.extend(parse_bundle(req.bundle))
    if not files:
        raise HTTPException(status_code=400, detail="bundle or files required")
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = scan_files(files)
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
        for entry in to_ledger(host, "taint-pack", result.get("findings") or []):
            try:
                ingested += store.record_vuln(req.engagement_id, entry["host"], entry)
            except ScopeError:
                if entry["host"] not in skipped:
                    skipped.append(entry["host"])
    return TaintScanResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/supply-chain", response_model=SupplyChainResult)
def supply_chain(req: SupplyChainRequest) -> SupplyChainResult:
    """Typosquat heuristics + SLSA/build-info provenance ingest (offline).

    `packages` are names, purls, or {name, ecosystem, version} objects;
    `provenance` holds SLSA/in-toto statements or plain build-info records.
    `allowlist` suppresses known-good package names. Suspicious packages and
    incomplete provenance are ledgered as vulns on the labeled host when
    `engagement_id` is set (scope-enforced). Sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.supply_chain import analyze, sandbox_result, to_ledger

    if not req.packages and not req.provenance:
        raise HTTPException(status_code=400, detail="packages or provenance required")
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(req.packages, req.provenance, allowlist=req.allowlist)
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
    return SupplyChainResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/supply-chain/policy", response_model=SupplyChainPolicyResult)
def supply_chain_policy(req: SupplyChainPolicyRequest) -> SupplyChainPolicyResult:
    """License gate + SBOM diff + pin bot over pasted dependency lists (offline).

    `baseline`/`current` accept dependency lists or CycloneDX-style objects with
    `components`; dependency records carry name/version/ecosystem/license/cves
    plus optional `latest`/`resolved` versions. Denied/warned licenses and CVEs
    introduced since the baseline are ledgered as vulns on the labeled host when
    `engagement_id` is set (scope-enforced). The pin bot only suggests versions
    the caller supplied and never edits a manifest. Sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.supply_chain_policy import analyze, sandbox_result, to_ledger

    if not req.current:
        raise HTTPException(status_code=400, detail="current dependencies required")
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                req.baseline,
                req.current,
                deny_licenses=req.deny_licenses,
                warn_licenses=req.warn_licenses,
                allow_licenses=req.allow_licenses,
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
    return SupplyChainPolicyResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/vuln-vex", response_model=VulnVexResult)
def vuln_vex(req: VulnVexRequest) -> VulnVexResult:
    """Turn vulnerable dependencies into sink paths + VEX statements (offline).

    `dependencies` are SCA findings; `bundle` (=== path === blocks) or `files`
    hold the sources. A tainted path to a curated vulnerable API makes the
    component `affected`; no path (or no import) makes it `not_affected` with
    the reason recorded; a package without a rule is `under_investigation`.
    Operator `justifications` override the verdict with their reason verbatim.
    Only affected statements ledger as vulns on the labeled host when
    `engagement_id` is set (scope-enforced). Sandbox returns canned statements.
    """
    from services import sandbox as sandbox_mode
    from services.taint_pack import parse_bundle
    from services.vuln_vex import analyze, sandbox_result, to_ledger

    files = list(req.files or [])
    if req.bundle and req.bundle.strip():
        files.extend(parse_bundle(req.bundle))
    if not files:
        raise HTTPException(status_code=400, detail="bundle or files required")
    if not req.dependencies:
        raise HTTPException(status_code=400, detail="dependencies required")
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(req.dependencies, files, justifications=req.justifications)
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
        for entry in to_ledger(host, result["statements"]):
            try:
                ingested += store.record_vuln(req.engagement_id, entry["host"], entry)
            except ScopeError:
                if entry["host"] not in skipped:
                    skipped.append(entry["host"])
    return VulnVexResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/sast/multilang", response_model=MultilangScanResult)
def multilang_scan(req: MultilangScanRequest) -> MultilangScanResult:
    """Run the Go+Rust source→sink pack over pasted sources (offline).

    `bundle` (=== path === blocks) or `files` — both stay server-side
    for this call only. `engagement_id` ledgers findings as vulns on
    the labeled host (scope-enforced). Sandbox returns canned findings.
    """
    from services import sandbox as sandbox_mode
    from services.multilang_sast import sandbox_result, scan_files, to_ledger
    from services.taint_pack import parse_bundle

    files = list(req.files or [])
    if req.bundle and req.bundle.strip():
        files.extend(parse_bundle(req.bundle))
    if not files:
        raise HTTPException(status_code=400, detail="bundle or files required")
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = scan_files(files)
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
        for entry in to_ledger(host, "multilang-sast", result.get("findings") or []):
            try:
                ingested += store.record_vuln(req.engagement_id, entry["host"], entry)
            except ScopeError:
                if entry["host"] not in skipped:
                    skipped.append(entry["host"])
    return MultilangScanResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/reachability", response_model=ReachabilityResult)
def reachability(req: ReachabilityRequest) -> ReachabilityResult:
    """Build an import graph and report unreachable files (offline).

    `bundle` (=== path === blocks) or `files`. Entries pin the roots;
    without them roots are guessed and flagged. Advisory output only —
    dead code is not a vuln, so nothing ledgers. Sandbox returns a
    canned graph.
    """
    from services import sandbox as sandbox_mode
    from services.reachability import analyze, sandbox_result
    from services.taint_pack import parse_bundle

    files = list(req.files or [])
    if req.bundle and req.bundle.strip():
        files.extend(parse_bundle(req.bundle))
    if not files:
        raise HTTPException(status_code=400, detail="bundle or files required")
    if sandbox_mode.enabled():
        return ReachabilityResult(**sandbox_result())
    try:
        return ReachabilityResult(**analyze(files, entries=req.entries or None))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/ci/gate", response_model=CiGateResult)
def ci_gate(req: CiGateRequest) -> CiGateResult:
    """Fail a CI run on high-severity SAST findings (offline).

    `fail_on` sets the blocking threshold (critical|high|medium|low).
    Ignored rule ids are echoed back — a green gate never hides what
    was waived. Garbage entries are a 400, never silent. Sandbox
    returns a canned FAIL.
    """
    from services import sandbox as sandbox_mode
    from services.ci_gate import VALID_THRESHOLDS, evaluate, sandbox_result

    if str(req.fail_on or "").strip().lower() not in VALID_THRESHOLDS:
        raise HTTPException(
            status_code=400,
            detail=f"fail_on must be one of {', '.join(VALID_THRESHOLDS)}",
        )
    if sandbox_mode.enabled():
        return CiGateResult(**sandbox_result())
    try:
        result = evaluate(
            req.findings, fail_on=req.fail_on, ignore_rule_ids=req.ignore_rule_ids
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return CiGateResult(**result)


@router.post("/sast/delta", response_model=SastDeltaResult)
def sast_delta(req: SastDeltaRequest) -> SastDeltaResult:
    """Diff-only SAST findings per PR (offline, read-only).

    `baseline` (main) vs `current` (the PR): exact (rule, file, line)
    matches are unchanged; same rule+file within `move_tolerance`
    lines is moved (code shifted, not a new vuln); the rest of current
    is new and the rest of baseline is fixed. Garbage entries are a
    400, never silent. Sandbox returns a canned diff. Nothing ledgers.
    """
    from services import sandbox as sandbox_mode
    from services.sast_delta import diff_findings, sandbox_result

    if sandbox_mode.enabled():
        return SastDeltaResult(**sandbox_result())
    try:
        result = diff_findings(
            req.baseline, req.current, move_tolerance=req.move_tolerance
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return SastDeltaResult(**result)


@router.post("/suppress/match", response_model=SuppressMatchResult)
def suppress_match(req: SuppressMatchRequest) -> SuppressMatchResult:
    """NOSAST with expiry + owner (offline, read-only).

    `bundle` (=== path === blocks) or `files` hold the sources;
    `findings` are matched against NOSAST directives on the finding's
    line or the line above. Expired waivers stop applying and are
    reported; malformed directives/entries are a 400, never silent.
    Sandbox returns a canned match. Nothing ledgers.
    """
    from services import sandbox as sandbox_mode
    from services.suppress import match_suppressions, parse_bundle, sandbox_result

    if sandbox_mode.enabled():
        return SuppressMatchResult(**sandbox_result())
    files = list(req.files or [])
    if req.bundle and req.bundle.strip():
        files.extend(parse_bundle(req.bundle))
    if not files:
        raise HTTPException(status_code=400, detail="bundle or files required")
    try:
        result = match_suppressions(files, req.findings)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return SuppressMatchResult(**result)


@router.post("/verify/fix", response_model=VerifyFixResult)
def verify_fix(req: VerifyFixRequest) -> VerifyFixResult:
    """Retest baseline against a rescan (offline, read-only).

    Exact (rule, file, line) matches persist; missing baseline
    findings are fixed; current-only findings are new unless an older
    snapshot in `history` had them — then they reappeared and are
    flagged flaky. Duplicate findings collapse to one, stated.
    Garbage entries are a 400, never silent. Sandbox returns a canned
    verification. Nothing ledgers.
    """
    from services import sandbox as sandbox_mode
    from services.verify_fix import sandbox_result, verify

    if sandbox_mode.enabled():
        return VerifyFixResult(**sandbox_result())
    try:
        result = verify(req.baseline, req.current, history=req.history)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return VerifyFixResult(**result)


@router.post("/exploit")
def make_exploit(req: SourceExploitRequest) -> str:
    """Generate a proof-of-concept / disclosure skeleton for a finding."""
    finding = _finding_from(req)
    return sast.make_poc(finding)


@router.post("/exploit/download")
def download_exploit(req: SourceExploitRequest) -> Any:
    """Generate a PoC skeleton and return it as a downloadable file."""
    from fastapi.responses import PlainTextResponse

    poc = sast.make_poc(_finding_from(req))
    fname = f"h4k-poc-{req.rule_id or 'finding'}.txt"
    return PlainTextResponse(
        content=poc,
        media_type="text/plain",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.post("/sca", response_model=ScaResult)
def software_composition(req: SourceScanRequest) -> ScaResult:
    """Software Composition Analysis: SBOM + known-CVE check on the source."""
    if not req.git_url:
        raise HTTPException(status_code=400, detail="git_url required")
    work = ingest.make_workdir()
    try:
        ingest.clone_git(req.git_url, work)
        root = ingest.find_source_root(work)
    except ingest.IngestError as exc:
        shutil.rmtree(work, ignore_errors=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        res = sca_service.sca_scan(root, with_sbom=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return ScaResult(
        cves=res.get("cves", []),
        vulnerabilities=res.get("vulnerabilities", []),
        packages=res.get("packages", []),
        sbom_available=bool(res.get("sbom_available")),
        secrets=res.get("secrets", []),
        licenses=res.get("licenses", []),
    )


@router.get("/sca/git")
def sca_by_url(git_url: str) -> ScaResult:
    return software_composition(SourceScanRequest(git_url=git_url))


@router.get("/sca/sbom")
def sca_sbom_download(git_url: str) -> Any:
    """Build an SBOM for a git URL and return it as a downloadable CycloneDX file."""
    from fastapi.responses import PlainTextResponse

    work = ingest.make_workdir()
    try:
        ingest.clone_git(git_url, work)
        root = ingest.find_source_root(work)
        sbom = sca_service.generate_sbom(root)
    except ingest.IngestError as exc:
        shutil.rmtree(work, ignore_errors=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        if not sbom or not sbom.exists():
            raise HTTPException(status_code=400, detail="could not generate SBOM")
        content = sbom.read_text(encoding="utf-8")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return PlainTextResponse(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="sbom.cdx.json"'},
    )


@router.get("/sca/github-cves")
def search_github_cves(
    repo: str,
    ecosystem: str = "pip",
    page: int = 1,
    per_page: int = 30,
) -> dict[str, Any]:
    """Search GitHub Advisory Database for CVEs affecting a repo's dependencies.

    - **repo**: Full repo slug (e.g. `octocat/Hello-World` or `owner/project`)
    - **ecosystem**: Package ecosystem to query (`pip`, `npm`, `go`, `cargo`, `nuget`, `rubygems`)
    - **page**: Result page number (default 1)
    - **per_page**: Results per page (default 30, max 100)

    Returns advisories with GHSA ID, CVE ID, severity, description, and fixed versions.
    """
    import urllib.request

    url = (
        f"https://api.github.com/advisories"
        f"?type=reviewed"
        f"&ecosystem={ecosystem}"
        f"&severity=critical,high,medium"
        f"&page={page}"
        f"&per_page={per_page}"
    )
    req = urllib.request.Request(url)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "h4k-security-platform/1.0")
    # Optionally use GITHUB_TOKEN if available
    token = os.environ.get("GITHUB_TOKEN", "")
    if token:
        req.add_header("Authorization", f"Bearer {token}")

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:  # nosec B310
            data = json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        raise HTTPException(
            status_code=exc.code,
            detail=f"GitHub API error: {exc.reason}",
        ) from exc
    except urllib.error.URLError as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Could not reach GitHub: {exc.reason}",
        ) from exc

    advisories = []
    for item in data if isinstance(data, list) else data.get("advisories", []):
        advisories.append(
            {
                "ghsa_id": item.get("ghsa_id"),
                "cve_id": item.get("cve_id"),
                "severity": item.get("severity"),
                "summary": item.get("summary", ""),
                "description": item.get("description", ""),
                "published_at": item.get("published_at"),
                "html_url": item.get("html_url"),
                "identifiers": item.get("identifiers", []),
                "references": item.get("references", []),
                "vulnerabilities": item.get("vulnerabilities", []),
                "weaknesses": item.get("weaknesses", []),
                "fixes": (
                    [
                        {
                            "version": f.get("vulnerable_version_range", ""),
                            "first_patched_version": f.get("first_patched_version"),
                        }
                        for f in item.get("vulnerabilities", [])
                    ]
                    if item.get("vulnerabilities")
                    else []
                ),
            }
        )

    return {
        "repo": repo,
        "ecosystem": ecosystem,
        "count": len(advisories),
        "page": page,
        "per_page": per_page,
        "advisories": advisories,
    }


@router.get("/sca/map")
def sca_supply_chain_map(git_url: str) -> dict[str, Any]:
    """Supply-chain map: dependency graph + per-package CVE reachability.

    Returns {components, graph{nodes,edges}, summary{n,cves}} from the SBOM,
    annotated with known CVEs per package from osv-scanner.
    """
    work = ingest.make_workdir()
    try:
        ingest.clone_git(git_url, work)
        root = ingest.find_source_root(work)
    except ingest.IngestError as exc:
        shutil.rmtree(work, ignore_errors=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        res = sca_service.sca_scan(root, with_sbom=True)
        sbom_path = res.get("sbom_path")
        if not sbom_path or not Path(sbom_path).exists():
            return {"error": "no SBOM generated (no manifest/lockfile present)"}
        from services.sbom import build_supply_chain_map

        return build_supply_chain_map(Path(sbom_path), res.get("pkg_cves", {}))
    finally:
        shutil.rmtree(work, ignore_errors=True)


@router.post("/triage", response_model=TriageResult)
def analyze_crash(req: TriageRequest) -> TriageResult:
    """Analyze a fuzzer crash candidate or SAST finding -> triage + patch hint."""
    finding = _finding_from_src(req.finding) if req.finding else None
    if not req.candidate and finding:
        candidate = finding.code or str(finding.line)
    else:
        candidate = req.candidate
    report = triage_service.build_triage(candidate, finding)
    return TriageResult(**report.to_dict())


@router.post("/ai", response_model=AiResult)
def ai_analysis(req: AiRequest) -> AiResult:
    """Ask the configured LLM for a root-cause + patch candidate."""
    result = ai_service.ai_analyze(req.text, model_override=req.model)
    return AiResult(**result)


@router.post("/ai/loop", response_model=AiLoopResult)
def ai_full_loop(req: AiRequest) -> AiLoopResult:
    """AI full-loop: root cause + patch candidate + verify/re-fuzz steps."""
    from services.ai_loop import ai_full_loop

    result = ai_full_loop(req.text, model_override=req.model)
    return AiLoopResult(
        ok=result["ok"],
        provider=result.get("provider", ""),
        raw=result.get("raw", ""),
        error=result.get("error"),
        parsed=result.get("parsed", {}),
    )


@router.post("/rules/test")
def test_custom_rule(req: CustomRuleRequest) -> dict[str, Any]:
    """Validate a custom Semgrep-style rule against sample code."""
    return semgrep.test_rule(req)


@router.get("/rules")
def list_custom_rules() -> dict[str, Any]:
    """List saved custom rules."""
    return {"rules": rules_service.list_rules()}


@router.post("/rules/save")
def save_custom_rule(req: CustomRuleRequest) -> dict[str, Any]:
    """Save a user-authored rule to the rule library."""
    rule = {
        "rule_id": req.rule_id,
        "name": req.name,
        "severity": req.severity,
        "languages": req.languages,
        "pattern": req.pattern,
        "message": req.message,
        "cwe": req.cwe,
    }
    try:
        saved = rules_service.save_rule(rule)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, "rule": saved}


@router.delete("/rules/{rule_id}")
def delete_custom_rule(rule_id: str) -> dict[str, Any]:
    """Delete a saved rule by id."""
    removed = rules_service.delete_rule(rule_id)
    return {"ok": removed, "rule_id": rule_id}


@router.post("/rules/run")
def run_custom_rules(req: SourceScanRequest) -> dict[str, Any]:
    """Run all saved custom rules over a clonable git URL."""
    if not req.git_url:
        raise HTTPException(status_code=400, detail="git_url required")
    work = ingest.make_workdir()
    try:
        ingest.clone_git(req.git_url, work)
        root = ingest.find_source_root(work)
    except ingest.IngestError as exc:
        shutil.rmtree(work, ignore_errors=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    rules = rules_service.list_rules()
    findings: list[dict[str, Any]] = []
    for r in rules:
        findings.extend(rules_service.run_rule_via_regex(r, root))
    shutil.rmtree(work, ignore_errors=True)
    return {"findings": findings, "count": len(findings), "rules_run": len(rules)}


@router.post("/triage/minimize")
def minimize(req: TriageRequest) -> dict[str, Any]:
    """Best-effort minimize of a crash candidate.

    Triage has no crash artifact/harness, so this usually reports that it did
    NOT reduce the input. Real reduction is `POST /api/fuzz/minimize`.
    """
    trigger, reduced, note = triage_service._attempt_minimize(
        req.candidate, req.finding.cwe if req.finding else "unknown"
    )
    return {
        "original": req.candidate,
        "minimized": trigger,
        "reduced": reduced,
        "note": note,
    }


def _finding_from_src(f: SourceFinding) -> sast.Finding:
    return sast.Finding(
        rule_id=f.rule_id,
        name=f.name,
        severity=f.severity,
        cwe=f.cwe,
        file=f.file,
        line=f.line,
        code=f.code,
        description=f.description,
    )


def _to_result(name: str, work: Path, findings: list[sast.Finding]) -> SourceScanResult:
    root = ingest.find_source_root(work)
    nfiles = sum(1 for p in root.rglob("*") if p.is_file())
    return SourceScanResult(
        name=name,
        root=str(root),
        files_scanned=nfiles,
        findings=[_to_finding(f) for f in findings],
    )


def _to_finding(f: sast.Finding) -> SourceFinding:
    from services import sanitizer

    return SourceFinding(
        rule_id=f.rule_id,
        name=f.name,
        severity=f.severity,
        cwe=f.cwe,
        file=f.file,
        line=f.line,
        code=f.code,
        description=f.description,
        sanitizer=sanitizer.verify_plan(f.cwe, rule_id=f.rule_id, file=f.file),
    )


def _finding_from(req: SourceExploitRequest) -> sast.Finding:
    if req.finding:
        f = req.finding
        return sast.Finding(
            rule_id=f.rule_id,
            name=f.name,
            severity=f.severity,
            cwe=f.cwe,
            file=f.file,
            line=f.line,
            code=f.code,
            description=f.description,
        )
    # fall back to a lookup by rule id
    for rid, name, sev, cwe, _pat, desc in sast.RULES:
        if rid == req.rule_id:
            return sast.Finding(rid, name, sev, cwe, "", 0, "", desc)
    return sast.Finding(req.rule_id, "Unknown", "info", "CWE-710", "", 0, "", "")


@router.get("/ai/budget")
def ai_budget_status(scope: str = "") -> dict[str, Any]:
    """Per-scope AI call/token budget snapshot."""
    return ai_budget.status(scope)


@router.post("/ai/budget/reset")
def ai_budget_reset(body: dict[str, Any] | None = None) -> dict[str, Any]:
    return ai_budget.reset(str((body or {}).get("scope") or ""))


@router.get("/ai/models")
def ai_models() -> dict[str, Any]:
    """List locally available Ollama models + current provider/model."""
    return {
        "provider": ai_service._provider(),
        "model": ai_service._model(),
        "ollama_reachable": ai_service._probe_ollama(),
        "models": ai_service.ollama_models(),
    }


@router.post("/report/merge")
def build_merged_report(body: dict[str, Any] | None = None) -> dict[str, Any]:
    """Merge provided scan/SAST/SCA/fuzz/triage sections into one structured
    report (the deliverable). Callers pass in their collected findings."""
    body = body or {}
    rep = merged_report.build_merged_report(
        scan=body.get("scan"),
        sast=body.get("sast"),
        sca=body.get("sca"),
        fuzz=body.get("fuzz"),
        triage=body.get("triage"),
        watch=body.get("watch"),
    )
    return rep


@router.post("/report/md")
def report_markdown(body: dict[str, Any] | None = None) -> str:
    """Merge findings and return the assessment as markdown."""
    body = body or {}
    rep = merged_report.build_merged_report(
        scan=body.get("scan"),
        sast=body.get("sast"),
        sca=body.get("sca"),
        fuzz=body.get("fuzz"),
        triage=body.get("triage"),
        watch=body.get("watch"),
    )
    return merged_report.render_markdown(rep)


@router.get("/report/md")
def report_markdown_get() -> str:
    return merged_report.render_markdown(merged_report.build_merged_report())


@router.post("/fuzz/minimize")
def fuzz_minimize(body: dict[str, Any] | None = None) -> dict[str, Any]:
    """Given a fuzzer binary + crash artifacts, minimize them (libFuzzer).
    body = {cmd: [binary, ...flags], crashes: [paths]}."""
    from services.fuzzer import LabFuzzer

    body = body or {}
    cmd = body.get("cmd") or []
    crashes = body.get("crashes") or []
    res = LabFuzzer().minimize_crash(cmd, crashes)
    return {"minimized": res, "note": "libFuzzer -minimize_crash=1"}


@router.post("/ossfuzz")
def ossfuzz_runner(body: dict[str, Any] | None = None) -> dict[str, Any]:
    """Clone a repo and run an OSS-Fuzz-style auto run: build with ASan/UBSan,
    fuzz (libFuzzer) for N seconds, return crash leads.
    body = {git_url, target, build_cmd?, seconds?}."""
    from services.ossfuzz import OssFuzzRunner

    body = body or {}
    git_url = body.get("git_url")
    if not git_url:
        raise HTTPException(status_code=400, detail="git_url required")
    work = ingest.make_workdir()
    try:
        ingest.clone_git(git_url, work)
        root = ingest.find_source_root(work)
    except ingest.IngestError as exc:
        shutil.rmtree(work, ignore_errors=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        res = OssFuzzRunner().run(
            repo=root,
            build_cmd=body.get("build_cmd"),
            fuzz_bin=body.get("target") or "parse_fuzzer",
            seconds=int(body.get("seconds", 10)),
        )
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return res


@router.post("/os-package-audit", response_model=OsPackageAuditResult)
def os_package_audit(req: OsPackageAuditRequest) -> OsPackageAuditResult:
    """Audit OS packages + base-image freshness from pasted input (offline).

    `inventory` holds raw dpkg/rpm/apk output; `packages` also accepts
    name/version strings or {name, version, ecosystem} objects. `image` is
    pasted Docker/OCI metadata for age/EOL/slim advice. Vulnerable packages
    and expired/stale base images are ledgered on the labeled host when
    `engagement_id` is set (scope-enforced). Sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.os_package_audit import analyze, sandbox_result, to_ledger

    if not req.packages and not req.inventory.strip() and not req.image:
        raise HTTPException(
            status_code=400, detail="packages, inventory or image required"
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                req.packages,
                inventory=req.inventory,
                image=req.image,
                fmt=req.format,
                as_of=req.as_of,
                max_age_days=req.max_age_days,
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
    return OsPackageAuditResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/container-image-scan", response_model=ContainerImageScanResult)
def container_image_scan(req: ContainerImageScanRequest) -> ContainerImageScanResult:
    """Normalize a supplied trivy image report and ledger its findings (offline).

    `report` is the decoded `trivy image --format json` document; `report_json`
    accepts the raw text instead. Nothing is pulled, scanned or fetched.
    Findings are ledgered on the labeled host when `engagement_id` is set
    (scope-enforced). Sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.image_scan import analyze, sandbox_result, to_ledger

    if not req.report and not req.report_json.strip():
        raise HTTPException(status_code=400, detail="report or report_json required")
    payload = req.report if req.report else req.report_json
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(payload, max_findings=req.max_findings)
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
    return ContainerImageScanResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/iam-key-hygiene", response_model=IamKeyHygieneResult)
def iam_key_hygiene(req: IamKeyHygieneRequest) -> IamKeyHygieneResult:
    """Audit IAM access-key age, idle time and root usage (offline).

    `keys` is operator-supplied access-key metadata (`list-access-keys` +
    `get-access-key-last-used` merged): user_name, access_key_id, status,
    create_date, last_used_date. `as_of` pins the age/idle clock. Key ids are
    masked and secret values are never read. Findings are ledgered on the
    labeled host when `engagement_id` is set (scope-enforced). Sandbox returns
    canned data.
    """
    from services import sandbox as sandbox_mode
    from services.iam_key_hygiene import analyze, sandbox_result, to_ledger

    if not req.keys:
        raise HTTPException(status_code=400, detail="keys required")
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                req.keys,
                as_of=req.as_of,
                max_age_days=req.max_age_days,
                unused_days=req.unused_days,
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
    return IamKeyHygieneResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/s3-policy-lint", response_model=S3PolicyLintResult)
def s3_policy_lint(req: S3PolicyLintRequest) -> S3PolicyLintResult:
    """Lint S3 bucket policies and ACLs for public exposure (offline).

    `buckets` is operator-supplied `get-bucket-policy` / `get-bucket-acl`
    metadata: name, optional `policy` (object or JSON string), optional `acl`
    grants and optional `public_access_block` switches. Anonymous and
    any-AWS-account Allow statements, public ACL groups, and exposure that is
    only neutralized by public access block are reported; conditions are
    honoured. Policy bodies are never echoed. Findings are ledgered on the
    labeled host when `engagement_id` is set (scope-enforced). Sandbox returns
    canned data.
    """
    from services import sandbox as sandbox_mode
    from services.s3_policy_lint import analyze, sandbox_result, to_ledger

    if not req.buckets:
        raise HTTPException(status_code=400, detail="buckets required")
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(req.buckets)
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
    return S3PolicyLintResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/remediation-pack", response_model=RemediationPackResult)
def remediation_pack(req: RemediationPackRequest) -> RemediationPackResult:
    """Plan secret rotation, verify a patch and record a headless PoC (offline).

    `secrets` carries secret-scan metadata only — values/code are ignored and
    never echoed or ledgered. `before`/`after` are the operator's supplied
    fuzz summaries; a fix is verified only when the runs are comparable and
    the retest has zero crashes. `flow` is recorded as a deterministic step
    list without a browser or any execution. Actionable rows ledger on the
    labeled host when `engagement_id` is set (scope-enforced). Sandbox returns
    canned data.
    """
    from services import sandbox as sandbox_mode
    from services.remediation_pack import analyze, sandbox_result, to_ledger

    if not req.secrets and req.before is None and req.after is None and not req.flow:
        raise HTTPException(
            status_code=400, detail="secrets, before/after results or flow required"
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                req.secrets, before=req.before, after=req.after, flow=req.flow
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
    return RemediationPackResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/disclosure-pack", response_model=DisclosurePackResult)
def disclosure_pack(req: DisclosurePackRequest) -> DisclosurePackResult:
    """Disclosure timeline + CVSS v3.1 builder + offline CWE browser.

    `reported_at`/`as_of` drive a deterministic 90-day disclosure timeline
    (extendable via `extension_days`) with reminder dates; `as_of` defaults to
    `reported_at` so nothing depends on the wall clock. `cvss` accepts a
    full v3.1/v4.0 `vector` or pickable v3.1 `metrics`; v4.0 scores must be
    asserted, never guessed. `cwe_query`/`cwe_ids`/`cwe_browse` search the
    small curated CWE dictionary. Nothing is scheduled, persisted or fetched
    over the network, and sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.disclosure_pack import analyze, sandbox_result

    if not (
        req.reported_at
        or req.cvss
        or req.cwe_query.strip()
        or req.cwe_ids
        or req.cwe_browse
    ):
        raise HTTPException(
            status_code=400,
            detail="reported_at, cvss, cwe_query, cwe_ids or cwe_browse required",
        )
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                reported_at=req.reported_at,
                as_of=req.as_of,
                disclosure_days=req.disclosure_days,
                extension_days=req.extension_days,
                vendor=req.vendor,
                title=req.title,
                cvss=req.cvss,
                cwe_query=req.cwe_query,
                cwe_ids=req.cwe_ids,
                cwe_browse=req.cwe_browse,
                cwe_limit=req.cwe_limit,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    return DisclosurePackResult(**result)


@router.post("/vuln-intel", response_model=VulnIntelResult)
def vuln_intel(req: VulnIntelRequest) -> VulnIntelResult:
    """Exploit-DB mirror search + Metasploit module delta + tech -> CVE.

    `exploit_query`/`cve`/`platform`/`exploit_type` search an operator-supplied
    local Exploit-DB mirror (``files_exploits.csv``) named only by the
    `H4K_EXPLOITDB_CSV` environment variable; without a mirror the search is
    empty with a hint.
    `technologies` accepts WhatWeb/Wappalyzer-style fingerprints and links
    them to curated CVEs with version awareness. `modules`/`baseline_modules`
    compare Metasploit module lists offline and name what is new since
    baseline. Linked CVEs and new mapped modules are ledgered on the labeled
    host when `engagement_id` is set (scope-enforced). Nothing runs
    Metasploit, scans a host or contacts Exploit-DB; sandbox returns canned
    data.
    """
    from services import sandbox as sandbox_mode
    from services.vuln_intel import analyze, sandbox_result, to_ledger

    if not (
        req.exploit_query.strip()
        or req.cve.strip()
        or req.platform.strip()
        or req.exploit_type.strip()
        or req.technologies
        or req.modules
        or req.baseline_modules
    ):
        raise HTTPException(
            status_code=400,
            detail="exploit query, cve, technologies or modules required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                exploit_query=req.exploit_query,
                cve=req.cve,
                platform=req.platform,
                etype=req.exploit_type,
                verified_only=req.verified_only,
                exploit_limit=req.exploit_limit,
                technologies=req.technologies,
                modules=req.modules,
                baseline_modules=req.baseline_modules,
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
    return VulnIntelResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/patch-review", response_model=PatchReviewResult)
def patch_review(req: PatchReviewRequest) -> PatchReviewResult:
    """Rank patch candidates, generate regression tests and judge false positives.

    `finding` carries the reported weakness (title/cwe/description/language/
    severity); `patches` is a list of candidate patches and, when empty, the
    service returns three deterministic direction templates. `evidence` feeds
    the conservative false-positive judge. Confirmed or likely-true-positive
    verdicts ledger on the labeled host when `engagement_id` is set
    (scope-enforced); cleared findings are never ledgered. Nothing calls a
    model, runs a tool or executes a candidate, and sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.patch_review import analyze, sandbox_result, to_ledger

    if not (req.finding or req.patches or req.evidence):
        raise HTTPException(
            status_code=400,
            detail="finding, patches or evidence required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                finding=req.finding,
                patches=req.patches,
                test_language=req.test_language,
                test_framework=req.test_framework,
                evidence=req.evidence,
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
    return PatchReviewResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/prompt-guard", response_model=PromptGuardResult)
def prompt_guard(req: PromptGuardRequest) -> PromptGuardResult:
    """Strip prompt secrets, build a cost badge and score eval fixtures offline.

    `prompt` is sanitized with per-kind redaction counts only — secret values
    are never echoed. `usage` feeds a deterministic token/cost/throughput
    badge with a pluggable stub rate card and a fallback reason. `fixtures` are
    scored with supplied predictions or an offline keyword stub. When a secret
    is detected, a hygiene finding is ledgered on the labeled host when
    `engagement_id` is set (scope-enforced). No model, price feed or network is
    consulted; sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.prompt_guard import analyze, sandbox_result, to_ledger

    if not (req.prompt or req.usage or req.fixtures):
        raise HTTPException(
            status_code=400,
            detail="prompt, usage or fixtures required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                prompt=req.prompt,
                usage=req.usage,
                fixtures=req.fixtures,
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
    return PromptGuardResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/purple-team", response_model=PurpleTeamResult)
def purple_team(req: PurpleTeamRequest) -> PurpleTeamResult:
    """Map techniques to D3FEND countermeasures, a tabletop, deception and replay.

    `techniques` (ATT&CK ids), `actions` (h4k action names) and `findings` are
    resolved into a deduplicated technique set. Each technique carries curated
    D3FEND countermeasures, deception ideas and an offline replay check that
    compares its expected log sources/event IDs with the operator-supplied
    `telemetry`. Only detection gaps are ledgered on the labeled host when
    `engagement_id` is set (scope-enforced). Nothing runs an attack, executes a
    tool, calls a model or touches the network; sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.purple_team import analyze, sandbox_result, to_ledger

    if not (req.techniques or req.actions or req.findings):
        raise HTTPException(
            status_code=400,
            detail="technique, action or finding required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                techniques=req.techniques,
                actions=req.actions,
                findings=req.findings,
                telemetry=req.telemetry,
                scenario=req.scenario,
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
    return PurpleTeamResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/siem-handoff", response_model=SiemHandoffResult)
def siem_handoff(req: SiemHandoffRequest) -> SiemHandoffResult:
    """Render offline CEF/LEEF/STIX handoff artifacts from findings.

    Nothing is transmitted: every dispatch target is a receipt-only stub. The
    export operation itself is ledgered on the labeled host when
    `engagement_id` is set (scope-enforced). Sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.siem_handoff import analyze, sandbox_result, to_ledger

    if not req.findings:
        raise HTTPException(status_code=400, detail="at least one finding required")
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                findings=req.findings,
                target=req.target,
                vendor=req.vendor,
                product=req.product,
                version=req.version,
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
    return SiemHandoffResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/grc", response_model=GrcResult)
def grc(req: GrcRequest) -> GrcResult:
    """Compute offline SLA ageing/burndown, risk acceptance and crosswalk.

    Dates come from the request (never the wall clock); acceptances are only
    active when signed and unexpired. Overdue findings and expired acceptances
    are ledgered on the labeled host when `engagement_id` is set
    (scope-enforced). Nothing is fetched, executed or sent to a model, and
    sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.grc import analyze, sandbox_result, to_ledger

    if not (req.findings or req.acceptances or req.cwe_ids):
        raise HTTPException(
            status_code=400,
            detail="finding, acceptance or cwe id required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                findings=req.findings,
                acceptances=req.acceptances,
                as_of=req.as_of,
                sla_days=req.sla_days,
                cwe_ids=req.cwe_ids,
                frameworks=req.frameworks,
                burndown_days=req.burndown_days,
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
    return GrcResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/audit-ops", response_model=AuditOpsResult)
def audit_ops(req: AuditOpsRequest) -> AuditOpsResult:
    """Build an offline audit hash chain, backup bundle and retention plan.

    Events are chained with SHA-256, records are packed into an integrity
    manifest that restore verifies, and the retention planner produces an
    explicit keep/prune plan from supplied artifact metadata. Nothing is
    deleted, encrypted with bundled keys, fetched or sent. Integrity failures
    and prunable artifacts are ledgered on the labeled host when
    `engagement_id` is set (scope-enforced); sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.audit_ops import analyze, sandbox_result, to_ledger

    if not (req.events or req.records or req.artifacts or req.restore_bundle):
        raise HTTPException(
            status_code=400,
            detail="events, records, artifacts or restore_bundle required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                events=req.events,
                records=req.records,
                artifacts=req.artifacts,
                restore_bundle=req.restore_bundle,
                as_of=req.as_of,
                retain_days=req.retain_days,
                kind_quotas=req.kind_quotas,
                per_engagement_cap_bytes=req.per_engagement_cap_bytes,
                max_artifacts=req.max_artifacts,
                cipher=req.cipher,
                engagement_id=req.engagement_id or "",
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
    return AuditOpsResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/exec-dashboard", response_model=ExecDashboardResult)
def exec_dashboard(req: ExecDashboardRequest) -> ExecDashboardResult:
    """Build an offline executive dashboard + portfolio rollup + role view.

    Snapshots come from the request (never the store or wall clock); the
    exposure score/trend are deterministic weighted sums. The requested role
    only filters the computed result: viewer sees aggregates, operator sees
    per-engagement detail, auditor also sees finding dates. Credential values
    are never read or echoed. High-exposure engagements are ledgered on the
    labeled host when `engagement_id` is set (scope-enforced), and sandbox
    returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.exec_dashboard import analyze, sandbox_result, to_ledger

    if not req.engagements:
        raise HTTPException(
            status_code=400,
            detail="at least one engagement required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        try:
            result = sandbox_result(role=req.role)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    else:
        try:
            result = analyze(
                engagements=req.engagements,
                as_of=req.as_of,
                role=req.role,
                trend_days=req.trend_days,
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
    return ExecDashboardResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/evidence-locker", response_model=EvidenceLockerResult)
def evidence_locker(req: EvidenceLockerRequest) -> EvidenceLockerResult:
    """Build an offline evidence ledger, custody chain and air-gap bundle.

    Evidence payloads are SHA-256 hashed and folded into an append-only chain;
    custody events are chained separately and unknown evidence references are
    reported, never guessed. A signed manifest (hash attestation only, no keys)
    and a portable air-gap bundle are produced, and a supplied bundle is
    verified offline. The field kit compares an operator-supplied kit against
    the collection checklist. Integrity failures and kit gaps are ledgered on
    the labeled host when `engagement_id` is set (scope-enforced); sandbox
    returns canned data. Nothing is written, deleted, fetched or sent.
    """
    from services import sandbox as sandbox_mode
    from services.evidence_locker import analyze, sandbox_result, to_ledger

    if not (req.evidence or req.custody or req.import_bundle is not None or req.kit):
        raise HTTPException(
            status_code=400,
            detail="evidence, custody, import_bundle or kit required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                evidence=req.evidence,
                custody=req.custody,
                import_bundle=req.import_bundle,
                kit=req.kit,
                as_of=req.as_of,
                signer=req.signer,
                signer_name=req.signer_name,
                include_payloads=req.include_payloads,
                engagement_id=req.engagement_id or "",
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
    return EvidenceLockerResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/evidence-locker/digest")
def evidence_locker_digest(req: EvidenceLockerDigestRequest) -> dict[str, Any]:
    """Offline Markdown digest of a saved evidence-locker result (Backlog #82).

    Accepts the saved ``POST /api/source/evidence-locker`` result, raw JSON
    text, a content envelope or ``None`` and returns a bounded, pastable
    Markdown handoff of the integrity summary, ledger/custody verification,
    attestation, air-gap import result and field-kit gaps. Raw payloads,
    paths, descriptions, custody event values and stray credential fields
    never leave the helper; no filesystem write, file read, socket, clock,
    store write, network or model is involved.
    """
    from services.evidence_locker import (
        EVIDENCE_DIGEST_FILENAME,
        build_digest,
        render_digest,
    )

    try:
        report = build_digest(req.locker, label=req.label)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    ledger = report["ledger"]
    custody = report["custody"]
    attestation = report["attestation"]
    imported = report["import"]
    field_kit = report["field_kit"]
    return {
        "fmt": "md",
        "markdown": render_digest(report),
        "filename": EVIDENCE_DIGEST_FILENAME,
        "label": report["label"],
        "as_of": report["as_of"],
        "engagement_id": report["engagement_id"],
        "summary": report["summary"],
        "ledger": {
            "present": ledger["present"],
            "count": ledger["count"],
            "total_bytes": ledger["total_bytes"],
            "valid": ledger["valid"],
            "checked": ledger["checked"],
            "first_bad": ledger["first_bad"],
            "head": ledger["head"],
            "mismatched_count": ledger["mismatched_count"],
            "mismatched_items": ledger["mismatched_items"],
            "returned": ledger["returned"],
            "truncated": ledger["truncated"],
        },
        "custody": {
            "present": custody["present"],
            "count": custody["count"],
            "valid": custody["valid"],
            "checked": custody["checked"],
            "first_bad": custody["first_bad"],
            "head": custody["head"],
            "by_action": custody["by_action"],
            "referenced_missing": custody["referenced_missing"],
        },
        "attestation": attestation,
        "import": imported,
        "field_kit": field_kit,
        "skipped_rows": report["skipped_rows"],
        "errors": report["errors"],
        "errors_truncated": report["errors_truncated"],
        "read_only": True,
    }


@router.post("/finding-workflow", response_model=FindingWorkflowResult)
def finding_workflow(req: FindingWorkflowRequest) -> FindingWorkflowResult:
    """Compute an offline finding workflow board from supplied state.

    Bulk tag/untag, suppress, assign, status, due-date and comment operations
    run in the supplied order over the supplied finding ids, saved filters are
    evaluated against the resulting findings, and the todo/doing/done board and
    per-finding threads are returned. Overdue active findings are ledgered on
    the labeled host when `engagement_id` is set (scope-enforced); sandbox
    returns canned data. Nothing is persisted, fetched or executed, and no
    model or wall clock is used.
    """
    from services import sandbox as sandbox_mode
    from services.finding_workflow import analyze, sandbox_result, to_ledger

    if not (req.findings or req.operations or req.filters):
        raise HTTPException(
            status_code=400,
            detail="finding, operation or filter required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                findings=req.findings,
                operations=req.operations,
                filters=req.filters,
                as_of=req.as_of,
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
    return FindingWorkflowResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/finding-workflow/digest", response_model=FindingWorkflowDigestResult)
def finding_workflow_digest(req: FindingWorkflowRequest) -> FindingWorkflowDigestResult:
    """Render the offline finding-workflow board as a Markdown handoff.

    Same operator-supplied findings/operations/filters as
    ``POST /api/source/finding-workflow``, but returns a bounded Markdown
    digest (summary counts, todo/doing/done columns in severity/due-date
    order, overdue active list and saved-filter summary) plus the count
    summary fields. Nothing is persisted, ledgered or read from an engagement
    store, and no wall clock, network or model is used. Sandbox returns the
    canned board's digest.
    """
    from services import sandbox as sandbox_mode
    from services.finding_workflow import (
        DIGEST_FILENAME,
        analyze,
        render_digest,
        sandbox_result,
    )

    if not (req.findings or req.operations or req.filters):
        raise HTTPException(
            status_code=400,
            detail="finding, operation or filter required",
        )
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                findings=req.findings,
                operations=req.operations,
                filters=req.filters,
                as_of=req.as_of,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    summary = result.get("summary") or {}
    return FindingWorkflowDigestResult(
        markdown=render_digest(result),
        filename=DIGEST_FILENAME,
        as_of=result.get("as_of", ""),
        findings=summary.get("findings", 0),
        by_status=summary.get("by_status") or {},
        overdue=summary.get("overdue", 0),
        suppressed=summary.get("suppressed", 0),
        unassigned=summary.get("unassigned", 0),
        filters=len(result.get("filters") or []),
        changed_findings=summary.get("changed", 0),
        sandbox=bool(result.get("sandbox")),
    )


@router.post("/telemetry-ingest", response_model=TelemetryIngestResult)
def telemetry_ingest(req: TelemetryIngestRequest) -> TelemetryIngestResult:
    """Normalize supplied NetFlow/Zeek/EVE/Sigma records offline (#88).

    Flows and Zeek logs become an asset map; EVE alerts and Sigma hits become
    ledger-ready leads and findings. With `engagement_id`, assets are upserted
    on their discovered IPs and leads/findings on `host`, all scope-enforced;
    out-of-scope hosts are skipped and reported. Sandbox returns canned data.
    No collector, socket, file, tool, clock or model is used.
    """
    from services import sandbox as sandbox_mode
    from services.telemetry_ingest import (
        analyze,
        sandbox_result,
        to_asset_ledger,
        to_ledger as to_vuln_ledger,
    )

    if not (req.netflow or req.zeek or req.eve or req.sigma):
        raise HTTPException(
            status_code=400,
            detail="netflow, zeek, eve or sigma records are required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                netflow=req.netflow,
                zeek=req.zeek,
                eve=req.eve,
                sigma=req.sigma,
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
        for entry in to_asset_ledger(result):
            try:
                ingested += store.upsert_asset(
                    req.engagement_id, entry["host"], technology=entry["technology"]
                )
            except ScopeError:
                if entry["host"] not in skipped:
                    skipped.append(entry["host"])
        for entry in to_vuln_ledger(host, result):
            try:
                ingested += store.record_vuln(req.engagement_id, entry["host"], entry)
            except ScopeError:
                if entry["host"] not in skipped:
                    skipped.append(entry["host"])
    return TelemetryIngestResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/binary-triage", response_model=BinaryTriageResult)
def binary_triage(req: BinaryTriageRequest) -> BinaryTriageResult:
    """Normalize supplied binary-triage metadata offline (#89).

    YARA/AV matches, Ghidra functions/imports, capa capabilities and firmware
    entries/SBOM/secrets are normalized into one deterministic triage record per
    sample. Tool execution is a receipt-only stub; no sample is read or run,
    and secret values are ignored. With `engagement_id`, suspicious-sample
    findings are ledgered on `host` scope-enforced; out-of-scope hosts are
    skipped and reported. Sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.binary_triage import (
        analyze,
        sandbox_result,
        to_ledger as to_vuln_ledger,
    )

    if not req.samples:
        raise HTTPException(status_code=400, detail="at least one sample is required")
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(samples=req.samples)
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
    return BinaryTriageResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/ad-cred-ops", response_model=AdCredOpsResult)
def ad_cred_ops(req: AdCredOpsRequest) -> AdCredOpsResult:
    """Plan AD credential operations offline (#91).

    Enumeration candidates are deterministic permutations of supplied names;
    the spray charter sizes a lockout-safe schedule from supplied policy;
    captured-hash metadata becomes a sorted timeline plus propagation
    suggestions (hash material is never accepted); pass-the-hash is lab-only
    and opt-in behind a receipt-only stub. Nothing is sent or executed. With
    `engagement_id`, findings are ledgered on each finding host scope-enforced;
    out-of-scope hosts are skipped and reported. Sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.ad_cred_ops import (
        analyze,
        sandbox_result,
        to_ledger as to_vuln_ledger,
    )

    if not any((req.enumeration, req.spray, req.hashes, req.pass_the_hash)):
        raise HTTPException(
            status_code=400,
            detail="at least one AD credential-ops section is required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                enumeration=req.enumeration,
                spray=req.spray,
                hashes=req.hashes,
                pass_the_hash=req.pass_the_hash,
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
    return AdCredOpsResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/iot-ot", response_model=IotOtPackResult)
def iot_ot_pack(req: IotOtPackRequest) -> IotOtPackResult:
    """Normalize IoT/OT observations offline (#90).

    Device metadata and credential candidates are matched against a small
    curated default table (passwords never echoed); Modbus/S7 requests are
    validated read-only, writes refused; BACnet/MQTT metadata is passive; CoAP
    GET and opt-in SIP OPTIONS plans are receipts only. No packet is sent. With
    `engagement_id`, findings are ledgered on each finding host scope-enforced;
    out-of-scope hosts are skipped and reported. Sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.iot_ot_pack import (
        analyze,
        sandbox_result,
        to_ledger as to_vuln_ledger,
    )

    if not any(
        (
            req.devices,
            req.credentials,
            req.modbus,
            req.s7,
            req.bacnet,
            req.mqtt,
            req.coap,
            req.sip,
        )
    ):
        raise HTTPException(
            status_code=400,
            detail="at least one IoT/OT observation section is required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                devices=req.devices,
                credentials=req.credentials,
                modbus=req.modbus,
                s7=req.s7,
                bacnet=req.bacnet,
                mqtt=req.mqtt,
                coap=req.coap,
                sip=req.sip,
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
    return IotOtPackResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/ad-domain-audit", response_model=AdDomainAuditPackResult)
def ad_domain_audit(req: AdDomainAuditPackRequest) -> AdDomainAuditPackResult:
    """Audit supplied AD domain metadata offline (#93).

    ADCS template/CA flags, ticket-forge signals, replication rights, LAPS
    records and GPO settings are all operator-supplied; nothing is contacted.
    Passwords and cpassword values are never echoed. With `engagement_id`,
    findings are ledgered on `host` scope-enforced; out-of-scope hosts are
    skipped and reported. Sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.ad_domain_pack import (
        analyze,
        sandbox_result,
        to_ledger as to_vuln_ledger,
    )

    if (
        not any((req.adcs, req.tickets, req.replication, req.laps, req.gpo))
        and req.krbtgt_age_days is None
    ):
        raise HTTPException(
            status_code=400,
            detail="at least one AD domain audit section is required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                adcs=req.adcs,
                tickets=req.tickets,
                krbtgt_age_days=req.krbtgt_age_days,
                replication=req.replication,
                laps=req.laps,
                gpo=req.gpo,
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
    return AdDomainAuditPackResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/ad-domain-audit/digest")
def ad_domain_audit_digest(req: AdDomainAuditDigestRequest) -> dict[str, Any]:
    """Offline Markdown digest of a saved AD domain audit (#93).

    Accepts the saved ``POST /api/source/ad-domain-audit`` result, a bare
    finding list, raw JSON text, a content envelope or ``None`` and returns a
    bounded, pastable Markdown handoff with whitelisted finding rows. Raw GPO
    settings, passwords/cpasswords and stray credential fields never leave the
    helper; no LDAP/SMB/nmap, file, socket, clock, store write or model is
    involved.
    """
    from services.ad_domain_pack import (
        AUDIT_DIGEST_FILENAME,
        build_digest,
        render_digest,
    )

    try:
        report = build_digest(req.audit, label=req.label)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "fmt": "md",
        "markdown": render_digest(report),
        "filename": AUDIT_DIGEST_FILENAME,
        "label": report["label"],
        "count": report["count"],
        "by_severity": report["by_severity"],
        "by_category": report["by_category"],
        "risk_score": report["risk_score"],
        "risk": report["risk"],
        "sections": report["sections"],
        "issue_count": report["issue_count"],
        "returned": report["returned"],
        "truncated": report["truncated"],
        "skipped_rows": report["skipped_rows"],
        "read_only": True,
    }


@router.post("/endpoint-telemetry", response_model=EndpointTelemetryPackResult)
def endpoint_telemetry(
    req: EndpointTelemetryPackRequest,
) -> EndpointTelemetryPackResult:
    """Audit supplied endpoint-telemetry deployment metadata offline (#94).

    Sysmon config/events, Velociraptor artifacts, osquery inventory and Wazuh
    agent rows are all operator-supplied; nothing is deployed or contacted.
    With `engagement_id`, findings are ledgered on `host` scope-enforced;
    out-of-scope hosts are skipped and reported. Sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.endpoint_telemetry import (
        analyze,
        sandbox_result,
        to_ledger as to_vuln_ledger,
    )

    if not any((req.sysmon, req.velociraptor, req.osquery, req.wazuh)):
        raise HTTPException(
            status_code=400,
            detail="at least one endpoint telemetry section is required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                sysmon=req.sysmon,
                velociraptor=req.velociraptor,
                osquery=req.osquery,
                wazuh=req.wazuh,
                stale_after_days=req.stale_after_days,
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
    return EndpointTelemetryPackResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/endpoint-telemetry/digest")
def endpoint_telemetry_digest(req: EndpointTelemetryDigestRequest) -> dict[str, Any]:
    """Offline Markdown digest of a saved endpoint-telemetry audit (#94).

    Accepts the saved ``POST /api/source/endpoint-telemetry`` result, raw JSON
    text, a content envelope or ``None`` and returns a bounded, pastable
    Markdown handoff with whitelisted Sysmon lint, Velociraptor artifact plan,
    osquery/Wazuh agent status, coverage gaps and sorted finding rows. Raw
    Sysmon XML, free-form evidence and stray credential fields never leave the
    helper; no deploy, collector, query, file, socket, clock, store write,
    network or model is involved.
    """
    from services.endpoint_telemetry import (
        TELEMETRY_DIGEST_FILENAME,
        build_digest,
        render_digest,
    )

    try:
        report = build_digest(req.audit, label=req.label)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    findings = report["findings"]
    return {
        "fmt": "md",
        "markdown": render_digest(report),
        "filename": TELEMETRY_DIGEST_FILENAME,
        "label": report["label"],
        "sysmon": report["sysmon"],
        "velociraptor": report["velociraptor"],
        "osquery": report["osquery"],
        "wazuh": report["wazuh"],
        "coverage": report["coverage"],
        "findings": {
            "count": findings["count"],
            "returned": findings["returned"],
            "truncated": findings["truncated"],
        },
        "summary": report["summary"],
        "issue_count": report["issue_count"],
        "issues": report["issues"],
        "issues_truncated": report["issues_truncated"],
        "skipped_rows": report["skipped_rows"],
        "errors": report["errors"],
        "errors_truncated": report["errors_truncated"],
        "read_only": True,
    }


@router.post("/web-headers-audit", response_model=WebHeadersAuditResult)
def web_headers_audit(req: WebHeadersAuditRequest) -> WebHeadersAuditResult:
    """Audit supplied web headers, cookies and CORS offline (#95).

    Headers, `Set-Cookie` lines and CORS observations are operator-supplied;
    nothing is requested. With `engagement_id`, findings are ledgered on
    `host` scope-enforced; out-of-scope hosts are skipped and reported.
    Sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.web_headers_audit import (
        analyze,
        sandbox_result,
        to_ledger as to_vuln_ledger,
    )

    if not any((req.headers, req.cookies, req.cors)):
        raise HTTPException(
            status_code=400,
            detail="at least one headers, cookies or cors section is required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                headers=req.headers,
                cookies=req.cookies,
                cors=req.cors,
                url=req.url,
                https=req.https,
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
    return WebHeadersAuditResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/helm-audit", response_model=HelmAuditResult)
def helm_audit(req: HelmAuditRequest) -> HelmAuditResult:
    """Audit operator-supplied Helm chart files offline (#48).

    Templates, values and Chart.yaml are supplied as text; nothing is
    rendered and no cluster is contacted. With `engagement_id`, findings are
    ledgered on `host` scope-enforced; out-of-scope hosts are skipped and
    reported. Sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.helm_audit import analyze, sandbox_result, to_ledger as to_vuln_ledger

    if not req.files and not req.bundle:
        raise HTTPException(
            status_code=400,
            detail="at least one of bundle or files is required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(files=req.files, bundle=req.bundle)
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
    return HelmAuditResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/cache-host-audit", response_model=CacheHostAuditResult)
def cache_host_audit(req: CacheHostAuditRequest) -> CacheHostAuditResult:
    """Audit cache-deception and host-header observations offline (#98).

    Paths, statuses, headers, cache markers and body flags are operator-
    supplied; nothing is requested. With `engagement_id`, findings are
    ledgered on `host` scope-enforced; out-of-scope hosts are skipped and
    reported. Sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.cache_host_pack import (
        analyze,
        sandbox_result,
        to_ledger as to_vuln_ledger,
    )

    if not any((req.deception, req.host_header)):
        raise HTTPException(
            status_code=400,
            detail="at least one deception or host_header section is required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                deception=req.deception,
                host_header=req.host_header,
                url=req.url,
                allowed_hosts=req.allowed_hosts,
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
    return CacheHostAuditResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/web-inject-audit", response_model=WebInjectAuditResult)
def web_inject_audit(req: WebInjectAuditRequest) -> WebInjectAuditResult:
    """Audit supplied web-injection observations offline (#96).

    SSTI/XXE/deserialization/SSRF evidence and allowlist candidates are
    operator-supplied; nothing is requested. With `engagement_id`, findings are
    ledgered on `host` scope-enforced; out-of-scope hosts are skipped and
    reported. Sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.web_inject_pack import (
        analyze,
        sandbox_result,
        to_ledger as to_vuln_ledger,
    )

    if not any((req.ssti, req.xxe, req.deserialization, req.ssrf, req.allowlist)):
        raise HTTPException(
            status_code=400,
            detail=(
                "at least one ssti, xxe, deserialization, ssrf or allowlist "
                "section is required"
            ),
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                ssti=req.ssti,
                xxe=req.xxe,
                deserialization=req.deserialization,
                ssrf=req.ssrf,
                allowlist=req.allowlist,
                stack=req.stack,
                url=req.url,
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
    return WebInjectAuditResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/web-logic-audit", response_model=WebLogicAuditResult)
def web_logic_audit(req: WebLogicAuditRequest) -> WebLogicAuditResult:
    """Audit supplied web-logic and asset-hygiene observations offline (#97).

    IDOR/race/price evidence, CNAME rows, broken-link includes and JS bundle
    facts are operator-supplied; nothing is requested or resolved. With
    `engagement_id`, findings are ledgered on `host` scope-enforced;
    out-of-scope hosts are skipped and reported. Sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.web_logic_pack import (
        analyze,
        sandbox_result,
        to_ledger as to_vuln_ledger,
    )

    if not any((req.idor, req.race, req.price, req.takeover, req.hijack, req.js)):
        raise HTTPException(
            status_code=400,
            detail=(
                "at least one idor, race, price, takeover, hijack or js section "
                "is required"
            ),
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                idor=req.idor,
                race=req.race,
                price=req.price,
                takeover=req.takeover,
                hijack=req.hijack,
                js=req.js,
                url=req.url,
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
    return WebLogicAuditResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/xss-lab", response_model=XssLabResult)
def xss_lab(req: XssLabRequest) -> XssLabResult:
    """Triage supplied XSS captures and replay evidence offline (#39).

    Callback URLs, capture rows and replay outcomes are operator-supplied from
    an authorized lab; nothing is requested and no payload is shipped. The
    catcher callback must be a lab-only host. With `engagement_id`, findings
    are ledgered on `host` scope-enforced; out-of-scope hosts are skipped and
    reported. Sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.xss_lab import analyze, sandbox_result, to_ledger as to_vuln_ledger

    if not any((req.catcher, req.captures, req.replay)):
        raise HTTPException(
            status_code=400,
            detail="at least one catcher, captures or replay section is required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                catcher=req.catcher,
                captures=req.captures,
                replay=req.replay,
                target=req.target,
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
    return XssLabResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/session-recon", response_model=SessionReconResult)
def session_recon(req: SessionReconRequest) -> SessionReconResult:
    """Normalize supplied post-exploit session output offline (#30).

    Command output and loot labels are operator-supplied from an authorized
    session; nothing is executed and no secret value is accepted. With
    `engagement_id`, findings are ledgered on `host` scope-enforced;
    out-of-scope hosts are skipped and reported. Sandbox returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.session_recon import (
        analyze,
        sandbox_result,
        to_ledger as to_vuln_ledger,
    )

    if not req.sections and not req.loot:
        raise HTTPException(
            status_code=400,
            detail="at least one section or loot row is required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                sections=req.sections,
                loot=req.loot,
                host=host,
                platform=req.platform,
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
    return SessionReconResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/session-recon/digest")
def session_recon_digest(req: SessionReconDigestRequest) -> dict[str, Any]:
    """Offline Markdown digest of a saved session recon result (#30).

    Accepts the saved ``POST /api/source/session-recon`` result, raw JSON
    text, a content envelope or ``None`` and returns a bounded, pastable
    Markdown handoff with whitelisted identity, system, network, process,
    environment-name and masked loot fields. Secret values, stray credential
    fields and raw command output never leave the helper; no session, process,
    file, socket, clock, store write or model is involved.
    """
    from services.session_recon import (
        RECON_DIGEST_FILENAME,
        build_digest,
        render_digest,
    )

    try:
        report = build_digest(req.recon, label=req.label)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    loot = report["loot"]
    signals = report["signals"]
    findings = report["findings"]
    timeline = report["timeline"]
    return {
        "fmt": "md",
        "markdown": render_digest(report),
        "filename": RECON_DIGEST_FILENAME,
        "label": report["label"],
        "host": report["host"],
        "platform": report["platform"],
        "summary": report["summary"],
        "identity": report["identity"],
        "system": report["system"],
        "network": report["network"],
        "processes": report["processes"],
        "env": report["env"],
        "loot": {
            "count": loot["count"],
            "by_kind": loot["by_kind"],
            "returned": loot["returned"],
            "truncated": loot["truncated"],
        },
        "signals": {
            "count": signals["count"],
            "returned": signals["returned"],
            "truncated": signals["truncated"],
        },
        "findings": {
            "count": findings["count"],
            "returned": findings["returned"],
            "truncated": findings["truncated"],
        },
        "timeline": {
            "count": timeline["count"],
            "returned": timeline["returned"],
            "truncated": timeline["truncated"],
        },
        "issue_count": report["issue_count"],
        "issues": report["issues"],
        "issues_truncated": report["issues_truncated"],
        "skipped_rows": report["skipped_rows"],
        "errors": report["errors"],
        "errors_truncated": report["errors_truncated"],
        "read_only": True,
    }


@router.post("/iac-scan", response_model=IacScanResult)
def iac_scan(req: IacScanRequest) -> IacScanResult:
    """Audit operator-supplied Terraform/HCL text offline (#49).

    Files are supplied as text; nothing is planned or applied and no provider
    is contacted. With `engagement_id`, findings are ledgered on `host`
    scope-enforced; out-of-scope hosts are skipped and reported. Sandbox
    returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.iac_scan import analyze, sandbox_result, to_ledger as to_vuln_ledger

    if not req.files and not req.bundle:
        raise HTTPException(
            status_code=400,
            detail="at least one of bundle or files is required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(files=req.files, bundle=req.bundle)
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
    return IacScanResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/dns-mail-hygiene", response_model=DnsMailHygieneResult)
def dns_mail_hygiene(req: DnsMailHygieneRequest) -> DnsMailHygieneResult:
    """Audit supplied SPF/DKIM/DMARC/CAA records (offline).

    `domains` is operator-supplied record metadata: `{domain, txt, dmarc, dkim,
    caa}` where `txt` holds the domain's TXT rows, `dmarc` the `_dmarc` TXT
    rows, `dkim` `{selector, record}` rows and `caa` the CAA values. Missing,
    duplicated, permissive and weak records are reported; record values are
    never echoed. Findings are ledgered on the labeled host when
    `engagement_id` is set (scope-enforced). No resolver is queried; sandbox
    returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.dns_mail_hygiene import analyze, sandbox_result, to_ledger

    if not req.domains:
        raise HTTPException(status_code=400, detail="domains required")
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(req.domains)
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
    return DnsMailHygieneResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )


@router.post("/ntlm-relay-plan", response_model=NtlmRelayPlanResult)
def ntlm_relay_plan(req: NtlmRelayPlanRequest) -> NtlmRelayPlanResult:
    """Build the offline, receipt-only NTLM relay lab plan (Next up).

    Renders mitm6 + ntlmrelayx + secretsdump argv, the ntlmrelayx target file,
    per-step cancellation commands and a receipt-only execution seam. Nothing
    runs or is written and credential material is never accepted or echoed.
    With `engagement_id`, lab-escape issues (public targets/DC) are ledgered on
    `host` scope-enforced; out-of-scope hosts are skipped and reported. Sandbox
    returns canned data.
    """
    from services import sandbox as sandbox_mode
    from services.ntlm_relay_plan import (
        analyze,
        sandbox_result,
        to_ledger as to_vuln_ledger,
    )

    if not (req.domain or "").strip() or not req.targets:
        raise HTTPException(
            status_code=400,
            detail="domain and at least one explicit target are required",
        )
    host = (req.host or "127.0.0.1").strip() or "127.0.0.1"
    if sandbox_mode.enabled():
        result = sandbox_result()
    else:
        try:
            result = analyze(
                interface=req.interface,
                domain=req.domain,
                dc_ip=req.dc_ip,
                targets=req.targets,
                timeout_seconds=req.timeout_seconds,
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
    return NtlmRelayPlanResult(
        **{
            **result,
            "ingested": ingested,
            "skipped_out_of_scope": skipped,
        }
    )
