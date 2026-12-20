# h4k API schemas
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class ScanMode(StrEnum):
    stealth = "stealth"
    tor = "tor"
    overt = "overt"


class ScanDepth(StrEnum):
    """Port breadth. Separate from ScanMode, which controls *how* we probe.

    Only `full` enumerates all 65535 TCP ports; quick/standard are partial
    sweeps and are reported as such (`Coverage.complete` is false).
    """

    quick = "quick"  # top 100
    standard = "standard"  # top 1000
    full = "full"  # 1-65535


class Coverage(BaseModel):
    """What the port scan actually enumerated. Attached to every report so a
    partial sweep is never presented as a complete one."""

    depth: str = "standard"
    ports_spec: str = "top-1000"
    max_ports: int = 1000
    complete: bool = False


class ScanRequest(BaseModel):
    target: str  # IP, domain, or CIDR
    mode: ScanMode = ScanMode.overt
    do_dns_recon: bool = True
    do_vuln_scan: bool = True
    # OPT-IN only: attempt default/known credentials against fingerprinted
    # services. Off by default. When enabled, `open_sessions` controls whether
    # a successful login opens an interactive session (default: verify only).
    try_default_creds: bool = False
    open_sessions: bool = False
    # OPT-IN: after scanning, attempt active exploitation (metasploit exploits)
    # against discovered services. Defaults off.
    do_attack: bool = False
    # Port breadth, independent of `mode`. Anything but "full" is a PARTIAL
    # sweep and the report will carry coverage.complete=false.
    depth: ScanDepth = ScanDepth.standard


class DeepAttackRequest(BaseModel):
    """Deeper, separately-opted-in toolkit sweep (brute force, web vuln, smb,
    dns) using classic non-Metasploit tools. Distinct from the scan flag."""

    target: str
    host: str | None = None  # specific host (defaults to target address)
    services: list[str] = []  # ssh/http/smb/dns/...
    mode: ScanMode = ScanMode.overt


class ToolkitResult(BaseModel):
    tool: str
    host: str
    service: str = ""
    stdout: str = ""
    stderr: str = ""
    rc: int | None = None
    elapsed: float = 0.0
    # A timed-out tool keeps its partial output: a brute force that found a
    # hit before the deadline must not have the hit thrown away.
    timed_out: bool = False
    status: str = "ok"  # ok | timeout | missing | error


class AttackRequest(BaseModel):
    target: str
    mode: ScanMode = ScanMode.overt
    host: str | None = None  # specific host to attack, else all
    services: list[str] = []  # services to attack (ssh/http/smb/...)
    open_sessions: bool = False
    # an operator triaging a specific finding can name the module and port
    # instead of letting the service->module heuristic choose; both optional.
    module: str | None = None
    port: int | None = None
    # Module-specific options (e.g. USER_FILE for ssh_brute, URI for an HTTP
    # exploit). Only options the chosen module actually declares are passed
    # through, so this cannot smuggle arbitrary settings into Metasploit.
    options: dict[str, Any] = {}
    # Check-only dry run: run the module's `check` (version/cred probing,
    # no exploitation) and report vulnerable/safe/unknown. Used to confirm
    # a finding before firing.
    check_only: bool = False


class FuzzRequest(BaseModel):
    """LAB-ONLY: mutate inputs to a service you OWN to surface bug candidates."""

    target: str
    host: str | None = None  # default = target address
    service: str = "http"  # currently http vector
    port: int | None = None  # default 80/443 by scheme
    scheme: str = "http"
    # Bounded on purpose: an unbounded iteration count is a self-inflicted
    # DoS against the operator's own target (and this API's worker). The
    # ceiling is generous but finite.
    iterations: int = Field(default=200, ge=1, le=200_000)
    timeout: float = Field(default=3.0, gt=0, le=60.0)


class VulnLeadsRequest(BaseModel):
    """Scan discovered services for outdated/EOL/beta version leads."""

    target: str


class Service(BaseModel):
    port: int
    proto: str = "tcp"
    service: str | None = None
    state: str | None = None
    info: str | None = None


class Host(BaseModel):
    address: str
    hostname: str | None = None
    os: str | None = None
    state: str | None = None
    services: list[Service] = []


class Vuln(BaseModel):
    name: str
    refs: list[str] = []
    port: int | None = None
    info: str | None = None


class Recommendation(BaseModel):
    rank: int
    title: str
    module: str | None = None
    why: str
    difficulty: str
    refs: list[str] = []


class Credential(BaseModel):
    vendor: str = "common"
    service: str
    host: str
    port: int | None = None
    user: str
    password: str
    module: str | None = None
    verified: bool = False
    note: str | None = None


class Fingerprint(BaseModel):
    host: str
    vendor: str | None = None
    model: str | None = None
    os: str | None = None
    version: str | None = None
    product: str | None = None
    technology: list[str] = []
    source: list[str] = []


class Attack(BaseModel):
    host: str
    service: str
    port: int | None = None
    module: str
    result: str  # success | failed | skipped | error
    detail: str = ""
    session_id: int | None = None
    credential: str | None = None


class SecurityAssessment(BaseModel):
    """Educated, traceroute-derived guess at the security posture of a host."""

    host: str
    level: str  # high | medium | low | unknown
    score: float  # 0-100 (higher = more exposed/better target)
    signals: list[str] = []
    rationale: list[str] = []
    confidence: str = "low"  # low | medium | high


class VersionLead(BaseModel):
    """A 'likely-unpatched / EOL / unusual build' lead from a service banner."""

    host: str
    service: str
    version: str
    product: str
    level: str  # eol | old | beta | unusual | unknown
    reason: str
    cve_link: str | None = None


class FuzzCandidate(BaseModel):
    """A potential bug candidate from lab fuzzing (for responsible disclosure)."""

    host: str
    service: str
    vector: str  # e.g. "GET /", "POST /login", "HTTP header X-Foo"
    signal: str  # teardown | server_error | hang | resource | anomaly
    repro: str  # the exact mutated request to reproduce
    evidence: str = ""  # response tail / error text
    severity: str = "low"  # low | medium | high
    note: str = ""


class FuzzResult(BaseModel):
    host: str
    service: str
    port: int | None = None
    vector: str
    signal: str
    repro: str
    evidence: str = ""
    payload_mutated: bool = True
    sanitizer: dict[str, Any] = {}  # replay recipe + plausible bug classes


class BisectRequest(BaseModel):
    """Halve a crashing input to its minimal trigger (Backlog #59)."""

    input: str | None = None
    input_b64: str | None = None
    marker: str = ""
    url: str = ""
    method: str = "POST"
    status_ge: int = 500
    max_rounds: int = 64
    timeout: float = 2.0


class BisectResult(BaseModel):
    __test__ = False  # not a pytest test class despite the name

    mode: str = "marker"
    minimal: str = ""
    minimal_b64: str = ""
    original_size: int = 0
    minimal_size: int = 0
    reduced: bool = False
    rounds: int = 0
    trace: list[dict[str, Any]] = []
    note: str = ""


class Report(BaseModel):
    target: str
    mode: ScanMode
    created_at: str
    hosts: list[Host] = []
    vulns: list[Vuln] = []
    recommendations: list[Recommendation] = []
    notes: list[str] = []
    raw: dict[str, Any] | None = None
    fingerprints: list[Fingerprint] = []
    credentials: list[Credential] = []
    attacks: list[Attack] = []
    security: list[SecurityAssessment] = []
    log: list[str] = []
    coverage: Coverage | None = None


class Job(BaseModel):
    id: str
    status: str  # queued | running | done | error | aborted
    progress: float | None = None
    message: str = ""
    report: Report | None = None
    error: str | None = None
    cached: bool = False
    # Without these, response_model filtering drops them and the UI's
    # incremental log tail is dead code.
    log: list[str] = []
    created: str | None = None
    updated: str | None = None
    # so a client that holds only a job id can still say what it is scanning
    target: str | None = None
    # job family type injected by _job_summary for the monitor
    type: str | None = None


class Neighbor(BaseModel):
    ip: str
    mac: str | None = None
    vendor: str | None = None
    hostname: str | None = None


class ScanSummary(BaseModel):
    target: str
    mode: ScanMode
    status: str
    created_at: str
    cached: bool = False


class ExportResult(BaseModel):
    job_id: str
    formats: list[str] = []
    filenames: dict[str, str] = {}


class SourceScanRequest(BaseModel):
    """Analyze a software project for vulnerabilities. One of:
    `git_url` to clone, or an uploaded archive (multipart file)."""

    git_url: str | None = None
    name: str = "source"


class SourceFinding(BaseModel):
    rule_id: str
    name: str
    severity: str  # low | medium | high | critical
    cwe: str
    file: str
    line: int
    code: str = ""
    description: str = ""
    sanitizer: dict[str, Any] = {}  # flags + expected trace to confirm/refute


class SourceScanResult(BaseModel):
    name: str
    root: str = ""
    files_scanned: int = 0
    findings: list[SourceFinding] = []


# ---- Rule CI gate ----
class CiGateRequest(BaseModel):
    """Fail a CI run on high-severity SAST (pasted h4k findings)."""

    findings: list[Any]
    fail_on: str = "high"
    ignore_rule_ids: list[str] = Field(default_factory=list)


class CiGateResult(BaseModel):
    passed: bool = True
    threshold: str = "high"
    counts: dict[str, int] = {}
    evaluated: int = 0
    blocking: list[dict[str, Any]] = []
    blocking_count: int = 0
    ignored: list[dict[str, Any]] = []
    ignored_count: int = 0
    sandbox: bool = False


# ---- Delta SAST ----
class SastDeltaRequest(BaseModel):
    """Diff-only findings per PR (baseline = main, current = the PR)."""

    baseline: list[Any] = Field(default_factory=list)
    current: list[Any] = Field(default_factory=list)
    move_tolerance: int = 3


class SastDeltaResult(BaseModel):
    new: list[dict[str, Any]] = []
    new_count: int = 0
    fixed: list[dict[str, Any]] = []
    fixed_count: int = 0
    moved: list[dict[str, Any]] = []
    moved_count: int = 0
    unchanged_count: int = 0
    baseline_count: int = 0
    current_count: int = 0
    move_tolerance: int = 3
    sandbox: bool = False


# ---- Inline suppress ----
class SuppressMatchRequest(BaseModel):
    """NOSAST with expiry + owner (offline; pasted sources or file list)."""

    bundle: str = ""
    files: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[Any] = Field(default_factory=list)


class SuppressMatchResult(BaseModel):
    suppressed: list[dict[str, Any]] = []
    suppressed_count: int = 0
    active: list[dict[str, Any]] = []
    active_count: int = 0
    expired: list[dict[str, Any]] = []
    expired_count: int = 0
    directives: int = 0
    sandbox: bool = False


# ---- Verify-fix retest ----
class VerifyFixRequest(BaseModel):
    """Retest baseline against a rescan (+ optional older snapshots)."""

    baseline: list[Any] = Field(default_factory=list)
    current: list[Any] = Field(default_factory=list)
    history: list[Any] = Field(default_factory=list)


class VerifyFixResult(BaseModel):
    persists: list[dict[str, Any]] = []
    persists_count: int = 0
    fixed: list[dict[str, Any]] = []
    fixed_count: int = 0
    new: list[dict[str, Any]] = []
    new_count: int = 0
    flaky: list[dict[str, Any]] = []
    flaky_count: int = 0
    suppressed_count: int = 0
    duplicates_dropped: int = 0
    baseline_count: int = 0
    current_count: int = 0
    sandbox: bool = False


# ---- SARIF import/export ----
class SarifExportRequest(BaseModel):
    """Export h4k findings to SARIF 2.1.0 (`findings` are SourceFinding dicts)."""

    findings: list[dict[str, Any]] = []
    tool_name: str = "h4k-sast"


class SarifImportRequest(BaseModel):
    """Import outside SARIF (e.g. Semgrep `--sarif`) into h4k findings."""

    sarif: dict[str, Any] | str = Field(default_factory=dict)


class SarifImportResult(BaseModel):
    findings: list[SourceFinding] = []
    finding_count: int = 0
    skipped: int = 0
    errors: list[str] = []
    tool: str = ""


# ---- Sanitizer diff ----
class SanitizerDiffRequest(BaseModel):
    """Sanitizer diff request (offline; pasted report text only)."""

    report: str = ""


class SanitizerDiffResult(BaseModel):
    detected: str = "unknown"
    bug_class: str = "unknown"
    summary: str = ""
    cwe: str = ""
    cwe_name: str = ""
    frames: list[str] = []
    matrix: list[dict[str, Any]] = []
    blind_spots: list[str] = []
    recommendation: dict[str, Any] = {}
    sandbox: bool = False


class SourceExploitRequest(BaseModel):
    """Generate a proof-of-concept skeleton for a finding (disclosure only)."""

    rule_id: str
    finding: SourceFinding | None = None


class ScaResult(BaseModel):
    cves: list[str] = []
    vulnerabilities: list[dict] = []
    packages: list[str] = []
    sbom_available: bool = False
    secrets: list[dict] = []
    licenses: list[dict] = []


class TriageRequest(BaseModel):
    """Analyze a fuzzer crash candidate or SAST finding into a triage."""

    candidate: str = ""
    finding: SourceFinding | None = None


class TriageResult(BaseModel):
    candidate: str
    bug_class: str
    cwe: str
    minimized_trigger: str
    suggested_patch: str
    steps: list[str] = []
    # True only when the trigger was genuinely reduced; otherwise
    # minimized_trigger is the untouched candidate and minimize_note says why.
    minimized: bool = False
    minimize_note: str = ""


class AiRequest(BaseModel):
    """Ask the configured LLM for root-cause + patch-candidate on this input."""

    text: str
    model: str | None = None  # optional Ollama model override


class AiResult(BaseModel):
    ok: bool
    provider: str = ""
    raw: str = ""
    error: str | None = None


class AiLoopResult(BaseModel):
    ok: bool
    provider: str = ""
    raw: str = ""
    error: str | None = None
    parsed: dict[str, str] = {}


class CustomRuleRequest(BaseModel):
    """Author & test a custom Semgrep-style rule."""

    rule_id: str
    name: str
    severity: str = "medium"  # low | medium | high | critical
    languages: list[str] = ["python"]
    pattern: str
    message: str = ""
    cwe: str = "CWE-710"
    test_code: str = ""  # sample code to validate the rule against


class EngagementRequest(BaseModel):
    """Create an engagement. `scope` is the authorized IP/CIDR list and is
    enforced on every write and every replayed login attempt — it is the
    boundary, not a label."""

    name: str
    scope: list[str]
    notes: str = ""


class PropagateRequest(BaseModel):
    """OPT-IN: replay credentials already verified in this engagement against
    other in-scope services. Off by default; never invents new candidates."""

    open_sessions: bool = False
    max_attempts: int = 500
    max_per_user: int = 25
    jitter_max: float = 0.0


class NmapImportRequest(BaseModel):
    """Pasted ``nmap -oX`` XML to fold into an engagement asset graph."""

    xml: str


# ---- CTF / lab toolkit schemas -------------------------------------------
# These wrap the opt-in tools (ZAP, John, aircrack, tshark, NSE, container
# escape, lateral, DB interrogation). They run only when explicitly called.


class ZapRequest(BaseModel):
    """OWASP ZAP web application scan request."""

    target: str  # URL to scan
    mode: str = "full"  # full | spider | active


class ZapResult(BaseModel):
    target: str = ""
    alerts: list[dict[str, Any]] = []
    alert_count: int = 0
    high_risk: list[dict[str, Any]] = []
    medium_risk: list[dict[str, Any]] = []
    report_html: str = ""


class JohnRequest(BaseModel):
    """John the Ripper hash cracking request."""

    hashes: list[str] | str  # hash or list of hashes
    formats: list[str] | None = None  # auto-detect if None
    wordlist: str | None = None
    max_time_per_format: int = Field(default=60, ge=1, le=36_000)


class JohnResult(BaseModel):
    total: int = 0
    cracked: list[dict[str, Any]] = []
    by_format: dict[str, list[dict[str, Any]]] = {}
    formats_tried: list[str] = []
    remaining: list[str] = []


class AircrackRequest(BaseModel):
    """Aircrack-ng wireless assessment request."""

    interface: str  # wireless interface (put into monitor mode)
    target_essid: str | None = None  # specific ESSID to target
    wordlist: str | None = None
    capture_duration: int = 60  # handshake capture duration


class AircrackResult(BaseModel):
    interface: str = ""
    networks: list[dict[str, Any]] = []
    handshakes: list[dict[str, Any]] = []
    error: str | None = None


class TsharkRequest(BaseModel):
    """Tshark packet capture/analysis request (one of pcap_file/interface)."""

    pcap_file: str | None = None  # existing pcap to analyze
    interface: str | None = None  # live capture interface
    duration: int = 60  # live capture duration
    filter: str | None = None  # capture/display filter


class TsharkResult(BaseModel):
    file: str = ""
    stats: str = ""
    flows: dict[str, Any] = {}
    credentials: dict[str, Any] = {}
    anomalies: dict[str, Any] = {}
    extracted_files: dict[str, Any] = {}


class NmapNSERequest(BaseModel):
    """Enhanced Nmap with NSE scripts."""

    target: str
    scripts: str = "vuln,auth,default"  # NSE script categories
    timing: str = "T4"
    ports: str | None = None  # e.g., "1-1000" or "22,80,443"


class NmapNSEResult(BaseModel):
    target: str
    tool: dict[str, Any] = {}


class TlsFingerprintRequest(BaseModel):
    """Active TLS fingerprint of one host you own (opt-in)."""

    target: str
    ports: list[int] | None = None  # defaults to 443/8443/9443
    timeout: float = Field(default=10.0, gt=0, le=60.0)
    watchlist: list[str] | None = None  # known-bad fingerprints (exact match)


class TlsFingerprintResult(BaseModel):
    host: str = ""
    ports: list[int] = []
    probes: list[dict[str, Any]] = []
    fingerprints: list[str] = []
    lead_count: int = 0
    sandbox: bool = False


class TlsInventoryRequest(BaseModel):
    """TLS cert inventory over host[:port] targets you own (opt-in)."""

    targets: list[str] = []
    timeout: float = Field(default=10.0, gt=0, le=60.0)
    watchlist: list[str] | None = None  # known-bad fingerprints (exact match)
    engagement_id: str | None = None  # ledger expiry/weak/self-signed leads


class TlsInventoryResult(BaseModel):
    targets: list[str] = []
    entries: list[dict[str, Any]] = []
    count: int = 0
    lead_count: int = 0
    fingerprints: list[str] = []
    ingested: int = 0
    skipped_out_of_scope: list[str] = []
    sandbox: bool = False


class TlsInventoryDigestRequest(BaseModel):
    """Offline TLS certificate inventory digest request.

    ``inventory`` accepts a saved ``POST /api/tls/inventory`` result
    (``{"entries": [...]}``), a bare entry list, raw JSON text, a content
    envelope or ``None``. Nothing is probed, stored or contacted.
    """

    inventory: str | list[Any] | dict[str, Any] | None = None
    label: str = ""


class KerberosRoastRequest(BaseModel):
    """AS-REP / Kerberos roast request (explicit, opt-in)."""

    domain: str
    dc_ip: str | None = None
    users: list[str] | None = None  # asrep: accounts to request
    user: str | None = None  # kerberoast: one valid account
    password: str | None = None
    crack: bool = False  # hand hashes to John (explicit second step)
    wordlist: str | None = None
    max_time: int = Field(default=60, ge=1, le=3600)


class KerberosRoastResult(BaseModel):
    kind: str = ""
    hashes: list[str] = []
    hash_count: int = 0
    cracked: list[dict[str, Any]] = []
    stdout: str = ""
    stderr: str = ""
    rc: int | None = None
    success: bool = False
    timed_out: bool = False


class SmbSharesRequest(BaseModel):
    """Read-only SMB share enumeration (null session default, opt-in)."""

    target: str
    user: str = ""
    password: str = ""
    # engagement_id opts into the ledger: shares recorded per host.
    engagement_id: str | None = None


class SmbSharesResult(BaseModel):
    target: str = ""
    shares: list[dict[str, Any]] = []
    count: int = 0
    tools: list[dict[str, Any]] = []
    success: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


class SmbSharesDeltaRequest(BaseModel):
    """Two stored SMB share-ledger snapshots to diff offline.

    Each side is a list of share rows, a saved `GET /api/engagement/{id}/shares`
    envelope (`{"shares": [...]}`), a share-ledger digest report
    (`{"rows": [...]}`), raw JSON text, a content envelope or `None` for an
    empty snapshot. Nothing is stored or contacted.
    """

    before: str | list[dict[str, Any]] | dict[str, Any] | None = None
    after: str | list[dict[str, Any]] | dict[str, Any] | None = None


class SnmpAuditRequest(BaseModel):
    """Offline SNMP community and walk hygiene audit (operator-supplied).

    ``observations`` is a JSON list/object or the line form
    (``version=2c access=read-write community=public`` plus numeric OIDs).
    Nothing in this request is sent to ``host``.
    """

    host: str = "127.0.0.1"
    port: int = Field(default=161, ge=1, le=65535)
    observations: Any = None
    engagement_id: str | None = None


class SnmpAuditResult(BaseModel):
    host: str = ""
    port: int = 161
    observations: int = 0
    varbinds: int = 0
    values_ignored: int = 0
    unclassified_oids: int = 0
    summaries: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    finding_count: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    score: int = 100
    hardened: bool = True
    recommendations: list[str] = Field(default_factory=list)
    issues: list[str] = Field(default_factory=list)
    read_only: bool = True
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)


class NiktoRequest(BaseModel):
    """Standalone nikto web vulnerability scan."""

    target: str  # URL or host to scan
    maxtime: int = 120  # per-host budget in seconds
    tuning: str | None = None  # nikto -Tuning value, e.g. "x"


class NiktoResult(BaseModel):
    target: str
    tool: dict[str, Any] = {}


class GobusterRequest(BaseModel):
    """Standalone gobuster content discovery."""

    target: str  # base URL
    wordlist: str | None = None  # defaults to the bundled common list
    mode: str = "dir"  # dir | dns | vhost | fuzz
    threads: int = 10
    extensions: str | None = None  # e.g. "php,html"


class GobusterResult(BaseModel):
    target: str
    tool: dict[str, Any] = {}


class FfufRequest(BaseModel):
    """Standalone ffuf content discovery (opt-in, scope-checked)."""

    target: str  # base URL or host
    wordlist: str | None = None  # defaults to the curated ffuf wordlist
    extensions: str | None = None  # e.g. "php,html"
    match_codes: str | None = None  # defaults to curated 200,204,301,302,307,401,403
    threads: int = 10
    engagement_id: str | None = None


class FfufResult(BaseModel):
    target: str = ""
    host: str = ""
    wordlist: str = ""
    extensions: str = ""
    match_codes: str = ""
    discoveries: list[dict[str, Any]] = Field(default_factory=list)
    discovery_count: int = 0
    tool: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)


class WpscanRequest(BaseModel):
    """Standalone WPScan WordPress assessment (opt-in, scope-checked)."""

    target: str  # base URL or host
    enumerate: str | None = None  # wpscan --enumerate, defaults to vp,vt,u
    threads: int = 5
    plugins_detection: str | None = None  # passive | mixed | aggressive
    engagement_id: str | None = None


class WpscanResult(BaseModel):
    target: str = ""
    host: str = ""
    enumerate: str = ""
    plugins_detection: str = "passive"
    version: str | None = None
    plugins: list[dict[str, Any]] = Field(default_factory=list)
    themes: list[dict[str, Any]] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    interesting_findings: list[dict[str, Any]] = Field(default_factory=list)
    vulnerabilities: list[dict[str, Any]] = Field(default_factory=list)
    plugin_count: int = 0
    theme_count: int = 0
    user_count: int = 0
    interesting_count: int = 0
    vulnerability_count: int = 0
    tool: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)


class ContainerEscapeResult(BaseModel):
    capabilities: list[str] = []
    dangerous_caps: list[str] = []
    mounts: list[str] = []
    dangerous_mounts: list[str] = []
    cgroup_path: str = ""
    is_privileged: bool = False
    vectors: list[dict[str, Any]] = []


class LateralRequest(BaseModel):
    cidr: str = "192.168.1.0/24"


class DBInterrogateRequest(BaseModel):
    target: str = "127.0.0.1"


class FireTVRequest(BaseModel):
    """Fire TV / Android TV assessment request (one target, one action)."""

    target: str = ""  # IP or hostname of the TV (empty for mdns/ssdp sweeps)
    port: int = 5555  # ADB port
    command: str | None = None  # shell: command string
    key: str | None = None  # keyevent: KEYCODE name or 0-255
    code: str | None = None  # pair: 6-digit on-screen pairing code
    remote: str | None = None  # pull: remote path on the TV
    local: str | None = None  # pull: local name / install: local APK path
    lines: int = 200  # logcat: recent line count
    queries: list[str] | None = None  # mdns: service types to ask for
    engagement_id: str | None = None  # mdns/ssdp: persist sweep as assets


class FireTVResult(BaseModel):
    target: str = ""
    action: str = ""
    success: bool = False
    output: str = ""
    detail: dict[str, Any] = {}
    error: str | None = None


# ---- Spider ----
class SpiderRequest(BaseModel):
    """Lightweight DAST spider (opt-in): depth-bounded same-origin crawl."""

    target: str
    max_depth: int = Field(default=2, ge=0, le=5)
    max_pages: int = Field(default=50, ge=1, le=500)
    auth_header: str | None = None  # e.g. "Bearer <token>"
    auth_cookie: str | None = None  # e.g. "session=abc"
    # engagement_id opts into the ledger: discovered in-scope hosts recorded.
    engagement_id: str | None = None


class SpiderResult(BaseModel):
    target: str = ""
    origin: str = ""
    pages: list[dict[str, Any]] = []
    forms: list[dict[str, Any]] = []
    page_count: int = 0
    form_count: int = 0
    external: list[str] = []
    external_count: int = 0
    auth_used: bool = False
    ingested_assets: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Nuclei ----
class NucleiRequest(BaseModel):
    """Nuclei template-based vulnerability scan request (opt-in)."""

    target: str
    templates: list[str] | None = None
    severity: str | None = None
    # offline=True runs only the bundled templates (no network fetch).
    offline: bool = False
    # engagement_id opts into the ledger: findings are recorded as vulns
    # in that engagement (scope-enforced, out-of-scope hosts skipped).
    engagement_id: str | None = None
    options: dict[str, Any] = Field(default_factory=dict)


class NucleiResult(BaseModel):
    target: str = ""
    findings: list[dict[str, Any]] = []
    finding_count: int = 0
    stdout: str = ""
    stderr: str = ""
    rc: int | None = None
    success: bool = False
    timed_out: bool = False
    offline: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- JWT tester ----
class JwtTestRequest(BaseModel):
    """JWT tester request (lab-only, explicit pasted token).

    Without `url` this is a pure offline audit (+ optional capped
    crack). With `url` + `authed_marker` the confusion mutants are
    replayed at that endpoint. `confusion_key` (e.g. an RSA public
    key) is tried as an HMAC secret for alg-confusion.
    """

    token: str
    url: str | None = None
    authed_marker: str | None = None
    confusion_key: str | None = None
    wordlist: list[str] | None = None
    crack: bool = True
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class JwtTestResult(BaseModel):
    url: str = ""
    audit: dict[str, Any] = {}
    probes: list[dict[str, Any]] = []
    probe_count: int = 0
    findings: list[dict[str, Any]] = []
    finding_count: int = 0
    clean: bool = True
    note: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Cloud metadata SSRF pack ----
class SsrfProbeRequest(BaseModel):
    """SSRF metadata probe request (opt-in, explicit lab target)."""

    target: str
    param: str = "url"
    method: str = "GET"
    payloads: list[str] | None = None
    engagement_id: str | None = None


class SsrfProbeResult(BaseModel):
    target: str = ""
    param: str = "url"
    method: str = "GET"
    baseline: dict[str, Any] = {}
    probes: list[dict[str, Any]] = []
    probe_count: int = 0
    vulnerable: list[str] = []
    vulnerable_count: int = 0
    at_risk: bool = False
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- K8s RBAC audit ----
class RbacAuditRequest(BaseModel):
    """K8s RBAC audit request (offline analysis of pasted manifests).

    `host` labels the engagement ledger entry — analysis never contacts
    a cluster.
    """

    documents: list[str] = []
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class RbacAuditResult(BaseModel):
    host: str = ""
    parsed: int = 0
    errors: list[str] = []
    findings: list[dict[str, Any]] = []
    finding_count: int = 0
    risky: bool = True
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Kubelet audit ----
class KubeletAuditRequest(BaseModel):
    """Kubelet unauth audit request (read-only GETs, explicit target)."""

    host: str = "127.0.0.1"
    port: int = 10250
    engagement_id: str | None = None


class KubeletAuditResult(BaseModel):
    host: str = ""
    port: int = 10250
    reachable: bool = False
    checks: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    finding_count: int = 0
    secure: bool = True
    sandbox: bool = False
    note: str = ""
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Docker socket guard (#47) ----
class DockerGuardRequest(BaseModel):
    """Runtime exposure audit request (read-only, offline snapshot optional).

    With no `snapshot`, the API stats well-known daemon socket paths, checks
    this process's group ids and reads `DOCKER_HOST`. Supplying `snapshot`
    audits that structure instead, so another machine can be reviewed
    deterministically. Nothing here contacts a daemon.
    """

    host: str = "127.0.0.1"
    snapshot: Any = None
    engagement_id: str | None = None


class DockerGuardResult(BaseModel):
    host: str = ""
    sockets: list[dict[str, Any]] = Field(default_factory=list)
    socket_count: int = 0
    present_count: int = 0
    docker_group_member: bool = False
    docker_host: str = ""
    daemon_hosts: list[str] = Field(default_factory=list)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    finding_count: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    score: int = 100
    guarded: bool = True
    recommendations: list[str] = Field(default_factory=list)
    read_only: bool = True
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)


# ---- SQLMap ----
class SqlmapRequest(BaseModel):
    """SQLMap automated SQL injection scan request."""

    url: str
    options: dict[str, Any] = Field(default_factory=dict)


class SqlmapResult(BaseModel):
    url: str = ""
    findings: list[dict[str, Any]] = []
    stdout: str = ""
    stderr: str = ""
    rc: int | None = None
    success: bool = False
    timed_out: bool = False


class SqlmapTamperRequest(BaseModel):
    """Explicit tamper-aware SQLMap scan (opt-in)."""

    url: str
    tampers: list[str] = Field(default_factory=list)
    options: dict[str, Any] = Field(default_factory=dict)


class SqlmapDumpRequest(BaseModel):
    """Explicit dump: parse tables → ledger flags + UNVERIFIED creds."""

    url: str
    tampers: list[str] = Field(default_factory=list)
    database: str | None = None
    tables: list[str] | None = None
    host: str | None = None  # attribute loot to this host
    engagement_id: str | None = None
    timeout: int = Field(default=300, ge=1, le=3600)


class SqlmapDumpResult(BaseModel):
    url: str = ""
    tables: list[dict[str, Any]] = []
    flags: list[str] = []
    credentials: list[dict[str, Any]] = []
    ingested: dict[str, int] = Field(
        default_factory=lambda: {"flags": 0, "credentials": 0}
    )
    skipped_out_of_scope: list[str] = []
    stdout: str = ""
    success: bool = False
    sandbox: bool = False


# ---- AD Tools ----
class ADBloodhoundRequest(BaseModel):
    domain: str
    username: str
    password: str
    options: dict[str, Any] = Field(default_factory=dict)


class ADMitm6Request(BaseModel):
    interface: str
    options: dict[str, Any] = Field(default_factory=dict)


class ADResponderRequest(BaseModel):
    interface: str
    options: dict[str, Any] = Field(default_factory=dict)


# ---- Ollama Exploit ----


class OllamaResult(BaseModel):
    """Result from Ollama exploit/discover operations."""

    ollama_detected: bool = False
    auth_bypass: bool = False
    tool_calling_available: bool = False
    models: list[dict[str, Any]] = Field(default_factory=list)
    dangerous_capabilities: list[dict[str, Any]] = Field(default_factory=list)
    recommendations: list[dict[str, Any]] = Field(default_factory=list)
    error: str | None = None


class OllamaRceResult(BaseModel):
    """Result from Ollama tool-calling RCE execution."""

    target: str
    port: int
    command: str
    stdout: str = ""
    stderr: str = ""
    rc: int = 0
    error: str | None = None
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)


# ---- API improvements ----


class PaginatedJobs(BaseModel):
    """Paginated job list response."""

    jobs: list[Job]
    total: int
    active: int
    page: int
    per_page: int
    pages: int


class BatchScanRequest(BaseModel):
    """Scan multiple targets in one call."""

    targets: list[str]
    mode: ScanMode = ScanMode.overt
    depth: ScanDepth = ScanDepth.standard
    do_dns_recon: bool = False
    do_vuln_scan: bool = True
    try_default_creds: bool = False
    open_sessions: bool = False
    do_attack: bool = False


class BatchScanResult(BaseModel):
    """Result of a batch scan launch."""

    batch_id: str
    jobs: list[Job]
    launched: int
    message: str


class StreamEvent(BaseModel):
    """Server-Sent Event payload for job log streaming."""

    event: str  # "log" | "progress" | "status" | "complete"
    job_id: str
    data: dict[str, Any]


class HealthDetail(BaseModel):
    """Detailed health with component status."""

    status: str
    msf: dict[str, Any]
    jobs: dict[str, Any]
    cache_entries: int
    updater: str
    version: str


class ContainerFuzzRequest(BaseModel):
    """LAB-ONLY: mutate inputs to container surfaces you OWN.

    surface docker = local Engine API over the unix socket; kubelet =
    TLS API on target:10250; grpc = containerd framing over its socket;
    http = generic endpoint list (CAD-worker style). Read-only GET
    endpoints unless allow_mutating opts into POST shapes.
    """

    surface: str = "docker"  # docker | kubelet | grpc | http
    target: str = "127.0.0.1"
    port: int | None = None  # preset default when omitted
    endpoints: list[str] | None = None  # override the preset endpoint list
    iterations: int = Field(default=200, ge=1, le=20_000)
    timeout: float = Field(default=3.0, gt=0, le=10.0)
    seed: int | None = None
    allow_mutating: bool = False  # include POST endpoint shapes


class ContainerFuzzResult(BaseModel):
    job_id: str = ""
    status: str = ""


# ---- Reachability filter ----
class ReachabilityRequest(BaseModel):
    """Import-graph dead-code triage (offline; pasted sources only).

    `bundle` holds sources as `=== path ===` blocks; `files` is the
    equivalent structured form. `entries` pins the roots; without it
    roots are guessed (`__main__` guards, main/app/index/cli names)
    and flagged as such. Advisory output only — nothing ledgers.
    """

    bundle: str = ""
    files: list[dict[str, str]] = Field(default_factory=list)
    entries: list[str] = Field(default_factory=list)


class ReachabilityResult(BaseModel):
    files: int = 0
    entries: list[str] = []
    entry_guessed: bool = True
    unknown_entries: list[str] = []
    edges: dict[str, list[str]] = {}
    reachable: list[str] = []
    reachable_count: int = 0
    unreachable: list[str] = []
    unreachable_count: int = 0
    unresolved: list[dict[str, str]] = []
    pruned_ratio: float = 0.0
    sandbox: bool = False


# ---- Taint rules pack ----
class TaintScanRequest(BaseModel):
    """Taint audit request (offline; pasted sources or explicit file list).

    `bundle` holds sources as `=== path ===` blocks; `files` is the
    equivalent structured form. `host` labels the engagement ledger.
    """

    bundle: str = ""
    files: list[dict[str, str]] = Field(default_factory=list)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class TaintScanResult(BaseModel):
    pack: str = "taint-pack"
    files: int = 0
    parsed: int = 0
    skipped: list[str] = []
    findings: list[dict[str, Any]] = []
    finding_count: int = 0
    clean: bool = True
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Vulnerable-dependency taint + VEX ----
class VulnVexRequest(BaseModel):
    """Correlate SCA findings with tainted sink paths and VEX statements.

    `dependencies` holds vulnerable components ({name|purl, version, cve|cves,
    severity, ...}); `bundle` (=== path === blocks) or `files` holds the
    sources. `justifications` holds operator not-affected assertions
    ({cve|package, reason, justification_type?}). All input stays in-process.
    """

    bundle: str = ""
    files: list[dict[str, str]] = Field(default_factory=list)
    dependencies: list[dict[str, Any]] = Field(default_factory=list)
    justifications: list[dict[str, Any]] = Field(default_factory=list)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class VulnVexResult(BaseModel):
    dependencies: int = 0
    packages: list[str] = []
    cves: list[str] = []
    matched_rules: int = 0
    affected: int = 0
    not_affected: int = 0
    under_investigation: int = 0
    paths: list[dict[str, Any]] = []
    path_count: int = 0
    statements: list[dict[str, Any]] = []
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Multi-lang SAST (Go + Rust) ----
class MultilangScanRequest(BaseModel):
    """Go+Rust source→sink audit (offline; pasted sources or file list)."""

    bundle: str = ""
    files: list[dict[str, str]] = Field(default_factory=list)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class MultilangScanResult(BaseModel):
    pack: str = "multilang-sast"
    files: int = 0
    parsed: int = 0
    skipped: list[str] = []
    findings: list[dict[str, Any]] = []
    finding_count: int = 0
    clean: bool = True
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Typosquat heuristics + SLSA provenance ingest ----
class SupplyChainRequest(BaseModel):
    """Typosquat heuristics + SLSA/build-info provenance ingest (offline).

    `packages` holds names, purls, or {name, ecosystem, version} objects;
    `provenance` holds SLSA/in-toto statements or plain build-info records.
    `allowlist` suppresses known-good package names. `host` labels the ledger.
    """

    packages: list[Any] = Field(default_factory=list)
    provenance: list[Any] = Field(default_factory=list)
    allowlist: list[str] = Field(default_factory=list)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class SupplyChainResult(BaseModel):
    package_count: int = 0
    suspicious_count: int = 0
    packages: list[dict[str, Any]] = []
    typosquats: list[dict[str, Any]] = []
    provenance_count: int = 0
    provenance_complete: int = 0
    provenance_partial: int = 0
    provenance_unknown: int = 0
    provenance: list[dict[str, Any]] = []
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Supply-chain policy: license gate + SBOM diff + pin bot ----
class SupplyChainPolicyRequest(BaseModel):
    """License gate + SBOM diff + pin bot over pasted dependency lists.

    `baseline` and `current` accept a dependency list or a CycloneDX-style
    object with `components`. Each dependency may carry name, version,
    ecosystem, license(s), cves and an optional `latest`/`resolved` version
    used only for pin suggestions. `deny_licenses`/`warn_licenses` extend the
    built-in policy; `allow_licenses` overrides it. `host` labels the ledger.
    """

    baseline: Any = Field(default_factory=list)
    current: Any = Field(default_factory=list)
    deny_licenses: list[str] = Field(default_factory=list)
    warn_licenses: list[str] = Field(default_factory=list)
    allow_licenses: list[str] = Field(default_factory=list)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class SupplyChainPolicyResult(BaseModel):
    baseline_count: int = 0
    current_count: int = 0
    policy: dict[str, list[str]] = Field(default_factory=dict)
    license_counts: dict[str, int] = Field(default_factory=dict)
    license_verdicts: list[dict[str, Any]] = []
    denied: list[dict[str, Any]] = []
    warned: list[dict[str, Any]] = []
    diff: dict[str, Any] = Field(default_factory=dict)
    pin_bot: list[dict[str, Any]] = []
    pin_count: int = 0
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Secret baseline + allowlist ----
class SecretsScanRequest(BaseModel):
    """Secret scan with baseline + allowlist noise reduction (offline).

    `bundle` holds sources as `=== path ===` blocks; `files` is the
    equivalent structured form. `baseline` accepts fingerprints or
    finding dicts. `allowlist` holds regexes (matched against path +
    line, recorded per suppression). `host` labels the ledger entry.
    """

    bundle: str = ""
    files: list[dict[str, str]] = Field(default_factory=list)
    baseline: list[Any] = Field(default_factory=list)
    allowlist: list[str] = Field(default_factory=list)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class SecretsScanResult(BaseModel):
    findings: list[dict[str, Any]] = []
    finding_count: int = 0
    new: list[dict[str, Any]] = []
    new_count: int = 0
    baselined: list[dict[str, Any]] = []
    baselined_count: int = 0
    allowlisted: list[dict[str, Any]] = []
    allowlisted_count: int = 0
    clean: bool = True
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Fuzz sharding ----
class ShardFuzzRequest(BaseModel):
    """LAB-ONLY: N workers over disjoint mutation slices, one merged registry."""

    target: str = ""
    host: str | None = None
    port: int | None = None
    scheme: str = "http"
    workers: int = Field(default=2, ge=1, le=8)
    iterations: int = Field(default=50, ge=1, le=2000)
    timeout: float = Field(default=3.0, gt=0, le=30.0)
    seed: int | None = None


class ShardFuzzResult(BaseModel):
    host: str = ""
    port: int = 0
    scheme: str = "http"
    workers: int = 0
    per_worker: int = 0
    iterations: int = 0
    candidates: list[dict[str, Any]] = []
    candidate_count: int = 0
    clean: bool = True
    worker_stats: list[dict[str, Any]] = []
    errors: list[str] = []
    sandbox: bool = False


# ---- AFL++ persistent harness handoff ----
class AflRunRequest(BaseModel):
    """Offline AFL++ handoff: harness render, stats parse, crash dedup.

    `stats` is the text of an AFL++ `fuzzer_stats` file and `crashes` is a
    list of `{repro, trace, signal?}` rows (a sanitizer trace makes a crash a
    confirmed bug; without one it stays an unconfirmed lead). Nothing is
    compiled, executed or read from disk.
    """

    target: str = ""
    stats: str = ""
    crashes: list[dict[str, Any]] = []
    iterations: int = Field(default=10000, ge=1, le=1_000_000)
    sanitizer: str = "address"
    host: str = ""
    service: str = "native"
    port: int | None = Field(default=None, ge=1, le=65535)
    vector: str = "afl-fuzz"


class AflRunResult(BaseModel):
    target: str = ""
    harness: dict[str, Any] = {}
    stats: dict[str, Any] | None = None
    crashes: list[dict[str, Any]] = []
    new_crashes: int = 0
    duplicate_crashes: int = 0
    registry: dict[str, Any] = {}
    errors: list[str] = []
    error_count: int = 0
    errors_truncated: bool = False
    sandbox: bool = False


# ---- Rate-limit-aware fuzz ----
class RateFuzzRequest(BaseModel):
    """LAB-ONLY: characterize one endpoint's throttling, politely.

    Bounded plain GETs with a cache-busting nonce; every 429 /
    Retry-After is honored with backoff + jitter and logged. Only the
    operator's `url` is ever requested.
    """

    url: str
    requests: int = Field(default=50, ge=1, le=200)
    timeout: float = Field(default=8.0, gt=0, le=30.0)
    max_backoff: float = Field(default=30.0, gt=0, le=120.0)
    engagement_id: str | None = None


class RateFuzzResult(BaseModel):
    url: str = ""
    requests: int = 0
    throttled: int = 0
    honored_waits: list[float] = []
    timeline: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    finding_count: int = 0
    clean: bool = True
    note: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Stateful fuzz ----
class StatefulFuzzRequest(BaseModel):
    """LAB-ONLY: login, then fuzz one authed flow step per iteration.

    `login_body` holds the lab credentials; `session_json_field`
    promotes one JSON field (e.g. `token`) to a Bearer token alongside
    all Set-Cookies. `flow` steps name query or `body:` fields to
    mutate. Only the operator's URLs are ever requested.
    """

    login_url: str
    login_method: str = "POST"
    login_body: dict[str, Any] = Field(default_factory=dict)
    login_headers: dict[str, str] = Field(default_factory=dict)
    session_json_field: str | None = None
    authed_marker: str | None = None
    flow: list[dict[str, Any]] = []
    iterations: int = Field(default=30, ge=1, le=200)
    timeout: float = Field(default=8.0, gt=0, le=30.0)
    profile: str | None = None
    engagement_id: str | None = None


class StatefulFuzzResult(BaseModel):
    steps: int = 0
    logins: int = 0
    iterations: int = 0
    candidates: list[dict[str, Any]] = []
    candidate_count: int = 0
    clean: bool = True
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Authenticated fuzz profiles ----
class FuzzProfileSave(BaseModel):
    """Save a named auth preset (headers + cookies, values stay server-side)."""

    name: str
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)


class FuzzProfile(BaseModel):
    name: str = ""
    headers: list[str] = []
    cookies: list[str] = []
    header_count: int = 0
    cookie_count: int = 0
    updated: float = 0.0


# ---- Shared corpus ----
class CorpusAddRequest(BaseModel):
    """Add one seed to the shared corpus (base64 bytes or plain text)."""

    data_b64: str | None = None
    data: str | None = None
    name: str = ""
    source: str = ""
    tags: list[str] = Field(default_factory=list)


class CorpusEntry(BaseModel):
    sha: str = ""
    name: str = ""
    size: int = 0
    source: str = ""
    tags: list[str] = []
    created: float = 0.0
    deduped: bool = False


class CorpusImportRequest(BaseModel):
    items: list[dict[str, Any]] = []
    source: str = ""


class CorpusDiffRequest(BaseModel):
    """Two corpus manifests to diff offline (seed bytes are never read).

    Each side is a `GET /api/corpus` envelope or a bare entry list. When
    `after` is omitted the router diffs against the live corpus; when `before`
    is omitted the baseline is treated as empty.
    """

    before: list[dict[str, Any]] | dict[str, Any] | None = None
    after: list[dict[str, Any]] | dict[str, Any] | None = None


class CorpusRetentionRequest(BaseModel):
    """A corpus manifest plus caps for a read-only keep/drop plan.

    `manifest` is a `GET /api/corpus` envelope or a bare entry list; when
    omitted the plan uses the live corpus. `order` is the eviction order
    (`oldest` drops oldest first, `newest` drops newest first). Nothing is
    deleted and no seed bytes are read.
    """

    manifest: list[dict[str, Any]] | dict[str, Any] | None = None
    max_entries: int | None = None
    max_bytes: int | None = None
    order: str = "oldest"


class FindingsCsvDeltaRequest(BaseModel):
    """Two findings CSV exports to diff offline (nothing is stored).

    Each side is the `GET /api/engagement/{id}/vulns/export` envelope
    (`{"content": "..."}`) or raw CSV text; `None` is an empty export. A row is
    keyed by `(host, finding)`, so the exports must carry those columns.
    """

    before: str | dict[str, Any] | None = None
    after: str | dict[str, Any] | None = None


class FindingsJsonDeltaRequest(BaseModel):
    """Two schema-versioned findings JSON exports to diff offline.

    Each side is the `GET /api/engagement/{id}/vulns/export?fmt=json`
    document/envelope, the saved JSON text (`{"content": "..."}` also works)
    or `None` for an empty export.
    """

    before: str | dict[str, Any] | None = None
    after: str | dict[str, Any] | None = None


class AssetInventoryDeltaRequest(BaseModel):
    """Two asset-inventory CSV exports to diff offline (nothing is stored).

    Each side is the `GET /api/engagement/{id}/assets/export` envelope
    (`{"content": "..."}`) or raw CSV text; `None` is an empty export. A row
    is keyed by `host`, so the exports must carry that column.
    """

    before: str | dict[str, Any] | None = None
    after: str | dict[str, Any] | None = None


class AssetInventoryDigestRequest(BaseModel):
    """Offline asset-inventory Markdown digest request.

    ``inventory`` accepts the saved `GET /api/engagement/{id}/assets/export`
    envelope (`{"content": "..."}`), raw CSV text, a list of per-host row
    objects or ``None`` for an empty inventory. Nothing is stored or fetched.
    """

    inventory: str | list[Any] | dict[str, Any] | None = None
    label: str = ""


class EngagementSnapshotDiffRequest(BaseModel):
    """Two exported engagement snapshots to diff offline (nothing is stored).

    Each side is a `GET /api/engagement/{id}/export` snapshot object, raw JSON
    text, a content envelope (`{"content": ...}`) or `None` for an empty
    snapshot. Optional path summaries (`{"summary": {"paths", "best_score",
    "footholds", "crown_jewels"}}` or the flat summary) supply attack-path
    count/score deltas; an embedded snapshot `paths` object is also honored.
    """

    before: str | dict[str, Any] | None = None
    after: str | dict[str, Any] | None = None
    before_paths: dict[str, Any] | None = None
    after_paths: dict[str, Any] | None = None


# ---- PCAP → deterministic seeds + opt-in replay (#60) ----
class PcapSeedRequest(BaseModel):
    """Paste a classic pcap as base64; replay is explicit and lab-only."""

    pcap_b64: str = ""
    replay: bool = False
    replay_host: str = ""
    replay_port: int | None = Field(default=None, ge=1, le=65535)
    seed_sha: str = ""
    timeout: float = Field(default=8.0, ge=0.5, le=30.0)


class PcapSeedFlow(BaseModel):
    key: str = ""
    proto: str = "tcp"
    src: str = ""
    sport: int = 0
    dst: str = ""
    dport: int = 0
    packets: int = 0
    segments: int = 0
    bytes: int = 0
    sha256: str = ""
    truncated: bool = False


class PcapSeed(BaseModel):
    flow: str = ""
    sha256: str = ""
    size: int = 0
    seed_b64: str = ""


class PcapSeedResult(BaseModel):
    packets: int = 0
    skipped: int = 0
    truncated_packets: int = 0
    truncated: bool = False
    flows: list[PcapSeedFlow] = []
    flow_count: int = 0
    seeds: list[PcapSeed] = []
    seed_count: int = 0
    duplicates: int = 0
    replay: dict[str, Any] | None = None
    sandbox: bool = False
    limitations: str = ""


# ---- WebSocket frame mutation + replay (Backlog #52) ----
class WebSocketFuzzRequest(BaseModel):
    """Offline frame mutations; `replay` is explicit and lab-only."""

    payload: str = "hello"
    mutations: list[str] = Field(default_factory=list)
    max_cases: int = Field(default=32, ge=1, le=64)
    replay: bool = False
    url: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    timeout: float = Field(default=2.0, gt=0, le=10.0)
    max_replay: int = Field(default=8, ge=1, le=64)


class WebSocketFuzzResult(BaseModel):
    payload_bytes: int = 0
    kinds: list[str] = []
    cases: list[dict[str, Any]] = []
    case_count: int = 0
    omitted: int = 0
    mutations: list[str] = []
    replay: dict[str, Any] | None = None
    sandbox: bool = False
    limitations: str = ""


# ---- OS package audit + base-image freshness ----
class OsPackageAuditRequest(BaseModel):
    """OS package + base-image audit from pasted, offline inventory.

    `inventory` is raw dpkg/rpm/apk output; `packages` also accepts
    name/version strings or {name, version, ecosystem} objects. `image` is
    pasted Docker/OCI image metadata. `as_of` pins the freshness clock.
    """

    inventory: str = ""
    packages: list[Any] = Field(default_factory=list)
    format: str = "auto"
    image: dict[str, Any] | None = None
    as_of: str | None = None
    max_age_days: int = Field(default=365, ge=1, le=3650)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class OsPackageAuditResult(BaseModel):
    package_count: int = 0
    format: str = ""
    ecosystems: list[str] = []
    advisory_count: int = 0
    vulnerable_count: int = 0
    fixed_count: int = 0
    unknown_count: int = 0
    packages: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    image: dict[str, Any] = {}
    image_findings: int = 0
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Container image vulnerability ingest ----
class ContainerImageScanRequest(BaseModel):
    """Normalize a supplied ``trivy image --format json`` report (offline).

    `report` accepts the decoded JSON object/list; `report_json` accepts the
    raw report text. Findings are ledgered on the labeled host when
    `engagement_id` is set (scope-enforced).
    """

    report: Any = None
    report_json: str = ""
    max_findings: int = Field(default=500, ge=1, le=2000)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class ContainerImageScanResult(BaseModel):
    image: dict[str, Any] = {}
    target_count: int = 0
    targets: list[str] = []
    package_count: int = 0
    vulnerability_count: int = 0
    fixable_count: int = 0
    omitted: int = 0
    severity_counts: dict[str, int] = {}
    findings: list[dict[str, Any]] = []
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Rotation planner + patch-diff verifier + PoC capture ----
class RemediationPackRequest(BaseModel):
    """Remediation inputs supplied by the operator, all offline.

    `secrets` holds secret-scan metadata (rule id, label, location, exposure,
    status) — secret values/code are ignored. `before`/`after` are supplied
    fuzz result summaries. `flow` is a list of step descriptors to record as
    a headless PoC step list; nothing is executed.
    """

    secrets: list[Any] = Field(default_factory=list)
    before: dict[str, Any] | None = None
    after: dict[str, Any] | None = None
    flow: list[Any] = Field(default_factory=list)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class RemediationPackResult(BaseModel):
    rotation: dict[str, Any] = {}
    patch_verification: dict[str, Any] = {}
    poc_capture: dict[str, Any] = {}
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Disclosure tracker + CVSS builder + CWE browser ----
class DisclosurePackRequest(BaseModel):
    """Offline disclosure timeline, CVSS vector builder and CWE search.

    `reported_at`/`as_of` are ISO dates; reminders are pure calendar
    arithmetic and `as_of` defaults to `reported_at`. `cvss` carries either a
    full `vector` (v3.1 or v4.0) or v3.1 `metrics` plus an optional v4
    `asserted_score`. `cwe_query` searches the curated dictionary, `cwe_ids`
    looks entries up by id and
    `cwe_browse` lists the dictionary.
    """

    reported_at: str | None = None
    as_of: str | None = None
    disclosure_days: int = Field(default=90, ge=1, le=3650)
    extension_days: int = Field(default=0, ge=0, le=3650)
    vendor: str = ""
    title: str = ""
    cvss: dict[str, Any] | None = None
    cwe_query: str = ""
    cwe_ids: list[str] = Field(default_factory=list)
    cwe_browse: bool = False
    cwe_limit: int = Field(default=10, ge=1, le=50)


class DisclosurePackResult(BaseModel):
    timeline: dict[str, Any] | None = None
    cvss: dict[str, Any] | None = None
    cvss_catalog: list[dict[str, Any]] = []
    cwe: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False


# ---- Exploit-DB mirror search + MSF delta + technology -> CVE ----
class VulnIntelRequest(BaseModel):
    """Offline exploit/CVE intelligence from operator-supplied input.

    `exploit_query`/`cve`/`platform`/`exploit_type` search a local Exploit-DB
    mirror in the upstream ``files_exploits.csv`` format. The mirror path is
    read only from the `H4K_EXPLOITDB_CSV` environment variable; h4k bundles no
    Exploit-DB data, so without a mirror the search is empty with a hint.
    `technologies` accepts WhatWeb/Wappalyzer-style fingerprints
    (``"nginx 1.18.0"`` or ``{name, version}``) and links them to curated CVEs.
    `modules`/`baseline_modules` are Metasploit module name lists; the delta
    names what is new since baseline. Linked CVEs and new mapped modules ledger
    on `host` when `engagement_id` is set (scope-enforced). Nothing runs
    Metasploit, scans a host or fetches Exploit-DB.
    """

    exploit_query: str = ""
    cve: str = ""
    platform: str = ""
    exploit_type: str = ""
    verified_only: bool = False
    exploit_limit: int = Field(default=10, ge=1, le=50)
    technologies: list[Any] = Field(default_factory=list)
    modules: list[Any] = Field(default_factory=list)
    baseline_modules: list[Any] | None = None
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class VulnIntelResult(BaseModel):
    mirror: dict[str, Any] = Field(default_factory=dict)
    exploits: dict[str, Any] | None = None
    msf_delta: dict[str, Any] | None = None
    technologies: list[dict[str, Any]] = []
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- AI-style patch ranking + regression tests + false-positive judge ----
class PatchReviewRequest(BaseModel):
    """Offline review inputs supplied by the operator.

    `finding` is a finding dict (title/cwe/description/language/severity).
    `patches` is a list of candidate patches (``{name, diff|code, ...}``);
    when empty the service returns three deterministic direction templates.
    `evidence` holds false-positive signals (reachable, input flow, sanitizer,
    affected version, runtime confirmation, compensating control). Nothing is
    executed, fetched or sent to a model.
    """

    finding: dict[str, Any] | None = None
    patches: list[Any] = Field(default_factory=list)
    test_language: str = ""
    test_framework: str = ""
    evidence: dict[str, Any] | None = None
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class PatchReviewResult(BaseModel):
    finding: dict[str, Any] = Field(default_factory=dict)
    patches: list[dict[str, Any]] = []
    recommended: dict[str, Any] | None = None
    tests: dict[str, Any] | None = None
    false_positive: dict[str, Any] | None = None
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- NL graph questions + similar-bug search (Backlog #75) ----
class EngagementQueryRequest(BaseModel):
    """A read-only natural-language question over the engagement graph."""

    question: str = ""
    limit: int = Field(default=10, ge=1, le=50)


class EngagementQueryResult(BaseModel):
    question: str = ""
    intent: str = ""
    answer: str = ""
    data: dict[str, Any] = Field(default_factory=dict)
    citations: list[dict[str, Any]] = []
    confidence: str = "low"
    limitations: str = ""
    sandbox: bool = False


class SimilarBugRequest(BaseModel):
    """Rank candidate findings against a target finding (offline, read-only).

    `candidates` may be supplied directly; when empty the engagement's vuln
    inventory is used. `finding` is the target finding to compare against.
    """

    finding: dict[str, Any] | None = None
    candidates: list[Any] = Field(default_factory=list)
    limit: int = Field(default=10, ge=1, le=50)
    threshold: float = Field(default=0.0, ge=0.0, le=1.0)


class SimilarBugResult(BaseModel):
    target: dict[str, Any] = Field(default_factory=dict)
    matches: list[dict[str, Any]] = []
    summary: dict[str, Any] = Field(default_factory=dict)
    embedder: str = ""
    limitations: str = ""
    sandbox: bool = False


# ---- Prompt guard + AI cost badge + eval harness (Backlog #76) ----
class PromptGuardRequest(BaseModel):
    """Offline AI hygiene inputs; nothing is sent to a model or fetched.

    `prompt` is operator-pasted text to strip secrets from, `usage` holds usage
    and rate-card fields for the cost badge, and `fixtures` are eval rows
    (``{id, input, expected, predicted?}``). Supply at least one section.
    """

    prompt: str = ""
    usage: dict[str, Any] | None = None
    fixtures: list[Any] = Field(default_factory=list)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class PromptGuardResult(BaseModel):
    guard: dict[str, Any] | None = None
    cost: dict[str, Any] | None = None
    evaluation: dict[str, Any] | None = None
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Purple-team pack: D3FEND map + tabletop + deception + replay (Backlog #77) ----
class PurpleTeamRequest(BaseModel):
    """Offline purple-team inputs; no attack is run and nothing is fetched.

    Supply one or more of `techniques` (ATT&CK ids such as ``T1110``),
    `actions` (h4k action names) or `findings` (finding dicts). `telemetry` is
    an optional list of observed log sources/event IDs used for the replay
    check; without it every technique is reported as ``not_checked`` and no
    detection gap is ledgered. `scenario` optionally names the tabletop and
    sets ``difficulty`` (light/standard/deep).
    """

    techniques: list[Any] = Field(default_factory=list)
    actions: list[Any] = Field(default_factory=list)
    findings: list[Any] = Field(default_factory=list)
    telemetry: list[Any] = Field(default_factory=list)
    scenario: dict[str, Any] | None = None
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class PurpleTeamResult(BaseModel):
    techniques: list[dict[str, Any]] = []
    d3fend: list[dict[str, Any]] = []
    tabletop: dict[str, Any] = Field(default_factory=dict)
    deception: list[dict[str, Any]] = []
    replay: list[dict[str, Any]] = []
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- SIEM/SOAR handoff pack: CEF/LEEF/STIX + stub dispatch (Backlog #78) ----
class SiemHandoffRequest(BaseModel):
    """Render CEF/LEEF/STIX handoff artifacts from operator-supplied findings.

    `findings` are finding dicts (name, severity, host, port, service, module,
    reference, cwe and detail are recognised). `target` optionally selects an
    opt-in dispatch stub (misp/thehive/ticket/webhook/syslog) — every target is
    a receipt-only stub and never transmits data. `vendor`, `product` and
    `version` override the CEF/LEEF header fields. When `engagement_id` is
    supplied, the export row is ledgered on `host` only if it is in scope.
    """

    findings: list[Any] = Field(default_factory=list)
    target: str | None = None
    vendor: str = "h4k"
    product: str = "h4k"
    version: str = "1.0"
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class SiemHandoffResult(BaseModel):
    cef: list[str] = []
    leef: list[str] = []
    stix: dict[str, Any] = Field(default_factory=dict)
    dispatch: dict[str, Any] = Field(default_factory=dict)
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- GRC tracking: SLA + risk acceptance + compliance crosswalk (Backlog #79) ----
class GrcRequest(BaseModel):
    """Offline GRC inputs; dates are supplied by the operator.

    `findings` are finding dicts (name/title, severity, host, cwe, owner,
    opened_at, optional closed_at/status). `sla_days` overrides the default
    per-severity due window. `acceptances` carry a finding id/name, reason,
    signer, accepted_at and an explicit expires_at (expired/revoked rows are
    inert). `cwe_ids` adds CWEs to the crosswalk even without a finding.
    `as_of` defaults to the latest supplied finding/acceptance date, never the
    wall clock. When `engagement_id` is set, overdue findings and expired
    acceptances are ledgered on `host` only if it is in scope.
    """

    findings: list[Any] = Field(default_factory=list)
    acceptances: list[Any] = Field(default_factory=list)
    cwe_ids: list[Any] = Field(default_factory=list)
    as_of: str | None = None
    sla_days: dict[str, int] | None = None
    frameworks: list[Any] = Field(default_factory=list)
    burndown_days: int = Field(default=30, ge=7, le=365)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class GrcResult(BaseModel):
    as_of: str = ""
    sla: dict[str, Any] = Field(default_factory=dict)
    risk_acceptance: dict[str, Any] = Field(default_factory=dict)
    compliance: dict[str, Any] = Field(default_factory=dict)
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Executive dashboard + portfolio + role views (Backlog #80) ----
class ExecDashboardRequest(BaseModel):
    """Offline engagement snapshots for an executive/portfolio rollup.

    Each engagement is a dict with an optional `id`/`name`, a `findings` list
    (name/title, severity, host, cwe, opened_at, optional closed_at/status), an
    optional `assets` list and an optional `credentials` list whose length is
    counted but whose values are never echoed. `as_of` defaults to the latest
    supplied finding date, never the wall clock. `role` selects the rendered
    view (`operator`, `viewer`, `auditor`). When `engagement_id` is set,
    high-exposure engagements are ledgered on `host` only if it is in scope.
    """

    engagements: list[Any] = Field(default_factory=list)
    as_of: str | None = None
    role: str = "operator"
    trend_days: int = Field(default=30, ge=7, le=365)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class ExecDashboardResult(BaseModel):
    as_of: str = ""
    role: str = "operator"
    exposure: dict[str, Any] = Field(default_factory=dict)
    trend: list[dict[str, Any]] = Field(default_factory=list)
    portfolio: dict[str, Any] = Field(default_factory=dict)
    engagements: list[dict[str, Any]] = Field(default_factory=list)
    role_view: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Audit log + backup/restore + retention/GC (Backlog #81) ----
class AuditOpsRequest(BaseModel):
    """Offline audit/backup/retention inputs; dates are supplied by the operator.

    `events` are audit rows (ts, actor, action, target, outcome, detail) folded
    into a hash chain. `records` are backup entries (name/path plus data/payload)
    rendered into an integrity-checked bundle. `artifacts` describe pcap/corpus/
    fuzz files (id, engagement_id, kind, bytes, created_at, optional pinned).
    `restore_bundle` optionally verifies a previously built bundle. `as_of`
    defaults to the latest supplied artifact date, never the wall clock. The
    shipped bundle cipher is `none` (integrity only); encryption is an opt-in
    pluggable codec. When `engagement_id` is set, integrity failures and
    prunable artifacts are ledgered on `host` only if it is in scope.
    """

    events: list[Any] = Field(default_factory=list)
    records: list[Any] = Field(default_factory=list)
    artifacts: list[Any] = Field(default_factory=list)
    restore_bundle: dict[str, Any] | None = None
    as_of: str | None = None
    retain_days: int = Field(default=30, ge=0, le=3650)
    kind_quotas: dict[str, int] | None = None
    per_engagement_cap_bytes: int = Field(default=200_000_000, ge=0)
    max_artifacts: int = Field(default=5000, ge=1, le=5000)
    cipher: str = "none"
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class AuditOpsResult(BaseModel):
    as_of: str = ""
    audit: dict[str, Any] = Field(default_factory=dict)
    backup: dict[str, Any] | None = None
    restore: dict[str, Any] | None = None
    retention: dict[str, Any] | None = None
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Evidence locker + custody + offline field kit (Backlog #82) ----
class EvidenceLockerRequest(BaseModel):
    """Offline evidence/custody inputs; dates and payloads are operator-supplied.

    `evidence` items carry an id, kind (pcap/loot/log/...), collected_at and
    either `data` (hashed with SHA-256) or a declared `sha256`. `custody` events
    reference an evidence id with ts/action/actor and optional from/to
    custodians. `import_bundle` optionally verifies a previously built air-gap
    bundle. `kit` lists offline field-kit item ids to check. `as_of` defaults to
    the latest supplied date, never the wall clock. The shipped signer is a
    SHA-256 attestation (no keys); custom signers are an opt-in plugin. When
    `engagement_id` is set, integrity failures and kit gaps are ledgered on
    `host` only if it is in scope.
    """

    evidence: list[Any] = Field(default_factory=list)
    custody: list[Any] = Field(default_factory=list)
    import_bundle: dict[str, Any] | None = None
    kit: list[Any] = Field(default_factory=list)
    as_of: str | None = None
    signer: str = "hash-attestation"
    signer_name: str = "operator"
    include_payloads: bool = True
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class EvidenceLockerResult(BaseModel):
    as_of: str = ""
    ledger: dict[str, Any] = Field(default_factory=dict)
    custody: dict[str, Any] = Field(default_factory=dict)
    export: dict[str, Any] = Field(default_factory=dict)
    bundle: dict[str, Any] | None = None
    imported: dict[str, Any] | None = None
    field_kit: dict[str, Any] = Field(default_factory=dict)
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


class EvidenceLockerDigestRequest(BaseModel):
    """Offline evidence-locker Markdown digest request.

    `locker` accepts a saved `POST /api/source/evidence-locker` result, raw
    JSON text, a content envelope or `None`. Only whitelisted fields are
    rendered (raw payloads, paths, descriptions, custody event values and
    stray credential fields are dropped); nothing is written, verified live
    against a file, fetched or stored.
    """

    locker: str | dict[str, Any] | None = None
    label: str = ""


# ---- Finding workflow: bulk ops + tags + threads + kanban (Backlog #84) ----
class FindingWorkflowRequest(BaseModel):
    """Offline finding-workflow inputs; all state is supplied by the operator.

    `findings` carry an id/name/severity/host/cwe/tags/status/owner/due_at and
    optional comments. `operations` apply bulk actions (`tag`, `untag`,
    `suppress`, `unsuppress`, `assign`, `status`, `due`, `comment`) to a
    `finding_ids` list (or `all: true`). `filters` name saved criteria
    (tags/status/severity/owner/host/text/suppressed/overdue). `as_of` defaults
    to the latest supplied finding/comment date, never the wall clock. When
    `engagement_id` is set, overdue active findings are ledgered on `host` only
    if it is in scope.
    """

    findings: list[Any] = Field(default_factory=list)
    operations: list[Any] = Field(default_factory=list)
    filters: list[Any] = Field(default_factory=list)
    as_of: str | None = None
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class FindingWorkflowResult(BaseModel):
    as_of: str = ""
    findings: list[dict[str, Any]] = Field(default_factory=list)
    board: dict[str, Any] = Field(default_factory=dict)
    bulk: dict[str, Any] = Field(default_factory=dict)
    filters: list[dict[str, Any]] = Field(default_factory=list)
    threads: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


class FindingWorkflowDigestResult(BaseModel):
    markdown: str = ""
    filename: str = ""
    as_of: str = ""
    findings: int = 0
    by_status: dict[str, int] = Field(default_factory=dict)
    overdue: int = 0
    suppressed: int = 0
    unassigned: int = 0
    filters: int = 0
    changed_findings: int = 0
    sandbox: bool = False


# ---- Sandbox job planner: profiles + caps + fair-share + preempt queue (#86) ----
class SandboxPlanRequest(BaseModel):
    """Offline sandbox planning inputs; profiles and arrivals are operator-supplied.

    `jobs` carry an id, a `profile` (recon/web/creds/ad/fuzz/lab/full or a
    kind alias), a priority, an optional `arrival_s` offset and optional
    per-job resource requests (`cpu_seconds`, `memory_mb`, `processes`,
    `file_mb`, `runtime_s`). `policy` may lower the caps with `max_*` fields and
    sets `worker_slots`. `remote_workers` is a list of labels planned through a
    receipt-only stub (never contacted). When `engagement_id` is set, isolation
    risks are ledgered on `host` only if it is in scope.
    """

    jobs: list[Any] = Field(default_factory=list)
    policy: dict[str, Any] = Field(default_factory=dict)
    remote_workers: list[Any] = Field(default_factory=list)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class SandboxPlanResult(BaseModel):
    jobs: list[dict[str, Any]] = Field(default_factory=list)
    policy: dict[str, Any] = Field(default_factory=dict)
    queue: dict[str, Any] = Field(default_factory=dict)
    fair_share: dict[str, Any] = Field(default_factory=dict)
    remote: dict[str, Any] = Field(default_factory=dict)
    issues: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Lab traffic kit: WireGuard mesh + shaper + sinkhole + flow scrub (#87) ----
class LabTrafficKitRequest(BaseModel):
    """Offline lab traffic plan inputs; every field is operator-supplied.

    `wireguard` carries `listen_port` and a `peers` list (`name`,
    `public_key`, `endpoint`, `allowed_ips`, `keepalive`). `shapers` holds
    slow/lossy profiles (`interface`, `delay_ms`, `jitter_ms`, `loss_pct`,
    `duplicate_pct`, `corrupt_pct`, `rate_mbit`). `sinkhole` maps malicious lab
    `domains` to an `ip`. `scrubber.flows` are flow records with optional
    `payload`/`payload_hex`; payload bytes are always stripped. When
    `engagement_id` is set, lab-escape risks are ledgered on `host` only if it
    is in scope.
    """

    wireguard: dict[str, Any] = Field(default_factory=dict)
    shapers: list[Any] = Field(default_factory=list)
    sinkhole: dict[str, Any] = Field(default_factory=dict)
    scrubber: dict[str, Any] = Field(default_factory=dict)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class LabTrafficKitResult(BaseModel):
    wireguard: dict[str, Any] = Field(default_factory=dict)
    shapers: dict[str, Any] = Field(default_factory=dict)
    sinkhole: dict[str, Any] = Field(default_factory=dict)
    scrubber: dict[str, Any] = Field(default_factory=dict)
    issues: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Telemetry ingest: NetFlow + Zeek + EVE + Sigma (#88) ----
class TelemetryIngestRequest(BaseModel):
    """Offline telemetry normalization inputs; all records are operator-supplied.

    `netflow` holds decoded flow records (`src`/`src_ip`, `dst`/`dst_ip`,
    ports, protocol, bytes, packets, start). `zeek` holds connection-log shaped
    objects with `id.orig_h`/`id.resp_h` and an optional `service`. `eve` holds
    Suricata alerts with an `alert` object (`signature`, `signature_id`,
    `severity`, `category`). `sigma` holds hits with a `rule` object (`title`,
    `id`, `level`, ATT&CK `tags`). When `engagement_id` is set, discovered hosts
    are upserted as assets on their own IP and EVE/Sigma leads on `host`, with
    scope enforcement on every write.
    """

    netflow: list[Any] = Field(default_factory=list)
    zeek: list[Any] = Field(default_factory=list)
    eve: list[Any] = Field(default_factory=list)
    sigma: list[Any] = Field(default_factory=list)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class TelemetryIngestResult(BaseModel):
    netflow: list[dict[str, Any]] = Field(default_factory=list)
    zeek: list[dict[str, Any]] = Field(default_factory=list)
    suricata: list[dict[str, Any]] = Field(default_factory=list)
    sigma: list[dict[str, Any]] = Field(default_factory=list)
    assets: list[dict[str, Any]] = Field(default_factory=list)
    issues: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- Binary triage: YARA + ClamAV + Ghidra + capa + firmware unpack (#89) ----
class BinaryTriageRequest(BaseModel):
    """Offline binary-triage inputs; all tool metadata is operator-supplied.

    Each item in `samples` is an object with `path`/`name`, optional `sha256`
    and `size`, plus any collected metadata: `yara` matches (`rule`,
    `namespace`, `tags`, `severity`), `clamav` detections (`signature`,
    `category`, `severity`), `ghidra` (`format`, `arch`, `functions`,
    `imports`), `capa` capabilities (`capability`, `namespace`, `attack`,
    `severity`) and `firmware` (`format`, binwalk-style `entries` with
    `offset`/`type`/`description`, `sbom` components and `secrets` records).
    Secret values are ignored. When `engagement_id` is set, suspicious-sample
    findings are ledgered on `host` only if it is in scope.
    """

    samples: list[Any] = Field(default_factory=list)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class BinaryTriageResult(BaseModel):
    samples: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    sbom: list[dict[str, Any]] = Field(default_factory=list)
    secrets: list[dict[str, Any]] = Field(default_factory=list)
    runner: dict[str, Any] = Field(default_factory=dict)
    issues: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- AD credential ops: enum + spray charter + hash timeline + PtH (#91) ----
class AdCredOpsRequest(BaseModel):
    """Offline AD credential-ops inputs; every record is operator-supplied.

    `enumeration` holds `domain`, `names` (strings or `{first,last,username}`)
    and optional lowercase `styles` for deterministic username permutations.
    `spray` holds `accounts`, `lockout_threshold`, optional `safety_margin`,
    `observation_minutes`, `duration_minutes`, `max_accounts`, `max_rounds`,
    `jitter_max_seconds`, `start_at`, `authorised_by`/`authorisation_ref` and a
    password count (`password_count`, or the length of `password_candidates`,
    whose values are discarded). `hashes` holds capture metadata only
    (`account`, `type`, `captured_at`, optional `cracked_at`/`status`,
    `privileged`); hash material is never accepted. `pass_the_hash` holds
    `enabled`, `lab_only` and `targets` (`host`, `username`, `protocol`,
    opaque `hash_ref`, `local_admin`). Nothing is sent or executed. When
    `engagement_id` is set, findings are ledgered on each finding host only if
    it is in scope.
    """

    enumeration: dict[str, Any] = Field(default_factory=dict)
    spray: dict[str, Any] = Field(default_factory=dict)
    hashes: list[Any] = Field(default_factory=list)
    pass_the_hash: dict[str, Any] = Field(default_factory=dict)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class AdCredOpsResult(BaseModel):
    enumeration: dict[str, Any] = Field(default_factory=dict)
    spray: dict[str, Any] = Field(default_factory=dict)
    timeline: list[dict[str, Any]] = Field(default_factory=list)
    cracks: list[dict[str, Any]] = Field(default_factory=list)
    pass_the_hash: dict[str, Any] = Field(default_factory=dict)
    runner: dict[str, Any] = Field(default_factory=dict)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    issues: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- IoT/OT pack: creds + Modbus/S7 + BACnet/MQTT + CoAP/SIP (#90) ----
class IotOtPackRequest(BaseModel):
    """Offline IoT/OT observations; every record is operator-supplied.

    `devices` holds `host`/`ip`, `vendor`, `product`/`model`, `kind`,
    `protocols` and `ports`. `credentials` holds `host`, `username`,
    `password`, optional `vendor`/`product` and `success`; passwords are only
    compared against a curated default table and are never echoed or ledgered.
    `modbus` holds read requests (`host`, `unit`, `function`, `address`,
    `count`; writes are refused). `s7` holds read requests (`host`, `area`,
    `db`, `start`, `length`; `write` is refused). `bacnet`/`mqtt` hold passive
    object/subscription/message metadata. `coap` holds GET probe plans and
    `sip` holds opt-in OPTIONS enumeration plans. No packet is sent. When
    `engagement_id` is set, findings are ledgered on each finding host only if
    it is in scope.
    """

    devices: list[Any] = Field(default_factory=list)
    credentials: list[Any] = Field(default_factory=list)
    modbus: list[Any] = Field(default_factory=list)
    s7: list[Any] = Field(default_factory=list)
    bacnet: dict[str, Any] = Field(default_factory=dict)
    mqtt: dict[str, Any] = Field(default_factory=dict)
    coap: list[Any] = Field(default_factory=list)
    sip: dict[str, Any] = Field(default_factory=dict)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class IotOtPackResult(BaseModel):
    devices: list[dict[str, Any]] = Field(default_factory=list)
    credentials: list[dict[str, Any]] = Field(default_factory=list)
    modbus: list[dict[str, Any]] = Field(default_factory=list)
    s7: list[dict[str, Any]] = Field(default_factory=list)
    bacnet: dict[str, Any] = Field(default_factory=dict)
    mqtt: dict[str, Any] = Field(default_factory=dict)
    coap: list[dict[str, Any]] = Field(default_factory=list)
    sip: dict[str, Any] = Field(default_factory=dict)
    runner: dict[str, Any] = Field(default_factory=dict)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    issues: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- BloodHound CE collector packaging + path overlay (#92) ----
class BloodHoundCollectorRequest(BaseModel):
    """Package a collector run offline.

    `domain` is required. `username` is echoed in the argv; no password is
    accepted (the plan uses a fixed placeholder). `files` is an optional
    operator-supplied `{name, bytes, sha256?}` manifest of collector output.
    Nothing is executed and no file is read.
    """

    domain: str = ""
    username: str = ""
    dc_ip: str = ""
    methods: list[str] = Field(default_factory=list)
    collector: str = "bloodhound-python"
    output_dir: str = ""
    zip_output: bool = True
    nameserver: str = ""
    files: list[Any] = Field(default_factory=list)


class BloodHoundCollectorResult(BaseModel):
    collector: dict[str, Any] = Field(default_factory=dict)
    manifest: dict[str, Any] = Field(default_factory=dict)
    issues: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False


class BloodHoundOverlayRequest(BaseModel):
    """Shortest-path overlay over an operator-supplied BloodHound graph.

    `nodes` hold `id`/`name`, optional `kind`/`type`, `label` and
    `highvalue`. `edges` hold `source`, `target`, optional `type` and
    `traversable`. When `sources`/`targets` are omitted the service infers
    entry-like sources and high-value targets. When `engagement_id` is set,
    high-value path findings are ledgered on `host` only if it is in scope.
    """

    nodes: list[Any] = Field(default_factory=list)
    edges: list[Any] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    targets: list[str] = Field(default_factory=list)
    max_hops: int = 6
    max_paths: int = 50
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class BloodHoundOverlayResult(BaseModel):
    graph: dict[str, Any] = Field(default_factory=dict)
    paths: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    issues: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- SharpHound JSON ingest (#38) ----
class BloodHoundIngestRequest(BaseModel):
    """Ingest already-decoded SharpHound/BloodHound collector JSON offline.

    Each item is either an envelope (`{"meta": {"type": "users"},
    "data": [...]}`) or a category-keyed mapping (`{"users": [...],
    "computers": [...]}`). Common objects and relationships are normalized
    into the same graph the overlay uses. When `engagement_id` is set,
    high-value path findings are ledgered on `host` only if it is in scope.
    """

    documents: list[Any] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    targets: list[str] = Field(default_factory=list)
    max_hops: int = 6
    max_paths: int = 50
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class BloodHoundIngestResult(BaseModel):
    graph: dict[str, Any] = Field(default_factory=dict)
    paths: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    issues: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = []


# ---- AD domain audit pack: ADCS + tickets + DCSync + LAPS + GPO (#93) ----
class AdDomainAuditPackRequest(BaseModel):
    """Offline AD domain-audit metadata; every record is operator-supplied.

    `adcs` holds `templates` (`name`, `eku`, `client_auth`,
    `enrollee_supplies_subject`, `any_purpose`, `enrollment_agent`,
    `requires_approval`, `low_priv_enroll`, `writable_by_low_priv`) and `cas`
    (`name`, `object_acl_writable`, `subject_alt_name_flag`,
    `low_priv_manage`, `http_enrollment`, `ntlm_enabled`). `tickets` holds
    `user`, `service`, `encryption`, `lifetime_hours`,
    `policy_lifetime_hours`, `sid_history`; `krbtgt_age_days` is supplied by
    the operator (never the wall clock). `replication` holds `principal`,
    `rights` and `is_domain_controller`. `laps` holds `computer`, `enabled`,
    `password_age_days`, `rotation_days`, `readable_by`,
    `readable_by_low_priv`. `gpo` holds `name` and `settings` (object or list
    of `{key, value}`). Password/cpassword values are never echoed. When
    `engagement_id` is set, findings are ledgered on `host` only if it is in
    scope.
    """

    adcs: Any = Field(default_factory=dict)
    tickets: list[Any] = Field(default_factory=list)
    krbtgt_age_days: int | None = None
    replication: list[Any] = Field(default_factory=list)
    laps: list[Any] = Field(default_factory=list)
    gpo: list[Any] = Field(default_factory=list)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class AdDomainAuditPackResult(BaseModel):
    adcs: dict[str, Any] = Field(default_factory=dict)
    tickets: dict[str, Any] = Field(default_factory=dict)
    replication: dict[str, Any] = Field(default_factory=dict)
    laps: dict[str, Any] = Field(default_factory=dict)
    gpo: dict[str, Any] = Field(default_factory=dict)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    issues: list[str] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    risk_score: int = 0
    risk: str = ""
    read_only: bool = True
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)


class AdDomainAuditDigestRequest(BaseModel):
    """Offline AD domain audit digest request.

    ``audit`` accepts a saved ``POST /api/source/ad-domain-audit`` result
    (``{"findings": [...]}``), a bare finding list, raw JSON text, a content
    envelope or ``None``. Nothing is contacted, probed or stored.
    """

    audit: str | list[Any] | dict[str, Any] | None = None
    label: str = ""


# ---- endpoint telemetry pack: Sysmon + Velociraptor + osquery + Wazuh (#94) ----
class EndpointTelemetryPackRequest(BaseModel):
    """Offline endpoint-telemetry deployment metadata; all operator-supplied.

    `sysmon` holds either a pasted `config_xml` (lab-only Sysmon config) and/or
    an `events` list of `{event_id|name, onmatch, exclusions}` rows.
    `velociraptor` holds `artifacts` (names checked against a curated list;
    nothing is run). `osquery` holds agent rows (`hostname`, `version`,
    `last_seen_days`) and `wazuh` holds agent rows (`name`, `status`,
    `version`). `stale_after_days` is supplied by the operator (never the wall
    clock). When `engagement_id` is set, findings are ledgered on `host` only
    if it is in scope.
    """

    sysmon: Any = Field(default_factory=dict)
    velociraptor: Any = Field(default_factory=dict)
    osquery: list[Any] = Field(default_factory=list)
    wazuh: list[Any] = Field(default_factory=list)
    stale_after_days: int = 7
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class EndpointTelemetryPackResult(BaseModel):
    sysmon: dict[str, Any] = Field(default_factory=dict)
    velociraptor: dict[str, Any] = Field(default_factory=dict)
    osquery: dict[str, Any] = Field(default_factory=dict)
    wazuh: dict[str, Any] = Field(default_factory=dict)
    coverage: dict[str, Any] = Field(default_factory=dict)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    issues: list[str] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    risk_score: int = 0
    risk: str = ""
    read_only: bool = True
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)


class EndpointTelemetryDigestRequest(BaseModel):
    """Offline endpoint-telemetry Markdown digest request.

    `audit` accepts a saved `POST /api/source/endpoint-telemetry` result, raw
    JSON text, a content envelope or `None`. Only whitelisted fields are
    rendered (raw Sysmon XML, free-form evidence and stray credential fields
    are dropped); nothing is deployed, executed, queried or stored.
    """

    audit: str | dict[str, Any] | None = None
    label: str = ""


# ---- web headers + cookies + CORS audit (#95) ----
class WebHeadersAuditRequest(BaseModel):
    """Offline HTTP response metadata; all operator-supplied.

    `headers` accepts a `{name: value}` object or a list of `Name: value`
    lines. `cookies` accepts `Set-Cookie` strings or
    `{name, secure, httponly, samesite, path, domain}` rows; values are
    ignored. `cors` accepts `{origin, allow_origin, allow_credentials,
    allow_methods, vary, headers}` observations, where `origin` is the
    operator-supplied canary to test reflection. `https` is inferred from
    `url` when omitted. When `engagement_id` is set, findings are ledgered on
    `host` only if it is in scope.
    """

    headers: Any = Field(default_factory=dict)
    cookies: list[Any] = Field(default_factory=list)
    cors: list[Any] = Field(default_factory=list)
    url: str = ""
    https: bool | None = None
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class WebHeadersAuditResult(BaseModel):
    url: str = ""
    scheme: str = "unknown"
    headers: dict[str, Any] = Field(default_factory=dict)
    cookies: dict[str, Any] = Field(default_factory=dict)
    cors: dict[str, Any] = Field(default_factory=dict)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    issues: list[str] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    risk_score: int = 0
    risk: str = ""
    read_only: bool = True
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)


# ---- cache deception + host-header poisoning (#98) ----
class CacheHostAuditRequest(BaseModel):
    """Offline cache/host observations; all operator-supplied.

    `deception` accepts `{path, variant_path, status, headers, authenticated,
    sensitive, body_markers, content_type, cache_status}` rows. `host_header`
    accepts `{host, sent_host, forwarded_host, status, headers, location,
    body_contains_host, cache_status}` rows. `allowed_hosts` extends the
    expected-host allowlist (the request `url` host is always allowed). When
    `engagement_id` is set, findings are ledgered on `host` only if it is in
    scope.
    """

    deception: list[Any] = Field(default_factory=list)
    host_header: list[Any] = Field(default_factory=list)
    url: str = ""
    allowed_hosts: list[str] = Field(default_factory=list)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class CacheHostAuditResult(BaseModel):
    url: str = ""
    deception: dict[str, Any] = Field(default_factory=dict)
    host_header: dict[str, Any] = Field(default_factory=dict)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    risk_score: int = 0
    risk: str = ""
    read_only: bool = True
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)


# ---- header/cookie session fuzz: auth-bypass leads (#56) ----
class SessionFuzzRequest(BaseModel):
    """Offline header/cookie mutation observations; all operator-supplied.

    `baseline` accepts `{status, authed, privileged, body_markers}`. `probes`
    accepts `{name, kind, carrier, mutation, status, authed, privileged,
    body_markers}` rows where `kind` is `header`/`cookie`/`all` and `mutation`
    is `strip`/`empty`/`swap`/`role`/`case`/`duplicate`. `authed_marker` and
    `privileged_marker` provide marker-based verdicts when the boolean flags
    are omitted. With `engagement_id`, findings are ledgered on `host` only if
    it is in scope.
    """

    baseline: dict[str, Any] = Field(default_factory=dict)
    probes: list[Any] = Field(default_factory=list)
    url: str = ""
    authed_marker: str = ""
    privileged_marker: str = ""
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class SessionFuzzResult(BaseModel):
    url: str = ""
    baseline: dict[str, Any] = Field(default_factory=dict)
    probes: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    risk_score: int = 0
    risk: str = ""
    read_only: bool = True
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)


# ---- web injection pack: SSTI + XXE + deser + SSRF + allowlist (#96) ----
class WebInjectAuditRequest(BaseModel):
    """Offline web-injection observations; all operator-supplied.

    `ssti` accepts `{parameter, payload, evaluated, callback_received,
    error_excerpt, engine, baseline_ms, elapsed_ms}` rows. `xxe` accepts
    `{endpoint, file_marker, callback_received, error_excerpt,
    doctype_accepted}` rows. `deserialization` accepts `{endpoint, format,
    sample_prefix, accepted}` rows and `stack` lists the technologies in use.
    `ssrf` accepts `{url, scheme, blocked, redirect_to, metadata_reachable,
    internal_reachable, body_markers}` rows. `allowlist` accepts
    `{allowed_hosts, candidates}` where candidates are `{url}` rows. When
    `engagement_id` is set, findings are ledgered on `host` only if it is in
    scope.
    """

    ssti: list[Any] = Field(default_factory=list)
    xxe: list[Any] = Field(default_factory=list)
    deserialization: list[Any] = Field(default_factory=list)
    ssrf: list[Any] = Field(default_factory=list)
    allowlist: Any = Field(default_factory=dict)
    stack: list[str] = Field(default_factory=list)
    url: str = ""
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class WebInjectAuditResult(BaseModel):
    url: str = ""
    ssti: dict[str, Any] = Field(default_factory=dict)
    xxe: dict[str, Any] = Field(default_factory=dict)
    deserialization: dict[str, Any] = Field(default_factory=dict)
    ssrf: dict[str, Any] = Field(default_factory=dict)
    allowlist: dict[str, Any] = Field(default_factory=dict)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    risk_score: int = 0
    risk: str = ""
    read_only: bool = True
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)


# ---- web logic pack: IDOR/race/price + takeover + hijack + JS (#97) ----
class WebLogicAuditRequest(BaseModel):
    """Offline web-logic and asset-hygiene observations; all operator-supplied.

    `idor` accepts `{endpoint, object_id, status, accepted, cross_tenant,
    unauthenticated, sequential}` rows. `race` accepts `{endpoint, concurrent,
    successes, expected_successes, statuses, idempotency_key,
    duplicate_effect, check_then_act, window_ms}` rows. `price` accepts
    `{endpoint, sku, status, accepted, amount, quantity, client_supplied,
    total_matches, stacked, coupons, currency, expected_currency}` rows.
    `takeover` accepts `{host, cname, provider, resolves, dns_status, claimable,
    parked, body_markers}` rows. `hijack` accepts `{page, url, kind,
    domain_status, expired, reachable, integrity, parked, body_markers}` rows.
    `js` accepts `{url, sourcemap_public, secret_kinds, internal_endpoints,
    debug}` rows — secret *kinds* only, never values. When `engagement_id` is
    set, findings are ledgered on `host` only if it is in scope.
    """

    idor: list[Any] = Field(default_factory=list)
    race: list[Any] = Field(default_factory=list)
    price: list[Any] = Field(default_factory=list)
    takeover: list[Any] = Field(default_factory=list)
    hijack: list[Any] = Field(default_factory=list)
    js: list[Any] = Field(default_factory=list)
    url: str = ""
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class WebLogicAuditResult(BaseModel):
    url: str = ""
    idor: dict[str, Any] = Field(default_factory=dict)
    race: dict[str, Any] = Field(default_factory=dict)
    price: dict[str, Any] = Field(default_factory=dict)
    takeover: dict[str, Any] = Field(default_factory=dict)
    hijack: dict[str, Any] = Field(default_factory=dict)
    js: dict[str, Any] = Field(default_factory=dict)
    checklist: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    risk_score: int = 0
    risk: str = ""
    read_only: bool = True
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)


# ---- XSS catch/replay lab: catcher plan + captures + replay (#39) ----
class XssLabRequest(BaseModel):
    """Offline XSS capture/replay evidence; all operator-supplied.

    `catcher` accepts `{callback_url, marker}`; the callback must point at a
    lab-only host (loopback, private range or .localhost/.test/.local/.internal)
    and no payload is shipped by h4k. `captures` accepts `{marker, context,
    callback, executed, reflected, csp_blocked, cookie_names, token_kinds,
    origin}` rows where `context` is reflected/stored/dom; cookie and token
    *values* are never accepted or echoed. `replay` accepts `{status,
    authenticated, role, cookie_names, token_kinds}` from an operator-run
    replay of the captured session. When `engagement_id` is set, findings are
    ledgered on `host` only if it is in scope.
    """

    catcher: Any = Field(default_factory=dict)
    captures: list[Any] = Field(default_factory=list)
    replay: Any = Field(default_factory=dict)
    target: str = ""
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class XssLabResult(BaseModel):
    target: str = ""
    catcher: dict[str, Any] = Field(default_factory=dict)
    captures: dict[str, Any] = Field(default_factory=dict)
    replay: dict[str, Any] = Field(default_factory=dict)
    checklist: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    risk_score: int = 0
    risk: str = ""
    read_only: bool = True
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)


# ---- fuzz workbench: dictionary + encoder + regex tester (#99) ----
class FuzzWorkbenchDictionaryRequest(BaseModel):
    """Build a bounded, deduped fuzz dictionary from supplied sources."""

    entries: list[str] = Field(default_factory=list)
    text: str = ""
    presets: list[str] = Field(default_factory=list)
    max_entries: int = Field(default=200, ge=1, le=500)


class FuzzWorkbenchDictionaryResult(BaseModel):
    entries: list[str] = Field(default_factory=list)
    text: str = ""
    count: int = 0
    stats: dict[str, Any] = Field(default_factory=dict)
    read_only: bool = True
    limitations: str = ""


class FuzzWorkbenchEncodeRequest(BaseModel):
    """Encode a payload independently under each encoding, or as one chain."""

    payload: str = ""
    encodings: list[str] = Field(default_factory=list)
    chain: list[str] = Field(default_factory=list)


class FuzzWorkbenchEncodeResult(BaseModel):
    input: str = ""
    encoded: str | dict[str, str] = ""
    chain: list[str] = Field(default_factory=list)
    steps: list[dict[str, Any]] = Field(default_factory=list)
    count: int = 0
    read_only: bool = True
    limitations: str = ""


class FuzzWorkbenchJwtRequest(BaseModel):
    """Build a JWT; `key` signs it and is never echoed in the result."""

    header: dict[str, Any] = Field(default_factory=dict)
    payload: dict[str, Any] = Field(default_factory=dict)
    key: str = ""
    algorithm: str = "HS256"


class FuzzWorkbenchJwtResult(BaseModel):
    token: str = ""
    header: dict[str, Any] = Field(default_factory=dict)
    payload: dict[str, Any] = Field(default_factory=dict)
    algorithm: str = "HS256"
    signed: bool = False
    segments: dict[str, str] = Field(default_factory=dict)
    read_only: bool = True
    limitations: str = ""


class FuzzWorkbenchRegexRequest(BaseModel):
    """Test a regex over sample text and/or dictionary entries."""

    pattern: str = ""
    text: str | None = None
    entries: list[str] = Field(default_factory=list)
    flags: list[str] = Field(default_factory=list)
    max_matches: int = Field(default=100, ge=1, le=200)


class FuzzWorkbenchRegexResult(BaseModel):
    pattern: str = ""
    flags: list[str] = Field(default_factory=list)
    match_count: int = 0
    matches: list[dict[str, Any]] = Field(default_factory=list)
    highlights: list[dict[str, int]] = Field(default_factory=list)
    entries: list[dict[str, Any]] = Field(default_factory=list)
    entry_matches: int = 0
    truncated: bool = False
    read_only: bool = True
    limitations: str = ""


class FuzzWorkbenchCatalogResult(BaseModel):
    presets: list[dict[str, Any]] = Field(default_factory=list)
    encodings: list[dict[str, str]] = Field(default_factory=list)
    jwt_algorithms: list[str] = Field(default_factory=list)
    regex_flags: list[str] = Field(default_factory=list)
    limits: dict[str, int] = Field(default_factory=dict)
    read_only: bool = True
    limitations: str = ""


class FuzzWorkbenchDigestRequest(BaseModel):
    """Offline fuzz workbench Markdown digest request.

    Each field accepts a saved workbench response (dictionary/encode/jwt/regex),
    raw JSON text, a content envelope or ``None``. Only whitelisted fields are
    rendered: dictionary stats, encoded values, JWT metadata without token or
    key material, and regex match/entry summaries. Nothing is requested,
    stored, read from disk or the clock, or executed.
    """

    dictionary: str | dict[str, Any] | None = None
    encode: str | dict[str, Any] | None = None
    jwt: str | dict[str, Any] | None = None
    regex: str | dict[str, Any] | None = None
    label: str = ""


# ---- coverage import (backlog #62) ----
class CoverageImportRequest(BaseModel):
    """One operator-supplied coverage report: lcov text or llvm-cov HTML.

    Supply exactly one of `lcov` and `html`. `threshold` (0-100) turns line
    coverage into a pass/fail gate; `label` becomes the badge label. Nothing
    is executed, fetched or written.
    """

    lcov: str = ""
    html: str = ""
    threshold: int | None = Field(default=None, ge=0, le=100)
    label: str = "coverage"


class CoverageImportResult(BaseModel):
    sources: list[str] = Field(default_factory=list)
    files: list[dict[str, Any]] = Field(default_factory=list)
    totals: dict[str, Any] = Field(default_factory=dict)
    overall_percent: float | None = None
    badge: dict[str, Any] = Field(default_factory=dict)
    gate: dict[str, Any] = Field(default_factory=dict)
    summary: dict[str, Any] = Field(default_factory=dict)
    issues: list[str] = Field(default_factory=list)
    read_only: bool = True
    limitations: str = ""


# ---- OpenAPI import -> fuzz targets (backlog #55) ----
class OpenApiImportRequest(BaseModel):
    """One operator-supplied OpenAPI 3.x / Swagger 2.0 document (JSON or YAML).

    The result is a planning list only: nothing is fetched or called. An
    optional `base_url` overrides the spec's server; `include_methods` limits
    the operation set; `max_targets` caps the returned target list.
    """

    spec: str = ""
    base_url: str = ""
    include_methods: list[str] = Field(default_factory=list)
    max_targets: int = Field(default=100, ge=1, le=500)


class OpenApiImportResult(BaseModel):
    targets: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    issues: list[str] = Field(default_factory=list)
    read_only: bool = True
    limitations: str = ""


# ---- HAR import -> deterministic redacted HTTP fuzz seeds ----
class HarImportRequest(BaseModel):
    """One operator-supplied HAR export (JSON text) and a seed cap.

    The result is a reviewable planning list only: nothing is fetched or
    replayed, and credential/cookie values are redacted before return.
    """

    har: str = ""
    max_seeds: int = Field(default=100, ge=1, le=500)


class HarImportResult(BaseModel):
    seeds: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    issues: list[str] = Field(default_factory=list)
    issue_count: int = 0
    issues_truncated: bool = False
    read_only: bool = True
    limitations: str = ""


class GraphQLImportRequest(BaseModel):
    """One operator-supplied GraphQL introspection result (JSON).

    Accepts the usual `{"data": {"__schema": ...}}` envelope, a bare
    `{"__schema": ...}` or the raw `__schema` object. The result is a planning
    list only: nothing is fetched or called. `base_url` is the GraphQL
    endpoint; `depth` caps the nested selection set; `include_types` narrows
    the operation set and `max_targets` caps the returned target list.
    """

    schema_text: str = ""
    base_url: str = ""
    depth: int = Field(default=2, ge=1, le=5)
    include_types: list[str] = Field(default_factory=list)
    max_targets: int = Field(default=100, ge=1, le=500)


class GraphQLImportResult(BaseModel):
    targets: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    issues: list[str] = Field(default_factory=list)
    read_only: bool = True
    limitations: str = ""


class GrpcImportRequest(BaseModel):
    """One operator-supplied gRPC reflection descriptor set (protobuf JSON).

    Accepts a `FileDescriptorSet` envelope (`{"file": [...]}`), a bare file
    list or a single `FileDescriptorProto`. The result is a planning list only:
    nothing is fetched, reflected or called. `target` is the `host:port`
    authority for the plan; `depth` caps nested payload expansion;
    `include_services` narrows the service set and `max_targets` caps the
    returned method list.
    """

    descriptor_text: str = ""
    target: str = ""
    depth: int = Field(default=2, ge=1, le=5)
    include_services: list[str] = Field(default_factory=list)
    max_targets: int = Field(default=100, ge=1, le=500)


class GrpcImportResult(BaseModel):
    targets: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    issues: list[str] = Field(default_factory=list)
    read_only: bool = True
    limitations: str = ""


# ---- session post-exploit recon pack (#30) ----
class SessionReconRequest(BaseModel):
    """Offline post-exploit session output; all operator-supplied.

    `sections` maps a command name (`sysinfo`, `getuid`, `env`, `ipconfig`,
    `arp`, `tasklist`, `persistence`, ...) to its raw output text, or is a list
    of `{command, output}` rows. `loot` carries `{kind, user?, host?,
    secret_kind?, source?, at?}` labels only: secret values are never accepted,
    and a `value`/`password`/`secret`/`token`/`hash` field is ignored and
    reported as an issue without being echoed. When `engagement_id` is set,
    findings are ledgered on `host` only if it is in scope.
    """

    sections: Any = Field(default_factory=dict)
    loot: Any = Field(default_factory=list)
    host: str = "127.0.0.1"
    platform: str = ""
    engagement_id: str | None = None


class SessionReconResult(BaseModel):
    host: str = ""
    platform: str = "unknown"
    identity: dict[str, Any] = Field(default_factory=dict)
    system: dict[str, Any] = Field(default_factory=dict)
    network: dict[str, Any] = Field(default_factory=dict)
    processes: dict[str, Any] = Field(default_factory=dict)
    env: dict[str, Any] = Field(default_factory=dict)
    loot: dict[str, Any] = Field(default_factory=dict)
    signals: list[dict[str, Any]] = Field(default_factory=list)
    timeline: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    issues: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    read_only: bool = True
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)


class SessionReconDigestRequest(BaseModel):
    """Offline session-recon Markdown digest request.

    `recon` accepts a saved `POST /api/source/session-recon` result, raw JSON
    text, a content envelope or `None`. Only whitelisted fields are rendered
    (loot values/passwords/secrets/tokens/hashes and stray credential fields
    are dropped); nothing is contacted, executed or stored.
    """

    recon: str | dict[str, Any] | None = None
    label: str = ""


# ---- IAM access-key hygiene (#50) ----
class IamKeyHygieneRequest(BaseModel):
    """Offline IAM access-key hygiene audit over operator-supplied metadata.

    `keys` accepts records from `aws iam list-access-keys` merged with
    `get-access-key-last-used`: user_name, access_key_id, status, create_date,
    last_used_date and optional last_used_service/root. `as_of` pins the clock
    used for age/idle calculations. Secret values are never read.
    """

    keys: Any = Field(default_factory=list)
    as_of: str = ""
    max_age_days: int = Field(default=90, ge=1, le=3650)
    unused_days: int = Field(default=90, ge=1, le=3650)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class IamKeyHygieneResult(BaseModel):
    keys: list[dict[str, Any]] = Field(default_factory=list)
    key_count: int = 0
    user_count: int = 0
    users: list[str] = Field(default_factory=list)
    active_count: int = 0
    inactive_count: int = 0
    root_count: int = 0
    stale_count: int = 0
    unused_count: int = 0
    findings: list[dict[str, Any]] = Field(default_factory=list)
    findings_count: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    score: int = 100
    oldest_key_age_days: int = 0
    policy: dict[str, Any] = Field(default_factory=dict)
    recommendations: list[str] = Field(default_factory=list)
    read_only: bool = True
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)


# ---- S3 bucket policy linter: public/ACL offline eval (#51) ----
class S3PolicyLintRequest(BaseModel):
    """Offline S3 bucket policy/ACL audit over operator-supplied metadata.

    `buckets` accepts records shaped like the output of
    `aws s3api get-bucket-policy` / `get-bucket-acl`: name, optional `policy`
    (object or JSON string), optional `acl` (grant list), optional
    `public_access_block` (four switches). Policy bodies are never echoed.
    """

    buckets: Any = Field(default_factory=list)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class S3PolicyLintResult(BaseModel):
    buckets: list[dict[str, Any]] = Field(default_factory=list)
    bucket_count: int = 0
    public_count: int = 0
    public_policy_count: int = 0
    public_acl_count: int = 0
    cross_account_count: int = 0
    blocked_count: int = 0
    findings: list[dict[str, Any]] = Field(default_factory=list)
    findings_count: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    score: int = 100
    recommendations: list[str] = Field(default_factory=list)
    read_only: bool = True
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)


# ---- Helm chart SAST: templating + secret checks (#48) ----
class HelmAuditRequest(BaseModel):
    """Offline Helm chart files; all operator-supplied.

    `bundle` accepts a pasted text blob split on `=== path ===` markers.
    `files` accepts `{path, content}` rows (or `{name, text}`). At least one
    of the two is required. No template is rendered and no cluster is
    contacted. When `engagement_id` is set, findings are ledgered on `host`
    only if it is in scope.
    """

    bundle: str = ""
    files: list[Any] = Field(default_factory=list)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class HelmAuditResult(BaseModel):
    files: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    issues: list[str] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    risk_score: int = 0
    risk: str = ""
    read_only: bool = True
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)


# ---- IaC/Terraform misconfiguration scan (#49) ----
class IacScanRequest(BaseModel):
    """Offline Terraform/HCL text; all operator-supplied.

    `bundle` accepts a pasted text blob split on `=== path ===` markers.
    `files` accepts `{path, content}` rows (or `{name, text}`). At least one
    of the two is required. Nothing is planned or applied and no provider is
    contacted. When `engagement_id` is set, findings are ledgered on `host`
    only if it is in scope.
    """

    bundle: str = ""
    files: list[Any] = Field(default_factory=list)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class IacScanResult(BaseModel):
    files: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    issues: list[str] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    risk_score: int = 0
    risk: str = ""
    read_only: bool = True
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)


# ---- DNS mail-record hygiene (Next up) ----
class DnsMailHygieneRequest(BaseModel):
    """Offline SPF/DKIM/DMARC/CAA audit over operator-supplied records.

    `domains` accepts `{domain, txt, dmarc, dkim, caa}` rows: `txt` holds the
    domain's TXT values (SPF lives here), `dmarc` the `_dmarc` TXT rows, `dkim`
    `{selector, record}` rows and `caa` the CAA values. Record values are never
    echoed back. When `engagement_id` is set, findings are ledgered on `host`
    only if it is in scope. No resolver is queried.
    """

    domains: Any = Field(default_factory=list)
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class DnsMailHygieneResult(BaseModel):
    domains: list[dict[str, Any]] = Field(default_factory=list)
    domain_count: int = 0
    findings: list[dict[str, Any]] = Field(default_factory=list)
    finding_count: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    score: int = 100
    recommendations: list[str] = Field(default_factory=list)
    read_only: bool = True
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)


# ---- NTLM relay lab plan (Next up) ----
class NtlmRelayPlanRequest(BaseModel):
    """Offline NTLM relay lab plan inputs; all operator-supplied.

    `targets` is an explicit list of relay targets, each a string such as
    `smb://10.10.10.20` (or `10.10.10.20:445`) or an object
    `{scheme, host, port}`. `dc_ip` is the lab domain controller's IP literal.
    Credential material is never accepted or echoed; secretsdump argv carries
    placeholders. Nothing is executed or written: the result is an argv plan
    with cancellation commands and a receipt-only runner seam. When
    `engagement_id` is set, lab-escape issues are ledgered on `host` only if it
    is in scope.
    """

    interface: str = "eth0"
    domain: str = ""
    dc_ip: str = ""
    targets: list[Any] = Field(default_factory=list)
    timeout_seconds: int = 600
    host: str = "127.0.0.1"
    engagement_id: str | None = None


class NtlmRelayPlanResult(BaseModel):
    interface: str = ""
    domain: str = ""
    dc_ip: str = ""
    targets: list[dict[str, Any]] = Field(default_factory=list)
    steps: list[dict[str, Any]] = Field(default_factory=list)
    artifacts: list[dict[str, Any]] = Field(default_factory=list)
    cancel: dict[str, Any] = Field(default_factory=dict)
    execution: dict[str, Any] = Field(default_factory=dict)
    issues: list[dict[str, Any]] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)
    target_notes: list[str] = Field(default_factory=list)
    read_only: bool = True
    limitations: str = ""
    sandbox: bool = False
    ingested: int = 0
    skipped_out_of_scope: list[str] = Field(default_factory=list)
