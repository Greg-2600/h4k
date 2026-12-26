# h4k — session context for AI agents

This file gives an agent everything needed to work safely and correctly on
this repo. Read it before touching code.

## What this is

**h4k** is a self-contained, containerized **offensive-security analysis
platform** for a school capstone. It drives **Metasploit** over its RPC interface
and layers a modern analysis stack on top — coverage-guided fuzzing, static
analysis (Semgrep + heuristics), supply-chain/SBOM checking, an opt-in attack
toolkit, keyless local-LLM (opencode relay) root-cause/patching assistance, and responsible-
disclosure scaffolding.

> **Authorization is not optional.** Every aggressive action (cred testing,
> Metasploit exploits, deep toolkit, fuzzing, AI-assist) is **opt-in and off by
> default**. A plain scan only reconnoiters/advises. This is a lab tool for
> systems you own or have written permission to test.

## Repo layout (top level)

```text
HACKING/                 git root
  .venv/                 local dev venv (host tooling only; NOT in the container)
  pyproject.toml         linter/test config (black/ruff/isort/flake8/mypy/pylint/bandit)
  Makefile               fmt / fix / lint / test / e2e / coverage / build / up / down
  requirements.txt       runtime deps
  requirements-dev.txt   lint+test toolchain
  RELEASE_NOTES.md       feature + design-decision inventory
  ROADMAP.md             prioritized work
  docs/                  full documentation set (user / dev / security / examples)
  AGENTS.md              this file — read me first
  h4k/                   the main platform image
    Dockerfile           debian12 + postgres + tor + metasploit + offensive tools
    docker-compose.yml   h4k + vulnlab + sidecar profiles on h4k-net
    entrypoint.sh        boot: postgres -> msfdb -> tor -> msfrpcd -> uvicorn
    api/                 FastAPI app
      main.py            app + lifespan (starts periodic updater)
      schemas.py         all pydantic models
      routers/           scan.py, source.py, update.py, net.py, engagement.py
      services/          111 modules (see below)
    data/                cves.json, creds.json, wordlists, custom_rules.json (runtime)
    web/                 dashboard + native Operations panes
                         (index.html, app.js, style.css)
    scripts/             DNS recon bash tools
    README.md            main human doc (PHRACK-style)
  vulnlab/               intentionally-vulnerable fuzzing TARGET (separate container)
  demos/sca-demo/        SCA fixture: committed package-lock pinning lodash 4.17.20
  tests/                 pytest suites (unit + API) and tests/e2e/ (Selenium)
  docs/                  documentation (see docs/index.md)
```

## How to run everything

```sh
# build the platform image
cd h4k && docker build -t h4k .

# run it (host networking so it can reach lab hosts + the opencode relay)
docker run -d --name h4k --network host -p 3137:3137 \
  -v h4k_data:/opt/h4k/data \
  -e API_PORT=3137 -e MSF_PASSWORD=h4k_msf_rocks \
  -e H4K_AI_PROVIDER=openai_compatible -e H4K_AI_KEYLESS=1 \
  -e H4K_AI_URL=http://127.0.0.1:3777/v1/chat/completions \
  -e H4K_AI_MODEL=opencode/beam-free \
  h4k
# → web UI at http://localhost:3137
# (start the relay first: OPENCODE_MODEL=opencode/beam-free python3 h4k/scripts/opencode_relay.py)

# or via compose (h4k + vulnlab)
docker compose up --build

# fuzzing lab target (separate)
cd vulnlab && docker build -t vulnlab . && \
  docker run --rm --name vulnlab -p 127.0.0.1:8080:8080 vulnlab

# sandbox mode (no network, no Metasploit, deterministic) — used by CI + demos
cd h4k/api && H4K_SANDBOX=1 H4K_DATA_DIR=/tmp/h4k-demo \
  python3 -m uvicorn main:app --port 3137
```

**Operations workspace:** `/` → **Operations** tab (labs, AD, telemetry,
nightly, report/findings/approvals/paths, settings). Fuzz lives in Exploit.
`/ops` redirects to `/?tab=ops`; the UI is native (no iframe, no second document).

**Important:** after `docker build -t h4k .`, you must `docker run` (or `compose
up`) to start the container — building alone does not leave it running. The API
is what the UI talks to.

## Dev / test loop (host, uses .venv)

```sh
source .venv/bin/activate        # or use .venv/bin/<tool>
make fmt                         # black + isort
make fix                         # ruff --fix
make lint                        # black ruff isort flake8 mypy pylint bandit
make test                        # pytest (unit + API)
make e2e                         # Selenium browser suite (headless Chrome)
make coverage                    # pytest --cov (90% gate)
```

All linters must pass before commit. Tests currently **1835 collected** unit + API
(+79 Selenium e2e; 1914 total) via `pytest --collect-only -q`; the coverage gate
is 90% (enforced in pyproject). CI runs `lint`, `test` and the Selenium suite.

## The API surface (FastAPI, all under /api)

Host recon/scan:

- `POST /scan` `{target, mode, do_dns_recon, do_vuln_scan, try_default_creds, open_sessions, do_attack}`
- `GET /jobs` `?active=true` (job monitor: merges **all** job families), `GET /jobs/{id}`
- `GET /report/{id}`, `POST /scan/{id}/abort`
- `GET /export/{id}?fmt=json|md`
- `GET /api/session/report?fmt=json|md|pdf` (one-click assessment; PDF masks passwords)
- `GET /neighbors` (ARP)
- `POST /api/net/ipv6/discover` (NDP table + explicit-CIDR nmap -6, scope-enforced asset ledger)
- `POST /attack`, `GET /attack/{id}`
- `POST /deepattack` (hydra/nikto/sqlmap/smb/dns toolkit)
- `POST /passattack` (opt-in hydra credential guessing with tuning `profile` + chunked `resume`), `GET /passattack/profiles`, `POST /passattack/plan` (offline chunk/resume plan)
- `POST /vulnleads`, `GET /api/cpe/correlate` (banner fields → CPE 2.3 → version-aware CVE matches)
- `GET /api/kev/check` + `POST /api/kev/enrich` (bundled snapshot) + `POST /api/kev/refresh` (opt-in live)
- `POST /spider` (opt-in same-origin DAST crawl: depth-bounded link/form map, auth header/cookie, scope-enforced asset ledger)
- `GET /api/automation/status`, `GET|POST /api/automation/schedules`, `PATCH|DELETE /api/automation/schedules/{id}` (nightly schedule CRUD; engagement lookups fail closed with 503, and PATCH validates a replacement engagement before writing)
- `POST /fuzz`, `GET /fuzz/{id}`, `POST /fuzz/minimize`, `POST /fuzz/bisect`
- `GET|POST /api/fuzz-workbench/*` (offline string workbench: dictionary presets, encoders, unsigned/HMAC JWT builder, regex tester) + `POST /api/fuzz-workbench/digest` (bounded Markdown handoff of saved dictionary/encode/jwt/regex results; no token, key material or secret echo)
- `POST /api/fuzz/shard` (N workers, merged registry)
- `POST /api/fuzz/afl` (offline AFL++ handoff: persistent harness + compile/run argv, `fuzzer_stats` parse, crash-trace dedup; sandbox canned)
- `POST /api/rate_fuzz` (polite throttle probe + ledger)
- `POST /api/stateful_fuzz` (login → authed-flow fuzz + ledger)
- `GET|POST /api/corpus`, `POST /api/corpus/import`, `GET|DELETE /api/corpus/{sha}`, `POST /api/corpus/diff`, `POST /api/corpus/diff/digest`, `POST /api/corpus/retention`, `POST /api/corpus/retention/digest` (shared seed store; diff two manifests, render a Markdown growth digest, plan a read-only retention keep/drop, or render that plan as a Markdown digest without reading seed bytes)
- `POST /api/pcap/seeds` (classic pcap → deduped per-flow seeds; opt-in verbatim TCP replay)
- `POST /api/coverage/import` (llvm-cov HTML or lcov → totals + badge + optional threshold gate; offline)
- `POST /api/openapi/import` (OpenAPI 3.x / Swagger 2.0 JSON or YAML → sorted fuzz targets; offline)
- `POST /api/har/import` (browser HAR export → deterministic, deduped HTTP fuzz seeds; secrets/cookies redacted, offline)
- `POST /api/graphql/import` (GraphQL introspection JSON → sorted probe targets with nested selections + typed variables; offline)
- `POST /api/grpc/import` (gRPC `FileDescriptorSet` JSON → sorted method paths + request payload shapes + mutation points; offline)
- `POST /container_surfaces` (read-only), `POST /container_fuzz` + `GET /container_fuzz/{id}` (surface fuzz jobs)
- `GET|POST /api/fuzz-profiles`, `DELETE /api/fuzz-profiles/{name}` (auth presets; values never listed)

CTF / lab toolkit (opt-in, each explicit):

- `POST /zap`, `POST /john`, `POST /aircrack`, `POST /tshark/pcap`, `POST /tshark/live`
- `POST /nmap/nse`, `GET /api/nse/suggest` (offline script picker) + `GET /api/nse/services`, `POST /tls/fingerprint` (handshake inventory + C2 leads) + `POST /tls/inventory` (cert inventory + ledger) + `POST /api/tls/inventory/digest` (offline Markdown handoff of a saved cert inventory; no handshake/store/clock/credentials), `GET /api/intel/formats` + `POST /api/intel/import` (BYO Shodan/Censys JSON, no keys), `POST /nikto`, `POST /ssrf/probe` (metadata SSRF pack + ledger), `POST /nuclei` (+ `GET /nuclei/templates` offline bundle), `POST /gobuster`, `POST /ffuf` + `POST /wpscan` (explicit opt-in web enumeration with curated wordlists, pre-run scope check + ledger), `GET /api/sqlmap/tampers` + `POST /api/sqlmap/tamper|dump` (explicit tamper checklist, dump → flag/UNVERIFIED-cred ledger), `POST /jwt/test` (JWT audit + alg-confusion + ledger), `POST /kubelet/audit` (read-only kubelet exposure audit + ledger), `POST /rbac/audit` (offline K8s RBAC audit + ledger), `POST /docker/guard` (socket exposure detect + policy + ledger), `POST /api/bloodhound/ingest` (offline SharpHound JSON → graph overlay + ledger), `POST /container_escape`, `POST /lateral`, `POST /db_interrogate`
- `POST /kerberos/asrep`, `POST /kerberos/kerberoast` (explicit roast, optional John crack)
- `POST /firetv/*` (recon, mdns, ssdp, connect, pair, state, shell, keyevent,
  apps, pull, screenshot, logcat, install, disconnect — Fire TV / Android TV via adb;
  mdns/ssdp sweeps persist in-scope hosts as assets with `engagement_id`)
- `POST /tryLocalRoot_go_bro` (one-shot local-root assessment: userns +
  docker-group tries + host audit, read-only, no password)
- `POST /api/privesc/suggest` (10-check read-only checklist, sandbox canned)
- `POST /smb/shares` (read-only share inventory, null session default) + `GET /api/engagement/{id}/shares` (ledger, also in graph payload) + `GET /api/engagement/{id}/shares/digest` (read-only Markdown ledger handoff: host/share/type/access flags/comment/first-seen, bounded rows, no credential material) + `POST /api/smb/shares/delta` (offline diff of two stored share-ledger snapshots: added/removed/access-changed shares, bounded rows, no credentials) + `POST /api/smb/shares/delta/digest` (bounded Markdown retest handoff of that delta; no store, clock or credential material)
- `POST /api/snmp/audit` (offline SNMP community + numeric-walk hygiene; factory names reported, other communities and walk values dropped; scope-enforced ledger)
- `POST /api/session/fuzz` (offline header/cookie mutation triage: strip/empty/swap/role/case/duplicate → auth-bypass + privilege-escalation leads; markers never echoed; scope-enforced ledger)

Engagement (persistent memory + cred propagation, engagement router):

- `POST /api/engagement` (declare authorized scope), `GET /api/engagement`, `GET|DELETE /api/engagement/{id}`
- `POST /api/engagement/parse-scope` (validated CIDR list: bare IPv4 `/32`, bare IPv6 `/128`, first-seen dedupe; invalid token 400; nothing stored)
- `POST /api/engagement/{id}/ingest` (raw report or `{job_id}`) → asset graph
- `POST /api/engagement/{id}/nmap/import` (pasted `nmap -oX` XML) + `.../nmap/import/upload` (multipart file) → scope-enforced asset graph, idempotent upserts, skipped down/out-of-scope hosts
- `GET /api/engagement/{id}/assets|credentials|graph`, `GET .../graph/canvas` (deterministic x/y layout for the interactive SVG canvas + PNG export)
- `GET /api/engagement/{id}/propagate/plan` (dry run, spray policy: `max_per_user` + `jitter_max`), `POST /api/engagement/{id}/propagate` (opt-in, lockout ledgered as `locked`)
- `GET /api/engagement/{id}/hygiene` (read-only reuse/weak/default summary + score)
- `GET /api/engagement/{id}/timeline` (read-only chronology from stored timestamps: hosts/services → credentials/access → attempts → findings → objectives; phases, milestones, gaps; `fmt=md`, credentials never include passwords)
- `GET /api/engagement/{id}/vulns/export` (read-only handoff of effective findings: severity/host/CWE/CVSS + suppression/re-score state, formula-safe CSV default; `fmt=json` for schema-versioned whitelisted JSON, `schema_version: 1`; `include_suppressed=false` for active-only, passwords never included)
- `POST /api/findings/csv-delta` (offline diff of two findings CSV exports: new/fixed/changed rows, per-column before/after, severity movement; nothing stored)
- `POST /api/findings/csv-delta/digest` (offline Markdown retest handoff of the findings CSV delta: counts, severity movement, bounded added/fixed/changed tables, duplicates/skipped rows; nothing stored)
- `POST /api/findings/json-delta` (offline diff of two schema-versioned findings JSON exports: new/fixed/changed rows, per-field before/after with suppression/re-score fields preserved, severity movement; nothing stored)
- `POST /api/findings/json-delta/digest` (offline Markdown retest handoff of the findings JSON delta: schema version, counts, severity/suppression/re-score movement, bounded added/fixed/changed tables, duplicates/skipped rows; nothing stored)
- `POST /api/assets/csv-delta` (offline diff of two asset-inventory CSV exports: added/removed/changed hosts, per-column before/after, verified-access movement; nothing stored)
- `POST /api/assets/csv-delta/digest` (offline Markdown retest handoff of the asset-inventory delta: host counts, verified-access movement, bounded added/removed/changed tables, duplicates/skipped rows; nothing stored)
- `POST /api/assets/digest` (offline Markdown handoff of a saved asset-inventory export: per-host inventory, verified access, open services/shares, bounded rows, no store/clock/network/credentials)
- `GET /api/engagement/{id}/compare/{other_id}` (read-only two-run diff: hosts/services/vulns/verified credentials/objectives added-cleared-changed + attack-path count/score deltas; `fmt=md`; passwords never copied)
- `POST /api/engagement/snapshot-diff` (offline diff of two exported engagement snapshots: same added/cleared/changed sections + path count/score deltas; no store, clock, network, model or password copying)
- `POST /api/engagement/snapshot-diff/digest` (offline Markdown handoff of the snapshot diff: from/to labels, summary counts, bounded added/removed/changed host/service/finding/credential/objective tables + path count/score deltas; no store, clock, network, model or password copying)
- `POST /api/engagement/{id}/vulns/suppress` (reason + expiry, audit-trailed) + `DELETE .../vulns/suppress` + `GET .../vulns/suppressions|effective`
- `POST /api/engagement/{id}/vulns/override` (CVSS v3.1/v4.0 re-score, append-only audit trail) + `GET .../vulns/overrides` (history; `effective` applies the newest)
- `GET /api/engagement/{id}/vault` (masked loot: creds/flags/shares, `reveal=true` unmasks) + `GET .../vault/export` (md/json handoff)
- `GET /api/engagement/{id}/propagate/plan` (dry run), `POST /api/engagement/{id}/propagate` (opt-in)
- `POST /api/engagement/{id}/rescan` (recon-only scheduled-style pass now), `GET .../watch/digest` (markdown alert digest, `fmt=json` for data), watch `interval` cadence in config
- `POST|GET /api/engagement/{id}/crown-jewels`, `DELETE .../crown-jewels/{id}`
- `GET /api/engagement/{id}/attack-paths` (scored paths to crown jewels)
- `GET /api/engagement/{id}/attack-surface` (per-host 0-100 attack-surface score: findings, service class, verified access, crown jewels, shares; named factors + bands; read-only/offline) + `GET .../attack-surface/digest` (bounded read-only Markdown handoff of the ranking; no credential material, clock or network)
- `GET /api/engagement/{id}/attck` (technique mapping + detection guidance)
- `GET /api/engagement/attck/techniques` (catalog)
- `POST /api/engagement/sandbox-seed` (sandbox mode only: seeded demo engagement)

Source analysis (source router):

- `POST /source/scan` (git URL SAST), `POST /source/scan/upload` (zip/tar/tgz)
- `POST /source/exploit`, `POST /source/exploit/download` (PoC/disclosure skeleton)
- `POST /source/sca`, `GET /source/sca/git`, `GET /source/sca/sbom` (SCA/SBOM)
- `POST /source/triage`, `POST /source/triage/minimize`
- `POST /source/ai`, `POST /source/ai/loop`, `GET /source/ai/models` (Ollama)
- `POST /source/rules/test`, `GET /rules`, `POST /rules/save`, `DELETE /rules/{id}`, `POST /rules/run`
- `POST /source/report/merge`, `POST/GET /source/report/md`
- `POST /source/finding-workflow` (offline bulk ops/filters/threads/kanban board), `POST /source/finding-workflow/digest` (bounded Markdown board handoff; pure offline, ignores engagement_id)
- `POST /source/reachability` (import-graph dead-code triage)
- `POST /source/secrets/scan` (committed secrets + baseline/allowlist)
- `POST /source/taint/scan` (offline source→sink taint pack + ledger)
- `POST /source/sast/multilang` (offline Go+Rust source→sink pack + ledger)
- `POST /source/sarif/export`, `POST /source/sarif/import` (SARIF interchange)
- `POST /source/sanitizer/diff` (offline ASan/UBSan/MSan compare)
- `POST /source/ci/gate` (SAST CI gate: threshold + audited ignores)
- `POST /source/sast/delta` (diff-only SAST findings per PR: new/fixed/moved)
- `POST /source/suppress/match` (NOSAST with expiry + owner: suppressed/active/expired)
- `POST /source/verify/fix` (verify-fix retest: persists/fixed/new/flaky + dedup)
- `POST /source/xss-lab` (offline XSS catch/replay triage: lab-only catcher plan + capture classification + replay outcome, scope-enforced ledger)
- `POST /source/iam-key-hygiene` (offline IAM access-key age/idle/root audit over supplied metadata; ids masked, scope-enforced ledger)
- `POST /source/s3-policy-lint` (offline S3 bucket-policy/ACL public-exposure lint over supplied metadata; policy bodies never echoed, scope-enforced ledger)
- `POST /source/dns-mail-hygiene` (offline SPF/DKIM/DMARC/CAA audit over supplied records; record values never echoed, no resolver call, scope-enforced ledger)
- `POST /source/ntlm-relay-plan` (offline receipt-only NTLM relay lab plan: mitm6 + ntlmrelayx + secretsdump argv, explicit targets + cancellation, scope-enforced lab-escape ledger; no execution or credential material)
- `POST /source/session-recon/digest` (offline bounded Markdown digest of a saved session recon result: identity, system facts, network addresses/peers, process signals, environment names only, masked loot labels; no secret values, session, process, file, socket, clock or network)
- `POST /source/endpoint-telemetry/digest` (offline bounded Markdown digest of a saved endpoint-telemetry audit: Sysmon lint, Velociraptor artifact plan (never run), osquery/Wazuh agent status and coverage gaps with sorted findings; no deploy, collector, query, file, socket, clock or network)
- `POST /source/evidence-locker/digest` (offline bounded Markdown digest of a saved evidence locker result: integrity summary, ledger/custody verification, attestation, air-gap import result and field-kit gaps with evidence ids only; no filesystem write, payload, custody value, socket, clock or network)
- `POST /source/iac-scan` (offline Terraform/HCL misconfiguration scan over supplied files; secret values never echoed, scope-enforced ledger)
- `POST /source/ossfuzz`

Updater:

- `POST /update`, `GET /update/last`, `GET /update/should`

Health/diagnostic:

- `GET /health`

## Services (api/services/) — quick reference

| module | purpose |
|--------|---------|
| `msfrpc.py` | thin pymetasploit3 wrapper over msfrpcd |
| `scan_pipeline.py` | orchestrator: recon -> fingerprint -> scan -> creds -> attack |
| `modes.py` | stealth / tor / overt config |
| `report.py` | scoring + recommendations + report models |
| `cve_lookup.py` | offline curated CVE matcher (+ refresh) |
| `cpe.py` | banner fields → CPE 2.3 identity + version-aware CVE correlation |
| `creds.py` | default-credential archive matching |
| `attack.py` | opt-in Metasploit exploit execution (per-module option validation) |
| `toolkit.py` | opt-in non-Metasploit toolkit (hydra/nikto/sqlmap/ffuf/wpscan/...) |
| `web_enum.py` | explicit ffuf/WPScan endpoints: curated wordlists, output parsing, scope-checked ledger mapping, sandbox canned |
| `hydra_tuning.py` | hydra tuning profiles + chunked checkpoint/resume for the opt-in password attack (counts only, no candidates stored) |
| `sqlmap_flow.py` | explicit SQLmap tamper checklist + dump-table parsing → flag ledger + UNVERIFIED credentials, sandbox canned |
| `nuclei.py` | opt-in Nuclei CVE-template scan: offline bundle (`data/nuclei-templates`), finding→vuln ledger (`to_ledger`), sandbox stand-in |
| `discovery.py` | ARP neighbor discovery (arp-scan / cache / msf) |
| `security.py` | traceroute + exposure -> posture heuristic |
| `fuzzer.py` | signal-guided HTTP mutation engine + real libFuzzer crash minimizer |
| `bisect.py` | generic ddmin crash bisection: offline marker mode + opt-in bounded HTTP replay, traceable |
| `container_fuzz.py` | Docker API / kubelet / containerd-framing / HTTP surface fuzzing (job-based) + read-only surface inventory |
| `fuzz_profiles.py` | named auth presets for fuzz runs (values stay server-side) |
| `crashes.py` | crash fingerprinting + dedup (N crashes -> M distinct bugs) |
| `vulnleads.py` | EOL/beta/old version flagging |
| `sast.py` | regex heuristics (+ Semgrep merge) SAST |
| `semgrep.py` | real Semgrep engine + test_rule() custom-rule validate |
| `reachability.py` | import-graph dead-code triage (py/JS/php) + entry guessing |
| `ci_gate.py` | SAST CI gate: threshold + audited ignore list |
| `sast_delta.py` | diff-only SAST per PR: new/fixed/moved + tolerance |
| `suppress.py` | NOSAST directives with owner/expiry: suppressed/active/expired |
| `verify_fix.py` | verify-fix retest: persists/fixed/new/reappeared-flaky + dedup |
| `secret_baseline.py` | committed-secret scan with baseline diff + allowlist |
| `taint_pack.py` | source→sink taint pack (Python/JS/PHP) + scope-enforced ledger |
| `multilang_sast.py` | source→sink pack for Go + Rust services + scope-enforced ledger |
| `sarif_exchange.py` | h4k↔SARIF 2.1.0 interchange (lossless h4k round-trip) |
| `fuzz_shard.py` | N-worker disjoint-slice coordinator over one locked CrashRegistry |
| `afl_runner.py` | offline AFL++ persistent harness + compile/run argv, `fuzzer_stats` parse, crash-trace dedup through `CrashRegistry`; nothing compiles or executes |
| `ratefuzz.py` | polite 429/Retry-After backoff probe + throttle characterization |
| `stateful_fuzz.py` | login → authed-flow fuzz with session harvest + ledger |
| `sanitizer_diff.py` | pasted-report ASan/UBSan/MSan coverage compare + one confirming rebuild |
| `jwt_tester.py` | offline JWT audit + capped HMAC crack + live alg-confusion vs marker, ledgered, sandbox canned |
| `corpus.py` | persistent content-addressed shared seed store (dedup, caps, sidecars) |
| `corpus_diff.py` | pure offline diff of two corpus manifests (added/removed/resized, byte deltas, duplicate counts; never reads seed bytes) + bounded Markdown growth digest |
| `corpus_retention.py` | pure offline deterministic retain/drop plan for a corpus manifest under entry/byte caps (`oldest`/`newest` eviction, per-row byte overflow, bounded Markdown keep/drop digest; never deletes or reads seed bytes) |
| `pcap_seeds.py` | offline classic-pcap → per-flow deterministic fuzz seeds + opt-in verbatim TCP replay |
| `ssrf_pack.py` | opt-in metadata SSRF probe pack (AWS/GCP/Azure + encoding bypasses) + scope-enforced ledger, sandbox canned |
| `sca.py` | SBOM (trivy) + osv-scanner SCA + scan_secrets + scan_licenses |
| `triage.py` | crash -> bug-class/CWE/patch-direction/minimize |
| `sanitizer.py` | sanitizer-first: ASan/UBSan flags, trace env, bug-class table |
| `ai.py` | LLM provider (default local Ollama qwen2.5; OpenAI-compatible opt-in) |
| `ai_loop.py` | AI exploit-first loop: root-cause + minimal trigger (confirm) + patch + verify |
| `rules.py` | persistent custom-rule library |
| `merged_report.py` | one-click consolidate scan+SAST+SCA+fuzz+triage |
| `ossfuzz.py` | OSS-Fuzz-style build+asan+fuzz auto-runner |
| `ingest.py` | source ingest (zip/tar/tgz or git clone), zip-slip-safe |
| `updater.py` | periodic tool/rule/data auto-refresh |
| `engagement.py` | persistent engagement store (scope-enforced asset graph + crown jewels) |
| `engagement_compare.py` | read-only two-run diff (hosts/services/vulns/creds/objectives + path deltas; passwords never copied) |
| `engagement_snapshot_diff.py` | pure offline diff of two exported engagement snapshots (same sections/path deltas as live compare; bounded input, no store/clock/network/model, passwords never copied) + bounded Markdown digest |
| `privesc_suggest.py` | read-only linPEAS-style checklist (10 checks, pass/fail + fix hints, sandbox canned) |
| `kev.py` | KEV/EPSS enrichment from a real stamped snapshot + best-effort live refresh |
| `cert_inventory.py` | TLS cert inventory across hosts (expiry/self-signed/weak, scope-enforced vuln ledger, sandbox canned) + pure offline bounded Markdown inventory digest |
| `intel_import.py` | BYO Shodan/Censys JSON normalize → scope-checked asset/vuln ledger (no keys) |
| `ipv6_discovery.py` | IPv6 NDP table + explicit-CIDR nmap -6 sweep, scope-enforced asset ledger, sandbox canned |
| `zeroconf_map.py` | mDNS/SSDP sweep normalization + scope-enforced asset ledger, sandbox canned |
| `tls_fingerprint.py` | active TLS handshake inventory (version/cipher/cert) + exact-match watchlist + heuristic C2 leads, sandbox stand-in |
| `pdf_report.py` | one-click assessment PDF: reportlab render of the session report (passwords masked) |
| `loot_vault.py` | masked loot vault: verified creds + flags + shares, redaction + masked md/json export |
| `kerberos.py` | AS-REP + Kerberoast via impacket (explicit roast, optional John crack, sandbox canned hashes) |
| `nse_suggest.py` | curated service → NSE script map (suggest offline, run explicit) |
| `binary_triage.py` | offline YARA/AV/Ghidra/capa/firmware metadata normalization into per-sample verdicts + capability tags + SBOM/secret rollup (values ignored); receipt-only `TriageRunner` stub; scope-enforced ledger, sandbox canned |
| `iot_ot_pack.py` | offline IoT/OT metadata: curated default-cred match, read-only Modbus/S7 plans (writes refused), passive BACnet/MQTT, CoAP/SIP plans behind a receipt-only `ProbeRunner` stub; scope-enforced ledger, sandbox canned |
| `ad_domain_pack.py` | offline AD domain audit: ADCS ESC1-ESC8 + ticket-forge signals + DCSync replication rights + LAPS rotation/exposure + GPO lint over operator-supplied metadata (no LDAP/SMB/nmap), scope-enforced ledger, sandbox canned + pure offline bounded Markdown audit digest |
| `ntlm_relay_plan.py` | offline receipt-only NTLM relay lab plan: validated mitm6 + ntlmrelayx + secretsdump argv, explicit targets + cancellation, receipt-only runner seam, public-target lab-escape ledger; never executes or accepts credentials |
| `bloodhound_ingest.py` | offline SharpHound/BloodHound JSON → typed nodes/edges + high-value BFS overlay (membership/sessions/admin/containment/delegation/ACL), scope-enforced ledger, sandbox canned |
| `endpoint_telemetry.py` | offline endpoint-telemetry audit: Sysmon config lint (missing events, broad exclusions, hashing) + Velociraptor artifact plan (never run) + osquery/Wazuh agent status + coverage gaps + bounded Markdown digest, scope-enforced ledger, sandbox canned |
| `evidence_locker.py` | offline evidence ledger (SHA-256 payload hashes + append-only chain), chain-of-custody hash chain, hash-attestation manifest, air-gap bundle build/verify, field kit checklist + bounded Markdown digest (evidence ids/safe metadata only; no payloads/custody values), scope-enforced ledger, sandbox canned |
| `web_headers_audit.py` | offline web response-config audit: missing/weak security headers, cookie Secure/HttpOnly/SameSite + prefix checks, CORS wildcard/reflection/null-origin checks (values never echoed), scope-enforced ledger, sandbox canned |
| `cache_host_pack.py` | offline cache-deception (static-suffixed private paths, cacheable authenticated responses) + host-header poisoning (reflection, unknown-host acceptance, cache poison, X-Forwarded-Host trust) audit over operator-supplied observations, scope-enforced ledger, sandbox canned |
| `web_inject_pack.py` | offline web-injection audit: SSTI markers/timing/engine errors, XXE file/OOB/DOCTYPE, deserialization sink index + magic leads (no payloads), SSRF metadata/internal/redirect/scheme, allowlist confusion tester (userinfo, encoding, numeric IP) |
| `web_logic_pack.py` | offline web-logic + asset-hygiene audit: IDOR cross-tenant/anon/predictable-id, race duplicates/idempotency/TOCTOU, price negative/client-supplied/coupon/currency, dangling/claimable/parked CNAMEs, expired/parked/SRI-less includes, public sourcemaps + secret kinds (labels only) + endpoint leaks + debug flags |
| `xss_lab.py` | offline XSS catch/replay lab: lab-only catcher plan (public callbacks refused, marker, no payload), reflected/stored/DOM capture triage (cookie names + token kinds only, values never echoed), receipt-only replay plan with confirmed/rejected/inconclusive outcome, scope-enforced ledger, sandbox canned |
| `fuzz_workbench.py` | offline fuzz workbench: bounded/deduped dictionary presets + base64/url/hex/html/unicode/json encoders + unsigned or HMAC JWT builder + regex tester with highlight spans + bounded Markdown digest of saved results (key/token material never echoed) |
| `coverage_import.py` | offline llvm-cov HTML / lcov import: per-file + total line/function/branch/region coverage, shields.io-shaped badge (line coverage bands), optional threshold gate; no run, file read or network |
| `openapi_import.py` | offline OpenAPI 3.x / Swagger 2.0 JSON or YAML → sorted method/URL/parameter/body/auth fuzz targets; local refs only, no fetch, socket, file read or ledger |
| `har_import.py` | offline HAR 1.2 JSON → sorted, deduped HTTP request fuzz seeds (method, URL, safe selected headers, redacted body template); cookie/auth values, userinfo and sensitive fields scrubbed; no replay, socket, file read or ledger |
| `graphql_import.py` | offline GraphQL introspection JSON → sorted operation documents, nested type-shaped selections, typed variable defaults and argument/field mutation points; depth/target caps, no query, socket, file read or ledger |
| `grpc_import.py` | offline gRPC `FileDescriptorSet` JSON → sorted `/Service/Method` targets with streaming flags, type-shaped request templates, field/enum/map shapes and mutation points; depth/target caps, no reflection call, channel, socket, file read or ledger |
| `session_fuzz.py` | offline header/cookie session-fuzz triage: strip/empty/swap/role/case/duplicate mutations → auth-bypass + privilege-escalation leads (markers never echoed), scope-enforced ledger, sandbox canned |
| `smb_shares.py` | read-only SMB share inventory (smbclient/smbmap parse, scope-enforced share ledger + graph payload) + bounded Markdown share-ledger digest + pure offline share-ledger delta (added/removed/access-changed, whitelisted rows, no credential material) + bounded Markdown delta digest |
| `snmp_audit.py` | offline SNMP community + numeric-walk hygiene: factory communities named, other communities/usernames/values dropped, cleartext/writable/v3-level/sensitive-MIB findings; scope-enforced ledger, sandbox canned |
| `cvss.py` | CVSS v3.1 exact base scoring + v4.0 validated/operator-asserted score, severity bands (powers re-score overrides) |
| `hygiene.py` | read-only credential hygiene: reuse/weak/default summary + score over verified creds |
| `iam_key_hygiene.py` | offline IAM access-key hygiene: age/rotation + idle/never-used + inactive residue + root-account keys, masked ids, supplied-time clock, scope-enforced ledger |
| `s3_policy_lint.py` | offline S3 bucket-policy/ACL public-exposure lint: anonymous + any-AWS-account Allow statements, public ACL groups, condition quality and public-access-block state; policy bodies never echoed, scope-enforced ledger |
| `iac_scan.py` | offline Terraform/HCL misconfiguration scan: world-open ingress, public ACLs/databases, unencrypted storage, wildcard IAM, disabled deletion protection and literal secrets; secret values never echoed, scope-enforced ledger |
| `image_scan.py` | offline container-image trivy JSON ingest: deduped, severity-ranked CVE/package findings scoped to an engagement; no image pull, registry or trivy run |
| `docker_guard.py` | docker/containerd/podman socket exposure audit: supplied snapshot or read-only local probe (stat, groups, `DOCKER_HOST`), per-finding hardening policy; userinfo scrubbed, scope-enforced ledger, sandbox canned |
| `engagement_timeline.py` | read-only engagement chronology from stored timestamps (phases, milestones, gaps, markdown export; passwords never copied) |
| `findings_csv.py` | pure effective-findings CSV renderer (severity-first order, CWE/CVSS + suppression/re-score state, formula-safe cells; no store read, clock or model) |
| `findings_json.py` | pure effective-findings JSON renderer (schema-versioned, severity-first, whitelisted suppression/re-score fields, deterministic content; no store read, clock or model) |
| `findings_delta.py` | pure offline diff of two findings CSV exports (added/fixed/changed/unchanged, per-column before/after, severity movement, bounded duplicate/error reporting; plus bounded Markdown digest; no store, clock or model) |
| `findings_json_delta.py` | pure offline diff of two schema-versioned findings JSON exports (added/fixed/changed/unchanged, per-field native before/after preserving suppression/re-score, severity movement, bounded duplicate/error reporting; plus bounded Markdown digest; no store, clock or model) |
| `asset_inventory.py` | pure CSV export + bounded Markdown digest of an operator-supplied asset-inventory export (whitelisted columns, verified/busiest order, no creds/store/clock/network) |
| `asset_inventory_delta.py` | pure offline diff of two asset-inventory CSV exports (added/removed/changed/unchanged hosts, per-column before/after, verified-access movement, bounded duplicate/error reporting; plus bounded Markdown digest; no store, clock or model) |
| `finding_workflow.py` | offline finding workflow board (bulk ops, saved filters, threads, todo/doing/done kanban) + bounded Markdown digest (severity/due-date order, overdue list, filter summary; no store, clock, network or model) |
| `attack_surface.py` | deterministic per-host 0-100 attack-surface score from open service classes, live findings, verified logins, shares and crown jewels; named factors + severity bands + bounded Markdown digest handoff; no network, tool, clock or model |
| `rescan.py` | per-engagement scheduled recon passes (due-check + digest MD) |
| `demo_seed.py` | one-click 5-minute talk seed: sandbox-only canned engagement + deterministic UI-backed run sheet (counts only, no credential values) |
| `graph_canvas.py` | deterministic canvas layout for the asset graph (hosts circle, services ring, creds top row; powers the interactive SVG + PNG export) |
| `dast_spider.py` | opt-in lightweight DAST crawl: depth-bounded same-origin BFS, auth header/cookie, form map, scope-enforced asset ledger, sandbox stand-in |
| `propagate.py` | credential propagation: replay verified creds across in-scope services |
| `spray_guard.py` | lockout-aware spray policy: per-user cap, jitter, locked-user ledger stop |
| `attack_paths.py` | crown jewels -> scored, evidence-backed attack paths |
| `flag_paths.py` | foothold -> captured-flag chains (one objective per flag host) |
| `attck.py` | MITRE ATT&CK technique mapping + defender detection guidance |
| `sandbox_exec.py` | allowlisted tool execution with rlimits (sidecar-aware) |
| `attack_plan.py` | objective paths, verified-access edges, coverage gaps |
| `sandbox.py` | deterministic offline stand-ins for nmap/hydra/Metasploit (demo + CI) |
| `zap.py` | OWASP ZAP headless web-app scanner via REST |
| `john.py` | John the Ripper hash cracking (multi-format CTF flow) |
| `aircrack.py` | aircrack-ng wireless assessment (monitor/capture/crack) |
| `tshark.py` | tshark pcap/live capture, flow/credential/anomaly extraction |
| `container_escape.py` | detect container escape vectors (read-only); explicit exploit helpers |
| `rbac_audit.py` | offline RBAC manifest audit (* verbs, secret read, escalate/bind, pod create, broad bindings) + scope-enforced ledger, sandbox canned |
| `kubelet_audit.py` | read-only kubelet GETs (/healthz, /pods, /metrics, 10255 probe) + scope-enforced vuln ledger, sandbox canned |
| `firetv.py` | Fire TV / Android TV assessment via adb (recon, mDNS/SSDP sweeps, pair, shell, keyevent, apps, pull, screenshot, logcat, install) + mDNS discovery |
| `privesc.py` | local-root awareness: docker-group/userns tries (read-only, no password) + host audit (SUID/caps/gates/CVEs) |
| `lateral.py` | route/interface map + SSH/chisel tunnel + SMB session helpers |
| `db_interrogate.py` | enumerate local APIs/DBs/configs for flag-shaped secrets |

## Design decisions (the important ones)

1. **Drive Metasploit via msfrpcd (RPC)**, not `msfconsole -x` — structured data.
2. **pymetasploit3** is the client; DB via `db.hosts/services/vulns` with a
   workspace filter (DbManager only exposes connect/status/workspace).
3. **Tor via native `Proxies`** datastore for modules; proxychains for whole-
   process wrapping only.
4. **Aggressive actions are opt-in & off by default** (D5 in RELEASE_NOTES).
5. **Reports are ours** (db_export/db.* + HTML render), not Metasploit Pro.
6. **Curated local CVE/creds JSON** — offline-first, banner-aware (CherryPy !=
   Log4Shell), refreshable.
7. **SAST = Semgrep + regex merged** — Semgrep catches deeper patterns
   (subprocess shell=True), regex covers files Semgrep skips and runs without
   semgrep installed.
8. **SBOM/SCA is honest** — needs a committed lockfile to find CVEs; we never
   fabricate hits.
9. **PoCs are disclosure skeletons, not weapons.**
10. **AI defaults to local Ollama (qwen2.5)**, no key needed; OpenAI-compatible
    as opt-in. `OLLAMA_BASE_URL` allows a sidecar later.
11. **Separate vulnlab container** — sandboxed fuzz target, crash-restart via
    supervisord.
12. **Auto-update periodic task** refreshes semgrep/osv-scanner/trivy + CVE/creds
    (H4K_AUTO_UPDATE=1, interval env).
13. **Engagement scope is enforced in the store, not in the UI** — every write and
    every replayed login re-checks the CIDR list. Out-of-scope hosts from a wide
    scan are skipped and reported, never recorded.
14. **Propagation only replays already-verified credentials** — it never invents
    or sprays new candidates, and a ledger means a miss is never re-attempted.
15. **Port breadth is a separate axis from OPSEC mode** — `ScanRequest.depth`
    (`quick`/`standard`/`full`) decides how many ports; every report carries a
    `Coverage` and a partial sweep emits a `[coverage] PARTIAL SCAN` note.
16. **CTF tools are separate opt-in endpoints** — ZAP/John/aircrack/tshark/NSE/
    container-escape/lateral/DB-interrogation each have their own button and
    endpoint; a scan never triggers one. Detection is read-only; exploit helpers
    are only ever called explicitly.
17. **Attack paths are evidence-backed** — a path is built only from *verified*
    credential logins plus the vulnerability inventory, then scored by business
    value, vuln severity and hop count.
18. **Sandbox mode replaces only the leaves** — nmap/hydra/Metasploit become
    deterministic stand-ins; the pipeline, parsers, store and UI stay real.
    This is what makes the Selenium suite and CI hermetic.

Fuller prose in `RELEASE_NOTES.md` (features + D1–D24) and `ROADMAP.md`.
Full documentation in `docs/` (see `docs/index.md`).

## Common pitfalls / gotchas

- **`msfrpcd` connect**: client uses `ssl=False` (daemon started `-S true`).
- **`-o -` semgrep**: writes a file literally named `-`; the wrapper writes to a
  temp file (`mkstemp`) and reads it back. Don't "fix" it to stdout.
- **`-o -` hydra**: same trap, and worse -- it drops a file named `-` into the
  working directory. The password attack parses hydra's stdout instead.
- **never run `black` on `data/*.json`** — black rewrites them with
  Python-style trailing commas, which is invalid JSON and breaks every
  `CveDb` load. Edit JSON by hand or via `python -m json.tool`.
- **`sys.executable` vs `sys.prefix`**: the .venv symlinks to system python; use
  `sys.prefix` to find `bin/semgrep` etc.
- **osv-scanner needs a lockfile** to surface CVEs; fresh clones without one
  return `packages: []`, `cves: []` (correct, not a bug).
- **Pydantic strictness**: dicts returned from scanners may contain extra keys
  that aren't in the schema — map them explicitly (see the SCA router).
- **bandit `#nosec`**: used with a specific rule id + rationale (e.g.
  `# nosec B603 B607 - fixed argv, no shell`). Don't blanket-skip.
- **`File(...)` in FastAPI** needs `python-multipart` (installed).
- **Tests run offline** — never require a live Metasploit/daemon; the mock MSF
  backend powers the API tests.
- **Auto-update in tests**: `test_updater` monkeypatches `_which`/state; it must
  not hit the network.
- **UI inputs must not use `window.prompt`** — it blocks the browser and cannot
  be driven by Selenium. Use a real form with a `data-testid`.
- **`H4K_DATA_DIR`** overrides the runtime data directory (both
  `neighbors.db` and `engagements.db`). Tests and E2E use a temp dir.
- **nmap XML parsing splits on `"<host "`** — a canned XML must include
  attributes on the `<host>` element or the parser sees no hosts.
- **Never bare-cast a request-body field** — `int(body.get(...))` /
  `float(...)` raise `ValueError`/`TypeError` on junk and escape to the global
  500 handler (#293). Use `routers/request_fields.py` (`int_field`,
  `float_field`, `str_field`, `int_list_field`) so malformed values answer a
  clear 400 and bounds are enforced where the route implies them.

## Convergence notes

- `services/sandbox.py` is origin's deterministic lab mode; `sandbox_exec.py`
  is the tool executor that talks to the sandbox-runner sidecar.
- Objectives live in `crown_jewels` with `kind`/`criticality`; the coverage
  ledger is `coverage`. Old databases migrate on first open through the
  `MIGRATIONS` runner in `engagement.py` (append a `(version, name, apply)`
  entry and bump `SCHEMA_VERSION`); `schema_version` records what ran.
- `H4K_API_KEY` still works and maps to an admin principal; the richer
  `H4K_AUTH_ENABLED`/`H4K_API_KEYS`/OIDC path is the production surface.
- Sidecars use service DNS (`sandbox-runner:9099`, `h4k:3137`,
  `bloodhound:8080`, `172.30.0.10` for adlab), not 127.0.0.1.

## Git / workflow

- Repo is git-tracked locally (`master` → `main`). Always `git add -A` then commit
  with a clear message when asked.
- Only commit when the user asks. Prefer small, focused commits per feature.
- Never commit secrets/keys; keep `.gitignore` up to date (venv, `__pycache__`,
  fuzz artifacts/crashes/corpus).

## Lessons and gotchas

- **Run checks in this order:** `make fmt`, then `make fix` if ruff has
  autofixes, then `make lint`, then `make test` (or `make coverage` to mirror
  CI's 90% coverage gate). CI's `lint-test` job runs `make lint` followed by
  `make coverage`; add `make e2e` when touching the UI.
- **`make lint` covers more than Python:** black, isort, ruff, flake8, pylint
  (score ≥ 7.0), mypy and bandit, plus shellcheck, hadolint, yamllint,
  actionlint, markdownlint and eslint. Use `make lint-py` for Python only and
  `make lint-markdown` for all Markdown. Bandit runs in `make lint`, so any
  `# nosec` needs a specific rule id and rationale.
- **`make test` and `make coverage` run in Docker:** pytest runs inside
  `python:3.11-slim` with the repo mounted, not in the host `.venv`. Targeted
  host runs like `.venv/bin/pytest ...` are fine, but tests must stay offline,
  stub subprocesses, and use `tmp_path`/`H4K_DATA_DIR`, never repo `data/`.
  `make e2e` needs Chromium and chromedriver plus `selenium` on the host.
- **CI adds checks beyond `make lint`:** CodeQL analyzes Python,
  JavaScript/TypeScript and C/C++, and gitleaks scans full git history for
  secrets. Avoid insecure shell/TLS patterns and never commit credentials or
  scan output. The heavy `make qualify` workflow runs only on demand, weekly,
  or when runtime paths change.
- **Merge conflicts usually hit `RELEASE_NOTES.md` and `ROADMAP.md`:** there is
  no `CHANGELOG.md`; feature PRs append to both files. Resolve conflicts by
  keeping both sides' entries and tidying order, never by dropping one side.
- **Markdownlint checks every `**/*.md`:** long prose lines are allowed
  (`MD013` off) and compact table pipes are allowed (`MD060` off), but the
  remaining default rules still apply (for example `MD012` forbids multiple
  consecutive blank lines). Run `make lint-markdown` before pushing docs.
- **Behavior changes carry docs and tests:** add unit tests for logic, API
  tests for endpoints, and a Selenium test using `data-testid` for UI changes.
  Update `AGENTS.md`, `RELEASE_NOTES.md`, `ROADMAP.md` and `docs/` when
  behavior or structure changes, as the contributing guide and PR template ask.
