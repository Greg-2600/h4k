# Service reference

One line per service: what it does, what it touches, and how to test it.

> The canonical list also lives in `AGENTS.md`; this page adds the *test seam*
> for each module, which is what you actually need when changing code.

---

## Recon & scanning

| module | does | side effects | test seam |
|---|---|---|---|
| `scan_pipeline.py` | orchestrates recon → fingerprint → scan → creds → attack | shells out, writes `neighbors.db` | monkeypatch `subprocess.run` (`no_subprocess` fixture) |
| `modes.py` | stealth / tor / overt parameters | none | pure functions |
| `discovery.py` | ARP / IPv6 / SNMP neighbours | shells out (`arp-scan`, `ping6`, `snmpwalk`) | `NeighborFinder.discover`; sandbox mode returns a fixed estate |
| fingerprint (`routers/scan.py` + `toolkit.py` nmap) | service/version/OS detection (`-sS -sV -O`) | shells out (`nmap`) | stub `ToolkitRunner.run_tool`; results merged into `neighbors.db` |
| `cve_lookup.py` | banner-aware CVE matching | refreshes `cves.json` (network) | set `H4K_REFRESH_CVE=0`; `CveDb.refresh()` is monkeypatched in tests |
| `cpe.py` | banner fields → CPE 2.3 identity + version-aware CVE correlation | none (reuses the bundled CVE snapshot) | pure; inject `CveDb` via `correlate(..., db=...)` |
| `cert_inventory.py` | TLS cert inventory across hosts (expiry/self-signed/weak leads, scope-enforced ledger) + pure offline bounded Markdown inventory digest | live handshake only in `POST /api/tls/inventory`; digest is pure | `inventory(...)`, `build_inventory_digest(value)`, `render_inventory_digest(report)` |
| `creds.py` | default-credential matching | none | pure |
| `vulnleads.py` | EOL / old-version heuristics | none | pure |
| `security.py` | traceroute + exposure posture | shells out (`traceroute`) | stub the subprocess |
| `version_detector.py` | version parsing/normalization | none | pure |
| `next_move.py` | ranked next-action recommendation | reads the store | pure over store data |
| `capabilities.py` | tool/MSF/storage readiness report | version probes | `tool_report()` with stubbed `shutil.which` |

## Attack surface

| module | does | side effects | test seam |
|---|---|---|---|
| `attack.py` | opt-in Metasploit exploit execution | real exploitation | `AttackService.run` with a `FakeMsf` |
| `toolkit.py` | opt-in hydra/nikto/sqlmap/… | shells out | `ToolkitRunner.run_tool`; sandbox mode returns canned output |
| `hydra_tuning.py` | tuning profiles (tasks/wait/chunk size) + chunk checkpoint/resume for the opt-in password attack | none (pure; router writes the 0600 checkpoint) | pure: `plan()` / `save_state()` / `resume_view()` on a `tmp_path` |
| `propagate.py` | replays **verified** credentials | real logins | `PropagationService` + `FakeMsf` |
| `engagement.py` | scope-enforced persistent store | SQLite writes | `EngagementStore(tmp_path/"e.db")` |

## Analysis

| module | does | side effects | test seam |
|---|---|---|---|
| `fuzzer.py` | signal-guided HTTP mutation | HTTP requests to the target | inject a fake HTTP client |
| `crashes.py` | crash fingerprinting + dedup | none | pure |
| `triage.py` | crash → bug class + CWE | none | pure |
| `sanitizer.py` | ASan/UBSan flags + trace parsing | none | pure |
| `sast.py` / `semgrep.py` | regex heuristics + real Semgrep | shells out (`semgrep`) | `semgrep` binary may be absent → heuristics still run |
| `sca.py` | SBOM (trivy) + osv-scanner + secrets/licenses | shells out | needs a lockfile to find CVEs |
| `merged_report.py` | one-click consolidated report | none | pure |
| `ingest.py` | zip/tar/git ingest (zip-slip safe) | writes to a temp dir | `tmp_path` |
| `ossfuzz.py` | build + asan + fuzz auto-runner | shells out, downloads | needs a toolchain |
| `rules.py` | custom rule library | JSON file | `tmp_path` |

## AI

| module | does | side effects | test seam |
|---|---|---|---|
| `ai.py` | provider abstraction (Ollama / OpenAI-compatible) | HTTP to the model | monkeypatch the client |
| `ai_loop.py` | root cause → minimal trigger → patch → verify | HTTP + subprocess | monkeypatch both |

## Reporting & engagement

| module | does | side effects | test seam |
|---|---|---|---|
| `report.py` | scoring + recommendations + report model | none | pure |
| `nmap_import.py` | offline `nmap -oX` XML → scope-enforced asset/service upserts | none | `import_nmap_xml(store, id, xml)` |
| `engagement_snapshot_diff.py` | pure offline diff of two exported engagement snapshots (same added/cleared/changed sections + path deltas as live compare; bounded input, no passwords) + bounded Markdown digest | none (reads nothing) | `diff_offline_snapshots(before, after, before_paths=None, after_paths=None)`, `render_digest(report)` |
| `attack_paths.py` | crown jewels → scored paths | reads the store | `compute_attack_paths(store, id)` |
| `flag_paths.py` | foothold → captured-flag chains | reads the store + flag store | `compute_flag_paths(store, id)` |
| `findings_csv.py` | effective findings → severity-ordered CSV (CWE/CVSS/suppression/re-score state, formula-safe cells) | none (reads nothing) | `render_findings_csv(vulns, suppressions=…)` |
| `findings_json.py` | effective findings → schema-versioned, whitelisted JSON export (suppression/re-score fields, deterministic content) | none (reads nothing) | `render_findings_json(vulns, suppressions=…)` |
| `findings_delta.py` | pure offline diff of two findings CSV exports (new/fixed/changed rows, per-column before/after, severity movement, bounded duplicates/errors) + bounded Markdown digest | none (reads nothing) | `diff_findings_csv(before, after)`, `render_digest(report)` |
| `findings_json_delta.py` | pure offline diff of two schema-versioned findings JSON exports (new/fixed/changed rows, per-field native before/after preserving suppression/re-score, severity movement, bounded duplicates/errors) + bounded Markdown digest | none (reads nothing) | `diff_findings_json(before, after)`, `render_digest(report)` |
| `asset_inventory.py` | asset graph → host-ordered CSV (OS/vendor/technology, open services/ports, service class, verified-access flag, share count; formula-safe, no creds) + pure offline bounded Markdown inventory digest | none (reads nothing) | `render_asset_inventory_csv(assets, services=…, credentials=…, shares=…)`, `build_inventory_digest(value)`, `render_inventory_digest(report)` |
| `smb_shares.py` | SMB share enumerator + parser, pure bounded Markdown share-ledger digest and offline share-ledger delta (added/removed/access-changed shares by normalized flags; whitelisted rows, no credential material) + bounded Markdown delta digest | reads the store only via the router; delta and digests are pure | `parse_smbclient`, `parse_smbmap`, `build_shares_digest(shares)`, `render_digest(report)`, `diff_shares(before, after)`, `render_delta_digest(report)` |
| `asset_inventory_delta.py` | pure offline diff of two asset-inventory CSV exports (added/removed/changed hosts, per-column before/after, verified-access movement, bounded duplicates/errors) + bounded Markdown digest | none (reads nothing) | `diff_asset_inventory_csv(before, after)`, `render_digest(report)` |
| `finding_workflow.py` | offline finding workflow board (bulk ops, saved filters, threads, todo/doing/done kanban) + bounded Markdown digest (severity/due-date order, overdue list, filter summary) | none (reads nothing) | `analyze(...)`, `render_digest(result)` |
| `attck.py` | ATT&CK mapping + detection guidance | reads the store | `enrich_engagement(store, id)` |
| `merged_report.py` | merge scan+SAST+SCA+fuzz+triage+watch | none | pure |
| `watch.py` | canonicalize + diff estate snapshots | none | pure (`canonicalize`, `diff_snapshots`) |
| `blue_team.py` | Navigator layer + Sigma bundle + defender writeup | none | pure (canned enriched engagement) |
| `supervisor.py` | liveness probes + restarts w/ per-service backoff | local subprocess only | injectable clock + fake specs |

## CTF / lab

| module | does |
|---|---|
| `zap.py` | OWASP ZAP headless scans via REST |
| `john.py` | John the Ripper hash cracking |
| `aircrack.py` | wireless assessment (monitor/capture/crack) |
| `tshark.py` | pcap/live capture + flow/credential extraction |
| `container_escape.py` | escape **detection** (read-only) + explicit helpers |
| `lateral.py` | route map, SSH/SOCKS + chisel tunnels, SMB sessions |
| `db_interrogate.py` | enumerate local APIs/DBs for flag-shaped secrets |
| `tls_lab.py` | local CA + loopback HTTPS proxy for the fuzzer |
| `firetv.py` | Fire TV / Android TV via adb (recon, pair, shell, apps, pull…) |
| `container_fuzz.py` | Docker/kubelet/gRPC/HTTP surface fuzzing (job-based) |
| `ad_tools.py` | BloodHound / mitm6 / Responder wrappers |
| `nuclei.py` / `sqlmap.py` / `ollama.py` | template scans / SQLi testing / Ollama exploit checks |
| `privesc.py` | local-root awareness (docker-group, userns, SUID/caps audit) |
| `flags.py` | flag-shaped secret ledger + detection |
| `auth.py` | opt-in API-key authentication |
| `auto_scan.py` | passive boot-time subnet map |
| `passive_sniff.py` / `sniffer.py` | packet capture + flow/credential analysis |
| `sbom.py` / `source_fetcher.py` / `vuln_analyzer.py` | SBOM map / repo fetching / finding normalization |
| `binary_triage.py` | offline YARA/AV/Ghidra/capa/firmware metadata normalization + receipt-only runner stub |
| `iot_ot_pack.py` | offline IoT/OT default-cred match + Modbus/S7 read plans + passive BACnet/MQTT + CoAP/SIP plan stub |
| `ad_cred_ops.py` | offline AD credential plan: enum permutations, lockout-aware spray charter, hash timeline + propagation suggest, lab-only PtH; receipt-only runner stubs |
| `ad_domain_pack.py` | offline AD domain audit: ADCS ESC1-8 + ticket-forge signals + DCSync rights + LAPS + GPO lint + bounded Markdown audit digest |
| `bloodhound_ingest.py` | offline SharpHound/BloodHound JSON → typed nodes/edges + high-value BFS overlay |
| `endpoint_telemetry.py` | offline endpoint-telemetry audit: Sysmon config lint + Velociraptor artifact plan + osquery/Wazuh agent status + coverage gaps + bounded Markdown digest |
| `evidence_locker.py` | offline evidence ledger + custody hash chains + hash-attestation manifest + air-gap bundle verify + field kit + bounded Markdown digest (evidence ids/safe metadata only; no payloads/custody values) |
| `web_headers_audit.py` | offline web response-config audit: security headers + cookie flags + CORS origin reflection |
| `cache_host_pack.py` | offline cache-deception (static-suffixed private paths) + host-header poisoning (reflection, unknown host, cache poison, X-Forwarded-Host) audit |
| `web_inject_pack.py` | offline web-injection audit: SSTI + XXE + deserialization index + SSRF + allowlist confusion tester |
| `web_logic_pack.py` | offline web-logic audit: IDOR/race/price templates + takeover CNAMEs + broken-link includes + JS secret-kind/sourcemap harvester |
| `xss_lab.py` | offline XSS catch/replay lab: lab-only catcher plan + reflected/stored/DOM capture triage (cookie names/token kinds only) + receipt-only replay plan with confirmed/rejected/inconclusive outcome |
| `fuzz_workbench.py` | offline fuzz workbench: dictionary merge/presets + b64/url/hex/html/unicode/json encoders + HMAC JWT builder + regex tester with highlight spans + bounded Markdown digest of saved results (stats/encoded values/JWT metadata/regex summary; no key material or secret echo) |
| `pcap_seeds.py` | offline classic-pcap reader → sequence-reassembled, SHA-256 deduped per-flow fuzz seeds + opt-in verbatim TCP replay; no upload, sandbox canned |
| `coverage_import.py` | offline llvm-cov HTML summary-table / lcov import → per-file + total coverage, shields.io-shaped badge and optional line-coverage gate; no llvm-cov/lcov run, file read or network |
| `corpus_diff.py` | pure offline diff of two corpus manifests (added/removed/resized rows, byte deltas, duplicate counts) plus a bounded Markdown growth digest; never reads seed bytes, the clock, the network or a model |
| `corpus_retention.py` | pure offline retention plan for a corpus manifest under entry/byte caps: deterministic keep/drop (`oldest`/`newest` eviction), byte overflow named, duplicates/skips reported, plus a bounded Markdown keep/drop digest; never deletes or reads seed bytes |
| `afl_runner.py` | offline AFL++ handoff: validated persistent-mode harness + `afl-clang-fast`/`afl-fuzz` argv + sanitizer env, typed `fuzzer_stats` parse (percentages, extra keys, bounded errors) and crash-trace dedup through `CrashRegistry`; nothing compiles, executes or reads a file |
| `openapi_import.py` | offline OpenAPI 3.x / Swagger 2.0 JSON or YAML → sorted fuzz targets (method, URL, parameters, type-shaped body, auth, mutation points); local refs only; no fetch, socket, file read or ledger |
| `har_import.py` | offline HAR 1.2 JSON → sorted, deduped HTTP fuzz seeds (method, URL, safe selected headers, redacted body template); cookie/auth header values, URL userinfo/fragment and sensitive query/form/JSON fields scrubbed; no replay, fetch, socket, file read or ledger |
| `graphql_import.py` | offline GraphQL introspection JSON → sorted operation documents (nested type-shaped selections, typed variable defaults, argument/field mutation points, depth/target caps); no introspection query, fetch, socket, file read or ledger |
| `grpc_import.py` | offline gRPC `FileDescriptorSet` JSON → sorted `/Service/Method` targets (streaming flags, type-shaped request templates, field/enum/map shapes, mutation points, depth/target caps); no reflection call, channel, socket, file read or ledger |
| `demo_seed.py` | sandbox-only 5-minute talk seed: canned engagement + deterministic UI-backed run sheet (counts only, no credential values) |
| `engagement_timeline.py` | read-only engagement chronology: stored timestamps → sorted events, phases, milestones and gaps; markdown export; passwords never copied |
| `attack_surface.py` | deterministic per-host 0-100 attack-surface score from open services, live findings, verified logins, shares and crown jewels; named factors + bounded Markdown digest handoff; no network/tool/clock |
| `session_recon.py` | offline session post-exploit recon: sysinfo/getuid/env/network/process normalization + masked loot labels + supplied-time timeline + bounded Markdown digest; secret values never accepted |
| `iam_key_hygiene.py` | offline IAM access-key hygiene: rotation age + idle/never-used + inactive residue + root-account keys over supplied metadata; ids masked, `as_of` pins the clock |
| `s3_policy_lint.py` | offline S3 bucket-policy/ACL public-exposure lint: anonymous + any-AWS-account Allow statements, public ACL groups, condition quality + public-access-block state; policy bodies never echoed, scope-enforced ledger |
| `iac_scan.py` | offline Terraform/HCL misconfiguration scan: world-open ingress, public ACLs/databases, unencrypted storage, wildcard IAM, disabled deletion protection and literal secrets; secret values never echoed, scope-enforced ledger |
| `image_scan.py` | offline container-image trivy JSON ingest: deduped, severity-ranked CVE/package findings with CVSS/target context, scope-enforced ledger; no image pull, registry or trivy run |
| `docker_guard.py` | docker/containerd/podman socket exposure audit: supplied snapshot or read-only local probe (stat, groups, `DOCKER_HOST`), per-finding hardening policy; userinfo scrubbed, scope-enforced ledger, sandbox canned |
| `snmp_audit.py` | offline SNMP community + numeric-walk hygiene: factory communities named, other secrets dropped, cleartext/writable/v3/sensitive-MIB findings; scope-enforced ledger, sandbox canned |
| `session_fuzz.py` | offline header/cookie session-fuzz triage: strip/empty/swap/role/case/duplicate mutations → auth-bypass + privilege-escalation leads (markers never echoed); scope-enforced ledger, sandbox canned |
| `dns_mail_hygiene.py` | offline SPF/DKIM/DMARC/CAA audit over supplied records: permissive/missing SPF, revoked/weak DKIM keys, absent/weak DMARC policy and missing CAA; record values never echoed, no resolver call, scope-enforced ledger, sandbox canned |
| `web_enum.py` | explicit ffuf/WPScan endpoints: target validation, curated wordlists/enumeration via `toolkit.py` argv builders, text/JSON parsing, pre-run scope check + ledger mapping, sandbox canned |
| `ntlm_relay_plan.py` | offline receipt-only NTLM relay lab plan: validated mitm6/ntlmrelayx/secretsdump argv, explicit targets + cancellation, receipt-only `RelayRunner` seam, public-target lab-escape ledger, sandbox canned |

## Infrastructure

| module | does | side effects | test seam |
|---|---|---|---|
| `msfrpc.py` | thin `pymetasploit3` wrapper | talks to `msfrpcd` | `FakeMsf`; `MsfClient.execute` is the seam |
| `sandbox.py` | deterministic stand-ins for nmap/hydra/MSF | **none** | `enabled()` / `tool_result()` / `seed_engagement()` |
| `updater.py` | periodic tool/CVE/rule refresh | network, installs | monkeypatch `_which` and the state file |
| `rules.py` | custom rule persistence | JSON | `tmp_path` |

---

## Adding a service

1. Put it in `h4k/api/services/<name>.py`.
2. **No HTTP imports** in a service. Take plain data, return plain data.
3. Isolate every external call behind one function so tests can replace it.
4. Add it to `AGENTS.md`'s service table and to this page.
5. Write unit tests that never touch the network.
