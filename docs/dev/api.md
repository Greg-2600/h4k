# API reference

Base URL: `http://localhost:3137`. Interactive docs: `/docs` (Swagger),
`/redoc`, raw schema `/openapi.json`. Everything is JSON. `tests/test_openapi.py`
asserts every registered route appears in the schema and every capability in
`/api/capabilities` maps to at least one endpoint.

Conventions:

* Errors are `{"detail": "..."}` with a meaningful status code.
* `POST` bodies are JSON unless noted (`multipart/form-data` for uploads).
* Aggressive endpoints require an active engagement scope.

---

## Health

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/health` | `{status, ready, readiness:{ready,database,reasons}, msf:{reachable,version}, jobs, active_jobs, cache_entries}`. `status` is liveness; `ready` is true only when Metasploit is reachable **and** its database is loaded (or in sandbox mode). |
| `GET` | `/api/capabilities` | What this instance can actually do: installed tools (+versions), Metasploit reachability **and database state**, data dir + wordlists, and `warnings` for anything that would silently fail (no Metasploit DB, missing nmap, sandbox mode). Cached for 60 s. |
| `GET` | `/api/session` | Session id, counts, active scope |
| `GET` | `/api/session/report?fmt=json\|md` | Full session writeup |

---

## Scan & recon

| Method | Path | Notes |
|---|---|---|
| `POST` | `/api/scan` | `{target, mode, depth?, do_dns_recon?, do_vuln_scan?, try_default_creds?, open_sessions?, do_attack?}` → `{job_id, status}` |
| `GET` | `/api/jobs?active=true` | Job monitor across all job families |
| `GET` | `/api/jobs/{id}` | One job |
| `GET` | `/api/report/{id}` | Finished report |
| `POST` | `/api/scan/{id}/abort` | Cooperative abort |
| `GET` | `/api/export/{id}?fmt=json\|md` | Export |
| `GET` | `/api/neighbors` | ARP neighbours |
| `POST` | `/api/vulnleads` | EOL/old-version leads |
| `GET` | `/api/cpe/correlate?service=&product=&version=&vendor=` | CPE 2.3 identity + version-aware CVE matches (offline) |
| `POST` | `/api/nuclei` | Nuclei templates (opt-in) |
| `POST` | `/api/tls/inventory/digest` | Offline Markdown digest of a saved TLS certificate inventory (`{inventory, label?}`; saved result, entry list, raw JSON, content envelope or `None`): expiry/self-signed/weak leads, whitelisted rows, bounded tables; no live handshake, store, clock, network or credential material |

### Modes and depth

`mode`: `stealth` | `tor` | `overt` · `depth`: `quick` | `standard` | `full`

---

## Attacks (all opt-in)

| Method | Path | Notes |
|---|---|---|
| `POST` | `/api/attack` | One Metasploit module against one host. `options` passes module options through; `PAYLOAD`/`LHOST`/`LPORT` always pass (framework datastore keys, sent via raw `module.execute`). `"check_only": true` runs only the module's `check` → `vulnerable` / `likely_vulnerable` / `safe` / `unknown` / `check_failed`, no exploitation. Result is `success` **only** when a live session is confirmed — a launched job with no callback reports `failed: module ran as job N; no session opened`, never a phantom session id. From a container, reverse shells need a routable `LHOST` or (better) a `PAYLOAD` like `cmd/unix/bind_perl` that connects out |
| `POST` | `/api/passattack` | Hydra default-creds vs ssh/ftp/telnet/mysql/http-basic, plus `http-form` for HTML logins: `{"host","service":"http-form","form":{"path":"/index.php","user_field":"username","pass_field":"password","fail":"<failed-login-only marker>"}}`. The `fail` marker is operator-supplied — guessing it would fabricate results. Optional `profile` (`polite`/`balanced`/`aggressive`) tunes tasks/wait/chunk size; optional `resume: true` skips checkpointed chunks |
| `GET` | `/api/passattack/profiles` | Hydra tuning profile catalog: parallel tasks (`-t`), inter-attempt wait (`-W`), chunk size and per-chunk timeout |
| `POST` | `/api/passattack/plan` | Offline chunked plan + resume state for a password attack (`{"host","service","port?","users?","passwords?","profile?"}`). Counts, chunks, checkpoint path and what a resume would retry; nothing is run and no candidate is stored |
| `POST` | `/api/payload` | Render an msfvenom payload offline (no target touched): `{"payload":"php/bind_php","options":{"LPORT":4445},"format":"raw"}`. Generation is local; *using* it is the aggressive step |
| `GET` | `/api/attack/{id}` | Attack job state |
| `GET` | `/api/sessions` | Live msf sessions (`alive: true`) plus this session's recorded ones (`alive: false` when msfrpcd no longer holds them). Dead sessions are history, never presented as usable — re-enter via propagation or a fresh exploit |
| `POST` | `/api/deepattack` | Toolkit orchestration (hydra/nikto/sqlmap/…) |
| `POST` | `/api/nmap/nse` | NSE scripts |
| `POST` | `/api/nikto` | Standalone nikto web scan |
| `POST` | `/api/gobuster` | Standalone gobuster content discovery |
| `POST` | `/api/ffuf` | Standalone ffuf content discovery with the curated bundled wordlist; optional `engagement_id` refuses out-of-scope targets before running and ledgers discovered paths |
| `POST` | `/api/wpscan` | Standalone WPScan WordPress assessment (JSON parse, curated `vp,vt,u` enumeration); optional `engagement_id` pre-run scope check + ledger |
| `POST` | `/api/container_escape` | Escape **detection** (read-only) + explicit helpers |
| `POST` | `/api/docker/guard` | Runtime socket exposure audit (supplied snapshot or read-only local stat/groups/env probe) + per-finding hardening policy, scope-enforced ledger |
| `POST` | `/api/snmp/audit` | Offline SNMP community + numeric-walk hygiene (factory names reported, other communities and walk values dropped), scope-enforced ledger |
| `POST` | `/api/lateral` | Routes, SSH/SOCKS tunnels, SMB sessions |
| `POST` | `/api/db_interrogate` | Enumerate local APIs/DBs for flag-shaped secrets |

---

## Autopilot (the walk)

| Method | Path | Notes |
|---|---|---|
| `POST` | `/api/autopilot/start` | `{}` or `{"deep_web": true}` — **requires a scope** |
| `GET` | `/api/autopilot/status` | `{status, stage, progress, hosts, log}` |
| `POST` | `/api/autopilot/stop` | Cooperative stop |

---

## Engagement, scope, crown jewels

| Method | Path | Notes |
|---|---|---|
| `POST` | `/api/engagement` | `{name, scope[], notes?}` |
| `GET` | `/api/engagement` | List + summaries |
| `GET` | `/api/engagement/{id}` | One engagement |
| `DELETE` | `/api/engagement/{id}` | Delete (cascades) |
| `POST` | `/api/engagement/parse-scope` | `{text}` → validated CIDR list (bare IPv4 `/32`, bare IPv6 `/128`, first-seen dedupe); invalid token → 400; nothing stored |
| `POST` | `/api/engagement/{id}/ingest` | Raw report or `{job_id}` → asset graph |
| `POST` | `/api/engagement/{id}/nmap/import` | Pasted `{xml}` from `nmap -oX` → asset graph; down/out-of-scope hosts skipped and reported |
| `POST` | `/api/engagement/{id}/nmap/import/upload` | Same as above for an uploaded XML file (multipart `file`) |
| `GET` | `/api/engagement/{id}/assets` | Hosts + services |
| `GET` | `/api/engagement/{id}/assets/export` | Read-only CSV handoff of the asset inventory: host, OS/vendor/technology, open services/ports, service class, verified access flag, share count; no passwords or user names |
| `POST` | `/api/assets/csv-delta` | Offline diff of two asset-inventory CSV exports (`{before, after}`, raw CSV or export envelope): added/removed/changed hosts, per-column before/after, verified-access movement; nothing stored |
| `POST` | `/api/assets/csv-delta/digest` | Offline Markdown retest handoff of the asset-inventory CSV delta (`{before, after}`): host counts, verified-access movement, bounded added/removed/changed tables, duplicates/skipped rows; nothing stored |
| `POST` | `/api/assets/digest` | Offline Markdown handoff of an asset-inventory export (`{inventory, label?}`; saved CSV export envelope, raw CSV, row list or `None`): per-host inventory rows, verified access, open services/shares, bounded table; nothing stored, no credentials or clock |
| `GET` | `/api/engagement/{id}/timeline` | Read-only chronology (`fmt=md` for markdown, `limit=` newest N); phases, milestones, gaps, no password values |
| `GET` | `/api/engagement/{id}/shares/digest` | Read-only Markdown handoff of the stored SMB share ledger: host, share, type, stored access + normalized flags, comment, first-seen, bounded rows; no credential material, writes, live calls or clock |
| `POST` | `/api/smb/shares/delta` | Offline diff of two stored SMB share-ledger snapshots (`{before, after}`, row lists, shares/rows envelopes, raw JSON, content envelopes or `None`): added/removed/access-changed shares, normalized read/write flags, bounded rows; no store, clock, network, model or credential material |
| `POST` | `/api/smb/shares/delta/digest` | Offline Markdown retest handoff of the SMB share-ledger delta (`{before, after}`): per-side counts, bounded added/removed/access-changed tables, duplicates and skipped rows; no store, clock, network, model or credential material |
| `GET` | `/api/engagement/{id}/vulns/export` | Read-only handoff of effective findings (severity, host, CWE, CVSS, suppression + re-score state); `fmt=json` for schema-versioned JSON (`schema_version: 1`), default CSV; `include_suppressed=false` for active-only; no passwords |
| `POST` | `/api/findings/csv-delta` | Offline diff of two findings CSV exports (`{before, after}`, raw CSV or export envelope): added/fixed/changed rows, per-column before/after, severity movement; nothing stored |
| `POST` | `/api/findings/csv-delta/digest` | Offline Markdown retest handoff of the findings CSV delta (`{before, after}`): counts, severity movement, bounded added/fixed/changed tables, duplicates/skipped rows; nothing stored |
| `POST` | `/api/findings/json-delta` | Offline diff of two schema-versioned findings JSON exports (`{before, after}`, raw JSON, export document or content envelope): added/fixed/changed rows, per-field native before/after preserving suppression/re-score, severity movement; nothing stored |
| `POST` | `/api/findings/json-delta/digest` | Offline Markdown retest handoff of the findings JSON delta (`{before, after}`): schema version, counts, severity/suppression/re-score movement, bounded added/fixed/changed tables, duplicates/skipped rows; nothing stored |
| `GET` | `/api/engagement/{id}/compare/{other_id}` | Read-only two-run diff: hosts/services/vulns/verified credentials/objectives + attack-path count/score deltas; `fmt=md`; passwords never included |
| `POST` | `/api/engagement/snapshot-diff` | Offline diff of two exported engagement snapshots (`{before, after, before_paths?, after_paths?}`, snapshot objects / raw JSON / content envelopes): hosts (added/removed/changed), services, findings, verified credentials, objectives + path count/score deltas; no store, clock, network, model or password copying |
| `POST` | `/api/engagement/snapshot-diff/digest` | Offline Markdown handoff of the snapshot diff (`{before, after, before_paths?, after_paths?}`): from/to labels, summary counts, bounded added/removed/changed host/service/finding/credential/objective tables and path count/score deltas; no store, clock, network, model or password copying |
| `GET` | `/api/engagement/{id}/credentials` | Credentials + where each works |
| `GET` | `/api/engagement/{id}/graph` | Nodes + edges (pivot edges only where verified) |
| `POST` | `/api/session/scope` | `{engagement_id}` → activate; `null` → clear |
| `POST` | `/api/engagement/sandbox-seed` | Sandbox mode only: seeded demo engagement |

### Crown jewels & attack paths

| Method | Path | Notes |
|---|---|---|
| `POST` | `/api/engagement/{id}/crown-jewels` | `{host, label?, value?}` (value 1–100) |
| `GET` | `/api/engagement/{id}/crown-jewels` | List |
| `DELETE` | `/api/engagement/{id}/crown-jewels/{cj_id}` | Remove |
| `GET` | `/api/engagement/{id}/attack-paths` | `?crown_jewel_id=&max_depth=&limit=` — add `fmt=md` for a markdown writeup |
| `GET` | `/api/engagement/{id}/flag-paths` | Foothold → flag-host chains (one objective per flag host); `fmt=md` for a writeup |
| `GET` | `/api/engagement/{id}/export` | Portable snapshot (assets, services, credentials + access, vulns, attempts, crown jewels) |
| `POST` | `/api/engagement/{id}/import` | Merge a snapshot in; every host is scope-checked and out-of-scope hosts are reported |

`attack-paths` response:

```json
{
  "engagement_id": "b2ac8ca2ebfa",
  "crown_jewels": [{"id": "…", "host": "10.10.10.42", "label": "DC", "value": 90}],
  "paths": [
    {
      "crown_jewel_host": "10.10.10.42",
      "entry": "10.10.10.5",
      "nodes": ["10.10.10.5", "10.10.10.9", "10.10.10.42"],
      "edges": [{"type": "pivot", "user": "admin", "service": "ssh", "technique": "T1021"}],
      "hops": 2,
      "vulns": [{"host": "10.10.10.5", "name": "OpenSSH outdated", "severity": "high"}],
      "techniques": ["T1021"],
      "score": 131
    }
  ],
  "summary": {"crown_jewels": 1, "paths": 1, "best_score": 131, "footholds": 2}
}
```

### ATT&CK

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/engagement/{id}/attck` | Findings → techniques + detection guidance |
| `GET` | `/api/engagement/attck/techniques` | The technique catalog |

### Propagation

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/engagement/{id}/propagate/plan` | Dry run: blast radius, no network |
| `POST` | `/api/engagement/{id}/propagate` | `{open_sessions?, max_attempts?}` — replays **verified** creds only |

---

## Source analysis

| Method | Path | Notes |
|---|---|---|
| `POST` | `/api/source/scan` | SAST over a git URL |
| `POST` | `/api/source/scan/upload` | SAST over a `.zip/.tar/.tar.gz` (multipart) |
| `POST` | `/api/source/exploit` | PoC skeleton for disclosure |
| `POST` | `/api/source/sca` | SCA over a repo |
| `GET` | `/api/source/sca/sbom` | CycloneDX SBOM download |
| `POST` | `/api/source/triage` | Crash → bug class + CWE + patch direction |
| `POST` | `/api/source/triage/minimize` | Minimize a crash |
| `POST` | `/api/source/ai` | One-shot AI analysis |
| `POST` | `/api/source/ai/loop` | Full loop: root cause → trigger → patch → verify |
| `GET` | `/api/source/ai/models` | Available models |
| `POST` | `/api/source/rules/test` | Validate a custom Semgrep rule |
| `POST` | `/api/source/rules/save` · `/api/source/rules` · `/api/source/rules/run` | Custom rule library |
| `POST` | `/api/source/ossfuzz` | OSS-Fuzz-style build+asan+fuzz |
| `POST` | `/api/source/report/merge` · `GET /api/source/report/md` | Consolidated report |
| `POST` | `/api/source/xss-lab` | Offline XSS catch/replay triage: lab-only catcher plan, reflected/stored/DOM captures (cookie names/token kinds only), replay outcome; optional scope-enforced ledger |
| `POST` | `/api/source/iam-key-hygiene` | Offline IAM access-key hygiene: rotation age, idle/never-used, inactive residue and root-account keys from supplied metadata; ids masked, `as_of` pins the clock |
| `POST` | `/api/source/s3-policy-lint` | Offline S3 bucket-policy/ACL public-exposure lint: anonymous and any-AWS-account Allow statements, public ACL groups, condition quality and public-access-block state; policy bodies never echoed |
| `POST` | `/api/source/iac-scan` | Offline Terraform/HCL misconfiguration scan: world-open ingress, public ACLs/databases, unencrypted storage, wildcard IAM, disabled deletion protection and literal secrets; secret values never echoed |
| `POST` | `/api/source/container-image-scan` | Offline trivy image JSON ingest: deduped, severity-ranked CVE/package findings with CVSS/target context and an optional scope-enforced engagement ledger; no image pull, registry or trivy run |
| `POST` | `/api/source/dns-mail-hygiene` | Offline SPF/DKIM/DMARC/CAA audit over supplied records: permissive/missing SPF, revoked/weak DKIM keys, absent/weak DMARC policy and missing CAA; record values never echoed, no resolver call |
| `POST` | `/api/source/ntlm-relay-plan` | Offline receipt-only NTLM relay lab plan: validated mitm6/ntlmrelayx/secretsdump argv, explicit targets file content + cancellation commands, receipt-only runner seam; no execution, no file write, credentials never accepted or echoed |
| `POST` | `/api/source/finding-workflow/digest` | Offline Markdown handoff of the finding-workflow board (`findings`/`operations`/`filters`/`as_of`): summary counts, bounded todo/doing/done columns in severity/due-date order, overdue list and saved-filter summary; ignores `engagement_id`, no store, clock, network or persistence |
| `POST` | `/api/source/ad-domain-audit/digest` | Offline Markdown digest of a saved AD domain audit (`{audit, label?}`; saved result, finding list, raw JSON, content envelope or `None`): severity/category/section counts, risk score, bounded finding rows, issues and malformed rows; whitelisted fields only, no LDAP/SMB/nmap, file, socket, store, clock, network, model or credential material |
| `POST` | `/api/source/session-recon/digest` | Offline Markdown digest of a saved session recon (`{recon, label?}`; saved result, raw JSON, content envelope or `None`): identity, system facts, network addresses/peers, process signals, environment names only and masked loot labels in bounded tables with skipped-row reporting; no session, process, file, socket, store, clock, network, model or secret values |
| `POST` | `/api/source/endpoint-telemetry/digest` | Offline Markdown digest of a saved endpoint-telemetry audit (`{audit, label?}`; saved result, raw JSON, content envelope or `None`): Sysmon lint, Velociraptor artifact plan (never run), osquery/Wazuh agent status, coverage gaps and severity-sorted finding rows in bounded tables; no deploy, collector, query, file, socket, store, clock, network, model or credential material |
| `POST` | `/api/source/evidence-locker/digest` | Offline Markdown digest of a saved evidence locker result (`{locker, label?}`; saved result, raw JSON, content envelope or `None`): integrity summary, ledger/custody verification, attestation, air-gap import result and field-kit gaps with evidence ids/safe metadata only; no filesystem write, payload, custody value, file, socket, store, clock, network, model or credential material |

---

## Fuzzing

| Method | Path | Notes |
|---|---|---|
| `POST` | `/api/fuzz` | Start a fuzzing run against a target **you own** |
| `GET` | `/api/fuzz/{id}` | Progress + crash candidates (deduped) |
| `POST` | `/api/source/fuzz/minimize` | Minimize a crash artifact (libFuzzer) |
| `POST` | `/api/fuzz/bisect` | Delta-debug any pasted input to its minimal trigger: offline `marker` mode, or opt-in replay at the operator's own URL |
| `POST` | `/api/fuzz-workbench/digest` | Offline Markdown digest of saved fuzz workbench results (`{dictionary, encode, jwt, regex, label?}`; each saved result, raw JSON, content envelope or `null`): dictionary stats only, encoded values, JWT metadata without token/key material and regex match/entry summaries in bounded tables; no request, socket, file, store, clock, network, model or secret echo |
| `POST` | `/api/fuzz/afl` | Offline AFL++ handoff: persistent-mode harness + compile/run argv, `fuzzer_stats` parse, crash-trace dedup via `CrashRegistry`; sandbox returns canned stats |
| `POST` | `/api/container_surfaces` | Read-only inventory: docker/containerd/kubelet reachability |
| `POST` | `/api/container_fuzz` | Fuzz a surface you own (`docker\|kubelet\|grpc\|http`); job-based |
| `GET` | `/api/container_fuzz/{id}` | Job progress + candidates |
| `POST` | `/api/pcap/seeds` | Classic pcap (base64) → deduped per-flow fuzz seeds; `replay: true` sends one chosen seed verbatim to an explicit lab target |
| `GET\|POST` | `/api/corpus` | List the shared seed corpus / add one seed (identical bytes dedup) |
| `POST` | `/api/corpus/import` | Import many seeds; per-item errors are reported, never fatal |
| `GET\|DELETE` | `/api/corpus/{sha}` | Download or remove one seed by SHA-256 |
| `POST` | `/api/corpus/diff` | Diff two corpus manifests (added/removed/resized, byte deltas, duplicate counts); `after` defaults to the live corpus; offline and never reads seed bytes |
| `POST` | `/api/corpus/diff/digest` | Render the same diff as a bounded Markdown growth digest (totals, deltas, row tables, duplicates, skipped rows); offline and never reads seed bytes |
| `POST` | `/api/corpus/retention` | Plan a read-only corpus keep/drop from a manifest plus `max_entries`/`max_bytes` caps (`oldest`/`newest` eviction, byte overflow named); manifest defaults to the live corpus; offline and never reads seed bytes or deletes |
| `POST` | `/api/corpus/retention/digest` | Render the same retention plan as a bounded Markdown keep/drop digest (caps, overage, freed bytes, drop rows, skipped rows); offline and never reads seed bytes or deletes |
| `POST` | `/api/coverage/import` | llvm-cov HTML summary or lcov tracefile → totals + per-file coverage + shields.io-shaped badge; optional `threshold` gate; offline |
| `POST` | `/api/openapi/import` | OpenAPI 3.x / Swagger 2.0 spec (JSON or YAML) → sorted fuzz targets with parameters, body template, auth and mutation points; offline, `max_targets` 1-500 |
| `POST` | `/api/har/import` | HAR export JSON → sorted, deduped HTTP request seeds (method, URL, safe headers, redacted body template); cookie/auth values, userinfo and sensitive query/body fields scrubbed; offline, `max_seeds` 1-500 |
| `POST` | `/api/graphql/import` | GraphQL introspection JSON → sorted operation documents with nested selections, typed variables and argument/field mutation points; offline, `depth` 1-5, `max_targets` 1-500 |
| `POST` | `/api/ws/fuzz` | Payload → deterministic masked RFC 6455 frame mutations (boundary/control/opcode/RSV/fragment/UTF-8/length/unmasked); offline plan, `replay: true` sends cases to one explicit `ws://`/`wss://` URL and records response metadata only |
| `POST` | `/api/grpc/import` | gRPC `FileDescriptorSet` JSON → sorted `/Service/Method` paths with streaming flags, type-shaped request payloads and field mutation points; offline, `depth` 1-5, `max_targets` 1-500 |
| `POST` | `/api/session/fuzz` | Triage supplied header/cookie session mutations (strip/empty/swap/role/case/duplicate) → `auth_bypass` + `privilege_escalation` leads; offline, optional scope-enforced ledger |

---

## Live network map (passive auto-scan)

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/map` | Current passive map: hosts, services, vulns + auto-scan status |
| `GET` | `/api/map/status` | `{enabled, running, cidr, engagement_id, last_run, hosts_found, services_found, vulns_found, runs, error}` |
| `POST` | `/api/map/start` | Start the background auto-scan (force, even if `H4K_AUTO_SCAN=0`) |
| `POST` | `/api/map/stop` | Stop the background auto-scan |

## Flags + ranking

| Method | Path | Notes |
|---|---|---|
| `GET` | `/api/engagement/{id}/flags` | All captured flags for this engagement |
| `POST` | `/api/engagement/{id}/flags` | `{value, host?, path?, method?, note?}` record a flag |
| `POST` | `/api/engagement/{id}/flags/detect` | `{text}` scan text for flag-shaped strings and record them |
| `DELETE` | `/api/engagement/{id}/flags/{flag_id}` | Remove a flag |
| `GET` | `/api/engagement/{id}/next-move` | Ranked 'next move' queue for this engagement |
| `GET` | `/api/engagement/{id}/attack-surface` | Per-host 0-100 attack-surface score with named factors, bands and a summary |
| `GET` | `/api/engagement/{id}/attack-surface/digest` | Bounded read-only Markdown handoff of the attack-surface ranking (bands, factors, verified access, crown-jewel exposure; no credential material) |

The auto-scan starts automatically on boot when `H4K_AUTO_SCAN=1` (the
default). It detects the local subnet from the default route, creates a
default `auto-scan` engagement, and runs recon-only passes (no credential
testing, no exploitation) on a cadence (`H4K_AUTO_SCAN_INTERVAL`, default
3600 s). Set `H4K_AUTO_SCAN_CIDR` to override the detected subnet.

## CTF / lab toolkit (each explicitly opt-in)

| Method | Path |
|---|---|
| `POST` | `/api/zap` · `/api/john` · `/api/aircrack` · `/api/tshark/pcap` · `/api/tshark/live` |
| `POST` | `/api/nikto` · `/api/gobuster` · `/api/ffuf` · `/api/wpscan` · `/api/sqlmap` · `/api/nmap/nse` |
| `POST` | `/api/net/sniff` (quick capture) · `/api/net/sniff/deep` (capture + full analysis, folds into the engagement) · `/api/net/sniff/pcap` (analyse a pcap file) |
| `GET` | `/api/net/interfaces` |

---

## Updater

| Method | Path |
|---|---|
| `POST` | `/api/update` |
| `GET` | `/api/update/last` · `/api/update/should` |

---

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `MSF_HOST` / `MSF_PORT` / `MSF_PASSWORD` | `127.0.0.1` / `55553` / `h4k_msf_rocks` | Metasploit RPC |
| `API_PORT` | `3137` | API port |
| `H4K_DATA_DIR` | `/opt/h4k/data` → `h4k/data` | Runtime data directory |
| `H4K_SANDBOX` | unset | `1` = deterministic offline mode |
| `H4K_RATE_LIMIT` | `600` | Requests/min/IP |
| `H4K_LOG_LEVEL` | `INFO` | Log level |
| `H4K_AUTO_UPDATE` / `H4K_UPDATE_INTERVAL` | `1` / `21600` | Background updater |
| `H4K_REFRESH_CVE` / `H4K_CVE_WEEKLY` | `1` | CVE archive refresh |
| `H4K_AI_PROVIDER` / `H4K_AI_URL` / `H4K_AI_KEY` / `H4K_AI_MODEL` | — | AI triage |
| `H4K_NET_IFACE` | auto | Force the discovery interface |
| `H4K_E2E` | unset | `1` enables the Selenium suite in pytest |
| `H4K_AUTO_SCAN` | `1` | `1` starts the passive auto-scan on boot |
| `H4K_AUTO_SCAN_CIDR` | auto | override the detected local subnet |
| `H4K_AUTO_SCAN_INTERVAL` | `3600` | seconds between auto-scan passes |
| `H4K_AUTO_SCAN_DEPTH` | `quick` | port breadth for the auto-scan (`quick`/`standard`/`full`) |
