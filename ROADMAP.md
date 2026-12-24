# h4k — Roadmap

Prioritized by **wow-factor for a class demo × real-world value × effort**. Each
item is a self-contained, live-demonstrable increment on the current release.

---

## Tier 1 — polish & airtightness (small effort, big payoff)

- [x] **Sanitizer-first everywhere** — surface ASan/UBSan flags in *every*
      finding (fuzz + SAST), not just line numbers, so each one shows a clean
      crash/error trace.
  (done: `services/sanitizer.py` is the single source of truth — build flags,
  `ASAN_OPTIONS`/`UBSAN_OPTIONS` for abort-on-first-error traces, a 17-class
  bug table, and per-finding `verify_plan` / `confirm_plan` blocks. SAST hits and
  fuzz candidates both carry it; `parse_sanitizer_trace` now classifies via the
  same table. Honest about limits: non-memory-safety classes say a sanitizer
  can't adjudicate them, and a black-box fuzz signal gets a replay recipe with
  candidate bug classes rather than a verdict. Bundled Semgrep rules gained
  `metadata.cwe` so their findings resolve a real CWE → real plan.)
- [x] **True crash minimization** — wrap libFuzzer `-minimize_crash=1` /
      `afl-tmin` behind `/api/fuzz` so a crash auto-reduces to the smallest
      repro, then feed it straight into triage. ("Here's the exact 12-byte
      trigger.")
  (real now: `libfuzzer_minimize` runs `-minimize_crash=1` in a clean temp cwd,
  reads back the smallest non-empty `minimized-from-<sha1>` artifact, ignores
  libFuzzer's non-zero exit (77 = crash reproduced, artifacts already written),
  and only claims a reduction when the result is genuinely smaller.
  Verified live against real libFuzzer: 4027 → 256 bytes (93.6%) on vulnlab B1,
  landing exactly on `BUF_SIZE`. The previous implementation returned the
  unmodified crash file on both its success and failure branch — it never
  reduced anything while reporting that it had.)
- [x] **Crash dedup — count bugs, not crashes** — fingerprint each crash by the
      sanitizer's error class + normalized top frames (ASLR addresses, line
      numbers, module offsets stripped), so thousands of crashing inputs
  collapse to the distinct bugs they actually are.
  (done: `services/crashes.py` + `CrashRegistry`. Live: 300 execs → 116 crashes
  → **2 distinct bugs**, exactly vulnlab's documented B1 stack-buffer-overflow
  and B2 format-param. Black-box signals stay unconfirmed leads. See D20.)
- [x] **Real mutation engine** — replace the fixed 13-payload probe list with a
      seeded, reproducible operator set (bitflip, byte-set, arith, boundary,
  dictionary, block delete/repeat, splice, havoc) and honour the `iterations`
  field, which was declared and never read.
  (done: `MutationEngine`. Same seed → identical crash fingerprints, so a
  finding is replayable.)
- [x] **One-click report from all sources** — merge SAST + SCA + fuzz + scan
      findings into a single exportable `.md`/`.json` (already partly wired).
  (done: "consolidated report" panel builds + downloads .md/.json from the
  session's captured scan/SAST/SCA/fuzz results)
- [x] **AI hookup in the UI** — surface provider reachability + model picker
      + a "verify" button so the AI section is obviously live vs. fallback.
  (done: model picker + AI full-loop + reachability badge in the Fix stage)

## Tier 2 — bring real tools in (what pros use)

- [x] **SCA demo fixture** — ship a small repo *with a committed lockfile* that
      reliably trips osv-scanner (e.g. pins an old log4j / requests) so the
      "dependencies are broken" demo never depends on network luck.
  (done: `demos/sca-demo/` pins lodash 4.17.20 → trips osv-scanner + trivy license)
- [x] **SBOM export** — expose the generated CycloneDX SBOM for download.
  (done: `GET /api/source/sca/sbom` + UI "download SBOM (.cdx.json)")
- [x] **Custom SAST rules library** — let the user save their Semgrep rule and
      re-run it over a whole tree (already validated per-file).
  (done: UI save/list/run-over-repo via `/rules/save` · `/rules/list` · `/rules/run`)
- [x] **License/secret scanning step** — trivy license + secret findings surfaced
      alongside CVEs (tool already installed).
  (done: `scan_licenses` + secrets surfaced in the SCA panel)
- [x] **Semgrep offline registry** — pre-bundle the rules so SAST works fully
      offline (avoids a network fetch on first scan).
  (done: 21 bundled rules; fixed `--offline` flag that made offline SAST return nothing)

## Tier 3 — the actual frontier (big wow, more work)

- [x] **AI full-loop** — fuzzer crash → AI root-cause → AI patch → re-fuzz to
      verify the fix removed it. One button.
  (done: `POST /api/source/ai/loop` + Fix-stage "AI full-loop" button)
- [x] **Local TLS interception lab** — mkcert + local CA so the fuzzer/SAST can
      target HTTPS web apps you own.
  (done: `tls_lab.py` — private CA + localhost cert + trust install + loopback HTTPS proxy via openssl/socat; endpoints under `/api/net/tls/*`)
- [x] **OSS-Fuzz-style auto-runner** — pull repo → build w/ sanitizers → fuzz N
      minutes → triaged report + patch diff (mirrors Google's public bug-hunting).
  (done: `POST /api/source/ossfuzz` + Fix-stage "OSS-Fuzz auto-run")
- [x] **SBOM → supply-chain map** — render dependency graph + reachability (which
      vulnerable call paths are actually hit).
  (done: `build_supply_chain_map` returns per-node `reachable` + `reachable_cves`;
  summary `reachable_nodes` + `vulnerable_reachable`; UI shows a reachable column.
  Reachability is dependency-graph (on an active path from the app root), labeled
  honestly as not a code-level call-graph claim.)

## Tier 4 — operator: engagements & lateral movement

- [x] **Persistent engagement store** — hosts/services/creds/vulns/attempts
      accumulate in SQLite across scans and restarts, instead of dying with the
      process like `JOBS`.
  (done: `engagement.py` + `/api/engagement/*`; scope CIDRs are enforced on
  every write, out-of-scope hosts are skipped *and reported*, DB is `0600`.)
- [x] **Credential propagation** — replay credentials already verified in the
      engagement against the rest of the in-scope estate, with a dry-run plan.
  (done: `propagate.py`; `…/propagate/plan` shows blast radius first.
  `cred_access` records where each cred works, so the graph emits a `pivot`
  edge only where a login actually succeeded. Attempt ledger means misses are
  never retried; `MAX_ATTEMPTS=500`.)

## Next up — the actual red-team gaps

- [x] **Attack paths to objectives** — let the operator declare crown jewels
      (a DC, a file server, `db-prod-01`) and compute *paths* to them, so a
      2.0 info-leak that pivots to the DC outranks a 9.8 on an isolated box.
      Needs the engagement graph above; this is the missing deliverable.
- [x] **ATT&CK technique IDs** — map every action/finding to a technique so the
      output speaks the defender's language. Cheap once paths exist.
- [x] **Detection guidance** — per technique, what telemetry a defender would
      have seen (log source, event ID). Worth more to a client than the vuln list.

## CTF / Live-target enhancements (added during 192.168.1.13 engagement)

- [x] **Container escape module** — detect dangerous caps/mounts and expose
      explicit escape helpers (ptrace attach, docker/containerd socket, cgroup
      release_agent). Detection is read-only; helpers are only called on demand.
      (done: `container_escape.py` + `POST /api/container_escape`)
- [x] **Lateral movement / network pivot** — route + interface mapping, SSH
      SOCKS and chisel tunnels, authenticated SMB session helper, and a
      SOCKS-aware TCP scan.
      (done: `lateral.py` + `POST /api/lateral`; tunnels/SMB are explicit calls)
- [x] **Database interrogation** — enumerate local APIs (ollama/zhc3/CAD worker)
      and extract flag-shaped secrets from SQLite/JSON/env/config files.
      (done: `db_interrogate.py` + `POST /api/db_interrogate`; bounded search
      roots instead of a blind `/` walk)
- [x] **CTF tool wrappers** — ZAP web scan, John hash cracking, aircrack-ng
      wireless, tshark pcap/live analysis, nmap NSE, each an explicit endpoint
      with a UI button.
      (done: `zap.py` `john.py` `aircrack.py` `tshark.py` + `/api/zap|john|aircrack|
      tshark/*|nmap/nse`)
- [x] **Fire TV toolkit** — ADB connect/pair/state/shell/keyevent/apps/pull/
      screenshot/logcat/install + recon (ports/banners/certs/eureka/auth-state)
      + mDNS/SSDP sweeps, each an explicit endpoint; mutating calls gated in
      sandbox.
      (done: `firetv.py` + `POST /api/firetv/*`; platform-tools `adb` in the
      image + capabilities inventory)
- [x] **Advanced fuzzing for container surfaces** — fuzz Docker API, containerd
      gRPC framing, kubelet, generic HTTP endpoints for RCE/DoS.
  (done: `container_fuzz.py` + `POST /api/container_surfaces|container_fuzz`;
  reuses the LabFuzzer engine/registry with TCP/TLS/unix/gRPC transports;
  read-only GET shapes by default, POST shapes only with `allow_mutating`;
  docker/grpc targets restricted to localhost; Exploit-tab card + e2e)
- [x] **Attack path graph to flag** — compute minimal path from foothold to flag
      (container escape → host → other containers → DB → flag). Show ATT&CK
      chain.
  (done: `flag_paths.py` + `GET /api/engagement/{id}/flag-paths` (fmt=json|md);
  one synthetic objective per flag host, flags attached to the final hop,
  ATT&CK techniques on every path; Score-tab "Flag paths" button)

## Infra / shipping

- [x] **LLM provider choice removed from containers** — the compose ollama
      sidecar is gone; the AI provider is pure env-config (`H4K_AI_PROVIDER`,
      `H4K_AI_URL/KEY/MODEL`), with a keyless host-side relay for opencode
      free models at `h4k/scripts/opencode_relay.py`.
- [x] **CI**: GitHub Actions running lint + tests on push (reproducible quality
      gate for the class).
  (done: `.github/workflows/ci.yml` runs `make lint` + `make coverage` on push/PR)
- [x] **Release packaging** — tagged image + one-line `docker run` for classmates.
  (done: `scripts/release.sh <ver>` builds/tags/pushes and prints the one-liner)
- [x] **Selenium end-to-end suite** — a real browser drives the real console
      against a real API, so UI regressions cannot ship silently.
  (done: `tests/e2e/` + `make e2e` + a CI job. 27 tests: boot, navigation,
  scope picker, report preview, crown jewels, attack paths, ATT&CK panel and a
  full autopilot walk. The `page` fixture fails a test on any uncaught
  JavaScript error — that is how the missing `renderReportPreview()` was found.)
- [x] **Sandbox mode** — deterministic, offline stand-ins for nmap/hydra/
      Metasploit so demos, CI and the browser suite never touch a network.
  (done: `services/sandbox.py` + `H4K_SANDBOX=1` + `POST /api/engagement/sandbox-seed`)
- [x] **Capability report** — `GET /api/capabilities` reports installed tools,
      Metasploit reachability *and database state*, storage and wordlists, and
      warns about anything that would fail silently. The console shows it as a
      footer badge; `scripts/sanity_check.py` asserts on it.
  (done: `services/capabilities.py` + `/api/capabilities` + UI badge. It
  catches the classic "Metasploit is up but its database is not" case, where
  every scan comes back empty.)
- [x] **Banner-aware CVE matching** — version ranges are keyed by the product
      actually detected on the wire, so a patched vsftpd 3.0.3 is no longer
      flagged with the 2.3.4 backdoor CVE.
- [x] **Engagement snapshots + path export** — export/import an engagement as
      a portable, scope-checked snapshot; export attack paths as markdown.
- [x] **Passive auto-scan on boot** — as soon as the API comes up it begins
      building a network and service map of the local subnet (recon only: no
      credential testing, no exploitation), folds the result into a default
      engagement, and re-scans on a cadence. The map is live at `/api/map`
      and in the console (`auto-scan: running · N hosts · M services`).
  (done: `services/auto_scan.py`, `GET/POST /api/map*`, UI status badge.
  Configurable via `H4K_AUTO_SCAN`, `H4K_AUTO_SCAN_CIDR`,
  `H4K_AUTO_SCAN_INTERVAL`, `H4K_AUTO_SCAN_DEPTH`.)
- [x] **Engagement schema migrations** — `engagements.db` carries a
      `schema_version` row and applies ordered migrations on open, so a column
      change or backfill no longer lives in `_init_db` as an ad-hoc `ALTER`.
      (done: `MIGRATIONS` runner in `services/engagement.py`; legacy databases
      replay from v0, newer databases are left untouched; unit
      `tests/test_engagement_migrations.py`. TD-11.)
- [x] **Documentation set** — user, developer and security documentation that
      lives in the repo and is reviewed with the code.
  (done: `docs/` — quickstart, concepts, workflows, UI guide, safety,
  troubleshooting, architecture, API reference, service reference, data model,
  testing guide, contributing, release process, threat model, scope spec,
  secrets handling, examples.)

## Evaluated & rejected

- **ExploitGym** (`sunblaze-ucb/exploitgym`) — not adopted. It's a CyberGym-style
  Docker-in-Docker eval rig whose only agent backends (Codex / Claude Code /
  Gemini CLI) all require a cloud LLM API key; there is no local/no-key path,
  and it needs Python 3.12+ and per-task target images + a squid firewall +
  controller. It also clashes with the project's local-first, no-weaponization
  stance. The exploit-first AI loop (minimal trigger → patch → verify) already
  demonstrates the same "AI turns a finding into a confirmed attack" idea
  locally via the keyless opencode relay.

---

## Suggested order for a 10-minute class demo

1. **Crash → minimize → patch** (Tier 1): fuzz vulnlab → ASan hit → minimized
   repro → patch candidate → re-fuzz clean.
2. **Custom Semgrep rule** (Tier 2) matching a pattern you invent live.
3. **SCA on the fixture repo** (Tier 2) → instant CVE hits from the lockfile.
4. **AI root-cause + patch** via the local opencode relay (Tier 1/3), noting the ethics gate.

**h4k**, out.

## Backlog — 100 candidate features (prioritized 1–100, risk → wow → debt)

Ordered for **WOW factor, reliability, quality, security, and testing
payoff**: checkable security work first, then testing/reliability
force-multipliers and demo wow, with tech-debt paydown threaded through.
Each open item carries its primary driver — [risk], [wow] or [debt]. Items
1–100 are either shipped (marked done) or left open with an explicit note on
what remains. There are no open PRs against this backlog; the old "in flight"
markers pointed at PRs that were closed or merged, so they were removed rather
than trusted. Deliberately cut as out of scope: mobile triage, themes,
i18n, QR share, wardrive/SDR/RFID/USB hardware, the air-gapped model bundle,
\# 189 rate-limit map (covered by Done #20), #190 batching check (covered by
Done #17). All opt-in where aggressive (D5/D24); sandbox stand-ins required
where network/tooling is involved.

1. **Interactive attack-graph canvas** [wow] — clickable pan/zoom nodes, PNG export.
  (done: `services/graph_canvas.py` + `GET /api/engagement/{id}/graph/canvas` returns deterministic x/y + legend; Score-tab SVG with drag-pan, wheel-zoom, click details, PNG export; unit + e2e `test_graph_canvas`.)
2. **Nuclei template runner** [risk] — opt-in CVE templates, offline bundle + ledger.
  (done: `h4k/data/nuclei-templates/` ships 3 CVE templates; `POST /api/nuclei` gains `offline` + `engagement_id` ledger ingest with scope enforcement; `GET /api/nuclei/templates` exposes the bundle; sandbox canned finding; Recon card + palette button; unit + e2e `test_nuclei_*`.)
3. **Credential hygiene report** [risk] — reuse/weak/default summary per engagement.
  (done: `services/hygiene.py` + `GET /api/engagement/{id}/hygiene` (reuse/weak/default + 0-100 score, read-only); Pivot ledger card button + findings; unit + e2e `test_hygiene*`.)
4. **NSE vuln suggest-and-run** [risk] — service → script map, explicit run only.
  (done: `services/nse_suggest.py` curated map (16 services + generic fallback) + `GET /api/nse/suggest|services`; run stays explicit `POST /api/nmap/nse`; Recon NSE card suggest → Run flow; unit + e2e `test_nse*`.)
5. **Kerberos roast helpers** [risk] — AS-REP/kerberoast → John, explicit only.
  (done: `services/kerberos.py` impacket GetNPUsers/GetUserSPNs + hash extract + optional `JohnRunner` crack; `POST /api/kerberos/asrep|kerberoast` (sandbox canned hashes, crack skipped); Pivot roast card + palette; unit + e2e `test_krb*`/`test_kerberos`.)
6. **Lockout-aware spray** [risk] — jitter, per-user cap, ledger stop.
  (done: `services/spray_guard.py` + `PropagationService` policy (per-user cap, jitter, `locked` ledger state, locked users never retried); plan/run surface policy + held stats; Pivot ledger inputs; unit + e2e `test_spray*`.)
7. **Loot vault with redaction** [risk] — creds/keys/flags, masked export.
  (done: `services/loot_vault.py` masked rollup + md/json export, reveal-gated; `GET /api/engagement/{id}/vault|vault/export`; Score vault card masked-first + reveal checkbox + MD export; unit + e2e `test_loot_vault`/`test_vault_ui`.)
8. **PDF client report** [wow] — one-click assessment PDF.
  (done: `services/pdf_report.py` reportlab render + `GET /api/session/report?fmt=pdf` attachment (passwords masked); Report card Download PDF; `reportlab` in requirements + image; unit + e2e `test_pdf*`.)
9. **JARM/JA3 TLS fingerprints** [risk] — C2/malware leads from handshakes.
  (done: `services/tls_fingerprint.py` stdlib handshake inventory + stable fingerprint + operator watchlist (exact match) + heuristic leads; `POST /api/tls/fingerprint` sandbox canned; Recon TLS card + palette; unit + e2e `test_tls*`. Honest scope: not raw-ClientHello JARM — stdlib cannot emit the probes, exact-match only.)
10. **IPv6 discovery** [risk] — NDP/arp6 + nmap -6, scope-checked.
  (done: `services/ipv6_discovery.py` NDP parse + explicit-CIDR nmap -6 only (never a blind v6 sweep) + scope-enforced asset ledger; `POST /api/net/ipv6/discover` sandbox canned; Discover Neighbors-v6 button + palette; unit + e2e `test_ipv6*`.)
11. **TLS cert inventory** [risk] — expiry/weak-cipher/self-signed leads.
  (done: `services/cert_inventory.py` multi-host inventory + 30-day expiry/self-signed/weak leads + scope-enforced vuln ledger; `POST /api/tls/inventory` sandbox canned; TLS card inventory row; unit + e2e `test_cert*`.)
12. **KEV/EPSS enrichment** [risk] — CISA KEV flag + EPSS score on vulns.
  (done: `services/kev.py` + `h4k/data/kev.json` (37 real KEV+EPSS entries, sources+date stamped) + check/enrich/refresh endpoints; Recon KEV card with opt-in refresh; unit (incl. keep-table-on-failure) + e2e `test_kev*`.)
13. **False-positive tuner** [risk] — suppress with reason + expiry.
  (done: `vuln_suppressions` table (migration-safe) + suppress/unsuppress/list/effective endpoints (out-of-scope refused, expired rows inert); Recon Suppress-finding card + list; unit + e2e `test_suppress*`.)
14. **Privesc suggester** [risk] — lin/winPEAS-style checklist, read-only.
  (done: `services/privesc_suggest.py` 10 checks (SUID/GTFOBins, caps, sudo, PATH, cron, NFS, groups, shadow, modules) with fix hints, passwordless + writeless; `POST /api/privesc/suggest` sandbox canned; Pivot Checklist button; unit + e2e `test_privesc_suggest*`.)
15. **Kubelet unauth audit** [risk] — read-only checks.
  (done: `services/kubelet_audit.py` stdlib HTTPS GET checklist (/healthz, anonymous /pods, /metrics, 10255 read-only-port probe, no exec/writes) + scope-enforced vuln ledger; `POST /api/kubelet/audit` sandbox canned; Container card Audit-kubelet row + palette; unit (incl. canned-transport logic + unreachable) + e2e `test_kubelet_audit*`.)
16. **K8s RBAC audit** [risk] — over-permissive roles flagged.
  (done: `services/rbac_audit.py` offline `safe_load_all` manifest audit (* verbs/resources, escalate/bind/impersonate, secret read, pod create, authenticated/unauthenticated + cluster-admin bindings) + scope-enforced vuln ledger; `POST /api/rbac/audit` (400 empty docs) sandbox canned; Container card Audit-RBAC row + palette; unit + e2e `test_rbac_audit*`.)
17. **Cloud metadata SSRF pack** [risk] — 169.254 probes, opt-in.
  (done: `services/ssrf_pack.py` 10-payload pack (AWS/GCP/Azure + decimal/octal/hex bypasses) with baseline + marker-differential verdicts, urllib-only; `POST /api/ssrf/probe` (400 bad target, 404 unknown engagement) sandbox canned; Web card SSRF row + palette; unit (incl. live safe/vulnerable stub servers) + e2e `test_ssrf_pack*`.)
18. **JWT tester** [risk] — crack + alg-confusion, lab-only.
  (done: `services/jwt_tester.py` offline audit (unsigned/long-lived/no-exp/kid/jku flags) + capped stdlib HMAC crack (built-in + pasted wordlist, masked reporting) + live none/empty-sig/confusion-key mutants vs marker; `POST /api/jwt/test` (400 bad token/url, 404 unknown engagement) sandbox canned; Web card JWT row + palette; unit (incl. strict vs open stub servers) + e2e `test_jwt_tester*`.)
19. **Sanitizer diff** [risk] — ASan vs UBSan vs MSan compare.
  (done: `services/sanitizer_diff.py` offline pasted-report classify (incl. MSan uninit flagship) + per-family would-detect matrix from a stated coverage table + blind spots + one confirming rebuild (flags/env/replay); `POST /api/source/sanitizer/diff` (400 empty) sandbox canned; Fuzz-lab row + palette; unit + e2e `test_sanitizer_diff*`.)
20. **Rate-limit-aware fuzz** [risk] — 429 backoff + jitter.
  (done: `services/ratefuzz.py` bounded polite probe (Retry-After seconds/date honored + capped, exponential base with decay, ±jitter, per-request timeline; injectable sleeper) + no-throttle MEDIUM finding (CWE-799) vs honored-throttle INFO; `POST /api/rate_fuzz` (400 bad url, 404 unknown engagement) sandbox canned; Fuzz-lab row + palette; unit (incl. open vs throttling stub servers, no-sleep) + e2e `test_ratefuzz*`.)
21. **Fuzz sharding** [wow] — N workers, merged registry.
  (done: `services/fuzz_shard.py` coordinator (deterministic disjoint slices, seeded per worker, shared locked `CrashRegistry`, per-worker errors never fatal, stable sorted output) + `POST /api/fuzz/shard` (400 no target) sandbox canned; Fuzz-lab row + palette; unit (incl. live RST stub proving cross-worker dedup to 1) + e2e `test_fuzz_shard*`.)
22. **SARIF import/export** [debt] — Semgrep interchange.
  (done: `services/sarif_exchange.py` h4k→SARIF 2.1.0 (level map, CWE tags, deduped rules, lossless h4k_severity round-trip) + SARIF→h4k (rule metadata, CWE tags, origin noted, per-result errors); `POST /api/source/sarif/export|import` (400 bad/empty) sandbox canned; Score card + palette + SARIF file download; unit (incl. real Semgrep-shaped fixture) + e2e `test_sarif_exchange*`.)
23. **Taint rules pack** [risk] — source→sink Python/JS/PHP.
  (done: `services/taint_pack.py` 15-rule data-driven pack (py/js/php sources, sinks, sanitizers) + 6-line windowed source→sink match with sanitizer clearing + one-hit-per-rule-per-file; `POST /api/source/taint/scan` (=== path === bundle or files, 400 empty, 404 unknown engagement) sandbox canned; Container card row + palette; unit (incl. window edge + sanitizer clearing) + e2e `test_taint_pack*`.)
24. **Secret baseline + allowlist** [risk] — noise reduction.
  (done: `services/secret_baseline.py` bundle secret scan (7 shapes) + fingerprint baseline diff + audited allowlist suppression + new-only scope-enforced ledger; `POST /api/source/secrets/scan` (=== path === bundle or files, 400 empty/bad-allowlist, 404 unknown engagement) sandbox canned; Container card row + palette; unit + e2e `test_secret_baseline*`.)
25. **Reachability filter** [risk] — import-graph prunes dead code.
  (done: `services/reachability.py` module graph (py ast + JS/PHP imports, same-dir relative resolution, explicit-or-guessed entries flagged) + reached/unreached split + unresolved list; `POST /api/source/reachability` (400 empty) sandbox canned; Container card row + palette; unit + e2e `test_reachability*`; merged via #85.)
26. **DAST spider + auth crawl** [risk] — depth-bounded, scope-checked link/form map. *(was #3)*
  (done: `services/dast_spider.py` same-origin BFS + auth header/cookie + `POST /spider` with scope-enforced asset ledger; sandbox canned map; DAST spider card + palette cmd; unit + e2e `test_*spider*`.)
27. **Scheduled re-scans + diff alerts** [risk] — cadence per engagement, MD digest. *(was #5)*
  (done: `watch_interval` cadence in watch config + `services/rescan.py` due-check/recon pass/digest MD, auto-scan loop hook, `POST /api/engagement/{id}/rescan` + `GET .../watch/digest`, Lab watch card cadence/Rescan/Digest; unit + e2e `test_rescan*`/`test_watch_digest`.)
28. **SMB share enumerator** [risk] — shares/ACLs, read-only, into asset graph. *(was #7)*
  (done: `services/smb_shares.py` smbclient/smbmap parse + `POST /smb/shares` (null session default) with scope-enforced share ledger (`shares` table, `GET .../shares`, included in graph payload); Recon SMB card + palette; unit + e2e `test_smb*`.)
29. **LLMNR/NBT-NS poison lab** [risk] — container-only listener + capture. *(was #9; open — the live poisoning wrapper exists as `POST /api/ad/responder`, but the container-only listener/capture half never shipped; closed PR #30 is not a dependency.)*
30. **Session post-exploit recon pack** [risk] — sysinfo/getuid/loot timeline. *(was #11)*
    (done: `services/session_recon.py` normalizes operator-supplied session output
    (`sysinfo`, `getuid`, `env`, `ipconfig`, `arp`, `ps`/`tasklist`, persistence
    sections) into identity (root/SYSTEM/admin), system facts, network addresses and
    peers, process-name endpoint-agent signals, masked loot labels and a
    deterministic supplied-time timeline; secret *values* are never accepted,
    echoed, hashed or stored — env vars are reported by name and loot rows carry
    kinds only. `POST /api/source/session-recon` (400 empty/bad, 404 unknown
    engagement) ledgers credential/secret, persistence and telemetry findings on
    the labeled host scope-enforced, sandbox canned; unit + API
    `test_session_recon*`. Offline only — no session, command, process, file,
    socket, clock, model or dataset bundle.)
31. **Engagement timeline view** [risk] — scan→creds→sessions→paths chronology. *(was #13)*
    (done: `services/engagement_timeline.py` projects the store's existing timestamps into one deterministic chronology — engagement created, host/service first seen, credentials recorded/verified, credential→host access, attempt results, findings, shares, coverage passes and crown-jewel declarations — sorted by time with a stable same-second tie-break, bucketed into recon/access/lateral/objective/review phases with milestones and the longest gaps; `GET /api/engagement/{id}/timeline` (404 unknown, `limit` newest N, `fmt=md` handoff) is read-only and never copies a credential password into an event or export; Score-tab timeline card + palette; unit + API `test_engagement_timeline*`. Offline only — no request, socket, process, file, clock, model or dataset bundle.)
32. **Engagement compare/diff** [risk] — vulns/paths across runs. *(was #15)*
  (done: `services/engagement_compare.py` diffs two export snapshots into
  hosts/services/vulns/verified-credential/objective added-cleared-changed rows
  plus attack-path count/score deltas; credentials are identified by account and
  service only, so passwords never enter a diff or export; `GET
  /api/engagement/{id}/compare/{other_id}` (404 unknown, `fmt=md` handoff) is
  read-only; unit + API `test_engagement_compare*`. Offline only — no request,
  socket, file, clock, model or dataset bundle.)
33. **SNMP community sweep** [risk] — community + MIB walk, opt-in. *(was #17)*
    (done: `services/snmp_audit.py` audits operator-supplied communities and numeric walk rows offline — factory communities are named, every other community / SNMPv3 user / varbind value is dropped, v1/v2c cleartext, writable communities, noAuthNoPriv/authNoPriv and a curated sensitive-MIB set are scored; `POST /api/snmp/audit` (400 empty/bad, 404 unknown engagement) ledgers findings on the labeled host scope-enforced, sandbox canned; Recon card + palette; unit + API `test_snmp_audit*`. No packet, snmpwalk, community guess, file, socket, clock, model or dataset.)
34. **mDNS/SSDP persistent map** [risk] — sweeps persist as assets. *(was #19)*
  (done: `services/zeroconf_map.py` normalize + scope-enforced asset ledger; `POST /api/firetv/mdns|ssdp` take `engagement_id` + sandbox canned; Fire TV card sweep buttons; unit + e2e `test_zeroconf*`.)
35. **Shodan/Censys BYO import** [risk] — JSON → leads, no key in repo. *(was #21)*
  (done: `services/intel_import.py` normalizes Shodan/Censys/generic (+ search envelopes) → scope-checked asset/vuln ledger; `GET /api/intel/formats` + `POST /api/intel/import`; Recon card with JSON textarea + palette; unit + e2e `test_intel*`.)
36. **CPE auto-correlate** [risk] — banner → CPE → CVE matcher.
  (done: `services/cpe.py` curated identity table + CPE 2.3 builder + `GET /api/cpe/correlate` reusing the scan pipeline's version-aware matcher (patched versions stay clean, unversioned matches are leads); Recon CPE card + palette; unit + e2e `test_cpe*`. Offline only — no request, socket, file, clock, model or dataset.)
37. **CVSS v4 re-score** [risk] — override with audit trail. *(was #24)*
    (done: `services/cvss.py` exact v3.1 base scoring (published FIRST vectors) + v4.0 vectors validated but score operator-asserted (macro tables not guessed); `vuln_overrides` is an append-only table so every re-score keeps actor/vector/score/rationale/time, `effective_vulns` applies the newest override alongside live suppressions without editing the finding; `POST /api/engagement/{id}/vulns/override` (400 bad/out-of-scope/unknown finding, 404 unknown engagement) + `GET .../vulns/overrides|effective`; unit `test_cvss*` + API tests. Offline only — no network, model, clock or dataset.)
38. **BloodHound ingest** [wow] — SharpHound JSON → graph overlay. *(was #26)*
    (done: `services/bloodhound_ingest.py` normalizes operator-supplied
    already-decoded SharpHound/BloodHound collector JSON (envelope or
    category-keyed files) into the overlay's node/edge shape: users,
    computers, groups, OUs, GPOs, domains and containers plus membership,
    sessions, local-admin/RDP/PS/DCOM access, containment, delegation and ACL
    grants (deny ACEs skipped, read-only rights non-traversable). High-value
    nodes (domains, admin groups/admincount, DCs, Domain Controllers OUs) feed
    the existing deterministic BFS; `POST /api/bloodhound/ingest` (400 empty/
    bad input, 404 unknown engagement) ledgers high-value paths on the labeled
    host scope-enforced, sandbox canned; unit + API `test_bloodhound_ingest*`.
    Offline only — no collector, BloodHound CE/Neo4j call, file read, socket,
    clock, model or dataset bundle.)
39. **XSS catch lab** [risk] — token/cookie catch + replay, lab-only. *(was #28)*
    (done: `services/xss_lab.py` lab-only catcher plan (public callbacks refused, stable marker, no payload shipped) + reflected/stored/DOM capture triage with marker-mismatch rejection and cookie *names*/token *kinds* only (values never accepted or echoed) + receipt-only replay plan with confirmed/rejected/inconclusive outcome classification; `POST /api/source/xss-lab` (400 empty/bad callback, 404 unknown engagement) ledgers findings on the labeled host scope-enforced, sandbox canned; unit + API `test_xss_lab*`. Offline only — no request, socket, process, file, clock, model or dataset bundle.)
40. **SQLmap tamper flow** [risk] — dump → ledger, explicit only. *(was #29)*
    (done: `services/sqlmap_flow.py` curated tamper checklist + explicit
    `--tamper` scan/dump, real `--dump` table parsing into rows, flag-shaped
    loot → flag ledger and user/password pairs → **UNVERIFIED** credentials
    (propagation never replays them); `GET /api/sqlmap/tampers` +
    `POST /api/sqlmap/tamper|dump` (400 bad tamper, 404 unknown engagement,
    scope-enforced ledger with skipped out-of-scope hosts); Exploit card +
    palette; sandbox canned dump; unit + e2e `test_sqlmap*`.)
41. **Hydra tune + resume** [risk] — parallel profile, checkpoint resume. *(was #30)*
    (done: `services/hydra_tuning.py` three tuning profiles (polite/balanced/
    aggressive: `-t` tasks, `-W` wait, chunk size, per-chunk timeout) + chunked
    password lists with a 0600 checkpoint that records chunk indices, attempt
    and hit **counts** and a wordlist-shape fingerprint — never a username,
    password or found credential; `POST /api/passattack` takes `profile` +
    `resume` and skips completed chunks, `GET /api/passattack/profiles` and
    `POST /api/passattack/plan` (offline: counts/chunks/resume state, nothing
    run) expose it, and a finished run deletes its candidate chunk files while
    keeping the secret-free checkpoint. Exploit-tab profile select + resume
    checkbox + plan log line; unit + API `test_hydra_tuning*`. hydra itself
    stays opt-in and runs exactly as before, just tuned/resumable.)
42. **ffuf/wpscan pack** [risk] — dir + plugin enum, explicit. *(was #31; open — ffuf and wpscan already run inside opt-in deepattack, but dedicated per-tool endpoints and curated wordlists are still missing; closed PR #52 did not ship.)*
43. **Impacket one-clicks** [risk] — secretsdump/GetNPUsers, explicit creds. *(was #32; open — secretsdump and GetNPUsers already run inside opt-in deepattack and the Kerberos roast helpers, but one-click packaging is still missing; closed PR #53 did not ship.)*
44. **NTLM relay lab** [risk] — container-only, explicit. *(was #33; open — mitm6/responder wrappers exist, but the relay chain is a stub; closed PR #54 did not ship.)*
45. **Chisel/sshuttle pivot + SOCKS-aware scan** [risk] — one-click tunnel + proxied rescan. *(was #34, #35; open — route map, SSH/chisel tunnel and a SOCKS-aware TCP scan ship in `lateral.py`, but sshuttle and a proxied nmap rescan are still missing; closed PR #55 did not ship.)*
46. **Container image scan** [risk] — trivy image → engagement vulns. *(was #36)*
    (done: `services/image_scan.py` normalizes an operator-supplied
    `trivy image --format json` report offline into deduped, severity-ranked
    findings (CVE, package, installed/fixed version, CVSS, target, class) with
    severity counts, fixable/omitted totals and honest offline limits;
    `POST /api/source/container-image-scan` (400 empty/bad report, 404 unknown
    engagement) ledgers findings on the labeled host scope-enforced, sandbox
    canned; unit + API `test_image_scan*`. Offline only — no image pull,
    registry, trivy run, socket, file, clock, model or dataset bundle.)
47. **Docker socket guard** [risk] — detect + policy suggestion. *(was #38)*
    (done: `services/docker_guard.py` audits a runtime exposure snapshot
    (supplied for another machine, or a read-only local probe that only stats
    well-known daemon sockets, checks process group ids and reads
    `DOCKER_HOST`) and pairs every finding — reachable socket, world-writable
    socket, non-socket at a daemon path, `docker`-group membership,
    unauthenticated TCP `DOCKER_HOST`/daemon listener — with a concrete
    hardening policy, CWE and a 0-100 score; `DOCKER_HOST` userinfo is scrubbed
    and never echoed; `POST /api/docker/guard` (400 bad snapshot, 404 unknown
    engagement) ledgers findings on the labeled host scope-enforced, sandbox
    canned; unit + API `test_docker_guard*`. Read-only — no daemon API call,
    container run, socket open, daemon.json read or clock.)
48. **Helm chart SAST** [risk] — templating + secret checks. *(was #40)*
    (done: `services/helm_audit.py` audits operator-supplied chart files
    offline with line-oriented checks that tolerate `{{ ... }}` templates:
    hardcoded secret values (secret-style keys, literal env `value:` rows,
    `kind: Secret` `data`/`stringData`, PEM key blocks, credential URLs),
    unpinned images (`:latest` / no tag or digest), unquoted template
    scalars, `Chart.yaml` `apiVersion: v1` and plaintext dependency
    repositories, plus workload hardening (privileged, privilege
    escalation, host namespaces, `hostPath`, root user, writable root
    filesystem, dangerous added capabilities). Secret values are never
    echoed, hashed or stored — findings report key names and file/line
    only. `POST /api/source/helm-audit` (400 empty/bad, 404 unknown
    engagement) ledgers findings on the labeled host scope-enforced,
    sandbox canned; unit + API `test_helm_audit*`. Offline only — no
    renderer, cluster/Helm registry call, socket, process, file, clock,
    model or dataset bundle.)
49. **Terraform/IaC scan** [risk] — Checkov-style offline misconfigs. *(was #41)*
    (done: `services/iac_scan.py` audits operator-supplied Terraform/HCL (and
    `.tf.json`) text offline with line-oriented checks that tolerate heredocs
    and interpolations: world-open security-group ingress (admin ports and
    all-protocol/all-port rules are CRITICAL), public-read/write S3 ACLs,
    disabled public-access-block switches, publicly accessible databases,
    explicit unencrypted storage, public IP association, wildcard IAM
    `Action`/`Principal`, disabled deletion protection and literal secrets in
    secret-style attributes. Secret values are never echoed, hashed or stored
    — findings report the key name and file/line only. `POST
    /api/source/iac-scan` (400 empty/bad, 404 unknown engagement) ledgers
    findings on the labeled host scope-enforced, sandbox canned; unit + API
    `test_iac_scan*`. Offline only — no planner/apply, provider call, socket,
    process, file, clock, model or dataset bundle.)
50. **IAM key hygiene** [risk] — age/rotation, read-only. *(was #43)*
    (done: `services/iam_key_hygiene.py` audits operator-supplied access-key
    metadata (`list-access-keys` + `get-access-key-last-used`) against an
    explicit `as_of`: active keys past the rotation window, never-used/idle
    keys, inactive residue and root-account keys, with a 0-100 score; key ids
    are masked and secret values are never read. `POST
    /api/source/iam-key-hygiene` ledgers findings on the labeled host
    scope-enforced, sandbox canned; unit + API `test_iam_key_hygiene*`.
    Offline only — no IAM/STS/CloudTrail call, file, socket, clock, model or
    dataset bundle.)
51. **S3 policy linter** [risk] — public/ACL offline eval. *(was #44)*
    (done: `services/s3_policy_lint.py` audits operator-supplied
    `get-bucket-policy` / `get-bucket-acl` metadata offline: anonymous
    (`Principal: "*"`) and any-AWS-account (`AWS: "*"`) Allow statements,
    public `AllUsers` and `AuthenticatedUsers` ACL grants, and exposure that is
    only neutralized by the four public-access-block switches. Read actions are
    HIGH, write/delete or `s3:*`/`*` are CRITICAL, and only genuinely
    restrictive conditions (`aws:SourceVpce`/`aws:SourceVpc`,
    `aws:PrincipalOrgID`/`aws:PrincipalAccount`/`aws:PrincipalArn`, a specific
    `IpAddress`/`aws:SourceIp` range) suppress a finding — `0.0.0.0/0` and
    `aws:SecureTransport` do not. Policy bodies, conditions and resource ARNs
    are never echoed. `POST /api/source/s3-policy-lint` (400 empty/bad JSON,
    404 unknown engagement) ledgers findings on the labeled host scope-enforced,
    sandbox canned; unit + API `test_s3_policy_lint*`. Offline only — no
    S3/STS/IAM call, bucket listing, object read, file, socket, clock, model or
    dataset bundle.)
52. **WebSocket fuzz** [risk] — frame mutation + replay. *(was #45)*
    (done: `services/websocket_fuzz.py` builds deterministic masked RFC 6455
    client frames offline from a supplied payload — bit flips, 7/16-bit length
    boundaries, oversized control frames, fragmented messages, invalid UTF-8,
    lying/truncated length headers, reserved opcode/RSV bits, an unmasked frame
    and a large data frame — with a fixed mask key so identical input yields
    identical bytes. `POST /api/ws/fuzz` returns the bounded plan;
    `replay: true` explicitly upgrades one short-lived connection per case at
    the operator's `ws://`/`wss://` URL and records response frame metadata
    (opcode/length/SHA-256) only, never payload bytes, and never runs in sandbox
    mode. Fuzz-lab "WebSocket frames" row + palette (`wsfuzz`); unit + API
    `test_websocket_fuzz*` (incl. a local RFC 6455 stub for data/close/handshake
    failure paths). Offline plan only — no frame sent unless replay is checked.)
53. **gRPC enumerator + fuzz** [risk] — reflection + payload shapes. *(was #46)*
    (done: `services/grpc_import.py` parses an operator-supplied gRPC
    `FileDescriptorSet` JSON (the reflection reply decoded to protobuf JSON, a
    bare file list or one `FileDescriptorProto`) offline into sorted
    `/package.Service/Method` targets with client/server streaming flags,
    type-shaped JSON request templates (zero/empty values, never samples),
    immediate + nested field/enum/map shapes and dotted mutation points;
    package-relative and leading-dot type refs resolve, nested types are
    indexed, recursive messages stop at the cycle guard and missing refs stay
    `{}` with an issue; `POST /api/grpc/import` (400 bad/empty/no service,
    422 schema) is fully offline with no ledger; Fuzz-lab "gRPC methods" row +
    palette (`grpcspec`); unit + API `test_grpc_import*`. No reflection request,
    channel, socket, process, file, clock, model or dataset bundle.)
54. **GraphQL introspection + fuzz** [risk] — field/depth probes. *(was #47)*
    (done: `services/graphql_import.py` parses an operator-supplied
    introspection result (data envelope, bare `__schema` or raw schema) offline
    into sorted operation documents with nested type-shaped selections, typed
    variable defaults, inline nested arguments, argument/field mutation points
    and list/deprecated flags; abstract types use the first declared possible
    type, unknown refs stay `__typename` with an issue, recursive types stop at
    a cycle guard, and `depth` (1-5) + `max_targets` (1-500) are enforced with
    explicit omitted counts; `POST /api/graphql/import` (400 bad/empty schema,
    422 schema) is fully offline with no ledger; Fuzz-lab "GraphQL probes" row +
    palette (`gqlspec`); unit + API `test_graphql_import*`. No introspection
    query, fetch, socket, process, file, clock, model or dataset bundle.)
55. **OpenAPI import → fuzz** [risk] — spec-driven targets. *(was #48)*
    (done: `services/openapi_import.py` parses operator-supplied OpenAPI 3.0/3.1
    or Swagger 2.0 JSON/YAML offline, resolves local `#/...` refs, merges
    path/operation parameters and emits sorted method/URL/content-type/body
    template/auth/mutation-point fuzz targets with honest unresolved/template
    URL flags; `POST /api/openapi/import` (400 bad spec, 422 schema) is fully
    offline with no ledger; Fuzz-lab "OpenAPI targets" row + palette; unit +
    API `test_openapi_import*`. No fetch, socket, process, file, clock, model or
    dataset bundle.)
56. **Header/cookie session fuzz** [risk] — auth-bypass leads. *(was #49)*
    (done: `services/session_fuzz.py` triages operator-supplied baseline +
    replay observations offline: strip (all carriers = CRITICAL, one carrier =
    HIGH), empty/short-swap/role injection, case and duplicate carrier
    mutations, with optional marker-based flags; surviving authenticated
    content becomes an `auth_bypass` finding and privileged content appearing
    after a mutation becomes a CRITICAL `privilege_escalation`; `POST
    /api/session/fuzz` (400 empty/bad/unauthenticated baseline, 404 unknown
    engagement) ledgers findings on the labeled host scope-enforced, sandbox
    canned; unit + API `test_session_fuzz*`. Offline only — no request, socket,
    process, file, clock, model or dataset bundle; markers are never echoed.)
57. **Corpus sync** [debt] — shared corpus dir across runs. *(was #51)*
  (done: `services/corpus.py` content-addressed store under `<data_dir>/corpus` (dedup, 1 MiB/entry, 500-entry cap with oldest-evict, sha validation, per-item-error batch import); `GET|POST /api/corpus`, `POST /api/corpus/import`, `GET|DELETE /api/corpus/{sha}` (400 bad data/sha, 404 missing); Fuzz-lab Share-seed row + Corpus list + palette; unit + e2e `test_corpus*`.)
58. **AFL++ persistent runner** [wow] — harness + stats. *(was #52)*
  (done: `services/afl_runner.py` renders a validated persistent-mode harness
  plus `afl-clang-fast`/`afl-fuzz` argv, normalises a pasted `fuzzer_stats` file
  into typed metrics + percentages + extra keys (bounded line errors, over-cap
  rejection), and dedups supplied crash traces through the existing
  `CrashRegistry` (no trace → unconfirmed lead, never a claimed bug);
  `POST /api/fuzz/afl` (400 bad target/sanitizer/stats, 422 bad shape) returns
  canned stats in sandbox; Fuzz-lab AFL++ row + palette; unit + API
  `test_afl_runner*`. Offline only — no compiler, fuzzer, process, file read,
  clock or network.)
59. **Crash bisection** [wow] — input halve to minimal trigger.
  (done: `services/bisect.py` generic delta-debugging (ddmin) over any pasted
  input — offline `marker` mode keeps the smallest substring containing the
  operator's token, opt-in `http` mode replays shrunken candidates at the
  operator's own URL only (status >= `status_ge` or response marker); every
  candidate lands in a bounded, deterministic trace. `POST /api/fuzz/bisect`
  (400 no input/no signal/bad base64/oversize/bad scheme) is sandbox canned;
  unit (incl. `ddmin` round cap, binary marker, local stub HTTP servers, real
  sandbox-mode refusal) + API `test_bisect*`. Offline by default — no libFuzzer
  binary, file, process, clock, model or dataset bundle.)
60. **PCAP → seed replay** [wow] — deterministic fuzz seeds. *(was #55)*
   (done: `services/pcap_seeds.py` stdlib classic-pcap reader (both endiannesses, micro/nanosecond, Ethernet/802.1Q, Linux SLL and raw IPv4/TCP) reassembles each directed flow in sequence order, drops retransmits/overlaps, and returns one SHA-256 deduped seed per unique payload with honest caps and limits; `POST /api/pcap/seeds` parses pasted base64 and, only when `replay: true`, sends one chosen seed verbatim over TCP to the explicit lab target and records a bounded response excerpt (never in sandbox); unit + API `test_pcap_seeds*`. Offline parse only — no upload; replay is opt-in and contacts only the supplied host.)
61. **Stateful fuzz + auth profiles** [risk] — login → authed-flow fuzz. *(was #56, #58)*
  (done: `services/stateful_fuzz.py` per-iteration login (cookies + JSON-token harvest) + round-robin step x field x mutation replay with session attached + `services/fuzz_profiles.py` JSON-backed named presets (masked list, fail-closed unknown names); `POST /api/stateful_fuzz` + `GET|POST|DELETE /api/fuzz-profiles` (400/404) sandbox canned; Fuzz-lab rows (login + flow + preset attach) + palette (`stfuzz`, `authprof`); unit `test_stateful_fuzz*` + `test_fuzz_profiles*` + e2e `test_stateful_fuzz_ui`/`test_fuzz_profiles_ui`; merged via #77.)
62. **Coverage HTML import** [wow] — llvm-cov badge in UI. *(was #60)*
  (done: `services/coverage_import.py` turns exactly one operator-supplied
  report into deterministic totals + a badge — `llvm-cov show --format=html`
  summary tables (columns matched by header, `TOTALS` row honoured) or lcov
  `.info` records (explicit `LF`/`LH`/`FNF`/`FNH`/`BRF`/`BRH` preferred,
  duplicate `SF` paths merged). Line coverage drives a shields.io-shaped badge
  (≥90 brightgreen, ≥80 green, ≥70 yellow, ≥60 orange, else red; no line data
  lightgrey) and an optional 0-100 threshold gate with a reason; files are
  sorted, per-metric hit/found/percent/display, worst file called out, 500-row
  cap, zero-found metrics stay `n/a`. `POST /api/coverage/import` (400 empty/
  both/bad input, 422 schema) is fully offline with no ledger; Fuzz-lab
  "Coverage badge" row + palette entry; unit + API `test_coverage_import*` and
  e2e `test_coverage_ui`. No llvm-cov/lcov run, file read, socket, process,
  clock, model or dataset bundle.)
63. **SAST CI gate + delta + inline suppress** [risk] — fail PRs on new high-severity findings; diff-only results; NOSAST with expiry + owner. *(merges old #65, #66, #67; old #65 done via #87, old #66 done via #88, old #67 done via #89)*
  (done: threshold CI gate + SAST diff + NOSAST waivers with expiry/owner; `POST /api/source/ci/gate|sast/delta|suppress/match` sandbox canned; Container card rows + palette; unit + e2e `test_ci_gate*`, `test_sast_delta*`, `test_suppress*`.)
64. **Verify-fix retest + flaky detector + coverage-green + dedup** [risk] — one-click finding rescan; appears/disappears flagging; verified/lead/suppressed stats; one finding per vuln; keep the 90% coverage gate green and quarantine flaky e2e (quarantine list + retries, never silent skips). *(merges old #128, #129, #130, #177)*
  (done: `services/verify_fix.py` baseline-vs-rescan (+ history) retest with exact-match persists/fixed/new + reappeared-flaky flag + dedup + suppressed tally; `POST /api/source/verify/fix` (400 bad entries) sandbox canned; `tests/e2e/quarantine.txt` + conftest auto-skip with reason; Container card row + palette; unit + e2e `test_verify_fix*`.)
65. **Command palette** [wow] — Ctrl-K ops launcher for every card action. *(merges old #95)*
  (done: palette `runCmd` dispatches generically via `data-tab` + `data-btn` (clicks the real card handler — same guards, no parallel path); all 89 card buttons audited — every run action has an entry, non-launchable toggles/resets/deletes/demo-seeders/form-openers excluded and documented; filter matches label and command id; unit `test_palette.py` enforces the contract going forward + e2e `test_palette_ui*`.)
66. **Multi-lang SAST: Go + Rust** [risk] — core source→sink rules for Go and Rust services. *(merges old #68)*
  (done: `services/multilang_sast.py` 10-rule pack (6 Go: exec/sql/template.HTML/traversal/SSRF/gob-yaml; 4 Rust: Command/sqlx/fs/reqwest) with 6-line windowed source→sink match + sanitizer clearing + one-hit-per-rule-per-file; `POST /api/source/sast/multilang` (=== path === bundle or files, 400 empty, 404 unknown engagement) scope-enforced ledger, sandbox canned; Container card row + palette (`mlsast`); unit + e2e `test_multilang*`; merged via #93.)
  (done: `services/multilang_sast.py` 10-rule pack (6 Go: exec/sql/template.HTML/traversal/SSRF/gob-yaml; 4 Rust: Command/sqlx/fs/reqwest) with 6-line windowed matching + sanitizer clearing + one-hit-per-rule-per-file; `POST /api/source/sast/multilang` (=== path === bundle or files, 400 empty/bad, 404 unknown engagement) sandbox canned; Container card row + palette; unit (incl. window edge + sanitizer clearing) + e2e `test_multilang*`.)
67. **Vuln-lib taint + VEX statements** [risk] — vulnerable-dependency → sink paths; not-affected with justification. *(merges old #69, #70)*
   (done: `services/vuln_vex.py` curated library→dangerous-API rules (pyyaml/lodash/log4j/jinja2/axios/jackson) + windowed source→sink paths over pasted sources; SCA dependencies + operator justifications → VEX statements with `affected` / `not_affected` (reason + type) / `under_investigation` for unruled packages — never silently cleared, operator not-affected assertions win and are recorded verbatim; `POST /api/source/vuln-vex` ledgers only still-affected statements on the labeled host (scope-enforced), sandbox canned; unit `test_vuln_vex*`.)
68. **Typosquat heuristics + SLSA provenance ingest** [risk] — malicious-package signals; build-info provenance records. *(merges old #71, #72)*
   (done: `services/supply_chain.py` curated per-ecosystem popular-package lists + edit-distance/homoglyph/separator/combosquat/scope heuristics (allowlist-aware, scored, CWE-1357) and structural SLSA v1/v0.2/v0.1 + in-toto + generic build-info ingest (builder, subject digest, source pinning, materials; signatures NOT verified) with honest offline limitations; `POST /api/source/supply-chain` ledgers suspicious packages + partial/unknown provenance on the labeled host (scope-enforced), sandbox canned; unit + API `test_supply_chain*`.)
69. **Supply-chain policy: license gate + SBOM diff + pin bot** [risk] — deny/warn license rules; new deps/CVEs per commit; suggested pinned upgrades. *(merges old #73, #74, #75)*
   (done: `services/supply_chain_policy.py` built-in deny/warn/allow license policy (SPDX OR = best branch, AND = worst, unknown/missing → warn) with operator overrides; baseline-vs-current SBOM/dependency diff (new/removed/upgrade/downgrade + introduced/resolved CVEs) and a suggestion-only pin bot (floating ranges, newer supplied versions, CVE `fixed_version`); `POST /api/source/supply-chain/policy` ledgers denied/warned licenses + new CVEs on the labeled host (scope-enforced), sandbox canned; unit + API `test_supply_chain_policy*`.)
70. **OS package audit + base-image freshness** [risk] — dpkg/rpm/apk → CVE matching; image age/EOL + slim suggestions. *(merges old #76, #77)*
   (done: `services/os_package_audit.py` parses dpkg (status/query/deb822), rpm (whitespace/compact) and apk inventories, matches names+versions against a curated offline advisory table with simplified version comparison (unknown versions stay unknown), and assesses pasted image metadata for age, EOL (small public schedule snapshot) and slim/pinning suggestions with honest offline limitations; `POST /api/source/os-package-audit` ledgers vulnerable packages + expired/stale base images on the labeled host (scope-enforced), sandbox canned; unit + API `test_os_package_audit*`.)
71. **Rotation planner + patch-diff verifier + PoC capture** [wow] — rotate steps for found secrets; before/after re-fuzz proof; headless exploit-flow recording. *(merges old #78, #79, #80)*
   (done: `services/remediation_pack.py` builds curated per-kind rotation playbooks from secret-scan metadata only (values/code/headers/bodies ignored and redacted, never echoed or ledgered), verifies supplied before/after fuzz results by crash-signature diff with comparability gates (fixed/persists/partial/regression/inconclusive), and records a deterministic headless PoC step list with redacted targets/headers/bodies and no browser or execution; `POST /api/source/remediation-pack` ledgers actionable rotation rows, unverified patches and confirmed PoCs on the labeled host (scope-enforced), sandbox canned; unit + API `test_remediation_pack*`.)
72. **Disclosure tracker + CVSS builder + CWE browser** [risk] — 90-day disclosure timeline with reminders; pick-a-score vector builder; offline CWE dictionary + suggest. *(merges old #81, #82, #83)*
  (done: `services/disclosure_pack.py` deterministic 90-day coordinated-disclosure timeline with report/30/60/-7/deadline reminders, status/phase, optional extension and `as_of` defaulting to the report date (never the wall clock); CVSS v3.1 pickable metric catalog and base-vector builder reusing `services/cvss.py` for exact FIRST scoring, v4.0 vectors accepted only with an operator-asserted score; 34-entry offline CWE dictionary with id/keyword suggest + lookup and honest limitations; `POST /api/source/disclosure-pack` (400 validation) sandbox canned; unit + API `test_disclosure_pack*`. Reuses the CVSS module from PR #45 instead of duplicating scoring.)
73. **Vuln intel: Exploit-DB + MSF delta + tech→CVE** [risk] — offline Exploit-DB mirror search; new modules since update; WhatWeb/Wappalyzer tech → CVE auto-link. *(merges old #84, #85, #178, #179)*
  (done: `services/vuln_intel.py` searches an operator-supplied local `files_exploits.csv` Exploit-DB mirror (path read only from `H4K_EXPLOITDB_CSV`; empty result + hint when unconfigured, h4k bundles/fetches nothing), compares operator-supplied Metasploit module lists (new/removed/persisted + curated CVE links) and links WhatWeb/Wappalyzer fingerprints to curated CVEs with version awareness; `POST /api/source/vuln-intel` ledgers linked CVEs/new mapped modules on the labeled host (scope-enforced), sandbox canned; unit + API `test_vuln_intel*` with synthetic fixtures.)
74. **AI patch-rank + test-gen + false-positive judge** [wow] — 3 patch candidates with tradeoffs; regression-test skeletons; why-not-exploitable explanations. *(merges old #86, #87, #88)*
   (done: `services/patch_review.py` deterministic offline reviewer ranks supplied candidates (or 3 CWE-specific direction templates) with transparent control/anti-pattern signals and tradeoffs, generates Python/JS/Go/generic regression-test skeletons, and judges false positives conservatively from operator evidence — missing data stays `needs_review`, only confirmed/likely-true-positive verdicts ledger; `POST /api/source/patch-review` (400 empty/bad, 404 unknown engagement) scope-enforced ledger, sandbox canned; unit + API `test_patch_review*`. No model, network or execution.)
75. **AI NL query + similar-bug search** [wow] — read-only natural-language graph questions; embedding search for twin findings. *(merges old #89, #94)*
  (done: `services/nl_query.py` deterministic intent/entity grammar answers counts, host/service/port, scope, credential/pivot, share, vuln and crown-jewel questions over the engagement graph without echoing passwords, and a pluggable `Embedder` with a stable BLAKE2b hashed bag-of-words stub ranks twin findings by shared terms + CWE/host/service/severity; `POST /api/engagement/{id}/query|similar` (400/404) sandbox canned; unit + API `test_nl_query*`. No model, network, execution or writes.)
76. **Prompt guard + AI cost badge + eval harness** [debt] — strip secrets before LLM send; tokens/sec + fallback reason; accuracy on fixtures. *(merges old #90, #91, #93)*
  (done: `services/prompt_guard.py` redacts provider keys/tokens/private-key blocks/credential URLs/key=value secrets from a prompt with per-kind counts only — values never echoed; `cost_badge` reuses `ai_budget.estimate_tokens` with a pluggable flat stub rate card, tokens/sec from optional elapsed time and a fallback reason; `evaluate` scores operator fixtures (supplied predictions or a deterministic keyword stub) into accuracy + per-label precision/recall/F1 without echoing inputs; `POST /api/source/prompt-guard` ledgers a scope-enforced secret-hygiene finding on the labeled host, sandbox canned; unit + API `test_prompt_guard*`. No model, price feed, network or fixture execution.)
77. **Purple-team pack: D3FEND map + tabletop + deception + replay** [wow] — countermeasure per technique; scenario generator; honeypot/canary suggest; attack → detection check. *(merges old #96, #97, #98, #99)*
   (done: `services/purple_team.py` resolves techniques/actions/findings into a deduped ATT&CK set and attaches curated D3FEND countermeasures (generic fallback), honeypot/canary/decoy ideas, a difficulty-based detect/contain/eradicate/recover tabletop and an offline replay check that compares expected log sources/event IDs from `services.attck` with operator-supplied telemetry (covered/gap/not_checked); `POST /api/source/purple-team` (400/404) ledgers detection gaps only on the labeled host (scope-enforced), sandbox canned; unit + API `test_purple_team*`. No model, network, execution or dataset bundle.)
78. **SIEM/SOAR handoff pack** [risk] — CEF/LEEF syslog export; STIX bundle; MISP push; TheHive case; finding → ticket/webhook dispatch (all opt-in). *(merges old #100, #101, #102, #103, #104, #105)*
  (done: `services/siem_handoff.py` renders escaped CEF/LEEF lines and a deterministic STIX 2.1 bundle (h4k identity + vulnerability objects, UUIDv5 ids, `x_h4k` fields) from supplied findings, with a pluggable `DispatchTarget` interface whose MISP/TheHive/ticket/webhook/syslog implementations are receipt-only stubs that never open a socket; `POST /api/source/siem-handoff` (400/404) ledgers the export on the labeled host only when in scope, sandbox canned; unit + API `test_siem_handoff*`. Offline exports only — no push, transport, model, dataset bundle or live target.)
79. **GRC tracking: SLA + risk accept + compliance crosswalk** [risk] — ageing + burndown; accept-with-expiry + signer; CIS/NIST/PCI map. *(merges old #106, #107, #108)*
  (done: `services/grc.py` deterministic per-severity SLA due dates + age/state/ageing buckets + weekly burndown from supplied dates (no wall clock), risk acceptances with reason/signer/explicit expiry evaluated as active/expired/revoked/pending (expired rows are inert), and a curated CWE → CIS Controls v8 / NIST SP 800-53 Rev. 5 / PCI DSS v4.0 crosswalk with an honest unmapped result; `POST /api/source/grc` (400/404) ledgers only overdue findings and expired acceptances on the labeled host (scope-enforced), sandbox canned; unit + API `test_grc*`. No model, network, tool, dataset bundle or persistence.)
80. **Exec dashboard + portfolio + role views** [wow] — risk trend + exposure score; multi-engagement rollup; operator/viewer/auditor. *(merges old #109, #110, #111)*
  (done: `services/exec_dashboard.py` deterministic capped exposure score + weekly risk trend from supplied dates + multi-engagement portfolio rollup; role views render the same result for `operator` (per-engagement detail), `viewer` (aggregates only, no hosts/finding detail) and `auditor` (detail + finding dates), never reading credential values; `POST /api/source/exec-dashboard` (400/404) ledgers only high-exposure engagements on the labeled host (scope-enforced), sandbox canned; unit + API `test_exec_dashboard*`. No model, network, store read or wall clock.)
81. **Audit log + backup/restore + retention/GC** [debt] — immutable op log + export; encrypted bundles; prune pcaps/corpora per engagement; fuzz-artifact quotas. *(merges old #112, #113, #131, #132)*
  (done: `services/audit_ops.py` normalises operator-supplied events into a SHA-256 hash chain with tamper/reorder verification and JSON/Markdown export; builds an integrity-checked backup manifest with per-record digests, verifies restore for missing/mismatched/tampered records, and exposes bundle encryption through a pluggable codec interface (only the identity codec ships — no keys, no crypto claims); applies age expiry, per-kind byte quotas, a per-engagement byte cap and a global artifact cap to produce an explicit keep/prune plan with freed bytes, never deleting files; `POST /api/source/audit-ops` (400 validation) ledgers chain/restore integrity failures and prunable artifacts on the labeled host only when in scope, sandbox canned; unit + API `test_audit_ops*`. No wall clock, store read, filesystem write, model, dataset or network.)
82. **Evidence locker + custody + offline field kit** [risk] — pcap/loot with hash chain; hash + signer export; air-gap import bundle. *(merges old #114, #115, #116)*
   (done: `services/evidence_locker.py` hashes supplied pcap/loot payloads and folds evidence plus custody events into append-only SHA-256 chains with tamper/reorder detection and missing-reference reporting; renders a signed manifest (shipped hash-attestation signer only, no keys) and a portable air-gap bundle with optional payloads that is re-verified offline on import (chains, per-item digests, bundle digest, attestation); compares an operator kit against the offline collection checklist; `POST /api/source/evidence-locker` (400/404) ledgers integrity failures, unknown custody refs and kit gaps on the labeled host only when in scope, sandbox canned; unit + API `test_evidence_locker*`. No wall clock, filesystem write, network, model or key material.)
83. **Keyboard-first + screen-reader pass** [debt] — shortcuts + focus traps; ARIA live regions. *(merges old #121, #122)*
  (done: workspace nav is an ARIA tablist (`role=tab`/`tabpanel`, `aria-selected`, `aria-hidden`) with roving arrow/Home/End focus; the command palette and activity drawer are `role=dialog` overlays that trap `Tab`, restore focus to the opener and close with `Esc`; hidden `aria-live` polite/assertive regions announce the activity log, toasts and a `?` shortcut list, plus a palette Help entry; `tests/test_a11y_ui.py` static contract + `tests/e2e/test_a11y_ui.py` browser pass. No backend, network or model changes.)
84. **Finding workflow: bulk ops + tags + comments + assign + kanban** [debt] — tag/suppress N findings; saved filters; per-finding threads; owner + due dates; todo/doing/done. *(merges old #123, #124, #125, #126, #127)*
  (done: `services/finding_workflow.py` ordered bulk ops (tag/untag/suppress/unsuppress/assign/status/due/comment) over N finding ids with per-finding changed fields + unknown-id errors, saved-filter criteria (tags/status/severity/owner/host/text/suppressed/overdue), per-finding comment threads, and a severity/due-date-sorted todo/doing/done board; `POST /api/source/finding-workflow` (400/404) ledgers overdue active findings on the labeled host (scope-enforced), sandbox canned; unit + API `test_finding_workflow*`. No persistence, wall clock, model, network or execution.)
85. **API keys + per-route rate limit + OIDC login** [debt] — scoped tokens; token-bucket throttle; lab SSO. *(merges old #133, #134, #135)*
86. **Sandbox profiles + resource caps + fair-share + remote workers** [debt] — seccomp/apparmor per job; CPU/mem/timeout caps; priority + preempt queue; nmap/fuzz agents. *(merges old #136, #137, #138, #139)*
  (done: `services/sandbox_scheduler.py` reuses `sandbox_exec` profiles as the per-job ceiling, clamps requested CPU/memory/process/file/runtime limits to the profile + optional policy with capped-field reporting, emits deterministic seccomp/AppArmor hints, allocates worker slots by a largest-remainder priority fair share, simulates a priority queue with arrival times + deterministic preemption of lower-priority jobs, and plans remote workers through a receipt-only `RemoteDispatcher` stub (`sent` stays 0); `POST /api/sandbox/plan` (400/404) ledgers isolation risks (privileged/extra-cap/host-mount/full-profile) on the labeled host only when in scope, sandbox canned; unit + API `test_sandbox_scheduler*`. No tool launch, socket, wall clock or persistence.)
87. **Lab traffic kit: Wireguard testbed + shaper + sinkhole + scrubber** [wow] — mesh VPN spin-up; slow/lossy target sim; malicious-domain sinkhole; strip payloads, keep flows. *(merges old #140, #141, #142, #143)*
  (done: `services/lab_traffic_kit.py` renders deterministic per-peer WireGuard full-mesh configs (private-key placeholder only), `tc netem` slow/lossy command lines, hosts/dnsmasq malicious-domain sinkholes, and payload-stripped flow records (metadata + length + SHA-256, never bytes); `POST /api/lab/traffic-kit` (400 empty/bad, 404 unknown engagement) ledgers lab-escape risks (public endpoints/sinkholes/public-only flows) on the labeled host only when in scope, sandbox canned; unit + API `test_lab_traffic_kit*`. Offline plan only — no interface, tc rule, DNS answer, capture, file, socket, model or wall clock.)
88. **Telemetry ingest: NetFlow + Zeek + Suricata + Sigma** [risk] — flow → assets; Zeek logs → assets; EVE alerts as leads; Sigma-hit → finding import. *(merges old #144, #145, #146, #147)*
    (done: `services/telemetry_ingest.py` normalizes operator-supplied decoded NetFlow flows, Zeek connection logs, Suricata EVE alerts and Sigma hits into an asset map + ledger-ready leads/findings with static severity tables and honest limitations; `POST /api/source/telemetry-ingest` upserts assets on discovered IPs and records leads/findings on the labeled host, both scope-enforced with skipped-host reporting, sandbox canned; unit + API `test_telemetry_ingest*`. No collector, socket, file, clock, tool, model, dataset bundle or live target.)
89. **Binary triage: YARA + ClamAV + Ghidra list + capa + firmware unpack** [risk] — runner over loot/samples; AV metadata; functions/imports; capability tags; binwalk → SBOM + secrets. *(merges old #148, #149, #150, #151, #152)*
    (done: `services/binary_triage.py` normalizes operator-supplied YARA/AV matches, Ghidra functions/imports, capa capabilities and binwalk-style firmware entries plus SBOM/secrets (secret values ignored) into per-sample verdicts + curated capability tags; tool execution is a receipt-only pluggable `TriageRunner` stub that never runs anything; `POST /api/source/binary-triage` (400 empty/bad, 404 unknown engagement) ledgers suspicious-sample findings on the labeled host scope-enforced, sandbox canned; unit + API `test_binary_triage*`. Offline only — no tool, sample read, file, socket, model or dataset bundle.)
90. **IoT/OT pack: creds + modbus + BACnet/MQTT + CoAP + SIP** [risk] — printer/cam default creds; read-only modbus/s7; passive subscribe; scope-checked probes; opt-in SIP enum. *(merges old #157, #158, #159, #160, #161)*
    (done: `services/iot_ot_pack.py` normalizes operator-supplied device metadata and matches credentials against a small curated default table (passwords used only for comparison, never echoed or ledgered), validates read-only Modbus/S7 plans (writes refused), ingests passive BACnet/MQTT metadata, and plans CoAP GET / opt-in SIP OPTIONS probes behind a receipt-only `ProbeRunner` stub that sends nothing; `POST /api/source/iot-ot` (400 empty/bad, 404 unknown engagement) ledgers default logins, exposed OT protocols and anonymous brokers on each finding host scope-enforced, sandbox canned; unit + API `test_iot_ot_pack*`. Offline only — no packet, socket, file, clock, model or dataset bundle.)
91. **AD credential attacks: kerbrute + spray charter + hash timeline + PtH** [risk] — opt-in user enum; lockout-aware spray policy; crack → propagate suggest; lab-only pass-the-hash. *(merges old #162, #166, #167, #170)*
92. **BloodHound CE wrapper + path overlay** [wow] — collector run packaging; shortest-path overlay on the graph. *(merges old #163, #165)*
    (done: `services/bloodhound_overlay.py` packages a collector argv (password is a fixed placeholder, never accepted or stored) plus an operator-supplied `{name,bytes,sha256}` manifest digest, and computes deterministic capped BFS shortest paths over supplied BloodHound-shaped nodes/edges with a marked node/edge overlay; `POST /api/bloodhound/collector-plan|overlay` (400/404) ledger high-value paths on the labeled host scope-enforced, sandbox canned; the existing live `services/bloodhound_ce.py` wrapper is unchanged. Unit + API `test_bloodhound_overlay*`. Offline only — no collector, CE/Neo4j call, export read, socket, file, clock, model or dataset bundle.)
93. **AD domain audit: ADCS + ticket-forge + DCSync + LAPS + GPO** [risk] — ESC1-8 read-only checks; forgery signal detectors; replication-rights audit; rotation + exposure; offline GPO lint. *(merges old #164, #168, #169, #171, #172)*
    (done: `services/ad_domain_pack.py` offline counterpart of the live `services/ad_audit.py`: ADCS ESC1-ESC8 from supplied template/CA flags, ticket-forge signals (RC4, SID history, lifetime, krbtgt age), DCSync-capable non-DC replication rights, LAPS rotation/exposure and a GPO lint (autologon, cpassword, AlwaysInstallElevated, WDigest, LM compat, lockout, UAC, writable scripts); `POST /api/source/ad-domain-audit` (400/404) ledgers findings on the labeled host scope-enforced, sandbox canned; unit + API `test_ad_domain_pack*`. Offline only — no LDAP/SMB/nmap, file, socket, clock, model or dataset bundle; password/cpassword values are never echoed.)
94. **Endpoint telemetry: Sysmon deploy + Velociraptor + osquery + Wazuh** [risk] — lab-only Sysmon config; collector artifacts; fleet inventory import; agent status. *(merges old #173, #174, #175, #176)*
    (done: `services/endpoint_telemetry.py` lints an operator-pasted Sysmon config (XML or structured events) for missing high-value event IDs, broad exclusions and disabled hashing; validates a Velociraptor artifact set against a curated list and returns an offline plan that never runs; normalizes osquery agent rows (stale/outdated/unknown version) and Wazuh agent rows (active/disconnected/pending/never-connected/outdated); cross-checks the two inventories for coverage gaps; `POST /api/source/endpoint-telemetry` (400/404) ledgers findings on the labeled host scope-enforced, sandbox canned; unit + API `test_endpoint_telemetry*`. Offline only — no deploy, collector run, query, agent call, file, socket, clock, model or dataset bundle.)
95. **Web headers + cookies + CORS audit** [risk] — Lighthouse-style security headers; Secure/HttpOnly/SameSite flags; origin-reflection checks, lab-only. *(merges old #180, #181, #182)*
    (done: `services/web_headers_audit.py` audits operator-supplied response headers (CSP/HSTS/XCTO/frame protection/Referrer-Policy/Permissions-Policy, weak values and banner disclosure), `Set-Cookie` lines or structured rows (Secure/HttpOnly/SameSite, `SameSite=None` without `Secure`, `__Secure-`/`__Host-` prefix rules, values never echoed) and CORS observations (wildcard+credentials, supplied-Origin reflection, `null` origin, wildcard methods, missing `Vary: Origin`); `POST /api/source/web-headers-audit` (400/404) ledgers findings on the labeled host scope-enforced, sandbox canned; unit + API `test_web_headers_audit*`. Offline only — no request, socket, file, clock, model or dataset bundle.)
96. **Web inject pack: SSTI + XXE + deser index + SSRF→RCE + allowlist tester** [risk] — Jinja/Twig probes; oob-safe XXE; gadget index (hints, no payloads); metadata + internal SSRF tester. *(merges old #184, #185, #186, #187, #183)*
    (done: `services/web_inject_pack.py` audits operator-supplied observations offline: SSTI rendered-marker/callback/timing/engine-error signals, XXE in-band file marker + OOB callback + parser error + accepted DOCTYPE, a curated deserialization sink index over a stated stack (hints only, no payloads) plus native-format acceptance and magic-prefix leads, SSRF metadata/internal/redirect/scheme evidence, and a static allowlist tester that canonicalises hosts and flags userinfo, subdomain/prefix, percent-encoding, unicode-dot, backslash and numeric-IP confusions a naive substring check accepts; `POST /api/source/web-inject-audit` (400 empty/bad section, 404 unknown engagement) ledgers findings on the labeled host scope-enforced, sandbox canned; unit + API `test_web_inject_pack*`. Offline only — no request, socket, process, file, clock, model or dataset bundle; body content is never captured or echoed.)
97. **Web logic: IDOR/race/price templates + takeover + hijack + JS harvester** [risk] — broken-object/race/price checklists; CNAME → unclaimed; broken-link targets; secrets + sourcemaps. *(merges old #188, #193, #194, #195)*
    (done: `services/web_logic_pack.py` audits operator-supplied observations offline: cross-tenant/anonymous/predictable-id IDOR, concurrent duplicate success + missing idempotency + check-then-act window, negative/zero and client-supplied totals + coupon stacking + currency mismatch, dangling/claimable/parked CNAMEs against a curated SaaS suffix table, expired/parked/SRI-less third-party includes + dead links, and public sourcemaps + shipped secret *kinds* + internal endpoint counts + debug flags (values/paths never echoed); a static IDOR/race/price test-template checklist ships with each result; `POST /api/source/web-logic-audit` (400 empty/bad section, 404 unknown engagement) ledgers findings on the labeled host scope-enforced, sandbox canned; unit + API `test_web_logic_pack*`. Offline only — no request, socket, process, file, clock, model or dataset bundle.)
98. **Cache deception + host-header poisoning** [risk] — path-confusion cache checks; host-header injection, lab-only. *(merges old #191, #192)*
    (done: `services/cache_host_pack.py` audits operator-supplied observations offline: static-suffixed variants of authenticated/sensitive paths served from cache, dynamic content under a static extension, missing `no-store`/`Vary` and `public` sensitive responses; plus host-header reflection, unknown-host acceptance, cache poisoning (reflected host in a cacheable response) and client-supplied `X-Forwarded-Host` trust. `POST /api/source/cache-host-audit` (400 empty/bad section, 404 unknown engagement) ledgers findings on the labeled host scope-enforced, sandbox canned; unit + API `test_cache_host_pack*`. Offline only — no request, socket, process, file, clock, model or dataset bundle; body content is never captured or echoed.)
99. **Fuzz workbench: dictionary + encoder + regex tester** [debt] — custom fuzz payload sets; b64/url/hex/jwt client-side encoder; live-highlight rule tester. *(merges old #196, #197, #198)*
    (done: `services/fuzz_workbench.py` merges supplied entries/newline text with 7 curated preset sets into a sorted, deduped, entry/byte-capped dictionary with explicit duplicate/rejected/truncation counters; encodes a payload with base64/base64url/URL/hex/HTML/unicode/JSON transforms independently or chained, and builds unsigned or HS256/384/512 JWT segments (the signing key is used once and never returned); a regex tester compiles named flags and returns matches, groups and highlight spans over sample text and/or dictionary entries; `GET /api/fuzz-workbench` + `POST /api/fuzz-workbench/dictionary|encode|jwt|regex` (400 bad input, 422 schema) are fully offline with no ledger; unit + API `test_fuzz_workbench*`. No request, socket, process, file, clock, model or dataset.)
100. **Nightly autopilot + demo seeder** [wow] — cron + webhook recon digest; one-click 5-minute talk seed. *(merges old #199, #200)*
    (done: cron half already shipped in `services/nightly.py` + `routers/automation.py`; the demo-seeder half is `services/demo_seed.py` + `POST /api/automation/demo-seed` (sandbox-only) returning the canned engagement, a counts-only summary and a deterministic 8-step / 5-minute run sheet whose controls are validated against the console; Operations → Nightly "Seed 5-min demo" button + palette entry; unit + API `test_demo_seed*`. Offline only — no request, socket, subprocess, clock or model.)

---

## Next up — post-backlog increments

Basics first: core correctness and input validation come before reliability,
test coverage, packaging/docs hygiene, memory/security basics, and only then
nice-to-have features, new endpoints, UI cards, exports and polish. Each item
below is self-contained, offline-testable and small enough for one focused PR.
Aggressive actions stay opt-in and sandboxed (D5/D24). None is claimed by an
open PR.

### Basics first (added 2026-12-17)

- [x] **Validate and normalise `/api/engagement/parse-scope`** [debt] —
      `services/engagement.py::parse_scope` only splits on commas/whitespace and
      returns raw tokens, so `routers/engagement.py::parse_scope_endpoint`
      accepts garbage like `nope` and returns `192.168.5.7` unnormalised even
      though `docs/security/scope.md` and `docs/dev/api.md` promise a validated
      CIDR list (and the UI `h4k/web/app.js` scope creator relies on that
      pre-check). Parse with `ipaddress.ip_network(..., strict=False)`, reject
      invalid entries with a 400, normalise bare IPs to `/32`/`/128`, dedupe,
      and extend `tests/test_engagement.py` with invalid/mixed-input cases.
      Offline — no store write, network or clock.
      (done: `parse_scope` parses each token with
      `ipaddress.ip_network(..., strict=False)` and the route returns HTTP 400
      naming the bad token. Bare IPv4/IPv6 become `/32`/`/128`, host bits are
      masked, and duplicates collapse in first-seen order. Empty or
      whitespace-only text returns `[]`. Covered by `tests/test_engagement.py`.
      Offline — no store write, network or clock.)
- [ ] **Reject malformed numeric and target fields on existing routes** [debt] —
      bare `int()`/`float()` casts in `routers/net.py` (`net_sniff`,
      `net_mitm`, `net_wifi_capture`, `tls_proxy`, `net_sniff_deep`),
      `routers/ad.py` (`ad_users` limit, `ad_spray` delay, `ad_audit`
      max_samples), `routers/lab.py` (`traffic_run` count/duration_s/rate_per_s/
      ports) and `routers/automation.py` (`validate_cron` count) escape their
      `ValueError` handlers and hit the global 500 handler, with no bounds on
      negative/oversized timeouts or ports; `net_mitm` also passes its `target`
      string unvalidated into `services/sniffer.py::mitm_arp_poison`, which
      concatenates it into the bettercap `-eval` script. Add bounded field
      parsing that returns 400 before calling any tool and validate the MITM
      target as an IP/CIDR; cover each branch with offline TestClient tests and
      stubbed tools.
- [ ] **Fail closed in nightly scheduler engagement checks** [debt] —
      `routers/automation.py::_engagement_exists` catches any store exception
      and returns `True`, so `POST /api/automation/schedules` can create an
      unattended scope-bound schedule when the engagement store is unavailable;
      `services/nightly.py::ScheduleStore.update` also accepts a new
      `engagement_id` without the existence check the create route performs, so
      PATCH can rebind a schedule to a missing engagement. Return a 503 on lookup
      failure and validate an updated `engagement_id` before writing; test both
      paths offline with a stubbed/raising store.
- [ ] **Tighten permissive net-router tests and cover existing error branches** [debt] — `tests/test_net.py::test_sniff_pcap_missing_file_returns_error`
      accepts any of 200/400/404/500 and
      `test_sniff_deep_requires_interface_gracefully` accepts any JSON or
      4xx/5xx, while `tests/test_coverage_wave.py::test_net_tls_endpoints` only
      exercises an empty-body success. Replace those with exact status/body
      assertions (structured 4xx for missing file/interface, never 500) and add
      offline stubbed cases for existing `/api/net/sniff/pcap`, `/api/net/mitm`
      and `/api/net/tls/proxy` failure paths.
- [ ] **Single-source dev requirements and fix stale API paths in docs** [debt] —
      `requirements-dev.txt` duplicates only four of the seven runtime deps in
      `requirements.txt` (omitting `python-multipart`, `pyyaml`, `reportlab`),
      yet `README.md` Development tells developers to run
      `pip install -r requirements-dev.txt`; `docs/dev/api.md` and
      `docs/user/workflows.md` advertise `/api/rules/save` · `/api/rules` ·
      `/api/rules/run` and `/api/fuzz/minimize` even though `routers/source.py`
      mounts them under `/api/source/...` (`/api/source/rules/*`,
      `/api/source/fuzz/minimize`). Make `requirements-dev.txt` include
      `-r requirements.txt` (drop the stale duplicate block), correct the doc
      paths, and add an offline check/test that documented API paths resolve.
      Packaging/docs only — no dependency bumps or workflow changes.

- [x] **Dedicated ffuf/wpscan endpoints** [risk] — promote the opt-in
      deepattack steps to explicit `POST /api/ffuf` + `POST /api/wpscan`
      endpoints with curated wordlists, a scope check and engagement-ledger
      output. Reuse `toolkit.py` argv builders; no new dependency.
      (done: `toolkit.py` now exposes shared `ffuf_argv` / `wpscan_argv`
      builders (curated `h4k/data/ffuf-words.txt` + default `vp,vt,u` WPScan
      enumeration) reused by both the deepattack plan and the new endpoints;
      `services/web_enum.py` validates/normalises the target, parses ffuf
      text/JSON and WPScan JSON findings into deterministic rows, maps
      notable paths/vulnerabilities to scope-checked ledger findings and
      returns canned sandbox results. With `engagement_id` an out-of-scope
      target is refused with 403 *before* the tool runs, unknown engagement
      is 404 and bad targets are 400. Recon Web assessment gains ffuf/WPScan
      buttons + palette entries; unit + API `test_web_enum*`.)
- [x] **AFL++ persistent harness** [wow] — add `services/afl_runner.py` that
      renders a persistent harness, parses `afl-fuzz` stats (`execs/sec`,
      paths, crashes) and registers crashes through the existing
      `CrashRegistry`; sandbox returns canned stats.
      (done: `services/afl_runner.py` — persistent `__AFL_LOOP` harness +
      compile/run argv + sanitizer env, typed `fuzzer_stats` parse
      (percentages, extra keys, bounded errors, over-cap rejection) and
      crash-trace dedup via `CrashRegistry`; `POST /api/fuzz/afl` (400/422,
      sandbox canned); Fuzz-lab AFL++ row + palette; unit + API
      `test_afl_runner*`. Offline only — no compiler, fuzzer, process, file
      read, clock or network.)
- [x] **SMB share ledger Markdown digest** [debt] — render the engagement's
      stored share inventory as a bounded Markdown handoff (host, share,
      access flags and scope-safe rows, no credential material) for reports;
      pure read-only, no store write, network, clock or model.
      (done: `services/smb_shares.py` `build_shares_digest` + `render_digest`
      render stored ledger rows deterministically (host/share sorted) with a
      normalized access summary (`read`/`write`/`no_access`/`unknown`),
      whitelisted columns only (host, share, type, stored access, flags,
      comment, first-seen — stray credential fields dropped), Markdown cell
      escaping, 40-row cap with omitted note and bounded malformed-row
      reporting; `GET /api/engagement/{id}/shares/digest` (404 unknown) returns
      `markdown` + `h4k-shares-<id>.md` + counts/`access`/`read_only` and never
      writes the store, calls live tools or reads the clock; Recon SMB card
      gains a "Ledger digest (.md)" button + palette (`sharesdigest`); unit +
      API + e2e `test_smb*`. Offline only — no store write, network, clock,
      model or credential material.)
- [x] **SMB share ledger delta** [debt] — compare two stored share-ledger
      snapshots offline into added, removed and access-changed shares (host,
      share, normalized read/write flags), with bounded rows and no store
      write, network, clock, model or credential material.
      (done: `services/smb_shares.py` `diff_shares(before, after)` accepts
      row lists, `GET .../shares` (`shares`) or digest (`rows`) envelopes, raw
      JSON text, content envelopes or `None`; keys shares by case-insensitive
      `(host, share)`, reports added/removed rows (whitelisted host, share,
      type, comment, access, normalized flags) and access-changed rows
      (`before_flags`/`after_flags` + raw access), counts, duplicates, bounded
      malformed-row errors and 200-row output cap with `returned`/`truncated`;
      input capped at 2 MiB / 5000 rows; `POST /api/smb/shares/delta` (400 bad
      JSON/shape, 422 schema) returns `read_only: true`, never echoes
      credential fields and touches no store, clock, network, model or live
      tool; unit + API `test_smb_shares.py`. Offline only — no store write,
      network, clock, model or credential material.)
- [x] **Attack-surface Markdown digest** [debt] — render the existing per-host
      0-100 attack-surface score (bands, named factors, verified access and
      crown-jewel exposure) as a bounded pastable Markdown handoff; pure
      read-only, no store write, network, clock or model.
      (done: `services/attack_surface.py` `build_attack_surface_digest` +
      `render_attack_surface_digest` whitelist scoring fields (host, hostname,
      OS, score, band, verified access, crown-jewel flag, named factors with
      points/details), sort by score then host, escape Markdown cells, cap at
      40 rows with an omitted note and report malformed rows; `GET
      /api/engagement/{id}/attack-surface/digest` (404 unknown) returns
      `markdown` + `h4k-attack-surface-<id>.md` + counts/bands/top/`read_only`
      without writing the store, calling live tools or reading the clock;
      unit + API `test_attack_surface*`.)
- [x] **SMB share ledger delta Markdown digest** [debt] — render the existing
      offline share-ledger delta (added, removed and access-changed shares) as
      a bounded pastable Markdown retest handoff; pure offline, no store write,
      clock, network, model or credential material.
      (done: `services/smb_shares.py` `render_delta_digest(report)` renders the
      `diff_shares` report deterministically — per-side share counts and
      delta, added/removed/access-changed tables with whitelisted fields and
      Markdown cell escaping capped at 40 rows/section with omitted notes,
      duplicate counts/keys and bounded skipped-row errors; it never echoes
      credential fields and touches no store, clock, network or model;
      `POST /api/smb/shares/delta/digest` takes the same `{before, after}`
      bodies (400 bad JSON/shape, 422 schema), returns `markdown` +
      `h4k-shares-delta.md` + change counts/`read_only`; unit + API
      `test_smb_shares.py`. Offline only — no store write, network, clock,
      model or credential material.)
- [x] **NTLM relay lab plan** [risk] — complete the `ad_tools.relay_chain`
      stub as an offline, receipt-only plan (`mitm6` + `ntlmrelayx` +
      `secretsdump`) with explicit targets and cancellation, and no live
      execution unless the operator starts it; sandbox canned.
      (done: `services/ntlm_relay_plan.py` validates interface/domain/DC
      IP/explicit sorted deduped targets (scheme + host + port, IPv4/IPv6),
      renders the three step argv lists, a non-written ntlmrelayx targets file
      and per-step cancellation commands/cleanup, and exposes a receipt-only
      `RelayRunner` seam (`executed`/`sent` always false/0); credential
      material is never accepted or echoed. Public target/DC IPs are flagged
      as HIGH lab-escape issues and ledgered on the labeled host scope-enforced
      when `engagement_id` is set. `ad_tools.relay_chain` now delegates to the
      plan instead of launching mitm6/BloodHound; `POST
      /api/source/ntlm-relay-plan` (400 validation, 404 unknown engagement)
      returns canned data in sandbox; unit + API `test_ntlm_relay_plan*`.
      Offline only — no process, socket, file, clock, model or dataset.)
- [x] **DNS mail-record hygiene** [risk] — offline audit of operator-supplied
      SPF/DKIM/DMARC/CAA records: missing or `+all` SPF, soft-fail or absent
      DMARC policy, DKIM key/selector gaps and no CAA; pure parsing with no
      resolver call, findings scope-checked when an engagement is supplied.
      (done: `services/dns_mail_hygiene.py` grades one SPF record's `all`
      mechanism (`+all` CRITICAL, `?all`/no-all MEDIUM, `~all` LOW), duplicate
      records, an ignored `redirect=`, deprecated `ptr` and the ten-lookup
      limit; DMARC `p=` strength (none/quarantine/reject), duplicate rows,
      version-not-first, weaker `sp`, partial/invalid `pct` and missing `rua`;
      DKIM missing selectors, revoked `p=`, undecodable and sub-1024-bit RSA
      keys, missing `v=DKIM1` and `t=y`; and CAA absence or an `issue`-less
      set. Record values are never echoed. `POST /api/source/dns-mail-hygiene`
      (400 empty/bad, 404 unknown engagement) ledgers findings on the labeled
      host scope-enforced, sandbox canned; unit + API `test_dns_mail_hygiene*`.
      Offline only — no resolver, socket, file, clock, model or dataset.)
- [x] **Nmap XML import** [risk] — offline parser that folds a pasted or
      uploaded `nmap -oX` file into the engagement asset graph with the same
      scope enforcement, idempotent host/service upserts and a skipped-host
      report.
      (done: `services/nmap_import.py` stdlib XML parse (IPv4/IPv6, MAC/vendor,
      hostnames, `osmatch`/`osclass`, open/closed/unknown ports and
      product/version/extrainfo) with entity-declaration refusal and
      size/host caps; `POST /api/engagement/{id}/nmap/import` (pasted
      `{xml}`) and `.../nmap/import/upload` (multipart file) skip down and
      out-of-scope hosts, report both, and re-import adds nothing new; unit +
      API `test_nmap_import*`. Offline only — no nmap process, socket, file
      read, clock or model.)
- [x] **Corpus snapshot diff** [debt] — compare two corpus manifests
      (added/removed/grown entries, byte deltas, duplicate counts) so a
      campaign can show seed growth without reading seed bytes.
      (done: `services/corpus_diff.py` pure diff of a `GET /api/corpus`
      envelope or bare entry list — unique-SHA added/removed/resized rows,
      before/after count+byte totals and deltas, per-side duplicate counts and
      bounded row errors; `POST /api/corpus/diff` (400 no manifest/bad shape,
      422 schema) defaults `after` to the live corpus and never reads a seed
      blob; Fuzz-lab "Diff baseline" row + palette; unit + API
      `test_corpus_diff*`. Offline only — no request, socket, file read, clock
      or model.)
- [ ] **Report template + branding pack** [wow] — operator-supplied title,
      client name, logo (validated image type/size) and accent colour for the
      Markdown/PDF exports; secrets never enter the template and defaults stay
      unchanged.
- [ ] **sshuttle pivot + proxied rescan** [risk] — finish Backlog #45: an
      explicit `sshuttle` tunnel alongside the existing SSH/chisel paths, plus
      a scope-checked nmap rescan through the SOCKS-aware scan; sandbox canned
      and off by default.
- [x] **Asset inventory CSV export** [wow] — one read-only spreadsheet
      handoff of the engagement asset graph (host, addresses, open
      services/ports, service class, verified-access flag, share count), with
      the same formula-safe cells as the findings export and no passwords,
      clock or network.
      (done: `services/asset_inventory.py` renders one row per host — OS,
      vendor, technology, sorted open services/ports with versions, coarse
      service classes reused from `services.attack_surface`, verified-access
      flag (never a user name or password) and SMB share count — verified hosts
      first, then busiest, then alphabetical; `GET
      /api/engagement/{id}/assets/export` (404 unknown) returns the CSV content
      + `h4k-assets-<id>.csv` filename; Score-tab "Asset inventory" card +
      palette; unit + API `test_asset_inventory*`. Offline only — no store
      write, live call, clock or model.)
- [x] **Findings CSV delta** [debt] — compare two effective-findings CSV
      exports and report new/fixed/changed rows, so a retest handoff shows
      movement without opening both sheets. Pure diff, no store, clock or
      network.
      (done: `services/findings_delta.py` diffs raw CSV text or the
      `GET .../vulns/export` envelope keyed by `(host, finding)`: rows only in
      `after` are new, rows only in `before` are fixed (the retest convention —
      the exports are the only evidence) and rows in both with any non-key
      column difference are changed with per-column before/after values, plus a
      severity-movement summary, count deltas, per-side duplicates and bounded
      row errors; byte (2 MiB) and row (5000) caps reject over-cap input.
      `POST /api/findings/csv-delta` is fully offline with no store, clock,
      network or model; Recon → Suppress gains two file pickers + a "Diff
      exports" button and a palette entry; unit + API `test_findings_delta*`.)
- [x] **Corpus growth digest** [debt] — render the existing corpus manifest
      diff as a short Markdown digest (per-side entries/bytes, added/removed/
      resized rows, duplicate counts) so a campaign can paste seed growth into
      a report without reading seed bytes.
      (done: `services/corpus_diff.py` `render_digest` renders a bounded
      Markdown report (40 rows/section) from the computed diff — totals and
      deltas, added/removed/resized tables, duplicate counts, skipped rows —
      with pipes/backticks escaped and byte-identical output for identical
      input; `POST /api/corpus/diff/digest` takes the same `before`/`after`
      bodies (400 missing/bad shape, 422 schema), returns
      `markdown` + `h4k-corpus-digest.md` + `changed`/`count_delta`/
      `bytes_delta`, and still never reads a seed blob; Fuzz-lab "Digest (.md)"
      button + palette; unit + API `test_corpus_diff*`. Offline only — no
      store read, request, socket, file, clock or model.)
- [x] **Corpus retention plan** [debt] — turn a corpus manifest plus
      `max_entries`/`max_bytes` caps into a deterministic, read-only keep/drop
      plan (newest-first or oldest-first, with the byte overflow named), so a
      campaign can prune without guessing and nothing is ever deleted here.
      (done: `services/corpus_retention.py` plans keep/drop from a
      `GET /api/corpus` envelope or bare entry list — unique-SHA rows,
      deterministic chronological order with a SHA tie-break, `oldest` keeps
      newest / `newest` keeps oldest, entry cap then byte cap with per-row
      `overflow_bytes` + `over_cap` totals, `freed_bytes`, duplicate/error
      reporting and `read_only: true`; `POST /api/corpus/retention`
      (400 missing caps/bad order/bad shape, 422 schema) defaults the manifest
      to the live corpus and never reads a seed blob or deletes anything;
      Fuzz-lab corpus "Retention plan" inputs + button + palette; unit + API +
      e2e `test_corpus_retention*`/`test_corpus_retention_plan`. Offline only —
      no store write, file read, socket, clock or model.)
- [ ] **Impacket one-click wrappers** [risk] — finish Backlog #43: explicit
      secretsdump / GetNPUsers endpoints that reuse the toolkit argv builders,
      require operator-supplied credentials, ledger scope-checked output and
      return sandbox canned results.
- [x] **HAR import → fuzz seeds** [wow] — parse an operator-supplied browser
      HAR export offline into deterministic, deduped HTTP request seeds
      (method, URL, selected headers, body template) for the fuzzer; no
      request is replayed and credential/cookie values are redacted.
      (done: `services/har_import.py` parses HAR 1.2 JSON offline into sorted,
      SHA-256 deduped seeds with method, redacted URL (userinfo/fragment
      stripped, sensitive query values `[REDACTED]`), a safe header allowlist
      (`accept`, `accept-language`, `cache-control`, `content-type`, `origin`,
      `pragma`, `user-agent`, `x-requested-with`), and a redacted body
      template (JSON/form/raw patterns; 64 KiB cap); duplicate auth/cookie
      values collapse to one seed, skipped/malformed notes are bounded and
      never echo secret values. `POST /api/har/import` (400 empty/bad/schema
      422, `max_seeds` 1-500) is offline with no ledger or replay; Fuzz-lab
      "HAR seeds" row + palette (`harspec`); unit + API `test_har_import*` +
      e2e `test_har_ui`. Offline only — no request, socket, process, file,
      clock, model or dataset bundle.)
- [x] **Retention plan Markdown digest** [debt] — render the corpus retention
      plan as a short Markdown keep/drop report (caps, overage, bytes freed,
      bounded drop rows) so a prune decision can be attached to a report
      without re-reading the JSON envelope.
      (done: `services/corpus_retention.py` `render_digest` renders a bounded
      Markdown report (40 drop rows) from the computed plan — eviction order
      note, caps, before/kept/dropped totals, freed and over-cap bytes,
      read-only reminder, dropped-row table with reason/overflow, duplicate
      counts, skipped rows — with pipes/backticks escaped and byte-identical
      output for identical input; `POST /api/corpus/retention/digest` takes the
      same manifest/caps body (400 missing caps/bad shape, 422 schema), returns
      `markdown` + `h4k-corpus-retention.md` + `changed`/`freed_bytes`/
      `dropped_count`/`kept_count`, and still never reads a seed blob or deletes
      anything; Fuzz-lab "Retention digest (.md)" button + palette; unit + API
      + e2e `test_corpus_retention*`/`test_corpus_retention_digest`. Offline
      only — no store write, request, socket, file, clock or model.)
- [x] **Serialized findings JSON export** [debt] — add a read-only JSON export
      next to the CSV handoff (`GET /api/engagement/{id}/vulns/export?fmt=json`),
      preserving effective suppression/re-score fields, schema versioned and
      password-free so downstream tooling does not scrape CSV.
      (done: `services/findings_json.py` renders a schema-versioned
      (`schema_version: 1`, `kind: h4k.findings`) JSON document from the same
      effective findings view, severity-first order, with suppression
      reason/expiry and re-score audit fields (original severity, score,
      vector, actor, rationale, time). The route keeps CSV as the default,
      takes `fmt=json` and the same `include_suppressed` flag, whitelists
      fields so credential material can never leak, and returns the parsed
      findings plus deterministic `content` and a `.json` filename; Recon →
      Suppress gains an "Export JSON" button + palette entry; unit + API
      `test_findings_json*`. Offline only — no store write, network, clock or
      model.)
- [x] **Findings CSV export** [wow] — one read-only spreadsheet handoff of the
      effective findings (severity, host, CWE, CVSS, suppression/override
      state) so results open cleanly in Excel/Sheets; no passwords, clock or
      network.
      (done: `services/findings_csv.py` renders one row per effective finding
      — severity-first order, CWE, effective CVSS score/vector, live
      suppression reason+expiry, re-score audit fields and stored
      first_seen/module/reference — with CSV-formula injection neutralised and
      embedded newlines flattened; `GET /api/engagement/{id}/vulns/export`
      (`include_suppressed=false` for active-only) returns the CSV content +
      filename, and Recon → Suppress gaining an "Export CSV" button + palette
      entry; unit + API `test_findings_csv*`. Offline only — no store write,
      password, clock or model.)
- [x] **Asset inventory delta** [debt] — compare two asset-inventory CSV
      exports offline into added, removed and changed hosts (open
      services/ports, service class, verified access, share count) keyed by
      host, with bounded rows and no store, clock or network.
      (done: `services/asset_inventory_delta.py` diffs raw CSV text, the
      `GET /api/engagement/{id}/assets/export` envelope or `None` keyed by
      `host`: hosts only in `after` are added, hosts only in `before` are
      removed and hosts in both with any changed column are changed with
      per-column before/after values plus a `verified_access_changes` summary;
      count deltas, per-side duplicate hosts and bounded malformed-row errors
      (2 MiB / 5000-row caps, 20-error cap) keep it auditable;
      `POST /api/assets/csv-delta` (400 bad CSV/missing host column, 422 bad
      shape) is pure offline with no store, clock, network, password or model;
      Score → Asset inventory gains two CSV file pickers + a "Diff exports"
      button + palette (`assetsdelta`); unit + API `test_asset_inventory_delta*`.
      Offline only — no store read/write, live call, clock or model.)
- [x] **Findings delta Markdown digest** [debt] — render the existing
      findings CSV delta as a short Markdown retest handoff (counts, severity
      movement, bounded added/fixed/changed tables) so movement can be pasted
      into a report without opening both sheets; pure offline, no store, clock
      or network.
      (done: `services/findings_delta.py` `render_digest` renders a bounded
      Markdown report (40 rows/section) from the computed delta — per-side
      counts and delta, severity movement, added/fixed/changed tables with
      pipe/backtick escaping, duplicate counts and skipped-row errors — with
      byte-identical output for identical input; `POST
      /api/findings/csv-delta/digest` takes the same `before`/`after` bodies
      (400 missing key column/bad CSV/shape, 422 schema), returns `markdown` +
      `h4k-findings-delta.md` + counts, and never touches the store, clock or
      network; Recon → Suppress "Digest (.md)" button + palette
      (`findingsdeltadigest`); unit + API `test_findings_delta*`. Offline only
      — no store, clock, network or model.)
- [x] **Findings JSON delta** [debt] — compare two schema-versioned findings
      JSON exports offline into added, fixed and changed findings, preserving
      suppression and re-score fields, with bounded rows and no store, clock or
      network.
      (done: `services/findings_json_delta.py` diffs raw JSON text, the saved
      `GET /api/engagement/{id}/vulns/export?fmt=json` document/envelope or a
      `{"content": "..."}` envelope keyed by `(host, finding)`: rows only in
      `after` are added, rows only in `before` are fixed (the retest
      convention) and rows in both are changed with per-field before/after
      native JSON values (suppression and re-score fields preserved), field
      unions tolerated, severity movement called out, duplicate keys and
      malformed rows reported/bounded; wrong schema/kind, malformed JSON,
      bad shapes and over-cap input (2 MiB / 5000 rows) are rejected;
      `POST /api/findings/json-delta` is fully offline with no store, clock,
      network or model; Recon → Suppress gains two JSON file pickers + a
      "Diff JSON" button + palette entry; unit + API
      `test_findings_json_delta*`.)
- [x] **Asset inventory delta Markdown digest** [debt] — render the existing
      asset-inventory CSV delta as a short Markdown handoff (host counts,
      verified-access changes and bounded added/removed/changed tables) with
      the same offline guarantees; no store, clock or network.
      (done: `services/asset_inventory_delta.py` `render_digest` renders a
      bounded Markdown report (40 rows/section) from the computed delta —
      per-side host counts and delta, verified-access movement,
      added/removed/changed tables with pipe/backtick escaping, duplicate
      counts and skipped-row errors — with byte-identical output for identical
      input; `POST /api/assets/csv-delta/digest` takes the same
      `before`/`after` bodies (400 missing host column/bad CSV/shape, 422
      schema), returns `markdown` + `h4k-assets-delta.md` + counts, and never
      touches the store, clock or network; Score → Asset inventory
      "Digest (.md)" button + palette (`assetsdeltadigest`); unit + API
      `test_asset_inventory_delta*`. Offline only — no store, clock, network
      or model.)
- [x] **Findings JSON delta Markdown digest** [debt] — render the
      schema-versioned findings JSON delta as a short Markdown retest handoff
      preserving suppression and re-score movement in bounded tables; pure
      offline, no store, clock or network.
      (done: `services/findings_json_delta.py` `render_digest` renders a
      bounded Markdown report (40 rows/section) from the computed JSON delta —
      per-side finding counts and schema version, severity/suppression/re-score
      movement tables with native JSON values, added/fixed/changed tables with
      pipe/backtick escaping, duplicate counts and skipped-row errors — with
      byte-identical output for identical input; `POST
      /api/findings/json-delta/digest` takes the same `before`/`after` bodies
      (400 bad document/schema/kind/shape, 422 schema), returns `markdown` +
      `h4k-findings-json-delta.md` + counts, and never touches the store,
      clock or network; Recon → Suppress "Digest (.md)" button + palette
      (`findingsjsondeltadigest`); unit + API `test_findings_json_delta*`.
      Offline only — no store, clock, network or model.)
- [x] **Offline engagement snapshot diff** [risk] — compare two exported
      engagement snapshots entirely offline with the same added/cleared/changed
      host/service/vuln/credential/objective sections and attack-path count/
      score deltas as the live compare endpoint; no store read, network, clock
      or password copying.
      (done: `services/engagement_snapshot_diff.py` accepts two
      `GET /api/engagement/{id}/export` snapshots as objects, raw JSON text,
      content envelopes or `None`, validates format/version/section shapes and
      applies 2 MiB / 5000-row caps; it reuses the live
      `diff_engagement_snapshots` engine (now including changed host
      OS/vendor/technology rows) with optional supplied/embedded path summaries
      for count/score deltas, keeps credentials to verified account+service
      pairs (passwords never copied), and adds `changed` plus from/to labels;
      `POST /api/engagement/snapshot-diff` is pure offline with no store, clock,
      network or model; unit + API `test_engagement_snapshot_diff*`.)
- [x] **Finding workflow board Markdown digest** [debt] — render the existing
      finding-workflow todo/doing/done board (severity/due-date order, overdue
      list, saved-filter summary) as a bounded Markdown handoff; pure offline,
      no persistence, wall clock, store or network.
      (done: `services/finding_workflow.py` `render_digest` renders a bounded
      Markdown handoff (40 rows per section) from the computed workflow result
      — as-of date and summary counts, todo/doing/done columns in
      severity/due-date order, overdue active list and saved-filter summary
      with criteria, pipes/backticks escaped — with byte-identical output for
      identical input; `POST /api/source/finding-workflow/digest` takes the
      same findings/operations/filters/as_of body as the board endpoint (400
      empty/bad input, 422 schema), returns `markdown` + `h4k-finding-workflow.md`
      + `as_of`/`findings`/`by_status`/`overdue`/`suppressed`/`unassigned`/
      `filters`/`changed_findings`, ignores any `engagement_id` and never
      persists, ledgers or reads the store; unit + API `test_finding_workflow*`.
      Offline only — no store, clock, network or model.)
- [x] **Finding workflow board UI card** [wow] — wire the existing offline
      finding-workflow board and its Markdown digest into a native Recon card
      (finding rows, bulk operations, saved filter results, overdue badge and
      a digest download); pure UI over the offline endpoints, sandbox canned,
      no persistence or wall clock.
      (done: Recon → Finding workflow gains `finding-workflow-host` and
      `finding-workflow-as-of` inputs, findings/operations/saved-filters JSON
      boxes, "Compute board" and "Digest (.md)" buttons plus a compact
      summary/finding-row readout with overdue count, saved-filter counts,
      bulk changed/error counts and digest download over
      `POST /api/source/finding-workflow` and
      `POST /api/source/finding-workflow/digest`, with palette entries
      `findingworkflow`/`findingworkflowdigest`; static UI contract in
      `test_finding_workflow.py` and Selenium `test_finding_workflow_ui.py`.
      Pure UI over the offline endpoints — no persistence, clock, network or
      credential handling.)
- [x] **Session recon UI card** [wow] — wire the offline session post-exploit
      recon and its Markdown digest into a native Pivot card (section text
      boxes, loot labels, identity/system/signal readout and digest download);
      pure UI over the offline endpoints, sandbox canned, no execution,
      persistence or secret values.
      (done: Pivot → Session recon gains `session-recon-host`/platform
      selectors, six section text boxes (`sysinfo`, `getuid`, `env`,
      network, processes, persistence), a loot-labels JSON field (labels only,
      never secret values), "Analyze session" and "Digest (.md)" buttons plus a
      compact identity/system/signal/finding readout and digest status over
      `POST /api/source/session-recon` and `POST /api/source/session-recon/digest`,
      with palette entries `sessionrecon`/`sessionrecondigest`; static UI
      contract in `test_session_recon.py` and Selenium
      `test_session_recon_ui.py`. Pure UI over the offline endpoints — no
      execution, persistence, clock, network or secret values.)
- [x] **Endpoint telemetry Markdown digest** [debt] — render a saved offline
      endpoint-telemetry audit (Sysmon lint issues, Velociraptor artifact plan,
      osquery/Wazuh agent status and coverage gaps) as a bounded pastable
      Markdown handoff; pure offline, no deploy, collector, query, file,
      socket, clock, model or credential material.
      (done: `services/endpoint_telemetry.py` `build_digest(value, label=)` +
      `render_digest(report)` accept a saved
      `POST /api/source/endpoint-telemetry` result, raw JSON text, a content
      envelope or `None`, whitelist normalized Sysmon lint, Velociraptor
      artifact plan (executed forced false), osquery/Wazuh agent status,
      coverage gaps and finding fields (kind, title, severity, category, CWE,
      ATT&CK technique, bounded targets, detail, remediation — raw Sysmon XML,
      free-form evidence and stray credential fields dropped), recompute
      severity counts/risk, sort findings severity-first deterministically,
      escape Markdown cells, cap lists/tables at 40 rows and reported errors at
      20 with omitted notes, report analysis issues and malformed rows, and
      keep executed/deployed false; `POST
      /api/source/endpoint-telemetry/digest` (400 bad JSON/shape, 422 schema)
      returns `markdown` + `h4k-endpoint-telemetry.md` +
      sysmon/velociraptor/osquery/wazuh/coverage/summary/findings counts/
      `read_only` and touches no deploy, collector, query, file, socket, store,
      clock, network, model or credential material; unit + API
      `test_endpoint_telemetry*`. Offline only — no deploy, collector, query,
      file, socket, clock, model or credential material.)
- [x] **SMB share ledger delta UI card** [wow] — wire the offline
      share-ledger delta and its Markdown digest into the Recon SMB card with
      two snapshot JSON file pickers, a digest download and a palette entry;
      pure UI over the offline endpoints, no store write, clock, network or
      credential material.
      (done: Recon → SMB shares gains `smb-delta-before`/`smb-delta-after`
      JSON file pickers, "Diff snapshots" and "Delta digest (.md)" buttons
      plus a live summary/row readout over `POST /api/smb/shares/delta` and
      `POST /api/smb/shares/delta/digest`, and palette entries
      `sharesdelta` / `sharesdeltadigest`; static UI contract in
      `test_smb_shares.py` and Selenium `test_smb_ui.py`. Pure UI over the
      offline endpoints — no store write, clock, network or credential
      material.)
- [x] **AD domain audit Markdown digest** [debt] — render the existing
      offline AD domain audit (ADCS ESC checks, ticket-forge signals, DCSync
      replication rights, LAPS exposure, GPO lint) as a bounded pastable
      Markdown handoff; pure offline, no LDAP/SMB/nmap, file, socket, clock,
      model or credential material.
      (done: `services/ad_domain_pack.py` `build_digest(value, label=)` +
      `render_digest(report)` accept a saved `POST /api/source/ad-domain-audit`
      result, bare finding list, raw JSON, content envelope or `None`,
      whitelist finding fields (kind, title, severity, category, CWE, ATT&CK
      technique, targets, detail, remediation — raw GPO settings, passwords,
      cpasswords and stray credential fields dropped), sort severity-first
      deterministically, count by severity/category plus section totals/risk
      and bounded issues, escape Markdown cells, cap the table at 40 rows with
      an omitted note and report malformed rows; `POST
      /api/source/ad-domain-audit/digest` (400 bad JSON/shape, 422 schema)
      returns `markdown` + `h4k-ad-domain-audit.md` + counts/risk/sections/
      `read_only` and touches no LDAP/SMB/nmap, file, socket, store, clock,
      network, model or credential material; unit + API `test_ad_domain_pack*`.
      Offline only — no LDAP/SMB/nmap, file, socket, clock, model or credential
      material.)
- [x] **Session recon Markdown digest** [debt] — render the existing offline
      session post-exploit recon (identity, system facts, network addresses,
      process endpoint signals, masked loot labels) as a bounded pastable
      Markdown handoff; pure offline, no session, process, file, socket,
      clock, model or secret values.
      (done: `services/session_recon.py` `build_digest(value, label=)` +
      `render_digest(report)` accept a saved `POST /api/source/session-recon`
      result, raw JSON text, a content envelope or `None`, whitelist identity,
      system facts, network addresses/peers, process endpoint signals,
      environment variable names only and masked loot labels (values/passwords/
      secrets/tokens/hashes and stray credential fields dropped), sort rows
      deterministically, escape Markdown cells, cap tables and address/key
      lists at 40 rows with omitted notes, report analysis issues and malformed
      rows, and keep `executed`/`sent` false; `POST /api/source/session-recon/digest`
      (400 bad JSON/shape, 422 schema) returns `markdown` +
      `h4k-session-recon.md` + counts/summary/identity/system/network/
      processes/env/`read_only` and touches no session, process, file, socket,
      store, clock, network, model or secret value; unit + API
      `test_session_recon*`. Offline only — no session, process, file, socket,
      clock, model or secret values.)
- [x] **TLS certificate inventory Markdown digest** [debt] — render the
      existing multi-host TLS certificate inventory (expiry/self-signed/weak
      cipher leads, scope-safe rows) as a bounded pastable Markdown handoff;
      pure offline, no live handshake, store write, clock or credential
      material.
      (done: `services/cert_inventory.py` `build_inventory_digest(value)` +
      `render_inventory_digest(report)` accept a saved
      `POST /api/tls/inventory` result, bare entry list, raw JSON, content
      envelope or `None`, whitelist certificate/lead fields (host, port,
      status, TLS version/cipher/bits, subject/issuer CN, self-signed,
      not-after, fingerprint, bounded leads; stray credential/token fields
      dropped), sort deterministically, count hosts/ok/failed/leads by level,
      escape Markdown cells, cap at 40 rows with an omitted note and report
      malformed rows; `POST /api/tls/inventory/digest` (400 bad JSON/shape,
      422 schema) returns `markdown` + `h4k-tls-inventory.md` + counts/
      `read_only` and touches no live handshake, store, clock, network or
      credential material; unit + API `test_cert_inventory*`. Offline only —
      no live handshake, store write, clock or credential material.)
- [x] **Offline snapshot diff Markdown digest** [debt] — render the existing
      offline engagement snapshot diff as a bounded Markdown handoff
      (added/cleared/changed host/service/finding/credential/objective tables
      plus path count/score deltas); pure offline, no store, clock, passwords
      or network.
      (done: `services/engagement_snapshot_diff.py` `render_digest` renders a
      bounded Markdown report (40 rows per section) from the computed offline
      diff — from/to labels and change status, summary counts, bounded
      added/removed/changed tables for hosts (OS/vendor/technology changes),
      services, findings, verified credentials (account + service only) and
      objectives, plus attack-path count/score/foothold deltas, with
      pipes/backticks escaped and byte-identical output for identical input;
      `POST /api/engagement/snapshot-diff/digest` takes the same
      before/after/before_paths/after_paths body (400 bad snapshot, 422 schema),
      returns `markdown` + `h4k-snapshot-diff.md` + `changed`/`from`/`to`/
      `summary`/`paths`, and never reads the store, clock, network or a
      password; unit + API `test_engagement_snapshot_diff*`. Offline only — no
      store, clock, network or model.)
- [x] **Endpoint telemetry UI card** [wow] — wire the offline endpoint
      telemetry audit (Sysmon config lint, Velociraptor artifact plan,
      osquery/Wazuh agent status and coverage gaps) and its Markdown digest
      into a native card with paste boxes, status readout and digest download;
      pure UI over the offline endpoints, sandbox canned, no deploy, collector,
      query or credential material.
      (done: Recon → Endpoint telemetry gains `endpoint-telemetry-host` and
      staleness-window inputs, Sysmon config XML/events JSON boxes,
      Velociraptor artifact list, osquery/Wazuh agent JSON boxes, "Audit
      telemetry" and "Digest (.md)" buttons plus a compact risk/finding/section
      readout over `POST /api/source/endpoint-telemetry` and
      `POST /api/source/endpoint-telemetry/digest`, with palette entries
      `endpointtelemetry`/`endpointtelemetrydigest`; static UI contract in
      `test_endpoint_telemetry.py` and Selenium
      `test_endpoint_telemetry_ui.py`. Pure UI over the offline endpoints — no
      deploy, collector, query, execution, persistence, clock, network or
      credential material.)
- [x] **AD domain audit UI card** [wow] — wire the offline AD domain audit
      (ADCS ESC checks, ticket-forge signals, DCSync rights, LAPS exposure and
      GPO lint) and its Markdown digest into a native card with metadata paste
      boxes, finding readout and digest download; pure UI over the offline
      endpoints, sandbox canned, no LDAP/SMB/nmap, password values or storage.
      (done: Recon → AD domain audit gains `ad-domain-audit-host` and
      supplied krbtgt-age inputs, ADCS/tickets/replication/LAPS/GPO JSON boxes,
      "Audit AD domain" and "Digest (.md)" buttons plus a compact risk/finding/
      section readout over `POST /api/source/ad-domain-audit` and
      `POST /api/source/ad-domain-audit/digest`, with palette entries
      `addomainaudit`/`addomainauditdigest`; static UI contract in
      `test_ad_domain_pack.py` and Selenium `test_ad_domain_ui.py`. Pure UI over
      the offline endpoints — no LDAP/SMB/nmap, execution, persistence, clock,
      network, credential material or raw GPO settings rendered.)
- [x] **TLS certificate inventory UI card** [wow] — wire the existing
      multi-host TLS certificate inventory and its Markdown digest into the
      Recon TLS card with a target list, bounded readout and digest download;
      pure UI over the offline endpoints, sandbox canned, no certificate
      material persisted and no extra live handshake beyond the existing
      explicit opt-in call.
      (done: Recon → TLS fingerprint gains a status span, bounded
      summary + at most 12 `tls-inv-entry` rows with omitted count (no
      certificate internals rendered) over `POST /api/tls/inventory`, and a
      `btn-tls-inv-digest` download (`h4k-tls-inventory.md`) that posts the
      last saved-in-memory result to `POST /api/tls/inventory/digest` without
      probing again; guard says "run cert inventory first" when no inventory
      ran; palette entries `tls-inv`/`tlsinvdigest`; static UI contract in
      `test_cert_inventory.py` and Selenium `test_tls_ui.py`. Pure UI over the
      offline digest — no certificate material persisted, no extra handshake,
      store, clock, network or credential material.)
- [x] **Asset inventory Markdown digest** [debt] — render the existing
      read-only per-host asset inventory (addresses, services/ports, service
      class, verified-access flag, share count) as a bounded pastable Markdown
      handoff; pure offline, no store write, network, clock, passwords or
      model.
      (done: `services/asset_inventory.py` `build_inventory_digest(value,
      label=)` + `render_inventory_digest(report)` accept a saved
      `GET /api/engagement/{id}/assets/export` envelope, raw CSV text, a
      per-host row list or `None`, whitelist inventory columns and drop stray
      credential fields, sort verified-first/busiest/host, count hosts/verified/
      open services/shares/duplicates and malformed rows, escape Markdown
      cells and cap tables at 40 rows with an omitted note; `POST
      /api/assets/digest` (400 bad shape/CSV, 422 schema) returns `markdown`
      + `h4k-asset-inventory.md` + counts/`read_only` and never reads the
      store, clock, network or credential material; unit + API
      `test_asset_inventory*`. Offline only — no store write, network, clock,
      passwords or model.)
- [ ] **LLMNR/NBT-NS poison lab plan** [risk] — finish Backlog #29: an offline,
      receipt-only container-only listener/capture plan (`responder` + capture
      filter + explicit cancellation) over supplied interface/domain inputs
      with public-target lab-escape checks, scope-enforced ledger output and no
      live listener by default; sandbox canned.
- [x] **Evidence locker UI card** [wow] — wire the existing offline evidence
      locker / custody chain / manifest / air-gap import checks into a native
      Recon card with payload and custody paste boxes, integrity readout and
      no filesystem writes; pure UI over the offline endpoint, sandbox canned.
      (done: Recon → Evidence locker gains `evidence-locker-host`/`as-of`/kit
      inputs, evidence/custody/air-gap bundle JSON boxes and a "Run evidence
      locker" button plus a compact integrity readout (ledger/custody validity,
      hash mismatches, missing references, attestation, import verification and
      kit gaps) over `POST /api/source/evidence-locker`, with palette entry
      `evidencelocker`; static UI contract in `test_evidence_locker.py` and
      Selenium `test_evidence_locker_ui.py`. Pure UI over the offline
      endpoint — no filesystem writes, execution, persistence, clock, network
      or raw payload/custody/credential values rendered.)
- [x] **Evidence locker Markdown digest** [debt] — render a saved offline
      evidence-locker result (integrity summary, ledger/custody verification,
      attestation, import result and field-kit gaps) as a bounded pastable
      Markdown handoff with evidence ids only; pure offline, no filesystem
      write, payload, custody value or credential material.
      (done: `services/evidence_locker.py` `build_digest(value, label=)` +
      `render_digest(report)` accept a saved
      `POST /api/source/evidence-locker` result, raw JSON text, a content
      envelope or `None`, whitelist integrity summary, ledger/custody
      verification, attestation, air-gap import result and field-kit gaps
      (evidence identifiers and safe integrity metadata only — payloads, paths,
      descriptions, custodians, tags, raw custody events, notes and stray
      credential fields dropped; cryptographic signing forced false),
      deterministically sort/escape rows, cap tables at 40 rows and reported
      errors at 20 with omitted notes, and report malformed rows; `POST
      /api/source/evidence-locker/digest` (400 bad JSON/shape, 422 schema)
      returns `markdown` + `h4k-evidence-locker.md` + summary/ledger/custody/
      attestation/import/field-kit counts/`read_only` and touches no filesystem
      write or read, payload, custody event value, store, clock, network, model
      or credential material; unit + API `test_evidence_locker*`. Offline only —
      no filesystem write, payload, custody value, clock, network or credential
      material.)
- [x] **NTLM relay lab plan UI card** [wow] — wire the existing offline
      receipt-only NTLM relay lab plan (`mitm6` + `ntlmrelayx` + `secretsdump`
      argv, explicit targets and cancellation) into a native Recon card with
      interface/domain/DC/target inputs, argv and lab-escape readout; pure UI
      over the offline endpoint, no execution or credential material.
      (done: Recon → NTLM relay lab plan gains `ntlm-relay-interface`,
      `ntlm-relay-domain`, `ntlm-relay-dc-ip`, `ntlm-relay-host`,
      `ntlm-relay-targets` and `ntlm-relay-timeout` inputs plus a "Build relay
      plan" button and a compact readout over
      `POST /api/source/ntlm-relay-plan` showing interface/domain/DC, target
      and step counts, receipt-only execution state (`not executed · sent 0`),
      cancellation commands, per-step argv rows and lab-escape issue rows;
      palette entry `ntlmrelay`; static UI contract in `test_ntlm_relay_plan.py`
      and Selenium `test_ntlm_relay_ui.py`. Pure UI over the offline endpoint —
      nothing is executed or written, and credential material is never accepted
      or rendered.)
- [x] **Docker socket guard UI card** [wow] — wire the existing offline
      socket-exposure audit and hardening policy
      (`POST /api/docker/guard`) into the Container surfaces card with a
      supplied snapshot paste box, finding/policy readout and score; pure UI
      over the offline endpoint, no daemon call or socket open.
      (done: Exploit → Container surfaces gains `dg-snapshot` for an optional
      exposure snapshot JSON plus the existing `dg-host` / **Audit socket**
      control; snapshots are validated client-side as a JSON object before
      `POST /api/docker/guard`, and the readout shows the 0-100 score,
      guarded/finding/severity counts, reachable-socket count, ledger/sandbox
      state and static finding rows with severity, kind, CWE and hardening
      policy. Raw snapshot values, `DOCKER_HOST` userinfo, evidence and
      recommendations are never rendered, and nothing calls the daemon or
      opens a socket; palette entry `dockerguard`; static UI contract in
      `test_docker_guard.py` and Selenium `test_docker_guard_ui.py`. Pure UI
      over the offline endpoint — no daemon call or socket open.)
- [x] **Cache deception + host-header poisoning UI card** [wow] — wire the
      existing offline cache/host-header audit
      (`POST /api/source/cache-host-audit`) into a native Recon card with
      observation paste boxes and a finding readout; pure UI over the offline
      endpoint, no request, body content or credential material rendered.
      (done: Recon → Cache deception + host-header audit gains
      `cache-host-audit-host`, `cache-host-audit-url`,
      `cache-host-audit-allowed-hosts`, `cache-host-audit-deception` and
      `cache-host-audit-host-header` inputs plus an "Audit cache + host headers"
      button and a compact readout over `POST /api/source/cache-host-audit`
      showing risk score/band, finding and per-section observation counts,
      sandbox/ledger state and static finding rows (severity, kind, title),
      with palette entry `cachehostaudit`; static UI contract in
      `test_cache_host_pack.py` and Selenium `test_cache_host_ui.py`. Pure UI
      over the offline endpoint — nothing is requested or written, and
      operator-supplied targets, headers, body content and evidence are never
      rendered.)
- [x] **Engagement snapshot diff UI card** [wow] — wire the existing offline
      snapshot diff and its Markdown digest
      (`POST /api/engagement/snapshot-diff`) into a native Recon card with two
      snapshot JSON paste boxes, diff/digest actions and a compact
      added/removed/changed readout; pure UI over the offline endpoints, no
      store write, clock, network, model or password copying.
      (done: Recon → Engagement snapshot diff gains `snapshot-diff-before` and
      `snapshot-diff-after` paste boxes plus **Diff snapshots** and
      **Digest (.md)** actions; inputs are validated client-side as JSON
      objects before `POST /api/engagement/snapshot-diff` or
      `POST /api/engagement/snapshot-diff/digest`, and the readout shows the
      changed flag, summary counts (hosts/services/findings/verified
      credentials/objectives), path and score deltas plus bounded added/removed
      host and finding rows. The digest downloads `h4k-snapshot-diff.md`; raw
      snapshot fields, attempts, access rows and credential material are never
      rendered; palette entries `snapshotdiff`/`snapshotdiffdigest`; static UI
      contract in `test_engagement_snapshot_diff.py` and Selenium
      `test_engagement_snapshot_diff_ui.py`. Pure UI over the offline
      endpoints — no store write, clock, network, model or password copying.)
- [x] **Nmap XML import UI card** [wow] — wire the existing offline Nmap `-oX`
      import (`POST /api/engagement/{id}/nmap/import` and `.../upload`) into a
      native Recon card with an XML paste box or file picker, scope-checked
      import readout and skipped-host counts; pure UI over the existing
      endpoints, no nmap process, network, file read, clock or credential
      material.
      (done: Recon → Nmap XML import gains `nmap-import-xml` paste box,
      `nmap-import-file` picker, **Import XML** button and compact status/body
      over `POST /api/engagement/{id}/nmap/import` (pasted XML) or
      `.../nmap/import/upload` (multipart file); the readout shows parsed host,
      added asset/service and skipped out-of-scope/down counts plus bounded
      skipped-host rows, and raw XML, service product/version strings and
      other supplied fields are never rendered. Missing XML and invalid XML
      errors are guarded, palette entry `nmapimport`; static UI contract in
      `test_nmap_import.py` and Selenium `test_nmap_import_ui.py`. Pure UI
      over the existing offline endpoints — no nmap process, network, clock or
      credential material.)
- [x] **OpenAPI import UI card** [risk] — wire the existing offline OpenAPI
      3.x / Swagger 2.0 import (`POST /api/openapi/import`) into a native
      Fuzz-lab card with a spec paste box, method/URL target rows and a
      mutation-point readout; pure UI over the offline endpoint, no fetch,
      socket, file read, clock, model or credential material.
      (done: Exploit → Fuzz lab OpenAPI card renders bounded method/URL
      `oa-target-row` rows with auth/deprecated/unresolved flags, per-row and
      aggregated `oa-mutations` mutation-point readouts, a 12-row cap with an
      omitted note, missing-spec and invalid-spec guards and status text over
      `POST /api/openapi/import`; raw spec, body templates, operation summaries,
      tags and example values are never rendered, no fetch/socket/file/clock/
      ledger. Palette entry `oaspec` dispatches the same button; static UI
      contract in `test_openapi_import.py` and Selenium `test_openapi_ui.py`.)
- [x] **Fuzz workbench UI card** [wow] — wire the existing offline fuzz
      workbench endpoints (dictionary presets, encoders, unsigned/HMAC JWT
      builder and regex tester) into a native Fuzz-lab card with bounded
      result readouts and no secret/key echo; pure UI over the offline
      endpoints, no request, socket, file read, clock, model or credential
      material.
      (done: Exploit → Fuzz lab gains a **Workbench catalog**, **Build
      dictionary**, **Encode**, **Build JWT** and **Test regex** card over
      `GET /api/fuzz-workbench` and the four `POST /api/fuzz-workbench/*`
      endpoints; every readout is capped at 12 rows with an omitted note and
      only whitelisted output fields are rendered, with missing-input and
      invalid-JSON guards surfaced inline. The JWT key field is password-style,
      cleared after a successful build and never echoed/logged, and nothing is
      requested, stored or executed outside the in-memory helpers. Palette
      entries `wbcatalog`/`wbdict`/`wbencode`/`wbjwt`/`wbregex` dispatch the
      same buttons; static UI contract in `test_fuzz_workbench.py` and
      Selenium `test_fuzz_workbench_ui.py`.)
- [x] **Fuzz workbench Markdown digest** [debt] — render the offline fuzz
      workbench results (dictionary stats, encoded values, JWT metadata
      without key material, regex match summary) as a bounded pastable
      Markdown handoff; pure offline, no store, clock, network, model or
      secret echo.
      (done: `services/fuzz_workbench.py` `build_digest(dictionary, encode_result,
      jwt_result, regex_result, label=)` + `render_digest(report)` accept saved
      `/api/fuzz-workbench/*` responses (or raw JSON / content envelopes /
      `None`) and render a deterministic Markdown handoff with four sections:
      dictionary stats only (no entries), encoded values/chain steps, JWT
      metadata (algorithm, signed flag, segment lengths, header/payload key
      names — never token, values or key material) and regex match/entry
      summaries. Tables are escaped and capped at 40 rows with omitted notes,
      malformed rows are counted, and stray fields/secrets are dropped;
      `POST /api/fuzz-workbench/digest` (400 bad JSON/shape, 422 schema)
      returns `fmt`, `markdown`, `h4k-fuzz-workbench.md`, summaries/sections/
      errors and `read_only: true` without any request, socket, file, store,
      clock, network, model or secret echo; unit + API `test_fuzz_workbench*`.
      Offline only — no request, socket, file, store, clock, network, model or
      secret echo.)
- [x] **Fuzz workbench digest UI card** [wow] — wire the offline workbench
      digest endpoint into the existing Fuzz-lab workbench card with a
      bounded digest action/download and palette entry; pure UI over the
      offline endpoint, no request, socket, file, clock, network, model or
      secret echo.
      (done: Exploit → Fuzz lab workbench card gains a `btn-wb-digest`
      **Digest (.md)** action plus `wb-digest-status`/`wb-digest-body` and a
      `wb-digest-done` readout; the last successful in-memory dictionary,
      encode, JWT and regex results are posted to
      `POST /api/fuzz-workbench/digest` and the returned `h4k-fuzz-workbench.md`
      is downloaded. The readout shows only section counts and signed/regex
      metadata — never tokens, entries, keys or raw saved results; an empty
      digest is guarded with "run a workbench action first"; palette entry
      `wbdigest`; static UI contract in `test_fuzz_workbench.py` and Selenium
      `test_fuzz_workbench_ui.py`. Pure UI over the offline endpoint — no
      request, socket, file, clock, network, model or secret echo.)
- [ ] **Docker socket guard Markdown digest** [debt] — render the existing
      offline socket-exposure audit (score, findings, hardening policy) as a
      bounded pastable Markdown handoff; pure offline, no daemon call, socket
      open, store, clock, network, model or credential material.
