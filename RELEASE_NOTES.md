# h4k — Release Notes

## Fix #293 — reject malformed numeric and target fields with 400

Several lab/AD/automation routes cast request-body fields with bare `int()` /
`float()`. A non-numeric value (`"abc"`, `[]`, `{}`, `true`) raised
`ValueError`/`TypeError` inside the handler and reached the global 500
handler; a malformed IPv6 target (`"[::1"`) did the same in the traffic kit.
A new shared helper, `h4k/api/routers/request_fields.py`
(`int_field` / `float_field` / `str_field` / `int_list_field`, plus the
`coerce_*` primitives), answers with a clear HTTP 400 naming the field and
the offending value, and enforces the bounds the route already implied
(port range, the service's own clamps, sanity caps):

- `net.py`: `/sniff` count/timeout, `/mitm` seconds + target/interface
  strings, `/wifi/capture` seconds, `/tls/proxy` listen/backend ports,
  `/sniff/deep` duration.
- `ad.py`: target `timeout` (also closes a `TypeError` 500 for non-numeric
  values), `/users` limit (≤ `MAX_USERS`), `/spray` delay (within the
  service's `[MIN_DELAY, 60]` clamp), `/audit` max_samples.
- `lab.py`: `/traffic/run` count/duration_s/rate_per_s/ports/seed (bounded by
  `MAX_EVENTS`/`MAX_DURATION` and the service's rate clamp) and a malformed
  IPv6 target now 400s instead of 500ing.
- `automation.py`: `/validate` count (the `nightly.upcoming` `[1, 20]` clamp).

Missing/null fields keep their defaults and valid in-range requests are
unchanged; non-finite floats (NaN/±inf) are rejected as malformed. Tests:
`tests/test_malformed_request_fields.py` (offline, HTTP-level per route plus
direct helper coverage).

## Fix #295 — fail closed on nightly engagement lookups

Nightly schedule creation and updates now fail with HTTP 503 when the
engagement store cannot be queried, instead of treating every engagement as
valid. A PATCH that supplies a replacement `engagement_id` checks that the
engagement exists (and rejects an empty ID) before updating the schedule, so a
failed validation leaves the stored schedule unchanged. Offline API tests
cover the raising-store and unknown-engagement cases.

## Tech debt TD-11 — engagement schema migrations

`engagements.db` used to evolve by a growing pile of idempotent `ALTER`s inside
`EngagementStore._init_db`, with no record of what had been applied. Adding a
column meant editing the constructor; a future change that is *not* an idempotent
`ALTER` (a table rebuild, a backfill) had nowhere to live.

- **`schema_version` table** — one row (`version`, `updated_at`) is stamped on
  every migration. A fresh database starts at 0; a database created before the
  table existed also reads as 0 and is upgraded in place on first open.
- **Ordered migration runner** — `MIGRATIONS` is a `(version, name, apply)`
  list; the store applies only entries newer than the recorded version and
  writes the new version after each one. Adding a migration is now an append
  plus a `SCHEMA_VERSION` bump instead of another constructor special case.
- **Existing behavior preserved** — the two historical upgrades (Lab Watch
  columns, `crown_jewels` `kind`/`criticality`) are now migrations 1 and 2 and
  remain safe to replay against a partially-upgraded database. Objective rows
  keep their value-derived criticality and every existing host/credential/vuln
  row survives.
- **A newer database is not rewritten** — opening a file stamped with a higher
  version logs a warning and leaves it alone, so an older build cannot corrupt
  an engagement it does not understand.

Tests: `tests/test_engagement_migrations.py` covers fresh stamping, a legacy
database upgrading in place (rows preserved), skipping already-applied
migrations, reopen idempotence and the newer-schema guard.

## Next up — Fuzz workbench digest UI card

Exploit → **Fuzz lab** now wires the offline fuzz workbench Markdown digest
into the existing workbench card: a **Digest (.md)** action (`btn-wb-digest`)
posts the last successful in-memory dictionary, encode, JWT and regex results
to `POST /api/fuzz-workbench/digest` and downloads `h4k-fuzz-workbench.md`.
The bounded readout (`wb-digest-done`) shows section counts, dictionary/encode
totals, JWT signed state and regex match count only — never the token, saved
entries, signing key or raw results; an empty digest is guarded with
"run a workbench action first" and the signing key is never stored in the
in-memory results. Command palette entry `wbdigest` dispatches the same
button. Nothing is requested, stored, read from the clock or a file, or sent
to a model; sandbox mode is identical.

Tests: `tests/test_fuzz_workbench.py` asserts the static UI/palette contract
and digest non-disclosure boundary, and
`tests/e2e/test_fuzz_workbench_ui.py` drives the digest guard, all four saved
sections, download readout and secret/token non-disclosure in headless
Chromium.

## Next up — Validated engagement scope parser

`POST /api/engagement/parse-scope` now validates each comma- or
whitespace-separated token with `ipaddress.ip_network(..., strict=False)`.
Bare IPv4 addresses normalise to `/32` and bare IPv6 addresses to `/128`,
host bits inside a prefix are masked, and duplicate networks are dropped in
first-seen order. An invalid token (`nope`, a malformed CIDR) raises
`ValueError`, which the route returns as HTTP 400 naming that token. Empty
or whitespace-only text returns `{"scope": []}`. Nothing is stored, and no
network or clock is used.

Tests: `tests/test_engagement.py` (unit + API, offline).

## Next up — Fuzz workbench Markdown digest

`services/fuzz_workbench.py` now renders saved offline workbench results as a
bounded, deterministic Markdown handoff through `build_digest` / `render_digest`
and `POST /api/fuzz-workbench/digest`. The request accepts saved
dictionary/encode/jwt/regex responses, raw JSON text, content envelopes or
`None` per section and returns the Markdown plus `h4k-fuzz-workbench.md`, the
four whitelisted sections, summary counts and skipped-row errors.

- **Dictionary** carries stats only (entries count, provided/unique/duplicates/
  blank/rejected/truncated, bytes, cap, order) — raw wordlist entries are not
  echoed.
- **Encode** shows the input, chain names and bounded encoding/value rows.
- **JWT** shows metadata only (algorithm, signed flag, token length and segment
  lengths, header/payload key names) — never the token, header/payload values or
  any key material, so a tampered saved result with a `key` field cannot leak it.
- **Regex** shows the pattern, sorted flags, match/entry-match counts and
  bounded match/entry tables (result truncation preserved).
- Tables are pipe/backtick escaped and capped at 40 rows with omitted notes;
  malformed rows are counted in `errors`/`skipped_rows`. Invalid JSON/shape is a
  400, schema violations are 422. Pure offline: no request, socket, file, store,
  clock, network, model or secret echo; sandbox mode is identical.

Tests: `tests/test_fuzz_workbench.py` (unit + API, offline).

## Next up — Fuzz workbench UI card

Exploit → **Fuzz lab** now exposes the existing offline fuzz workbench
endpoints as a native card: a catalog readout (preset names/counts, encodings,
JWT algorithms, regex flags and caps), a bounded sorted dictionary builder
(custom entries/lines, presets, entry cap and stats), independent or chained
payload encoders, an unsigned/HMAC JWT builder (algorithm select, header and
payload JSON, password-style key field) and a regex tester with match
offsets/groups and per-entry counts. Every result readout is capped at 12 rows
with an omitted note, missing-input and invalid-JSON guards surface inline
status/text, and the JWT signing key is never echoed, logged or left in the
DOM after a successful build. Nothing is requested, stored or executed outside
the in-memory API helpers, no secret/key material is rendered, and no
filesystem, clock, network or model call runs. Command palette entries
`wbcatalog`/`wbdict`/`wbencode`/`wbjwt`/`wbregex` dispatch the same buttons.

Tests: `tests/test_fuzz_workbench.py` asserts the static UI/palette contract,
bounded readout wiring and non-disclosure boundary, and
`tests/e2e/test_fuzz_workbench_ui.py` drives catalog, dictionary, encoder, JWT
(key non-disclosure) and regex flows plus missing/invalid guards in headless
Chromium.

## Next up — OpenAPI import UI card

Exploit → **Fuzz lab**'s OpenAPI targets card now renders the existing offline
`POST /api/openapi/import` result as a native card: the spec paste box and
optional base-URL override feed bounded `oa-target-row` method/URL rows (at
most 12) with auth, deprecated and unresolved flags, a per-row plus aggregated
`oa-mutations` mutation-point readout, and an omitted-target note. Missing
specs and invalid specs surface inline status/text, and raw spec text, body
templates, operation summaries, tags and example values are never rendered.
No fetch, socket, process, file read, clock, model or ledger runs in the
browser or API path. Command palette entry `oaspec` dispatches the same
button.

Tests: `tests/test_openapi_import.py` asserts the static UI/palette contract,
bounded-row and mutation readout wiring and non-disclosure boundary, and
`tests/e2e/test_openapi_ui.py` drives the paste import, base override,
omitted-row cap, secret non-disclosure and missing/bad-spec guards in headless
Chromium.

## Next up — Nmap XML import UI card

Recon → **Nmap XML import** now wires the existing offline nmap `-oX` import
endpoints into a native card: an `nmap-import-xml` paste box, an
`nmap-import-file` picker, an **Import XML** button and compact status/readout.
Pasted XML posts to `POST /api/engagement/{id}/nmap/import`; a chosen file
posts multipart to `.../nmap/import/upload`. The readout shows parsed host,
added asset/service and skipped out-of-scope/down counts plus bounded
skipped-host rows (at most 12), with missing-XML and invalid-XML errors
surfaced inline. Raw XML, service product/version strings and other supplied
fields are never rendered, and no nmap process, network, file read or clock
runs in the browser or API path. Command palette entry `nmapimport` dispatches
the same button.

Tests: `tests/test_nmap_import.py` asserts the static UI/palette contract and
non-disclosure boundary, and `tests/e2e/test_nmap_import_ui.py` drives the
paste import, file upload, skipped-host readout, secret non-disclosure and
missing/bad-XML guards in headless Chromium.

## Next up — Engagement snapshot diff UI card

Recon → **Engagement snapshot diff** now wires the existing offline
`POST /api/engagement/snapshot-diff` and
`POST /api/engagement/snapshot-diff/digest` endpoints into a native card: two
snapshot JSON paste boxes (`snapshot-diff-before`/`snapshot-diff-after`),
**Diff snapshots** and **Digest (.md)** buttons plus a compact status/readout.
Inputs are validated client-side (JSON objects required) before the request.
The diff readout shows the changed flag, summary counts for hosts, services,
findings, verified credentials and objectives, attack-path count/score deltas,
and bounded added/removed host and finding rows. The digest action downloads
`h4k-snapshot-diff.md` and shows the same counts. Raw snapshot fields,
attempts, access rows and credential material are never rendered, and nothing
is stored, read from the clock, fetched over the network or ran through a
model. Command palette entries `snapshotdiff` and `snapshotdiffdigest`
dispatch the same buttons.

Tests: `tests/test_engagement_snapshot_diff.py` asserts the static
UI/palette contract and non-disclosure boundary, and
`tests/e2e/test_engagement_snapshot_diff_ui.py` drives the diff/digest card,
summary rows, secret non-disclosure and bad-JSON/missing-side guards in
headless Chromium.

## Next up — Docker socket guard UI card

Exploit → **Container surfaces** now completes the offline Docker socket guard
card: alongside the host label and **Audit socket** button, an optional
`dg-snapshot` paste box accepts an exposure snapshot (sockets, docker-group
membership, `DOCKER_HOST`/TLS, daemon listeners) and is validated client-side
(JSON object required) before `POST /api/docker/guard`. The compact readout
shows the 0-100 score, guarded/finding/severity counts, reachable-socket count,
ledger/sandbox state and static finding rows (severity, kind, CWE and hardening
policy). Supplied snapshot values, `DOCKER_HOST` userinfo and evidence are
never rendered, and nothing opens a daemon socket, calls the daemon API or
writes files. Command palette entry `dockerguard` dispatches the same button.

Tests: `tests/test_docker_guard.py` asserts the static UI/palette contract
without leaking raw snapshot fields, and `tests/e2e/test_docker_guard_ui.py`
drives the snapshot card, score/policy readout, credential non-disclosure and
bad-JSON/array guards in headless Chromium.

## Next up — Cache deception + host-header audit UI card

Recon → **Cache deception + host-header audit** now wires the existing offline
`POST /api/source/cache-host-audit` endpoint into a native card: ledger host
label, expected origin URL, extra allowed hosts (comma or newline separated),
and JSON paste boxes for cache-deception and host-header observations plus
**Audit cache + host headers**. The compact readout shows risk score/band,
finding and per-section observation counts, ledger/sandbox state, and static
finding rows (severity, kind, title). Operator-supplied targets, headers, body
flags and evidence are never rendered, and nothing is requested, written or
sent. Operator-supplied rows are validated client-side (JSON array required, at
least one section) before any request. Command palette entry `cachehostaudit`
dispatches the same button.

Tests: `tests/test_cache_host_pack.py` asserts the static UI/palette contract
and `tests/e2e/test_cache_host_ui.py` drives the card, readout and bad-JSON/
empty-payload guards in headless Chromium.

## Next up — NTLM relay lab plan UI card

Recon → **NTLM relay lab plan** now wires the existing offline, receipt-only
NTLM relay lab plan directly: lab interface, domain, DC IP, ledger host label,
explicit relay targets (comma or newline separated), and per-step timeout
inputs plus **Build relay plan**. The compact readout shows interface/domain/DC,
target/step/cancel-command/issue counts, receipt-only execution state
(`not executed · sent 0`), cancellation commands, per-step argv rows
(`mitm6`, `impacket-ntlmrelayx`, `impacket-secretsdump`) and lab-escape issue
rows. The action calls the existing offline `POST /api/source/ntlm-relay-plan`
endpoint; nothing is started, written or sent, and credential material is never
accepted or rendered (secretsdump argv keeps its `<RELAYED_ACCOUNT>` placeholder).
Missing domain or targets are rejected client-side before any request.
Command palette entry `ntlmrelay` dispatches the same button.

Tests: `tests/test_ntlm_relay_plan.py` asserts the static UI/palette contract
and `tests/e2e/test_ntlm_relay_ui.py` drives the card, argv/receipt readout and
missing-domain/targets guards in headless Chromium.

## Next up — Evidence locker Markdown digest

`POST /api/source/evidence-locker/digest` renders a saved offline
evidence-locker result (the `POST /api/source/evidence-locker` envelope, raw
JSON text, a content envelope or `None`) as a bounded, pastable Markdown
handoff. It accepts an optional `label` and returns `markdown`, `filename`
(`h4k-evidence-locker.md`), `label`, `as_of`, `engagement_id`, `summary`
(evidence items/bytes, ledger and custody validity, hash mismatches, missing
references, signer, attestation/import/kit states), normalized `ledger`,
`custody`, `attestation`, `import` and `field_kit` sections, `skipped_rows`,
`errors` and `read_only`. The digest whitelists only safe fields: evidence
identifiers plus kind/SHA-256/bytes/collected date/sealed flag, ledger and
custody verification results, attestation metadata, imported-bundle status and
field-kit gaps — raw payloads, paths, descriptions, custodians, tags, custody
event values, notes and stray credential fields are dropped, and cryptographic
signing is always reported as false. Tables are deterministically sorted and
capped at 40 rows, reported errors at 20, with omitted notes and malformed-row
reporting. Invalid JSON/shape is 400 and schema violations 422. No filesystem
write or read, payload, custody value, engagement store write, clock read,
network call, model or credential material is involved.

Tests: `tests/test_evidence_locker.py` covers the digest report/render helpers
(whitelisting/no secret leak, integrity summary, imported bundle, field-kit
gaps, determinism, escaping/row bounds, malformed rows, input shapes and
validation) plus the HTTP route (200, read-only, 400/422).

## Next up — Evidence locker UI card

Recon → **Evidence locker** now wires the offline evidence locker directly:
host, optional as-of date, field-kit item ids, evidence JSON and custody JSON
paste boxes plus an optional air-gap bundle JSON box, and **Run evidence
locker** (compact integrity readout: ledger/custody validity, hash mismatches,
missing references, attestation, import verification and kit gaps). The action
calls the existing offline `POST /api/source/evidence-locker` endpoint;
nothing is written, uploaded, executed or sent, and raw payload, custody event
or credential values are never rendered. Command palette entry `evidencelocker`
dispatches the same button.

Tests: `tests/test_evidence_locker.py` asserts the static UI/palette contract
and `tests/e2e/test_evidence_locker_ui.py` drives the card, integrity readout
and bad-JSON/empty guards in headless Chromium.

## Next up — TLS certificate inventory UI card

Recon → **TLS fingerprint** now wires the multi-host certificate inventory
into a bounded card readout: a comma-separated `host[:port]` target list,
**Cert inventory** (explicit opt-in handshake over those targets only) and
**Digest (.md)** (downloads `h4k-tls-inventory.md`). The readout shows summary
counts (hosts, ok/failed, leads, sandbox/ledger state) plus at most 12 entry
rows with omitted count; it never renders certificate internals. The digest
is generated purely offline from the last inventory result via
`POST /api/tls/inventory/digest` — it never probes again, persists nothing,
and refuses cleanly before an inventory run ("run cert inventory first").
Command palette entry `tlsinvdigest` dispatches the same digest button
(alongside existing `tls-inv`).

Tests: `tests/test_cert_inventory.py` asserts the static UI/palette contract
and `tests/e2e/test_tls_ui.py` drives the target list, inventory readout,
offline digest download and no-inventory guard in headless Chromium.

## Next up — AD domain audit UI card

Recon → **AD domain audit** now exposes the offline AD domain audit directly:
host and supplied krbtgt-age inputs, ADCS/tickets/replication-rights/LAPS/GPO
JSON boxes, plus **Audit AD domain** (compact risk/finding/section readout with
finding kinds only) and **Digest (.md)** (downloads `h4k-ad-domain-audit.md`).
Both actions call the existing offline `POST /api/source/ad-domain-audit` and
`POST /api/source/ad-domain-audit/digest` endpoints; nothing is contacted,
executed, persisted or fetched, and passwords/cpasswords, raw GPO settings and
credential values are never rendered. Command palette entries `addomainaudit`
and `addomainauditdigest` dispatch the same buttons.

Tests: `tests/test_ad_domain_pack.py` asserts the static UI/palette contract
and `tests/e2e/test_ad_domain_ui.py` drives the card, readout, digest download
and bad-JSON/empty guards in headless Chromium.

## Next up — Asset inventory Markdown digest

`POST /api/assets/digest` renders a saved asset-inventory export (the
`GET /api/engagement/{id}/assets/export` envelope, raw CSV text, a per-host row
list or `None`) as a bounded, pastable Markdown handoff. It accepts an optional
`label` and returns `markdown`, `filename` (`h4k-asset-inventory.md`), host,
verified-access, open-service, share and duplicate counts, `returned`,
`truncated`, `skipped_rows`, `duplicates` and `read_only`. The digest whitelists
only inventory columns (stray credential fields are dropped), keeps the CSV's
verified-first/busiest/host ordering, escapes Markdown cells, caps the table at
40 rows with an omitted note and reports malformed rows under a bounded
section. No engagement store read/write, clock, network, model or credential
material is involved; invalid input/shape is 400 and schema violations 422.

Tests: `tests/test_asset_inventory.py` covers the digest report/render helpers
(CSV envelope and row-list shapes, whitelisting/no credential leak, ordering,
escaping/row bounds, duplicates/malformed rows, byte/row caps) plus the HTTP
route (200, read-only, 400/422).

## Next up — Finding workflow UI card

Recon → **Finding workflow** now exposes the offline finding-workflow board
directly: host and as-of inputs, findings JSON plus optional bulk operations
and saved filters JSON, **Compute board** (compact summary with todo/doing/done
counts, overdue badge, saved-filter counts, bulk changed/error counts and
finding rows) and **Digest (.md)** (downloads `h4k-finding-workflow.md`). Both
actions call the existing offline `POST /api/source/finding-workflow` and
`POST /api/source/finding-workflow/digest` endpoints; nothing is persisted,
fetched or executed, no wall clock is read, and raw comments/credential values
are never rendered. Command palette entries `findingworkflow` and
`findingworkflowdigest` dispatch the same buttons.

Tests: `tests/test_finding_workflow.py` asserts the static UI/palette contract
and `tests/e2e/test_finding_workflow_ui.py` drives the card, readout, digest
download and bad-JSON/empty guards in headless Chromium.

## Next up — Endpoint telemetry UI card

Recon → **Endpoint telemetry** now exposes the offline endpoint-telemetry
audit directly: host and staleness-window inputs, Sysmon config XML and events
JSON boxes, Velociraptor artifacts, osquery and Wazuh agent rows, plus
**Audit telemetry** (compact risk/finding/section-coverage readout with finding
kinds only) and **Digest (.md)** (downloads `h4k-endpoint-telemetry.md`). Both
actions call the existing offline `POST /api/source/endpoint-telemetry` and
`POST /api/source/endpoint-telemetry/digest` endpoints; nothing is deployed,
executed, queried, persisted or fetched, and raw config XML, evidence and
credential values are never rendered. Command palette entries
`endpointtelemetry` and `endpointtelemetrydigest` dispatch the same buttons.

Tests: `tests/test_endpoint_telemetry.py` asserts the static UI/palette
contract and `tests/e2e/test_endpoint_telemetry_ui.py` drives the card,
readout, digest download and bad-JSON/empty guards in headless Chromium.

## Next up — Session recon UI card

Pivot → **Session recon** now exposes the offline post-exploit recon pack
directly: host/platform inputs, six section text boxes
(`sysinfo`/`getuid`/`env`/network/processes/persistence), a loot-labels JSON
field (labels only, never secret values), **Analyze session** (compact
identity/system/signal/finding readout) and **Digest (.md)** (downloads
`h4k-session-recon.md`). Both actions call the existing offline
`POST /api/source/session-recon` and `POST /api/source/session-recon/digest`
endpoints; nothing is executed, persisted, stored or fetched, and raw section
output, environment values and loot values are never rendered. Command palette
entries `sessionrecon` and `sessionrecondigest` dispatch the same buttons.

Tests: `tests/test_session_recon.py` asserts the static UI/palette contract and
`tests/e2e/test_session_recon_ui.py` drives the card, readout, digest download
and bad-JSON guard in headless Chromium.

## Next up — Endpoint telemetry Markdown digest

`POST /api/source/endpoint-telemetry/digest` renders a saved offline
endpoint-telemetry audit (Sysmon lint, Velociraptor artifact plan,
osquery/Wazuh agent status and coverage gaps) as a bounded, pastable Markdown
handoff. The request accepts a saved `POST /api/source/endpoint-telemetry`
result, raw JSON text, a content envelope or `None` via `audit`, plus an
optional `label`, and returns `markdown`, `filename`
(`h4k-endpoint-telemetry.md`), `label`, normalized `sysmon`/`velociraptor`/
`osquery`/`wazuh`/`coverage` sections, finding counts, `summary`, `issue_count`,
`issues`, `skipped_rows`, `errors` and `read_only`. The digest whitelists fields
only (raw Sysmon XML, free-form finding evidence and stray credential fields
are dropped), forces Velociraptor `executed` and summary `executed`/`deployed`
false, recomputes severity counts and risk from the accepted findings, sorts
findings severity-first, escapes Markdown table cells, caps lists and tables at
40 rows and reported errors at 20 with omitted notes, and reports analysis
issues and malformed rows under bounded sections. No deploy, collector, query,
file read, socket, engagement store write, clock read, network call, model or
credential material is involved; invalid JSON/shape is 400 and schema
violations 422.

Tests: `tests/test_endpoint_telemetry.py` covers the digest report/render
helpers (whitelisting/no secret leak, counts, determinism, input shapes,
escaping/row bounds, issues and malformed rows, bad input) plus the HTTP route
(200, read-only, 400/422).

## Next up — Session recon Markdown digest

`POST /api/source/session-recon/digest` renders a saved offline session recon
result as a bounded, pastable Markdown handoff. The request accepts a saved
`POST /api/source/session-recon` result, raw JSON text, a content envelope or
`None` via `recon`, plus an optional `label`, and returns `markdown`,
`filename` (`h4k-session-recon.md`), `label`, `host`, `platform`, `summary`,
`identity`, `system`, `network`, `processes`, `env`, section counts for
`loot`/`signals`/`findings`/`timeline`, `issue_count`, `issues`, `skipped_rows`,
`errors` and `read_only`. The digest whitelists fields only (identity, system
facts, sorted network addresses/peers, process endpoint signals, environment
variable names only and masked loot labels — loot values/passwords/secrets/
tokens/hashes and stray credential fields are dropped), sorts rows
deterministically, escapes Markdown table cells, caps tables and address/key
lists at 40 rows with omitted notes, forces `executed`/`sent` false, and
reports analysis issues and malformed input rows under bounded sections. No
session, process, file read, socket, engagement store write, clock read,
network call, model or secret value is involved; invalid JSON/shape is 400 and
schema violations 422.

Tests: `tests/test_session_recon.py` covers the digest report/render helpers
(whitelisting/no secret leak, counts, determinism, input shapes, escaping/row
bounds, issues and malformed rows, bad input) plus the HTTP route (200,
read-only, 400/422).

## Next up — AD domain audit Markdown digest

`POST /api/source/ad-domain-audit/digest` renders a saved offline AD domain
audit as a bounded, pastable Markdown handoff. The request accepts the saved
`POST /api/source/ad-domain-audit` result (`{"findings": [...]}`), a bare
finding list, raw JSON text, a content envelope or `None` via `audit`, plus an
optional `label`, and returns `markdown`, `filename` (`h4k-ad-domain-audit.md`),
`label`, `count`, `by_severity`, `by_category`, `risk_score`, `risk`,
`sections` (ADCS templates/CAs, tickets, replication ACLs, LAPS records, GPOs),
`issue_count`, `returned`, `truncated`, `skipped_rows` and `read_only`. The
digest whitelists finding fields only (kind, title, severity, category, CWE,
ATT&CK technique, bounded targets, detail and remediation — raw GPO settings,
passwords, cpasswords and stray credential fields are dropped), sorts rows
severity-first deterministically, escapes Markdown table cells, caps the table
at 40 rows with an omitted note, and reports issues and malformed rows under
bounded sections. No LDAP/SMB/nmap, file read, socket, engagement store write,
clock read, network call, model or credential material is involved; invalid
JSON/shape is 400 and schema violations 422.

Tests: `tests/test_ad_domain_pack.py` covers the digest report/render helpers
(whitelisting/no credential leak, severity/category/section counts, determinism,
input shapes, escaping/row bounds, issues and malformed rows, bad input) plus
the HTTP route (200, read-only, 400/422).

## Next up — SMB share ledger delta UI card

Recon → **SMB shares** now exposes the offline share-ledger delta and its
Markdown retest digest directly: two JSON snapshot file pickers
(`smb-delta-before`/`smb-delta-after`), **Diff snapshots** (counts of added,
removed and access-changed shares plus a short row preview) and **Delta
digest (.md)** (downloads `h4k-shares-delta.md` with the same counts). Both
actions call the existing offline `POST /api/smb/shares/delta` and
`POST /api/smb/shares/delta/digest` endpoints; no store write, clock,
network or credential material is involved. Command palette entries
`sharesdelta` and `sharesdeltadigest` dispatch the same buttons.

Tests: `tests/test_smb_shares.py` asserts the static UI/palette contract and
`tests/e2e/test_smb_ui.py` drives the file pickers, delta readout and digest
download in headless Chromium.

## Next up — TLS certificate inventory Markdown digest

`POST /api/tls/inventory/digest` renders a saved TLS certificate inventory as a
bounded, pastable Markdown handoff. The request accepts the saved
`POST /api/tls/inventory` result (`{"entries": [...]}`), a bare entry list, raw
JSON text, a content envelope or `None` via `inventory`, plus an optional
`label`, and returns `markdown`, `filename` (`h4k-tls-inventory.md`), `label`,
`count`, `hosts`, `ok`, `failed`, `lead_count`, `lead_levels`, `self_signed`,
`returned`, `truncated`, `skipped_rows` and `read_only`. The digest whitelists
certificate/lead fields only (host, port, status, TLS version/cipher/bits,
subject/issuer CN, self-signed, not-after, fingerprint and bounded leads —
stray credential or token fields are dropped), sorts rows deterministically,
escapes Markdown table cells, caps the table at 40 rows with an omitted note,
and reports malformed rows under a bounded skipped-rows section. No live
handshake, engagement store write, clock read, network call or credential
material is involved; invalid JSON/shape is 400 and schema violations 422.

Tests: `tests/test_cert_inventory.py` covers the digest report/render helpers
(whitelisting/no credential leak, lead levels, determinism, input shapes,
escaping/row bounds, malformed rows and bad input) plus the HTTP route (200,
read-only, 400/422).

## Next up — SMB share ledger delta Markdown digest

`POST /api/smb/shares/delta/digest` renders the offline SMB share-ledger delta
as a bounded, pastable Markdown retest handoff. It accepts the same
`{before, after}` bodies as `POST /api/smb/shares/delta` (row lists,
`shares`/`rows` envelopes, raw JSON text, content envelopes or `None`) and
returns `markdown`, `filename` (`h4k-shares-delta.md`), `changed`,
`before_shares`, `after_shares`, `count_delta`, `added_count`, `removed_count`,
`access_changed_count`, `unchanged_count`, `returned`, `truncated`,
`error_count` and `read_only`. The digest shows per-side counts and the delta,
whitelisted added/removed tables (host, share, type, stored access, normalized
flags, comment) and an access-changed table (`before`/`after` access and
flags), escaping Markdown table cells, capping each table at 40 rows with an
omitted note, and reporting duplicate counts/keys and bounded skipped-row
errors. Credential fields are never echoed; no store, clock, network or model
is touched. Invalid JSON/shape is 400 and schema violations 422.

Tests: `tests/test_smb_shares.py` covers digest rendering (counts, tables,
whitelisting/no credential leak, determinism), unchanged/empty snapshots,
escaping/row bounds and duplicate/skipped-row reporting, plus the HTTP route
(200, read-only, 400/422).

## Next up — Attack-surface Markdown digest

`GET /api/engagement/{id}/attack-surface/digest` renders the stored per-host
0-100 attack-surface ranking as a bounded, read-only Markdown handoff. It
returns `markdown`, `filename` (`h4k-attack-surface-<id>.md`), `count`,
`scored`, `top`, `top_score`, `bands`, `returned`, `truncated` and
`read_only`. Rows are ranked by score then host, whitelist only host,
hostname, OS, score/band, open-service count, verified-access and crown-jewel
flags plus named factors with points/details, escape Markdown table cells, cap
at 40 rows with an omitted note, and report malformed rows without failing.
No credential fields, store writes, live calls or clock are involved; an
unknown engagement is 404.

Tests: `tests/test_attack_surface.py` covers digest building/rendering
(ordering, escaping, whitelisting/no credential leak, determinism, summary
bands/access/crown jewels), empty/truncated/malformed rows and filename
sanitization; `tests/test_engagement_api.py` covers the HTTP route (content,
summary, read-only ranking, 404).

## Next up — SMB share ledger delta

`POST /api/smb/shares/delta` compares two stored SMB share-ledger snapshots
entirely offline. Each side may be a share-row list, a saved
`GET /api/engagement/{id}/shares` envelope (`{"shares": [...]}`), a ledger
digest report (`{"rows": [...]}`), raw JSON text, a content envelope or `None`
for an empty side. Shares are keyed by case-insensitive `(host, share)`:

- `added`: shares only in `after` (whitelisted host, share, type, comment,
  stored access and normalized flags);
- `removed`: shares only in `before`;
- `access_changed`: shares in both whose normalized read/write/no-access/
  unknown flags changed (`before_flags` / `after_flags` + raw access strings);
- full `added_count` / `removed_count` / `access_changed_count` /
  `unchanged_count` / `count_delta`, per-side duplicate counts, bounded
  malformed-row errors and `read_only: true`.

Output lists are capped at 200 rows (full counts and `returned`/`truncated`
remain in the report). Snapshots are bounded to 2 MiB / 5000 rows; invalid
JSON or shape is 400 and schema violations 422. Credential fields on input
rows are never read or echoed, and no store, clock, network or model is
touched.

Tests: `tests/test_smb_shares.py` covers added/removed/access-changed rows,
flag normalization, case-insensitive keys, whitelisting/no credential leak,
envelopes/JSON/empty inputs, duplicates/malformed/bounded rows, size/row caps,
determinism and the HTTP route (200, read-only ledger, 400/422).

## Next up — SMB share ledger Markdown digest

`GET /api/engagement/{id}/shares/digest` renders the engagement's stored SMB
share ledger as a bounded, read-only Markdown handoff. It returns `markdown`,
`filename` (`h4k-shares-<id>.md`), `count`, `host_count`, normalized access
counts (`readable`/`writable`/`no_access`/`unknown`), `returned`, `truncated`
and `read_only`. Rows are deterministic (host/share sorted), whitelist only
host, share, type, stored access, normalized access flags, comment and
first-seen, escape Markdown table cells, cap at 40 rows with an omitted note
and report malformed rows without failing. Access strings classify into
`read`, `write`, `no_access` or `unknown`. No credential fields, store writes,
live calls or clock are involved; an unknown engagement is 404. The Recon SMB
card gains a "Ledger digest (.md)" button + palette entry.

Tests: `tests/test_smb_shares.py` covers access flag classification, pure
digest building/rendering (sorting, escaping, whitelisting/no credential leak,
determinism), empty/truncated/malformed rows, filename sanitization and the
HTTP route (200 content/summary, read-only ledger, 404).

## Next up — NTLM relay lab plan

`POST /api/source/ntlm-relay-plan` finishes the old `ad_tools.relay_chain`
stub as an offline, receipt-only lab plan. The operator supplies the interface,
target domain, DC IP and explicit relay targets (`smb://host[:port]`,
`ldaps://host`, `{scheme, host, port}`, IPv4/IPv6/hostnames, sorted/deduped);
h4k validates them and returns:

- `steps`: deterministic argv for `mitm6`, `impacket-ntlmrelayx` and
  `impacket-secretsdump`, each with requirements, timeout and cancel signal.
- `artifacts`: the rendered ntlmrelayx target file (content only, `written:
  false`) and `cancel`: per-step SIGINT commands plus cleanup guidance.
- `execution`: `mode: receipt-only`, `executed: false`, `sent: 0`,
  `operator_started: false`; `RelayRunner.start/cancel` are receipt-only stubs
  that never execute, write or send anything.
- `issues`: public IP targets/DCs are HIGH lab-escape findings; with
  `engagement_id` they are ledgered on `host` scope-enforced (out-of-scope
  reported, not stored).

Credential material is never accepted, echoed or stored (secretsdump carries
placeholders). `ad_tools.relay_chain` now delegates to the plan instead of
launching mitm6/BloodHound. Sandbox returns a canned plan; no process, file,
socket, clock, model or dataset is touched.

Tests: `tests/test_ntlm_relay_plan.py` covers argv/target normalization,
cancellation, validation edges, public-target issues/ledger dedupe, the
receipt-only runner, `ad_tools.relay_chain` delegation and the HTTP contract
(200/400/404, sandbox, secret-input non-echo, scope-enforced ledger).

## Next up — offline snapshot diff Markdown digest

The offline engagement snapshot diff now renders as a bounded Markdown handoff.
`POST /api/engagement/snapshot-diff/digest` takes the same
`before`/`after`/`before_paths`/`after_paths` body as
`POST /api/engagement/snapshot-diff` and returns:

- `markdown`: from/to labels and change status, summary counts, bounded
  added/removed/changed tables for hosts (OS/vendor/technology changes),
  services, findings, verified credentials (account + service only) and
  objectives, plus attack-path count, score and foothold deltas, with
  pipes/backticks escaped for safe pasting.
- `filename` (`h4k-snapshot-diff.md`) plus `changed`, `from`, `to`, `summary`
  and `paths`.
- Identical input always renders byte-identical Markdown.

Pure and offline: no engagement store, clock, network, model or password
copying. Malformed snapshots/JSON/path summaries are 400, schema violations
422.

Tests: `tests/test_engagement_snapshot_diff.py` covers the digest content
(every added/removed/changed section, path deltas, escaping), unchanged/empty
sides, row bounds and determinism, the HTTP contract (200/400/422) and that the
digest route never touches the engagement store or leaks passwords.

## Next up — finding workflow board Markdown digest

The offline finding-workflow board now renders as a bounded Markdown handoff.
`POST /api/source/finding-workflow/digest` takes the same operator-supplied
`findings`/`operations`/`filters`/`as_of` body as
`POST /api/source/finding-workflow` and returns:

- `markdown`: as-of date and summary counts (findings, to-do/doing/done,
  overdue active, suppressed, unassigned, saved filters), the three board
  columns in severity/due-date order with bounded rows (40 per column, omitted
  counts named), the overdue active list in the same order and a saved-filter
  summary with criteria, with pipes/backticks escaped for safe pasting.
- `filename` (`h4k-finding-workflow.md`) plus `as_of`, `findings`,
  `by_status`, `overdue`, `suppressed`, `unassigned`, `filters`,
  `changed_findings` and `sandbox`.
- Identical input always renders byte-identical Markdown.

Pure and offline: nothing is persisted, ledgered or read from the engagement
store (an `engagement_id` in the body is ignored), and no wall clock, network
or model is used. Missing input or invalid workflow fields are 400, schema
violations 422. Sandbox mode returns the canned board's digest.

Tests: `tests/test_finding_workflow.py` covers the digest content (board
columns and ordering, overdue list, saved-filter summary, escaping), empty
sections and row bounds, determinism, the HTTP contract (200/400/422) and that
the digest route never opens an engagement store.

## Next up — offline engagement snapshot diff

Two exported engagement snapshots can now be compared entirely offline.
`POST /api/engagement/snapshot-diff` takes two sides as
`GET /api/engagement/{id}/export` snapshot objects, raw JSON text, content
envelopes or `None` for an empty snapshot, plus optional path summaries
(`{"summary": {"paths", "best_score", ...}}` or the flat form; an embedded
snapshot `paths` object is also honored), and returns:

- the same added/cleared/changed sections as the live compare endpoint: hosts
  (now with OS/vendor/technology `changed` rows), services, findings, verified
  credentials (account + service only) and objectives, plus attack-path count,
  score and foothold deltas.
- `changed` plus bounded `from`/`to` labels, deterministic sorted output and
  strict snapshot validation (format `h4k-engagement`, version 1, list/object
  section shapes, 2 MiB / 5000-row caps).

Pure and offline: no engagement store, clock, network, model or password
copying. Malformed snapshots/JSON/path summaries are 400, schema violations
422.

Tests: `tests/test_engagement_snapshot_diff.py` covers offline parity with the
live diff engine, added/cleared/changed sections and changed hosts, password
safety, identical/empty sides, raw JSON/envelope/embedded-path inputs, bounded
validation rejections, real export round-trips, the HTTP contract
(200/400/422) and that the route never touches the engagement store.

## Next up — findings JSON delta Markdown digest

The schema-versioned findings JSON delta now renders as a compact Markdown
retest handoff. `POST /api/findings/json-delta/digest` takes the same raw JSON
/ export-document / content-envelope `before`/`after` sides as
`POST /api/findings/json-delta` and returns:

- `markdown`: per-side finding counts and schema version plus delta, severity,
  suppression and re-score movement tables (native JSON values rendered as
  `true`/`false`/`null`/JSON), bounded added/fixed/changed tables (40 rows per
  section, omitted counts named), duplicate counts and skipped-row errors, with
  pipes/backticks escaped for safe pasting into a report.
- `filename` (`h4k-findings-json-delta.md`) plus `changed`, `added_count`,
  `fixed_count`, `changed_count`, `severity_changes_count`,
  `suppression_changes_count`, `rescore_changes_count` and `count_delta`.
- Identical input always renders byte-identical Markdown.

Pure and offline: no engagement store, clock, network, password or model.
Malformed documents and wrong schema/kind/shapes are 400, schema violations
422. Recon → Suppress gains a "Digest (.md)" button next to "Diff JSON" and a
palette entry (`findingsjsondeltadigest`).

Tests: `tests/test_findings_json_delta.py` covers the digest content
(severity/suppression/re-score movement, unchanged and empty exports), row
bounds, escaping, duplicates and truncated errors, determinism, the HTTP
contract (200/400/422) and UI wiring.

## Next up — asset inventory delta Markdown digest

The asset-inventory CSV delta now renders as a compact Markdown retest
handoff. `POST /api/assets/csv-delta/digest` takes the same raw CSV /
export-envelope `before`/`after` sides as `POST /api/assets/csv-delta` and
returns:

- `markdown`: per-side host counts and delta, verified-access movement,
  bounded added/removed/changed tables (40 rows per section, omitted counts
  named), duplicate counts and skipped-row errors, with pipes/backticks
  escaped for safe pasting into a report.
- `filename` (`h4k-assets-delta.md`) plus `changed`, `added_count`,
  `removed_count`, `changed_count`, `verified_access_changes_count` and
  `count_delta`.
- Identical input always renders byte-identical Markdown.

Pure and offline: no engagement store, clock, network, password or model.
Malformed sides and a missing host column are 400, schema violations 422.
Score → Asset inventory gains a "Digest (.md)" button next to "Diff exports"
and a palette entry (`assetsdeltadigest`).

Tests: `tests/test_asset_inventory_delta.py` covers the digest content
(movement, unchanged exports), row bounds, escaping, duplicates and truncated
errors, determinism, the HTTP contract (200/400/422) and UI wiring.

## Next up — findings delta Markdown digest

The findings CSV delta now renders as a compact Markdown retest handoff.
`POST /api/findings/csv-delta/digest` takes the same raw CSV / export-envelope
`before`/`after` sides as `POST /api/findings/csv-delta` and returns:

- `markdown`: per-side finding counts and delta, severity movement, bounded
  added/fixed/changed tables (40 rows per section, omitted counts named),
  duplicate counts and skipped-row errors, with pipes/backticks escaped for
  safe pasting into a report.
- `filename` (`h4k-findings-delta.md`) plus `changed`, `added_count`,
  `fixed_count`, `changed_count`, `severity_changes_count` and `count_delta`.
- Identical input always renders byte-identical Markdown.

Pure and offline: no engagement store, clock, network, password or model.
Malformed sides and missing key columns are 400, schema violations 422.
Recon → Suppress gains a "Digest (.md)" button next to "Diff exports" and a
palette entry (`findingsdeltadigest`).

Tests: `tests/test_findings_delta.py` covers the digest content (movement,
unchanged exports), row bounds, escaping, duplicates and truncated errors,
determinism, the HTTP contract (200/400/422) and UI wiring.

## Next up — asset inventory delta

The asset inventory CSV export is now diffable for retest handoffs.
`POST /api/assets/csv-delta` compares two saved exports entirely offline:

- Accepted sides are raw asset-inventory CSV text, the
  `GET /api/engagement/{id}/assets/export` envelope (`{"content": "..."}`) or
  `None` for an empty export. A row is keyed by `host`; missing key columns,
  malformed CSV, bad side shapes, over-cap input (2 MiB / 5000 rows) and schema
  violations are 400/422.
- Hosts only in `after` are **added**, hosts only in `before` are **removed**
  and hosts in both with any changed column (open services/ports, service
  class, verified access, share count, …) are **changed** with per-column
  before/after values. A separate `verified_access_changes` list calls out
  access gains/losses.
- Counts (`added_count`, `removed_count`, `changed_count`, `unchanged_count`,
  `count_delta`), per-side duplicate hosts and bounded per-row errors keep the
  result auditable. Malformed and duplicate rows are reported, never fatal.

It is pure and offline: no engagement store, clock, network, password or model.
Score → Asset inventory gains two CSV file pickers, a "Diff exports" button and
a palette entry (`assetsdelta`).

Tests: `tests/test_asset_inventory_delta.py` covers added/removed/changed/
unchanged classification, export envelopes and raw text, empty sides, missing
host/malformed/shape rejection, BOM handling, field unions, verified-access
movement, duplicates, malformed rows, error capping, byte/row caps,
deterministic sorted output, the HTTP contract (200/400/422) and UI wiring.

## Next up — findings JSON delta

The serialized findings JSON export is now diffable for retest handoffs.
`POST /api/findings/json-delta` compares two saved exports entirely offline:

- Accepted sides are raw findings JSON text, the saved
  `GET /api/engagement/{id}/vulns/export?fmt=json` document/result envelope, an
  object carrying the saved `content` string, or `None` for an empty export.
  Documents must declare `schema_version: 1`, `kind: "h4k.findings"` and a
  `findings` list; malformed JSON, wrong schema/kind and bad shapes are 400.
- Rows are keyed by `(host, finding)`. Rows only in `after` are **added**, rows
  only in `before` are **fixed** (the retest convention — the supplied exports
  are the only evidence), and rows in both with any changed field are
  **changed** with per-field before/after values as native JSON types. Field
  unions are compared, so a newer export gaining the suppression or re-score
  fields reports a change; a separate `severity_changes` list calls out score
  movement.
- Counts (`added_count`, `fixed_count`, `changed_count`, `unchanged_count`,
  `count_delta`), per-side duplicates and bounded per-row errors keep the
  result auditable. Malformed and duplicate rows are reported, never fatal;
  2 MiB / 5000-row caps are rejected.

It is pure and offline: no engagement store, clock, network, model or password.
Recon → Suppress gains two JSON file pickers, a "Diff JSON" button and a palette
entry.

Tests: `tests/test_findings_json_delta.py` covers added/fixed/changed/unchanged
classification, native suppression/re-score preservation, envelopes and raw
text, empty sides, schema/kind/shape rejection, field unions, severity
movement, duplicates, malformed rows, error capping, byte/row caps,
deterministic sorted output, the HTTP contract (200/400/422) and UI wiring.

## Next up — retention plan Markdown digest

A prune decision should be attachable to a report without pasting a JSON
envelope. `POST /api/corpus/retention/digest` now renders the read-only
retention plan as a short Markdown keep/drop digest entirely offline:

- Same inputs as `POST /api/corpus/retention`: a `GET /api/corpus` manifest
  envelope or bare entry list (omitting `manifest` plans against the live
  corpus), `max_entries` / `max_bytes` caps and `order` (`oldest` drops oldest
  first and keeps newest; `newest` the reverse). At least one cap is required
  (400); bad caps/orders/manifest shapes are 400 and schema violations 422.
- The digest carries eviction order and caps, before/kept/dropped seed+byte
  totals, bytes freed, over-cap entry/byte totals, a read-only reminder,
  bounded dropped rows (40 max, with SHA, size, reason, byte overflow and
  name), duplicate counts and skipped-row errors. Names and errors are
  Markdown-safe (pipes escaped, backticks replaced).
- `changed`, `freed_bytes`, `dropped_count`, `kept_count` and the default
  filename `h4k-corpus-retention.md` come back alongside the Markdown so a
  caller can branch without parsing text. The endpoint never reads a seed
  blob, deletes anything, writes the store or touches the network/clock/model,
  and identical plans render byte-identical Markdown.
- The Fuzz-lab corpus card gains a "Retention digest (.md)" button and palette
  entry that render the digest into the output pane.

Tests: `tests/test_corpus_retention.py` covers caps/totals/drop rows, unchanged
plans, order/duplicates/skipped/truncated errors, row bounds, Markdown escaping,
determinism and the HTTP contract (200/400/422) with `read_bytes`/
`delete_entry` tripwires plus the UI wiring; `tests/e2e/test_corpus_ui.py`
drives the button through the real browser.

## Next up — HAR import to redacted fuzz seeds

A browser capture should be a fuzz campaign starting point, not a pile of
requests to hand-copy — and never a credential leak. `POST /api/har/import` now
turns an operator-supplied HAR export into deterministic, deduped HTTP request
seeds entirely offline:

- Parses HAR 1.2 JSON entries into sorted seeds with `method`, redacted `url`,
  `host`, `path`, `content_type`, a safe `headers` allowlist (`accept`,
  `accept-language`, `cache-control`, `content-type`, `origin`, `pragma`,
  `user-agent`, `x-requested-with`), a redacted `body` template and a stable
  `sha256` dedup key. Identical requests collapse and are counted in
  `duplicates`; malformed/non-http(s) entries are skipped with bounded,
  index-only `issues` that never echo URLs or values.
- Credential material is scrubbed before return: `Cookie`/`Authorization` and
  other sensitive headers are dropped (names reported only), URL userinfo and
  fragments are stripped, sensitive query/form/JSON fields become `[REDACTED]`,
  and common Bearer/Basic/JWT/key=value shapes in raw bodies are redacted.
  Secret values are never echoed in seeds, summaries or issues.
- `max_seeds` (1-500, default 100) caps returned seeds with honest
  `omitted`/`truncated` counts; empty/bad input is a 400 and schema violations
  are a 422. Nothing is replayed, fetched, stored or ledgered.
- The Fuzz-lab gains a "HAR seeds" row + palette entry (`harspec`) that renders
  the seed summary and a short preview.

Tests: `tests/test_har_import.py` covers JSON/form/raw redaction, header
allowlist and sanitization, URL userinfo/fragment/query redaction,
dedup/sorting determinism, body/deep caps, bounded skipped-entry issues,
input validation, the HTTP contract (200/400/422) and the UI wiring;
`tests/e2e/test_har_ui.py` drives the button through the real browser.

## Next up — corpus retention plan

A growing fuzz campaign needs to know what a prune *would* do before deleting
anything. `POST /api/corpus/retention` now turns a corpus manifest plus
`max_entries` / `max_bytes` caps into a deterministic, read-only keep/drop
plan:

- Accepts the `GET /api/corpus` envelope or a bare entry list (same shapes as
  `/api/corpus/diff`); omitting `manifest` plans against the live corpus.
  Entries are deduplicated by SHA (duplicates counted separately), ordered
  chronologically by `created` with a SHA tie-break, and malformed rows are
  skipped with bounded `errors`.
- `order="oldest"` (default) evicts the oldest entries first and keeps the
  newest; `order="newest"` keeps the oldest. The entry cap is applied first,
  then the byte cap in the same keep-priority order. Each dropped row carries
  its `reason` (`max_entries` / `max_bytes`) and, for byte drops, the
  `overflow_bytes` it would have caused; the plan also reports `kept`,
  `dropped`, `freed_bytes`, `over_cap` entry/byte totals and `read_only: true`.
- The route requires at least one cap (400) and rejects bad caps, orders or
  manifest shapes (400, schema 422). It never reads a seed blob and never
  deletes anything.
- The Fuzz-lab corpus card gains cap inputs, an eviction-order select, a
  "Retention plan" button and a palette entry that renders the plan text.

Tests: `tests/test_corpus_retention.py` covers both eviction orders,
same-timestamp determinism, entry/byte/combined caps, zero caps, overflow
naming, duplicate/skipped rows, validation, the HTTP contract (200/400/422)
with `read_bytes`/`delete_entry` tripwires, and the UI wiring;
`tests/e2e/test_corpus_ui.py` drives the button through the real browser.

## Next up — serialized findings JSON export

Downstream tooling should not have to scrape the CSV handoff to read effective
findings. `GET /api/engagement/{id}/vulns/export?fmt=json` now returns the same
effective findings view (live suppressions and newest CVSS re-score applied)
as a schema-versioned JSON document:

- The envelope and saved document carry `schema_version: 1`, `kind:
  "h4k.findings"`, `include_suppressed`, `count` and a severity-first
  `findings` list (critical → info, then host and finding). CSV stays the
  default (`fmt=csv`); an unknown format is a 400.
- Each row preserves the effective fields as native types: host, finding,
  severity, CWE, numeric CVSS score + vector, boolean `suppressed` with live
  suppression reason/expiry, boolean `rescored` with original severity, actor,
  rationale and timestamp, plus module, reference and first-seen.
- Rows are a fixed whitelist, not a raw store dump, so password or arbitrary
  credential fields can never enter the export; `include_suppressed=false`
  gives an active-only document just like the CSV. The returned `content` is
  deterministic pretty-printed JSON and the filename is
  `h4k-findings-<id>.json`.

Recon → Suppress gains an "Export JSON" button and palette entry. The export
remains read-only and offline: no store write, password, clock, network or
model.

Tests: `tests/test_findings_json.py` covers schema versioning, severity
ordering and deterministic content, suppression/re-score fields, active-only
filtering, whitelist/password non-leak, empty/malformed rows and odd scores,
filename safety, the HTTP contract (200/400/404) and the UI wiring.

## Next up — dedicated ffuf + WPScan endpoints

ffuf and WPScan previously only ran inside the opt-in deepattack sweep. They
are now explicit endpoints with curated defaults, scope enforcement and ledger
output:

- `POST /api/ffuf` and `POST /api/wpscan` reuse shared `ffuf_argv` / `wpscan_argv`
  builders in `services/toolkit.py` (also used by the deepattack plan, so the
  command lines cannot drift). ffuf defaults to the bundled `ffuf-words.txt`
  curated list and a broad match-code set; WPScan defaults to JSON output and
  curated `vp,vt,u` enumeration with passive plugin detection.
- Targets are normalised/validated (http/https URL or bare host, no embedded
  credentials). With `engagement_id`, the host must be in the engagement's
  authorized CIDR scope **before** the tool runs (403 out-of-scope, 404 unknown
  engagement); bad targets return 400. Discovered paths, plugin/theme
  vulnerabilities, interesting findings and user enumeration are mapped to
  deduped findings and ledgered on the target host.
- Sandbox mode returns deterministic canned results without spawning a
  process. The Recon Web assessment card gains ffuf and WPScan buttons with
  palette entries.

Tests: `tests/test_web_enum.py` covers argv builders, target normalisation,
ffuf text/JSON and WPScan JSON/text parsing, ledger severity mapping, sandbox
determinism, the HTTP contract (400/403/404/200), live-path parsing with a
patched runner and the pre-run scope gate.

## Next up — corpus growth digest

A campaign can already diff two corpus manifests, but a write-up wants prose,
not a JSON envelope. `POST /api/corpus/diff/digest` renders the same offline
comparison as a short Markdown report:

- Same inputs as `POST /api/corpus/diff`: `before` and/or `after` as a
  `GET /api/corpus` envelope or a bare entry list; `after` defaults to the live
  corpus manifest.
- The digest carries per-side seed/byte totals and the deltas, bounded
  added/removed/resized tables (40 rows per section), duplicate-row counts and
  skipped-row errors — ready to paste into a report. Names and errors are
  Markdown-safe (pipes escaped, backticks replaced).
- `changed`, `count_delta` and `bytes_delta` come back alongside the Markdown
  so a caller can branch without parsing the text. The default filename is
  `h4k-corpus-digest.md`.
- It reads only the computed diff: no seed blob, store, socket, file, clock or
  model is touched, and identical manifests render byte-identical Markdown.

The Fuzz-lab corpus card gains a "Digest (.md)" button (and a palette entry)
that renders the digest into the output pane.

Tests: `tests/test_corpus_diff.py` covers digest totals, added/removed/resized
rows, unchanged/duplicate/error rendering, row bounds, Markdown escaping,
determinism and the HTTP contract (200/400/422), including a `read_bytes`
tripwire proving no seed bytes are read.

## Next up — findings CSV delta

Two exported findings CSVs are hard to compare by eye, and a retest handoff
should show movement, not two spreadsheets. `POST /api/findings/csv-delta`
compares them offline:

- Accepts raw CSV text or the `GET /api/engagement/{id}/vulns/export` envelope
  (`{"content": "..."}`) on each side; `None` is an empty export.
- Rows are keyed by `(host, finding)`. Rows only in `after` are **new**, rows
  only in `before` are **fixed** (the retest convention — the supplied exports
  are the only evidence), and rows in both with any non-key column difference
  are **changed** with per-column before/after values. A separate
  `severity_changes` list calls out score movement.
- Column sets do not have to match: the diff compares the union of non-key
  columns, so a newer export gaining a column reports a change instead of
  failing.
- Counts (`added_count`, `fixed_count`, `changed_count`, `unchanged_count`,
  `count_delta`), per-side duplicate keys and bounded per-row errors make the
  result auditable. Duplicate and malformed rows are reported, never fatal;
  an unusable side or over-cap input (2 MiB or 5000 rows) is a 400.

It is pure and offline: no engagement store read, clock, network, model or
password. Recon → Suppress gains two CSV file pickers and a "Diff exports"
button plus a palette entry.

Tests: `tests/test_findings_delta.py` covers added/fixed/changed/unchanged
classification, envelopes, empty sides, column unions, severity movement,
malformed and duplicate rows, error capping, byte/row caps, deterministic
sorting and the HTTP contract (200/400/422), plus the UI wiring.

## Next up — DNS mail-record hygiene

A domain can have a perfect web posture and still let anyone send mail as it.
SPF/DKIM/DMARC/CAA records are the usual blind spot, and checking them normally
means a resolver detour. `POST /api/source/dns-mail-hygiene` audits records the
operator already has, offline:

- **SPF**: a missing record, duplicate `v=spf1` rows, `+all`/bare `all`
  (CRITICAL — anyone may send), `?all`, `~all` and a missing `all` mechanism,
  an ignored `redirect=` next to `all`, the deprecated `ptr` mechanism and more
  than ten DNS-querying mechanisms (RFC 7208 `permerror`).
- **DMARC**: a missing/duplicated policy, `v=DMARC1` not first, missing or
  invalid `p=`, `none`/`quarantine` strength, a weaker `sp`, `pct` below 100 or
  malformed, and no `rua` reporting address.
- **DKIM**: no selectors supplied, a revoked key (empty `p=`), undecodable
  base64, RSA keys under 1024 bits, a missing `v=DKIM1` tag and `t=y` testing
  mode. Ed25519 keys are not size-checked.
- **CAA**: no record set, or a set with no `issue`/`issuewild` property. An
  `issue ";"` forbiddance is correctly *not* flagged.

Record material never leaves the audit: findings name the domain, the check,
the DKIM selector and counts — SPF includes, DMARC report addresses, CA values
and DKIM public keys are never echoed or ledgered. It is pure parsing: no
resolver, socket, file read, wall clock or model. Sandbox returns a canned
result. With `engagement_id`, findings are recorded on the labeled host only
when it is in scope (out-of-scope hosts are skipped and reported).

Tests: `tests/test_dns_mail_hygiene.py` covers each SPF/DMARC/DKIM/CAA variant,
severity ordering and score, record-value non-echo, flexible input
normalisation (string or list records, selector maps), validation caps, deduped
ledger mapping, sandbox determinism, the HTTP contract (400/404) and scope
enforcement.

## Next up — AFL++ persistent harness handoff

A native target still wants AFL++'s coverage-guided engine, but moving between
h4k's fuzzer and AFL++ meant hand-editing C and copying numbers out of a stats
file. `POST /api/fuzz/afl` closes that gap offline:

- **Harness**: renders a persistent-mode harness (`__AFL_FUZZ_INIT` /
  `__AFL_INIT` / `__AFL_LOOP`) for a validated C identifier, plus the exact
  `afl-clang-fast` compile argv and `afl-fuzz` run argv. Sanitizer is
  `address` (default), `undefined` or `none`; env carries the matching
  `AFL_USE_*` and abort-on-first-error runtime options. The notes are explicit
  that the macros only exist under AFL++ and that `-m none` is there because
  sanitizers reserve a large virtual address space.
- **Stats**: parses a pasted AFL++ `fuzzer_stats` file into typed numbers
  (execs done/sec, paths, unique crashes/hangs, cycles, run time), `bitmap_cvg`
  and `stability` percentages, and verbatim extra keys. Malformed lines are
  reported and bounded, never fatal; over-cap input is rejected. There is no
  wall-clock read — AFL's own `run_time` is reported as given.
- **Crash dedup**: folds supplied crash-file traces through the existing
  `CrashRegistry`, so N crashing inputs become M distinct bugs. A trace makes a
  confirmed bug; a row with only a signal stays an unconfirmed lead, exactly
  like the built-in fuzzer. Rows are sorted by crash id for stable output.

Nothing is compiled, executed, read from disk or sent over a network; sandbox
returns canned stats when none are supplied. The Fuzz lab gains an "AFL++
handoff" row (target, stats paste, crash-trace JSON) and a palette entry.

Tests: `tests/test_afl_runner.py` covers harness rendering and validation,
sanitizer variants, stats normalisation/percentage/extra keys, malformed and
over-cap input, error capping, crash dedup vs distinct bugs, signal-only leads,
bad rows, deterministic plans, the sandbox canned result, the HTTP contract
(400/422) and the UI wiring.

## Next up — findings CSV export

The engagement store already computes *effective* findings (live suppressions
applied, newest CVSS re-score applied), but handing that to a client meant
copying it out of the console. This adds one read-only spreadsheet export:

- `GET /api/engagement/{id}/vulns/export` returns the CSV content, row count,
  column list and a stable download filename. Each row carries host, finding,
  effective severity, CWE, effective CVSS score/vector, live suppression
  reason + expiry, re-score audit fields (original severity, actor, time),
  module, reference and first-seen.
- Rows are severity-first (critical → info), then host and finding.
- `include_suppressed=false` returns active findings only; the default keeps
  hidden rows so the sheet explains *why* something is not in scope.
- Cells that begin `=`, `+`, `-`, `@`, tab or carriage return are prefixed
  with an apostrophe, so a banner or finding name from a scanned target cannot
  execute as a spreadsheet formula. Embedded newlines are flattened.

It is read-only and offline: no store write, password, clock, network or
model. Recon → Suppress gains an "Export CSV" button plus a palette entry.

Tests: `tests/test_findings_csv.py` covers severity ordering, the header
contract, suppression/re-score columns, active-only filtering, formula and
newline safety, empty/malformed input, filename safety, the HTTP contract
(including a password tripwire) and the UI wiring. Service coverage is 100%.

## Next up — corpus snapshot diff

A fuzz campaign wants to show what it learned between runs without shipping
the seeds themselves. `GET /api/corpus` already returns a manifest, so this
adds a pure comparison:

- `POST /api/corpus/diff` takes `before` and/or `after` — a `GET /api/corpus`
  envelope or a bare entry list. `after` defaults to the live corpus, so a
  saved baseline is enough to show seed growth.
- The result reports unique-SHA **added**, **removed** and **resized** rows,
  before/after seed counts and byte totals with `count_delta`/`bytes_delta`,
  `added_bytes`/`removed_bytes`/`resized_bytes`, unchanged count, per-side
  duplicate counts and SHA lists, and bounded per-row errors. A resized hash is
  surfaced because a content-addressed store should never resize an entry.
- Malformed rows are reported and skipped, never fatal; bad manifest shapes and
  over-cap manifests (5000 entries) are rejected. Same input → same output.

It is offline and pure: no seed blob is read, no store, socket, file, clock or
model is touched. The Fuzz-lab corpus card gains a "Diff baseline" textarea +
button (and a palette entry).

Tests: `tests/test_corpus_diff.py` covers added/removed/resized/unchanged
math, byte deltas, envelopes, duplicate rows, malformed input, error capping,
over-cap manifests, deterministic sorting and the HTTP contract (including a
`read_bytes` tripwire proving no seed bytes are read).

## Next up — offline `nmap -oX` import into an engagement

A scan you already ran should not need a second nmap run just to land in the
engagement graph. This adds an offline import path:

- `POST /api/engagement/{id}/nmap/import` takes `{xml}` and
  `POST /api/engagement/{id}/nmap/import/upload` takes a multipart file. Both
  parse with the stdlib XML parser: IPv4/IPv6 hosts, MAC/vendor, hostname,
  `osmatch`/`osclass`, and per-port state/service/product/version/extrainfo.
- The same store boundary applies as a live scan: down hosts are skipped and
  reported, out-of-scope hosts are skipped and reported, and open services are
  upserted idempotently — a second import of the same file adds nothing.
- Input is bounded (8 MiB / 20k hosts) and entity declarations are refused
  before parsing. No nmap process, socket, file read, clock or model runs.

Tests: `tests/test_nmap_import.py` covers parsing (IPv4/IPv6, missing
addresses, os fallback, non-numeric ports), malformed/oversized/entity input,
scope skipping, down-host skipping, idempotency, and both HTTP entry points
(including non-UTF-8 and oversized uploads).

## Tech debt TD-14 — `/api/health` readiness flag

`/api/health` used to answer only "is the API process alive": it returned
`status: ok` even when Metasploit was reachable but its database was dead — the
exact state where every `db_nmap` scan comes back empty. It now carries a
truthful readiness signal:

- **`ready`** is true only when Metasploit is reachable *and*
  `db.workspaces` returns a workspace. `readiness.database` reports
  `connected` / `not connected` / `sandbox`, and `readiness.reasons` explains a
  false result in one sentence.
- **`status: ok` stays liveness.** Existing monitors and container health
  checks keep working; automation that cares about usefulness can gate on
  `ready` instead of scraping `/api/capabilities`.
- **Cheap by design.** The probe does one version call and one
  `db.workspaces` call — no tool-version probes and no module-catalogue
  listing — so a frequently polled health endpoint stays cheap. Sandbox mode is
  reported ready because its deterministic stand-ins are the expected
  behaviour, not a degraded platform.

Tests: `tests/test_capabilities.py` covers ready / unreachable daemon /
reachable-without-database / empty version (no DB call) / sandbox, and
`tests/test_api.py` pins the endpoint contract (`ready: true` with a healthy
backend, `ready: false` with a dead database while `status` stays `ok`).

## Backlog F-13 — attack-surface score per host

An engagement graph answers "what exists", but an operator also needs "which
host do I work next?". This adds one deterministic 0-100 score per host, built
only from what the engagement store already knows:

- **Findings** contribute by severity (critical 25 / high 15 / medium 8 /
  low 3 / info 1), with a numeric CVSS used when present, capped at 40 so a
  noisy host cannot drown the queue. Live suppressions are honoured and the
  newest CVSS re-score is the severity that counts.
- **Open services** contribute by class — remote-admin (SSH/RDP/SMB/WinRM/VNC/
  LDAP), databases, web and other — with per-class caps and closed/filtered
  services ignored.
- **Verified logins** and **declared crown jewels** add the strongest boosts;
  recorded SMB shares add a small one. An unverified credential has no host
  association, so it adds nothing rather than pretending a login exists.
- Every contribution is returned as a named factor (`findings`,
  `open_services`, `verified_access`, `crown_jewel`, `exposed_shares`) with
  points and a short detail, plus `raw_score`, the capped `score`, a severity
  band and a summary (`hosts`, `scored`, `top`, `top_score`, per-band counts).
  Hosts sort by score descending with a stable host-name tie-break.

`GET /api/engagement/{id}/attack-surface` returns the ranking (404 for an
unknown engagement). It is read-only and offline: no request, socket, tool run,
clock or model, and no credential value is read or echoed.

Tests: `tests/test_attack_surface.py` (unit, in-memory store) covers empty
engagements, factor math, banding, CVSS/severity handling, suppressions,
closed ports, score capping, assetless hosts and deterministic ordering;
`tests/test_engagement_api.py` pins the endpoint contract and the 404.

## Backlog #41 — Hydra tuning profiles + chunked checkpoint resume

A hydra sweep against a real wordlist is slow, and one process frequently
outlives the job timeout — leaving the operator to start over. This adds two
knobs that change how the existing opt-in password attack is *scheduled*,
without changing what hydra does:

- **Tuning profiles.** `polite` (2 tasks, 2 s wait), `balanced` (6 tasks) and
  `aggressive` (16 tasks) map to hydra's `-t`/`-W` plus a per-chunk timeout.
  `GET /api/passattack/profiles` returns the catalog and the console renders it
  as a select next to the target list; the palette launch uses the selected
  value too.
- **Chunked checkpoint resume.** Passwords are split into fixed-size chunks and
  a run records each completed chunk in a 0600 `checkpoint.json` under
  `<data>/passattack/<host>-<port>-<service>/`. A relaunch with `resume: true`
  re-checks the checkpoint and skips chunks that already finished, so an
  interrupted 300 000-attempt sweep continues instead of restarting. The
  checkpoint stores chunk indices, attempt/hit **counts** and a fingerprint of
  the wordlist *shapes* only — usernames, passwords and found credentials are
  never written (found creds stay in the neighbor DB). A changed wordlist makes
  the checkpoint `stale` and the run starts clean. Finished runs delete their
  candidate chunk files, keeping only the secret-free checkpoint.
- **Offline plan.** `POST /api/passattack/plan` reports profile, chunk count,
  total/remaining attempts and the resume state (fresh/stale/resumable/
  complete) without running anything or writing candidate files — the UI logs
  the plan line before the explicit launch.
- **Honest defaults.** hydra remains opt-in, scope-checked and sandbox-canned.
  The no-wordlist fallback keeps the legacy single run so a missing list is
  reported by hydra rather than silently skipped.

Tests: `tests/test_hydra_tuning.py` covers profile resolution and validation,
deterministic/sanitised run dirs, chunk sizing, checkpoint round-trip, stale and
corrupt checkpoints, resume math, 0600 chunk files and cleanup, the plan/API
validation (422s), the offline-no-write guarantee, chunked execution with
stop-on-first, resume skipping, http-form spec preservation and legacy fallback.

## Backlog #46 — container image vulnerability ingest (offline trivy JSON)

Container-image findings usually live in a one-off trivy report that never
reaches the engagement graph. This adds a small offline ingest:

- **Normalize, dedupe, rank.** `POST /api/source/container-image-scan` accepts
  a decoded `trivy image --format json` report (or the raw text via
  `report_json`) and returns findings keyed by CVE + package + installed
  version + target, sorted CRITICAL→UNKNOWN and then by CVSS. Repeats collapse,
  unknown severities stay `UNKNOWN`, and a `max_findings` cap reports how many
  were omitted.
- **Honest summary.** Image name/ID, repo tags, OS/arch, vulnerable targets,
  package count, severity counts and fixable/total counts come from the report
  itself. No image is pulled, no registry or advisory feed is contacted, trivy
  is not run, and signatures are not verified.
- **Ledger + sandbox.** With `engagement_id`, findings are ledgered on the
  labeled host (`module=container-image`, CWE-1395, scope-enforced with
  out-of-scope hosts reported). Sandbox returns a canned report through the
  real parser. Unknown engagements are a 404; empty/invalid input is a 400.

Tests: `tests/test_image_scan.py` covers parsing, dedupe, severity ranking and
CVSS extraction, JSON-text/list inputs, caps and validation, ledger mapping,
the sandbox path, the API 400/404 cases and scope skipping.

## Backlog #52 — WebSocket frame mutation + replay

A WebSocket endpoint can accept an upgrade and still mishandle the frames
inside it. This adds a stdlib-only frame-level fuzzer that starts from one
operator-supplied payload:

- **Offline plan first.** `POST /api/ws/fuzz` emits deterministic, masked RFC
  6455 client frames: bit flips, 7/16-bit length boundaries, an oversized
  control frame, reserved opcode/RSV bits, a fragmented message, invalid UTF-8,
  a lying length header, a physically truncated frame, an unmasked client frame
  and a large data frame. A fixed mask key makes identical input produce
  identical bytes.
- **Explicit replay only.** `replay: true` opens one short-lived connection per
  case at the supplied `ws://`/`wss://` URL, performs the upgrade, sends the
  frames and records response opcode/length/SHA-256 metadata. Response payload
  bytes are never echoed, redirects are not followed, and nothing is sent in
  sandbox mode.
- **Bounded and honest.** Payloads (16 KiB), cases (64), replay cases (64),
  headers (32), timeouts (0.1-10 s) and response reads are capped. A failed
  upgrade is classified as `handshake_failed`; per-case network errors never
  abort the rest of the plan.
- **UI.** Fuzz-lab "WebSocket frames" row + palette (`wsfuzz`); replay stays
  behind an unchecked box so the default click is an offline plan.

Tests: `tests/test_websocket_fuzz.py` covers the frame codec (all three length
encodings, masked/unmasked, every truncation path), mutation specifics and
determinism, input/cap validation, a local RFC 6455 stub for data/close/
handshake-failure paths, send/connect error isolation, the API (plan, 400s,
422s, sandbox canned) and the UI/palette wiring.

## Backlog #40 — SQLmap tamper flow (dump → ledger, explicit only)

A SQL injection dump is usually a wall of text that the operator has to copy
into notes by hand. This adds an explicit, tamper-aware flow that keeps the
results structured:

- **Curated tamper checklist, never implicit.** `GET /api/sqlmap/tampers`
  returns sqlmap's own script names; `POST /api/sqlmap/tamper` runs only when
  called and rejects unknown script names with a 400.
- **Dump parsing.** `POST /api/sqlmap/dump` runs `sqlmap --dump` (optionally
  with `--tamper`, `-D`, `-T`) and parses the bordered output into
  `{database, table, columns, rows}` blocks, accepting both the compact
  `Database: X Table: Y` header and the usual two-line form.
- **Loot goes to the ledger, honestly.** Flag-shaped values become flag rows;
  user/password column pairs become credentials recorded as **unverified**
  (`service="dumped"`), so the propagation engine will never replay them.
  Scope is enforced on the labeled host, out-of-scope hosts are reported and
  skipped, and an unknown engagement is a 404.
- **Sandbox is canned.** Sandbox mode returns a deterministic two-table dump
  and still exercises the real parser/ledger path; unit tests mock the
  subprocess boundary and cover both sandbox and live branches.
- **Where it shows up.** Exploit → "SQLMap tamper + dump" card + palette
  (`sqldump`); unit + e2e `test_sqlmap*`.

## Backlog #56 — header/cookie session fuzz (auth-bypass leads)

Most session "fuzzing" is a handful of replays: remove the cookie, empty the
bearer header, swap the value for `admin`/`null`/`false`, append a role
parameter, change the carrier's case or duplicate it. The interesting part is
judging what came back. This adds an offline triage for those replays:

- **Operator-supplied observations only.** The request paste is a
  `baseline` (`status`, `authed`, `privileged`, optional `body_markers`) plus
  one row per replay (`mutation`, `kind` header/cookie/all, `carrier`, status
  and observed flags/markers). Verdicts use the explicit booleans when present
  and otherwise match `authed_marker`/`privileged_marker` against supplied
  body markers. Nothing is fetched.
- **Deterministic verdicts.** An authenticated response that survives a
  mutation becomes an `auth_bypass` finding (all carriers stripped =
  CRITICAL; one carrier removed, emptied or swapped/role-injected = HIGH;
  case/duplicate carrier = MEDIUM). Privileged content that appears after a
  mutation while the baseline was not privileged becomes a CRITICAL
  `privilege_escalation`. Rejected replays are reported as `SAFE` with the
  reason. Only the worst severity per finding is kept.
- **Honest limits.** A surviving marker is a lead, not proof: cached/client
  rendering, CSRF and state-changing replay still need a human. Marker values
  are compared and never echoed; only mutation names, carriers and observed
  flags appear in results or ledger rows.
- **Where it shows up.** `POST /api/session/fuzz` (400 empty/bad input or an
  unauthenticated baseline, 404 unknown engagement) ledgers findings on the
  labeled host scope-enforced (out-of-scope hosts skipped and reported);
  sandbox returns a canned result. Unit + API `test_session_fuzz*` cover
  marker and flag observations, every mutation class, aggregation/severity,
  validation, ledger defaults, scope skipping and the sandbox path. Offline
  only — no request, socket, process, file, clock, model or dataset bundle.

## Backlog #53 — gRPC descriptor import → method targets + payload shapes

A gRPC server that exposes reflection hands over a `FileDescriptorSet`, but the
operator still has to turn it into request shapes by hand. This adds an offline
importer that reads one operator-supplied descriptor set and produces a
reviewable, deterministic method plan:

- **Accept the real shapes.** A `FileDescriptorSet` envelope (`{"file": [...]}`),
  a bare file list, a single `FileDescriptorProto` and a
  `{"fileDescriptorSet": ...}` wrapper are all accepted as protobuf JSON.
  Invalid/empty input, a set with no services and a set with no valid methods
  are rejected with a reason.
- **Enumerate without touching the wire.** Each method becomes a sorted
  `/package.Service/Method` target with request/response types, client/server
  streaming flags and a type-shaped JSON request template. No reflection
  request is sent, no channel is opened and no `.proto` file is read.
- **Follow the descriptor graph.** Package-relative and leading-dot type refs
  resolve, nested messages/enums are indexed, maps stay `{}`, repeated message
  fields expose their element shape, and recursive messages stop at a cycle
  guard. Missing refs stay `{}` and are reported, never invented.
- **Mutation points, not example values.** Request templates use zero/empty
  values only; every immediate and nested field path is listed as a mutation
  point, with `depth` (1-5) and `max_targets` (1-500) caps and explicit omitted
  counts.
- **Where it shows up.** `POST /api/grpc/import` is fully offline with no
  ledger; the Fuzz-lab "gRPC methods" card and the palette (`grpcspec`) render
  the summary. Unit + API `test_grpc_import*` cover the accepted envelopes,
  type resolution, cycle/map/repeated shapes, filtering, caps and every
  validation path.

## Backlog #33 — SNMP community and walk hygiene

An operator who already walked an agent should not have to re-read the raw
community string and the MIB dump to see what is wrong with it. This adds an
offline audit that scores one paste:

- **What it reads.** A JSON list/object or a line form (`version=2c
  access=read-write community=public` plus numeric OID rows, including
  `snmpwalk -On` lines). Named `IF-MIB::` rows are skipped with a note.
- **What it flags.** Factory communities (the name is the finding; write
  access raises it to critical), writable communities, SNMPv1/v2c cleartext,
  SNMPv3 `noAuthNoPriv` / `authNoPriv`, and a curated set of sensitive tables
  (process, routing, TCP, USM, VACM, community). Writable objects are called
  out separately.
- **What it refuses to keep.** Any non-factory community, SNMPv3 username, and
  every varbind value is dropped before the result, the finding text, or the
  ledger row is built. The audit does not guess communities and does not send
  a packet.
- **Where it shows up.** `POST /api/snmp/audit` ledgers findings on the labeled
  host when an engagement is in scope (out-of-scope hosts are skipped). The
  Recon "SNMP hygiene" card and the palette (`snmpaudit`) render the score.
  Sandbox mode returns a canned factory-community walk.

## Backlog #59 — crash bisection to minimal trigger

A crashing input is rarely minimal: an HTTP body or pasted log line carries
headers, padding and unrelated fields, so the "12-byte trigger" story starts
with a 4 KB blob. `services/bisect.py` adds generic delta-debugging (ddmin)
that needs no local instrumented binary:

- **Offline `marker` mode.** Halve the input to the smallest substring that
  still contains the operator's marker (a crash-log token, sanitizer frame or
  magic value). Nothing is requested.
- **Opt-in `http` mode.** With `url`, shrunken candidates are replayed at that
  endpoint only, keeping the smallest input that still trips the signal (status
  `>= status_ge`, default 500, or an optional response marker). The URL is
  scheme-checked, reads are bounded and the timeout is clamped.
- **Bounded and auditable.** Every candidate is recorded in a trace (round,
  size, kept), rounds are capped, and the result reports original/minimal sizes
  plus a plain `reduced` flag — no invented reduction.
- **Honest about the signal.** An input that does not reproduce the signal is a
  400, not a silent "minimal" result; empty/oversized input and bad base64 are
  refused too.
- **`POST /api/fuzz/bisect`** accepts text or base64 input and is sandbox
  canned. Unit tests cover `ddmin` (round cap, binary marker), marker mode, a
  real local stub HTTP server for both status and response-marker signals, the
  unreachable-target case, and every API validation path.

## Backlog #54 — GraphQL introspection import → probe targets

A GraphQL API often tells you its whole field graph when asked, but turning that
into probes by hand is tedious. This adds an offline importer that reads one
operator-supplied introspection result and produces a reviewable, deterministic
probe plan:

- **Accept the real shapes.** The usual `{"data": {"__schema": ...}}` envelope,
  a bare `{"__schema": ...}` and the raw schema object are all accepted as JSON;
  invalid/empty input and non-introspection JSON are rejected with a reason.
- **What a target carries.** Sorted by operation type then field: a valid
  operation document with a type-shaped nested selection set, typed variable
  definitions plus deterministic variable values, inline nested arguments, the
  field's argument types, list/deprecated flags and the exact mutation points
  (`arg:id`, `field:user.posts.first`) an operator can mutate.
- **Honest type handling.** Scalars and enums select as leaves; input objects
  and enums get type-shaped variable defaults (never example values); unions and
  interfaces use the first declared possible type and fall back to `__typename`
  when it is missing; unknown type references stay `__typename` and are reported;
  recursive types stop at a cycle guard. Depth (1-5) and `max_targets` (1-500)
  are enforced with explicit omitted counts.
- **Endpoint, not a guess.** No host is invented: without `base_url` every
  target is `url_resolved: false` and the plan carries an explicit issue.
- **Offline only.** `POST /api/graphql/import` sends no introspection query,
  fetches nothing, opens no socket, reads no file, starts no process and touches
  no clock, model or dataset. The Fuzz-lab "GraphQL probes" row and the palette
  (`gqlspec`) render the plan; the operator still runs a probe explicitly.

## Backlog #55 — OpenAPI/Swagger import → fuzz targets

An operator who already has an API spec should not hand-copy endpoints into the
fuzzer. This adds an offline importer that turns one operator-supplied document
into a reviewable, deterministic fuzz plan:

- **Two spec generations, two formats.** OpenAPI 3.0/3.1 and Swagger 2.0 are
  accepted as JSON or YAML (JSON first, YAML fallback). Path-level and
  operation-level parameters are merged, with local `#/...` `$ref`s resolved
  through components (unresolved/cyclic refs are reported, never guessed).
- **What a target carries.** Sorted by path then method: method, URL, content
  type, a type-derived JSON body template, required/optional body fields,
  query/header/path/cookie parameters, auth requirement and scheme names,
  response codes, tags and the exact mutation points (`query:q`, `body:name`, …)
  the existing HTTP/stateful fuzzers understand.
- **Honest URL handling.** A spec server URL is used as-is, or a Swagger
  `schemes`/`host`/`basePath` is assembled; an explicit `base_url` override
  wins. Server template variables are left untouched and targets are marked
  `url_resolved: false` instead of inventing a host. Bodies are type-shaped
  templates, never example values.
- **Bounded + deterministic.** Paths and methods are sorted, multiple
  operations on the same path are all kept, `include_methods` narrows the set,
  and `max_targets` (1-500) caps the list with an explicit omitted count.
  Duplicate operation ids, remote refs, empty base URLs and non-path keys are
  reported as issues rather than silently dropped.
- **Safe by construction.** `POST /api/openapi/import` is fully offline: no
  fetch, socket, process, file read, clock, model or dataset bundle, and no
  ledger — the operator still chooses a target and runs the fuzzer explicitly.
- **UI.** Fuzz-lab "OpenAPI targets" row + palette entry show the operation /
  target / parameter / auth counts, the first three targets and any issues.

Tests: `tests/test_openapi_import.py` (unit + API, fully offline) covers
OpenAPI 3.1 and Swagger 2.0 YAML, local refs, path filling, body/parameter
extraction, auth inheritance, base-URL override, method filtering, target caps,
missing/template base URLs, unresolved and cyclic refs, duplicate operation
ids, invalid documents/options and the UI/palette wiring.

## Backlog #38 — SharpHound JSON ingest → graph overlay

BloodHound collection output is a pile of JSON that normally only BloodHound CE
can render. This adds an offline ingest that turns a pasted collection into the
same node/edge graph the existing path overlay already understands:

- **Two collector shapes.** Each document may be a SharpHound envelope
  (`{"meta": {"type": "users"}, "data": [...]}`) or a category-keyed mapping
  (`{"users": [...], "computers": [...]}`); both `sessions`/`localadmins` files
  and the nested `Sessions`/`LocalAdmins` arrays are accepted. Inputs are
  already-decoded JSON, never a file path.
- **Objects and edges.** Users, computers, groups, OUs, GPOs, domains and
  containers become typed nodes, with membership, sessions, local-admin/RDP/
  PS/DCOM access, containment, delegation and ACL grants as directed edges.
  Deny ACEs are skipped and read-only rights stay non-traversable.
- **High-value targets.** Domains, well-known admin groups (Domain Admins,
  Enterprise Admins, …), `admincount` principals, domain controllers and the
  Domain Controllers OU are marked high value so deterministic BFS finds the
  paths that matter.
- **Overlay + ledger.** `POST /api/bloodhound/ingest` returns the graph,
  shortest paths and findings, reusing `services/bloodhound_overlay.py` for all
  path logic. High-value paths are ledgered on the labeled host only when the
  engagement scope allows it; out-of-scope hosts are skipped and reported.
  Sandbox mode returns a deterministic canned ingest.
- **Safe by construction.** No collector process, BloodHound CE/Neo4j call,
  export file read, socket, clock, model or dataset bundle. No password, secret
  or token is accepted, echoed or hashed.

Tests: `tests/test_bloodhound_ingest.py` (unit + API, fully offline) covers
both document shapes, relation files, ACL/delegation/containment edges,
high-value inference, path findings, ledger mapping/dedupe, malformed-input
issues and caps, sandbox determinism, unknown-engagement 404 and scope
enforcement.

## Backlog #47 — Docker socket guard

A reachable container-runtime socket is root for the host, but it is easy to
forget which analysis container was given `/var/run/docker.sock` and why. This
adds a deterministic exposure audit that pairs every signal with the hardening
step that removes it:

- **Two honest inputs.** An operator-supplied snapshot (audits another machine
  offline) or a read-only local probe that only `stat`s well-known
  Docker/containerd/podman socket paths, checks this process's group ids and
  reads `DOCKER_HOST`/`DOCKER_TLS_VERIFY`. Nothing opens a socket, calls the
  daemon API, runs a container or reads `daemon.json`.
- **What it flags.** A reachable socket is HIGH; a world-writable socket is
  CRITICAL (`CWE-732`); a non-socket at a well-known daemon path is LOW; and an
  unauthenticated wildcard TCP `DOCKER_HOST` or daemon listener is CRITICAL
  (`CWE-306`, loopback-with-TLS stays MEDIUM). `docker`-group membership is
  HIGH (`CWE-269`, root-equivalent).
- **Policy, not just severity.** Every finding carries a concrete step — drop
  the mount, proxy the socket, tighten to `root:docker 0660`, leave the
  daemon group, or require mutual TLS — plus recommendations and a transparent
  0-100 score.
- **Secret hygiene.** A `DOCKER_HOST` may embed `user:password@`; userinfo is
  stripped before the value is returned, echoed in a finding or ledgered.
- **API + ledger.** `POST /api/docker/guard` (400 bad snapshot, 404 unknown
  engagement) records findings on the labeled host only when in scope; sandbox
  returns canned data. Container card row + palette entry.
- **Safe by construction.** No daemon call, container launch, socket open,
  daemon.json read, process or clock. The local probe hooks are injectable, so
  tests never depend on the CI host's sockets.

Tests: `tests/test_docker_guard.py` (unit + API, fully offline) covers snapshot
normalization/limits, exposed/world-writable/unexpected sockets, group
membership, TCP severity bands (wildcard/loopback/TLS), userinfo scrubbing,
daemon-host dedupe, score/count rollups, the injected local probe (symlink
dedupe, absent paths, env), ledger mapping/dedupe, sandbox determinism,
unknown-engagement 404 and scope enforcement.

## Backlog #62 — Coverage import: llvm-cov HTML / lcov → badge

Coverage is the number that tells an operator whether a fuzz run is worth
anything, but it usually lives in a generated HTML tree or an lcov file that
never reaches the console. This adds a deterministic, read-only importer:

- **Two honest inputs, one at a time.** An `llvm-cov show --format=html` index
  page (summary table, including `TOTALS`, columns matched by header so extra
  metrics are ignored) or an lcov `.info` tracefile (`SF`/`DA`/`FN`/`FNDA`/
  `LF`/`LH`/`BRDA`/`BRF`/`BRH`, explicit counters preferred, duplicate paths
  merged).
- **Badge, not a gateway.** Line coverage becomes a shields.io-shaped badge
  (`brightgreen` ≥90, `green` ≥80, `yellow` ≥70, `orange` ≥60, else `red`;
  no line data is `lightgrey`). An optional 0-100 `threshold` adds a
  pass/fail gate with a reason — nothing is blocked or uploaded.
- **Per-file truth, capped.** Files are sorted by path, each carries
  lines/functions/branches/regions with hit/found/percent/display, and the
  worst covered file is called out. A metric with zero discovered items is
  `n/a`, never a fake 100%, and the file list is capped at 500.
- **Safe by construction.** The report text is operator-supplied: no
  llvm-cov/lcov execution, file read, socket, process, clock, model or dataset
  bundle. Both inputs at once is a 400 rather than a double count.
- **UI.** Fuzz-lab "Coverage badge" row + palette entry render the colour
  badge, line ratio, worst file and gate result.
- **API.** `POST /api/coverage/import` returns totals, files, badge, gate,
  summary, issues and limitations (fully offline, no ledger).

Tests: `tests/test_coverage_import.py` (unit + API, fully offline) covers lcov
counters, derived counts, duplicate-path merge, HTML `TOTALS` vs summed rows,
header/column tolerance, entities, badge bands, gate pass/fail/n-a, label
trimming, file cap, input validation and the UI/palette wiring;
`tests/e2e/test_coverage_ui.py` drives the card in the browser.

## Backlog #49 — Offline Terraform/IaC misconfiguration scan

A misconfigured plan is a real vulnerability before anything is deployed, but
reviewing HCL by eye misses the same handful of mistakes every time. This adds a
deterministic, read-only scan over infrastructure code the operator already has:

- **Network exposure.** `0.0.0.0/0`/`::/0` security-group ingress is HIGH;
  admin ports (SSH/RDP/WinRM), `protocol = "-1"`/`all` and a full port range
  make it CRITICAL. VPC/route `cidr_block = "0.0.0.0/0"` (normal for a default
  route) is not flagged unless it sits on a security-group resource.
- **Storage exposure.** Public-read and public-write bucket ACLs, disabled
  public-access-block switches, `publicly_accessible = true` databases,
  `storage_encrypted = false`/`encrypted = false` and automatic public IPs.
- **Identity exposure.** Wildcard IAM `Action: "*"` and wildcard
  `Principal: "*"` (including the `"AWS": "*"` form).
- **Hardening.** Disabled deletion protection and literal secrets in
  password/token/key-style attributes.
- **Safe by construction.** Secret values are never accepted, echoed, hashed or
  stored; findings carry the key name, resource and file/line only. No
  `terraform plan/apply`, provider call, socket, process, file read or clock.
- **Ledger + score.** `POST /api/source/iac-scan` returns parsed files,
  severity-sorted findings, counts, a 0-100 risk score and honest limitations.
  With `engagement_id`, findings are recorded on the labeled host only when it
  is in scope; out-of-scope hosts are skipped and reported. Sandbox returns
  canned data.

Tests: `tests/test_iac_scan.py` (unit + API, fully offline) covers bundle/file
normalization, open-ingress severity (admin/all-protocol/full-range), IPv6,
private CIDR and route false positives, ACLs, public-access blocks, databases,
encryption, public IPs, wildcard IAM, deletion protection, secret shapes and
reference exclusions, secret-value non-echo, ordering, dedupe, ledger mapping,
sandbox determinism, unknown-engagement 404 and scope enforcement.

## Backlog #51 — S3 bucket policy linter

Public buckets are a recurring, high-impact cloud finding, but reviewing a
policy by eye is slow and easy to get wrong. This adds a deterministic,
read-only lint over policies and ACLs the operator already captured:

- **Anonymous vs any-account exposure, separated.** `Principal: "*"` is
  reported as public; `Principal: {"AWS": "*"}` as any-AWS-account (one notch
  lower). Read actions are HIGH, write/delete or `s3:*`/`*` are CRITICAL.
- **Only real restrictions count.** `aws:SourceVpce`/`aws:SourceVpc`,
  `aws:PrincipalOrgID`/`aws:PrincipalAccount`/`aws:PrincipalArn` and a specific
  `IpAddress`/`aws:SourceIp` range suppress a finding. A `0.0.0.0/0` range,
  `aws:SecureTransport`, or a negative operator (`StringNotEquals`) does not —
  the statement is still exposure.
- **ACLs and NotPrincipal.** `AllUsers` grants are public (write CRITICAL, read
  HIGH); `AuthenticatedUsers` grants are open to any AWS account; an Allow that
  relies on `NotPrincipal` is flagged MEDIUM.
- **Public access block is honoured.** Exposure neutralised by
  BlockPublicPolicy/RestrictPublicBuckets or BlockPublicAcls/IgnorePublicAcls is
  reported as a LOW "remove it anyway" finding and does not lower the score.
- **Safe by construction.** Policies, conditions and resource ARNs are never
  echoed; findings carry the bucket name, principal class, action class and
  statement count only. No S3/STS/IAM endpoint, bucket listing, object read,
  file, socket or wall clock is touched.
- **Ledger + score.** `POST /api/source/s3-policy-lint` returns per-bucket
  verdicts, severity-sorted findings, counts, a 0-100 score and
  recommendations. With `engagement_id`, findings are recorded on the labeled
  host only when it is in scope; out-of-scope hosts are skipped and reported.
  Sandbox returns canned data.

Tests: `tests/test_s3_policy_lint.py` (unit + API, fully offline) covers
anonymous/any-account read-write classification, wildcard actions, restrictive
and weak conditions, Deny/NotPrincipal handling, ACL group grants, public-access
block neutralisation, JSON-string policies, case-insensitive keys, input
validation, severity ordering, score floor, deduped ledger mapping without
policy content, sandbox determinism, unknown-engagement 404 and scope
enforcement.

## Backlog #60 — PCAP → deterministic fuzz seeds + opt-in replay

Captured traffic is the most realistic seed corpus an operator already has, but
turning a capture into fuzz inputs usually means a tshark/scapy detour. This
adds a dependency-free path from a pasted pcap to replayable seeds:

- **Stdlib reader, honest limits.** Classic pcap only (both endiannesses,
  micro/nanosecond), Ethernet with 802.1Q, Linux cooked SLL and raw IPv4/TCP.
  IPv6, UDP, ICMP and pcapng are skipped and reported — never silently mangled.
- **Flows, not frames.** Directed TCP flows are reassembled in sequence order;
  retransmits and overlaps are dropped, gaps are joined from the bytes actually
  observed, and packet/flow/payload caps are explicit.
- **Deterministic seeds.** Each unique payload becomes a seed (base64 + size +
  SHA-256); identical payloads across flows dedupe to one seed, so the same
  capture always yields the same list.
- **Replay is explicit and lab-only.** `replay: true` sends one chosen seed
  verbatim over TCP to the operator's `replay_host:replay_port`, records a
  bounded response excerpt and never runs in sandbox mode. Parsing itself does
  no network I/O and uploads nothing.
- **One endpoint.** `POST /api/pcap/seeds` takes base64 pcap; bad base64,
  malformed/truncated pcaps, an unsupported link type, a missing replay target
  or an unknown `seed_sha` are 400/404 errors. Sandbox returns canned data after
  validating the input.

Tests: `tests/test_pcap_seeds.py` (unit + API, fully offline) covers
endianness/precision, VLAN/SLL/raw link types, out-of-order reassembly,
retransmit and cross-flow dedupe, sequence gaps, malformed frames, caps,
base64 input handling, sandbox determinism, validation errors and a live
loopback replay stub.

## Backlog #50 — IAM access-key hygiene

Long-lived cloud keys are a quiet, high-impact finding: they rarely appear in a
network scan, but one leaked key is the whole account. This adds a read-only
hygiene audit over access-key metadata the operator already has:

- **Rotation, measured.** Every age is relative to an explicit `as_of`
  timestamp, so the result is deterministic and reproducible in a report. Active
  keys older than the rotation window (90 days by default) are HIGH findings.
- **Idle keys, not assumptions.** Never-used keys and keys last used longer
  than `unused_days` ago are MEDIUM findings; inactive keys still present are a
  LOW cleanup finding.
- **Root keys stand out.** An access key on the root account is CRITICAL
  regardless of age, with the delete-and-use-roles recommendation attached.
- **Safe by construction.** Only key metadata is read. Key ids are masked to
  `first4••••last4` in verdicts, findings, ledger rows and exports; supplied
  `secret`/`token`/`password` fields are ignored, and no IAM/STS/CloudTrail
  endpoint, file, socket or wall clock is touched.
- **Ledger + score.** `POST /api/source/iam-key-hygiene` returns per-key
  verdicts, findings sorted by severity, a 0-100 score and recommendations.
  With `engagement_id`, findings are recorded on the labeled host only when it
  is in scope; out-of-scope hosts are skipped and reported. Sandbox returns
  canned data.

Tests: `tests/test_iam_key_hygiene.py` (unit + API, fully offline) covers
masking, input validation, stale/never-used/idle/inactive/root findings,
threshold edges, severity ordering, score floor, deduped ledger mapping,
sandbox determinism, unknown-engagement 404 and scope enforcement.

## Backlog #32 — Engagement compare/diff across runs

Two engagements are two points in time; the operator needs the story between
them. This adds a read-only diff that answers "are we better or worse than last
week?" without re-reading both reports:

- **One diff, every category.** Hosts, services (added/removed/changed version),
  findings (added/cleared/re-rated), verified credentials and crown jewels are
  reduced to deterministic added/cleared/changed rows. Services compare by
  host+port, findings by host+name, objectives by host+label.
- **Paths as a trend, not a leak.** Attack paths are reduced to counts, best
  score and footholds for each side plus their delta. Path payloads carry
  credential material, so the diff never repeats them.
- **Credentials stay masked.** Accounts are identified by user + service only.
  Passwords are never copied into the diff, a log line or the markdown export,
  even though both snapshots contain them.
- **One endpoint.** `GET /api/engagement/{id}/compare/{other_id}` returns JSON,
  or `fmt=md` for a handoff-ready note. Unknown engagements are a 404; both
  sides are only read, never mutated.

Everything is offline and deterministic: no request, socket, file, clock,
model or dataset bundle.

Tests: `tests/test_engagement_compare.py` (unit + API, fully offline) covers
added/cleared/changed rows, identical snapshots, path deltas, password
non-disclosure in JSON and markdown, unknown-engagement 404 and route ordering.

## Backlog #30 — Session post-exploit recon pack

A foothold produces a pile of pasted command output and no structured record.
This turns *operator-supplied* session output into one deterministic recon pack:

- **Identity and facts.** `sysinfo`/`systeminfo`, `hostname`, `getuid`/`whoami`
  and `id` are normalized into user/domain, root/SYSTEM/admin kind, hostname,
  OS, architecture and domain. Linux `uid=0` and Windows `NT AUTHORITY\SYSTEM`
  both resolve to a privileged identity.
- **Network and processes.** `ipconfig`/`ifconfig`/`ip addr` and `arp` yield
  deduped addresses and peers (masks/broadcast halves are dropped), while
  `ps`/`tasklist` matching flags known endpoint-agent names. A missing EDR match
  is an explicit LOW lead, not a claim of absence.
- **Masked loot + timeline.** Loot rows carry a kind (`credential`, `hash`,
  `key`, `token`, `flag`, `share`, `note`) and labels only. Secret values are
  never accepted: a `value`/`password`/`secret`/`token`/`hash` field is ignored
  and reported as an issue without being echoed. Environment variables are
  reported by *name* only. Events sort by supplied timestamps with a stable
  sequence tie-break.
- **Ledger.** `POST /api/source/session-recon` records credential/secret
  exposure, persistence and telemetry-gap findings on the labeled host only
  when the engagement scope allows it; out-of-scope hosts are skipped and
  reported. Sandbox mode returns a deterministic canned result.

Everything is offline: no session, command, process, file, socket, clock,
model or dataset bundle.

Tests: `tests/test_session_recon.py` (unit + API, fully offline) covers section
normalization, Windows/Linux identity and facts, network/broadcast parsing,
masked loot and secret-value rejection, timeline ordering, ledger dedupe,
sandbox canned data, scope enforcement and the 400/404 contracts.

## Backlog #31 — Engagement timeline (scan → creds → access → objectives)

The engagement store already knew *what* happened but not *when*. This turns
its existing timestamps into one read-only chronology:

- **One event stream.** Engagement creation, host/service first-seen,
  credentials recorded/verified, credential→host access, attempt results,
  findings, shares, coverage passes and crown-jewel declarations become
  normalized events, sorted by stored time with a stable same-second
  tie-break (never a guessed ordering).
- **Phases, milestones, gaps.** Events are bucketed into recon / access /
  lateral / objective / review, the first event of each story beat is a
  milestone, and the longest quiet periods are reported so a sparse
  engagement is obvious rather than implied.
- **No secrets.** Credential passwords are never copied into an event, a
  count, a log line or an export — only the user, service, host and verdict.
- **API + handoff.** `GET /api/engagement/{id}/timeline` returns JSON
  (`limit` keeps the newest N, with `truncated` stated) or `fmt=md` for a
  markdown handoff. The Score tab gains a timeline card and the command
  palette two entries; an unknown engagement is 404.

Everything is offline and read-only: no request, socket, process, file,
clock, model or dataset bundle.

Tests: `tests/test_engagement_timeline.py` (unit + API, fully offline) covers
timestamp normalization, deterministic ordering and phases, truncation,
markdown rendering, store projection, the no-password contract, and the
HTTP 404/422 contracts.

## Backlog #39 — offline XSS catch/replay lab

Reflected, stored and DOM XSS are usually demonstrated with an alert box, which
says nothing about impact. This adds a lab-only catch/replay triage path over
evidence the operator already collected:

- **Catcher plan.** `services/xss_lab.py` validates that the callback is a
  lab-only host (loopback, private range or `.localhost`/`.test`/`.local`/
  `.internal`), refuses public callbacks and credentials embedded in the URL,
  and derives a stable per-run marker. h4k ships no XSS payload.
- **Capture triage.** Supplied captures are classified as reflected, stored or
  DOM; rows whose marker does not match the plan are rejected instead of
  inflating the result. Cookie *names* and token *kinds* become findings for
  script-readable session cookies, other application cookies and token
  material. Values are never accepted, stored or echoed.
- **Replay.** An operator-run replay is classified as confirmed/rejected/
  inconclusive from status, authenticated flag and role, with a receipt-only
  five-step replay plan; nothing is sent by h4k.
- **Ledger.** `POST /api/source/xss-lab` records findings on the labeled host
  only when the engagement scope allows it; out-of-scope hosts are skipped and
  reported. Sandbox mode returns a deterministic canned result.

Tests: `tests/test_xss_lab.py` (unit + API, fully offline) covers the
lab-host/URL guards, marker mismatch rejection, cookie/token masking, replay
outcomes, ledger dedupe, sandbox canned data and scope enforcement.

## Backlog #37 — CVSS re-score with an audit trail

Severity in the engagement store is a snapshot, but a real finding often needs
an operator's judgement. This adds an auditable re-score path rather than a
silent edit:

- **Exact v3.1 scoring.** `services/cvss.py` implements the FIRST base-score
  formula (round-up included) and is exercised against published vectors
  (Log4Shell 10.0, scope-changed 9.8, …).
- **Honest v4.0 handling.** CVSS:4.0 base vectors are parsed and validated,
  but their score must be operator-asserted: the v4 macro-vector tables are
  not reproduced from memory, and a guessed score would be worse than none.
- **Append-only overrides.** `POST /api/engagement/{id}/vulns/override` writes
  a new `vuln_overrides` row (host, finding, old → new severity, vector, score,
  rationale, actor, timestamp) and never touches the `vulns` row.
  `GET .../vulns/overrides` returns the full history newest-first, and
  `GET .../vulns/effective` applies the newest override while keeping the
  original severity plus the existing suppression annotation.
- Out-of-scope hosts, unknown findings, missing rationale/vector and invalid
  vectors are refused with 400; an unknown engagement is 404.

Tests: `tests/test_cvss.py` (scoring + store audit trail) and API coverage in
`tests/test_engagement_api.py`, all offline with no network, model, clock or
dataset.

## Backlog #36 — CPE auto-correlate (banner → CPE → CVE)

`GET /api/cpe/correlate` turns the service/product/version/vendor fields nmap
already fingerprints into a canonical CPE 2.3 name and reuses the scan
pipeline's banner-aware, version-checked matcher for the CVE list:

- A curated identity table maps common products to their real CPE vendor and
  product (`OpenSSH` → `openbsd:openssh`, `Apache httpd` → `apache:httpd`,
  `MySQL` → `oracle:mysql`, …). Unknown products fall back to a slug of the
  supplied name rather than guessing an unrelated vendor, and the reply says
  so in `limitations`.
- Version strings are normalised to a clean token (`v2.4.49 (Ubuntu)` →
  `2.4.49`) or left as the CPE wildcard `*` when absent.
- Because correlation goes through `CveDb.match_service`, results match a real
  scan: a patched vsftpd 3.0.3 is not flagged with the 2.3.4 backdoor, Apache
  2.4.50 does not match the 2.4.49 path-traversal CVE, and every hit carries
  the matcher's `version_verified` flag. An unversioned banner stays a lead
  (`version_verified=false`), never a confirmed finding.
- The Recon pane gains a **CPE correlate** card (service/product/version) and
  a command-palette entry. Nothing is requested; the endpoint is read-only and
  offline.

Tests: `tests/test_cpe.py` (unit + API, fully offline) and
`tests/e2e/test_cpe_ui.py`.

## Backlog #100 — one-click 5-minute talk seed (demo-seeder half)

Backlog #100 asked for a nightly autopilot *and* a one-click talk seed. The
cron/run-ledger half already ships in `services/nightly.py` +
`routers/automation.py`; this change adds the missing demo seeder.

- `POST /api/automation/demo-seed` (sandbox mode only, `H4K_SANDBOX=1`) reuses
  `services.sandbox.seed_engagement` to create the canned estate — three hosts,
  two verified credentials that pivot to the domain controller, and one crown
  jewel — then returns a counts-only summary plus a deterministic eight-step,
  five-minute run sheet.
- Every run-sheet step names the workspace, ops phase and real UI control it
  uses, so it is a walkthrough of the shipped console rather than a separate
  script. `demo_seed.render_markdown()` renders the same sheet for copy/paste.
- The route is refused outside sandbox mode: a live deployment can never
  silently acquire invented hosts or findings. Credential values stay in the
  engagement store; the run sheet and response carry counts only.
- The Operations → Nightly pane gains a **Seed 5-min demo** button (with a
  command-palette entry) that seeds, activates the scope and prints the sheet.

Tests: `tests/test_demo_seed.py` (unit + API, fully offline — no request,
socket, subprocess, clock, model or dataset).

## Backlog #99 — fuzz workbench: dictionary + encoder + regex tester

A pure string workbench for authoring fuzz runs, with no request, socket,
process, file, clock, model or dataset:

- **Dictionary builder** (`POST /api/fuzz-workbench/dictionary`) merges supplied
  entries and newline text with seven curated preset sets (boundary, command,
  format, path, SQL, XML, XSS). Output is sorted and deduped, capped at 500
  entries / 512 bytes each / 64 KiB total, and reports `duplicates`, `blank`,
  `rejected`, `truncated` and byte counts so a wordlist is reproducible and
  bounded.
- **Encoder** (`POST /api/fuzz-workbench/encode`) applies base64, base64url,
  URL, hex, HTML, unicode and JSON encodings independently or as an ordered
  chain. `POST /api/fuzz-workbench/jwt` builds a JWT from supplied header and
  payload JSON, unsigned (`none`) or HMAC signed (HS256/384/512). The signing
  key is used once for the HMAC and is never returned.
- **Regex tester** (`POST /api/fuzz-workbench/regex`) compiles an
  operator-supplied pattern with named flags (i/m/s/x/a) and returns matches,
  capture groups, named groups and `{start,end}` highlight spans over sample
  text and/or dictionary entries, with per-entry match counts. Input, match and
  entry counts are capped; invalid patterns are a 400.
- `GET /api/fuzz-workbench` lists presets, encodings, JWT algorithms, flags and
  caps. Everything is offline and unledgered; sandbox mode is identical.

Tests: `tests/test_fuzz_workbench.py` (unit + API, 100% service coverage, fully
offline).

## Backlog #97 — web logic pack: IDOR/race/price + takeover + hijack + JS harvester

`POST /api/source/web-logic-audit` audits operator-supplied business-logic and
asset-hygiene evidence offline. IDOR checks flag a cross-tenant object read, an
anonymous read and an accepted predictable (sequential/numeric) identifier.
Race checks flag concurrent duplicate successes (success counts or 2xx status
lists), a concurrent write without an idempotency key and an observed
check-then-act window. Price checks flag a negative/zero amount or quantity, a
trusted client-supplied total that disagrees with the authoritative one, coupon
stacking and a currency mismatch. Subdomain-takeover checks flag a dangling
CNAME (unresolved or NXDOMAIN), a claimable target matched against a curated
SaaS suffix table (GitHub Pages, Heroku, S3, Azure, Netlify, Vercel, Fastly,
Shopify, …) and a parked/for-sale target. Broken-link hijack checks flag an
active include (script/iframe/form/object/embed) on an expired/unregistered
domain, a parked target, an external script without SRI and a dead link. The JS
harvester flags a public source map, shipped secret *kinds* (canonical labels
only — values are never accepted or echoed), leaked internal endpoint counts
and debug flags. Every result ships the static IDOR/race/price test-template
checklist. With `engagement_id`, findings are ledgered on the labeled host
scope-enforced (out-of-scope hosts skipped and reported); sandbox returns a
canned result. Nothing sends a request, resolves DNS, opens a socket, starts a
process, reads a file, touches the clock, calls a model or bundles a dataset.
Tests: `tests/test_web_logic_pack.py` (unit + API, 100% service coverage, fully
offline).

## Backlog #96 — web injection pack: SSTI + XXE + deser index + SSRF + allowlist

`POST /api/source/web-inject-audit` audits operator-supplied web-injection
evidence offline. SSTI checks accept a rendered arithmetic marker, an
out-of-band callback, a timing delta (3x and >=2s over baseline) and a
template-engine error signature (Jinja2, Django, Twig, Freemarker, Velocity,
Smarty, Mako, Thymeleaf, ERB, Handlebars) without echoing the error. XXE checks
cover an in-band file marker, an out-of-band callback, a parser error that
mentions DTD/entity handling and an accepted `DOCTYPE`. A curated
deserialization index maps a stated stack (Java, Python, PHP, .NET, Ruby, Node,
YAML) to sink classes and remediation hints — hints only, no gadget or payload —
while supplied rows flag native formats accepted by a sink and magic-prefix
leads (`aced0005`, `8004`, `0408`). SSRF checks flag metadata markers, internal
reachability, followed redirects and dangerous URL schemes; the allowlist tester
canonicalises candidate hosts without DNS and flags userinfo, subdomain/prefix,
percent-encoding, unicode-dot, backslash and decimal/octal/hex IPv4 confusions
that a naive `contains` check would accept. With `engagement_id`, findings are
ledgered on the labeled host scope-enforced (out-of-scope hosts skipped and
reported); sandbox returns a canned result. Nothing sends a request, opens a
socket, starts a process, reads a file, touches the clock, calls a model or
bundles a dataset; body content is never captured or echoed. Tests:
`tests/test_web_inject_pack.py` (unit + API, 100% service coverage, fully
offline).

## Backlog #98 — cache deception + host-header poisoning audit

`POST /api/source/cache-host-audit` audits operator-supplied cache and
host-header observations offline. Cache-deception checks flag a static-suffixed
variant of an authenticated/sensitive path served from cache (`cache_status`
`HIT`), dynamic HTML/JSON/text returned under a static extension, cacheable
authenticated responses missing `no-store`/`private`/`no-cache` or a
`Cookie`/`Authorization` `Vary` key, and sensitive responses marked `public` or
`max-age`. Host-header checks flag an attacker-controlled `Host` that is
reflected in the body/redirect, an unknown host accepted with a non-error
status, a reflected host in a cacheable/HIT response (cache poisoning) and a
client-supplied `X-Forwarded-Host` that is trusted or reflected. Every path,
status, header, cache marker and body flag is supplied by the operator; body
content is never captured or echoed. With `engagement_id`, findings are
ledgered on the labeled host scope-enforced (out-of-scope hosts skipped and
reported); sandbox returns a canned result. Nothing sends a request, opens a
socket, starts a process, reads a file, touches the clock, calls a model or
bundles a dataset. Tests: `tests/test_cache_host_pack.py` (unit + API, 100%
service coverage, fully offline).

## Backlog #95 — web headers + cookies + CORS audit

`POST /api/source/web-headers-audit` audits operator-supplied HTTP response
metadata offline. It performs Lighthouse-style security-header checks (CSP,
HSTS on HTTPS, `X-Content-Type-Options`, frame protection via
`X-Frame-Options` or a CSP `frame-ancestors` directive, `Referrer-Policy` and
`Permissions-Policy`), flags weak values (`unsafe-inline`/`unsafe-eval`, a
non-`nosniff` content-type option, an invalid frame option, an unsafe referrer
policy, HSTS `max-age` below 180 days) and banner/version disclosure. It parses
`Set-Cookie` lines or structured cookie rows and flags missing `Secure`
(HTTPS), missing `HttpOnly`, missing `SameSite`, `SameSite=None` without
`Secure` and `__Secure-`/`__Host-` prefix violations; cookie values are never
echoed. CORS observations are checked for wildcard-plus-credentials, reflection
of the operator-supplied `Origin` canary, a `null` origin allowance, wildcard
methods and a missing `Vary: Origin`. With `engagement_id`, findings are
ledgered on the labeled host scope-enforced (out-of-scope hosts skipped and
reported); sandbox returns a canned result. Nothing sends a request, opens a
socket, starts a process, reads a file, touches the clock, calls a model or
bundles a dataset. Tests: `tests/test_web_headers_audit.py` (unit + API, 100%
service coverage, fully offline).

## Backlog #94 — endpoint telemetry pack: Sysmon + Velociraptor + osquery + Wazuh

`POST /api/source/endpoint-telemetry` audits operator-supplied endpoint
telemetry deployment metadata offline. It lints a lab-only Sysmon config
(pasted XML or a structured event list) for missing high-value event IDs
(process create, network connect, image load, remote thread, process access,
file create, registry, DNS), broad exclusions (`*` or a whole
`C:\Windows\*`/`C:\Program Files\*`/`C:\Users\*` tree) and disabled hashing;
validates a requested Velociraptor artifact set against a curated list and
returns a plan that is never executed; normalizes osquery agent rows and flags
stale agents and out-of-date versions; normalizes Wazuh agent rows and flags
disconnected, never-connected, pending and out-of-date agents; and
cross-checks the two inventories for hosts present in one fleet but missing
from the other. Staleness uses operator-supplied day counts, never the wall
clock. With `engagement_id`, findings are ledgered on the labeled host
scope-enforced (out-of-scope hosts skipped and reported); sandbox returns a
canned result. Nothing deploys Sysmon, runs Velociraptor, queries osquery,
contacts Wazuh, reads a file, opens a socket, starts a process, calls a model
or bundles a dataset. Tests: `tests/test_endpoint_telemetry.py` (unit + API,
100% service coverage, fully offline).

## Backlog #93 — AD domain audit pack: ADCS + tickets + DCSync + LAPS + GPO

`POST /api/source/ad-domain-audit` is the offline counterpart of the live
read-only LDAP audit (`services/ad_audit.py`): the operator pastes metadata a
lab collector already produced and gets deterministic findings without a
domain-controller connection. It covers ADCS ESC1-ESC8 from supplied template
and CA flags (enrollee-supplied subject, Any Purpose EKU, enrollment agent,
writable template/CA objects, EDITF_ATTRIBUTESUBJECTALTNAME2, delegated CA
management, HTTP+NTLM enrollment); ticket-forge signals (RC4 service tickets,
SID history, out-of-policy lifetimes, aged krbtgt); DCSync-capable
non-domain-controller principals holding both replication rights; LAPS
disabled/stale rotation and over-broad readers; and a GPO lint for autologon
credentials, `cpassword`, AlwaysInstallElevated, WDigest, LM compatibility,
lockout/UAC and writable logon scripts. Password and cpassword values are
never echoed or ledgered. With `engagement_id`, findings are ledgered on the
labeled host scope-enforced (out-of-scope hosts skipped and reported); sandbox
returns a canned result. Nothing binds to LDAP/SMB, runs certipy/BloodHound/
nmap, reads a file, opens a socket, touches the clock, calls a model or
bundles a dataset. Tests: `tests/test_ad_domain_pack.py` (unit + API, 100%
service coverage, fully offline).

## Backlog #90 — IoT/OT pack: creds + Modbus/S7 + BACnet/MQTT + CoAP/SIP

`POST /api/source/iot-ot` normalizes operator-supplied IoT/OT observations
offline. Device metadata and credential candidates are matched against a small
curated default-credential table (passwords are only compared in memory and
never echoed or ledgered); Modbus and S7 requests are validated read-only with
writes refused; BACnet objects/subscriptions and MQTT subscriptions/messages
are ingested passively (payloads ignored); CoAP discovery is GET-only and SIP
enumeration is opt-in OPTIONS-only. Every network-facing step goes through a
pluggable `ProbeRunner` whose only shipped implementation is a receipt-only
stub that never opens a socket, reads a file or touches the clock. With
`engagement_id`, default logins, exposed OT protocols and anonymous
brokers/services are ledgered on each finding host scope-enforced
(out-of-scope hosts skipped and reported); sandbox returns a canned result.
Tests: `tests/test_iot_ot_pack.py` (unit + API, 100% service coverage, fully
offline).

## Backlog #89 — binary triage: YARA + ClamAV + Ghidra + capa + firmware

`POST /api/source/binary-triage` normalizes operator-supplied sample metadata
into one deterministic triage record per loot/sample: YARA match metadata
(rule/namespace/tags/severity), ClamAV/AV detections, Ghidra-style
format/architecture plus function/import lists, capa capabilities with
optional ATT&CK tags, and binwalk-style firmware entries with supplied SBOM
components and secret findings. It derives coarse capability tags from a small
curated import/function/capa table and rolls up deduped SBOM components. Secret
values are ignored and never echoed or ledgered. Tool execution is behind a
pluggable `TriageRunner`; the only shipped runner is a receipt-only stub that
runs nothing, and no sample is read. With `engagement_id`, YARA/AV hits,
medium+ capabilities, high-severity capa records and firmware secrets are
ledgered on the labeled host scope-enforced (out-of-scope skipped and
reported); sandbox returns a canned firmware sample. Tests:
`tests/test_binary_triage.py` (unit + API, fully offline).

## Backlog #66 — multi-lang SAST: Go + Rust

`POST /api/source/sast/multilang` runs a 10-rule source→sink pack over
pasted Go and Rust (6 Go: `os/exec` command building, `database/sql`
string queries, `template.HTML` escape bypass, `os` path opens,
`net/http` client SSRF, `gob`/`yaml.Unmarshal` decoding; 4 Rust:
`Command` building, `sqlx`/`query!` interpolation, `std::fs` path opens,
`reqwest`/`hyper` SSRF) with the same honest windowed matching as the
Python/JS/PHP pack — source within 6 lines of the sink, sanitizer
(placeholders, `bind`, `filepath.Clean`, `Url::parse`) clears the hit,
one hit per rule per file. `engagement_id` ledgers findings as vulns on
the labeled host (scope-enforced). Container card row + palette
(`mlsast`); sandbox returns a canned Go+Rust pair.

## Backlog #65 — command palette

Ctrl-K now launches every card action: `runCmd` dispatches generically —
each palette entry names its tab and button (`data-tab` + `data-btn`), so
selecting one clicks the real card handler with all its guards and
validation, instead of a parallel code path that only switched tabs (most
entries never ran anything). All 89 card buttons audited: every run/query
action has an entry; toggles, stops, resets, deletes, demo seeders,
form-openers and deliberate multi-field submits are excluded on purpose
(documented in the test). Filter matches labels and command ids. The
contract is enforced going forward by `tests/test_palette.py` (every entry
resolves, every runnable button reachable, every command handled) plus
e2e `test_palette_ui*` (Ctrl-K open, filter, Enter runs KEV check and TLS
inventory for real).

## Backlog #67 — inline suppress

`POST /api/source/suppress/match` matches pasted h4k findings against NOSAST
directives parsed from source comments: a directive on the finding's line (or
the line above, Semgrep-style) waives it — bare `NOSAST` covers any rule,
`NOSAST: rule-id` names rules. Directives carry `owner=` and
`expires=YYYY-MM-DD`; expired waivers stop applying and are listed in
`expired` so a lapsed waiver never vanishes quietly, and a malformed
`expires=` is a 400. Read-only, nothing ledgers. Container card row + palette
(`nosast`); sources bundle + findings JSON; sandbox returns a canned match.

## Backlog #64 — verify-fix retest + flaky detector + dedup

`POST /api/source/verify/fix` retests a baseline finding list against a
fresh rescan (plus optional older `history` snapshots): exact
(rule, file, line) matches persist, missing baseline findings are fixed,
current-only findings are new — unless an older snapshot had them, in
which case they reappeared and are flagged flaky, never silently passed.
Duplicate findings collapse to one with the dropped count stated;
suppressed findings tally separately. Read-only, nothing ledgers;
malformed entries are a 400. Container card row + palette (`verifyfix`).
Flaky e2e now has a real quarantine: `tests/e2e/quarantine.txt` (one node
id per line, `#` comments) auto-skips listed tests with their quarantine
reason; empty means no known flakes. Sandbox returns a canned
verification (1 persists, 1 fixed, 1 flaky).

## Backlog #66 — delta SAST

`POST /api/source/sast/delta` diffs pasted h4k findings, baseline (main) vs
current (the PR): exact (rule, file, line) matches are unchanged; same rule in
the same file within `move_tolerance` lines (default 3, stated in the result)
is moved — code shifted, not a new vuln; the rest of current is new and the
rest of baseline is fixed. Read-only, nothing ledgers. Malformed entries are a
400, never silent. Container card row + palette (`sastdelta`); baseline +
current JSON textareas; sandbox returns a canned diff (1 new, 1 moved, 1 fixed).

## Backlog #65 — rule CI gate

`POST /api/source/ci/gate` gates pasted h4k findings: anything at or above
`fail_on` (critical|high|medium|low, default high) blocks unless its `rule_id`
is in `ignore_rule_ids` — and every waiver is echoed back in `ignored`, so a
green gate never hides what was waived. Unknown severities count as `medium`
(fail-closed toward visibility, stated in the result). Malformed entries are a
400, never silent. Container card row + palette (`cigate`); threshold select +
ignore box + findings JSON textarea; sandbox returns a canned FAIL.

### Version 1.0 · h4k :: Intrusion-Suite

A self-contained, containerized security **analysis platform** for authorized lab
use. It drives the **Metasploit Framework** over its RPC interface and layers a
modern, cutting-edge analysis stack on top: coverage-guided fuzzing, static
analysis (Semgrep + heuristics), supply-chain/SBOM checking, AI-assisted
root-cause & patching, and responsible-disclosure scaffolding.

> **Authorization is not optional.** Every aggressive action is opt-in and off by
> default, and is intended only for systems you own or have written permission to
> test (school lab range, own VMs).

---

## 1.1 · What's new since 1.0

**tryLocalRoot_go_bro — one-shot local-root assessment** (`services/privesc.py`)

- `POST /api/tryLocalRoot_go_bro` runs every passwordless local-root path in
  one shot: the userns uid-0 try (`unshare -Urm id`, no sudo, no docker), the
  docker-group read-only try, and the full host audit (SUID, file caps + live
  DAC-bypass probe, credential gates, systemd ExecStart/PATH/polkit, CVE
  posture vs the curated DB). Nothing supplies a password, writes a file, or
  runs a payload — tries are `id`/`ls` only, sandbox-gated.
- Console button in the pivot section renders userns/docker verdicts, audit
  vectors and the overall verdict. Research notes live in
  `labs/docker-group-to-root/` and `labs/userns-root-no-sudo-no-docker/`.

**Attack paths to crown jewels** (`services/attack_paths.py`)

- Declare objectives — `POST /api/engagement/{id}/crown-jewels` (`host`, `label`,
  `value` 1–100). Scope-enforced like everything else.
- `GET /api/engagement/{id}/attack-paths` returns scored, evidence-backed paths
  from any plausible foothold to each crown jewel. Only *verified* credential
  logins become edges, so a path is a chain of proof, not a guess.
- `GET /api/engagement/{id}/flag-paths` does the same for captured flags: one
  synthetic objective per flag host, flags attached to each path's final hop
  (`services/flag_paths.py`, `?fmt=md` for a writeup).
- Scoring: `crown_value + Σ(vuln severity) + 25·hops − 12·(hops−1) + foothold
  bonus` — a 2.0 leak that pivots into the DC outranks a 9.8 on an isolated box.
- New Report-page card: **🎯 Attack Paths to Crown Jewels** (add / delete /
  compute, ranked list, ATT&CK techniques per path).

**ATT&CK mapping + detection guidance** (`services/attck.py`)

- `GET /api/engagement/{id}/attck` maps every finding and verified credential to
  MITRE ATT&CK techniques; each technique carries log sources, event IDs and what
  to look for — the defender's language, not just the attacker's.
- `GET /api/engagement/attck/techniques` exposes the curated catalog.
- New Report-page card: **🛡️ ATT&CK & Detection Guidance**.

**Sandbox mode** (`services/sandbox.py`, `H4K_SANDBOX=1`)

- Deterministic stand-ins for the three external dependencies (nmap, hydra,
  Metasploit). Everything above the tool boundary — API, parsers, store, attack
  paths, UI — stays real. No network, no daemon, no credentials.
- `POST /api/engagement/sandbox-seed` seeds a demo lab (3 hosts, 2 pivot
  credentials, 1 crown jewel) for demos and tests.

**Selenium end-to-end suite** (`tests/e2e/`, `make e2e`)

- Headless Chrome drives the real console against a real API in sandbox mode.
- 20 tests: boot/navigation, scope picker, report preview, crown jewels,
  attack paths, ATT&CK panel, and a full autopilot walk.
- The `page` fixture **fails a test on any uncaught JavaScript error** — that is
  how the Report page's missing `renderReportPreview()` was found.
- New CI job runs the browser suite next to lint/tests.

### Bug fixes found by the new suites

- Report page threw `ReferenceError: renderReportPreview is not defined` on every
  navigation to it (the function was called but never implemented).
- `GET /api/graph` returned **500** whenever an engagement scope was active:
  `out_of_scope_probe(ip)` was called with one argument while `in_scope()` takes
  `(engagement_id, host)`.
- The header scope picker was only populated after a password attack, so it
  showed "scope: none" on a fresh load.
- UI API errors were swallowed: `api()` never rejects, so a 400 was treated as
  success. Added `apiOrThrow()` and used it on the new endpoints.

**Container boot reliability** (`h4k/entrypoint.sh`, `h4k/docker-compose.yml`)

- The Metasploit database is now started, *waited for*, and **verified over
  RPC** before the API comes up. Previously the RPC daemon could start before
  the postgres cluster was reachable, answer "Database Not Loaded", and
  db_nmap would silently find **zero hosts** — a scan of 127.0.0.1 returned an
  empty inventory even though the API was up. The entrypoint now restarts the
  daemon if its DB did not load, and says so in the logs.
- The default compose file uses a **bridge network** so the container's
  postgres/Metasploit ports cannot collide with services already running on
  the host; `docker-compose.host.yml` is the host-network override for
  LAN-wide ARP discovery.
- The Metasploit module catalogue is read from the real pymetasploit3 API
  (`modules.exploits`, `modules.auxiliary`, …). The old code looked for a
  `module_types` dict that does not exist in current versions, so
  `find_exploits()` always returned an empty list — the platform could not
  suggest a single module. Module lookup is now also name-filtered, so it
  costs a handful of RPC calls instead of thousands.

**Capability report** (`services/capabilities.py`, `GET /api/capabilities`)

- Answers the question an operator actually has before a run: *what will work
  here, and what will fail silently?* Installed tools with versions,
  Metasploit reachability **and database state**, the data directory, the
  available wordlists, and plain-language warnings (no Metasploit DB → scans
  come back empty; missing nmap → no inventory; sandbox mode → nothing
  reaches the network).
- The console shows it as a footer badge (green/amber), and
  `scripts/sanity_check.py` asserts on it.

**Banner-aware CVE matching** (fixes a critical false positive)

- The matcher keyed the version ranges off the CVE's generic product (`ftp`)
  instead of the product actually detected on the wire (`vsftpd`), and when a
  version was known but no range existed it fell through to "vulnerable".
  A **vsftpd 3.0.3** host was therefore flagged with the **2.3.4 backdoor**
  CVE. Now: out-of-range versions exclude the CVE, and a match that cannot be
  ruled out is marked `_version_verified: false` instead of being asserted.

### Engagement snapshots + attack-path export

- `GET /api/engagement/{id}/export` → a portable snapshot; `POST .../import`
  merges one back in, scope-checking every host and reporting the ones that
  were skipped.
- `GET /api/engagement/{id}/attack-paths?fmt=md` → a delivery-note writeup.

**Passive auto-scan on boot** (`services/auto_scan.py`, `GET/POST /api/map*`)

- As soon as the API comes up it detects the local subnet from the default
  route, creates a default `auto-scan` engagement, and runs a recon-only
  pass (ARP discovery, nmap fingerprint, CVE correlation — **no credentials,
  no exploitation**). It re-scans on a cadence so the map stays current.
- The map is live at `GET /api/map` and in the console footer
  (`auto-scan: running · 12 hosts · 34 services · 3 vulns`), with a toggle.
- Configurable via `H4K_AUTO_SCAN`, `H4K_AUTO_SCAN_CIDR`,
  `H4K_AUTO_SCAN_INTERVAL`, `H4K_AUTO_SCAN_DEPTH`.
- This is the feature the user asked for: "start the container, and have it
  start building a network and service map looking for vulnerabilities right
  off the bat, passively."

### Job monitor honesty + Recon that actually renders

- Every background runner flips `queued` → `running` up front (guarded so a
  pre-start abort is never clobbered). Previously the monitor read "queued"
  for entire multi-minute runs while progress advanced underneath.
- `GET /api/neighbors` now merges fingerprinted services from `neighbors.db`,
  so the Recon Services table fills after a fingerprint — previously it could
  never render, because the UI read `res.hosts` while the API sends
  `res.neighbors`. `GET /api/jobs` and `GET /api/jobs/{id}` now cover every
  job family (scan, attack, deepattack, fuzz, container-fuzz, neighbors,
  fingerprint, passattack).
- Fingerprint nmap runs `-sV -O`; the `<osclass>` parser no longer requires
  adjacency, so real-world OS guesses land in `os_guess`.

**Documentation** (`docs/`)

- New full documentation set: quickstart, concepts, workflows, UI guide,
  safety, troubleshooting, architecture, API reference, service reference, data
  model, testing guide, contributing, release process, threat model, scope
  enforcement spec, secrets handling and runnable examples.

---

## 1 · What it is

A browser-based terminal (web UI → FastAPI → Metasploit MessagePack-RPC) plus a
standalone **fuzzing lab** container. It moves from "scan a host" to "analyze the
software you actually run" — the workflow real security teams use.

```text
+----------+   HTTP/JSON   +--------------+  MessagePack-RPC  +-----------------+
| browser  | ------------->|   FastAPI    |------------------>|  msfrpcd         |
| terminal | (0.0.0.0:3137)|   (api/)     |     55553         |  Metasploit FWDB |
+----------+               |  + SAST/SCA/ |                   +-----------------+
                           |  + fuzz/ AI  |   subprocess        +-----------------+
                           |  + triage    |   osv/trivy/semgrep |  vulnlab (lab)  |
                           +--------------+   git/curl         |  fuzzing target  |
                                                               +-----------------+
```

Two runnable images:

| image     | purpose                                                        |
|-----------|----------------------------------------------------------------|
| `h4k`     | the full analysis platform (Metasploit + SAST + SCA + AI + UI) |
| `vulnlab` | intentionally-vulnerable fuzzing target (coverage-guided)     |

---

## 2 · Features

### 2.1 Host recon & scan

- **Target** — IP, hostname, or CIDR. Normalized automatically.
- **Three OPSEC modes**
  - `stealth` — `-sT -T2 --top-ports 100`, no OS detect, low retries.
  - `tor` — module traffic routed via `Proxies socks5:127.0.0.1:9050` + proxychains.
  - `overt` — `-sS -T4 -sV -O --top-ports 500 --min-rate 1000`.
- **Port scan** via `db_nmap` → hosts/services into the Metasploit DB.
- **Fingerprinting** — banners + `whatweb` → vendor / model / OS / technology.
- **Service enumeration** — aux scanner families for http, smb, netbios, msrpc
  (dcerpc), ldap, ftp, ssh, rdp, mysql, mssql, postgres, telnet.
- **Reverse DNS (PTR)** on discovered IPs, with public-resolver fallback.
- **DNS recon** (domains) — `dns_dumpster`, `sub_domain_lookup`, `dnstracer`,
  `traceroute`, `dig`.
- **Neighbor discovery** — `arp-scan`, arp cache, MSF `arp_sweep` → IP/MAC/vendor.
- **Security-posture heuristic** — traceroute + exposure signals → high/medium/low
  level + 0–100 score + confidence (declarative guess, clearly labeled).

### 2.2 Vulnerability analysis

- **Local curated CVE archive** (`data/cves.json`) — banner-aware matching of
  high-signal CVEs (EternalBlue, BlueKeep, Log4Shell, Heartbleed, ...), with
  suggestions of relevant Metasploit modules.
- **Version leads** (`/api/source/vulnleads`) — flags EOL / very-old / beta /
  unusual service versions from banners (OpenSSH, Apache, nginx, PHP, IIS,
  Tomcat, vsftpd...) as research leads.
- **Default-credential archive** (`data/creds.json`) — universal list +
  vendor/make-model creds (routers, Pi, NAS, IP cams, Windows/macOS...), all
  **opt-in**, every attempt recorded with verified/tested flag.
- **Recommendations** — ranked "what to attack" with module + difficulty + CVE refs.

### 2.3 Active (opt-in, lab-only) actions

- **Metasploit exploit window** — opt-in, per-service exploit modules; verified
  creds are passed through; per-module option validation.
- **Non-Metasploit toolkit sweep** (`/api/deepattack`) — hydra, john, sqlmap,
  nikto, gobuster, ffuf, smbmap/smbclient, dnsrecon, masscan, tcpdump/tshark,
  netcat/socat — gated behind its own opt-in button.
- **Scan abort** — `/api/scan/{id}/abort` with graceful stop between stages.

### 2.3b Engagements & credential propagation

A per-target scan is stateless and dies with the process. An engagement is not.

- **Persistent engagement store** (`/api/engagement`, SQLite) — hosts, services,
  credentials, vulns and an attempt ledger accumulate across scans and restarts,
  so the operator keeps one growing picture instead of re-scanning and forgetting.
  The DB is `0600`: it holds verified credentials in the clear.
- **Scope is the boundary, enforced server-side.** An engagement declares its
  authorized CIDRs. Every write re-checks them, so a mistyped target in the UI
  cannot silently widen the engagement. Out-of-scope hosts from a wide scan are
  skipped and *reported back* (`skipped_out_of_scope`), never recorded.
- **Credential propagation** (`/api/engagement/{id}/propagate`, opt-in) — replays
  credentials *already verified in the engagement* against every other in-scope
  service that has a login module. Humans reuse passwords; this finds where.
  A dry-run `…/propagate/plan` shows the blast radius before anything is sent.
- **Provenance, not inference.** One credential found on three hosts is one
  credential and three `cred_access` rows, and the asset graph emits a `pivot`
  edge listing exactly the hosts where a login *actually succeeded*. Nothing is
  inferred from "these hosts both run ssh" — consistent with D16.
- **Attempt ledger** — a failed replay is recorded too, so re-running is cheap
  and the attempt count stays a real cost bound (`MAX_ATTEMPTS = 500`).

### 2.4 Software analysis on source you provide

- **Ingest** — upload `.zip`/`.tar`/`.tar.gz` **or** clone a git/GitLab URL,
  zip-slip–safe, size-bounded.
- **SAST** — two engines merged:
  1. **Semgrep** (real rule set, finds patterns regexes miss), and
  2. **regex heuristics** (SQLi, command injection, path traversal, eval,
     deserialization, C buffer/format-string, hardcoded secrets, insecure HTTP,
     debug leaks).
- **Local TLS interception lab** (`/api/net/tls/*`) — build a private CA, sign
  a localhost cert, install the CA into the container's trust store, and expose
  an owned plain-HTTP lab target over HTTPS on loopback so fuzzer/SAST can
  target an `https://` web app you own with a cert clients trust. All loopback,
  opt-in.
- **Custom SAST rule library** — author, **save**, list, and re-run rules over a
  whole git tree (`/rules/save` · `/rules/list` · `/rules/run`).
- **Semgrep offline registry** — a bundled rule pack (21 rules across Python,
  JS/TS, Java, C/C++, bash) so SAST runs fully offline; fixed the `--offline`
  flag on newer semgrep that was silently returning no findings.
- **SCA / SBOM** (`/api/source/sca`) — build a CycloneDX SBOM (trivy) and
  cross-check dependencies against the **OSV DB** (osv-scanner) → known CVEs.
  Surfaces **license** findings (trivy `--scanners license`) and hardcoded
  **secret** candidates (regex heuristic) alongside the CVEs; the SBOM is
  downloadable (.cdx.json).
- **Triage** (`/api/source/triage`) — crash candidate → bug-class + CWE +
  minimized trigger + concrete patch direction + confirm steps.
- **PoC / disclosure skeleton** (`/api/source/exploit` · `.../download`) —
  language-aware, clearly-labeled proof-of-concept for responsible disclosure,
  downloadable as a file.
- **AI root-cause + patch** (`/api/source/ai`) — defaults to **local Ollama**
  (qwen2.5) producing `ROOT_CAUSE` / `PATCH_CANDIDATE` / `VERIFY`;
  OpenAI-compatible endpoints supported; degrades gracefully when unreachable.
- **AI exploit-first loop** (`/api/source/ai/loop`) — from a crash/SAST finding
  produces `ROOT_CAUSE` → a minimal **`TRIGGER`** (a PoC that *confirms* the
  vuln on code you own) → **`PATCH_CANDIDATE`** → **`VERIFY`**. Exploit to
  confirm, then fix — still clearly scoped to authorized systems, non-weaponized.

### 2.5 Fuzzing lab (separate `vulnlab` container)

- **Intentionally-vulnerable HTTP server** (stack overflow + format string),
  supervisord-restarted after each crash.
- **Coverage-guided fuzzing** — libFuzzer + ASan (finds the overflow in seconds)
  and AFL++ harnesses — the modern way vs. blind mutation.
- The h4k black-box fuzzer demonstrates the crash→restart→retrieve loop.

### 2.5b Crash dedup & real minimization (zero-day hunting)

- **A fuzzer reports events, not bugs.** One stack overflow in a length field
  produces thousands of distinct crashing inputs and exactly one bug. The
  registry fingerprints each crash by the sanitizer's own error class plus
  normalized top frames, so `N crashes → M distinct bugs` is a real number.
  Fingerprints survive ASLR (load addresses stripped), source line drift,
  and truncated stacks — the volatile parts are removed before hashing, the
  faulting function and module are what is kept.
- **Black-box signals are never counted as confirmed bugs.** A connection
  reset names no code path, so it is fingerprinted on signal + target and
  labelled an unconfirmed lead. Only sanitizer-backed fingerprints count as
  bugs. The run reports `confirmed_bugs` and `unconfirmed_leads` separately
  from `total_occurrences` so the two can never be confused.
- **A real mutation engine**, seeded and reproducible: bitflip, byte-set,
  arithmetic, boundary-value, dictionary, block delete/repeat, splice, and
  stacked havoc. The corpus grows when an input finds a fingerprint the run
  has not seen. Same seed → same mutation sequence, so a crash replays.
- **Minimization that minimizes.** libFuzzer `-minimize_crash=1` runs in a
  clean temp cwd and the smallest `minimized-from-<sha1>` artifact is read
  back; empty artifacts are skipped and the result is only reported when it
  is genuinely smaller. Measured: 4027 → 256 bytes (93.6%) on vulnlab B1,
  landing exactly on `BUF_SIZE` — the true overflow point.

### 2.6 Platform / UX

- **Light operations dashboard** (no build step, plain HTML/CSS/JS): a sticky
  canonical-target bar, live status pills, a live console, and four
  always-reachable sections instead of a linear wizard —
  **Recon → Vulnerabilities → Exploit**, plus **Research** for code you own.
  Recon declares authorized scope, discovers hosts and scans; Vulnerabilities is
  one severity-ordered triage list (findings, vulns, hosts, credentials,
  posture, version leads, fingerprints, notes) with search, a severity filter
  and per-tab counts; Exploit carries the selected finding into a Metasploit
  drawer, a deep-toolkit sweep, the planner's ranked vectors and the attempt
  log; Research holds source analysis, SBOM/SCA, fuzzing, OSS-Fuzz, triage,
  the disclosure-PoC skeleton, local-LLM assist and the custom-rule library.
  Every section is reachable from anywhere, so a finding never traps you in a
  sequence. The nav badges answer "is anything waiting for me" (recon hosts,
  findings to triage, attempts made, triage rows) without opening anything.
  Selecting a finding jumps to Exploit with host, port, service and a pinned
  module; attack output is written to the exploit drawer's own pane, never into
  the research disclosure PoC. Aggressive actions stay behind an explicit
  opt-in checkbox group and a `confirm()` that names the target and module.
- **Always-on job monitor** (`/jobs`) listing every running scan / attack /
  deepattack / fuzz job with a history tab, so an in-flight job is visible no
  matter which tab started it. A deepattack or fuzz job still running after a
  page reload is re-adopted automatically — its own panel reconnects instead of
  asking the operator to re-run the action.
- **Report export** to `.json` / `.md`.
- **Phrack-ezine README view** at `/readme`.
- **Scan cache** (5 min per target+mode) to avoid re-probing.
- **Release packaging** — `scripts/release.sh <ver>` builds/tags the image and
  prints the one-line `docker run`.
- **REST surface** (see §5).

---

## 3 · Design decisions

| # | Decision | Rationale |
|---|----------|-----------|
| D1 | **Drive Metasploit via msfrpcd (MessagePack-RPC)**, not `msfconsole -x` | RPC returns structured data and supports `module.*`, `db.*`, `session.*`, `job.*`; `-x` output is hard to parse. |
| D2 | **pymetasploit3** as the Python client | De-facto maintained client; DB queries via `db.hosts/services/vulns` with a workspace filter (pymetasploit3's DbManager only exposes connect/status/workspace). |
| D3 | **`db_nmap` for port scan** | Reuses the framework's own nmap + DB import path instead of reimplementing. |
| D4 | **Native `Proxies` datastore for Tor**, not proxychains for modules | `set Proxies socks5:127.0.0.1:9050` is the supported per-module route; proxychains is used only for whole-process wrapping. |
| D5 | **Aggressive actions opt-in & off by default** | A normal scan only reconnoiters/advises; creds, exploits, deep toolkit, fuzz, and AI-assist all require an explicit switch. Keeps it a defensible lab tool. |
| D6 | **Reports are our own, not Metasploit Pro** (db_export/db.* + HTML render) | Community Framework has no Pro-only report builder; we render findings ourselves and export JSON/MD. |
| D7 | **Curated local CVE/creds JSON, refreshable, offline-first** | Small, fast, works without network; banner-aware matching avoids false positives (e.g. CherryPy ≠ Log4Shell). |
| D8 | **SAST = Semgrep + regex heuristics merged** | Semgrep catches deep patterns (e.g. `subprocess shell=True`); regex covers files Semgrep skips and runs even when semgrep isn't installed. Never trust heuristics as ground truth. |
| D9 | **SBOM/SCA is accurate, honest** | Requires a committed lockfile to find CVEs; we do not invent findings. The container just *enables* the tools (trivy + osv-scanner). |
| D10 | **PoCs are disclosure skeletons, not weapons** | Teaches the *method* (fuzz → crash → minimize → fix → disclose) without shipping weaponization. |
| D11 | **AI defaults to local Ollama (qwen2.5), no key needed** | Private, offline, deterministic enough for root-cause/patch; OpenAI-compatible as an option. `OLLAMA_BASE_URL` allows a sidecar later. |
| D12 | **Separate `vulnlab` container for the fuzz target** | Isolation, sandboxed on loopback; compiled without stack canaries and restarted by supervisord so you see crash→recovery. |
| D13 | **In-memory job stores + 5-min cache** | Single-lab deployment; avoids re-scanning the same box, keeps state simple. |
| D14 | **Fingerprinting via banners + whatweb, posture via traceroute** | Cheap, no extra auth; posture is a labeled heuristic (high = more exposed), not a claim. |
| D15 | **Strict static-analysis hygiene** | black/ruff/isort/flake8/mypy/pylint/bandit all green; bandit-nosec annotations carry rationale. |
| D16 | **Sanitizer-first, and honest about its limits** | Every SAST finding and fuzz candidate carries the exact ASan/UBSan flags, runtime env, and the trace line a sanitizer would print. We only claim what a sanitizer can adjudicate: for injection/traversal/secret classes it says "a sanitizer can't confirm this", and a black-box signal gets a *replay recipe + candidate classes*, never a verdict. A static hit is a hypothesis until you run it. |
| D17 | **Tools report failure instead of pretending** | Every openssl/socat/tool step's return code is checked and the failing step is named, so a broken lab says *why*. States that are legitimately incomplete (certs built but CA not yet trusted) return an explicit `next` action rather than a bare `false`. Same principle as D16 applied to the tool layer. |
| D18 | **Scope is enforced in the store, not the UI** | An engagement declares its authorized CIDRs and every write and every replayed login re-checks them. A wrong target typed into the UI cannot widen the engagement, and out-of-scope hosts are skipped and reported rather than quietly recorded. Authorization is a property of the data model, not of a form. |
| D19 | **Propagation replays proven credentials, never invents them** | It reuses only credentials already verified against an in-scope host. It cannot spray new candidates, and a miss is ledgered so it is never retried. A pivot edge is drawn only where a login genuinely succeeded — reachability is measured, never assumed from "these hosts run the same service". |
| D20 | **A fuzzer counts bugs, not crashes** | Raw crash counts are the classic way to oversell a fuzz run: 40000 crashes can be 3 bugs. Crashes are fingerprinted by faulting code path (ASLR and line numbers stripped) and deduped, and the report always shows distinct bugs *alongside* total crashes. Black-box signals that name no code path are counted as unconfirmed leads, never as bugs. |
| D21 | **A reducer that reports no reduction is worse than none** | The old minimizer returned the unmodified crash file on both its success and failure branch — two identical branches, the signature of a reducer that never reduced. It now reads back the artifact libFuzzer actually wrote and only claims a reduction when the result is genuinely smaller, so "minimized" always means minimized. |
| D22 | **Signal-guided is not coverage-guided, and the tool says so** | The HTTP fuzzer has no instrumentation and therefore no edge feedback, so it cannot distinguish "reached new code" from "looks new". `stats.coverage_guided` is `false` in the output and the UI says so, pointing at the libFuzzer path for real coverage guidance. Marketing blind mutation as coverage guidance would be the same lie in a different coat. |
| D23 | **Port breadth is its own axis, and a partial sweep says so** | Stealth/tor/overt decides *how* we probe; a separate `depth` (quick/standard/full) decides *how much*. Previously every mode shipped `--top-ports`, so an "overt" scan silently checked a few hundred ports and could report nothing open on 11434/18799. Every report now carries `coverage` (`ports_spec`, `max_ports`, `complete`) and a partial sweep emits a `[coverage] PARTIAL SCAN` note: absence of a finding is not absence of a service. |
| D24 | **CTF tools run only when asked, and each names its target** | ZAP, John, aircrack, tshark, NSE, nikto, gobuster, sqlmap, container-escape, lateral and DB-interrogation are separate opt-in endpoints with their own UI buttons — a scan never triggers a web scan, hash crack or wireless capture. Read-only detectors (container escape, route map) stay read-only; exploit helpers (ptrace/cgroup/docker-socket, tunnels) are never called by detection. This keeps the "aggressive actions are explicit" rule (D5) true of the new surface as well. |
| D25 | **A job you cannot see is a job you cannot trust** | Every job family used to keep its own private dict with only a `GET /{job_id}` route, so a hydra sweep was visible only in the browser tab that happened to start it: reload, second tab, or `curl` and it vanished mid-run while still burning the target. `GET /api/jobs` now merges all four stores into one honest list, and the UI polls it continuously. A family with no meaningful percentage reports `progress: null` and renders a "working" pulse — a fake `0%` bar reads as stalled, which is the opposite of the truth. |

---

## 4 · Build & run

```sh
# h4k platform
docker build -t h4k h4k/
docker run --rm --network host -p 3137:3137 \
  -e API_PORT=3137 -e MSF_PASSWORD=h4k_msf_rocks \
  -e H4K_AI_PROVIDER=ollama -e OLLAMA_BASE_URL=http://127.0.0.1:11434 -e H4K_AI_MODEL=qwen2.5:latest \
  h4k
#  → http://localhost:3137

# optional: local AI (already running on this host)
# optional: fuzzing lab target
docker build -t vulnlab vulnlab/
docker run --rm --name vulnlab -p 127.0.0.1:8080:8080 vulnlab
```

Or `docker compose up --build` (h4k + vulnlab together).

---

## 5 · REST surface

```text
POST  /api/scan                       {target, mode, try_default_creds, do_attack...}
GET   /api/jobs ?active=true          all job families merged, newest first
GET   /api/jobs/{id}                  status · progress · log · report
GET   /api/report/{id}
POST  /api/scan/{id}/abort
GET   /api/export/{id}?fmt=json|md
GET   /api/neighbors                   ARP sweep
POST  /api/attack                      opt-in Metasploit exploit
POST  /api/deepattack                  opt-in toolkit sweep (hydra/nikto/...)
POST  /api/vulnleads                   EOL/beta/old version leads
POST  /api/fuzz + /api/fuzz/{id}        lab fuzzer, dedup'd by bug fingerprint
POST  /api/container_surfaces|container_fuzz
                                        container-surface fuzzing (Docker/kubelet/gRPC/HTTP)
POST  /api/source/scan                 clone+SAST (git URL)
POST  /api/source/scan/upload          upload+SAST (zip/tar/tgz)
POST  /api/source/exploit              PoC skeleton
POST  /api/source/exploit/download     PoC as file
POST  /api/source/sca · GET /sca/git   SBOM + SCA/CVEs
POST  /api/source/triage · .../minimize
POST  /api/source/ai                   AI root-cause + patch (Ollama/OpenAI)
POST  /api/source/rules/test           custom Semgrep rule validation
POST  /api/zap                          opt-in OWASP ZAP web-app scan
POST  /api/john                         opt-in John hash cracking (CTF)
POST  /api/aircrack                     opt-in wireless assessment
POST  /api/tshark/pcap · /tshark/live   pcap / live capture analysis
POST  /api/nmap/nse                     nmap vuln NSE scripts
POST  /api/nikto                        standalone nikto web scan
POST  /api/gobuster                     standalone gobuster content discovery
POST  /api/container_escape             container escape vector check (read-only)
POST  /api/firetv/recon|mdns|ssdp|connect|pair|state|shell|keyevent|apps|pull|screenshot|logcat|install|disconnect
                                        Fire TV / Android TV via adb (opt-in)
POST  /api/lateral                      route/interface map (read-only)
POST  /api/db_interrogate               local API/DB/flag interrogation
GET   /api/health
```

---

## 6 · Quality

- **442 unit/API tests**, no live daemon required (mocked MSF backend).
- Linters: **black, ruff, isort, flake8, mypy, bandit — all clean**; **pylint 9.90/10**.
- Container builds clean; AI + SCA + SAST verified live in the running container.

---

## 7 · Known limitations (honest)

- **SCA needs a committed lockfile** to surface CVEs; fresh clones without one
  return no findings (by design — no fabricated CVEs).
- **SAST regex/Semgrep flag candidates**, not proven bugs — the analyst confirms.
- **Security posture** is a heuristic triage gauge, not an authoritative assessment.
- **AI output is unvalidated** — treat as a diagnostic *assist*; verify on systems
  you own. Requires Ollama (or an OpenAI key) to be live; degrades otherwise.
- **The HTTP fuzzer is signal-guided, not coverage-guided.** No instrumentation
  means no edge feedback, so its corpus grows on *finding something new*, not on
  *reaching new code* — a strictly weaker notion of interestingness. Use the
  libFuzzer/AFL path for real coverage guidance.
- **A black-box crash can only be *confirmed* if the target leaks its trace.**
  A service that dies quietly gives you a connection reset, which names no code
  path and therefore stays an unconfirmed lead. To confirm, rebuild the target
  under ASan/UBSan and replay — that is what the per-candidate recipe is for.
- **The OSS-Fuzz runner does not generate harnesses.** It clones, runs your
  `build_cmd`, and fuzzes `fuzz_bin`; writing `LLVMFuzzerTestOneInput` and
  wiring sanitizers into the build is still the operator's job.
- **Job state is in-process memory only.** A container restart, reload, or crash
  drops every job and its history; the monitor then shows an empty list rather
  than stale rows. Fine for a single-lab deployment, not a multi-user daemon —
  there is no job table in Postgres and no resumption across restarts.
- **No binary analysis, reversing, or CTF-category tooling.** No Ghidra/radare2/
  angr/pwntools integration and no pwn/crypto/stego/forensics/web-CTF helpers.
  These are real gaps, not hidden features.

---

## 8 · Layout

```text
Dockerfile · docker-compose.yml     platform image (+ vulnlab service)
api/
  main.py · schemas.py · app_state.py
  routers/  scan.py · source.py
  services/ msfrpc, scan_pipeline, modes, report, cve_lookup, creds,
            attack, toolkit, discovery, security, fuzzer, crashes, vulnleads,
            sast, semgrep, sca, triage, ai, ingest
data/       cves.json · creds.json · users/passwords/web-words lists
web/        light dashboard UI (html/css/js)
scripts/    DNS recon bash tools
vulnlab/    intentionally-vulnerable fuzzing target + harnesses
tests/      unit + API tests
```

**h4k**, out.

## Operations-UI era (post-D24)

The operations UI collapsed into a single top-to-bottom recon flow on the Recon
page (nav: Recon / Graph), driven by two persistent stores:

- **neighbors.db** — discovered hosts, fingerprinted open services, correlated
  CVE/lead findings, credentials found by password attacks, and exploit sessions
  opened. `GET /api/session` reports counts; `POST /api/session/reset` starts a
  fresh recon session (engagement store deliberately kept unless asked).
- **Service lifecycle** — Live Network discovery (ARP, async job w/ live cards)
  → per-host nmap fingerprint (`/api/neighbors/fingerprint`) → offline CVE db +
  version-heuristic correlation (`_match_service_vulns`; auxiliary/post-only
  modules are recon leads and never surface as exploitable findings)
  → Likely Vulnerable card (severity-sorted table + CVE-db staleness indicator
  with weekly refresh button) → Exploit Setup card (module prefilled from the
  CVE db's msf hint; `POST /api/attack` was previously missing its route) →
  Common Password Attack card (hydra over ssh/ftp/telnet/mysql/http-basic;
  found creds persist and unlock credential-driven modules on later attacks)
  → Default-Cred Targets card (every fingerprinted service hydra can attack,
  with a read-only HTTP con probe for web surfaces) → Network Graph (nodes
  ring red for vuln-bearing hosts, 💀 for hosts with live sessions).

Weekly CVE refresh job runs in the app lifespan (`H4K_CVE_WEEKLY`, 7-day
default) and refreshes the *live* matcher instance; the periodic tool updater
was fixed to do the same instead of writing the data file behind a throwaway
instance. The offline curated CVE db grew from 31 to 48 entries.

Aggression rules unchanged (D5, D24): discovery + CVE correlation read the
network; nothing brute-forces or exploits without an operator pressing a
button, and every aggressive card names exactly one host/service.

## Autopilot

A dedicated page turns the recon flow into one supervised walk of the local
network: discovery -> fingerprint -> CVE correlation -> hydra password attacks
(8 best targets, 120 s each) -> pinned-module exploit attempts (top 10, CVE-db
module hints first, static service map as fallback, verified creds from the
password stage feed credential-driven modules). Requirements: an active
engagement scope — without one the endpoint refuses with 403. Out-of-scope
neighbors are logged and skipped, nothing outside the scope is ever recorded,
and the live log named-verbatim's every brute-force and exploit attempt. Stop
button ends stages at the next checkpoint.

### Engagement loop (wave 8)

- Fingerprint/cred/vuln events mirror into the **active engagement's**
  scope-checked asset graph (`upsert_asset/upsert_service/record_vuln/
  record_credential`), so the engagement graph page and the propagation
  planner fill from live recon.
- Graph page gains a **🧬 Propagation plan** button: dry-run blast radius of
  replaying verified credentials across in-scope login-capable services —
  no network calls in a plan, execution stays a separate explicit POST.
- **Autopilot deep-web flag** (`{"deep_web": true}` or the second start
  button): nikto + gobuster against up to 6 http surfaces, findings logged
  per surface.
- AI triage provider is now **keyless opencode relay** (host-side; see
  scripts/opencode_relay.py); compose no longer ships an LLM sidecar.
- Autopilot runs persist and appear in the session report; opened sessions are
  automatically post-exploit recon'd (sysinfo/getuid/hashdump → session_recon).

## Public-repo hardening (2026-11-04)

CI was red underneath a broken `make setup` (`.venv/bin/python` before the
venv exists — every fresh runner failed before lint). Fixed setup to
`python3 -m venv` + install both requirements files (missing
`python-multipart` was killing the API in e2e), gave `test`/`coverage`
`.venv/bin` on `PATH` + `--ignore=tests/e2e`, added `pythonpath=[".",
"h4k/api"]` so `from h4k.api...` imports resolve, `nosec`'d four bandit
false positives, and skipped four live-host privesc assertions on
`GITHUB_ACTIONS` (runners have passwordless sudo/docker by design).
E2E crown-jewel waits raised 20s → 60s (slow-runner flakes).

GitHub: ruleset `main protection` (PR + `lint-test` + `e2e` green),
`delete_branch_on_merge`/`allow_update_branch`/`allow_auto_merge` on,
Dependabot security updates on, CodeQL default setup on, topics +
`lodash` fixture ignore. License back to pure MIT (detection flipped
`Other` → `MIT`). Dependabot queue worked: actions bumps merged,
lodash fixture declined (intentionally vulnerable), debian 13 deferred
(`buster` metasploit repo vs new base — needs a tested build).

## CVE refresh fix + container re-verify (2026-11-04)

`REFRESH_URL` pointed at `.../main/data/cves.json` (404 — the dataset
lives at `.../main/h4k/data/cves.json`), so every startup/weekly/updater
refresh silently kept the bundled snapshot. Fixed + regression test
pinning the path. Full local verification on this host: `make lint`
green, pylint 9.80, `make test` 1340 passed / 3 skipped, `make e2e`
29 passed / 3 skipped (chromium + chromedriver), crown-jewel waits at
60s holding green.

## Lab Watch — continuous change detection (2026-11-04)

Every auto-scan pass now snapshots the in-scope estate and diffs it against
the previous pass: new/vanished hosts, opened/closed services, changed
banners, new/cleared CVE matches. Stored per engagement with retention
(old snapshots pruned, out-of-scope hosts never recorded). Surfaced in a
Score-tab card (snapshot-now + history), the session report, and the merged
report; `scripts/qualify.py` gained a watch stage. Scope enforcement reused,
not reinvented: snapshots filter through `in_scope` like ingest does.

## Lint + test hygiene (2026-11-04)

`make lint` now actually lints everything: shellcheck covers
`h4k/scripts/` too (fixed real quoting bugs in the shipped DNS recon
scripts), hadolint runs on all three Dockerfiles via a pinned config
(`.hadolint.yaml` documents the accepted rolling-image exceptions), and
`shellcheck-py` moved into requirements-dev so CI stops skipping shell
lint. Lab Watch closed the loop (#16): change digest badge, per-engagement
mode/retention prefs, verify-fix flow, trends view, qualify stage.
Unit 1367 + e2e 32 green in containers.

## Blue-team handoff (2026-11-04)

Engagements now export defender artifacts: ATT&CK Navigator layer JSON,
experimental Sigma bundle (one rule per observed technique, evidence-linked,
marked tune-before-use), and a written defender summary. Score-tab card with
Layer/Sigma/Writeup downloads; session report carries the observed technique
list. Strictly evidence-derived — no fabricated telemetry.

## Self-healing stack (2026-11-04)

The msfrpcd watchdog is now a real supervisor: postgres, msfrpcd, tor, and
the auto-scan thread are probed on a cadence (H4K_SUPERVISOR_INTERVAL, 60s
default) and restarted within a per-service budget (3 per 10 min, then
degraded instead of hot-looping). /api/health reports per-service state and
restart counts; the ops rail shows daemon status. Qualify ends with a chaos
stage: SIGKILL msfrpcd in the runtime container and require recovery with a
recorded restart before teardown.

## Debian 13 (trixie) base image (2026-11-05)

Base moved from `debian:12-slim` to `debian:13-slim`, proven the hard way:
fresh no-cache build, fresh boot (postgres 17 + msfrpcd + tor + API all
healthy), and a full 24-stage qualify workout on the trixie stack. Trixie
ships apt-owned Python packages without RECORD files, so system-site pip
replaces fail — `--ignore-installed` on all pip installs (matching the
existing impacket precedent). Also unmasked a latent hazard: the trailing
`|| true` (meant for `pip check`) swallowed whole-layer install failures;
`pip check` is clean so it now fails loudly, plus curl retries on every
network fetch and a pinned trivy tarball instead of install.sh.

## Backlog #64 — reachability filter

`POST /api/source/reachability` builds a module-level import graph
over pasted sources — Python via `ast`, JS/TS via import/require
patterns, PHP via use/include patterns — resolves each import against
the bundle (same-directory relative hops included), and splits files
into reached vs unreachable from the entry points. Entries are
explicit when given, otherwise guessed (`__main__` guards,
main/app/index/cli names) and always labeled as such, since a wrong
root set is the classic way this analysis lies. Unresolvable (stdlib,
external) imports are listed separately, never counted as dead.
Advisory output only — dead code is not a vuln, so nothing ledgers.
Container card row + palette; sandbox fully canned.

## Backlog #63 — secret baseline + allowlist

`POST /api/source/secrets/scan` finds hardcoded secrets (AWS keys,
private key blocks, GitHub/Slack/Stripe tokens, bearer tokens,
secret-looking assignments) and then quiets repeat runs two ways: a
`baseline` of fingerprints or finding dicts splits results into new
vs already-known, and `allowlist` regexes suppress fixtures and
example keys with the matching pattern recorded per hit (bad regexes
are a 400 naming the index, never silent). Only `new` findings ledger
as vulns on the labeled host (scope-enforced; CWE-798). Container
card row (bundle + allowlist input) + palette; sandbox fully canned.

## Backlog #62 — taint rules pack

`POST /api/source/taint/scan` runs a 15-rule source→sink pack over
pasted Python/JS/PHP (`=== path ===` bundles or explicit file
lists): shell/command injection, code execution, SQLi, SSTI, unsafe
deserialization, traversal, XSS, LFI. Matching is an honest
intra-procedural window — the sink's argument plus five lines up must
contain a source, and any sanitizer in that window clears the hit;
one hit per rule per file keeps output reviewable, and every finding
carries the matched window for instant verification. With
`engagement_id` the findings ledger as vulns on the labeled host
(scope-enforced). Container card row + palette; sandbox fully canned.

## Backlog #61 — SARIF import/export

`POST /api/source/sarif/export` converts pasted h4k findings to
SARIF 2.1.0 (severities mapped to levels, CWEs in rule properties,
deduped rule descriptors, original h4k severities stashed in
`h4k_severity` so h4k→SARIF→h4k is lossless despite SARIF's coarser
levels — a real format limitation, fixed honestly). `POST
/api/source/sarif/import` reads outside SARIF (tested against a
realistic Semgrep `--sarif` shape): rule metadata and CWE tags
resolve per run, the producing tool is noted never relabeled,
malformed results are reported per index never silently dropped. Score
card with file download + palette; sandbox fully canned.

## Backlog #57 — rate-limit-aware fuzz

`POST /api/rate_fuzz` characterizes one endpoint's throttling with
bounded polite GETs: every 429 / `Retry-After` (seconds or HTTP-date,
capped) is honored with exponential backoff plus jitter, decaying on
clean responses, and each decision lands in a timeline. Zero
throttles across the run is a MEDIUM finding (no interaction-frequency
control — brute-forceable, CWE-799, ledgered when an engagement is
set); honored throttles are INFO documentation, never vulns. Fuzz-lab
row + palette; sandbox fully canned.

## Backlog #59 — fuzz sharding

`POST /api/fuzz/shard` runs the HTTP fuzzer with N workers over
deterministically dealt disjoint mutation slices (seeded per worker),
each on its own thread with a `LabFuzzer` pointed at one shared
locked crash registry — two workers tripping the same bug report one
crash. Per-worker errors are recorded, never fatal; output is sorted
by crash id for stable responses. Bounded (8 workers × 2000 inputs).
Fuzz-lab row + palette; sandbox fully canned.

## Backlog #56 — stateful fuzz

`POST /api/stateful_fuzz` logs in fresh every iteration with the
operator's credentials (all `Set-Cookies` kept, one optional JSON
field promoted to a Bearer token), then replays one mutated flow step
with the session attached — round-robin over steps, fields and
mutations, fully deterministic. 5xx, leaked error text and timeouts
land as candidates; a lost session marker is reported per candidate
but never ledgered as a bug. With `engagement_id` the crash signals
ledger as vulns on the flow host (scope-enforced; CWE-20). Fuzz-lab
row (login URL + creds JSON + session field + flow JSON) + palette;
sandbox fully canned.

## Backlog #58 — authenticated fuzz profiles

Named cookie/header presets for fuzz runs, stored as one JSON
document: `GET|POST /api/fuzz-profiles` lists key names only (values
never leave the server) and `DELETE` removes one (400 bad name,
404 missing). `resolve_auth` merges preset-under-explicit — explicit
values win, the preset fills gaps, unknown names fail closed so a
typo never fuzzes unauthenticated. `POST /api/stateful_fuzz` accepts
`profile`: preset headers merge into the login, preset cookies seed
the per-iteration jar under fresh login cookies. Fuzz-lab manager
(save/list/delete with masked display) + attach field on stateful
runs + palette. Stacked on the stateful-fuzz branch.

## Backlog #53 — sanitizer diff

`POST /api/source/sanitizer/diff` classifies one pasted report with
the existing classifier (plus the MSan uninitialized-read flagship
the table lacks) and compares the three families from a stated
coverage table: would-detect yes/no/maybe per family, blind spots
named, and one confirming rebuild with exact flags, env and replay
recipe — rebuild once instead of three times. Fuzz-lab row + palette;
sandbox fully canned.

## Backlog #50 — JWT tester

`POST /api/jwt/test` audits a pasted JWT offline — unsigned
`alg:none`, missing/expired/over-30-day `exp`, injectable `kid`,
`jku`/`x5u` indirection — and dictionary-cracks HMAC secrets with
stdlib crypto over a built-in weak-secret list plus an optional
pasted wordlist (hard-capped, secrets never echoed). With `url` +
`authed_marker` the none/empty-signature/confusion-key mutants are
replayed live and diffed against the marker (acceptance is CRITICAL).
With `engagement_id` the findings ledger as vulns on the URL host
(labeled host for offline audits; scope-enforced; CWE-287). Web card
JWT row + palette; sandbox fully canned.

## Backlog #51 — corpus sync

`GET|POST /api/corpus`, `POST /api/corpus/import` and
`GET|DELETE /api/corpus/{sha}` expose one content-addressed seed
store under `<data_dir>/corpus`, so every fuzz run (and the operator)
shares the same seeds across restarts: identical bytes dedup with tag
merge, 1 MiB per entry, 500 entries with oldest-evict, strict SHA
validation, and per-item error reporting on batch import.
`H4K_DATA_DIR`-aware, so tests stay hermetic with zero sandbox
special-casing. Fuzz-lab Share-seed row (text or `base64:` bytes) +
Corpus list + palette.

## Backlog #42 — cloud metadata SSRF pack

`POST /api/ssrf/probe` substitutes a 10-payload metadata pack (AWS,
GCP, Azure IMDS plus decimal/octal/hex IP-encoding bypasses) into the
operator-named URL-fetching parameter of one explicit target, after a
benign baseline — marker-differential verdicts (VULNERABLE only on
real metadata markers like `ami-id`/`security-credentials`), urllib
only, GET or POST. Only the operator's target is ever requested.
With `engagement_id` the VULNERABLE probes ledger as CRITICAL vulns
on the target host (scope-enforced; CWE-918). Web card SSRF row +
palette; sandbox fully canned.

## Backlog #39 — K8s RBAC audit

`POST /api/rbac/audit` analyzes pasted Role/ClusterRole/Binding YAML
entirely offline (`yaml.safe_load_all` — nothing contacts a cluster)
and flags cluster-admin equivalents, wildcard verbs/resources,
`escalate`/`bind`/`impersonate`, secret reads, pod creation, and
bindings to `system:authenticated`/`system:unauthenticated` or
`cluster-admin`. Parse problems are reported per document, never fatal.
With `engagement_id` the findings ledger as vulns on the labeled host
(scope-enforced). Container card Audit-RBAC row + palette.

## Backlog #37 — kubelet unauth audit

`POST /api/kubelet/audit` probes one kubelet you own with read-only
HTTPS GETs only (`/healthz`, anonymous `/pods`, `/metrics`, plus a TCP
probe for the insecure read-only port 10255) — no exec, no logs, no
writes, stdlib only. Anonymous `/pods` is CRITICAL, open 10255 HIGH,
exposed metrics MEDIUM. With `engagement_id` the findings ledger as
vulns on the audited host (scope-enforced). Sandbox is fully canned.
Container card Audit-kubelet row + palette.

## Backlog #27 — privesc suggester

`POST /api/privesc/suggest` runs ten read-only checks in the linPEAS
spirit — kernel, SUID binaries (GTFOBins-flagged), file caps, sudo
build, writable PATH dirs, writable cron files, NFS `no_root_squash`,
pivot groups, shadow readability, loaded modules — each with a fix
hint. No password, no writes, no payloads; every check degrades instead
of raising. Sandbox returns a canned checklist. Pivot Checklist button.

## Backlog #25 — false-positive tuner

`POST /api/engagement/{id}/vulns/suppress` hides a finding until a
chosen expiry (default 30 days) with a mandatory reason on record; a
`vuln_suppressions` table keeps the audit trail (actor, timestamps) and
expired rows go inert automatically while staying visible for review.
`DELETE .../vulns/suppress` lifts early; `GET .../vulns/effective`
annotates findings with live suppressions (`hide_suppressed` filters).
Out-of-scope hosts are refused, never recorded. Recon card with reason
field + suppression list.

## Backlog #23 — KEV/EPSS enrichment

`h4k/data/kev.json` snapshots the live CISA catalog filtered to the 37
archive CVEs it actually hits, plus current FIRST EPSS scores — fetched
at implementation time, with catalog date and both source URLs stamped
in (no hand-written scores). `GET /api/kev/check` + `POST /api/kev/enrich`
serve the snapshot; `POST /api/kev/refresh` re-fetches and swaps the live
table, keeping the old one on any failure. Recon KEV card with opt-in
refresh. Unknown CVEs honestly report `kev:false, epss:null`.

## Backlog #20 — TLS cert inventory

`POST /api/tls/inventory` probes `host[:port]` targets and reports
expiry (expired high, <30 days medium), self-signed certs and weak
protocol/ciphers per host, ledgering each lead as a vuln with
`engagement_id` (scope-enforced). TLS card inventory row takes a
comma-separated list. Sandbox returns canned hosts.

## Backlog #19 — mDNS/SSDP persistent map

Sweep results used to die with the response. `services/zeroconf_map.py`
normalizes mDNS/SSDP devices into assets and records the in-scope ones
(VLAN printers, TVs, speakers included) so scans, the graph and the
timeline all see the fleet; out-of-scope addresses are reported, never
stored. Both endpoints take `engagement_id` and serve canned devices in
sandbox. Fire TV card sweep buttons.

## Backlog #21 — Shodan/Censys BYO import

No API keys live in this repo, so there is no live Shodan/Censys client.
`POST /api/intel/import` takes JSON the operator already exported from
their own account — Shodan host objects (ports, product, `vulns` map),
Censys hosts (services list), both search envelopes, or a minimal
generic row — and ledgers assets, services and CVE leads scope-checked
(out-of-scope reported, never stored). Recon card with source picker +
JSON textarea; `GET /api/intel/formats` documents the accepted shapes.

## Backlog #18 — IPv6 discovery

`POST /api/net/ipv6/discover` reads the kernel NDP table (`ip -6 neigh`,
skipping FAILED/INCOMPLETE) and runs `nmap -6 -sn` only against an
explicit operator-supplied CIDR — never a blind v6 sweep. With
`engagement_id`, in-scope hosts are recorded as assets; out-of-scope
addresses are reported, never stored. Sandbox returns 3 canned hosts.
Discover Neighbors-v6 button + palette command.

## Backlog #16 — JARM/JA3 TLS fingerprints

`POST /api/tls/fingerprint` handshakes TLS ports with stdlib `ssl` and
records version/cipher/certificate per port, hashing the canonical
inventory into a stable exact-match fingerprint. Operator watchlists hit
high; self-signed/weak-proto/weak-cipher surface as labeled heuristic
leads. Scope honesty, D22-style: this is a handshake inventory, not a
raw-ClientHello JARM implementation — stdlib cannot emit the 10 crafted
probes, so no fuzzy similarity is claimed. Sandbox returns a canned
probe. Recon TLS card + palette command.

## Backlog #14 — PDF client report

`GET /api/session/report?fmt=pdf` downloads the assessment as a real PDF
(reportlab headings + tables, `Content-Disposition: attachment`), with
passwords masked like the loot vault — the MD/JSON exports keep full
detail. Report card Download PDF button fetches it as a blob. `reportlab`
joins `requirements.txt` and the image layer (pure-Python, no system
deps); a bare environment fails loudly instead of shipping an empty file.

## Backlog #12 — loot vault with redaction

`GET /api/engagement/{id}/vault` rolls verified credentials, captured
flags and enumerated shares into one loot view that is masked by default
(passwords → `••••` hints, flags → wrapper shape only) and unmasks only
with explicit `reveal=true`; `GET .../vault/export` downloads the masked
(or, if asked, unmasked) `.md`/`.json` for handoff. Score vault card is
masked-first with a reveal checkbox and MD export. SSH key material stays
out: no collector banks it, so the vault never fabricates it.

## Backlog #10 — lockout-aware spray

Propagation replays now run under a spray policy: at most N attempts per
user per engagement (ledgered attempts count, default 25), an optional
jitter pause between logins (0 = off, skipped in sandbox), and lockout
signals recorded as `locked` so that user is never retried. Plan shows the
policy plus held-back counts; the Pivot ledger card exposes both knobs.
Unit + e2e `test_spray*` pin the cap, the ledger stop and the plan stats.

## Backlog #8 — Kerberos roast helpers

`POST /api/kerberos/asrep` (no-preauth users) and
`POST /api/kerberos/kerberoast` (service accounts, needs one valid login)
roast via impacket and return `$krb5asrep$`/`$krb5tgs$` hashes; `crack=true`
hands them to John as an explicit second step that never fires on its own.
Sandbox returns canned hashes (crack skipped). Pivot roast card + palette.

## Backlog #6 — NSE vuln suggest-and-run

`GET /api/nse/suggest?service=&product=` maps a fingerprinted service to
curated NSE scripts (16 services; unknown falls back to the generic
`vuln,default` sweep rather than inventing names). Running stays explicit
via `POST /api/nmap/nse` — nothing fires on suggest. Recon NSE card:
Suggest → per-script list → Run. Sandbox refuses to spawn nmap and says so.

## Backlog #7 — SMB share enumerator

`POST /api/smb/shares` (opt-in, null session default) parses `smbclient -L`
and `smbmap` output into structured shares with access flags. With
`engagement_id`, shares are recorded per host in a scope-enforced `shares`
table, readable via `GET .../shares` and included in the asset-graph payload
so shares sit alongside hosts and services. Sandbox returns 3 canned shares.

## Backlog #4 — credential hygiene report

`GET /api/engagement/{id}/hygiene` summarizes the hygiene of already-verified
credentials: reuse (same pair on N hosts), weak (short/common heuristic,
labeled as such), default (pair ships in `data/creds.json`), plus a 0–100
score. Read-only — nothing is sprayed. Pivot ledger card button + findings;
sandbox-seeded estate shows reuse on its first load.

## Backlog #5 — scheduled re-scans + diff-alert digest

Watch config gains `interval` (seconds, 0 = off, max 24 h): the auto-scan
loop runs a recon-only pass for each due engagement and stamps the cadence
clock; `POST /api/engagement/{id}/rescan` runs the same pass on demand.
`GET .../watch/digest` renders recent Lab Watch changes as a markdown alert
digest (🔴 entries with new attack surface first) for handoff/report, with
`fmt=json` for data. Lab watch card: cadence select, Rescan now, Digest
download.

## Backlog #2 — Nuclei offline bundle + ledger

`POST /api/nuclei` (opt-in) now takes `offline` (bundled templates only, no
network fetch) and `engagement_id` (findings recorded as vulns, scope-checked,
out-of-scope hosts reported not stored). `GET /api/nuclei/templates` exposes
the 3-template bundle (`h4k/data/nuclei-templates/`: log4shell, struts-rce,
bluekeep). Sandbox mode returns a canned critical finding so the Recon card +
palette button and e2e stay hermetic.

## Backlog #3 — DAST spider + auth crawl

`POST /api/spider` (opt-in) crawls one web surface you own with a
dependency-free same-origin BFS (ZAP's spider needs the ZAP daemon): depth
and page caps, optional `Authorization` header / session cookie so the
*authed* surface is mapped, off-origin links reported as external and never
fetched. `engagement_id` records discovered in-scope hosts (out-of-scope
reported, never stored). Sandbox mode returns a canned 3-page/2-form map so
the DAST spider card + palette command and e2e stay hermetic.

## Backlog #1 — interactive attack-graph canvas

`POST /api/nuclei` (opt-in) now takes `offline` (bundled templates only, no
network fetch) and `engagement_id` (findings recorded as vulns, scope-checked,
out-of-scope hosts reported not stored). `GET /api/nuclei/templates` exposes
the 3-template bundle (`h4k/data/nuclei-templates/`: log4shell, struts-rce,
bluekeep). Sandbox mode returns a canned critical finding so the Recon card +
palette button and e2e stay hermetic.

`GET /api/engagement/{id}/graph/canvas` (`services/graph_canvas.py`) lays out
the store's asset graph deterministically (hosts on a circle, service
`host:port` endpoints on a ring around their parent, verified
credential/pivot labels on a top row) so the Score tab can render a stable
SVG without a physics engine. The canvas supports drag-pan, wheel-zoom,
click-for-details and one-click PNG export; same input graph always yields
identical coordinates, keeping e2e stable. Read-only like `graph` itself.
