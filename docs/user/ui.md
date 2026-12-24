# UI guide

The console is a **kill-chain operator console** built around the phases you
actually run in a CTF: **Discover → Recon → Exploit → Pivot → Persist → Score**.
The status bar carries the engagement scope picker, health pills, and loot
counters; the next-action strip floats the single best recommended move; each
workspace button shows a live count badge as you progress down the chain.

Design rules: no gamification, no webfonts (works offline on a lab network),
dark-first with a light theme, keyboard-driven, every control has a
`data-testid` so the Selenium suite drives what a human does.

---

## Status bar

| Element | Meaning |
|---|---|
| scope picker | Lists engagements. The selected one constrains every aggressive action. `scope: none` means recon only, nothing recorded. |
| `msf-status` | Metasploit RPC state (up/down). |
| `cap-status` | Tool readiness (`caps: N tools`). |
| `autoscan-status` | Passive auto-scan state (`scan running/idle`). |
| `flag-counter` / `host-counter` | Captured flags / discovered hosts. |
| log / ⌘ / ◐ / ⟳ | Activity drawer, command palette, theme, session reset. |

## Ops rail (right side, wide screens)

A persistent sidebar next to the workspace: **Session** (active scope id,
host/service/vuln/shell/cred/flag counts, refreshed on every poll) and
**Activity** (a live mirror of the last 40 log lines — the full log lives
in the drawer). It stacks below the workspace under 900 px.

## Next strip

`next` ranks the single best recommended action for the engagement
(attack paths first, then exploits, default creds, recon, fuzz). `▶`
runs the top recommendation; `↻` refreshes. Firing a queue entry runs
the real action.

---

## Phases (keys 1–7, j/k/h/l to move)

### 1. Discover — find targets

A **Workflow** strip tracks scope → scan → fingerprint → win (click a step
to jump there). Then: scope summary (what you are allowed to touch),
target input + mode/depth, Scan, Neighbors (ARP), passive auto-scan state

+ toggle. Results flow into Recon.

### 2. Recon — fingerprint, vulns

+ **Services** — fingerprinted open ports with a per-row exploit shortcut.
+ **Likely vulnerable** — banner-aware CVE hits with severity and a fire button.
+ **Web assessment** — nikto scan + gobuster content discovery for one web
  surface you own.
+ **TLS fingerprint** — explicit opt-in handshake fingerprint plus a
  multi-host certificate inventory (`host[:port]` target list, expiry,
  weak-cipher and self-signed leads) shown as a bounded readout with a
  Markdown digest download (`h4k-tls-inventory.md`). The digest is generated
  offline from the last inventory result and never probes again; no
  certificate material is persisted.
+ **Endpoint telemetry** — paste offline endpoint-telemetry deployment metadata
  (Sysmon config XML/events, Velociraptor artifacts, osquery and Wazuh agent
  rows) for a risk/finding/coverage readout and a Markdown digest download.
  Nothing is deployed, executed or queried, and raw config or credential
  values are never rendered.
+ **AD domain audit** — paste offline AD domain metadata (ADCS template/CA
  flags, ticket-forge signals, DCSync replication rights, LAPS records and GPO
  settings) plus a supplied krbtgt age for a risk/finding/section readout and
  a Markdown digest download. Nothing is contacted, and passwords/cpasswords,
  raw GPO settings and credential values are never rendered.
+ **Finding workflow** — paste findings plus optional bulk operations
  (tag/suppress/assign/status/due/comment) and saved filters for an offline
  kanban board readout with overdue counts and a Markdown digest download.
  Nothing is persisted, no wall clock or network is read, and comment/secret
  values are never rendered.
+ **Evidence locker** — paste offline evidence and/or custody JSON (plus an
  optional field-kit item list and an air-gap bundle to verify on import) for
  an integrity readout (ledger/custody validity, hash mismatches, missing
  references, attestation, import and kit gaps). Nothing is written, uploaded
  or sent, and raw payload or custody values are never rendered.
+ **NTLM relay lab plan** — supply a lab interface, domain, DC IP and explicit
  relay targets to render the offline, receipt-only `mitm6` + `ntlmrelayx` +
  `secretsdump` argv, cancellation commands and lab-escape issues for public
  targets/DC. Nothing is started or written, and credential material is never
  accepted or echoed.
+ **Cache deception + host-header audit** — paste offline cache-deception
  and/or host-header observations (plus an expected origin URL and extra
  allowed hosts) for a risk/finding readout with static finding rows. Nothing
  is requested, and response body content, headers and operator-supplied
  targets are never rendered.
+ **Engagement snapshot diff** — paste two exported engagement snapshots
  (JSON objects) for an offline added/cleared/changed readout covering hosts,
  services, findings, verified credentials, objectives and attack-path
  count/score deltas, plus a Markdown digest download (`h4k-snapshot-diff.md`).
  Nothing is stored, and raw snapshot fields, attempts and credential material
  are never rendered.
+ **Nmap XML import** — paste an `nmap -oX` XML export or choose an XML file
  to import into the active engagement offline; the readout shows parsed host,
  added asset/service and skipped out-of-scope/down counts with bounded
  skipped-host rows. Down and out-of-scope hosts are skipped and reported, and
  raw XML or service details are never rendered. No nmap process, network or
  clock runs.

### 3. Exploit — win the first shell

+ **Attack queue** — ranked next moves from the next-move engine, each with a fire button.
+ **Autopilot** — discovery → fingerprint → CVE → password attacks → exploits. Requires an active scope. Live log + host table.
+ **Password attacks** — services worth trying, driven by verified cred families.
+ **Fuzz lab** — lab-only black-box fuzzing of a service you own, with crash reproduce output.
+ **Fuzz workbench** — offline string helpers in the Fuzz lab: a catalog of
  dictionary presets/encoders/JWT algorithms/regex flags, a bounded sorted
  dictionary builder, independent or chained payload encoders, an
  unsigned/HMAC JWT builder and a regex tester with match offsets and
  per-entry counts. Everything is processed in memory over the offline
  endpoints; nothing is requested or stored, and the JWT signing key is never
  rendered or logged. A **Digest (.md)** action renders the saved in-memory
  workbench results as a bounded Markdown handoff (`h4k-fuzz-workbench.md`,
  summary readout only — never token, entries or key material).
+ **OpenAPI import** — paste an OpenAPI 3.x / Swagger 2.0 spec (JSON or YAML)
  and an optional base-URL override for a bounded readout of method/URL target
  rows with auth/deprecated/unresolved flags and per-row plus aggregated
  mutation points. The spec is parsed offline; raw spec text, body templates,
  operation summaries, tags and examples are never rendered, and nothing is
  fetched, called or stored.
+ **Container surfaces** — inventory Docker/containerd/kubelet runtimes,
  then fuzz one surface you own (job-based, candidates stream in). The
  Docker socket guard row audits the local runtime read-only or an optional
  pasted exposure snapshot (sockets, group membership, `DOCKER_HOST`, daemon
  listeners) and shows the 0-100 score, severity counts, findings and their
  hardening policy. No daemon socket is opened, and supplied snapshot values
  or `DOCKER_HOST` userinfo are never rendered.

### 4. Pivot — turn one shell into many

+ **Shells** — live sessions with a session console. Output is scanned for flag-shaped secrets.
+ **Credential ledger** — verified credentials only. Propagation plan + Execute replays them across in-scope services.
+ **Route map** — local interfaces and routes for pivot planning (read-only).
+ **Interrogate** — enumerate DBs/configs/APIs on a compromised host for flag-shaped strings; container-escape check (read-only detect).
+ **Session recon** — paste authorized post-exploit output (`sysinfo`/`getuid`/`env`/network/processes/persistence) and loot labels for an offline identity, facts, signal and finding readout, plus a Markdown digest download. Nothing is executed or stored, and secret values are never accepted or echoed.
+ **Try local root** — one-shot passwordless assessment (userns uid 0,
  docker-group read, SUID/caps/gates/CVE posture). Read-only, no password.
+ **Fire TV** — recon / pair / state / apps / screenshot for an Android TV
  you own. Pairing needs the on-TV code; shell-class actions need approval
  on the TV.

### 5. Persist — hold the win

A checklist, not implants: live sessions, banked credentials (your re-entry
keys), captured flags. **Re-enter** replays verified creds to get back in
after a lost shell. No fake persistence is claimed: if a shell dies, creds
are how you return.

### 6. Score — flags, objective, writeup

+ **Flags** — captured flags (value, host, auto/manual). Add manually or Scan output (auto-detect in console output).
+ **Crown jewels → attack paths** — declare objectives, Compute paths (or
  Flag paths for captured flags), read score/hops/vulns.
+ **Blue-team handoff** — Navigator layer, experimental Sigma bundle, and
  defender writeup generated from this engagement's observed techniques.
  Download Layer / Sigma / Writeup; everything is marked tune-before-use.
+ **ATT&CK & detection** — findings mapped to techniques with telemetry.
+ **Lab watch** — estate change history for the active engagement. Every
  auto-scan pass snapshots the in-scope estate and diffs it: new/vanished
  hosts, opened/closed services, changed banners, new/cleared CVE matches.
  Snapshot now baselines the latest finished scan; rescan (or auto-scan) to
  see what moved. Session and merged reports include a Lab watch section.
+ **Report** — machine-generated markdown writeup, Download MD. Includes a
  Lab watch section and a Blue-team handoff section (observed techniques).

---

## Command palette (`Ctrl+K`, filters as you type, Enter runs the first hit)

scan · neighbors · fingerprint · autopilot · nikto · gobuster · firetv ·
container-fuzz (`cfuzz`) · persist · score · theme · clear.

## Keyboard

| Key | Action |
|---|---|
| `Ctrl+K` | Command palette |
| `Ctrl+Enter` | Launch scan (Discover) |
| `T` | Toggle theme |
| `?` | Announce the shortcut list |
| `1`–`7` | Switch phase |
| `←` / `→` / `Home` / `End` | Move + activate a workspace tab |
| `j` / `k` / `h` / `l` | Next / prev phase |
| `Esc` | Close palette / drawer |

---

## Accessibility & responsiveness

+ Visible labels on every control; focus outlines preserved.
+ Workspace nav is an ARIA tablist (`role=tab` / `tabpanel`) with arrow-key
  navigation and live `aria-selected` / `aria-hidden` state.
+ The command palette and activity drawer are ARIA dialogs that trap `Tab`,
  restore focus to their opener on close, and close with `Esc`.
+ The activity log and toasts announce through hidden `aria-live` regions
  (`polite` for info, `assertive` for warnings/errors).
+ The page never scrolls sideways: cards stack, tables scroll inside their
  card (`.tbl-wrap`), the two-column workspace + rail collapses to one column
  under 900 px, the workspace strip scrolls, and the status bar sheds chrome
  as width shrinks (scope goes full-width ≤900px, pills collapse to dots
  ≤640px).
