// h4k kill-chain console.
// Phases: Discover → Recon → Exploit → Pivot → Persist → Score.
// Every control calls a real endpoint; nothing is decorative.

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const escA = (s) => esc(s).replace(/"/g, '&quot;');

const state = {
  tab: 'discover',
  engagementId: null,
  moves: [],
  shells: [],
  activeSession: null,
  scanTimer: null,
  fpTimer: null,
  apTimer: null,
  fzTimer: null,
  paTimer: null,
  cfTimer: null,
  statusTimer: null,
};

const TABS = ['discover', 'recon', 'exploit', 'pivot', 'persist', 'score', 'ops'];

/* ---------- http ---------- */

const api = async (url, opts = {}) => {
  const r = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const text = await r.text();
  try { return JSON.parse(text); }
  catch { return { status: r.status, detail: `${r.status} ${r.statusText}` }; }
};

const apiOrThrow = async (url, opts = {}) => {
  const res = await api(url, opts);
  if (res && res.detail && !res.job_id && !res.id && !res.hosts && !res.moves && !res.flags) {
    const d = res.detail;
    throw new Error(typeof d === 'string' ? d : JSON.stringify(d));
  }
  return res;
};

// /api/scan returns {id}, everything else returns {job_id}.
// Terminal states disagree too (done vs completed).
const jobIdOf = (res) => res && (res.job_id || res.id);
const isDone = (s) => ['done', 'completed', 'failed', 'error', 'aborted'].includes(s);

/* ---------- activity log ---------- */

function announce(msg, level = 'info') {
  const text = String(msg ?? '').slice(0, 500);
  const polite = $('a11y-live');
  const assertive = $('a11y-alert');
  if (level === 'error' || level === 'warn') {
    if (assertive) assertive.textContent = text;
  } else if (polite) {
    polite.textContent = text;
  }
}

function log(msg, level = 'info') {
  const el = $('activity-log');
  if (!el) return;
  const ts = new Date().toLocaleTimeString('en-US', { hour12: false });
  const div = document.createElement('div');
  div.className = `log-${level}`;
  div.textContent = `${ts} ${msg}`;
  el.appendChild(div);
  while (el.children.length > 300) el.removeChild(el.firstChild);
  el.scrollTop = el.scrollHeight;
  const rail = $('rail-log');
  if (rail) {
    rail.appendChild(div.cloneNode(true));
    while (rail.children.length > 40) rail.removeChild(rail.firstChild);
    rail.scrollTop = rail.scrollHeight;
  }
  announce(msg, level);
}

/* ---------- tabs + chain badges ---------- */

function setTab(tab) {
  if (!TABS.includes(tab)) return;
  state.tab = tab;
  document.querySelectorAll('.ws-panel').forEach((el) => {
    const active = el.dataset.tab === tab;
    el.classList.toggle('active', active);
    el.setAttribute('aria-hidden', String(!active));
  });
  document.querySelectorAll('.ws-btn').forEach((el) => {
    const active = el.dataset.tab === tab;
    el.classList.toggle('active', active);
    el.setAttribute('aria-selected', String(active));
    el.tabIndex = active ? 0 : -1;
  });
  if (tab === 'recon') { loadHosts(); loadVulns(); }
  if (tab === 'exploit') { refreshNextMove(); loadCredTargets(); }
  if (tab === 'pivot') { loadShells(); loadCredLedger(); }
  if (tab === 'persist') renderPersist();
  if (tab === 'score') { refreshFlags(); renderReportPreview(); refreshWatch(); refreshHandoff(); }
  if (tab === 'ops') setOpsPhase(state.opsPhase || 'labs');
}

const OPS_PHASES = ['labs', 'ad', 'telemetry', 'nightly', 'report', 'settings'];
const opsLoaded = {};

function setOpsPhase(phase) {
  if (!OPS_PHASES.includes(phase)) phase = 'labs';
  state.opsPhase = phase;
  document.querySelectorAll('.ops-pane').forEach((pane) => {
    pane.classList.toggle('active', pane.dataset.opsPane === phase);
  });
  document.querySelectorAll('#ops-phase-nav [data-ops-phase]').forEach((b) => {
    b.classList.toggle('active', b.dataset.opsPhase === phase);
  });
  if (!opsLoaded[phase]) {
    opsLoaded[phase] = true;
    const loader = OPS_LOADERS[phase];
    if (loader) loader();
  }
}

const OPS_LOADERS = {
  labs: opsLoadLabs,
  telemetry: opsLoadTelemetry,
  nightly: opsLoadNightly,
  report: opsLoadReport,
  settings: opsLoadSettings,
};


function badge(id, n) {
  const el = $(id);
  if (el) el.textContent = n > 0 ? `· ${n}` : '';
}

/* ---------- scope + status ---------- */

async function currentEngagementId() {
  if (state.engagementId) return state.engagementId;
  try {
    const s = await api('/api/session');
    state.engagementId = (s.scope && s.scope.engagement_id) || null;
    return state.engagementId;
  } catch { return null; }
}

async function loadScopeSelect() {
  const sel = $('scope-select');
  if (!sel) return;
  try {
    const res = await api('/api/engagement');
    const s = await api('/api/session');
    const cur = (s.scope && s.scope.engagement_id) || '';
    state.engagementId = cur || null;
    sel.innerHTML = '';
    const none = document.createElement('option');
    none.value = ''; none.textContent = 'scope: none';
    sel.appendChild(none);
    (res.engagements || []).forEach((e) => {
      const o = document.createElement('option');
      o.value = e.id; o.textContent = `scope: ${e.name}`;
      sel.appendChild(o);
    });
    sel.value = cur;
    updateScopeSummary(res.engagements || [], cur);
  } catch { /* offline */ }
}

function updateScopeSummary(engs, cur) {
  const el = $('scope-summary');
  if (!el) return;
  const e = (engs || []).find((x) => x.id === cur);
  el.textContent = e ? `${e.name}: ${(e.scope || []).join(', ')}` : 'no scope — recon only, nothing recorded';
  const form = $('scope-create');
  if (form) form.hidden = !!e;
}

function setPill(id, text, level) {
  const el = $(id);
  if (!el) return;
  const dot = el.querySelector('.dot');
  if (dot) dot.className = `dot ${level}`;
  const span = el.querySelector('span:last-child');
  if (span) span.textContent = text;
}

async function refreshStatus() {
  let daemonLine = '';
  try {
    const h = await api('/api/health');
    const msfUp = !!(h.msf && h.msf.reachable);
    setPill('msf-status', msfUp ? 'msf up' : 'msf down', msfUp ? 'online' : 'offline');
    const svc = (h.services) || {};
    const parts = Object.keys(svc).sort().map((n) => {
      const s = svc[n] || {};
      const mark = s.up ? '✓' : (s.degraded ? '!' : '✗');
      const rest = s.restarts_total ? ` (r${s.restarts_total})` : '';
      return `${esc(n)} ${mark}${rest}`;
    });
    if (parts.length) daemonLine = parts.join(' · ');
  } catch { setPill('msf-status', 'msf ?', 'offline'); }
  try {
    const c = await api('/api/capabilities');
    const tools = c.tools ? Object.values(c.tools).filter((t) => t.installed).length : '?';
    setPill('cap-status', `caps: ${tools} tools`, 'online');
  } catch { setPill('cap-status', 'caps ?', 'offline'); }
  let hosts = 0, services = 0, vulns = 0;
  try {
    const m = await api('/api/map/status');
    const st = (m.status && (m.status.running ? 'running' : m.status.last_status)) || 'idle';
    setPill('autoscan-status', `scan ${st}`, m.status && m.status.running ? 'online' : 'offline');
    const ls = document.querySelector('[data-testid="live-map-state"]');
    if (ls) ls.textContent = `auto-scan: ${st}`;
    hosts = m.host_count || 0; services = m.service_count || 0; vulns = m.vuln_count || 0;
    const lc = document.querySelector('[data-testid="live-map-counts"]');
    if (lc) lc.textContent = `${hosts} hosts · ${services} services · ${vulns} vulns`;
  } catch { /* offline */ }
  try {
    const s = await api('/api/session');
    hosts = Math.max(hosts, s.hosts || 0);
    $('host-counter').textContent = `${hosts} hosts`;
  } catch { /* offline */ }
  badge('ws-count-discover', hosts);
  badge('ws-count-recon', vulns || services);
  const engId = await currentEngagementId();
  let flags = 0, shells = 0, creds = 0;
  if (engId) {
    try {
      const f = await api(`/api/engagement/${engId}/flags`);
      flags = f.count ?? (f.flags || []).length;
      $('flag-counter').textContent = `${flags} flag${flags === 1 ? '' : 's'}`;
    } catch { /* ignore */ }
    try {
      const c = await api(`/api/engagement/${engId}/credentials`);
      creds = (c.credentials || []).length;
    } catch { /* ignore */ }
  } else {
    $('flag-counter').textContent = '0 flags';
  }
  try {
    const s = await api('/api/sessions');
    shells = (s.sessions || []).length;
  } catch { /* ignore */ }
  badge('ws-count-exploit', state.moves.length);
  badge('ws-count-pivot', shells + creds);
  badge('ws-count-persist', shells);
  badge('ws-count-score', flags);
  renderSteps({
    scoped: !!engId,
    scanned: hosts > 0,
    fingerprinted: services > 0,
    won: flags > 0 || shells > 0,
  });
  const rs = $('rail-session');
  if (rs) {
    rs.innerHTML =
      `<div>scope <b>${esc(engId ? engId.slice(0, 8) : 'none')}</b></div>` +
      `<div>hosts <b>${hosts}</b> · services <b>${services}</b> · vulns <b>${vulns}</b></div>` +
      `<div>shells <b>${shells}</b> · creds <b>${creds}</b> · flags <b>${flags}</b></div>` +
      (daemonLine ? `<div data-testid="rail-services">daemons ${daemonLine}</div>` : '');
  }
  const rsc = $('rail-scope');
  if (rsc) rsc.textContent = engId ? engId.slice(0, 8) : 'no scope';
}

function renderSteps(st) {
  // Discover-tab stepper: where am I in scope → scan → fingerprint → win.
  const steps = [
    ['step-scope', st.scoped],
    ['step-scan', st.scanned],
    ['step-fingerprint', st.fingerprinted],
    ['step-win', st.won],
  ];
  steps.forEach(([id, done], i) => {
    const el = $(id);
    if (!el) return;
    el.classList.toggle('done', !!done);
    const label = ['Scope', 'Scan', 'Fingerprint', 'Win'][i];
    el.textContent = `${done ? '✓' : `${i + 1} ·`} ${label}`;
  });
}

/* ---------- 1. discover ---------- */

async function pollJob(jobId, onDone) {
  try {
    const j = await api(`/api/jobs/${jobId}`);
    const pct = j.progress || 0;
    $('scan-status').textContent = `${j.status || 'running'} ${pct}%${j.current_module ? ' · ' + j.current_module : ''}`;
    if (isDone(j.status)) {
      if (state.scanTimer) { clearInterval(state.scanTimer); state.scanTimer = null; }
      onDone(j);
    }
  } catch (e) { log(`job poll failed: ${e.message}`, 'error'); }
}

async function launchScan() {
  const target = $('target').value.trim();
  if (!target) { log('enter a target IP or CIDR first', 'error'); $('target').focus(); return; }
  const engId = await currentEngagementId();
  if (!engId) {
    log('no scope: create one above (name + authorized CIDRs) before scanning — scans stay read-only without it', 'error');
    const c = $('scope-cidrs'); if (c && !$('scope-create').hidden) c.focus();
    return;
  }
  $('scan-status').textContent = 'starting…';
  try {
    const res = await api('/api/scan', {
      method: 'POST',
      body: { target, mode: $('mode-select').value, depth: $('depth-select').value, do_dns_recon: false, do_vuln_scan: true, try_default_creds: false, open_sessions: false, do_attack: false },
    });
    if (!jobIdOf(res)) { log(`scan refused: ${res.detail || JSON.stringify(res)}`, 'error'); $('scan-status').textContent = 'idle'; return; }
    const scanId = jobIdOf(res);
    log(`scan ${scanId} → ${target}`, 'info');
    if (state.scanTimer) clearInterval(state.scanTimer);
    state.scanTimer = setInterval(() => pollJob(scanId, async (j) => {
      $('scan-status').textContent = j.cached ? 'done · cached' : 'done';
      refreshStatus(); refreshNextMove();
    }), 2000);
  } catch (e) { log(`scan failed: ${e.message}`, 'error'); }
}

async function launchNeighbors() {
  try {
    const res = await api('/api/neighbors/scan', { method: 'POST' });
    if (!jobIdOf(res)) { log(`neighbors refused: ${res.detail || 'error'}`, 'error'); return; }
    log(`neighbor discovery ${jobIdOf(res)}`, 'info');
    if (state.scanTimer) clearInterval(state.scanTimer);
    state.scanTimer = setInterval(() => pollJob(jobIdOf(res), async (j) => {
      $('scan-status').textContent = j.cached ? 'done · cached' : 'done';
      refreshStatus(); refreshNextMove();
    }), 2000);
  } catch (e) { log(`neighbors failed: ${e.message}`, 'error'); }
}

async function launchNeighbors6() {
  $('ipv6-body').textContent = 'discovering IPv6 neighbors…';
  try {
    const engId = await currentEngagementId();
    const target = $('target').value.trim();
    const cidr = /:/.test(target) ? target : null;
    const res = await api('/api/net/ipv6/discover', {
      method: 'POST', body: { cidr, engagement_id: engId || null },
    });
    const rows = (res.neighbors || []).map((n) => `<div data-testid="ipv6-neighbor">${esc(n.ip)} <span class="muted">${esc(n.dev || '')} ${esc(n.mac || '')} ${esc(n.state || '')}</span></div>`).join('');
    $('ipv6-body').innerHTML = rows || 'no IPv6 neighbors seen';
    if (res.recorded) log(`ipv6: ${res.recorded} in-scope host(s) recorded`, 'success');
    if ((res.skipped_out_of_scope || []).length) log(`ipv6: ${res.skipped_out_of_scope.length} out-of-scope skipped`, 'warn');
  } catch (e) { $('ipv6-body').textContent = `ipv6 failed: ${e.message}`; }
}

/* ---------- 2. recon ---------- */

function renderHosts(rows) {
  const tb = $('hosts-tbody');
  const empty = $('hosts-empty');
  const count = $('hosts-count');
  if (!tb) return;
  if (!rows.length) { tb.innerHTML = ''; if (empty) empty.hidden = false; if (count) count.textContent = '0 hosts'; return; }
  if (empty) empty.hidden = true;
  if (count) count.textContent = `${new Set(rows.map((r) => r.ip)).size} hosts · ${rows.length} services`;
  tb.innerHTML = rows.map((r) => `<tr><td>${esc(r.ip)}</td><td>${esc(r.port)}</td><td>${esc(r.service || '')}</td><td>${esc(r.product || '')}</td><td>${esc(r.version || '')}</td><td><button class="btn small" data-act="exploit" data-ip="${escA(r.ip)}" data-port="${escA(r.port)}" data-svc="${escA(r.service || '')}">exploit</button></td></tr>`).join('');
}

async function loadHosts() {
  try {
    const res = await api('/api/neighbors');
    const rows = [];
    // the endpoint returns {neighbors: [...]} (services merged from the
    // fingerprint store); older shapes used `hosts`.
    (res.neighbors || res.hosts || []).forEach((h) => {
      const ip = h.ip || h.address;
      (h.services || []).forEach((s) => {
        if (s.state && s.state !== 'open') return;
        rows.push({ ip, port: `${s.port}/${s.proto || 'tcp'}`, service: s.service, product: s.product, version: s.version });
      });
    });
    renderHosts(rows);
  } catch (e) { log(`hosts load failed: ${e.message}`, 'error'); }
}

function renderVulns(rows) {
  const tb = $('vulns-tbody');
  const empty = $('vulns-empty');
  const count = $('vulns-count');
  if (!tb) return;
  if (!rows.length) { tb.innerHTML = ''; if (empty) empty.hidden = false; if (count) count.textContent = '0 findings'; return; }
  if (empty) empty.hidden = true;
  if (count) count.textContent = `${rows.length} findings`;
  tb.innerHTML = rows.map((v) => `<tr><td>${esc(v.ip)}</td><td>${esc(v.port)}</td><td>${esc(v.id || v.name || '')}</td><td>${esc(v.severity || '')}</td><td><button class="btn small danger" data-act="exploit" data-ip="${escA(v.ip)}" data-port="${escA(v.port || '')}" data-module="${escA(v.module || '')}">fire</button></td></tr>`).join('');
}

async function loadVulns() {
  try {
    const res = await api('/api/neighbors/vulns');
    renderVulns(res.vulns || []);
    const cs = $('cve-status');
    if (cs) {
      const st = await api('/api/cves/status').catch(() => null);
      if (st) cs.textContent = `cve db: ${st.count || '?'} entries${st.stale ? ' (stale)' : ''}`;
      const rb = $('btn-cve-refresh');
      if (rb) rb.hidden = !(st && st.stale);
    }
  } catch (e) { log(`vulns load failed: ${e.message}`, 'error'); }
}

async function startFingerprint(full = false) {
  try {
    const res = await api('/api/neighbors/fingerprint', {
      method: 'POST',
      body: full ? { full: true } : {},
    });
    if (!jobIdOf(res)) { log(`fingerprint refused: ${res.detail || 'error'}`, 'error'); return; }
    log(`fingerprint ${jobIdOf(res)}`, 'info');
    const jobId = jobIdOf(res);
    if (state.fpTimer) clearInterval(state.fpTimer);
    state.fpTimer = setInterval(async () => {
      try {
        const st = await api(`/api/neighbors/fingerprint/status/${jobId}`);
        if (isDone(st.status)) {
          clearInterval(state.fpTimer); state.fpTimer = null;
          await loadHosts(); await loadVulns(); refreshNextMove(); refreshStatus();
        }
      } catch (e) { log(`fingerprint poll: ${e.message}`, 'error'); }
    }, 2000);
  } catch (e) { log(`fingerprint failed: ${e.message}`, 'error'); }
}

/* ---------- 3. exploit ---------- */

async function refreshNextMove() {
  const list = $('next-move-list');
  const engId = await currentEngagementId();
  if (!engId) {
    if (list) list.innerHTML = '<span>no active scope</span>';
    const q = $('attack-queue');
    if (q) q.innerHTML = '';
    const e = $('attack-empty');
    if (e) e.hidden = false;
    const c = $('attack-queue-count');
    if (c) c.textContent = '0 moves';
    state.moves = [];
    badge('ws-count-exploit', 0);
    return;
  }
  try {
    const res = await api(`/api/engagement/${engId}/next-move`);
    const moves = res.moves || [];
    state.moves = moves;
    badge('ws-count-exploit', moves.length);
    if (list) list.innerHTML = moves.length ? `<b>${esc(moves[0].title)}</b><span>${esc(moves[0].rationale || '')}</span>` : '<span>queue clear</span>';
    const q = $('attack-queue');
    const empty = $('attack-empty');
    const cnt = $('attack-queue-count');
    if (cnt) cnt.textContent = `${moves.length} move${moves.length === 1 ? '' : 's'}`;
    if (!moves.length) { if (q) q.innerHTML = ''; if (empty) empty.hidden = false; return; }
    if (empty) empty.hidden = true;
    if (q) {
      q.innerHTML = moves.map((m, i) => `<div class="move${m.kind === 'attack_path' ? ' hot' : ''}"><span class="kind">${esc(m.kind)}</span><span><span class="title">${esc(m.title)}</span><br /><span class="why">${esc(m.rationale || '')}</span></span><button class="btn small danger" data-move="${i}">fire</button></div>`).join('');
    }
  } catch { if (list) list.innerHTML = '<span>queue unavailable</span>'; }
}

async function fireMove(m) {
  if (!m) return;
  if (m.kind === 'exploit' && m.module) {
    setTab('exploit');
    try {
      const res = await api('/api/attack', { method: 'POST', body: { target: m.host, host: m.host, services: [], module: m.module, port: m.port || null, open_sessions: false } });
      log(jobIdOf(res) ? `exploit ${m.module} → ${m.host} (${jobIdOf(res)})` : `exploit refused: ${res.detail}`, jobIdOf(res) ? 'success' : 'error');
    } catch (e) { log(`exploit failed: ${e.message}`, 'error'); }
  } else if (m.kind === 'default_creds') {
    setTab('exploit');
    log(`try default creds on ${m.host}:${m.port} (${m.service})`, 'warn');
    launchPassAttack(m.host, m.port, m.service);
  } else if (m.kind === 'fuzz') {
    setTab('exploit');
    startFuzzing();
  } else {
    setTab('discover');
    if (m.host && $('target')) { $('target').value = m.host; launchScan(); }
  }
}

async function startAutopilot() {
  const btn = $('btn-ap-start');
  if (btn) btn.disabled = true;
  try {
    const res = await api('/api/autopilot/start', { method: 'POST' });
    if (!jobIdOf(res)) { log(`autopilot refused: ${res.detail || 'no scope?'}`, 'error'); if (btn) btn.disabled = false; return; }
    log('autopilot engaged', 'warn');
    $('btn-ap-stop').hidden = false;
    $('ap-log').textContent = '';
    if (state.apTimer) clearInterval(state.apTimer);
    state.apTimer = setInterval(pollAutopilot, 2000);
    pollAutopilot();
  } catch (e) { log(`autopilot failed: ${e.message}`, 'error'); if (btn) btn.disabled = false; }
}

async function stopAutopilot() {
  try { await api('/api/autopilot/stop', { method: 'POST' }); } catch { /* ignore */ }
  if (state.apTimer) { clearInterval(state.apTimer); state.apTimer = null; }
  $('btn-ap-start').disabled = false;
  $('btn-ap-stop').hidden = true;
  log('autopilot stopped', 'warn');
}

async function pollAutopilot() {
  try {
    const st = await api('/api/autopilot/status');
    if (st.status === 'idle') { $('ap-status').textContent = 'idle'; return; }
    $('ap-status').textContent = st.stage || st.status || 'running';
    if (Array.isArray(st.log)) {
      const box = $('ap-log');
      const fresh = st.log.slice(-120).join('\n');
      if (box.textContent !== fresh) { box.textContent = fresh; box.scrollTop = box.scrollHeight; }
    }
    const entries = Object.entries(st.hosts || {});
    if (entries.length) {
      $('ap-tbody').innerHTML = entries.map(([ip, h]) => `<tr><td>${esc(ip)}</td><td>${esc(h.stage || '')}${h.session_id ? ' 💀' : ''}</td><td>${esc((h.services || []).map((s) => s.port).join(', '))}</td><td>${esc((h.vulns || []).join(', '))}</td><td>${esc(h.creds || '')}</td></tr>`).join('');
    }
    if (st.done || (st.status && st.status !== 'running')) {
      if (state.apTimer) { clearInterval(state.apTimer); state.apTimer = null; }
      $('btn-ap-start').disabled = false;
      $('btn-ap-stop').hidden = true;
      const sum = $('ap-summary');
      if (sum) sum.hidden = false;
      const vals = entries.map(([, h]) => h);
      $('ap-chip-hosts').textContent = `${entries.length} hosts`;
      $('ap-chip-vulns').textContent = `${vals.filter((h) => (h.vulns || []).length).length} with vulns`;
      const m = String(st.message || '');
      $('ap-chip-creds').textContent = `${(m.match(/(\d+) cred/) || [0, 0])[1]} creds`;
      $('ap-chip-sessions').textContent = `${(m.match(/(\d+) session/) || [0, 0])[1]} sessions`;
      log(`autopilot complete: ${m}`, 'success');
      await loadHosts(); await loadVulns(); refreshNextMove(); refreshStatus();
    }
  } catch (e) { log(`autopilot poll: ${e.message}`, 'error'); }
}

async function loadCredTargets() {
  try {
    await loadPassProfiles();
    const res = await api('/api/passattack/targets');
    const targets = res.targets || [];
    $('cred-targets-count').textContent = `${targets.length} targets`;
    $('cred-targets-empty').hidden = targets.length > 0;
    $('cred-targets-tbody').innerHTML = targets.map((t, i) => `<tr><td>${esc(t.ip)}</td><td>${esc(String(t.port))}</td><td>${esc(t.service)}</td><td>${esc(t.product || '')}</td><td><button class="btn small danger" data-cred="${i}">attack</button></td></tr>`).join('');
    $('cred-targets-tbody').dataset.json = JSON.stringify(targets);
  } catch (e) { log(`cred targets failed: ${e.message}`, 'error'); }
}

async function loadPassProfiles() {
  const sel = $('pa-profile');
  if (!sel || sel.dataset.loaded) return;
  try {
    const res = await api('/api/passattack/profiles');
    sel.innerHTML = (res.profiles || []).map((p) => `<option value="${esc(p.name)}"${p.name === res.default ? ' selected' : ''}>${esc(p.label)}</option>`).join('');
    sel.dataset.loaded = '1';
  } catch (e) { log(`hydra profiles failed: ${e.message}`, 'error'); }
}

async function launchPassAttack(host, port, service) {
  try {
    const profile = $('pa-profile')?.value || undefined;
    const resume = !!$('pa-resume')?.checked;
    if (host && service) {
      try {
        const plan = await api('/api/passattack/plan', { method: 'POST', body: { host, port: port ? parseInt(port, 10) : undefined, service, profile } });
        log(`hydra plan: ${plan.profile.label} · ${plan.total_chunks} chunk(s) · resume ${plan.resume.state}`, 'info');
      } catch { /* the launch below reports the real error */ }
    }
    const res = await api('/api/passattack', { method: 'POST', body: { host: host || undefined, port: port ? parseInt(port, 10) : undefined, service: service || undefined, profile, resume } });
    if (!jobIdOf(res)) { log(`password attack refused: ${res.detail || 'error'}`, 'error'); return; }
    log(`password attack ${jobIdOf(res)}`, 'warn');
    const jobId = jobIdOf(res);
    if (state.paTimer) clearInterval(state.paTimer);
    state.paTimer = setInterval(async () => {
      try {
        const st = await api(`/api/passattack/${jobId}`);
        if (isDone(st.status)) {
          clearInterval(state.paTimer); state.paTimer = null;
          log(`password attack done: ${(st.creds || []).length} cred(s)`, 'success');
          loadCredTargets(); refreshNextMove(); refreshStatus();
        }
      } catch (e) { log(`password poll: ${e.message}`, 'error'); }
    }, 2000);
  } catch (e) { log(`password attack failed: ${e.message}`, 'error'); }
}

async function sanitizerDiff() {
  const report = $('sandiff-report').value.trim();
  if (!report) { log('sanitizer diff needs a pasted report', 'warn'); return; }
  $('sandiff-body').textContent = 'comparing sanitizers (offline)…';
  $('sandiff-status').textContent = '';
  try {
    const res = await api('/api/source/sanitizer/diff', { method: 'POST', body: { report } });
    const rows = (res.matrix || []).map((m) => `${m.sanitizer}: ${m.would_detect}`).join(', ');
    $('sandiff-body').innerHTML = `<div data-testid="sandiff-findings">${esc(`${res.detected || '?'} → ${res.bug_class || 'unknown'}${res.cwe ? ` (${res.cwe})` : ''} · ${rows}${(res.blind_spots || []).length ? ` · blind: ${res.blind_spots.join(', ')}` : ''}${res.recommendation && res.recommendation.build ? ` · rebuild: ${res.recommendation.build}` : ''}`)}</div>`;
    $('sandiff-status').textContent = res.bug_class || 'unknown';
    log(`sanitizer diff done: ${res.bug_class}`, 'success');
  } catch (e) {
    $('sandiff-body').textContent = `sanitizer diff failed: ${e.message}`;
    log(`sanitizer diff failed: ${e.message}`, 'error');
  }
}

async function coverageImport() {
  const raw = $('cov-paste').value.trim();
  if (!raw) { log('coverage import needs an llvm-cov HTML or lcov report', 'warn'); return; }
  const isLcov = /^(?:TN|SF):/m.test(raw);
  const body = isLcov ? { lcov: raw } : { html: raw };
  const gateValue = parseInt($('cov-threshold').value, 10);
  if (Number.isFinite(gateValue)) body.threshold = Math.max(0, Math.min(100, gateValue));
  $('cov-body').textContent = 'reading coverage (offline)…';
  $('cov-status').textContent = '';
  try {
    const res = await api('/api/coverage/import', { method: 'POST', body });
    if (!res.badge) throw new Error(typeof res.detail === 'string' ? res.detail : 'coverage import failed');
    const badge = res.badge || {};
    const palette = ['brightgreen', 'green', 'yellow', 'orange', 'red', 'lightgrey'];
    const color = palette.includes(badge.color) ? badge.color : 'lightgrey';
    const summary = res.summary || {};
    const gate = res.gate && res.gate.threshold !== undefined
      ? ` · gate ${res.gate.passed ? 'PASS' : 'FAIL'} (≥${res.gate.threshold}%)`
      : '';
    const worst = summary.worst_file ? ` · worst ${summary.worst_file} ${summary.worst_percent}%` : '';
    const lines = (res.totals && res.totals.lines && res.totals.lines.display) || 'n/a';
    $('cov-body').innerHTML = `<span class="cov-badge cov-${color}" data-testid="cov-badge">${esc(badge.label || 'coverage')}: ${esc(badge.message || 'n/a')}</span> <span data-testid="cov-summary">${esc(`${lines} lines · ${summary.files || 0} file(s)${worst}${gate}`)}</span>`;
    $('cov-status').textContent = badge.message || 'n/a';
    log(`coverage badge: ${badge.message} (${badge.color})`, res.gate && res.gate.passed === false ? 'warn' : 'success');
  } catch (e) {
    $('cov-body').textContent = `coverage import failed: ${e.message}`;
    log(`coverage import failed: ${e.message}`, 'error');
  }
}

const MAX_OA_ROWS = 12;
const MAX_OA_MUTATION_ITEMS = 12;

async function openapiImport() {
  const spec = $('oa-spec').value.trim();
  if (!spec) {
    $('oa-body').textContent = 'paste an OpenAPI / Swagger spec first (JSON or YAML)';
    $('oa-status').textContent = 'missing spec';
    log('OpenAPI import needs a spec (JSON or YAML)', 'warn');
    return;
  }
  const body = { spec };
  const base = $('oa-base').value.trim();
  if (base) body.base_url = base;
  $('oa-body').textContent = 'parsing spec (offline)…';
  $('oa-status').textContent = '';
  try {
    const res = await api('/api/openapi/import', { method: 'POST', body });
    if (!Array.isArray(res.targets)) throw new Error(typeof res.detail === 'string' ? res.detail : 'OpenAPI import failed');
    const s = res.summary || {};
    const targets = res.targets || [];
    const head = `${s.spec_version || 'spec'} (${s.source_format || 'json'}) · ${s.operations || 0} operation(s) · ${s.targets || 0} target(s) · ${s.parameters || 0} param(s) · ${s.auth_operations || 0} auth · ${s.mutating_operations || 0} mutating · ${s.resolved_urls || 0}/${s.targets || 0} URL resolved`;
    const shown = targets.slice(0, MAX_OA_ROWS);
    const rows = shown.map((t) => {
      const muts = Array.isArray(t.mutation_points) ? t.mutation_points : [];
      const flags = `${t.auth_required ? ' [auth]' : ''}${t.deprecated ? ' [deprecated]' : ''}${t.url_resolved === false ? ' [unresolved]' : ''}`;
      const shownMuts = muts.slice(0, 4).map(esc).join(', ');
      const moreMuts = muts.length > 4 ? ` +${muts.length - 4} more` : '';
      const mutText = muts.length ? ` · ${muts.length} mutation point(s): ${shownMuts}${esc(moreMuts)}` : ' · 0 mutation point(s)';
      return `<div data-testid="oa-target-row">${esc(t.method || '')} ${esc(t.url || t.path || '')}${esc(flags)}${mutText}</div>`;
    }).join('');
    const omitted = targets.length > shown.length
      ? `<div class="muted" data-testid="oa-omitted">+${targets.length - shown.length} more target(s) omitted</div>`
      : '';
    const allMuts = [...new Set(targets.flatMap((t) => (Array.isArray(t.mutation_points) ? t.mutation_points : [])))].sort();
    const shownAllMuts = allMuts.slice(0, MAX_OA_MUTATION_ITEMS);
    const mutMore = allMuts.length > shownAllMuts.length ? ` +${allMuts.length - shownAllMuts.length} more` : '';
    const mutations = `<div class="muted" data-testid="oa-mutations">mutation points (${allMuts.length}): ${allMuts.length ? esc(shownAllMuts.join(', ')) : 'none'}${esc(mutMore)}</div>`;
    const issues = (res.issues || []).slice(0, 3);
    $('oa-body').innerHTML = `<div data-testid="oa-summary">${esc(head)}</div>`
      + (rows ? `<div data-testid="oa-targets">${rows}</div>` : '')
      + omitted
      + mutations
      + (issues.length ? `<div class="muted" data-testid="oa-issues">${issues.map(esc).join('<br>')}</div>` : '');
    $('oa-status').textContent = `${s.targets || 0} target(s)`;
    log(`OpenAPI import: ${s.targets || 0} fuzz target(s) ready (offline plan)`, 'success');
  } catch (e) {
    $('oa-body').textContent = `OpenAPI import failed: ${e.message}`;
    $('oa-status').textContent = 'failed';
    log(`OpenAPI import failed: ${e.message}`, 'error');
  }
}

async function graphqlImport() {
  const schemaText = $('gql-schema').value.trim();
  if (!schemaText) { log('GraphQL import needs introspection JSON', 'warn'); return; }
  const body = { schema_text: schemaText };
  const base = $('gql-base').value.trim();
  if (base) body.base_url = base;
  $('gql-body').textContent = 'parsing introspection (offline)…';
  $('gql-status').textContent = '';
  try {
    const res = await api('/api/graphql/import', { method: 'POST', body });
    if (!Array.isArray(res.targets)) throw new Error(typeof res.detail === 'string' ? res.detail : 'GraphQL import failed');
    const s = res.summary || {};
    const ops = s.operation_types || {};
    const head = `${s.root_fields || 0} root field(s) · ${s.targets || 0} target(s) · ${s.arguments || 0} arg(s) · ${s.leaf_fields || 0} leaf(s) · depth ${s.depth || 0}`
      + ` · ${ops.query || 0} query / ${ops.mutation || 0} mutation / ${ops.subscription || 0} subscription`;
    const sample = (res.targets || []).slice(0, 3).map(t => `${t.operation_type} ${t.field}${t.returns_list ? ' [list]' : ''}`);
    const issues = (res.issues || []).slice(0, 3);
    $('gql-body').innerHTML = `<div data-testid="gql-summary">${esc(head)}</div>`
      + (sample.length ? `<div data-testid="gql-targets">${sample.map(esc).join('<br>')}</div>` : '')
      + (issues.length ? `<div class="muted" data-testid="gql-issues">${issues.map(esc).join('<br>')}</div>` : '');
    $('gql-status').textContent = `${s.targets || 0} target(s)`;
    log(`GraphQL import: ${s.targets || 0} probe target(s) ready (offline plan)`, 'success');
  } catch (e) {
    $('gql-body').textContent = `GraphQL import failed: ${e.message}`;
    log(`GraphQL import failed: ${e.message}`, 'error');
  }
}

async function websocketFuzz() {
  const payload = $('ws-payload').value;
  const mutations = $('ws-muts').value.split(',').map((s) => s.trim()).filter(Boolean);
  const body = { payload, mutations, max_cases: 32 };
  const replay = $('ws-replay').checked;
  const url = $('ws-url').value.trim();
  if (replay && !url) { log('WebSocket replay needs a ws:// URL you own', 'warn'); return; }
  if (replay) { body.replay = true; body.url = url; }
  $('ws-body').textContent = replay ? 'sending frame mutations (explicit replay)…' : 'building frame mutations (offline)…';
  $('ws-status').textContent = '';
  try {
    const res = await api('/api/ws/fuzz', { method: 'POST', body });
    if (!Array.isArray(res.cases)) throw new Error(typeof res.detail === 'string' ? res.detail : 'WebSocket fuzz failed');
    const kinds = (res.kinds || []).join(', ') || 'none';
    const head = `${res.case_count || 0} case(s) · ${res.payload_bytes || 0} payload byte(s) · ${kinds}`
      + (res.omitted ? ` · ${res.omitted} omitted` : '')
      + (res.replay ? ` · replay ${res.replay.sent || 0} sent (${Object.entries(res.replay.outcomes || {}).map(([k, v]) => `${k} ${v}`).join(', ') || 'no data'})` : ' · offline plan');
    const sample = (res.cases || []).slice(0, 5).map((c) => `${c.id} · ${c.frame_count} frame(s) · ${c.bytes} byte(s)`);
    $('ws-body').innerHTML = `<div data-testid="ws-summary">${esc(head)}</div>`
      + (sample.length ? `<div data-testid="ws-cases">${sample.map(esc).join('<br>')}</div>` : '');
    $('ws-status').textContent = `${res.case_count || 0} case(s)`;
    log(`WebSocket fuzz: ${res.case_count || 0} frame mutation(s) ready${res.replay ? ' (replayed)' : ' (offline plan)'}`, 'success');
  } catch (e) {
    $('ws-body').textContent = `WebSocket fuzz failed: ${e.message}`;
    log(`WebSocket fuzz failed: ${e.message}`, 'error');
  }
}

async function grpcImport() {
  const descriptorText = $('grpc-desc').value.trim();
  if (!descriptorText) { log('gRPC import needs a FileDescriptorSet JSON', 'warn'); return; }
  const body = { descriptor_text: descriptorText };
  const target = $('grpc-target').value.trim();
  if (target) body.target = target;
  $('grpc-body').textContent = 'parsing descriptor set (offline)…';
  $('grpc-status').textContent = '';
  try {
    const res = await api('/api/grpc/import', { method: 'POST', body });
    if (!Array.isArray(res.targets)) throw new Error(typeof res.detail === 'string' ? res.detail : 'gRPC import failed');
    const s = res.summary || {};
    const head = `${s.services_matched || 0}/${s.services || 0} service(s) · ${s.targets || 0} method target(s) · ${s.messages || 0} message(s) · ${s.mutation_points || 0} mutation point(s) · ${s.streaming_methods || 0} streaming`;
    const sample = (res.targets || []).slice(0, 3).map(t => `${t.path}${t.client_streaming || t.server_streaming ? ' [stream]' : ''}`);
    const issues = (res.issues || []).slice(0, 3);
    $('grpc-body').innerHTML = `<div data-testid="grpc-summary">${esc(head)}</div>`
      + (sample.length ? `<div data-testid="grpc-targets">${sample.map(esc).join('<br>')}</div>` : '')
      + (issues.length ? `<div class="muted" data-testid="grpc-issues">${issues.map(esc).join('<br>')}</div>` : '');
    $('grpc-status').textContent = `${s.targets || 0} target(s)`;
    log(`gRPC import: ${s.targets || 0} method target(s) ready (offline plan)`, 'success');
  } catch (e) {
    $('grpc-body').textContent = `gRPC import failed: ${e.message}`;
    log(`gRPC import failed: ${e.message}`, 'error');
  }
}

const MAX_WB_ROWS = 12;
const MAX_WB_TOKEN_CHARS = 2000;
const wbLastResults = { dictionary: null, encode: null, jwt: null, regex: null };

function wbList(value) {
  return String(value || '').split(',').map((part) => part.trim()).filter(Boolean);
}

function wbLines(value) {
  return String(value || '').split(/\r?\n/).filter((line) => line.length > 0);
}

async function wbCatalog() {
  $('wb-catalog-body').textContent = 'loading catalog (offline)…';
  $('wb-catalog-status').textContent = '';
  try {
    const res = await api('/api/fuzz-workbench');
    if (!Array.isArray(res.presets)) throw new Error(typeof res.detail === 'string' ? res.detail : 'workbench catalog failed');
    const presets = res.presets || [];
    const encodings = (res.encodings || []).map((item) => item.name).filter(Boolean);
    const algorithms = res.jwt_algorithms || [];
    const flags = res.regex_flags || [];
    const limits = res.limits || {};
    const summary = `${presets.length} preset(s) · ${encodings.length} encoding(s) · JWT ${algorithms.join('/') || 'none'} · ${flags.length} regex flag(s) · caps ${limits.entries || 0} entries / ${limits.entry_length || 0} chars / ${limits.matches || 0} matches`;
    const shown = presets.slice(0, MAX_WB_ROWS);
    const rows = shown.map((preset) => `<div data-testid="wb-catalog-preset">${esc(preset.name || '')} · ${esc(preset.count || 0)} entries</div>`).join('');
    const omitted = presets.length > shown.length
      ? `<div class="muted" data-testid="wb-catalog-omitted">+${presets.length - shown.length} more preset(s) omitted</div>`
      : '';
    $('wb-catalog-body').innerHTML = `<div data-testid="wb-catalog-summary">${esc(summary)}</div>`
      + (rows ? `<div data-testid="wb-catalog-presets">${rows}</div>` : '')
      + omitted
      + `<div class="muted" data-testid="wb-catalog-encodings">encodings: ${esc(encodings.join(', ') || 'none')}</div>`;
    $('wb-catalog-status').textContent = `${presets.length} presets`;
    log(`fuzz workbench catalog: ${presets.length} preset(s) (offline)`, 'success');
  } catch (e) {
    $('wb-catalog-body').textContent = `workbench catalog failed: ${e.message}`;
    $('wb-catalog-status').textContent = 'failed';
    log(`fuzz workbench catalog failed: ${e.message}`, 'error');
  }
}

async function wbBuildDictionary() {
  const text = $('wb-dict-text').value;
  const presets = wbList($('wb-dict-presets').value);
  if (!text.trim() && !presets.length) {
    $('wb-dict-body').textContent = 'add dictionary entries or pick a preset first';
    $('wb-dict-status').textContent = 'missing input';
    log('fuzz workbench dictionary needs entries or a preset', 'warn');
    return;
  }
  const body = { text, presets };
  const maxEntries = parseInt($('wb-dict-max').value, 10);
  if (Number.isFinite(maxEntries)) body.max_entries = maxEntries;
  $('wb-dict-body').textContent = 'building dictionary (offline)…';
  $('wb-dict-status').textContent = '';
  try {
    const res = await api('/api/fuzz-workbench/dictionary', { method: 'POST', body });
    if (!Array.isArray(res.entries)) throw new Error(typeof res.detail === 'string' ? res.detail : 'dictionary build failed');
    wbLastResults.dictionary = res;
    const s = res.stats || {};
    const entries = res.entries || [];
    const summary = `${res.count || 0} entr${(res.count || 0) === 1 ? 'y' : 'ies'} · unique ${s.unique || 0} · dup ${s.duplicates || 0} · blank ${s.blank || 0} · rejected ${s.rejected || 0} · ${s.bytes || 0} byte(s)${s.truncated ? ' · truncated' : ''} · sorted`;
    const shown = entries.slice(0, MAX_WB_ROWS);
    const rows = shown.map((entry) => `<div data-testid="wb-dict-row">${esc(entry)}</div>`).join('');
    const omitted = entries.length > shown.length
      ? `<div class="muted" data-testid="wb-dict-omitted">+${entries.length - shown.length} more entr${entries.length - shown.length === 1 ? 'y' : 'ies'} omitted</div>`
      : '';
    $('wb-dict-body').innerHTML = `<div data-testid="wb-dict-summary">${esc(summary)}</div>`
      + (rows ? `<div data-testid="wb-dict-rows">${rows}</div>` : '')
      + omitted;
    $('wb-dict-status').textContent = `${res.count || 0} entries`;
    log(`fuzz workbench dictionary: ${res.count || 0} entries (offline)`, 'success');
  } catch (e) {
    $('wb-dict-body').textContent = `dictionary build failed: ${e.message}`;
    $('wb-dict-status').textContent = 'failed';
    log(`fuzz workbench dictionary failed: ${e.message}`, 'error');
  }
}

async function wbEncode() {
  const payload = $('wb-enc-payload').value;
  if (!payload) {
    $('wb-enc-body').textContent = 'enter a payload to encode first';
    $('wb-enc-status').textContent = 'missing payload';
    log('fuzz workbench encoder needs a payload', 'warn');
    return;
  }
  const encodings = wbList($('wb-enc-names').value);
  const chain = wbList($('wb-enc-chain').value);
  const body = { payload };
  if (encodings.length) body.encodings = encodings;
  if (chain.length) body.chain = chain;
  $('wb-enc-body').textContent = 'encoding payload (offline)…';
  $('wb-enc-status').textContent = '';
  try {
    const res = await api('/api/fuzz-workbench/encode', { method: 'POST', body });
    if (res.encoded === undefined || res.encoded === null) throw new Error(typeof res.detail === 'string' ? res.detail : 'encode failed');
    wbLastResults.encode = res;
    let rows = '';
    let total = 0;
    if (chain.length) {
      const steps = Array.isArray(res.steps) ? res.steps : [];
      total = steps.length;
      rows = steps.slice(0, MAX_WB_ROWS).map((step) => `<div data-testid="wb-enc-row">${esc(step.encoding || '')}: ${esc(step.value ?? '')}</div>`).join('');
    } else {
      const pairs = Object.entries(res.encoded || {});
      total = pairs.length;
      rows = pairs.slice(0, MAX_WB_ROWS).map(([name, value]) => `<div data-testid="wb-enc-row">${esc(name)}: ${esc(value)}</div>`).join('');
    }
    const summary = chain.length
      ? `${res.count || 0} step(s) · chain ${(res.chain || chain).join(' → ')}`
      : `${res.count || 0} encoding(s)`;
    const omitted = total > MAX_WB_ROWS
      ? `<div class="muted" data-testid="wb-enc-omitted">+${total - MAX_WB_ROWS} more result(s) omitted</div>`
      : '';
    $('wb-enc-body').innerHTML = `<div data-testid="wb-enc-summary">${esc(summary)}</div>`
      + (rows ? `<div data-testid="wb-enc-rows">${rows}</div>` : '')
      + omitted;
    $('wb-enc-status').textContent = chain.length ? `${res.count || 0} step(s)` : `${res.count || 0} encoding(s)`;
    log(`fuzz workbench encode: ${res.count || 0} result(s) (offline)`, 'success');
  } catch (e) {
    $('wb-enc-body').textContent = `encode failed: ${e.message}`;
    $('wb-enc-status').textContent = 'failed';
    log(`fuzz workbench encode failed: ${e.message}`, 'error');
  }
}

async function wbBuildJwt() {
  const rawHeader = $('wb-jwt-header').value.trim();
  const rawPayload = $('wb-jwt-payload').value.trim();
  let header = {};
  let payload = {};
  try {
    if (rawHeader) {
      header = JSON.parse(rawHeader);
      if (!header || typeof header !== 'object' || Array.isArray(header)) throw new Error('header must be a JSON object');
    }
    if (rawPayload) {
      payload = JSON.parse(rawPayload);
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new Error('payload must be a JSON object');
    }
  } catch (e) {
    $('wb-jwt-body').textContent = `JWT builder needs JSON objects: ${e.message}`;
    $('wb-jwt-status').textContent = 'invalid JSON';
    log('JWT builder needs valid JSON objects for header and payload', 'warn');
    return;
  }
  const algorithm = $('wb-jwt-alg').value || 'HS256';
  const signingKey = $('wb-jwt-key').value;
  $('wb-jwt-body').textContent = 'building JWT (offline)…';
  $('wb-jwt-status').textContent = '';
  try {
    const res = await api('/api/fuzz-workbench/jwt', {
      method: 'POST',
      body: { header, payload, algorithm, key: signingKey },
    });
    if (typeof res.token !== 'string') throw new Error(typeof res.detail === 'string' ? res.detail : 'JWT build failed');
    wbLastResults.jwt = res;
    const token = res.token || '';
    const shownToken = token.length > MAX_WB_TOKEN_CHARS
      ? `${token.slice(0, MAX_WB_TOKEN_CHARS)}… (${token.length} chars)`
      : token;
    const segments = token.split('.').length;
    const summary = `${res.algorithm || algorithm} · ${res.signed ? 'signed' : 'unsigned'} · ${segments} segment(s) · ${token.length} char(s)`;
    $('wb-jwt-body').innerHTML = `<div data-testid="wb-jwt-summary">${esc(summary)}</div>`
      + `<div data-testid="wb-jwt-token">${esc(shownToken)}</div>`;
    $('wb-jwt-status').textContent = `${res.algorithm || algorithm} ${res.signed ? 'signed' : 'unsigned'}`;
    $('wb-jwt-key').value = '';
    log(`JWT built: ${res.algorithm || algorithm} (${res.signed ? 'signed' : 'unsigned'})`, 'success');
  } catch (e) {
    $('wb-jwt-body').textContent = `JWT build failed: ${e.message}`;
    $('wb-jwt-status').textContent = 'failed';
    log(`JWT build failed: ${e.message}`, 'error');
  }
}

async function wbRegex() {
  const pattern = $('wb-regex-pattern').value;
  if (!pattern) {
    $('wb-regex-body').textContent = 'enter a regex pattern first';
    $('wb-regex-status').textContent = 'missing pattern';
    log('fuzz workbench regex needs a pattern', 'warn');
    return;
  }
  const text = $('wb-regex-text').value;
  const entries = wbLines($('wb-regex-entries').value);
  if (!text && !entries.length) {
    $('wb-regex-body').textContent = 'add sample text or at least one dictionary entry first';
    $('wb-regex-status').textContent = 'missing sample';
    log('fuzz workbench regex needs sample text or entries', 'warn');
    return;
  }
  const body = { pattern, text, entries, flags: wbList($('wb-regex-flags').value) };
  $('wb-regex-body').textContent = 'testing regex (offline)…';
  $('wb-regex-status').textContent = '';
  try {
    const res = await api('/api/fuzz-workbench/regex', { method: 'POST', body });
    if (!Array.isArray(res.matches)) throw new Error(typeof res.detail === 'string' ? res.detail : 'regex test failed');
    wbLastResults.regex = res;
    const matches = res.matches || [];
    const entryRows = res.entries || [];
    const shownMatches = matches.slice(0, MAX_WB_ROWS);
    const matchRows = shownMatches.map((m) => {
      const groups = Array.isArray(m.groups) && m.groups.length
        ? ` · groups ${m.groups.map((g) => (g === null ? 'null' : String(g))).join(', ')}`
        : '';
      return `<div data-testid="wb-regex-row">${esc(`${m.start ?? '?'}-${m.end ?? '?'}: ${m.text ?? ''}${groups}`)}</div>`;
    }).join('');
    const omitted = matches.length > shownMatches.length
      ? `<div class="muted" data-testid="wb-regex-omitted">+${matches.length - shownMatches.length} more match(es) omitted</div>`
      : '';
    const shownEntries = entryRows.slice(0, MAX_WB_ROWS);
    const entryHtml = shownEntries.map((entry) => `<div data-testid="wb-regex-entry-row">${esc(`${entry.entry ?? ''} → ${entry.match_count ?? 0} match(es)`)}</div>`).join('');
    const entryOmitted = entryRows.length > shownEntries.length
      ? `<div class="muted" data-testid="wb-regex-entry-omitted">+${entryRows.length - shownEntries.length} more entry row(s) omitted</div>`
      : '';
    const summary = `${res.match_count || 0} match(es) · ${res.entry_matches || 0} entry match(es) · flags ${(res.flags || []).join(', ') || 'none'}${res.truncated ? ' · truncated' : ''}`;
    $('wb-regex-body').innerHTML = `<div data-testid="wb-regex-summary">${esc(summary)}</div>`
      + (matchRows ? `<div data-testid="wb-regex-rows">${matchRows}</div>` : '')
      + omitted
      + (entryHtml ? `<div data-testid="wb-regex-entries">${entryHtml}</div>` : '')
      + entryOmitted;
    $('wb-regex-status').textContent = `${res.match_count || 0} match(es)`;
    log(`fuzz workbench regex: ${res.match_count || 0} match(es) (offline)`, 'success');
  } catch (e) {
    $('wb-regex-body').textContent = `regex test failed: ${e.message}`;
    $('wb-regex-status').textContent = 'failed';
    log(`fuzz workbench regex failed: ${e.message}`, 'error');
  }
}

async function downloadFuzzWorkbenchDigest() {
  const body = {};
  for (const section of ['dictionary', 'encode', 'jwt', 'regex']) {
    if (wbLastResults[section]) body[section] = wbLastResults[section];
  }
  if (!Object.keys(body).length) {
    $('wb-digest-body').textContent = 'run a workbench action first — the digest is offline over the saved in-memory results and never requests, stores or probes anything.';
    $('wb-digest-status').textContent = 'nothing to digest';
    log('fuzz workbench digest: run a workbench action first', 'warn');
    return;
  }
  $('wb-digest-body').textContent = 'rendering workbench digest (offline)…';
  $('wb-digest-status').textContent = 'rendering…';
  try {
    const res = await apiOrThrow('/api/fuzz-workbench/digest', { method: 'POST', body });
    const filename = res.filename || 'h4k-fuzz-workbench.md';
    downloadText(filename, res.markdown || '', 'text/markdown');
    const s = res.summary || {};
    const parts = [`${s.sections || 0} section(s)`];
    if (s.dictionary) parts.push(`dictionary ${s.dictionary_count || 0}`);
    if (s.encode) parts.push(`encode ${s.encode_count || 0}`);
    if (s.jwt) parts.push(`JWT ${s.jwt_signed ? 'signed' : 'unsigned'}`);
    if (s.regex) parts.push(`regex ${s.regex_matches || 0} match(es)`);
    const summary = parts.join(' · ');
    $('wb-digest-body').innerHTML = `<div data-testid="wb-digest-done">${esc(`downloaded ${filename} — ${summary}`)}</div>`;
    $('wb-digest-status').textContent = 'digest downloaded';
    log(`fuzz workbench digest: ${filename}`, 'success');
  } catch (e) {
    $('wb-digest-body').textContent = `workbench digest failed: ${e.message}`;
    $('wb-digest-status').textContent = 'failed';
    log(`fuzz workbench digest failed: ${e.message}`, 'error');
  }
}

async function startRateProbe() {
  const btn = $('btn-rate-start');
  if (btn) btn.disabled = true;
  const url = $('rate-url').value.trim();
  if (!url) { log('rate probe needs a URL', 'warn'); if (btn) btn.disabled = false; return; }
  $('rate-output').hidden = false;
  $('rate-output').textContent = 'probing rate limits (politely)…';
  $('rate-status').textContent = '';
  try {
    const engId = await currentEngagementId();
    const res = await api('/api/rate_fuzz', {
      method: 'POST',
      body: { url, requests: parseInt($('rate-n').value, 10) || 50, engagement_id: engId || null },
    });
    const waits = (res.honored_waits || []).length;
    const state = res.clean ? 'throttled, behaved' : `${res.finding_count || 0} finding(s)`;
    $('rate-output').textContent = `${res.requests || 0} requests · ${res.throttled || 0} throttled · yielded ${waits}x${res.note ? ` · ${res.note}` : ''}${res.ingested ? ` · ${res.ingested} in ledger` : ''}${(res.skipped_out_of_scope || []).length ? ' · out of scope (not stored)' : ''}\n`
      + (res.timeline || []).slice(-8).map((t) => `#${t.n} ${t.status ?? '?'} ${t.action || ''}`).join('\n').slice(0, 2000);
    $('rate-status').textContent = state;
    log(`rate probe done: ${state}`, res.clean ? 'success' : 'warn');
  } catch (e) {
    $('rate-output').textContent = `rate probe failed: ${e.message}`;
    log(`rate probe failed: ${e.message}`, 'error');
  } finally { if (btn) btn.disabled = false; }
}

async function startShardFuzz() {
  const btn = $('btn-sh-start');
  if (btn) btn.disabled = true;
  $('sh-output').hidden = false;
  $('sh-output').textContent = 'sharded fuzzing…';
  $('sh-status').textContent = '';
  try {
    const res = await api('/api/fuzz/shard', {
      method: 'POST',
      body: {
        host: $('sh-host').value.trim() || '127.0.0.1',
        port: parseInt($('sh-port').value, 10) || 3138,
        workers: Math.max(1, Math.min(8, parseInt($('sh-workers').value, 10) || 2)),
        iterations: Math.max(1, Math.min(2000, parseInt($('sh-iters').value, 10) || 40)),
      },
    });
    const cands = res.candidates || [];
    $('sh-output').textContent = `${res.workers || 0} worker(s) · ${res.iterations || 0} inputs · ${cands.length} distinct crash(es)\n`
      + (res.worker_stats || []).map((w) => `worker ${w.worker}: ${w.iterations} inputs, ${w.candidates} candidate(s)`).join('\n').slice(0, 2000)
      + (cands.length ? `\n${cands.slice(0, 5).map((c) => `${c.signal || '?'} via ${c.vector || '?'}`).join('\n')}` : '');
    $('sh-status').textContent = `${cands.length} crash(es)`;
    log(`shard fuzz done: ${cands.length} distinct crash(es)`, 'success');
  } catch (e) {
    $('sh-output').textContent = `shard fuzz failed: ${e.message}`;
    log(`shard fuzz failed: ${e.message}`, 'error');
  } finally { if (btn) btn.disabled = false; }
}
async function runSqlmapDump() {
  const url = $('sql-url').value.trim();
  if (!url) { log('sqlmap needs a target URL', 'warn'); return; }
  const tampers = $('sql-tamper').value.split(',').map((s) => s.trim()).filter(Boolean);
  $('sql-body').textContent = 'dumping…';
  $('sql-status').textContent = '';
  try {
    const engId = await currentEngagementId();
    let host = '';
    try { host = new URL(url).hostname; } catch { host = ''; }
    const res = await api('/api/sqlmap/dump', {
      method: 'POST', body: { url, tampers, engagement_id: engId || null, host: host || null },
    });
    const skipped = (res.skipped_out_of_scope || []).length
      ? ` · skipped out of scope: ${res.skipped_out_of_scope.join(', ')}` : '';
    $('sql-body').innerHTML = `<div data-testid="sql-dump">${esc(`${(res.tables || []).length} table(s), flags: ${(res.flags || []).join(', ') || 'none'}, creds: ${(res.credentials || []).length}`)}${res.ingested ? ` · ledger ${JSON.stringify(res.ingested)}` : ''}${esc(skipped)}</div>`;
    $('sql-status').textContent = `${(res.tables || []).length} table(s)`;
    log(`sqlmap dump: ${(res.tables || []).length} table(s)`, 'success');
  } catch (e) { $('sql-body').textContent = `dump failed: ${e.message}`; }
}

async function startStatefulFuzz() {
  const btn = $('btn-st-start');
  if (btn) btn.disabled = true;
  $('st-output').hidden = false;
  $('st-output').textContent = 'stateful fuzzing (login → fuzz)…';
  $('st-status').textContent = '';
  let flow = null;
  try {
    flow = JSON.parse($('st-flow').value.trim() || '[]');
  } catch {
    $('st-output').textContent = 'flow must be valid JSON';
    if (btn) btn.disabled = false;
    return;
  }
  let creds = {};
  try {
    creds = JSON.parse($('st-creds').value.trim() || '{}');
  } catch {
    $('st-output').textContent = 'login body must be valid JSON';
    if (btn) btn.disabled = false;
    return;
  }
  try {
    const engId = await currentEngagementId();
    const res = await api('/api/stateful_fuzz', {
      method: 'POST',
      body: {
        login_url: $('st-login').value.trim(), login_body: creds,
        session_json_field: $('st-session').value.trim() || "",
        profile: $('st-profile').value.trim() || null,
        flow, iterations: 30, engagement_id: engId || null,
      },
    });
    const cands = res.candidates || [];
    $('st-output').textContent = `${res.logins || 0} logins · ${cands.length} candidate(s)${res.ingested ? ` · ${res.ingested} in ledger` : ''}${(res.skipped_out_of_scope || []).length ? ' · out of scope (not stored)' : ''}\n`
      + cands.map((c) => `${c.mutation} on ${c.step}: ${c.evidence || ''}`).join('\n').slice(0, 4000);
    $('st-status').textContent = `${cands.length} candidate(s)`;
    log(`stateful fuzz done: ${cands.length} candidate(s)`, 'success');
  } catch (e) {
    $('st-output').textContent = `stateful fuzz failed: ${e.message}`;
    log(`stateful fuzz failed: ${e.message}`, 'error');
  } finally { if (btn) btn.disabled = false; }
}

async function savePreset() {
  const name = $('prof-name').value.trim();
  if (!name) { log('preset needs a name', 'warn'); return; }
  let headers = {};
  const raw = $('prof-headers').value.trim();
  if (raw) {
    try {
      headers = JSON.parse(raw);
    } catch {
      $('prof-output').textContent = 'preset headers must be JSON';
      $('prof-output').hidden = false;
      return;
    }
  }
  const cookies = {};
  for (const pair of $('prof-cookies').value.split(';')) {
    const [k, ...rest] = pair.split('=');
    if (k && k.trim()) cookies[k.trim()] = rest.join('=').trim();
  }
  try {
    const res = await api('/api/fuzz-profiles', { method: 'POST', body: { name, headers, cookies } });
    log(`auth preset saved: ${res.name}`, 'success');
    await listPresets();
    // Set the confirmation last: listPresets() reports the row count into
    // the same status line, which used to clobber "saved X" within
    // milliseconds (the e2e save assertion raced it and lost on warm runs).
    $('prof-status').textContent = `saved ${res.name}`;
  } catch (e) { log(`preset save failed: ${e.message}`, 'error'); }
}

async function listPresets() {
  try {
    const res = await api('/api/fuzz-profiles');
    $('prof-output').hidden = false;
    const rows = (res.profiles || []).map((p) => {
      const keys = [...(p.headers || []), ...(p.cookies || []).map((c) => `cookie:${c}`)].join(', ');
      return `<div data-testid="prof-row">${esc(p.name)} — ${esc(keys || 'empty')} <button class="btn small" data-profdel="${esc(p.name)}">delete</button></div>`;
    }).join('');
    $('prof-output').innerHTML = `<div>${esc(`${res.count || 0} preset(s) (values never shown)`)}</div>${rows || '<div class="muted">no presets yet</div>'}`;
    $('prof-status').textContent = `${res.count || 0} preset(s)`;
  } catch (e) { log(`preset list failed: ${e.message}`, 'error'); }
}

async function harImport() {
  const har = $('har-paste').value.trim();
  if (!har) { log('HAR import needs a HAR export (JSON)', 'warn'); return; }
  $('har-body').textContent = 'parsing HAR (offline, redacting credentials)…';
  $('har-status').textContent = '';
  try {
    const res = await api('/api/har/import', { method: 'POST', body: { har } });
    if (!Array.isArray(res.seeds)) throw new Error(typeof res.detail === 'string' ? res.detail : 'HAR import failed');
    const s = res.summary || {};
    const methods = Object.entries(s.methods || {}).map(([m, n]) => `${m} ${n}`).join(' · ');
    const head = `${s.seeds || 0} seed(s) · ${s.duplicates || 0} duplicate(s) · ${s.skipped || 0} skipped`
      + (s.omitted ? ` · ${s.omitted} omitted` : '') + (methods ? ` · ${methods}` : '');
    const sample = (res.seeds || []).slice(0, 3).map((seed) => `${seed.method} ${seed.url}${seed.has_body ? ` [${seed.body.length}B body]` : ''}`);
    const issues = (res.issues || []).slice(0, 3);
    $('har-body').innerHTML = `<div data-testid="har-summary">${esc(head)}</div>`
      + (sample.length ? `<div data-testid="har-seeds">${sample.map(esc).join('<br>')}</div>` : '')
      + (issues.length ? `<div class="muted" data-testid="har-issues">${issues.map(esc).join('<br>')}</div>` : '');
    $('har-status').textContent = `${s.seeds || 0} seed(s)`;
    log(`HAR import: ${s.seeds || 0} redacted fuzz seed(s) ready (offline)`, 'success');
  } catch (e) {
    $('har-body').textContent = `HAR import failed: ${e.message}`;
    log(`HAR import failed: ${e.message}`, 'error');
  }
}

async function corpusAdd() {
  const raw = $('corpus-text').value;
  if (!raw.trim()) { log('corpus needs seed bytes', 'warn'); return; }
  const body = { name: $('corpus-name').value.trim() || 'seed', source: 'ui' };
  if (raw.startsWith('base64:')) body.data_b64 = raw.slice(7).trim();
  else body.data = raw;
  try {
    const res = await api('/api/corpus', { method: 'POST', body });
    log(`corpus: ${res.deduped ? 'already shared' : 'shared'} ${res.sha.slice(0, 12)}`, 'success');
    await corpusList();
  } catch (e) { log(`corpus add failed: ${e.message}`, 'error'); }
}

async function corpusList() {
  try {
    const res = await api('/api/corpus');
    $('corpus-output').hidden = false;
    $('corpus-output').textContent = `${res.count || 0} seed(s), ${res.bytes || 0} bytes\n`
      + (res.entries || []).slice(0, 20).map((e) => `${e.sha.slice(0, 12)} ${e.size}B ${e.name || ''} [${(e.tags || []).join(',')}]`).join('\n').slice(0, 4000);
    $('corpus-status').textContent = `${res.count || 0} seed(s)`;
  } catch (e) { log(`corpus list failed: ${e.message}`, 'error'); }
}

async function corpusDiff() {
  const raw = ($('corpus-baseline').value || '').trim();
  if (!raw) { log('corpus diff needs a baseline manifest', 'warn'); return; }
  let before;
  try { before = JSON.parse(raw); } catch { log('corpus diff: baseline is not valid JSON', 'warn'); return; }
  try {
    const res = await api('/api/corpus/diff', { method: 'POST', body: { before } });
    const sign = (n) => (n >= 0 ? `+${n}` : `${n}`);
    const rows = [
      ...(res.added || []).map((e) => `+ ${e.sha.slice(0, 12)} ${e.size}B ${e.name || ''}`),
      ...(res.removed || []).map((e) => `- ${e.sha.slice(0, 12)} ${e.size}B ${e.name || ''}`),
      ...(res.resized || []).map((e) => `~ ${e.sha.slice(0, 12)} ${e.before_size}B→${e.after_size}B ${e.name || ''}`),
    ];
    $('corpus-output').hidden = false;
    $('corpus-output').textContent = `corpus diff: +${(res.added || []).length} -${(res.removed || []).length} `
      + `~${(res.resized || []).length} (${sign(res.bytes_delta)} bytes, ${res.after.count} seed(s))\n`
      + (rows.length ? rows.slice(0, 40).join('\n') : 'no seed changes');
    $('corpus-status').textContent = `diff ${sign(res.bytes_delta)}B`;
  } catch (e) { log(`corpus diff failed: ${e.message}`, 'error'); }
}

async function corpusDigest() {
  const raw = ($('corpus-baseline').value || '').trim();
  if (!raw) { log('corpus digest needs a baseline manifest', 'warn'); return; }
  let before;
  try { before = JSON.parse(raw); } catch { log('corpus digest: baseline is not valid JSON', 'warn'); return; }
  try {
    const res = await api('/api/corpus/diff/digest', { method: 'POST', body: { before } });
    $('corpus-output').hidden = false;
    $('corpus-output').textContent = res.markdown || '';
    log(`corpus digest: ${res.changed ? 'changes' : 'no changes'}`, 'success');
  } catch (e) { log(`corpus digest failed: ${e.message}`, 'error'); }
}

async function corpusRetention() {
  const raw = ($('corpus-baseline').value || '').trim();
  const body = { order: $('corpus-order').value || 'oldest' };
  if (raw) {
    try { body.manifest = JSON.parse(raw); } catch { log('corpus retention: baseline is not valid JSON', 'warn'); return; }
  }
  const maxEntries = ($('corpus-max-entries').value || '').trim();
  const maxBytes = ($('corpus-max-bytes').value || '').trim();
  if (maxEntries !== '') body.max_entries = Number(maxEntries);
  if (maxBytes !== '') body.max_bytes = Number(maxBytes);
  if (body.max_entries === undefined && body.max_bytes === undefined) {
    log('corpus retention needs max entries or max bytes', 'warn'); return;
  }
  try {
    const res = await api('/api/corpus/retention', { method: 'POST', body });
    const rows = [
      ...(res.drop || []).map((e) => `- ${e.sha.slice(0, 12)} ${e.size}B ${e.name || ''} [${e.reason}${e.overflow_bytes !== undefined ? `, over ${e.overflow_bytes}B` : ''}]`),
      ...(res.keep || []).map((e) => `  ${e.sha.slice(0, 12)} ${e.size}B ${e.name || ''}`),
    ];
    $('corpus-output').hidden = false;
    $('corpus-output').textContent = `corpus retention (${res.caps.order}): keep ${res.kept.count} (${res.kept.bytes}B), `
      + `drop ${res.dropped.count} (${res.dropped.bytes}B, freed ${res.freed_bytes}B); `
      + `over cap ${res.over_cap.entries} entry(s) / ${res.over_cap.bytes}B — read-only, nothing deleted\n`
      + (rows.length ? rows.slice(0, 60).join('\n') : 'nothing planned');
    $('corpus-status').textContent = `retention drop ${res.dropped.count}`;
  } catch (e) { log(`corpus retention failed: ${e.message}`, 'error'); }
}

async function corpusRetentionDigest() {
  const raw = ($('corpus-baseline').value || '').trim();
  const body = { order: $('corpus-order').value || 'oldest' };
  if (raw) {
    try { body.manifest = JSON.parse(raw); } catch { log('corpus retention digest: baseline is not valid JSON', 'warn'); return; }
  }
  const maxEntries = ($('corpus-max-entries').value || '').trim();
  const maxBytes = ($('corpus-max-bytes').value || '').trim();
  if (maxEntries !== '') body.max_entries = Number(maxEntries);
  if (maxBytes !== '') body.max_bytes = Number(maxBytes);
  if (body.max_entries === undefined && body.max_bytes === undefined) {
    log('corpus retention digest needs max entries or max bytes', 'warn'); return;
  }
  try {
    const res = await api('/api/corpus/retention/digest', { method: 'POST', body });
    $('corpus-output').hidden = false;
    $('corpus-output').textContent = res.markdown || '';
    log(`corpus retention digest: ${res.changed ? `drop ${res.dropped_count}` : 'nothing to drop'}`, 'success');
  } catch (e) { log(`corpus retention digest failed: ${e.message}`, 'error'); }
}

async function aflHandoff() {
  const target = $('afl-target').value.trim();
  if (!target) { log('AFL++ handoff needs a target', 'warn'); return; }
  const body = { target };
  const stats = ($('afl-stats').value || '').trim();
  if (stats) body.stats = stats;
  const raw = ($('afl-crashes').value || '').trim();
  if (raw) {
    try { body.crashes = JSON.parse(raw); } catch { log('AFL++ crashes must be a JSON list', 'warn'); return; }
    if (!Array.isArray(body.crashes)) { log('AFL++ crashes must be a JSON list', 'warn'); return; }
  }
  try {
    const res = await api('/api/fuzz/afl', { method: 'POST', body });
    const m = (res.stats && res.stats.metrics) || {};
    const reg = res.registry || {};
    $('afl-body').hidden = false;
    $('afl-body').textContent = `AFL++ ${res.target}: ${m.unique_crashes ?? 0} crash file(s) → `
      + `${reg.confirmed_bugs ?? 0} confirmed bug(s), ${reg.unconfirmed_leads ?? 0} lead(s)\n`
      + `compile: ${(res.harness.compile_argv || []).join(' ')}\n`
      + `run: ${(res.harness.run_argv || []).join(' ')}\n`
      + `stats: ${m.execs_per_sec ?? 0} execs/s · ${m.paths_total ?? 0} paths · `
      + `${m.cycles_done ?? 0} cycle(s)`;
    $('afl-status').textContent = res.sandbox ? 'sandbox' : (res.error_count ? `${res.error_count} warning(s)` : 'ready');
  } catch (e) { log(`AFL++ handoff failed: ${e.message}`, 'error'); }
}

async function startFuzzing() {
  const btn = $('btn-fz-start');
  if (btn) btn.disabled = true;
  $('btn-fz-stop').hidden = false;
  $('fz-output').hidden = false;
  $('fz-output').textContent = 'fuzzing…';
  try {
    const host = $('fz-host').value.trim() || '127.0.0.1';
    const port = parseInt($('fz-port').value, 10) || 3138;
    const res = await api('/api/fuzz', {
      method: 'POST',
      body: {
        target: `${host}:${port}`,
        host,
        port,
        scheme: 'http',
        service: 'http',
        iterations: parseInt($('fz-iters').value, 10) || 2000,
        timeout: parseInt($('fz-timeout').value, 10) || 60,
      },
    });
    if (!jobIdOf(res)) { log(`fuzz refused: ${res.detail || 'error'}`, 'error'); if (btn) btn.disabled = false; return; }
    const jobId = jobIdOf(res);
    log(`fuzz ${jobId}`, 'info');
    if (state.fzTimer) clearInterval(state.fzTimer);
    state.fzTimer = setInterval(async () => {
      try {
        const st = await api(`/api/fuzz/${jobId}`);
        $('fz-live').textContent = `${st.status || 'running'} ${st.progress || 0}%`;
        if (st.output) $('fz-output').textContent = String(st.output).slice(-4000);
        if (isDone(st.status)) {
          clearInterval(state.fzTimer); state.fzTimer = null;
          if (btn) btn.disabled = false;
          $('btn-fz-stop').hidden = true;
          log('fuzz done', 'success');
          refreshNextMove();
        }
      } catch (e) { log(`fuzz poll: ${e.message}`, 'error'); }
    }, 2000);
  } catch (e) { log(`fuzz failed: ${e.message}`, 'error'); if (btn) btn.disabled = false; }
}

/* ---------- 4. pivot ---------- */

async function loadCredLedger() {
  const box = $('creds-ledger');
  const empty = $('creds-empty');
  const cnt = $('creds-ledger-count');
  const engId = await currentEngagementId();
  if (!engId) { if (box) box.innerHTML = ''; if (empty) empty.hidden = false; if (cnt) cnt.textContent = '0 creds'; return; }
  try {
    const res = await api(`/api/engagement/${engId}/credentials`);
    const creds = res.credentials || [];
    if (cnt) cnt.textContent = `${creds.length} cred${creds.length === 1 ? '' : 's'}`;
    if (!creds.length) { if (box) box.innerHTML = ''; if (empty) empty.hidden = false; return; }
    if (empty) empty.hidden = true;
    if (box) box.innerHTML = creds.map((c) => `<div class="credrow"><span class="mono">${esc(c.user || '?')}</span><span class="mono">${esc((((c.hosts || [])[0] || {}).host) || c.host || '')}</span><span class="muted">${esc(c.service || '')} · verified</span></div>`).join('');
  } catch { /* optional */ }
}

function sprayPolicy() {
  const mu = parseInt((($('spray-max-user') || {}).value || '25'), 10) || 25;
  const ji = parseFloat((($('spray-jitter') || {}).value || '0')) || 0;
  return { max_per_user: mu, jitter_max: ji };
}

async function loadPropagationPlan() {
  const engId = await currentEngagementId();
  if (!engId) { log('set an active scope first', 'warn'); return; }
  try {
    const pol = sprayPolicy();
    const plan = await api(`/api/engagement/${engId}/propagate/plan?max_per_user=${pol.max_per_user}&jitter_max=${pol.jitter_max}`);
    const pairs = plan.pairs || [];
    const held = `held: ${plan.held_locked || 0} locked, ${plan.held_capped || 0} over cap`;
    $('prop-body').innerHTML = pairs.length ? pairs.map((p) => `<div>${esc(p.user)} @ ${esc(p.host)}:${esc(p.port)} (${esc(p.service)})</div>`).join('') + `<div class="muted">${esc(held)}</div>` : 'no replay pairs';
    $('btn-propagate-run').hidden = pairs.length === 0;
  } catch (e) { log(`propagation plan failed: ${e.message}`, 'error'); }
}

async function loadHygiene() {
  const engId = await currentEngagementId();
  if (!engId) { log('set an active scope first', 'warn'); return; }
  try {
    const res = await api(`/api/engagement/${engId}/hygiene`);
    const s = res.summary || {};
    const rows = (res.findings || []).map((f) => `<div data-testid="hygiene-finding"><b>${esc(f.kind)}</b> ${esc(f.user)} — ${esc(f.detail)} <span class="muted">${esc((f.hosts || []).join(', '))}</span></div>`).join('');
    $('hygiene-body').innerHTML = `<div data-testid="hygiene-summary">score ${s.score ?? '?'} · ${s.verified_credentials ?? 0} creds · reuse ${s.reuse ?? 0} · weak ${s.weak ?? 0} · default ${s.default ?? 0}</div>${rows || 'no hygiene findings'}`;
    log(`hygiene: score ${s.score}`, 'success');
  } catch (e) { log(`hygiene failed: ${e.message}`, 'error'); }
}

async function loadTimeline() {
  const engId = await currentEngagementId();
  if (!engId) { log('set an active scope first', 'warn'); return; }
  try {
    const res = await api(`/api/engagement/${engId}/timeline?limit=200`);
    const events = res.events || [];
    const phases = (res.phases || []).map((p) => `${p.phase} ${p.count}`).join(' · ');
    const rows = events.map((e) => `<div data-testid="timeline-event"><b class="mono">${esc(e.at)}</b> <span class="kind">${esc(e.kind)}</span> ${esc(e.summary)}${e.host ? ` <span class="muted">${esc(e.host)}</span>` : ''}</div>`).join('');
    $('timeline-body').innerHTML = `<div data-testid="timeline-summary">${res.event_count} event(s) · ${esc(phases)}${res.truncated ? ` · newest ${res.returned}` : ''}</div>${rows || 'no events yet — scan or ingest first'}`;
    $('timeline-status').textContent = `${res.event_count} event(s)`;
    log(`timeline: ${res.event_count} event(s)`, 'success');
  } catch (e) { $('timeline-body').textContent = `timeline failed: ${e.message}`; }
}

async function downloadTimelineMd() {
  const engId = await currentEngagementId();
  if (!engId) { log('set an active scope first', 'warn'); return; }
  try {
    const res = await api(`/api/engagement/${engId}/timeline?fmt=md`);
    downloadText('h4k-timeline.md', res.content || '', 'text/markdown');
    log('timeline export downloaded', 'success');
  } catch (e) { log(`timeline export failed: ${e.message}`, 'error'); }
}

async function executePropagation() {
  const engId = await currentEngagementId();
  if (!engId) return;
  $('prop-results').hidden = false;
  $('prop-results').textContent = 'executing…';
  try {
    const pol = sprayPolicy();
    const res = await api(`/api/engagement/${engId}/propagate`, { method: 'POST', body: { open_sessions: false, max_per_user: pol.max_per_user, jitter_max: pol.jitter_max } });
    $('prop-results').textContent = JSON.stringify(res, null, 2).slice(0, 4000);
    log(`propagation: ${(res.logins || []).length} attempt(s)`, 'success');
    loadCredLedger(); loadShells(); refreshStatus();
  } catch (e) { log(`propagation failed: ${e.message}`, 'error'); }
}

async function loadShells() {
  const list = $('shells-list');
  const empty = $('shells-empty');
  const cnt = $('shells-count');
  try {
    const res = await api('/api/sessions');
    const sessions = res.sessions || [];
    state.shells = sessions;
    if (cnt) cnt.textContent = `${sessions.length} shell${sessions.length === 1 ? '' : 's'}`;
    if (!sessions.length) { list.innerHTML = ''; if (empty) empty.hidden = false; return; }
    if (empty) empty.hidden = true;
    list.innerHTML = sessions.map((s) => `<div class="shellrow"><span>💀</span><span class="mono">${esc(s.msf_session_id || s.id)}</span><span>${esc(s.host || '')}</span>${s.alive === false ? '<span class="muted">dead — re-enter via Persist</span>' : `<button class="btn small" data-shell="${escA(s.msf_session_id || s.id)}" data-host="${escA(s.host || '')}">open</button>`}</div>`).join('');
  } catch (e) { log(`sessions failed: ${e.message}`, 'error'); }
}

function openSessionConsole(sessionId, host) {
  state.activeSession = sessionId;
  $('ex-console').hidden = false;
  $('ex-console-target').textContent = `session ${sessionId} @ ${host}`;
  $('ex-console-output').textContent = '';
  $('ex-console').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

async function runSessionCmd(cmd) {
  const sid = state.activeSession;
  if (!sid) { log('no active session', 'warn'); return; }
  const out = $('ex-console-output');
  out.textContent += `> ${cmd}\n`;
  try {
    const res = await api(`/api/sessions/${sid}/cmd`, { method: 'POST', body: { command: cmd } });
    const text = res.output;
    out.textContent += text !== undefined ? `${text || '(no output)'}\n`.slice(0, 4000) : `error: ${res.detail || '?'}\n`;
    if (text) scanFlagsFor(text);
  } catch (e) { out.textContent += `error: ${e.message}\n`; }
  out.scrollTop = out.scrollHeight;
}

async function mapLateralRoutes() {
  const cidr = $('lateral-cidr').value.trim() || '192.168.1.0/24';
  $('lateral-body').textContent = 'mapping…';
  try {
    const res = await api('/api/lateral', { method: 'POST', body: { cidr } });
    const lines = [];
    (res.local_ips || []).forEach((ip) => lines.push(`local: ${ip}`));
    (res.routes || []).forEach((r) => lines.push(`route: ${typeof r === 'string' ? r : JSON.stringify(r)}`));
    $('lateral-body').innerHTML = lines.length
      ? `<div class="output">${esc(lines.join('\n')).slice(0, 3000)}</div>`
      : 'no routes returned';
    log('route map done', 'info');
  } catch (e) {
    $('lateral-body').textContent = `route map failed: ${e.message}`;
    log(`route map failed: ${e.message}`, 'error');
  }
}

async function runDbInterrogate() {
  const target = $('db-target').value.trim() || '127.0.0.1';
  $('db-body').textContent = 'enumerating…';
  try {
    const res = await api('/api/db_interrogate', { method: 'POST', body: { target } });
    const text = JSON.stringify(res, null, 2).slice(0, 4000);
    $('db-body').innerHTML = `<div class="output">${esc(text)}</div>`;
    await scanFlagsFor(text);
    log('interrogation done', 'success');
  } catch (e) {
    $('db-body').textContent = `interrogation failed: ${e.message}`;
    log(`interrogation failed: ${e.message}`, 'error');
  }
}

async function runTryLocalRoot() {
  $('trylocalroot-body').textContent = 'trying passwordless paths + auditing…';
  try {
    const res = await api('/api/tryLocalRoot_go_bro', { method: 'POST', body: {} });
    const rows = [];
    const u = res.userns || {};
    rows.push(`${u.success ? '✅' : '⬜'} userns uid 0 (no sudo, no docker)${u.stdout ? `: ${u.stdout.split('\n')[0]}` : ''}`);
    const d = res.docker_group || {};
    rows.push(`${d.success ? '✅' : '⬜'} docker-group host read${d.success ? '' : ' (needs docker group)'}${d.reason ? `: ${d.reason}` : ''}`);
    const a = res.host_audit || {};
    const vecs = a.vectors || [];
    rows.push(`${res.host_root_achieved ? '🚨 HOST ROOT VECTOR' : '✅ no host-root vector'} in automated scope (${a.suid_count ?? '?'} SUID, ${(a.risky_caps && Object.keys(a.risky_caps).length) ?? '?'} risky caps)`);
    vecs.slice(0, 5).forEach((v) => rows.push(`⚠ ${v.type}: ${v.name || ''}`));
    if (res.verdict) rows.push(`verdict: ${res.verdict}`);
    $('trylocalroot-body').innerHTML = rows.map((r) => `<div>${esc(r).slice(0, 300)}</div>`).join('');
    log('local-root assessment done', res.host_root_achieved ? 'warn' : 'success');
  } catch (e) {
    $('trylocalroot-body').textContent = `local-root assessment failed: ${e.message}`;
    log(`local-root assessment failed: ${e.message}`, 'error');
  }
}

async function runPrivescSuggest() {
  $('privesc-suggest-body').textContent = 'running read-only checklist…';
  try {
    const res = await api('/api/privesc/suggest', { method: 'POST', body: {} });
    const checks = res.checks || [];
    $('privesc-suggest-body').innerHTML = checks.map((c) => `<div data-testid="privesc-check">${c.status === 'fail' ? '🔴' : c.status === 'pass' ? '🟢' : '⚪'} <b>${esc(c.id)}</b> ${esc(c.title)} — ${esc(c.detail || '')}${c.fix ? `<br /><span class="muted">fix: ${esc(c.fix)}</span>` : ''}</div>`).join('') || 'no checks ran';
    log(`privesc checklist: ${res.fails || 0}/${res.count || 0} failing`, 'info');
  } catch (e) {
    $('privesc-suggest-body').textContent = `checklist failed: ${e.message}`;
    log(`checklist failed: ${e.message}`, 'error');
  }
}

async function runEscapeCheck() {
  $('escape-body').textContent = 'checking…';
  try {
    const res = await api('/api/container_escape', { method: 'POST', body: {} });
    const vecs = res.vectors || [];
    $('escape-body').innerHTML = vecs.length
      ? vecs.map((v) => `<div>⚠ ${esc(v.name || v.id || 'vector')}: ${esc(v.detail || v.description || '')}</div>`).join('')
      : 'no escape vectors detected';
    log('escape check done', 'info');
  } catch (e) {
    $('escape-body').textContent = `escape check failed: ${e.message}`;
    log(`escape check failed: ${e.message}`, 'error');
  }
}

/* ---------- recon: web assessment (nikto + gobuster) ---------- */

function renderToolResult(elId, res, label) {
  const tool = res.tool || {};
  const text = (tool.stdout || tool.stderr || JSON.stringify(res)).slice(0, 4000);
  $(elId).innerHTML = `<div class="output">${esc(text)}</div>`;
  log(`${label} done: ${tool.status || (res.success ? 'ok' : 'failed')}`, 'info');
}

async function runNseSuggest() {
  const service = $('nse-service').value.trim();
  if (!service) { log('nse needs a service name', 'warn'); return; }
  try {
    const res = await api(`/api/nse/suggest?service=${encodeURIComponent(service)}&product=${encodeURIComponent($('nse-product').value.trim())}`);
    state.nseScripts = res.script_arg || '';
    $('nse-body').innerHTML = (res.scripts || []).map((s) => `<div data-testid="nse-suggestion"><b>${esc(s.script)}</b> [${esc(s.category)}] — ${esc(s.reason)}</div>`).join('') || 'no suggestions';
    $('btn-nse-run').hidden = !(res.scripts || []).length;
    log(`nse: ${res.count || 0} suggestion(s) for ${res.service}`, 'info');
  } catch (e) { $('nse-body').textContent = `nse suggest failed: ${e.message}`; }
}

async function runCpeCorrelate() {
  const service = $('cpe-service').value.trim();
  const product = $('cpe-product').value.trim();
  if (!service && !product) { log('cpe needs a service or product', 'warn'); return; }
  try {
    const q = `service=${encodeURIComponent(service)}&product=${encodeURIComponent(product)}&version=${encodeURIComponent($('cpe-version').value.trim())}`;
    const res = await api(`/api/cpe/correlate?${q}`);
    const names = (res.matches || []).map((m) => `${m.id}${m.version_verified ? '' : ' (lead)'}`).slice(0, 8).join(', ');
    $('cpe-body').innerHTML = `<div data-testid="cpe-result"><span class="mono">${esc(res.cpe || '')}</span><br />${esc(`${res.match_count || 0} match(es)${names ? `: ${names}` : ''}`)}</div>`;
    log(`cpe: ${res.cpe}`, 'info');
  } catch (e) { $('cpe-body').textContent = `cpe failed: ${e.message}`; }
}

async function runNse() {
  const target = $('nse-target').value.trim() || $('target').value.trim();
  if (!target) { log('nse needs a target', 'warn'); return; }
  if (!state.nseScripts) { log('suggest scripts first', 'warn'); return; }
  $('nse-body').textContent = 'nse running…';
  try {
    const res = await api('/api/nmap/nse', { method: 'POST', body: { target, scripts: state.nseScripts } });
    const tool = res.tool || {};
    $('nse-body').innerHTML = `<div data-testid="nse-result" class="output">${esc((tool.stdout || tool.stderr || JSON.stringify(res)).slice(0, 4000))}</div>`;
    log(`nse done: ${tool.status || res.target}`, 'info');
  } catch (e) { $('nse-body').textContent = `nse failed: ${e.message}`; }
}

async function krbRoast(kind) {
  const domain = $('krb-domain').value.trim();
  if (!domain) { log('kerberos needs a domain', 'warn'); return; }
  const body = { domain, dc_ip: $('krb-dc').value.trim() || null };
  if (kind === 'asrep') {
    const users = $('krb-users').value.split(',').map((s) => s.trim()).filter(Boolean);
    if (users.length) body.users = users;
  } else {
    if (!$('krb-user').value.trim()) { log('kerberoast needs a valid account', 'warn'); return; }
    body.user = $('krb-user').value.trim();
    body.password = $('krb-pass').value;
  }
  $('krb-body').textContent = `${kind} roasting…`;
  try {
    const res = await api(`/api/kerberos/${kind}`, { method: 'POST', body });
    const hashes = res.hashes || [];
    $('krb-body').innerHTML = `<div data-testid="krb-hashes">${esc(`${hashes.length} hash(es): ${hashes.slice(0, 3).join(' ').slice(0, 300) || 'none'}`)}</div>`;
    log(`${kind}: ${hashes.length} hash(es)`, 'success');
  } catch (e) { $('krb-body').textContent = `${kind} failed: ${e.message}`; }
}

async function runTlsFingerprint() {
  const target = $('tls-target').value.trim() || $('target').value.trim();
  if (!target) { log('tls needs a target', 'warn'); return; }
  const ports = $('tls-ports').value.split(',').map((s) => parseInt(s.trim(), 10)).filter((n) => n > 0 && n < 65536);
  $('tls-body').textContent = 'probing TLS…';
  $('tls-status').textContent = '';
  try {
    const res = await api('/api/tls/fingerprint', { method: 'POST', body: { target, ports: ports.length ? ports : null } });
    const rows = (res.probes || []).filter((p) => p.ok).map((p) => {
      const leads = (p.leads || []).map((l) => `[${l.level}] ${l.lead}`).join('; ');
      return `<div data-testid="tls-probe"><b>${esc(p.host)}:${p.port}</b> ${esc(p.version)} ${esc(p.cipher)} <span class="mono">${esc((p.fingerprint || '').slice(0, 16))}…</span>${leads ? `<br />⚠ ${esc(leads)}` : ''}</div>`;
    }).join('');
    $('tls-body').innerHTML = rows || 'no TLS services answered';
    $('tls-status').textContent = `${(res.ports || []).length} TLS port(s), ${res.lead_count || 0} lead(s)`;
    log(`tls fingerprint: ${(res.ports || []).length} port(s)`, 'success');
  } catch (e) { $('tls-body').textContent = `tls failed: ${e.message}`; }
}

const MAX_TLS_INV_ROWS = 12;
const MAX_TLS_INV_LEADS = 4;
const MAX_TLS_INV_LEAD_CHARS = 160;
let lastTlsInventory = null;
let lastTlsInventoryLabel = '';

function renderTlsInventory(res) {
  const entries = Array.isArray(res.entries) ? res.entries : [];
  const okCount = entries.filter((e) => e && e.ok).length;
  const failedCount = entries.length - okCount;
  const hosts = new Set(entries.map((e) => e && e.host).filter(Boolean)).size || entries.length;
  const leadCount = entries.reduce((n, e) => n + ((e && Array.isArray(e.leads)) ? e.leads.length : 0), 0);
  const bits = [`${hosts} host(s)`, `${okCount} ok`, `${failedCount} failed`, `${leadCount} lead(s)`];
  if (res.sandbox) bits.push('sandbox');
  if (res.ingested) bits.push(`${res.ingested} in ledger`);
  if ((res.skipped_out_of_scope || []).length) bits.push('out of scope (not stored)');
  const shown = entries.slice(0, MAX_TLS_INV_ROWS);
  const rows = shown.map((e) => {
    if (!e || typeof e !== 'object') return '';
    const leads = (Array.isArray(e.leads) ? e.leads : []).slice(0, MAX_TLS_INV_LEADS)
      .map((l) => `[${l.level || 'info'}] ${String(l.lead || '').slice(0, MAX_TLS_INV_LEAD_CHARS)}`).join('; ');
    const fp = (e.fingerprint || '').slice(0, 16);
    const detail = e.ok
      ? `${esc(e.version || '?')}${fp ? ` <span class="mono">${esc(fp)}…</span>` : ''}`
      : `<span class="muted">${esc(String(e.error || 'probe failed').slice(0, MAX_TLS_INV_LEAD_CHARS))}</span>`;
    const state = e.ok ? '' : ' <span class="muted">[failed]</span>';
    return `<div data-testid="tls-inv-entry"><b>${esc(e.host || '?')}:${esc(e.port ?? '?')}</b>${state} ${detail}${leads ? `<br />⚠ ${esc(leads)}` : ''}</div>`;
  }).join('');
  const omitted = entries.length > shown.length
    ? `<div data-testid="tls-inv-omitted" class="muted">… ${entries.length - shown.length} more entry(ies) omitted (bounded readout)</div>`
    : '';
  $('tls-inv-body').innerHTML = `<div data-testid="tls-inv-summary">${esc(bits.join(' · '))}</div>${rows || '<div class="muted">no TLS services answered</div>'}${omitted}`;
  $('tls-inv-status').textContent = `${hosts} host(s) · ${leadCount} lead(s)`;
}

async function runTlsInventory() {
  const raw = $('tls-inv-targets').value.trim() || $('tls-target').value.trim();
  if (!raw) { log('tls inventory needs targets', 'warn'); return; }
  $('tls-inv-body').textContent = 'inventorying certs…';
  $('tls-inv-status').textContent = '';
  $('tls-inv-digest-done').hidden = true;
  lastTlsInventory = null;
  lastTlsInventoryLabel = '';
  try {
    const engId = await currentEngagementId();
    const targets = raw.split(',').map((s) => s.trim()).filter(Boolean);
    const res = await apiOrThrow('/api/tls/inventory', {
      method: 'POST',
      body: { targets, engagement_id: engId || null },
    });
    lastTlsInventory = res;
    lastTlsInventoryLabel = raw.slice(0, 120);
    renderTlsInventory(res);
    log(`tls inventory: ${res.count || 0} host(s), ${res.lead_count || 0} lead(s)${res.ingested ? `, ${res.ingested} ledgered` : ''}`, 'success');
  } catch (e) { $('tls-inv-body').textContent = `tls inventory failed: ${e.message}`; }
}

async function downloadTlsInventoryDigest() {
  $('tls-inv-digest-done').hidden = true;
  if (!lastTlsInventory) {
    $('tls-inv-body').textContent = 'run cert inventory first — the digest is offline over the last result and never probes again.';
    log('tls inventory digest: run cert inventory first', 'warn');
    return;
  }
  try {
    const res = await apiOrThrow('/api/tls/inventory/digest', {
      method: 'POST',
      body: { inventory: lastTlsInventory, label: lastTlsInventoryLabel },
    });
    downloadText(res.filename || 'h4k-tls-inventory.md', res.markdown || '', 'text/markdown');
    const text = `downloaded ${res.filename || 'h4k-tls-inventory.md'} — ${res.hosts ?? 0} host(s) · ${res.count ?? 0} entries · ${res.lead_count ?? 0} lead(s)`;
    const done = $('tls-inv-digest-done');
    done.textContent = text;
    done.hidden = false;
    log(`tls inventory digest: ${text}`, 'success');
  } catch (e) {
    $('tls-inv-body').textContent = `tls inventory digest failed: ${e.message}`;
    log(`tls inventory digest failed: ${e.message}`, 'error');
  }
}

async function runKevCheck() {
  const raw = $('kev-cves').value.trim();
  if (!raw) { log('kev needs CVE ids', 'warn'); return; }
  const cves = raw.split(',').map((s) => s.trim()).filter(Boolean);
  $('kev-body').textContent = 'checking…';
  try {
    const res = await api('/api/kev/enrich', { method: 'POST', body: { cves } });
    $('kev-body').innerHTML = (res.results || []).map((r) => `<div data-testid="kev-result"><b>${esc(r.cve)}</b> ${r.kev ? '🔴 KEV' : '—'}${r.epss && r.epss.score ? ` EPSS ${esc(r.epss.score)}` : ''}<span class="muted"> due ${esc(r.due_date || '—')}</span></div>`).join('') || 'no results';
    log(`kev: ${res.kev_count || 0}/${res.count || 0} known-exploited`, 'success');
  } catch (e) { $('kev-body').textContent = `kev failed: ${e.message}`; }
}

async function runKevRefresh() {
  $('kev-body').textContent = 'refreshing KEV catalog…';
  try {
    const res = await api('/api/kev/refresh', { method: 'POST', body: {} });
    if (res.error) log(`kev refresh failed (kept bundled table): ${res.error}`, 'warn');
    else log(`kev refreshed: ${res.after} entries`, 'success');
    runKevCheck();
  } catch (e) { $('kev-body').textContent = `kev refresh failed: ${e.message}`; }
}

async function runSuppress() {
  const engId = await currentEngagementId();
  if (!engId) { log('set an active scope first', 'warn'); return; }
  const body = {
    host: $('sup-host').value.trim(), name: $('sup-name').value.trim(),
    reason: $('sup-reason').value.trim(),
    days: parseInt($('sup-days').value, 10) || 30,
  };
  if (!body.host || !body.name || !body.reason) { log('suppress needs host, name and reason', 'warn'); return; }
  try {
    const res = await apiOrThrow(`/api/engagement/${engId}/vulns/suppress`, { method: 'POST', body });
    $('sup-body').innerHTML = `<div data-testid="sup-done">suppressed <b>${esc(res.name)}</b> on ${esc(res.host)} until ${esc(res.expires_at || '')}</div>`;
    log(`suppressed ${res.name}`, 'success');
  } catch (e) { $('sup-body').textContent = `suppress failed: ${e.message}`; }
}

async function listSuppressions() {
  const engId = await currentEngagementId();
  if (!engId) return;
  try {
    const res = await api(`/api/engagement/${engId}/vulns/suppressions`);
    const items = res.suppressions || [];
    $('sup-body').innerHTML = items.length
      ? items.map((s) => `<div data-testid="sup-item"><b>${esc(s.name)}</b> on ${esc(s.host)} — ${esc(s.reason)} <span class="muted">until ${esc(s.expires_at || '—')}</span></div>`).join('')
      : 'no suppressions recorded';
  } catch (e) { $('sup-body').textContent = `list failed: ${e.message}`; }
}

async function downloadFindingsCsv() {
  const engId = await currentEngagementId();
  if (!engId) { log('set an active scope first', 'warn'); return; }
  try {
    const res = await api(`/api/engagement/${engId}/vulns/export`);
    downloadText(res.filename || 'h4k-findings.csv', res.content || '', 'text/csv');
    $('sup-body').innerHTML = `<div data-testid="csv-done">exported ${res.count || 0} effective finding(s) to ${esc(res.filename || 'CSV')}</div>`;
    log(`findings CSV: ${res.count || 0} row(s)`, 'success');
  } catch (e) { $('sup-body').textContent = `CSV export failed: ${e.message}`; }
}

async function downloadFindingsJson() {
  const engId = await currentEngagementId();
  if (!engId) { log('set an active scope first', 'warn'); return; }
  try {
    const res = await api(`/api/engagement/${engId}/vulns/export?fmt=json`);
    downloadText(res.filename || 'h4k-findings.json', res.content || '', 'application/json');
    $('sup-body').innerHTML = `<div data-testid="json-done">exported ${res.count || 0} effective finding(s) to ${esc(res.filename || 'JSON')}</div>`;
    log(`findings JSON: ${res.count || 0} finding(s)`, 'success');
  } catch (e) { $('sup-body').textContent = `JSON export failed: ${e.message}`; }
}

const readFileText = (input, kind = 'a CSV') => new Promise((resolve, reject) => {
  const file = input && input.files && input.files[0];
  if (!file) { reject(new Error(`choose ${kind} for both sides`)); return; }
  const reader = new FileReader();
  reader.onload = () => resolve(String(reader.result || ''));
  reader.onerror = () => reject(new Error(`could not read ${file.name}`));
  reader.readAsText(file);
});

async function diffFindingsCsv() {
  try {
    const [before, after] = await Promise.all([
      readFileText($('csv-delta-before')), readFileText($('csv-delta-after')),
    ]);
    const res = await apiOrThrow('/api/findings/csv-delta', { method: 'POST', body: { before, after } });
    const counts = `+${res.added_count || 0} new · ${res.fixed_count || 0} fixed · ${res.changed_count || 0} changed`;
    const rows = [...(res.added || []), ...(res.fixed || [])].slice(0, 6)
      .map((r) => `${r.finding} @ ${r.host}`).join(', ');
    $('csv-delta-body').innerHTML = `<div data-testid="delta-done">${esc(counts)}${rows ? ` — ${esc(rows)}` : ''}${res.errors_truncated ? ' · errors truncated' : ''}</div>`;
    log(`findings CSV delta: ${counts}`, 'success');
  } catch (e) { $('csv-delta-body').textContent = `CSV diff failed: ${e.message}`; }
}

async function diffFindingsCsvDigest() {
  try {
    const [before, after] = await Promise.all([
      readFileText($('csv-delta-before')), readFileText($('csv-delta-after')),
    ]);
    const res = await apiOrThrow('/api/findings/csv-delta/digest', { method: 'POST', body: { before, after } });
    downloadText(res.filename || 'h4k-findings-delta.md', res.markdown || '', 'text/markdown');
    const counts = `+${res.added_count || 0} new · ${res.fixed_count || 0} fixed · ${res.changed_count || 0} changed`;
    $('csv-delta-body').innerHTML = `<div data-testid="delta-digest-done">downloaded ${esc(res.filename || 'Markdown digest')} — ${esc(counts)}</div>`;
    log(`findings CSV delta digest: ${counts}`, 'success');
  } catch (e) { $('csv-delta-body').textContent = `CSV digest failed: ${e.message}`; }
}

async function diffFindingsJson() {
  try {
    const [before, after] = await Promise.all([
      readFileText($('json-delta-before'), 'a JSON file'), readFileText($('json-delta-after'), 'a JSON file'),
    ]);
    const res = await apiOrThrow('/api/findings/json-delta', { method: 'POST', body: { before, after } });
    const counts = `+${res.added_count || 0} new · ${res.fixed_count || 0} fixed · ${res.changed_count || 0} changed`;
    const rows = [...(res.added || []), ...(res.fixed || [])].slice(0, 6)
      .map((r) => `${r.finding} @ ${r.host}`).join(', ');
    $('json-delta-body').innerHTML = `<div data-testid="json-delta-done">${esc(counts)}${rows ? ` — ${esc(rows)}` : ''}${res.errors_truncated ? ' · errors truncated' : ''}</div>`;
    log(`findings JSON delta: ${counts}`, 'success');
  } catch (e) { $('json-delta-body').textContent = `JSON diff failed: ${e.message}`; }
}

async function diffFindingsJsonDigest() {
  try {
    const [before, after] = await Promise.all([
      readFileText($('json-delta-before'), 'a JSON file'), readFileText($('json-delta-after'), 'a JSON file'),
    ]);
    const res = await apiOrThrow('/api/findings/json-delta/digest', { method: 'POST', body: { before, after } });
    downloadText(res.filename || 'h4k-findings-json-delta.md', res.markdown || '', 'text/markdown');
    const counts = `+${res.added_count || 0} new · ${res.fixed_count || 0} fixed · ${res.changed_count || 0} changed`;
    $('json-delta-body').innerHTML = `<div data-testid="json-delta-digest-done">downloaded ${esc(res.filename || 'Markdown digest')} — ${esc(counts)}</div>`;
    log(`findings JSON delta digest: ${counts}`, 'success');
  } catch (e) { $('json-delta-body').textContent = `JSON digest failed: ${e.message}`; }
}

async function downloadAssetInventoryCsv() {
  const engId = await currentEngagementId();
  if (!engId) { log('set an active scope first', 'warn'); return; }
  try {
    const res = await api(`/api/engagement/${engId}/assets/export`);
    downloadText(res.filename || 'h4k-assets.csv', res.content || '', 'text/csv');
    $('assets-body').innerHTML = `<div data-testid="assets-csv-done">exported ${res.count || 0} host(s) to ${esc(res.filename || 'CSV')}</div>`;
    log(`asset inventory CSV: ${res.count || 0} row(s)`, 'success');
  } catch (e) { $('assets-body').textContent = `asset CSV failed: ${e.message}`; }
}

async function diffAssetInventoryCsv() {
  try {
    const [before, after] = await Promise.all([
      readFileText($('asset-delta-before')), readFileText($('asset-delta-after')),
    ]);
    const res = await apiOrThrow('/api/assets/csv-delta', { method: 'POST', body: { before, after } });
    const counts = `+${res.added_count || 0} added · -${res.removed_count || 0} removed · ${res.changed_count || 0} changed`;
    const hosts = [...(res.added || []), ...(res.removed || [])].slice(0, 6)
      .map((r) => r.host).join(', ');
    $('asset-delta-body').innerHTML = `<div data-testid="asset-delta-done">${esc(counts)}${hosts ? ` — ${esc(hosts)}` : ''}${res.errors_truncated ? ' · errors truncated' : ''}</div>`;
    log(`asset inventory delta: ${counts}`, 'success');
  } catch (e) { $('asset-delta-body').textContent = `asset diff failed: ${e.message}`; }
}

async function diffAssetInventoryCsvDigest() {
  try {
    const [before, after] = await Promise.all([
      readFileText($('asset-delta-before')), readFileText($('asset-delta-after')),
    ]);
    const res = await apiOrThrow('/api/assets/csv-delta/digest', { method: 'POST', body: { before, after } });
    downloadText(res.filename || 'h4k-assets-delta.md', res.markdown || '', 'text/markdown');
    const counts = `+${res.added_count || 0} added · -${res.removed_count || 0} removed · ${res.changed_count || 0} changed`;
    $('asset-delta-body').innerHTML = `<div data-testid="asset-delta-digest-done">downloaded ${esc(res.filename || 'Markdown digest')} — ${esc(counts)}</div>`;
    log(`asset inventory delta digest: ${counts}`, 'success');
  } catch (e) { $('asset-delta-body').textContent = `asset digest failed: ${e.message}`; }
}

function parseSnapshotBox(id, label) {
  const raw = ($(id)?.value || '').trim();
  if (!raw) throw new Error(`paste the ${label} snapshot first`);
  let value;
  try { value = JSON.parse(raw); } catch { throw new Error(`${label} snapshot must be valid JSON`); }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} snapshot must be a JSON object`);
  }
  return value;
}

function collectSnapshotPair() {
  return {
    before: parseSnapshotBox('snapshot-diff-before', 'before'),
    after: parseSnapshotBox('snapshot-diff-after', 'after'),
  };
}

function snapshotSummaryText(res) {
  const s = res.summary || {};
  const p = res.paths || {};
  return [
    `hosts +${s.hosts_added || 0}/-${s.hosts_removed || 0}/~${s.hosts_changed || 0}`,
    `services +${s.services_added || 0}/-${s.services_removed || 0}/~${s.services_changed || 0}`,
    `findings +${s.vulns_added || 0}/cleared ${s.vulns_cleared || 0}/re-rated ${s.vulns_changed || 0}`,
    `verified creds +${s.credentials_added || 0}/-${s.credentials_removed || 0}`,
    `objectives +${s.crown_jewels_added || 0}/-${s.crown_jewels_removed || 0}`,
    `paths delta ${Number(p.paths_delta || 0) >= 0 ? '+' : ''}${Number(p.paths_delta || 0)}`,
    `score delta ${Number(p.score_delta || 0) >= 0 ? '+' : ''}${Number(p.score_delta || 0)}`,
  ];
}

function renderSnapshotDiff(res) {
  const summary = snapshotSummaryText(res).join(' · ');
  const hosts = res.hosts || {};
  const vulns = res.vulns || {};
  const rows = [];
  for (const host of (hosts.added || []).slice(0, 6)) rows.push(`host added ${host}`);
  for (const host of (hosts.removed || []).slice(0, 6)) rows.push(`host removed ${host}`);
  for (const row of (vulns.added || []).slice(0, 6)) rows.push(`finding added ${row.name} @ ${row.host} (${row.severity || '?'})`);
  for (const row of (vulns.cleared || []).slice(0, 6)) rows.push(`finding cleared ${row.name} @ ${row.host} (${row.severity || '?'})`);
  const html = rows.map((line) => `<div data-testid="snapshot-diff-row">${esc(line)}</div>`).join('');
  $('snapshot-diff-body').innerHTML = `<div data-testid="snapshot-diff-result">${esc(`${res.changed ? 'changes found' : 'no changes'} · ${summary}`)}</div>${html}`;
  const state = `${res.changed ? 'changed' : 'unchanged'} · hosts +${(res.summary || {}).hosts_added || 0}/-${(res.summary || {}).hosts_removed || 0}/~${(res.summary || {}).hosts_changed || 0}`;
  $('snapshot-diff-status').textContent = state;
  return state;
}

async function diffEngagementSnapshots() {
  let body;
  try { body = collectSnapshotPair(); } catch (e) {
    $('snapshot-diff-body').textContent = e.message;
    $('snapshot-diff-status').textContent = 'invalid snapshot';
    log(`snapshot diff: ${e.message}`, 'warn');
    return;
  }
  $('snapshot-diff-body').textContent = 'diffing engagement snapshots (offline)…';
  $('snapshot-diff-status').textContent = 'diffing…';
  try {
    const res = await apiOrThrow('/api/engagement/snapshot-diff', { method: 'POST', body });
    const state = renderSnapshotDiff(res);
    log(`snapshot diff: ${state}`, 'success');
  } catch (e) {
    $('snapshot-diff-body').textContent = `snapshot diff failed: ${e.message}`;
    $('snapshot-diff-status').textContent = 'failed';
    log(`snapshot diff failed: ${e.message}`, 'error');
  }
}

async function downloadSnapshotDiffDigest() {
  let body;
  try { body = collectSnapshotPair(); } catch (e) {
    $('snapshot-diff-body').textContent = e.message;
    $('snapshot-diff-status').textContent = 'invalid snapshot';
    log(`snapshot diff digest: ${e.message}`, 'warn');
    return;
  }
  $('snapshot-diff-body').textContent = 'rendering snapshot diff digest (offline)…';
  $('snapshot-diff-status').textContent = 'rendering…';
  try {
    const res = await apiOrThrow('/api/engagement/snapshot-diff/digest', { method: 'POST', body });
    downloadText(res.filename || 'h4k-snapshot-diff.md', res.markdown || '', 'text/markdown');
    const summary = snapshotSummaryText(res).join(' · ');
    $('snapshot-diff-body').innerHTML = `<div data-testid="snapshot-diff-digest-done">${esc(`downloaded ${res.filename || 'h4k-snapshot-diff.md'} — ${summary}`)}</div>`;
    $('snapshot-diff-status').textContent = 'digest downloaded';
    log(`snapshot diff digest: ${res.filename || 'h4k-snapshot-diff.md'}`, 'success');
  } catch (e) {
    $('snapshot-diff-body').textContent = `snapshot diff digest failed: ${e.message}`;
    $('snapshot-diff-status').textContent = 'failed';
    log(`snapshot diff digest failed: ${e.message}`, 'error');
  }
}

const MAX_NMAP_IMPORT_ROWS = 12;

function renderNmapImport(res) {
  const added = res.added || {};
  const skippedScope = res.skipped_out_of_scope || [];
  const skippedDown = res.skipped_down || [];
  const counts = `parsed ${res.parsed_hosts || 0} host(s) · +${added.assets || 0} asset(s) · +${added.services || 0} service(s) · ${skippedScope.length} out-of-scope · ${skippedDown.length} down`;
  const rows = [];
  for (const host of skippedScope.slice(0, MAX_NMAP_IMPORT_ROWS)) rows.push(`skipped out-of-scope ${host}`);
  for (const host of skippedDown.slice(0, MAX_NMAP_IMPORT_ROWS)) rows.push(`skipped down ${host}`);
  const html = rows.map((line) => `<div data-testid="nmap-import-row">${esc(line)}</div>`).join('');
  $('nmap-import-body').innerHTML = `<div data-testid="nmap-import-result">${esc(counts)}</div>${html}`;
  $('nmap-import-status').textContent = `parsed ${res.parsed_hosts || 0} · +${added.assets || 0} asset(s) / +${added.services || 0} service(s) · ${skippedScope.length} skipped`;
  return counts;
}

async function postNmapXmlUpload(url, file) {
  const boundary = `----h4k-nmap-${Date.now().toString(16)}`;
  const fileName = String(file.name || 'scan.xml').replace(/["\r\n]/g, '_');
  const head = `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${fileName}"\r\nContent-Type: application/xml\r\n\r\n`;
  const tail = `\r\n--${boundary}--\r\n`;
  const body = new Blob([head, file, tail], { type: `multipart/form-data; boundary=${boundary}` });
  const r = await fetch(url, { method: 'POST', body });
  const text = await r.text();
  let res;
  try { res = JSON.parse(text); } catch { res = { detail: `${r.status} ${r.statusText}` }; }
  if (!r.ok || (res && res.detail)) {
    const d = res && res.detail;
    throw new Error(typeof d === 'string' ? d : JSON.stringify(d));
  }
  return res;
}

async function importNmapXml() {
  const engId = await currentEngagementId();
  if (!engId) {
    $('nmap-import-body').textContent = 'set an active scope first';
    $('nmap-import-status').textContent = 'no scope';
    log('set an active scope first', 'warn');
    return;
  }
  const file = $('nmap-import-file')?.files?.[0] || null;
  const xml = ($('nmap-import-xml')?.value || '').trim();
  if (!file && !xml) {
    $('nmap-import-body').textContent = 'paste nmap XML or choose a file first';
    $('nmap-import-status').textContent = 'missing XML';
    log('nmap import: paste nmap XML or choose a file first', 'warn');
    return;
  }
  $('nmap-import-body').textContent = 'importing nmap XML (offline)…';
  $('nmap-import-status').textContent = 'importing…';
  try {
    const res = file
      ? await postNmapXmlUpload(`/api/engagement/${engId}/nmap/import/upload`, file)
      : await apiOrThrow(`/api/engagement/${engId}/nmap/import`, { method: 'POST', body: { xml } });
    const counts = renderNmapImport(res);
    log(`nmap import: ${counts}`, 'success');
  } catch (e) {
    $('nmap-import-body').textContent = `nmap import failed: ${e.message}`;
    $('nmap-import-status').textContent = 'failed';
    log(`nmap import failed: ${e.message}`, 'error');
  }
}

async function auditSnmp() {
  const host = $('snmp-host').value.trim() || '127.0.0.1';
  const observations = $('snmp-obs').value;
  $('snmp-body').textContent = 'auditing SNMP hygiene (offline)…';
  $('snmp-status').textContent = '';
  try {
    const engId = await currentEngagementId();
    const res = await apiOrThrow('/api/snmp/audit', {
      method: 'POST',
      body: { host, observations, engagement_id: engId || null },
    });
    const names = (res.findings || []).map((f) => `${f.kind || 'finding'} (${f.severity || '?'})`).slice(0, 8).join(', ');
    const state = res.hardened
      ? `hardened · score ${res.score}`
      : `${res.finding_count || 0} finding(s) · score ${res.score}`;
    const notes = (res.issues || []).length ? ` · ${res.issues.length} note(s)` : '';
    const ledger = res.ingested ? ` · ${res.ingested} in ledger` : '';
    const skipped = (res.skipped_out_of_scope || []).length ? ' · out of scope (not stored)' : '';
    $('snmp-body').innerHTML = `<div data-testid="snmp-findings">${esc(`${state}${ledger}${skipped}${notes}${names ? `: ${names}` : ''}`)}</div>`;
    $('snmp-status').textContent = state;
    log(`SNMP audit done: ${state}`, res.hardened ? 'success' : 'warn');
  } catch (e) {
    $('snmp-body').textContent = `SNMP audit failed: ${e.message}`;
    log(`SNMP audit failed: ${e.message}`, 'error');
  }
}

function collectSessionRecon() {
  const sections = {};
  const fields = [
    ['session-recon-sysinfo', 'sysinfo'],
    ['session-recon-getuid', 'getuid'],
    ['session-recon-env', 'env'],
    ['session-recon-network', 'ipconfig'],
    ['session-recon-processes', 'tasklist'],
    ['session-recon-persistence', 'persistence'],
  ];
  fields.forEach(([id, name]) => {
    const text = ($(id)?.value || '').trim();
    if (text) sections[name] = text;
  });
  const rawLoot = ($('session-recon-loot')?.value || '').trim();
  let loot = [];
  if (rawLoot) {
    try { loot = JSON.parse(rawLoot); } catch { throw new Error('loot labels must be valid JSON'); }
    if (!Array.isArray(loot)) throw new Error('loot labels must be a JSON array');
  }
  if (!Object.keys(sections).length && !loot.length) {
    throw new Error('paste at least one section output or loot label');
  }
  return {
    sections,
    loot,
    host: ($('session-recon-host')?.value || '').trim() || '127.0.0.1',
    platform: $('session-recon-platform')?.value || '',
  };
}

function renderSessionRecon(res) {
  const identity = res.identity || {};
  const system = res.system || {};
  const summary = res.summary || {};
  const user = identity.domain ? `${identity.domain}\\${identity.user || 'unknown'}` : (identity.user || 'unknown');
  const bits = [
    `${user} (${identity.kind || 'unknown'}${identity.privileged ? ', privileged' : ''})`,
    `${system.hostname || res.host || 'unknown host'}${system.os ? ` / ${system.os}` : ''}`,
    `${summary.signals ?? (res.signals || []).length} signal(s)`,
    `${summary.loot ?? (res.loot || {}).count ?? 0} loot label(s)`,
    `${summary.findings ?? (res.findings || []).length} finding(s)`,
  ];
  if (res.sandbox) bits.push('sandbox');
  if (res.ingested) bits.push(`${res.ingested} in ledger`);
  if ((res.skipped_out_of_scope || []).length) bits.push('out of scope (not stored)');
  const signals = (res.signals || []).map((s) => `${s.code || 'signal'}${s.severity ? ` (${s.severity})` : ''}`).slice(0, 8).join(', ');
  $('session-recon-body').innerHTML = `<div data-testid="session-recon-result">${esc(`${bits.join(' · ')}${signals ? ` — ${signals}` : ''}`)}</div>`;
  $('session-recon-status').textContent = `${summary.signals ?? 0} signal(s) · ${summary.findings ?? 0} finding(s)`;
}

async function runSessionRecon() {
  let payload;
  try { payload = collectSessionRecon(); } catch (e) {
    $('session-recon-body').textContent = e.message;
    log(`session recon: ${e.message}`, 'warn');
    return;
  }
  $('session-recon-body').textContent = 'normalizing session output (offline)…';
  $('session-recon-status').textContent = '';
  $('session-recon-digest-done').hidden = true;
  try {
    const engId = await currentEngagementId();
    const res = await apiOrThrow('/api/source/session-recon', {
      method: 'POST',
      body: { ...payload, engagement_id: engId || null },
    });
    renderSessionRecon(res);
    log(`session recon: ${(res.summary || {}).findings || 0} finding(s)`, 'success');
  } catch (e) {
    $('session-recon-body').textContent = `session recon failed: ${e.message}`;
    log(`session recon failed: ${e.message}`, 'error');
  }
}

async function downloadSessionReconDigest() {
  let payload;
  try { payload = collectSessionRecon(); } catch (e) {
    $('session-recon-body').textContent = e.message;
    log(`session recon digest: ${e.message}`, 'warn');
    return;
  }
  $('session-recon-body').textContent = 'rendering session recon digest…';
  try {
    const analyzed = await apiOrThrow('/api/source/session-recon', {
      method: 'POST',
      body: { ...payload, engagement_id: null },
    });
    const res = await apiOrThrow('/api/source/session-recon/digest', {
      method: 'POST',
      body: { recon: analyzed, label: payload.host === '127.0.0.1' ? '' : payload.host },
    });
    downloadText(res.filename || 'h4k-session-recon.md', res.markdown || '', 'text/markdown');
    const summary = res.summary || {};
    const text = `downloaded ${res.filename || 'h4k-session-recon.md'} — ${summary.signals ?? 0} signal(s) · ${summary.findings ?? 0} finding(s)`;
    const done = $('session-recon-digest-done');
    done.textContent = text;
    done.hidden = false;
    $('session-recon-body').textContent = 'digest rendered (offline, read-only).';
    log(`session recon digest: ${text}`, 'success');
  } catch (e) {
    $('session-recon-body').textContent = `session recon digest failed: ${e.message}`;
    log(`session recon digest failed: ${e.message}`, 'error');
  }
}

function collectAdDomainAudit() {
  const body = {};
  const parseRows = (id, label) => {
    const raw = ($(id)?.value || '').trim();
    if (!raw) return [];
    let rows;
    try { rows = JSON.parse(raw); } catch { throw new Error(`${label} must be valid JSON`); }
    if (!Array.isArray(rows)) throw new Error(`${label} must be a JSON array`);
    return rows;
  };
  const rawAdcs = ($('ad-domain-audit-adcs')?.value || '').trim();
  if (rawAdcs) {
    let adcs;
    try { adcs = JSON.parse(rawAdcs); } catch { throw new Error('ADCS metadata must be valid JSON'); }
    if (!adcs || typeof adcs !== 'object' || Array.isArray(adcs)) throw new Error('ADCS metadata must be a JSON object');
    if (Object.keys(adcs).length) body.adcs = adcs;
  }
  const tickets = parseRows('ad-domain-audit-tickets', 'tickets');
  if (tickets.length) body.tickets = tickets;
  const replication = parseRows('ad-domain-audit-replication', 'replication rights');
  if (replication.length) body.replication = replication;
  const laps = parseRows('ad-domain-audit-laps', 'LAPS records');
  if (laps.length) body.laps = laps;
  const gpo = parseRows('ad-domain-audit-gpo', 'GPO rows');
  if (gpo.length) body.gpo = gpo;
  const rawAge = ($('ad-domain-audit-krbtgt-days')?.value || '').trim();
  if (rawAge) {
    const age = Number(rawAge);
    if (!Number.isInteger(age) || age < 0) throw new Error('krbtgt age must be a non-negative whole number');
    body.krbtgt_age_days = age;
  }
  if (!Object.keys(body).length) {
    throw new Error('paste at least one AD domain audit section');
  }
  body.host = ($('ad-domain-audit-host')?.value || '').trim() || '127.0.0.1';
  return body;
}

function renderAdDomainAudit(res) {
  const summary = res.summary || {};
  const findings = res.findings || [];
  const adcs = res.adcs || {};
  const tickets = res.tickets || {};
  const replication = res.replication || {};
  const laps = res.laps || {};
  const gpo = res.gpo || {};
  const count = summary.findings ?? findings.length;
  const bits = [
    `risk ${res.risk || summary.risk || 'unknown'} (${res.risk_score ?? summary.risk_score ?? 0}/100)`,
    `${count} finding(s)`,
    `${summary.issues ?? (res.issues || []).length} issue(s)`,
    `adcs ${adcs.templates ?? 0} template(s)/${adcs.cas ?? 0} CA(s)`,
    `tickets ${tickets.tickets ?? 0}`,
    `replication ${replication.acls ?? 0} ACL(s)`,
    `laps ${laps.records ?? 0} record(s)`,
    `gpo ${gpo.gpos ?? 0}`,
  ];
  if (res.sandbox) bits.push('sandbox');
  if (res.ingested) bits.push(`${res.ingested} in ledger`);
  if ((res.skipped_out_of_scope || []).length) bits.push('out of scope (not stored)');
  const kinds = [...new Set(findings.map((f) => f && f.kind).filter(Boolean))].slice(0, 8).join(', ');
  $('ad-domain-audit-body').innerHTML = `<div data-testid="ad-domain-audit-result">${esc(`${bits.join(' · ')}${kinds ? ` — ${kinds}` : ''}`)}</div>`;
  $('ad-domain-audit-status').textContent = `${count} finding(s) · risk ${res.risk || summary.risk || 'unknown'}`;
}

async function runAdDomainAudit() {
  let payload;
  try { payload = collectAdDomainAudit(); } catch (e) {
    $('ad-domain-audit-body').textContent = e.message;
    log(`AD domain audit: ${e.message}`, 'warn');
    return;
  }
  $('ad-domain-audit-body').textContent = 'auditing AD domain metadata (offline)…';
  $('ad-domain-audit-status').textContent = '';
  $('ad-domain-audit-digest-done').hidden = true;
  try {
    const engId = await currentEngagementId();
    const res = await apiOrThrow('/api/source/ad-domain-audit', {
      method: 'POST',
      body: { ...payload, engagement_id: engId || null },
    });
    renderAdDomainAudit(res);
    log(`AD domain audit: ${(res.summary || {}).findings || 0} finding(s)`, 'success');
  } catch (e) {
    $('ad-domain-audit-body').textContent = `AD domain audit failed: ${e.message}`;
    log(`AD domain audit failed: ${e.message}`, 'error');
  }
}

async function downloadAdDomainAuditDigest() {
  let payload;
  try { payload = collectAdDomainAudit(); } catch (e) {
    $('ad-domain-audit-body').textContent = e.message;
    log(`AD domain audit digest: ${e.message}`, 'warn');
    return;
  }
  $('ad-domain-audit-body').textContent = 'rendering AD domain audit digest…';
  $('ad-domain-audit-digest-done').hidden = true;
  try {
    const analyzed = await apiOrThrow('/api/source/ad-domain-audit', {
      method: 'POST',
      body: { ...payload, engagement_id: null },
    });
    const res = await apiOrThrow('/api/source/ad-domain-audit/digest', {
      method: 'POST',
      body: { audit: analyzed, label: payload.host === '127.0.0.1' ? '' : payload.host },
    });
    downloadText(res.filename || 'h4k-ad-domain-audit.md', res.markdown || '', 'text/markdown');
    const text = `downloaded ${res.filename || 'h4k-ad-domain-audit.md'} — ${res.count ?? 0} finding(s) · risk ${res.risk || 'unknown'}`;
    const done = $('ad-domain-audit-digest-done');
    done.textContent = text;
    done.hidden = false;
    $('ad-domain-audit-body').textContent = 'digest rendered (offline, read-only).';
    log(`AD domain audit digest: ${text}`, 'success');
  } catch (e) {
    $('ad-domain-audit-body').textContent = `AD domain audit digest failed: ${e.message}`;
    log(`AD domain audit digest failed: ${e.message}`, 'error');
  }
}

function collectEndpointTelemetry() {
  const body = {};
  const sysmon = {};
  const sysmonXml = ($('endpoint-telemetry-sysmon-xml')?.value || '').trim();
  if (sysmonXml) sysmon.config_xml = sysmonXml;
  const rawEvents = ($('endpoint-telemetry-sysmon-events')?.value || '').trim();
  if (rawEvents) {
    let events;
    try { events = JSON.parse(rawEvents); } catch { throw new Error('Sysmon events must be valid JSON'); }
    if (!Array.isArray(events)) throw new Error('Sysmon events must be a JSON array');
    sysmon.events = events;
  }
  if (Object.keys(sysmon).length) body.sysmon = sysmon;
  const rawArtifacts = ($('endpoint-telemetry-velociraptor')?.value || '').trim();
  if (rawArtifacts) {
    const artifacts = rawArtifacts.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
    if (artifacts.length) body.velociraptor = { artifacts };
  }
  const parseRows = (id, label) => {
    const raw = ($(id)?.value || '').trim();
    if (!raw) return null;
    let rows;
    try { rows = JSON.parse(raw); } catch { throw new Error(`${label} must be valid JSON`); }
    if (!Array.isArray(rows)) throw new Error(`${label} must be a JSON array`);
    return rows;
  };
  const osquery = parseRows('endpoint-telemetry-osquery', 'osquery rows');
  if (osquery) body.osquery = osquery;
  const wazuh = parseRows('endpoint-telemetry-wazuh', 'Wazuh rows');
  if (wazuh) body.wazuh = wazuh;
  if (!Object.keys(body).length) {
    throw new Error('paste at least one endpoint telemetry section');
  }
  const stale = parseInt(($('endpoint-telemetry-stale-days')?.value || '7'), 10);
  body.stale_after_days = Number.isFinite(stale) ? Math.max(0, stale) : 7;
  body.host = ($('endpoint-telemetry-host')?.value || '').trim() || '127.0.0.1';
  return body;
}

function renderEndpointTelemetry(res) {
  const summary = res.summary || {};
  const findings = res.findings || [];
  const sysmon = res.sysmon || {};
  const raptor = res.velociraptor || {};
  const osquery = res.osquery || {};
  const wazuh = res.wazuh || {};
  const coverage = res.coverage || {};
  const count = summary.findings ?? findings.length;
  const bits = [
    `risk ${res.risk || summary.risk || 'unknown'} (${res.risk_score ?? summary.risk_score ?? 0}/100)`,
    `${count} finding(s)`,
    `${summary.issues ?? (res.issues || []).length} issue(s)`,
    `sysmon ${sysmon.events ?? 0} event(s)`,
    `velociraptor ${raptor.artifacts ?? 0} artifact(s)`,
    `osquery ${osquery.agents ?? 0} agent(s)`,
    `wazuh ${wazuh.agents ?? 0} agent(s)`,
    `coverage gap ${(coverage.gap || []).length}`,
  ];
  if (res.sandbox) bits.push('sandbox');
  if (res.ingested) bits.push(`${res.ingested} in ledger`);
  if ((res.skipped_out_of_scope || []).length) bits.push('out of scope (not stored)');
  const kinds = [...new Set(findings.map((f) => f && f.kind).filter(Boolean))].slice(0, 8).join(', ');
  $('endpoint-telemetry-body').innerHTML = `<div data-testid="endpoint-telemetry-result">${esc(`${bits.join(' · ')}${kinds ? ` — ${kinds}` : ''}`)}</div>`;
  $('endpoint-telemetry-status').textContent = `${count} finding(s) · risk ${res.risk || summary.risk || 'unknown'}`;
}

async function runEndpointTelemetry() {
  let payload;
  try { payload = collectEndpointTelemetry(); } catch (e) {
    $('endpoint-telemetry-body').textContent = e.message;
    log(`endpoint telemetry: ${e.message}`, 'warn');
    return;
  }
  $('endpoint-telemetry-body').textContent = 'auditing endpoint telemetry (offline)…';
  $('endpoint-telemetry-status').textContent = '';
  $('endpoint-telemetry-digest-done').hidden = true;
  try {
    const engId = await currentEngagementId();
    const res = await apiOrThrow('/api/source/endpoint-telemetry', {
      method: 'POST',
      body: { ...payload, engagement_id: engId || null },
    });
    renderEndpointTelemetry(res);
    log(`endpoint telemetry: ${(res.summary || {}).findings || 0} finding(s)`, 'success');
  } catch (e) {
    $('endpoint-telemetry-body').textContent = `endpoint telemetry failed: ${e.message}`;
    log(`endpoint telemetry failed: ${e.message}`, 'error');
  }
}

async function downloadEndpointTelemetryDigest() {
  let payload;
  try { payload = collectEndpointTelemetry(); } catch (e) {
    $('endpoint-telemetry-body').textContent = e.message;
    log(`endpoint telemetry digest: ${e.message}`, 'warn');
    return;
  }
  $('endpoint-telemetry-body').textContent = 'rendering endpoint telemetry digest…';
  try {
    const analyzed = await apiOrThrow('/api/source/endpoint-telemetry', {
      method: 'POST',
      body: { ...payload, engagement_id: null },
    });
    const res = await apiOrThrow('/api/source/endpoint-telemetry/digest', {
      method: 'POST',
      body: { audit: analyzed, label: payload.host === '127.0.0.1' ? '' : payload.host },
    });
    downloadText(res.filename || 'h4k-endpoint-telemetry.md', res.markdown || '', 'text/markdown');
    const summary = res.summary || {};
    const count = (res.findings || {}).count ?? summary.findings ?? 0;
    const text = `downloaded ${res.filename || 'h4k-endpoint-telemetry.md'} — ${count} finding(s) · risk ${summary.risk || 'unknown'}`;
    const done = $('endpoint-telemetry-digest-done');
    done.textContent = text;
    done.hidden = false;
    $('endpoint-telemetry-body').textContent = 'digest rendered (offline, read-only).';
    log(`endpoint telemetry digest: ${text}`, 'success');
  } catch (e) {
    $('endpoint-telemetry-body').textContent = `endpoint telemetry digest failed: ${e.message}`;
    log(`endpoint telemetry digest failed: ${e.message}`, 'error');
  }
}

function collectFindingWorkflow() {
  const rawFindings = ($('finding-workflow-findings')?.value || '').trim();
  if (!rawFindings) throw new Error('findings JSON is required');
  let findings;
  try { findings = JSON.parse(rawFindings); } catch { throw new Error('findings must be valid JSON'); }
  if (!Array.isArray(findings)) throw new Error('findings must be a JSON array');
  const parseOptionalRows = (id, label) => {
    const raw = ($(id)?.value || '').trim();
    if (!raw) return [];
    let rows;
    try { rows = JSON.parse(raw); } catch { throw new Error(`${label} must be valid JSON`); }
    if (!Array.isArray(rows)) throw new Error(`${label} must be a JSON array`);
    return rows;
  };
  const operations = parseOptionalRows('finding-workflow-operations', 'operations');
  const filters = parseOptionalRows('finding-workflow-filters', 'filters');
  const payload = {
    findings,
    operations,
    filters,
    host: ($('finding-workflow-host')?.value || '').trim() || '127.0.0.1',
  };
  const asOf = ($('finding-workflow-as-of')?.value || '').trim();
  if (asOf) payload.as_of = asOf;
  return payload;
}

function renderFindingWorkflow(res) {
  const summary = res.summary || {};
  const board = res.board || {};
  const byStatus = summary.by_status || board.by_status || {};
  const findings = res.findings || [];
  const filters = res.filters || [];
  const bulk = res.bulk || {};
  const overdue = summary.overdue ?? (summary.overdue_ids || []).length;
  const filterBits = filters.slice(0, 6).map((f) => `${f.name || 'filter'} (${f.count ?? 0})`).join(', ');
  const bits = [
    `${summary.findings ?? findings.length} finding(s)`,
    `overdue ${overdue}`,
    `todo ${byStatus.todo ?? 0} / doing ${byStatus.doing ?? 0} / done ${byStatus.done ?? 0}`,
    `saved filter(s) ${filters.length}${filterBits ? `: ${filterBits}` : ''}`,
    `changed ${summary.changed ?? (bulk.changed_findings || []).length} · bulk errors ${bulk.failed ?? summary.errors ?? 0}`,
  ];
  if (res.sandbox) bits.push('sandbox');
  if (res.ingested) bits.push(`${res.ingested} in ledger`);
  if ((res.skipped_out_of_scope || []).length) bits.push('out of scope (not stored)');
  const rows = findings.slice(0, 12).map((f) => {
    const owner = f.owner || 'unassigned';
    const due = f.due_at ? ` · due ${f.due_at}` : '';
    const tags = (f.tags || []).length ? ` · [${(f.tags || []).join(', ')}]` : '';
    return `<div data-testid="finding-workflow-row">${esc(`${f.id || '?'} · ${f.severity || 'UNKNOWN'} · ${f.status || 'todo'} · ${f.name || ''} · ${owner}${due}${tags}`)}</div>`;
  }).join('');
  $('finding-workflow-body').innerHTML = `<div data-testid="finding-workflow-result">${esc(bits.join(' · '))}</div>${rows ? `<div data-testid="finding-workflow-rows">${rows}</div>` : ''}`;
  $('finding-workflow-status').textContent = `${summary.findings ?? findings.length} finding(s) · overdue ${overdue}`;
}

async function runFindingWorkflow() {
  let payload;
  try { payload = collectFindingWorkflow(); } catch (e) {
    $('finding-workflow-body').textContent = e.message;
    log(`finding workflow: ${e.message}`, 'warn');
    return;
  }
  $('finding-workflow-body').textContent = 'computing finding workflow board (offline)…';
  $('finding-workflow-status').textContent = '';
  $('finding-workflow-digest-done').hidden = true;
  try {
    const engId = await currentEngagementId();
    const res = await apiOrThrow('/api/source/finding-workflow', {
      method: 'POST',
      body: { ...payload, engagement_id: engId || null },
    });
    renderFindingWorkflow(res);
    log(`finding workflow: ${(res.summary || {}).findings || 0} finding(s)`, 'success');
  } catch (e) {
    $('finding-workflow-body').textContent = `finding workflow failed: ${e.message}`;
    log(`finding workflow failed: ${e.message}`, 'error');
  }
}

async function downloadFindingWorkflowDigest() {
  let payload;
  try { payload = collectFindingWorkflow(); } catch (e) {
    $('finding-workflow-body').textContent = e.message;
    log(`finding workflow digest: ${e.message}`, 'warn');
    return;
  }
  $('finding-workflow-body').textContent = 'rendering finding workflow digest…';
  $('finding-workflow-digest-done').hidden = true;
  try {
    const res = await apiOrThrow('/api/source/finding-workflow/digest', {
      method: 'POST',
      body: payload,
    });
    downloadText(res.filename || 'h4k-finding-workflow.md', res.markdown || '', 'text/markdown');
    const text = `downloaded ${res.filename || 'h4k-finding-workflow.md'} — ${res.findings ?? 0} finding(s) · overdue ${res.overdue ?? 0}`;
    const done = $('finding-workflow-digest-done');
    done.textContent = text;
    done.hidden = false;
    $('finding-workflow-body').textContent = 'digest rendered (offline, read-only).';
    log(`finding workflow digest: ${text}`, 'success');
  } catch (e) {
    $('finding-workflow-body').textContent = `finding workflow digest failed: ${e.message}`;
    log(`finding workflow digest failed: ${e.message}`, 'error');
  }
}

function collectNtlmRelayPlan() {
  const interfaceName = ($('ntlm-relay-interface')?.value || '').trim() || 'eth0';
  const domain = ($('ntlm-relay-domain')?.value || '').trim();
  if (!domain) throw new Error('domain is required');
  const targetsRaw = ($('ntlm-relay-targets')?.value || '').trim();
  const targets = targetsRaw
    ? targetsRaw.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean)
    : [];
  if (!targets.length) throw new Error('at least one explicit relay target is required');
  const payload = {
    interface: interfaceName,
    domain,
    dc_ip: ($('ntlm-relay-dc-ip')?.value || '').trim(),
    targets,
    host: ($('ntlm-relay-host')?.value || '').trim() || '127.0.0.1',
  };
  const timeoutRaw = ($('ntlm-relay-timeout')?.value || '').trim();
  if (timeoutRaw) {
    const timeout = Number(timeoutRaw);
    if (!Number.isInteger(timeout)) throw new Error('timeout must be an integer');
    payload.timeout_seconds = timeout;
  }
  return payload;
}

function renderNtlmRelayPlan(res) {
  const summary = res.summary || {};
  const execution = res.execution || {};
  const steps = res.steps || [];
  const issues = res.issues || [];
  const targets = res.targets || [];
  const cancel = res.cancel || {};
  const executed = execution.executed === true;
  const bits = [
    `interface ${res.interface || 'unknown'}`,
    `domain ${res.domain || 'unknown'}`,
    `DC ${res.dc_ip || 'unknown'}`,
    `${summary.targets ?? targets.length} target(s)`,
    `${summary.steps ?? steps.length} step(s)`,
    `${summary.cancel_commands ?? (cancel.commands || []).length} cancel command(s)`,
    `issues ${summary.issues ?? issues.length}`,
  ];
  if (res.sandbox) bits.push('sandbox');
  if (res.ingested) bits.push(`${res.ingested} in ledger`);
  if ((res.skipped_out_of_scope || []).length) bits.push('out of scope (not stored)');
  const receipt = `receipt-only · ${executed ? 'EXECUTED' : 'not executed'} · sent ${execution.sent ?? 0}`;
  const cancelText = (cancel.commands || []).slice(0, 6).join(' ; ');
  const stepRows = steps.slice(0, 12).map((s) =>
    `<div data-testid="ntlm-relay-step">${esc(`${s.id || '?'} · ${(s.argv || []).join(' ')}`)}</div>`
  ).join('');
  const issueRows = issues.slice(0, 12).map((i) =>
    `<div data-testid="ntlm-relay-issue">${esc(`${i.severity || 'HIGH'} · ${i.code || 'issue'} · ${i.ref || ''} · ${i.detail || ''}`)}</div>`
  ).join('');
  $('ntlm-relay-body').innerHTML = `<div data-testid="ntlm-relay-result">${esc(`${bits.join(' · ')} · ${receipt}${cancelText ? ` · cancel: ${cancelText}` : ''}`)}</div>${stepRows ? `<div data-testid="ntlm-relay-steps">${stepRows}</div>` : ''}${issueRows ? `<div data-testid="ntlm-relay-issues">${issueRows}</div>` : ''}`;
  $('ntlm-relay-status').textContent = `${summary.steps ?? steps.length} step(s) · ${summary.targets ?? targets.length} target(s) · ${executed ? 'EXECUTED' : 'receipt-only'}`;
}

async function runNtlmRelayPlan() {
  let payload;
  try { payload = collectNtlmRelayPlan(); } catch (e) {
    $('ntlm-relay-body').textContent = e.message;
    log(`NTLM relay plan: ${e.message}`, 'warn');
    return;
  }
  $('ntlm-relay-body').textContent = 'rendering offline NTLM relay plan…';
  $('ntlm-relay-status').textContent = '';
  try {
    const engId = await currentEngagementId();
    const res = await apiOrThrow('/api/source/ntlm-relay-plan', {
      method: 'POST',
      body: { ...payload, engagement_id: engId || null },
    });
    renderNtlmRelayPlan(res);
    log(`NTLM relay plan: ${(res.summary || {}).steps || 0} step(s) rendered (offline)`, 'success');
  } catch (e) {
    $('ntlm-relay-body').textContent = `NTLM relay plan failed: ${e.message}`;
    log(`NTLM relay plan failed: ${e.message}`, 'error');
  }
}

function collectCacheHostAudit() {
  const body = {};
  const parseRows = (id, label) => {
    const raw = ($(id)?.value || '').trim();
    if (!raw) return [];
    let rows;
    try { rows = JSON.parse(raw); } catch { throw new Error(`${label} must be valid JSON`); }
    if (!Array.isArray(rows)) throw new Error(`${label} must be a JSON array`);
    return rows;
  };
  const deception = parseRows('cache-host-audit-deception', 'deception observations');
  if (deception.length) body.deception = deception;
  const hostHeader = parseRows('cache-host-audit-host-header', 'host-header observations');
  if (hostHeader.length) body.host_header = hostHeader;
  if (!body.deception && !body.host_header) {
    throw new Error('paste at least one cache deception or host-header observation');
  }
  const url = ($('cache-host-audit-url')?.value || '').trim();
  if (url) body.url = url;
  const allowedRaw = ($('cache-host-audit-allowed-hosts')?.value || '').trim();
  const allowedHosts = allowedRaw
    ? allowedRaw.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean)
    : [];
  if (allowedHosts.length) body.allowed_hosts = allowedHosts;
  body.host = ($('cache-host-audit-host')?.value || '').trim() || '127.0.0.1';
  return body;
}

function renderCacheHostAudit(res) {
  const summary = res.summary || {};
  const findings = res.findings || [];
  const deception = res.deception || {};
  const hostHeader = res.host_header || {};
  const count = summary.findings ?? findings.length;
  const bits = [
    `risk ${res.risk || summary.risk || 'unknown'} (${res.risk_score ?? summary.risk_score ?? 0}/100)`,
    `${count} finding(s)`,
    `deception ${deception.observations ?? 0} obs`,
    `host header ${hostHeader.observations ?? 0} obs`,
  ];
  if (res.sandbox) bits.push('sandbox');
  if (res.ingested) bits.push(`${res.ingested} in ledger`);
  if ((res.skipped_out_of_scope || []).length) bits.push('out of scope (not stored)');
  const rows = findings.slice(0, 12).map((f) =>
    `<div data-testid="cache-host-audit-finding">${esc(`${f.severity || 'INFO'} · ${f.kind || 'finding'} · ${f.title || ''}`)}</div>`
  ).join('');
  $('cache-host-audit-body').innerHTML = `<div data-testid="cache-host-audit-result">${esc(bits.join(' · '))}</div>${rows ? `<div data-testid="cache-host-audit-findings">${rows}</div>` : ''}`;
  $('cache-host-audit-status').textContent = `${count} finding(s) · risk ${res.risk || summary.risk || 'unknown'}`;
}

async function runCacheHostAudit() {
  let payload;
  try { payload = collectCacheHostAudit(); } catch (e) {
    $('cache-host-audit-body').textContent = e.message;
    log(`cache/host audit: ${e.message}`, 'warn');
    return;
  }
  $('cache-host-audit-body').textContent = 'auditing cache/host observations (offline)…';
  $('cache-host-audit-status').textContent = 'auditing…';
  try {
    const engId = await currentEngagementId();
    const res = await apiOrThrow('/api/source/cache-host-audit', {
      method: 'POST',
      body: { ...payload, engagement_id: engId || null },
    });
    renderCacheHostAudit(res);
    log(`cache/host audit: ${(res.summary || {}).findings || 0} finding(s)`, 'success');
  } catch (e) {
    $('cache-host-audit-body').textContent = `cache/host audit failed: ${e.message}`;
    log(`cache/host audit failed: ${e.message}`, 'error');
  }
}

function collectEvidenceLocker() {
  const body = {};
  const parseArray = (id, label) => {
    const raw = ($(id)?.value || '').trim();
    if (!raw) return [];
    let rows;
    try { rows = JSON.parse(raw); } catch { throw new Error(`${label} must be valid JSON`); }
    if (!Array.isArray(rows)) throw new Error(`${label} must be a JSON array`);
    return rows;
  };
  const evidence = parseArray('evidence-locker-evidence', 'evidence');
  if (evidence.length) body.evidence = evidence;
  const custody = parseArray('evidence-locker-custody', 'custody');
  if (custody.length) body.custody = custody;
  const kitRaw = ($('evidence-locker-kit')?.value || '').trim();
  const kit = kitRaw ? kitRaw.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean) : [];
  if (kit.length) body.kit = kit;
  const bundleRaw = ($('evidence-locker-bundle')?.value || '').trim();
  if (bundleRaw) {
    let bundle;
    try { bundle = JSON.parse(bundleRaw); } catch { throw new Error('air-gap bundle must be valid JSON'); }
    if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) throw new Error('air-gap bundle must be a JSON object');
    body.import_bundle = bundle;
  }
  if (!Object.keys(body).length) {
    throw new Error('paste evidence, custody, kit or an air-gap bundle');
  }
  const asOf = ($('evidence-locker-as-of')?.value || '').trim();
  if (asOf) body.as_of = asOf;
  body.host = ($('evidence-locker-host')?.value || '').trim() || '127.0.0.1';
  return body;
}

function renderEvidenceLocker(res) {
  const summary = res.summary || {};
  const ledger = res.ledger || {};
  const custody = res.custody || {};
  const imported = res.imported || {};
  const kit = res.field_kit || {};
  const valid = (v) => (v === true ? 'valid' : v === false ? 'INVALID' : 'n/a');
  const importValid = res.imported ? (imported.valid ? 'valid' : 'INVALID') : 'n/a';
  const bits = [
    `as of ${res.as_of || 'unknown'}`,
    `${summary.evidence_items ?? ledger.count ?? 0} item(s)`,
    `${summary.evidence_bytes ?? 0} byte(s)`,
    `ledger ${valid(summary.ledger_valid)}`,
    `hash mismatch ${summary.hash_mismatches ?? 0}`,
    `custody ${summary.custody_events ?? custody.count ?? 0} event(s)`,
    `custody ${valid(summary.custody_valid)}`,
    `missing refs ${summary.custody_missing_refs ?? 0}`,
    `attestation ${valid(summary.attestation_valid)}`,
    `import ${importValid}`,
    `kit missing ${summary.kit_missing ?? (kit.missing || []).length}${summary.kit_ready ? ' (ready)' : ''}`,
  ];
  if (res.sandbox) bits.push('sandbox');
  if (res.ingested) bits.push(`${res.ingested} in ledger`);
  if ((res.skipped_out_of_scope || []).length) bits.push('out of scope (not stored)');
  $('evidence-locker-body').innerHTML = `<div data-testid="evidence-locker-result">${esc(bits.join(' · '))}</div>`;
  $('evidence-locker-status').textContent = `${summary.evidence_items ?? ledger.count ?? 0} item(s) · ledger ${valid(summary.ledger_valid)}`;
}

async function runEvidenceLocker() {
  let payload;
  try { payload = collectEvidenceLocker(); } catch (e) {
    $('evidence-locker-body').textContent = e.message;
    log(`evidence locker: ${e.message}`, 'warn');
    return;
  }
  $('evidence-locker-body').textContent = 'building evidence ledger (offline)…';
  $('evidence-locker-status').textContent = '';
  try {
    const engId = await currentEngagementId();
    const res = await apiOrThrow('/api/source/evidence-locker', {
      method: 'POST',
      body: { ...payload, engagement_id: engId || null },
    });
    renderEvidenceLocker(res);
    log(`evidence locker: ${(res.summary || {}).evidence_items || 0} item(s)`, 'success');
  } catch (e) {
    $('evidence-locker-body').textContent = `evidence locker failed: ${e.message}`;
    log(`evidence locker failed: ${e.message}`, 'error');
  }
}

async function runSmbEnum() {
  const target = $('smb-target').value.trim() || $('target').value.trim();
  if (!target) { log('smb needs a target', 'warn'); return; }
  $('smb-body').textContent = 'enumerating shares…';
  $('smb-status').textContent = '';
  try {
    const engId = await currentEngagementId();
    const res = await api('/api/smb/shares', { method: 'POST', body: { target, engagement_id: engId || null } });
    const names = (res.shares || []).map((s) => `${s.name}${s.access ? ` (${s.access})` : ''}`).join(', ');
    $('smb-body').innerHTML = `<div data-testid="smb-shares">${esc(`${res.count || 0} share(s)${res.ingested ? ` · ${res.ingested} in ledger` : ''}: ${names || 'none'}`)}</div>`;
    $('smb-status').textContent = `${res.count || 0} share(s)`;
    log(`smb enum done: ${res.count || 0} share(s)`, 'success');
  } catch (e) { $('smb-body').textContent = `smb enum failed: ${e.message}`; }
}

async function downloadSharesDigest() {
  const engId = await currentEngagementId();
  if (!engId) { log('set an active scope first', 'warn'); return; }
  $('smb-body').textContent = 'rendering share ledger digest…';
  try {
    const res = await apiOrThrow(`/api/engagement/${engId}/shares/digest`);
    downloadText(res.filename || 'h4k-shares.md', res.markdown || '', 'text/markdown');
    const summary = `${res.count || 0} share(s) across ${res.host_count || 0} host(s)`;
    $('smb-body').innerHTML = `<div data-testid="smb-digest-done">${esc(`downloaded ${res.filename || 'Markdown digest'} — ${summary}`)}</div>`;
    log(`smb share ledger digest: ${summary}`, 'success');
  } catch (e) { $('smb-body').textContent = `share ledger digest failed: ${e.message}`; }
}

async function diffSmbShares() {
  try {
    const [before, after] = await Promise.all([
      readFileText($('smb-delta-before'), 'a JSON file'), readFileText($('smb-delta-after'), 'a JSON file'),
    ]);
    const res = await apiOrThrow('/api/smb/shares/delta', { method: 'POST', body: { before, after } });
    const counts = `+${res.added_count || 0} added · -${res.removed_count || 0} removed · ${res.access_changed_count || 0} access changed`;
    const rows = [...(res.added || []), ...(res.removed || [])].slice(0, 6)
      .map((r) => `${r.share} @ ${r.host}`).join(', ');
    $('smb-delta-body').innerHTML = `<div data-testid="smb-delta-done">${esc(counts)}${rows ? ` — ${esc(rows)}` : ''}${res.errors_truncated ? ' · errors truncated' : ''}</div>`;
    log(`SMB share delta: ${counts}`, 'success');
  } catch (e) { $('smb-delta-body').textContent = `share delta failed: ${e.message}`; }
}

async function diffSmbSharesDigest() {
  try {
    const [before, after] = await Promise.all([
      readFileText($('smb-delta-before'), 'a JSON file'), readFileText($('smb-delta-after'), 'a JSON file'),
    ]);
    const res = await apiOrThrow('/api/smb/shares/delta/digest', { method: 'POST', body: { before, after } });
    downloadText(res.filename || 'h4k-shares-delta.md', res.markdown || '', 'text/markdown');
    const counts = `+${res.added_count || 0} added · -${res.removed_count || 0} removed · ${res.access_changed_count || 0} access changed`;
    $('smb-delta-body').innerHTML = `<div data-testid="smb-delta-digest-done">downloaded ${esc(res.filename || 'Markdown digest')} — ${esc(counts)}</div>`;
    log(`SMB share delta digest: ${counts}`, 'success');
  } catch (e) { $('smb-delta-body').textContent = `share delta digest failed: ${e.message}`; }
}

async function runIntelImport() {
  const raw = $('intel-json').value.trim();
  if (!raw) { log('intel import needs JSON', 'warn'); return; }
  let data;
  try { data = JSON.parse(raw); } catch { $('intel-body').textContent = 'invalid JSON — paste an array or object'; return; }
  const engId = await currentEngagementId();
  if (!engId) { log('set an active scope first', 'warn'); return; }
  $('intel-body').textContent = 'importing…';
  try {
    const res = await api('/api/intel/import', { method: 'POST', body: { engagement_id: engId, source: $('intel-source').value, data } });
    $('intel-body').innerHTML = `<div data-testid="intel-result">${esc(`${res.rows || 0} row(s), ${res.recorded || 0} recorded, ${(res.skipped_out_of_scope || []).length} out of scope`)}</div>`;
    log(`intel import: ${res.recorded || 0} recorded`, 'success');
    refreshStatus();
  } catch (e) { $('intel-body').textContent = `intel import failed: ${e.message}`; }
}

async function runNikto() {
  const target = $('web-target').value.trim();
  if (!target) { log('nikto needs a target', 'warn'); return; }
  $('web-body').textContent = 'nikto scanning…';
  try {
    const res = await api('/api/nikto', { method: 'POST', body: { target } });
    renderToolResult('web-body', res, 'nikto');
  } catch (e) {
    $('web-body').textContent = `nikto failed: ${e.message}`;
    log(`nikto failed: ${e.message}`, 'error');
  }
}

async function runSpider() {
  const raw = $('spider-target').value.trim() || $('web-target').value.trim();
  if (!raw) { log('spider needs a target', 'warn'); return; }
  const auth = $('spider-auth').value.trim();
  const body = {
    target: raw,
    max_depth: parseInt($('spider-depth').value, 10) || 2,
    engagement_id: await currentEngagementId(),
  };
  if (auth) {
    if (/^Bearer |^Api-Key |^X-Api-Key/i.test(auth)) body.auth_header = auth;
    else body.auth_cookie = auth;
  }
  $('spider-body').textContent = 'crawling…';
  $('spider-status').textContent = '';
  try {
    const res = await api('/api/spider', { method: 'POST', body });
    const formNames = (res.forms || []).map((f) => `${f.method} ${f.action}`).slice(0, 8).join(', ');
    $('spider-body').innerHTML = `<div data-testid="spider-map">${esc(`${res.page_count || 0} page(s), ${res.form_count || 0} form(s), ${res.external_count || 0} external${res.ingested_assets ? ` · ${res.ingested_assets} asset(s) in ledger` : ''}: ${formNames || 'no forms'}`)}</div>`;
    $('spider-status').textContent = `${res.page_count || 0} pages`;
    log(`spider done: ${res.page_count || 0} pages, ${res.form_count || 0} forms`, 'success');
  } catch (e) {
    $('spider-body').textContent = `spider failed: ${e.message}`;
    log(`spider failed: ${e.message}`, 'error');
  }
}

async function runGobuster() {
  const target = $('web-target').value.trim();
  if (!target) { log('gobuster needs a target', 'warn'); return; }
  const extensions = $('webgob-ext').value.trim();
  $('web-body').textContent = 'gobuster enumerating…';
  try {
    const res = await api('/api/gobuster', { method: 'POST', body: { target, extensions: extensions || null } });
    renderToolResult('web-body', res, 'gobuster');
  } catch (e) {
    $('web-body').textContent = `gobuster failed: ${e.message}`;
    log(`gobuster failed: ${e.message}`, 'error');
  }
}

async function runFfuf() {
  const target = $('web-target').value.trim();
  if (!target) { log('ffuf needs a target', 'warn'); return; }
  $('web-body').textContent = 'ffuf enumerating…';
  try {
    const engId = await currentEngagementId();
    const res = await apiOrThrow('/api/ffuf', {
      method: 'POST',
      body: { target, engagement_id: engId || null },
    });
    const names = (res.discoveries || []).map((d) => `${d.path} [${d.status || '?'}]`).slice(0, 8).join(', ');
    const ledger = res.ingested ? ` · ${res.ingested} in ledger` : '';
    $('web-body').innerHTML = `<div data-testid="ffuf-result">${esc(`${res.discovery_count || 0} path(s)${ledger}${names ? `: ${names}` : ''}`)}</div>`;
    log(`ffuf done: ${res.discovery_count || 0} path(s)`, 'success');
  } catch (e) {
    $('web-body').textContent = `ffuf failed: ${e.message}`;
    log(`ffuf failed: ${e.message}`, 'error');
  }
}

async function runWpscan() {
  const target = $('web-target').value.trim();
  if (!target) { log('wpscan needs a target', 'warn'); return; }
  $('web-body').textContent = 'wpscan scanning…';
  try {
    const engId = await currentEngagementId();
    const res = await apiOrThrow('/api/wpscan', {
      method: 'POST',
      body: { target, engagement_id: engId || null },
    });
    const ledger = res.ingested ? ` · ${res.ingested} in ledger` : '';
    const summary = `WP ${res.version || '?'} · ${res.plugin_count || 0} plugin(s) · ${res.vulnerability_count || 0} vuln(s) · ${res.interesting_count || 0} finding(s)${ledger}`;
    $('web-body').innerHTML = `<div data-testid="wpscan-result">${esc(summary)}</div>`;
    log(`wpscan done: ${res.vulnerability_count || 0} vuln(s)`, 'success');
  } catch (e) {
    $('web-body').textContent = `wpscan failed: ${e.message}`;
    log(`wpscan failed: ${e.message}`, 'error');
  }
}

async function runSsrfProbe() {
  const target = $('web-target').value.trim();
  if (!target) { log('SSRF probe needs a target', 'warn'); return; }
  const param = $('ssrf-param').value.trim() || 'url';
  $('web-body').textContent = 'SSRF probing metadata pack…';
  $('ssrf-status').textContent = '';
  try {
    const engId = await currentEngagementId();
    const res = await api('/api/ssrf/probe', {
      method: 'POST',
      body: { target, param, engagement_id: engId || null },
    });
    const names = (res.probes || []).filter((p) => p.verdict === 'VULNERABLE').map((p) => `${p.name}`).join(', ');
    const state = res.at_risk ? `${res.vulnerable_count || 0} VULNERABLE` : 'no metadata leak';
    $('web-body').innerHTML = `<div data-testid="ssrf-probes">${esc(`${state} across ${res.probe_count || 0} payload(s)${res.ingested ? ` · ${res.ingested} in ledger` : ''}${(res.skipped_out_of_scope || []).length ? ' · out of scope (not stored)' : ''}${names ? `: ${names}` : ''}`)}</div>`;
    $('ssrf-status').textContent = state;
    log(`SSRF probe done: ${state}`, res.at_risk ? 'warn' : 'success');
  } catch (e) {
    $('web-body').textContent = `SSRF probe failed: ${e.message}`;
    log(`SSRF probe failed: ${e.message}`, 'error');
  }
}

async function runJwtTest() {
  const token = $('jwt-token').value.trim();
  if (!token) { log('JWT test needs a pasted token', 'warn'); return; }
  const url = $('jwt-url').value.trim() || null;
  if (url && !$('jwt-marker').value.trim()) {
    log('live confusion needs an authed marker', 'warn');
    return;
  }
  $('web-body').textContent = 'testing JWT (offline audit + optional live confusion)…';
  $('jwt-status').textContent = '';
  try {
    const engId = await currentEngagementId();
    const res = await api('/api/jwt/test', {
      method: 'POST',
      body: {
        token, url,
        authed_marker: $('jwt-marker').value.trim() || null,
        crack: $('jwt-crack').checked,
        engagement_id: engId || null,
      },
    });
    const names = (res.findings || []).map((f) => `${f.probe || f.where || 'finding'} (${f.severity || '?'})`).join(', ');
    const cracked = res.audit && res.audit.cracked && res.audit.cracked.cracked
      ? ` · cracked in ${res.audit.cracked.attempts}`
      : '';
    const state = res.clean ? 'clean' : `${res.finding_count || 0} finding(s)`;
    $('web-body').innerHTML = `<div data-testid="jwt-probes">${esc(`${state}${cracked}${res.ingested ? ` · ${res.ingested} in ledger` : ''}${(res.skipped_out_of_scope || []).length ? ' · out of scope (not stored)' : ''}${res.note ? ` — ${res.note}` : ''}${names ? `: ${names}` : ''}`)}</div>`;
    $('jwt-status').textContent = state;
    log(`JWT test done: ${state}${cracked}`, res.clean ? 'success' : 'warn');
  } catch (e) {
    $('web-body').textContent = `JWT test failed: ${e.message}`;
    log(`JWT test failed: ${e.message}`, 'error');
  }
}

async function runNuclei() {
  const target = $('web-target').value.trim();
  if (!target) { log('nuclei needs a target', 'warn'); return; }
  const sev = $('nuclei-sev').value.trim();
  const offline = $('nuclei-offline').checked;
  $('web-body').textContent = 'nuclei scanning…';
  $('nuclei-status').textContent = '';
  try {
    const engId = await currentEngagementId();
    const res = await api('/api/nuclei', {
      method: 'POST',
      body: { target, severity: sev || null, offline, engagement_id: engId || null },
    });
    const names = (res.findings || []).map((f) => ((f.info || {}).name || f.template || 'finding')).slice(0, 10).join(', ');
    $('web-body').innerHTML = `<div data-testid="nuclei-findings">${esc(`${res.finding_count || 0} finding(s)${res.offline ? ' (offline bundle)' : ''}${res.ingested ? ` · ${res.ingested} in ledger` : ''}: ${names || 'none'}`)}</div>`;
    $('nuclei-status').textContent = `${res.finding_count || 0} finding(s)`;
    log(`nuclei done: ${res.finding_count || 0} finding(s)`, 'success');
  } catch (e) {
    $('web-body').textContent = `nuclei failed: ${e.message}`;
    log(`nuclei failed: ${e.message}`, 'error');
  }
}

/* ---------- pivot: Fire TV via adb ---------- */

async function ftvSweep(kind) {
  const engId = await currentEngagementId();
  $('ftv-body').textContent = `${kind} sweep…`;
  try {
    const res = await api(`/api/firetv/${kind}`, { method: 'POST', body: { target: '', engagement_id: engId || null } });
    const detail = res.detail || {};
    const ledger = detail.ledger || {};
    const devices = detail.devices || [];
    $('ftv-body').innerHTML = `<div data-testid="ftv-sweep">${esc(res.output || '')}</div>`
      + devices.map((d) => `<div data-testid="ftv-device">${esc(d.ip)} <span class="muted">${esc((d.names || []).join(', '))}</span></div>`).join('')
      + `<div class="muted">${ledger.recorded || 0} in ledger, ${(ledger.skipped_out_of_scope || []).length} out of scope</div>`;
    log(`firetv ${kind}: ${devices.length} device(s)`, 'success');
  } catch (e) { $('ftv-body').textContent = `firetv ${kind} failed: ${e.message}`; }
}

async function ftvRun(action, extra = {}) {
  const target = $('ftv-target').value.trim() || '127.0.0.1';
  $('ftv-body').textContent = `${action}…`;
  try {
    const res = await api(`/api/firetv/${action}`, { method: 'POST', body: { target, ...extra } });
    const detail = res.detail || {};
    const rows = [];
    if (res.output) rows.push(res.output.slice(0, 1500));
    if (detail.state) rows.push(`adb state: ${detail.state}`);
    if (detail.adb_state) rows.push(`adb state: ${detail.adb_state}`);
    if (detail.count !== undefined) rows.push(`packages: ${detail.count}`);
    if (detail.file) rows.push(`saved: ${detail.file}`);
    if (detail.ports) {
      const open = Object.entries(detail.ports).filter(([, v]) => v).map(([p]) => p);
      rows.push(`open tv ports: ${open.length ? open.join(', ') : 'none'}`);
    }
    if (detail.eureka && detail.eureka.model_name) rows.push(`model: ${detail.eureka.model_name}`);
    const text = rows.length ? rows.join('\n') : JSON.stringify(detail).slice(0, 1500) || '(empty)';
    $('ftv-body').innerHTML = `<div class="output">${esc(text)}</div>`;
    log(`firetv ${action}: ${res.success ? 'ok' : (res.error || 'failed')}`, res.success ? 'success' : 'warn');
  } catch (e) {
    $('ftv-body').textContent = `firetv ${action} failed: ${e.message}`;
    log(`firetv ${action} failed: ${e.message}`, 'error');
  }
}

/* ---------- exploit: container-surface recon + fuzz ---------- */

async function detectContainerSurfaces() {
  const target = $('cf-target').value.trim() || '127.0.0.1';
  $('cf-output').hidden = false;
  $('cf-output').textContent = 'inventorying runtimes…';
  try {
    const res = await api('/api/container_surfaces', { method: 'POST', body: { target } });
    const rows = [];
    const s = res.surfaces || {};
    if (s.docker) rows.push(`docker sock: ${s.docker.socket_present ? 'present' : 'absent'}${s.docker.api_version ? ` (API ${s.docker.api_version})` : ''}`);
    if (s.containerd) rows.push(`containerd sock: ${s.containerd.socket_present ? 'present' : 'absent'}`);
    if (s.kubelet && s.kubelet.ports) {
      const open = Object.entries(s.kubelet.ports).filter(([, p]) => p.open).map(([p]) => p);
      rows.push(`kubelet: ${open.length ? `open on ${open.join(', ')}` : 'no API ports open'}`);
    }
    $('cf-output').textContent = rows.length ? rows.join('\n') : 'no container runtimes found';
    log('surface inventory done', 'info');
  } catch (e) {
    $('cf-output').textContent = `inventory failed: ${e.message}`;
    log(`surface inventory failed: ${e.message}`, 'error');
  }
}

async function auditKubelet() {
  const host = $('kube-host').value.trim() || '127.0.0.1';
  const port = parseInt($('kube-port').value, 10) || 10250;
  $('kube-body').textContent = 'auditing kubelet (read-only)…';
  $('kube-status').textContent = '';
  try {
    const engId = await currentEngagementId();
    const res = await api('/api/kubelet/audit', {
      method: 'POST',
      body: { host, port, engagement_id: engId || null },
    });
    const names = (res.findings || []).map((f) => `${f.check || 'finding'} (${f.severity || '?'})`).join(', ');
    const state = res.reachable ? (res.secure ? 'secure' : `${res.finding_count || 0} finding(s)`) : 'unreachable';
    $('kube-body').innerHTML = `<div data-testid="kube-findings">${esc(`${host}:${port} ${state}${res.ingested ? ` · ${res.ingested} in ledger` : ''}${(res.skipped_out_of_scope || []).length ? ' · out of scope (not stored)' : ''}${names ? `: ${names}` : ''}${res.note ? ` — ${res.note}` : ''}`)}</div>`;
    $('kube-status').textContent = state;
    log(`kubelet audit done: ${state}`, res.secure ? 'success' : 'warn');
  } catch (e) {
    $('kube-body').textContent = `kubelet audit failed: ${e.message}`;
    log(`kubelet audit failed: ${e.message}`, 'error');
  }
}

async function scanTaint() {
  const bundle = $('taint-bundle').value.trim();
  if (!bundle) { log('taint scan needs a pasted bundle', 'warn'); return; }
  const host = $('taint-host').value.trim() || '127.0.0.1';
  $('taint-body').textContent = 'scanning taint (offline)…';
  $('taint-status').textContent = '';
  try {
    const engId = await currentEngagementId();
    const res = await api('/api/source/taint/scan', {
      method: 'POST',
      body: { bundle, host, engagement_id: engId || null },
    });
    const names = (res.findings || []).map((f) => `${f.rule_id || 'finding'} (${f.severity || '?'})`).slice(0, 8).join(', ');
    const state = res.clean ? 'clean' : `${res.finding_count || 0} finding(s)`;
    $('taint-body').innerHTML = `<div data-testid="taint-findings">${esc(`${state} across ${res.parsed || 0} file(s)${res.ingested ? ` · ${res.ingested} in ledger` : ''}${(res.skipped_out_of_scope || []).length ? ' · out of scope (not stored)' : ''}${(res.skipped || []).length ? ` · ${res.skipped.length} unsupported` : ''}${names ? `: ${names}` : ''}`)}</div>`;
    $('taint-status').textContent = state;
    log(`taint scan done: ${state}`, res.clean ? 'success' : 'warn');
  } catch (e) {
    $('taint-body').textContent = `taint scan failed: ${e.message}`;
    log(`taint scan failed: ${e.message}`, 'error');
  }
}

async function scanMultilang() {
  const bundle = $('ml-bundle').value.trim();
  if (!bundle) { log('Go+Rust scan needs a pasted bundle', 'warn'); return; }
  const host = $('ml-host').value.trim() || '127.0.0.1';
  $('ml-body').textContent = 'scanning Go+Rust (offline)…';
  $('ml-status').textContent = '';
  try {
    const engId = await currentEngagementId();
    const res = await api('/api/source/sast/multilang', {
      method: 'POST',
      body: { bundle, host, engagement_id: engId || null },
    });
    const names = (res.findings || []).map((f) => `${f.rule_id || 'finding'} (${f.severity || '?'})`).slice(0, 8).join(', ');
    const state = res.clean ? 'clean' : `${res.finding_count || 0} finding(s)`;
    $('ml-body').innerHTML = `<div data-testid="ml-findings">${esc(`${state} across ${res.parsed || 0} file(s)${res.ingested ? ` · ${res.ingested} in ledger` : ''}${(res.skipped_out_of_scope || []).length ? ' · out of scope (not stored)' : ''}${(res.skipped || []).length ? ` · ${res.skipped.length} unsupported` : ''}${names ? `: ${names}` : ''}`)}</div>`;
    $('ml-status').textContent = state;
    log(`Go+Rust scan done: ${state}`, res.clean ? 'success' : 'warn');
  } catch (e) {
    $('ml-body').textContent = `Go+Rust scan failed: ${e.message}`;
    log(`Go+Rust scan failed: ${e.message}`, 'error');
  }
}

async function scanSecrets() {
  const bundle = $('sec-bundle').value.trim();
  if (!bundle) { log('secret scan needs a pasted bundle', 'warn'); return; }
  const host = $('sec-host').value.trim() || '127.0.0.1';
  const allowlist = $('sec-allow').value.split(',').map((s) => s.trim()).filter(Boolean);
  $('sec-body').textContent = 'scanning secrets (offline)…';
  $('sec-status').textContent = '';
  try {
    const engId = await currentEngagementId();
    const res = await api('/api/source/secrets/scan', {
      method: 'POST',
      body: { bundle, host, allowlist, engagement_id: engId || null },
    });
    const names = (res.new || []).map((f) => `${f.rule_id || 'finding'} (${f.severity || '?'})`).slice(0, 8).join(', ');
    const state = res.clean ? 'clean' : `${res.new_count || 0} new`;
    $('sec-body').innerHTML = `<div data-testid="sec-findings">${esc(`${state} (${res.finding_count || 0} total · ${res.baselined_count || 0} baseline · ${res.allowlisted_count || 0} allowlisted)${res.ingested ? ` · ${res.ingested} in ledger` : ''}${(res.skipped_out_of_scope || []).length ? ' · out of scope (not stored)' : ''}${names ? `: ${names}` : ''}`)}</div>`;
    $('sec-status').textContent = state;
    log(`secret scan done: ${state}`, res.clean ? 'success' : 'warn');
  } catch (e) {
    $('sec-body').textContent = `secret scan failed: ${e.message}`;
    log(`secret scan failed: ${e.message}`, 'error');
  }
}

async function reachability() {
  const bundle = $('reach-bundle').value.trim();
  if (!bundle) { log('reachability needs a pasted bundle', 'warn'); return; }
  const entries = $('reach-entries').value.split(',').map((s) => s.trim()).filter(Boolean);
  $('reach-body').textContent = 'building import graph (offline)…';
  $('reach-status').textContent = '';
  try {
    const res = await api('/api/source/reachability', {
      method: 'POST',
      body: { bundle, entries },
    });
    const dead = (res.unreachable || []).slice(0, 8).join(', ');
    const state = res.unreachable_count ? `${res.unreachable_count} unreachable` : 'all reachable';
    $('reach-body').innerHTML = `<div data-testid="reach-findings">${esc(`${state} across ${res.files || 0} file(s)${res.entry_guessed ? ' · roots guessed' : ''}${dead ? `: ${dead}` : ''}${(res.unresolved || []).length ? ` · ${res.unresolved.length} external/unresolved` : ''}`)}</div>`;
    $('reach-status').textContent = state;
    log(`reachability done: ${state}`, res.unreachable_count ? 'warn' : 'success');
  } catch (e) {
    $('reach-body').textContent = `reachability failed: ${e.message}`;
    log(`reachability failed: ${e.message}`, 'error');
  }
}

async function ciGate() {
  const raw = $('ci-paste').value.trim();
  if (!raw) { log('CI gate needs pasted findings JSON', 'warn'); return; }
  let findings = null;
  try {
    findings = JSON.parse(raw);
    if (!Array.isArray(findings)) throw new Error('not a list');
  } catch {
    $('ci-body').textContent = 'findings must be a JSON list';
    log('CI gate needs a JSON list', 'warn');
    return;
  }
  const ignore = $('ci-ignore').value.split(',').map((s) => s.trim()).filter(Boolean);
  $('ci-body').textContent = 'evaluating gate (offline)…';
  $('ci-status').textContent = '';
  try {
    const res = await api('/api/source/ci/gate', {
      method: 'POST',
      body: { findings, fail_on: $('ci-threshold').value, ignore_rule_ids: ignore },
    });
    const names = (res.blocking || []).map((f) => `${f.rule_id || 'finding'} (${f.severity || '?'})`).slice(0, 8).join(', ');
    const waived = (res.ignored || []).map((f) => f.rule_id).slice(0, 8).join(', ');
    const state = res.passed ? 'PASS' : `FAIL · ${res.blocking_count || 0} blocking`;
    $('ci-body').innerHTML = `<div data-testid="ci-findings">${esc(`${state} (${res.evaluated || 0} evaluated, threshold ${res.threshold || ''})${waived ? ` · waived: ${waived}` : ''}${names ? ` · blocking: ${names}` : ''}`)}</div>`;
    $('ci-status').textContent = state;
    log(`CI gate done: ${state}`, res.passed ? 'success' : 'error');
  } catch (e) {
    $('ci-body').textContent = `CI gate failed: ${e.message}`;
    log(`CI gate failed: ${e.message}`, 'error');
  }
}

async function sastDelta() {
  const rawBase = $('delta-base').value.trim();
  const rawCur = $('delta-cur').value.trim();
  if (!rawBase || !rawCur) { log('SAST delta needs baseline + current findings JSON', 'warn'); return; }
  let baseline = null;
  let current = null;
  try {
    baseline = JSON.parse(rawBase);
    current = JSON.parse(rawCur);
    if (!Array.isArray(baseline) || !Array.isArray(current)) throw new Error('not lists');
  } catch {
    $('delta-body').textContent = 'baseline and current must both be JSON lists';
    log('SAST delta needs JSON lists', 'warn');
    return;
  }
  $('delta-body').textContent = 'diffing findings (offline)…';
  $('delta-status').textContent = '';
  try {
    const res = await api('/api/source/sast/delta', {
      method: 'POST',
      body: { baseline, current },
    });
    const names = (res.new || []).map((f) => `${f.rule_id || 'finding'} (${f.severity || '?'})`).slice(0, 8).join(', ');
    const state = (res.new_count || 0) ? `DIRTY · ${res.new_count} new` : 'CLEAN · nothing new';
    $('delta-body').innerHTML = `<div data-testid="delta-findings">${esc(`${state} (${res.current_count || 0} current vs ${res.baseline_count || 0} baseline · ${res.fixed_count || 0} fixed · ${res.moved_count || 0} moved)${names ? ` · new: ${names}` : ''}`)}</div>`;
    $('delta-status').textContent = state;
    log(`SAST delta done: ${state}`, res.new_count ? 'error' : 'success');
  } catch (e) {
    $('delta-body').textContent = `SAST delta failed: ${e.message}`;
    log(`SAST delta failed: ${e.message}`, 'error');
  }
}

async function suppressMatch() {
  const bundle = $('nosast-bundle').value.trim();
  const raw = $('nosast-paste').value.trim();
  if (!bundle || !raw) { log('NOSAST match needs sources + findings JSON', 'warn'); return; }
  let findings = null;
  try {
    findings = JSON.parse(raw);
    if (!Array.isArray(findings)) throw new Error('not a list');
  } catch {
    $('nosast-body').textContent = 'findings must be a JSON list';
    log('NOSAST match needs a findings JSON list', 'warn');
    return;
  }
  $('nosast-body').textContent = 'matching waivers (offline)…';
  $('nosast-status').textContent = '';
  try {
    const res = await api('/api/source/suppress/match', {
      method: 'POST',
      body: { bundle, findings },
    });
    const names = (res.suppressed || []).map((f) => `${f.rule_id || 'finding'}`).slice(0, 8).join(', ');
    const state = (res.suppressed_count || 0) ? `WAIVED · ${res.suppressed_count} suppressed` : `ACTIVE · ${res.active_count || 0} standing`;
    $('nosast-body').innerHTML = `<div data-testid="nosast-findings">${esc(`${state} (${res.directives || 0} directive(s) · ${res.expired_count || 0} expired)${names ? ` · waived: ${names}` : ''}`)}</div>`;
    $('nosast-status').textContent = state;
    log(`NOSAST match done: ${state}`, res.expired_count ? 'warn' : 'success');
  } catch (e) {
    $('nosast-body').textContent = `NOSAST match failed: ${e.message}`;
    log(`NOSAST match failed: ${e.message}`, 'error');
  }
}
async function verifyFix() {
  const rawBase = $('verify-base').value.trim();
  const rawCur = $('verify-cur').value.trim();
  if (!rawBase || !rawCur) { log('Verify-fix needs baseline + rescan findings JSON', 'warn'); return; }
  let baseline = null;
  let current = null;
  try {
    baseline = JSON.parse(rawBase);
    current = JSON.parse(rawCur);
    if (!Array.isArray(baseline) || !Array.isArray(current)) throw new Error('not lists');
  } catch {
    $('verify-body').textContent = 'baseline and rescan must both be JSON lists';
    log('Verify-fix needs JSON lists', 'warn');
    return;
  }
  $('verify-body').textContent = 'retesting the fix (offline)…';
  $('verify-status').textContent = '';
  try {
    const res = await api('/api/source/verify/fix', {
      method: 'POST',
      body: { baseline, current },
    });
    const fixed = (res.fixed || []).map((f) => f.rule_id || 'finding').slice(0, 8).join(', ');
    const state = (res.persists_count || 0) ? `OPEN · ${res.persists_count} still present` : `FIXED · ${res.fixed_count || 0} gone`;
    $('verify-body').innerHTML = `<div data-testid="verify-findings">${esc(`${state} (${res.new_count || 0} new · ${res.flaky_count || 0} flaky · ${res.duplicates_dropped || 0} dupes dropped)${fixed ? ` · fixed: ${fixed}` : ''}`)}</div>`;
    $('verify-status').textContent = state;
    log(`Verify-fix done: ${state}`, res.persists_count ? 'error' : 'success');
  } catch (e) {
    $('verify-body').textContent = `Verify-fix failed: ${e.message}`;
    log(`Verify-fix failed: ${e.message}`, 'error');
  }
}

async function auditRbac() {
  const documents = [$('rbac-docs').value.trim()].filter(Boolean);
  if (!documents.length) { log('RBAC audit needs pasted YAML', 'warn'); return; }
  const host = $('rbac-host').value.trim() || '127.0.0.1';
  $('rbac-body').textContent = 'auditing RBAC (offline)…';
  $('rbac-status').textContent = '';
  try {
    const engId = await currentEngagementId();
    const res = await api('/api/rbac/audit', {
      method: 'POST',
      body: { documents, host, engagement_id: engId || null },
    });
    const names = (res.findings || []).map((f) => `${f.title || f.role || 'finding'} (${f.severity || '?'})`).slice(0, 8).join(', ');
    const state = res.risky ? 'no over-permissive grants' : `${res.finding_count || 0} finding(s)`;
    $('rbac-body').innerHTML = `<div data-testid="rbac-findings">${esc(`${state} across ${res.parsed || 0} manifest(s)${res.ingested ? ` · ${res.ingested} in ledger` : ''}${(res.skipped_out_of_scope || []).length ? ' · out of scope (not stored)' : ''}${(res.errors || []).length ? ` · ${res.errors.length} parse note(s)` : ''}${names ? `: ${names}` : ''}`)}</div>`;
    $('rbac-status').textContent = state;
    log(`RBAC audit done: ${state}`, res.risky ? 'success' : 'warn');
  } catch (e) {
    $('rbac-body').textContent = `RBAC audit failed: ${e.message}`;
    log(`RBAC audit failed: ${e.message}`, 'error');
  }
}

function renderDockerGuard(res) {
  const findings = res.findings || [];
  const sev = res.by_severity || {};
  const count = res.finding_count ?? findings.length;
  const bits = [
    `score ${res.score ?? 0}/100`,
    res.guarded ? 'guarded' : `${count} finding(s)`,
    `${res.present_count || 0} socket(s) reachable`,
    `severity ${sev.CRITICAL || 0}C/${sev.HIGH || 0}H/${sev.MEDIUM || 0}M/${sev.LOW || 0}L`,
  ];
  if (res.sandbox) bits.push('sandbox');
  if (res.ingested) bits.push(`${res.ingested} in ledger`);
  if ((res.skipped_out_of_scope || []).length) bits.push('out of scope (not stored)');
  const rows = findings.slice(0, 12).map((f) =>
    `<div data-testid="dg-finding">${esc(`${f.severity || 'INFO'} · ${f.kind || 'finding'} · ${f.cwe || 'CWE-284'}${f.policy ? ` · ${f.policy}` : ''}`)}</div>`
  ).join('');
  $('dg-body').innerHTML = `<div data-testid="dg-result">${esc(bits.join(' · '))}</div>${rows ? `<div data-testid="dg-findings">${rows}</div>` : ''}`;
  const state = `${res.guarded ? 'guarded' : `${count} finding(s)`} · score ${res.score ?? 0}`;
  $('dg-status').textContent = state;
  return state;
}

async function auditDockerGuard() {
  const host = $('dg-host').value.trim() || '127.0.0.1';
  const rawSnapshot = ($('dg-snapshot')?.value || '').trim();
  let snapshot = null;
  if (rawSnapshot) {
    try { snapshot = JSON.parse(rawSnapshot); } catch {
      $('dg-body').textContent = 'snapshot must be valid JSON';
      $('dg-status').textContent = 'invalid snapshot';
      log('docker guard: snapshot must be valid JSON', 'warn');
      return;
    }
    if (snapshot === null || typeof snapshot !== 'object' || Array.isArray(snapshot)) {
      $('dg-body').textContent = 'snapshot must be a JSON object';
      $('dg-status').textContent = 'invalid snapshot';
      log('docker guard: snapshot must be a JSON object', 'warn');
      return;
    }
  }
  $('dg-body').textContent = snapshot
    ? 'auditing supplied runtime snapshot (offline)…'
    : 'auditing runtime exposure (read-only)…';
  $('dg-status').textContent = 'auditing…';
  try {
    const engId = await currentEngagementId();
    const body = { host, engagement_id: engId || null };
    if (snapshot) body.snapshot = snapshot;
    const res = await apiOrThrow('/api/docker/guard', { method: 'POST', body });
    const state = renderDockerGuard(res);
    log(`docker guard done: ${state}`, res.guarded ? 'success' : 'warn');
  } catch (e) {
    $('dg-body').textContent = `docker guard failed: ${e.message}`;
    $('dg-status').textContent = 'failed';
    log(`docker guard failed: ${e.message}`, 'error');
  }
}

async function startContainerFuzz() {
  const btn = $('btn-cf-start');
  if (btn) btn.disabled = true;
  $('cf-output').hidden = false;
  $('cf-output').textContent = 'fuzzing container surface…';
  try {
    const res = await api('/api/container_fuzz', {
      method: 'POST',
      body: {
        surface: $('cf-surface').value,
        target: $('cf-target').value.trim() || '127.0.0.1',
        iterations: parseInt($('cf-iters').value, 10) || 200,
      },
    });
    if (!jobIdOf(res)) { log(`container fuzz refused: ${res.detail || 'error'}`, 'error'); if (btn) btn.disabled = false; return; }
    const jobId = jobIdOf(res);
    log(`container fuzz ${jobId}`, 'info');
    if (state.cfTimer) clearInterval(state.cfTimer);
    state.cfTimer = setInterval(async () => {
      try {
        const st = await api(`/api/container_fuzz/${jobId}`);
        $('cf-live').textContent = `${st.status || 'running'}`;
        const cands = st.candidates || [];
        if (cands.length) $('cf-output').textContent = cands.map((c) => `${c.signal || '?'} via ${c.vector || '?'} (${c.port || ''})`).join('\n').slice(0, 4000);
        if (isDone(st.status)) {
          clearInterval(state.cfTimer); state.cfTimer = null;
          if (btn) btn.disabled = false;
          if (!cands.length) $('cf-output').textContent += '\nno candidates — surface stayed quiet';
          log('container fuzz done', 'success');
        }
      } catch (e) { log(`container fuzz poll: ${e.message}`, 'error'); }
    }, 2000);
  } catch (e) { log(`container fuzz failed: ${e.message}`, 'error'); if (btn) btn.disabled = false; }
}

/* ---------- 5. persist: hold the win ---------- */

async function renderPersist() {
  const box = $('persist-checks');
  const sessBox = $('persist-sessions');
  const engId = await currentEngagementId();
  let sessions = [];
  let creds = 0, flags = 0;
  try { sessions = (await api('/api/sessions')).sessions || []; } catch { /* ignore */ }
  if (engId) {
    try { creds = ((await api(`/api/engagement/${engId}/credentials`)).credentials || []).length; } catch { /* ignore */ }
    try {
      const f = await api(`/api/engagement/${engId}/flags`);
      flags = f.count ?? (f.flags || []).length;
    } catch { /* ignore */ }
  }
  const rows = [
    [`${sessions.length} live session(s)`, sessions.length > 0],
    [`${creds} banked credential(s) — your re-entry keys`, creds > 0],
    [`${flags} flag(s) captured`, flags > 0],
  ];
  box.innerHTML = rows.map(([label, ok]) => `<div class="persistrow">${ok ? '✅' : '⬜'} ${esc(label)}</div>`).join('');
  sessBox.innerHTML = sessions.length
    ? sessions.map((s) => `<div class="shellrow"><span>💀</span><span class="mono">${esc(s.msf_session_id || s.id)}</span><span>${esc(s.host || '')}</span>${s.alive === false ? '<span class="muted">dead</span>' : '<span class="muted">alive</span>'}</div>`).join('')
    : 'no live sessions — re-enter below, then come back';
}

/* ---------- 6. score: flags, objective, report ---------- */

function toast(text) {
  const el = $('flag-toast');
  el.textContent = text;
  el.hidden = false;
  announce(text, 'success');
  setTimeout(() => { el.hidden = true; }, 4500);
}

async function refreshFlags() {
  const grid = $('flags-grid');
  const empty = $('flags-empty');
  const engId = await currentEngagementId();
  if (!engId) {
    grid.innerHTML = ''; empty.hidden = false;
    $('flags-count').textContent = '0 captured';
    $('flag-counter').textContent = '0 flags';
    return;
  }
  try {
    const res = await api(`/api/engagement/${engId}/flags`);
    const flags = res.flags || [];
    const n = res.count ?? flags.length;
    $('flags-count').textContent = `${n} captured`;
    $('flag-counter').textContent = `${n} flag${n === 1 ? '' : 's'}`;
    if (!flags.length) { grid.innerHTML = ''; empty.hidden = false; return; }
    empty.hidden = true;
    grid.innerHTML = flags.map((f) => `<div class="flag"><span class="val">${esc(f.value)}</span><span class="meta">${esc(f.host || 'unknown')}${f.auto ? ' · auto' : ''}</span><span class="spacer"></span><button class="btn small" data-flagdel="${escA(f.id)}">✕</button></div>`).join('');
  } catch (e) { log(`flags failed: ${e.message}`, 'error'); }
}

async function refreshWatch() {
  const list = $('watch-list');
  const empty = $('watch-empty');
  const status = $('watch-status');
  const badge = $('watch-new');
  const engId = await currentEngagementId();
  if (!engId) {
    list.innerHTML = ''; empty.hidden = false; status.textContent = 'needs scope';
    badge.hidden = true;
    return;
  }
  try {
    const [st, ch, cfg] = await Promise.all([
      api(`/api/engagement/${engId}/watch/status`),
      api(`/api/engagement/${engId}/watch/changes?limit=10`),
      api(`/api/engagement/${engId}/watch/config`).catch(() => ({ mode: 'notable' })),
    ]);
    const sel = $('watch-mode');
    if (sel && cfg.mode) sel.value = cfg.mode;
    const iv = $('watch-interval');
    if (iv && cfg.interval !== undefined) iv.value = String(cfg.interval);
    status.textContent = st.snapshots
      ? `${st.snapshots} snapshot(s)${st.last_change ? ` · last change: ${st.last_change.summary}` : ' · no changes yet'}`
      : 'no snapshots yet — auto-scan records them';
    const items = (ch.changes) || [];
    empty.hidden = items.length > 0;
    // digest: notable changes since this engagement was last viewed here
    const mode = (cfg.mode) || 'notable';
    let fresh = 0;
    if (mode !== 'off') {
      const seenKey = `h4k-watch-seen-${engId}`;
      const seenAt = localStorage.getItem(seenKey) || '';
      fresh = items.filter((c) => (c.created_at || '') > seenAt && (mode === 'all' || (c.diff && c.diff.notable))).length;
      localStorage.setItem(seenKey, new Date().toISOString());
    }
    if (fresh > 0) {
      badge.hidden = false;
      badge.textContent = `${fresh} new`;
      log(`watch: ${fresh} new notable change(s) since last visit`, 'warn');
    } else {
      badge.hidden = true;
    }
    list.innerHTML = items.map((c) => {
      const d = c.diff || {};
      const parts = [];
      for (const h of (d.appeared_hosts || [])) parts.push(`<div class="watch-line">+ host <b>${esc(h)}</b></div>`);
      for (const h of (d.vanished_hosts || [])) parts.push(`<div class="watch-line">− host <b>${esc(h)}</b></div>`);
      for (const s of (d.new_services || [])) parts.push(`<div class="watch-line">+ <b>${esc(s.host)}:${esc(String(s.port))}</b> ${esc(s.service || '')} ${esc(s.version || '')}</div>`);
      for (const s of (d.closed_services || [])) parts.push(`<div class="watch-line">− <b>${esc(s.host)}:${esc(String(s.port))}</b> ${esc(s.service || '')}</div>`);
      for (const v of (d.new_vulns || [])) parts.push(`<div class="watch-line">! <b>${esc(v.name)}</b> on ${esc(v.host)}${v.severity ? ` (${esc(v.severity)})` : ''}</div>`);
      for (const v of (d.cleared_vulns || [])) parts.push(`<div class="watch-line">✓ cleared <b>${esc(v.name)}</b> on ${esc(v.host)}</div>`);
      return `<div class="watch-item"><div class="watch-head"><span class="muted">${esc(c.created_at || '')} [${esc(c.source || '')}]</span><span>${esc(c.summary || '')}</span></div>${parts.join('')}</div>`;
    }).join('');
  } catch { status.textContent = 'unavailable'; }
}

async function runScheduledRescan() {
  const engId = await currentEngagementId();
  if (!engId) { log('set an active scope first', 'warn'); return; }
  log('scheduled rescan pass started (recon only)…', 'info');
  try {
    const res = await api(`/api/engagement/${engId}/rescan`, { method: 'POST' });
    log(`rescan done: ${res.hosts || 0} hosts, ${res.services || 0} services`, 'success');
    refreshWatch();
  } catch (e) { log(`rescan failed: ${e.message}`, 'error'); }
}

async function downloadWatchDigest() {
  const engId = await currentEngagementId();
  if (!engId) { log('set an active scope first', 'warn'); return; }
  try {
    const res = await api(`/api/engagement/${engId}/watch/digest?fmt=md`);
    downloadText('h4k-watch-digest.md', res.content || '', 'text/markdown');
    log('watch digest downloaded', 'success');
  } catch (e) { log(`digest failed: ${e.message}`, 'error'); }
}

async function refreshHandoff() {
  const list = $('handoff-list');
  const status = $('handoff-status');
  const engId = await currentEngagementId();
  if (!engId) { list.textContent = 'Navigator layer + Sigma skeletons + defender writeup for this engagement.'; status.textContent = 'no engagement'; return; }
  try {
    const layer = await api(`/api/engagement/${engId}/handoff/navigator`);
    const techs = layer.techniques || [];
    const rules = await api(`/api/engagement/${engId}/handoff/sigma`).catch(() => ({ count: 0 }));
    status.textContent = `${techs.length} technique(s) · ${rules.count || 0} rule(s) ready`;
    list.innerHTML = techs.length
      ? techs.map((t) => `<div class="watch-line"><b>${esc(t.techniqueID)}</b> ${esc(t.tactic || '')} <span class="muted">×${t.score}</span></div>`).join('')
      : '<span class="muted">No techniques observed yet — scan and ingest findings first.</span>';
  } catch { status.textContent = 'unavailable'; }
}

function downloadText(name, text, type) {
  const blob = new Blob([text], { type });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

async function addFlag() {
  const engId = await currentEngagementId();
  if (!engId) { log('set an active scope first', 'warn'); return; }
  const value = $('flag-value').value.trim();
  if (!value) { log('flag value required', 'error'); return; }
  try {
    await apiOrThrow(`/api/engagement/${engId}/flags`, { method: 'POST', body: { value, host: $('flag-host').value.trim() || null, note: $('flag-note').value.trim() } });
    log(`flag captured: ${value}`, 'success');
    toast(`FLAG: ${value}`);
    $('flag-value').value = ''; $('flag-host').value = ''; $('flag-note').value = '';
    refreshFlags(); refreshStatus();
  } catch (e) { log(`flag add failed: ${e.message}`, 'error'); }
}

async function detectFlags() {
  const engId = await currentEngagementId();
  if (!engId) { log('set an active scope first', 'warn'); return; }
  const text = $('ex-console-output') ? $('ex-console-output').textContent : '';
  try {
    const res = await api(`/api/engagement/${engId}/flags/detect`, { method: 'POST', body: { text } });
    const n = (res.detected || []).length;
    log(`auto-detect: ${n} new flag(s)`, n ? 'success' : 'info');
    if (n) { toast(`${n} flag(s) detected`); refreshFlags(); refreshStatus(); }
  } catch (e) { log(`detect failed: ${e.message}`, 'error'); }
}

async function scanFlagsFor(text) {
  const engId = await currentEngagementId();
  if (!engId) return;
  try {
    const res = await api(`/api/engagement/${engId}/flags/detect`, { method: 'POST', body: { text: String(text || '') } });
    if ((res.detected || []).length) { toast('flag detected in output'); refreshFlags(); refreshStatus(); }
  } catch { /* best-effort */ }
}

async function loadVault() {
  const engId = await currentEngagementId();
  if (!engId) { log('set an active scope first', 'warn'); return; }
  const reveal = $('vault-reveal').checked;
  try {
    const res = await api(`/api/engagement/${engId}/vault?reveal=${reveal}`);
    const items = res.items || [];
    $('vault-body').innerHTML = items.length
      ? `<div data-testid="vault-count">${res.count} item(s)${res.revealed ? ' · UNMASKED' : ' · masked'}</div>` + items.map((item) => {
        if (item.type === 'credential') return `<div data-testid="vault-item">cred <b>${esc(item.user)}</b> (${esc(item.service || 'any')}) on ${esc((item.hosts || []).join(', '))} — <span class="mono">${esc(item.password)}</span></div>`;
        if (item.type === 'flag') return `<div data-testid="vault-item">flag <span class="mono">${esc(item.value)}</span> on ${esc(item.host || '?')}</div>`;
        return `<div data-testid="vault-item">share \\\\${esc(item.host)}\\${esc(item.share)} (${esc(item.access || '?')})</div>`;
      }).join('')
      : 'vault empty — verify a cred, capture a flag, enumerate shares';
    log(`vault: ${res.count || 0} item(s)${reveal ? ' UNMASKED' : ''}`, reveal ? 'warn' : 'success');
  } catch (e) { $('vault-body').textContent = `vault failed: ${e.message}`; }
}

async function downloadVaultMd() {
  const engId = await currentEngagementId();
  if (!engId) { log('set an active scope first', 'warn'); return; }
  const reveal = $('vault-reveal').checked;
  try {
    const res = await api(`/api/engagement/${engId}/vault/export?fmt=md&reveal=${reveal}`);
    downloadText('h4k-vault.md', res.content || '', 'text/markdown');
    log('vault export downloaded', 'success');
  } catch (e) { log(`vault export failed: ${e.message}`, 'error'); }
}

async function loadCrowns() {
  const engId = await currentEngagementId();
  if (!engId) return [];
  try {
    const res = await api(`/api/engagement/${engId}/crown-jewels`);
    const crowns = res.crowns || res.crown_jewels || [];
    $('crown-list').innerHTML = crowns.length
      ? crowns.map((c) => `<div>${esc(c.label || c.host)} — ${esc(c.host)} <button class="btn small" data-crowndel="${escA(c.id)}" data-testid="del-crown">✕</button></div>`).join('')
      : 'No crown jewels declared yet';
    return crowns;
  } catch (e) { log(`crowns failed: ${e.message}`, 'error'); return []; }
}

async function addCrownJewel() {
  const engId = await currentEngagementId();
  if (!engId) { log('set an active scope first', 'warn'); return; }
  const host = $('cj-host').value.trim();
  if (!host) { log('crown jewel host required', 'error'); return; }
  try {
    await apiOrThrow(`/api/engagement/${engId}/crown-jewels`, {
      method: 'POST',
      body: { host, label: $('cj-label').value.trim() || host, value: parseInt($('cj-value').value, 10) || 50 },
    });
    log(`crown jewel declared: ${host}`, 'success');
    $('cj-host').value = ''; $('cj-label').value = '';
    await loadAttackPaths();
  } catch (e) { log(`Add crown jewel failed: ${e.message}`, 'error'); }
}

async function loadAttackPaths() {
  const engId = await currentEngagementId();
  if (!engId) return;
  await loadCrowns();
  try {
    const res = await api(`/api/engagement/${engId}/attack-paths`);
    renderPathList(res.paths || [], `${(res.paths || []).length} path(s)`);
  } catch (e) { log(`attack paths failed: ${e.message}`, 'error'); }
}

function renderPathList(paths, summary) {
  $('attack-paths-body').innerHTML = paths.length
    ? paths.map((p) => {
      const flags = (p.flags || []).map((f) => esc(f.value || '')).join(', ');
      return `<div class="move hot" data-testid="path-item"><span class="kind">score <span data-testid="path-score">${esc(String(p.score ?? ''))}</span></span><span><span class="title" data-testid="path-nodes">${esc((p.nodes || []).join(' → '))}</span><br /><span class="why">${esc((p.vulns || []).join(', '))}${flags ? `<br />🏁 ${flags}` : ''}</span></span></div>`;
    }).join('')
    : 'no paths yet';
  const sum = $('attack-paths-summary');
  sum.hidden = false;
  sum.textContent = summary;
}

async function loadFlagPaths() {
  const engId = await currentEngagementId();
  if (!engId) return;
  await loadCrowns();
  try {
    const res = await api(`/api/engagement/${engId}/flag-paths`);
    renderPathList(res.paths || [], `${(res.paths || []).length} flag path(s) · ${(res.summary || {}).flags || 0} flag(s)`);
  } catch (e) { log(`flag paths failed: ${e.message}`, 'error'); }
}

async function loadAttck() {
  const engId = await currentEngagementId();
  if (!engId) { $('attck-body').textContent = 'No active engagement scope — declare one in the status bar first.'; return; }
  try {
    const res = await api(`/api/engagement/${engId}/attck`);
    const techs = res.techniques || [];
    $('attck-body').innerHTML = techs.length
      ? techs.map((t) => `<div data-testid="attck-technique"><b data-testid="attck-tech-id">${esc(t.id)}</b> ${esc(t.name || '')}<br /><span data-testid="attck-detection">${esc(t.detection || '')} sources: ${esc((t.data_sources || []).join(', '))} events: ${esc((t.events || []).join(', '))}</span></div>`).join('')
      : 'no findings mapped';
  } catch (e) { log(`attck failed: ${e.message}`, 'error'); }
}

const canvasView = { x: 0, y: 0, w: 800, h: 600 };
let canvasData = null;

function canvasColor(type) {
  if (type === 'host') return '#4da3ff';
  if (type === 'service') return '#9fe870';
  if (type === 'pivot') return '#ef476f';
  return '#ffd166';
}

function applyCanvasView() {
  const svg = $('graph-canvas');
  if (svg) svg.setAttribute('viewBox', `${canvasView.x} ${canvasView.y} ${canvasView.w} ${canvasView.h}`);
}

function canvasZoom(factor) {
  const cx = canvasView.x + canvasView.w / 2;
  const cy = canvasView.y + canvasView.h / 2;
  canvasView.w = Math.min(2400, Math.max(200, canvasView.w * factor));
  canvasView.h = canvasView.w * 0.75;
  canvasView.x = cx - canvasView.w / 2;
  canvasView.y = cy - canvasView.h / 2;
  applyCanvasView();
}

function renderCanvasSvg(payload) {
  const svg = $('graph-canvas');
  if (!svg) return;
  canvasData = payload;
  const nodes = payload.nodes || [];
  const edges = payload.edges || [];
  const byId = {};
  nodes.forEach((n) => { byId[n.id] = n; });
  const edgeLines = edges.map((e) => {
    const a = byId[e.source];
    const b = byId[e.target];
    if (!a || !b) return '';
    const col = e.type === 'pivot' ? '#ef476f' : e.type === 'credential' ? '#ffd166' : '#3a4356';
    return `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${col}" stroke-width="${e.type === 'service' ? 1 : 2}" opacity="0.8" />`;
  }).join('');
  const nodeEls = nodes.map((n) => {
    const col = canvasColor(n.type);
    const r = n.type === 'host' ? 16 : 10;
    return `<g data-canvas-node="${escA(n.id)}" class="canvas-node"><circle cx="${n.x}" cy="${n.y}" r="${r}" fill="${col}" fill-opacity="0.25" stroke="${col}" stroke-width="2" /><text x="${n.x}" y="${n.y + r + 12}" text-anchor="middle" font-size="11" fill="#c9d4e3">${esc(n.label || n.id)}</text></g>`;
  }).join('');
  svg.innerHTML = `${edgeLines}${nodeEls}`;
  const legend = $('canvas-legend');
  if (legend) legend.textContent = `legend: ${(payload.legend || []).map((l) => l.label).join(' · ')} — ${nodes.length} nodes, ${edges.length} edges. Drag to pan, wheel to zoom.`;
}

async function loadGraphCanvas() {
  const engId = await currentEngagementId();
  if (!engId) { log('set an active scope first', 'warn'); return; }
  try {
    const res = await api(`/api/engagement/${engId}/graph/canvas`);
    renderCanvasSvg(res);
    log(`canvas: ${(res.nodes || []).length} nodes`, 'success');
  } catch (e) { log(`canvas failed: ${e.message}`, 'error'); }
}

function exportCanvasPng() {
  const svg = $('graph-canvas');
  if (!svg) return;
  try {
    const data = new XMLSerializer().serializeToString(svg);
    const blob = new Blob([data], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const img = new Image();
    img.onload = () => {
      const c = document.createElement('canvas');
      c.width = 800; c.height = 600;
      c.getContext('2d').drawImage(img, 0, 0, 800, 600);
      URL.revokeObjectURL(url);
      const a = document.createElement('a');
      a.download = 'h4k-graph.png';
      a.href = c.toDataURL('image/png');
      a.click();
      log('canvas PNG exported', 'success');
    };
    img.src = url;
  } catch (e) { log(`PNG export failed: ${e.message}`, 'error'); }
}

async function renderReportPreview() {
  try {
    const res = await api('/api/session/report?fmt=md');
    const body = (res.content || 'empty — run a scan first').slice(0, 6000);
    $('report-preview').textContent = `h4k session report\n\n${body}`;
  } catch (e) { $('report-preview').textContent = `preview failed: ${e.message}`; }
}

async function sarifImport() {
  const raw = $('sarif-paste').value.trim();
  if (!raw) { log('SARIF import needs pasted JSON', 'warn'); return; }
  let doc = null;
  try {
    doc = JSON.parse(raw);
  } catch {
    $('sarif-output').hidden = false;
    $('sarif-output').textContent = 'import needs valid JSON';
    return;
  }
  $('sarif-output').hidden = false;
  $('sarif-output').textContent = 'importing SARIF (offline)…';
  $('sarif-status').textContent = '';
  try {
    const res = await api('/api/source/sarif/import', { method: 'POST', body: { sarif: doc } });
    const names = (res.findings || []).slice(0, 8).map((f) => `${f.rule_id || 'finding'}: ${f.title || f.name || ''} (${f.severity || '?'})`).join(', ');
    $('sarif-output').textContent = `${res.finding_count || 0} finding(s) from ${esc(res.tool || 'SARIF')}${res.errors && res.errors.length ? ` · ${res.errors.length} note(s): ${res.errors.slice(0, 2).join('; ')}` : ''}${names ? `\n${names}` : ''}`;
    $('sarif-status').textContent = `${res.finding_count || 0} finding(s)`;
    log(`SARIF import done: ${res.finding_count || 0}`, 'success');
  } catch (e) {
    $('sarif-output').textContent = `SARIF import failed: ${e.message}`;
    log(`SARIF import failed: ${e.message}`, 'error');
  }
}

async function sarifExport() {
  const raw = $('sarif-paste').value.trim();
  if (!raw) { log('SARIF export needs pasted h4k findings JSON', 'warn'); return; }
  let findings = null;
  try {
    findings = JSON.parse(raw);
    if (!Array.isArray(findings)) throw new Error('not a list');
  } catch {
    $('sarif-output').hidden = false;
    $('sarif-output').textContent = 'export needs a JSON list of h4k findings';
    return;
  }
  $('sarif-output').hidden = false;
  $('sarif-output').textContent = 'converting to SARIF (offline)…';
  try {
    const res = await api('/api/source/sarif/export', { method: 'POST', body: { findings } });
    const count = (res.sarif && res.sarif.runs && res.sarif.runs[0] && res.sarif.runs[0].results || []).length;
    $('sarif-output').textContent = `${count} result(s) in SARIF 2.1.0`;
    $('sarif-status').textContent = `${count} result(s)`;
    const blob = new Blob([JSON.stringify(res.sarif, null, 1)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'h4k-findings.sarif';
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    log(`SARIF export done: ${count} result(s)`, 'success');
  } catch (e) {
    $('sarif-output').textContent = `SARIF export failed: ${e.message}`;
    log(`SARIF export failed: ${e.message}`, 'error');
  }
}

async function downloadSessionReport() {
  try {
    const res = await api('/api/session/report?fmt=md');
    const blob = new Blob([res.content || ''], { type: 'text/markdown' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'h4k-session.md';
    a.click();
    URL.revokeObjectURL(a.href);
    log('session report downloaded', 'success');
  } catch (e) { log(`report failed: ${e.message}`, 'error'); }
}

async function downloadSessionPdf() {
  try {
    const r = await fetch('/api/session/report?fmt=pdf');
    if (!r.ok) throw new Error(`${r.status} ${r.statusText}`);
    const blob = await r.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'h4k-session.pdf';
    a.click();
    URL.revokeObjectURL(a.href);
    log('session PDF downloaded', 'success');
  } catch (e) { log(`PDF failed: ${e.message}`, 'error'); }
}

/* ---------- palette + keyboard ---------- */

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function focusableIn(container) {
  return Array.from(container.querySelectorAll(FOCUSABLE))
    .filter((n) => !n.hidden && n.getClientRects().length > 0);
}

// Keep Tab / Shift+Tab cycling inside an open overlay (dialog focus trap).
function trapFocus(container, event) {
  if (event.key !== 'Tab') return false;
  const items = focusableIn(container);
  if (!items.length) { event.preventDefault(); container.focus(); return true; }
  const first = items[0];
  const last = items[items.length - 1];
  const active = document.activeElement;
  if (event.shiftKey && (active === first || !container.contains(active))) {
    event.preventDefault(); last.focus(); return true;
  }
  if (!event.shiftKey && (active === last || !container.contains(active))) {
    event.preventDefault(); first.focus(); return true;
  }
  return false;
}

function restoreFocus(el) {
  if (el && typeof el.focus === 'function' && document.contains(el)) el.focus();
}

function filterCommands(query = '') {
  const needle = String(query).toLowerCase();
  document.querySelectorAll('.cmd-item').forEach((item) => {
    const hay = `${item.textContent} ${item.dataset.cmd || ''}`.toLowerCase();
    item.style.display = hay.includes(needle) ? '' : 'none';
  });
}

let paletteReturnFocus = null;

function togglePalette(show) {
  const el = $('cmd-palette');
  if (show === undefined) show = el.hidden;
  const wasOpen = !el.hidden;
  el.hidden = !show;
  const btn = $('cmd-palette-btn');
  if (btn) btn.setAttribute('aria-expanded', String(show));
  if (show) {
    paletteReturnFocus = document.activeElement;
    setTimeout(() => $('cmd-input').focus(), 50);
  } else {
    $('cmd-input').value = '';
    filterCommands('');
    if (wasOpen) restoreFocus(paletteReturnFocus);
    paletteReturnFocus = null;
  }
}

let drawerReturnFocus = null;

function toggleDrawer(show) {
  const el = $('activity-drawer');
  if (show === undefined) show = el.hidden;
  const wasOpen = !el.hidden;
  el.hidden = !show;
  const btn = $('activity-toggle');
  if (btn) btn.setAttribute('aria-expanded', String(show));
  if (show) {
    drawerReturnFocus = document.activeElement;
    setTimeout(() => $('activity-close').focus(), 30);
  } else {
    if (wasOpen) restoreFocus(drawerReturnFocus);
    drawerReturnFocus = null;
  }
}

function showShortcuts() {
  log('Shortcuts: Ctrl+K palette · ? help · 1-7 workspaces · j/k next/prev · h/l left/right · t theme · Ctrl+Enter scan · Esc close', 'info');
}

function runCmd(cmd) {
  togglePalette(false);
  // Every card action is one palette entry: the item names its tab and its
  // button, so the palette literally clicks the same handler as the button
  // (same guards, same validation — a launcher, not a parallel code path).
  const item = document.querySelector(`.cmd-item[data-cmd="${cmd}"]`);
  if (item && item.dataset.btn) {
    if (item.dataset.tab) setTab(item.dataset.tab);
    const btn = document.getElementById(item.dataset.btn);
    if (btn) { btn.click(); return; }
  }
  if (cmd === 'theme') toggleTheme();
  else if (cmd === 'clear') { $('activity-log').innerHTML = ''; }
  else if (cmd === 'help') showShortcuts();
  else if (cmd === 'persist') setTab('persist');
  else if (cmd === 'sarifx') setTab('score');
  else if (cmd === 'score') setTab('score');
}

function toggleTheme() {
  const root = document.documentElement;
  root.dataset.theme = root.dataset.theme === 'light' ? 'dark' : 'light';
  try { localStorage.setItem('h4k-theme', root.dataset.theme); } catch { /* ignore */ }
}


/* ---------- operations workspace (native) ---------- */

function opsEsc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function opsPretty(value) {
  try { return typeof value === 'string' ? value : JSON.stringify(value, null, 2); }
  catch { return String(value); }
}

function opsText(id, text) {
  const el = $(id);
  if (el) el.textContent = text;
}

function opsRender(id, value, label) {
  opsText(id, (label ? label + '\n' : '') + opsPretty(value));
}

function opsRows(id, rows, cells) {
  const body = $(id);
  if (!body) return;
  body.innerHTML = '';
  if (!rows || !rows.length) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = cells.length;
    td.className = 'muted';
    td.textContent = 'none';
    tr.appendChild(td);
    body.appendChild(tr);
    return;
  }
  rows.forEach((row) => {
    const tr = document.createElement('tr');
    cells.forEach((cell) => {
      const td = document.createElement('td');
      if (cell.html) td.innerHTML = cell.html(row);
      else td.textContent = cell.text(row);
      tr.appendChild(td);
    });
    body.appendChild(tr);
  });
}

/* -- labs -- */
async function opsLoadLabs() {
  try {
    const data = await api('/api/lab/traffic/profiles');
    const profiles = data.profiles || data;
    const sel = $('lt-profile');
    if (sel) {
      const names = Array.isArray(profiles) ? profiles : Object.keys(profiles);
      sel.innerHTML = '';
      names.forEach((name) => {
        const opt = document.createElement('option');
        opt.value = typeof name === 'string' ? name : name.name;
        opt.textContent = opt.value;
        sel.appendChild(opt);
      });
    }
  } catch (e) { opsText('lt-status', e.message); }
  try {
    const data = await api('/api/lab/iot/protocols');
    const protocols = data.protocols || data;
    const sel = $('iot-protocol');
    if (sel) {
      const names = Array.isArray(protocols) ? protocols : Object.keys(protocols);
      sel.innerHTML = '';
      const auto = document.createElement('option');
      auto.value = 'auto';
      auto.textContent = 'auto';
      sel.appendChild(auto);
      names.forEach((name) => {
        const opt = document.createElement('option');
        opt.value = typeof name === 'string' ? name : name.name;
        opt.textContent = opt.value;
        sel.appendChild(opt);
      });
    }
  } catch (e) { opsText('iot-status', e.message); }
}

let opsTrafficTimer = null;
async function opsTrafficStart() {
  const target = ($('lt-target').value || '').trim();
  if (!target) { opsText('lt-status', 'target required'); return; }
  opsText('lt-status', 'starting…');
  try {
    const res = await api('/api/lab/traffic/run', {
      method: 'POST',
      body: {
        profile: $('lt-profile').value || 'mixed',
        target,
        count: parseInt($('lt-count').value, 10) || 20,
        rate_per_s: parseFloat($('lt-rate').value) || 2,
        allow_public: !!$('lt-public').checked,
      },
    });
    if (!res.job_id) { opsRender('lt-output', res, 'traffic error'); opsText('lt-status', 'failed'); return; }
    $('btn-lt-stop').hidden = false;
    if (opsTrafficTimer) clearInterval(opsTrafficTimer);
    opsTrafficTimer = setInterval(async () => {
      const job = await api(`/api/lab/traffic/${res.job_id}`).catch(() => null);
      if (!job) return;
      opsText('lt-status', job.status || 'running');
      opsRender('lt-output', job, '');
      if (['done', 'error', 'stopped'].includes(job.status)) {
        clearInterval(opsTrafficTimer); opsTrafficTimer = null;
        $('btn-lt-stop').hidden = true;
      }
    }, 2000);
  } catch (e) { opsText('lt-status', e.message); }
}

async function opsTrafficStop() {
  const job = (await api('/api/lab/traffic/jobs').catch(() => null));
  const active = (job && job.jobs || []).find((j) => ['running', 'queued'].includes(j.status));
  if (active) await api(`/api/lab/traffic/${active.id}/stop`, { method: 'POST' }).catch(() => {});
  opsText('lt-status', 'stop requested');
}

async function opsIot(discover) {
  const host = ($('iot-host').value || '').trim();
  if (!host) { opsText('iot-status', 'host required'); return; }
  const body = { host, timeout: 2 };
  if (!discover) body.protocol = $('iot-protocol').value || 'auto';
  const port = ($('iot-port').value || '').trim();
  if (port) body.port = parseInt(port, 10);
  opsText('iot-status', 'probing…');
  try {
    const res = await api(discover ? '/api/lab/iot/discover' : '/api/lab/iot/probe', { method: 'POST', body });
    opsRender('iot-output', res, discover ? 'discover' : 'probe');
    opsText('iot-status', res.detail ? 'error' : 'done');
  } catch (e) { opsText('iot-status', e.message); }
}

/* -- AD -- */
async function opsAd(kind) {
  const body = {
    dc_ip: ($('ad-dc').value || '').trim(),
    domain: ($('ad-domain').value || '').trim(),
    username: ($('ad-user').value || '').trim(),
    password: $('ad-pass').value || '',
  };
  if (kind === 'users') body.limit = 50;
  if (kind === 'audit') body.include_smb = false;
  opsText('ad-status', kind + '…');
  try {
    const res = await api(`/api/ad/${kind}`, { method: 'POST', body });
    opsRender('ad-output', res, kind);
    opsText('ad-status', res.ok === false ? 'error' : 'done');
  } catch (e) { opsText('ad-status', e.message); }
}

/* -- telemetry -- */
async function opsLoadTelemetry() {
  try {
    const summary = await api('/api/telemetry/summary');
    opsRender('tel-summary', summary, 'summary');
    opsText('tel-status', `${summary.events || 0} events · ${summary.detections || 0} detections`);
  } catch (e) { opsText('tel-status', e.message); }
}

async function opsTelemetry(action) {
  try {
    if (action === 'simulate') {
      const res = await api('/api/telemetry/simulate', { method: 'POST' });
      opsRender('tel-output', res, 'simulated');
    } else if (action === 'reset') {
      const res = await api('/api/telemetry/reset', { method: 'POST' });
      opsRender('tel-output', res, 'reset');
    }
    await opsLoadTelemetry();
  } catch (e) { opsText('tel-status', e.message); }
}

/* -- nightly -- */
async function opsLoadNightly() {
  try {
    const res = await api('/api/automation/schedules');
    const schedules = res.schedules || [];
    opsRows('nt-tbody', schedules, [
      { text: (r) => r.name || r.id },
      { text: (r) => r.cron || '' },
      { text: (r) => (r.enabled ? 'yes' : 'no') },
      {
        html: (r) =>
          `<button class="btn small" data-nt-run="${opsEsc(r.id)}">Run now</button>`,
      },
    ]);
    opsText('nt-status', `${schedules.length} schedule(s)`);
  } catch (e) { opsText('nt-status', e.message); }
}

async function opsNightlyRun(id) {
  try {
    const res = await api(`/api/automation/schedules/${id}/run`, { method: 'POST' });
    opsRender('nt-output', res, 'run started');
    setTimeout(opsLoadNightly, 1500);
  } catch (e) { opsText('nt-status', e.message); }
}

async function opsNightlyCreate() {
  const engagement_id = await currentEngagementId();
  if (!engagement_id) { opsText('nt-status', 'active scope required'); return; }
  try {
    const res = await api('/api/automation/schedules', {
      method: 'POST',
      body: {
        name: $('nt-name').value || 'nightly sweep',
        cron: $('nt-cron').value || '0 3 * * *',
        timezone: $('nt-tz').value || 'UTC',
        engagement_id,
        enabled: true,
      },
    });
    opsRender('nt-output', res, 'created');
    await opsLoadNightly();
  } catch (e) { opsText('nt-status', e.message); }
}

async function opsDemoSeed() {
  try {
    const res = await api('/api/automation/demo-seed', { method: 'POST', body: {} });
    const eng = res.engagement || {};
    if (eng.id) {
      await api('/api/session/scope', { method: 'POST', body: { engagement_id: eng.id } });
      state.engagementId = eng.id;
      await loadScopeSelect();
    }
    const plan = res.plan || {};
    const summary = res.summary || {};
    const lines = [
      `scoped: ${eng.name || 'talk demo'}${eng.id ? ` (${eng.id})` : ''}`,
      `${summary.assets || 0} hosts · ${summary.verified_credentials || 0} verified creds · ${summary.objectives || 0} objective(s)`,
      '',
      ...(plan.steps || []).map((s) => `${s.clock}  ${s.title} — ${s.action}`),
    ];
    opsText('nt-output', lines.join('\n'));
    opsText('nt-status', `${plan.step_count || 0} steps · ${plan.duration_clock || '5:00'}`);
    log('talk demo seeded', 'success');
  } catch (e) { opsText('nt-status', e.message); }
}

/* -- report -- */
async function opsLoadReport() {
  const eid = await currentEngagementId();
  try {
    const res = await api(`/api/findings?limit=25${eid ? `&engagement_id=${eid}` : ''}`);
    const findings = res.findings || [];
    opsText('fl-summary', `${findings.length} finding(s)`);
    opsRows('fl-tbody', findings, [
      { text: (r) => r.title || '' },
      { text: (r) => r.host || '' },
      { text: (r) => r.severity || '' },
      { text: (r) => r.status || '' },
    ]);
  } catch (e) { opsText('fl-summary', e.message); }
  try {
    const res = await api('/api/approvals/requests?status=pending');
    const requests = res.requests || [];
    opsText('appr-status', `${requests.length} pending`);
    opsRows('appr-tbody', requests, [
      { text: (r) => r.tool || '' },
      { text: (r) => (r.argv || []).join(' ') },
      {
        html: (r) =>
          `<button class="btn small" data-appr-ok="${opsEsc(r.id)}">Approve</button> ` +
          `<button class="btn small" data-appr-no="${opsEsc(r.id)}">Deny</button>`,
      },
    ]);
  } catch (e) { opsText('appr-status', e.message); }
  opsPaths();
}

async function opsFindingCreate() {
  const eid = await currentEngagementId();
  if (!eid) { opsText('fl-summary', 'active scope required'); return; }
  try {
    await api('/api/findings', {
      method: 'POST',
      body: {
        title: $('fl-title').value || 'Untitled finding',
        severity: $('fl-severity').value || 'info',
        host: $('fl-host').value || '',
        engagement_id: eid,
        source: 'manual',
      },
    });
    $('fl-title').value = '';
    await opsLoadReport();
  } catch (e) { opsText('fl-summary', e.message); }
}

async function opsApprove(id, approve) {
  try {
    await api(`/api/approvals/requests/${id}/${approve ? 'approve' : 'deny'}`, {
      method: 'POST',
      body: { decided_by: 'ui' },
    });
    await opsLoadReport();
  } catch (e) { opsText('appr-status', e.message); }
}

async function opsPaths() {
  const eid = await currentEngagementId();
  if (!eid) { opsText('paths-summary', 'no engagement'); return; }
  try {
    const res = await api(`/api/engagement/${eid}/paths`);
    opsText(
      'paths-summary',
      `${(res.objectives || []).length} objective(s) · ${(res.paths || []).length} path(s) · ` +
      `${(res.coverage || []).length} coverage entr(ies)`
    );
    const body = $('paths-body');
    if (body) {
      const paths = (res.paths || []).slice(0, 5).map((p) =>
        `<div class="move">${opsEsc(p.hops || 0)} hop(s) → ${opsEsc(p.target || p.objective || '?')} ` +
        `<span class="muted">${opsEsc((p.nodes || []).join(' → '))}</span></div>`
      ).join('');
      body.innerHTML = paths || '<span class="muted">no path to an objective yet</span>';
    }
  } catch (e) { opsText('paths-summary', e.message); }
}

/* -- settings -- */
async function opsLoadSettings() {
  try {
    const res = await api('/api/auth/keys');
    const keys = res.keys || [];
    opsText('keys-status', `${keys.length} key(s)`);
    opsRows('keys-tbody', keys, [
      { text: (r) => r.name || '' },
      { text: (r) => r.role || '' },
      {
        html: (r) => `<button class="btn small" data-key-del="${opsEsc(r.name)}">Revoke</button>`,
      },
    ]);
  } catch (e) { opsText('keys-status', e.message); }
  try {
    const noise = await api('/api/noise/status');
    $('noise-profile').value = noise.profile || 'off';
    opsText('noise-status', noise.profile || 'off');
    opsRender('limits-output', noise, 'noise');
  } catch (e) { opsText('noise-status', e.message); }
}

async function opsKeyCreate() {
  try {
    const res = await api('/api/auth/keys', {
      method: 'POST',
      body: { name: $('key-name').value || 'ui-key', role: $('key-role').value || 'viewer' },
    });
    opsRender('limits-output', res, 'key created (copy it now)');
    await opsLoadSettings();
  } catch (e) { opsText('keys-status', e.message); }
}

async function opsSetNoise() {
  try {
    const res = await api('/api/noise/profile', {
      method: 'POST',
      body: { profile: $('noise-profile').value },
    });
    opsText('noise-status', res.profile || $('noise-profile').value);
    opsRender('limits-output', res, 'noise');
  } catch (e) { opsText('noise-status', e.message); }
}

async function opsBudgetReset() {
  try {
    const res = await api('/api/source/ai/budget/reset', { method: 'POST', body: {} });
    opsRender('limits-output', res, 'ai budget reset');
  } catch (e) { opsText('noise-status', e.message); }
}

/* ---------- boot ---------- */

document.addEventListener('DOMContentLoaded', () => {
  try {
    const saved = localStorage.getItem('h4k-theme');
    if (saved) document.documentElement.dataset.theme = saved;
  } catch { /* ignore */ }

  document.querySelectorAll('.ws-btn').forEach((b) => b.addEventListener('click', () => setTab(b.dataset.tab)));
  const bootParams = new URLSearchParams(location.search);
  if (bootParams.get('phase')) state.opsPhase = bootParams.get('phase');
  const bootTab = bootParams.get('tab');
  setTab(bootTab && TABS.includes(bootTab) ? bootTab : 'discover');

  $('scope-select').addEventListener('change', async (e) => {
    const engId = e.target.value || null;
    try {
      const res = await api('/api/session/scope', { method: 'POST', body: { engagement_id: engId } });
      state.engagementId = engId;
      log(res.status === 'scoped' ? `scope engaged: ${res.name}` : 'scope cleared', 'warn');
      loadScopeSelect();
      refreshStatus(); refreshNextMove();
    } catch (err) { log(`scope change failed: ${err.message}`, 'error'); }
  });

  // scope creator (Discover): validate CIDRs, create engagement, engage it
  $('btn-scope-create').addEventListener('click', async () => {
    const status = $('scope-create-status');
    const name = ($('scope-name').value || '').trim() || 'lab';
    const text = ($('scope-cidrs').value || '').trim();
    if (!text) { status.textContent = 'enter authorized CIDRs first'; $('scope-cidrs').focus(); return; }
    status.textContent = 'checking…';
    try {
      const parsed = await api('/api/engagement/parse-scope', { method: 'POST', body: { text } });
      if (!parsed.scope || !parsed.scope.length) { status.textContent = 'no valid IPs/CIDRs in that text'; return; }
      const wanted = parsed.scope.slice().sort().join(',');
      const existing = (await api('/api/engagement')).engagements || [];
      const match = existing.find(
        (e) => e.name === name && (e.scope || []).slice().sort().join(',') === wanted
      );
      const eng = match || await api('/api/engagement', {
        method: 'POST', body: { name, scope: parsed.scope },
      });
      if (!eng.id) { status.textContent = `refused: ${eng.detail || 'error'}`; return; }
      await api('/api/session/scope', { method: 'POST', body: { engagement_id: eng.id } });
      state.engagementId = eng.id;
      status.textContent = '';
      log(`${match ? 'scope reused' : 'scope engaged'}: ${eng.name} (${parsed.scope.join(', ')})`, 'info');
      loadScopeSelect();
      refreshStatus(); refreshNextMove();
    } catch (e) { status.textContent = `failed: ${e.message}`; }
  });
  // blue-team handoff: defender exports for the active engagement
  $('btn-handoff-layer').addEventListener('click', async () => {
    const engId = await currentEngagementId();
    if (!engId) { log('engage a scope first', 'error'); return; }
    try {
      const layer = await api(`/api/engagement/${engId}/handoff/navigator`);
      downloadText('handoff-layer.json', JSON.stringify(layer, null, 2), 'application/json');
      log(`navigator layer: ${(layer.techniques || []).length} technique(s)`, 'success');
    } catch (e) { log(`layer failed: ${e.message}`, 'error'); }
  });
  $('btn-handoff-sigma').addEventListener('click', async () => {
    const engId = await currentEngagementId();
    if (!engId) { log('engage a scope first', 'error'); return; }
    try {
      const bundle = await api(`/api/engagement/${engId}/handoff/sigma`);
      downloadText('handoff-sigma.yml', bundle.yaml || '', 'text/yaml');
      log(`sigma bundle: ${bundle.count || 0} experimental rule(s) — tune before use`, 'success');
    } catch (e) { log(`sigma failed: ${e.message}`, 'error'); }
  });
  $('btn-handoff-summary').addEventListener('click', async () => {
    const engId = await currentEngagementId();
    if (!engId) { log('engage a scope first', 'error'); return; }
    try {
      const res = await api(`/api/engagement/${engId}/handoff/summary`);
      downloadText('handoff-writeup.md', res.markdown || '', 'text/markdown');
      log('defender writeup downloaded', 'success');
    } catch (e) { log(`writeup failed: ${e.message}`, 'error'); }
  });
  // lab watch: estate change history for the active engagement
  $('btn-watch-refresh').addEventListener('click', refreshWatch);
  $('btn-watch-rescan').addEventListener('click', runScheduledRescan);
  $('btn-watch-digest').addEventListener('click', downloadWatchDigest);
  $('watch-interval').addEventListener('change', async (e) => {
    const engId = await currentEngagementId();
    if (!engId) { log('engage a scope first', 'error'); return; }
    try {
      await apiOrThrow(`/api/engagement/${engId}/watch/config`, { method: 'POST', body: { interval: parseInt(e.target.value, 10) || 0 } });
      log(`rescan cadence saved: ${e.target.value}s`, 'success');
    } catch (err) { log(`cadence save failed: ${err.message}`, 'error'); }
  });
  $('btn-watch-verify').addEventListener('click', async () => {
    const engId = await currentEngagementId();
    if (!engId) { log('engage a scope first', 'error'); return; }
    try {
      const res = await api(`/api/engagement/${engId}/watch/verify`, { method: 'POST', body: {} });
      log(`watch verify: ${res.summary || res.snapshot_id}`, res.notable ? 'warn' : 'info');
      refreshWatch();
    } catch (e) { log(`verify failed: ${e.message}`, 'error'); }
  });
  $('btn-watch-trends').addEventListener('click', async () => {
    const engId = await currentEngagementId();
    if (!engId) { log('engage a scope first', 'error'); return; }
    const box = $('watch-trends');
    if (!box.hidden) { box.hidden = true; box.innerHTML = ''; return; }
    try {
      const t = await api(`/api/engagement/${engId}/watch/trends?limit=100`);
      const hosts = t.hosts || {};
      const rows = Object.keys(hosts).sort().map((addr) => {
        const h = hosts[addr];
        const svcs = Object.keys(h.services || {}).sort().map((k) => {
          const s = h.services[k];
          return `<div class="watch-line">· ${esc(k)} ${esc(s.service || '')} <span class="muted">${esc(s.first_seen || '')} → ${esc(s.last_seen || '')}</span></div>`;
        }).join('');
        return `<div class="watch-item"><div class="watch-head"><b>${esc(addr)}</b>${h.present ? '' : ' <span class="muted">(gone)</span>'}<span class="muted">${esc(h.first_seen || '')} → ${esc(h.last_seen || '')}</span></div>${svcs}</div>`;
      }).join('');
      box.innerHTML = rows || '<div class="muted">no snapshots yet</div>';
      box.hidden = false;
    } catch (e) { log(`trends failed: ${e.message}`, 'error'); }
  });
  $('watch-mode').addEventListener('change', async (e) => {
    const engId = await currentEngagementId();
    if (!engId) return;
    try {
      await api(`/api/engagement/${engId}/watch/config`, { method: 'POST', body: { mode: e.target.value } });
      refreshWatch();
    } catch (err) { log(`watch mode failed: ${err.message}`, 'error'); }
  });
  $('btn-watch-baseline').addEventListener('click', async () => {
    const engId = await currentEngagementId();
    if (!engId) { log('engage a scope first', 'error'); return; }
    try {
      const jobs = await api('/api/jobs?active=false');
      const scan = ((jobs.jobs) || []).find((j) => (j.status === 'done' || j.status === 'completed'));
      if (!scan) { log('run a scan first — nothing to snapshot yet', 'error'); return; }
      const res = await api(`/api/engagement/${engId}/watch/baseline`, { method: 'POST', body: { job_id: scan.id } });
      log(`watch snapshot: ${res.summary || res.snapshot_id}`, 'info');
      refreshWatch();
    } catch (e) { log(`baseline failed: ${e.message}`, 'error'); }
  });
  // discover stepper
  $('step-scope').addEventListener('click', () => { const s = $('scope-select'); if (s) s.focus(); });
  $('step-scan').addEventListener('click', () => { const t = $('target'); if (t) t.focus(); });
  $('step-fingerprint').addEventListener('click', () => setTab('recon'));
  $('step-win').addEventListener('click', () => setTab('exploit'));
  // next strip: run the top recommendation
  $('btn-next-go').addEventListener('click', () => {
    const top = state.moves && state.moves[0];
    if (!top) { log('queue clear — nothing to run', 'info'); return; }
    fireMove(top);
  });
  // discover
  $('btn-scan').addEventListener('click', launchScan);
  $('target').addEventListener('keydown', (e) => { if (e.key === 'Enter') launchScan(); });
  $('btn-neighbors').addEventListener('click', launchNeighbors);
  $('btn-neighbors6').addEventListener('click', launchNeighbors6);
  $('btn-live-map-toggle').addEventListener('click', async () => {
    try {
      const cur = await api('/api/map/status');
      const running = cur.status && cur.status.running;
      await api(running ? '/api/map/stop' : '/api/map/start', { method: 'POST' });
      refreshStatus();
    } catch (e) { log(`auto-scan toggle failed: ${e.message}`, 'error'); }
  });

  // recon
  $('btn-fingerprint').addEventListener('click', startFingerprint);
  $('btn-empty-fp').addEventListener('click', startFingerprint);
  $('btn-empty-fpv').addEventListener('click', startFingerprint);
  $('btn-empty-scope').addEventListener('click', () => setTab('discover'));
  $('btn-empty-exploit').addEventListener('click', () => setTab('exploit'));
  $('btn-full-scan').addEventListener('click', () => startFingerprint(true));
  document.querySelectorAll('#ops-phase-nav [data-ops-phase]').forEach((b) => {
    b.addEventListener('click', () => setOpsPhase(b.dataset.opsPhase));
  });
  $('btn-lt-start')?.addEventListener('click', opsTrafficStart);
  $('btn-lt-stop')?.addEventListener('click', opsTrafficStop);
  $('btn-iot-probe')?.addEventListener('click', () => opsIot(false));
  $('btn-iot-discover')?.addEventListener('click', () => opsIot(true));
  $('btn-ad-policy')?.addEventListener('click', () => opsAd('policy'));
  $('btn-ad-users')?.addEventListener('click', () => opsAd('users'));
  $('btn-ad-audit')?.addEventListener('click', () => opsAd('audit'));
  $('btn-tel-refresh')?.addEventListener('click', opsLoadTelemetry);
  $('btn-tel-simulate')?.addEventListener('click', () => opsTelemetry('simulate'));
  $('btn-tel-reset')?.addEventListener('click', () => opsTelemetry('reset'));
  $('btn-nt-create')?.addEventListener('click', opsNightlyCreate);
  $('btn-nt-demo')?.addEventListener('click', opsDemoSeed);
  $('btn-nt-refresh')?.addEventListener('click', opsLoadNightly);
  document.addEventListener('click', (e) => {
    const run = e.target.closest && e.target.closest('[data-nt-run]');
    if (run) opsNightlyRun(run.dataset.ntRun);
    const ok = e.target.closest && e.target.closest('[data-appr-ok]');
    if (ok) opsApprove(ok.dataset.apprOk, true);
    const no = e.target.closest && e.target.closest('[data-appr-no]');
    if (no) opsApprove(no.dataset.apprNo, false);
    const del = e.target.closest && e.target.closest('[data-key-del]');
    if (del) {
      api(`/api/auth/keys/${encodeURIComponent(del.dataset.keyDel)}`, { method: 'DELETE' })
        .then(opsLoadSettings).catch(() => {});
    }
  });
  $('btn-fl-create')?.addEventListener('click', opsFindingCreate);
  $('btn-fl-refresh')?.addEventListener('click', opsLoadReport);
  $('btn-appr-refresh')?.addEventListener('click', opsLoadReport);
  $('btn-paths-run')?.addEventListener('click', opsPaths);
  $('btn-paths-md')?.addEventListener('click', async () => {
    const eid = await currentEngagementId();
    if (!eid) return;
    try {
      const res = await api(`/api/engagement/${eid}/paths/report?fmt=md`);
      downloadText('h4k-paths.md', res.content || '', 'text/markdown');
    } catch (e) { opsText('paths-summary', e.message); }
  });
  $('btn-ops-session-report')?.addEventListener('click', downloadSessionReport);
  $('btn-key-create')?.addEventListener('click', opsKeyCreate);
  $('btn-keys-refresh')?.addEventListener('click', opsLoadSettings);
  $('btn-noise-set')?.addEventListener('click', opsSetNoise);
  $('btn-ai-budget-reset')?.addEventListener('click', opsBudgetReset);
  $('btn-nikto').addEventListener('click', runNikto);
  $('btn-suppress').addEventListener('click', runSuppress);
  $('btn-sup-list').addEventListener('click', listSuppressions);
  $('btn-vulns-csv').addEventListener('click', downloadFindingsCsv);
  $('btn-vulns-json').addEventListener('click', downloadFindingsJson);
  $('btn-vulns-delta').addEventListener('click', diffFindingsCsv);
  $('btn-vulns-delta-digest').addEventListener('click', diffFindingsCsvDigest);
  $('btn-finding-workflow').addEventListener('click', runFindingWorkflow);
  $('btn-finding-workflow-digest').addEventListener('click', downloadFindingWorkflowDigest);
  $('btn-evidence-locker').addEventListener('click', runEvidenceLocker);
  $('btn-ntlm-relay-plan').addEventListener('click', runNtlmRelayPlan);
  $('btn-cache-host-audit').addEventListener('click', runCacheHostAudit);
  $('btn-snapshot-diff').addEventListener('click', diffEngagementSnapshots);
  $('btn-snapshot-diff-digest').addEventListener('click', downloadSnapshotDiffDigest);
  $('btn-nmap-import').addEventListener('click', importNmapXml);
  $('btn-vulns-json-delta').addEventListener('click', diffFindingsJson);
  $('btn-vulns-json-delta-digest').addEventListener('click', diffFindingsJsonDigest);
  $('btn-assets-csv').addEventListener('click', downloadAssetInventoryCsv);
  $('btn-assets-delta').addEventListener('click', diffAssetInventoryCsv);
  $('btn-assets-delta-digest').addEventListener('click', diffAssetInventoryCsvDigest);
  $('btn-kev').addEventListener('click', runKevCheck);
  $('btn-kev-refresh').addEventListener('click', runKevRefresh);
  $('btn-intel-import').addEventListener('click', runIntelImport);
  $('btn-endpoint-telemetry').addEventListener('click', runEndpointTelemetry);
  $('btn-endpoint-telemetry-digest').addEventListener('click', downloadEndpointTelemetryDigest);
  $('btn-ad-domain-audit').addEventListener('click', runAdDomainAudit);
  $('btn-ad-domain-audit-digest').addEventListener('click', downloadAdDomainAuditDigest);
  $('btn-tls-run').addEventListener('click', runTlsFingerprint);
  $('btn-tls-inv').addEventListener('click', runTlsInventory);
  $('btn-tls-inv-digest').addEventListener('click', downloadTlsInventoryDigest);
  $('btn-krb-asrep').addEventListener('click', () => krbRoast('asrep'));
  $('btn-krb-roast').addEventListener('click', () => krbRoast('kerberoast'));
  $('btn-nse-suggest').addEventListener('click', runNseSuggest);
  $('btn-nse-run').addEventListener('click', runNse);
  $('btn-cpe').addEventListener('click', runCpeCorrelate);
  $('btn-smb-enum').addEventListener('click', runSmbEnum);
  $('btn-shares-digest').addEventListener('click', downloadSharesDigest);
  $('btn-smb-delta').addEventListener('click', diffSmbShares);
  $('btn-smb-delta-digest').addEventListener('click', diffSmbSharesDigest);
  $('btn-session-recon').addEventListener('click', runSessionRecon);
  $('btn-session-recon-digest').addEventListener('click', downloadSessionReconDigest);
  $('btn-snmp-audit').addEventListener('click', auditSnmp);
  $('btn-gobuster').addEventListener('click', runGobuster);
  $('btn-ffuf').addEventListener('click', runFfuf);
  $('btn-wpscan').addEventListener('click', runWpscan);
  $('btn-nuclei').addEventListener('click', runNuclei);
  $('btn-ssrf-probe').addEventListener('click', runSsrfProbe);
  $('btn-jwt-test').addEventListener('click', runJwtTest);
  $('btn-spider').addEventListener('click', runSpider);
  $('btn-cf-detect').addEventListener('click', detectContainerSurfaces);
  $('btn-cf-start').addEventListener('click', startContainerFuzz);
  $('btn-kube-audit').addEventListener('click', auditKubelet);
  $('btn-taint-scan').addEventListener('click', scanTaint);
  $('btn-ml-scan').addEventListener('click', scanMultilang);
  $('btn-sec-scan').addEventListener('click', scanSecrets);
  $('btn-reach').addEventListener('click', reachability);
  $('btn-ci-gate').addEventListener('click', ciGate);
  $('btn-sast-delta').addEventListener('click', sastDelta);
  $('btn-nosast').addEventListener('click', suppressMatch);
  $('btn-verify').addEventListener('click', verifyFix);
  $('btn-rbac-audit').addEventListener('click', auditRbac);
  $('btn-docker-guard').addEventListener('click', auditDockerGuard);
  $('btn-cve-refresh').addEventListener('click', async () => {
    try { await api('/api/cves/refresh', { method: 'POST' }); log('cve refresh started', 'info'); loadVulns(); }
    catch (e) { log(`cve refresh failed: ${e.message}`, 'error'); }
  });

  // exploit
  $('btn-refresh-next').addEventListener('click', refreshNextMove);
  $('btn-ap-start').addEventListener('click', startAutopilot);
  $('btn-ap-stop').addEventListener('click', stopAutopilot);
  $('btn-fz-start').addEventListener('click', startFuzzing);
  $('btn-sql-dump').addEventListener('click', runSqlmapDump);
  $('btn-sh-start').addEventListener('click', startShardFuzz);
  $('btn-rate-start').addEventListener('click', startRateProbe);
  $('btn-st-start').addEventListener('click', startStatefulFuzz);
  $('btn-prof-save').addEventListener('click', savePreset);
  $('btn-prof-list').addEventListener('click', listPresets);
  $('btn-sandiff').addEventListener('click', sanitizerDiff);
  $('btn-cov-import').addEventListener('click', coverageImport);
  $('btn-oa-import').addEventListener('click', openapiImport);
  $('btn-gql-import').addEventListener('click', graphqlImport);
  $('btn-ws-fuzz').addEventListener('click', websocketFuzz);
  $('btn-grpc-import').addEventListener('click', grpcImport);
  $('btn-har-import').addEventListener('click', harImport);
  $('btn-wb-catalog').addEventListener('click', wbCatalog);
  $('btn-wb-dict').addEventListener('click', wbBuildDictionary);
  $('btn-wb-encode').addEventListener('click', wbEncode);
  $('btn-wb-jwt').addEventListener('click', wbBuildJwt);
  $('btn-wb-regex').addEventListener('click', wbRegex);
  $('btn-wb-digest').addEventListener('click', downloadFuzzWorkbenchDigest);
  $('btn-corpus-add').addEventListener('click', corpusAdd);
  $('btn-corpus-list').addEventListener('click', corpusList);
  $('btn-corpus-diff').addEventListener('click', corpusDiff);
  $('btn-corpus-digest').addEventListener('click', corpusDigest);
  $('btn-corpus-retention').addEventListener('click', corpusRetention);
  $('btn-corpus-retention-digest').addEventListener('click', corpusRetentionDigest);
  $('btn-afl-plan').addEventListener('click', aflHandoff);
  $('btn-fz-stop').addEventListener('click', async () => { $('btn-fz-stop').hidden = true; $('btn-fz-start').disabled = false; });
  $('btn-cred-targets-refresh').addEventListener('click', loadCredTargets);
  $('btn-launch-passattack').addEventListener('click', () => launchPassAttack());

  // pivot
  $('shell-close').addEventListener('click', () => { $('ex-console').hidden = true; state.activeSession = null; });
  $('btn-ex-cmd').addEventListener('click', () => { const v = $('ex-cmd').value.trim(); if (v) { runSessionCmd(v); $('ex-cmd').value = ''; } });
  $('ex-cmd').addEventListener('keydown', (e) => { if (e.key === 'Enter') { const v = e.target.value.trim(); if (v) { runSessionCmd(v); e.target.value = ''; } } });
  $('btn-propagate-plan').addEventListener('click', loadPropagationPlan);
  $('btn-hygiene').addEventListener('click', loadHygiene);
  $('btn-propagate-run').addEventListener('click', executePropagation);
  $('btn-lateral-map').addEventListener('click', mapLateralRoutes);
  $('btn-db-run').addEventListener('click', runDbInterrogate);
  $('btn-escape-run').addEventListener('click', runEscapeCheck);
  $('btn-trylocalroot-run').addEventListener('click', runTryLocalRoot);
  $('btn-privesc-suggest').addEventListener('click', runPrivescSuggest);
  $('btn-ftv-recon').addEventListener('click', () => ftvRun('recon'));
  $('btn-ftv-mdns').addEventListener('click', () => ftvSweep('mdns'));
  $('btn-ftv-ssdp').addEventListener('click', () => ftvSweep('ssdp'));
  $('btn-ftv-pair').addEventListener('click', () => {
    const code = $('ftv-code').value.trim();
    if (!code) { log('pair needs the 6-digit on-screen code', 'warn'); return; }
    ftvRun('pair', { code });
  });
  $('btn-ftv-state').addEventListener('click', () => ftvRun('state'));
  $('btn-ftv-apps').addEventListener('click', () => ftvRun('apps'));
  $('btn-ftv-shot').addEventListener('click', () => ftvRun('screenshot'));

  // persist
  $('btn-reenter').addEventListener('click', async () => { setTab('pivot'); await loadPropagationPlan(); await executePropagation(); await renderPersist(); });
  $('btn-go-score').addEventListener('click', () => setTab('score'));

  // score
  $('btn-flag-add').addEventListener('click', addFlag);
  $('btn-vault').addEventListener('click', loadVault);
  $('btn-vault-md').addEventListener('click', downloadVaultMd);
  $('btn-flag-detect').addEventListener('click', detectFlags);
  $('btn-add-crown').addEventListener('click', addCrownJewel);
  $('btn-attack-paths').addEventListener('click', loadAttackPaths);
  $('btn-flag-paths').addEventListener('click', loadFlagPaths);
  $('btn-timeline').addEventListener('click', loadTimeline);
  $('btn-timeline-md').addEventListener('click', downloadTimelineMd);
  $('btn-graph-canvas').addEventListener('click', loadGraphCanvas);
  $('btn-canvas-zoom-in').addEventListener('click', () => canvasZoom(0.8));
  $('btn-canvas-zoom-out').addEventListener('click', () => canvasZoom(1.25));
  $('btn-canvas-reset').addEventListener('click', () => { canvasView.x = 0; canvasView.y = 0; canvasView.w = 800; canvasView.h = 600; applyCanvasView(); });
  $('btn-canvas-png').addEventListener('click', exportCanvasPng);
  const _svg = $('graph-canvas');
  if (_svg) {
    let pan = null;
    _svg.addEventListener('pointerdown', (e) => { pan = { x: e.clientX, y: e.clientY, vx: canvasView.x, vy: canvasView.y }; _svg.setPointerCapture(e.pointerId); });
    _svg.addEventListener('pointermove', (e) => {
      if (!pan) return;
      const scale = canvasView.w / _svg.clientWidth;
      canvasView.x = pan.vx - (e.clientX - pan.x) * scale;
      canvasView.y = pan.vy - (e.clientY - pan.y) * scale;
      applyCanvasView();
    });
    _svg.addEventListener('pointerup', () => { pan = null; });
    _svg.addEventListener('wheel', (e) => { e.preventDefault(); canvasZoom(e.deltaY > 0 ? 1.1 : 0.9); }, { passive: false });
    _svg.addEventListener('click', (e) => {
      const g = e.target.closest('[data-canvas-node]');
      if (!g || !canvasData) return;
      const n = (canvasData.nodes || []).find((v) => v.id === g.dataset.canvasNode);
      if (n) $('canvas-detail').textContent = `${n.label || n.id} · type=${n.type}${n.parent ? ` · parent=${n.parent}` : ''}${n.os ? ` · os=${n.os}` : ''} @ (${n.x}, ${n.y})`;
    });
  }
  $('btn-attck').addEventListener('click', loadAttck);
  $('btn-session-report').addEventListener('click', downloadSessionReport);
  $('btn-sarif-import').addEventListener('click', sarifImport);
  $('btn-sarif-export').addEventListener('click', sarifExport);
  $('btn-session-pdf').addEventListener('click', downloadSessionPdf);

  // chrome
  $('activity-toggle').addEventListener('click', () => toggleDrawer());
  $('activity-close').addEventListener('click', () => toggleDrawer(false));
  $('cmd-palette-btn').addEventListener('click', () => togglePalette(true));
  $('cmd-palette').addEventListener('click', (e) => { if (e.target === $('cmd-palette')) togglePalette(false); });
  $('cmd-input').addEventListener('input', (e) => filterCommands(e.target.value));
  $('cmd-input').addEventListener('keydown', (e) => {
    if (e.key === 'Escape') togglePalette(false);
    if (e.key === 'Enter') {
      const first = document.querySelector('.cmd-item:not([style*="none"])');
      if (first) runCmd(first.dataset.cmd);
    }
  });
  document.querySelectorAll('.cmd-item').forEach((item) => {
    item.setAttribute('role', 'option');
    item.addEventListener('click', () => runCmd(item.dataset.cmd));
  });

  // Roving focus on the tablist: arrows move + activate, Home/End jump.
  const tabButtons = Array.from(document.querySelectorAll('.ws-btn'));
  tabButtons.forEach((btn, idx) => {
    btn.addEventListener('keydown', (e) => {
      if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(e.key)) return;
      e.preventDefault();
      let next = idx;
      if (e.key === 'ArrowLeft') next = (idx - 1 + tabButtons.length) % tabButtons.length;
      else if (e.key === 'ArrowRight') next = (idx + 1) % tabButtons.length;
      else if (e.key === 'Home') next = 0;
      else next = tabButtons.length - 1;
      setTab(tabButtons[next].dataset.tab);
      tabButtons[next].focus();
    });
  });

  document.addEventListener('keydown', (e) => {
    if (e.ctrlKey && e.key === 'k') { e.preventDefault(); togglePalette(true); return; }
    if (e.key === 'Escape') { togglePalette(false); toggleDrawer(false); return; }
    if (!$('cmd-palette').hidden && trapFocus($('cmd-palette'), e)) return;
    if (!$('activity-drawer').hidden && trapFocus($('activity-drawer'), e)) return;
    if (['INPUT', 'TEXTAREA', 'SELECT'].includes(e.target.tagName)) return;
    if (e.key === '?') { e.preventDefault(); showShortcuts(); return; }
    if (e.ctrlKey && e.key === 'Enter' && state.tab === 'discover') { launchScan(); return; }
    if (e.key >= '1' && e.key <= String(TABS.length)) setTab(TABS[parseInt(e.key, 10) - 1]);
    if (e.key === 't') toggleTheme();
    if (e.key === 'j' || e.key === 'l') {
      const i = TABS.indexOf(state.tab);
      setTab(TABS[(i + (e.key === 'j' ? 1 : TABS.length - 1)) % TABS.length]);
    }
    if (e.key === 'k' || e.key === 'h') {
      const i = TABS.indexOf(state.tab);
      setTab(TABS[(i + (e.key === 'k' ? TABS.length - 1 : 1)) % TABS.length]);
    }
  });

  document.addEventListener('click', (e) => {
    const pd = e.target.closest('[data-profdel]');
    if (pd) {
      api(`/api/fuzz-profiles/${encodeURIComponent(pd.dataset.profdel)}`, { method: 'DELETE' })
        .then(() => listPresets())
        .catch((err) => log(`preset delete failed: ${err.message}`, 'error'));
      return;
    }
    const mv = e.target.closest('[data-move]');
    if (mv) { const m = state.moves[parseInt(mv.dataset.move, 10)]; if (m) fireMove(m); return; }
    const fd = e.target.closest('[data-flagdel]');
    if (fd) {
      currentEngagementId().then(async (engId) => {
        if (!engId) return;
        await api(`/api/engagement/${engId}/flags/${fd.dataset.flagdel}`, { method: 'DELETE' });
        refreshFlags(); refreshStatus();
      });
      return;
    }
    const sh = e.target.closest('[data-shell]');
    if (sh) { setTab('pivot'); openSessionConsole(sh.dataset.shell, sh.dataset.host); return; }
    const cd = e.target.closest('[data-crowndel]');
    if (cd) {
      currentEngagementId().then(async (engId) => {
        if (!engId) return;
        await api(`/api/engagement/${engId}/crown-jewels/${cd.dataset.crowndel}`, { method: 'DELETE' });
        loadAttackPaths();
      });
      return;
    }
    const ct = e.target.closest('[data-cred]');
    if (ct) {
      try {
        const targets = JSON.parse($('cred-targets-tbody').dataset.json || '[]');
        const t = targets[parseInt(ct.dataset.cred, 10)];
        if (t) launchPassAttack(t.ip, t.port, t.service);
      } catch { /* ignore */ }
      return;
    }
    const ex = e.target.closest('[data-excmd]');
    if (ex) { runSessionCmd(ex.dataset.excmd); return; }
    const eb = e.target.closest('[data-act="exploit"]');
    if (eb) {
      setTab('exploit');
      refreshNextMove();
      log(`exploit candidate: ${eb.dataset.ip}:${eb.dataset.port || ''} ${eb.dataset.module || eb.dataset.svc || ''}`, 'info');
      return;
    }
  });

  $('theme-toggle').addEventListener('click', toggleTheme);
  $('btn-session-reset').addEventListener('click', async () => {
    if (!confirm('Reset session? Engagements are kept.')) return;
    try {
      await api('/api/session/reset?wipe_engagements=false', { method: 'POST' });
      log('session reset', 'warn');
      loadHosts(); loadVulns(); loadShells(); refreshStatus();
    } catch (e) { log(`reset failed: ${e.message}`, 'error'); }
  });

  loadScopeSelect().then(() => { refreshStatus(); refreshNextMove(); });
  state.statusTimer = setInterval(refreshStatus, 8000);
  log('h4k kill-chain console ready — discover → recon → exploit → pivot → persist → score', 'info');
});
