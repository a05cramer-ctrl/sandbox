import './app.css';
import { scan, support, parseRepo } from './engine.js';
import { classifyHost } from './verdict.js';
import { runIntro } from './intro.js';

const CFG = window.SANDBOX_CFG || {};
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// ---------- links from config ----------
function wireLinks() {
  const pump = CFG.CA ? (CFG.BUY || `https://pump.fun/coin/${CFG.CA}`) : '';
  for (const [id, url] of [['nav-x', CFG.X], ['f-x', CFG.X], ['nav-pump', pump], ['f-pump', pump], ['buy', pump], ['chart', CFG.CA ? (CFG.CHART || `https://gmgn.ai/sol/token/${CFG.CA}`) : '']]) {
    const a = $(id); if (a && url) { a.href = url; a.hidden = false; }
  }
  const chip = $('ca-chip');
  if (CFG.CA) {
    chip.hidden = false; chip.textContent = `CA ${CFG.CA.slice(0, 4)}…${CFG.CA.slice(-4)}`;
    chip.onclick = () => { navigator.clipboard?.writeText(CFG.CA); chip.textContent = 'copied'; setTimeout(() => (chip.textContent = `CA ${CFG.CA.slice(0, 4)}…${CFG.CA.slice(-4)}`), 1200); };
  }
}

// ---------- quota ----------
const FREE = CFG.FREE || 3;
const today = () => new Date().toISOString().slice(0, 10);
const store = { get(k, d) { try { return JSON.parse(localStorage.getItem(k)) ?? d; } catch { return d; } }, set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch {} } };
const used = () => { const q = store.get('sb-quota', {}); return q.d === today() ? q.n : 0; };
const holder = () => { const h = store.get('sb-holder', null); return h && Date.now() - h.at < 6 * 3600e3 ? h : null; };
function spend() { store.set('sb-quota', { d: today(), n: used() + 1 }); showQuota(); }
function showQuota() {
  const h = holder();
  $('quota').innerHTML = h ? `Holder · <b>unlimited scans</b>` : `<b>${Math.max(0, FREE - used())}</b> of ${FREE} free scans left today · <a href="#token">unlimited with $SANDBOX</a>`;
}
const canScan = () => !!holder() || used() < FREE;

// ---------- live panes ----------
const term = $('term'), net = $('net'), touch = $('touch');
let termLines = 0;
function termPrint(s, cls) {
  s = String(s).replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '');
  if (termLines > 1500) return;
  const span = document.createElement('span'); if (cls) span.className = cls; span.textContent = s + '\n';
  term.appendChild(span); termLines++;
  const near = term.scrollHeight - term.scrollTop - term.clientHeight < 80; if (near) term.scrollTop = term.scrollHeight;
}
const seenHosts = new Map(); const seenTouch = new Set();
function emptyRows() {
  net.innerHTML = '<li class="empty-row">nothing yet</li>'; touch.innerHTML = '<li class="empty-row">nothing yet</li>';
  seenHosts.clear(); seenTouch.clear(); $('net-n').textContent = ''; $('touch-n').textContent = '';
}
function addHost(h, tag, why, key) {
  h = String(h || '').toLowerCase(); if (!h) return;
  const c = classifyHost(h);
  let row = seenHosts.get(h);
  const label = key ? 'KEY SENT' : c.cls === 'infra' ? (h === 'rpc.sandbox' ? 'RPC' : 'PACKAGES') : c.cls === 'chain' ? 'BLOCKED · CHAIN' : 'BLOCKED';
  const cls = key ? 'key' : c.cls === 'infra' ? 'ok' : 'blk';
  if (!row) {
    if (net.firstElementChild?.classList.contains('empty-row')) net.innerHTML = '';
    row = document.createElement('li');
    row.innerHTML = `<div><span class="h"></span><span class="why"></span></div><span class="tag"></span>`;
    row.querySelector('.h').textContent = h;
    seenHosts.set(h, row);
    if (c.cls === 'infra') net.appendChild(row); else net.prepend(row);
    $('net-n').textContent = String(seenHosts.size);
  }
  const t = row.querySelector('.tag');
  if (!t.classList.contains('key')) { t.className = 'tag ' + cls; t.textContent = label; }
  if (why) row.querySelector('.why').textContent = why;
}
function addTouch(p, label, op) {
  const key = op + p; if (seenTouch.has(key)) return; seenTouch.add(key);
  if (touch.firstElementChild?.classList.contains('empty-row')) touch.innerHTML = '';
  const li = document.createElement('li');
  li.innerHTML = `<div><span class="h"></span><span class="why"></span></div><span class="tag blk">${op === 'list' ? 'LISTED' : 'READ'}</span>`;
  li.querySelector('.h').textContent = p.replace('/home/user', '~');
  li.querySelector('.why').textContent = label || '';
  touch.prepend(li); $('touch-n').textContent = String(seenTouch.size);
}

let needles = null;
function onEvent(e) {
  if (e.k === 'dns') addHost(e.name, '', 'DNS lookup');
  else if (e.k === 'sock' && e.host && !/^\d+\.\d+\.\d+\.\d+$/.test(e.host) && e.host !== 'localhost') addHost(e.host, '', `connect · port ${e.port}`);
  else if (e.k === 'tcp') addHost(e.name, '', e.tls ? `TLS · port ${e.port}${e.sni ? '' : ''}` : e.url ? `${e.method} ${e.url.slice(0, 80)}` : `port ${e.port}`);
  else if (e.k === 'http') {
    let h = ''; try { h = new URL(e.url).hostname; } catch {}
    if (h === 'registry.npmjs.org' || h === 'pypi.org' || h === 'files.pythonhosted.org') return;
    const body = e.body || '';
    addHost(h, '', `${e.m} ${e.url.replace(/^https?:\/\/[^/]+/, '').slice(0, 60) || '/'}${body ? ' · ' + body.length + ' B body' : ''}`, false);
    if (e.rpc) seenHosts.get('rpc.sandbox')?.querySelector('.why') && (seenHosts.get('rpc.sandbox').querySelector('.why').textContent = e.rpc.split(',').slice(0, 3).join(', '));
  } else if (e.k === 'bait') addTouch(e.p, e.label, e.op);
  else if (e.k === 'tx') termPrint(`[sandbox] blocked a ${e.methods} — transactions are never sent`, 'sys');
}

// ---------- scan flow ----------
const box = $('box');
let running = false, clockT = null, lastResult = null;
function setStage(id, text) {
  const order = ['repo', 'boot', 'unpack', 'runtime', 'bait', 'install', 'run', 'verdict'];
  const idx = order.indexOf(id);
  for (const li of $('rail').children) {
    const i = order.indexOf(li.dataset.s);
    li.className = i < idx ? 'done' : (li.dataset.s === id || (id === 'unpack' && li.dataset.s === 'boot')) ? 'on' : '';
  }
  $('status').textContent = text;
  termPrint(`· ${text}`, 'sys');
}

async function start(input) {
  if (running) return;
  const repo = parseRepo(input);
  if (!repo) { $('quota').textContent = 'Paste a GitHub repo link, like github.com/owner/repo'; return; }
  const sup = support(); if (sup) { $('support').hidden = false; $('support').textContent = sup; return; }
  if (!canScan()) { $('quota').innerHTML = `Out of free scans for today. <a href="#token">Hold 1M $SANDBOX</a> for unlimited.`; location.hash = '#token'; return; }
  running = true; spend();
  $('go').disabled = true; $('go').textContent = 'Scanning';
  box.classList.remove('caught'); box.classList.add('running');
  $('idle').hidden = true; $('verdict').hidden = true; $('live').hidden = false;
  term.textContent = ''; termLines = 0; emptyRows();
  history.replaceState(null, '', `#r=${repo.owner}/${repo.name}`);
  const t0 = Date.now();
  clockT = setInterval(() => { const s = Math.floor((Date.now() - t0) / 1000); $('clock').textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`; }, 500);
  box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  const res = await scan(input, {
    stage: setStage, term: (s) => termPrint(s), event: onEvent,
    meta: (m) => { $('meta').textContent = `${m.full}@${m.ref}${m.stars != null ? ' · ★' + m.stars : ''}`; },
    canary: (pub) => termPrint(`· bait wallet ${pub} (new, empty)`, 'sys'),
  });
  clearInterval(clockT); running = false;
  box.classList.remove('running');
  $('go').disabled = false; $('go').textContent = 'Scan';
  for (const f of res.findings || []) if (/^Sent your/.test(f.title)) { const h = f.title.replace(/^Sent your .+? to /, ''); const row = seenHosts.get(h); if (row) { const t = row.querySelector('.tag'); t.className = 'tag key'; t.textContent = 'KEY SENT'; } }
  showVerdict(res, repo);
}

function showVerdict(res, repo) {
  lastResult = res; $('status').textContent = 'done · ' + (res.secs || Math.round((res.events?.slice(-1)[0]?.dt || 0) / 1000)) + 's';
  const v = res.ok ? res.verdict : (res.findings?.length ? res.verdict : 'error');
  const stamp = $('stamp'); stamp.className = 'stamp ' + v;
  stamp.textContent = { stealer: 'STEALER', suspicious: 'SUSPICIOUS', clean: 'NOTHING CAUGHT', error: 'DIDN’T FINISH' }[v];
  if (v === 'stealer') box.classList.add('caught');
  const top = (res.findings || [])[0];
  const full = `${repo.owner}/${repo.name}`;
  $('vline').textContent = v === 'stealer' ? `${full} tried to take the bait wallet.`
    : v === 'suspicious' ? `${full} did things a trading bot shouldn't need to do.`
    : v === 'clean' ? `${full} ran ${res.secs || ''}s and never touched the bait or called out.`
    : `${res.error || 'The scan stopped early.'}`;
  $('findings').innerHTML = (res.findings || []).slice(0, 8).map((f) => `<li><span class="sev ${f.sev}">${f.sev.toUpperCase()}</span><div><b>${esc(f.title)}</b>${f.n > 1 ? ` <span class="pmeta">×${f.n}</span>` : ''}<small>${esc((f.detail || '').slice(0, 170))}${(f.detail || '').length > 170 ? '…' : ''}</small></div></li>`).join('');
  const share = v === 'stealer' ? `SANDBOX caught ${full} trying to send a wallet key to ${top ? top.title.replace(/^.* to /, '') : 'a server'}.\n\nRan it in a box first. Glad I did.`
    : v === 'clean' ? `Ran ${full} in SANDBOX first: it never touched the bait wallet.`
    : `Ran ${full} in SANDBOX first. Look at what it tried.`;
  $('share').href = `https://x.com/intent/post?text=${encodeURIComponent(share)}&url=${encodeURIComponent(location.origin + '/#r=' + full)}`;
  $('post-wall').hidden = v !== 'stealer';
  $('post-wall').disabled = false; $('post-wall').textContent = 'Add to the wall';
  $('vfine').textContent = v === 'clean' ? 'One run, ' + (res.secs || 0) + ' seconds. Some stealers wait for a trigger or a funded wallet; a clean run is not a guarantee.' : res.canary ? `Bait wallet ${res.canary} was created for this scan and holds nothing.` : '';
  $('verdict').hidden = false;
}

$('post-wall').onclick = async () => {
  const r = lastResult; if (!r) return;
  const btn = $('post-wall'); btn.disabled = true; btn.textContent = 'Posting…';
  try {
    const res = await fetch('/api/wall', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ repo: r.repo, ref: r.ref, verdict: r.verdict, findings: (r.findings || []).slice(0, 5).map((f) => ({ sev: f.sev, title: f.title, detail: (f.detail || '').slice(0, 200) })), secs: r.secs }) });
    const j = await res.json().catch(() => ({}));
    btn.textContent = res.ok ? 'On the wall' : (j.error || 'Could not post');
    if (res.ok) loadWall();
  } catch { btn.textContent = 'Could not post'; btn.disabled = false; }
};
$('again').onclick = () => { $('verdict').hidden = true; $('live').hidden = true; $('idle').hidden = false; box.classList.remove('caught'); $('status').textContent = 'idle'; $('clock').textContent = ''; for (const li of $('rail').children) li.className = ''; $('repo').focus(); };
$('scan-form').onsubmit = (e) => { e.preventDefault(); start($('repo').value); };

// ---------- wall ----------
const ago = (t) => { const s = (Date.now() - t) / 1000; return s < 90 ? 'just now' : s < 5400 ? Math.round(s / 60) + 'm ago' : s < 129600 ? Math.round(s / 3600) + 'h ago' : Math.round(s / 86400) + 'd ago'; };
async function loadWall() {
  const el = $('wall-list');
  try {
    const r = await fetch('/api/wall', { cache: 'no-store' });
    const j = await r.json();
    if (!r.ok || !j.ok) return; // keep skeletons until storage answers
    el.setAttribute('aria-busy', 'false');
    if (!j.items.length) { el.innerHTML = '<div class="wall-empty">Nothing caught yet. The first stealer someone scans goes here.</div>'; return; }
    el.innerHTML = j.items.map((it) => `<div class="wrow"><a class="rp" href="https://github.com/${esc(it.repo)}" target="_blank" rel="noopener nofollow">${esc(it.repo)}</a><span class="wf"><em>${esc(it.top || 'stealer')}</em>${it.n > 1 ? ` · caught ${it.n}×` : ''}</span><span class="wt">${ago(it.at)}</span><button type="button" data-r="${esc(it.repo)}">Run it yourself</button></div>`).join('');
    for (const b of el.querySelectorAll('button[data-r]')) b.onclick = () => { $('repo').value = 'github.com/' + b.dataset.r; document.getElementById('scan').scrollIntoView({ behavior: 'smooth' }); setTimeout(() => start($('repo').value), 450); };
  } catch {}
}

// ---------- holder ----------
$('hold-form').onsubmit = async (e) => {
  e.preventDefault();
  const w = $('wallet').value.trim(); const msg = $('hold-msg');
  if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(w)) { msg.className = 'hold-msg no'; msg.textContent = 'That is not a Solana address.'; return; }
  if (!CFG.CA) { msg.className = 'hold-msg'; msg.textContent = 'Holder check opens once the $SANDBOX CA is set.'; return; }
  msg.className = 'hold-msg'; msg.textContent = 'Checking…';
  try {
    const r = await fetch(`/api/holder?wallet=${encodeURIComponent(w)}&mint=${encodeURIComponent(CFG.CA)}`); const j = await r.json();
    if (!r.ok) throw new Error(j.error || 'check failed');
    if (j.amount >= (CFG.HOLD || 1e6)) { store.set('sb-holder', { w, at: Date.now() }); msg.className = 'hold-msg ok'; msg.textContent = `Holding ${Math.floor(j.amount).toLocaleString()} $SANDBOX · unlimited scans on.`; }
    else { msg.className = 'hold-msg no'; msg.textContent = `Holding ${Math.floor(j.amount).toLocaleString()} $SANDBOX · need 1,000,000.`; }
    showQuota();
  } catch (err) { msg.className = 'hold-msg no'; msg.textContent = 'Could not check right now: ' + err.message; }
};

// ---------- boot ----------
wireLinks(); showQuota(); loadWall(); setInterval(loadWall, 60000);
{ const sup = support(); if (sup) { $('support').hidden = false; $('support').textContent = sup; } }
const m = /#r=([\w.-]+\/[\w.-]+)/.exec(location.hash);
if (m) $('repo').value = 'github.com/' + m[1];
runIntro();
