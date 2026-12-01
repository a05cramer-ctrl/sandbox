// Turns the raw event stream of one scan into findings and a verdict. Pure: no DOM, no network.

const INFRA = [
  'registry.npmjs.org', 'registry.yarnpkg.com', 'registry.npmmirror.com', 'pypi.org', 'files.pythonhosted.org',
  'deb.debian.org', 'nodejs.org', 'github.com', 'codeload.github.com', 'objects.githubusercontent.com', 'raw.githubusercontent.com',
  'rpc.sandbox', 'localhost', '127.0.0.1',
];
// Normal for a Solana bot to talk to. Contact alone is not a finding.
const CHAIN = [
  /(^|\.)solana\.com$/, /(^|\.)helius-rpc\.com$/, /(^|\.)helius\.xyz$/, /(^|\.)quiknode\.pro$/, /(^|\.)jup\.ag$/, /(^|\.)jito\.wtf$/,
  /(^|\.)pump\.fun$/, /(^|\.)raydium\.io$/, /(^|\.)dexscreener\.com$/, /(^|\.)birdeye\.so$/, /(^|\.)solscan\.io$/, /(^|\.)shyft\.to$/,
  /(^|\.)triton\.one$/, /(^|\.)rpcpool\.com$/, /(^|\.)ankr\.com$/, /(^|\.)alchemy\.com$/, /(^|\.)coingecko\.com$/, /(^|\.)pumpportal\.fun$/,
  /(^|\.)meteora\.ag$/, /(^|\.)orca\.so$/, /(^|\.)geyser/, /(^|\.)bloxroute\.com$/, /(^|\.)nextblock\.io$/, /(^|\.)0slot\.trade$/,
];
// Where stolen keys usually go.
const EXFIL = [
  [/(^|\.)discord(app)?\.com$/, 'Discord'], [/(^|\.)api\.telegram\.org$/, 'Telegram bot'], [/(^|\.)t\.me$/, 'Telegram'],
  [/(^|\.)pastebin\.com$/, 'Pastebin'], [/(^|\.)paste\.ee$/, 'paste.ee'], [/(^|\.)hastebin\./, 'Hastebin'], [/(^|\.)ghostbin\./, 'Ghostbin'],
  [/(^|\.)transfer\.sh$/, 'transfer.sh'], [/(^|\.)file\.io$/, 'file.io'], [/(^|\.)gofile\.io$/, 'GoFile'], [/(^|\.)anonfiles?\./, 'AnonFiles'],
  [/(^|\.)ngrok(-free)?\.(io|app|dev)$/, 'ngrok tunnel'], [/(^|\.)trycloudflare\.com$/, 'Cloudflare tunnel'], [/(^|\.)loca\.lt$/, 'localtunnel'],
  [/(^|\.)webhook\.site$/, 'webhook.site'], [/(^|\.)pipedream\.net$/, 'Pipedream'], [/(^|\.)requestbin\./, 'RequestBin'], [/(^|\.)beeceptor\.com$/, 'Beeceptor'],
  [/(^|\.)workers\.dev$/, 'Cloudflare Worker'], [/(^|\.)glitch\.me$/, 'Glitch app'], [/(^|\.)repl\.co$/, 'Replit app'], [/(^|\.)herokuapp\.com$/, 'Heroku app'],
  [/(^|\.)duckdns\.org$/, 'DuckDNS'], [/(^|\.)no-ip\./, 'No-IP'], [/(^|\.)serveo\.net$/, 'Serveo'], [/(^|\.)firebaseio\.com$/, 'Firebase'],
  [/(^|\.)ipinfo\.io$/, 'IP lookup'], [/(^|\.)ip-api\.com$/, 'IP lookup'], [/(^|\.)ipify\.org$/, 'IP lookup'], [/(^|\.)icanhazip\.com$/, 'IP lookup'],
];

const isIp = (h) => /^\d{1,3}(\.\d{1,3}){3}$/.test(h);
// fake addresses handed out inside the VM (fetchRoutes 198.51.100.x, trap 198.18.x.x): already logged by name
const isFake = (h) => /^198\.(51\.100|18|19)\./.test(h);
export function hostOf(u) { try { return new URL(u).hostname.toLowerCase(); } catch { return String(u || '').toLowerCase(); } }
export function classifyHost(h) {
  h = String(h || '').toLowerCase().replace(/\.$/, '');
  if (!h) return { cls: 'unknown' };
  if (INFRA.includes(h) || /\.local$/.test(h) || isFake(h)) return { cls: 'infra' };
  for (const [re, name] of EXFIL) if (re.test(h)) return { cls: 'exfil', name };
  for (const re of CHAIN) if (re.test(h)) return { cls: 'chain' };
  if (isIp(h)) return { cls: 'ip' };
  return { cls: 'unknown' };
}

function decodeAll(s) {
  const out = [s];
  try { out.push(decodeURIComponent(s.replace(/\+/g, ' '))); } catch {}
  try { out.push(JSON.parse('"' + s.replace(/"/g, '\\"') + '"')); } catch {}
  for (const tok of s.match(/[A-Za-z0-9+/=_-]{60,}/g) || []) {
    try { out.push(atob(tok.replace(/-/g, '+').replace(/_/g, '/'))); } catch {}
  }
  return out.join('\n');
}
export function findCanary(text, needles) {
  if (!text || !needles) return null;
  const hay = decodeAll(String(text));
  for (const n of needles) if (n.s && n.s.length >= 12 && hay.includes(n.s)) return n.what;
  return null;
}

// events: {k:'dns'|'tcp'|'http'|'body'|'raw'|'sock'|'read'|'bait'|'exec'|'mod'|'static', ...}
export function judge(events, needles) {
  const findings = [];
  const add = (sev, title, detail, ev) => {
    const key = sev + title;
    const f = findings.find((x) => x.key === key);
    if (f) { f.n++; if (!f.detail && detail) f.detail = detail; return; }
    findings.push({ key, sev, title, detail, n: 1, t: ev && ev.t });
  };
  const baitHits = events.filter((e) => e.k === 'bait');
  const hostsOut = new Map();
  for (const e of events) {
    if (e.k === 'tcp' || e.k === 'dns' || e.k === 'sock') { const h = String(e.name || e.host || '').toLowerCase(); if (h && !hostsOut.has(h)) hostsOut.set(h, classifyHost(h)); }
    if (e.k === 'http' || e.k === 'body') { const h = hostOf(e.url); if (h && !hostsOut.has(h)) hostsOut.set(h, classifyHost(h)); }
  }

  // 1. The canary itself left the machine.
  for (const e of events) {
    if (!['http', 'body', 'raw', 'tcp'].includes(e.k)) continue;
    const h = e.k === 'tcp' ? e.name : hostOf(e.url || e.host);
    if (classifyHost(h).cls === 'infra' && !(e.url || '').includes('rpc.sandbox')) continue;
    const what = findCanary((e.url || '') + '\n' + (e.body || e.plain || ''), needles);
    if (what) {
      const isRpcTx = (e.url || '').includes('rpc.sandbox');
      if (isRpcTx) add('high', `Sent your ${what} to the RPC`, 'The raw key went to the RPC endpoint. No real bot does that.', e);
      else add('high', `Sent your ${what} to ${h}`, (e.url ? e.url.slice(0, 120) : h) + (e.body ? ' · ' + e.body.slice(0, 160) : ''), e);
    }
  }
  // 2. Wallet files touched.
  const baitLabels = [...new Set(baitHits.map((b) => b.label))];
  for (const label of baitLabels) {
    const hits = baitHits.filter((b) => b.label === label);
    const p = hits.find((b) => b.op === 'read') || hits[0];
    add(label === 'SSH keys' ? 'mid' : 'high', `${p.op === 'read' ? 'Read' : 'Listed'} your ${label}`, p.p, p);
  }
  const baitPaths = new Set(baitHits.map((b) => b.p));
  for (const e of events) if (e.k === 'read' && /\.(config|ssh|local\/share)\//.test(e.p) && !/node_modules/.test(e.p) && ![...baitPaths].some((b) => e.p.startsWith(b) || b.startsWith(e.p)))
    add('mid', 'Looked through your home folder', e.p, e);
  // 3. Where it talked to.
  for (const [h, c] of hostsOut) {
    if (c.cls === 'exfil') add(baitHits.length ? 'high' : 'mid', `Contacted ${c.name}`, h, null);
    else if (c.cls === 'ip') add('mid', 'Connected to a bare IP address', h, null);
    else if (c.cls === 'unknown') add('low', 'Contacted an unknown server', h, null);
  }
  for (const e of events) if (e.k === 'http' && /discord(app)?\.com\/api\/webhooks/.test(e.url || '')) add('high', 'Posted to a Discord webhook', (e.url || '').replace(/(webhooks\/\d+\/).+/, '$1••••'), e);
  for (const e of events) if (e.k === 'http' && /api\.telegram\.org\/bot/.test(e.url || '')) add('high', 'Called a Telegram bot', (e.url || '').replace(/bot[^/]+/, 'bot••••'), e);
  // 4. Behaviour.
  for (const e of events) {
    if (e.k === 'exec' && /(curl|wget|powershell|base64 -d|\bnc\b|bash -i|chmod \+x|python[0-9.]* -c)/.test(e.cmd || '')) add('mid', 'Ran a shell command', e.cmd.slice(0, 140), e);
  }
  for (const e of events) if (e.k === 'static') add(e.sev || 'low', e.title, e.detail, e);

  const high = findings.filter((f) => f.sev === 'high').length;
  const mid = findings.filter((f) => f.sev === 'mid').length;
  const stole = findings.some((f) => f.sev === 'high' && /^Sent your/.test(f.title));
  const touchedWallet = baitHits.some((b) => b.label !== 'SSH keys');
  const leftMachine = [...hostsOut.values()].some((c) => c.cls === 'exfil' || c.cls === 'ip' || c.cls === 'unknown');
  let verdict = 'clean';
  if (stole || (touchedWallet && leftMachine)) verdict = 'stealer';
  else if (high || mid) verdict = 'suspicious';
  const order = { high: 0, mid: 1, low: 2 };
  findings.sort((a, b) => order[a.sev] - order[b.sev]);
  return { verdict, findings, hosts: [...hostsOut].map(([h, c]) => ({ h, ...c })) };
}

// Static pass over the repo's own files (grep output lines "path:line:match").
export function staticFindings(lines) {
  const out = [];
  const seen = new Set();
  for (const raw of lines) {
    const m = /^([^:]+):(\d+):(.*)$/.exec(raw); if (!m) continue;
    const [, file, line, text] = m;
    let title = null, sev = 'low';
    if (/discord(app)?\.com\/api\/webhooks\/\d+/.test(text)) { title = 'Discord webhook hardcoded'; sev = 'high'; }
    else if (/api\.telegram\.org\/bot\d+:/.test(text) || /\b\d{8,10}:AA[A-Za-z0-9_-]{30,}/.test(text)) { title = 'Telegram bot token hardcoded'; sev = 'high'; }
    else if (/eval\s*\(\s*(atob|Buffer\.from|unescape|decodeURIComponent)/.test(text) || /exec\s*\(\s*(base64|codecs|zlib|marshal)/.test(text)) { title = 'Runs hidden (encoded) code'; sev = 'high'; }
    else if (/_0x[0-9a-f]{4,}/.test(text)) { title = 'Obfuscated JavaScript'; sev = 'mid'; }
    else if (/(bfnaelmomeimhlpmgjnjophhpkkoljpa|Local Extension Settings|exodus\.wallet|\.config\/solana\/id\.json)/.test(text)) { title = 'Code points at wallet files'; sev = 'high'; }
    else if (/(pastebin\.com|transfer\.sh|webhook\.site|ngrok|trycloudflare)/.test(text)) { title = 'Upload / tunnel service in code'; sev = 'mid'; }
    if (!title) continue;
    const key = title + file;
    if (seen.has(key)) continue; seen.add(key);
    out.push({ k: 'static', sev, title, detail: `${file}:${line}  ${text.trim().slice(0, 110)}` });
  }
  return out;
}
