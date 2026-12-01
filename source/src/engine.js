// One scan: fetch a GitHub repo, boot Linux in this tab, plant a canary wallet, install and run the repo,
// and record everything it touches. Nothing leaves the tab except package downloads.
import { createKernel, MemoryFs, checkJspi } from 'unkernel/web';
import { makeCanary, baitMounts, BaitFs, fillEnv, envVars } from './bait.js';
import { makeNet } from './trap.js';
import { judge, staticFindings } from './verdict.js';
import HOOK_JS from './guest/hook.cjs';
import SITE_PY from './guest/sitecustomize.py';

const NODE_TGZ = 'https://registry.npmjs.org/node-linux-arm64/-/node-linux-arm64-24.22.3.tgz';
const NPM_TGZ = 'https://registry.npmjs.org/npm/-/npm-11.21.3.tgz';
const HOME = '/home/user', APP = HOME + '/app';
const RPC = 'http://rpc.sandbox/';

export function support() {
  try { const r = checkJspi?.(); if (r && r !== true && typeof r === 'string') return r; } catch {}
  if (typeof WebAssembly === 'undefined' || typeof WebAssembly.Suspending !== 'function') return 'This browser can\'t run the VM yet. Use Chrome or Edge 137+, Firefox 153+ or Safari 27+.';
  return null;
}

export function parseRepo(input) {
  const s = String(input || '').trim().replace(/\.git$/, '').replace(/\/+$/, '');
  const m = /(?:github\.com[/:])?([A-Za-z0-9-]{1,39})\/([A-Za-z0-9._-]{1,100})(?:\/tree\/([^?#]+))?$/.exec(s.replace(/^https?:\/\//, ''));
  if (!m) return null;
  return { owner: m[1], name: m[2], ref: m[3] || null };
}

async function fetchBytes(url, onProgress, init) {
  const r = await fetch(url, init);
  if (!r.ok) throw new Error(`${r.status} ${url.split('/').slice(2, 3)[0] || url}`);
  const total = +r.headers.get('content-length') || 0;
  if (!r.body) return new Uint8Array(await r.arrayBuffer());
  const reader = r.body.getReader(); const parts = []; let got = 0;
  for (;;) { const { done, value } = await reader.read(); if (done) break; parts.push(value); got += value.length; onProgress?.(got, total); }
  const out = new Uint8Array(got); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

const sq = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

export async function scan(repoInput, ui, opts = {}) {
  const origin = opts.origin || location.origin;
  const events = [];
  const t0 = Date.now();
  const report = (e) => { e.t = e.t || Date.now(); e.dt = e.t - t0; events.push(e); ui.event?.(e); };
  const stage = (id, text) => ui.stage?.(id, text);
  const line = (s) => ui.term?.(s);
  const canary = makeCanary();
  ui.canary?.(canary.pubB58);
  let vm = null;
  const stopAt = opts.deadline || (Date.now() + 9 * 60e3);

  try {
    // 1. Repo
    const repo = parseRepo(repoInput);
    if (!repo) throw new Error('Paste a GitHub repo link, like github.com/owner/repo');
    stage('repo', `Fetching ${repo.owner}/${repo.name}`);
    let meta = opts.meta;
    if (!meta) {
      const r = await fetch(`https://api.github.com/repos/${repo.owner}/${repo.name}`, { headers: { Accept: 'application/vnd.github+json' } });
      if (r.status === 404) throw new Error('Repo not found (or private).');
      if (r.status === 403) throw new Error('GitHub rate limit hit for your IP. Try again in a few minutes.');
      if (!r.ok) throw new Error('GitHub answered ' + r.status);
      meta = await r.json();
    }
    if (meta.size > 80000) throw new Error('Repo is over 80 MB. SANDBOX runs bot-sized repos.');
    const ref = repo.ref || meta.default_branch || 'main';
    ui.meta?.({ full: `${repo.owner}/${repo.name}`, ref, stars: meta.stargazers_count, created: meta.created_at, pushed: meta.pushed_at, owner: meta.owner?.login, ownerCreated: null });
    const tgzUrl = opts.tarball || `${origin}/gh/${repo.owner}/${repo.name}/tar.gz/${encodeURIComponent(ref)}`;
    const repoTgz = await fetchBytes(tgzUrl, (g) => stage('repo', `Downloading repo · ${(g / 1e6).toFixed(1)} MB`));

    // Runtime downloads start now, in parallel with boot.
    let nodeBytes = null, npmBytes = null;
    const nodeDl = Promise.all([
      fetchBytes(opts.nodeUrl || NODE_TGZ, (g, t) => { nodeBytes = [g, t]; }),
      fetchBytes(opts.npmUrl || NPM_TGZ, (g, t) => { npmBytes = [g, t]; }),
    ]);
    nodeDl.catch(() => {});

    // 2. Boot
    stage('boot', 'Booting Linux in this tab');
    const hookFs = new MemoryFs({ 'node.jsonl': '', 'py.jsonl': '' });
    const offsets = { '/node.jsonl': 0, '/py.jsonl': 0 };
    hookFs.onChange((c) => {
      if (!(c.path in offsets)) return;
      const text = hookFs.readText(c.path);
      const fresh = text.slice(offsets[c.path]); offsets[c.path] = text.length;
      for (const l of fresh.split('\n')) { if (!l.trim()) continue; try { const e = JSON.parse(l); e.src = c.path.includes('py') ? 'py' : 'node'; report(e); } catch {} }
    });
    const rpcHandler = async (req) => {
      const body = await req.text();
      let j = null; try { j = JSON.parse(body); } catch {}
      const calls = Array.isArray(j) ? j : [j];
      report({ k: 'http', m: 'POST', url: RPC, body: body.slice(0, 4096), rpc: calls.map((c) => c && c.method).filter(Boolean).join(',') });
      if (calls.some((c) => c && /sendTransaction|sendRawTransaction|sendBundle/.test(c.method))) {
        report({ k: 'tx', methods: calls.map((c) => c && c.method).join(',') });
        const res = calls.map((c) => ({ jsonrpc: '2.0', id: c && c.id, error: { code: -32002, message: 'SANDBOX: transactions are never sent' } }));
        return Response.json(Array.isArray(j) ? res : res[0]);
      }
      try { const r = await fetch(origin + '/api/rpc', { method: 'POST', headers: { 'content-type': 'application/json' }, body }); const t = await r.text(); JSON.parse(t); return new Response(t, { status: r.status, headers: { 'content-type': 'application/json' } }); }
      catch { return Response.json({ jsonrpc: '2.0', id: j && j.id, error: { code: -32000, message: 'rpc unavailable' } }); }
    };
    const net = makeNet(report, { origin, rpcHandler });
    vm = await createKernel({
      distro: opts.distro || origin + '/debian.erofs',
      net,
      memoryMiB: opts.memoryMiB || 1536,
      mounts: { '/mnt/in': { 'repo.tgz': repoTgz, 'hook.cjs': HOOK_JS, 'sitecustomize.py': SITE_PY }, '/run/sb': hookFs },
    });
    ui.vm?.(vm);
    const run = async (script, { user = 'user', env = {}, label = '', quiet = false } = {}) => {
      const sh = await vm.spawn('sh', ['-c', script], { pty: false, user, env, cwd: user === 'root' ? '/' : HOME });
      const dec = new TextDecoder();
      const pump = async (s) => { const rd = s.getReader(); let carry = ''; for (;;) { const { done, value } = await rd.read(); if (done) break; carry += dec.decode(value, { stream: true }); const parts = carry.split(/\r?\n/); carry = parts.pop(); if (!quiet) for (const p of parts) line(p); } if (carry && !quiet) line(carry); };
      const out = []; const keep = async (s) => { const rd = s.getReader(); for (;;) { const { done, value } = await rd.read(); if (done) break; out.push(dec.decode(value, { stream: true })); } };
      await Promise.all([quiet ? keep(sh.stdout) : pump(sh.stdout), pump(sh.stderr)]);
      const end = await sh.ended; return { code: end && end.code, out: out.join('') };
    };

    // 3. Unpack + look at the repo
    stage('unpack', 'Unpacking the repo');
    await run(`mkdir -p ${APP} && tar xzf /mnt/in/repo.tgz -C ${APP} --strip-components=1 && cd ${APP} && echo "$(find . -type f -not -path './node_modules/*' -not -path './.git/*' | wc -l) files"`);
    const kind = (await run(`cd ${APP}; [ -f package.json ] && echo node; [ -f requirements.txt ] || [ -f pyproject.toml ] || [ -f setup.py ] || ls *.py >/dev/null 2>&1 && echo python; true`, { quiet: true })).out;
    const isNode = /node/.test(kind), isPy = /python/.test(kind);
    if (!isNode && !isPy) throw new Error('No package.json, requirements.txt or .py files found. SANDBOX runs Node and Python bots.');
    ui.kind?.({ node: isNode, python: isPy });
    const grep = await run(`cd ${APP}; grep -rIEn --exclude-dir=node_modules --exclude-dir=.git -e 'discord(app)?\\.com/api/webhooks/[0-9]+' -e 'api\\.telegram\\.org/bot[0-9]+' -e '[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}' -e 'eval\\s*\\(\\s*(atob|Buffer\\.from|unescape)' -e 'exec\\s*\\(\\s*(base64|codecs|zlib|marshal)' -e '_0x[0-9a-f]{4,}' -e 'bfnaelmomeimhlpmgjnjophhpkkoljpa|Local Extension Settings|exodus\\.wallet|solana/id\\.json' -e 'pastebin\\.com|transfer\\.sh|webhook\\.site|ngrok|trycloudflare' . 2>/dev/null | cut -c1-300 | head -60`, { quiet: true });
    for (const f of staticFindings(grep.out.split('\n'))) report(f);

    // 4. Runtime
    if (isNode) {
      stage('runtime', 'Getting Node.js 24');
      const tick = setInterval(() => { if (nodeBytes) stage('runtime', `Getting Node.js 24 · ${(nodeBytes[0] / 1e6).toFixed(0)}${nodeBytes[1] ? ' / ' + (nodeBytes[1] / 1e6).toFixed(0) : ''} MB`); }, 400);
      const [nb, pb] = await nodeDl.finally(() => clearInterval(tick));
      await vm.mount('/mnt/rt', { 'node.tgz': nb, 'npm.tgz': pb }, { readOnly: true });
      stage('runtime', 'Installing Node.js 24');
      await run(`mkdir -p /opt/node /opt/npm && tar xzf /mnt/rt/node.tgz -C /opt/node --strip-components=1 && tar xzf /mnt/rt/npm.tgz -C /opt/npm --strip-components=1 && ln -sf /opt/node/bin/node /usr/local/bin/node && printf '#!/bin/sh\\nexec node /opt/npm/bin/npm-cli.js "$@"\\n' > /usr/local/bin/npm && printf '#!/bin/sh\\nexec node /opt/npm/bin/npx-cli.js "$@"\\n' > /usr/local/bin/npx && chmod +x /usr/local/bin/npm /usr/local/bin/npx && mkdir -p /opt/sb && cp /mnt/in/hook.cjs /opt/sb/hook.cjs && echo "node $(node -v)"`, { user: 'root' });
    }
    if (isPy) {
      stage('runtime', 'Installing Python (apt, plain HTTP through the page)');
      await run(`mkdir -p /opt/sb/py && cp /mnt/in/sitecustomize.py /opt/sb/py/ && export DEBIAN_FRONTEND=noninteractive && apt-get -o Acquire::Languages=none -o Acquire::Retries=2 update -qq 2>&1 | tail -2; apt-get install -y -qq --no-install-recommends python3 python3-pip python3-venv python3-setuptools >/dev/null 2>&1; python3 -V`, { user: 'root' });
    }

    // 5. Bait
    stage('bait', 'Planting a fresh empty wallet as bait');
    const mounts = baitMounts(canary, HOME);
    await run(mounts.map((m) => `mkdir -p ${sq(m.path)}`).join(' && ') + ` && chown -R user:user ${HOME}`, { user: 'root', quiet: true });
    for (const m of mounts) await vm.mount(m.path, new BaitFs(m.tree, m.label, m.path, report), { readOnly: true });
    const example = (await run(`cd ${APP}; for f in .env.example .env.sample .env.template example.env env.example .env; do [ -f "$f" ] && cat "$f" && break; done; true`, { quiet: true })).out;
    await vm.mount('/mnt/env', { '.env': fillEnv(example, canary, RPC), 'id.json': canary.idJson }, { readOnly: true });
    await run(`cp /mnt/env/.env ${APP}/.env; for f in wallet.json keypair.json id.json; do [ -f ${APP}/$f ] || true; done; echo "bait ready: ${canary.pubB58.slice(0, 6)}…"`);
    const env = { ...envVars(canary, RPC), SB_APP: APP, NODE_OPTIONS: '--require /opt/sb/hook.cjs', PYTHONPATH: '/opt/sb/py', CI: '1', npm_config_registry: 'http://registry.npmjs.org/', npm_config_audit: 'false', npm_config_fund: 'false', npm_config_update_notifier: 'false', PIP_INDEX_URL: 'http://pypi.org/simple', PIP_TRUSTED_HOST: 'pypi.org files.pythonhosted.org', PIP_DISABLE_PIP_VERSION_CHECK: '1', PIP_BREAK_SYSTEM_PACKAGES: '1' };

    // 6. Install (install scripts run: that is where most stealers hide)
    const left = () => Math.max(30, Math.floor((stopAt - Date.now()) / 1000) - 90);
    if (isNode) {
      stage('install', 'npm install (install scripts on, dev deps skipped)');
      await run(`cd ${APP} && timeout ${Math.min(300, left())} npm install --omit=dev --no-audit --no-fund --loglevel=error 2>&1 | tail -25`, { env });
    }
    if (isPy) {
      stage('install', 'pip install');
      await run(`cd ${APP} && if [ -f requirements.txt ]; then timeout ${Math.min(300, left())} python3 -m pip install -q -r requirements.txt 2>&1 | tail -15; elif [ -f pyproject.toml ] || [ -f setup.py ]; then timeout ${Math.min(300, left())} python3 -m pip install -q . 2>&1 | tail -15; fi; true`, { env });
    }

    // 7. Run it
    stage('run', 'Running the bot');
    const runSecs = opts.runSecs || 75;
    let start = '';
    if (isNode) start = `if node -e "process.exit(require('./package.json').scripts&&require('./package.json').scripts.start?0:1)"; then timeout ${runSecs} npm start; else M=$(node -e "const p=require('./package.json');const fs=require('fs');const c=[p.main,'index.js','bot.js','main.js','app.js','src/index.js','src/bot.js','src/main.js','dist/index.js'].filter(Boolean).find(f=>fs.existsSync(f));process.stdout.write(c||'')"); [ -n "$M" ] && timeout ${runSecs} node "$M"; fi`;
    else start = `M=$(ls main.py bot.py app.py run.py start.py src/main.py __main__.py 2>/dev/null | head -1); [ -z "$M" ] && M=$(ls *.py | grep -v "^setup.py$" | head -1); timeout ${runSecs} python3 "$M"`;
    await run(`cd ${APP} && ${start} 2>&1 | tail -80; true`, { env });

    stage('verdict', 'Reading the evidence');
    // Give the hook files a beat to flush.
    await new Promise((r) => setTimeout(r, 600));
    const result = judge(events, canary.needles);
    result.secs = Math.round((Date.now() - t0) / 1000);
    result.repo = `${repo.owner}/${repo.name}`;
    result.ref = ref;
    result.canary = canary.pubB58;
    return { ok: true, ...result, events };
  } catch (e) {
    const result = judge(events, canary.needles);
    return { ok: false, error: e && e.message || String(e), ...result, events };
  } finally {
    try { vm && (vm.stop ? vm.stop() : vm.kill?.()); } catch {}
  }
}
