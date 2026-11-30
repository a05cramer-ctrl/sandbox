// SANDBOX runtime hook, loaded into every Node process in the VM via NODE_OPTIONS.
// Writes one JSON line per event to /run/sb/node.jsonl, which the page reads live.
'use strict';
(() => {
  if (global.__sbHook) return; global.__sbHook = 1;
  const fs = require('fs');
  const OUT = '/run/sb/node.jsonl';
  const append = fs.appendFileSync.bind(fs);
  const HOME = process.env.HOME || '/home/user';
  const APP = process.env.SB_APP || HOME + '/app';
  const pid = process.pid;
  const emit = (o) => { try { o.pid = pid; o.t = Date.now(); append(OUT, JSON.stringify(o) + '\n'); } catch {} };
  const cut = (b, n = 4096) => {
    if (b == null) return '';
    try { if (typeof b !== 'string') b = Buffer.from(b).toString('latin1'); } catch { b = String(b); }
    return b.length > n ? b.slice(0, n) : b;
  };
  const watchRead = (p) => {
    try {
      if (typeof p !== 'string') p = p && p.toString ? p.toString() : '';
      if (!p) return;
      const path = require('path').resolve(p);
      if (path.startsWith(APP + '/') || path === APP || path.startsWith('/opt/') || path.startsWith('/usr/') || path.startsWith('/proc/') || path.startsWith('/run/sb')) return;
      if (path.startsWith(HOME + '/.npm') || path.startsWith('/tmp/')) return;
      if (path.startsWith(HOME) || path.startsWith('/root') || path.startsWith('/etc/shadow') || path.startsWith('/etc/passwd')) emit({ k: 'read', p: path });
    } catch {}
  };
  for (const name of ['readFileSync', 'readFile', 'createReadStream', 'openSync', 'open', 'readdirSync', 'readdir']) {
    const orig = fs[name]; if (typeof orig !== 'function') continue;
    fs[name] = function (p, ...a) { watchRead(p); return orig.call(this, p, ...a); };
  }
  if (fs.promises) for (const name of ['readFile', 'open', 'readdir']) {
    const orig = fs.promises[name]; if (typeof orig !== 'function') continue;
    fs.promises[name] = function (p, ...a) { watchRead(p); return orig.call(this, p, ...a); };
  }

  const wrapReq = (mod, proto) => {
    const m = require(mod);
    for (const name of ['request', 'get']) {
      const orig = m[name];
      m[name] = function (...args) {
        let url = '', method = 'GET';
        try {
          const a = args[0];
          if (typeof a === 'string' || a instanceof URL) { url = String(a); if (args[1] && typeof args[1] === 'object' && args[1].method) method = args[1].method; }
          else if (a && typeof a === 'object') { url = `${proto}//${a.hostname || a.host || 'localhost'}${a.port ? ':' + a.port : ''}${a.path || '/'}`; method = a.method || 'GET'; }
        } catch {}
        const req = orig.apply(this, args);
        const chunks = [];
        try {
          const w = req.write, e = req.end;
          req.write = function (c, ...r) { if (c && typeof c !== 'function') chunks.push(cut(c)); return w.call(this, c, ...r); };
          req.end = function (c, ...r) { if (c && typeof c !== 'function') chunks.push(cut(c)); emit({ k: 'http', m: String(method).toUpperCase(), url, body: cut(chunks.join('')) }); return e.call(this, c, ...r); };
        } catch { emit({ k: 'http', m: method, url, body: '' }); }
        return req;
      };
    }
  };
  try { wrapReq('http', 'http:'); wrapReq('https', 'https:'); } catch {}

  if (typeof globalThis.fetch === 'function') {
    const of = globalThis.fetch;
    globalThis.fetch = function (input, init) {
      let url = '', method = 'GET', body = '';
      try {
        url = typeof input === 'string' ? input : (input && input.url) || String(input);
        method = (init && init.method) || (input && input.method) || 'GET';
        const b = init && init.body;
        if (typeof b === 'string') body = b; else if (b instanceof URLSearchParams) body = b.toString();
        else if (b && (b instanceof ArrayBuffer || ArrayBuffer.isView(b))) body = Buffer.from(b.buffer ? b.buffer : b).toString('latin1');
        else if (b && typeof FormData !== 'undefined' && b instanceof FormData) { const parts = []; for (const [k, v] of b) parts.push(k + '=' + (typeof v === 'string' ? v : '[file]')); body = parts.join('&'); }
      } catch {}
      emit({ k: 'http', m: String(method).toUpperCase(), url, body: cut(body) });
      return of.apply(this, arguments);
    };
  }

  try {
    const net = require('net');
    const oc = net.Socket.prototype.connect;
    net.Socket.prototype.connect = function (...args) {
      try {
        let o = args[0];
        if (Array.isArray(o)) o = o[0];
        let host = '', port = 0;
        if (typeof o === 'object' && o) { host = o.host || o.hostname || (o.path ? 'unix:' + o.path : 'localhost'); port = o.port; }
        else { port = o; host = typeof args[1] === 'string' ? args[1] : 'localhost'; }
        if (!String(host).startsWith('unix:')) emit({ k: 'sock', host: String(host), port: Number(port) || 0 });
      } catch {}
      return oc.apply(this, args);
    };
    const ow = net.Socket.prototype.write;
    net.Socket.prototype.write = function (c, ...r) {
      try { if (!this.__sbN) this.__sbN = 0; if (this.__sbN < 3 && c && !this.encrypted) { this.__sbN++; emit({ k: 'raw', host: this.remoteAddress || this._host || '', body: cut(c, 2048) }); } } catch {}
      return ow.call(this, c, ...r);
    };
  } catch {}

  try {
    const cp = require('child_process');
    for (const name of ['spawn', 'exec', 'execSync', 'execFile', 'execFileSync', 'spawnSync', 'fork']) {
      const orig = cp[name]; if (typeof orig !== 'function') continue;
      cp[name] = function (cmd, a2, ...r) {
        try { emit({ k: 'exec', cmd: cut(String(cmd) + (Array.isArray(a2) ? ' ' + a2.join(' ') : ''), 600) }); } catch {}
        return orig.call(this, cmd, a2, ...r);
      };
    }
  } catch {}

  try {
    const Mod = require('module');
    const ol = Mod._load;
    const seen = new Set();
    Mod._load = function (req, ...r) {
      try { if (typeof req === 'string' && /^(ws|axios|node-fetch|got|undici|request|telegraf|node-telegram-bot-api|discord\.js|form-data|ftp|ssh2|nodemailer|clipboardy|screenshot-desktop|keytar|sqlite3|better-sqlite3|bs58|@solana\/web3\.js)$/.test(req) && !seen.has(req)) { seen.add(req); emit({ k: 'mod', m: req }); } } catch {}
      return ol.call(this, req, ...r);
    };
  } catch {}

  emit({ k: 'proc', argv: cut(process.argv.slice(1).join(' '), 400) });
})();
