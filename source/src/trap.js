// The VM's only way out. Package registries are answered with fetch() over plain HTTP (fetchRoutes);
// every other DNS lookup and TCP connection lands here: it is recorded, read, and never forwarded.
import { fetchRoutes } from 'unkernel/web';

export function sniOf(b) {
  try {
    if (b[0] !== 0x16 || b[5] !== 0x01) return null; // handshake, ClientHello
    let p = 9 + 2 + 32; // record hdr(5) + hs hdr(4) + version(2) + random(32)
    p += 1 + b[p];                                  // session id
    p += 2 + ((b[p] << 8) | b[p + 1]);              // cipher suites
    p += 1 + b[p];                                  // compression
    const end = p + 2 + ((b[p] << 8) | b[p + 1]); p += 2;
    while (p + 4 <= end && p + 4 <= b.length) {
      const type = (b[p] << 8) | b[p + 1], len = (b[p + 2] << 8) | b[p + 3]; p += 4;
      if (type === 0) { const n = (b[p + 3] << 8) | b[p + 4]; return new TextDecoder().decode(b.subarray(p + 5, p + 5 + n)); }
      p += len;
    }
  } catch {}
  return null;
}

export function parseHttp(text) {
  const m = /^([A-Z]{3,7}) (\S+) HTTP\/1\.[01]\r\n/.exec(text);
  if (!m) return null;
  const headEnd = text.indexOf('\r\n\r\n');
  const head = headEnd >= 0 ? text.slice(0, headEnd) : text;
  const host = (/\r\nhost:\s*([^\r\n]+)/i.exec(head) || [])[1] || '';
  return { method: m[1], path: m[2], host: host.trim(), body: headEnd >= 0 ? text.slice(headEnd + 4) : '' };
}

export function makeTrap(report, special = {}) {
  const names = new Map(); let n = 1;
  const fake = (name) => { for (const [ip, nm] of names) if (nm === name) return ip; const ip = `198.18.${(n >> 8) & 255}.${n & 255}`; n++; names.set(ip, name); return ip; };
  return {
    async lookup(name) { name = String(name).toLowerCase(); report({ k: 'dns', name }); return [fake(name)]; },
    connect({ host, port }, ev) {
      const name = names.get(host) || host;
      const rec = { k: 'tcp', name, port, bytes: 0, plain: '', tls: false };
      let buf = new Uint8Array(0), done = false, timer = null;
      const finish = (reply) => {
        if (done) return; done = true; clearTimeout(timer);
        if (buf.length && buf[0] === 0x16) { rec.tls = true; rec.sni = sniOf(buf) || undefined; }
        else if (buf.length) {
          const text = new TextDecoder('latin1').decode(buf.subarray(0, 16384));
          const h = parseHttp(text);
          if (h) { rec.url = `http://${h.host || name}${h.path}`; rec.method = h.method; rec.plain = h.body.slice(0, 4096); }
          else rec.plain = text.slice(0, 4096);
        }
        report(rec);
        try {
          if (reply) { ev.onData(new TextEncoder().encode(reply)); ev.onEnd(); ev.onClose(null); }
          else ev.onClose(Object.assign(new Error('blocked by SANDBOX'), { code: 'ECONNRESET' }));
        } catch {}
      };
      queueMicrotask(() => { try { ev.onConnect(); } catch {} });
      timer = setTimeout(() => finish(null), 2500);
      return {
        write(d) {
          if (done) return;
          rec.bytes += d.length;
          if (buf.length < 65536) { const nb = new Uint8Array(buf.length + d.length); nb.set(buf); nb.set(d, buf.length); buf = nb; }
          if (buf[0] === 0x16 && buf.length > 5) { const need = 5 + ((buf[3] << 8) | buf[4]); if (buf.length >= need) finish(null); }
          else {
            const t = new TextDecoder('latin1').decode(buf.subarray(0, 16384));
            const h = parseHttp(t);
            if (h) {
              const cl = +((/\r\ncontent-length:\s*(\d+)/i.exec(t) || [])[1] || 0);
              if (t.indexOf('\r\n\r\n') >= 0 && h.body.length >= cl) {
                const fn = special[name];
                if (fn) {
                  done = true; clearTimeout(timer);
                  Promise.resolve(fn(new Request('http://' + name + h.path, { method: h.method, headers: { 'content-type': 'application/json' }, body: /GET|HEAD/.test(h.method) ? undefined : h.body })))
                    .then(async (r) => { const b = new Uint8Array(await r.arrayBuffer()); const head = `HTTP/1.1 ${r.status} OK\r\nContent-Type: ${r.headers.get('content-type') || 'application/json'}\r\nContent-Length: ${b.length}\r\nConnection: close\r\n\r\n`; const out = new Uint8Array(head.length + b.length); out.set(new TextEncoder().encode(head)); out.set(b, head.length); ev.onData(out); ev.onEnd(); ev.onClose(null); })
                    .catch(() => { try { ev.onClose(Object.assign(new Error('rpc'), { code: 'ECONNRESET' })); } catch {} });
                  return;
                }
                finish('HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}');
              }
            }
          }
        },
        end() { finish(null); },
        destroy() { if (!done) { done = true; clearTimeout(timer); report(rec); } },
        pause() {}, resume() {},
        get buffered() { return 0; },
      };
    },
    close() {},
  };
}

// Plain-HTTP routes the guest may use. Everything else goes to the trap.
// Re-wrap every upstream response: the browser hands back decompressed bodies while the
// upstream Content-Length is the compressed size, which truncates files in the guest.
const clean = (base) => async (req) => {
  const u = new URL(req.url);
  const h = {}; const acc = req.headers.get('accept'); if (acc) h.Accept = acc; const rg = req.headers.get('range'); if (rg) h.Range = rg;
  const r = await fetch(base + u.pathname + u.search, { headers: h });
  const b = await r.arrayBuffer();
  const out = { 'content-type': r.headers.get('content-type') || 'application/octet-stream' };
  const cr = r.headers.get('content-range'); if (cr) out['content-range'] = cr;
  return new Response(b, { status: r.status, headers: out });
};
export function makeNet(report, { origin, rpcHandler }) {
  const pypi = async (req) => {
    const u = new URL(req.url);
    const r = await fetch('https://pypi.org' + u.pathname + u.search, { headers: { Accept: req.headers.get('accept') || '*/*' } });
    const type = r.headers.get('content-type') || '';
    if (/html|json/.test(type)) {
      const t = (await r.text()).replaceAll('https://files.pythonhosted.org', 'http://files.pythonhosted.org');
      return new Response(t, { status: r.status, headers: { 'content-type': type } });
    }
    return new Response(await r.arrayBuffer(), { status: r.status, headers: { 'content-type': type || 'application/octet-stream' } });
  };
  const routes = {
    'registry.npmjs.org': clean('https://registry.npmjs.org'),
    'registry.yarnpkg.com': clean('https://registry.npmjs.org'),
    'pypi.org': pypi,
    'files.pythonhosted.org': clean('https://files.pythonhosted.org'),
    'deb.debian.org': clean(origin + '/deb'),
  };
  return fetchRoutes(makeTrap(report, { 'rpc.sandbox': rpcHandler }), routes, { log: () => {} });
}
