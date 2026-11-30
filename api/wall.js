import { kv, kvReady } from './_kv.js';

const REPO = /^[A-Za-z0-9-]{1,39}\/[A-Za-z0-9._-]{1,100}$/;
const clip = (s, n) => String(s || '').replace(/[\u0000-\u001f]/g, ' ').slice(0, n);

export default async function handler(req, res) {
  res.setHeader('cache-control', 'no-store');
  if (!kvReady()) return res.status(503).json({ ok: false, error: 'wall storage not connected' });
  try {
    if (req.method === 'GET') {
      const ids = await kv('ZREVRANGE', 'wall:recent', 0, 49);
      const items = [];
      for (const repo of ids || []) {
        const h = await kv('HGETALL', 'wall:r:' + repo);
        const o = {}; for (let i = 0; i < (h || []).length; i += 2) o[h[i]] = h[i + 1];
        items.push({ repo, top: o.top, n: +o.n || 1, at: +o.at || 0 });
      }
      return res.status(200).json({ ok: true, items });
    }
    if (req.method === 'POST') {
      const b = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
      const repo = clip(b.repo, 141);
      if (!REPO.test(repo)) return res.status(400).json({ ok: false, error: 'bad repo' });
      if (b.verdict !== 'stealer') return res.status(400).json({ ok: false, error: 'only caught stealers go on the wall' });
      const findings = Array.isArray(b.findings) ? b.findings.slice(0, 5).map((f) => ({ sev: clip(f.sev, 6), title: clip(f.title, 90), detail: clip(f.detail, 200) })) : [];
      const top = (findings.find((f) => /^Sent your/.test(f.title)) || findings[0] || {}).title || 'stealer';
      // one post per IP per repo per day, 20 posts per IP per day
      const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'x';
      const day = new Date().toISOString().slice(0, 10);
      const dupe = await kv('SET', `wall:ip:${ip}:${repo}:${day}`, 1, 'NX', 'EX', 90000);
      if (dupe === null) return res.status(429).json({ ok: false, error: 'already posted today' });
      const count = await kv('INCR', `wall:ipc:${ip}:${day}`); await kv('EXPIRE', `wall:ipc:${ip}:${day}`, 90000);
      if (count > 20) return res.status(429).json({ ok: false, error: 'too many posts today' });
      // the repo must exist and be public
      const gh = await fetch(`https://api.github.com/repos/${repo}`, { headers: { 'user-agent': 'sandbox-wall', ...(process.env.GITHUB_TOKEN ? { authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}) } });
      if (gh.status === 404) return res.status(400).json({ ok: false, error: 'repo not found' });
      const now = Date.now();
      await kv('HSET', 'wall:r:' + repo, 'top', top, 'at', now, 'findings', JSON.stringify(findings), 'secs', +b.secs || 0);
      await kv('HINCRBY', 'wall:r:' + repo, 'n', 1);
      await kv('ZADD', 'wall:recent', now, repo);
      return res.status(200).json({ ok: true });
    }
    return res.status(405).json({ ok: false, error: 'method' });
  } catch (e) {
    return res.status(500).json({ ok: false, error: 'wall error' });
  }
}
