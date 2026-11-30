// 2.3 s intro: the box draws itself, three things inside try to get out and hit the wall,
// then the box hands off to the real one on the page (or to the nav mark on small screens).
const T_END = 2.1;
const ease = (x) => 1 - Math.pow(1 - Math.min(1, Math.max(0, x)), 4);
const lerp = (a, b, t) => a + (b - a) * t;
const HITS = [
  { at: 0.48, side: 'r', f: 0.34, label: 'discord.com' },
  { at: 0.64, side: 't', f: 0.42, label: 'api.telegram.org' },
  { at: 0.80, side: 'l', f: 0.62, label: '45.137.21.9' },
];

function rects() {
  const vw = innerWidth, vh = innerHeight;
  const box = document.getElementById('box').getBoundingClientRect();
  const fits = box.top >= 40 && box.bottom <= vh + 2 && box.width > 300;
  if (fits) return { start: { x: box.left, y: box.top, w: box.width, h: box.height }, end: { x: box.left, y: box.top, w: box.width, h: box.height }, mark: false };
  const s = Math.min(vw * 0.72, vh * 0.5, 420);
  const mk = document.querySelector('.nav .mark').getBoundingClientRect();
  // the mark's box is 53% of its svg (235..765 of 1000)
  const mw = mk.width * 0.53;
  return { start: { x: (vw - s) / 2, y: (vh - s) / 2 - 10, w: s, h: s }, end: { x: mk.left + mk.width * 0.235, y: mk.top + mk.height * 0.235, w: mw, h: mw }, mark: true };
}

export function buildIntro(svg, R) {
  const NS = 'http://www.w3.org/2000/svg';
  const el = (n, a) => { const e = document.createElementNS(NS, n); for (const k in a) e.setAttribute(k, a[k]); svg.appendChild(e); return e; };
  svg.innerHTML = '';
  const defs = el('defs', {}); defs.innerHTML = '<filter id="ig" x="-20%" y="-20%" width="140%" height="140%"><feGaussianBlur stdDeviation="6" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>';
  const rect = el('rect', { fill: 'none', stroke: '#fff', 'stroke-width': 2, filter: 'url(#ig)' });
  const light = el('rect', { fill: '#FF3B4E', filter: 'url(#ig)' });
  const parts = HITS.map((h) => ({
    h,
    pkt: el('rect', { width: 7, height: 7, fill: '#fff' }),
    flash: el('line', { stroke: '#FF3B4E', 'stroke-width': 4, 'stroke-linecap': 'square', filter: 'url(#ig)' }),
    lab: (() => { const t = el('text', { fill: '#fff', 'font-family': 'JetBrains Mono, ui-monospace, monospace', 'font-size': innerWidth < 600 ? 11 : 13, 'font-weight': 500 }); t.innerHTML = `<tspan>${h.label}</tspan><tspan dx="10" fill="#FF3B4E">BLOCKED</tspan>`; return t; })(),
  }));
  return { rect, light, parts, R };
}

export function frame(S, t) {
  const { R } = S;
  const k = R.mark ? ease((t - 1.45) / 0.55) : 0;
  const B = { x: lerp(R.start.x, R.end.x, k), y: lerp(R.start.y, R.end.y, k), w: lerp(R.start.w, R.end.w, k), h: lerp(R.start.h, R.end.h, k) };
  const per = 2 * (B.w + B.h);
  const d = ease((t + 0.1) / 0.55);
  S.rect.setAttribute('x', B.x); S.rect.setAttribute('y', B.y); S.rect.setAttribute('width', B.w); S.rect.setAttribute('height', B.h);
  S.rect.setAttribute('stroke-dasharray', `${per * d} ${per}`);
  S.rect.setAttribute('stroke-width', R.mark ? lerp(2, 1.4, k) : 2);
  const ls = R.mark ? lerp(12, B.w * 0.075, k) : 12;
  const lOn = t >= 0.3 ? 1 : 0;
  S.light.setAttribute('x', B.x + B.w - (R.mark ? B.w * 0.14 : 16) - ls); S.light.setAttribute('y', B.y + (R.mark ? B.w * 0.1 : 16));
  S.light.setAttribute('width', ls * lOn); S.light.setAttribute('height', ls * lOn);
  const cx = B.x + B.w / 2, cy = B.y + B.h / 2;
  for (const p of S.parts) {
    const { h } = p; const fly = 0.28;
    const tx = h.side === 'r' ? B.x + B.w : h.side === 'l' ? B.x : B.x + B.w * h.f;
    const ty = h.side === 't' ? B.y : B.y + B.h * h.f;
    const u = (t - h.at) / fly;
    if (u < 0 || t > 1.62) { p.pkt.setAttribute('opacity', 0); }
    else if (u < 1) { const e = u * u; p.pkt.setAttribute('opacity', 1); p.pkt.setAttribute('x', lerp(cx, tx, e) - 3.5); p.pkt.setAttribute('y', lerp(cy, ty, e) - 3.5); }
    else p.pkt.setAttribute('opacity', 0);
    const hitT = t - (h.at + fly);
    const fo = hitT < 0 ? 0 : t > 1.28 ? Math.max(0, 1 - (t - 1.28) / 0.17) : 1;
    const L = 26;
    if (h.side === 't') { p.flash.setAttribute('x1', tx - L); p.flash.setAttribute('x2', tx + L); p.flash.setAttribute('y1', ty); p.flash.setAttribute('y2', ty); }
    else { p.flash.setAttribute('x1', tx); p.flash.setAttribute('x2', tx); p.flash.setAttribute('y1', ty - L); p.flash.setAttribute('y2', ty + L); }
    p.flash.setAttribute('opacity', fo);
    // label sits inside the box next to the hit, so it never leaves the screen
    const lx = h.side === 'r' ? tx - 18 : h.side === 'l' ? tx + 18 : tx;
    const ly = h.side === 't' ? ty + 28 : ty + 4;
    p.lab.setAttribute('x', lx); p.lab.setAttribute('y', ly);
    p.lab.setAttribute('text-anchor', h.side === 'r' ? 'end' : h.side === 'l' ? 'start' : 'middle');
    p.lab.setAttribute('opacity', fo);
  }
}

export function runIntro() {
  const root = document.documentElement;
  if (!root.classList.contains('intro-on')) return;
  const ov = document.getElementById('intro');
  const svg = document.getElementById('intro-svg');
  const box = document.getElementById('box');
  ov.hidden = false;
  let S, start = 0, ended = false, handed = false;
  const handoff = () => {
    if (handed) return; handed = true;
    root.classList.add('reveal-wait');
    root.classList.remove('intro-on');
    const items = [...document.querySelectorAll('.rv')].filter((e) => e.getBoundingClientRect().top < innerHeight + 40);
    requestAnimationFrame(() => items.forEach((e, i) => setTimeout(() => e.classList.add('rv-in'), 60 + i * 70)));
    setTimeout(() => root.classList.remove('reveal-wait'), 60 + items.length * 70 + 520);
  };
  const end = () => {
    if (ended) return; ended = true;
    handoff();
    ov.style.transition = 'opacity .28s cubic-bezier(.16,1,.3,1)'; ov.style.opacity = '0';
    setTimeout(() => { ov.hidden = true; }, 300);
    try { sessionStorage.setItem('sb-intro', '1'); } catch {}
    removeEventListener('keydown', end); removeEventListener('wheel', end); removeEventListener('touchstart', end); removeEventListener('pointerdown', end);
  };
  addEventListener('keydown', end, { once: true }); addEventListener('wheel', end, { once: true, passive: true });
  addEventListener('touchstart', end, { once: true, passive: true }); addEventListener('pointerdown', end, { once: true });
  const go = () => {
    S = buildIntro(svg, rects());
    box.style.visibility = 'hidden';
    const tick = (now) => {
      if (!start) start = now;
      const t = (now - start) / 1000;
      if (ended) { box.style.visibility = ''; return; }
      frame(S, Math.min(t, T_END));
      if (t >= T_END - 0.35 && !handed) { box.style.visibility = ''; handoff(); }
      if (t >= T_END) { end(); box.style.visibility = ''; return; }
      requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  };
  // test hook: render any frame on demand
  window.__introFrame = (t) => { if (!S) S = buildIntro(svg, rects()); ov.hidden = false; frame(S, t); };
  if (/[?&]introstrip/.test(location.search)) return;
  Promise.race([document.fonts.ready, new Promise((r) => setTimeout(r, 600))]).then(go);
}
