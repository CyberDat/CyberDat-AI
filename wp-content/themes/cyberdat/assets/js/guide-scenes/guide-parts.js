/* What the pictures of all guides share: letters, labels, stands, glass, sheets, a virus, a disc. Loaded once, before the scenes of a guide. */
(() => {
  'use strict';
  const S = self.CyberDatScene;
  if (!S || S.parts) return;
  const { TAU, clamp, ease, mix, smooth, rng, hash, CY, VI, RE, YE, TE, WH, BL } = S;
  const HEAD = (px, w = 700) => `${w} ${px}px "Space Grotesk",Inter,sans-serif`;
  const MONO = (px, w = 500) => `${w} ${px}px "JetBrains Mono",ui-monospace,monospace`;
  const tall = (g) => g.H > g.W;

  /* ---------- shared parts ---------- */

  /** A label; parts: [text, colour] pairs. */
  const tag = (g, parts, x, y, col, a = 1, px = 15) => {
    if (a < 0.02) return 0;
    const c = g.c, list = typeof parts === 'string' ? [[parts, '#f7f9fc']] : parts;
    c.font = MONO(px);
    const w = list.reduce((n, p) => n + c.measureText(p[0]).width, 0) + 24, h = px + 17, X = clamp(x - w / 2, 8, g.W - w - 8);
    c.globalAlpha = Math.min(1, a);
    c.beginPath(); c.roundRect(X, y - h / 2, w, h, 8);
    c.fillStyle = 'rgba(5,17,30,.94)'; c.fill();
    c.strokeStyle = `rgb(${col})`; c.lineWidth = 1.3; c.stroke();
    c.textAlign = 'left';
    let at = X + 12;
    for (const p of list) { c.fillStyle = p[1]; c.fillText(p[0], at, y + px * 0.35); at += c.measureText(p[0]).width; }
    c.globalAlpha = 1;
    return w;
  };
  /** Draw on a flat face: o the corner, u and v the ends of its sides, in a frame of w by h units. */
  const on = (g, o, u, v, w, h, f) => { const c = g.c; c.save(); c.transform((u[0] - o[0]) / w, (u[1] - o[1]) / w, (v[0] - o[0]) / h, (v[1] - o[1]) / h, o[0], o[1]); f(c); c.restore(); };
  /** Lights on the floor under an object. */
  const stand = (g, x, y, z, r, col, a = 1, t = 0, ticks = true) => {
    const c = g.c, m = g.p(x, y, z);
    g.add(); c.save(); c.translate(m[0], m[1]); c.scale(1, 0.42); g.glow(0, 0, g.S * r * 1.5 * m[2], col, 0.34 * a); c.restore(); g.over();
    g.path(g.ring(r * 0.72, y, 64, x, z), 1); c.fillStyle = `rgba(6,24,40,${0.8 * a})`; c.fill();
    g.neon(g.ring(r * 0.72, y, 64, x, z), col, 0.85 * a, 1.5);
    g.path(g.ring(r, y, 72, x, z)); g.st(col, 0.5 * a, 1.1);
    if (ticks) for (let i = 0; i < 48; i++) {
      const q = (i / 48) * TAU + t * 0.12, e = i % 6 ? 1.05 : 1.11;
      g.path([g.p(x + Math.cos(q) * r, y, z + Math.sin(q) * r), g.p(x + Math.cos(q) * r * e, y, z + Math.sin(q) * r * e)]); g.st(col, 0.5 * a, 1.2);
    }
  };
  /** A glass box: what is inside is drawn between the back and the front. */
  const glass = (g, x, y, z, w, h, d, rot, col, a, inside) => {
    const c = g.c, cr = Math.cos(rot), sr = Math.sin(rot);
    const P = (u, v, q) => { const X = (u * w) / 2, Z = (q * d) / 2; return g.p(x + X * cr + Z * sr, y + v * h, z + Z * cr - X * sr); };
    const faces = [[[-1, 0, -1], [1, 0, -1], [1, 1, -1], [-1, 1, -1]], [[1, 0, -1], [1, 0, 1], [1, 1, 1], [1, 1, -1]], [[-1, 0, 1], [-1, 0, -1], [-1, 1, -1], [-1, 1, 1]], [[1, 0, 1], [-1, 0, 1], [-1, 1, 1], [1, 1, 1]], [[-1, 1, -1], [1, 1, -1], [1, 1, 1], [-1, 1, 1]], [[-1, 0, 1], [1, 0, 1], [1, 0, -1], [-1, 0, -1]]]
      .map((f) => f.map((m) => P(...m)));
    const front = (q) => (q[1][0] - q[0][0]) * (q[2][1] - q[0][1]) - (q[1][1] - q[0][1]) * (q[2][0] - q[0][0]) < 0;
    for (const q of faces) if (!front(q)) { g.path(q, 1); g.fi(col, 0.05 * a); g.st(col, 0.35 * a, 1); }
    inside?.(P);
    for (const q of faces) if (front(q)) {
      const l = c.createLinearGradient(q[0][0], q[0][1], q[2][0], q[2][1]);
      l.addColorStop(0, `rgba(${col},${0.03 * a})`); l.addColorStop(0.5, `rgba(${col},${0.11 * a})`); l.addColorStop(0.56, `rgba(${WH},${0.13 * a})`); l.addColorStop(0.62, `rgba(${col},${0.06 * a})`); l.addColorStop(1, `rgba(${col},${0.1 * a})`);
      g.path(q, 1); c.fillStyle = l; c.fill();
      g.neon(q, col, 0.85 * a, 1.3, 1);
    }
    return P;
  };
  /** A sheet with a folded corner; write(c) fills its front, 200 by 260. */
  const sheet = (g, x, y, z, w, rot, col, a, write) => {
    const h = w * 1.3, d = w * 0.09, c = g.c, cr = Math.cos(rot), sr = Math.sin(rot), f = 0.27;
    const P = (u, v, q) => { const X = u * w, Z = q * d; return g.p(x + X * cr + Z * sr, y + v * h, z + Z * cr - X * sr); };
    const out = [[-0.5, -0.5], [0.5, -0.5], [0.5, 0.5 - f / 1.3], [0.5 - f, 0.5], [-0.5, 0.5]];
    g.path(out.map((m) => P(m[0], m[1], 1)), 1); g.fi('6,30,48', 0.9 * a); g.st(col, 0.5 * a, 1.1);
    out.forEach((m, i) => { const n = out[(i + 1) % out.length]; g.path([P(...m, -1), P(...n, -1), P(...n, 1), P(...m, 1)], 1); g.fi('12,62,86', 0.75 * a); g.st(col, 0.4 * a, 0.9); });
    const face = out.map((m) => P(m[0], m[1], -1)), l = c.createLinearGradient(face[4][0], face[4][1], face[1][0], face[1][1]);
    l.addColorStop(0, `rgba(16,70,98,${0.97 * a})`); l.addColorStop(0.55, `rgba(8,40,62,${0.97 * a})`); l.addColorStop(1, `rgba(14,50,86,${0.97 * a})`);
    g.path(face, 1); c.fillStyle = l; c.fill();
    c.globalAlpha = a;
    on(g, P(-0.5, 0.5, -1), P(0.5, 0.5, -1), P(-0.5, -0.5, -1), 200, 260, write);
    c.globalAlpha = 1;
    g.path([P(0.5 - f, 0.5, -1), P(0.5 - f, 0.5 - f / 1.3, -1.6), P(0.5, 0.5 - f / 1.3, -1)], 1); g.fi('46,150,180', 0.9 * a); g.st(col, a, 1.2);
    g.neon(face, col, a, 1.8, 1);
    return P;
  };
  /** A core with spikes that breathe: malware. */
  const N = 74, GA = 2.39996;
  const spikes = [...Array(N)].map((_, i) => { const y = 1 - (2 * (i + 0.5)) / N, r = Math.sqrt(1 - y * y); return [Math.cos(i * GA) * r, y, Math.sin(i * GA) * r]; });
  const near = spikes.map((a) => spikes.map((b, j) => [Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2]), j]).sort((p, q) => p[0] - q[0]).slice(1, 6).map((m) => m[1]));
  const virus = (g, x, y, z, r, t, a = 1) => {
    const c = g.c, co = Math.cos(t * 0.35), si = Math.sin(t * 0.35), m = g.p(x, y, z), f = clamp((g.S * r) / 62, 0.3, 1.5);
    const at = (v, k) => g.p(x + (v[0] * co + v[2] * si) * k, y + v[1] * k, z + (v[2] * co - v[0] * si) * k);
    g.add(); g.glow(m[0], m[1], g.S * r * 2.7 * m[2], RE, 0.5 * a); g.over();
    { const b = g.S * r * 0.72 * m[2], l = c.createRadialGradient(m[0] - b * 0.35, m[1] - b * 0.4, b * 0.1, m[0], m[1], b); l.addColorStop(0, `rgba(190,44,46,${a})`); l.addColorStop(1, `rgba(58,10,20,${a})`); c.beginPath(); c.arc(m[0], m[1], b, 0, TAU); c.fillStyle = l; c.fill(); }
    const q = spikes.map((v) => at(v, r * 0.74));
    const tri = [];
    spikes.forEach((_, i) => near[i].forEach((j) => near[i].forEach((k) => { if (i < j && j < k && near[j].includes(k)) tri.push([q[i], q[j], q[k], (q[i][3] + q[j][3] + q[k][3]) / 3, i]); })));
    tri.sort((p, n) => n[3] - p[3]).forEach((f) => { const s = clamp(0.5 - (f[3] - m[3]) / (r * 1.5)); g.path(f, 1); c.fillStyle = `rgba(${(70 + s * 120) | 0},${(14 + s * 26) | 0},${(22 + s * 20) | 0},${0.96 * a})`; c.fill(); g.st(RE, (0.25 + 0.6 * s) * a, 1); });
    g.add();
    spikes.forEach((v, i) => {
      if (q[i][3] - m[3] > r * 0.25) return;
      const e = at(v, r * (0.98 + 0.3 * hash(i, 3) + 0.1 * Math.sin(t * 2.6 + i)));
      g.path([q[i], e]); g.st(RE, 0.85 * a, 1.5 * Math.min(1, f + 0.15)); g.glow(e[0], e[1], 7 * f, i % 7 ? RE : YE, a); g.glow(q[i][0], q[i][1], 3.6 * f, RE, 0.7 * a);
    });
    g.over();
  };
  const disc = (g, x, y, z, r, h, fill, col, a) => {
    const c = g.c, A = g.ring(r, y, 40, x, z), B = g.ring(r, y + h, 40, x, z);
    g.path([...A.slice(20, 41), ...B.slice(20, 41).reverse()], 1); c.fillStyle = `rgba(${fill},${a})`; c.fill(); g.st(col, 0.55 * a, 1);
    g.path(B, 1); c.fillStyle = `rgba(${fill.split(',').map((v) => Math.min(255, v * 1.7) | 0).join()},${a})`; c.fill(); g.st(col, 0.95 * a, 1.3);
  };

  S.parts = { HEAD, MONO, tall, tag, on, stand, glass, sheet, virus, disc, GA };
})();
