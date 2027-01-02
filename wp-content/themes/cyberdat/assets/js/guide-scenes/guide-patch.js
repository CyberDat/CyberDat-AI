/* The pictures of the guide /guides/cvss-epss-kev-patch-first/. */
(() => {
  'use strict';
  const S = self.CyberDatScene;
  if (!S?.parts) return;
  const { ease, smooth, hash, CY, RE, YE, BL } = S, { HEAD, MONO, tall, tag, stand, glass } = S.parts;
  const OR = '255,160,70', SL = '120,160,190';

  /* ---------- 1. every block is a hundred flaws ---------- */
  S.scenes.blocks = () => {
    // flaws published in 2026 with a CVSS score: 120,129. Score 7 or more: 63,815. In the KEV or EPSS 10% or more: 634, 84 of them with a score below 7
    const ALL = 1201, HIGH = 638, seat = {};
    const plan = (nx) => {
      const nz = Math.ceil(ALL / nx), o = []; for (let j = 0; j < nz; j++) for (let i = 0; i < nx; i++) if (o.length < ALL) o.push({ i, j, r: hash(i * 7 + 3, j * 5 + 1) });
      [...o].sort((a, b) => a.r - b.r).forEach((b, n) => { b.high = n < HIGH; });
      const want = [[0.16, 0.3, 1], [0.34, 0.72, 1], [0.5, 0.36, 1], [0.63, 0.78, 1], [0.8, 0.28, 1], [0.87, 0.62, 0]];
      want.forEach((w) => { let best = null, d = 9; o.forEach((b) => { if (b.hot || b.high !== !!w[2]) return; const e = Math.hypot((b.i / nx - w[0]) * 2, b.j / nz - w[1]); if (e < d) { d = e; best = b; } }); best.hot = true; });
      return { nx, nz, rows: [...Array(nz)].map((_, j) => o.filter((b) => b.j === j)) };
    };
    const d = (g, t) => {
      const c = g.c, T = tall(g), L = (seat[T] ||= plan(T ? 25 : 49)), st = T ? 0.098 : 0.128, Y = T ? -0.35 : -0.55, loop = t % 14, back = 1 - smooth((loop - 13) / 0.9), k = smooth(t / 0.5), w = st * 0.4;
      g.dust(t);
      g.cam((T ? 0.1 : 0.15) + Math.sin(t * 0.16) * 0.04, T ? 0.86 : 0.54);
      const X = (i) => (i - (L.nx - 1) / 2) * st, Z = (j) => ((L.nz - 1) / 2 - j) * st;
      { const m = g.p(0, Y, 0); g.add(); c.save(); c.translate(m[0], m[1]); c.scale(1, 0.5); g.glow(0, 0, g.S * (T ? 2.1 : 3.6), CY, 0.2 * k); c.restore(); g.over(); }
      const rise = (b) => ease((loop - 1.2 - (b.i / L.nx) * 1.9 - b.r * 0.35) / 0.7) * back, up = (b) => ease((loop - 5.2 - (b.i / L.nx) * 1.1) / 0.8) * back;
      const quad = (q) => { c.moveTo(q[0][0], q[0][1]); c.lineTo(q[1][0], q[1][1]); c.lineTo(q[2][0], q[2][1]); c.lineTo(q[3][0], q[3][1]); c.closePath(); };
      const tops = []; const dim = 1 - 0.45 * smooth((loop - 5) / 1) * back;
      for (const row of L.rows) {
        const low = [], hi = [], front = [], side = [];
        for (const b of row) {
          const x = X(b.i), z = Z(b.j), h = b.high ? 0.17 * rise(b) + 0.012 * Math.sin(t * 2 + b.i * 0.5 + b.j * 0.4) * rise(b) : 0, y = Y + h;
          const q = [g.p(x - w, y, z - w), g.p(x + w, y, z - w), g.p(x + w, y, z + w), g.p(x - w, y, z + w)];
          (h > 0.01 ? hi : low).push(q);
          if (h > 0.01) { const a = g.p(x - w, Y, z - w), e = g.p(x + w, Y, z - w), f = g.p(x + w, Y, z + w), s = g.p(x - w, Y, z + w); front.push([a, e, q[1], q[0]]); if (q[1][0] > q[2][0] + 0.01) side.push([s, a, q[0], q[3]]); else side.push([e, f, q[2], q[1]]); }
          if (b.hot) tops.push({ x, y, z, b });
        }
        const put = (a, col, al) => { if (!a.length) return; c.beginPath(); a.forEach(quad); c.fillStyle = `rgba(${col},${al * k})`; c.fill(); };
        put(low, '46,92,122', 0.62); put(side, '4,60,84', 0.95 * dim + 0.05); put(front, '6,96,124', dim); put(hi, '0,196,224', 0.95 * dim);
        for (const o of tops.splice(0)) {
          const u = up(o.b); if (u < 0.01) continue; const H = (T ? 0.72 : 0.95) * u * (0.86 + 0.28 * hash(o.b.i, o.b.j)), m = g.p(o.x, o.y + H * 0.6, o.z);
          g.add(); g.glow(m[0], m[1], g.S * 0.42, RE, 0.5 * u); g.over();
          const P = g.box(o.x, o.y, o.z, st * 1.15, H, st * 1.15, 0, [200, 48, 44], '255,150,130', k); const q = P(0, 1, 0); g.add(); g.glow(q[0], q[1], 16 + 7 * Math.sin(t * 4 + o.b.i), '255,120,96', 0.95 * u); g.over();
        }
      }
      const a1 = k, a2 = smooth((loop - 2.6) / 0.6) * back, a3 = smooth((loop - 6.2) / 0.6) * back;
      const num = (n, s, x, col, a) => { const px = T ? Math.round(g.W * 0.074) : Math.round(g.S * 0.34), y = T ? g.H - 40 : g.H - 54; g.txt(n, x, y, col, a, HEAD(px), 'center'); s.forEach((l, i) => g.txt(l, x, y + (T ? 16 : 21) + i * 14, '#d5e4f3', a, MONO(T ? 10.5 : 14), 'center')); };
      const xs = T ? [0.19, 0.53, 0.84] : [0.2, 0.5, 0.8];
      num('120,129', T ? ['new flaws'] : ['new flaws with a score'], g.W * xs[0], '#f7f9fc', a1); num('63,815', T ? ['score 7+'] : ['score 7 or higher'], g.W * xs[1], '#5fe6fb', a2); num('634', T ? ['attacked', 'or 10% risk'] : ['attacked, or a 10% risk of it'], g.W * xs[2], '#ff8d80', a3);
      const key = '1 block = 100 flaws'; g.txt(key, T ? g.W / 2 : g.W - 24, T ? 24 : 34, '#a6bdd5', k, MONO(T ? 12 : 14), T ? 'center' : 'right');
    };
    d.place = (g) => { g.F = 9; const T = tall(g); g.S = T ? Math.min(g.W / 2.95, g.H / 4.75) : Math.min(g.H / 3.6, g.W / 7.35); g.CX = g.W * 0.5; g.CY = T ? g.H * 0.415 : g.H * 0.375; };
    return d;
  };

  /* ---------- 2. a ten that waits, a four that does not ---------- */
  S.scenes.pair = () => {
    const A = { name: 'Android phones', id: 'CVE-2026-0081', v: [1, 0.0015, 0], s: ['10', '0.1%', 'no'], when: 'next upgrade', col: SL, tone: '#b9d6ea' }, B = { name: 'Windows computers', id: 'CVE-2026-32202', v: [0.43, 0.77, 1], s: ['4.3', '77%', 'yes'], when: '14 days', col: RE, tone: '#ff8d80' }, names = ['CVSS', 'EPSS', 'KEV'], cs = [CY, YE, RE], tn = ['#7be8ff', '#ffd24a', '#ff8d80'];
    const d = (g, t) => {
      const c = g.c, T = tall(g), loop = t % 12, fill = loop < 11.2 ? 1 : 1 - smooth((loop - 11.2) / 0.7), H = T ? 1.15 : 1.55, W = T ? 0.5 : 0.5, gap = T ? 0.78 : 0.82;
      g.dust(t);
      g.cam(Math.sin(t * 0.2) * 0.09, T ? 0.2 : 0.2);
      g.floor(T ? -2.72 : -1.02, t, BL, 30, 16, 0.3);
      const group = (G, n, x, y) => {
        const k = smooth((t - 0.1 - n * 0.3) / 0.7); stand(g, x, y, 0, T ? 1.2 : 1.32, G.col, k, t, true);
        G.v.forEach((v, i) => {
          const X = x + (i - 1) * gap, lv = v * ease((loop - 0.5 - i * 0.5 - n * 0.25) / 1.1) * fill, hot = lv > 0.3, col = cs[i];
          const m = g.p(X, y + (H * lv) / 2, 0); if (hot) { g.add(); g.glow(m[0], m[1], g.S * 0.62, col, 0.34 * k); g.over(); }
          glass(g, X, y + 0.02, 0, W, H, W, 0, lv > 0.01 ? col : SL, k * (lv > 0.01 ? 1 : 0.7), () => {
            if (lv < 0.004) return; const q = col.split(',').map((u) => u * 0.62 + 8), h = Math.max(0.02, H * lv), P = g.box(X, y + 0.03, 0, W * 0.84, h, W * 0.84, 0, q, col, 0.95 * k);
            g.add(); for (let j = 0; j < 5; j++) { const u = (t * 0.28 + j / 5 + i * 0.13) % 1; if (h < 0.1) break; const r = P(hash(j, i + n) * 1.4 - 0.7, u, -1); g.glow(r[0], r[1], 5, '255,255,255', 0.5 * Math.sin(u * Math.PI)); } const r = P(0, 1, 0); g.glow(r[0], r[1], g.S * 0.24, col, 0.7 * k); g.over();
          });
          const up = g.p(X, y + H + 0.13, 0), lo = g.p(X, y, -0.5), a = k * smooth((loop - 1 - i * 0.5 - n * 0.25) / 0.5) * fill;
          g.txt(G.s[i], up[0], up[1], v < 0.01 ? '#b9d6ea' : tn[i], a, HEAD(Math.round(g.S * (T ? 0.25 : 0.27))), 'center'); g.txt(names[i], lo[0], lo[1] + (T ? 15 : 20), '#d5e4f3', k, MONO(T ? 12 : 15, 600), 'center');
        });
        const top = g.p(x, y + H, 0), low = g.p(x, y, -0.5), a = k * smooth((loop - 3.2) / 0.6) * fill;
        if (T) { tag(g, [[G.name, '#f7f9fc']], g.W / 2, top[1] - g.S * 0.5, G.col, k, 13); tag(g, [['patch: ', '#d5e4f3'], [G.when, G.tone]], g.W / 2, low[1] + 41, G.col, a, 13); }
        else { tag(g, [[G.name, '#f7f9fc'], ['  ' + G.id, '#a6bdd5']], top[0], top[1] - g.S * 0.5, G.col, k, g.W < 1000 ? 12 : 15); tag(g, [['patch: ', '#d5e4f3'], [G.when, G.tone]], low[0], low[1] + 56, G.col, a, g.W < 1000 ? 14 : 18); }
      };
      if (T) { group(A, 0, 0, 0.72); group(B, 1, 0, -2.16); } else { group(A, 0, -1.72, -0.98); group(B, 1, 1.72, -0.98); }
    };
    d.place = (g) => { g.F = 9; const T = tall(g); g.S = T ? Math.min(g.W / 2.75, g.H / 6.05) : Math.min(g.H / 3.2, g.W / 6.5); g.CX = g.W * 0.5; g.CY = T ? g.H * 0.48 : g.H * 0.47; };
    return d;
  };

  /* ---------- 3. CISA's sixteen deadlines ---------- */
  S.scenes.towers = () => {
    const D = [[3, 3, 3, 60], [3, 14, 14, 60], [3, 14, 14, 0], [14, 60, 14, 0]]; // rows: both, automatic, total control, neither; columns: public KEV, public, inside KEV, inside
    const hh = { 3: 1.25, 14: 0.66, 60: 0.27, 0: 0.05 }, cc = { 3: RE, 14: YE, 60: CY, 0: SL }, tt = { 3: '#ff8d80', 14: '#ffd24a', 60: '#7be8ff', 0: '#b9d6ea' };
    const d = (g, t) => {
      const c = g.c, T = tall(g), Y = T ? -0.75 : -0.85, sx = T ? 0.62 : 0.98, sz = T ? 1.25 : 0.84, w = T ? 0.42 : 0.56, k = smooth(t / 0.6), loop = t % 13, out = 1 - smooth((loop - 12.2) / 0.7), K = T ? 0.44 : 1;
      g.dust(t);
      g.cam(T ? 0.03 + Math.sin(t * 0.18) * 0.03 : 0.3 + Math.sin(t * 0.18) * 0.05, T ? 0.9 : 0.44);
      g.floor(Y - 0.03, t, BL, 30, 18, 0.3);
      const x = (i) => (i - 1.5) * sx + (T ? 0 : -0.25), z = (j) => (1.5 - j) * sz;
      // the plates of the rows and columns
      for (let j = 0; j < 4; j++) { const q = [g.p(x(0) - sx * 0.46, Y, z(j) - sz * 0.42), g.p(x(3) + sx * 0.46, Y, z(j) - sz * 0.42), g.p(x(3) + sx * 0.46, Y, z(j) + sz * 0.42), g.p(x(0) - sx * 0.46, Y, z(j) + sz * 0.42)]; g.path(q, 1); g.fi('10,44,66', 0.5 * k); g.st(BL, 0.4 * k, 1); }
      const pick = Math.floor(((t * 0.55) % 4));
      const labels = [];
      for (let j = 0; j < 4; j++) for (const i of (T ? [0, 1, 2, 3] : [3, 2, 1, 0])) {
        const v = D[j][i], grow = ease((loop - 0.4 - (i + j) * 0.22) / 0.9) * out, h = Math.max(0.02, hh[v] * K * grow), col = cc[v], q = col.split(',').map((u) => u * (v ? 0.5 : 0.28) + 8), hot = i === pick ? 0.5 + 0.5 * Math.sin(((t * 0.55) % 1) * Math.PI) : 0;
        const m = g.p(x(i), Y + h * 0.6, z(j)); g.add(); g.glow(m[0], m[1], g.S * (0.5 + 0.18 * hh[v]), col, ((v === 3 ? 0.42 : v ? 0.24 : 0.1) + 0.14 * hot) * k); g.over();
        const P = g.box(x(i), Y, z(j), w, h, w, 0, q, col, k);
        if (v && grow > 0.9) { g.add(); for (let s = 0; s < 3; s++) { const u = (t * (v === 3 ? 0.55 : 0.25) + s / 3 + i * 0.2) % 1, r = P(-0.8 + 0.8 * s, u, -1); g.glow(r[0], r[1], T ? 4 : 6, col, 0.8 * Math.sin(u * Math.PI)); } g.over(); }
        const top = [P(-1, 1, -1), P(1, 1, -1), P(1, 1, 1), P(-1, 1, 1)]; g.neon(top, col, (0.8 + 0.2 * hot) * k, 1.5, 1);
        const r = P(0, 1, 0); labels.push([v, r, smooth((grow - 0.7) / 0.3) * k]);
        if (v) g.txt(String(v), r[0], r[1] + g.S * (T ? 0.05 : 0.06), '#ffffff', smooth((grow - 0.7) / 0.3) * k, HEAD(Math.round(g.S * (T ? 0.2 : 0.23))), 'center'); else g.txt('later', r[0], r[1] + 4, '#cfe3f2', smooth((grow - 0.7) / 0.3) * k, MONO(T ? 10 : 13, 600), 'center');
      }
      // names
      const col = [['public', 'in the KEV'], ['public', 'not in the KEV'], ['inside', 'in the KEV'], ['inside', 'not in the KEV']], row = [['attack can be automated,', 'gives total control'], ['attack can be automated'], ['gives total control'], ['neither']];
      const small = g.W < 1000;
      for (let i = 0; i < 4; i++) { const q = g.p(x(i), Y, z(3) - sz * (T ? 0.44 : 0.5)); const s = T ? [col[i][0], i % 2 ? '' : 'KEV'] : col[i]; s.forEach((l, n) => l && g.txt(l, q[0], q[1] + (T ? 16 : 22) + n * (T ? 15 : 19), n ? '#a6bdd5' : '#f7f9fc', k, MONO(T ? 12 : small ? 11 : 14, n ? 500 : 600), 'center')); }
      for (let j = 0; j < 4; j++) {
        if (T) { const q = g.p(x(0) - sx * 0.38, Y, z(j) - 0.47); g.txt(['automatic + total control', 'automatic', 'total control', 'neither'][j], q[0], q[1], '#d5e4f3', k, MONO(11, 600), 'left'); } else { const q = g.p(x(3) + sx * 0.56, Y, z(j)); row[j].forEach((l, n) => g.txt(l, q[0] + 6, q[1] + 4 + (n - (row[j].length - 1) / 2) * 17, '#d5e4f3', k, MONO(small ? 11 : 14, 600), 'left')); }
      }
      g.txt('days to fix', T ? g.W / 2 : 26, T ? 26 : 36, '#a6bdd5', k, MONO(T ? 13 : 15), T ? 'center' : 'left');
    };
    d.place = (g) => { g.F = 9; const T = tall(g); g.S = T ? Math.min(g.W / 2.95, g.H / 5.5) : Math.min(g.H / 3.72, g.W / 6.8); g.CX = T ? g.W * 0.5 : g.W * 0.43; g.CY = T ? g.H * 0.43 : g.H * 0.39; };
    return d;
  };
})();
