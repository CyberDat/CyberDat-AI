/* The pictures of the guide /guides/find-infected-computer-wireshark/. */
(() => {
  'use strict';
  const S = self.CyberDatScene;
  if (!S?.parts) return;
  const { clamp, ease, mix, smooth, rng, hash, CY, RE, YE, TE, WH, BL } = S, { MONO, tall, tag } = S.parts;
  const MIN = 60, END = 5138; // the recording lasts 5,138 seconds
  const C2 = [100, 223, 343, 464, 584, 705, 825, 946, 1066, 1187, 1307, 1427, 1548, 1668, 1789, 1909, 2030, 2150, 2271, 2391, 2511, 2632, 2752, 2873, 2993, 3114, 3234, 3355, 3475, 3595, 3716, 3836, 3957, 4077, 4198, 4318, 4439, 4559, 4680, 4800, 4921, 5041];
  const TLS = [102, 104, 165, 226, 288, 349, 410, 471, 532, 593, 655, 716, 777, 838, 900, 961, 1022, 1083, 1145, 1206, 1267, 1328, 1389, 1450, 1511, 1573, 1634, 1695, 1756, 1817, 1878, 1939, 2001, 2062, 2123, 2184, 2245, 2306, 2367, 2429, 2490, 2551, 2612, 2673, 2734, 2795, 2857, 2918, 2979, 3040, 3102, 3163, 3224, 3285, 3346, 3407, 3469, 3530, 3591, 3652, 3713, 3775, 3836, 3897, 3958, 4019, 4080, 4141, 4202, 4264, 4325, 4386, 4447, 4509, 4570, 4631, 4692, 4753, 4815, 4876, 4937, 4999, 5060, 5121];
  const WEB = [8, 9, 10, 11, 21, 22, 32, 34, 35, 38, 39, 40, 42, 51, 52, 53, 54, 56, 57, 59, 60, 77, 78, 87, 90, 101, 103, 137, 139, 144, 147, 178, 179, 180, 238, 274, 389, 500, 525, 600, 601, 603, 604, 606, 716, 770, 771, 772, 889, 891, 899, 908, 958, 959, 1511, 1808, 1919, 1920, 2699, 3876, 3936, 4499];
  const SLOW9 = [...Array(9)].map((_, i) => 104 + i * 60.5), SWITCH = 649;
  const PACKETS = [98724, 2421, 2387, 1079, 803, 773, 460, 444, 392, 320, 287, 255, 230, 209, 141, 126, 124, 110, 107, 101, 97, 95, 94, 88, 87, 76, 73, 67, 63, 60, 59, 56, 53, 52, 51, 50, 48, 47, 46, 43, 42, 42, 42, 40, 39, 38, 38, 37, 37, 37, 36, 35, 34, 31, 31, 27, 26, 26, 25, 24, 24, 23, 23, 22, 22, 22, 22, 22, 22, 21, 21, 21, 21, 20, 20, 20, 19, 19, 18, 15, 14, 12, 11, 6];

  /* ---------- 1. the rhythm of 86 minutes ---------- */
  S.scenes.rhythm = () => {
    const r = rng(8), wall = [...Array(300)].map(() => 0.72 + 0.28 * r());
    const d = (g, t) => {
      const c = g.c, T = tall(g), loop = t % 14, now = loop > 13.3 ? END * (1 - smooth((loop - 13.3) / 0.7)) : END * clamp((loop - 0.3) / 9.6), Y = -0.72, k = smooth(t / 0.7);
      g.dust(t);
      g.cam((T ? 0 : -0.1) + Math.sin(t * 0.18) * 0.05, T ? 0.3 : 0.42);
      g.floor(T ? -2.75 : Y - 0.04, t, BL, 30, 16, 0.3);
      const lanes = [-1.05, -0.3, 0.45, 1.25], lev = [1.42, 0.14, -1.14, -2.42], x0 = T ? -1.27 : -1.72, x1 = T ? 1.27 : 2.72; // a phone has one shelf under the other
      const P = (s, l, h) => (T ? g.p(mix(x0, x1, s / END), lev[l] + h * 1.35, 0) : g.p(mix(x0, x1, s / END), Y + h, lanes[l]));
      const hw = T ? 0.3 : 0.31;
      const edge = (s, l, v) => (T ? g.p(mix(x0, x1, s / END), lev[l], v * hw) : g.p(mix(x0, x1, s / END), Y, lanes[l] + v * hw));
      const cols = [TE, YE, '255,160,70', RE];
      const order = T ? [0, 1, 2, 3] : [3, 2, 1, 0];
      // the minutes
      for (let m = 0; m <= 80; m += 20) { const s = m * MIN, a = T ? g.p(mix(x0, x1, s / END), lev[3], -hw) : g.p(mix(x0, x1, s / END), Y, lanes[0] - 0.42), b = T ? g.p(mix(x0, x1, s / END), lev[3], hw) : g.p(mix(x0, x1, s / END), Y, lanes[3] + 0.42); g.path([a, b]); g.st('120,190,225', 0.24, 1); g.txt(m + (m ? '' : ' min'), a[0], a[1] + 16, '#8fb3cc', k, MONO(T ? 11 : 12), 'center'); }
      for (const l of order) {
        const col = cols[l], q = [edge(0, l, -1), edge(END, l, -1), edge(END, l, 1), edge(0, l, 1)];
        g.path(q, 1); g.fi('10,44,66', 0.55 * k); g.st(col, 0.42 * k, 1);
        const post = (s, h, w, glow) => {
          const a = P(s, l, 0), on1 = s <= now, age = (now - s) / END;
          if (!on1) { g.path([a, P(s, l, 0.05)]); g.st(col, 0.34, w); return; }
          const b = P(s, l, h * (1 + 0.5 * Math.exp(-age * 60)));
          g.path([a, b]); c.lineCap = 'butt'; g.st(col, 0.9, w * a[2]);
          if (glow) { g.add(); g.glow(b[0], b[1], (5 + 16 * Math.exp(-age * 50)) * (T ? 0.8 : 1), col, 0.85); g.over(); }
        };
        if (l === 3) {
          SLOW9.forEach((s) => post(s, 0.5, 2.6, true));
          const step = (END - SWITCH) / 299; // twice a second: the posts become a wall
          for (let i = 0; i < 300; i++) { const s = SWITCH + i * step, a = P(s, l, 0), age = (now - s) / END; if (s > now) { if (i % 4 === 0) { g.path([a, P(s, l, 0.05)]); g.st(col, 0.3, 1.4); } continue; } const b = P(s, l, 0.66 * wall[i] * (1 + 0.07 * Math.sin(t * 7 + i * 1.9)) * (1 + 0.45 * Math.exp(-age * 60))); g.path([a, b]); c.lineCap = 'butt'; g.st(i % 3 ? '232,70,62' : '255,128,110', 0.92, (T ? 1.7 : 2.6) * a[2]); }
          if (now > SWITCH) { g.add(); for (let j = 0; j < 5; j++) { const s = mix(SWITCH, Math.min(now, END), (t * 0.13 + j / 5) % 1), b = P(s, l, 0.62); g.glow(b[0], b[1], T ? 12 : 20, RE, 0.7); } g.over(); }
        } else if (l === 0) WEB.forEach((s, i) => post(s, 0.22 + 0.26 * hash(i, 4), T ? 1.5 : 2.2, i % 3 === 0));
        else (l === 1 ? C2 : TLS).forEach((s) => post(s, l === 1 ? 0.5 : 0.42, l === 1 ? 3 : 2.2, true));
      }
      // now
      if (now > 20 && now < END - 20) { const X = mix(x0, x1, now / END), q = T ? [g.p(X, lev[3], -hw), g.p(X, lev[3], hw), g.p(X, lev[0] + 0.75, hw), g.p(X, lev[0] + 0.75, -hw)] : [g.p(mix(x0, x1, now / END), Y, lanes[0] - 0.36), g.p(mix(x0, x1, now / END), Y, lanes[3] + 0.36), g.p(mix(x0, x1, now / END), Y + 0.85, lanes[3] + 0.36), g.p(mix(x0, x1, now / END), Y + 0.85, lanes[0] - 0.36)]; g.path(q, 1); g.fi(CY, 0.07); g.neon(q, CY, 0.6, 1.2, 1); }
      // names
      const names = T ? [['the browser', ''], ['every 2 minutes', ''], ['every minute', ''], ['every minute, then twice a second', '']] : [['the browser', ''], ['every 2 minutes', ''], ['every minute', ''], ['every minute, then', 'twice a second']];
      names.forEach((n, l) => {
        const tone = ['#7ef0da', '#ffd24a', '#ffb877', '#ff8d80'][l];
        if (T) { const q = g.p(x0, lev[l] + 1, 0); g.txt(n[0], q[0], q[1], tone, k, MONO(13, 600), 'left'); }
        else { const q = g.p(x0 - 0.2, Y, lanes[l]), two = n[1] ? 8 : 0; g.txt(n[0], q[0], q[1] + 4 - two, tone, k, MONO(14, 600), 'right'); if (two) g.txt(n[1], q[0], q[1] + 4 + 10, tone, k, MONO(14, 600), 'right'); }
      });
      const a = smooth((now - SWITCH) / 90), m = P(SWITCH, 3, 0.98);
      if (!T) { g.path([P(SWITCH, 3, 0), m]); g.st(WH, 0.7 * a, 1.3); }
      tag(g, [['16:33:38 ', '#ff8d80'], ['a person takes over?', '#f7f9fc']], T ? g.W / 2 : m[0], T ? g.H - 26 : m[1] - 12, RE, a, T ? 13 : 16);
    };
    d.place = (g) => { g.F = T9(g) ? 9 : 8; const T = tall(g); g.S = T ? Math.min(g.W / 2.85, g.H / 5.75) : Math.min(g.H / 2.8, g.W / 6.2); g.CX = T ? g.W * 0.5 : g.W * 0.48; g.CY = T ? g.H * 0.485 : g.H * 0.45; };
    const T9 = tall;
    return d;
  };

  /* ---------- 2. by size and by rhythm ---------- */
  S.scenes.size = () => {
    const cols = 12, seat = []; // a place for every address, the tower takes four in the middle
    const d = (g, t) => {
      const c = g.c, T = tall(g), Y = T ? -1.35 : -0.95, k = ease(t / 1.6), nx = T ? 7 : cols, step = T ? 0.4 : 0.42, rows = Math.ceil(96 / nx), high = T ? 2.9 : 2.25;
      g.dust(t);
      g.cam((T ? 0.35 : 0.3) + Math.sin(t * 0.17) * 0.07, 0.5);
      g.floor(Y - 0.06, t, BL, 30, 16, 0.3);
      if (!seat[nx]) {
        const free = [], mx = (nx - 1) / 2, mz = (rows - 1) / 2;
        for (let j = 0; j < rows; j++) for (let i = 0; i < nx; i++) { const x = (i - mx) * step, z = (j - mz) * step; if (Math.abs(x) < 0.62 && Math.abs(z) < 0.62) continue; free.push([x, z, hash(i * 31 + 7, j)]); }
        free.sort((a, b) => a[2] - b[2]);
        const y = free.reduce((a, b) => (Math.hypot(b[0] - (T ? 0.8 : 1.47), b[1] + (T ? 1.5 : 0.63)) < Math.hypot(a[0] - (T ? 0.8 : 1.47), a[1] + (T ? 1.5 : 0.63)) ? b : a)), rest = free.filter((f) => f !== y);
        seat[nx] = PACKETS.slice(1).map((n, i) => ({ n, hot: n === 460, x: 0, z: 0, i })); let q = 0; seat[nx].forEach((o) => { const f = o.hot ? y : rest[q++]; if (f) { o.x = f[0]; o.z = f[1]; } });
      }
      const list = [...seat[nx]].sort((a, b) => g.p(b.x, Y, b.z)[3] - g.p(a.x, Y, a.z)[3]);
      const tower = () => {
        const n = 16, h = (high * k) / n; { const m = g.p(0, Y + high * 0.4, 0); g.add(); g.glow(m[0], m[1], g.S * 1.9, RE, 0.3); g.over(); }
        for (let i = 0; i < n; i++) { const w = 0.5 + 0.5 * Math.sin(t * 5 - i * 0.8), P = g.box(0, Y + i * h, 0, 0.84, h * 0.86, 0.84, 0, [96 + 90 * w, 20 + 20 * w, 26 + 16 * w], '255,120,104', 1); g.add(); const q = P((t * 1.7 + i * 0.37) % 2 - 1, 0.5, -1), q2 = P(1, 0.5, (t * 1.3 + i * 0.61) % 2 - 1); g.glow(q[0], q[1], 8, '255,170,140', 0.9); g.glow(q2[0], q2[1], 7, '255,170,140', 0.7); g.over(); }
        const top = [[-1, -1], [1, -1], [1, 1], [-1, 1]].map((v) => g.p(v[0] * 0.42, Y + high * k - (high * k) / n * 0.14, v[1] * 0.42)); g.neon(top, RE, 1, 1.6, 1);
      };
      let drawn = false; const mid = g.p(0, Y, 0)[3], beat = (t % 2.4) / 2.4; let yellow = null;
      for (const o of list) {
        if (!drawn && g.p(o.x, Y, o.z)[3] < mid) { tower(); drawn = true; }
        const h = Math.max(0.03, (o.n / 98724) * high) * k, kick = o.hot ? Math.exp(-beat * 5) : 0;
        if (o.hot) { yellow = o; g.add(); for (let j = 0; j < 2; j++) { const u = beat * 0.5 + j * 0.5; g.path(g.ring(0.2 + u * 1.15, Y + 0.01, 56, o.x, o.z)); g.st(YE, (1 - u) * 0.9, 2.2 * (1 - u) + 0.6); } const m = g.p(o.x, Y, o.z); g.glow(m[0], m[1], g.S * (0.4 + 0.35 * kick), YE, 0.5 + 0.5 * kick); g.over(); }
        g.box(o.x, Y, o.z, 0.27, h + kick * 0.1, 0.27, 0, o.hot ? [170, 128, 30] : [14, 52, 76], o.hot ? YE : '84,176,214', 1);
      }
      if (!drawn) tower();
      const a = g.p(0, Y + high * k, 0), b = g.p(yellow.x, Y, yellow.z), px = T ? 13 : 16;
      tag(g, [['98,724', '#ff8d80'], [' packets', '#f7f9fc']], a[0], a[1] - (T ? 34 : 30), RE, k, px);
      tag(g, [['460', '#ffd24a'], [' packets, every 120.5 seconds', '#f7f9fc']], T ? g.W / 2 : b[0], T ? g.H - 30 : Math.min(b[1] + g.S * 0.52, g.H - 22), YE, k, T ? 12 : 16);
      if (T) { g.path([[b[0], b[1] + 14], [b[0], g.H - 48]]); g.st(YE, 0.6, 1.2); }
    };
    d.place = (g) => { g.F = 9; const T = tall(g); g.S = T ? Math.min(g.W / 3.5, g.H / 5.8) : Math.min(g.H / 3.6, g.W / 6); g.CX = g.W / 2; g.CY = T ? g.H * 0.55 : g.H * 0.5; };
    return d;
  };

  /* ---------- 3. 253 addresses in 59 seconds ---------- */
  S.scenes.sweep = () => {
    const d = (g, t) => {
      const c = g.c, T = tall(g), loop = t % 11, nx = T ? 11 : 22, rows = Math.ceil(254 / nx), step = T ? 0.248 : 0.262, Y = -0.55, k = smooth(t / 0.7);
      const n = 254 * clamp((loop - 0.7) / 7.4) * (1 - smooth((loop - 10.4) / 0.5)), seen = (i) => n > i;
      g.dust(t);
      g.cam((T ? 0.2 : 0.16) + Math.sin(t * 0.18) * 0.06, T ? 0.8 : 0.66);
      g.floor(Y - 0.05, t, BL, 30, 16, 0.3);
      const at = (i) => [((i % nx) - (nx - 1) / 2) * step, ((rows - 1) / 2 - ((i / nx) | 0)) * step * (T ? 1 : 1.06)];
      const cells = [...Array(254)].map((_, i) => { const p = at(i); return { i, x: p[0], z: p[1] }; }).sort((a, b) => g.p(b.x, Y, b.z)[3] - g.p(a.x, Y, a.z)[3]);
      const src = at(100), from = g.p(src[0], Y + 0.42, src[1]);
      for (const o of cells) {
        const own = o.i === 100, yes = o.i < 2 && seen(o.i), fresh = seen(o.i) ? Math.exp(-(n - o.i) * 0.09) : 0, w = step * 0.74;
        if (own) { const m = g.p(o.x, Y, o.z); g.add(); g.glow(m[0], m[1], g.S * 0.55, RE, 0.75); g.over(); g.box(o.x, Y, o.z, w * 1.15, 0.4 * k, w * 1.15, 0, [150, 34, 34], RE, 1); continue; }
        const h = yes ? 0.24 + 0.05 * Math.sin(t * 4) : 0.035 + 0.2 * fresh;
        g.box(o.x, Y, o.z, w, h * k, w, 0, yes ? [176, 132, 30] : [mix(12, 120, fresh), mix(48, 46, fresh), mix(70, 46, fresh)], yes ? YE : fresh > 0.35 ? RE : seen(o.i) ? '120,150,170' : '70,160,200', 1);
        if (yes) { const m = g.p(o.x, Y + 0.25, o.z); g.add(); g.glow(m[0], m[1], g.S * 0.32, YE, 0.8); g.over(); }
      }
      // the questions, and the two answers
      const arc = (i, up) => { const p = at(i), e = g.p(p[0], Y + 0.06, p[1]); return (u) => [mix(from[0], e[0], u), mix(from[1], e[1], u) - Math.sin(u * Math.PI) * g.S * up]; };
      if (n > 0 && n < 254) { g.add(); for (let j = 0; j < 7; j++) { const i = clamp((n | 0) - j * 2, 0, 253); if (i === 100) continue; g.trail(arc(i, 0.5), 1 - j * 0.02, 1, RE, 0.9 - j * 0.12, 2.4, 14); } g.over(); }
      for (const i of [0, 1]) if (seen(i)) { const f = arc(i, 0.5); g.path([...Array(25)].map((_, j) => f(j / 24))); g.st(YE, 0.6, 1.5); const u = 1 - ((t * 0.7 + i * 0.5) % 1), q = f(u); g.add(); g.glow(q[0], q[1], 10, YE, 1); g.over(); }
      const asked = Math.max(0, Math.min(253, Math.floor(n) - (n > 100 ? 1 : 0))), px = T ? 13 : 16, m = g.p(src[0], Y + 0.42, src[1]), a = g.p(at(0)[0], Y, at(0)[1]);
      tag(g, [['10.2.2.101', '#ff8d80']], m[0], m[1] - 20, RE, k, px);
      tag(g, [['two answers', '#ffd24a']], a[0] + (T ? 24 : 10), a[1] - (T ? 44 : g.S * 0.42), YE, smooth((n - 2) / 2), px);
      tag(g, [[String(asked), '#ff8d80'], [' of 253 addresses asked', '#f7f9fc']], g.W / 2, g.H - 28, RE, k, px);
    };
    d.place = (g) => { g.F = 9; const T = tall(g); g.S = T ? Math.min(g.W / 3.55, g.H / 5.6) : Math.min(g.H / 3.35, g.W / 6.75); g.CX = g.W / 2; g.CY = T ? g.H * 0.45 : g.H * 0.41; };
    return d;
  };
})();
