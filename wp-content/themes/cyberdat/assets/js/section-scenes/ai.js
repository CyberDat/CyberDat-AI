/* AI: a circuit board, a processor and the layers of a model working above it */
(() => {
  'use strict';
  const S = self.CyberDatScene;
  if (!S) return;
  const { TAU, clamp, ease, mix, smooth, rng, hash, CY, VI, WH } = S;

  S.scenes.ai = (data, tile) => {
    const r = rng(11),
      tr = [];
    const N = tile ? 7 : 12;
    for (let s = 0; s < 4; s++)
      for (let i = 0; i < N; i++) {
        const o = (i - (N - 1) / 2) * (1.5 / N),
          a = 0.86,
          l1 = 0.12 + r() * 0.5 + Math.abs(o) * 0.2,
          j = Math.sign(o || 1) * (0.15 + r() * 0.75),
          l2 = 0.4 + r() * (tile ? 0.9 : s % 2 ? 3.6 : 1.5) + (s % 2 && !tile && r() > 0.6 ? 4 : 0),
          p = [
            [a, o],
            [a + l1, o],
            [a + l1 + Math.abs(j), o + j],
            [a + l1 + Math.abs(j) + l2, o + j],
          ];
        if (r() > 0.55) p.push([p[3][0] + 0.3, p[3][1] + 0.3 * Math.sign(j)], [p[3][0] + 0.3 + r() * 1.2, p[3][1] + 0.3 * Math.sign(j)]);
        const w = p.map(
          ([u, v]) =>
            [
              [v, -u],
              [u, v],
              [v, u],
              [-u, v],
            ][s]
        );
        let L = 0;
        const seg = [0];
        for (let q = 1; q < w.length; q++) {
          L += Math.hypot(w[q][0] - w[q - 1][0], w[q][1] - w[q - 1][1]);
          seg.push(L);
        }
        tr.push({ w, seg, L, s, ph: r(), v: 0.7 + r() * 0.9, out: r() > 0.5, c: r() > 0.7 ? VI : CY });
      }
    const at = (x, k) => {
      const l = k * x.L;
      let i = 1;
      while (i < x.seg.length - 1 && x.seg[i] < l) i++;
      const m = (l - x.seg[i - 1]) / (x.seg[i] - x.seg[i - 1]);
      return [mix(x.w[i - 1][0], x.w[i][0], m), mix(x.w[i - 1][1], x.w[i][1], m)];
    };
    const parts = [...Array(tile ? 0 : 26)]
      .map((_, i) => {
        const a = r() * TAU,
          q = 1.35 + r() * 1.6;
        return [Math.cos(a) * q * 1.5, Math.sin(a) * q, 0.08 + r() * 0.16, 0.07 + r() * 0.1, 0.025 + r() * 0.035];
      })
      .sort((a, b) => b[1] - a[1]);
    const LY = 4,
      G = 7,
      say = 'Reading the release notes';
    const d = (g, t) => {
      const c = g.c,
        k = ease(t / 1.6);
      g.dust(t, VI);
      g.cam(0.62 + Math.sin(t * 0.16) * 0.12, 0.56);
      if (!tile) g.floor(-0.02, t, '70,90,170', 30, 14, 0.4);
      for (const x of tr) {
        const q = x.w.map((v) => g.p(v[0], 0, v[1])),
          n = Math.max(2, Math.ceil(q.length * k));
        g.path(q.slice(0, n));
        const f = Math.max(0.12, g.fade(q[Math.min(n - 1, 2)][0]));
        c.lineJoin = 'round';
        g.st('20,70,110', 0.9 * f, 4);
        g.st(x.c === VI ? '112,100,210' : '32,140,176', 0.95 * f, 1.4);
        if (k > 0.95) {
          const e = q[q.length - 1];
          c.beginPath();
          c.ellipse(e[0], e[1], 4.6 * e[2], 2.9 * e[2], 0, 0, TAU);
          c.fillStyle = '#06121f';
          c.fill();
          g.st(x.c, 0.9 * f, 1.4);
        }
      }
      parts.forEach((p) => {
        const q = g.p(p[0], 0, p[1]);
        if (g.fade(q[0]) > 0.4) g.box(p[0], 0, p[1], p[2] * k, p[4] * k + 0.004, p[3] * k, 0, [24, 52, 84], '70,130,170', 0.95);
      });
      g.add();
      for (const x of tr)
        for (let n = 0; n < 2; n++) {
          if (t < 1.2) break;
          let m = ((t * x.v * 0.42) / Math.max(1, x.L * 0.4) + x.ph + n * 0.5) % 1;
          if (!x.out) m = 1 - m;
          const f = (u) => {
            const v = at(x, clamp(u));
            return g.p(v[0], 0, v[1]);
          };
          for (let i = 0; i < 9; i++) {
            const u = m + ((x.out ? -1 : 1) * i * 0.05) / x.L;
            if (u < 0 || u > 1) continue;
            const q = f(u);
            g.glow(q[0], q[1], (i ? 4.4 : 7) * (1 - i / 10) * q[2], x.c, (1 - i / 9) * 0.95 * Math.max(0.1, g.fade(q[0])));
          }
        }
      g.over();
      g.box(0, 0, 0, 1.72 * k, 0.07, 1.72 * k, 0, [14, 40, 62], '0,190,220');
      for (let i = 0; i < 4; i++)
        for (let j = 0; j < N * 2; j++) {
          const o = (j - (N * 2 - 1) / 2) * (1.55 / (N * 2)),
            v = [
              [o, -0.8],
              [0.8, o],
              [o, 0.8],
              [-0.8, o],
            ][i],
            q = g.p(v[0], 0.072, v[1]);
          c.fillStyle = 'rgba(255,214,120,.85)';
          c.fillRect(q[0] - 1.3, q[1] - 0.9, 2.6, 1.8);
        }
      g.box(0, 0.07, 0, 1.06 * k, 0.07, 1.06 * k, 0, [26, 34, 82], VI);
      for (let i = 0; i < 8; i++)
        for (let j = 0; j < 8; j++) {
          const x = (i - 3.5) * 0.12,
            z = (j - 3.5) * 0.12,
            s = 0.05,
            on = hash(i * 8 + j, (t * 2.4) | 0);
          g.path([g.p(x - s, 0.142, z - s), g.p(x + s, 0.142, z - s), g.p(x + s, 0.142, z + s), g.p(x - s, 0.142, z + s)], 1);
          g.fi(on > 0.72 ? CY : VI, 0.14 + on * 0.55);
        }
      g.add();
      const top = 0.14 + LY * 0.36 + 0.1,
        bs = [
          [-0.5, -0.5],
          [0.5, -0.5],
          [0.5, 0.5],
          [-0.5, 0.5],
        ];
      for (const [a, b] of [
        [0, 1],
        [1, 2],
        [3, 0],
        [2, 3],
      ]) {
        const q = [g.p(bs[a][0], 0.14, bs[a][1]), g.p(bs[b][0], 0.14, bs[b][1]), g.p(bs[b][0], top, bs[b][1]), g.p(bs[a][0], top, bs[a][1])],
          gr = c.createLinearGradient(0, q[0][1], 0, q[2][1]);
        gr.addColorStop(0, 'rgba(120,120,255,.22)');
        gr.addColorStop(1, 'rgba(0,217,245,0)');
        g.path(q, 1);
        c.fillStyle = gr;
        c.fill();
      }
      const m = g.p(0, 0.2, 0);
      g.glow(m[0], m[1], g.S * 1.05, VI, 0.3 + 0.07 * Math.sin(t * 3));
      g.over();
      const node = (l, i, j) => [(i - (G - 1) / 2) * 0.15, 0.44 + l * 0.36, (j - (G - 1) / 2) * 0.15],
        act = (l, i, j) => {
          const w = (t * 1.05 - l * 0.36 + hash(i * 7 + j, l) * 0.35) % 2.1;
          return Math.exp(-((w - 0.7) ** 2) * 9) * (0.35 + 0.65 * hash(i * 13 + j * 3 + l * 91, Math.floor((t * 1.05 - l * 0.36) / 2.1)));
        };
      for (let l = 0; l < LY; l++) {
        const s = ease((t - 1 - l * 0.28) / 0.8);
        if (s <= 0) continue;
        const y = 0.44 + l * 0.36,
          z = 0.53 * s,
          col = l % 2 ? VI : CY,
          q = [g.p(-z, y, -z), g.p(z, y, -z), g.p(z, y, z), g.p(-z, y, z)];
        if (l && s > 0.9) {
          g.add();
          for (let n = 0; n < 30; n++) {
            const e = Math.floor((t * 1.05 - l * 0.36) / 2.1),
              a = [(hash(n, e + l * 5) * G) | 0, (hash(n + 40, e + l * 5) * G) | 0],
              b = [(hash(n + 80, e + l) * G) | 0, (hash(n + 120, e + l) * G) | 0],
              w = act(l - 1, ...a) * 1.5;
            if (w < 0.12) continue;
            g.path([g.p(...node(l - 1, ...a)), g.p(...node(l, ...b))]);
            g.st(n % 3 ? CY : VI, clamp(w * 0.75), 1.1);
          }
          g.over();
        }
        g.path(q, 1);
        c.fillStyle = l % 2 ? 'rgba(60,46,140,.42)' : 'rgba(8,70,104,.42)';
        c.fill();
        g.neon([...q, q[0]], col, 0.85 * s, 1.3);
        g.add();
        for (let i = 0; i < G; i++)
          for (let j = 0; j < G; j++) {
            const a = act(l, i, j),
              v = node(l, i, j),
              p = g.p(v[0] * s, v[1], v[2] * s);
            g.glow(p[0], p[1], ((3.6 + a * 9) * g.S) / 150, a > 0.45 ? WH : col, 0.7 + a);
          }
        g.over();
      }
      if (!tile) {
        const o = g.p(0.53, 0.44 + (LY - 1) * 0.36, -0.1),
          n = Math.floor(clamp(((t % 9) - 2.8) / 2.4) * say.length);
        if (t > 2.8 && n > 0) {
          const x = Math.min(o[0] + 36, g.W - 258),
            y = o[1] - 6,
            al = 1 - smooth(((t % 9) - 8.4) / 0.5);
          if (g.mode === 'band') {
            g.path([o, [x, y]]);
            g.st(CY, 0.8 * al, 1.2);
            g.pill(say.slice(0, n) + ((t * 2) % 2 < 1 ? '▌' : ' '), x, y, CY, al);
          }
        }
      }
    };
    d.place = (g) => {
      g.F = 7;
      g.S = tile ? g.hh * 0.4 : g.mode === 'phone' ? g.hh * 0.4 : g.hh * 0.44;
      g.CX = tile ? g.W * 0.5 : g.ax - (g.mode === 'band' ? 56 : 0);
      g.CY = g.hh * (tile ? 0.76 : 0.78);
    };
    return d;
  };
})();
