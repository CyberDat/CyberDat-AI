/* The tile Investigations: an attack goes from one computer to the next until it is stopped */
(() => {
  'use strict';
  const S = self.CyberDatScene;
  if (!S) return;
  const { mix, smooth, rng, CY, VI, RE } = S;

  S.scenes.spread = () => {
    const r = rng(8),
      N = 54,
      p = [...Array(N)].map((_, i) => {
        const y = 1 - (2 * (i + 0.5)) / N,
          q = Math.sqrt(1 - y * y),
          a = i * 2.39996,
          s = 0.72 + r() * 0.36;
        return [Math.cos(a) * q * s * 1.35, y * s * 0.8, Math.sin(a) * q * s];
      }),
      L = [];
    p.forEach((a, i) =>
      p
        .map((b, j) => [Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2]), j])
        .sort((x, y) => x[0] - y[0])
        .slice(1, 4)
        .forEach(([, j]) => {
          if (!L.some((l) => l[0] === j && l[1] === i)) L.push([i, j]);
        })
    );
    const D = Array(N).fill(99);
    D[6] = 0;
    for (let n = 0; n < N; n++)
      L.forEach(([a, b]) => {
        D[a] = Math.min(D[a], D[b] + 1);
        D[b] = Math.min(D[b], D[a] + 1);
      });
    const d = (g, t) => {
      const T = 9,
        b = t % T,
        wave = (b - 1) * 1.7,
        heal = smooth((b - 7.6) / 1);
      g.cam(t * 0.22, 0.25);
      const q = p.map((v) => g.p(...v)),
        bad = (i) => smooth(wave - D[i]) * (1 - heal);
      L.forEach(([a, b2]) => {
        const m = Math.min(bad(a), bad(b2));
        g.path([q[a], q[b2]]);
        g.st(m > 0.3 ? RE : CY, 0.2 + m * 0.6, 1 + m);
        const u = wave - Math.min(D[a], D[b2]);
        if (u > 0 && u < 1 && D[a] !== D[b2]) {
          const [s, e] = D[a] < D[b2] ? [q[a], q[b2]] : [q[b2], q[a]];
          g.add();
          g.glow(mix(s[0], e[0], u), mix(s[1], e[1], u), 8, RE, 1);
          g.over();
        }
      });
      g.add();
      q.map((v, i) => [v, i])
        .sort((x, y) => y[0][3] - x[0][3])
        .forEach(([v, i]) => {
          const m = bad(i);
          g.glow(v[0], v[1], (i % 7 ? 6 : 11) * v[2] * (1 + m * 0.6), m > 0.3 ? RE : i % 7 ? CY : VI, 0.65 + m * 0.35);
        });
      g.over();
    };
    d.place = (g) => {
      g.F = 5;
      g.CX = g.W / 2;
      g.CY = g.hh * 0.5;
      g.S = g.hh * 0.42;
    };
    return d;
  };
})();
