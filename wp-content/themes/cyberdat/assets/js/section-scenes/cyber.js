/* Cybersecurity and the tile Vulnerabilities: servers behind a shield of hexagons, one breach, one update. data.cve: the number of a published story, or nothing */
(() => {
  'use strict';
  const S = self.CyberDatScene;
  if (!S) return;
  const { TAU, clamp, ease, mix, smooth, hash, CY, RE, YE, TE, WH } = S;

  S.scenes.cyber = (data, tile) => {
    const breach = data.cve ? data.cve + ' exploited' : 'Vulnerability exploited';
    const R = 1.42,
      s = 0.112,
      A0 = 0.62,
      cells = [],
      pos = (u, v, r = R) => [r * Math.cos(v) * Math.cos(A0 + u), r * Math.sin(v), -r * Math.cos(v) * Math.sin(A0 + u)];
    for (let r = -7; r <= 7; r++)
      for (let q = -9; q <= 9; q++) {
        const u = (q + (r & 1 ? 0.5 : 0)) * s * 1.732,
          v = r * s * 1.5;
        if ((u / 1.22) ** 2 + (v / 0.86) ** 2 > 1) continue;
        cells.push({
          u,
          v,
          c: pos(u, v),
          h: [...Array(6)].map((_, i) => {
            const a = ((i * 60 + 30) * Math.PI) / 180;
            return pos(u + (s * 0.9 * Math.cos(a)) / Math.cos(v), v + s * 0.9 * Math.sin(a));
          }),
          e: (u / 1.22) ** 2 + (v / 0.86) ** 2,
        });
      }
    const face = cells.map((x, i) => i).filter((i) => cells[i].u < 0.45 && cells[i].u > -0.9 && Math.abs(cells[i].v) < 0.62);
    const near = (u, v) => cells.reduce((b, x) => ((x.u - u) ** 2 + (x.v - v) ** 2 < (b.u - u) ** 2 + (b.v - v) ** 2 ? x : b));
    const hole = near(-0.08, 0.2),
      dist = (a, b) => Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2]);
    const NA = tile ? 4 : 15,
      racks = [
        [0.42, 0.5, 1.02],
        [-0.5, 0.32, 1.18],
        [0, -0.22, 1.36],
      ];
    const d = (g, t) => {
      const c = g.c,
        k = ease(t / 2),
        T = 9.5,
        b = (t + T - 2.4) % T,
        live = t > 2.4;
      g.dust(t);
      g.cam(-0.06 + Math.sin(t * 0.22) * 0.07, 0.2);
      const br = live ? smooth((b - 0.9) / 0.25) * (1 - smooth((b - 5) / 0.9)) : 0,
        patch = live ? smooth((b - 4.1) / 0.8) * (1 - smooth((b - 6.2) / 0.8)) : 0,
        wave = live && b > 5 ? b - 5 : -1;
      if (!tile) {
        g.floor(-0.86, t);
        [
          [0.95, 0.5],
          [1.15, 0.8],
          [1.7, 0.35],
          [1.78, 0.2],
        ].forEach(([r, a], i) => {
          g.path(g.ring(r * k, -0.86));
          g.st(i === 1 && br > 0.1 ? RE : CY, a * k, i === 1 ? 1.8 : 1);
        });
        for (let i = 0; i < 72; i++) {
          const a = (i / 72) * TAU + t * 0.08,
            q = g.p(Math.cos(a) * 1.42, -0.86, Math.sin(a) * 1.42),
            m = g.p(Math.cos(a) * (i % 6 ? 1.48 : 1.56), -0.86, Math.sin(a) * (i % 6 ? 1.48 : 1.56));
          g.path([q, m]);
          g.st(CY, 0.5 * k, 1.2);
        }
        racks.forEach(([x, z, h], n) => {
          const y = -0.86,
            rise = ease((t - 0.2 - n * 0.15) / 1.1),
            P = g.box(x, y, z, 0.46, h * rise + 0.01, 0.5, 0.5, [13, 42, 66], br > 0.3 ? '214,110,120' : '74,190,226');
          if (rise < 0.98) return;
          const rows = 9;
          for (let r = 0; r < rows; r++) {
            const v = (r + 0.5) / rows,
              o = 0.34 / rows;
            g.path([P(-0.86, v - o, -1), P(0.86, v - o, -1), P(0.86, v + o, -1), P(-0.86, v + o, -1)], 1);
            c.fillStyle = 'rgba(3,14,26,.9)';
            c.fill();
            g.st('90,190,225', 0.35, 0.8);
            for (let l = 0; l < 3; l++) {
              const q = P(-0.7 + l * 0.16, v, -1),
                on = hash(r * 9 + l + n * 50, ((t * 3.2) | 0) + l) > 0.35;
              g.add();
              g.glow(q[0], q[1], on ? 4.6 : 2.2, br > 0.3 && hash(r, n) < br ? RE : l ? TE : CY, on ? 1 : 0.4);
              g.over();
            }
            const act = 0.15 + 0.85 * Math.abs(Math.sin(t * (1 + hash(r, n)) + r * 2 + n));
            g.path([P(-0.12, v, -1), P(-0.12 + 0.9 * act, v, -1)]);
            g.st(br > 0.3 ? RE : CY, 0.75, 2.2);
          }
        });
        g.add();
        const m = g.p(0, -0.2, 0);
        g.glow(m[0], m[1], g.S * 1.25, br > 0.2 ? RE : CY, 0.13 + 0.06 * Math.sin(t * 2) + br * 0.12);
        g.over();
      }
      const hits = [];
      for (let i = 0; i < NA; i++) {
        const per = 2.4 + hash(i, 1) * 2.2,
          ph = hash(i, 2) * per,
          n = Math.floor((t + ph) / per),
          a = (t + ph) % per,
          cell = cells[face[(hash(i + n * 31, 7) * face.length) | 0]];
        hits.push({ a: a - 1.15, cell, n, i });
      }
      const beam = () => {
        if (br <= 0 || tile) return;
        const f = (m) => {
          const h = hole.c;
          return g.p(mix(h[0], 0, m), mix(h[1], -0.1, m) + Math.sin(m * 22 + t * 14) * 0.03 * Math.sin(m * 3.1), mix(h[2], -0.3, m));
        };
        const pts = [...Array(25)].map((_, i) => f((i / 24) * smooth((b - 1) / 0.5)));
        g.add();
        g.neon(pts, RE, br, 2);
        for (let i = 0; i < 5; i++) {
          const q = f((t * 0.9 + i / 5) % 1);
          g.glow(q[0], q[1], 9, RE, br);
        }
        g.over();
      };
      const paint = (front) => {
        for (const x of cells) {
          const n = (x.c[2] * 0.98 - x.c[1] * -0.2 * 0) / R;
          if (x.c[2] < 0.05 !== front) continue;
          const born = clamp(t * 0.95 - (x.u + 1.22) * 0.45 - hash((x.u * 99) | 0, (x.v * 99) | 0) * 0.35);
          if (born <= 0) continue;
          let e = 0;
          for (const h of hits)
            if (h.a > 0 && h.a < 1.3 && t > 1.6) {
              const D = dist(x.c, h.cell.c);
              e += Math.exp(-(((D - h.a * 1.5) / 0.15) ** 2)) * (1 - h.a / 1.3) * 0.75 + (D < 0.01 ? Math.exp(-h.a * 3.2) * 1.4 : 0);
            }
          if (wave >= 0 && wave < 1.8) e += Math.exp(-(((dist(x.c, hole.c) - wave * 1.7) / 0.2) ** 2)) * (1 - wave / 1.8) * 1.1;
          const D = dist(x.c, hole.c),
            bad = br * smooth((0.62 - D) / 0.5),
            isH = x === hole,
            q = x.h.map((v) => {
              const o = 1 + (1 - ease(born)) * 0.9 + (isH ? 0 : bad * 0.05 * Math.sin(t * 20 + x.u * 50));
              return g.p(v[0] * o, v[1] * o, v[2] * o);
            }),
            rim = 0.1 + 0.5 * x.e,
            col = bad > 0.35 ? RE : CY;
          g.path(q, 1);
          if (isH && br > 0.05) {
            g.fi('2,8,16', 0.9 * br);
            g.st(patch > 0.1 ? YE : RE, 1, 2.4);
            if (patch > 0.05) {
              const m = x.h.map((v) => g.p(mix(x.c[0], v[0], patch), mix(x.c[1], v[1], patch), mix(x.c[2], v[2], patch)));
              g.path(m, 1);
              g.fi(YE, 0.75);
              g.st(YE, 1, 1.5);
            }
            continue;
          }
          g.fi(col, (front ? 0.055 + 0.1 * x.e : 0.03) + e * 0.5 + bad * 0.22);
          g.st(e > 0.35 ? WH : col, clamp((front ? 0.32 : 0.14) + rim * 0.55 + e * 0.7 + bad * 0.4) * born, 1 + e * 1.4);
        }
      };
      paint(false);
      beam();
      paint(true);
      g.add();
      const far = Math.max(3.4, ((g.W - g.CX) / g.S) * 1.05);
      for (const h of hits) {
        if (t < 1.6) break;
        const e = h.cell.c;
        if (h.a < 0) {
          const m = (h.a + 1.15) / 1.15,
            z0 = -1.6 + hash(h.i, h.n) * 3.4,
            y0 = -0.5 + hash(h.n, h.i + 5) * 2.1,
            f = (u) => g.p(mix(far, e[0], u), mix(y0, e[1], u) + Math.sin(u * 3.14) * 0.22, mix(z0, e[2], u));
          g.trail(f, m * m * 0.4 + m * 0.6, 0.17, RE, 0.85, 3);
          const q = f(m * m * 0.4 + m * 0.6);
          g.glow(q[0], q[1], 11 * q[2], RE, 1);
        } else if (h.a < 0.7) {
          const q = g.p(...e);
          g.glow(q[0], q[1], 34 * (1 - h.a / 0.7), CY, 1 - h.a / 0.7);
          for (let j = 0; j < 9; j++) {
            const a = hash(j, h.n) * TAU,
              r = h.a * (26 + hash(h.n, j) * 60);
            g.glow(q[0] + Math.cos(a) * r + h.a * 26, q[1] + Math.sin(a) * r + h.a * h.a * 50, 3.4 * (1 - h.a / 0.7), j % 3 ? YE : RE, 1 - h.a / 0.7);
          }
        }
      }
      if (live && b < 1) {
        const e = hole.c,
          f = (u) => g.p(mix(far, e[0], u), mix(1.5, e[1], u), mix(-1.6, e[2], u));
        g.trail(f, b * b, 0.3, RE, 1, 6, 20);
        const q = f(b * b);
        g.glow(q[0], q[1], 30, RE, 1);
      }
      if (live && b >= 0.9 && b < 1.7) {
        const q = g.p(...hole.c),
          a = (b - 0.9) / 0.8;
        g.glow(q[0], q[1], 110 * a + 20, RE, 1 - a);
        for (let j = 0; j < 20; j++) {
          const h = hash(j, 4) * TAU,
            r = a * (50 + hash(4, j) * 90);
          g.glow(q[0] + Math.cos(h) * r, q[1] + Math.sin(h) * r + a * a * 40, 5 * (1 - a), RE, 1 - a);
        }
      }
      g.over();
      if (!tile && live) {
        const q = g.p(...hole.c),
          up = g.mode === 'phone' ? -56 : -92,
          s1 = smooth((b - 1.3) / 0.4) * (1 - smooth((b - 4.3) / 0.3)),
          s2 = smooth((b - 4.6) / 0.3) * (1 - smooth((b - 7.4) / 0.5));
        [
          [s1, RE, breach],
          [s2, YE, 'Update installed, hole closed'],
        ].forEach(([a, col, s]) => {
          if (a > 0.02) {
            g.path([
              [q[0], q[1] - 12],
              [q[0] + 18, q[1] + up + 13],
            ]);
            g.st(col, a, 1.2);
            g.pill(s, q[0] + 18, q[1] + up, col, a, 'center');
          }
        });
      }
    };
    d.place = (g) => {
      g.F = 6.5;
      if (tile) {
        g.S = g.hh * 0.62;
        g.CX = g.W * 0.42;
        g.CY = g.hh * 0.55;
      } else {
        g.S = g.mode === 'phone' ? g.hh * 0.37 : g.hh * 0.415;
        g.CX = g.ax - (g.mode === 'band' ? 46 : 20);
        g.CY = g.hh * (g.mode === 'band' ? 0.56 : 0.55);
      }
    };
    return d;
  };
})();
