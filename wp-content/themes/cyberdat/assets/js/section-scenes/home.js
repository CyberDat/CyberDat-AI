/* Home: the sources flow into CyberDat, clear stories come out. data.logo: the logo of the header, its symbol is the square on the left */
(() => {
  'use strict';
  const S = self.CyberDatScene;
  if (!S) return;
  const { TAU, clamp, ease, mix, smooth, rng, hash, CY, VI, RE, YE, TE, BL } = S;

  S.scenes.home = (data) => {
    const img = new Image();
    img.src = data.logo;
    const r = rng(21),
      src = [...Array(46)].map((_, i) => ({
        a: -0.5 + r() * TAU * 0.62,
        R: 3 + r() * 5,
        y: 0.2 + r() * 1.9,
        ph: r(),
        v: 0.13 + r() * 0.12,
        c: i % 5 === 0 ? YE : i % 3 ? RE : BL,
      }));
    const names = [
      ['NVD', 2.05, 1.02, -0.4],
      ['CISA KEV', 2.5, 0.42, -0.8],
      ['Vendor advisories', 2.1, -0.12, -1.1],
    ];
    const d = (g, t) => {
      const c = g.c,
        k = ease(t / 2);
      g.dust(t);
      g.cam(0.28 + Math.sin(t * 0.15) * 0.12, 0.4);
      const Y = -0.8;
      const st = 0.215,
        nx = Math.min(54, Math.ceil((g.W / g.S / st) * 0.62)),
        tops = [],
        e = 0.078,
        sg = Math.sign(Math.sin(0.28 + Math.sin(t * 0.15) * 0.12 + g.mx * 0.12)) || 1;
      for (let j = 19; j >= -4; j--) {
        const P3 = () => [new Path2D(), new Path2D(), new Path2D()],
          fr = P3(),
          sd = P3(),
          tp = P3(),
          quad = (p, q) => {
            p.moveTo(q[0][0], q[0][1]);
            for (let i = 1; i < 4; i++) p.lineTo(q[i][0], q[i][1]);
            p.closePath();
          },
          depth = clamp(1.2 - j / 19);
        for (let i = -nx; i <= nx; i++) {
          if (i % 5 === 0 || j % 5 === 0) continue;
          const x = i * st,
            z = j * st,
            D = Math.hypot(x, z);
          if (D < 1.16) continue;
          const n = hash(i + 200, j + 50);
          if (n < 0.12) continue;
          const w = Math.exp(-(((D - ((t * 1.35) % 7)) / 0.42) ** 2)),
            h = (0.03 + n ** 4 * 0.62 * smooth((D - 1) / 1.5) + w * 0.09) * clamp((t * 3 - D) * 0.6);
          if (h <= 0) continue;
          const m = g.p(x, Y + h, z);
          if (m[1] > g.H + 20 || m[0] < -20 || m[0] > g.W + 20) continue;
          const f = g.fade(m[0]) * depth;
          if (f < 0.16) continue;
          const b = f > 0.66 ? 2 : f > 0.4 ? 1 : 0,
            y = Y + h,
            A = g.p(x - e, y, z - e),
            B = g.p(x + e, y, z - e),
            C = g.p(x + e, y, z + e),
            E = g.p(x - e, y, z + e),
            a0 = g.p(x - e, Y, z - e),
            b0 = g.p(x + e, Y, z - e);
          quad(fr[b], [A, B, b0, a0]);
          if (sg > 0) {
            quad(sd[b], [E, A, a0, g.p(x - e, Y, z + e)]);
          } else quad(sd[b], [B, C, g.p(x + e, Y, z + e), b0]);
          quad(tp[b], [A, B, C, E]);
          if (n > 0.88 || w > 0.6) tops.push([m, f * (n > 0.88 ? 0.95 : w * 0.45), n > 0.97 ? YE : n > 0.88 ? VI : CY]);
        }
        for (const b of [0, 1, 2]) {
          c.fillStyle = ['#081d30', '#0b3049', '#0f4766'][b];
          c.fill(fr[b]);
          c.fillStyle = ['#071827', '#09263b', '#0a3049'][b];
          c.fill(sd[b]);
          c.fillStyle = ['#0c3249', '#13566f', '#1f8aa8'][b];
          c.fill(tp[b]);
          c.lineWidth = 0.9;
          c.strokeStyle = ['rgba(50,125,160,.25)', 'rgba(70,170,205,.45)', 'rgba(110,230,250,.75)'][b];
          c.stroke(tp[b]);
        }
      }
      g.add();
      tops.forEach((q) => g.glow(q[0][0], q[0][1], 8, q[2], q[1]));
      g.over();
      const hex = (R, y, rot) =>
        [...Array(7)].map((_, i) => {
          const a = (i * TAU) / 6 + rot;
          return g.p(Math.cos(a) * R, y, Math.sin(a) * R);
        });
      [
        [0.98, Y, 0.5, CY],
        [0.86, Y + 0.06, 0.9, TE],
        [0.74, Y + 0.12, 0.7, VI],
      ].forEach(([R, y, a, col], i) => {
        const q = hex(R * k, y, t * 0.1);
        g.path(q);
        c.fillStyle = 'rgba(8,34,54,.75)';
        c.fill();
        g.neon(q, col, a, 1.6);
      });
      const m = g.p(0, 0.18, 0),
        low = g.p(0, Y + 0.1, 0);
      g.add();
      const gr = c.createLinearGradient(0, low[1], 0, m[1] - g.S * 0.6);
      gr.addColorStop(0, 'rgba(0,217,245,0)');
      gr.addColorStop(0.3, `rgba(0,217,245,${0.3 * k})`);
      gr.addColorStop(1, 'rgba(0,217,245,0)');
      c.fillStyle = gr;
      c.beginPath();
      c.moveTo(low[0] - g.S * 0.66, low[1]);
      c.lineTo(low[0] + g.S * 0.66, low[1]);
      c.lineTo(m[0] + g.S * 0.42, m[1] - g.S * 0.6);
      c.lineTo(m[0] - g.S * 0.42, m[1] - g.S * 0.6);
      c.fill();
      g.glow(m[0], m[1], g.S * 1.35, CY, 0.26 * k);
      g.over();
      const ring = (R, tx, tz, sp, col, front) => {
        const pt = (a) => {
          const x = Math.cos(a) * R,
            z = Math.sin(a) * R;
          return g.p(x, 0.18 + z * tx + x * tz, z);
        };
        for (let i = 0; i < 90; i++) {
          if (i % 15 > 11) continue;
          const a = (i / 90) * TAU + t * sp,
            q = pt(a);
          if (q[3] < 0 !== front) continue;
          g.path([q, pt(a + 0.08)]);
          g.st(col, front ? 0.9 : 0.3, front ? 2 : 1.2);
        }
      };
      ring(1.04 * k, 0.3, 0.3, 0.35, CY, false);
      ring(1.22 * k, 0.1, -0.34, -0.24, VI, false);
      const s = g.S * 1.28 * k * (1 + 0.015 * Math.sin(t * 1.8));
      if (img.complete && img.width) c.drawImage(img, 0, 0, img.height, img.height, m[0] - s / 2, m[1] - s / 2 + Math.sin(t * 1.2) * 3, s, s);
      ring(1.04 * k, 0.3, 0.3, 0.35, CY, true);
      ring(1.22 * k, 0.1, -0.34, -0.24, VI, true);
      g.add();
      src.forEach((x, i) => {
        if (t < 1.2) return;
        const m0 = (t * x.v + x.ph) % 1,
          sx = Math.cos(x.a) * x.R,
          sz = Math.sin(x.a) * x.R * 0.5,
          f = (u) => {
            const e = 1 - (1 - u) ** 1.7,
              sw = (1 - e) * 1.2;
            return g.p(
              mix(sx, Math.cos(x.a + 2.4) * 0.62, e) + Math.sin(e * 3) * 0.2 * sw,
              mix(x.y, 0.18 + Math.sin(x.ph * 9) * 0.28, e) + Math.sin(u * 3.14) * 0.35,
              mix(sz, Math.sin(x.a + 2.4) * 0.62, e)
            );
          },
          q = f(m0),
          al = g.fade(q[0]) * Math.sin(Math.min(1, m0 * 1.05) * 3.14);
        g.trail(f, m0, 0.12, m0 > 0.8 ? CY : x.c, al * 0.85, 2.4, 9);
        g.glow(q[0], q[1], 8 * q[2], m0 > 0.8 ? CY : x.c, al);
      });
      g.over();
      if (g.mode === 'band')
        names.forEach((n, i) => {
          const a = smooth((t - 1.6 - i * 0.3) / 0.6);
          if (a <= 0) return;
          const q = g.p(n[1], n[2], n[3]),
            e = g.p(0.9, 0.3 - 0.2 * i, -0.3),
            f = (u) => [mix(q[0], e[0], u), mix(q[1], e[1], u) - Math.sin(u * 3.14) * 14];
          g.path([...Array(13)].map((_, j) => f(j / 12)));
          g.st(BL, 0.7 * a, 1.2);
          g.add();
          for (let j = 0; j < 2; j++) {
            const p = f((t * 0.5 + j * 0.5 + i * 0.2) % 1);
            g.glow(p[0], p[1], 8, CY, a);
          }
          g.over();
          g.pill(n[0], q[0], q[1], BL, a);
        });
    };
    d.place = (g) => {
      g.F = 6.5;
      g.S = g.mode === 'phone' ? g.hh * 0.37 : g.hh * 0.4;
      g.CX = g.ax - (g.mode === 'band' ? 60 : 0);
      g.CY = g.hh * 0.5;
    };
    return d;
  };
})();
