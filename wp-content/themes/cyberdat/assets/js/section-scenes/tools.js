/* Tools: a shield, and the tools on a turntable around it. data.tools: [name, id of a gradient in the drawing on the card of the tool] */
(() => {
  'use strict';
  const S = self.CyberDatScene;
  if (!S) return;
  const { TAU, ease, mix, smooth, CY, VI, YE, WH, BL } = S;
  /** The drawing already stands on the card of the tool. As a picture of its own it needs its namespace, which the serializer writes. */
  const drawing = (id) => {
    const svg = document.getElementById(id)?.closest('svg');
    return svg ? 'data:image/svg+xml,' + encodeURIComponent(new XMLSerializer().serializeToString(svg)) : '';
  };

  S.scenes.tools = (data) => {
    const w = 300,
      h = 196,
      pics = data.tools.map(({ name, art }) => {
        const s = document.createElement('canvas');
        s.width = w * 1.5;
        s.height = h * 1.5;
        const x = s.getContext('2d');
        x.scale(1.5, 1.5);
        const face = (im) => {
          x.clearRect(0, 0, w, h);
          x.beginPath();
          x.roundRect(1, 1, w - 2, h - 2, 16);
          const b = x.createLinearGradient(0, 0, 0, h);
          b.addColorStop(0, '#0e3550');
          b.addColorStop(1, '#081a2b');
          x.fillStyle = b;
          x.fill();
          x.strokeStyle = '#2a7396';
          x.lineWidth = 2;
          x.stroke();
          if (im) x.drawImage(im, w / 2 - 61, 12, 122, 122);
          x.fillStyle = '#f7f9fc';
          x.textAlign = 'center';
          x.font = '600 25px "Space Grotesk",Inter,sans-serif';
          x.fillText(name, w / 2, 170, 276);
        };
        face();
        const im = new Image();
        im.onload = () => face(im);
        const src = drawing(art);
        if (src) im.src = src;
        return s;
      });
    const N = pics.length,
      out = [],
      bez = (a, b, c, d, n) => {
        for (let i = 1; i <= n; i++) {
          const t = i / n,
            u = 1 - t;
          out.push([0, 1].map((k) => u * u * u * a[k] + 3 * u * u * t * b[k] + 3 * u * t * t * c[k] + t * t * t * d[k]));
        }
      };
    out.push([60, 12], [98, 27], [98, 65]);
    bez([98, 65], [98, 91], [60, 109], [60, 109], 12);
    bez([60, 109], [60, 109], [22, 91], [22, 65], 12);
    out.push([22, 27]);
    const sh = out.map(([x, y]) => [((x - 60) / 50) * 0.76, ((62 - y) / 50) * 0.76]),
      Y0 = 0.22,
      ball = [...Array(520)].map((_, i) => {
        const y = 1 - (2 * (i + 0.5)) / 520,
          q = Math.sqrt(1 - y * y),
          a = i * 2.39996;
        return [Math.cos(a) * q * 1.12, y * 1.02, Math.sin(a) * q * 1.12];
      });
    const d = (g, t) => {
      const c = g.c,
        k = ease(t / 1.6);
      g.dust(t);
      g.cam(Math.sin(t * 0.2) * 0.06, 0.16);
      g.floor(-0.86, t, BL, 34, 16, 0.32);
      [
        [1.06, 0.7, CY, 1.6],
        [1.2, 0.35, CY, 1],
        [1.95, 0.5, VI, 1.4],
        [2.32, 0.25, CY, 1],
      ].forEach(([r, a, col, l]) => {
        g.path(g.ring(r * k, -0.82));
        g.st(col, a * k, l);
      });
      c.beginPath();
      for (let i = 0; i < 96; i++) {
        const a = (i / 96) * TAU - t * 0.06,
          r = i % 8 ? 2.2 : 2.12,
          q = g.p(Math.cos(a) * 2.27, -0.82, Math.sin(a) * 2.27),
          m = g.p(Math.cos(a) * r, -0.82, Math.sin(a) * r);
        c.moveTo(q[0], q[1]);
        c.lineTo(m[0], m[1]);
      }
      g.st(CY, 0.45 * k, 1.1);
      const T = 2.9,
        n = Math.floor(t / T),
        pt = t % T,
        turn = n + smooth((pt - T + 0.85) / 0.85),
        rest = smooth(pt / 0.35) * (1 - smooth((pt - T + 0.95) / 0.3));
      const items = pics
        .map((p, i) => {
          let a = (((i - turn) / N) * TAU) % TAU;
          if (a > Math.PI) a -= TAU;
          if (a < -Math.PI) a += TAU;
          return { p, a, i, z: -Math.cos(a) };
        })
        .sort((a, b) => b.z - a.z);
      const card = (o) => {
        const born = ease((t - 0.3 - Math.abs(o.a) * 0.28) / 0.7);
        if (born <= 0) return;
        const f = (1 - o.z) / 2,
          front = Math.exp(-((o.a / 0.2) ** 2)),
          s = 0.58 * (1 + front * 0.42) * born,
          hh = (s * h) / w,
          psi = Math.sin(o.a) * 0.7,
          x = 1.95 * Math.sin(o.a),
          z = 1.95 * o.z,
          y = -0.46 + front * 0.03 + Math.sin(t * 1.3 + o.i) * 0.012,
          P = (u, v) => g.p(x + Math.cos(psi) * u * s, y + v * hh, z + Math.sin(psi) * u * s),
          al = mix(0.3, 1, smooth(f * 1.25)) * born;
        const m = 5;
        c.globalAlpha = al;
        for (let i = 0; i < m; i++) {
          const A = P(i / m - 0.5, 0.5),
            B = P((i + 1) / m - 0.5, 0.5),
            C = P(i / m - 0.5, -0.5),
            W = o.p.width / m;
          c.save();
          c.transform((B[0] - A[0] + 0.35) / W, (B[1] - A[1]) / W, (C[0] - A[0]) / o.p.height, (C[1] - A[1]) / o.p.height, A[0], A[1]);
          c.drawImage(o.p, W * i, 0, W, o.p.height, 0, 0, W, o.p.height);
          c.restore();
        }
        c.globalAlpha = 1;
        const lo = g.p(x, -0.82, z),
          bt = P(0, -0.5);
        g.path([bt, lo]);
        g.st(front > 0.5 ? YE : CY, 0.35 * al, 1);
        g.add();
        g.glow(lo[0], lo[1], 10, front > 0.5 ? YE : CY, 0.7 * al);
        g.over();
        if (front > 0.3) {
          const q = [P(-0.5, -0.5), P(0.5, -0.5), P(0.5, 0.5), P(-0.5, 0.5)];
          g.add();
          g.neon([...q, q[0]], YE, front * Math.max(0.35, rest), 1.8);
          g.over();
        }
      };
      items.filter((o) => o.z > 0.05).forEach(card);
      const r = Math.sin(t * 0.55) * 0.5,
        cr = Math.cos(r),
        sr = Math.sin(r),
        L = (x, y, z, s = 1) => {
          x *= s * k;
          z *= k;
          return g.p(x * cr + z * sr, Y0 + y * s * k, z * cr - x * sr);
        };
      const cage = (fr) => {
        for (let b = 0; b < 2; b++) {
          c.beginPath();
          for (let i = 0; i < ball.length; i++) {
            const v = ball[i],
              a = t * 0.18,
              x = v[0] * Math.cos(a) + v[2] * Math.sin(a),
              z = v[2] * Math.cos(a) - v[0] * Math.sin(a);
            if (z < 0 !== fr) continue;
            const w = Math.abs(((t * 0.55) % 2.6) - 1.3 - v[1]) < 0.13 ? 1 : 0;
            if (w !== b) continue;
            const q = g.p(x * k, Y0 - 0.02 + v[1] * k, z * k),
              s = b ? 2.4 : 1.5;
            c.rect(q[0] - s / 2, q[1] - s / 2, s, s);
          }
          g.fi(b ? '170,250,255' : CY, (fr ? 0.42 : 0.24) + b * 0.4);
        }
      };
      const m = g.p(0, Y0, 0);
      g.add();
      g.glow(m[0], m[1], g.S * 1.5, CY, 0.24 * k);
      g.glow(m[0], m[1], g.S * 0.9, VI, 0.16 * k);
      g.over();
      cage(false);
      const D = 0.13,
        F = sh.map((v) => L(v[0], v[1], -D)),
        K = sh.map((v) => L(v[0], v[1], D));
      g.path(K, 1);
      c.fillStyle = 'rgba(8,34,54,.9)';
      c.fill();
      g.st(CY, 0.4, 1.2);
      sh.forEach((v, i) => {
        const j = (i + 1) % sh.length,
          q = [F[i], F[j], K[j], K[i]];
        g.path(q, 1);
        const mid = i / sh.length;
        c.fillStyle = `rgba(${mix(12, 56, mid) | 0},${mix(74, 50, mid) | 0},${mix(108, 140, mid) | 0},.95)`;
        c.fill();
      });
      g.path(F, 1);
      const gr = c.createLinearGradient(F[0][0] - g.S * 0.5, F[0][1], F[0][0] + g.S * 0.5, F[14][1]);
      gr.addColorStop(0, '#0f4a6b');
      gr.addColorStop(0.5, '#0a2742');
      gr.addColorStop(1, '#2a2560');
      c.fillStyle = gr;
      c.fill();
      c.save();
      g.path(F, 1);
      c.clip();
      c.beginPath();
      const hs = 0.098;
      for (let a = -6; a <= 6; a++)
        for (let b = -7; b <= 7; b++) {
          const x = (a + (b & 1 ? 0.5 : 0)) * hs * 1.732,
            y = b * hs * 1.5;
          for (let e = 0; e <= 6; e++) {
            const an = ((e * 60 + 30) * Math.PI) / 180,
              q = L(x + Math.cos(an) * hs, y + Math.sin(an) * hs, -D);
            e ? c.lineTo(q[0], q[1]) : c.moveTo(q[0], q[1]);
          }
        }
      g.st(CY, 0.2, 1);
      const sy = (((t * 0.55) % 2.6) - 1.3) * 0.8,
        s0 = L(-0.7, sy, -D),
        s1 = L(0.7, sy, -D),
        s2 = L(0.7, sy + 0.3, -D),
        s3 = L(-0.7, sy + 0.3, -D),
        sg = c.createLinearGradient(0, s0[1], 0, s3[1]);
      sg.addColorStop(0, 'rgba(0,217,245,.5)');
      sg.addColorStop(1, 'rgba(0,217,245,0)');
      g.path([s0, s1, s2, s3], 1);
      c.fillStyle = sg;
      c.fill();
      g.path([s0, s1]);
      g.st(WH, 0.9, 1.6);
      c.restore();
      g.add();
      for (let i = 0; i < F.length; i++) {
        const a = F[i],
          b = F[(i + 1) % F.length],
          col = i < F.length * 0.36 ? '60,190,255' : i < F.length * 0.68 ? VI : CY;
        g.path([a, b]);
        c.lineCap = 'round';
        g.st(col, 0.16, 11);
        g.st(col, 0.35, 5);
        g.st(col, 1, 2);
      }
      g.over();
      g.path(
        sh.map((v) => L(v[0], v[1], -D, 0.8)),
        1
      );
      g.st(CY, 0.45, 1.2);
      const zl = -0.24,
        lk = [];
      for (let i = 0; i <= 16; i++) {
        const a = Math.PI - (i / 16) * Math.PI;
        lk.push(L(Math.cos(a) * 0.135, 0.1 + Math.sin(a) * 0.15, zl));
      }
      lk.unshift(L(-0.135, -0.04, zl));
      lk.push(L(0.135, -0.04, zl));
      g.neon(lk, '150,245,255', 1, 3.4);
      g.box(zl * sr * k, Y0 - 0.3 * k, zl * cr * k, 0.42 * k, 0.31 * k, 0.14 * k, r, [10, 74, 104], CY);
      const kh = L(0, -0.12, zl - 0.08),
        ke = L(0, -0.21, zl - 0.08);
      g.path([kh, ke]);
      g.st('190,252,255', 1, 3.4);
      g.add();
      g.glow(kh[0], kh[1], 15 + 3 * Math.sin(t * 3), CY, 1);
      g.over();
      cage(true);
      g.add();
      for (let i = 0; i < 16; i++) {
        const u = (t * 0.45 + i / 16) % 1,
          e = [mix(Math.sin(i * 2.4) * 0.16, 0, u), mix(-0.3, -0.05, u), mix(-1.8, -0.3, u)],
          q = g.p(...e);
        g.glow(q[0], q[1], 5 * (1 - u * 0.5), i % 3 ? YE : CY, Math.sin(u * 3.14) * 0.8 * rest);
      }
      g.over();
      items.filter((o) => o.z <= 0.05).forEach(card);
    };
    d.place = (g) => {
      g.F = 6;
      g.S = g.mode === 'phone' ? g.hh * 0.335 : g.hh * 0.365;
      g.CX = g.ax - (g.mode === 'band' ? 20 : 0);
      g.CY = g.hh * 0.41;
    };
    return d;
  };
})();
