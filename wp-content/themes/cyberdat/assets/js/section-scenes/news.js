/* News: a curved wall of the newest headlines. data.stories: [title, art, tone, seed, time]; fewer than the wall has places are repeated */
(() => {
  'use strict';
  const S = self.CyberDatScene;
  if (!S) return;
  const { TAU, clamp, ease, mix, smooth, rng, hash, CY, VI, RE, YE } = S;
  /** A headline on two lines of the given width, the rest is an ellipsis. */
  const lines = (x, text, width) => {
    const fits = (s) => x.measureText(s).width <= width,
      cut = (s) => {
        while (s && !fits(s + '…')) s = s.slice(0, -1);
        return s.replace(/[\s,.;:–-]+$/, '') + '…';
      },
      words = text.split(/\s+/).filter(Boolean);
    let first = '';
    while (words.length && fits((first ? first + ' ' : '') + words[0])) first += (first ? ' ' : '') + words.shift();
    if (!first && words.length) return [cut(words[0])];
    const rest = words.join(' ');
    return rest ? [first, fits(rest) ? rest : cut(rest)] : [first];
  };

  S.scenes.news = (data) => {
    const H = data.stories.length ? data.stories : [{ title: '', art: 'bars', tone: 'cyber', seed: 1, time: 0 }],
      TONES = { exploited: RE, ai: VI, cyber: CY };
    const w = 320,
      h = 204,
      art = {
        code: (x, r) => {
          for (let i = 0; i < 9; i++) {
            let X = 22 + ((r() * 3) | 0) * 16;
            for (let j = 0; j < 4; j++) {
              const l = 14 + r() * 46;
              if (X + l > 298) break;
              x.fillStyle = ['#3be0f2', '#9d8cff', '#ff8d80', '#5f86a5'][(r() * 4) | 0];
              x.fillRect(X, 18 + i * 11, l, 5);
              X += l + 8;
            }
          }
          x.fillStyle = 'rgba(255,92,80,.28)';
          x.fillRect(12, 58, 296, 15);
        },
        chip: (x) => {
          x.strokeStyle = '#7d6ff0';
          x.lineWidth = 2;
          for (let i = 0; i < 9; i++) {
            x.strokeRect(118, 22, 84, 84);
            x.beginPath();
            x.moveTo(126 + i * 8.5, 22);
            x.lineTo(126 + i * 8.5, 8);
            x.moveTo(126 + i * 8.5, 106);
            x.lineTo(126 + i * 8.5, 120);
            x.moveTo(118, 30 + i * 8.5);
            x.lineTo(118 - ((i % 3) + 1) * 28, 30 + i * 8.5);
            x.moveTo(202, 30 + i * 8.5);
            x.lineTo(202 + ((i % 3) + 1) * 28, 30 + i * 8.5);
            x.stroke();
          }
          x.fillStyle = '#4d3fc0';
          x.fillRect(134, 38, 52, 52);
          for (let i = 0; i < 16; i++) {
            x.fillStyle = i % 3 ? '#8f80ff' : '#3be0f2';
            x.fillRect(138 + (i % 4) * 12, 42 + (i >> 2) * 12, 8, 8);
          }
        },
        chart: (x, r) => {
          x.strokeStyle = '#1d4a66';
          for (let i = 0; i < 5; i++) {
            x.beginPath();
            x.moveTo(16, 20 + i * 22);
            x.lineTo(304, 20 + i * 22);
            x.stroke();
          }
          ['#3be0f2', '#ff8d80'].forEach((c, n) => {
            x.strokeStyle = c;
            x.lineWidth = 3;
            x.beginPath();
            for (let i = 0; i <= 24; i++) x.lineTo(16 + i * 12, 96 - n * 18 - Math.abs(Math.sin(i * 0.5 + n * 2)) * 30 - r() * 14 - (n && i > 15 && i < 19 ? 26 : 0));
            x.stroke();
          });
        },
        net: (x, r) => {
          const p = [...Array(20)].map(() => [20 + r() * 280, 14 + r() * 102]);
          x.strokeStyle = 'rgba(157,140,255,.6)';
          x.lineWidth = 1.4;
          p.forEach((a, i) =>
            p.forEach((b, j) => {
              if (j > i && Math.hypot(a[0] - b[0], a[1] - b[1]) < 78) {
                x.beginPath();
                x.moveTo(...a);
                x.lineTo(...b);
                x.stroke();
              }
            })
          );
          p.forEach((a, i) => {
            x.fillStyle = i % 4 ? '#b9adff' : '#ffd24a';
            x.beginPath();
            x.arc(a[0], a[1], i % 4 ? 4 : 7, 0, TAU);
            x.fill();
          });
        },
        key: (x) => {
          x.strokeStyle = '#ffd24a';
          x.lineWidth = 9;
          x.beginPath();
          x.arc(112, 62, 28, 0, TAU);
          x.moveTo(140, 62);
          x.lineTo(236, 62);
          x.lineTo(236, 88);
          x.moveTo(208, 62);
          x.lineTo(208, 82);
          x.stroke();
          x.strokeStyle = '#ff5c50';
          x.lineWidth = 4;
          x.beginPath();
          x.moveTo(64, 112);
          x.lineTo(256, 12);
          x.stroke();
        },
        tree: (x) => {
          x.lineWidth = 2;
          x.strokeStyle = '#3be0f2';
          [
            [30, 60, 90, 30],
            [30, 60, 90, 92],
            [104, 30, 180, 16],
            [104, 30, 180, 46],
            [104, 92, 180, 78],
            [104, 92, 180, 110],
            [194, 46, 270, 60],
          ].forEach(([a, b, c, d], i) => {
            x.strokeStyle = i === 6 ? '#ff5c50' : '#3be0f2';
            x.beginPath();
            x.moveTo(a, b);
            x.bezierCurveTo(a + 30, b, c - 30, d, c, d);
            x.stroke();
            x.fillStyle = i === 6 ? '#ff5c50' : '#12455f';
            x.fillRect(c, d - 8, 22, 16);
            x.strokeRect(c, d - 8, 22, 16);
          });
        },
        rack: (x, r) => {
          for (let i = 0; i < 6; i++) {
            x.fillStyle = '#0d3650';
            x.fillRect(64, 12 + i * 18, 192, 14);
            for (let j = 0; j < 14; j++) {
              x.fillStyle = r() > 0.75 ? '#ff5c50' : r() > 0.4 ? '#2ee6c5' : '#1d5a76';
              x.fillRect(72 + j * 9, 17 + i * 18, 5, 5);
            }
            x.fillStyle = '#3be0f2';
            x.fillRect(206, 17 + i * 18, 10 + r() * 34, 4);
          }
        },
        bars: (x, r) => {
          for (let i = 0; i < 17; i++) {
            const q = 14 + r() * 88;
            x.fillStyle = i === 11 ? '#ffd24a' : i % 4 === 3 ? '#ff5c50' : '#1b7f99';
            x.fillRect(18 + i * 17, 118 - q, 11, q);
          }
        },
      };
    const pics = H.map((d) => {
      const s = document.createElement('canvas');
      s.width = w * 1.5;
      s.height = h * 1.5;
      const x = s.getContext('2d');
      x.scale(1.5, 1.5);
      x.beginPath();
      x.roundRect(1, 1, w - 2, h - 2, 14);
      x.fillStyle = '#0a2136';
      x.fill();
      x.save();
      x.clip();
      const b = x.createLinearGradient(0, 0, w, 126);
      b.addColorStop(0, '#0c3049');
      b.addColorStop(1, '#071524');
      x.fillStyle = b;
      x.fillRect(0, 0, w, 126);
      art[d.art](x, rng(d.seed));
      x.restore();
      x.fillStyle = '#f7f9fc';
      x.font = '600 23px "Space Grotesk",Inter,sans-serif';
      lines(x, d.title, 288).forEach((s, i) => x.fillText(s, 16, 155 + i * 28));
      x.fillStyle = `rgb(${TONES[d.tone] || CY})`;
      x.fillRect(16, 125, 54, 4);
      x.strokeStyle = '#2a6a8c';
      x.lineWidth = 2;
      x.beginPath();
      x.roundRect(1, 1, w - 2, h - 2, 14);
      x.stroke();
      return s;
    });
    const step = 0.262,
      R = 4.1,
      pw = 0.98,
      ph = (pw * h) / w,
      rows = 3,
      stride = Math.max(1, Math.ceil(H.length / 3)); // the same story never stands beside or below itself while there are enough
    const d = (g, t) => {
      const c = g.c;
      g.cam(0, 0.05);
      g.dust(t);
      const half = Math.min((2.1 / step) | 0, Math.ceil(Math.asin(clamp((g.W / g.S / R) * 0.62, 0, 0.97)) / step) + 2),
        off = t * 0.022,
        o0 = Math.floor(off / step);
      const quad = (a, y, z0, sc, al, pic, hot) => {
        const x0 = R * Math.sin(a),
          zz = R * Math.cos(a) - R - z0,
          tx = Math.cos(a),
          tz = -Math.sin(a),
          P = (u, v) => g.p(x0 + tx * u * pw * sc, y + v * ph * sc, zz + tz * u * pw * sc);
        const m = P(0, 0);
        if (m[0] < -300 || m[0] > g.W + 300) return;
        const n = hot > 1 ? 6 : 9;
        c.globalAlpha = al;
        for (let i = 0; i < n; i++) {
          const A = P(i / n - 0.5, 0.5),
            B = P((i + 1) / n - 0.5, 0.5),
            C = P(i / n - 0.5, -0.5),
            W = pic.width / n;
          c.save();
          c.transform((B[0] - A[0] + 0.35) / W, (B[1] - A[1]) / W, (C[0] - A[0]) / pic.height, (C[1] - A[1]) / pic.height, A[0], A[1]);
          c.drawImage(pic, W * i, 0, W, pic.height, 0, 0, W, pic.height);
          c.restore();
        }
        c.globalAlpha = 1;
        if (hot > 0.02) {
          const q = [P(-0.5, -0.5), P(0.5, -0.5), P(0.5, 0.5), P(-0.5, 0.5)];
          g.add();
          g.neon([...q, q[0]], hot > 1 ? YE : CY, Math.min(1, hot), 1.8);
          g.over();
        }
        return [P(-0.5, 0.5), P(0.5, -0.5)];
      };
      const T = 3.6,
        n = Math.floor(Math.max(0, t - 1.6) / T),
        pt = Math.max(0, t - 1.6) % T,
        seq = [
          [0, 1],
          [1, 0],
          [-1, 2],
          [0, 2],
          [1, 1],
          [-1, 0],
          [0, 0],
          [1, 2],
          [-1, 1],
        ],
        pick = seq[n % seq.length],
        up = t > 1.6 && data.stories.length ? smooth(pt / 0.6) * (1 - smooth((pt - T + 0.55) / 0.5)) : 0;
      let hot = null;
      const mid = o0;
      for (let i = -half; i <= half; i++) {
        const col = i + mid,
          a = col * step - off;
        for (let r = -1; r <= rows; r++) {
          const y = (1 - r) * (ph + 0.075),
            id = (((col + r * stride) % H.length) + H.length) % H.length,
            born = ease((t - 0.1 - Math.abs(i) * 0.09 - hash(col + 90, r + 9) * 0.5) / 0.8);
          if (born <= 0) continue;
          const sx = g.p(R * Math.sin(a), y, R * Math.cos(a) - R)[0],
            f = g.fade(sx) * (1 - smooth((Math.abs(a) - 0.8) / 0.3)),
            scan = Math.exp(-(((a - (((t * 0.5) % 3.4) - 1.7)) / 0.16) ** 2)),
            me = up > 0 && i === pick[0] && r === pick[1];
          if (me) hot = { a, y, id };
          const al = f * born * (r < 0 || r > 2 ? 0.2 : 0.42 + 0.4 * scan + 0.1 * Math.sin(t * 0.8 + col + r * 2));
          if (al > 0.02) quad(a, y, -(1 - born) * 2.4, 1, me ? al * (1 - up * 0.7) : al, pics[id], scan * 0.55 * f);
        }
      }
      g.add();
      for (let i = 0; i < 34; i++) {
        const u = (t * (0.1 + hash(i, 1) * 0.16) + hash(i, 2)) % 1,
          a = (hash(i, 3) - 0.5) * half * step * 1.7,
          q = g.p(R * Math.sin(a) * (1 - u * 0.35), mix(-1.5, 1.5, u), R * Math.cos(a) - R - 0.4 - u);
        g.glow(q[0], q[1], 4.5, i % 4 ? CY : VI, Math.sin(u * 3.14) * 0.9 * g.fade(q[0]));
      }
      g.over();
      if (hot) {
        const e = up,
          y = mix(hot.y, 0.04, e),
          a = mix(hot.a, g.mode === 'band' ? 0.03 : 0, e),
          q = quad(a, y, 1.05 * e, 1 + e * 0.42, 1, pics[hot.id], 1.2 * e);
        if (q && e > 0.6 && Date.now() / 1000 - H[hot.id].time < 86400) {
          const bl = 0.5 + 0.5 * Math.sin(t * 5);
          g.add();
          g.glow(q[1][0] - 20, q[0][1] + 18, 13, RE, 0.5 + 0.5 * bl);
          g.over();
          g.txt('NEW', q[1][0] - 32, q[0][1] + 22.5, '#fff', (e - 0.6) * 2.5, '500 12px "JetBrains Mono",monospace', 'right');
        }
      }
    };
    d.place = (g) => {
      g.F = 6;
      g.S = g.mode === 'phone' ? g.hh * 0.42 : g.hh * 0.44;
      g.CX = g.ax;
      g.CY = g.hh * 0.5;
    };
    return d;
  };
})();
