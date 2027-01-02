/* The pictures of the guide /guides/event-id-4104-powershell/. */
(() => {
  'use strict';
  const S = self.CyberDatScene;
  if (!S?.parts) return;
  const { TAU, clamp, ease, mix, smooth, hash, CY, RE, YE, BL } = S, { HEAD, MONO, tall, tag, on } = S.parts;
  /* ---------- 1. one command, seventeen disguises ---------- */
  S.scenes.masks = () => {
    // DeepBlueCLI's open log of 30 August 2017: kind, a few characters of it, found by words
    const C = [['pieces', "'IEX (New'+'-Ob'", 1], ['shuffled', '{64}{90}{3}{91}', 1], ['backwards', 'NoIsSeRpxE-Ek', 0], ['hex', '4e:76&3ai43i6f', 0], ['binary', '1001001n1000101', 0], ['encrypted', '76492d1116743f', 1], ['numbers', '73,69,88,32,40', 0], ['hex', '49,45,58,20,28', 0], ['octal', '111,105,130,40', 0], ['binary', '1001001}100010', 0], ['encrypted', '76492d1116743f', 0], ['XOR', '20,24,5,125,117', 0], ['symbols', '${=}=+$();${-#}', 0], ['spaces', '.   ..  .     .', 0], ['pieces', "'New'+'-Object'", 1], ['shuffled', '{41}{32}{44}{45}', 1], ['backwards', '))93]RaHc[ f-', 0]];
    const DIM = '196,84,80';
    const d = (g, t) => {
      const c = g.c, T = tall(g), loop = t % 14, k = smooth(t / 0.5), nx = T ? 3 : 6, w = T ? 0.84 : 0.94, h = T ? 0.5 : 0.56, sx = T ? 0.92 : 1.05, sy = T ? 0.6 : 0.69, rows = Math.ceil(17 / nx), out = 1 - smooth((loop - 13.2) / 0.7);
      g.dust(t);
      g.cam((T ? 0.05 : 0.12) + Math.sin(t * 0.2) * 0.06, T ? 0.04 : 0.06);
      g.floor(T ? -2.35 : -1.35, t, BL, 30, 16, 0.3);
      const L = (nx * sx) / 2 + 0.25, top = ((rows - 1) * sy) / 2 + (T ? 0.22 : 0.16), a1 = (loop - 1.6) / 3.2, a2 = (loop - 6) / 3.6, s1 = mix(-L, L, clamp(a1)), s2 = mix(-L, L, clamp(a2));
      const bend = (x) => (T ? 0.1 : 0.085) * x * x;
      let n1 = 0, n2 = 0;
      C.forEach((q, i) => {
        const r = Math.floor(i / nx), inRow = Math.min(nx, 17 - r * nx), x = ((i % nx) - (inRow - 1) / 2) * sx, y = top - r * sy + 0.02 * Math.sin(t * 1.3 + i * 1.7), z = bend(x), show = ease((t - i * 0.05) / 0.5);
        const f1 = q[2] ? smooth((s1 - x) / 0.25) * (a1 > 0 ? 1 : 0) * out : 0, f2 = smooth((s2 - x) / 0.25) * (a2 > 0 ? 1 : 0) * out; if (q[2] && f1 > 0.5) n1++; if (f2 > 0.5) n2++;
        const lit = Math.max(f1 * (1 - f2), f2), col = f2 > 0.5 ? YE : f1 > 0.5 ? CY : DIM, tilt = -2 * (T ? 0.1 : 0.085) * x, P = (u, v, e = 0) => g.p(x + (u * w) / 2, y + (v * h) / 2, z - (tilt * u * w) / 2 + e);
        const F = [P(-1, 1), P(1, 1), P(1, -1), P(-1, -1)], m = P(0, 0), rgb = col.split(',').map(Number);
        g.add(); g.glow(m[0], m[1], g.S * w * 0.78, col, (0.08 + 0.34 * lit) * show); g.over();
        g.path([P(-1, 1, 0.07), P(1, 1, 0.07), P(1, -1, 0.07), P(-1, -1, 0.07)], 1); g.fi('10,16,26', 0.9 * show); g.st(col, 0.4 * show, 1);
        const l = c.createLinearGradient(F[0][0], F[0][1], F[2][0], F[2][1]); l.addColorStop(0, `rgba(${rgb.map((v) => (v * (0.2 + 0.16 * lit) + 6) | 0)},${0.96 * show})`); l.addColorStop(1, `rgba(${rgb.map((v) => (v * 0.08 + 6) | 0)},${0.96 * show})`);
        g.path(F, 1); c.fillStyle = l; c.fill(); g.neon(F, col, (0.55 + 0.45 * lit) * show, 1.5, 1);
        c.globalAlpha = show; on(g, F[0], F[1], F[3], 200, (200 * h) / w, (v) => { v.textAlign = 'left'; v.font = MONO(19, 600); v.fillStyle = f2 > 0.5 ? '#ffe08a' : f1 > 0.5 ? '#9fefff' : '#ffc2ba'; v.fillText(q[0], 12, 30); v.font = MONO(17); v.fillStyle = 'rgba(213,228,243,.9)'; v.fillText(q[1], 12, 62, 178); v.fillStyle = 'rgba(213,228,243,.22)'; for (let j = 0; j < 2; j++) v.fillRect(12, 80 + j * 14, 176 * (0.5 + 0.5 * hash(i, j + 3)), 6); }); c.globalAlpha = 1;
      });
      const plane = (x, col, a) => { if (a < 0.02) return; const y0 = top + 0.42, y1 = top - (rows - 1) * sy - 0.42, q = [g.p(x, y0, -0.45), g.p(x, y1, -0.45), g.p(x, y1, 0.75), g.p(x, y0, 0.75)], m = g.p(x, (y0 + y1) / 2, 0); g.add(); g.glow(m[0], m[1], g.S * 1.1, col, 0.3 * a); g.over(); g.path(q, 1); g.fi(col, 0.2 * a); g.neon(q, col, a, 1.8, 1); };
      plane(s1, CY, a1 > 0 && a1 < 1.06 ? smooth(a1 / 0.06) * (1 - smooth((a1 - 0.96) / 0.1)) : 0); plane(s2, YE, a2 > 0 && a2 < 1.06 ? smooth(a2 / 0.06) * (1 - smooth((a2 - 0.96) / 0.1)) : 0);
      const num = (n, s, x, col, a) => { const px = T ? Math.round(g.W * 0.1) : Math.round(g.S * 0.36), y = T ? g.H - 40 : g.H - 50; g.txt(n, x, y, col, a, HEAD(px), 'center'); s.forEach((v, i) => g.txt(v, x, y + (T ? 16 : 21) + i * 14, '#d5e4f3', a, MONO(T ? 11 : 14), 'center')); };
      const X = T ? [0.17, 0.5, 0.83] : [0.2, 0.5, 0.8];
      num('17', T ? ['disguises'] : ['disguises of one command'], g.W * X[0], '#f7f9fc', k); num(String(n1), T ? ['found by', 'words'] : ['found by words'], g.W * X[1], '#5fe6fb', smooth(a1 / 0.1) * out); num(String(n2), T ? ['found by', 'shape'] : ['found by shape'], g.W * X[2], '#ffd24a', smooth(a2 / 0.1) * out);
    };
    d.place = (g) => { g.F = 9; const T = tall(g); g.S = T ? Math.min(g.W / 3.05, g.H / 4.9) : Math.min(g.H / 3.15, g.W / 6.9); g.CX = g.W * 0.5; g.CY = T ? g.H * 0.43 : g.H * 0.4; };
    return d;
  };

  /* ---------- 2. what goes in, what comes out ---------- */
  S.scenes.portal = () => {
    const NUM = '& ([scriptblock]::Create(-join [char[]](87,114,105,116,101,45,72,111,115,116,32,34,84,104,105,115,32,105,115,32,111,110,108,121,32,97,32,116,101,115,116,32,111,102,32,111,117,114,32,97,108,101,114,116,46,32,73,116,32,112,114,105,110,116,115,32,111,110,101,32,108,105,110,101';
    const TXT = ['Write-Host "This is', 'only a test of our', 'alert. It prints one', 'line and changes', 'nothing on this', 'computer."'];
    const d = (g, t) => {
      const c = g.c, T = tall(g), loop = t % 11, k = smooth(t / 0.6), go = ease((loop - 1.2) / 2.6), out = 1 - smooth((loop - 10.2) / 0.7), w = T ? 1.42 : 1.5, h = T ? 0.96 : 1.04;
      g.dust(t);
      g.cam((T ? 0.08 : 0.27) + Math.sin(t * 0.2) * 0.05, T ? 0.16 : 0.14);
      g.floor(T ? -2.55 : -1.25, t, BL, 30, 16, 0.3);
      const A = T ? [0, 1.55] : [-2.05, 0.12], B = T ? [0, -1.55] : [2.05, 0.12];
      const card = (x, y, z, col, a, mode, glow = 0.3) => {
        if (a < 0.02) return; const P = (u, v, e = 0) => g.p(x + (u * w) / 2, y + (v * h) / 2, z + e), F = [P(-1, 1), P(1, 1), P(1, -1), P(-1, -1)], m = P(0, 0), rgb = col.split(',').map(Number);
        g.add(); g.glow(m[0], m[1], g.S * 1.05, col, glow * a); g.over(); g.path([P(-1, 1, 0.1), P(1, 1, 0.1), P(1, 1), P(-1, 1)], 1); g.fi(col, 0.35 * a); g.path([P(1, 1, 0.1), P(1, -1, 0.1), P(1, -1), P(1, 1)], 1); g.fi(col, 0.25 * a);
        const l = c.createLinearGradient(F[0][0], F[0][1], F[2][0], F[2][1]); l.addColorStop(0, `rgba(${rgb.map((v) => (v * 0.24 + 6) | 0)},${0.97 * a})`); l.addColorStop(1, `rgba(${rgb.map((v) => (v * 0.09 + 6) | 0)},${0.97 * a})`); g.path(F, 1); c.fillStyle = l; c.fill(); g.neon(F, col, a, 1.8, 1);
        c.globalAlpha = a; on(g, F[0], F[1], F[3], 300, (300 * h) / w, (v) => { v.textAlign = 'left'; if (mode) { v.font = MONO(21, 600); v.fillStyle = '#f7f9fc'; TXT.forEach((s, i) => v.fillText(s, 18, 40 + i * 29, 268)); } else { v.font = MONO(16); v.fillStyle = '#ffb3a8'; for (let i = 0; i < 8; i++) v.fillText(NUM.slice(i * 27, i * 27 + 27), 18, 32 + i * 23, 268); } }); c.globalAlpha = 1;
      };
      const ring = (half) => { // PowerShell, a ring of light
        const R = T ? 1.0 : 0.98, pts = (r, from, to) => { const o = []; for (let i = 0; i <= 40; i++) { const q = mix(from, to, i / 40); o.push(T ? g.p(Math.cos(q) * r, 0, Math.sin(q) * r * 0.62) : g.p(0, 0.12 + Math.cos(q) * r, Math.sin(q) * r)); } return o; }, z = half ? [Math.PI, TAU] : [0, Math.PI], hit = Math.exp(-Math.pow((go - 0.5) * 7, 2));
        if (!half) { const m = T ? g.p(0, 0, 0) : g.p(0, 0.12, 0); g.add(); g.glow(m[0], m[1], g.S * 1.5, CY, (0.2 + 0.4 * hit) * k); g.over(); g.path(pts(R, 0, TAU), 1); g.fi(CY, (0.07 + 0.16 * hit) * k); }
        g.neon(pts(R, ...z), CY, (0.8 + 0.2 * hit) * k, 2.4); g.path(pts(R * 1.12, ...z)); g.st(CY, 0.5 * k, 1.1);
        for (let i = 0; i < 20; i++) { const q = z[0] + ((i + ((t * 0.5) % 1)) / 20) * Math.PI, a = pts(R * 1.12, q, q)[0], b = pts(R * 1.2, q, q)[0]; g.path([a, b]); g.st(CY, 0.6 * k, 1.3); }
      };
      ring(false);
      const u = go, x = mix(A[0], B[0], u), y = mix(A[1], B[1], u), turned = u > 0.5, live = out * k;
      card(A[0], A[1], 0.05, '120,160,190', 0.42 * k * smooth((u - 0.1) / 0.2) * out, 0, 0.06);
      card(x, y, -0.02, turned ? YE : RE, live * (1 - 0.75 * Math.exp(-Math.pow((u - 0.5) * 12, 2))), turned ? 1 : 0, 0.34);
      ring(true);
      const px = T ? 12.5 : g.W < 1000 ? 12.5 : 16, la = smooth((loop - 0.5) / 0.5) * out * k, lb = smooth((loop - 2.9) / 0.5) * out * k, lc = smooth((loop - 4) / 0.5) * out * k;
      const at = (q, dy) => g.p(q[0], q[1] + dy, 0), a0 = at(A, -h / 2 - 0.2), b0 = at(B, -h / 2 - 0.2), up = at(A, h / 2 + 0.22), ub = at(B, h / 2 + 0.22), name = T ? g.p(0, 0, 0) : g.p(0, 0.12 - 1.3, 0);
      tag(g, [['what was typed', '#ffb3a8']], up[0], up[1], RE, la, px); tag(g, [['event 400', '#7be8ff'], [' shows this', '#d5e4f3']], a0[0], a0[1], CY, la, px);
      tag(g, [['what really ran', '#ffd24a']], ub[0], ub[1], YE, lb, px); tag(g, [['event 4104', '#ffd24a'], [' shows both', '#d5e4f3']], b0[0], b0[1], YE, lc, px);
      tag(g, [['PowerShell', '#7be8ff']], name[0], name[1], CY, k * (T ? 1 - 0.85 * Math.exp(-Math.pow((u - 0.5) * 5, 2)) : 1), px);
    };
    d.place = (g) => { g.F = 9; const T = tall(g); g.S = T ? Math.min(g.W / 2.6, g.H / 5.5) : Math.min(g.H / 3.3, g.W / 6.5); g.CX = g.W * 0.5; g.CY = g.H * 0.5; };
    return d;
  };

  /* ---------- 3. ordinary scripts and disguised ones ---------- */
  S.scenes.share = () => {
    const N = [0, 0, 0, 0, 0, 0, 0, 1, 0, 4, 1, 7, 7, 23, 52, 195, 789, 1480, 522, 0], HID = [2, 2, 1, 2, 0, 1, 2, 0, 0, 1, 2, 2, 0, 0, 0, 0, 0, 2, 0, 0]; // steps of 5 percent
    const d = (g, t) => {
      const c = g.c, T = tall(g), loop = t % 13, k = smooth(t / 0.6), out = 1 - smooth((loop - 12.2) / 0.7), Y = T ? -1.25 : -0.95, W = T ? 2.5 : 5.3, st = W / 20, hm = T ? 2.3 : 1.75, x = (i) => -W / 2 + (i + 0.5) * st, H = (n) => (n ? hm * (0.08 + 0.92 * (Math.log10(n) / Math.log10(1480))) : 0);
      g.dust(t);
      g.cam((T ? 0.05 : 0.1) + Math.sin(t * 0.18) * 0.06, T ? 0.2 : 0.24);
      g.floor(Y - 0.03, t, BL, 30, 16, 0.3);
      const z1 = T ? 0.42 : 0.45, z0 = T ? -0.42 : -0.5, lim = -W / 2 + 12 * st, on1 = smooth((loop - 3.6) / 0.8) * out, pl = (a, b, col, al) => { const q = [g.p(a, Y, z0 - 0.35), g.p(b, Y, z0 - 0.35), g.p(b, Y, z1 + 0.35), g.p(a, Y, z1 + 0.35)]; g.path(q, 1); g.fi(col, al * k); g.st(col, 0.5 * k, 1); };
      pl(-W / 2, lim, RE, 0.06 + 0.1 * on1); pl(lim, W / 2, CY, 0.07);
      for (let i = 19; i >= 0; i--) { const n = N[i]; if (!n) continue; const gr = ease((loop - 0.3 - i * 0.05) / 0.9) * out, h = Math.max(0.015, H(n) * gr), P = g.box(x(i), Y, z1, st * 0.72, h, st * 0.72, 0, i < 12 ? [150, 120, 40] : [10, 104, 132], i < 12 ? YE : CY, 0.95 * k), m = P(0, 1, 0); g.add(); g.glow(m[0], m[1], g.S * 0.26, i < 12 ? YE : CY, 0.4 * gr * k); g.over(); }
      { const a = on1, q = [g.p(lim, Y, z0 - 0.35), g.p(lim, Y + hm * 0.98 * a, z0 - 0.35), g.p(lim, Y + hm * 0.98 * a, z1 + 0.35), g.p(lim, Y, z1 + 0.35)]; if (a > 0.02) { g.path(q, 1); g.fi(YE, 0.16 * a); g.neon(q, YE, 0.9 * a, 1.8, 1); } }
      let no = 0;
      for (let i = 0; i < 20; i++) for (let j = 0; j < HID[i]; j++) {
        const gr = ease((loop - 1.6 - no * 0.07) / 0.7) * out, far = i > 12, col = far ? '255,160,70' : RE, X = x(i), Z = z0 + 0.02 - j * 0.3, h = (T ? 0.62 : 0.62) * gr, lift = 0.05 * Math.sin(t * 2.2 + no), a = g.p(X, Y, Z), b = g.p(X, Y + h + lift * gr, Z); no++;
        if (gr < 0.02) continue; g.path([a, b]); g.st(col, 0.75 * k, 1.5); g.add(); g.glow(b[0], b[1], g.S * (0.2 + 0.05 * on1), col, 0.8 * k); g.over(); const e = g.S * (T ? 0.05 : 0.058) * b[2]; c.beginPath(); c.arc(b[0], b[1], e, 0, TAU); g.fi(far ? '255,190,120' : '255,112,96', gr * k); c.lineWidth = 1.2; c.strokeStyle = `rgba(255,235,225,${0.9 * gr})`; c.stroke();
      }
      for (let p = 0; p <= 100; p += 20) { const q = g.p(-W / 2 + (p / 100) * W, Y, z0 - 0.52); g.txt(p + '%', q[0], q[1] + 12, p === 60 ? '#ffd24a' : '#a6bdd5', k, MONO(T ? 11.5 : 14, p === 60 ? 700 : 500), 'center'); }
      const s = g.W < 1000, px = T ? 12 : s ? 12 : 15, ax = g.p(0, Y, z0 - 0.52); g.txt('share of letters in the command', ax[0], ax[1] + (T ? 32 : 38), '#d5e4f3', k, MONO(T ? 12 : 15), 'center');
      const hi = g.p(-W / 2 + 4.6 * st, Y + (T ? 1.05 : 1.12), z0), lo = g.p(x(16.5), Y + hm + 0.3, z1), fa = g.p(x(17), Y + 0.9, z0);
      tag(g, [['disguised commands', '#ff8d80']], T ? g.W * 0.33 : hi[0], hi[1], RE, smooth((loop - 2.4) / 0.5) * out * k, px); tag(g, [['3,081 ordinary scripts', '#7be8ff']], T ? g.W * 0.68 : lo[0], lo[1], CY, smooth((loop - 1.4) / 0.5) * out * k, px);
      const wl = g.p(lim, Y + hm * 0.98, 0); tag(g, [['limit: 60%', '#ffd24a']], T ? wl[0] - 58 : wl[0], wl[1] - (T ? -14 : 22), YE, on1 * k, px);
      if (!T) tag(g, [['2 more: one endless word', '#ffbe78']], fa[0] - 10, g.p(0, Y, z0 - 0.52)[1] + 72, '255,160,70', smooth((loop - 5.2) / 0.5) * out * k, px); else tag(g, [['2 more: one endless word', '#ffbe78']], g.W * 0.62, ax[1] + 62, '255,160,70', smooth((loop - 5.2) / 0.5) * out * k, px);
    };
    d.place = (g) => { g.F = 9; const T = tall(g); g.S = T ? Math.min(g.W / 2.95, g.H / 4.3) : Math.min(g.H / 3.35, g.W / 6.3); g.CX = g.W * 0.5; g.CY = T ? g.H * 0.47 : g.H * 0.45; };
    return d;
  };
})();
