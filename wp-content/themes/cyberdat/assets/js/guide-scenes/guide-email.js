/* The pictures of the guide /guides/read-email-headers/. */
(() => {
  'use strict';
  const S = self.CyberDatScene;
  if (!S?.parts) return;
  const { TAU, ease, mix, smooth, hash, CY, RE, YE, TE, BL } = S, { HEAD, MONO, tall, tag, on, stand } = S.parts;
  const OR = '255,160,70';
  /** An envelope: centre, half sides along u and v (vectors), colour. */
  const envelope = (g, x, y, z, w, rot, roll, col, a, glow = 0) => {
    if (a < 0.02) return;
    const c = g.c, h = w * 0.66, cr = Math.cos(rot), sr = Math.sin(rot), co = Math.cos(roll), si = Math.sin(roll);
    const P = (u, v, q = 0) => { const X = (u * w * co - v * h * si) / 2, Y = (u * w * si + v * h * co) / 2; return g.p(x + X * cr + q * sr, y + Y, z + q * cr - X * sr); };
    const A = P(-1, 1), B = P(1, 1), C = P(1, -1), D = P(-1, -1), e = w * 0.05;
    if (glow) { const m = P(0, 0); g.add(); g.glow(m[0], m[1], g.S * w * 1.15 * m[2], col, glow * a); g.over(); }
    g.path([P(-1, 1, e), P(1, 1, e), P(1, -1, e), P(-1, -1, e)], 1); g.fi('20,10,16', 0.9 * a);
    const l = c.createLinearGradient(A[0], A[1], C[0], C[1]); const d = col.split(',').map(Number);
    l.addColorStop(0, `rgba(${d.map((v) => (v * 0.5 + 8) | 0)},${a})`); l.addColorStop(1, `rgba(${d.map((v) => (v * 0.2 + 6) | 0)},${a})`);
    g.path([A, B, C, D], 1); c.fillStyle = l; c.fill(); g.st(col, a, 1.3);
    const M = P(0, -0.08, -e * 0.3); g.path([D, P(-0.16, 0.06)]); g.st(col, 0.5 * a, 1); g.path([C, P(0.16, 0.06)]); g.st(col, 0.5 * a, 1);
    g.path([A, M, B], 1); g.fi(d.map((v) => (v * 0.62 + 10) | 0).join(), 0.9 * a); g.st(col, a, 1.3);
  };

  /* ---------- 1. a hundred letters, three rings ---------- */
  S.scenes.sieve = () => {
    // 14,144 phishing emails: 46.0% pass SPF, 32.1% SPF and DKIM, 19.9% all three
    const fate = [...Array(100)].map((_, i) => i).sort((a, b) => hash(a, 71) - hash(b, 71)).reduce((o, i, n) => { o[i] = n < 54 ? 0 : n < 68 ? 1 : n < 80 ? 2 : 3; return o; }, []);
    const GAP = 0.3, FLY = 6.2, LIE = 4, AT = [0.27, 0.53, 0.79];
    const d = (g, t) => {
      const T = tall(g), c = g.c, k = smooth(t / 0.7), Y = T ? -2.9 : -1.12, x0 = T ? 2.62 : -3.3, x1 = T ? -2.6 : 3.1, R = T ? 0.82 : 0.86;
      g.dust(t);
      g.cam(T ? 0.25 + Math.sin(t * 0.2) * 0.06 : 0.58 + Math.sin(t * 0.18) * 0.05, T ? 0.34 : 0.2);
      g.floor(Y - 0.03, t, BL, 30, 16, 0.3);
      const s2 = (u) => mix(x0, x1, u), pos = (u, a, b) => (T ? [a, s2(u), b] : [s2(u), a, b]), cols = [CY, TE, YE];
      const rim = (u, r, from, to, n = 40) => { const o = []; for (let i = 0; i <= n; i++) { const q = mix(from, to, i / n); o.push(T ? g.p(Math.cos(q) * r, s2(u), Math.sin(q) * r) : g.p(s2(u), Math.cos(q) * r, Math.sin(q) * r)); } return o; };
      const NOW = t + 30, list = [], hit = [0, 0, 0];
      const last = Math.floor(NOW / GAP);
      for (let n = last; n > last - (FLY + LIE) / GAP; n--) {
        const age = NOW - n * GAP, i = ((n % 100) + 100) % 100, f = fate[i], stop = f < 3 ? AT[f] : 2, u = age / FLY, h1 = hash(i, 5) - 0.5, h2 = hash(i, 9) - 0.5, lane = [h1 * 0.72, h2 * 0.62];
        AT.forEach((q, j) => { if (j <= f) hit[j] = Math.max(hit[j], Math.exp(-Math.abs(u - q) * 34)); });
        if (u < stop) { if (u > 1) continue; list.push({ p: pos(u, lane[0] + 0.05 * Math.sin(t * 1.6 + i), lane[1]), a: smooth(u / 0.06) * (1 - smooth((u - 0.94) / 0.06)), rot: 0.12 * Math.sin(t + i), roll: 0.16 * Math.sin(t * 1.3 + i * 2), ok: u > AT[2], i }); continue; }
        const q = age - stop * FLY; if (q > LIE) continue; // it bounces off the ring and falls
        const fade = 1 - smooth((q - LIE + 1.2) / 1.2);
        if (T) { const w = h1 > 0 ? 1 : -1, x = lane[0] * 0.8 + w * (0.6 * Math.min(1, q * 1.3)), y = s2(stop) + 0.3 * Math.sin(Math.min(1, q * 1.6) * Math.PI) - 0.5 * q * q * 0.5; list.push({ p: [x, y, lane[1] - 0.2], a: 0.9 * (1 - smooth((q - 0.45) / 0.6)), rot: q * w, roll: q * 2 * w, ok: false, out: true, i }); continue; }
        const land = Math.sqrt((lane[0] - Y) / 1.6), y = q < land ? lane[0] - 1.6 * q * q : Y + 0.03, g1 = Math.min(1, q / land), x = s2(stop) - 0.14 - g1 * (0.12 + 0.55 * hash(i, 13)), z = lane[1] + g1 * h2 * 0.9;
        list.push({ p: [x, y, z], a: 0.85 * fade, rot: g1 * h1 * 2, roll: g1 * (1.35 + h2), flat: q >= land, out: true, i });
      }
      // the far half of the rings
      const ring = (j, half) => {
        const u = AT[j], col = cols[j], z = half ? [Math.PI, TAU] : [0, Math.PI], b = 0.72 + 0.28 * hit[j];
        if (!half) { g.path(rim(u, R * 0.98, 0, TAU, 60), 1); g.fi(col, (0.05 + 0.1 * hit[j]) * k); const m = g.p(...pos(u, 0, 0)); g.add(); g.glow(m[0], m[1], g.S * R * 1.7, col, (0.12 + 0.2 * hit[j]) * k); g.over(); }
        g.neon(rim(u, R, ...z), col, b * k, 2.2); g.path(rim(u, R * 1.1, ...z)); g.st(col, 0.5 * k, 1.1);
        for (let i = 0; i < 24; i++) { const q = z[0] + ((i + ((t * 0.4) % 1)) / 24) * Math.PI, r2 = i % 4 ? 1.15 : 1.2, P = (r) => (T ? g.p(Math.cos(q) * r, s2(u), Math.sin(q) * r) : g.p(s2(u), Math.cos(q) * r, Math.sin(q) * r)); g.path([P(R * 1.1), P(R * r2)]); g.st(col, 0.5 * k, 1.2); }
      };
      const order = [2, 1, 0]; if (T) order.reverse();
      list.forEach((o) => { o.d = g.p(...o.p)[3]; });
      order.forEach((j) => ring(j, false));
      list.sort((a, b) => b.d - a.d).forEach((o) => {
        if (o.flat) { // it lies on the floor
          const [x, , z] = o.p, w = 0.15, h = 0.1, r = hash(o.i, 21) * 3, P = (a, b) => g.p(x + a * w * Math.cos(r) - b * h * Math.sin(r), Y, z + a * w * Math.sin(r) + b * h * Math.cos(r));
          g.path([P(-1, -1), P(1, -1), P(1, 1), P(-1, 1)], 1); g.fi('52,20,28', o.a); g.st('190,84,84', 0.8 * o.a, 1); g.path([P(-1, 1), P(0, -0.1), P(1, 1)]); g.st('190,84,84', 0.7 * o.a, 1); return;
        }
        envelope(g, ...o.p, o.ok ? 0.36 : 0.3, o.rot + (T ? -0.2 : -0.45), o.roll, o.out ? '190,84,84' : RE, o.a * k, o.ok ? 0.55 : o.out ? 0 : 0.3);
      });
      order.forEach((j) => ring(j, true));
      // how many are still flying
      ['SPF', 'DKIM', 'DMARC'].forEach((s, j) => { const q = T ? g.p(-R * 1.1, s2(AT[j]), 0) : g.p(s2(AT[j]), R * 1.3, 0); tag(g, [[s, ['#7be8ff', '#7ef0da', '#ffd24a'][j]]], T ? 40 : q[0], T ? q[1] : q[1] - 8, cols[j], k, T ? 14 : 18); });
      const num = (n, u, col, text) => { const px = Math.round(g.S * (T ? 0.34 : 0.4)), q = T ? [g.W - 14, g.p(0, s2(u), 0)[1]] : [g.p(s2(u), Y, -0.5)[0], g.H - 52]; g.txt(n, q[0], q[1] + (T ? px * 0.3 : 10), col, k, HEAD(px), T ? 'right' : 'center'); if (text) g.txt(text, q[0], q[1] + (T ? px * 0.3 + 17 : 32), '#d5e4f3', k, MONO(T ? 12 : 14), T ? 'right' : 'center'); };
      num('100', T ? 0.1 : 0.08, '#f7f9fc', T ? 'phishing' : 'phishing emails'); num('46', 0.4, '#f7f9fc', T ? '' : 'left'); num('32', 0.66, '#f7f9fc', T ? '' : 'left'); num('20', T ? 0.92 : 0.95, '#ff8d80', T ? 'pass all' : 'pass everything');
    };
    d.place = (g) => { g.F = 9; const T = tall(g); g.S = T ? Math.min(g.W / 2.75, g.H / 5.7) : Math.min(g.H / 3.55, g.W / 6.6); g.CX = T ? g.W * 0.48 : g.W * 0.5; g.CY = T ? g.H * 0.49 : g.H * 0.435; };
    return d;
  };

  /* ---------- 2. one letter, five senders ---------- */
  S.scenes.layers = () => {
    const cards = [['From, the name', 'Nordbank Security', CY, '#f7f9fc'], ['From, the address', 'service@nordbank.example', CY, '#f7f9fc'], ['Reply-To', 'nordbank.help@freemail.example', YE, '#ffd24a'], ['Return-Path', 'bounce-4471@mail.bulk-sender.example', RE, '#ff9d92'], ['DKIM signature, header.d', 'bulk-sender.example', RE, '#ff9d92']];
    const d = (g, t) => {
      const c = g.c, T = tall(g), loop = t % 13, open = loop < 11.8 ? ease((loop - 0.5) / 2.6) : 1 - smooth((loop - 11.8) / 1.1), k = smooth(t / 0.5), W = T ? 2.35 : 3.3, H = T ? 1.5 : 1.3, dy = (T ? 0.74 : 0.43) * open, dz = mix(0.05, T ? 0.34 : 0.62, open), base = T ? -2.05 : -1.35;
      g.dust(t);
      g.cam((T ? 0.1 : 0.3) + Math.sin(t * 0.2) * 0.05, T ? 0.1 : 0.16);
      g.floor(base - 0.06, t, BL, 30, 16, 0.3);
      for (let i = 4; i >= 0; i--) {
        const [name, val, col, tone] = cards[i], z = -0.9 + i * dz, y = base + i * dy + 0.03 * Math.sin(t * 1.2 + i) * open, rise = i * (T ? 0 : 0.34) * open, x = (T ? 0 : -0.42) + rise * 0.3, scan = Math.max(0, 1 - Math.abs(((t * 0.55) % 3.2) - 0.5 - i * 0.42) * 3) * open;
        const P = (u, v) => g.p(x + (u * W) / 2, y + v * H, z), face = [P(-1, 0), P(1, 0), P(1, 1), P(-1, 1)], e = 0.05, Q = (u, v) => g.p(x + (u * W) / 2, y + v * H, z + e);
        const m = P(0, 0.8); g.add(); g.glow(m[0], m[1], g.S * W * 0.62, col, (0.1 + 0.2 * scan) * k); g.over();
        g.path([Q(-1, 1), Q(1, 1), P(1, 1), P(-1, 1)], 1); g.fi(col, 0.35 * k); g.path([Q(1, 0), Q(1, 1), P(1, 1), P(1, 0)], 1); g.fi(col, 0.28 * k);
        const l = c.createLinearGradient(face[3][0], face[3][1], face[1][0], face[1][1]), q = col.split(',').map(Number);
        l.addColorStop(0, `rgba(${q.map((v) => (v * (0.24 + 0.1 * scan) + 6) | 0)},${0.97 * k})`); l.addColorStop(0.5, `rgba(${q.map((v) => (v * 0.1 + 6) | 0)},${0.97 * k})`); l.addColorStop(1, `rgba(${q.map((v) => (v * 0.17 + 7) | 0)},${0.97 * k})`);
        g.path(face, 1); c.fillStyle = l; c.fill(); g.neon(face, col, (0.85 + 0.15 * scan) * k, 1.8, 1);
        const fw = T ? 300 : 620, fh = (fw * H) / W; c.globalAlpha = k;
        on(g, face[3], face[2], face[0], fw, fh, (q2) => {
          q2.textAlign = 'left'; q2.fillStyle = 'rgba(190,216,236,.92)'; q2.font = MONO(T ? 13 : 19); q2.fillText(name, T ? 14 : 24, T ? 26 : 31);
          let px = T ? 18 : 29; q2.font = MONO(px, 700); const lim = fw - (T ? 28 : 48), w = q2.measureText(val).width; if (w > lim) { px *= lim / w; q2.font = MONO(px, 700); }
          q2.fillStyle = tone; q2.fillText(val, T ? 14 : 24, T ? 54 : 66);
          if (!i) { q2.fillStyle = 'rgba(247,249,252,.9)'; q2.font = MONO(T ? 15 : 22, 600); q2.fillText('Your account will be closed today', T ? 14 : 24, T ? 92 : 118, lim); q2.fillStyle = 'rgba(140,200,230,.35)'; [0.92, 0.8, 0.88, 0.5].forEach((s, j) => q2.fillRect(T ? 14 : 24, (T ? 108 : 142) + j * (T ? 16 : 23), lim * s, T ? 6 : 8)); }
        });
        c.globalAlpha = 1;
      }
      const a = smooth((open - 0.75) / 0.25);
      if (T) { tag(g, [['hidden in the header', '#ff9d92']], g.W / 2, 22, RE, a, 13); tag(g, [['this is what you see', '#7be8ff']], g.W / 2, g.H - 22, CY, a, 13); return; }
      const side = (i, j, text, col, tone) => { const A = g.p(-0.42 + i * 0.34 * 0.3 + W / 2, base + i * dy + H * 0.94, -0.9 + i * dz), B = g.p(-0.42 + j * 0.34 * 0.3 + W / 2, base + j * dy + H * 0.68, -0.9 + j * dz), X = Math.max(A[0], B[0], i === 1 ? g.p(-0.42 + 0.204 + W / 2, base, -0.9 + 2 * dz)[0] + 12 : 0) + 22; g.path([[X - 9, A[1]], [X, A[1]], [X, B[1]], [X - 9, B[1]]]); g.st(col, 0.8 * a, 1.5); text.forEach((s, n) => g.txt(s, X + 14, (A[1] + B[1]) / 2 + 5 + (n - (text.length - 1) / 2) * 21, tone, a, MONO(16, 600))); };
      side(4, 2, ['hidden in', 'the header'], RE, '#ff9d92'); side(1, 0, ['what you see'], CY, '#7be8ff');
    };
    d.place = (g) => { g.F = 9; const T = tall(g); g.S = T ? Math.min(g.W / 2.6, g.H / 5.75) : Math.min(g.H / 3.75, g.W / 5.6); g.CX = T ? g.W * 0.5 : g.W * 0.46; g.CY = T ? g.H * 0.525 : g.H * 0.515; };
    return d;
  };

  /* ---------- 3. the route, and where trust begins ---------- */
  S.scenes.route = () => {
    const d = (g, t) => {
      const c = g.c, T = tall(g), k = smooth(t / 0.7), loop = t % 9;
      g.dust(t);
      g.cam((T ? 0.22 : -0.16) + Math.sin(t * 0.18) * 0.05, T ? 0.3 : 0.3);
      const Yf = T ? -3 : -0.8; g.floor(Yf - 0.03, t, BL, 30, 16, 0.3);
      const st = T ? [[-1.3, 1.72, 0], [-1.3, 0.42, 0], [-1.3, -1.36, 0], [-1.3, -2.66, 0]] : [[-2.75, Yf, 0.25], [-1.1, Yf, -0.1], [1.12, Yf, 0.1], [2.8, Yf, -0.1]], top = T ? 0.78 : 0.92, sz = T ? 0.84 : 0.8;
      const bez = (i) => { const A = [st[i][0], st[i][1] + top, st[i][2]], B = [st[i + 1][0], st[i + 1][1] + top, st[i + 1][2]]; return (u) => (T ? [A[0] + Math.sin(u * Math.PI) * 0.8, mix(A[1], B[1], u), mix(A[2], B[2], u) - 0.2 * Math.sin(u * Math.PI)] : [mix(A[0], B[0], u), mix(A[1], B[1], u) + 0.62 * Math.sin(u * Math.PI), mix(A[2], B[2], u)]); };
      const arc = (i, col, a, dash) => { const f = bez(i), o = []; for (let j = 0; j <= 30; j++) o.push(g.p(...f(j / 30))); if (dash) { c.setLineDash([5, 8]); c.lineDashOffset = -t * 22; g.path(o); g.st(col, a, 1.6); c.setLineDash([]); } else g.neon(o, col, a, 1.5); };
      const machine = (i, col, real) => {
        const [x, y, z] = st[i], n = 4, h = top * 0.78 / n;
        stand(g, x, y, z, T ? 0.62 : 0.72, col, real ? k : 0.45 * k, t, !T);
        if (!real) { // only an outline: nobody has seen this server
          c.setLineDash([4, 6]); const P = (u, v, q) => g.p(x + (u * sz) / 2, y + v * top * 0.78, z + (q * sz) / 2), E = [[-1, 0, -1], [1, 0, -1], [1, 1, -1], [-1, 1, -1]], B = E.map((m) => [m[0], m[1], 1]);
          g.path(B.map((m) => P(...m)), 1); g.st(col, 0.35 * k, 1); g.path(E.map((m) => P(...m)), 1); g.fi('20,50,72', 0.25 * k); g.st(col, 0.85 * k, 1.4);
          E.forEach((m, j) => { g.path([P(...m), P(...B[j])]); g.st(col, 0.5 * k, 1); }); for (let j = 1; j < n; j++) { g.path([P(-1, j / n, -1), P(1, j / n, -1)]); g.st(col, 0.45 * k, 1); } c.setLineDash([]);
          const m = P(0, 0.5, -1); g.txt('?', m[0], m[1] + g.S * 0.13, '#b9d6ea', 0.9 * k, HEAD(Math.round(g.S * 0.4)), 'center'); return;
        }
        const q = col.split(',').map(Number), dark = q.map((v) => v * 0.2 + 12);
        for (let j = 0; j < n; j++) { const P = g.box(x, y + j * h, z, sz, h * 0.86, sz, 0, dark, col, k); g.add(); for (let s = 0; s < 5; s++) { const b = hash(Math.floor(t * 3 + s * 1.7), j * 7 + s + i * 31) > 0.35 ? 1 : 0.25, e = P(-0.72 + s * 0.24, 0.5, -1); g.glow(e[0], e[1], T ? 4 : 5.5, s === 4 ? YE : col, b * k); } const r = P(0.72, 0.5, -1); g.glow(r[0], r[1], T ? 5 : 7, col, (0.6 + 0.4 * Math.sin(t * 4 + j)) * k); g.over(); }
        const m = g.p(x, y + top * 0.4, z); g.add(); g.glow(m[0], m[1], g.S * 0.95, col, 0.22 * k); g.over();
      };
      const wall = () => { // here your provider takes over
        const X = 0.02, y0 = T ? -0.02 : Yf, y = -0.16, sl = 0.5, b = 0.75 + 0.25 * Math.sin(t * 2), q = T ? [g.p(-2.1, y, -0.6), g.p(2.1, y, -0.6), g.p(2.1, y, 0.6), g.p(-2.1, y, 0.6)] : [g.p(X - sl, y0, -0.8), g.p(X - sl, y0 + 1.95, -0.8), g.p(X + sl, y0 + 1.95, 0.8), g.p(X + sl, y0, 0.8)];
        g.path(q, 1); const l = T ? c.createLinearGradient(q[0][0], 0, q[1][0], 0) : c.createLinearGradient(0, q[1][1], 0, q[0][1]); l.addColorStop(0, `rgba(${YE},.05)`); l.addColorStop(0.5, `rgba(${YE},${0.2 * b})`); l.addColorStop(1, `rgba(${YE},.34)`); c.fillStyle = l; c.globalAlpha = k; c.fill(); c.globalAlpha = 1; g.neon(q, YE, 0.9 * k, 1.8, 1);
        for (let i = 0; i < 7; i++) { const u = ((i + t * 0.25) % 7) / 7, A = T ? g.p(mix(-2.1, 2.1, u), y, -0.6) : g.p(X - sl, y0 + 1.95 * u, -0.8), B = T ? g.p(mix(-2.1, 2.1, u), y, 0.6) : g.p(X + sl, y0 + 1.95 * u, 0.8); g.path([A, B]); g.st(YE, 0.28 * k, 1); }
      };
      const seg = loop < 1.6 ? [0, loop / 1.6] : loop < 2.2 ? [0, 1] : loop < 4.6 ? [1, (loop - 2.2) / 2.4] : loop < 5.2 ? [1, 1] : loop < 7 ? [2, (loop - 5.2) / 1.8] : [2, 1], u = smooth(seg[1]), pt = bez(seg[0])(u), fade = smooth(loop / 0.5) * (1 - smooth((loop - 8.3) / 0.6));
      const letter = () => { const ghost = seg[0] === 0, over = seg[0] === 2 || (seg[0] === 1 && u > 0.5); envelope(g, pt[0], pt[1] + 0.16, pt[2] - 0.05, T ? 0.44 : 0.5, 0.1 * Math.sin(t), 0.06 * Math.sin(t * 2), ghost ? '120,160,185' : RE, fade * k * (ghost ? 0.55 : 1), ghost ? 0 : 0.5); return over; };
      arc(0, '140,190,215', 0.7 * k, true);
      if (T) { machine(0, '140,190,215', false); machine(1, RE, true); arc(1, RE, 0.75 * k); wall(); arc(2, CY, 0.8 * k); machine(2, CY, true); machine(3, TE, true); letter(); }
      else { machine(0, '140,190,215', false); machine(1, RE, true); arc(2, CY, 0.8 * k); machine(2, CY, true); machine(3, TE, true); const before = seg[0] === 1 && u < 0.5 || seg[0] === 0; arc(1, RE, 0.75 * k); if (before) { wall(); letter(); } else { wall(); letter(); } }
      // names
      const N = T ? [[['mail.nordbank.example', '#b9d6ea']], [['203.0.113.44', '#ff9d92']], [['mx.example.com', '#7be8ff']], [['your mailbox', '#7ef0da']]] : [[['mail.nordbank.example', '#b9d6ea']], [['203.0.113.44', '#ff9d92']], [['mx.example.com', '#7be8ff']], [['your mailbox', '#7ef0da']]], C = ['140,190,215', RE, CY, TE];
      const right = (parts, y, col, px = 13) => { c.font = MONO(px); const w = parts.reduce((n, p) => n + c.measureText(p[0]).width, 0) + 24; tag(g, parts, g.W - 10 - w / 2, y, col, k, px); };
      if (T) { N.forEach((n, i) => { const q = g.p(st[i][0], st[i][1] + top * 0.4, 0); right(n, q[1] - (i ? 0 : 8), C[i]); if (!i) g.txt('can be invented', g.W - 14, q[1] + 24, '#b9d6ea', k, MONO(12), 'right'); }); right([['your provider from here', '#ffd24a']], g.p(0, -0.16, 0)[1], YE); return; }
      const small = g.W < 1000, hp = small ? 13 : 17;
      N.forEach((n, i) => { const q = g.p(st[i][0], st[i][1], -1.02); tag(g, n, q[0], q[1] + (small && i === 1 ? 50 : 22), C[i], k, small ? 13 : 16); });
      const w = g.p(0.02, Yf + 1.95, 0), l = g.p(st[0][0], 0, 0), r = g.p(st[3][0], 0, 0), y = w[1] - 24;
      g.txt('can be invented', Math.max(l[0], small ? 102 : 124), g.p(st[0][0], st[0][1], -1.02)[1] + (small ? 54 : 64), '#b9d6ea', k, MONO(hp, 600), 'center'); g.txt('written by your provider', (r[0] + g.p(st[2][0], 0, 0)[0]) / 2, y + 5, '#7be8ff', k, MONO(hp, 600), 'center');
      tag(g, [['trust begins here', '#ffd24a']], w[0], y, YE, k, small ? 13 : 16);
    };
    d.place = (g) => { g.F = 10; const T = tall(g); g.S = T ? Math.min(g.W / 4.5, g.H / 6) : Math.min(g.H / 3.1, g.W / 7); g.CX = T ? g.W * 0.5 : g.W * 0.5; g.CY = T ? g.H * 0.5 : g.H * 0.53; };
    return d;
  };
})();
