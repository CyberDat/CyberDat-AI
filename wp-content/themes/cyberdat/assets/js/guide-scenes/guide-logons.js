/* The pictures of the guide /guides/event-id-4625-splunk-alert/. */
(() => {
  'use strict';
  const S = self.CyberDatScene;
  if (!S?.parts) return;
  const { TAU, clamp, ease, mix, smooth, rng, hash, CY, RE, YE, BL } = S, { HEAD, MONO, tall, tag, on, stand, disc } = S.parts;
  /* ---------- 1. 3,561 failed logons, two with the correct password ---------- */
  S.scenes.storm = () => {
    const N = 3561, r = rng(11), chars = 'abcdefghkmnpqrstuvwxyz23456789!#?', fake = [...Array(97)].map(() => [...Array(6 + ((r() * 5) | 0))].map(() => chars[(r() * chars.length) | 0]).join(''));
    const d = (g, t) => {
      const c = g.c, T = tall(g), loop = t % 13, Y = T ? -2.05 : -0.95, k = smooth(t / 0.8);
      const cols = T ? 45 : 89, A = T ? 0.58 : 1.12, R = T ? 2.7 : 3.05, y0 = T ? 2.5 : 1.5, step = T ? 0.0465 : 0.0605, zc = T ? -0.9 : -0.75;
      const n = loop > 12.4 ? N * (1 - smooth((loop - 12.4) / 0.6)) : N * clamp(0.011 * smooth(loop / 1.2) + 0.989 * clamp((loop - 2.2) / 7.6)), good = smooth((n - 35) / 2), quiet = smooth((loop - 9.9) / 0.8) * (1 - smooth((loop - 12.3) / 0.3));
      g.dust(t);
      g.cam(Math.sin(t * 0.2) * 0.06, T ? 0.1 : 0.13);
      g.floor(Y - 0.02, t, BL, 30, 16, 0.3);
      const at = (i) => { const q = (((i % cols) + 0.5) / cols - 0.5) * 2 * A; return g.p(Math.sin(q) * R, y0 - ((i / cols) | 0) * step, Math.cos(q) * R + zc); };
      const size = g.S * step * 0.62;
      // all attempts that are still to come, then the ones that failed
      c.beginPath(); for (let i = Math.ceil(n); i < N; i++) { const q = at(i), s = size * q[2] * 0.7; c.rect(q[0] - s / 2, q[1] - s / 2, s, s); } g.fi(BL, 0.42 * k);
      for (let b = 0; b < 3; b++) { c.beginPath(); for (let i = 0; i < n; i++) { if (i === 35 || i === 36 || ((hash(i, 2) * 3) | 0) !== b) continue; const q = at(i), s = size * q[2]; c.rect(q[0] - s / 2, q[1] - s / 2, s, s); } g.fi(RE, (0.5 + 0.16 * b + 0.14 * Math.sin(t * 2.4 + b * 2)) * (1 - 0.55 * quiet) * k); }
      g.add();
      for (let i = Math.max(0, (n | 0) - 60); i < n; i++) { if (n >= N - 1) break; const q = at(i); g.glow(q[0], q[1], size * 2.6, RE, 0.8 * ((i - n + 60) / 60)); }
      const mid = T ? -0.95 : 0.02, M = g.p(0, mid, -0.2);
      if (loop < 9.9) for (let j = 0; j < (n < 40 ? 3 : 12); j++) { // shots at the screen
        const u = (t * 1.5 + j / 12) % 1, seed = Math.floor(t * 1.5 + j / 12) * 12 + j, i = clamp((n | 0) - 1 - ((hash(seed, 5) * Math.min(n, 420)) | 0), 0, N - 1), q = at(i), f = (m) => [mix(q[0], M[0] + (hash(seed, 7) - 0.5) * g.S * 0.9, m), mix(q[1], M[1] + (hash(seed, 9) - 0.5) * g.S * 0.4, m)];
        g.trail(f, u, 0.42, RE, 0.85 * Math.sin(u * Math.PI), 2.4, 8);
      }
      g.over();
      // the login screen
      const w = T ? 2.05 : 1.95, h = T ? 1.34 : 1.24, top = mid - h / 2, calm = quiet > 0.5, yes = n >= 35.5 && loop < 2.3, col = yes || calm ? YE : CY;
      stand(g, 0, Y, -0.2, T ? 0.95 : 0.9, col, k, t);
      g.box(0, Y, -0.2, 0.12, top - Y + 0.1, 0.1, 0, [14, 50, 72], CY, 1);
      const P = g.box(0, top, -0.2, w, h, 0.09, 0, [8, 32, 50], col, 1);
      on(g, P(-1, 1, -1), P(1, 1, -1), P(-1, 0, -1), 390, 248, (x) => {
        x.fillStyle = '#071827'; x.fillRect(10, 10, 370, 228);
        x.fillStyle = 'rgba(0,217,245,.16)'; x.beginPath(); x.arc(195, 62, 33, 0, TAU); x.fill();
        x.fillStyle = '#9fe9f6'; x.beginPath(); x.arc(195, 53, 11, 0, TAU); x.fill(); x.beginPath(); x.ellipse(195, 82, 19, 13, 0, Math.PI, 0); x.fill();
        x.textAlign = 'center'; x.fillStyle = '#f7f9fc'; x.font = HEAD(25); x.fillText('Administrator', 195, 124);
        x.strokeStyle = yes || calm ? '#ffd24a' : '#3f7f9c'; x.lineWidth = 2; x.beginPath(); x.roundRect(72, 139, 246, 36, 7); x.stroke();
        x.fillStyle = yes || calm ? '#ffd24a' : '#bfeaf4'; x.font = MONO(19); x.fillText(yes || calm ? '••••••••' : loop < 0.15 || loop > 12.4 ? '' : fake[((t * 15) | 0) % 97], 195, 164);
        x.font = MONO(17, 700); x.fillStyle = yes || calm ? '#ffd24a' : '#ff8d80'; x.fillText(yes || calm ? 'correct, account disabled' : 'wrong password', 195, 208);
      });
      g.neon([P(-1, 1, -1), P(1, 1, -1), P(1, 0, -1), P(-1, 0, -1)], col, 0.95 * k, 1.6, 1);
      // the two that are different
      const a = at(35), b = at(36), X = (a[0] + b[0]) / 2;
      if (good > 0) {
        g.add(); for (const q of [a, b]) { g.glow(q[0], q[1], size * (4 + 7 * quiet + 2 * Math.sin(t * 4)), YE, good); g.glow(q[0], q[1], size * 2.2, YE, good); } g.over();
        c.beginPath(); for (const q of [a, b]) c.rect(q[0] - size * 0.6, q[1] - size * 0.6, size * 1.2, size * 1.2); g.fi('255,236,170', good);
        tag(g, [['No. 36 and 37: ', '#ffd24a'], ['password correct', '#f7f9fc']], X, a[1] - (T ? 24 : 24), YE, good, T ? 12 : 15);
      }
      tag(g, [[Math.round(n).toLocaleString('en-US'), '#ff8d80'], [' failed logons', '#f7f9fc']], g.W / 2, g.H - 26, RE, k, T ? 14 : 16);
    };
    d.place = (g) => { g.F = 7; const T = tall(g); g.S = T ? Math.min(g.W / 2.62, g.H / 5.35) : Math.min(g.H / 3.25, g.W / 6.1); g.CX = g.W / 2; g.CY = T ? g.H * 0.54 : g.H * 0.55; };
    return d;
  };

  /* ---------- 2. one sentence, different codes ---------- */
  S.scenes.codes = () => {
    const prof = [[0, 0.6], [0.16, 0.61], [0.3, 0.55], [0.39, 0.4], [0.45, 0.2], [0.53, 0.155], [0.59, 0.19], [0.69, 0.262], [0.82, 0.29], [0.95, 0.262], [1.05, 0.17], [1.1, 0.04]];
    const rad = (y) => { for (let i = 1; i < prof.length; i++) if (y <= prof[i][0]) { const [a, b] = [prof[i - 1], prof[i]], k = (y - a[0]) / (b[0] - a[0]); return mix(a[1], b[1], k * k * (3 - 2 * k)); } return 0.04; };
    const flat = (y) => (y < 0.45 ? 0.5 : mix(0.5, 1, smooth((y - 0.45) / 0.12)));
    const bust = (g, x, y, z, s, col, a, t, mode) => {
      const c = g.c, rings = 30, m = g.p(x, y + 0.55 * s, z);
      g.add(); g.glow(m[0], m[1], g.S * 0.95 * s, col, (mode ? 0.3 : 0.12) * a); g.over();
      if (mode) { // a body that hides the floor behind it
        const L = [], Q = []; for (let i = 0; i <= 28; i++) { const v = (i / 28) * 1.1, r = rad(v) * s; L.push(g.p(x - r, y + v * s, z)); Q.push(g.p(x + r, y + v * s, z)); }
        g.path([...L, ...Q.reverse()], 1); const l = c.createLinearGradient(0, m[1] - g.S * 0.6 * s, 0, m[1] + g.S * 0.6 * s); l.addColorStop(0, `rgba(${mode === 2 ? '44,52,60' : '10,66,92'},${0.9 * a})`); l.addColorStop(1, `rgba(5,24,40,${0.9 * a})`); c.fillStyle = l; c.fill();
      }
      if (!mode) c.setLineDash([3, 6]);
      for (let i = 0; i <= rings; i++) {
        const v = (i / rings) * 1.1, r = rad(v) * s, o = []; for (let j = 0; j <= 40; j++) { const q = (j / 40) * Math.PI + Math.PI; o.push(g.p(x + Math.cos(q) * r, y + v * s, z + Math.sin(q) * r * flat(v))); }
        const scan = Math.max(0, 1 - Math.abs(v - ((t * 0.45) % 1.5)) * 7);
        g.path(o); g.st(col, (mode ? 0.42 + 0.58 * scan : 0.34 + 0.4 * scan) * a, mode ? 1 + scan : 1);
      }
      for (let j = 0; j < 9; j++) { const q = Math.PI + ((j + 0.5) / 9) * Math.PI, o = []; for (let i = 0; i <= 24; i++) { const v = (i / 24) * 1.1, r = rad(v) * s; o.push(g.p(x + Math.cos(q) * r, y + v * s, z + Math.sin(q) * r * flat(v))); } g.path(o); g.st(col, (mode ? 0.3 : 0.22) * a, 1); }
      c.setLineDash([]);
    };
    const d = (g, t) => {
      const c = g.c, T = tall(g), loop = t % 12;
      g.dust(t);
      g.cam(Math.sin(t * 0.22) * 0.08, T ? 0.2 : 0.17);
      g.floor((T ? -2.75 : -0.78) - 0.02, t, BL, 30, 16, 0.3);
      const one = (i, x, y, col, mode, code, text) => {
        const k = smooth((t - 0.2 - i * 0.35) / 0.8), Y = y, hot = i === 2 ? 0.5 + 0.5 * Math.sin(t * 3) : 0;
        stand(g, x, Y, 0, T ? 0.95 : 1, col, k, t);
        bust(g, x, Y + 0.02, 0, 1, mode === 2 ? '150,172,190' : mode ? CY : BL, k, t + i, mode);
        // the password, in front of the chest
        const o = g.p(x, Y + 0.19, -0.62), w = g.S * (mode ? 0.98 : 0.98) * o[2], h = g.S * 0.235 * o[2], good = mode === 2;
        if (mode) {
          const s = good ? 1 : smooth(((loop + 4) % 3) / 0.3); c.save(); c.globalAlpha = k;
          c.beginPath(); c.roundRect(o[0] - w / 2, o[1] - h / 2, w, h, h * 0.28); c.fillStyle = 'rgba(5,17,30,.95)'; c.fill(); c.strokeStyle = `rgb(${good ? YE : RE})`; c.lineWidth = 1.6; c.stroke();
          for (let j = 0; j < 6; j++) { c.beginPath(); c.arc(o[0] - w * 0.37 + j * w * 0.105, o[1], h * 0.13, 0, TAU); g.fi(good ? YE : RE, j / 6 < s ? 1 : 0.25); }
          c.lineWidth = h * 0.11; c.lineCap = 'round'; c.strokeStyle = `rgb(${good ? YE : RE})`; c.beginPath(); const X = o[0] + w * 0.36, q = h * 0.19;
          if (good) { c.moveTo(X - q, o[1]); c.lineTo(X - q * 0.2, o[1] + q * 0.8); c.lineTo(X + q * 1.2, o[1] - q * 0.9); } else { c.moveTo(X - q, o[1] - q); c.lineTo(X + q, o[1] + q); c.moveTo(X + q, o[1] - q); c.lineTo(X - q, o[1] + q); }
          c.stroke(); c.restore();
          if (good) { g.add(); g.glow(o[0], o[1], w * 0.75, YE, (0.22 + 0.22 * hot) * k); g.over(); }
        } else g.txt('?', g.p(x, Y + 0.74, -0.25)[0], g.p(x, Y + 0.74, 0)[1], 'rgba(140,205,235,.95)', k, HEAD(Math.round(g.S * 0.36)), 'center');
        const up = g.p(x, Y + 1.36, 0), low = g.p(x, Y, -1);
        tag(g, [[code, mode === 2 ? '#ffd24a' : mode ? '#ff8d80' : '#9fdcf5']], up[0], up[1], col, k, T ? 14 : 17);
        tag(g, text, low[0], T ? low[1] + 15 : g.H - 28, col, k, T ? 13 : 15);
      };
      const W = [[['no such user', '#f7f9fc']], [['wrong password', '#f7f9fc']], [['password ', '#f7f9fc'], ['correct', '#ffd24a'], [', account disabled', '#f7f9fc']]], X = T ? [0, 0, 0] : [-1.98, 0, 1.98], Yy = T ? [1.5, -0.75, -3] : [-0.78, -0.78, -0.78];
      one(0, X[0], Yy[0], BL, 0, '0xC0000064', W[0]); one(1, X[1], Yy[1], RE, 1, '0xC000006A', W[1]); one(2, X[2], Yy[2], YE, 2, '0xC0000072', W[2]);
      if (!T) { // the same sentence for the first two
        const a = g.p(-2.45, 0.96, 0), b = g.p(0.47, 0.96, 0), e = g.p(1.5, 0.96, 0), f = g.p(2.46, 0.96, 0), y = a[1] - 2;
        for (const [p, q, s, col] of [[a[0], b[0], 'Unknown user name or bad password', '170,205,225'], [e[0], f[0], 'Account currently disabled', YE]]) {
          g.path([[p, y + 9], [p, y], [q, y], [q, y + 9]]); g.st(col, 0.75, 1.3);
          g.txt(s, (p + q) / 2, y - 12, col === YE ? '#ffe08a' : '#d5e4f3', 1, MONO(14), 'center');
        }
      }
    };
    d.place = (g) => { g.F = 9; const T = tall(g); g.S = T ? Math.min(g.W / 2.5, g.H / 6.95) : Math.min(g.H / 2.85, g.W / 6.15); g.CX = g.W / 2; g.CY = T ? g.H * 0.47 : g.H * 0.55; };
    return d;
  };

  /* ---------- 3. two ways to guess, two alerts ---------- */
  S.scenes.rules = () => {
    const H = 0.17, LIM = 5;
    const d = (g, t) => {
      const c = g.c, T = tall(g), loop = t % 11, fade = 1 - smooth((loop - 10.5) / 0.5);
      g.dust(t);
      g.cam((T ? 0.42 : 0.3) + Math.sin(t * 0.18) * 0.07, 0.42);
      const Y0 = T ? -2.1 : -0.85;
      g.floor(Y0 - 0.1, t, BL, 30, 16, 0.3);
      const plate = (x, y, z, w, h, hot) => {
        const q = [g.p(x - w, y + h, z - w), g.p(x + w, y + h, z - w), g.p(x + w, y + h, z + w), g.p(x - w, y + h, z + w)], col = hot > 0.5 ? RE : CY;
        g.path(q, 1); g.fi(col, 0.1 + 0.16 * hot); g.neon(q, col, 0.75 + 0.25 * hot, 1.3, 1);
        for (const v of [[-1, -1], [1, -1], [1, 1], [-1, 1]]) { g.path([g.p(x + v[0] * w, y, z + v[1] * w), g.p(x + v[0] * w, y + h, z + v[1] * w)]); g.st(col, 0.35, 1); }
        return q;
      };
      const base = (x, y, z, w, col) => { g.box(x, y - 0.08, z, w * 2, 0.08, w * 2, 0, [9, 34, 52], col, 1); const m = g.p(x, y, z); g.add(); g.glow(m[0], m[1], g.S * 1.25, col, 0.2); g.over(); };
      const yaw = (T ? 0.42 : 0.3), off = T ? 0 : 1.52, L = T ? [0, 0.62, 0] : [-Math.cos(yaw) * off, Y0, -Math.sin(yaw) * off], R = T ? [0, -2.1, 0] : [Math.cos(yaw) * off, Y0, Math.sin(yaw) * off], w = T ? 0.98 : 0.94, lim = LIM * H + 0.04;
      // one account, many passwords
      const n = clamp((loop - 0.6) / 0.62, 0, 9.2) * fade, hit = smooth((n - 5) / 0.4);
      base(L[0], L[1], L[2], w, hit > 0.5 ? RE : CY);
      const coin = (i) => { const u = clamp(n - i), y = L[1] + i * H + (1 - ease(u)) * 0.45; if (u > 0) disc(g, L[0], y, L[2], 0.3, H * 0.74, i >= LIM ? '150,40,36' : '30,86,112', i >= LIM ? RE : CY, smooth(u * 2)); };
      for (let i = 0; i < LIM; i++) coin(i);
      const pl = plate(L[0], L[1], L[2], w, lim, hit);
      for (let i = LIM; i < 10; i++) coin(i);
      if (hit > 0) { const m = g.p(L[0], L[1] + lim, L[2]); g.add(); for (let j = 0; j < 2; j++) { const u = (t * 0.6 + j * 0.5) % 1; g.path(g.ring(0.3 + u * 0.62, L[1] + lim, 48, L[0], L[2])); g.st(RE, (1 - u) * 0.8 * hit, 2); } g.glow(m[0], m[1], g.S * 0.7, RE, 0.35 * hit); g.over(); }
      // many accounts, one password
      const m2 = clamp((loop - 0.6) / 0.13, 0, 41) * fade, hit2 = smooth((m2 - 10) / 1.5);
      base(R[0], R[1], R[2], w, hit2 > 0.5 ? YE : CY);
      const cells = [...Array(41)].map((_, i) => ({ i, x: R[0] + ((i % 7) - 3) * 0.255, z: R[2] + (2.5 - ((i / 7) | 0)) * 0.29 })).sort((a, b) => g.p(b.x, 0, b.z)[3] - g.p(a.x, 0, a.z)[3]);
      for (const o of cells) { const u = clamp(m2 - o.i), col = u > 0.3 ? (hit2 > 0.5 ? YE : CY) : BL; disc(g, o.x, R[1], o.z, 0.098, 0.03, '12,44,62', BL, 0.9); if (u > 0) { disc(g, o.x, R[1] + 0.03 + (1 - ease(u)) * 0.5, o.z, 0.088, H * 0.74, hit2 > 0.5 ? '120,92,24' : '30,86,112', col, u); if (o.i % 3 === 0 && hit2 > 0.5) { const q = g.p(o.x, R[1] + 0.2, o.z); g.add(); g.glow(q[0], q[1], 9, YE, 0.4 + 0.3 * Math.sin(t * 3 + o.i)); g.over(); } } }
      const pr = plate(R[0], R[1], R[2], w, lim, 0);
      if (hit2 > 0) { const q = [[-1, -1], [1, -1], [1, 1], [-1, 1]].map((v) => g.p(R[0] + v[0] * (w + 0.1), R[1], R[2] + v[1] * (w + 0.1))); g.neon(q, YE, hit2, 2.2, 1); }
      // words
      const px = T ? 13 : 16, side = (q) => q.reduce((a, b) => (b[0] > a[0] ? b : a));
      const e = side(pl); g.txt('limit: 5', T ? g.W - 10 : e[0] + 8, e[1] + (T ? -10 : 4), hit > 0.5 ? '#ff8d80' : '#9fe9f6', 1, MONO(T ? 12 : 14), T ? 'right' : 'left');
      if (!T) { const f = side(pr); g.txt('limit: 5', f[0] + 8, f[1] + 4, '#9fe9f6', 1, MONO(14)); }
      const ta = g.p(L[0], L[1] + 9.2 * H + 0.5, L[2]), tb = g.p(R[0], R[1] + lim + 0.42, R[2]), y = T ? null : Math.min(ta[1], tb[1]);
      tag(g, [['Alert 1', '#ff8d80'], [': 5 attempts', '#f7f9fc']], ta[0], T ? ta[1] : y, RE, hit, px);
      tag(g, [['Alert 2', '#ffd24a'], [': 10 accounts', '#f7f9fc']], tb[0], T ? tb[1] - 4 : y, YE, hit2, px);
      const la = g.p(L[0], L[1] - 0.1, L[2] - w * 1.25), lb = g.p(R[0], R[1] - 0.1, R[2] - w * 1.25);
      tag(g, 'one account, many passwords', la[0], T ? la[1] + 22 : g.H - 28, CY, 1, T ? 13 : 15);
      tag(g, '41 accounts, one password', lb[0], T ? g.H - 26 : g.H - 28, CY, 1, T ? 13 : 15);
    };
    d.place = (g) => { g.F = 9; const T = tall(g); g.S = T ? Math.min(g.W / 3.3, g.H / 5.9) : Math.min(g.H / 3.55, g.W / 6.3); g.CX = g.W * (T ? 0.455 : 0.478); g.CY = T ? g.H * 0.52 : g.H * 0.535; };
    return d;
  };
})();
