/* The pictures of the guide /guides/check-file-hash/. */
(() => {
  'use strict';
  const S = self.CyberDatScene;
  if (!S?.parts) return;
  const { TAU, clamp, ease, mix, smooth, rng, hash, CY, VI, RE, YE, TE, WH, BL } = S, { HEAD, MONO, tall, tag, on, stand, glass, sheet, virus, disc, GA } = S.parts;
  const WANNA = 'ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa';
  const INV0 = '9f3f88f5eb3d92d7ffc59951e8863922723fdbab02ebc34a637a53af05edbac5';
  const INV1 = '4d0fc5c67c3f7a214f5a3041efdb4f5dbfe8df956188ed65197ff851917f0f99';


  /* ---------- 1. one hash, five places ---------- */
  S.scenes.lookup = () => {
    const names = ['VirusTotal', 'Hybrid Analysis', 'ANY.RUN', 'MalwareBazaar', 'OTX'], cols = [CY, VI, TE, YE, '90,170,255'];
    const r = rng(4), net = [...Array(26)].map((_, i) => { const y = 1 - (2 * (i + 0.5)) / 26, q = Math.sqrt(1 - y * y); return [Math.cos(i * GA) * q, y, Math.sin(i * GA) * q]; });
    const bytes = [...Array(112)].map(() => ((r() * 256) | 0).toString(16).padStart(2, '0'));
    const wideAt = [[0.2, 1.5], [1.46, 1.5], [2.72, 1.5], [0.86, -0.98], [2.12, -0.98]], tallAt = [[-0.82, 1.95], [0.82, 1.95], [-0.82, -0.72], [0.82, -0.72], [0, -2.62]];
    const icon = [
      (g, x, y, z, a, on70) => { // seventy engines
        const P = (u, v) => g.p(x + u * 0.36, y + 0.34 + v * 0.27, z);
        g.path([P(-1.12, -1.15), P(1.12, -1.15), P(1.12, 1.15), P(-1.12, 1.15)], 1); g.fi('5,26,42', 0.92 * a); g.neon([P(-1.12, -1.15), P(1.12, -1.15), P(1.12, 1.15), P(-1.12, 1.15)], CY, 0.9 * a, 1.2, 1);
        for (let i = 0; i < 70; i++) { const u = ((i % 10) - 4.5) / 5, v = 0.84 - ((i / 10) | 0) * 0.28, o = [P(u - 0.075, v - 0.1), P(u + 0.075, v - 0.1), P(u + 0.075, v + 0.1), P(u - 0.075, v + 0.1)]; g.path(o, 1); g.fi(i < on70 * 66 ? RE : BL, (i < on70 * 66 ? 0.95 : 0.35) * a); }
      },
      (g, x, y, z, a, k, t) => glass(g, x, y + 0.04, z, 0.62, 0.56, 0.62, 0.5 + t * 0.15, VI, a, () => virus(g, x, y + 0.32, z, 0.14, t, a)),
      (g, x, y, z, a, k, t) => { // processes
        const n = [[0, 0.62], [-0.3, 0.34], [0.06, 0.34], [0.36, 0.34], [-0.4, 0.06], [-0.14, 0.06], [0.28, 0.06]], e = [[0, 1], [0, 2], [0, 3], [1, 4], [1, 5], [3, 6]], q = n.map((m) => g.p(x + m[0], y + m[1] + 0.03, z));
        e.forEach(([i, j], b) => { g.neon([q[i], q[j]], b < k * 7 ? RE : TE, 0.85 * a, 1.5); const u = (t * 0.8 + b * 0.17) % 1; g.add(); g.glow(mix(q[i][0], q[j][0], u), mix(q[i][1], q[j][1], u), 6, TE, a); g.over(); });
        q.forEach((m, i) => { const w = (i ? 15 : 19) * m[2], h = w * 0.66; g.c.beginPath(); g.c.roundRect(m[0] - w / 2, m[1] - h / 2, w, h, 3); g.fi(i < k * 7 ? '110,26,30' : '8,52,58', a); g.st(i < k * 7 ? RE : TE, a, 1.4); });
      },
      (g, x, y, z, a, k, t) => { for (let i = 0; i < 4; i++) disc(g, x, y + 0.02 + i * 0.145, z, 0.27, 0.095, i === 2 && k > 0.5 ? '120,86,20' : '32,42,54', YE, a); },
      (g, x, y, z, a, k, t) => {
        const co = Math.cos(t * 0.3), si = Math.sin(t * 0.3), q = net.map((v) => g.p(x + (v[0] * co + v[2] * si) * 0.33, y + 0.37 + v[1] * 0.33, z + (v[2] * co - v[0] * si) * 0.33));
        net.forEach((v, i) => net.forEach((w, j) => { if (j > i && Math.hypot(v[0] - w[0], v[1] - w[1], v[2] - w[2]) < 0.82) { g.path([q[i], q[j]]); g.st('90,170,255', (q[i][3] + q[j][3] < z * 2 ? 0.75 : 0.25) * a, 1); } }));
        g.add(); q.forEach((m, i) => g.glow(m[0], m[1], i < k * 9 ? 7 : 4.5, i < k * 9 ? RE : '90,170,255', a)); g.over();
      },
    ];
    const d = (g, t) => {
      const c = g.c, T = tall(g), L = T ? 1 : 0, k = ease(t / 1.6), loop = t % 12, Y = -0.78;
      const dx = T ? 0 : -1.72, dy = T ? 2.02 : 0.56, dz = T ? 0.5 : 0.1, ry = dy - (T ? 0.86 : 0.86), at = T ? tallAt : wideAt;
      g.dust(t);
      g.cam((T ? 0 : 0.04) + Math.sin(t * 0.2) * 0.05, 0.5);
      g.floor(Y - 0.02, t, BL, 30, 16, 0.3);
      if (!T) stand(g, dx, Y, dz, 1.02, CY, k, t);
      const places = at.map((p, i) => ({ i, x: p[0], z: p[1], a: smooth(t - 0.3 - i * 0.12) }));
      const seen = (i) => smooth((loop - 2.5 - i * 0.62) / 0.5) * (1 - smooth((loop - 11.3) / 0.6));
      const beam = (p) => (m) => { const u = clamp(m); return g.p(mix(dx + (T ? 0 : 0.86), p.x, u), mix(ry, Y + 0.42, u) + Math.sin(u * Math.PI) * (T ? 0.1 : 0.66), mix(dz - 0.2, p.z, u)); };
      const ray = (p) => {
        const f = beam(p), pts = [...Array(33)].map((_, i) => f(i / 32)), go = clamp((loop - 1.9 - p.i * 0.62) / 0.75), col = cols[p.i];
        g.path(pts); c.setLineDash([2, 7]); g.st(col, 0.5 * p.a, 1.4); c.setLineDash([]);
        g.add();
        if (go > 0 && go < 1) { g.trail(f, go, 0.4, col, 1, 5, 16); const q = f(go); g.glow(q[0], q[1], 20, col, 1); }
        if (seen(p.i) > 0.1) for (let i = 0; i < 3; i++) { const q = f((t * 0.33 + i / 3 + p.i * 0.13) % 1); g.glow(q[0], q[1], 7, col, 0.9 * seen(p.i)); }
        g.over();
      };
      const station = (p) => {
        const s = seen(p.i), col = cols[p.i];
        stand(g, p.x, Y, p.z, 0.44, col, p.a, t, false);
        disc(g, p.x, Y, p.z, 0.25, 0.06, '8,38,58', col, p.a);
        const m = g.p(p.x, Y + 0.45, p.z);
        g.add(); g.glow(m[0], m[1], g.S * 0.62 * m[2], col, (0.16 + 0.3 * s) * p.a); g.over();
        icon[p.i](g, p.x, Y + 0.1, p.z, p.a, s, t);
      };
      const label = (p) => { const m = g.p(p.x, Y - 0.14, p.z - 0.3); tag(g, names[p.i], m[0], m[1] + 14, cols[p.i], p.a, T ? 13 : 15); };
      const char = (i, front) => {
        const a = (i / 64) * TAU + t * 0.16, R = T ? 1.02 : 0.98, q = g.p(dx + Math.cos(a) * R, ry, dz + Math.sin(a) * R), f = Math.sin(a) < 0;
        if (f !== front || loop < 0.5 + i * 0.014 && t < 12) return;
        const s = clamp(0.62 - Math.sin(a) * 0.42, 0.16, 1);
        g.txt(WANNA[i], q[0], q[1], front ? '#dffbff' : '#4fb9d2', s, MONO(g.S * 0.118 * q[2] * (0.84 - Math.sin(a) * 0.2), 600), 'center');
      };
      places.filter((p) => p.z > 0.6).sort((a, b) => b.z - a.z).forEach((p) => { ray(p); station(p); });
      if (!T) { const m = g.p(dx, dy, dz); g.add(); const l = c.createLinearGradient(0, g.p(dx, Y, dz)[1], 0, m[1] - g.S); l.addColorStop(0, `rgba(${CY},${0.34 * k})`); l.addColorStop(1, `rgba(${CY},0)`); const A = g.p(dx - 0.72, Y, dz), B = g.p(dx + 0.72, Y, dz); g.path([A, B, [m[0] + g.S * 0.5, m[1] - g.S], [m[0] - g.S * 0.5, m[1] - g.S]], 1); c.fillStyle = l; c.fill(); g.over(); }
      { const m = g.p(dx, dy, dz); g.add(); g.glow(m[0], m[1], g.S * 1.25, CY, 0.3 * k); g.over(); }
      for (let i = 0; i < 64; i++) char(i, false);
      const scan = smooth((Math.sin(t * 1.5) + 1) / 2);
      const P = sheet(g, dx, dy + 0.03 * Math.sin(t * 1.2), dz, (T ? 0.9 : 0.9) * k + 0.001, -0.3 + Math.sin(t * 0.45) * 0.16, CY, 1, (x) => {
        x.font = MONO(13.5); x.textAlign = 'left';
        for (let n = 0; n < 112; n++) { const u = n % 8, v = (n / 8) | 0, y = 44 + v * 15.2; if (v < 3 && u > 4) continue; const hot = Math.abs(y / 260 - (1 - scan)) < 0.06; x.fillStyle = hot ? '#ffffff' : hash(n, 5) > 0.86 ? '#ff8d80' : hash(n, 9) > 0.6 ? '#6fe3f5' : '#3f93b2'; x.fillText(bytes[n], 15 + u * 22, y); }
      });
      { const a = P(-0.56, scan - 0.5, -2.4), b = P(0.56, scan - 0.5, -2.4); g.add(); g.neon([a, b], CY, 1, 2.4); g.glow((a[0] + b[0]) / 2, a[1], g.S * 0.55, CY, 0.4); g.over(); }
      for (let i = 0; i < 64; i++) char(i, true);
      places.filter((p) => p.z <= 0.6).sort((a, b) => b.z - a.z).forEach((p) => { ray(p); station(p); });
      places.forEach(label);
      if (!T) { const m = g.p(dx, Y - 0.14, dz - 0.95); tag(g, 'One SHA-256 hash', m[0], m[1] + 12, CY, k); }
    };
    d.place = (g) => { g.F = 9; const T = tall(g); g.S = T ? Math.min(g.W / 3.2, g.H / 6.25) : Math.min(g.H / 3.62, g.W / 6.4); g.CX = T ? g.W / 2 : g.W * 0.45; g.CY = T ? g.H * 0.475 : g.H * 0.475; };
    return d;
  };

  /* ---------- 2. one character, another hash ---------- */
  S.scenes.fingerprint = () => {
    const A = [...INV0].map((v) => parseInt(v, 16)), B = [...INV1].map((v) => parseInt(v, 16)), changed = A.filter((v, i) => v !== B[i]).length;
    const d = (g, t) => {
      const c = g.c, T = tall(g), base = -0.72, Y = base, pitch = 0.215, loop = t % 12, yaw = 0.5 + Math.sin(t * 0.17) * 0.07;
      const flip = t < 1.5 ? 0 : smooth((loop - 1.9) / 0.35) * (1 - smooth((loop - 11.2) / 0.4)), wave = loop - 2.2;
      g.dust(t);
      g.cam(yaw, T ? 0.52 : 0.5);
      g.floor(Y - 0.06, t, BL, 30, 16, 0.3);
      const side = (n) => { const o = (n ? 1 : -1) * 1.24; return T ? { x: 0, z: 0, y: n ? -1.42 : 1.24 } : { x: Math.cos(yaw) * o, z: Math.sin(yaw) * o, y: 0 }; };
      const city = (n) => {
        const s = side(n), Y = base + s.y, col = n ? YE : CY, k = ease((t - n * 0.25) / 1.5);
        g.box(s.x, Y - 0.1, s.z, 2.02, 0.1, 2.02, 0, [9, 34, 52], n ? '190,160,80' : CY, 1);
        { const m = g.p(s.x, Y, s.z); g.add(); g.glow(m[0], m[1], g.S * 1.5, col, 0.2 * k); g.over(); }
        const list = [];
        for (let i = 0; i < 64; i++) {
          const x = ((i % 8) - 3.5) * pitch, z = (3.5 - ((i / 8) | 0)) * pitch, D = Math.hypot(x + 0.7, z - 0.7), m = n ? smooth((wave - D * 0.75) / 0.5) * (flip > 0 ? 1 : 0) * (1 - smooth((loop - 11.2) / 0.5)) : 0;
          const v = n ? mix(A[i], B[i], m) : A[i], jolt = n && A[i] !== B[i] ? Math.sin(m * Math.PI) * 2.2 : 0;
          list.push({ i, x: s.x + x, z: s.z + z, h: (0.05 + ((v + jolt) / 15) * 0.84) * k, hot: n && A[i] !== B[i] ? m : 0, v: Math.round(v) });
        }
        list.sort((a, b) => g.p(b.x, Y, b.z)[3] - g.p(a.x, Y, a.z)[3]);
        for (const o of list) {
          const q = o.v / 15, cold = [mix(8, 22, q), mix(52, 128, q), mix(76, 156, q)], warm = [mix(74, 190, q), mix(54, 142, q), mix(16, 34, q)];
          g.box(o.x, Y, o.z, 0.155, o.h, 0.155, 0, cold.map((v, j) => mix(v, warm[j], o.hot)), o.hot > 0.5 ? YE : '80,214,238', 1);
          const top = g.p(o.x, Y + o.h, o.z);
          on(g, g.p(o.x - 0.0775, Y + o.h, o.z + 0.0775), g.p(o.x + 0.0775, Y + o.h, o.z + 0.0775), g.p(o.x - 0.0775, Y + o.h, o.z - 0.0775), 10, 10, (x) => { x.font = '700 9px "JetBrains Mono",monospace'; x.textAlign = 'center'; x.fillStyle = o.hot > 0.5 ? '#2a1c00' : '#e9fdff'; x.fillText(o.v.toString(16), 5, 8.2); });
          if (o.v > 12) { g.add(); g.glow(top[0], top[1], 13, o.hot > 0.5 ? YE : CY, 0.5); g.over(); }
        }
        return s;
      };
      const S0 = city(0);
      const S1 = city(1);
      const one = flip > 0.5, px = T ? 14 : 17;
      const put = (s, n) => { const m = g.p(s.x, Y - 0.1, s.z - 1.01), w = g.p(s.x + 1.01, Y - 0.1, s.z - 1.01); return [(m[0] + (T ? w[0] : w[0])) / 2, Math.max(m[1], w[1]) + (T ? 24 : 32)]; };
      const a = put(S0, 0), b = put(S1, 1), y = T ? 0 : Math.max(a[1], b[1]), mid = (s) => g.p(s.x, Y, s.z)[0];
      tag(g, [['invoice 10', '#f7f9fc'], ['0', '#00d9f5'], [' EUR', '#f7f9fc']], mid(S0), T ? 24 : g.H - 28, CY, 1, px);
      tag(g, [['invoice 10', '#f7f9fc'], [one ? '1' : '0', one ? '#ffd24a' : '#00d9f5'], [' EUR', '#f7f9fc']], mid(S1), g.H - 28, one ? YE : CY, 1, px);
      const show = smooth((wave - 2.2) / 0.5) * (1 - smooth((loop - 11) / 0.3));
      if (!T) {
        const f = (u) => { const p0 = g.p(S0.x, Y + 1.3, S0.z), p1 = g.p(S1.x, Y + 1.3, S1.z); return [mix(p0[0], p1[0], u), mix(p0[1], p1[1], u) - Math.sin(u * Math.PI) * g.S * 0.3]; };
        g.path([...Array(25)].map((_, i) => f(i / 24))); c.setLineDash([3, 7]); g.st(YE, 0.55, 1.5); c.setLineDash([]);
        const u = clamp((loop - 1.9) / 0.9); g.add(); if (u > 0 && u < 1) { g.trail(f, u, 0.5, YE, 1, 5); const q = f(u); g.glow(q[0], q[1], 22, YE, 1); } g.over();
        const m = f(0.5); tag(g, [[changed + ' of 64', '#ffd24a'], [' characters are different', '#f7f9fc']], m[0], m[1] - 4, YE, show, 16);
      } else tag(g, [[changed + ' of 64', '#ffd24a'], [' are different', '#f7f9fc']], g.W / 2, g.H * 0.512, YE, show, 13);
    };
    d.place = (g) => { g.F = 7; const T = tall(g); g.S = T ? Math.min(g.W / 3.05, g.H / 5.5) : Math.min(g.H / 3.25, g.W / 5.7); g.CX = g.W / 2; g.CY = T ? g.H * 0.445 : g.H * 0.44; };
    return d;
  };

  /* ---------- 3. two files, 66 detections each ---------- */
  S.scenes.twins = () => {
    const d = (g, t) => {
      const c = g.c, T = tall(g), Y = -0.8, loop = t % 13, k = ease(t / 1.5);
      g.dust(t);
      g.cam(Math.sin(t * 0.2) * 0.07, T ? 0.3 : 0.27);
      g.floor(Y - 0.02, t, BL, 30, 16, 0.3);
      const jar = (x, y0, total, bad) => {
        const Yb = y0 + Y, col = bad ? RE : TE, z = 0, R = 0.78, H = 1.42, lit = Math.round(66 * smooth((t - 0.9) / 2)), cy = Yb + 0.74;
        stand(g, x, Yb, z, 1.28, col, k, t, false);
        const post = (i) => {
          const a = (i / total) * TAU + 0.02, on1 = i < lit, r = 1.13, p0 = g.p(x + Math.cos(a) * r, Yb, z + Math.sin(a) * r), p1 = g.p(x + Math.cos(a) * r, Yb + (on1 ? 0.2 : 0.09) * k, z + Math.sin(a) * r);
          c.lineCap = 'butt'; g.path([p0, p1]); g.st(on1 ? YE : BL, on1 ? 0.95 : 0.6, 5.4 * p0[2] * (g.S / 190));
          if (on1) { g.add(); g.glow(p1[0], p1[1], 10 * (g.S / 190) + 2, YE, 0.5 + 0.35 * Math.sin(t * 3 - i * 0.35)); g.over(); }
        };
        for (let i = 0; i < total; i++) if (Math.sin((i / total) * TAU) >= 0) post(i);
        // the back of the cylinder
        for (const [yy, a] of [[Yb + 0.05, 0.4], [Yb + H, 0.5]]) { g.path(g.ring(R, yy, 64, x, z)); g.st(col, a * k, 1.3); }
        const back = g.ring(R, Yb + 0.05, 64, x, z).slice(0, 33), up = g.ring(R, Yb + H, 64, x, z).slice(0, 33).reverse(); g.path([...back, ...up], 1); g.fi(col, 0.05);
        if (bad) {
          const files = [...Array(7)].map((_, i) => { const a = (i / 7) * TAU + t * 0.4; return { a, x: x + Math.cos(a) * 0.55, z: Math.sin(a) * 0.55, y: cy + Math.sin(a * 2 + t) * 0.2, i }; });
          const file = (f) => { const l = smooth((t - 1.6 - f.i * 0.22) / 0.4); sheet(g, f.x, f.y, f.z, 0.17, -0.25, l > 0.5 ? RE : CY, f.z > 0 ? 0.75 : 1, (e) => { e.strokeStyle = e.fillStyle = l > 0.5 ? '#ff8d80' : '#6fe3f5'; if (l > 0.5) { e.lineWidth = 17; e.beginPath(); e.arc(100, 122, 32, Math.PI, 0); e.stroke(); e.fillRect(52, 122, 96, 78); } else { e.lineWidth = 14; for (let n = 0; n < 4; n++) e.fillRect(34, 92 + n * 36, n % 2 ? 92 : 130, 13); } }); };
          files.filter((f) => f.z > 0).forEach(file);
          virus(g, x, cy, z, 0.34 * k, t);
          files.filter((f) => f.z <= 0).forEach(file);
        } else {
          const m = g.p(x, cy, z); g.add(); g.glow(m[0], m[1], g.S * 0.95, TE, 0.36 * k); g.over();
          for (const [r, s, q] of [[0.56, 0.3, 0.22], [0.5, -0.24, -0.3]]) { const o = []; for (let i = 0; i <= 60; i++) { const a = (i / 60) * TAU; o.push(g.p(x + Math.cos(a) * r, cy + Math.cos(a + t * s) * q, z + Math.sin(a) * r)); } g.path(o); g.st(TE, 0.45, 1.2); }
          sheet(g, x, cy + 0.02 * Math.sin(t * 1.3), z, 0.64 * k + 0.001, Math.sin(t * 0.4) * 0.32, TE, 1, (e) => {
            e.textAlign = 'center'; e.fillStyle = '#eafffb'; e.font = HEAD(44); e.fillText('EICAR', 100, 122); e.fillStyle = '#7ef0da'; e.font = MONO(21); e.fillText('test file', 100, 152); e.font = MONO(18); e.fillText('68 bytes', 100, 222);
            e.fillStyle = 'rgba(126,240,218,.35)'; e.fillRect(40, 176, 120, 5); e.fillRect(40, 189, 84, 5);
          });
        }
        // the front of the glass
        const fa = g.ring(R, Yb + 0.05, 64, x, z).slice(32, 65), fb = g.ring(R, Yb + H, 64, x, z).slice(32, 65).reverse(), q = [...fa, ...fb], l = c.createLinearGradient(fa[0][0], 0, fa[32][0], 0);
        [[0, 0.3], [0.07, 0.07], [0.2, 0.02], [0.26, 0.17], [0.31, 0.03], [0.8, 0.02], [0.93, 0.09], [1, 0.32]].forEach(([s, a]) => l.addColorStop(s, `rgba(${s === 0.26 ? WH : col},${a})`));
        g.path(q, 1); c.fillStyle = l; c.fill();
        g.neon(g.ring(R, Yb + H, 64, x, z), col, 0.9 * k, 1.5); g.path(fa); g.st(col, 0.8, 1.4); g.path([fa[0], fb[32]]); g.st(col, 0.55, 1.2); g.path([fa[32], fb[0]]); g.st(col, 0.55, 1.2);
        for (let i = 0; i < total; i++) if (Math.sin((i / total) * TAU) < 0) post(i);
        // the number
        const top = g.p(x, Yb + H + (T ? 0.3 : 0.2), z), big = Math.round(g.S * 0.36);
        if (!T) top[1] = g.p(0, Yb + H + 0.22, 0)[1]; // both numbers on one line
        c.font = HEAD(big); const w1 = c.measureText(String(lit)).width; c.font = HEAD(big * 0.44, 600); const w2 = c.measureText(' of ' + total).width, x0 = top[0] - (w1 + w2) / 2;
        g.add(); g.glow(top[0], top[1] - big * 0.3, big * 2.1, YE, 0.17); g.over();
        g.txt(String(lit), x0, top[1], '#ffd24a', 1, HEAD(big)); g.txt(' of ' + total, x0 + w1, top[1], '#f7f9fc', 1, HEAD(big * 0.44, 600));
        const low = g.p(x, Yb, z - 1.3);
        tag(g, bad ? [['WannaCry', '#ff8d80'], [' encrypts files', '#f7f9fc']] : [['EICAR', '#7ef0da'], [' harmless test', '#f7f9fc']], low[0], T ? low[1] + 16 : g.H - 28, col, k, T ? 13 : 16);
      };
      if (T) { jar(0, 1.55, 70, true); jar(0, -1.42, 68, false); } else { jar(-1.46, 0, 70, true); jar(1.46, 0, 68, false); }
    };
    d.place = (g) => { g.F = 10; const T = tall(g); g.S = T ? Math.min(g.W / 2.8, g.H / 6.15) : Math.min(g.H / 2.95, g.W / 5.8); g.CX = g.W / 2; g.CY = T ? g.H * 0.49 : g.H * 0.5; };
    return d;
  };

  /* ---------- 4. what WannaCry does in the sandbox ---------- */
  S.scenes.sandbox = () => {
    const d = (g, t) => {
      const c = g.c, T = tall(g), Y = -0.72, loop = t % 12, k = ease(t / 1.5), W = T ? 2.35 : 3.7, D = T ? 2.3 : 1.9, H = 1.55;
      const hit = (i) => smooth((loop - 2.3 - i * 1.15) / 0.5) * (1 - smooth((loop - 11.3) / 0.5));
      g.dust(t);
      const yaw = (T ? 0.34 : 0.3) + Math.sin(t * 0.18) * 0.07;
      g.cam(yaw, 0.34);
      g.floor(Y - 0.05, t, BL, 30, 16, 0.3);
      const spots = T ? [[-0.78, 0.34], [0.5, 0.8], [0.7, -0.42]] : [[-1.3, 0.12], [0.16, 0.68], [1.34, -0.16]], hub = T ? [0.0, -0.84] : [-0.32, -0.56];
      const words = [[['deletes ', '#f7f9fc'], ['backup copies', '#ff8d80']], [['changes ', '#f7f9fc'], ['recovery settings', '#ff8d80']], [['adds itself to ', '#f7f9fc'], ['autostart', '#ff8d80']]];
      const core = [hub[0], Y + 0.48, hub[1]];
      { const m = g.p(0, Y, 0); g.add(); g.glow(m[0], m[1], g.S * (T ? 1.9 : 2.5), CY, 0.16 * k); g.over(); }
      g.box(0, Y - 0.1, 0, W + 0.24, 0.1, D + 0.24, 0, [9, 34, 52], CY, 1);
      const things = [
        (x, z, a) => { // backup copies
          for (let i = 0; i < 4; i++) { const gone = clamp(a * 1.8 - (3 - i) * 0.28), al = 1 - gone * 0.86; disc(g, x, Y + i * 0.17, z, 0.34, 0.12, a > 0.3 ? '74,26,34' : '10,62,84', a > 0.3 ? RE : CY, al); if (gone > 0.05) { g.add(); for (let n = 0; n < 12; n++) { const u = (t * 0.45 + hash(n, i)) % 1, an = hash(i, n) * TAU, q = g.p(x + Math.cos(an) * (0.34 + u * 0.24), Y + i * 0.17 + 0.1 + u * 0.55, z + Math.sin(an) * (0.34 + u * 0.24)); g.glow(q[0], q[1], 5 * (1 - u) + 1, RE, gone * (1 - u)); } g.over(); } }
        },
        (x, z, a) => { // settings
          const P = g.box(x, Y, z, 0.86, 0.74, 0.1, 0, [10, 44, 64], a > 0.5 ? RE : CY, 1);
          on(g, P(-1, 1, -1), P(1, 1, -1), P(-1, 0, -1), 172, 148, (e) => {
            e.fillStyle = '#bfeaf5'; e.font = HEAD(18, 600); e.fillText('Recovery', 14, 28);
            for (let i = 0; i < 3; i++) { const o = smooth((a - 0.15 - i * 0.22) / 0.25), yy = 58 + i * 32; e.fillStyle = 'rgba(120,200,225,.35)'; e.fillRect(14, yy - 5, [70, 86, 60][i], 9); e.beginPath(); e.roundRect(118, yy - 11, 40, 20, 10); e.fillStyle = o > 0.5 ? 'rgba(255,92,80,.35)' : 'rgba(46,230,197,.4)'; e.fill(); e.strokeStyle = o > 0.5 ? '#ff5c50' : '#2ee6c5'; e.lineWidth = 2; e.stroke(); e.beginPath(); e.arc(mix(148, 128, o), yy - 1, 7, 0, TAU); e.fillStyle = '#f7f9fc'; e.fill(); }
          });
        },
        (x, z, a) => { // autostart
          const P = g.box(x, Y, z, 0.82, 0.72, 0.1, 0, [10, 44, 64], a > 0.5 ? RE : CY, 1);
          on(g, P(-1, 1, -1), P(1, 1, -1), P(-1, 0, -1), 164, 144, (e) => {
            e.fillStyle = '#bfeaf5'; e.font = HEAD(18, 600); e.fillText('Autostart', 14, 28);
            for (let i = 0; i < 2; i++) { e.fillStyle = 'rgba(120,200,225,.3)'; e.fillRect(14, 46 + i * 24, 136, 17); e.fillStyle = '#4fb9d2'; e.fillRect(20, 51 + i * 24, 8, 8); e.fillRect(36, 52 + i * 24, [64, 82][i], 5); }
            const o = smooth((a - 0.3) / 0.5); e.globalAlpha = o; e.fillStyle = 'rgba(255,92,80,.4)'; e.fillRect(14, 96, 136, 26); e.strokeStyle = '#ff5c50'; e.lineWidth = 2; e.strokeRect(14, 96, 136, 26); e.fillStyle = '#ffffff'; e.font = MONO(13); e.fillText('tasksche.exe', 24, 114); e.globalAlpha = 1;
          });
        },
      ];
      const arm = (i) => {
        const s = spots[i], f = (u) => { const h = Math.sin(u * Math.PI) * (i === 2 ? 0.03 : 0.3); return g.p(mix(core[0], s[0] - (i === 2 ? 0.43 : 0), u), mix(core[1], Y + [0.66, 0.76, 0.4][i], u) + h + Math.sin(u * 15 + t * 9 + i) * 0.022 * Math.sin(u * Math.PI), mix(core[2], s[1] - (i === 2 ? 0.05 : 0.14), u)); }, go = clamp((loop - 1.7 - i * 1.15) / 0.8) * (loop > 11.3 ? 1 - smooth((loop - 11.3) / 0.5) : 1);
        if (go <= 0) return;
        g.add(); g.neon([...Array(29)].map((_, n) => f((n / 28) * go)), RE, 1, 2.3); const e = f(go); g.glow(e[0], e[1], 18, RE, 1);
        for (let n = 0; n < 4; n++) { const q = f(((t * 0.7 + n / 4) % 1) * go); g.glow(q[0], q[1], 9, n % 2 ? YE : RE, 0.9); } g.over();
      };
      glass(g, 0, Y, 0, W, H * k + 0.01, D, 0, CY, k, () => {
        for (let i = -6; i <= 6; i++) { g.path([g.p((i / 6) * W * 0.5, Y, -D / 2), g.p((i / 6) * W * 0.5, Y, D / 2)]); g.st(CY, 0.13, 1); g.path([g.p(-W / 2, Y, (i / 6) * D * 0.5), g.p(W / 2, Y, (i / 6) * D * 0.5)]); g.st(CY, 0.13, 1); }
        const all = [...spots.map((s, i) => ({ d: g.p(s[0], Y, s[1])[3], f: () => { const m = g.p(s[0], Y, s[1]), h = hit(i); g.add(); g.glow(m[0], m[1], g.S * 0.55, h > 0.5 ? RE : CY, 0.4); g.over(); things[i](s[0], s[1], h); } })), { d: g.p(...core)[3], f: () => { stand(g, core[0], Y, core[2], 0.34, RE, 1, t, false); virus(g, core[0], core[1], core[2], 0.3 * k, t); } }];
        all.sort((a, b) => b.d - a.d).forEach((o) => o.f());
        spots.forEach((_, i) => arm(i));
        // the sandbox watches
        const u = (Math.sin(t * 0.8) + 1) / 2, x = mix(-W / 2, W / 2, u), q = [g.p(x, Y, -D / 2), g.p(x, Y, D / 2), g.p(x, Y + H, D / 2), g.p(x, Y + H, -D / 2)];
        g.add(); g.path(q, 1); g.fi(CY, 0.07); g.path(q, 1); g.st(CY, 0.3, 1); g.over();
      });
      for (const [x, z] of [[-1, -1], [1, -1], [1, 1], [-1, 1]]) { const q = g.p((x * W) / 2, Y + H, (z * D) / 2); g.add(); g.glow(q[0], q[1], 15, CY, 0.8 + 0.2 * Math.sin(t * 4)); g.over(); }
      const head = g.p(0, Y + H, T ? D / 2 : D / 2);
      tag(g, 'Sandbox: an isolated test computer', T ? g.W / 2 : head[0], head[1] - 24, CY, k, T ? 13 : 16);
      spots.forEach((s, i) => { if (T) return; const m = g.p(s[0], Y, -D / 2 - 0.12), x = [0.19, 0.5, 0.81][i] * g.W; tag(g, words[i], x, g.H - 30, RE, hit(i), 15); });
      if (T) spots.forEach((s, i) => tag(g, words[i], g.W / 2, g.H - 112 + i * 38, RE, hit(i), 13));
    };
    d.place = (g) => { g.F = 7; const T = tall(g); g.F = 9; g.S = T ? Math.min(g.W / 3.5, g.H / 4) : Math.min(g.H / 3.22, g.W / 5.6); g.CX = g.W / 2; g.CY = T ? g.H * 0.4 : g.H * 0.44; };
    return d;
  };
})();
