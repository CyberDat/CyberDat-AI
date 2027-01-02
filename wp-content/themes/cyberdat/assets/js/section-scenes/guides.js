/* Guides: a mountain of light with a trail. Every guide is a marker on the trail. data.guides: short names, in order. */
(() => {
  'use strict';
  const S = self.CyberDatScene;
  if (!S) return;
  const { TAU, clamp, ease, mix, smooth, rng, CY, VI, YE, WH, BL } = S;
  const COLS = 108, ROWS = 38, X0 = -3.5, X1 = 5.4, Z0 = -1.75, Z1 = 2.3;
  const hill = (x, z, a, b, w, d, h) => h * Math.exp(-(((x - a) / w) ** 2) - ((z - b) / d) ** 2);
  const R = rng(41), waves = [...Array(7)].map(() => [2.2 + R() * 4.5, 1.6 + R() * 4.5, R() * TAU, 0.35 + R() * 0.65]);
  /** The land: one summit, two shoulders, and a grain that fades towards the plain. */
  const land = (x, z) => {
    const big = hill(x, z, 0.3, 0.75, 0.92, 1.05, 1.34) + hill(x, z, -1.5, 1.15, 0.72, 0.8, 0.74) + hill(x, z, 2.05, 1.2, 0.72, 0.85, 0.86) + hill(x, z, 3.55, 1.45, 0.8, 0.8, 0.6) + hill(x, z, 4.6, 0.9, 0.7, 0.9, 0.3) + hill(x, z, -0.55, -0.35, 0.85, 0.6, 0.2) + hill(x, z, 1.1, -0.2, 0.8, 0.6, 0.24);
    let grain = 0;
    for (const [a, b, c, d] of waves) grain += d * Math.abs(Math.sin(x * a + c + Math.sin(z * b) * 0.7)) * Math.cos(z * b * 0.8 + c * 2);
    return Math.max(0, big + grain * 0.042 * smooth(big * 2.2)) * smooth((z - Z0) / 0.5) * smooth((X1 - x) / 0.9) * smooth((x - X0) / 0.9);
  };
  const grid = [...Array(ROWS)].map((_, j) => {
    const z = mix(Z1, Z0, j / (ROWS - 1)); // from the back to the front
    return { z, h: [...Array(COLS + 1)].map((__, i) => land(mix(X0, X1, i / COLS), z)) };
  });
  /** The trail climbs in bends on the side one can see. */
  const bends = [[-1.95, -1.3], [-0.95, -1.22], [0.35, -1.04], [1.28, -0.72], [0.95, -0.36], [0.05, -0.3], [-0.5, -0.08], [-0.28, 0.16], [0.35, 0.2], [0.72, 0.36], [0.5, 0.56], [0.3, 0.72]];
  const trail = (() => {
    const out = [];
    for (let i = 0; i < bends.length - 1; i++) {
      const p = [bends[i - 1] || bends[i], bends[i], bends[i + 1], bends[i + 2] || bends[i + 1]];
      for (let k = 0; k < 14; k++) {
        const t = k / 14, f = (n) => 0.5 * (2 * p[1][n] + (p[2][n] - p[0][n]) * t + (2 * p[0][n] - 5 * p[1][n] + 4 * p[2][n] - p[3][n]) * t * t + (3 * p[1][n] - p[0][n] - 3 * p[2][n] + p[3][n]) * t ** 3);
        out.push([f(0), f(1)]);
      }
    }
    out.push(bends[bends.length - 1]);
    const pts = out.map(([x, z]) => [x, land(x, z) + 0.025, z]), at = [0];
    for (let i = 1; i < pts.length; i++) at.push(at[i - 1] + Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1], pts[i][2] - pts[i - 1][2]));
    const all = at[at.length - 1];
    return (k) => {
      const want = clamp(k) * all;
      let i = 1;
      while (i < at.length - 1 && at[i] < want) i++;
      const f = clamp((want - at[i - 1]) / (at[i] - at[i - 1] || 1)), a = pts[i - 1], b = pts[i];
      return [mix(a[0], b[0], f), mix(a[1], b[1], f), mix(a[2], b[2], f)];
    };
  })();

  S.scenes.guides = (data) => {
    const names = data.guides, N = names.length, GO = 1.15, REST = 1.95, LEG = GO + REST, END = 2.6, ALL = N * LEG + END;
    const stop = (i) => (N > 1 ? 0.1 + (0.9 * i) / (N - 1) : 1);
    const draw = (g, t) => {
      const c = g.c, grow = ease(t / 1.8), up = (y) => y * grow;
      g.cam(Math.sin(t * 0.16) * 0.1, 0.3);
      const P = (x, y, z) => g.p(x, up(y), z);

      /* the land, row after row from the back: each hides what lies behind it */
      const top = g.p(0.3, 1.45, 0.75)[1], low = g.p(0, 0, Z0)[1], light = c.createLinearGradient(0, top, 0, low);
      light.addColorStop(0, 'rgba(190,178,255,1)');
      light.addColorStop(0.16, 'rgba(120,170,255,.95)');
      light.addColorStop(0.4, 'rgba(0,217,245,.78)');
      light.addColorStop(0.75, 'rgba(38,120,168,.55)');
      light.addColorStop(1, 'rgba(38,100,150,.16)');
      const body = c.createLinearGradient(0, top, 0, low);
      body.addColorStop(0, '#16355c');
      body.addColorStop(0.45, '#0a2740');
      body.addColorStop(1, '#071523');
      const level = ((t * 0.34) % 1.9) - 0.15, spots = [];
      for (const row of grid) {
        const q = row.h.map((h, i) => P(mix(X0, X1, i / COLS), h, row.z));
        c.beginPath();
        q.forEach((m, i) => (i ? c.lineTo(m[0], m[1]) : c.moveTo(m[0], m[1])));
        const a = P(X1, 0, row.z), b = P(X0, 0, row.z);
        c.lineTo(a[0], a[1] + 3); c.lineTo(b[0], b[1] + 3); c.closePath();
        c.fillStyle = body; c.fill();
        c.beginPath();
        q.forEach((m, i) => (i ? c.lineTo(m[0], m[1]) : c.moveTo(m[0], m[1])));
        c.lineJoin = 'round'; c.strokeStyle = light; c.lineWidth = 1.15 * q[COLS >> 1][2]; c.stroke();
        row.h.forEach((h, i) => { if (h > 0.07 && Math.abs(h - level) < 0.028) spots.push(q[i]); });
      }
      /* a wave of light that climbs */
      g.add();
      for (const q of spots) g.glow(q[0], q[1], 5, CY, 0.5);
      g.over();
      /* nothing behind the text, and a soft end on a very wide screen */
      if (g.mode === 'band') {
        const m = c.createLinearGradient(g.tx - 10, 0, g.tx + g.w * 0.17, 0);
        m.addColorStop(0, 'rgba(0,0,0,0)'); m.addColorStop(1, 'rgba(0,0,0,1)');
        c.globalCompositeOperation = 'destination-in'; c.fillStyle = m; c.fillRect(0, 0, g.W, g.H);
        const edge = g.left + g.w, far = c.createLinearGradient(edge, 0, edge + 430, 0);
        far.addColorStop(0, 'rgba(0,0,0,1)'); far.addColorStop(1, 'rgba(0,0,0,0)');
        c.fillStyle = far; c.fillRect(0, 0, g.W, g.H); g.over();
      }
      g.dust(t);

      /* the trail: dim ahead, bright behind the walker */
      const go = Math.max(0, t - 1.5), now = go % ALL, leg = Math.min(N - 1, Math.floor(now / LEG)), part = now - leg * LEG;
      const from = leg ? stop(leg - 1) : 0, k = mix(from, stop(leg), smooth(part / GO)), here = part > GO, done = now > N * LEG - 0.2;
      const out = 1 - smooth((now - ALL + 0.7) / 0.7), on = (u) => P(...trail(u)), born = smooth((t - 1.1) / 0.8);
      const line = (a, b, n) => { const o = []; for (let i = 0; i <= n; i++) o.push(on(mix(a, b, i / n))); return o; };
      c.setLineDash([2, 6]); g.path(line(k, 1, 90)); c.lineCap = 'round'; g.st(WH, 0.75 * born, 1.7); c.setLineDash([]);
      g.add();
      g.neon(line(0, k, 110), YE, 0.95 * born * out, 2.1);
      for (let i = 0; i < 3; i++) { const u = k * (((t * 0.32 + i / 3) % 1)), q = on(u); g.glow(q[0], q[1], 6, YE, 0.7 * born * out * Math.sin(Math.PI * ((t * 0.32 + i / 3) % 1))); }
      const w = on(k);
      g.glow(w[0], w[1], 20, YE, 0.9 * born * out);
      g.glow(w[0], w[1], 8, WH, born * out);
      /* the summit */
      const peak = trail(1), e = P(...peak), sky = P(peak[0], peak[1] + 0.42, peak[2]), beam = c.createLinearGradient(0, e[1], 0, sky[1]), lit = done ? out : 0.28;
      beam.addColorStop(0, `rgba(${done ? YE : VI},${0.6 * lit * grow})`);
      beam.addColorStop(1, `rgba(${done ? YE : VI},0)`);
      c.fillStyle = beam; c.beginPath(); c.moveTo(e[0] - 2, e[1]); c.lineTo(e[0] + 2, e[1]); c.lineTo(sky[0] + 9, sky[1]); c.lineTo(sky[0] - 9, sky[1]); c.closePath(); c.fill();
      if (done) for (let i = 0; i < 3; i++) {
        const u = ((now - N * LEG + 3) * 0.55 + i / 3) % 1;
        g.path(g.ring(0.1 + u * 0.95, up(peak[1]) - u * 0.75, 60, peak[0], peak[2]));
        g.st(YE, (1 - u) * 0.75 * out, 1.5);
      }
      g.over();

      /* the markers, the near ones last */
      const marks = names.map((name, i) => ({ name, i, at: trail(stop(i)) })).sort((a, b) => b.at[2] - a.at[2]);
      for (const m of marks) {
        const pop = ease((t - 1.5 - m.i * 0.12) / 0.5);
        if (pop <= 0) continue;
        const past = (m.i < leg || (m.i === leg && here)) && out > 0.5, cur = m.i === leg && here && !done, col = past ? YE : CY;
        const foot = P(...m.at), head = P(m.at[0], m.at[1] + 0.22 * pop, m.at[2]), r = (cur ? 13.5 : 11) * (g.mode === 'phone' ? 0.86 : 1) * pop;
        g.path([foot, head]); g.st(col, 0.9, 1.5);
        g.add();
        g.glow(foot[0], foot[1], 9, col, 0.9);
        g.glow(head[0], head[1], r * (cur ? 3 : 2), col, cur ? 0.55 + 0.15 * Math.sin(t * 4) : 0.3);
        g.over();
        c.beginPath(); c.arc(head[0], head[1], r, 0, TAU);
        c.fillStyle = past ? 'rgb(255,210,74)' : 'rgba(6,26,43,.96)'; c.fill();
        g.st(col, 1, 1.5);
        g.txt(String(m.i + 1), head[0], head[1] + r * 0.37, past ? '#1b1503' : '#d9f8ff', pop, `700 ${Math.round(r * 1.12)}px "Space Grotesk",Inter,sans-serif`, 'center');
        m.head = head;
      }
      /* the name of the guide the walker has reached */
      const cur = marks.find((m) => m.i === leg);
      if (cur && cur.head && here && !done) {
        const a = smooth((part - GO) / 0.25) * (1 - smooth((part - LEG + 0.25) / 0.25));
        if (cur.head[1] > 50) g.pill(cur.name, cur.head[0], cur.head[1] - 33, YE, a, 'center');
        else g.pill(cur.name, cur.head[0] + 24, cur.head[1], YE, a); // no room above the summit
      }
    };
    draw.place = (g) => {
      g.F = 7;
      g.S = g.mode === 'phone' ? g.hh * 0.4 : g.hh * 0.41;
      g.CX = g.ax - (g.mode === 'band' ? 4 : 18);
      g.CY = g.hh * (g.mode === 'phone' ? 0.83 : 0.8);
    };
    return draw;
  };
})();
