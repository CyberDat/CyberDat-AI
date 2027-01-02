/*
 * The moving picture in the head of a section (template-parts/components/section-hero.php) and on the topic tiles of News: a small 3D
 * stage on a 2D canvas. Every scene is a file of its own and registers itself in CyberDatScene.scenes; a page loads this file and
 * its scene, the tiles bring theirs when they come near. No library, no request to another site; the text of the page never waits for it.
 * A scene is a function (data, tile) that returns draw(g, seconds) with draw.place(g), which sets the camera for a size.
 */
(() => {
  'use strict';
  const TAU = Math.PI * 2;
  const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x));
  const ease = (x) => 1 - (1 - clamp(x)) ** 3;
  const mix = (a, b, k) => a + (b - a) * k;
  const smooth = (x) => { x = clamp(x); return x * x * (3 - 2 * x); };
  /** Numbers that look random and are the same on every visit. */
  const rng = (a) => () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const hash = (a, b) => rng(a * 7919 + b * 104729 + 13)();
  const CY = '0,217,245', VI = '157,140,255', RE = '255,92,80', YE = '255,210,74', TE = '46,230,197', WH = '232,247,255', BL = '58,140,190';
  const MONO = '500 13px "JetBrains Mono",ui-monospace,monospace';

  /** A point of light, drawn once per colour. */
  const sprites = {};
  function sprite(colour) {
    if (sprites[colour]) return sprites[colour];
    const canvas = document.createElement('canvas');
    canvas.width = canvas.height = 64;
    const x = canvas.getContext('2d'), light = x.createRadialGradient(32, 32, 0, 32, 32, 32);
    light.addColorStop(0, 'rgba(255,255,255,1)');
    light.addColorStop(0.12, `rgba(${colour},.95)`);
    light.addColorStop(0.35, `rgba(${colour},.32)`);
    light.addColorStop(1, `rgba(${colour},0)`);
    x.fillStyle = light;
    x.fillRect(0, 0, 64, 64);
    return (sprites[colour] = canvas);
  }

  /* One state for every scene of the page: its Pause button, or the one News already has, and the wishes of the reader. */
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');
  const page = { paused: false, get still() { return reduced.matches || navigator.connection?.saveData === true; } };
  const stages = new Set();
  const STILL = 6; // the second of a scene that stands for all of it
  const SLOW = 12; // milliseconds: a computer that needs longer for a picture gets half of them, at the plain resolution
  const LATE = 40; // milliseconds from one picture to the next, the same when it is the browser that cannot keep up

  /**
   * mode: band (the text stands on the left), phone (the text stands below), tile, fig (a picture inside a guide) or card (the first
   * picture of a guide made small: it stands still until someone points at it). text: the element with the text of a band.
   */
  function stage(canvas, make, mode, text) {
    const c = canvas.getContext('2d');
    const g = { c, mode, F: 6, W: 0, H: 0, CX: 0, CY: 0, S: 1, mx: 0, mean: 0, slow: false };
    let sy = 0, cy = 1, sp = 0, cp = 1, seen = !('IntersectionObserver' in window), frame = 0, last = 0, due = 0, clock = 0, every = 1000 / (mode === 'band' || mode === 'phone' ? 60 : 30);
    let spent = 0, count = 0, since = 0;

    /* The camera: yaw and pitch, then a point of the scene as [x, y, scale, depth] on the canvas. */
    g.cam = (yaw, pitch) => { yaw += g.mx * 0.12; sy = Math.sin(yaw); cy = Math.cos(yaw); sp = Math.sin(pitch); cp = Math.cos(pitch); };
    g.p = (x, y, z) => { const a = x * cy + z * sy, b = z * cy - x * sy, h = y * cp + b * sp, d = b * cp - y * sp, k = g.F / (g.F + d); return [g.CX + a * k * g.S, g.CY - h * k * g.S, k, d]; };

    /* Drawing */
    g.glow = (x, y, r, col, a = 1) => { if (a < 0.01 || r < 0.3) return; c.globalAlpha = Math.min(1, a); c.drawImage(sprite(col), x - r, y - r, r * 2, r * 2); c.globalAlpha = 1; };
    g.add = () => { c.globalCompositeOperation = 'lighter'; };
    g.over = () => { c.globalCompositeOperation = 'source-over'; };
    g.path = (pts, close) => { c.beginPath(); pts.forEach((q, i) => (i ? c.lineTo(q[0], q[1]) : c.moveTo(q[0], q[1]))); if (close) c.closePath(); };
    g.st = (col, a, w = 1) => { c.strokeStyle = `rgba(${col},${a})`; c.lineWidth = w; c.stroke(); };
    g.fi = (col, a) => { c.fillStyle = `rgba(${col},${a})`; c.fill(); };
    g.neon = (pts, col, a, w = 1.4, close) => { g.path(pts, close); c.lineJoin = 'round'; c.lineCap = 'round'; g.st(col, a * 0.16, w * 6); g.st(col, a * 0.3, w * 2.8); g.st(col, a, w); };
    g.trail = (f, k, len, col, a, w, n = 12) => {
      let q = f(clamp(k - len));
      for (let i = 1; i <= n; i++) {
        const m = f(clamp(k - len + (len * i) / n));
        c.beginPath(); c.moveTo(q[0], q[1]); c.lineTo(m[0], m[1]); c.lineCap = 'round';
        g.st(col, a * (i / n) ** 2, w * (0.3 + (0.7 * i) / n));
        q = m;
      }
    };
    g.ring = (r, y, n = 72, x = 0, z = 0) => { const o = []; for (let i = 0; i <= n; i++) { const a = (i / n) * TAU; o.push(g.p(x + Math.cos(a) * r, y, z + Math.sin(a) * r)); } return o; };
    g.txt = (s, x, y, col, a, font, al = 'left') => { c.globalAlpha = a; c.font = font; c.textAlign = al; c.fillStyle = col; c.fillText(s, x, y); c.globalAlpha = 1; };

    /* A label in a frame. It never leaves the picture and never lies on the text. */
    g.low = () => (mode === 'band' ? g.left + g.w * 0.47 : 6);
    g.wide = (s) => { c.font = MONO; return c.measureText(s).width + 20; };
    g.pill = (s, x, y, col, a, al = 'left') => {
      if (a < 0.02) return;
      c.globalAlpha = Math.min(1, a);
      const w = g.wide(s), X = clamp(al === 'right' ? x - w : al === 'center' ? x - w / 2 : x, g.low(), g.W - w - 6);
      c.beginPath(); c.roundRect(X, y - 13, w, 26, 7);
      c.fillStyle = 'rgba(5,17,30,.92)'; c.fill();
      c.strokeStyle = `rgb(${col})`; c.lineWidth = 1.2; c.stroke();
      c.textAlign = 'left'; c.fillStyle = '#f7f9fc'; c.fillText(s, X + 10, y + 4.5);
      c.globalAlpha = 1;
    };

    /** A box, only the faces one can see. Returns a function for points on its front. */
    g.box = (x, y, z, w, h, d, rot, fill, edge, a = 1) => {
      const cr = Math.cos(rot), sr = Math.sin(rot);
      const P = (u, v, q) => { const X = (u * w) / 2, Z = (q * d) / 2; return g.p(x + X * cr + Z * sr, y + v * h, z + Z * cr - X * sr); };
      const F = [
        [[-1, 0, -1], [1, 0, -1], [1, 1, -1], [-1, 1, -1], 1],
        [[1, 0, -1], [1, 0, 1], [1, 1, 1], [1, 1, -1], 0.62],
        [[-1, 0, 1], [-1, 0, -1], [-1, 1, -1], [-1, 1, 1], 0.62],
        [[1, 0, 1], [-1, 0, 1], [-1, 1, 1], [1, 1, 1], 0.5],
        [[-1, 1, -1], [1, 1, -1], [1, 1, 1], [-1, 1, 1], 1.5],
      ];
      for (const f of F) {
        const q = f.slice(0, 4).map((m) => P(...m));
        if ((q[1][0] - q[0][0]) * (q[2][1] - q[0][1]) - (q[1][1] - q[0][1]) * (q[2][0] - q[0][0]) >= 0) continue;
        g.path(q, 1);
        c.fillStyle = `rgba(${fill.map((v) => Math.min(255, (v * f[4]) | 0)).join()},${a})`;
        c.fill();
        g.st(edge, 0.75 * a, 1.1);
      }
      return P;
    };

    /** How visible something is at x: nothing behind the text, less far out on a very wide screen. */
    g.fade = (x) => (mode === 'band' ? smooth((x - g.tx) / (g.w * 0.2)) * (1 - 0.86 * smooth((x - g.left - g.w - 140) / 620)) : 1);
    const R = rng(5), dust = Array.from({ length: { tile: 0, band: 130, phone: 50, fig: 110, card: 70 }[mode] }, () => [R(), R(), R(), R()]);
    g.dust = (t, col = BL) => {
      g.add();
      for (const d of dust) {
        const x = ((d[0] + t * 0.004 * (0.4 + d[2])) % 1) * g.W, y = ((((d[1] - t * 0.008 * (0.3 + d[3])) % 1) + 1) % 1) * g.H;
        const clear = Math.max(0.45 * smooth((g.left - 60 - x) / 200), mode === 'band' ? smooth((x - g.tx) / (g.w * 0.2)) : 1);
        g.glow(x, y, 1.6 + d[2] * 3.4, col, (0.25 + 0.5 * d[3]) * clear * (0.6 + 0.4 * Math.sin(t * 1.3 + d[0] * 40)));
      }
      g.over();
    };
    /** A floor of dots with a slow wave. */
    g.floor = (y, t, col = BL, n = 34, m = 16, step = 0.34) => {
      n = Math.min(70, Math.max(n, Math.ceil((g.W / g.S / step) * 0.75)));
      for (let b = 0; b < 4; b++) {
        c.beginPath();
        for (let i = -n; i <= n; i++) for (let j = -6; j < m; j++) {
          const w = 0.5 + 0.5 * Math.sin(Math.hypot(i, j) * 0.55 - t * 1.6);
          if (((w * 3.99) | 0) !== b) continue;
          const q = g.p(i * step, y, j * step);
          if (q[1] > g.H + 4 || q[2] <= 0) continue;
          const f = g.fade(q[0]) * clamp(1.25 - j / m);
          if (f < 0.08) continue;
          const s = (1 + b * 0.35) * q[2] * f;
          c.rect(q[0] - s / 2, q[1] - s / 2, s, s);
        }
        g.fi(col, 0.22 + b * 0.19);
      }
    };

    function size() {
      const real = canvas.getBoundingClientRect(), card = mode === 'card', box = card ? { width: 832, height: 468, left: 0 } : real;
      const ratio = card ? clamp((real.width / 832) * (devicePixelRatio || 1), 0.5, 2) : g.slow ? 1 : Math.min(2, devicePixelRatio || 1);
      if (!real.width) return;
      g.W = box.width;
      g.H = box.height;
      canvas.width = Math.round(box.width * ratio);
      canvas.height = Math.round(box.height * ratio);
      c.setTransform(ratio, 0, 0, ratio, 0, 0);
      const own = mode === 'band' ? text.getBoundingClientRect() : box; // the scene stands beside the text, wherever the page puts it
      g.w = own.width;
      g.left = own.left - box.left;
      g.tx = g.left + g.w * 0.44;
      g.ax = mode === 'band' ? g.left + g.w * 0.77 : g.W / 2;
      g.hh = mode === 'phone' ? 232 : g.H;
      draw.place(g);
    }
    /** An error leaves the background and the text. */
    function paint() {
      if (!g.W) return;
      try {
        c.globalAlpha = 1;
        g.over();
        c.clearRect(0, 0, g.W, g.H);
        const still = mode === 'card' || mode === 'fig' ? +canvas.dataset.still || 8 : STILL;
        if ((page.still || page.paused || (mode === 'card' && !g.live)) && !clock) clock = still;
        draw(g, page.still ? still : clock);
      } catch (error) { g.stop(); canvas.classList.remove('is-on'); }
    }
    const moving = () => seen && stages.has(g) && !document.hidden && !page.still && !page.paused && (mode !== 'card' || g.live);
    function tick(now) {
      frame = 0;
      if (!moving()) return;
      frame = requestAnimationFrame(tick);
      if (now < due - 2) return; // a screen with more than sixty pictures a second
      due = Math.max(due + every, now);
      if (last) clock += Math.min(100, now - last) / 1000; // time stands still with the picture
      last = now;
      const from = performance.now();
      paint();
      spent += performance.now() - from;
      count += 1;
      if (!since) since = now;
      if (now - since < 2000) return;
      g.mean = spent / count;
      const apart = (now - since) / count; // the browser may put the pixels down after this function: then only the pace shows it
      spent = count = 0;
      since = now;
      if ((g.mean > SLOW || apart > LATE) && !g.slow) { g.slow = true; every = 1000 / 30; size(); paint(); }
    }
    g.wake = () => {
      if (moving()) { if (!frame) { last = 0; since = 0; spent = 0; count = 0; frame = requestAnimationFrame(tick); } } else if (seen) paint();
    };
    const box = new ResizeObserver(() => { size(); paint(); }); // a new size empties the canvas: draw at once, or the head blinks
    const eye = 'IntersectionObserver' in window ? new IntersectionObserver((entries) => { seen = entries[entries.length - 1].isIntersecting; g.wake(); }) : null;
    const turn = (event) => { g.mx += (event.clientX / innerWidth - 0.5 - g.mx) * 0.08; };
    g.stop = () => { stages.delete(g); cancelAnimationFrame(frame); box.disconnect(); eye?.disconnect(); removeEventListener('pointermove', turn); };

    const draw = make();
    stages.add(g);
    size();
    box.observe(canvas);
    eye?.observe(canvas);
    if (mode === 'band') addEventListener('pointermove', turn, { passive: true });
    g.wake();
    canvas.classList.add('is-on');
    return g;
  }

  const wake = () => stages.forEach((g) => g.wake());
  document.addEventListener('visibilitychange', wake);

  /** Pause: the button of the head, or on News the one beside LIVE, which stops the stories as well. */
  function pause(head) {
    const button = head?.querySelector('[data-scene-pause]'), news = document.querySelector('[data-news-live]');
    if (!button) {
      if (!news) return;
      const follow = () => { page.paused = news.classList.contains('is-paused'); wake(); };
      news.addEventListener('cyberdat:live-pause', follow);
      follow();
      return;
    }
    const write = () => {
      button.textContent = page.paused ? button.dataset.labelPlay : button.dataset.labelPause;
      button.setAttribute('aria-label', page.paused ? button.dataset.namePlay : button.dataset.namePause);
      button.hidden = page.still;
    };
    button.addEventListener('click', () => { page.paused = !page.paused; write(); wake(); });
    reduced.addEventListener('change', write);
    write();
  }

  function header(head) {
    const canvas = head.querySelector('canvas'), make = self.CyberDatScene.scenes[head.dataset.scene];
    if (!canvas || !make) return;
    const data = JSON.parse(head.querySelector('[data-scene-data]').textContent), narrow = matchMedia('(max-width: 860px)');
    let g = null;
    const build = () => {
      g?.stop();
      try { g = stage(canvas, () => make(data, false), narrow.matches ? 'phone' : 'band', head.querySelector('.sh__in')); } catch (error) { canvas.classList.remove('is-on'); }
    };
    narrow.addEventListener('change', build);
    build();
  }

  const loads = {};
  const load = (src) => (loads[src] ||= new Promise((done, failed) => { const script = document.createElement('script'); script.src = src; script.onload = done; script.onerror = failed; document.head.append(script); }));

  /**
   * The pictures of the guides, inside a guide (data-scene-fig) and on the cards of the section (data-scene-card). The still picture is an
   * image in the page; the moving one is laid over it when the reader comes near. data-src: the file of the scene, data-parts: what
   * the scenes of all guides share. Without a script, or after an error, the still picture stays.
   */
  function pictures(all) {
    const stagesOf = new Map(), wish = new Map();
    const live = (box, on) => { wish.set(box, on); const g = stagesOf.get(box); if (g && !!g.live !== on) { g.live = on; g.wake(); } };
    const show = async (box) => {
      const card = 'sceneCard' in box.dataset, name = card ? box.dataset.sceneCard : box.dataset.sceneFig, canvas = document.createElement('canvas');
      try {
        await load(box.dataset.parts);
        if (!self.CyberDatScene.scenes[name]) await load(box.dataset.src);
        canvas.setAttribute('aria-hidden', 'true');
        if (box.dataset.still) canvas.dataset.still = box.dataset.still;
        box.append(canvas);
        stagesOf.set(box, stage(canvas, () => self.CyberDatScene.scenes[name](), card ? 'card' : 'fig'));
        if (card) live(box, wish.get(box) === true);
      } catch (error) { canvas.remove(); }
    };
    const near = new IntersectionObserver((entries) => entries.forEach((entry) => {
      if (!entry.isIntersecting) return;
      near.unobserve(entry.target);
      show(entry.target);
    }), { rootMargin: '300px' });
    /* without a mouse the card in the middle of the screen moves, one at a time */
    const middle = matchMedia('(hover: none)').matches ? new IntersectionObserver((entries) => entries.forEach((entry) => live(entry.target, entry.isIntersecting)), { rootMargin: '-38% 0px -38% 0px' }) : null;
    for (const box of all) {
      near.observe(box);
      if (!('sceneCard' in box.dataset)) continue;
      const link = box.closest('a') || box;
      link.addEventListener('pointerenter', (event) => { if (event.pointerType === 'mouse') live(box, true); });
      link.addEventListener('pointerleave', (event) => { if (event.pointerType === 'mouse') live(box, false); });
      link.addEventListener('focus', () => live(box, true));
      link.addEventListener('blur', () => live(box, false));
      middle?.observe(box);
    }
    /* one Pause for all pictures of a guide, with a button under each */
    const buttons = [...document.querySelectorAll('[data-fig-pause]')];
    const write = () => buttons.forEach((button) => {
      button.textContent = page.paused ? button.dataset.labelPlay : button.dataset.labelPause;
      button.setAttribute('aria-label', page.paused ? button.dataset.namePlay : button.dataset.namePause);
      button.hidden = page.still;
    });
    buttons.forEach((button) => button.addEventListener('click', () => { page.paused = !page.paused; write(); wake(); }));
    reduced.addEventListener('change', write);
    write();
  }

  /** The tiles: their scenes are fetched from this site when the block comes near. */
  function tiles(all) {
    const show = async (canvas) => {
      try {
        if (!self.CyberDatScene.scenes[canvas.dataset.sceneTile]) await load(canvas.dataset.src);
        stage(canvas, () => self.CyberDatScene.scenes[canvas.dataset.sceneTile]({}, true), 'tile');
      } catch (error) { /* the tile keeps its background and its words */ }
    };
    const near = new IntersectionObserver((entries) => {
      if (!entries.some((entry) => entry.isIntersecting)) return;
      near.disconnect();
      all.forEach(show);
    }, { rootMargin: '300px' });
    near.observe(all[0]);
  }

  async function start() {
    const head = document.querySelector('[data-scene]'), all = [...document.querySelectorAll('[data-scene-tile]')], figs = [...document.querySelectorAll('[data-scene-fig], [data-scene-card]')];
    pause(head);
    reduced.addEventListener('change', wake);
    if (all.length) tiles(all);
    if (!head && !figs.length) return;
    // Words are drawn once: wait for the letters of the page, but not for long.
    const fonts = document.fonts ? Promise.all(['600 23px "Space Grotesk"', MONO, ...(figs.length ? ['700 23px "Space Grotesk"', '700 13px "JetBrains Mono"'] : [])].map((font) => document.fonts.load(font))) : null;
    await Promise.race([fonts, new Promise((done) => setTimeout(done, 1500))]).catch(() => {});
    if (head) header(head);
    if (figs.length) pictures(figs);
  }

  self.CyberDatScene = { TAU, clamp, ease, mix, smooth, rng, hash, CY, VI, RE, YE, TE, WH, BL, scenes: {}, stages };
  const begin = () => { start().catch(() => {}); };
  if (document.readyState === 'complete') begin(); else addEventListener('load', begin, { once: true });
})();
