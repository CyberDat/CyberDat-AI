/* The head of News: the newest stories one after another, and the pulse with a real button per story. Each step ends with the
   progress bar of the current button, so one CSS state (.is-still) holds the timer and every animation together. */
(() => {
  'use strict';
  const hero = document.querySelector('[data-news-live]');
  if (!hero) return;
  const slides = [...hero.querySelectorAll('.nl-slide')], covers = [...hero.querySelectorAll('.nl-cover')];
  const form = hero.querySelector('.nl-beats'), canvas = hero.querySelector('.nl-pulse canvas');
  if (!slides.length || !form || !canvas) return;
  const beats = [...form.querySelectorAll('.nl-beat')]; // oldest first: the newest stands on the right
  const still = matchMedia('(prefers-reduced-motion: reduce)');
  const COLOURS = { exploited: '#ff6b5a', ai: '#b49cff', cyber: '#00d9f5' };
  const colours = beats.map((beat) => COLOURS[['exploited', 'ai'].find((tone) => beat.classList.contains(`is-${tone}`)) || 'cyber']);
  let current = 0, seen = true, frame = 0, last = 0;
  const amplitude = [];

  /** A cover is loaded when its story is next or was chosen, never all at once. */
  function load(n) {
    const image = covers[n]?.querySelector('img[data-src]');
    if (!image) return;
    for (const name of ['srcset', 'src']) if (image.dataset[name]) { image[name] = image.dataset[name]; delete image.dataset[name]; }
    image.loading = 'eager';
  }

  function go(n, moved = true) {
    current = (n + slides.length) % slides.length;
    load(current);
    slides.forEach((slide, i) => { slide.classList.toggle('is-on', i === current); slide.classList.toggle('is-new', moved && i === current); });
    covers.forEach((cover, i) => cover.classList.toggle('is-on', i === current));
    beats.forEach((beat) => {
      const on = Number(beat.dataset.story) === current;
      beat.classList.toggle('is-on', on);
      if (on) { beat.setAttribute('aria-current', 'true'); reveal(beat); } else beat.removeAttribute('aria-current');
    });
    wake();
  }

  /** On a phone the row of buttons scrolls; only the row itself moves, never the page. */
  function reveal(beat) {
    if (form.scrollWidth > form.clientWidth + 1) form.scrollTo({ left: beat.offsetLeft - parseFloat(getComputedStyle(form).paddingLeft), behavior: 'auto' });
  }

  form.addEventListener('animationend', (event) => {
    if (event.animationName !== 'nl-bar' || slides.length < 2 || hero.classList.contains('is-paused')) return; // one story has no next one
    go(current + 1);
  });
  form.addEventListener('animationstart', (event) => { if (event.animationName === 'nl-bar') setTimeout(() => load((current + 1) % slides.length), 3500); });
  form.addEventListener('submit', (event) => {
    const beat = event.submitter;
    if (!beat || !('story' in beat.dataset)) return;
    event.preventDefault();
    if (!hero.classList.contains('is-paused')) { hero.classList.add('is-paused'); hero.dispatchEvent(new CustomEvent('cyberdat:live-pause')); }
    go(Number(beat.dataset.story));
  });

  /* Off screen, in a hidden tab, or while the keyboard is on the story itself, everything waits where it is. */
  const lead = hero.querySelector('.nl-lead');
  function hold() {
    const held = !seen || document.hidden || Boolean(lead.querySelector(':focus-visible'));
    hero.classList.toggle('is-still', held);
    if (!held) wake();
  }
  if ('IntersectionObserver' in window) new IntersectionObserver(([entry]) => { seen = entry.isIntersecting; hold(); }).observe(hero);
  document.addEventListener('visibilitychange', hold);
  lead.addEventListener('focusin', hold);
  lead.addEventListener('focusout', () => setTimeout(hold));
  hero.addEventListener('cyberdat:live-pause', () => wake());
  still.addEventListener('change', () => wake());

  /* The pulse: one line, a beat above each button, a light that runs along it. */
  function draw(t) {
    const width = canvas.clientWidth, height = canvas.clientHeight, ratio = Math.min(2, devicePixelRatio || 1);
    if (!width) return;
    if (canvas.width !== Math.round(width * ratio)) { canvas.width = Math.round(width * ratio); canvas.height = Math.round(height * ratio); }
    const g = canvas.getContext('2d'), left = canvas.getBoundingClientRect().left, narrow = width < 700 ? .75 : 1, base = height - 22;
    g.setTransform(ratio, 0, 0, ratio, 0, 0);
    g.clearRect(0, 0, width, height);
    const xs = beats.map((beat) => beat.getBoundingClientRect().left - left + 26);
    beats.forEach((beat, i) => { const to = Number(beat.dataset.story) === current ? 1 : .42; amplitude[i] = t === 0 || amplitude[i] === undefined ? to : amplitude[i] + (to - amplitude[i]) * .13; });
    const line = new Float32Array(Math.floor(width / 2) + 2);
    for (let n = 0; n < line.length; n++) {
      const x = n * 2;
      let y = Math.sin(x * .03 + t * 1.6) * 1.6 + Math.sin(x * .083 - t * 2.3) * 1.3 + Math.sin(x * .19 + t * 3.1) * .7;
      for (let i = 0; i < xs.length; i++) {
        const d = (x - xs[i]) / (13 * narrow);
        if (d <= -7 || d >= 9) continue;
        y -= (height - 34) * amplitude[i] * (.94 + .06 * Math.sin(t * 2.4 + i)) * (Math.exp(-d * d * 3) - .3 * Math.exp(-(d - 1.25) * (d - 1.25) * 3) - .13 * Math.exp(-(d + 1.2) * (d + 1.2) * 3) + .14 * Math.exp(-(d - 3.4) * (d - 3.4) * .9));
      }
      line[n] = base + y;
    }
    const path = (from, to) => { g.beginPath(); for (let n = Math.max(0, Math.ceil(from / 2)); n < line.length && n * 2 <= to; n++) g.lineTo(n * 2, line[n]); };
    const colour = g.createLinearGradient(0, 0, width, 0), stop = (x, value) => colour.addColorStop(Math.max(0, Math.min(1, x / width)), value);
    stop(0, '#00d9f540');
    xs.forEach((x, i) => { if (x > -60 && x < width + 60) { stop(x - 46, '#3f86a8'); stop(x, colours[i]); stop(x + 60, '#3f86a8'); } });
    stop(width, '#00d9f540');
    path(0, width);
    g.lineJoin = 'round';
    g.strokeStyle = colour;
    g.globalAlpha = .22; g.lineWidth = 7; g.stroke();
    g.globalAlpha = 1; g.lineWidth = 2; g.stroke();
    if (!t) return;
    const x = (t * 150) % (width + 200) - 100, light = g.createLinearGradient(x - 130, 0, x, 0);
    light.addColorStop(0, '#ffffff00'); light.addColorStop(1, '#ffffff');
    path(x - 130, Math.min(width, x));
    g.strokeStyle = light; g.lineWidth = 2.4; g.stroke();
    if (x <= 0 || x >= width) return;
    const y = line[Math.round(x / 2)], glow = g.createRadialGradient(x, y, 0, x, y, 20);
    glow.addColorStop(0, '#d9fbffcc'); glow.addColorStop(1, '#00d9f500');
    g.fillStyle = glow;
    g.fillRect(x - 20, y - 20, 40, 40);
  }
  const moving = () => !still.matches && !hero.classList.contains('is-paused') && !hero.classList.contains('is-still');
  function loop(now) {
    frame = 0;
    if (now - last >= 32) { last = now; draw(moving() ? now / 1000 : 0); } // thirty pictures a second are enough for a line
    if (moving()) frame = requestAnimationFrame(loop);
  }
  function wake() { if (!frame) { last = 0; frame = requestAnimationFrame(loop); } }
  form.addEventListener('scroll', wake, { passive: true });
  addEventListener('resize', wake, { passive: true });
  hero.classList.add('is-ready');
  go(0, false);
})();
