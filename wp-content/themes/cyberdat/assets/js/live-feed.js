/* [data-live-feed]: a list of real records in time order, newest first. A window of a few rows walks from the older records up
   to the newest, so each new row comes in at the top and the order never breaks. New records are fetched every minute.
   The first step comes three seconds after the page: a few rows back, and the newest come in again one after another.
   The block stands still with Pause, with reduced motion, off screen, in a hidden tab and under the pointer or the focus. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else factory().start(root.document);
})(typeof self === 'undefined' ? this : self, () => {
  'use strict';
  const STEP = 4000, POLL = 60000, HOLD = 2, FIRST = 3000, BACK = 3;
  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

  /** The same words as cyberdat_feed_time(): a source that names only a day never gets an hour. A day of a time is the reader's own. */
  function ago(time, dated, now) {
    const age = now - time;
    if (dated || age < 0 || age >= 86400) { const day = new Date(time * 1000); return dated ? `${MONTHS[day.getUTCMonth()]} ${day.getUTCDate()}` : `${MONTHS[day.getMonth()]} ${day.getDate()}`; }
    if (age < 60) return 'just now';
    return age < 3600 ? `${Math.floor(age / 60)} min ago` : `${Math.floor(age / 3600)} h ago`;
  }

  /** The next window: `top` is the index of its first row. From the newest it returns to the oldest rows and walks up again. */
  function next(top, total, visible) {
    if (total <= visible) return { top: 0, jump: false };
    return top > 0 ? { top: top - 1, jump: false } : { top: total - visible, jump: true };
  }

  /** Records of the server that may be shown; everything else is dropped. */
  function clean(items) {
    if (!Array.isArray(items)) return [];
    return items.filter((row) => row && typeof row.id === 'string' && typeof row.title === 'string' && row.title && typeof row.text === 'string' &&
      typeof row.source === 'string' && Number.isInteger(row.time) && /^https:\/\//i.test(row.url) && ['exploited', 'cve', 'advisory'].includes(row.tone)).slice(0, 20);
  }

  function row(doc, item) {
    const li = doc.createElement('li'), a = doc.createElement('a'), dot = doc.createElement('i'), text = doc.createElement('span'), title = doc.createElement('b'), time = doc.createElement('time'), source = doc.createElement('small');
    li.className = `cd-live__row is-${item.tone}`;
    li.dataset.id = item.id;
    a.href = item.url;
    a.rel = 'noopener noreferrer';
    dot.className = 'cd-live__dot';
    dot.setAttribute('aria-hidden', 'true');
    text.className = 'cd-live__text';
    title.textContent = item.title;
    text.append(title);
    if (item.text) { const more = doc.createElement('span'); more.textContent = item.text; text.append(' ', more); }
    time.dataset.time = String(item.time);
    if (item.dated) time.dataset.dated = '';
    time.dateTime = new Date(item.time * 1000).toISOString().slice(0, item.dated ? 10 : 19) + (item.dated ? '' : 'Z');
    source.textContent = item.source;
    a.append(dot, text, time, source);
    li.append(a);
    return li;
  }

  function attach(list) {
    const doc = list.ownerDocument, scope = list.closest('[data-live-scope]') || list;
    const still = matchMedia('(prefers-reduced-motion: reduce)');
    const phone = matchMedia('(max-width: 640px)');
    const state = scope.querySelector('[data-live-state]');
    let top = 0, wait = 0, started = false, seen = true, busy = false, waiting = null;
    const visible = () => Math.min(Number(list.dataset.visible) || 5, Number(getComputedStyle(list).getPropertyValue('--rows')) || 5); // the box may be lower on a phone
    const paused = () => scope.classList.contains('is-paused');
    const said = new WeakMap(); // what stands there may be the translation of the browser: written only when the words change
    const times = () => { const now = Date.now() / 1000; for (const time of list.querySelectorAll('time[data-time]')) { const text = ago(Number(time.dataset.time), 'dated' in time.dataset, now); if ((said.get(time) ?? time.textContent) !== text) time.textContent = text; said.set(time, text); } };

    function show(kind) {
      const rows = [...list.children], size = visible(), moving = !still.matches;
      list.classList.toggle('is-moving', moving);
      if (!moving) top = 0;
      top = Math.max(0, Math.min(top, rows.length - size));
      rows.forEach((item, n) => {
        item.hidden = moving && (n < top || n >= top + size);
        item.classList.remove('is-in', 'is-down', 'is-fade');
        if (item.hidden || !kind || !moving) return;
        void item.offsetWidth; // the same animation starts again
        item.classList.add(kind === 'jump' ? 'is-fade' : n === top ? 'is-in' : 'is-down');
      });
    }

    function take(items) {
      const known = new Map([...list.children].map((item) => [item.dataset.id, item]));
      const first = list.children[top]?.dataset.id;
      const fresh = items.findIndex((item) => known.has(item.id));
      list.replaceChildren(...items.map((item) => known.get(item.id) || row(doc, item)));
      times();
      if (fresh > 0) { top = Math.min(fresh, Math.max(0, items.length - visible())); wait = 0; } // the new ones come in one after another
      else top = Math.max(0, items.findIndex((item) => item.id === first));
      show();
    }

    function tick() {
      if (!seen || doc.hidden || paused() || still.matches) return;
      if (waiting) { const items = waiting; waiting = null; take(items); return; }
      if (list.matches(':hover') || list.contains(doc.activeElement)) return;
      if (wait > 0) { wait -= 1; return; }
      const to = next(top, list.children.length, visible());
      if (!started && to.jump) to.top = Math.min(BACK, to.top); // the newest are back soon
      started = true;
      if (to.top === top && !to.jump) return;
      top = to.top;
      if (top === 0) wait = HOLD;
      show(to.jump ? 'jump' : 'step');
    }

    async function poll() {
      if (busy || doc.hidden || !list.dataset.endpoint) return;
      busy = true;
      try {
        const url = new URL(list.dataset.endpoint, location.href);
        if (url.origin !== location.origin) return;
        const response = await fetch(url, { credentials: 'same-origin', cache: 'no-store', headers: { Accept: 'application/json' } });
        if (!response.ok) return;
        const data = await response.json(), items = clean(data.items);
        if (state) { state.textContent = data.fresh === true ? state.dataset.fresh : state.dataset.late; state.classList.toggle('is-late', data.fresh !== true); }
        if (!items.length || items.map((item) => item.id).join() === [...list.children].map((item) => item.dataset.id).join()) return;
        if (still.matches) take(items); else waiting = items;
      } catch { /* the list stays as it is */ } finally { busy = false; }
    }

    times();
    show();
    if ('IntersectionObserver' in window) new IntersectionObserver(([entry]) => { seen = entry.isIntersecting; }).observe(list);
    still.addEventListener('change', () => show());
    phone.addEventListener('change', () => show());
    setTimeout(() => { tick(); setInterval(tick, STEP); }, FIRST);
    setInterval(() => { if (!doc.hidden) times(); }, 30000);
    setInterval(poll, POLL);
    doc.addEventListener('visibilitychange', () => { if (!doc.hidden) { times(); poll(); } });
  }

  /** Pause belongs to a block with [data-live-scope]; it stops everything in it. */
  function pauses(scope) {
    const button = scope.querySelector('[data-live-pause]');
    if (!button) return;
    const still = matchMedia('(prefers-reduced-motion: reduce)');
    const write = () => { button.textContent = scope.classList.contains('is-paused') ? button.dataset.labelPlay : button.dataset.labelPause; button.hidden = still.matches; };
    button.addEventListener('click', () => { scope.classList.toggle('is-paused'); scope.dispatchEvent(new CustomEvent('cyberdat:live-pause')); });
    scope.addEventListener('cyberdat:live-pause', write);
    still.addEventListener('change', write);
    write();
  }

  function start(doc) {
    doc.querySelectorAll('[data-live-scope]').forEach(pauses);
    doc.querySelectorAll('[data-live-feed]').forEach(attach);
  }
  return { ago, next, clean, row, start };
});
