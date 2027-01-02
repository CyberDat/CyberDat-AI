/* The block "Am I affected?" before anybody uses it: shows the form and waits. The search itself (exposure.js) and its index are loaded when
   the field gets the focus, on the page of search results at once. */
(function () {
  'use strict';
  const root = document.querySelector('[data-exposure]');
  const form = root && root.querySelector('[data-exposure-form]');
  if (!form) return;
  const input = form.querySelector('input');
  let ready = null;
  const load = () => {
    ready = ready || new Promise((resolve, reject) => {
      const script = document.createElement('script');
      script.src = root.dataset.script;
      script.onload = () => (root.exposure ? resolve(root.exposure) : reject(new Error('unavailable')));
      script.onerror = reject;
      document.head.append(script);
    }).catch((error) => { ready = null; throw error; });
    return ready;
  };
  const say = (text) => { root.querySelector('[data-exposure-summary]').textContent = text; };
  const ask = () => {
    if (!input.value.trim()) { input.focus(); say('Type a product, a vendor or a CVE.'); return; }
    if (!root.exposure) say('Loading the list…');
    load().then((search) => search.ask(input.value), () => say('The data could not be loaded. Please try again.'));
  };
  form.hidden = false;
  input.addEventListener('focus', () => { load().then((search) => search.load()).catch(() => {}); });
  form.addEventListener('submit', (event) => { event.preventDefault(); ask(); });
  if (input.defaultValue.trim()) ask();
}());
