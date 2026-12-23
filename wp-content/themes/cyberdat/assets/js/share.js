/* Copy link and, where the device has it, its own share dialog. Nothing is sent anywhere; without this script there are no buttons. */
(() => {
  'use strict';
  const box = document.querySelector('[data-share]');
  if (!box) return;
  const copy = box.querySelector('[data-share-copy]');
  const share = box.querySelector('[data-share-native]');
  const url = document.querySelector('link[rel="canonical"]')?.href || location.href.split('#')[0];
  copy.hidden = !navigator.clipboard;
  share.hidden = !navigator.share;
  box.hidden = copy.hidden && share.hidden;
  copy.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(url); } catch { return; }
    const label = copy.textContent;
    copy.textContent = box.dataset.copied;
    box.querySelector('[role="status"]').textContent = box.dataset.copied;
    setTimeout(() => { copy.textContent = label; }, 2000);
  });
  share.addEventListener('click', () => navigator.share({ title: document.querySelector('h1').textContent, url }).catch(() => {}));
})();
