/* A guide: a Copy button at each command. It is made here, so a page without JavaScript has no button that does nothing. */
(() => {
  'use strict';
  const old = (text) => { // where the browser has no clipboard for a page, or refuses it
    const field = document.createElement('textarea');
    field.value = text;
    field.style.cssText = 'position:fixed;top:0;opacity:0';
    document.body.append(field);
    field.select();
    const done = document.execCommand('copy');
    field.remove();
    return done;
  };
  for (const box of document.querySelectorAll('.cg .code')) {
    const code = box.querySelector('pre');
    if (!code || box.querySelector('button')) continue;
    const button = document.createElement('button');
    let timer = 0;
    button.type = 'button';
    button.textContent = 'Copy';
    button.setAttribute('aria-live', 'polite');
    button.addEventListener('click', async () => {
      const text = code.textContent.replace(/\u00a0/g, ' ');
      let done = false;
      try { await navigator.clipboard.writeText(text); done = true; } catch (error) { done = old(text); button.focus({ preventScroll: true }); }
      button.textContent = done ? 'Copied' : 'Press Ctrl+C';
      if (!done) getSelection().selectAllChildren(code);
      clearTimeout(timer);
      timer = setTimeout(() => { button.textContent = 'Copy'; }, 2000);
    });
    box.prepend(button);
  }
})();
