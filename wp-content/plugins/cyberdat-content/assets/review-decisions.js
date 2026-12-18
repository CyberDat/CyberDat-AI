/* Owner/editor decision forms only. Never submit automatically. */
(() => {
  'use strict';
  const selector='form[data-cdca-decision-form]';
  function update(form) {
    const select=form.querySelector('select[name="status"]');
    const button=form.querySelector('.cdca-decision-save');
    const confirmation=form.querySelector('input[name="confirm_rewrite"]');
    if (!select||!button||!confirmation) return;
    button.disabled=select.value==='';
    button.setAttribute('aria-disabled',String(button.disabled));
    confirmation.value='';
  }
  document.querySelectorAll(selector).forEach(update);
  document.addEventListener('change',event=>{
    if (!event.target.matches('select[name="status"]')) return;
    const form=event.target.closest(selector);if(form) update(form);
  });
  document.addEventListener('submit',event=>{
    const form=event.target;if(!form.matches(selector)) return;
    const select=form.querySelector('select[name="status"]');
    const confirmation=form.querySelector('input[name="confirm_rewrite"]');
    if (!select||select.value==='') {event.preventDefault();return;}
    confirmation.value='';
    if (['queued','rejected'].includes(select.value)) {
      if (!window.confirm('Отправить на переписывание? Текущая версия останется в истории')) {event.preventDefault();return;}
      confirmation.value='1';
    }
  });
})();
