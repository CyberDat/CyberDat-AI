/* Owner/editor decision forms only. Never submit automatically. */
(() => {
  'use strict';
  const selector='form[data-cdca-decision-form]';
  function update(form) {
    const select=form.querySelector('select[name="status"]');
    const button=form.querySelector('.cdca-decision-save');
    const confirmation=form.querySelector('input[name="confirm_rewrite"]');
    if (!select||!button||!confirmation) return;
    // A refusal and a rewriting need a reason; the first writing of a topic does not.
    const reason=form.querySelector('.cdca-owner-reason');
    if (reason) reason.hidden=reason.disabled=!(select.value==='rejected'||select.value==='queued'&&form.dataset.draft==='1');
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
      const ask=select.value==='rejected'?'Отклонить статью? Её версии останутся в истории':'Отправить на переписывание? Текущая версия останется в истории';
      if (!window.confirm(ask)) {event.preventDefault();return;}
      confirmation.value='1';
    }
  });
})();
