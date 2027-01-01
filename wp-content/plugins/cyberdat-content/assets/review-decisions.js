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
  // "Write again" has a form of its own: for a draft the first press asks for the reason, the second one for a confirmation.
  document.addEventListener('submit',event=>{
    const form=event.target;if(!form.matches('form[data-cdca-rewrite-form]')) return;
    const reason=form.querySelector('.cdca-owner-reason');const confirmation=form.querySelector('input[name="confirm_rewrite"]');confirmation.value='';
    if (reason&&reason.hidden) {event.preventDefault();reason.hidden=reason.disabled=false;reason.querySelector('input').focus();return;}
    if (!window.confirm('Написать статью заново? Воркер сделает следующую версию. Старые версии, обложки и решения останутся.')) {event.preventDefault();return;}
    confirmation.value='1';form.querySelector('.cdca-rewrite-button').disabled=true;
  });
  // The card of a ready article: one press is one request, also when the finger comes down twice.
  document.addEventListener('submit',event=>{
    const form=event.target;if(!form.matches('form[data-cdca-one]')) return;
    if (form.dataset.sent) {event.preventDefault();return;}form.dataset.sent='1';
  });
  window.addEventListener('pageshow',event=>{if(event.persisted) document.querySelectorAll('form[data-cdca-one]').forEach(form=>{delete form.dataset.sent;});});
  // A note belongs to the press before it, not to the next look at the page.
  const url=new URL(location.href);
  const once=['cdca_note','cdca_job','cdca_done'];
  if (once.some(name=>url.searchParams.has(name))) {once.forEach(name=>url.searchParams.delete(name));history.replaceState(null,'',url);}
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
