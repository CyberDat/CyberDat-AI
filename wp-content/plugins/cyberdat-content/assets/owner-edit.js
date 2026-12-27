/* The owner presses a text of the draft, corrects it and saves all corrections as one new version. */
(() => {
  'use strict';
  const make=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=text;return e;};
  const dirty=new Set();
  document.querySelectorAll('form[data-cdca-owner-edit]').forEach(form=>{
    const scope=form.closest('details[data-draft-version]')||form.parentElement;
    const places=JSON.parse(form.querySelector('script[type="application/json"]').textContent);
    const count=form.querySelector('.cdca-owner-count'),error=form.querySelector('.cdca-owner-error'),save=form.querySelector('button[type="submit"]');
    const changed=new Map(),open=new Map(),original=new Map();
    const say=text=>{error.textContent=text;error.hidden=text==='';};
    function show() {
      const n=changed.size+[...open].filter(([p,box])=>!changed.has(p)&&box.area.value.trim()!==places[p].text).length;
      form.hidden=n===0&&open.size===0;count.textContent=n?'Изменено мест: '+n:'Пока ничего не изменено';save.disabled=n===0;
      n?dirty.add(form):dirty.delete(form);document.body.classList.toggle('cdca-owner-writing',!!document.querySelector('.cdca-owner-box'));document.body.classList.toggle('cdca-owner-editing',!!document.querySelector('form[data-cdca-owner-edit]:not([hidden])'));
    }
    const frames=place=>[...scope.querySelectorAll('[data-cdca-own]')].filter(e=>e.dataset.cdcaOwn===place);
    function draw(place) {
      frames(place).forEach(e=>{
        if(!original.has(e))original.set(e,[...e.childNodes]);
        if(changed.has(place)){e.replaceChildren(document.createTextNode(changed.get(place)||'(будет убрано)'));}else{e.replaceChildren(...original.get(e));}
        e.classList.toggle('is-changed',changed.has(place));
      });
    }
    function close(place,keep) {
      const box=open.get(place);if(!box)return true;
      if(keep){
        const text=box.area.value.replace(/\s+/g,' ').trim();
        if(text===''&&places[place].keep){box.note.textContent='Это место нельзя оставить пустым.';box.area.focus();return false;}
        if(text===places[place].text)changed.delete(place);else changed.set(place,text);
      }
      box.root.remove();box.frame.hidden=false;open.delete(place);draw(place);show();return true;
    }
    function edit(frame) {
      const place=frame.dataset.cdcaOwn,p=places[place];if(!p||open.has(place))return;say('');
      const root=make('span','cdca-owner-box'),area=make('textarea'),note=make('span','cdca-owner-size'),row=make('span','cdca-owner-buttons');
      const id='cdca-own-'+Math.random().toString(36).slice(2),label=make('label','',p.name);label.htmlFor=area.id=id;
      area.value=changed.has(place)?changed.get(place):p.text;area.maxLength=p.limit;area.rows=1;area.spellcheck=true;area.lang='en';
      const grow=()=>{area.style.height='auto';area.style.height=area.scrollHeight+4+'px';note.textContent=area.value.length+' из '+p.limit+(p.keep?'':' · пустое поле уберёт это место');show();};
      const done=make('button','button button-primary','Готово'),cancel=make('button','button','Отмена');done.type=cancel.type='button';
      done.addEventListener('click',()=>{if(close(place,true))frame.focus();});cancel.addEventListener('click',()=>{close(place,false);frame.focus();});
      area.addEventListener('input',grow);area.addEventListener('keydown',e=>{if(e.key==='Escape'){e.preventDefault();cancel.click();}else if(e.key==='Enter'){e.preventDefault();done.click();}});
      row.append(done,cancel);root.append(label,area,note,row);frame.after(root);frame.hidden=true;open.set(place,{root,area,note,frame});grow();area.focus();root.scrollIntoView({block:'nearest'});
    }
    scope.addEventListener('click',e=>{const f=e.target.closest('[data-cdca-own]');if(f&&!window.getSelection().toString())edit(f);});
    scope.addEventListener('keydown',e=>{if((e.key==='Enter'||e.key===' ')&&e.target.matches('[data-cdca-own]')){e.preventDefault();edit(e.target);}});
    form.querySelector('[data-cdca-owner-reset]').addEventListener('click',()=>{
      if(changed.size&&!window.confirm('Убрать все несохранённые правки?'))return;
      [...open.keys()].forEach(p=>close(p,false));const all=[...changed.keys()];changed.clear();all.forEach(draw);say('');show();
    });
    form.addEventListener('submit',async event=>{
      event.preventDefault();for(const p of [...open.keys()]){if(!close(p,true)){show();return;}}
      if(!changed.size)return;
      const data=new FormData(form);changed.forEach((text,place)=>data.append('texts['+place+']',text));
      save.disabled=true;save.textContent='Сохраняю…';say('');let message='Не сохранено: нет связи с сайтом или вы вышли из него. Ваш текст остался на странице, попробуйте ещё раз.';
      try{
        const answer=await (await fetch(form.getAttribute('action'),{method:'POST',body:data,credentials:'same-origin'})).json();
        if(answer.ok){dirty.clear();const card=form.closest('[data-job-id]');if(card)history.replaceState(null,'','#'+card.id);location.reload();return;}
        message=answer.message||message;
      }catch(e){/* the message above */}
      save.textContent='Сохранить новую версию';show();say(message);
    });
    show();
  });
  document.addEventListener('submit',event=>{
    if(event.target.matches('form[data-cdca-owner-restore]')&&!window.confirm('Вернуть эту версию? Её текст станет новой версией, текущая останется в архиве.'))event.preventDefault();
  });
  window.addEventListener('beforeunload',event=>{if(dirty.size)event.preventDefault();});
})();
