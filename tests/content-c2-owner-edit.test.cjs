// The owner corrects a draft in the queue: the page of tests/content-c2-owner-edit.test.php with the real script and style, no network.
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {chromium,firefox,webkit}=require(process.env.PLAYWRIGHT_MODULE||'./article-v3-browser/node_modules/playwright');
(async()=>{
 const A='wp-content/plugins/cyberdat-content/assets/',read=f=>fs.readFileSync(f,'utf8');
 const html=read(path.join(process.env.CDCA_OWNER_EDIT_DIR||'/tmp/owner-ui','queue.html')),shots=process.env.OWNER_EDIT_SCREENSHOT_DIR;if(shots)fs.mkdirSync(shots,{recursive:true});
 for(const [name,type] of Object.entries({chromium,firefox,webkit})){
  const browser=await type.launch({headless:true});try{await Promise.all([390,1440].map(async width=>{
   const page=await browser.newPage({viewport:{width,height:844}}),errors=[];page.on('pageerror',e=>errors.push(e.message));await page.route('**/*',r=>r.abort());
   await page.setContent('<!doctype html><meta name="viewport" content="width=device-width"><body style="margin:0"><div id="wpbody-content" style="padding:0 10px">'+html+'</div>');
   await page.addStyleTag({content:read(A+'owner-edit.css')});
   await page.evaluate(()=>{document.querySelectorAll('img').forEach(i=>i.remove());window.sent=[];window.fetch=async(url,o)=>{window.sent.push([...o.body.entries()]);return {json:async()=>({ok:false,message:'Статью уже изменили.'})};};});
   for(const f of ['review-decisions.js','owner-edit.js'])await page.addScriptTag({content:read(A+f)});
   const bar=page.locator('form[data-cdca-owner-edit]').first(),scope=page.locator('details[data-draft-version][open]').first(),text=p=>scope.locator('[data-cdca-own="'+p+'"]').first(),area=page.locator('.cdca-owner-box textarea');
   const wide=()=>page.evaluate(()=>document.documentElement.scrollWidth-innerWidth);
   assert.equal(await bar.isHidden(),true,'nothing to save yet');assert.equal(await page.locator('table [data-cdca-own],.cdca-article-sources [data-cdca-own]').count(),0,'versions and sources cannot be edited');
   const was=await text('headline').innerText();await text('headline').click();assert.equal(await area.inputValue(),was);
   const size=await area.evaluate(e=>({font:parseFloat(getComputedStyle(e).fontSize),h:e.offsetHeight}));assert(size.font>=16&&size.h>43.5,'a big field');
   if(width===390)assert.equal(await bar.isHidden(),true,'the panel does not cover the open field on a phone');
   await area.fill('A <b>new</b> headline');assert((await wide())<=0,'no sideways scrolling with an open field');
   for(const b of await page.locator('.cdca-owner-box button').all())assert((await b.boundingBox()).height>43.5,'big buttons');
   await area.press('Enter');assert.equal(await text('headline').innerText(),'A <b>new</b> headline','the text is text, never markup');assert.equal(await text('headline').locator('b').count(),0);
   await text('what_it_is').focus();await page.keyboard.press('Enter');const second=await area.inputValue();await area.fill('dropped');await area.press('Escape');assert.equal(await text('what_it_is').innerText(),second,'escape keeps the old text');
   await text('headline').click();await area.fill('');await page.locator('.cdca-owner-box .button-primary').click();assert.equal(await area.count(),1,'a headline cannot be empty');await area.fill('A second headline');await area.press('Enter');
   await text('what_it_is').click();await area.fill('It is a console.');await area.press('Enter');
   assert.match(await bar.locator('.cdca-owner-count').innerText(),/2$/);const ai=bar.locator('input[type=checkbox]');assert.equal(await ai.isChecked(),false,'not from an AI by default');
   if(shots)await page.screenshot({path:path.join(shots,name+'-'+width+'.png')});
   await bar.locator('button[type=submit]').click();const error=bar.locator('.cdca-owner-error');await error.waitFor();assert.equal(await error.innerText(),'Статью уже изменили.');
   const sent=await page.evaluate(()=>window.sent);assert.equal(sent.length,1,'one saving for all places');const data=Object.fromEntries(sent[0]);
   assert.deepEqual(Object.keys(data).filter(k=>k.startsWith('texts')).sort(),['texts[headline]','texts[what_it_is]']);assert(data.revision&&data.version&&/^[a-f0-9]{64}$/.test(data.hash)&&data._wpnonce);assert(!('from_ai' in data)&&!Object.keys(data).some(k=>/ai/.test(k)),'the box is off');
   assert.equal(await text('headline').innerText(),'A second headline','a refusal keeps the text');
   page.once('dialog',d=>d.accept());await bar.locator('[data-cdca-owner-reset]').click();assert.equal(await text('headline').innerText(),was);assert.equal(await bar.isHidden(),true);
   // The reason: asked for a refusal and for a rewriting, not for the rest.
   await page.evaluate(()=>{window.saved=[];document.addEventListener('submit',e=>{if(!e.defaultPrevented)window.saved.push(Object.fromEntries(new FormData(e.target)));e.preventDefault();});});
   const form=page.locator('form[data-cdca-decision-form]').first(),reasons=form.locator('.cdca-owner-reason'),save=form.locator('.cdca-decision-save'),saved=()=>page.evaluate(()=>window.saved);
   await form.locator('select[name=status]').selectOption('rejected');assert.equal(await reasons.isVisible(),true);assert.equal(await reasons.locator('input[type=radio]').count(),6);await save.click();assert.equal((await saved()).length,0,'no refusal without a reason');
   for(const l of await reasons.locator('label').all())assert((await l.boundingBox()).height>43.5,'big choices');
   await reasons.locator('label',{hasText:'Повтор'}).click();page.once('dialog',d=>{assert.match(d.message(),/^Отклонить статью/);d.accept();});await save.click();assert.deepEqual((({status,reason,confirm_rewrite})=>({status,reason,confirm_rewrite}))((await saved())[0]),{status:'rejected',reason:'repeat',confirm_rewrite:'1'});
   assert((await wide())<=0,'no sideways scrolling');assert.deepEqual(errors,[]);await page.close();
  }));console.log(name+' PASS edit, refusal kept, reset, reason at 390 and 1440');}finally{await browser.close();}
 }
})().catch(e=>{console.error(e);process.exit(1)});
