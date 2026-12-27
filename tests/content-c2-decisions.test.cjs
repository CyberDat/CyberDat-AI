const fs=require('node:fs'),assert=require('node:assert/strict');
const {chromium,firefox,webkit}=require(process.env.PLAYWRIGHT_MODULE||'./article-v3-browser/node_modules/playwright');
(async()=>{
 const html=fs.readFileSync(process.env.CDCA_C2_EDITOR_HTML||'/tmp/c2-v31-ui/decisions.html','utf8');
 const script=fs.readFileSync('wp-content/plugins/cyberdat-content/assets/review-decisions.js','utf8');let count=0;
 for(const [name,type] of Object.entries({chromium,firefox,webkit})){
  if(process.env.CDCA_DECISION_BROWSERS&&!process.env.CDCA_DECISION_BROWSERS.split(',').includes(name))continue;
  const browser=await type.launch({headless:true});try{
   const page=await browser.newPage({viewport:{width:390,height:900}});await page.route('**/*',r=>r.abort());await page.setContent(html);await page.addScriptTag({content:script});
   await page.evaluate(()=>{window.saved=[];document.addEventListener('submit',e=>{if(!e.defaultPrevented&&e.target.matches('form[data-cdca-decision-form]'))window.saved.push(Object.fromEntries(new FormData(e.target)));e.preventDefault();});});
   const form=page.locator('form[data-cdca-decision-form]').first(),select=form.locator('select[name=status]'),button=form.locator('.cdca-decision-save');
   assert.equal(await select.inputValue(),'');assert.equal(await button.isDisabled(),true);
   for(const status of ['queued','rejected']){
    await select.selectOption(status);assert.equal(await button.isEnabled(),true);
    const reason=form.locator('.cdca-owner-reason');if(await reason.isVisible()){await button.click();assert.equal(await page.evaluate(()=>window.saved.length),count);await reason.locator('input[value=facts]').check();}
    page.once('dialog',async d=>{assert.equal(d.message(),status==='rejected'?'Отклонить статью? Её версии останутся в истории':'Отправить на переписывание? Текущая версия останется в истории');await d.dismiss();});await button.click();assert.equal(await page.evaluate(()=>window.saved.length),count);
    page.once('dialog',async d=>{await d.accept();});await button.click();count++;assert.equal(await page.evaluate(()=>window.saved.length),count);assert.equal((await page.evaluate(()=>window.saved.at(-1))).confirm_rewrite,'1');
    await select.selectOption('');assert.equal(await button.isDisabled(),true);assert.equal(await form.locator('input[name=confirm_rewrite]').inputValue(),'');
   }
   await select.selectOption('in_review');await button.click();count++;assert.equal((await page.evaluate(()=>window.saved.at(-1))).confirm_rewrite,'');
   await page.close();console.log(name+' PASS empty disabled, cancel/confirm queued+rejected, ordinary review, no HTTP POST');count=0;
  }finally{await browser.close();}
 }
})().catch(e=>{console.error(e);process.exit(1)});
