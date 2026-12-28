// "Write again" in three browsers: a draft asks for the reason and then for a confirmation, a rejected article only for the confirmation.
const fs=require('node:fs'),assert=require('node:assert/strict');
const {chromium,firefox,webkit}=require(process.env.PLAYWRIGHT_MODULE||'./article-v3-browser/node_modules/playwright');
(async()=>{
 const html=fs.readFileSync((process.env.CDCA_OWNER_EDIT_DIR||'/tmp/owner-ui')+'/rewrite.html','utf8'),script=fs.readFileSync('wp-content/plugins/cyberdat-content/assets/review-decisions.js','utf8');
 for(const [name,type] of Object.entries({chromium,firefox,webkit})){
  const browser=await type.launch({headless:true});try{
   const page=await browser.newPage({viewport:{width:390,height:900}});await page.route('**/*',r=>r.abort());await page.setContent(html);await page.addScriptTag({content:script});
   await page.evaluate(()=>{window.saved=[];document.addEventListener('submit',e=>{if(!e.defaultPrevented)window.saved.push(Object.fromEntries(new FormData(e.target)));e.preventDefault();});});
   const saved=()=>page.evaluate(()=>window.saved),asks=/^Написать статью заново\? .*Старые версии, обложки и решения останутся\.$/;let asked=0,answer=false;page.on('dialog',async d=>{asked++;assert.match(d.message(),asks);await (answer?d.accept():d.dismiss());});
   const draft=page.locator('form').nth(0),button=draft.getByRole('button',{name:'Написать заново'}),reason=draft.locator('.cdca-owner-reason');
   assert.equal(await reason.isVisible(),false);await button.click();assert.equal(await reason.isVisible(),true);assert.deepEqual([asked,(await saved()).length],[0,0]);
   await button.click();assert.deepEqual([asked,(await saved()).length],[0,0]); // no reason, no question
   await reason.locator('input[value=facts]').check();await reason.locator('textarea').fill('The table is wrong');await button.click();assert.deepEqual([asked,(await saved()).length],[1,0]);assert.equal(await draft.locator('input[name=confirm_rewrite]').inputValue(),'');
   answer=true;await button.click();assert.equal(asked,2);const got=(await saved())[0];assert.deepEqual([got.confirm_rewrite,got.reason,got.reason_words],['1','facts','The table is wrong']);assert.equal(await button.isDisabled(),true);
   await page.locator('form').nth(1).getByRole('button').click();assert.equal(asked,3);assert.equal((await saved())[1].confirm_rewrite,'1');
   console.log(name+' PASS reason, cancel, confirm, no second press');
  }finally{await browser.close();}
 }
})().catch(e=>{console.error(e);process.exit(1)});
