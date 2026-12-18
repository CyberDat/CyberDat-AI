const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {chromium,firefox,webkit}=require(process.env.PLAYWRIGHT_MODULE||'./article-v3-browser/node_modules/playwright');
(async()=>{
 let count=0;
 for(const [name,type] of Object.entries({chromium,firefox,webkit})){
  if(process.env.CDCA_DECISION_BROWSERS&&!process.env.CDCA_DECISION_BROWSERS.split(',').includes(name))continue;
  const browser=await type.launch({headless:true,...(name==='webkit'&&process.env.CDCA_WEBKIT_EXECUTABLE?{executablePath:process.env.CDCA_WEBKIT_EXECUTABLE}:{})});try{
   for(const width of [390,1280]){
    const page=await browser.newPage({viewport:{width,height:900}});await page.route('**/*',r=>r.abort());await page.setContent(fs.readFileSync(path.join(process.env.CDCA_C2_REVIEW_VERSION_DIR||'/tmp/c2-review-versions','pending-cover.html'),'utf8'));
    assert.equal(await page.locator('select[name=status] option[value=approved]').count(),0);assert.equal(await page.locator('.cdca-approval-hint').isVisible(),true);assert.match(await page.locator('.cdca-approval-hint').innerText(),/Утвердите обложку, чтобы появилось Approve article/);assert.match(await page.locator('details[data-latest=true]').innerText(),/Needs editor approval/);assert.equal(await page.locator('select[name=status]').inputValue(),'');
    count++;await page.close();console.log(name+' '+width+' PASS pending cover hint; article approval unavailable; no POST');
   }
   for(const width of [390,1280])for(const status of ['draft_ready','in_review']){
    const page=await browser.newPage({viewport:{width,height:900}});await page.route('**/*',r=>r.abort());await page.setContent(fs.readFileSync(path.join(process.env.CDCA_C2_REVIEW_VERSION_DIR||'/tmp/c2-review-versions',status+'.html'),'utf8'));
    const current=page.locator('details[data-latest=true][data-draft-version="2"]'),history=page.locator('.cdca-archived-drafts'),older=history.locator('details[data-draft-version="1"]');
    assert.equal(await current.evaluate(e=>e.open),true);assert.equal(await history.evaluate(e=>e.open),false);assert.equal(await older.evaluate(e=>e.checkVisibility()),false);assert.equal(await page.locator('.cdca-article:visible').count(),1);
    assert.equal(await current.locator('.cdca-article-hero img').count(),1);assert.match(await current.locator('.cdca-article-hero img').getAttribute('src'),/version=2/);assert.match(await current.innerText(),/Approved by editor/);
    assert.equal(await page.locator('#cdca-image-select-43-2 input[type=radio]:checked').count(),1);assert.equal(await page.locator('#cdca-image-select-43-1').count(),0);
    assert.equal(await page.locator('select[name=status]').inputValue(),'');assert.equal(await page.locator('select[name=status] option[value=approved]').count(),1);
    await history.locator('summary').first().click();assert.equal(await older.isVisible(),true);assert.equal(await older.evaluate(e=>e.open),false);assert.equal(await page.locator('.cdca-article:visible').count(),1);
    count++;await page.close();console.log(name+' '+width+' '+status+' PASS latest v2 cover / approve / separate closed v1 history; no POST');
   }
  }finally{await browser.close();}
 }
 console.log(JSON.stringify({pass:count,total:count,post_sent:false}));
})().catch(e=>{console.error(e);process.exit(1)});
