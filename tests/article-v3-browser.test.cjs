/* Local immutable preview only. PLAYWRIGHT_MODULE selects the already provisioned pinned runner. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium, firefox, webkit } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
(async()=>{
 const base = process.env.ARTICLE_TEST_BASE || 'http://127.0.0.1:8897';
 assert.match(base,/^http:\/\/127\.0\.0\.1:[0-9]+$/);
 const dir=process.env.ARTICLE_SCREENSHOT_DIR||path.join(__dirname,'../preview/article-v3-evidence');fs.mkdirSync(dir,{recursive:true});
 const results=[];
 for(const [name,type] of Object.entries({chromium,firefox,webkit})){
  if(process.env.ARTICLE_TEST_BROWSERS&&!process.env.ARTICLE_TEST_BROWSERS.split(',').includes(name))continue;
  const browser=await type.launch({headless:true,...(name==='webkit'&&process.env.ARTICLE_WEBKIT_EXECUTABLE?{executablePath:process.env.ARTICLE_WEBKIT_EXECUTABLE}:{})});
  for(const [device,viewport] of Object.entries({desktop:{width:1440,height:1000},mobile:{width:390,height:844},narrow:{width:320,height:740}})){
   const context=await browser.newContext({viewport,reducedMotion:'reduce'});const page=await context.newPage();const errors=[];const outside=[];
   page.on('pageerror',e=>errors.push(String(e)));page.on('request',r=>{if(new URL(r.url()).origin!==base)outside.push(r.url());});
   await page.goto(base+'/preview/article-v3.php',{waitUntil:'networkidle'});
   assert.equal(await page.locator('.cdca-article h1').count(),1);assert.equal(await page.locator('.cdca-article-tldr li').count(),3);
   assert.equal(await page.locator('.cdca-article-hero img').count(),0);assert.equal(await page.locator('.cdca-article-cover').getAttribute('open'),null);
   for(const cls of ['.cdca-article-steps','.cdca-article-table-wrap','.cdca-article-todo','.cdca-article-unknowns','.cdca-article-facts','.cdca-article-about'])assert.equal(await page.locator(cls).count(),1);
   assert.equal(await page.locator('.preview-brand img').evaluate(i=>i.complete&&i.naturalWidth>0),true);
   const dimensions=await page.evaluate(()=>({width:innerWidth,scroll:document.documentElement.scrollWidth}));assert.ok(dimensions.scroll<=dimensions.width+1,JSON.stringify(dimensions));
   assert.equal((await page.locator('.cdca-article-hero').innerText()).trim(),'Image will be added');
   assert.ok(await page.locator('.cdca-article-hero').evaluate(el=>el.getBoundingClientRect().height<=96));
   await page.evaluate(()=>document.body.classList.add('wp-admin'));
   const gutter=await page.locator('.cdca-article').evaluate(el=>({padding:parseFloat(getComputedStyle(el).paddingLeft),heading:el.querySelector('h1').getBoundingClientRect().left-el.getBoundingClientRect().left}));
   assert.ok(gutter.padding>=18&&gutter.heading>=18,JSON.stringify(gutter));
   await page.evaluate(()=>document.body.classList.remove('wp-admin'));
   const first=page.locator('.cdca-article-citation a').first();const href=await first.getAttribute('href');await first.click();assert.equal(await page.locator(href).count(),1);assert.equal(new URL(page.url()).hash,href);
   await page.goto(base+'/preview/article-v3.php',{waitUntil:'networkidle'});
   const colors=await page.locator('tbody tr').first().evaluate(row=>[getComputedStyle(row.querySelector('.cdca-article-vulnerable')).color,getComputedStyle(row.querySelector('.cdca-article-fixed')).color]);assert.notEqual(colors[0],colors[1]);
   assert.equal(errors.length,0);assert.equal(outside.length,0);
   if(device!=='narrow')await page.screenshot({path:path.join(dir,`article-v3-${name}-${device}.png`),fullPage:true});
   results.push({browser:name,device,status:'PASS',horizontal_overflow:false,js_errors:0,external_requests:0});await context.close();
  }await browser.close();
 }
 fs.writeFileSync(path.join(dir,'browser-results.json'),JSON.stringify(results,null,2));console.log(JSON.stringify({pass:results.length,total:results.length,results},null,2));
})().catch(e=>{console.error(e);process.exit(1)});
