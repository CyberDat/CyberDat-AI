const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {chromium,firefox,webkit}=require(process.env.PLAYWRIGHT_MODULE||'./article-v3-browser/node_modules/playwright');
(async()=>{const html=fs.readFileSync(path.join(process.env.CDCA_C2_IMAGE_PREVIEW_DIR,'review-two.html'),'utf8');let count=0;
for(const [name,type] of Object.entries(process.env.CDCA_FORM_TEST_TWO_BROWSERS?{chromium,firefox}:{chromium,firefox,webkit})){const browser=await type.launch({headless:true});try{const page=await browser.newPage({viewport:{width:390,height:900}});await page.route('**/*',r=>r.abort());await page.setContent(html);
const upper=page.locator('#job-42 form#cdca-image-select-42-1'),lower=page.locator('#job-41 form#cdca-image-select-41-1');assert.equal(await upper.count(),1);assert.equal(await lower.count(),1);
// Every picture is a button: what a press on it would send.
const data=async (form,at)=>form.evaluate((f,at)=>{const b=[...f.querySelectorAll('button[name=choice]')].at(at);return Object.fromEntries(new FormData(f,b));},at);const before=await data(upper,0),payload=await data(lower,-1),after=await data(upper,0);
assert.equal(payload.job,'41');assert.equal(before.job,'42');assert.notEqual(payload._wpnonce,before._wpnonce);assert.equal(payload.hash,before.hash);assert.notEqual(payload.choice.split('|')[0],before.choice.split('|')[0]);assert.deepEqual(after,before);
assert.equal(await lower.locator('button[aria-pressed=true]').count(),1);assert.equal(await upper.locator('button[aria-pressed=true]').count(),1);
const lowerImage=page.locator('#job-41 .cdca-article-hero img');assert.equal(await lowerImage.count(),1);assert.match(await lowerImage.getAttribute('src'),/job=41/);
console.log(name+' PASS lower POST job=41; upper job=42 unchanged; separate nonce and batch');count++;await page.close();}finally{await browser.close();}}
console.log(JSON.stringify({pass:count,total:process.env.CDCA_FORM_TEST_TWO_BROWSERS?2:3}));})().catch(e=>{console.error(e);process.exit(1)});
