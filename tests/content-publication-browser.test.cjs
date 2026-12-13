const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const {chromium, firefox, webkit} = require(process.env.PLAYWRIGHT_MODULE || './article-v3-browser/node_modules/playwright');
(async () => {
  const out = process.env.PUBLICATION_SCREENSHOT_DIR || '/tmp/c2-publication-shots';
  fs.mkdirSync(out, {recursive:true});
  const results = [];
  for (const [name, type] of Object.entries({chromium, firefox, webkit})) {
    const browser = await type.launch({headless:true, ...(name === 'webkit' && process.env.ARTICLE_WEBKIT_EXECUTABLE ? {executablePath:process.env.ARTICLE_WEBKIT_EXECUTABLE} : {})});
    try {
      for (const width of [390, 1280]) {
        const context = await browser.newContext({viewport:{width,height:1000}});
        for (const view of ['schedule','editor']) {
          const page = await context.newPage();
          const errors = [], external = [];
          page.on('pageerror', error => errors.push(String(error)));
          page.on('request', request => {if (!request.url().startsWith('http://127.0.0.1:8894/')) external.push(request.url());});
          const response = await page.goto('http://127.0.0.1:8894/preview/publications.php?view='+view,{waitUntil:'networkidle'});
          assert.equal(response.status(),200);
          assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,`${name} ${view} ${width} overflow`);
          if (view === 'schedule') {
            const card = page.locator('.cdca-publication-card[draggable=true]').first();
            await card.locator('select[name=slot]').selectOption({index:1});
            assert.ok(await card.locator('select[name=slot]').inputValue());
            assert.equal(await card.locator('input[name=confirm_now]').isChecked(),false);
            assert.equal(await card.locator('input[name=confirm_now]').getAttribute('required'),'');
            await card.locator('input[name=confirm_now]').check();
            assert.equal(await card.locator('input[name=confirm_now]').isChecked(),true);await card.locator('input[name=confirm_now]').uncheck();
            const buttons = await page.locator('button').evaluateAll(nodes=>nodes.filter(n=>n.getBoundingClientRect().height>0).map(n=>n.getBoundingClientRect().height));
            assert.ok(buttons.every(height=>height>=44), 'tap targets >=44px');
            await page.screenshot({path:path.join(out,`schedule-${name}-${width}.png`),fullPage:true});
            // Drag reuses the authenticated move form, with job, revision and nonce retained.
            await page.evaluate(()=>{document.querySelector('.cdca-publication-card[draggable=true] form').addEventListener('submit',e=>{e.preventDefault();globalThis.moveSubmission=Object.fromEntries(new FormData(e.target));});});
            const drop=page.locator('.cdca-publication-drop').first();
            await card.dragTo(drop);
            const submitted=await page.evaluate(()=>globalThis.moveSubmission);
            assert.equal(submitted.operation,'move');
            assert.ok(submitted._wpnonce && submitted.job && submitted.revision && submitted.slot);
          } else {
            const radio=page.locator('.cdca-image-picker input[type=radio]').first();
            await radio.check();assert.equal(await radio.isChecked(),true);
            const template=page.locator('select[name=cover_template]').first();
            await template.selectOption('plain');assert.equal(await template.inputValue(),'plain');
            assert.ok(await page.getByText('Queue for generation sends work to the worker;', {exact:false}).count());
            assert.equal(await page.locator('select[name=status] option[value=queued]').textContent(),'Queue for generation (worker)');
            const decision=page.locator('select[name=status]');assert.equal(await decision.inputValue(),'');assert.equal(await decision.getAttribute('required'),'');await decision.selectOption('approved');assert.equal(await decision.inputValue(),'approved');await decision.selectOption('');
            await page.screenshot({path:path.join(out,`editor-${name}-${width}.png`),fullPage:true});
          }
          assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
          results.push({browser:name,width,view,status:'PASS',js_errors:0,external_hosts:[]});
          await page.close();
        }
        await context.close();
      }
    } finally {await browser.close();}
  }
  fs.writeFileSync(path.join(out,'RESULTS.json'),JSON.stringify({pass:results.length,total:12,results},null,2));
  console.log(JSON.stringify({pass:results.length,total:12}));
})().catch(error=>{console.error(error);process.exit(1);});
