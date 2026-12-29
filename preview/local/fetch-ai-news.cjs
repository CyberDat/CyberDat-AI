/*
 * Copies the five prototype stories (texts-v3, one cover each from covers-v3) into ai-news/ (not in git: the texts and images are
 * not published). The file with changes stays on this computer too: {story: {cover: <picture>, numbers, facts, drop: {section: paragraph}, term}}.
 * node preview/local/fetch-ai-news.cjs <prototype output directory> [file with changes]
 */
'use strict';
const fs = require('fs');
const path = require('path');
const from = process.argv[2], own = process.argv[3] ? JSON.parse(fs.readFileSync(process.argv[3], 'utf8')) : {}, to = path.join(__dirname, 'ai-news');
if (!from) { console.error('usage: node fetch-ai-news.cjs <directory with texts-v3, covers-v3 and inputs> [file with changes]'); process.exit(1); }
// Cover, the shown subject, and charts whose figures are literally in the text of the story.
const stories = {
  'model-amazon-ergo': { cover: 'v4', alt: 'a glowing network of linked nodes', role: 'first_party', numbers: { caption: 'Output tokens per second on Amazon Bedrock', by: "Amazon's own figures", rows: [{ label: 'Ergo on Trainium3', value: 'over 400', amount: 400 }, { label: 'Ergo Turbo on Trainium3SR, limited preview', value: '2,200', amount: 2200 }] } },
  'price-gemini-caching': { cover: 'v1', alt: 'a row of chips with one lit', role: 'first_party' },
  'research-mit-algopilot': { cover: 'v1', alt: 'stacked layers of a neural structure', role: 'first_party', numbers: { caption: 'Average accuracy on 13 benchmark datasets', by: "the researchers' own evaluation", unit: 'percent', rows: [{ label: 'An LLM without AlgoPilot', value: 'about 38 percent', amount: 38 }, { label: 'With AlgoPilot', value: '72 percent', amount: 72 }] } },
  'hardware-blaize-x600m': { cover: 'v1', alt: 'an accelerator module', role: 'first_party' },
  'regulation-ep-ai-omnibus': { cover: 'v1', alt: 'a chip under a glass dome', role: 'regulator' },
};
fs.rmSync(to, { recursive: true, force: true });
fs.mkdirSync(to);
const out = [];
for (const [name, story] of Object.entries(stories)) {
  const extra = { ...story, ...own[name] };
  const file = path.join(from, 'texts-v3', name + '.json');
  const d = JSON.parse(fs.readFileSync(file, 'utf8')), input = JSON.parse(fs.readFileSync(path.join(from, 'inputs', name + '.json'), 'utf8'));
  // Two pages of the same documentation stand in one input record.
  const urls = input.url.match(/https:\/\/[^\s)]+/g), titles = urls.length > 1 ? input.title.split('; ') : [input.title];
  const cover = /\.jpg$/.test(extra.cover) ? name + '.jpg' : name + '.webp';
  fs.copyFileSync(cover.endsWith('.jpg') ? extra.cover : path.join(from, 'covers-v3', `${name}-${extra.cover}-hero.webp`), path.join(to, cover));
  out.push({
    slug: name.replace(/^[a-z]+-/, ''), title: d.headline, dek: d.dek, topic: d.category.replace(/_/g, '-'), written: fs.statSync(file).mtime.toISOString(), cover, alt: 'AI-generated illustration: ' + extra.alt,
    document: {
      type: input.type, format: d.selection.decision, short_version: d.short_version,
      sections: Object.fromEntries(Object.entries(d.sections).map(([key, paragraphs]) => [key, paragraphs.filter((p, i) => i !== extra.drop?.[key]).map(p => p.sentences.map(s => s.text).join(' '))])),
      key_facts: { ...Object.fromEntries(d.key_facts.map(f => [f.field, f.value])), ...extra.facts }, ...(extra.term && { term: extra.term }), numbers: extra.numbers || {},
      sources: urls.map((url, i) => ({ publisher: input.publisher, title: titles[i], url, published: input.published, role: extra.role })),
    },
  });
}
fs.writeFileSync(path.join(to, 'stories.json'), JSON.stringify(out, null, 1));
console.log(out.length + ' stories in ' + to);
