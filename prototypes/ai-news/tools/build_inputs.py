"""Verbatim source fragments per story (paragraphs picked by their opening words; text copied exactly)."""
import datetime, json, re, sys
from pathlib import Path
SRC = Path(sys.argv[1]); OUT = Path(sys.argv[2]); OUT.mkdir(exist_ok=True)
log = json.loads((SRC / 'fetch-log.json').read_text(encoding='utf-8'))
def paras(name):
    t = (SRC / name).read_text(encoding='utf-8')
    return [re.sub(r'\s+', ' ', p).strip() for p in re.split(r'\n\s*\n|\n(?=\* )', t) if p.strip()]
def pick(name, starts):
    ps = paras(name); out = []
    for s in starts:
        hit = [p for p in ps if p.startswith(s)]
        if not hit: raise SystemExit('%s: no paragraph starting %r' % (name, s))
        out.append(hit[0])
    return out
def lines(name, a, b):
    t = (SRC / name).read_text(encoding='utf-8').splitlines()[a - 1:b]
    return re.sub(r'\s+', ' ', ' '.join(t)).strip()
BOILERPLATE = ('Blaize delivers a programmable AI platform',)
stories = {
 'model-amazon-ergo': dict(type='model_release', publisher='Amazon (About Amazon blog)', published='2026-12-01',
   title='Introducing Amazon Ergo: A fast, cost-effective open-weights model', url=log['model-amazon-ergo']['url'],
   frags=pick('model-amazon-ergo.txt', ['Today we are introducing Amazon Ergo', 'We’re also excited to be releasing Ergo',
     'Ergo performs strongly on common agentic benchmarks', 'We’ve also tested Ergo on real-world tasks',
     'Ergo is also faster and cheaper per task', 'Ergo runs at over 400 output tokens per second', 'Run Ergo on your own hardware',
     'In your coding tools.', 'Turbo mode.', 'We built the infrastructure behind Ergo', 'Ergo is a mixture-of-experts transformer',
     'Self-hosted deployments.', 'Ergo’s weights are available under', 'Read more on the Amazon Ergo product page'])),
 'price-gemini-caching': dict(type='pricing', publisher='Google (Gemini API documentation)', published='2026-12-11',
   title='Gemini API release notes, December 11, 2026; Upcoming Gemini 4 caching and pricing changes',
   url='https://aistudio.google.com/docs/changelog.md (+ https://aistudio.google.com/docs/caching.md)',
   frags=[lines('price-gemini-changelog.txt', 146, 152)] + pick('price-gemini-caching.txt', [
     'Starting January 12, 2027, prompt caching behavior', '* More predictable cache discounts', '* Paid cache writes',
     '* Automatic caching', '* Cache read pricing', '* Gemini 3 and earlier models', '* Batch API',
     '* Workloads that reuse prefixes', '* Single-turn or unique-prompt workloads', 'For workloads that do not benefit from caching',
     'You can add `cache_control`'])),
 'research-mit-algopilot': dict(type='research', publisher='MIT News', published='2026-12-10',
   title='Reasoning system guides LLMs to choose the best problem-solving strategy', url=log['research-mit-algopilot']['url'],
   frags=pick('research-mit-algopilot.txt', ['A new system enables large language models', 'For instance, while an LLM may use',
     'Developed by researchers at MIT', '“Rather than trying to build one all-powerful LLM', 'When tested using realistic problems',
     'Fan is joined on the paper', 'The system’s first component', 'When guidance is needed, the second component',
     'Then the third component', 'To keep the computational costs', 'When tested on 13 benchmark datasets',
     'They also tested its ability to generalize', 'In addition, the researchers found they could transfer', 'Next, the researchers plan'])),
 'regulation-ep-ai-omnibus': dict(type='regulation', publisher='European Parliament (press release)', published='2026-06-16',
   title='AI Act: EP approves simplification measures and “nudifier” app ban', url=log['regulation-ep-ai-omnibus']['url'],
   frags=pick('regulation-ep-ai-omnibus.txt', ['The European Parliament has given its final approval', 'The legislation postpones the application',
     'from 2 December 2027', 'from 2 August 2028', 'The law also delays the application of watermarking', 'The law bans AI systems',
     'Companies will have until 2 December 2026', 'streamlined enforcement of certain general-purpose', 'Before the law can enter into force',
     'Most of the provisions of the AI Act'])),
 'hardware-blaize-x600m': dict(type='hardware', publisher='Blaize (company press release)', published='2026-12-16',
   title='Blaize Delivers 20,000 Xplorer X600M Accelerators in the Fourth Quarter of 2026', url=log['hardware-blaize-x600m']['url'],
   frags=pick('hardware-blaize-x600m.txt', ['The Blaize X600M M.2 AI Accelerator brings', 'SAN JOSE, Calif., Dec. 16, 2026', 'All were delivered to one',
     '“Orders matter when they turn into deliveries,”', 'Unit deliveries are an operating measure', 'Blaize delivers a programmable AI platform'])),
}
for name, s in stories.items():
    s['fragments'] = [{'id': 'S%d' % i, 'text': t} for i, t in enumerate(s.pop('frags'), 1)]
    for f in s['fragments']:          # company "About ..." paragraphs: background, not news
        if f['text'].startswith(BOILERPLATE):
            f['kind'] = 'boilerplate'
    s['name'] = name
    if s['type'] == 'regulation':     # intentionally stale case: the real run date
        s['as_of'], s['as_of_note'] = '2026-12-20', 'real run date: intentionally stale source (June press release)'
    else:                             # a daily run would have seen it the day after publication
        s['as_of'] = (datetime.date.fromisoformat(s['published']) + datetime.timedelta(days=1)).isoformat()
        s['as_of_note'] = 'simulated daily run: the day after publication'
    (OUT / (name + '.json')).write_text(json.dumps(s, ensure_ascii=False, indent=1), encoding='utf-8')
    print(name, s['type'], len(s['fragments']), sum(len(f['text'].split()) for f in s['fragments']), 'words')
