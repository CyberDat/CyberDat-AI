"""Fetch public pages after a robots.txt check; save raw HTML and extracted text (outside git)."""
import json, re, sys, html, urllib.request, urllib.robotparser
from urllib.parse import urlsplit
from html.parser import HTMLParser
from pathlib import Path
UA = 'Mozilla/5.0 (compatible; offline-prototype-reader/1.0)'
SRC = {
 'model-amazon-ergo': 'https://www.aboutamazon.com/amazon-ergo',
 'price-gemini-changelog': 'https://aistudio.google.com/docs/changelog.md',
 'hardware-blaize-x600m': 'https://www.blaize.com/press/blaize-delivers-20000-xplorer-x600m-accelerators-in-the-fourth-quarter-of-2026/',
 'price-gemini-pricing': 'https://aistudio.google.com/docs/pricing.md',
 'research-mit-algopilot': 'https://news.mit.edu/2026/reasoning-system-guides-llms-choose-best-problem-solving-strategy-1210',
 'regulation-ep-ai-omnibus': 'https://www.europarl.europa.eu/news/en/press-room/20260611IPR45207/ai-act-ep-approves-simplification-measures-and-nudifier-app-ban',
}
class Text(HTMLParser):
    SKIP = {'script', 'style', 'noscript', 'svg', 'nav', 'footer', 'header', 'form', 'button', 'aside'}
    BLOCK = {'p', 'h1', 'h2', 'h3', 'h4', 'li', 'tr', 'div', 'section', 'article', 'br', 'td', 'th', 'pre'}
    def __init__(self):
        super().__init__(); self.out = []; self.skip = 0
    def handle_starttag(self, t, a):
        if t in self.SKIP: self.skip += 1
        elif t in self.BLOCK: self.out.append('\n')
    def handle_endtag(self, t):
        if t in self.SKIP and self.skip: self.skip -= 1
        elif t in self.BLOCK: self.out.append('\n')
    def handle_data(self, d):
        if not self.skip: self.out.append(d)
def get(url):
    r = urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': UA}), timeout=30)
    return r.read(4_000_000), r.geturl()
out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
log = {}
only = sys.argv[2].split(',') if len(sys.argv) > 2 else list(SRC)
for name, url in SRC.items():
    if name not in only: continue
    p = urlsplit(url); rp = urllib.robotparser.RobotFileParser()
    try:
        body, _ = get('%s://%s/robots.txt' % (p.scheme, p.netloc)); rp.parse(body.decode('utf-8', 'replace').splitlines())
        allowed = rp.can_fetch(UA, url)
    except Exception as e:
        allowed = None; log[name] = {'robots_error': str(e)}
    if allowed is False:
        log[name] = {'url': url, 'robots': 'disallowed'}; print(name, 'robots: DISALLOWED'); continue
    try:
        raw, final = get(url)
    except Exception as e:
        log[name] = {'url': url, 'error': str(e)}; print(name, 'ERROR', e); continue
    (out / (name + '.html')).write_bytes(raw)
    if url.endswith('.md'):
        txt = raw.decode('utf-8', 'replace')
    else:
        t = Text(); t.feed(raw.decode('utf-8', 'replace')); txt = ''.join(t.out)
    txt = re.sub(r'[ \t\xa0]+', ' ', html.unescape(txt))
    txt = re.sub(r'\n\s*\n+', '\n\n', txt).strip()
    (out / (name + '.txt')).write_text(txt, encoding='utf-8')
    log[name] = {'url': url, 'final_url': final, 'robots': 'allowed' if allowed else 'unknown', 'bytes': len(raw), 'text_chars': len(txt)}
    print(name, log[name])
lp = out / 'fetch-log.json'
old = json.loads(lp.read_text(encoding='utf-8')) if lp.exists() else {}
old.update(log)
lp.write_text(json.dumps(old, indent=1), encoding='utf-8')
