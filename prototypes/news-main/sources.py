"""sources.py EVENTS.json FOLDER : the primary sources of every event as paragraphs, one file per event. Only the sites a person named for this event:
the company, the police, the regulator, the court or the researchers who found it. robots.txt is asked first, a refusal is a refusal.

EVENTS: [{"id", "type", "event", "sources": [{"id": "S1", "who", "kind": "company | police | regulator | court | agency | researchers", "title", "date", "url",
and what of a long page is meant: "from", "until", "drop", "words", "glue", "find" with "heads", "cve"; "about": who that is}]}]"""
import json
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.robotparser
from html.parser import HTMLParser
from pathlib import Path

AGENT = 'Mozilla/5.0 (compatible; feed-reader)'
KINDS = ('company', 'police', 'regulator', 'court', 'agency', 'researchers')
MEDIA = ('bleepingcomputer.com', 'thehackernews.com', 'therecord.media', 'securityweek.com', 'darkreading.com', 'helpnetsecurity.com')
BLOCKS = {'p', 'li', 'h1', 'h2', 'h3', 'h4', 'h5', 'blockquote', 'pre', 'dd', 'dt', 'div', 'br', 'table'}
SKIP = {'script', 'style', 'nav', 'footer', 'header', 'form', 'svg', 'noscript', 'button', 'aside', 'template'}


class Text(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out, self.now, self.skip, self.row, self.head = [], '', 0, None, []

    def cell(self):
        """A table is read row by row, every cell with the head of its column: who claims and who confirms stay apart."""
        self.row.append(re.sub(r'\s+', ' ', self.now).strip())
        self.now = ''

    def line(self):
        """The end of a row, also of one nobody closed."""
        if self.row is None:
            return
        row, self.row = self.row, None
        if not row:                                        # a table that only makes a layout
            return
        self.now = ''
        if not self.head:
            self.head = row
        elif any(row):
            self.out.append(' | '.join('%s: %s' % (h, c) if h else c for h, c in zip(self.head + [''] * len(row), row) if c))

    def cut(self):
        if self.row is not None:
            self.now += ' '
            return
        t = re.sub(r'\s+', ' ', self.now).strip()
        if t:
            self.out.append(t)
        self.now = ''

    def handle_starttag(self, tag, attrs):
        if tag in SKIP:
            self.skip += 1
        elif tag == 'table':
            self.line()
            self.cut()
            self.head = []
        elif tag == 'tr':
            self.line()
            self.cut()
            self.row, self.now = [], ''
        elif tag in BLOCKS:
            self.cut()

    def handle_endtag(self, tag):
        if tag in SKIP:
            self.skip = max(0, self.skip - 1)
        elif tag in ('td', 'th') and self.row is not None:
            self.cell()
        elif tag in ('tr', 'table'):
            self.line()
        elif tag in BLOCKS:
            self.cut()

    def handle_data(self, data):
        if not self.skip:
            self.now += data


def paragraphs(page):
    """The text of a page: its <main> or <article> when it has one, whole sentences and headings, nothing twice."""
    m = re.search(r'<(main|article)\b.*?</\1>', page, re.S | re.I)
    for part in ([m[0]] if m else []) + [page]:
        p = Text()
        p.feed(part)
        p.line()
        p.cut()
        out = list(dict.fromkeys(x for x in p.out if len(x.split()) >= 4))
        if sum(len(x.split()) for x in out) >= 60:
            return out
    if len(page) > 5000:                                   # a tag that is opened and never closed hid the rest
        p = Text()
        p.feed(re.sub(r'(?is)<(script|style)\b.*?</\1>|<(?:nav|footer|header|form|svg|noscript|button|aside|template)\b[^>]*>', ' ', page))
        p.line()
        p.cut()
        out = list(dict.fromkeys(x for x in p.out if len(x.split()) >= 4 or len(x) >= 25))
    return out


def fetch(url):
    """One client with one name for everything: curl, HTTPS only, as the server does it."""
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / 'body'
        r = subprocess.run(['curl', '-sS', '-L', '--max-redirs', '3', '--proto', '=https', '--proto-redir', '=https', '-m', '40', '--max-filesize', '12000000', '-A', AGENT, '-H', 'Accept-Language: en',
                            '-o', str(f), '-w', '%{http_code} %{content_type}', url], capture_output=True, text=True)
        code, _s, kind = r.stdout.partition(' ')
        return int(code) if code.isdigit() else 0, f.read_bytes() if f.exists() else b'', kind


def allowed(url, cache={}):  # noqa: B006
    p = urllib.parse.urlsplit(url)
    if p.scheme != 'https' or any(p.hostname == m or p.hostname.endswith('.' + m) for m in MEDIA):
        return False                                       # the six sites are the radar and never a source
    if p.hostname not in cache:
        code, body, _t = fetch('https://%s/robots.txt' % p.hostname)
        rules = urllib.robotparser.RobotFileParser()
        rules.parse([x for x in body.decode('utf-8', 'replace').splitlines() if x.strip()])      # an empty line between a group and its rules ends it for this parser
        closed = re.search(r'(?im)^\s*content-signal:[^\n]*\bai-input\s*=\s*no\b', body.decode('utf-8', 'replace'))      # the site does not want its text given to a model
        cache[p.hostname] = (lambda u, no=bool(closed): not no and rules.can_fetch(AGENT, u)) if code == 200 else (lambda u, ok=code in (404, 410): ok)
        time.sleep(1)
    return cache[p.hostname](url)


def cut(texts, source):
    """What a person named of a long page: from the first paragraph with "from" to the one before "until", without those that match "drop"."""
    if source.get('from'):
        texts = texts[next(i for i, x in enumerate(texts) if source['from'] in x):]
    if source.get('until'):
        texts = texts[:next((i for i, x in enumerate(texts) if i and source['until'] in x), len(texts))]
    out, n = [], 0
    for x in texts:
        if source.get('drop') and re.search(source['drop'], x):
            continue
        if source.get('glue') and out and re.search(source['glue'], out[-1]) and not re.search(source['glue'], x):
            out[-1] += ' ' + x                             # what belongs to one entry of a list stays one: the flaw, its fix, who found it
            continue
        n += len(x.split())
        if n > source.get('words', 1800):
            break
        out.append(x)
    return out


def pdf(data):
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / 'x.pdf'
        f.write_bytes(data)
        text = subprocess.run(['pdftotext', '-layout', '-enc', 'UTF-8', str(f), '-'], capture_output=True, check=True).stdout.decode('utf-8', 'replace')
    return [re.sub(r'\s+', ' ', x).strip() for x in re.split(r'\n\s*\n|\f', text) if len(x.split()) >= 4]


def read(source):
    if not allowed(source['url']):
        return 'NOT_ALLOWED', []
    code, body, kind = fetch(source['url'])
    if code != 200:
        return code, []
    if body[:4] == b'%PDF':
        return 200, pdf(body)
    if source.get('cve'):                                  # one entry of CISA's catalog, field by field
        entry = next((v for v in json.loads(body)['vulnerabilities'] if v['cveID'] == source['cve']), {})
        return 200, ['%s: %s' % (k, v) for k, v in entry.items() if isinstance(v, str) and v]
    page = body.decode('utf-8', 'replace')
    if source.get('find'):                                 # one line of a public register, under the heads of its columns
        m = re.search(source['find'], re.sub(r'\s+', ' ', page))
        return 200, ['%s: %s' % (source['heads'], m[0])] if m else []
    return 200, paragraphs(page)


def main(events, folder):
    for e in json.loads(Path(events).read_text(encoding='utf-8')):
        for s in e['sources']:
            assert s['kind'] in KINDS, s
            code, text = read(s)
            s['text'] = cut(text, s) if text else []
            print(e['id'], s['id'], code, len(s['text']), 'paragraphs', sum(len(x.split()) for x in s['text']), 'words', s['url'], flush=True)
            time.sleep(1)
        (Path(folder) / ('%s.json' % e['id'])).write_text(json.dumps(e, ensure_ascii=False, indent=1), encoding='utf-8')


if __name__ == '__main__':
    sys.stdout.reconfigure(encoding='utf-8')
    main(*sys.argv[1:])
