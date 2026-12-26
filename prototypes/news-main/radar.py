"""radar.py OUT.json [DAYS] : what six security news sites wrote about. A radar and no source: only title, date and link are kept, the rest of a
feed is thrown away unread, no article is opened. robots.txt is asked first; an address that refuses is not asked again.

A feed that does not reach back far enough is completed from the site's own sitemap or list pages, again title, date and link only."""
import datetime
import html
import json
import re
import sys
import time
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime
from pathlib import Path

import sources as S

FEEDS = {'BC': 'https://www.bleepingcomputer.com/feed/', 'THN': 'https://thehackernews.com/feeds/posts/default?alt=rss&max-results=100', 'REC': 'https://therecord.media/feed',
         'SW': 'https://www.securityweek.com/feed/', 'DR': 'https://www.darkreading.com/rss.xml', 'HNS': 'https://www.helpnetsecurity.com/feed/'}
SITEMAPS = {'REC': 'https://therecord.media/sitemaps/page-1.xml', 'SW': 'https://www.securityweek.com/post-sitemap36.xml', 'HNS': 'https://www.helpnetsecurity.com/post-sitemap61.xml'}
LISTS = {'BC': 'https://www.bleepingcomputer.com/page/%d/'}


def get(url):
    """The radar's own rule: S.allowed() refuses the six sites as sources, here only their robots.txt counts."""
    host = '/'.join(url.split('/')[:3])
    code, body, _t = S.fetch(host + '/robots.txt')
    rules = S.urllib.robotparser.RobotFileParser()
    rules.parse([x for x in body.decode('utf-8', 'replace').splitlines() if x.strip()])
    time.sleep(1)
    if code not in (404, 410) and not (code == 200 and rules.can_fetch(S.AGENT, url)):
        return ''
    code, body, _t = S.fetch(url)
    time.sleep(1.5)
    return body.decode('utf-8', 'replace') if code == 200 else ''


def feed(text):
    out = []
    for i in ET.fromstring(text).iter('item') if text else ():
        day = i.findtext('pubDate')
        if day and day != 'None':
            out.append([parsedate_to_datetime(day).astimezone(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M'), html.unescape(re.sub(r'\s+', ' ', i.findtext('title') or '')).strip(), (i.findtext('link') or '').strip()])
    return out


def sitemap(text):
    """No titles there: the words of the address."""
    return [[d[:16], a.rstrip('/').split('/')[-1].replace('-', ' '), a] for a, d in re.findall(r'<loc>([^<]+)</loc>\s*<lastmod>([^<]*)', text) if a.rstrip('/').count('/') >= 3]


def listing(text):
    out = []
    for a, title, rest in re.findall(r'<h4>\s*<a href="(https://www\.bleepingcomputer\.com/news/[^"]+)"[^>]*>(.*?)</a>\s*</h4>(.*?)</li>\s*</ul>', text, re.S):
        d, c = re.search(r'bc_news_date">([^<]+)<', rest), re.search(r'bc_news_time">([^<]+)<', rest)
        if d:
            out.append([datetime.datetime.strptime('%s %s' % (d[1].strip(), c[1].strip() if c else '12:00 PM'), '%B %d, %Y %I:%M %p').strftime('%Y-%m-%dT%H:%M'), html.unescape(re.sub('<.*?>', '', title)).strip(), a])
    return out


def join(first, more, since):
    """Each address once, the entry of the feed before that of a sitemap."""
    seen, out = set(), []
    for r in [*first, *more]:
        key = r[2].split('?')[0].rstrip('/')
        if r[0] >= since and key not in seen:
            seen.add(key)
            out.append(r)
    return out


def main(out, days='7'):
    since, rows = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=int(days))).strftime('%Y-%m-%d'), []
    for name, url in FEEDS.items():
        first = feed(get(url))
        more = [] if not first or min(r[0] for r in first) < since else sitemap(get(SITEMAPS[name])) if name in SITEMAPS else [r for p in range(2, 7) for r in listing(get(LISTS[name] % p))] if name in LISTS else []
        mine = join(first, more, since)
        print(name, len(first), 'of the feed,', len(mine), 'in the week, back to', min((r[0] for r in mine), default='-'), flush=True)
        rows += [[r[0], name, r[1], r[2]] for r in mine]
    Path(out).write_text(json.dumps(sorted(rows, reverse=True), ensure_ascii=False, indent=0), encoding='utf-8')


if __name__ == '__main__':
    sys.stdout.reconfigure(encoding='utf-8')
    main(*sys.argv[1:])
