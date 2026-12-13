"""Check levels for the local fact check, the common-terms dictionary and the weekly trigger statistics.

Levels (owner decision 2026-12-13):
  * BLOCK - every rule except an unknown plain term: numbers, versions, CVE/CWE, dates, quantities, the CVE <-> vendor <->
    product match (KEV_CVE_MISMATCH and the others), and any company, group or product name that is not the job's own
    and not in the sources or the approved notes. Never relaxed.
  * WARN  - an UNKNOWN_NAME chain without digits that is not a company/group/foreign product: the article may pass and
    the term goes to the draft as a warning {field, word, rule} for the editor.
  * KNOWN - an UNKNOWN_NAME chain made only of dictionary terms (common-terms.json): no warning.

WARN/KNOWN change nothing while the contract (c2-facts/7, enforced again by the VPS) rejects every UNKNOWN_NAME: the
worker only applies them with the config flag soft_unknown_names (default false), after the VPS accepts warnings.
The statistics are always recorded.
"""
import datetime
import json
import re
import time
from pathlib import Path

from . import facts

BLOCK, WARN, KNOWN = 'block', 'warn', 'known'
TERMS_FILE = Path(__file__).with_name('common-terms.json')
STATS_WEEKS = 12
WORDS_PER_RULE = 50
# a chain that names an organisation or a threat group is never a plain term
ORG_WORD = re.compile(r'\b(inc|corp|corporation|ltd|llc|gmbh|ag|plc|co|group|labs?|team|foundation|technologies|systems|'
                      r'software|security|networks|apt|ta|unc|fin|storm|typhoon|blizzard|sleet|tempest|sandstorm|bear|panda|'
                      r'kitten|chollima|spider|gang|ransomware)\b', re.I)


def load_terms(path=TERMS_FILE):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if data.get('schema') != 'cyberdat-c2-common-terms/1' or not isinstance(data.get('terms'), list):
        raise ValueError('common-terms.json')
    return {facts.fold(t) for t in data['terms'] if isinstance(t, str) and t.strip()}


def foreign_names(snap, popular):
    """Product and vendor names from the popular-products registry that are not this job's product (folded)."""
    own = {facts.fold(a) for f in snap['fact_ledger'] if f['kind'] == 'name' for a in f['aliases']}
    out = set()
    for p in popular.get('products', []):
        for a in p.get('aliases', []):
            if facts.fold(a) not in own:
                out.add(facts.fold(a))
    return out


class Levels:
    def __init__(self, terms, foreign=frozenset()):
        self.terms = terms
        self.foreign = foreign

    def level(self, code, word):
        if code != 'UNKNOWN_NAME' or not word or re.search(r'\d', word) or ORG_WORD.search(word):
            return BLOCK
        w = facts.fold(word)
        if w in self.foreign or any(re.search(r'(?<![\w-])' + re.escape(f) + r'(?![\w-])', w) for f in self.foreign):
            return BLOCK
        if w in self.terms:
            return KNOWN
        return WARN


def week_of(ts):
    y, w, _d = datetime.date.fromtimestamp(ts).isocalendar()
    return '%d-W%02d' % (y, w)


class CheckStats:
    """<data>/check-stats.json: per ISO week, per rule: block / warn / repaired counts and the words seen."""

    def __init__(self, root, clock=time.time):
        self.path = Path(root, 'check-stats.json')
        self.clock = clock

    def load(self):
        try:
            data = json.loads(self.path.read_text(encoding='utf-8'))
            return data if data.get('schema') == 'cyberdat-c2-check-stats/1' else {'schema': 'cyberdat-c2-check-stats/1', 'weeks': {}}
        except (OSError, ValueError):
            return {'schema': 'cyberdat-c2-check-stats/1', 'weeks': {}}

    def record(self, events):
        """events: [(rule, level, word or None)] with level block | warn | known | repaired."""
        if not events:
            return
        data = self.load()
        wk = data['weeks'].setdefault(week_of(self.clock()), {'rules': {}, 'words': {}})
        for rule, level, word in events:
            r = wk['rules'].setdefault(rule, {})
            r[level] = r.get(level, 0) + 1
            if word:
                ws = wk['words'].setdefault(rule, {})
                key = '%s|%s' % (level, word[:80])
                ws[key] = ws.get(key, 0) + 1
                if len(ws) > WORDS_PER_RULE:
                    del ws[min(ws, key=ws.get)]
        for old in sorted(data['weeks'])[:-STATS_WEEKS]:
            del data['weeks'][old]
        tmp = self.path.with_name('.tmp-check-stats.json')
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1, sort_keys=True), encoding='utf-8')
        tmp.replace(self.path)

    def report(self, week=None):
        data = self.load()
        week = week or week_of(self.clock())
        wk = data['weeks'].get(week)
        lines = ['Срабатывания локальной проверки, неделя %s' % week]
        if not wk:
            return '\n'.join(lines + ['нет данных'])
        for rule in sorted(wk['rules'], key=lambda r: -sum(wk['rules'][r].values())):
            counts = wk['rules'][rule]
            lines.append('%s: %s' % (rule, ', '.join('%s %d' % (k, counts[k]) for k in ('block', 'warn', 'known', 'repaired') if counts.get(k))))
            words = sorted(wk['words'].get(rule, {}).items(), key=lambda kv: -kv[1])[:8]
            if words:
                lines.append('  слова: ' + '; '.join('%s (%s ×%d)' % (k.split('|', 1)[1], k.split('|', 1)[0], n) for k, n in words))
        return '\n'.join(lines)
