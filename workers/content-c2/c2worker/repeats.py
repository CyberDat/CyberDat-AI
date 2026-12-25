"""Sentences of earlier articles (owner 24.12: a sentence that already stood in another article is an error).

Only hashes of normalised sentences are kept, with the CVEs of their article: a new version of the same article may say the
same again. Exempt are the sentences that are the same fact by nature: the CISA catalog entry and the CISA deadline."""
import hashlib
import json
import re
from pathlib import Path

EXEMPT = re.compile(r'\bknown exploited vulnerabilities catalog\b|\bfederal agencies\b', re.I)
KEEP = 5000
MOVES = 7                                               # so many articles back a scene may not take the same course


def digest(sentence):
    """None for a sentence that may stand in several articles: exempt, or shorter than five words."""
    words = re.findall(r'\w+', re.sub(r'\[[1-9][0-9]?\]', '', sentence or '').casefold())
    return hashlib.sha256(' '.join(words).encode()).hexdigest()[:32] if len(words) >= 5 and not EXEMPT.search(sentence) else None


class Repeats:
    def __init__(self, path):
        self.path = Path(path)
        self.rows, self.courses, self.openings = {}, [], []
        for line in self.path.read_text(encoding='utf-8').splitlines() if self.path.exists() else ():
            try:
                row = json.loads(line)
                if 'open' in row:
                    self.openings.append((row['open'], frozenset(row['cves'])))
                    continue
                if 'move' in row:
                    self.courses.append((row['move'], row['steps'], frozenset(row['cves'])))
                    continue
                self.rows.setdefault(row['s'], set()).update(row['cves'])
            except (ValueError, KeyError, TypeError):
                continue                                   # a torn line is no reason to refuse a story

    def told(self, sentence, cves):
        """The sentence stood in an article about other CVEs."""
        d = digest(sentence)
        return bool(d) and bool(self.rows.get(d, set()) - set(cves))

    def moves(self, cves):
        """[(construction, steps)] of the scenes in the last articles about other CVEs, oldest first."""
        return [(m, s) for m, s, c in self.courses if not c & set(cves)][-MOVES:]

    def phrases(self, cves):
        """The openings of the scenes in the last articles about other CVEs."""
        return [o for o, c in self.openings if o and not c & set(cves)][-20:]

    def add(self, sentences, cves):
        opening = next((s[5:] for s in sentences if s.startswith('open:')), None)
        sentences = [s for s in sentences if not s.startswith('open:')]
        if opening:
            self.openings = [x for x in self.openings if x[1] != frozenset(cves)] + [(opening, frozenset(cves))]
        course = next((s.split(':', 2)[1:] for s in sentences if s.startswith('move:')), None)
        sentences = [s for s in sentences if not s.startswith('move:')]
        if course:
            self.courses = [c for c in self.courses if c[2] != frozenset(cves)] + [(course[0], course[1], frozenset(cves))]
        new = [d for d in dict.fromkeys(digest(s) for s in sentences) if d and not set(cves) <= self.rows.get(d, set())]
        if not new and not course and not opening:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lines = self.path.read_text(encoding='utf-8').splitlines()[-KEEP:] if self.path.exists() else []
        lines += [json.dumps({'s': d, 'cves': sorted(cves)}) for d in new] + ([json.dumps({'move': course[0], 'steps': course[1], 'cves': sorted(cves)})] if course else []) + ([json.dumps({'open': opening, 'cves': sorted(cves)})] if opening else [])
        tmp = self.path.with_suffix('.tmp')
        tmp.write_text('\n'.join(lines) + '\n', encoding='utf-8')
        tmp.replace(self.path)
        for d in new:
            self.rows.setdefault(d, set()).update(cves)
