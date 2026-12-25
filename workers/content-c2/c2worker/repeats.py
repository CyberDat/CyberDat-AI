"""Sentences of earlier articles (owner 24.12: a sentence that already stood in another article is an error).

Only hashes of normalised sentences are kept, with the CVEs of their article: a new version of the same article may say the
same again. Exempt are the sentences that are the same fact by nature: the CISA catalog entry and the CISA deadline."""
import hashlib
import json
import re
from pathlib import Path

EXEMPT = re.compile(r'\bknown exploited vulnerabilities catalog\b|\bfederal agencies\b', re.I)
KEEP = 5000
PLACES = 20                                              # so many drafts back the workplace of a scene is not used again


def digest(sentence):
    """None for a sentence that may stand in several articles: exempt, or shorter than five words."""
    words = re.findall(r'\w+', re.sub(r'\[[1-9][0-9]?\]', '', sentence or '').casefold())
    return hashlib.sha256(' '.join(words).encode()).hexdigest()[:32] if len(words) >= 5 and not EXEMPT.search(sentence) else None


class Repeats:
    def __init__(self, path):
        self.path = Path(path)
        self.rows, self.seen, self.begun = {}, [], []
        for line in self.path.read_text(encoding='utf-8').splitlines() if self.path.exists() else ():
            try:
                row = json.loads(line)
                if 'place' in row:
                    self.seen.append((row['place'], frozenset(row['cves'])))
                    continue
                if 'first' in row:
                    self.begun.append((row['first'], frozenset(row['cves'])))
                    continue
                if 's' not in row:
                    continue                               # a row of an earlier release
                self.rows.setdefault(row['s'], set()).update(row['cves'])
            except (ValueError, KeyError, TypeError):
                continue                                   # a torn line is no reason to refuse a story

    def told(self, sentence, cves):
        """The sentence stood in an article about other CVEs."""
        d = digest(sentence)
        return bool(d) and bool(self.rows.get(d, set()) - set(cves))

    def places(self, cves):
        """The people and workplaces of the last drafts about other CVEs, accepted or not, oldest first."""
        return list(dict.fromkeys(p for p, c in self.seen if not c & set(cves)))[-PLACES:]

    def firsts(self, cves):
        """How the last explanations about other CVEs began: told in a row they read like one form filled in again and again."""
        return list(dict.fromkeys(p for p, c in self.begun if not c & set(cves)))[-5:]

    def add(self, sentences, cves):
        place = next((s[6:] for s in sentences if s.startswith('place:')), None)
        first = next((s[6:] for s in sentences if s.startswith('first:')), None)
        sentences = [s for s in sentences if not s.startswith(('place:', 'first:'))]
        if first:
            self.begun = [x for x in self.begun if x[1] != frozenset(cves)] + [(first, frozenset(cves))]
        if place:
            self.seen = [x for x in self.seen if x[1] != frozenset(cves)] + [(place, frozenset(cves))]
        new = [d for d in dict.fromkeys(digest(s) for s in sentences) if d and not set(cves) <= self.rows.get(d, set())]
        if not new and not place and not first:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lines = self.path.read_text(encoding='utf-8').splitlines()[-KEEP:] if self.path.exists() else []
        lines += [json.dumps({'s': d, 'cves': sorted(cves)}) for d in new] + ([json.dumps({'place': place, 'cves': sorted(cves)})] if place else []) + ([json.dumps({'first': first, 'cves': sorted(cves)})] if first else [])
        tmp = self.path.with_suffix('.tmp')
        tmp.write_text('\n'.join(lines) + '\n', encoding='utf-8')
        tmp.replace(self.path)
        for d in new:
            self.rows.setdefault(d, set()).update(cves)
