"""How the last stories began, so that the next one opens in another way (writer.py).

One line of JSON for a story, the newest last: its first sentence and what it is about (CVEs, or the key of a report). The file
also holds rows of earlier releases; they are passed over and go with the next write."""
import json
from pathlib import Path

KEEP, LOOK_BACK = 200, 5


class Beginnings:
    def __init__(self, path):
        self.path = Path(path)

    def rows(self):
        out = []
        for line in self.path.read_text(encoding='utf-8').splitlines() if self.path.exists() else ():
            try:
                row = json.loads(line)
                out.append((row['first'], frozenset(row['cves'])))
            except (ValueError, KeyError, TypeError):
                continue                                 # another kind of row, or a torn line
        return out

    def last(self, subject):
        """The first sentences of the last stories about something else, the oldest first."""
        return [first for first, about in self.rows() if not about & set(subject)][-LOOK_BACK:]

    def add(self, first, subject):
        """A story written again takes the place of its earlier version."""
        rows = [x for x in self.rows() if x[1] != frozenset(subject)][1 - KEEP:] + [(first, frozenset(subject))]
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix('.tmp')
        tmp.write_text(''.join(json.dumps({'first': f, 'cves': sorted(about)}) + '\n' for f, about in rows), encoding='utf-8')
        tmp.replace(self.path)
