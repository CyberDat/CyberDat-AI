"""The writer (owner 26.12): one journalist, one editor, five checks. The same way for a vulnerability and for an investigation;
only the source differs.

  journalist  a new session of the model writes the whole article for the page (journalist_prompt.txt), one call
  code        names, numbers, versions, dates and copied text are compared with the source (page_reference.check)
  editor      another new session compares every sentence with the source (editor_prompt.txt); its sentences replace the wrong ones, once
  code        compares again: a sentence with an invented number, version, date or name goes, and the owner sees it

Nothing here refuses an article for its style, its length or its words. What the owner should look at is a mark on the draft."""
import re
from pathlib import Path

from .article import PipelineFailed, utc_now

SCHEMA = 'cyberdat-content-document/8'
LEAST = 300                                              # words; a shorter article is marked SHORT_ON_FACTS
INVENTED = ('number', 'version', 'date', 'name')
LISTS = ('in_short', 'what_happened', 'steps', 'what_to_do')
LABELS = {'headline': 'headline', 'subheadline': 'subheadline', 'in_short': 'in 30 seconds', 'what_it_is': 'what it is', 'what_happened': 'what happened', 'steps': 'step', 'attack': 'attack',
          'attacker_gets': 'attacker gets', 'impact': 'impact', 'what_this_means': 'what this means', 'what_to_do': 'what to do', 'unknowns': "what we don't know"}


def prompt(name, **parts):
    text = (Path(__file__).parent / name).read_text(encoding='utf-8').replace('\r\n', '\n').strip()
    return [{'role': 'user', 'content': re.sub(r'\{(%s)\}' % '|'.join(parts), lambda m: parts[m[1]], text)}]


def _object(**props):
    return {'type': 'object', 'additionalProperties': False, 'required': list(props), 'properties': props}


# A straight quotation mark ends a JSON string: the model quoted the source and the sentence was cut off there. The schema takes
# only “ ” inside a text, and a text of whole sentences ends like one.
TEXT = {'type': 'string', 'pattern': r'^([^"\\\n]|\\\\)*$'}
TOLD = {'type': 'string', 'pattern': r'^([^"\\\n]|\\\\)*[.!?”]$'}
SOME = {'type': 'string', 'pattern': r'^(([^"\\\n]|\\\\)*[.!?”])?$'}
ARTICLE = _object(headline=TEXT, subheadline=TOLD, in_30_seconds={'type': 'array', 'minItems': 3, 'maxItems': 3, 'items': TOLD}, what_it_is=TOLD, what_happened={'type': 'array', 'minItems': 2, 'maxItems': 4, 'items': TOLD},
                  steps={'type': 'array', 'minItems': 0, 'maxItems': 4, 'items': _object(title=TEXT, text=TOLD)}, attack=SOME, attacker_gets=SOME, impact=TEXT, what_this_means=TOLD,
                  place_of_imagine_you=TEXT, what_to_do={'type': 'array', 'minItems': 0, 'maxItems': 5, 'items': TOLD}, what_we_dont_know=SOME)
REPORT = _object(problems={'type': 'array', 'maxItems': 30, 'items': _object(sentence=TEXT, what_is_wrong=TEXT, corrected=TEXT, sure={'type': 'string', 'enum': ['sure', 'unsure']})})


def source_text(snapshot):
    """Everything the job holds, source by source: the words of the vendor, of CISA and of NVD. Three fields of a CISA entry say
    nothing of the flaw: the order to US agencies, its deadline, and "Unknown" for ransomware."""
    out = []
    for s in snapshot['sources']:
        name = s['publisher']['name'] if isinstance(s['publisher'], dict) else s['publisher']
        rows, seen, heading = [], '', None
        for f in s['fragments']:
            text = f['text'].strip()
            if not text or re.sub(r'\s+', ' ', text) in seen:      # the same passage under two addresses
                continue
            label = re.search(r'(?:cisa_original\.|projection=|/)([A-Za-z]+)(?:#|;|$)', f.get('locator') or '')
            if s['role'] == 'cisa_kev' and label and (label[1] == 'dueDate' or label[1] == 'requiredAction' and 'BOD ' in text or label[1] == 'knownRansomwareCampaignUse' and text == 'Unknown'):
                continue
            seen += ' ' + re.sub(r'\s+', ' ', text)
            if f.get('heading') and f['heading'] != heading:
                heading = f['heading']
                rows.append('## ' + heading)
            rows.append(('%s: ' % re.sub(r'(?<=[a-z])(?=[A-Z])', ' ', label[1]).lower() if label and s['role'] == 'cisa_kev' else '') + text)
        day = (s.get('published_at') or '')[:10]
        out.append('=== %s: %s%s ===\n%s' % (name, s['title'], ', published ' + day if day else '', '\n'.join(rows)))
    return '\n\n'.join(out)


def article_text(doc, fields):
    """The article as the editor reads it: every text behind the name of its place."""
    out = []
    for place, text in fields(doc):
        name, *rest = place.split('/')
        out.append('[%s%s%s] %s' % (LABELS[name], ' %d' % (int(rest[0]) + 1) if rest else '', ' title' if rest[1:] == ['title'] else '', text))
    return '\n'.join(out)


def _clean(text):
    """One line, no bullet of the model's own in front, and "the source", a word of the prompt, is not told to the reader."""
    text = re.sub(r'^[-–•*] +', '', re.sub(r'\s+', ' ', str(text or '')).strip())
    return re.sub(r'\b([Tt])he source does not (?:state|specify|say|mention)\b(?: exactly| specifically)?', lambda m: ('It' if m[1] == 'T' else 'it') + ' is not stated', text)


def page(answer):
    """The answer of the journalist in the places of the page; an empty part is not there."""
    a = answer
    doc = {'schema': SCHEMA, 'headline': _clean(a['headline']).rstrip('.'), 'subheadline': _clean(a['subheadline']), 'in_short': a['in_30_seconds'], 'what_it_is': _clean(a['what_it_is']),
           'what_happened': a['what_happened'], 'steps': [{'title': _clean(x['title']).rstrip('.'), 'text': _clean(x['text'])} for x in a['steps']], 'attack': _clean(a['attack']), 'attacker_gets': _clean(a['attacker_gets']),
           'impact': _clean(a['impact']).rstrip('.'), 'what_this_means': _clean(a['what_this_means']), 'what_to_do': a['what_to_do'], 'unknowns': _clean(a['what_we_dont_know'])}
    return tidy(doc)


def tidy(doc):
    """Cards or a paragraph with its red box, never both and never an empty frame."""
    for k in LISTS:
        doc[k] = [x if isinstance(x, dict) else _clean(x) for x in doc[k]]
        doc[k] = [x for x in doc[k] if (x['title'] and x['text'] if isinstance(x, dict) else x)]
    if len(doc['steps']) >= 3:
        doc['attack'] = doc['attacker_gets'] = ''
    elif doc['steps']:                                   # too few cards: their sentences are the paragraph, the last one the red box
        texts = [x['text'] for x in doc['steps']]
        doc['attack'] = doc['attack'] or ' '.join(texts[:-1] or texts)
        doc['attacker_gets'] = doc['attacker_gets'] or (texts[-1] if len(texts) > 1 else '')
        doc['steps'] = []
    return doc


def _bare(text):
    """A sentence without the name of its place, which the editor copies now and then."""
    return re.sub(r'^\[[^\]]{2,30}\] ?', '', _clean(text))


def _once(text):
    """The same sentence twice in a row is one: a correction that took the next sentence along."""
    out = []
    for s in re.split(r'(?<=[.!?”"]) +(?=[“"A-Z])', _clean(text)):
        if s and s not in out[-3:]:
            out.append(s)
    return ' '.join(out)


def replace(doc, sentence, new):
    """The sentence in its place exchanged for the new one ('' takes it out); False when the article does not have it."""
    old, new, hit = _bare(sentence), _bare(new), False
    if not old:
        return False

    def change(text):
        nonlocal hit
        if hit or old not in text:
            return text
        hit = True
        return _once(text.replace(old, new, 1))
    for k in LABELS:
        v = doc[k]
        doc[k] = [{p: change(x[p]) for p in ('title', 'text')} if isinstance(x, dict) else change(x) for x in v] if isinstance(v, list) else change(v)
    return hit


def words(doc, fields):
    return sum(len(re.findall(r"\w+(?:['’-]\w+)*", t)) for _p, t in fields(doc))


class Writer:
    def __init__(self, pipe, job, deadline, set_phase, cancel):
        self.pipe, self.job, self.ref, self.set_phase, self.cancel = pipe, job, pipe.c.pref, set_phase, cancel
        self.gen, self.snap = job['input']['generation'], job['input']['evidence_snapshot']
        self.t0, self.started = pipe.monotonic(), utc_now(pipe.clock)
        self.deadline = min(deadline, self.t0 + self.gen['total_generation_seconds'] - 1)
        self.model, self.calls, self.diag, self.marks = self.gen['allowed_models'][0]['name'], [], {}, []
        store = getattr(pipe.store, 'told_sentences', None)
        self.places = store() if callable(store) else None
        self.key = [self.snap['topic'].get('subject_key') or self.snap['scope']['target'].get('cve') or str(job['input']['job_id'])]

    def ask(self, stage, messages, schema):
        """One answer in the shape of the schema; asked twice at most. None when the model did not give one."""
        self.set_phase(stage)
        for _again in range(2):
            outcome, value = self.pipe._call(self.job, self.calls, stage, stage, self.model, messages, schema, self.deadline, self.cancel, self.diag)
            if outcome == 'ok' and isinstance(value, dict) and all(k in value for k in schema['required']):
                return value
            if outcome == 'ok':
                self.calls[-1]['outcome'] = self.diag['calls'][-1]['outcome'] = 'invalid_json'
            elif outcome not in ('invalid_json', 'timeout'):
                raise PipelineFailed('MODEL_UNAVAILABLE', stage, True, {'calls': self.calls, 'diagnostics': self.diag})
        return None

    def mark(self, code, place='', text=''):
        self.marks.append({'code': code, 'place': place, 'text': text[:400]})

    def run(self):
        source = source_text(self.snap)
        if not re.search(r'\w', source):
            raise PipelineFailed('SOURCE_UNREADABLE', 'draft', False, {'calls': [], 'diagnostics': self.diag})
        src, check, fields = self.ref.Source(source), self.ref.check, self.ref.fields
        used = self.places.places(self.key) if self.places is not None else []
        self.pipe.ollama.only(self.model)
        answer = self.ask('draft', prompt('journalist_prompt.txt', used_places='; '.join(used) or '(none yet)', source=source), ARTICLE)
        if answer is None:
            raise PipelineFailed('MODEL_INVALID_JSON', 'draft', True, {'calls': self.calls, 'diagnostics': self.diag})
        doc = page(answer)
        self.diag['first'] = {k: doc[k] for k in LABELS}
        found = self.diag['found'] = check(doc, src)
        named = '\n'.join('- %s: "%s" in the sentence: %s' % (x['kind'], x['what'], x['sentence']) for x in found) or '(nothing)'
        report = self.ask('verify', prompt('editor_prompt.txt', source=source, article=article_text(doc, fields), findings=named), REPORT)
        self.diag['editor'] = []
        if report is None:
            self.mark('NO_EDITOR')
        for x in (report or {}).get('problems', []):
            old, new = _bare(x['sentence']), _bare(x['corrected'])
            if x['sure'] == 'unsure' or not new:
                self.mark('UNSURE', '', old + ' — ' + _clean(x['what_is_wrong']))
            done = 'unsure' if x['sure'] == 'unsure' else 'same' if not new or new == old else 'changed' if replace(doc, old, new) else 'not found'
            self.diag['editor'].append(dict(x, done=done))
        tidy(doc)
        for x in check(doc, src):
            if x['kind'] in INVENTED and x['place'] != 'headline':
                if replace(doc, x['sentence'], ''):
                    self.mark('REMOVED', x['place'], '%s "%s": %s' % (x['kind'], x['what'], x['sentence']))
            else:
                self.mark(x['kind'].upper(), x['place'], x['sentence'])
        tidy(doc)
        self.sizes(doc, fields)
        if self.places is not None:
            self.places.add(['place:' + _clean(answer['place_of_imagine_you'])[:80]], self.key)
        self.diag['words'] = words(doc, fields)
        return doc

    def sizes(self, doc, fields):
        """Marks for the editor of the site: a part that is longer than its place, no attack, few facts."""
        size, many = self.ref.R['sizes'], {}
        for place, text in fields(doc):
            name = '_'.join(p for p in place.split('/') if not p.isdigit()) if place.startswith('steps') else place.split('/')[0]
            many.setdefault('what_happened' if name == 'what_happened' else place, [name, 0])[1] += len(text.split())
        for place, (name, n) in many.items():
            if n > size[name]:
                self.mark('LONG', place, '%d words, the place is made for %d' % (n, size[name]))
        if not doc['steps'] and not doc['attack']:
            self.mark('NO_ATTACK')
        if words(doc, fields) < LEAST:
            self.mark('SHORT_ON_FACTS')
