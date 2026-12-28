"""The page of document 8 as the writer sends it and as the contract keeps it: the shape of the answer, its places, its cleaning.
Nothing here asks a model and nothing here judges what a sentence says."""
import json
import re

from .pagefacts import stems

# The places of the document, in the order of the page, and what they are called when the writer hears about them.
LABELS = {
    'headline': 'headline',
    'subheadline': 'subheadline',
    'in_short': 'in 30 seconds',
    'what_it_is': 'what it is',
    'what_happened': 'what happened',
    'explanation': 'how it works',
    'steps': 'step',
    'attack': 'attack',
    'attacker_gets': 'attacker gets',
    'impact': 'impact',
    'what_this_means': 'what this means',
    'what_to_do': 'what to do',
    'unknowns': "what we don't know",
}
LISTS = ('in_short', 'what_happened', 'explanation', 'steps', 'what_to_do')
# "What to do" comes with the number of the line of advice every item retells: these are kept beside the texts.
ADVICE = 'advice'
# What is told, chosen and told anew as one piece: the field of the writer's answer that names it, and its places.
PARTS = {
    'headline': ('headline',),
    'subheadline': ('subheadline',),
    'in_30_seconds': ('in_short',),
    'what_it_is': ('what_it_is',),
    'what_happened': ('what_happened',),
    'how_it_works': ('explanation',),
    'steps': ('steps', 'attack', 'attacker_gets'),
    'impact': ('impact',),
    'what_this_means': ('what_this_means',),
    'what_to_do': ('what_to_do', ADVICE),
    'what_we_dont_know': ('unknowns',),
}
IN_DOCUMENT = {'in_30_seconds': 'in_short', 'how_it_works': 'explanation', 'what_we_dont_know': 'unknowns'}      # fields of the answer with another name there


# ---------------------------------------------------------------- the answers of the model
def shape_of(**props):
    return {'type': 'object', 'additionalProperties': False, 'required': list(props), 'properties': props}


def some(item, least, most):
    return {'type': 'array', 'minItems': least, 'maxItems': most, 'items': item}


# A straight quotation mark ends a JSON string: the model quoted the source and the sentence was cut off there. The schema takes
# only “ ” inside a text, and a text of whole sentences ends like one.
TEXT = {'type': 'string', 'pattern': r'^([^"\\\n]|\\\\)*$'}
TOLD = {'type': 'string', 'pattern': r'^([^"\\\n]|\\\\)*[.!?”]$'}
TOLD_OR_EMPTY = {'type': 'string', 'pattern': r'^(([^"\\\n]|\\\\)*[.!?”])?$'}
NUMBER = {'type': 'integer'}
FIELDS = {
    'headline': TEXT,
    'subheadline': TOLD,
    'in_30_seconds': some(TOLD, 2, 3),
    'what_it_is': TOLD,
    'what_happened': some(TOLD, 1, 4),
    'steps': some(shape_of(title=TEXT, text=TOLD), 3, 4),
    'impact': TEXT,
    'what_this_means': TOLD,
    'what_to_do': some(shape_of(advice=NUMBER, text=TOLD), 0, 4),
    'what_we_dont_know': TOLD_OR_EMPTY,
}
PAGE = shape_of(**FIELDS)                                  # how_it_works, the paragraphs in front of the cards, is asked for on its own


def fields_of(parts):
    """The fields of the answer that belong to these parts."""
    places = {place for part in parts for place in PARTS[part]}
    return [f for f in FIELDS if IN_DOCUMENT.get(f, f) in places]


def read(text, shape):
    """The answer in the shape of the question, or None."""
    kinds = {'array': list, 'string': str, 'object': dict, 'integer': int}
    try:
        answer = json.loads(text)
        for name, want in shape['properties'].items():
            value = answer[name]
            if not isinstance(value, kinds[want['type']]):
                return None
            if want['type'] != 'array':
                continue
            if len(value) < want.get('minItems', 0):
                return None
            for x in value:
                if not isinstance(x, kinds[want['items']['type']]):
                    return None
                if isinstance(x, dict) and any(not isinstance(x.get(n), kinds[p['type']]) for n, p in want['items']['properties'].items()):
                    return None
        return answer
    except (ValueError, TypeError, KeyError, AttributeError):
        return None


def sensible(text):
    """An answer with words in it, not one word over and over."""
    found = re.findall(r'[^\W\d_]{2,}', text or '')
    return bool(found) and (len(found) < 12 or len(set(found)) > len(found) / 4)


# ---------------------------------------------------------------- the places
def clean(text):
    """One line, no bullet of the model's own in front, and nothing a browser could read as a tag or a link."""
    text = re.sub(r'\s+', ' ', str(text or '')).strip()
    text = re.sub(r'^[-–•*] +', '', text)
    text = re.sub(r'\bhttps?://', '', text, flags=re.I)
    text = re.sub(r'\b(javascript|vbscript|data):(?=\S)', r'\1: ', text, flags=re.I)
    text = text.replace('**', '')
    return re.sub(r'<(?=\s*[A-Za-z!/?])', '‹', text).replace('](', '] (')


def document(answer, before=None):
    """The answer of the writer in the places of the document; parts it does not hold are taken from the document before."""
    doc = json.loads(json.dumps(before)) if before else {'explanation': [], 'attack': '', 'attacker_gets': ''}      # written later; the paragraph of a page without cards
    for field, value in answer.items():
        doc[IN_DOCUMENT.get(field, field)] = value
    if 'what_to_do' in answer:
        told = {x['advice']: x['text'] for x in reversed(answer['what_to_do']) if clean(x['text'])}      # one item for a line, the first
        doc['what_to_do'], doc[ADVICE] = list(told.values())[::-1], list(told)[::-1]
    doc['steps'] = [{'title': x['title'].rstrip('. '), 'text': x['text']} for x in doc['steps']]
    doc['headline'], doc['impact'] = doc['headline'].rstrip('. '), doc['impact'].rstrip('. ')
    return in_house_words(tidy(doc))


def answer(doc):
    """The document as the writer would have sent it."""
    out = {field: doc[IN_DOCUMENT.get(field, field)] for field in FIELDS}
    out['what_to_do'] = [{'advice': n, 'text': text} for n, text in zip(doc[ADVICE], doc['what_to_do'])]
    return out


def in_house_words(doc):
    """The words of this site for the other side: hackers in the headline, attackers in the text."""
    def say(text, word, instead):
        article = {'hacker': 'a', 'attacker': 'an'}
        for a, b in ((word, instead), (word.capitalize(), instead.capitalize())):
            text = re.sub(r'\b([Aa])n? %s\b' % a, lambda m: '%s%s %s' % (m[1], article[instead][1:], b), text)      # noqa: B023
            text = re.sub(r'\b%s(s?)\b' % a, r'%s\1' % b, text)
        return text
    doc['headline'] = say(doc['headline'], 'attacker', 'hacker')
    for place in LABELS:
        value = doc[place]
        if place == 'headline':
            continue
        if place not in LISTS:
            doc[place] = say(value, 'hacker', 'attacker')
        else:
            doc[place] = [{k: say(t, 'hacker', 'attacker') for k, t in x.items()} if isinstance(x, dict) else say(x, 'hacker', 'attacker') for x in value]
    return doc


# The names our questions give to their material. The model sometimes writes them down, and no reader knows them.
SERVICE = re.compile(r"\b(?:the )?(?:SOURCE|FACTS|TEXTS|CHECKED|ADVICE|SENTENCE|PASSAGE|EXPLANATION)\b(?!-)|\b[Tt]he editors\b")


def plain_words(text):
    """The text without such a name: "as SOURCE does not say" is "as the source does not say"."""
    def say(m):
        word = {'TEXTS': 'the texts', 'ADVICE': 'the advice'}.get(m[0].split()[-1], 'the source')
        return word.capitalize() if not re.search(r'[^\s“"(]', re.split(r'[.!?:]\s', text[:m.start()])[-1]) else word
    return SERVICE.sub(say, text)


def everywhere(doc, change):
    """The document with every text of the writer changed this way."""
    for place in LABELS:
        value = doc[place]
        doc[place] = change(value) if place not in LISTS else [{k: change(t) for k, t in x.items()} if isinstance(x, dict) else change(x) for x in value]
    return doc


def tidy(doc):
    """Clean texts, no empty ones in a list."""
    for place in LABELS:
        if place not in LISTS:
            doc[place] = clean(doc[place])
    for place in LISTS:
        items = [{k: clean(x[k]) for k in ('title', 'text')} if isinstance(x, dict) else clean(x) for x in doc[place]]
        doc[place] = [x for x in items if (x['title'] and x['text'] if isinstance(x, dict) else x)]
    return doc


def take_out(doc, place, sentence, instead=''):
    """The document without this sentence of this place, or with another one there; False when it does not stand there."""
    key, *at = place.split('/')
    if not at:
        box, slot = doc, key
    elif len(at) == 1:
        box, slot = doc[key], int(at[0])
    else:
        box, slot = doc[key][int(at[0])], at[1]
    if not sentence or at and int(at[0]) >= len(doc[key]) or sentence not in box[slot]:
        return False
    box[slot] = clean(box[slot].replace(sentence, instead, 1))
    return True


# ---------------------------------------------------------------- comparing texts
def alike(a, b, least=3, share=0.75):
    """Two texts that say nearly the same: more than so many words, and so much of the shorter one in the other."""
    x, y = ({w for w in re.findall(r'\w{3,}', t.lower())} for t in (a, b))
    return min(len(x), len(y)) > least and len(x & y) >= share * min(len(x), len(y))


def nothing_new(a, b):
    """Every word of a that means something stands in b."""
    return bool(stems(a)) and stems(a) <= stems(b) or alike(a, b)


def same(a, b):
    """Two texts of the same words, whatever their order and their capital letters."""
    return set(re.findall(r'\w{2,}', a.lower())) == set(re.findall(r'\w{2,}', b.lower()))


def word_for_word(a, b, run=8):
    """Whether b takes over a: the whole of it, or so many words of it in a row."""
    x, y = (re.findall(r'\w+', t.lower()) for t in (a, b))
    run = max(4, min(run, len(x)))
    return any(' %s ' % ' '.join(x[i:i + run]) in ' %s ' % ' '.join(y) for i in range(len(x) - run + 1))


def words(text):
    return len(re.findall(r"\w+(?:['’-]\w+)*", text))
