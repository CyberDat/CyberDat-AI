"""How the attack works, as the page shows it (owner 26.12): three or four cards when the facts hold that many steps, else the
paragraph and one line with what the attacker gains; when no fact says that, the paragraph alone.

The story is finished before this module starts, and nothing of it is written anew. One small call (cards_prompt.txt) cuts the
part on the attack into steps and gives one line for "what the software does wrong" and one for "what the attacker gains".
Every sentence of the answer passes the checks of the contract (group_reference.card_rules, the document check) and those of
the worker, or it is not used: cards -> paragraph with the red line -> paragraph. The article never fails because of a card.
"""
import re

from . import story as S
from . import storyrules
from . import usefulstory as U

SCOPE = '/how_attack_works'                              # the one last call for a single part (story-rules.json, cover_repair)
PROMPT = U.prompt_file('cards_prompt.txt')
FIELD = '/how_attack_works/0/text'
WORDS = 26                                               # a card is one short sentence; the prompt asks for 22 words
GAIN = re.compile(r'\b(?:attackers?|hackers?|strangers?|intruders?|outsiders?|somebody|someone|person|they|user)\b[^.]{0,40}\b(?:could|can|may|might|gains?|gets?|runs?|reads?|sees?|takes?|sends?|crash\w*|chang\w+|steals?|uses?|logs?|receives?|obtains?|achieves?|act)\b|'
                  r'\b(?:could|may|might|can|would)\b|\b(?:lets?|allows?|gives?|enables?|leads? to|results? in|exposes?|leaks?|reveals?|discloses?)\b', re.I)


CLASS = re.compile(r'\b(?:contains?|has|have|is|due to) an? (?:[\w-]+ ){1,9}(?:vulnerability|weakness)\b(?!, (?:which|where|a )|\u2014)|^Improper\b|\b(?:could|may|might) allow an? (?:[\w-]+ ){1,6}(?:vulnerability|weakness)\b', re.I)      # the name of a class tells a reader nothing
JARGON = re.compile(r'\b(?:SSRF|XSS|RCE|CSRF|XXE|SQLi|OGNL|LFI|RFI|TOCTOU|UAF|spoofing|privilege escalation)\b')
HANGS = re.compile(r'^(?:It|This|That|These|Those|They|Instead|However|But|Because of|By doing|As a result|Then|So|Furthermore|In short)\b')      # means nothing without the sentence before it


def messages(plan, paragraph):
    lines = lambda xs: ''.join('\n- %s' % x.replace('{{', '').replace('}}', '') for x in xs)      # noqa: E731
    text = PROMPT.replace('{product}', plan.name).replace('{facts}', lines(plan.told_facts)).replace('{conditions}', lines(plan.must) or ' (nothing)').replace('{paragraph}', paragraph)
    return [{'role': 'system', 'content': U.GUARD}, {'role': 'user', 'content': text}]


def schema():
    s = lambda n: {'type': 'string', 'maxLength': n}                                                 # noqa: E731
    return {'type': 'object', 'additionalProperties': False, 'required': ['steps', 'result', 'flaw'], 'properties': {
        'steps': {'type': 'array', 'maxItems': 4, 'items': {'type': 'object', 'additionalProperties': False, 'required': ['title', 'text', 'close'], 'properties': {'title': s(70), 'text': s(230), 'close': s(230)}}},
        'result': {'type': 'array', 'maxItems': 2, 'items': s(200)}, 'flaw': {'type': 'array', 'maxItems': 2, 'items': s(200)}}}


OWN_CODE = re.compile(r'\b(?:their|his|its) own (?:code|commands?|instructions)\b|\b(?:code|commands?) of (?:their|his) own\b|\barbitrary (?:code|commands?)\b', re.I)
IN_BROWSER = re.compile(r'\bJavaScript\b|\bbrowser\b|\bscripts?\b', re.I)


def stretched(plan, text):
    """It says that the attacker runs code, and the facts name something smaller: a script in a browser, scripts of the server, code inside a sandbox."""
    said = ' '.join(plan.told_facts)
    return U.wider(plan, text) or bool(OWN_CODE.search(text)) and (not re.search(r'\bcode\b|\bcommands?\b|\bbytecode\b|\bRCE\b', said, re.I) or bool(re.search(r'\bJavaScript\b|\bbrowser\b', said, re.I)) and not IN_BROWSER.search(text))


def careful(plan, title, text):
    """The title as careful as its card: "Attacker runs commands" above "could run commands" -> "Attacker could run commands"; None when no small change does it."""
    code = lambda x: plan.c.gref.card_title(x, text, plan.snap)                                       # noqa: E731
    may = U.possible(title[:1].lower() + title[1:])
    ways = [title, may[:1].upper() + may[1:]]
    ways += [x + ' in the browser' for x in ways if stretched(plan, x) and IN_BROWSER.search(text)]
    noun = re.match(r'(?:Full |Remote |Site |System |Account |Admin\w* |Root |Unauthori[sz]ed )*(?:access|takeover|control|crash|login|disclosure|execution|code execution|theft|leak|bypass)\b', title, re.I)
    ways += ['Possible ' + title[:1].lower() + title[1:]] if noun else []
    return next((x for x in ways if len(x) <= 70 and code(x) == 'PASS' and not stretched(plan, x)), None)


PLAIN = ((r'\b[Hh]is (?=own\b|privileges\b)', 'their '), (r'\b(execut|runn)ing arbitrary (code|commands?|(?:Java)?[Ss]cripts?)\b', r'running their own \2'), (r'\b(?:execute|run)s? arbitrary (code|commands?|(?:Java)?[Ss]cripts?)\b', r'run their own \1'),
         (r'\b([Aa])n unauthenticated(?:,? remote)? attacker\b', r'\1n attacker without an account'), (r'\bunauthenticated attackers\b', 'attackers without an account'))


def backed(run, text):
    """The words of the sentence stand in the facts, at least half of them and two in one line; what the software does wrong may also be told as the finished paragraph tells it."""
    plan, g = run.plan, run.c.gref
    names = g.words_of(plan.name + ' ' + plan.product + ' attacker attackers software system')
    mine = g.words_of(storyrules.PLACEHOLDER.sub(' ', g.without_gloss(text)), names)
    paragraph = run.texts.get(FIELD) or ''
    said = [g.words_of(re.sub(r'(?<=[a-z])-(?=[a-z])', ' ', x)) for x in plan.told_facts]
    if not mine or len(mine & set().union(*said)) * 2 >= len(mine) and any(len(mine & x) >= min(2, len(mine)) for x in said):
        return True
    if storyrules.PEOPLE.search(text):                   # what somebody does or needs is told by a fact, or it is no step
        return False
    return len(mine & g.words_of(paragraph)) >= 0.6 * len(mine) and g.hedge_dropped('An attacker: ' + text, [paragraph], plan.name) is None


def first(run, texts, alone=False):
    """The first version that is true to the facts: the plain one, else the one closer to them. alone: it has to be clear without a sentence before it."""
    good = [y for y in (fine(run, x) for x in (texts if isinstance(texts, list) else [texts])) if y and not (alone and HANGS.search(y))]
    return next((y for y in good if not JARGON.search(y)), good[0] if good else None)


def fine(run, text, least=4, most=WORDS):
    """The sentence as the page can show it, or None: one sentence, polished like the paragraph, true to the facts."""
    plan, c = run.plan, run.c
    text = re.sub(r'\s+', ' ', str(text or '')).strip()
    plain = text
    for a, b in PLAIN:
        plain = re.sub(a, b, plain)
    if plain != text:
        return fine(run, plain, least, most) or checked(run, text, least, most)
    return checked(run, text, least, most)


def checked(run, text, least, most):
    plan, c = run.plan, run.c
    if not text:
        return None
    run.ended[FIELD] = 'stop'
    t = run.as_possible('explainer', FIELD, run.polish(FIELD, 'explainer', text))
    sents = S.split_sentences(t)
    if len(sents) != 1 or not least <= len(c.words(t)) <= most or len(t) > 200 or CLASS.search(t):
        return None
    loud = any(not re.search(r'(?<!\w)%ss?(?!\w)' % re.escape(m[0].rstrip('s')), plan.joined, re.I) for m in U.LOOSE.finditer(t))
    if c.gref.explained(t, plan.snap) != 'PASS' or not backed(run, t) or c.gref.code_name(t, plan.snap) or U.foreign(plan, t) or stretched(plan, t) or loud or storyrules.sense(plan, FIELD, 'explainer', t) or U.copies(plan, t, 18) \
            or getattr(plan, 'doubts', {}).get(U.plainly(t)) in ('invented', 'wrong'):
        return None
    return t


def same(plan, a, b):
    names = storyrules.stems(plan.name + ' ' + plan.product + ' attacker software system')
    x, y = storyrules.stems(a) - names, storyrules.stems(b) - names
    return bool(x and y) and len(x & y) >= 0.6 * min(len(x), len(y))


def speaks_of(plan, title, text):
    """The title is about what this sentence says."""
    names = storyrules.stems(plan.name + ' ' + plan.product + ' attacker software system could gets gains')
    words = storyrules.stems(str(title)) - names
    return bool(words) and len(words & storyrules.stems(text)) * 2 >= len(words)


def steps(run, value, flaw=None, gain=None):
    """[{'kind', 'title', 'text'}] of the cards, or [] when the answer has fewer than three separate steps that stand in the facts."""
    plan, (low, high) = run.plan, run.c.gref.R['cards']['steps']
    out, ends = [], False
    asked = value.get('steps') or []
    for n, x in enumerate(asked):
        both = [x.get('text'), x.get('close')] if isinstance(x, dict) else []
        # the last card is read alone in "In 30 seconds" as well
        text = first(run, both) if n + 1 < len(asked) else first(run, both[:1], True) or (gain if gain and speaks_of(plan, x.get('title'), gain) else None) or first(run, both, True) or first(run, both)
        if text is None and flaw and isinstance(x, dict) and out and not storyrules.PEOPLE.search(str(x.get('title'))):
            text = flaw                                  # the card about the software: the sentence on what it does wrong
        title = re.sub(r'\s+', ' ', str(x.get('title') or '')).strip(' .:;') if isinstance(x, dict) else ''
        title = careful(plan, title[:1].upper() + title[1:], text) if text and 1 < len(title.split()) <= 8 else None
        if title is None:
            run.diag['cards_dropped'].append(x)
            ends = False                                 # without the gain at the end the last card would be red for nothing
            continue
        ends = True
        out.append({'title': title, 'kind': 'explainer', 'text': text})
    while True:                                          # one thing told in two cards is one step
        twin = next(((i, j) for i in range(len(out)) for j in range(i + 1, len(out)) if same(plan, out[i]['text'], out[j]['text'])), None)
        if twin is None:
            break
        run.diag['cards_dropped'].append(out.pop(twin[0]))
    return out if low <= len(out) <= high and ends and GAIN.search(out[-1]['text']) else []


def rest(run, cards, paragraph):
    """What the paragraph says and no card tells: a condition of the attack may not get lost."""
    plan = run.plan
    told = [x['title'] + '. ' + x['text'] for x in cards]
    others = [t for f, t in run.texts.items() if f != FIELD]
    lost = [x for x in U.left_out(plan, others + told) if x not in U.left_out(plan, others + [paragraph])]
    keep = []
    for s in S.split_sentences(paragraph):
        if any(same(plan, s, t) for t in told):
            continue
        less = [x for x in lost if x not in U.left_out(plan, others + told + keep + [s])]
        at = U.WHERE.search(s) if U.LIMIT.search(s) and not HANGS.search(s) else None
        words = storyrules.stems(s[at.start():]) if at else set()
        if less or words and len(words & storyrules.stems(' '.join(told))) < 0.5 * len(words):
            keep.append(s)
            lost = [x for x in lost if x not in less]
    return None if lost else keep


def untold(run, cards, paragraph, keep, extra):
    """keep and the first `extra` other sentences no card tells, in the order of the paragraph."""
    sents = S.split_sentences(paragraph)
    more = [s for s in sents if s not in keep and not HANGS.search(s) and not any(same(run.plan, s, x['text']) for x in cards)][:extra]
    return [s for s in sents if s in keep or s in more]


def views(run, doc, value):
    """The documents to try, the best first; the last one is the story as it was."""
    flaw, gain = first(run, value.get('flaw'), True), first(run, value.get('result'), True)
    told = [x for x in value.get('result') or [] if isinstance(x, str)]
    if not gain and told:                                # the facts name one, only not in these words: the sentence of the headline's source that says the same, else the one that leans on the text above it
        gain = next((x for x in (fine(run, y) for y in run.plain_acts()) if x and any(same(run.plan, x, y) for y in told)), None) or first(run, told)
    if gain and not GAIN.search(gain):
        gain = None
    if flaw and gain and same(run.plan, flaw, gain):
        flaw = None
    more = {'flaw_line': flaw} if flaw else {}
    paragraph = doc['how_attack_works'][0]['text']
    cards = steps(run, value, flaw, gain)
    if cards:
        keep = rest(run, cards, paragraph)
        for extra in range(len(S.split_sentences(paragraph)) + 1) if keep is not None else ():      # a story may not fall below its length: then more of the paragraph stays below the cards
            text = ' '.join(untold(run, cards, paragraph, keep, extra))
            view = dict(doc, how_attack_works=cards + ([{'kind': 'explainer', 'text': text}] if text else []), **more)
            words = sum(len(run.c.words(t)) for f, _k, t in S.prose_fields(view, run.c.sections) if f != '/cover_line') + sum(len(run.c.words(x['title'])) for x in cards)
            if words >= run.c.rules['document']['word_count'][0] or doc.get('flags') and words >= run.c.rules['document']['short_minimum']:
                if words >= run.c.rules['document']['word_count'][0]:
                    view.pop('flags', None)
                yield 'cards', view
                break
    if gain:
        sents = S.split_sentences(paragraph)
        x, y = storyrules.stems(sents[-1]), storyrules.stems(gain)
        if len(sents) > 2 and len(x & y) >= 0.65 * max(len(x), len(y)):      # the paragraph ends with this very statement: it stands in the red box, not in both
            yield 'result', dict(doc, how_attack_works=[dict(doc['how_attack_works'][0], text=' '.join(sents[:-1]))], attack_result=gain, **more)
        yield 'result', dict(doc, attack_result=gain, **more)
    if flaw:
        yield 'text', dict(doc, **more)
    yield 'text', doc


def ask(run, doc):
    """The one call; {} when there is no room for it or no usable answer."""
    run.diag['cards_dropped'] = []
    left = run.deadline - run.pipe.monotonic()
    if len(run.calls) >= run.gen['max_calls'] or left < 45 or [p['kind'] for p in doc['how_attack_works']] != ['explainer']:
        return {}
    outcome, value = run.call('repair', messages(run.plan, doc['how_attack_works'][0]['text']), schema(), SCOPE)
    return value if outcome == 'ok' else {}
