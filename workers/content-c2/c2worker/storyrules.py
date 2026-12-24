"""Story rules c2-story-derivation/2 in the worker: who says what, texts written from the frozen evidence by code, and
checks for sentences that are complete, true to the source and free of leaked model text.

Three kinds of things live here, none of them calls a model:
  * code texts: the parts of a story that are the same fact every time (the CISA listing, CISA's required action, the
    version table, the notice that the vendor reports a fix, the unknowns). The model used to rephrase them and changed
    their meaning ("the fixed release guidance" for a CISA directive);
  * sense(): findings about single sentences, each with the sentences it is about (repair is told, then trimmed);
  * candidates(): complete sentences built from the CISA description for a headline, a cover line or the first paragraph
    that still fails after the repairs. A candidate is used only when every check passes on it. Nothing is ever cut.
CISA's catalog is a work of the US government (public domain), so its sentences may be repeated; a vendor's may not.
"""
import hashlib
import re

from . import cwelib

MARKER = re.compile(r'\[[1-9][0-9]?\]')
PLACEHOLDER = re.compile(r'\{\{([a-z_]+)\}\}')
LINE_ASK = 56                                          # the contract's 60 characters without the marker " [1]"


def split(text):
    return [x for x in re.split(r'(?<=[.!?])\s+', (text or '').strip()) if x]


def clean(text):
    """Source text without catalog typography: quotation marks, "(see URL in Notes)", "product(s)"."""
    t = re.sub(r'\s*\(see URLs? in Notes\)', '', text or '')
    t = re.sub(r'["\u201c\u201d]', '', t).replace('product(s)', 'products')
    t = re.sub(r'\s+', ' ', t).strip()
    return t if not t or t[-1] in '.!?' else t + '.'


# ------------------------------------------------------------------------------------------- code texts
def kev_fragment(plan, src, locator):
    return next((f for f in src['fragments'] if locator in f['locator']), None)


def kev_descriptions(plan):
    """[(source, fragment)] of the CISA descriptions in the evidence, a listed CVE of the story first."""
    loc = plan.c.gref.R['kev_description_locator']
    out = [(s, kev_fragment(plan, s, loc)) for s in plan.snap['sources']
           if s['role'] == 'cisa_kev' and s['content_truncated'] is False]
    return [(s, f) for s, f in out if f is not None and re.search(r'[a-z]{3}.*\s.*[a-z]{3}', f['text']) and len(f['text']) >= 40]


ACTION_START = re.compile(r'^(?:apply|follow|discontinue|remove|disconnect|update|upgrade|install|disable|restrict|isolate|'
                          r'review|check|perform|complete|implement|mitigate|patch|replace|use)\b', re.I)


def action_text(text):
    """CISA's required action in CISA's own sentences: the first one is introduced as what it is. A title in quotation
    marks is written in lower case, and the agency, already named, is "its". The catalog's closing sentence about the duties
    of stakeholders is left out. "... the product if ..." is turned round: the contract reads the word after "product" as
    a name."""
    t = re.sub(r'\u201c([^\u201d]{3,80})\u201d', lambda m: m[1].lower(), text or '')
    t = re.sub(r'(?:, )?\bor discontinue use of the product if ([^.]+)', r' or, if \1, discontinue use of the product', t)
    sents = [x for x in split(clean(t)) if not re.match(r'stakeholders\b', x, re.I)]
    if not sents:
        return None
    if ACTION_START.match(sents[0]):
        sents[0] = "CISA's required action is to " + sents[0][0].lower() + re.sub(r"\b(?:the )?CISA['\u2019]s\b", 'its', sents[0][1:])
    return ' '.join(sents)


LISTINGS = ('CISA added {{cve}} to its known exploited vulnerabilities catalog on {{kev_date}}.',
            'CISA added a flaw in %s to its known exploited vulnerabilities catalog on {{kev_date}}.',
            'CISA lists {{cve}} in its known exploited vulnerabilities catalog.',
            'CISA lists a flaw in %s in its known exploited vulnerabilities catalog.')

UPDATES = ('Update your %s to a fixed version (see the table below).',
           'Upgrade your %s to a fixed version (see the table below).',
           'Install a fixed version of %s (see the table below).',
           'If your %s is affected, update to a fixed version (see the table below).',
           'The table below lists the affected and the fixed versions of %s.',
           'This issue is fixed in newer versions of %s.', 'This vulnerability is fixed in newer versions of %s.',
           'This issue is fixed in newer versions.', 'This vulnerability is fixed in newer versions.')

# the table with its own lead when the advisory has no words an update step can cite
TABLES = ('If your %s is affected, install a fixed version: {{affected_table}}',
          'If your %s is affected, install the update: {{affected_table}}')
TABLES_ANY = ('Affected and fixed versions of %s: {{affected_table}}', '{{affected_table}}')

UNKNOWNS = {'affected_count': ('The sources do not say how many systems are affected.',),
            'actor': ('The sources do not say who is behind the attacks.', 'The sources do not say who is behind it.'),
            'attack_vector': ('The sources do not say which attack route is used.',
                              'The sources do not say anything about the attack route.'),
            'cvss': ('The sources do not say which severity score the flaw has.',),
            'fixed_versions': ('The sources do not say which fixed version is needed.',),
            'attack_details': ('The sources do not say more about the technical details of the attack.',)}


# an omission the sources answer in their own words is no unknown (the server only knows that no typed fact was read)
ANSWERED = {'attack_vector': r'\bremote(?:ly)?\b|\bover (?:a|the) network\b|\bnetwork access\b|\blocal(?:ly)? (?:access|attacker|user|authenticated)|\badjacent\b|\bphysical access\b|\bAV:[NALP]\b',
            'cvss': r'\bCVSS\b[^.\n]{0,40}\b\d{1,2}\.\d\b', 'actor': r'\battributed to\b|\bthreat actor\b'}


# neutral sentences of the scenario's everyday scene: no effect, no event of the news, only what a careful owner does
SCENE_OPENING = 'Imagine you look after a %s that other people depend on every day.'
# for a weakness without a mapped consequence: the contract wants one could-sentence and allows only this one
SCENE_NEUTRAL = 'What the weakness means for your own system, and how far a stranger would get with it, could depend on the service configuration.'
SCENES = (('Nothing looks unusual at the start, and nobody around you has noticed anything.',
           'You go over the list of accounts and look for a name that you do not recognise.',
           'You write down every odd entry together with its time, so that nothing is forgotten later.',
           'Then you ask the people who look after the neighbouring systems whether they noticed something strange.',
           'You compare what is installed with the information from the maker and plan the next maintenance window.',
           'It is quiet work, and it is far easier now than after an incident.'),
          ('The day begins like any other, and every light on the dashboard is green.',
           'You go through the entries of the past weeks and mark everything that you cannot explain.',
           'You ask a colleague to go over your notes, because a fresh pair of eyes often finds more.',
           'Then you check which systems in your care rely on the same software and put them on a list.',
           'You call the person who set up the system and ask what was added by hand at the time.',
           'By the evening, the list is short, and you know what has to be done next.'),
          ('For weeks, the system has done its work without a single complaint.',
           'You check who logged in during the past days and at what time of day.',
           'You note what is normal for this system, so that anything odd stands out from now on.',
           'Then you look up which version is installed and who is allowed to maintain it.',
           'You tell the people who depend on the system that a short interruption is coming.',
           'A calm plan now saves everybody a long night later.'))


def scene(seed):
    """One of the everyday scenes, the same one for the same CVE."""
    return SCENES[int(hashlib.sha256((seed or '').encode()).hexdigest(), 16) % len(SCENES)]


def text_ok(plan, field, unit, text, soft=False):
    """A code text of a unit passes every contract check of its field (the document check runs on all of them again).
    soft: a new term may stay as a warning, exactly as the contract's warning rule lets the model's texts."""
    c, src = plan.c, plan.by_id[unit['source_id']]
    kind = 'fact'
    ids = [f['id'] for f in src['fragments'] if f['id'] in unit['fragment_ids']]
    attrs = [{'field': field, 'claim': unit['claim'], 'source_id': src['id'], 'fragment_ids': ids, 'marker': 1}]
    numbers = {1: {'number': 1, 'source_id': src['id'], 'fragment_ids': ids}}
    code = c.rules['text'](field, kind, text + ' [1]', attrs, numbers, plan.by_id, plan.snap)
    if code == 'NOTICE':
        return True
    if code != 'PASS' or any(p not in unit['placeholders'] for p in PLACEHOLDER.findall(text)):
        return False
    plain = c.rules['mask'](text, attrs, plan.by_id)
    if c.prose(plain, kind, plan.product, plan.terms, plan.entities) != 'PASS':
        return False
    if not field.startswith('/unknowns/') and c.citation(
            text, [f['text'] for f in src['fragments'] if f['id'] in ids], unit['claim'], src['role'], plan.facts.get('cvss')) != 'PASS':
        return False
    if c.ref.field_evidence(text + ' [1]', attrs, [1], plan.by_id) != 'PASS':
        return False
    plain = PLACEHOLDER.sub(lambda m: ' ' * len(m[0]), plain)
    ledger = [f for f in plan.snap['fact_ledger'] if f['kind'] != 'name' or c.dref.entities(f['aliases'])]
    for again in ((False, True) if soft else (False,)):
        if again:
            for m in list(re.finditer(r'(?<![.!?] )(?<!^)\b[A-Z][^\W\d_]*\b', plain)):
                if c.warning({'field': field, 'word': m[0], 'rule': 'UNKNOWN_NAME', 'level': 'warn'}, field, text, plan.terms, plan.entities) == 'PASS':
                    plain = re.sub(r'(?<!\w)%s(?!\w)' % re.escape(m[0]), lambda k: ' ' * len(k[0]), plain)
        try:
            c.atoms.text_check(plain, ledger)
            return True
        except c.atoms.Rejected as e:
            if e.code != 'UNKNOWN_NAME':
                return False
    return False


# ------------------------------------------------------------------------------------------- findings about sentences
CODES = ('TEXT_META', 'TEXT_BROKEN', 'CVE_AS_VERSION', 'EXPLOITATION_METHOD', 'FIX_DENIED', 'ACCESS_CONTRADICTED', 'CONDITION_DROPPED',
         'RELATION_NOT_IN_SOURCE',
         'EFFECT_NOT_IN_SOURCE', 'SCENARIO_DAMAGE', 'SCENARIO_UNTOLD', 'SCOPE_NOT_IN_SOURCE', 'STATEMENT_SOURCE', 'NOT_IN_NOTES', 'BACKGROUND_OFF_TOPIC',
         'DIRECTIVE_DISTORTED')
HINTS = {
    'TEXT_META': 'contains words about the writing task instead of the news: return only the text of the field.',
    'TEXT_BROKEN': 'a sentence has a hole in it (it stops after "could", or a version or a name is missing between two '
                   'commas): finish it with the words of its source sentence or remove it.',
    'CVE_AS_VERSION': '{{cve}} is an identifier of the flaw, not a version or a release: never write that something is fixed '
                      'in, available in or updated to {{cve}}.',
    'EXPLOITATION_METHOD': 'says how attackers carry out the attacks that were seen. The sources confirm only that the flaw '
                           'is exploited, not how: end the sentence before "by ..." or remove it.',
    'FIX_DENIED': 'says that there is no fix or that the fixed version is unknown, which the sources do not say: remove it.',
    'ACCESS_CONTRADICTED': 'says that no account is needed (or that the attack works from anywhere) although the sources do '
                           'not say so: use the condition of the source sentence.',
    'CONDITION_DROPPED': 'the source says that the attacker needs an account, certain rights or local access, and the text does not: '
                         'say it ("authenticated attackers", "an attacker with administrator rights", "a local attacker").',
    'RELATION_NOT_IN_SOURCE': 'adds a condition or a cause ("if", "provided", "because of") that its source sentence does not have: say '
                              'only what happens, or use the link of the source sentence.',
    'EFFECT_NOT_IN_SOURCE': 'names an effect that no source names (running code, taking over the system, stealing data): '
                            'use the effect of the source sentence.',
    'SCENARIO_DAMAGE': 'tells damage or loss that no source names (customer lists, secrets, a breach): the scenario stays with '
                       'the situation and its one consequence sentence.',
    'SCENARIO_UNTOLD': 'describes how the attack works or what the attacker does in a way no source describes: tell the attack only '
                       'with the words of the key facts, or say no more than that a stranger gets in.',
    'SCOPE_NOT_IN_SOURCE': 'says "older" or "earlier" versions, but no source gives a range of versions: name the product '
                           'without it (or say "affected versions").',
    'NOT_IN_NOTES': 'says something that its notes do not say, or says it about this product: retell only the notes, in your own '
                    'words, about software in general (never name the product or "the affected system" here), and leave every other '
                    'thought out.',
    'BACKGROUND_OFF_TOPIC': 'this paragraph only says what kind of software this is and what it does when everything works: '
                            'leave out the sentences about flaws, failures, attackers and dangers.',
    'STATEMENT_SOURCE': 'credits the wrong party. Only CISA lists the flaw as exploited and sets the deadline; the maker '
                        'reports the fix. Write "Official records confirm that attackers are already exploiting this '
                        'weakness" or remove the sentence.',
    'DIRECTIVE_DISTORTED': "turns CISA's directive into something else (\"the fixed release guidance\"): name the directive "
                           'exactly as the source does, or write "CISA guidance".',
}
META = re.compile(r"\(\s*(?:wait|note to self|actually|hmm)\b|\blet me (?:re|check|write|fix|see)|\b(?:i|we) (?:should|need to|must|will) "
                  r"(?:only |now |also )?(?:return|write|output|include|rewrite|use)\b|\bas an ai\b|\brequested fields?\b|"
                  r"\bsource[_ ]sentences?\b|\bword count\b|\bplaceholders?\b|\bjson\b", re.I)
HOLE = re.compile(r"\b(?:could|may|might|would|should|must|the|a|an|and|or)\s*[.!?]$|\w\s+[;,](?=\s|$)|:\s*[;,.](?=\s|$)|\(\s*[;,]?\s*\)|"
                  r",\s*[,;.](?=\s|$)|\b(?:versions?|releases?|builds?)\s+(?:before|prior to|through|up to)\s*(?:[;,.)]|and\b)|"
                  r"\bfrom\s+(?:through|to|before)\b|\b(?:attackers?|users?|persons?|clients?) to\s+(?:with(?:out)?|via|by|through|in)\b", re.I)
CVE_VERSION = re.compile(r'\b(?:fixed|addressed|patched|resolved|corrected|remediated|available|released?|updated?|upgraded?|install(?:ed)?|'
                         r'versions?|releases?|builds?)\b[^.!?(]{0,90}?\b(?:in|to|with|on|versions?|releases?|builds?|before|until)\s+'
                         r'(?:[\w.&/-]+\s+){0,7}?\{\{cve\}\}', re.I)
OBSERVED = re.compile(r'\b(?:attackers?|criminals?|hackers?|they|someone)\s+(?:are|have|has|were|is)\b[^.!?]{0,40}?\b(?:exploit|abus|us|attack|'
                      r'misus)\w*\b([^.!?]{0,60}?)(\s*,?\s+(?:by|through|via|using|with|to|against|for|and)\s[^.!?]*)', re.I)
THEY = re.compile(r'^\W*(?:they|these (?:people|attackers|strangers|criminals)|those attackers|the attackers)\b(?![^.!?]*\bcould\b)', re.I)
SEEN = re.compile(r'\balready\b[^.!?]*\b(?:exploit|abus|us|attack)\w*', re.I)
NO_FIX = re.compile(r'\b(?:no|without an?)\s+(?:official\s+|known\s+)?(?:patch|fix|update)\b(?!\w)|\b(?:not|never)\s+(?:yet\s+)?(?:been\s+)?(?:patched|fixed)\b|'
                    r'\b(?:fixed\s+)?versions?\s+(?:is|are|remains?)\s+(?:still\s+)?(?:unknown|not\s+known|unclear)\b', re.I)
NO_LOGIN = re.compile(r'\bunauthenticated\b|\bwithout\s+(?:needing\s+|having\s+)?(?:any\s+|a\s+|an\s+|valid\s+|single\s+|secret\s+|stolen\s+){0,3}(?:logging in|login|accounts?|authenticat\w+|credentials?|passwords?|'
                      r'signing in|being logged in)\b|\bno\s+(?:account|login|password|credentials|authentication)\b|\bwith no\s+(?:account|login)\b|'
                      r'\b(?:anyone|anybody)\s+on\s+the\s+internet\b', re.I)
NO_LOGIN_SOURCE = re.compile(r'\bun-?authenticated\b|\bpre-?auth|\bunauthori[sz]ed (?:attacker|user|actor|remote)|\bwithout\s+(?:\w+\s+){0,3}?(?:authenticat|credential|login|logging|'
                             r'privilege|permission|editor)|\bno\s+(?:authentication|privileges|credentials|login|user)|\bPR:N\b|\bmissing authentication|'
                             r'\banonymous|\bnot require\b|\bbypass\w*\s+(?:\w+\s+){0,3}?(?:authenticat|login)|\ballows?\s+(?:remote\s+)?attackers?\b', re.I)
# what the attack needs: a headline "Remote attackers can execute commands" is wrong when only an administrator can
NEEDS = re.compile(r'\b(?:authenticated|authori[sz]ed|low-privileged|highly privileged|administrative privileges|admin access|valid credentials|'
                   r'manager role|local access|elevate privileges locally|as administrator)\b', re.I)
NEEDS_TOLD = re.compile(r'\b(?:authenticated|authenticat\w+|authori[sz]ed|admin\w*|(?:low-|highly )?privileged?s?|accounts?|credentials?|logged|users?|local(?:ly)?|'
                        r'managers?|clients?|certificates?|insiders?|roles?|rights)\b', re.I)
PEOPLE = re.compile(r'\b(?:attackers?|outsiders?|strangers?|hackers?|criminals?|anyone|someone|intruders?|actors?)\b', re.I)
# links between two facts that only the source may make
LINKS = {'condition': (re.compile(r'\b(?:if|when|unless|provided|as long as|only|where|in case)\b', re.I),
                       re.compile(r'\b(?:if|when|unless|provided|as long as|only|where|while|in case|under|with|who|that|by|via|using|upon|during|after|once|successful\w*|certain|'
                                  r'specific|depend\w*|requires?|without|on|holding|knowledge|possession)\b', re.I)),
         'cause': (re.compile(r'\b(?:because|due to|owing to|caused by|causes?|comes? from|stems? from|as a result of|since)\b', re.I),
                   re.compile(r'\b(?:because|due to|owing to|caus\w+|comes? from|stems? from|results?|resulting|since|lead\w*|allow\w*|enabl\w*|by|via|through|did not|'
                              r'does not|improper\w*|insufficient\w*|incorrect\w*|missing|vulnerab\w*|flaw|therefore|thus|so|which|that|insecure\w*|contains?|when|after)\b', re.I))}
EFFECTS = (
    (re.compile(r'\b(?:execut\w*|runs?|running|launch\w*)\s+(?:(?:their|his|its|own|any|arbitrary|malicious|foreign|unwanted|harmful|remote|the|a|an|root|system)\s+){0,4}'
                r'(?:code|commands?|programs?|instructions?)\b|\bcode execution\b|\bcommand execution\b', re.I),
     re.compile(r'\bexecut|\brun(?:s|ning)?\b[^.]{0,40}\b(?:code|commands?|scripts?|javascript)|\bRCE\b|\binstantiat|\bcode\b', re.I)),
    (re.compile(r'\b(?:take|takes|taking|took|gain|gains|gaining|get|gets|seize\w*)\s+(?:over|(?:full|complete|total)?\s*control)\b|\b(?:full|complete|total) control\b|'
                r'\btakeover\b|\bhijack\w*', re.I),
     re.compile(r'\btake\s?-?over|\b(?:takes?|taking|gains?|gaining|full|complete|total) (?:\w+ )?control\b|\bfull (?:system )?compromise|\bcomplete compromise|\bhijack|\bas (?:the )?root\b|\broot-level|'
                r'\broot (?:control|takeover)', re.I)),
    (re.compile(r'\b(?:steal\w*|stolen|exfiltrat\w*|theft)\b', re.I),
     re.compile(r'\bsteal|\btheft|\bexfiltrat|\bdisclos|\bread\b|\bleak|\bexpos|\bsensitive|\bobtain|\bcredential|\baccess\b', re.I)),
    (re.compile(r'\b(?:crash\w*|outages?|denial of service|shut(?:s|ting)? down)\b', re.I),
     re.compile(r'\bcrash|\bdenial|\bDoS\b|\bunavailab|\breload|\bmemory|\bout[- ]of[- ]bounds|\bavailability|\boverflow|\brace\b', re.I)),
)


OLDER = re.compile(r'\b(?:older|earlier|outdated|previous|old)\s+(?:[\w.-]+\s+){0,3}?(?:versions?|releases?|builds?|editions?|installations?|firmware)\b', re.I)
RANGE = re.compile(r'\b(?:before|prior to|earlier than|older than|lower than|through|thru|up to|until|below|to)\s+(?:and including\s+)?(?:[A-Za-z]+\s+){0,3}v?\d|<=?\s*v?\d|'
                   r'\b\d[\w.() -]{0,24}(?:and|or)\s+(?:all\s+)?(?:earlier|older|prior|below|lower|previous)\b|\b(?:earlier|older|previous|prior)\s+(?:versions?|releases?|builds?)\b', re.I)
OFF_TOPIC = re.compile(r'\b(?:attack\w*|flaws?|vulnerab\w*|weakness\w*|hack\w*|malicious\w*|exploit\w*|fails?|failure|failed|outsiders?|intruders?|dangerous|danger|risks?|'
                       r'risky|untrusted|trick\w*|steal\w*|breach\w*|compromis\w*|unauthori[sz]ed|bypass\w*)\b', re.I)
SMALL = {'that', 'this', 'with', 'from', 'when', 'then', 'they', 'them', 'their', 'there', 'these', 'those', 'have', 'does', 'into', 'such', 'than', 'what', 'which',
         'will', 'would', 'could', 'might', 'your', 'also', 'only', 'very', 'even', 'more', 'most', 'some', 'like', 'just', 'because', 'while', 'where', 'without', 'being',
         'been', 'were', 'about', 'after', 'before', 'other', 'another', 'each', 'every', 'many', 'much', 'happens', 'means', 'called', 'usually', 'often', 'instead', 'simply'}


def stems(text):
    return {w[:5] for w in re.findall(r'[a-z]+', PLACEHOLDER.sub(' ', text.lower())) if len(w) > 3 and w not in SMALL}


def noted(sent, notes):
    """The sentence retells the notes: most of its words are theirs, and many of them stand close together there."""
    mine = stems(sent)
    if len(mine) < 3:
        return True
    near = [stems(' '.join(notes[i:i + 3])) for i in range(len(notes))]
    return len(mine & set().union(*near)) >= 0.6 * len(mine) and max(len(mine & x) for x in near) >= 0.45 * len(mine)


DAMAGE = re.compile(r'\byour (?:loyal )?(?:users?|visitors?|readers?)\b|\b(?:customers?|clients?|patients?|secrets?|private (?:data|messages?|files?|documents?|records?)|personal data|bank\w*|money|payroll|'
                    r'salar(?:y|ies)|trade|breach\w*|stolen|steals?|theft|leaks?|leaked|phantom|ghost|in the hands of|takes? over|taken over|in charge of|'
                    r'full control|heart of your|crown jewels|back ?doors?|malware|ransom\w*|wip(?:e|es|ed)|destroy\w*|crash\w*)\b', re.I)


# what a scenario may say about the stranger without a source: that somebody gets in, and what an owner notices
SCENE_WORDS = stems('stranger attacker intruder somebody someone person people outsider hacker finds found find gap hole weakness flaw vulnerability software '
                    'system server service cloud website site network platform browser machine program instance application manage look after rely relies slip slips '
                    'past guard guards gate gates door front defense defenses defences fence wall walls security unlocked open hidden quietly quiet silently unnoticed '
                    'without needing need needs password account credentials login logging permission invitation nobody hands them enough gets inside into getting '
                    'walks right through leaves leave check checks notice notices spot odd strange unusual unknown entries logs already exploiting official records confirm '
                    'attackers imagine here simply makes make place point pretend anyone knows know hits step moment start starts long path track traces attack attacks')
ACTS = re.compile(r'\b(?:strangers?|attackers?|intruders?|outsiders?|hackers?|guests?|someone|somebody|flaw|weakness|gap|hole|trap|payloads?|packets?|scripts?|requests?)\b', re.I)


def twisted(sent, source_stems, source_sentences):
    """A scenario sentence full of the sources' own terms that no single source sentence says ("the browser might be hit if
    an image renderer is set up")."""
    mine = stems(sent) - SCENE_WORDS
    return len(mine & source_stems) >= 3 and not re.search(r'\bcould\b', sent) and \
        max((len(mine & x) for x in source_sentences), default=0) < 0.6 * len(mine)


def untold(sent, source_stems):
    """Words of a scenario sentence about the attack that are neither everyday scene nor said by a source."""
    return sorted(stems(sent) - SCENE_WORDS - source_stems) if ACTS.search(sent) and not re.search(r'\bcould\b', sent) else []


def sense(plan, field, kind, text):
    """[(code, [sentences])] for one field, in the order of CODES."""
    sents = split(MARKER.sub('', text or ''))
    body = ' '.join(f['text'] for s in plan.snap['sources'] if s['role'] != 'cyberdat_context' for f in s['fragments'])
    # what the scenario tells is the first flaw of the story, not another one of the same bulletin
    lead = ' '.join(plan.units[k]['text'] for k in ('K1', 'M1', plan.hook_unit) if k in plan.units)
    left = plan.c.rules is not None and plan.c.gref.fix_withdrawn([f['text'] for s in plan.snap['sources'] if s['role'] == 'vendor_advisory' for f in s['fragments']])
    sources = plan.sense_sources = getattr(plan, 'sense_sources', None) or {
        'login': bool(NO_LOGIN_SOURCE.search(body)), 'effects': [bool(y.search(body)) for _x, y in EFFECTS],
        'no_fix': bool(NO_FIX.search(body)), 'body': body, 'stems': stems(body), 'told': [stems(x) for x in split(re.sub(r'\s+', ' ', body))], 'range': not left and bool(RANGE.search(' '.join(f['text'] for s in plan.snap['sources']
                                          if s['role'] in ('vendor_advisory', 'nvd', 'cert_advisory') for f in s['fragments']))) or bool(plan.facts.get('affected_table'))}
    notes = plan.notes() if plan.v2 else {}
    library = {x for pair in cwelib.texts(plan.facts.get('cwe') or []) for t in pair for x in split(t)} if plan.v2 else ()
    background = kind == 'explainer' and field.startswith('/what_it_is/')
    found = {}
    for before, s in zip([''] + sents, sents):
        plain = PLACEHOLDER.sub('X', s)
        if META.search(s) and not (re.search(r'\bjson\b', s, re.I) and re.search(r'\bjson\b', body, re.I)):
            found.setdefault('TEXT_META', []).append(s)
        elif HOLE.search(plain):
            found.setdefault('TEXT_BROKEN', []).append(s)
        elif field in ('/hook', '/cover_line') and re.search(
                r'(?<!\w)(?:%s)\s+(?:[a-z-]+\s+){0,2}attackers?\b' % '|'.join(re.escape(n) for n in plan.vendor_name.names()), s):
            found.setdefault('TEXT_BROKEN', []).append(s)      # "Mitel's MiCollab unauthenticated attacker could ..."
        elif CVE_VERSION.search(s):
            found.setdefault('CVE_AS_VERSION', []).append(s)
        elif OBSERVED.search(s) or (THEY.search(s) and SEEN.search(before)):
            found.setdefault('EXPLOITATION_METHOD', []).append(s)
        elif NO_FIX.search(s) and not sources['no_fix'] and not field.startswith('/unknowns/') and not background:
            found.setdefault('FIX_DENIED', []).append(s)
        elif NO_LOGIN.search(s) and not background and not (NO_LOGIN_SOURCE.search(lead) if kind == 'scenario' and plan.v2 else sources['login']):
            found.setdefault('ACCESS_CONTRADICTED', []).append(s)
        elif kind != 'scenario' and not background and any(x.search(s) and not ok for (x, _y), ok in zip(EFFECTS, sources['effects'])):
            found.setdefault('EFFECT_NOT_IN_SOURCE', []).append(s)
        elif plan.v2 and kind == 'scenario' and DAMAGE.search(s) and not re.search(r'\bcould\b', s):
            found.setdefault('SCENARIO_DAMAGE', []).append(s)
        elif plan.v2 and kind == 'scenario' and (len(untold(s, sources['stems'])) >= 2 or twisted(s, sources['stems'], sources['told'])):
            found.setdefault('SCENARIO_UNTOLD', []).append(s)
        elif OLDER.search(s) and not sources['range'] and kind != 'scenario':
            found.setdefault('SCOPE_NOT_IN_SOURCE', []).append(s)
        elif field in notes and s not in library and (plan.vendor_name.mentions(s) or re.search(r'\b(?:the|this) affected (?:system|software|product)\b|\bin this case\b', s, re.I)
                                 or not noted(s, notes[field])):
            found.setdefault('NOT_IN_NOTES', []).append(s)
        elif plan.v2 and field == '/what_it_is/0/text' and field not in notes and s not in library and OFF_TOPIC.search(s):
            found.setdefault('BACKGROUND_OFF_TOPIC', []).append(s)
        elif plan.c.rules is not None and plan.c.gref.statement_mismatch(s, plan.snap['scope']['target']['vendor'], plan.actors()):
            found.setdefault('STATEMENT_SOURCE', []).append(s)
    # judged on the whole field: one sentence of a paragraph may name what the attack needs for all of them
    unit = plan.units.get({f: u for f, _k, u in plan.slots()}.get(field)) if plan.v2 and kind == 'fact' else None
    if unit and unit['claim'] in ('vulnerability_description', 'attack_mechanism') and not found:
        source = plan.hook_sentence if field in ('/hook', '/cover_line') else ' '.join(unit['focus'] or [unit['text']])
        open_too = NO_LOGIN_SOURCE.search(source or '')
        if NEEDS.search(source or '') and not open_too and PEOPLE.search(text) and not NEEDS_TOLD.search(MARKER.sub('', text)):
            found['CONDITION_DROPPED'] = [s for s in sents if PEOPLE.search(s)]
        said = split(re.sub(r'\s+', ' ', plan.hook_sentence if field in ('/hook', '/cover_line') else unit['text']))
        for s in sents:
            mine = stems(s)
            at = max(range(len(said)), key=lambda i: len(mine & stems(said[i])), default=None)
            near = ' '.join(said[max(0, at - 1):at + 2]) if at is not None else ''
            if any(x.search(s) and not y.search(near) for x, y in LINKS.values()):
                found.setdefault('RELATION_NOT_IN_SOURCE', []).append(s)
    return [(c, found[c]) for c in CODES if c in found]


def acronyms(text, sources, ok):
    """'a url used during jndi lookups' -> the capitals the sources write, one word after another while ok(text, word) holds."""
    for w in dict.fromkeys(re.findall(r'(?<![\w/.-])[A-Z][A-Z0-9]{1,7}(?![\w/-])', sources)):
        low = re.compile(r'(?<![\w/.{-])%s(?![\w/}-])' % re.escape(w.lower()))
        if len(w) > 2 and low.search(text) and not re.search(r'(?<![\w-])%s(?![\w-])' % re.escape(w.lower()), sources):
            new = low.sub(w, text)
            text = new if ok(new, w) else text
    return text


def without_method(text):
    """'Attackers are already exploiting this gap by passing on crafted requests' keeps what the sources confirm."""
    return ' '.join(OBSERVED.sub(lambda m: m[0][:m.start(2) - m.start()], s) for s in split(text))


# ------------------------------------------------------------------------------------------- a missing full stop
CODEY = re.compile(r'(?<![\w/])/[a-z]\w*|\b\w+\.\w+\.[a-z]\w*|\w\(\)|`|\b[a-z]+\["')
ENDS = re.compile(r'[.!?]["\'\u201d\u2019)\]]*$')


def complete(plan, unit, text, dangling, has_verb):
    """The last sentence of a fact text without its full stop is a finished phrase: it has a verb, does not hang on a
    small word, its brackets and quotation marks are closed, and its last words also end a phrase in the source."""
    last = (split(MARKER.sub('', text)) or [''])[-1].strip()
    if not last or ENDS.search(last) or last[-1] in ',;:-([{"\u201c' or dangling.search(PLACEHOLDER.sub('X', last)):
        return False
    if last.count('(') != last.count(')') or last.count('"') % 2 or not has_verb(PLACEHOLDER.sub('X', last)):
        return False
    if re.search(r'\{\{[a-z_]+\}\}\)?$', last):
        return True
    words = re.findall(r"[\w'\u2019/-]+", last)
    if len(words) < 4:
        return False
    tail = r'\W{1,3}'.join(re.escape(w) for w in words[-2:])
    return bool(re.search(r'(?<!\w)' + tail + r'\s*(?:[.,;:)\]\n]|$)', clean(unit['text']) + '\n' + unit['text'], re.I))


# ------------------------------------------------------------------------------------------- complete sentences from CISA's text
FLAW = re.compile(r'\bcontains?\s+((?:an?\s+)?(?!following)(?:[^.,;](?!\b(?:involving|in which|that)\b))*?\b(?:vulnerability|weakness|race condition|flaw)|(?:an?\s+)?[^.,;]{0,40}?cross-site scripting)\b', re.I)
CAN = re.compile(r'\b(?:could|may|might)?\s*(?:potentially\s+)?(?:allows?|enables?|lets?)\s+((?:an?|any|the)\s+(?:[\w-]+,?\s+){0,5}?(?:attackers?|adversary|adversaries|user|client|request)|'
                 r'(?:[\w-]+\s+){0,3}attackers)\b([^.;]{0,90}?)\s+to\s+([^.;]+)', re.I)
CONDITION = re.compile(r'\b(?:credentials?|privileges?|roles?|access|accounts?|certificates?|cookies?|compromised|rights|knowledge)\b', re.I)
CONDITIONS = re.compile(r'\b(?:low-privileged|privileged|authenticated|authorized|local|adjacent|with|who)\b', re.I)
LEADS_TO = re.compile(r'\b(?:could|may|might)\s+allow\s+for\s+([^.;]+)', re.I)
DOES = re.compile(r'(?:^|[,;]\s+|\bwhere\s+|\bin which\s+)((?:an?|any|the)\s+(?:[\w-]+,?\s+){0,5}?attacker|(?:[\w-]+\s+){0,3}attackers)\s+(?:could|may|might|can)\s+([^.;]+)', re.I)
CUT = re.compile(r'\s+(?:via|(?<!ed )by|when|through|using|if|as|on|where|during|because|resulting|enabling|leading|potentially)\b|,', re.I)
VERB = (r'(?:obtain|send|execute|access|impersonate|perform|modify|gain|bypass|escalate|cause|run|write|read|upload|create|disclose|take|'
        r'take over|connect|determine|manipulate|delete|view|inject|achieve|conduct|steal|trigger|exploit|redirect|change|open|use|reset|install|load|start|stop|'
        r'crash|leak|retrieve|recover|forge|submit|invoke|reach|enumerate|list|download|overwrite|alter|compromise|elevate|escape|tamper|add|remove|potentially)')


def ways(text):
    """'bypass redirect validation and send users to an address' -> the whole clause, then shorter complete ones."""
    out = [text.strip()]
    for m in list(CUT.finditer(text))[::-1]:
        out.append(text[:m.start()].strip())
    for x in list(out):
        for m in re.finditer(r'\s+(?:and|or)\s+(?=%s\b)' % VERB, x, re.I):
            out.append(x[:m.start()].strip())
    return [x for x in dict.fromkeys(out) if len(x.split()) >= 2 and not re.search(
        r'\b(?:and|or|the|a|an|to|of|in|at|as|with|for|from|by|be|is|are|unauthorized|arbitrary|sensitive|internal|specific|their|its)$', x, re.I)
        and not re.fullmatch(r'(?:\w+\s+(?:and|or)\s+)?\w+\s+(?:and|or)\s+\w+', x)]


def parts(sentence):
    """(flaw phrase, who, what they could do) of a CISA description sentence; missing parts are None."""
    s = clean(sentence)
    f, m, d = FLAW.search(s), CAN.search(s), DOES.search(s)
    if f and f[1].lower().endswith('scripting'):
        f = [None, f[1] + ' flaw']
    who, what = (m[1], m[3]) if m else (d[1], d[2]) if d else (None, None)
    if m and CONDITION.search(m[2]):
        who += m[2]                                        # "a user with valid credentials": what the attack needs stays
    return (f[1].strip() if f else None), re.sub(r',', '', who).strip() if who else None, what.strip() if what else None


def plural(who):
    """'an unauthenticated remote attacker' -> 'unauthenticated remote attackers'; None when it is no attacker."""
    m = re.match(r'(?:an?|any|the)\s+(.*?)(attacker)$', who or '', re.I)
    return m[1] + 'attackers' if m else None


def verbs(name):
    return ('contain', 'have') if ' and ' in name else ('contains', 'has')


def headline_candidates(plan, sentences):
    """Headlines in the words of the CISA description, the most telling first, each a complete phrase."""
    full, out, flaws = plan.vendor_name.full, [], []
    for s in sentences:
        flaw, who, what = parts(s)
        if who and what:
            for w in dict.fromkeys(x for x in (who, re.sub(r'\b(?:unauthenticated|remote|unauthorized|low-privileged|highly privileged|authenticated)\s+', '', who))
                                   if x):
                w = re.sub(r'\ban (?=[^aeiou]|user\b)', 'a ', re.sub(r'\ba (?=[aeiou])(?!user\b)', 'an ', w))
                if CONDITIONS.search(who) and w != who:
                    continue                               # a condition of the attack is never dropped
                out += ['%s flaw could allow %s to %s' % (full, w, x) for x in ways(what)]
        result = LEADS_TO.search(clean(s))
        if result and not (who and what):
            out += ['%s flaw could allow %s' % (full, x) for x in ways('for ' + result[1])]
        if flaw:
            flaws += ['%s %s %s' % (full, v, flaw) for v in verbs(full)]
        if out:
            break                                          # a later sentence often holds only under a condition
    out.sort(key=lambda x: (len(x) > 90, -len(x)))
    return [x for x in out + flaws if len(x) <= 100]


def line_candidates(plan, sentences):
    """Cover lines of at most 60 characters with the marker, the most telling first, each a complete phrase."""
    out, flaws = [], []
    names = list(dict.fromkeys(n for n in (plan.vendor_name.full, plan.display, plan.product) if n))
    for s in sentences:
        flaw, who, what = parts(s)
        many = plural(who)
        if who and what:
            conditions = CONDITIONS.search(who)
            people = [many, None if conditions else 'attackers'] if many else [who]
            for x in ways(what):
                for w in filter(None, people):
                    out += ['%s flaw could let %s %s' % (n, w, x) for n in names]
                    out += ['Flaw could let %s %s' % (w, x), 'Flaw could allow %s to %s' % (w, x)]
        if flaw:
            flaws += ['%s %s %s' % (n, v, flaw) for n in names for v in verbs(n)]
            short = re.sub(r'\s+(?:vulnerability|weakness)$', ' flaw', flaw)
            flaws += ['%s %s %s' % (n, v, short) for n in names for v in verbs(n)]
            flaws += ['The software contains %s' % x for x in (flaw, short)]
        if out:
            break
    flaws += ['%s %s a%s vulnerability' % (n, verbs(n)[0], x) for x in (' security', '') for n in names]
    fits = [x for x in dict.fromkeys(out) if len(x) <= LINE_ASK]
    fits.sort(key=lambda x: (not any(n in x for n in names), -len(x)))
    return fits + [x for x in dict.fromkeys(flaws) if len(x) <= LINE_ASK]


def description_text(plan, sentences):
    """The CISA description as a paragraph that names its author; the product also under the name this story uses."""
    keep = [clean(x).replace('\u2019', "'") for x in sentences if not re.match(r'(?:the impacted products?|users are|users should|note)\b', clean(x), re.I)]
    if not keep:
        return []
    full = plan.vendor_name.full
    named = [re.sub(r'^[A-Z][^;]{2,120}?\s+contains?\s', '%s %s ' % (full, verbs(full)[0]), keep[0])] + keep[1:]
    # a path is no word of a text ("through the /api/v1/settings endpoint"), and a name with inner capitals (cBPF,
    # iControl) is written small when the contract does not know it, as the model has to write it, too
    named = [re.sub(r'\b(?:the|a|an) /[\w./{}-]+ (?=endpoints?\b|paths?\b|pages?\b|URLs?\b|APIs?\b)', 'a specific ', x) for x in named]
    small = [named[0][:len(full)] + re.sub(r"\b[a-z]+[A-Z]\w*", lambda m: m[0].lower(), named[0][len(full):])] if named[0].startswith(full) else named[:1]
    small += [re.sub(r"\b[a-z]+[A-Z]\w*", lambda m: m[0].lower(), x) for x in named[1:]]
    out = []
    for n in range(len(keep), 0, -1):
        for lead in ('According to CISA, ', ''):
            out += [lead + ' '.join(x[:n]) for x in (keep, named, small)]
    return list(dict.fromkeys(out))
