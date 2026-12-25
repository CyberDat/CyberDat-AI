"""Sentence checks of the story rules (v2.5/story-rules.json) in the worker: who says what, and sentences that are complete,
true to the source and free of leaked model text. None of them calls a model:
  * sense(): findings about single sentences, each with the sentences it is about (repair is told, then they are dropped);
  * parts(), ways(), description_text(): the CISA description taken apart or repeated, for a headline or a first paragraph
    that still fails after the repairs. CISA's catalog is a work of the US government (public domain); a vendor's text is not.
"""
import re

MARKER = re.compile(r'\[[1-9][0-9]?\]')
PLACEHOLDER = re.compile(r'\{\{([a-z_]+)\}\}')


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


LISTINGS = ('CISA added {{cve}} to its known exploited vulnerabilities catalog on {{kev_date}}.',
            'CISA added a flaw in %s to its known exploited vulnerabilities catalog on {{kev_date}}.',
            'CISA lists {{cve}} in its known exploited vulnerabilities catalog.',
            'CISA lists a flaw in %s in its known exploited vulnerabilities catalog.')

# an open question the story names (group_reference required_unknowns)
UNKNOWNS = {'fixed_versions': ('The sources do not say which fixed version is needed.',)}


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
    plain = c.rules['mask'](text, attrs, plan.by_id, plan.snap)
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
         'EFFECT_NOT_IN_SOURCE', 'SCENARIO_DAMAGE', 'SCOPE_NOT_IN_SOURCE', 'STATEMENT_SOURCE', 'BACKGROUND_OFF_TOPIC', 'DIRECTIVE_DISTORTED')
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
                         'say it ("under certain conditions", "authenticated attackers", "an attacker with administrator rights", "a local attacker").',
    'RELATION_NOT_IN_SOURCE': 'adds a condition or a cause ("if", "provided", "because of") that its source sentence does not have: say '
                              'only what happens, or use the link of the source sentence.',
    'EFFECT_NOT_IN_SOURCE': 'names an effect that no source names (running code, taking over the system, stealing data): '
                            'use the effect of the source sentence.',
    'SCENARIO_DAMAGE': 'tells damage or loss that no source names (customer lists, secrets, a breach): the scenario stays with '
                       'the situation and its one consequence sentence.',
    'SCOPE_NOT_IN_SOURCE': 'says "older" or "earlier" versions, but no source gives a range of versions: name the product '
                           'without it (or say "affected versions").',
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
                  r"\bsource[_ ]sentences?\b|\bword count\b|\bthe prompt\b|\bas requested\b|\bfull sentences\b|\bplaceholders?\b|\bjson\b", re.I)
HOLE = re.compile(r"(?<!\bas it )(?<!\bas he )(?<!\bas they )(?<!\bas you )(?<!\bthan it )(?<!\bthan they )\b(?:could|may|might|would|should|must|the|a|an|and|or)\s*[.!?]$|\w\s+[;,](?=\s|$)|:\s*[;,.](?=\s|$)|\(\s*[;,]?\s*\)|\(\s*[.;,]|"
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
                      r'signing in|being logged in(?! (?:the|a|an|any)\b))\b|\bno\s+(?:account|login|password|credentials|authentication)\b|\bwith no\s+(?:account|login)\b|'
                      r'\b(?:anyone|anybody)\s+on\s+the\s+internet\b', re.I)
NO_LOGIN_SOURCE = re.compile(r'\bun-?authenticated\b|\bpre-?auth|\bunauthori[sz]ed (?:attacker|user|actor|remote)|\bwithout\s+(?:\w+\s+){0,3}?(?:authenticat|credential|login|logging|'
                             r'privilege|permission|editor)|\bno\s+(?:account|authentication|privileges|credentials|login|user)|\bPR:N\b|\bmissing authentication|'
                             r'\banonymous|\bnot require\b|\bbypass\w*\s+(?:\w+\s+){0,3}?(?:authenticat|login)|\bneeds no account\b', re.I)
# what the attack needs: a headline "Remote attackers can execute commands" is wrong when only an administrator can
NEEDS = re.compile(r'\b(?:authenticated|authori[sz]ed|low-privileged|highly privileged|administrative privileges|admin access|valid credentials|'
                   r'manager role|local access|elevate privileges locally|as administrator)\b', re.I)
NEEDS_TOLD = re.compile(r'\b(?:authenticated|authenticat\w+|authori[sz]ed|admin\w*|(?:low-|highly )?privileged?s?|accounts?|credentials?|logged|users?|local(?:ly)?|'
                        r'managers?|clients?|certificates?|insiders?|roles?|rights)\b', re.I)
WHEN = re.compile(r'\bunder (?:certain|specific|some|the right|particular) (?:\w+ )?(?:conditions?|configurations?|circumstances)\b|\bin (?:certain|specific|some) (?:configurations?|setups?|situations|cases)\b', re.I)
PEOPLE = re.compile(r'\b(?:attackers?|outsiders?|strangers?|hackers?|criminals?|anyone|someone|intruders?|actors?)\b', re.I)
# links between two facts that only the source may make
GAINED = re.compile(r'\b(?:gain|get|obtain|elevat|escalat|rais|giv|tak)\w*\b[^.]{0,40}?\b(?:privileges?|rights|access|admin\w*)\b|\b(?:SYSTEM|root|higher|elevated|administrat\w+) (?:privileges?|rights)\b', re.I)      # what he gets is not what he needs


def needs_told(text):
    return bool(NEEDS_TOLD.search(GAINED.sub(' ', text or '')))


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
     re.compile(r'\bsteal|\btheft|\bexfiltrat|\bdisclos|\bleak|\bexpos|\bobtain', re.I)),
    (re.compile(r'\b(?:crash\w*|outages?|denial of service|shut(?:s|ting)? down|freezes?|frozen|goes? offline|knock\w* [^.]{0,20}offline)\b', re.I),
     # the row above and the two below: errors the blind readers of 25.12 found although every word of the sentence but one was known
     re.compile(r'\bcrash|\bdenial|\bDoS\b|\bunavailab|\breload|\breboot|\brestart|\bavailability|\bstops? (?:working|responding)|\bunresponsive|\b(?:kernel|system) panic', re.I)),
    (re.compile(r'\bfoothold\b|\bcompromis(?:e|es|ed|ing)\b[^.]{0,30}\b(?:systems?|servers?|devices?|networks?|machines?|computers?|appliances?)\b|\b(?:systems?|servers?|devices?|networks?|machines?|computers?|appliances?)\b[^.]{0,20}\bcompromised\b', re.I),
     re.compile(r'\bcompromis|\btake\s?-?over|\bfoothold|\bfull control', re.I)),
    (re.compile(r'\b(?:more|higher|extra|greater) (?:power|rights|privileges|permissions)\b|\badministrator.?s? (?:rights|permissions?|privileges)\b', re.I),
     re.compile(r'\bprivileg|\bescalat|\belevat|\broot\b|\bSYSTEM\b|\badministrat(?:or|ive).{0,3} (?:rights|privileg|permission|access)|\bextended rights', re.I)),
    (re.compile(r'\b(?:system|core|password|configuration|critical) files?\b', re.I),
     re.compile(r'\b(?:system|core|password|configuration|critical|arbitrary|any|sensitive) files?\b|\bfiles? on the (?:\w+ )?(?:system|file ?system|server|device|appliance)\b', re.I)),
    (re.compile(r'\b(?:bypass(?:es|ing)?|get(?:s|ting)? (?:around|past)|escape[sd]?|escaping)\b[^.]{0,60}\b(?:restrictions?|limits?|permissions?|controls?|sandbox|accounts?)\b', re.I),
     re.compile(r'\bbypass|\brestrict|\bescalat|\belevat|\bunauthori[sz]ed|\btraversal|\bescape|\bprivileg', re.I)),
)


OLDER = re.compile(r'\b(?:older|earlier|outdated|previous|old)\s+(?:[\w.-]+\s+){0,3}?(?:versions?|releases?|builds?|editions?|installations?|firmware)\b', re.I)
RANGE = re.compile(r'\b(?:before|prior to|earlier than|older than|lower than|through|thru|up to|until|below|to)\s+(?:and including\s+)?(?:[A-Za-z]+\s+){0,3}v?\d|<=?\s*v?\d|'
                   r'\b\d[\w.() -]{0,24}(?:and|or)\s+(?:all\s+)?(?:earlier|older|prior|below|lower|previous)\b|\b(?:earlier|older|previous|prior)\s+(?:versions?|releases?|builds?)\b', re.I)
SMALL = {'that', 'this', 'with', 'from', 'when', 'then', 'they', 'them', 'their', 'there', 'these', 'those', 'have', 'does', 'into', 'such', 'than', 'what', 'which',
         'will', 'would', 'could', 'might', 'your', 'also', 'only', 'very', 'even', 'more', 'most', 'some', 'like', 'just', 'because', 'while', 'where', 'without', 'being',
         'been', 'were', 'about', 'after', 'before', 'other', 'another', 'each', 'every', 'many', 'much', 'happens', 'means', 'called', 'usually', 'often', 'instead', 'simply'}


def stems(text):
    return {w[:5] for w in re.findall(r'[a-z]+', PLACEHOLDER.sub(' ', text.lower())) if len(w) > 3 and w not in SMALL}


DAMAGE = re.compile(r'\bmove (?:through|across)\b|\bspreads? (?:to|through|across)\b|\b(?:(?:customers?|clients?|patients?|members?|users?|visitors?|readers?)(?:.s?)? (?:data|records?|details|files?|information|names|lists?|accounts?)|secrets?|private (?:data|messages?|files?|documents?|records?)|personal data|bank\w*|money|payroll|'
                    r'salar(?:y|ies)|trade|breach\w*|stolen|steals?|theft|leaks?|leaked|phantom|ghost|in the hands of|takes? over|taken over|in charge of|'
                    r'full control|heart of your|crown jewels|back ?doors?|malware|ransom\w*|wip(?:e|es|ed)|destroy\w*|crash\w*)\b', re.I)


ACTS = re.compile(r'\b(?:strangers?|attackers?|intruders?|outsiders?|hackers?|guests?|someone|somebody|he (?:could|can|may|might|gets|reaches|reads|takes)|she (?:could|can|may|might)|flaw|weakness|gap|hole|trap|payloads?|packets?|scripts?|requests?)\b', re.I)


MEANING = re.compile(r'(?:,|\(|\u2014|\u2013| -)\s*(?:which (?:is|are|means?)|meaning|that is|or|a (?:state|situation|kind|way|type))\b[^.\u2014)]*[\u2014)]?|^(?:This|That) means\b.*', re.I)


def sense(plan, field, kind, text):
    """[(code, [sentences])] for one field, in the order of CODES."""
    sents = split(MARKER.sub('', text or ''))
    body = ' '.join(f['text'] for s in plan.snap['sources'] if s['role'] != 'cyberdat_context' for f in s['fragments'])
    # what the scenario tells is the first flaw of the story, not another one of the same bulletin
    lead = ' '.join(plan.units[k]['text'] for k in ('K1', 'M1', 'C_conditions', plan.hook_unit) if k in plan.units)
    left = plan.c.rules is not None and plan.c.gref.fix_withdrawn([f['text'] for s in plan.snap['sources'] if s['role'] == 'vendor_advisory' for f in s['fragments']])
    sources = plan.sense_sources = getattr(plan, 'sense_sources', None) or {
        'login': bool(NO_LOGIN_SOURCE.search(body)), 'effects': [bool(y.search(body)) for _x, y in EFFECTS],
        'no_fix': bool(NO_FIX.search(body)), 'body': body, 'stems': stems(body), 'told': [stems(x) for x in split(re.sub(r'\s+', ' ', body))], 'range': not left and bool(RANGE.search(' '.join(f['text'] for s in plan.snap['sources']
                                          if s['role'] in ('vendor_advisory', 'nvd', 'cert_advisory') for f in s['fragments']))) or bool(plan.facts.get('affected_table'))}
    background = kind == 'explainer' and field.startswith('/what_it_is/')
    found = {}
    for before, s in zip([''] + sents, sents):
        plain = PLACEHOLDER.sub('X', s)
        if META.search(s) and not (re.search(r'\bjson\b', s, re.I) and re.search(r'\bjson\b', body, re.I)):
            found.setdefault('TEXT_META', []).append(s)
        elif HOLE.search(plain):
            found.setdefault('TEXT_BROKEN', []).append(s)
        elif field in ('/hook', '/cover_line') and re.search(
                r'(?<!\w)(?:%s)\s+(?:(?!lets?\b|allows?\b|flaws?\b|bugs?\b|gives?\b|hands?\b|can\b|helps?\b|could\b)[a-z-]+\s+){0,2}attackers?\b' % '|'.join(re.escape(n) for n in plan.vendor_name.names()), s):
            found.setdefault('TEXT_BROKEN', []).append(s)      # "Mitel's MiCollab unauthenticated attacker could ..."
        elif CVE_VERSION.search(s):
            found.setdefault('CVE_AS_VERSION', []).append(s)
        elif OBSERVED.search(s) or (THEY.search(s) and SEEN.search(before)):
            found.setdefault('EXPLOITATION_METHOD', []).append(s)
        elif NO_FIX.search(s) and not sources['no_fix'] and not field.startswith('/unknowns/') and not background:
            found.setdefault('FIX_DENIED', []).append(s)
        elif NO_LOGIN.search(s) and not background and not (NO_LOGIN_SOURCE.search(lead) if kind == 'scenario' and plan.ruled and plan.group else sources['login']):
            found.setdefault('ACCESS_CONTRADICTED', []).append(s)
        elif not background and (kind != 'scenario' or ACTS.search(s)) and any(x.search(re.sub(r'\byou (?:take|took|have taken) over\b', '', s)) and not ok for (x, _y), ok in zip(EFFECTS, sources['effects'])):
            found.setdefault('EFFECT_NOT_IN_SOURCE', []).append(s)
        elif plan.ruled and kind == 'scenario' and ACTS.search(s) and re.search(r'\b(?:could|can|may|might|steals?|reads?|gets?|takes?|copies|sells?)\b', s) and any(m[0].lower() not in body.lower() and not any(re.match(a, m[0], re.I) and re.search(b, body, re.I) for a, b in (('crash', r'denial[- ]of[- ]service'), ('leak', r'disclos'))) for m in DAMAGE.finditer(re.sub(r'\b(?:without|no|with|needs?|needing|have|has|having|basic|ordinary|standard|low-level|an?) (?:\w+ ){0,3}user accounts?\b', ' ', s, flags=re.I))):      # the account an attacker needs or does not need is no loss
            found.setdefault('SCENARIO_DAMAGE', []).append(s)
        elif OLDER.search(s) and not sources['range'] and kind != 'scenario':
            found.setdefault('SCOPE_NOT_IN_SOURCE', []).append(s)
        elif plan.c.rules is not None and plan.c.gref.statement_mismatch(s, plan.snap['scope']['target']['vendor'], plan.actors()):
            found.setdefault('STATEMENT_SOURCE', []).append(s)
    # judged on the whole field: one sentence of a paragraph may name what the attack needs for all of them
    unit = plan.units.get({f: u for f, _k, u in plan.slots()}.get(field)) if plan.ruled and kind == 'fact' else None
    if unit and unit['claim'] in ('vulnerability_description', 'attack_mechanism') and not found:
        source = plan.hook_sentence if field in ('/hook', '/cover_line') else ' '.join(unit['focus'] or [unit['text']])
        open_too = NO_LOGIN_SOURCE.search(source or '')
        if NEEDS.search(source or '') and not open_too and PEOPLE.search(text) and not needs_told(MARKER.sub('', text)):
            found['CONDITION_DROPPED'] = [s for s in sents if PEOPLE.search(s)]
        elif WHEN.search(source or '') and field not in ('/hook', '/cover_line') and PEOPLE.search(text) and not WHEN.search(text):
            found['CONDITION_DROPPED'] = [s for s in sents if PEOPLE.search(s)]
        said = split(re.sub(r'\s+', ' ', plan.hook_sentence if field in ('/hook', '/cover_line') else unit['text']))
        for s in sents:
            mine = stems(s)
            at = max(range(len(said)), key=lambda i: len(mine & stems(said[i])), default=None)
            near = ' '.join(said[max(0, at - 1):at + 2]) if at is not None else ''
            bare = MEANING.sub('', s)                      # "..., which is a state where nobody can log in" explains a word, it sets no condition
            if any(x.search(bare) and not y.search(near) for x, y in LINKS.values()):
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
