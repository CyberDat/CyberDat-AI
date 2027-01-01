"""The article in Russian, for the owner only: they read it in Telegram and decide. The English text is not touched.

The server cuts the page into texts (one title, one paragraph, one point) and names them. Gemma translates a few at a time, with the whole
article before its eyes; code compares every one with the original: numbers, versions, CVE, dates, names, commands, a lost “not”, a lost
part. What does not agree is translated once more with the reason. What still does not agree stays English: None in the answer."""
import re
import threading
import time
from collections import Counter
from pathlib import Path

from .writer import fill, prompts_of
from .writer_model import Model
from .writer_page import TEXT, shape_of

PROMPTS = prompts_of(Path(__file__).with_name('translate.txt'))
SECONDS = 900                # for one article
TOGETHER = 1100              # characters of the original in one question: its answer has to come within the patience of the model
MONTHS = {'january': 'январ', 'february': 'феврал', 'march': 'март', 'april': 'апрел', 'may': 'ма[йяе]', 'june': 'июн', 'july': 'июл', 'august': 'август', 'september': 'сентябр', 'october': 'октябр',
          'november': 'ноябр', 'december': 'декабр'}
WORDS = {'two': 'дв[аеу]|об[аеои]|пар[аеуы]|втор', 'both': 'об[аеои]|дв[аеу]|и\\b', 'three': 'тр[иеёо]', 'four': 'четыр|четвер|четвёр', 'five': 'пят', 'six': 'шест', 'seven': 'сем', 'eight': 'вос[еь]м', 'nine': 'девят', 'ten': 'десят',
         'eleven': 'одиннадцат', 'twelve': 'двенадцат', 'hundreds?': 'сот|сто\\b|ста\\b', 'thousands?': 'тысяч|тыс\\b', 'millions?': 'миллион|млн', 'billions?': 'миллиард|млрд', 'trillions?': 'триллион|трлн', 'half': 'половин|вдвое|пол', 'twice': 'дважды|вдвое|два раза'}
DIGIT = {'two': 2, 'both': 2, 'three': 3, 'four': 4, 'five': 5, 'six': 6, 'seven': 7, 'eight': 8, 'nine': 9, 'ten': 10, 'eleven': 11, 'twelve': 12, 'twice': 2}
CODE = re.compile(r'`[^`]+`|https?://[^\s<>“”"]+|\b(?:[a-z0-9-]+\.)+(?:com|org|net|eu|gov|io|dev|ai)\b(?:/[^\s,;)]*)?|(?<![\w/])(?:/[\w.-]+){2,}/?|\b[A-Za-z]:\\\S+|\b\w+(?:_\w+)+\b|(?<!\w)--?[a-z][\w-]*(?==|\b)(?<!-)|\b[\w-]+\.(?:php|exe|dll|py|sh|js|json|xml|conf|jar|aspx?|jsp|cgi|pl|yml|yaml|cfg|ini|log|bin|so)\b')
NUMBER = re.compile(r'\b[A-Z]{2,}(?:-\w+)*-\d[\w-]*|(?<![\w.])\d+(?:[.,]\d+)*(?:[.-][\w]+)*%?|\b(?=\w*\d)[A-Za-z][\w]*(?:[.-]\w+)*')
# in Latin letters in Russian too, wherever they stand: CISA, VPN, FortiManager, vCenter, PAN-OS
STRONG = re.compile(r"\b(?:[A-Z]{2,}[A-Za-z0-9]*(?:-[A-Z][A-Za-z0-9]*)*|[A-Z]?[a-z]+[A-Z]\w*)\b")
RUSSIAN = {'US': 'США|америк', 'USA': 'США', 'UK': 'Великобритан|британ', 'EU': 'ЕС\\b|Евросоюз|европ', 'AI': 'ИИ\\b|искусственн', 'PC': 'ПК\\b|компьютер', 'PCS': 'ПК\\b|компьютер', 'OS': 'ОС\\b|операционн', 'IT': 'ИТ\\b|информационн', 'ID': 'ID|идентификатор', 'IDS': 'ID|идентификатор',
           'LLM': 'LLM|языков', 'LLMS': 'LLM|языков', 'NO': 'нет', 'DDOS': 'DDoS', 'DOS': 'DoS|отказ', 'DB': 'баз', 'ML': 'машинн|ML', 'IP': 'IP', 'FAQ': 'FAQ|вопрос', 'CEO': 'CEO|генеральн|глава', 'APIS': 'API', 'VMS': 'VM|виртуальн', 'VM': 'VM|виртуальн', 'GB': 'ГБ|GB', 'MB': 'МБ|MB', 'TB': 'ТБ|TB', 'GPUS': 'GPU|видеокарт', 'GPU': 'GPU|видеокарт',
           'CPU': 'CPU|процессор', 'CPUS': 'CPU|процессор', 'URLS': 'URL|адрес', 'URL': 'URL|адрес', 'UI': 'UI|интерфейс', 'RCE': 'RCE|выполнен', 'RAM': 'RAM|памят|ОЗУ', 'KB': 'КБ|KB'}
NOT = re.compile(r"(?i)\b(?:not|no|never|without|cannot|neither|nor|none|nothing|n't)\b|n['’]t\b")
NE = re.compile(r'(?i)\b(?:не|ни|нет|без|нельзя|никогда|никак\w*|ничего|никто|невозможн\w*|неизвестн\w*|отсутств\w*|отказ\w*|запрещ\w*|кроме|бес\w+|без\w+|не\w{3,})\b')
LATIN = re.compile(r"[A-Za-z](?:[A-Za-z'’-]*[A-Za-z])?")
RU = re.compile(r'[А-Яа-яЁё]')
KEY = re.compile(r'(?<![\w.])[bp]\d+(?:\.\d+)?\s*:')          # the key of a piece, left in its text; a version in front of a colon is none


def bare(text):
    """The typography of the two languages is not compared."""
    return text.replace('\u00a0', ' ').replace('\u202f', ' ').replace('‑', '-').replace('’', "'")


def dated(text):
    """Every whole date in one form, whatever the language: 2026-12-10."""
    def day(d, m, y):
        for n, (en, ru) in enumerate(MONTHS.items(), 1):
            if re.match(r'(?i)(?:%s|%s)' % (en[:3], ru), m):
                return '%s-%02d-%02d' % (y, n, int(d))
        return '%s %s %s' % (d, m, y)
    month = r'(%s|(?:%s)[а-я]*)' % ('|'.join('%s|%s' % (m, m[:3]) for m in MONTHS), '|'.join(MONTHS.values()))
    text = re.sub(r'(?i)\b(\d{1,2})(?:st|nd|rd|th)? %s\.?,? (\d{4})(?: (?:года?|г\.))?' % month, lambda m: day(m[1], m[2], m[3]), text)
    return re.sub(r'(?i)\b%s\.? (\d{1,2})(?:st|nd|rd|th)?,? (\d{4})\b' % month, lambda m: day(m[2], m[1], m[3]), text)


def numbers(text):
    return Counter(re.sub(r'(?<=\d),(?=\d{3}\b)', '', t.rstrip('.,')) for t in NUMBER.findall(bare(text)))


def names_in(text, names):
    """What has to stand in the Russian text as it does here."""
    text = bare(text)
    out = [n for n in names if re.search(r'(?<!\w)' + re.escape(bare(n)) + r'(?!\w)', text)]
    out += [t for t in STRONG.findall(text) if not any(re.search(r'(?<!\w)' + re.escape(t) + r'(?!\w)', n) for n in out)]
    return list(dict.fromkeys(out))


def common_names(texts):
    """Names no form gives away, like Perl or Active Directory: written with a capital in the middle of a sentence and never without one."""
    whole = '\n'.join(texts)
    small = set(re.findall(r'\b[a-z]{2,}\b', whole))
    found = Counter()
    for text in texts:
        for m in re.finditer(r"(?<=[a-z,;:(] )[A-Z][a-z]+\w*(?: [A-Z][\w-]*)*", bare(text)):
            words = m[0].split()
            while words and words[0].lower() in small:
                words.pop(0)
            if words and words[0].lower() not in MONTHS and not re.fullmatch(r'(?:I|An?|The|This|These|It|They|If|Step|American|European|Russian|Chinese|English|Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday)', words[0]):
                found[' '.join(words)] += 1
    return [n for n, _ in found.most_common(30)]


def latin_known(text):
    """The Latin words a Russian text may have: those of the original, the parts of its compounds (root-level: root), and the singular of what
    is written with a capital (APIs: API). Russian grammar takes English words apart like this; nothing new comes in that way."""
    words = {w for w in LATIN.findall(text)}
    words |= {p for w in words for p in re.split(r"['-]", w) if p}
    words |= {w[:-1] for w in words if len(w) > 2 and w.endswith('s') and re.search('[A-Z]', w)}
    return {w.lower() for w in words}


def wrong(piece, answer, names):
    """What the translation got wrong, in words for the model; [] when it agrees with the original."""
    en, ru, out = dated(bare(piece['text'])), dated(bare(answer)), []
    kept = piece['kind'] in ('row', 'fact') and len(en) < 60
    if not ru.strip():
        return ['it is empty']
    if re.search(r'[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]|</?\w+>|```', ru) or KEY.search(ru) and not KEY.search(en):
        out.append('it holds something that is no Russian text')
    for code in CODE.findall(en):
        if code.strip('`') not in ru:
            out.append('“%s” has to stand there unchanged' % code.strip('`'))
    was, now = numbers(CODE.sub(' ', en)), numbers(CODE.sub(' ', ru))
    said = [w for w in DIGIT if re.search(r'(?i)\b%s\b' % w, en)]
    for n in (was - now):
        out.append('the number or version “%s” is missing or changed' % n)
    for n in (now - was):
        if not (n.isdigit() and int(n) in [DIGIT[w] for w in said]) and not re.fullmatch(r'[А-Яа-я]\w*', n):
            out.append('“%s” is not in the original' % n)
    for month, stem in MONTHS.items():
        named = re.search(r'\b%s\b' % month.capitalize(), en) and (month not in ('may', 'march') or re.search(r'(?:\d |\b(?:in|since|on|of|by|until|before|after) )%s\b|\b%s \d' % (month.capitalize(), month.capitalize()), en))
        if named and not re.search(r'(?i)\b' + stem, ru):
            out.append('the month %s is missing' % month.capitalize())
        elif not named and re.search(r'(?i)\b(?:\d{1,2} )(?:%s)\w*' % stem, ru):
            out.append('the original names no month like this')
    for word, stems in WORDS.items():
        if re.search(r'(?i)\b%s\b' % word, en) and not re.search(r'(?i)(?:%s)' % stems, ru) and not (word in DIGIT and re.search(r'\b%d\b' % DIGIT[word], ru)):
            out.append('the number “%s” is missing' % re.search(r'(?i)\b%s\b' % word, en)[0])
    for name in names_in(en, names):
        if re.search(r'(?<![A-Za-z])' + re.escape(name) + r'(?![A-Za-z])', ru):
            continue
        other = RUSSIAN.get(name.upper())
        if other and re.search(other, ru, re.I if other.islower() else 0):
            continue
        # “FortiAnalyzer and FortiManager” is “FortiAnalyzer и FortiManager”; “Azure OpenAI Service” may lose nothing
        parts = [p for p in re.split(r'\s+(?:and|or)\s+|, ', name) if p]
        if len(parts) > 1 and all(re.search(r'(?<![A-Za-z])' + re.escape(p) + r'(?![A-Za-z])', ru) for p in parts):
            continue
        out.append('the name “%s” has to stand there in Latin letters' % name)
    if not kept and NOT.search(en) and not NE.search(ru):
        out.append('the negation of the original is lost')
    known = latin_known(en)
    foreign = [w for w in LATIN.findall(CODE.sub(' ', ru)) if w.lower() not in known and not {p.lower() for p in w.split('-')} <= known]
    if foreign:
        out.append('“%s” is not in the original' % foreign[0])
    if not kept:
        left = [w for w in LATIN.findall(CODE.sub(' ', ru)) if len(w) > 2 and w.islower()]
        if not RU.search(ru) or len(left) > max(2, len(ru.split()) / 5):
            out.append('it is not translated')
        if len(en) > 60 and not 0.55 <= len(ru) / len(en) <= 2.4:
            out.append('a part of the original is missing' if len(ru) < len(en) else 'it says more than the original')
        if len(re.findall(r'[.!?](?=\s|$)', en)) - len(re.findall(r'[.!?](?=[\s»)]|$)', ru)) > 1:
            out.append('a sentence of the original is missing')
    return list(dict.fromkeys(out))[:5]


def tidy(piece, answer):
    answer = re.sub(r'\s+', ' ', str(answer or '')).strip()
    answer = re.sub(r'^(?:\[?b?\d+\.\d+\]?:|[-–•*]) +', '', answer).replace('**', '')
    if piece['kind'] in ('title', 'sub') or piece['kind'] in ('step', 'fact', 'row') and not re.search(r'[.!?]$', piece['text']):
        answer = re.sub(r'(?<!\.)\.$', '', answer)
    return answer


def batches(pieces):
    out, size = [[]], 0
    for p in pieces:
        if out[-1] and size + len(p['text']) > TOGETHER:
            out.append([])
            size = 0
        out[-1].append(p)
        size += len(p['text'])
    return [b for b in out if b]


def run(model, pieces, names):
    """({id: Russian or None}, report). pieces: [{'id', 'kind', 'text'}] in reading order."""
    texts = [p['text'] for p in pieces]
    names = list(dict.fromkeys([*names, *common_names(texts)]))

    def told(some):
        return '; '.join([n for n in names_in('\n'.join(some), names) if n.upper() not in RUSSIAN][:40]) or 'all names'
    rules = PROMPTS['article'][1]
    head = fill(rules, article='\n'.join(texts))
    done, report = {}, []
    for batch in batches(pieces):
        keys = {'p%d' % (i + 1): p for i, p in enumerate(batch)}
        last = [(p['text'], done[p['id']]) for p in pieces if done.get(p['id'])][-4:]
        before = '\nThe parts before are translated like this; keep the same words for the same things:\n%s\n' % '\n'.join('%s\n→ %s' % x for x in last) if last else ''
        limit, text = PROMPTS['pieces']
        ask = fill(text, names=told([p['text'] for p in batch]), before=before, pieces='\n'.join('%s (%s): %s' % (k, p['kind'], p['text']) for k, p in keys.items()))
        got = model.json('draft', head + '\n\n' + ask, limit, shape_of(**{k: TEXT for k in keys})) or {}
        for key, p in keys.items():
            answer = tidy(p, got.get(key))
            faults = wrong(p, answer, names)
            if faults:
                report.append({'id': p['id'], 'try': 1, 'wrong': faults, 'answer': answer})
                limit, text = PROMPTS['again']
                ask = fill(text, piece=p['text'], answer=answer or '(nothing)', why='; '.join(faults), names=told([p['text']]))
                answer = tidy(p, model.text('draft', head + '\n\n' + ask, limit, 0.2))
                faults = wrong(p, answer, names)
                if faults:
                    report.append({'id': p['id'], 'try': 2, 'wrong': faults, 'answer': answer})
            done[p['id']] = None if faults else answer
    model.save()
    return done, report


def by_hand(ollama, name, task):
    """For c2worker translate-file: no server, no store."""
    class Nowhere:
        @staticmethod
        def answers(_key):
            return {}

        @staticmethod
        def put_answers(_key, _answers):
            pass
    t0 = time.monotonic()
    job = {'input_sha256': task['texts_sha256'], 'input': {'generation': {'allowed_models': [{'name': name, 'digest': ''}], 'total_generation_seconds': SECONDS}}}
    model = Model(ollama, Nowhere, time.monotonic, job, time.monotonic() + SECONDS, threading.Event())
    ru, report = run(model, task['texts'], task['names'])
    return {'job_id': task['job_id'], 'version': task['version'], 'texts_sha256': task['texts_sha256'], 'model': name, 'minutes': round((time.monotonic() - t0) / 60, 1), 'ru': ru, 'report': report}
