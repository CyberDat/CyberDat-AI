"""Outbound-only Telegram notifications (Bot API sendMessage only: the updates of the bot are read by the listener on the server).

* only https://api.telegram.org (a 127.0.0.1 base is accepted for tests), TLS >= 1.2, CA + hostname verification,
  no proxy from the environment, no redirects, bounded response size, 10 s timeout
* no webhook, no polling loop, no inbound connection: nothing here listens
* the bot token comes from the Windows Credential Manager and never appears in an exception, log line or output
  (the request URL contains it, so errors carry only a fixed code and the exception chain is dropped)
* messages are plain text (no parse_mode), so text from the model cannot inject formatting or links
"""
import json
import re
import ssl
import urllib.error
import urllib.request

API_BASE = 'https://api.telegram.org'
MAX_RESPONSE = 1_000_000
MAX_TEXT = 3500           # Telegram allows 4096; leave room
_CONTROL = re.compile(r'[\x00-\x08\x0b-\x1f\x7f​-‏‪-‮⁦-⁩]')


class TelegramError(Exception):
    """Fixed code only, never the URL (it contains the token) or a response body."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise TelegramError('REDIRECT_REFUSED')


def clean(text, limit=300):
    """One line of plain text without control/bidi characters, length-bounded."""
    t = _CONTROL.sub('', ' '.join(str(text).split()))
    return t if len(t) <= limit else t[:limit - 1] + '…'


class Telegram:
    def __init__(self, token, chat_id=None, base=API_BASE, timeout=10):
        if not re.fullmatch(r'[0-9]{5,15}:[A-Za-z0-9_-]{30,64}', token.reveal()):
            raise TelegramError('TOKEN_FORMAT')
        if base != API_BASE and not re.fullmatch(r'http://127\.0\.0\.1:[0-9]{2,5}', base):
            raise TelegramError('BASE_NOT_ALLOWED')
        if chat_id is not None and (not isinstance(chat_id, int) or isinstance(chat_id, bool)):
            raise TelegramError('CHAT_ID')
        self._token = token
        self.chat_id = chat_id
        self.base = base
        self.timeout = timeout
        handlers = [urllib.request.ProxyHandler({}), _NoRedirect()]
        if base.startswith('https://'):
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self._opener = urllib.request.build_opener(*handlers)

    def __repr__(self):
        return '<Telegram chat_id=%s>' % self.chat_id

    def _call(self, method, params):
        data = json.dumps(params, ensure_ascii=False).encode('utf-8')
        req = urllib.request.Request('%s/bot%s/%s' % (self.base, self._token.reveal(), method), data=data, method='POST',
                                     headers={'Content-Type': 'application/json; charset=utf-8',
                                              'User-Agent': 'cyberdat-c2-worker'})
        try:
            with self._opener.open(req, timeout=self.timeout) as r:
                body = r.read(MAX_RESPONSE + 1)
        except urllib.error.HTTPError as e:
            code = e.code
            try:
                body = e.read(MAX_RESPONSE + 1)
            except Exception:
                body = b''
            e.close()
            try:
                err = json.loads(body)
                code = err.get('error_code', code)
            except ValueError:
                pass
            raise TelegramError('API_%s' % code) from None
        except TelegramError:
            raise
        except (urllib.error.URLError, OSError, ssl.SSLError, ValueError):
            raise TelegramError('UNREACHABLE') from None
        if len(body) > MAX_RESPONSE:
            raise TelegramError('RESPONSE_TOO_LARGE')
        try:
            value = json.loads(body)
        except ValueError:
            raise TelegramError('RESPONSE_JSON') from None
        if not isinstance(value, dict) or value.get('ok') is not True:
            raise TelegramError('API_%s' % (value.get('error_code') if isinstance(value, dict) else 'NOT_OK'))
        return value.get('result')

    def send(self, text, chat_id=None):
        """sendMessage to the configured chat only. Returns the message id."""
        target = self.chat_id if chat_id is None else chat_id
        if target is None:
            raise TelegramError('CHAT_ID_NOT_SET')
        r = self._call('sendMessage', {'chat_id': target, 'text': text[:MAX_TEXT], 'disable_web_page_preview': True})
        return r.get('message_id') if isinstance(r, dict) else None


def queue_url(origin):
    return origin.rstrip('/') + '/wp-admin/admin.php?page=cyberdat-content'


def _pointer_text(snapshot, pointer):
    p = pointer.split('/')
    try:
        src = snapshot['sources'][int(p[2])]
        if p[3] in ('title', 'publisher'):
            return src[p[3]] or ''
        if p[3] == 'authors':
            return src['authors'][int(p[4])]
        if p[3] == 'fragments':
            return src['fragments'][int(p[4])]['text']
    except (IndexError, KeyError, ValueError):
        pass
    return ''


def _segment(text, a, b):
    """The line and sentence around [a, b): from the previous newline or sentence end to the next one."""
    starts = [m.end() for m in re.finditer(r'\n|[.!?](?=\s)', text[:a])]
    m = re.search(r'\n|[.!?](?=\s|$)', text[b:])
    return (starts[-1] if starts else 0), (b + m.start() if m else len(text))


def _fold(s):
    return ' '.join(s.lower().split())


def _contains(outer, inner):
    return re.search(r'(?<!\w)' + re.escape(_fold(inner)) + r'(?!\w)', _fold(outer)) is not None


def assessment(snap):
    """'automatic' / 'manual' / None for the frozen snapshot, for the owner's messages and statistics only.
    Contract .9 (c2-auto-import/1): the wire is unchanged and carries no assessment_mode; the VPS scopes the evidence
    of an automatically assessed job with fragment verification source_reported, of an owner-reviewed plan with
    human_reviewed (VPS bb8d49ab scope.php). So: any human_reviewed fragment outside CyberDat context = manual; only
    source_reported (no human_reviewed) = automatic (auto-assessed); otherwise unknown. Never used for any decision."""
    seen = set()
    for src in (snap or {}).get('sources') or []:
        if src.get('role') == 'cyberdat_context':
            continue
        for fr in src.get('fragments') or []:
            seen.add(fr.get('verification'))
    if 'human_reviewed' in seen:
        return 'manual'
    if 'source_reported' in seen:
        return 'automatic'
    return None


def job_facts(job):
    facts = _job_facts(job)
    facts['assessment'] = assessment((job.get('input') or {}).get('evidence_snapshot'))
    return facts


def _job_facts(job):
    """The job's MAIN CVE and its vendor and product, for the message only. v2.1 jobs: brief.target (and the format and
    the number of reference links whose text was not retrieved). Older jobs without a target: display aliases from
    the frozen ledger as follows.
    A snapshot may be a digest naming several CVEs and suppliers (for example a catalog announcement); only the subject
    of the job is shown. Main CVE: the CVE named in the brief subject, else the CVE cited by most sources (then the
    earliest). Names, by the first level that has one per type: named in the subject; in the line/sentence of a main
    CVE location; in the whole string of such a location; in a source title. Nested names collapse to the longest."""
    inp = job['input']
    snap = inp['evidence_snapshot']
    target = (inp.get('brief') or {}).get('target')
    if inp.get('brief', {}).get('topic_type') == 'investigation':      # c2-investigation/2: whose report, no CVE
        return {'cve': [], 'vendor': [clean(snap['sources'][0]['publisher']['name'], 60)], 'product': [clean(inp['brief']['subject'], 60)],
                'format': inp['brief'].get('allowed_format'), 'link_only': 0}
    if target:
        # C2 v2.1: the reviewed target (brief.target == snapshot.scope.target) is the subject of the job
        # protocol 2.5: a bulletin group names every covered CVE (brief.covered_cves, primary first), none dropped
        covered = inp['brief'].get('covered_cves') or ([target['cve']] if target.get('cve') else [])
        return {'cve': [clean(c, 60) for c in covered], 'vendor': [clean(target['vendor'], 60)] if target.get('vendor') else [],
                'product': [clean(target['product'], 60)], 'format': inp['brief'].get('allowed_format'),
                'link_only': sum(1 for r in snap.get('reference_links') or [] if r.get('retrieval') != 'received')}
    ledger = snap['fact_ledger']
    subject = str((inp.get('brief') or {}).get('subject') or '')

    def shown(f):
        return clean((f.get('aliases') or [f['canonical']])[0], 60)
    cves = [f for f in ledger if f['kind'] == 'cve']
    main = [f for f in cves if f['canonical'].upper() in subject.upper()]
    if not main and cves:
        def order(f):
            locs = f.get('locations') or []
            return (-len({l['source_id'] for l in locs}), min((l['pointer'], l['start']) for l in locs) if locs else ('~', 0))
        main = [sorted(cves, key=order)[0]]
    main = main[:1]
    names = [f for f in ledger if f['kind'] == 'name' and f.get('name_type') in ('company', 'product')]

    def located_in(spans):
        return [f for f in names if any(l['pointer'] == p and a <= l['start'] and l['end'] <= b
                                        for l in f.get('locations') or [] for p, a, b in spans)]
    cve_locs = [l for f in main for l in f.get('locations') or []]
    sentence, whole = [], []
    for l in cve_locs:
        text = _pointer_text(snap, l['pointer'])
        a, b = _segment(text, l['start'], l['end'])
        sentence.append((l['pointer'], a, b))
        whole.append((l['pointer'], 0, len(text)))
    titles = [('/sources/%d/title' % i, 0, len(s.get('title') or '')) for i, s in enumerate(snap['sources'])]
    levels = [[f for f in names if any(_contains(subject, a) for a in f['aliases'])],
              located_in(sentence), located_in(whole), located_in(titles)]
    chosen = {}
    for kind, ntype in (('vendor', 'company'), ('product', 'product')):
        for level in levels:
            got = []
            for f in level:
                if f.get('name_type') == ntype and shown(f) not in got:
                    got.append(shown(f))
            if got:
                break
        got = sorted(got, key=lambda x: (-len(x), x))
        chosen[kind] = [x for i, x in enumerate(got) if not any(_contains(y, x) for y in got[:i])][:2]
    if not chosen['vendor'] and chosen['product']:   # the supplier written in front of the product name
        chosen['vendor'] = sorted({shown(f) for f in names if f.get('name_type') == 'company'
                                   and any(_fold(p).startswith(_fold(shown(f)) + ' ') for p in chosen['product'])})[:1]
    return {'cve': [shown(f) for f in main], 'vendor': chosen['vendor'], 'product': chosen['product']}


def draft_message(job_id, version, title, facts, model, duration_ms, url, illustrations=None):
    def j(xs):
        return ', '.join(xs) if xs else '—'
    fmt = {'news_explained': 'новость с объяснением', 'news_brief': 'краткая новость'}.get(facts.get('format'))
    links = facts.get('link_only') or 0
    return '\n'.join([
        '✅ Черновик готов: ' + clean(title, 200),
        '%s: %s · Вендор: %s · Продукт: %s' % ('CVE (%d)' % len(facts['cve']) if len(facts['cve']) > 1 else 'CVE',
                                               j(facts['cve']), j(facts['vendor']), j(facts['product']))]
        + (['Формат: %s' % fmt] if fmt else [])
        + (['Ссылки без текста (не прочитаны): %d' % links] if links else []) + [
        'Проверка фактов: PASS']
        + (['Оценка темы: автоматическая (auto-assessed, c2-auto-import/1)'] if facts.get('assessment') == 'automatic' else []) + [
        'Модель: %s · генерация %.0f с' % (clean(model or '—', 40), (duration_ms or 0) / 1000),
        'Задание #%s · версия %s' % (job_id, version if version is not None else '—')]
        + ([illustrations_line(illustrations)] if illustrations else []) + [
        'Черновик в админке (задание #%s): %s' % (job_id, url),
        'Утверждение — только в админке WordPress.'])


def illustrations_line(ill):
    """Counts and state only: never a scene, prompt or file name."""
    if ill.get('state') == 'ready':
        return 'Иллюстрации: %d варианта загружены (выбор и утверждение — редактор)' % int(ill.get('variants') or 0)
    if ill.get('state') == 'not_drawn':
        return 'Иллюстрации: не нарисованы (%s); повтор — шаг illustrate' % clean(ill.get('code') or '—', 40)
    return 'Иллюстрации: не загружены (%s), файлы сохранены на ПК worker' % clean(ill.get('code') or '—', 40)


def failure_message(job_id, code, stage, disposition, url, server_code=None):
    return '\n'.join([
        '❌ Отказ: задание #%s' % job_id,
        'Код: %s%s' % (clean(code or '—', 60), (' (этап %s)' % clean(stage, 20)) if stage else '')]
        + (['VPS отклонил статью: %s' % clean(server_code, 60)] if server_code else []) + [
        'Решение VPS: %s' % clean(disposition or '—', 40),
        'Очередь: %s' % url])


def system_error_message(job_id, server_code, url):
    """complete answered SYSTEM_ERROR: a VPS fault, not a failure of the article (the VPS refunds the attempt)."""
    return '\n'.join([
        '⚠️ Системная ошибка VPS: задание #%s (%s)' % (job_id, clean(server_code or 'SYSTEM_ERROR', 60)),
        'Статья не засчитана как неудача, генерация не повторяется: VPS вернул попытку и держит задание до исправления.',
        'Очередь: %s' % url])


def claim_hold_message(job_id, code, reason, url):
    """A claim-stage refusal held as an infrastructure fault (owner 20.12, #236): nothing was sent, claims are paused."""
    return '\n'.join([
        '⏸ Задание #%s не взято в работу: воркер не смог прочитать его по своей схеме (%s: %s)'
        % (job_id, clean(code or '—', 40), clean(reason or '—', 60)),
        'Это сбой инфраструктуры, не статьи: на VPS ничего не отправлено. Аренда истечёт, задание вернётся в очередь '
        '(VPS засчитает одну истёкшую попытку).',
        'Воркер больше не берёт задания, пока пауза не снята: c2worker claims resume.',
        'Очередь: %s' % url])


def input_unreadable_message(job_id, reason, disposition, build, url):
    """2.5 WORKER_INPUT_UNREADABLE (contract 0f575e1): reported before any generation; the VPS refunded the attempt."""
    return '\n'.join([
        '⏸ Задание #%s не прочитано воркером (WORKER_INPUT_UNREADABLE: %s)' % (job_id, clean(reason or '—', 60)),
        'Генерации не было, попытка возвращена. ' + (
            'Это третий отказ за сутки: VPS держит задание (HOLD), нужна проверка владельца.' if disposition == 'hold' else
            'Эта сборка воркера (%s) больше не получит этот вход; остальные задания берутся как обычно.' % clean(build or '—', 12)),
        'Очередь: %s' % url])


def self_check_message(protocol, code, detail, url):
    """serve start: the contract self-check failed (owner 21.12); claims are paused before any job is taken."""
    return '\n'.join([
        '⏸ Воркер не берёт задания: самопроверка контракта %s при запуске не прошла (%s)' % (
            clean(protocol or '—', 8), clean(code or '—', 60)),
        clean(detail or '', 200),
        'Ни одно задание не взято, попытки не потрачены. Нужно исправить воркер и перезапустить serve.',
        'Очередь: %s' % url])


def held_message(job_id, reason, url):
    """validate gave no verdict (pilot 5 rule): the article was neither submitted nor failed."""
    return '\n'.join([
        '⚠️ Задание #%s не отправлено: пробная проверка VPS недоступна (%s)' % (job_id, clean(reason or '—', 80)),
        'Ни черновик, ни отказ на VPS не ушли. Аренда истечёт, VPS засчитает её как истёкшую попытку и выдаст задание снова.',
        'Очередь: %s' % url])


def time_over_message(job_id, duration_ms, url):
    """The model answered, but not fast enough for the time one article has. Nothing was sent, the answers are kept."""
    return '\n'.join([
        '⏳ Задание #%s: кончилось время статьи (%d мин), она не дописана' % (job_id, round((duration_ms or 0) / 60000)),
        'Gemma работала, но медленно. Готовые ответы сохранены: следующая попытка продолжит с этого места. Ни черновик, ни отказ на VPS не ушли.',
        'Очередь: %s' % url])


WINDOWS = ('dwm.exe', 'explorer.exe', 'csrss.exe', 'system', 'неизвестная программа')      # nothing to be closed by hand


def gb(mb):
    return '%d ГБ' % max(1, round(mb / 1000))


def room_message(kind, seen, url=None):
    """What the check of the video card found (card.py). Names of programs and numbers only."""
    who, held, rest = seen.get('who') or 'неизвестная программа', gb(seen.get('mb') or 0), gb(seen.get('all_mb') or 0)
    if kind == 'freeing':
        begin = 'Gemma работает медленно: видеопамять занял' if seen['why'] == 'slow' else 'Gemma не помещается в видеопамять: её занял'
        return '🐢 %s %s, %s. Освобождаю' % (begin, who, held)
    if kind == 'freed':
        return '✅ Освободил, пишу дальше'
    if kind == 'again':
        return '✅ Gemma снова работает быстро, пишу дальше'
    wait = 'Новые статьи пока не беру, попытки не трачу. Проверяю каждые 5 минут и начну сам.'
    if kind == 'taken':
        return '\n'.join(['⚠️ Видеопамять занята: %s держит %s, все программы вместе %s. Gemma так работать не может.' % (who, held, rest),
                          'Что сделать: %s.' % ('перезагрузите ПК, когда будет удобно' if who in WINDOWS else 'закройте ' + who), wait])
    read, told = seen.get('tps') or (0, 0)
    return '\n'.join(['⚠️ Gemma работает медленно: читает %d и пишет %d токенов в секунду, обычно около 1800 и 150.' % (read, told),
                      'Видеопамять при этом почти свободна: другие программы держат %s.' % rest,
                      'Что сделать: перезагрузите ПК, когда будет удобно.', wait])


def model_held_message(job_id, models, url):
    """Neither model could be loaded during the job (Ollama/CUDA load failures after the retries): nothing was sent."""
    return '\n'.join([
        '⚠️ Задание #%s не отправлено: Ollama не смогла загрузить модели (%s) после повторов' % (
            job_id, clean(', '.join(models) or '—', 80)),
        'Ни черновик, ни отказ на VPS не ушли. Аренда истечёт; по правилам VPS истёкшая попытка засчитывается. '
        'Проверьте Ollama (server.log) до следующего запуска.',
        'Очередь: %s' % url])


def precheck_lines(pre):
    """The VPS pre-submit check in a notification: system error, repairs, or the refusal (code, field, claim, role)."""
    if not pre:
        return []
    if pre['state'] == 'system_error':
        return ['⚠️ Системная ошибка VPS: %s (пробная проверка не выполнена, статья отправлена как есть)' % clean(pre.get('reason') or '—', 120)]
    if pre['state'] == 'not_run':
        return ['Пробная проверка VPS не выполнена: %s (статья отправлена как есть)' % clean(pre.get('reason') or '—', 120)]
    if pre['state'] == 'unavailable':
        return []                       # held_message already names the reason
    if pre['state'] == 'pass':
        trims = sum(1 for r in pre.get('repaired') or [] if r.get('trim'))
        if trims:
            return ['Пробная проверка VPS: отказ исправлен локальной обрезкой (%d)' % trims]
        return ['Пробная проверка VPS: исправлено атрибуций %d' % pre['repairs']] if pre.get('repairs') else []
    return ['Пробная проверка VPS: отказ %s, поле %s, claim %s, роль %s; исправлений %d%s' % (
        clean(pre.get('code') or '—', 60), clean(pre.get('field') or '—', 60), clean(pre.get('claim') or '—', 40),
        clean(pre.get('role') or '—', 40), pre.get('repairs') or 0, (' (%s)' % clean(pre['why'], 60)) if pre.get('why') else '')]


def warning_lines(warnings, repairs=()):
    """Terms that passed as warnings (soft_unknown_names) and fields repaired locally, for the editor."""
    out = []
    if warnings:
        out.append('Предупреждения для редактора (незнакомые термины): ' + '; '.join(
            '%s: %s' % (clean(w.get('field') or '—', 40), clean(w.get('word') or '—', 60)) for w in warnings[:6]))
    if repairs:
        out.append('Исправлено локально без модели: ' + '; '.join(
            '%s (%s → %s)' % (clean(r.get('field') or '—', 40), clean(r.get('rule') or '—', 30), clean(r.get('used') or '—', 10))
            for r in repairs[:6]))
    return out


def error_message(job_id, step, code, explanation, url):
    """A step of the scenario ended with an error (no submit/fail ack). The code once, then the worker's explanation
    (fixed text and, for GENERATION_ERROR, the one-line reason) without the repeated "CODE: " prefix."""
    text = explanation or ''
    if code and text.startswith(code):
        text = text[len(code):].lstrip(': ')
    return '\n'.join([
        '⚠️ Ошибка шага %s%s' % (clean(step or '—', 20), (' · задание #%s' % job_id) if job_id is not None else ''),
        'Код: %s' % clean(code or '—', 60)]
        + ([clean(text, 300)] if text else []) + [
        'Очередь: %s' % url])
