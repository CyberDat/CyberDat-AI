"""Outbound-only Telegram notifications (Bot API sendMessage; getUpdates once to learn the owner's chat id).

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

    def start_chats(self):
        """One getUpdates call (no long polling): private chats that sent /start. Returns (chats, last_update_id).
        chats: {chat_id: first_name}. Nothing else from the messages is kept."""
        updates = self._call('getUpdates', {'timeout': 0, 'limit': 100, 'allowed_updates': ['message']}) or []
        chats, last = {}, None
        for u in updates:
            last = max(last or 0, u.get('update_id', 0))
            m = u.get('message') or {}
            chat = m.get('chat') or {}
            if chat.get('type') == 'private' and isinstance(m.get('text'), str) and m['text'].strip().startswith('/start'):
                chats[chat['id']] = clean(chat.get('first_name') or '', 40)
        return chats, last

    def confirm(self, last_update_id):
        """Mark the read updates as handled so they are not returned again."""
        if last_update_id is not None:
            self._call('getUpdates', {'timeout': 0, 'limit': 1, 'offset': last_update_id + 1})


def queue_url(origin):
    return origin.rstrip('/') + '/wp-admin/admin.php?page=cyberdat-content'


def job_facts(job):
    """CVE / vendor / product names from the frozen fact ledger (display aliases), for the message only."""
    ledger = job['input']['evidence_snapshot']['fact_ledger']

    def shown(f):
        return clean((f.get('aliases') or [f['canonical']])[0], 60)
    return {'cve': [shown(f) for f in ledger if f['kind'] == 'cve'][:3],
            'vendor': [shown(f) for f in ledger if f['kind'] == 'name' and f.get('name_type') == 'company'][:3],
            'product': [shown(f) for f in ledger if f['kind'] == 'name' and f.get('name_type') == 'product'][:3]}


def draft_message(job_id, version, title, facts, model, duration_ms, url):
    def j(xs):
        return ', '.join(xs) if xs else '—'
    return '\n'.join([
        '✅ Черновик готов: ' + clean(title, 200),
        'CVE: %s · Вендор: %s · Продукт: %s' % (j(facts['cve']), j(facts['vendor']), j(facts['product'])),
        'Проверка фактов: PASS',
        'Модель: %s · генерация %.0f с' % (clean(model or '—', 40), (duration_ms or 0) / 1000),
        'Задание #%s · версия %s' % (job_id, version if version is not None else '—'),
        'Черновик в админке (задание #%s): %s' % (job_id, url),
        'Утверждение — только в админке WordPress.'])


def failure_message(job_id, code, stage, disposition, url):
    return '\n'.join([
        '❌ Отказ: задание #%s' % job_id,
        'Код: %s%s' % (clean(code or '—', 60), (' (этап %s)' % clean(stage, 20)) if stage else ''),
        'Решение VPS: %s' % clean(disposition or '—', 40),
        'Очередь: %s' % url])


def error_message(job_id, step, code, explanation, url):
    """A step of the scenario ended with an error (no submit/fail ack). Code and the fixed explanation only."""
    return '\n'.join([
        '⚠️ Ошибка шага %s%s' % (clean(step or '—', 20), (' · задание #%s' % job_id) if job_id is not None else ''),
        'Код: %s' % clean(code or '—', 60),
        clean(explanation or '', 300),
        'Очередь: %s' % url])
