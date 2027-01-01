#!/usr/bin/env python3
"""The owner's presses in Telegram, and the messages about articles. The only program that calls getUpdates.

It has the token and the network, and knows nothing about articles: WordPress puts what should stand in the chat into out/, this
service sends it and puts presses and answers into in/. Outgoing connections to api.telegram.org only; no webhook, no open port.
A press counts when it comes from the owner in the owner's private chat with the bot. Everything else is dropped without a word.
Never print an exception, an address or an answer of Telegram: the address holds the token."""
import datetime, html, json, os, pathlib, re, signal, ssl, stat, sys, threading, time, urllib.error, urllib.request, uuid
from zoneinfo import ZoneInfo

SECRET = pathlib.Path('/etc/cyberdat/c2-telegram.env')
SPOOL = pathlib.Path('/var/lib/cyberdat-c2-telegram')
STATE = pathlib.Path('/var/lib/cyberdat-c2-monitor/telegram-approval.json')
API = 'https://api.telegram.org'
METHODS = ('sendPhoto', 'sendMessage', 'editMessageText', 'editMessageCaption', 'editMessageMedia', 'deleteMessage')
POLL_S, PACE_S, KEEP_S = 25, 1.1, 14 * 86400
SETTLE_S = 15               # a message whose answer got lost may still be on its way into the chat
AHEAD, MISSES = 30, 3       # how far behind the last known message it is looked for
OUT = re.compile(r'[0-9]-[0-9]{16}-([0-9a-f]{32})\.json')


class Blocked(Exception):
    """Telegram is away, slow or does not take the token: wait and try the same again. seconds: how long, when that is known.
    unsure: the request was complete and its answer is missing, so Telegram may have done what it says."""
    def __init__(self, seconds=0, unsure=False):
        super().__init__('blocked')
        self.seconds, self.unsure = seconds, unsure


def credentials(path=SECRET):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 1024:
        raise ValueError('SECRET_PERMISSIONS')
    values = dict(line.partition('=')[::2] for line in path.read_text().splitlines() if line and not line.startswith('#'))
    token, chat = values.get('TELEGRAM_BOT_TOKEN', ''), values.get('TELEGRAM_CHAT_ID', '')
    if not token and not chat:
        return None
    # A private chat has the number of its owner; the number of a group is negative.
    if not re.fullmatch(r'[0-9]{6,20}:[A-Za-z0-9_-]{30,100}', token) or not re.fullmatch(r'[1-9][0-9]{0,19}', chat):
        raise ValueError('SECRET_FORMAT')
    return token, int(chat)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Telegram:
    def __init__(self, token, api=API, opener=None):
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        self._base = api + '/bot' + token + '/'
        self._client = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context), NoRedirect())

    def call(self, method, params, photo=None, timeout=20):
        """(ok, result or error). Raises Blocked when the same call should be made again later."""
        if photo is None:
            data, kind = json.dumps(params).encode(), 'application/json'
        else:
            edge = uuid.uuid4().hex
            fields = [(k, v if isinstance(v, str) else json.dumps(v)) for k, v in params.items()]
            data = b''.join(('--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n' % (edge, k, v)).encode() for k, v in fields)
            data += ('--%s\r\nContent-Disposition: form-data; name="photo"; filename="cover.jpg"\r\nContent-Type: image/jpeg\r\n\r\n' % edge).encode() + photo + ('\r\n--%s--\r\n' % edge).encode()
            kind = 'multipart/form-data; boundary=' + edge
        code, body = 0, b''
        try:
            with self._client.open(urllib.request.Request(self._base + method, data=data, headers={'Content-Type': kind}, method='POST'), timeout=timeout) as r:
                code, body = r.status, r.read(4 * 1024 * 1024)
        except urllib.error.HTTPError as e:
            try:
                code, body = e.code, e.read(65536)
            except Exception:
                raise Blocked(unsure=True) from None
        except urllib.error.URLError:   # no connection, or it broke before the request was complete: nothing was done
            raise Blocked from None
        except Exception:               # sent, and no answer: it may stand in the chat
            raise Blocked(unsure=True) from None
        try:
            answer = json.loads(body)
            assert isinstance(answer, dict)
        except Exception:
            raise Blocked(unsure=code == 200 or code >= 500) from None
        if answer.get('ok') is True:
            return True, answer.get('result')
        wait = (answer.get('parameters') or {}).get('retry_after')
        if code == 429:
            raise Blocked(min(3600, wait if isinstance(wait, int) and wait > 0 else 30))
        if code != 400:                 # 401 and 404: the token; 403: the owner stopped the bot; 409: a second listener; 5xx: Telegram
            raise Blocked(600 if code in (401, 403, 404) else 0, unsure=code >= 500)
        return False, {'code': code, 'why': str(answer.get('description') or '')[:200]}


def write(path, data, mode=0o660):
    temp = path.with_name('.' + uuid.uuid4().hex)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), mode)
    with os.fdopen(fd, 'wb') as f:
        f.write(json.dumps(data).encode())
        f.flush()
        os.fsync(f.fileno())
    os.chmod(temp, mode)
    os.replace(temp, path)


def words(text, form=False):
    """What a message says, without its form and without its spaces."""
    return ''.join(html.unescape(re.sub(r'<[^>]*>', '', text) if form else text).split())


def say(words):
    print(words, flush=True)


class Service:
    def __init__(self, telegram, owner, spool=SPOOL, state=STATE, clock=time.time, pause=None):
        self.t, self.owner, self.out, self.into, self.alive, self.state_path = telegram, owner, spool / 'out', spool / 'in', spool / 'alive', state
        self.clock, self.closing, self.lock = clock, threading.Event(), threading.Lock()
        self.pause = pause or self.closing.wait
        try:
            self.state = json.loads(state.read_text())
            assert isinstance(self.state['done'], dict)
        except Exception:
            self.state = {'offset': None, 'done': {}}
        self.said = {}

    def _save(self):
        with self.lock:
            now = self.clock()
            self.state['done'] = {k: v for k, v in self.state['done'].items() if now - v['at'] < KEEP_S}
            write(self.state_path, self.state, 0o600)

    def _tell(self, what):
        """One line in the journal when something begins or ends, not one a minute."""
        side, _, word = what.partition(': ')
        if self.said.get(side) != word:
            self.said[side] = word
            say('CyberDat Telegram ' + what + '.')

    # ---- presses
    def listen_once(self):
        params = {'timeout': POLL_S, 'limit': 100, 'allowed_updates': ['callback_query']}
        # Telegram keeps a press for a day and may number anew after a quiet week: an older offset would only swallow the next press.
        if self.state['offset'] is not None and self.clock() - self.state.get('offset_at', 0) < 86400:
            params['offset'] = self.state['offset']
        ok, updates = self.t.call('getUpdates', params, timeout=POLL_S + 15)
        if not ok or not isinstance(updates, list):
            raise Blocked
        for u in updates:
            press = self.press(u)
            if press:
                write(self.into / ('p-%d.json' % u['update_id']), press)
        # The next call confirms these; before it they are on the disk. An empty answer means that nothing is left to confirm: after
        # a quiet week Telegram may begin with lower numbers, and an old offset would swallow them.
        ids = [u['update_id'] for u in updates if isinstance(u, dict) and isinstance(u.get('update_id'), int)]
        offset = max(ids) + 1 if ids else None
        if offset != self.state['offset']:
            self.state['offset'], self.state['offset_at'] = offset, int(self.clock())
            self._save()
        self.alive.touch()
        self._tell('listener: connected')
        return len(updates)

    def press(self, u):
        """What the owner pressed, or None. Nobody else gets an answer, not even that they are not the owner."""
        q = u.get('callback_query') if isinstance(u, dict) else None
        if not isinstance(q, dict) or not isinstance(u.get('update_id'), int) or u['update_id'] < 0:
            return None
        who, message = q.get('from'), q.get('message')
        chat = message.get('chat') if isinstance(message, dict) else None
        if not isinstance(who, dict) or not isinstance(chat, dict) or who.get('id') != self.owner or type(who.get('id')) is not int or who.get('is_bot') or chat.get('id') != self.owner or chat.get('type') != 'private':
            return None
        token, query = q.get('data'), q.get('id')
        if not isinstance(token, str) or not re.fullmatch(r'[A-Za-z0-9_-]{22}', token) or not isinstance(query, str) or not re.fullmatch(r'[0-9]{1,32}', query):
            return None
        return {'token': token, 'query': query}

    # ---- messages
    def quiet(self):
        """From 23:00 to 07:00 in Berlin a message comes without a sound."""
        hour = datetime.datetime.fromtimestamp(self.clock(), ZoneInfo('Europe/Berlin')).hour
        return hour >= 23 or hour < 7

    def _photo(self, name, batch):
        if not isinstance(name, str) or not re.fullmatch(re.escape(batch) + r'-[0-9]{1,3}\.jpg', name):
            raise ValueError
        path = self.out / name
        if path.is_symlink() or path.stat().st_size > 9 * 1024 * 1024:
            raise ValueError
        return path.read_bytes()

    def _standing(self, call, after):
        """The number of this message when it already stands in the chat behind the message `after`, else None. Telegram shows a bot no
        list of its messages, so they are asked for one by one. Only this service sends pictures: one without the same caption gets it.
        A text may be from the PC, which uses the same bot, and is not touched: a silent copy shows what it says and is deleted."""
        params, photo = call['params'], call['method'] == 'sendPhoto'
        want, found, misses = {words(params.get('text') or '', True), words(call.get('plain') or '')} - {''}, [], 0
        caption = {k: params[k] for k in ('caption', 'parse_mode', 'reply_markup') if k in params}
        for number in range(after + 1, after + 1 + AHEAD):
            self.pause(PACE_S)
            if photo:
                ok, got = self.t.call('editMessageCaption', {'chat_id': self.owner, 'message_id': number, **caption})
                if not ok and re.search(r'parse|too long', got['why'], re.I) and 'parse_mode' in caption and isinstance(call.get('plain'), str):
                    caption = {k: v for k, v in caption.items() if k != 'parse_mode'} | {'caption': call['plain']}       # it was sent without its form, too
                    ok, got = self.t.call('editMessageCaption', {'chat_id': self.owner, 'message_id': number, **caption})
                here = ok or re.search(r'not modified', got['why'], re.I)
            else:
                ok, got = self.t.call('forwardMessage', {'chat_id': self.owner, 'from_chat_id': self.owner, 'message_id': number, 'disable_notification': True})
                here = ok and isinstance(got, dict) and words(got.get('text') or '') in want
                if ok and isinstance(got, dict) and isinstance(got.get('message_id'), int):
                    self.t.call('deleteMessage', {'chat_id': self.owner, 'message_id': got['message_id']})
            if here:
                found.append(number)
            misses = misses + 1 if not ok and re.search(r'not found|message_id_invalid', got['why'], re.I) else 0
            if misses >= MISSES:
                break
        for twice in found[1:]:          # a copy whose removal was cut off
            self.t.call('deleteMessage', {'chat_id': self.owner, 'message_id': twice})
        return found[0] if found else None

    def _new(self, call, batch, done):
        """A message that makes a new entry in the chat comes once. Before it is sent it is written down; when its answer got lost, or
        this service was stopped in between, it is looked for in the chat before it is sent again."""
        at, number = done.get('trying'), len(done['results'])
        if at and at['call'] == number:
            wait = at['at'] + SETTLE_S - self.clock()
            if 0 < wait <= SETTLE_S:
                self.pause(wait)
            there = self._standing(call, at['after'])
            if there is not None:
                say('CyberDat Telegram: a message whose answer was lost stands in the chat and is not sent again.')
                return {'ok': True, 'message_id': there}
        after = self.state.get('last')
        if after is None:
            after = max([r['message_id'] for d in self.state['done'].values() for r in d['results'] if isinstance(r.get('message_id'), int)], default=None)
        done['trying'] = {'call': number, 'at': int(self.clock()), 'after': after} if after is not None else None
        self._save()
        try:
            return self._one(call, batch)
        except Blocked as e:
            if not e.unsure:
                done['trying'] = None
                self._save()
            elif done['trying']:
                done['trying']['at'] = int(self.clock())
                self._save()
            raise

    def _one(self, call, batch):
        """One call of WordPress. Which chat it goes to, and whether it makes a sound, is decided here."""
        method, params = call['method'], dict(call['params'])
        if method == 'answerCallbackQuery':
            try:                        # too late or twice: the message in the chat shows the state anyway
                self.t.call(method, {k: params[k] for k in ('callback_query_id', 'text', 'show_alert') if k in params}, timeout=10)
            except Blocked:
                pass
            return {'ok': True}
        if method not in METHODS:
            raise ValueError
        params['chat_id'] = self.owner
        if method in ('sendPhoto', 'sendMessage'):
            params['disable_notification'] = bool(call.get('quiet')) or self.quiet()
        photo = self._photo(call['photo'], batch) if call.get('photo') else None
        if photo is not None and method == 'editMessageMedia':
            params['media'] = dict(params['media'], media='attach://photo')
        ok, got = self.t.call(method, params, photo, timeout=60 if photo else 20)
        if not ok and re.search(r'not modified', got['why'], re.I):
            return {'ok': True}
        if not ok and re.search(r'message (to \w+ )?(is )?not found|message_id_invalid', got['why'], re.I):
            return {'ok': False, 'gone': True, 'code': 400}
        if not ok and method == 'deleteMessage':
            return {'ok': False, 'code': 400}
        if not ok and isinstance(call.get('plain'), str):        # Telegram did not take the form: the same words without it
            self.pause(PACE_S)
            if method == 'editMessageMedia':
                params['media'] = {k: v for k, v in params['media'].items() if k != 'parse_mode'} | {'caption': call['plain']}
            else:
                params.pop('parse_mode', None)
                params['text' if 'text' in params else 'caption'] = call['plain']
            ok, got = self.t.call(method, params, photo, timeout=60 if photo else 20)
        if not ok:
            return {'ok': False, 'code': got['code']}
        return {'ok': True, 'message_id': got.get('message_id') if isinstance(got, dict) else None}

    def send_once(self):
        """One file of out/, the answers to a press first. What is sent is written down at once: a restart goes on after it."""
        names = sorted(n for n in os.listdir(self.out) if OUT.fullmatch(n))
        if not names:
            return False
        path = self.out / names[0]
        batch = OUT.fullmatch(names[0])[1]
        try:
            if path.is_symlink() or path.stat().st_size > 1024 * 1024:
                raise ValueError
            calls = json.loads(path.read_text())['calls']
            assert isinstance(calls, list) and len(calls) <= 200 and all(isinstance(c, dict) and isinstance(c.get('method'), str) and isinstance(c.get('params'), dict) for c in calls)
        except Exception:
            say('CyberDat Telegram: a file was not readable and is dropped.')
            self._drop(path, batch)
            return True
        done = self.state['done'].setdefault(batch, {'at': int(self.clock()), 'results': []})
        while len(done['results']) < len(calls):
            if self.closing.is_set():
                return True
            call = calls[len(done['results'])]
            try:
                result = self._new(call, batch, done) if call['method'] in ('sendPhoto', 'sendMessage') else self._one(call, batch)
            except Blocked:
                raise
            except Exception:
                result = {'ok': False, 'code': 0}
            done['results'].append(result)
            done.pop('trying', None)
            if isinstance(result.get('message_id'), int):
                self.state['last'] = max(self.state.get('last') or 0, result['message_id'])
            if call['method'] != 'answerCallbackQuery':
                self._save()
                if not result['ok']:
                    say('CyberDat Telegram: a message was refused, code %d.' % result['code'])
                self.pause(PACE_S)
        if any(c['method'] != 'answerCallbackQuery' for c in calls):
            write(self.into / ('r-%s.json' % batch), {'id': batch, 'results': done['results']})
        self._drop(path, batch)
        self._tell('sender: connected')
        return True

    def remember(self):
        """Once: the numbers of every message this service still remembers to have sent. WordPress removes those that belong to no article
        any more; a message of the PC, or of a person, is not among them. What is still on its way is left out: its answer comes by itself."""
        if self.state.get('told'):
            return
        under_way = {OUT.fullmatch(n)[1] for n in os.listdir(self.out) if OUT.fullmatch(n)}
        sent = sorted({r['message_id'] for k, d in self.state['done'].items() if k not in under_way for r in d['results'] if isinstance(r.get('message_id'), int)})
        if sent:
            write(self.into / ('k-%s.json' % uuid.uuid4().hex), {'messages': sent[-5000:]})
        self.state['told'] = True
        self._save()

    def _drop(self, path, batch):
        path.unlink(missing_ok=True)
        for p in self.out.glob(batch + '-*.jpg'):
            p.unlink(missing_ok=True)

    # ---- both at once: a long wait for a press does not hold a message back
    def _loop(self, step, side, idle):
        tries = 0
        while not self.closing.is_set():
            try:
                if not step():
                    self.pause(idle)
                tries = 0
            except Blocked as e:
                tries += 1
                self._tell(side + ': no connection, trying again')
                self.pause(e.seconds or min(120, 3 * 2 ** min(tries - 1, 6)))
            except Exception as e:  # noqa: BLE001 - the name of the class only, never its words
                self._tell('%s: %s, trying again' % (side, type(e).__name__))
                self.pause(30)

    def run(self):
        try:
            self.remember()
        except Exception as e:  # noqa: BLE001 - old messages then stay; presses and articles must go on
            self._tell('old messages: %s' % type(e).__name__)
        threads = [threading.Thread(target=self._loop, args=a, daemon=True) for a in ((lambda: self.listen_once() >= 0, 'listener', 0), (self.send_once, 'sender', 0.3))]
        for t in threads:
            t.start()
        while not self.closing.is_set() and all(t.is_alive() for t in threads):
            self.closing.wait(1)
        self.closing.set()
        threads[1].join(20)


def main():
    try:
        config = credentials()
    except FileNotFoundError:
        config = None
    except Exception:
        say('CyberDat Telegram: the secret file is not in order (owner, mode 0600, a private chat).')
        return 1
    if config is None:
        say('CyberDat Telegram: not configured.')
        return 1
    if not all(p.is_dir() and os.access(p, os.R_OK | os.W_OK | os.X_OK) for p in (SPOOL / 'out', SPOOL / 'in')):
        say('CyberDat Telegram: the exchange folder is not there.')
        return 1
    service = Service(Telegram(config[0]), config[1])
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: service.closing.set())
    service.run()
    return 0


if __name__ == '__main__':
    sys.exit(main())
