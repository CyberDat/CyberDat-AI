"""A pretend Telegram on this PC: the few addresses of the Bot API that the service uses, and the owner's chat as a page. The real
service of ops/content-c2 runs in the same process and is given this address instead of api.telegram.org. Nothing leaves the PC."""
import base64, html.parser, http.server, importlib.util, json, os, pathlib, re, sys, threading, time, urllib.parse, urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
TOKEN, OWNER, PORT = '1234567:' + 'x' * 35, 4242, 8108
KEEP = pathlib.Path('/spool/chat.json')
lock = threading.Condition()
chat, updates, log, state = {}, [], [], {'message': 100, 'update': int(time.time()), 'fail': None, 'away': False}


class Form(html.parser.HTMLParser):
    """What Telegram accepts: b, i and quotes, everything closed, 4096 or 1024 signs of text."""
    def __init__(self, text):
        super().__init__(convert_charrefs=True)
        self.open, self.text, self.wrong = [], '', None
        self.feed(text)
        self.close()
        if self.open:
            self.wrong = "can't parse entities: unclosed " + self.open[-1]

    def handle_starttag(self, tag, attrs):
        if tag not in ('b', 'i', 'blockquote') or tag in self.open:
            self.wrong = "can't parse entities: unsupported start tag " + tag
        self.open.append(tag)

    def handle_endtag(self, tag):
        if not self.open or self.open.pop() != tag:
            self.wrong = "can't parse entities: unexpected end tag"

    def handle_data(self, data):
        self.text += data


def bad(why):
    return 400, {'ok': False, 'error_code': 400, 'description': 'Bad Request: ' + why}


def keep():
    """The chat outlives a restart, like the real one: an update of the service finds the messages of the version before it."""
    data = {'message': state['message'], 'chat': [dict(m, photo=m['photo'] and base64.b64encode(m['photo']).decode()) for m in chat.values()]}
    KEEP.with_suffix('.part').write_text(json.dumps(data), encoding='utf-8')
    os.replace(KEEP.with_suffix('.part'), KEEP)


def method(name, p, photo):
    if name == 'getUpdates':
        end = time.time() + min(int(p.get('timeout', 0)), 25)
        while True:
            if p.get('offset'):
                updates[:] = [u for u in updates if u['update_id'] >= p['offset']]
            if updates or time.time() >= end or state['away']:
                return 200, {'ok': True, 'result': list(updates)}
            lock.wait(1)
    if name == 'answerCallbackQuery':
        state['answer'] = {'text': p.get('text', ''), 'alert': p.get('show_alert', False), 'at': time.time(), 'query': p['callback_query_id']}
        return 200, {'ok': True, 'result': True}
    if int(p.get('chat_id', 0)) != OWNER:
        return bad('chat not found')
    number = int(p.get('message_id', 0) or 0)
    if name.startswith(('edit', 'delete')) and number not in chat:
        return bad('message to edit not found')
    if name == 'deleteMessage':
        if time.time() - chat[number]['at'] > 48 * 3600:
            return bad("message can't be deleted for everyone")
        del chat[number]
        return 200, {'ok': True, 'result': True}
    media = p.get('media') or {}
    text = p.get('text', p.get('caption', media.get('caption', '')))
    if 'HTML' in (p.get('parse_mode'), media.get('parse_mode')):
        form = Form(text)
        if form.wrong:
            return bad(form.wrong)
        words = form.text
    else:
        words = text
    if len(words.encode('utf-16-le')) // 2 > (4096 if 'text' in p else 1024):
        return bad('message is too long')
    if not name.startswith('edit'):
        state['message'] += 1
        number = state['message']
        chat[number] = {'id': number, 'at': time.time(), 'silent': p.get('disable_notification') in (True, 'true'), 'photo': None}
    m = chat[number]
    if photo is not None:
        if not photo.startswith(b'\xff\xd8'):
            return bad('IMAGE_PROCESS_FAILED')
        m['photo'], m['shot'] = photo, m.get('shot', 0) + 1
    new = {'html': text if p.get('parse_mode') or media.get('parse_mode') else None, 'text': words, 'keys': (p.get('reply_markup') or {}).get('inline_keyboard', [])}
    if name.startswith('edit') and photo is None and all(m.get(k) == v for k, v in new.items()):
        return bad('message is not modified')
    m.update(new, edited=name.startswith('edit'))
    return 200, {'ok': True, 'result': {'message_id': number}}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, data, kind='application/json; charset=utf-8'):
        data = data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == '/':
            return self.send(200, pathlib.Path(__file__).with_name('chat.html').read_bytes(), 'text/html; charset=utf-8')
        if path == '/chat':
            with lock:
                return self.send(200, {'messages': [{k: (v is not None) if k == 'photo' else v for k, v in m.items()} for _, m in sorted(chat.items())], 'answer': state.get('answer'), 'away': state['away'], 'log': log[-200:]})
        m = re.fullmatch(r'/photo/(\d+)', path)
        if m and int(m[1]) in chat and chat[int(m[1])]['photo']:
            return self.send(200, chat[int(m[1])]['photo'], 'image/jpeg')
        self.send(404, {})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers['Content-Length'] or 0))
        if self.path in ('/press', '/away', '/lose', '/remove', '/age') and self.headers.get('Origin') != 'http://' + self.headers['Host']:
            return self.send(403, {})
        if self.path == '/away':
            with lock:
                state['away'] = json.loads(raw)
                lock.notify_all()
            return self.send(200, {})
        if self.path == '/lose':                       # so many calls are done, and the answer never comes
            with lock:
                state['lose'] = int(json.loads(raw))
            return self.send(200, {})
        if self.path in ('/remove', '/age'):           # the owner deletes a message; a message becomes 49 hours older
            with lock:
                number = int(json.loads(raw))
                if number in chat and self.path == '/age':
                    chat[number]['at'] -= 49 * 3600
                elif number in chat:
                    del chat[number]
                keep()
            return self.send(200, {})
        if self.path == '/press':                      # a click in the page; "who" lets a test press as somebody else
            v = json.loads(raw)
            with lock:
                state['update'] += 1
                who = v.get('who', OWNER)
                updates.append({'update_id': state['update'], 'callback_query': {'id': str(5000 + state['update']), 'from': {'id': who, 'is_bot': False}, 'data': v['data'], 'message': {'message_id': v.get('message', 0), 'chat': {'id': who, 'type': 'private'}}}})
                lock.notify_all()
                return self.send(200, {'query': str(5000 + state['update'])})
        m = re.fullmatch('/bot' + re.escape(TOKEN) + r'/(\w+)', self.path)
        if not m:
            return self.send(404, {'ok': False})
        photo = None
        if self.headers['Content-Type'].startswith('multipart/'):
            p, edge = {}, self.headers['Content-Type'].split('boundary=')[1].encode()
            for part in raw.split(b'--' + edge)[1:-1]:
                head, body = part[2:-2].split(b'\r\n\r\n', 1)
                if b'filename' in head:
                    photo = body
                else:
                    value = body.decode()
                    p[re.search(rb'name="(\w+)"', head)[1].decode()] = json.loads(value) if value[:1] in '{[' else value
        else:
            p = json.loads(raw)
        with lock:
            if state['away']:
                if m[1] == 'getUpdates':
                    lock.wait(1)
                return self.send(502, b'<html>')
            code, answer = method(m[1], p, photo)
            if m[1] != 'getUpdates':
                log.append([round(time.time(), 2), m[1], code, answer.get('description', '')])
                keep()
                if state.get('lose', 0) > 0:
                    state['lose'] -= 1
                    code, answer = 502, b'<html>'
            lock.notify_all()
        self.send(code, answer)


if __name__ == '__main__':
    if KEEP.is_file():
        old = json.loads(KEEP.read_text(encoding='utf-8'))
        state['message'] = old['message']
        chat.update({m['id']: dict(m, photo=m['photo'] and base64.b64decode(m['photo'])) for m in old['chat']})
    server = http.server.ThreadingHTTPServer(('0.0.0.0', PORT), Handler)      # inside the container; the port is open on 127.0.0.1 only
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    spec = importlib.util.spec_from_file_location('approval', os.environ.get('TELEGRAM_SERVICE') or ROOT / 'ops/content-c2/telegram_approval.py')
    service = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(service)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    service.Service(service.Telegram(TOKEN, 'http://127.0.0.1:%d' % PORT, opener), OWNER, pathlib.Path('/spool'), pathlib.Path('/spool/telegram-approval.json')).run()
