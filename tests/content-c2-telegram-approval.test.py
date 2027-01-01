"""The service that listens for the owner's presses, against a Telegram of this test on 127.0.0.1: strangers, repeats, a restart, a
network that fails, the limits of Telegram. Nothing here speaks to the real one."""
import contextlib, datetime, http.server, importlib.util, io, json, pathlib, re, sys, tempfile, threading, time, unittest, urllib.request, uuid

R = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('approval', R / 'ops/content-c2/telegram_approval.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
TOKEN, OWNER = '123456:' + 's' * 35, 4242
KEY = 'AbCdEfGhIjKlMnOpQrStU_'


class Fake(http.server.ThreadingHTTPServer):
    """answers: what a method gets, one after another, before it works as usual."""
    daemon_threads = True

    def __init__(self):
        self.calls, self.updates, self.answers, self.message = [], [], {}, 100
        self.chat = None                # {number: (kind, words)}: with it the chat is a real one, and its rules are kept
        super().__init__(('127.0.0.1', 0), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def act(self, method, p):
        no = lambda why: (400, {'ok': False, 'error_code': 400, 'description': 'Bad Request: ' + why})
        plain = lambda t: re.sub(r'<[^>]*>', '', t)
        if method.startswith('send'):
            new = ('photo', plain(p['caption'])) if method == 'sendPhoto' else ('text', plain(p['text']))
        elif method == 'forwardMessage':
            if p['message_id'] not in self.chat:
                return no('message to forward not found')
            new = self.chat[p['message_id']]
        elif method == 'deleteMessage':
            return (200, {'ok': True, 'result': True}) if self.chat.pop(int(p['message_id']), None) else no('message to delete not found')
        elif method == 'editMessageCaption':
            have = self.chat.get(p['message_id'])
            if have is None or have[0] != 'photo':
                return no('message to edit not found' if have is None else 'there is no caption in the message to edit')
            if have[1] == plain(p['caption']):
                return no('message is not modified: specified new message content and reply markup are exactly the same')
            self.chat[p['message_id']] = ('photo', plain(p['caption']))
            return 200, {'ok': True, 'result': {'message_id': p['message_id']}}
        else:
            raise AssertionError(method)
        self.message += 1
        self.chat[self.message] = new
        return 200, {'ok': True, 'result': dict({'message_id': self.message}, **{'text' if new[0] == 'text' else 'caption': new[1]})}

    @property
    def url(self):
        return 'http://127.0.0.1:%d' % self.server_port


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        f, raw = self.server, self.rfile.read(int(self.headers['Content-Length']))
        method = self.path.rsplit('/', 1)[1]
        assert self.path == '/bot' + TOKEN + '/' + method
        if self.headers['Content-Type'].startswith('multipart/'):
            edge = self.headers['Content-Type'].split('boundary=')[1].encode()
            p = {}
            for part in raw.split(b'--' + edge)[1:-1]:
                head, body = part[2:-2].split(b'\r\n\r\n', 1)
                p[re.search(rb'name="(\w+)"', head)[1].decode()] = body if b'filename' in head else body.decode()
        else:
            p = json.loads(raw)
        f.calls.append((method, p))
        planned = f.answers.get(method) or []
        if planned:
            code, answer = planned.pop(0)
            if code == 0:
                self.connection.close()
                return
            if code == 'lost':          # done, and the answer does not arrive
                f.act(method, p)
                self.connection.close()
                return
        elif method == 'getUpdates':
            if p.get('offset'):
                f.updates = [u for u in f.updates if u['update_id'] >= p['offset']]
            code, answer = 200, {'ok': True, 'result': f.updates[:p['limit']]}
        elif f.chat is not None and method != 'answerCallbackQuery':
            code, answer = f.act(method, p)
        elif method.startswith('send'):
            f.message += 1
            code, answer = 200, {'ok': True, 'result': {'message_id': f.message}}
        else:
            code, answer = 200, {'ok': True, 'result': True}
        data = json.dumps(answer).encode() if isinstance(answer, dict) else answer
        self.send_response(code)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def press(n, data=KEY, who=OWNER, chat=None, kind='private', **more):
    return {'update_id': n, 'callback_query': dict({'id': str(9000 + n), 'from': {'id': who, 'is_bot': False}, 'message': {'message_id': 1, 'chat': {'id': who if chat is None else chat, 'type': kind}}, 'data': data}, **more)}


NO = {'ok': False, 'error_code': 400, 'description': 'Bad Request: '}


class Tests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root = pathlib.Path(self.dir.name)
        for d in ('spool/in', 'spool/out'):
            (self.root / d).mkdir(parents=True)
        self.fake = Fake()
        self.addCleanup(self.fake.server_close)
        self.addCleanup(self.fake.shutdown)
        self.words, self.now, self.paused = io.StringIO(), 1893499200.0, []            # 2030-01-01 12:00 UTC, 13:00 in Berlin
        catch = contextlib.redirect_stdout(self.words)
        catch.__enter__()
        self.addCleanup(catch.__exit__, None, None, None)
        self.s = self.service()

    def tearDown(self):
        self.assertNotIn('s' * 35, self.words.getvalue())
        self.assertNotIn('api.telegram', self.words.getvalue())

    def service(self):
        return M.Service(M.Telegram(TOKEN, self.fake.url, urllib.request.build_opener(urllib.request.ProxyHandler({}))), OWNER, self.root / 'spool', self.root / 'state.json', lambda: self.now, self.paused.append)

    def got(self, start='p-'):
        return sorted(p.name for p in (self.root / 'spool/in').iterdir() if p.name.startswith(start))

    def put(self, *calls, order=2, batch=None, serial=1):
        batch = batch or uuid.uuid4().hex
        (self.root / 'spool/out' / ('%d-%016d-%s.json' % (order, serial, batch))).write_text(json.dumps({'id': batch, 'calls': list(calls)}))
        return batch

    def result(self, batch):
        return json.loads((self.root / 'spool/in' / ('r-%s.json' % batch)).read_text())['results']

    def methods(self):
        return [m for m, _ in self.fake.calls]

    TEXT = {'method': 'sendMessage', 'params': {'text': '<b>Да</b>', 'parse_mode': 'HTML', 'reply_markup': {'inline_keyboard': []}}, 'plain': 'Да', 'quiet': False}

    # ---- presses
    def test_the_press_of_the_owner(self):
        self.fake.updates = [press(7)]
        self.s.listen_once()
        self.assertEqual(json.loads((self.root / 'spool/in/p-7.json').read_text()), {'token': KEY, 'query': '9007'})
        self.assertEqual(self.fake.calls[0][1]['allowed_updates'], ['callback_query'])
        self.assertTrue((self.root / 'spool/alive').exists())
        self.s.listen_once()
        self.assertEqual(self.fake.calls[1][1]['offset'], 8)
        self.assertEqual(self.methods(), ['getUpdates'] * 2)

    def test_everybody_else_is_dropped_without_a_word(self):
        text = {'message': {'message_id': 5, 'from': {'id': OWNER}, 'chat': {'id': OWNER, 'type': 'private'}, 'text': '/start ' + KEY}}
        self.fake.updates = [press(1, who=5), press(2, chat=-100, kind='supergroup'), press(3, who=5, chat=OWNER), press(4, kind='group'), press(5, data='approve 14'), press(6, data=KEY + '\n'), press(7, data=None),
                             press(8, message=None), press(9, **{'from': None}), press(10, **{'from': {'id': str(OWNER)}}), press(11, **{'from': {'id': OWNER, 'is_bot': True}}), press(12, id='../x'), dict(text, update_id=13), {'update_id': 14}, press(15, who=True, chat=True)]
        self.s.listen_once()
        self.assertEqual(self.got(), [])
        self.assertEqual(self.methods(), ['getUpdates'])
        self.assertEqual(self.s.state['offset'], 16)

    def test_a_restart_neither_loses_nor_doubles(self):
        self.fake.updates = [press(20), press(21, id='77')]
        self.s.listen_once()
        self.assertEqual(self.got(), ['p-20.json', 'p-21.json'])
        self.s = self.service()                         # the presses are on the disk, Telegram has not heard that yet
        self.fake.updates.append(press(22))
        self.s.listen_once()
        self.assertEqual(self.fake.calls[-1][1]['offset'], 22)
        self.assertEqual(self.got(), ['p-20.json', 'p-21.json', 'p-22.json'])

    def test_a_restart_before_the_offset_was_kept(self):
        self.fake.updates = [press(20)]
        self.s.listen_once()
        (self.root / 'state.json').unlink()
        self.service().listen_once()
        self.assertEqual(self.got(), ['p-20.json'])      # the same press has the same name

    def test_after_a_quiet_week_lower_numbers_count(self):
        self.fake.updates = [press(900)]
        self.s.listen_once()
        self.s.listen_once()
        self.fake.updates = [press(3)]
        self.s.listen_once()
        self.assertEqual(self.got(), ['p-3.json', 'p-900.json'])

    def test_after_a_long_stop_lower_numbers_count(self):
        self.fake.updates = [press(900)]
        self.s.listen_once()                            # stopped before Telegram said that nothing is left
        kept = json.loads((self.root / 'state.json').read_text())
        (self.root / 'state.json').write_text(json.dumps(dict(kept, offset_at=kept['offset_at'] - 86400)))
        self.fake.updates = [press(3)]
        self.service().listen_once()
        self.assertEqual(self.got(), ['p-3.json', 'p-900.json'])

    def test_the_network_fails(self):
        self.fake.answers['getUpdates'] = [(0, None), (502, b'<html>'), (409, {'ok': False}), (401, {'ok': False}), (200, b'nonsense'), (200, {'ok': True, 'result': {}})]
        seen = []
        for _ in range(6):
            with self.assertRaises(M.Blocked) as e:
                self.s.listen_once()
            seen.append(e.exception.seconds)
        self.assertEqual(seen, [0, 0, 0, 600, 0, 0])
        self.assertFalse((self.root / 'spool/alive').exists())
        self.fake.updates = [press(1)]
        self.s.listen_once()
        self.assertEqual(self.got(), ['p-1.json'])

    # ---- messages
    def test_messages_in_order_to_the_owner_only(self):
        batch = uuid.uuid4().hex
        (self.root / 'spool/out' / (batch + '-0.jpg')).write_bytes(b'\xff\xd8picture')
        self.put({'method': 'sendPhoto', 'params': {'caption': 'Обложка', 'parse_mode': 'HTML', 'chat_id': 5}, 'plain': 'Обложка', 'photo': batch + '-0.jpg', 'quiet': False}, dict(self.TEXT, quiet=True), batch=batch)
        self.assertTrue(self.s.send_once())
        self.assertEqual(self.methods(), ['sendPhoto', 'sendMessage'])
        photo, text = self.fake.calls[0][1], self.fake.calls[1][1]
        self.assertEqual((photo['photo'], photo['chat_id'], photo['disable_notification'], photo['caption']), (b'\xff\xd8picture', str(OWNER), 'false', 'Обложка'))
        self.assertEqual((text['chat_id'], text['disable_notification']), (OWNER, True))
        self.assertEqual(self.result(batch), [{'ok': True, 'message_id': 101}, {'ok': True, 'message_id': 102}])
        self.assertEqual(list((self.root / 'spool/out').iterdir()), [])
        self.assertEqual(self.paused, [M.PACE_S] * 2)
        self.assertFalse(self.s.send_once())

    def test_another_cover_in_a_message(self):
        batch = uuid.uuid4().hex
        (self.root / 'spool/out' / (batch + '-0.jpg')).write_bytes(b'\xff\xd8new')
        self.put({'method': 'editMessageMedia', 'params': {'message_id': 9, 'media': {'type': 'photo', 'caption': 'x', 'parse_mode': 'HTML'}}, 'plain': 'x', 'photo': batch + '-0.jpg'}, batch=batch)
        self.s.send_once()
        p = self.fake.calls[0][1]
        self.assertEqual((json.loads(p['media'])['media'], p['photo'], p['message_id']), ('attach://photo', b'\xff\xd8new', '9'))

    def test_quiet_from_23_to_7_in_berlin(self):
        for hour, quiet in ((21, False), (22, True), (23, True), (5, True), (6, False), (12, False)):      # winter: UTC and one hour
            self.now = 1893456000 + hour * 3600
            self.assertEqual(self.s.quiet(), quiet, hour)
        summer = datetime.datetime(2030, 7, 1, 20, tzinfo=datetime.timezone.utc).timestamp()      # two hours
        for self.now, quiet in ((summer, False), (summer + 3600, True), (summer + 8 * 3600, True), (summer + 9 * 3600, False)):
            self.assertEqual(self.s.quiet(), quiet)
        self.now = summer + 3600
        self.put(self.TEXT)
        self.s.send_once()
        self.assertTrue(self.fake.calls[0][1]['disable_notification'])

    def test_answers_to_a_press_come_first_and_never_hold_anything_up(self):
        batch = self.put(self.TEXT, serial=1)
        self.put({'method': 'answerCallbackQuery', 'params': {'callback_query_id': '5', 'text': 'Вышла.', 'show_alert': False, 'url': 'x'}}, order=0, serial=9)
        self.fake.answers['answerCallbackQuery'] = [(0, None)]
        self.s.send_once()
        self.s.send_once()
        self.assertEqual(self.fake.calls[0], ('answerCallbackQuery', {'callback_query_id': '5', 'text': 'Вышла.', 'show_alert': False}))
        self.assertEqual(self.methods()[1:], ['sendMessage'])
        self.assertEqual(self.got('r-'), ['r-%s.json' % batch])

    def test_telegram_is_away_and_nothing_goes_twice(self):
        self.fake.chat = {}
        batch = self.put(self.TEXT, self.TEXT, self.TEXT)
        self.fake.answers['sendMessage'] = [(200, {'ok': True, 'result': {'message_id': 1}}), (0, None)]
        with self.assertRaises(M.Blocked):
            self.s.send_once()
        self.assertEqual(self.got('r-'), [])
        self.s = self.service()                         # and a restart in between
        self.fake.answers['sendMessage'] = [(429, {'ok': False, 'parameters': {'retry_after': 17}})]
        with self.assertRaises(M.Blocked) as e:
            self.s.send_once()
        self.assertEqual(e.exception.seconds, 17)
        self.s.send_once()
        self.assertEqual([r['message_id'] for r in self.result(batch)], [1, 101, 102])
        self.assertEqual((self.methods().count('sendMessage'), self.methods().count('forwardMessage')), (5, M.MISSES))

    # ---- an answer that is lost after Telegram did its work (the cover of 01.01.2027, 03:15, came twice)
    def cover(self, *more):
        batch = uuid.uuid4().hex
        (self.root / 'spool/out' / (batch + '-0.jpg')).write_bytes(b'\xff\xd8picture')
        return self.put({'method': 'sendPhoto', 'params': {'caption': '<b>Обложка</b> имя', 'parse_mode': 'HTML'}, 'plain': 'Обложка имя', 'photo': batch + '-0.jpg', 'quiet': False}, *more, batch=batch)

    def until_done(self, batch, restart=False):
        for _ in range(6):
            try:
                self.s.send_once()
            except M.Blocked:
                if restart:
                    self.s = self.service()
            if self.got('r-') and 'r-%s.json' % batch in self.got('r-'):
                return [r.get('message_id') for r in self.result(batch)]
        self.fail('not sent')

    def real_chat(self):
        self.fake.chat = {}
        first = self.put(dict(self.TEXT, params=dict(self.TEXT['params'], text='Раньше')), serial=0)
        self.s.send_once()
        self.assertEqual(self.result(first)[0]['message_id'], 101)

    def test_a_lost_answer_makes_no_second_picture_and_no_second_text(self):
        for restart in (False, True):
            self.setUp()
            self.real_chat()
            self.fake.answers = {'sendPhoto': [('lost', None)], 'sendMessage': [('lost', None)]}
            batch = self.cover(self.TEXT, dict(self.TEXT, params=dict(self.TEXT['params'], text='Конец'), plain='Конец'))
            ids = self.until_done(batch, restart)
            self.assertEqual([self.fake.chat[i] for i in ids], [('photo', 'Обложка имя'), ('text', 'Да'), ('text', 'Конец')])
            self.assertEqual(sorted(self.fake.chat), sorted([101, *ids]))                 # nothing twice and no copy left
            self.assertEqual(ids, sorted(ids))
            self.assertEqual((self.methods().count('sendPhoto'), self.methods().count('sendMessage')), (1, 3))
            self.assertTrue(any(0 < p <= M.SETTLE_S and p != M.PACE_S for p in self.paused))

    def test_what_never_arrived_is_sent_again(self):
        self.real_chat()
        self.fake.answers = {'sendPhoto': [(0, None), (502, b'<html>')], 'sendMessage': [(0, None)]}
        ids = self.until_done(self.cover(self.TEXT))
        self.assertEqual(sorted(self.fake.chat), sorted([101, *ids]))
        self.assertEqual([self.fake.chat[i][0] for i in ids], ['photo', 'text'])

    def test_a_message_of_the_pc_in_between_is_not_touched(self):
        self.real_chat()
        self.fake.answers = {'sendPhoto': [('lost', None)], 'sendMessage': [('lost', None)]}
        act = self.fake.act

        def busy(method, p):                             # the PC writes with the same bot right before each of ours
            if method.startswith('send'):
                self.fake.message += 1
                self.fake.chat[self.fake.message] = ('text', 'Итог ночи')
            return act(method, p)
        self.fake.act = busy
        ids = self.until_done(self.cover(self.TEXT))
        self.assertEqual(sorted(v for v in self.fake.chat.values()), sorted([('text', 'Раньше'), ('photo', 'Обложка имя'), ('text', 'Да'), ('text', 'Итог ночи'), ('text', 'Итог ночи')]))
        self.assertEqual([self.fake.chat[i][0] for i in ids], ['photo', 'text'])

    def test_the_search_itself_is_cut_off(self):
        self.real_chat()
        self.fake.answers = {'sendMessage': [('lost', None)], 'forwardMessage': [('lost', None)], 'deleteMessage': [('lost', None)]}
        ids = self.until_done(self.put(self.TEXT))
        self.assertEqual(sorted(self.fake.chat), [101, *ids])

    def test_no_connection_at_all_needs_no_search(self):
        self.real_chat()
        self.s.t._base = 'http://127.0.0.1:9/bot' + TOKEN + '/'
        batch = self.put(self.TEXT)
        with self.assertRaises(M.Blocked) as e:
            self.s.send_once()
        self.assertFalse(e.exception.unsure)
        self.s.t._base = self.fake.url + '/bot' + TOKEN + '/'
        self.assertEqual(self.until_done(batch), [102])
        self.assertNotIn('forwardMessage', self.methods())

    def test_the_connection_breaks_in_the_middle_of_a_removal(self):
        """The second of three removals is done and its answer is lost; the service is stopped there and started again."""
        for cut in ((0, None), ('lost', None)):
            with self.subTest(cut=cut[0]):
                self.fake.chat = {n: ('text', 'part %d' % n) for n in (201, 202, 203, 204)}
                self.fake.calls, batch = [], self.put(*({'method': 'deleteMessage', 'params': {'message_id': n}} for n in (203, 202, 201)))
                self.fake.answers = {'deleteMessage': [(200, {'ok': True, 'result': True}), cut]}
                self.fake.chat.pop(203)
                with self.assertRaises(M.Blocked):
                    self.service().send_once()
                self.assertFalse((self.root / 'spool/in' / ('r-%s.json' % batch)).exists())
                self.assertTrue(self.service().send_once())
                self.assertEqual(self.fake.chat, {204: ('text', 'part 204')})
                results = self.result(batch)
                self.assertEqual([bool(r['ok'] or r.get('gone')) for r in results], [True] * 3)
                self.assertEqual([p['message_id'] for m, p in self.fake.calls], [203, 202, 202, 201])
                self.assertFalse([m for m, _ in self.fake.calls if m.startswith('send')])

    def test_what_is_too_old_to_be_removed_is_made_short(self):
        self.fake.answers = {'deleteMessage': [(400, dict(NO, description=NO['description'] + "message can't be deleted for everyone"))]}
        batch = self.put({'method': 'deleteMessage', 'params': {'message_id': 7}})
        self.service().send_once()
        self.assertEqual(self.result(batch), [{'ok': False, 'code': 400}])
        self.assertEqual(self.methods(), ['deleteMessage'])

    def test_the_row_of_covers_goes_with_the_picture(self):
        """A new picture in the same message keeps its keys: they are in the same call."""
        batch, keys = uuid.uuid4().hex, {'inline_keyboard': [[{'text': '1', 'callback_data': KEY}, {'text': '2 ✓', 'callback_data': KEY}]]}
        (self.root / 'spool/out' / (batch + '-0.jpg')).write_bytes(b'JPEG')
        self.put({'method': 'editMessageMedia', 'photo': batch + '-0.jpg', 'params': {'message_id': 5, 'media': {'type': 'photo', 'caption': 'x', 'parse_mode': 'HTML'}, 'reply_markup': keys}}, batch=batch)
        self.service().send_once()
        (method, p), = self.fake.calls
        self.assertEqual((method, json.loads(p['reply_markup']), p['photo'], json.loads(p['media'])['media']), ('editMessageMedia', keys, b'JPEG', 'attach://photo'))

    def test_the_old_messages_are_named_once(self):
        mine = lambda: [json.loads(p.read_text()) for p in (self.root / 'spool/in').glob('k-*.json')]
        self.put({'method': 'sendMessage', 'params': {'text': 'one'}})
        self.put({'method': 'sendMessage', 'params': {'text': 'two'}}, {'method': 'deleteMessage', 'params': {'message_id': 55}})
        s = self.service()
        while s.send_once():
            pass
        waiting = self.put({'method': 'sendMessage', 'params': {'text': 'three'}}, {'method': 'sendMessage', 'params': {'text': 'four'}})
        self.fake.answers = {'sendMessage': [(200, {'ok': True, 'result': {'message_id': 900}}), (502, b'')]}
        with self.assertRaises(M.Blocked):
            s.send_once()
        self.assertIn(waiting, s.state['done'])
        self.service().remember()
        self.assertEqual(mine(), [{'messages': [101, 102]}])           # not 900: its answer is not with WordPress yet; not 55: not sent from here
        for p in (self.root / 'spool/in').glob('k-*.json'):
            p.unlink()
        self.service().remember()
        self.assertEqual(mine(), [])

    def test_what_telegram_does_not_take(self):
        self.fake.answers = {'sendMessage': [(400, dict(NO, description="Bad Request: can't parse entities"))], 'editMessageText': [(400, dict(NO, description='Bad Request: message is not modified: x')), (400, dict(NO, description='Bad Request: message to edit not found'))],
                             'deleteMessage': [(400, dict(NO, description="Bad Request: message can't be deleted for everyone"))]}
        edit = {'method': 'editMessageText', 'params': {'message_id': 3, 'text': 'x', 'parse_mode': 'HTML'}, 'plain': 'x'}
        batch = self.put(self.TEXT, edit, edit, {'method': 'deleteMessage', 'params': {'message_id': 3}}, {'method': 'getMe', 'params': {}}, {'method': 'sendPhoto', 'params': {}, 'photo': '../../etc/passwd'})
        self.s.send_once()
        self.assertEqual(self.result(batch), [{'ok': True, 'message_id': 101}, {'ok': True}, {'ok': False, 'gone': True, 'code': 400}, {'ok': False, 'code': 400}, {'ok': False, 'code': 0}, {'ok': False, 'code': 0}])
        self.assertEqual(self.methods(), ['sendMessage', 'sendMessage', 'editMessageText', 'editMessageText', 'deleteMessage'])
        self.assertEqual((self.fake.calls[1][1]['text'], 'parse_mode' in self.fake.calls[1][1]), ('Да', False))

    def test_a_broken_file_does_not_stop_the_next(self):
        (self.root / 'spool/out' / ('1-%016d-%s.json' % (1, '0' * 32))).write_text('{')
        (self.root / 'spool/out/other.txt').write_text('x')
        batch = self.put(self.TEXT)
        self.assertTrue(self.s.send_once() and self.s.send_once())
        self.assertEqual(len(self.result(batch)), 1)

    def test_both_sides_run_and_stop(self):
        s = M.Service(self.s.t, OWNER, self.root / 'spool', self.root / 'state.json', lambda: self.now)
        self.fake.answers['getUpdates'] = [(0, None)]
        t = threading.Thread(target=s.run)
        t.start()
        self.fake.updates = [press(4)]
        batch = self.put(self.TEXT)
        for _ in range(100):
            if self.got() and self.got('r-'):
                break
            time.sleep(0.1)
        s.closing.set()
        t.join(10)
        self.assertFalse(t.is_alive())
        self.assertEqual((self.got(), len(self.result(batch))), (['p-4.json'], 1))
        self.assertIn('listener: no connection', self.words.getvalue())

    # ---- the secret
    def test_the_secret_file(self):
        p = self.root / 'env'
        for text, want in (('TELEGRAM_BOT_TOKEN=\nTELEGRAM_CHAT_ID=\n', None), ('# x\nTELEGRAM_BOT_TOKEN=%s\nTELEGRAM_CHAT_ID=4242\n' % TOKEN, (TOKEN, OWNER))):
            p.write_text(text)
            p.chmod(0o600)
            self.assertEqual(M.credentials(p), want)
        p.chmod(0o640)
        with self.assertRaises(ValueError):
            M.credentials(p)
        p.chmod(0o600)
        for chat in ('-1001', '', '0', 'x'):                  # a group is not the owner
            p.write_text('TELEGRAM_BOT_TOKEN=%s\nTELEGRAM_CHAT_ID=%s\n' % (TOKEN, chat))
            with self.assertRaises(ValueError):
                M.credentials(p)
        link = self.root / 'link'
        link.symlink_to(p)
        with self.assertRaises(ValueError):
            M.credentials(link)

    def test_only_this_program_asks_for_updates(self):
        found = [str(p.relative_to(R)) for d in ('ops', 'wp-content', 'tools') for p in (R / d).rglob('*') if p.suffix in ('.py', '.php', '.sh', '.mjs') and 'node_modules' not in p.parts and re.search(r'getUpdates|setWebhook', p.read_text(encoding='utf-8', errors='ignore'))]
        self.assertEqual(found, ['ops/content-c2/telegram_approval.py'])
        self.assertTrue(M.API == 'https://api.telegram.org' and M.NoRedirect().redirect_request(None, None, None, None, None, None) is None)


if __name__ == '__main__':
    unittest.main()
