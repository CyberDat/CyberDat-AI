"""The Russian text for the owner: what code compares, the second try, the channel tr-1, its place in the night, the old message.
Synthetic companies only; a fake model, a fake server, no network."""
import http.server
import json
import threading
import unittest
import uuid
from unittest import mock

from helpers import cycle_input
from test_night import ARTICLE, HOUR, NIGHT, Base, at
from c2worker import translate
from c2worker.article import PipelineFailed
from c2worker.russian import Wire
from c2worker.schemas import Schemas
from c2worker.transport import ApiError, Transport, TransportError
from c2worker.vault import Secret

NAMES = ['Norvane Gate', 'Norvane']


def piece(text, kind='text', n=1):
    return {'id': 'b%d.0' % n, 'kind': kind, 'text': text}


def faults(en, ru, kind='text', names=NAMES):
    return translate.wrong(piece(en, kind), ru, names)


class Compared(unittest.TestCase):
    def good(self, en, ru, kind='text'):
        self.assertEqual(faults(en, ru, kind), [], ru)

    def bad(self, en, ru, word, kind='text'):
        got = faults(en, ru, kind)
        self.assertTrue(any(word in x for x in got), (ru, got))

    def test_a_faithful_translation(self):
        self.good('On 10 December 2026, CISA listed CVE-2026-12345 in its catalog. Norvane Gate 8.0.3 closes the hole.',
                  '10 декабря 2026 года CISA внесла CVE-2026-12345 в свой каталог. Norvane Gate 8.0.3 закрывает уязвимость.')
        self.good('The company says it did not lose data of its three customers.', 'Компания утверждает, что не потеряла данные трёх своих клиентов.')
        self.good('An AI model answers in 40% of the cases, for $2 per 1,000,000 tokens.', 'ИИ-модель отвечает в 40% случаев, цена $2 за 1000000 токенов.')
        self.good('Attackers send HTTP requests to `/admin/setup.php` without an account.', 'Атакующие отправляют HTTP-запросы на /admin/setup.php без учётной записи.')
        self.good('US federal agencies have until 13 December 2026.', 'У федеральных ведомств США есть время до 13 декабря 2026 года.')
        self.good('Released on 2026-12-27.', 'Вышла 27 декабря 2026 года.')
        self.good('It was found on December 3, 2026.', 'Её нашли 3 декабря 2026 года.')
        self.good('Seven labs joined.', 'Присоединились 7 лабораторий.')

    def test_numbers_and_versions(self):
        en = 'Update Norvane Gate to 8.0.3 or 7.6.9 now, the score is 9.8.'
        self.bad(en, 'Обновите Norvane Gate до 8.0.3 или 7.6.8, оценка 9.8.', '7.6.9')
        self.bad(en, 'Обновите Norvane Gate до 8.0.3, оценка 9.8.', '7.6.9')
        self.bad(en, 'Обновите Norvane Gate до 8.0.3 или 7.6.9, оценка 9.8, срок 5 дней.', '“5”')
        self.bad(en, 'Обновите Norvane Gate до 8.0.3 или 7.6.9, оценка 9,8.', '9.8')
        self.bad('It hits three products of the vendor.', 'Она затрагивает продукты производителя.', 'three')

    def test_cve_and_commands(self):
        self.bad('It is CVE-2026-12345.', 'Это CVE-2026-12346.', 'CVE-2026-12345')
        self.bad('Run `ngctl --reset-keys` on the device.', 'Выполните ngctl --сброс-ключей на устройстве.', 'ngctl --reset-keys')

    def test_dates(self):
        en = 'The attacks began on 3 May 2026.'
        self.good(en, 'Атаки начались 3 мая 2026 года.')
        self.bad(en, 'Атаки начались 3 марта 2026 года.', '2026-05-03')
        self.bad(en, 'Атаки начались 4 мая 2026 года.', '2026-05-03')
        self.bad('It was found in March.', 'Её нашли недавно.', 'March')
        self.good('The flaw may give access.', 'Уязвимость может дать доступ.')

    def test_names(self):
        self.bad('Norvane Gate asks for a password.', 'Шлюз Норвейн запрашивает пароль.', 'Norvane Gate')
        self.bad('The PAN-OS firewall drops it.', 'Межсетевой экран отбрасывает его.', 'PAN-OS')
        self.bad('The gateway drops it.', 'Шлюз Palo Alto отбрасывает его.', 'Palo')
        self.assertIn('Perl', translate.common_names(['The flaw runs code written in Perl on the server.']))
        self.assertIn('Known Exploited Vulnerabilities', translate.common_names(['It is in the Known Exploited Vulnerabilities list.', 'It was exploited.']))
        self.assertNotIn('Attackers', translate.common_names(['Now: Attackers wait. The attackers reach it.']))

    def test_a_lost_not_a_lost_part_and_no_translation(self):
        self.bad('The vendor does not say who is behind the attacks.', 'Производитель говорит, кто стоит за атаками.', 'negation')
        en = 'The attacker sends a crafted request to the server. The server trusts it and runs the command. The attacker then reads the database.'
        self.bad(en, 'Атакующий отправляет запрос на сервер.', 'missing')
        self.bad(en, en, 'not translated')
        self.bad(en, '', 'empty')

    def test_latin_words_in_the_form_russian_gives_them(self):
        self.good('The program uses privileged APIs of Norvane Gate.', 'Программа использует привилегированные API в Norvane Gate.')
        self.good('Halden-hosted sites are safe.', 'Сайты на хостинге Halden в безопасности.')
        self.good('This gives root-level access to the device.', 'Это даёт доступ root к устройству.')
        self.good('They send the x-gate (a name) -inner header to it.', 'Они отправляют в него заголовок x-gate-inner (имя).')
        self.bad('The program uses an interface.', 'Программа использует API.', '“API” is not')
        self.bad('Root-level access is open.', 'Доступ admin открыт.', '“admin” is not')
        self.bad('Halden-hosted sites are safe.', 'Сайты на хостинге Larch-hosted в безопасности.', '“Larch-hosted” is not')
        self.bad('They keep backups there.', 'Там они хранят Backup.', '“Backup” is not')
        self.bad('Norvane Gate has 3 APIs.', 'У Norvane Gate 4 API.', '“4” is not')             # everything else is compared as before

    def test_a_version_in_front_of_a_colon_is_no_key_of_a_piece(self):
        self.good('Fixed are 10.6.24 and 12.0.1: install yours.[2]', 'Исправлены 10.6.24 и 12.0.1: установите свою.[2]')
        for left in ('p3: Уязвимость закрыта.', 'Уязвимость b14.0: закрыта.'):
            self.bad('The hole is closed.', left, 'no Russian text')

    def test_a_short_value_may_stay(self):
        self.good('Carbon and Neon', 'Carbon и Neon', 'fact')

    def test_the_full_stop_of_a_title(self):
        self.assertEqual(translate.tidy(piece('A flaw in Gate', 'title'), ' **Уязвимость в Gate.** '), 'Уязвимость в Gate')


class Pen:
    """A model with prepared answers."""

    def __init__(self, first, again=None):
        self.first, self.again, self.asked = first, again or {}, []

    def json(self, _stage, question, _limit, shape, heat=0.0, turn=0):
        self.asked.append(question)
        return {k: self.first.pop(0) for k in shape['properties']}

    def text(self, _stage, question, _limit, heat=0.0, turn=0):
        self.asked.append(question)
        return next((ru for en, ru in self.again.items() if 'PIECE:\n' + en in question), '')

    def save(self):
        pass


class Pieces(unittest.TestCase):
    EN = [piece('Norvane Gate skips a check', 'title', 1), piece('The fix is 8.0.3.', 'text', 2), piece('Turn off the web access.', 'item', 3)]

    def test_only_the_wrong_piece_is_asked_again(self):
        pen = Pen(['Norvane Gate пропускает проверку', 'Исправление: 8.0.4.', 'Отключите веб-доступ.'], {'The fix is 8.0.3.': 'Исправление вышло в 8.0.3.'})
        ru, report = translate.run(pen, self.EN, NAMES)
        self.assertEqual(ru, {'b1.0': 'Norvane Gate пропускает проверку', 'b2.0': 'Исправление вышло в 8.0.3.', 'b3.0': 'Отключите веб-доступ.'})
        self.assertEqual((len(pen.asked), [r['try'] for r in report]), (2, [1]))
        self.assertIn('8.0.3', pen.asked[1].split('What is wrong:')[1])

    def test_wrong_twice_stays_english(self):
        pen = Pen(['Norvane Gate пропускает проверку', 'Исправление: 8.0.4.', 'Отключите веб-доступ.'], {'The fix is 8.0.3.': 'Исправление: 8.0.5.'})
        ru, report = translate.run(pen, self.EN, NAMES)
        self.assertEqual((ru['b2.0'], ru['b3.0'], [r['try'] for r in report]), (None, 'Отключите веб-доступ.', [1, 2]))

    def test_no_piece_gets_lost_in_a_long_article(self):
        many = [piece('Norvane Gate has the setting number %d. %s' % (n, 'It is on. ' * 20), 'text', n) for n in range(1, 30)]
        groups = translate.batches(many)
        self.assertEqual([p for g in groups for p in g], many)
        self.assertGreater(len(groups), 3)
        pen = Pen(['Настройка номер %d в Norvane Gate. %s' % (n, 'Она включена. ' * 20) for n in range(1, 30)])
        ru, report = translate.run(pen, many, NAMES)
        self.assertEqual((sorted(ru), report), (sorted(p['id'] for p in many), []))
        self.assertIn('are translated like this', pen.asked[1])


class Answers(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        s = self.server
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        s.seen.append((self.path, self.headers['X-CyberDat-Protocol'], body))
        status, answer = s.answers.pop(0)
        raw = json.dumps(dict({'request_id': body['request_id'], 'protocol': 'tr-1'}, **answer)).encode()
        self.send_response(status)
        self.send_header('X-CyberDat-Protocol', 'tr-1' if status != 426 else '2.5')
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


TASK = {'job_id': 1, 'version': 1, 'texts_sha256': 'a' * 64, 'names': NAMES, 'texts': Pieces.EN}


class Channel(unittest.TestCase):
    def setUp(self):
        self.server = http.server.HTTPServer(('127.0.0.1', 0), Answers)
        self.server.seen, self.server.answers = [], []
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.wire = Wire(Transport('local-mock', 'http://127.0.0.1:%d' % self.server.server_port, 'pc', str(uuid.uuid4()), Secret('0' * 64), 'worker', Secret('p' * 24), Schemas(revision='2.5'),
                                   sleep=lambda s: None, protocol='2.5'), 'abc')

    def test_claim_and_complete(self):
        self.server.answers = [(200, {'task': TASK, 'reason': None, 'telegram': True}), (200, {'kept': True}), (200, {'telegram': True}), (200, {'task': None, 'reason': 'nothing_waiting'})]
        self.assertEqual(self.wire.claim(1)[0], TASK)
        self.wire.complete(TASK, {'b1.0': 'Да', 'b2.0': None}, 'gemma4:31b')
        self.assertTrue(self.wire.tells(1))
        self.assertEqual(self.wire.claim(), (None, 'nothing_waiting'))
        seen = self.server.seen
        self.assertEqual([(p.rsplit('/', 1)[1], x) for p, x, _b in seen], [('claim', 'tr-1'), ('complete', 'tr-1'), ('status', 'tr-1'), ('claim', 'tr-1')])
        self.assertEqual((seen[1][2]['texts'], seen[1][2]['english'], seen[1][2]['texts_sha256']), ({'b1.0': 'Да'}, ['b2.0'], 'a' * 64))

    def test_a_server_that_does_not_know_it(self):
        self.server.answers = [(426, {'error': {'code': 'UNSUPPORTED_PROTOCOL', 'message': 'x'}})]
        with self.assertRaises(ApiError) as e:
            self.wire.claim()
        self.assertEqual(e.exception.code, 'UNSUPPORTED_PROTOCOL')

    def test_an_answer_of_another_shape(self):
        for task in ({'job_id': 'one'}, dict(TASK, texts=[]), dict(TASK, texts=[{'id': 1}])):
            self.server.answers = [(200, {'task': task})]
            with self.assertRaises(TransportError):
                self.wire.claim()


class Server:
    """The side of tr-1 the night talks to."""

    def __init__(self, waiting=(), telegram=True, fault=None):
        self.waiting, self.telegram, self.fault, self.asked, self.done = list(waiting), telegram, fault, [], []

    def claim(self, job=None):
        self.asked.append(job)
        if self.fault:
            raise self.fault
        if job is None and not self.waiting:
            return None, 'nothing_waiting'
        return dict(TASK, job_id=job or self.waiting.pop(0)), ''

    def complete(self, task, ru, model):
        self.done.append(task['job_id'])
        return {'kept': True}

    def tells(self, job):
        if self.fault:
            raise self.fault
        return self.telegram


class InTheNight(Base):
    def with_server(self, start, server, **kw):
        self.make(start, **kw)
        self.server = self.r.russian.wire = server
        self.ran = []

        def run(model, texts, names):
            self.ran.append(self.clock.t)
            return {t['id']: 'Да' for t in texts}, []
        p = mock.patch.object(translate, 'run', run)
        p.start()
        self.addCleanup(p.stop)

    def test_the_new_article_first_then_ten_that_wait(self):
        self.with_server(NIGHT, Server(range(101, 120)), jobs=(1, 2))
        self.assertEqual(self.go(60), (ARTICLE + ['translate']) * 2 + ['translate'] * 10)
        self.assertEqual(self.server.done, [1, 2] + list(range(101, 111)))
        self.env.mock.add_job(cycle_input(3))
        self.assertEqual(self.go(HOUR), ARTICLE + ['translate'])          # the ten of this night are used up
        self.assertEqual(self.state()['translated'], 10)
        self.clock.t = at('2027-01-20', '10:00')
        self.assertEqual((self.go(HOUR, step=300), self.freed), ([], 1))
        self.clock.t = at('2027-01-21')
        self.assertEqual(self.go(60), ['translate'] * 9)

    def test_a_new_topic_comes_before_the_waiting_ones(self):
        self.with_server(NIGHT, Server(range(101, 130)), jobs=())
        real = self.server.complete

        def slow(*a):
            self.clock.t += 8 * 60
            if len(self.server.done) == 1:
                self.env.mock.add_job(cycle_input(3))
            return real(*a)
        self.server.complete = slow
        self.go(40 * 60)
        self.assertEqual(self.server.done[:4], [101, 102, 3, 103])

    def test_the_owner_at_the_pc(self):
        self.with_server(NIGHT, Server([101, 102]), jobs=())
        real = self.server.complete

        def came(*a):
            self.there.why = 'input'
            return real(*a)
        self.server.complete = came
        self.assertEqual(self.go(30 * 60), ['translate'])                # not one more while they are there, and the video card is free
        self.assertEqual(self.freed, 1)
        self.there.why = None
        self.assertEqual(self.go(HOUR), ['translate'])

    def test_a_server_without_translations_changes_nothing(self):
        self.with_server(NIGHT, Server(fault=ApiError(426, 'UNSUPPORTED_PROTOCOL')), jobs=(1,))
        self.assertEqual(self.go(), ARTICLE)
        self.assertEqual((len(self.bot.sent), self.ran), (1, []))         # the message of the PC as before
        self.assertIn('Черновик готов', self.bot.sent[0])
        self.go(2 * HOUR, step=300)
        self.assertLessEqual(len(self.server.asked), 4)                   # once for the article, then once an hour

    def test_the_server_away_or_a_model_that_fails(self):
        self.with_server(NIGHT, Server(), jobs=(1, 2))
        with mock.patch.object(translate, 'run', side_effect=PipelineFailed('MODEL_UNAVAILABLE', 'draft', True, {})):
            self.assertEqual(self.go(), ARTICLE * 2)
        self.assertEqual([self.env.mock.jobs[n]['state'] for n in (1, 2)], ['draft_ready'] * 2)
        self.server.fault = TransportError('TRANSPORT')
        self.env.mock.add_job(cycle_input(3))
        self.assertEqual(self.go(HOUR), ARTICLE)
        self.assertNotIn('Ошибка', ' '.join(self.bot.sent))

    def test_the_old_message_is_left_out_when_the_server_sends(self):
        self.with_server(NIGHT, Server(), jobs=(1,))
        self.go()
        self.assertEqual(self.bot.sent, [])
        self.clock.t = at('2027-01-20', '10:00')
        self.go()
        self.assertEqual(len(self.bot.sent), 1)                           # the one of the morning
        self.assertIn('Cybersecurity — 1', self.bot.sent[0])

    def test_the_old_message_stays_without_pictures_or_with_telegram_off(self):
        self.with_server(NIGHT, Server(), jobs=(1,))
        self.r.illustrator.fail = True                                    # no cover, so the server sends nothing
        self.go()
        self.assertIn('Черновик готов', self.bot.sent[0])
        self.r.illustrator.fail, self.server.telegram = False, False
        self.env.mock.add_job(cycle_input(2))
        self.go(15 * 60)
        self.assertEqual(sum('Черновик готов' in t for t in self.bot.sent), 2)

    def test_past_ten_the_article_of_the_night_still_gets_it(self):
        self.with_server(at('2027-01-20', '09:59'), Server([101]), jobs=(1,))
        self.assertEqual(self.n.tick(), 'claim')
        self.clock.t += 120
        self.assertEqual(self.go(HOUR), ARTICLE[1:] + ['translate'])
        self.assertEqual((self.server.done, self.freed), ([1], 1))

    def test_not_twice_after_a_restart(self):
        self.with_server(NIGHT, Server(), jobs=(1,))
        self.go()
        server = self.server
        self.start(self.env.store)
        self.r.russian.wire = server
        self.assertEqual((self.go(), server.done), ([], [1]))

    def test_serve_that_stops_drops_it(self):
        self.with_server(NIGHT, Server(), jobs=())
        from c2worker.russian import Closing
        cancel = Closing(self.r)
        self.assertFalse(cancel.is_set())
        self.r.closing = True
        self.assertTrue(cancel.is_set())


if __name__ == '__main__':
    unittest.main()
