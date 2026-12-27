"""The AI lab (lab.py): nothing is deleted before its copy is in the archive, no secret gets there, exam sources never train."""
import json
import logging
import re
import unittest
from pathlib import Path
from unittest import mock

import helpers as h
from c2worker import lab, lab_collect, rejects, stepapi

SHA = 'a' * 64
T0 = 1_797_000_000
DAY = 86400


def an_input(cve='CVE-2026-1000', *urls):
    return {'job_id': 7, 'brief': {'covered_cves': [cve]}, 'evidence_snapshot': {
        'topic': {'kind': 'cve', 'subject_key': cve},
        'sources': [{'url': u, 'role': 'vendor'} for u in ('https://nvd.nist.gov/vuln/detail/' + cve, *urls)]}}


def cve_of(exam):
    return next(c for c in ('CVE-2026-%d' % n for n in range(1000, 2000)) if lab.is_exam(lab.source_hash('cve:' + c)) is exam)


class Base(unittest.TestCase):
    def setUp(self):
        self.now = [float(T0)]
        self.store = h.make_store(clock=lambda: self.now[0])
        self.lab = self.store.lab

    def claim(self, cve, *urls, sha=SHA, attempt=1):
        job = {'input': an_input(cve, *urls), 'input_sha256': sha, 'lease': {'attempt': attempt, 'lease_id': 'x', 'lease_token': 't' * 40}}
        stepapi.keep_job_copy(self.store, job)
        return job

    def answer(self, text='An answer.', sha=SHA, model='gemma4:31b', **more):
        return self.store.journal(7, 1, 1, 'draft', dict({'job_id': 7, 'input_sha256': sha, 'model': model, 'stage': 'draft',
                                                         'messages': [{'role': 'user', 'content': 'Write.'}], 'raw_response': text}, **more))

    def archived(self, kind='journal'):
        return {p.name: json.loads(p.read_text('utf-8')) for p in sorted((self.lab.root / 'worker' / kind).glob('*.json'))}


class BeforeDeletion(Base):
    def test_a_record_is_archived_readable_with_labels_then_deleted(self):
        self.claim(cve_of(False))
        name = self.answer()
        self.now[0] += 30 * DAY
        self.assertEqual(self.store.cleanup_journal(), 2)
        self.assertEqual(list((self.store.root / 'journal').iterdir()), [])
        got = self.archived()[name.replace('.bin', '.json')]
        self.assertEqual(got['record']['raw_response'], 'An answer.')
        label = got['labels']
        self.assertEqual((label['job_id'], label['attempt'], label['author'], label['model']), (7, 1, 'gemma', 'gemma4:31b'))
        self.assertEqual((label['training'], label['why_not'], label['exam']), (True, None, False))
        self.assertEqual(label['source_sha256'], lab.source_hash('cve:' + cve_of(False)))
        self.assertRegex(label['writer_version'], r'^[0-9a-f]{40}|^src-')
        self.assertEqual(label['not_for_training'], ['messages'])

    def test_without_its_copy_nothing_is_deleted_and_the_log_gets_one_line(self):
        self.claim(cve_of(False))
        self.answer()
        self.now[0] += 30 * DAY
        with mock.patch('c2worker.storage._atomic_write', side_effect=OSError('disk')), \
                self.assertLogs('c2worker', logging.WARNING) as logs:
            self.assertEqual(self.store.cleanup_journal(), 0)
            self.assertEqual(self.store.cleanup_journal(), 0)        # the same trouble again is no new line
        self.assertEqual(len(logs.output), 1)
        self.assertIn('kept=2', logs.output[0])
        self.assertEqual(len(list((self.store.root / 'journal').iterdir())), 2)
        self.assertEqual(self.store.cleanup_journal(), 2)            # the disk is back

    def test_a_damaged_record_stays_and_the_others_go(self):
        bad = self.store.root / 'journal' / ('%010d-7-a1-c2-draft.bin' % T0)
        bad.write_bytes(b'damaged')
        self.answer()
        self.now[0] += 30 * DAY
        with self.assertLogs('c2worker', logging.WARNING):
            self.assertEqual(self.store.cleanup_journal(), 1)
        self.assertTrue(bad.exists())

    def test_an_archive_in_a_repository_or_in_onedrive_is_refused(self):
        for sub in ('repo/lab', 'OneDrive - Home/lab'):
            root = self.store.root / sub
            root.parent.mkdir(parents=True)
            (self.store.root / 'repo' / '.git').mkdir(exist_ok=True, parents=True)
            with self.assertRaises(lab.LabError):
                lab.Lab(self.store.root, None, self.store.acl, root).ready()
            self.assertFalse(root.exists())

    def test_refused_drafts_after_7_days(self):
        self.claim(cve_of(False))
        rs = rejects.RejectStore(self.store.root, lambda: self.now[0], self.lab)
        rs.save(7, 1, 'repair', 'X', [], {'hook': 'A draft.'}, {'input_sha256': SHA})
        self.now[0] += 7 * DAY
        self.assertEqual(rejects.RejectStore(self.store.root, lambda: self.now[0]).cleanup(), 0)      # no archive: nothing goes
        self.assertEqual(rs.cleanup(), 1)
        (got,) = self.archived('rejected').values()
        self.assertEqual(got['record']['document'], {'hook': 'A draft.'})
        self.assertEqual(got['labels']['source'], 'cve:' + cve_of(False))

    def test_requests_the_server_refused_and_answers_of_unfinished_articles(self):
        self.claim(cve_of(False))
        self.store.put_pending('complete', {'identity': {'job_id': 7, 'attempt': 1, 'input_sha256': SHA, 'lease_token': 's3cret' * 8},
                                            'result': {'document': {'hook': 'x'}}})
        self.store.set_pending_aside()
        self.store.put_answers(SHA, {'q1': ['An answer.', {}, 1, 2, 3]})
        with mock.patch.object(self.store, 'clock', lambda: self.now[0] + 9e8):
            self.store.cleanup_journal()
        self.assertEqual([p for p in (self.store.root / 'spool').iterdir()], [])
        got = self.archived('spool')
        self.assertEqual(len(got), 2)
        self.assertNotIn('s3cret', json.dumps(got))
        self.assertEqual({x['labels']['source'] for x in got.values()}, {'cve:' + cve_of(False)})

    def test_the_same_record_twice_is_one_file_and_keeps_its_first_labels(self):
        name = self.answer()
        p = self.store.root / 'journal' / name
        self.lab.keep('journal', p, self.store.read_journal(name), judged_by=('claude',))
        self.now[0] += 30 * DAY
        self.assertEqual(self.store.cleanup_journal(), 1)
        (got,) = self.archived().values()
        self.assertEqual(got['labels']['why_not'], 'judged by claude')

    def test_another_content_under_the_same_name_does_not_overwrite(self):
        for text in 'abc':
            self.lab.put('worker/journal/x.json', {'text': text}, {})
        self.assertEqual([x['record']['text'] for x in self.archived().values()], ['a', 'b', 'c'])


class Labels(Base):
    def test_one_source_in_ten_and_the_same_group_for_every_version(self):
        n = sum(lab.is_exam(lab.source_hash('cve:CVE-2026-%d' % i)) for i in range(10000, 20000))
        self.assertTrue(900 < n < 1100, n)
        cve = cve_of(True)
        keys = {lab.source_key(u) for u in (
            'https://nvd.nist.gov/vuln/detail/' + cve, 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=' + cve,
            'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/1xxx/%s.json' % cve, 'https://vendor.example/' + cve.lower())}
        self.assertEqual(keys, {'cve:' + cve})
        self.assertEqual({lab.source_key(u) for u in ('https://www.Vendor.example/a/?utm_source=x#top', 'http://vendor.example/a')},
                         {'url:vendor.example/a'})

    def test_an_exam_source_never_trains_in_any_version(self):
        exam, other = cve_of(True), cve_of(False)
        for attempt, sha, inp in ((1, 'b' * 64, exam), (2, 'c' * 64, exam)):
            self.claim(inp, 'https://vendor.example/%d' % attempt, sha=sha, attempt=attempt)
            self.now[0] += 60
            self.answer(sha=sha)
            self.now[0] += 60
        # an article that only also uses the exam source
        self.claim(other, 'https://nvd.nist.gov/vuln/detail/' + exam, sha='d' * 64)
        self.answer(sha='d' * 64)
        self.now[0] += 31 * DAY
        self.store.cleanup_journal()
        got = [x['labels'] for x in self.archived().values()]
        self.assertEqual(len(got), 6)
        self.assertEqual({(x['exam'], x['training'], x['why_not']) for x in got}, {(True, False, 'exam source')})

    def test_who_wrote_it_decides(self):
        key = ['cve:' + cve_of(False)]
        for author, judged, ok in (('gemma', (), True), ('code', (), True), ('owner', (), True), ('claude', (), False), ('codex', (), False),
                                   ('unknown', (), False), ('gemma', ('claude',), False), ('owner', ('codex',), False)):
            self.assertIs(lab.labels(author, key, judged_by=judged)['training'], ok, (author, judged))
        self.assertEqual(lab.labels('gemma')['why_not'], 'source not known')
        with self.assertRaises(lab.LabError):
            lab.labels('somebody')
        self.assertEqual((lab.author_of('gemma4:31b'), lab.author_of('qwen3.8:27b'), lab.author_of('gpt-oss:20b')), ('gemma', 'unknown', 'unknown'))

    def test_no_answer_is_no_text_to_learn_from(self):
        self.claim(cve_of(False))
        name = self.answer(text=None, outcome='unavailable')
        self.now[0] += 30 * DAY
        self.store.cleanup_journal()
        self.assertEqual(self.archived()[name.replace('.bin', '.json')]['labels']['why_not'], 'no text')

    def test_our_background_texts_are_no_sources(self):
        inp = an_input('CVE-2026-1000')
        inp['evidence_snapshot']['sources'].append({'url': 'https://cyberdat.example/context', 'role': 'cyberdat_context'})
        self.assertEqual(lab.sources_of(inp), ['cve:CVE-2026-1000'])


class Secrets(unittest.TestCase):
    def test_tokens_keys_and_passwords_are_cut_and_counters_stay(self):
        value = {'lease_token': 'a' * 43, 'password': 'hunter2', 'api_key': 'k' * 20, 'Authorization': 'Basic Zm9vOmJhcg==',
                 'input_tokens': 12, 'subject_key': 'CVE-2026-1', 'context_key': 'drupal',
                 'text': ['Bearer ' + 'b' * 40, 'bot 123456789:AA' + 'x' * 33, 'ghp_' + 'c' * 36, 'The password is changed by the attacker.',
                          '{"stepToken": "%s"}' % ('d' * 64)]}
        got = lab.cut_secrets(value)
        self.assertEqual([got[k] for k in ('lease_token', 'password', 'api_key', 'Authorization')], [lab.CUT] * 4)
        self.assertEqual((got['input_tokens'], got['subject_key'], got['context_key']), (12, 'CVE-2026-1', 'drupal'))
        self.assertEqual(got['text'], [lab.CUT, 'bot ' + lab.CUT, lab.CUT, 'The password is changed by the attacker.',
                                       '{"stepToken": "%s"}' % lab.CUT])


class Collect(Base):
    def test_records_and_old_material_are_copied_and_only_read(self):
        self.claim(cve_of(False))
        self.answer()
        old = self.store.root / 'c2-old'
        (old / 'drafts').mkdir(parents=True)
        (old / 'REPORT.md').write_text('Judged. Bearer ' + 'z' * 40, 'utf-8')
        (old / 'drafts' / 'job-1.md').write_text('A draft.', 'utf-8')
        (old / 'x.bin').write_bytes((next((self.store.root / 'journal').glob('*draft.bin'))).read_bytes())
        before = {p: p.read_bytes() for p in self.store.root.rglob('*') if p.is_file()}
        root = self.store.root / 'archive'
        run = lambda: list(lab_collect.collect(root, self.store.root, [old], ['C:/sealed/list.json'], cipher=self.store.cipher,   # noqa: E731
                                               acl=self.store.acl))
        self.assertEqual(run(), ['records of the worker: 2 of 2', 'old material: 3 files'])
        files = sorted(p for p in root.rglob('*') if p.is_file())
        self.assertEqual(run()[0], 'records of the worker: 2 of 2')
        self.assertEqual(sorted(p for p in root.rglob('*') if p.is_file()), files)
        self.assertEqual({p: p.read_bytes() for p in before}, before)
        marks = [json.loads(x) for x in (root / 'materials' / 'labels.jsonl').read_text('utf-8').splitlines()]
        self.assertEqual({m['labels']['training'] for m in marks}, {False})
        self.assertEqual({m['path']: m['labels']['author'] for m in marks},
                         {'c2-old/REPORT.md': 'claude', 'c2-old/drafts/job-1.md': 'gemma', 'c2-old/x.bin.json': 'gemma'})
        self.assertNotIn('zzzz', (root / 'materials' / 'c2-old' / 'REPORT.md').read_text('utf-8'))
        self.assertEqual(json.loads((root / 'sealed.jsonl').read_text('utf-8'))['opened'], False)
        text = lab.report(root)
        self.assertIn('Записей воркера: 2', text)
        self.assertIn('Можно в обучение: 0', text)               # job 7 was a pilot: judged
        self.assertTrue(re.search(r'Занято: [0-9.]+ МБ', text))


class HowAJobEnded(Base):
    def test_the_sent_article_is_kept_with_its_version(self):
        job = self.claim(cve_of(False))
        rec = {'job': job, 'outcome': ['complete', {'identity': {'lease_token': 'q' * 40}, 'result': {
            'document': {'hook': 'Sent.'}, 'provenance': {'model': 'gemma4:31b'}}}]}
        stepapi.keep_result(self.store, rec, {'route': 'complete', 'version': 3, 'server_state': 'draft_ready', 'server_code': None})
        self.now[0] += 30 * DAY
        self.store.cleanup_journal()
        (got,) = [x for n, x in self.archived().items() if 'result' in n]
        self.assertEqual((got['labels']['version'], got['labels']['author'], got['labels']['training']), (3, 'gemma', True))
        self.assertEqual(got['record']['document'], {'hook': 'Sent.'})
        self.assertNotIn('qqqq', json.dumps(got))


if __name__ == '__main__':
    unittest.main()
