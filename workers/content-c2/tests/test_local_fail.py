"""Pilot 4 fixes: every local FAIL names field + rule + message and keeps the rejected draft 7 days; #16 (cover hook over
its schema limit) and #17 (command from the approved notes read as one unknown name) repaired without a model call
inside the three contract calls; check levels (BLOCK / WARN / KNOWN), the common-terms dictionary and the weekly
statistics. Fixtures: the contract's Azure (brief) and Xen (explained) jobs, pilot 4 Drupal #14 and Exchange #17."""
import copy
import importlib.util
import json
import logging
import secrets
import threading
import time
import unittest
from pathlib import Path

import helpers as h
from c2worker import article, checklevels, facts, rejects, telegram, validate
from c2worker.article import Pipeline, PipelineFailed
from c2worker.worker import LOCAL_CHECK_TRUE

# historical-* (DERIVATION-v3): public worker regressions from the 2.3 pilot, not current snapshots
FIX = Path(__file__).with_name('fixtures') / 'pilot4'
REF_PATH = Path(__file__).resolve().parents[3] / 'tests' / 'content-c2-contract-v31' / 'reference.py'
BRIEF_DOC = h.BRIEF_CYCLE['complete']['result']['document']
TERMS = checklevels.load_terms()


def pilot_job(name):
    job = json.loads(Path(FIX, name + '.job.json').read_text(encoding='utf-8'))
    job['lease']['lease_token'] = secrets.token_hex(32)       # never stored in the fixture
    return job


def answers(name):
    return json.loads(Path(FIX, name + '.answers.json').read_text(encoding='utf-8'))['answers']


# The reference hashes the context files byte-exactly (LF, as on the Ubuntu cross-check job). On a CRLF checkout (the
# Windows worker job) only that hash step is replaced by the worker's own context integrity check; every other rule of
# the reference still runs.
LF_CHECKOUT = b'\r\n' not in Path(h.SCHEMAS.dir, 'contexts', 'registry.json').read_bytes()


def reference():
    spec = importlib.util.spec_from_file_location('c2_reference_v31', REF_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if not LF_CHECKOUT:
        def validate_context(snap):
            h.CONTEXTS.verify(snap, lambda v: facts.canonical('name', v))
            return 'PASS'
        mod.validate_context = validate_context
    return mod


class Recorded:
    """Ollama stand-in that answers each stage with recorded model output."""

    def __init__(self, ans):
        self.ans = ans

    def only(self, model):
        pass

    def chat(self, model, messages, params, schema, timeout, cancel=None):
        value = copy.deepcopy(self.ans[h.stage_of(schema)])
        return value, json.dumps(value), {'duration_ms': 5, 'input_tokens': 100, 'output_tokens': 50, 'done_reason': 'stop'}


class NoJournal:
    def journal(self, *a, **k):
        pass


def pipeline(ollama, job, soft=False):
    levels = checklevels.Levels(TERMS, checklevels.foreign_names(job['input']['evidence_snapshot'], {}))
    return Pipeline(ollama, NoJournal(), h.SCANNER, h.CAPS, h.CONTEXTS, '3.1-test', 'fake', levels=levels, soft_unknown_names=soft)


def run(pipe, job):
    return pipe.run(job, time.monotonic() + 600, lambda p: None, threading.Event())


def result_of(job, doc, prov):
    return {'schema': 'cyberdat-content-result/2.3', 'input_sha256': job['input_sha256'],
            'evidence_sha256': job['input']['evidence_sha256'], 'document': doc, 'provenance': prov,
            'local_checks': dict(LOCAL_CHECK_TRUE)}


def brief_job():
    return copy.deepcopy(h.BRIEF_CYCLE['claim_response']['job'])


def brief_doc(**cover):
    d = copy.deepcopy(BRIEF_DOC)
    d['cover'].update(cover)
    return d


class Job16AzureHook(unittest.TestCase):
    """#16 (news_brief, Azure API Management): the plan wrote a 46-character cover hook, the lead fix and the verify fix
    a 43-character one (limit 40). finalize kept the shorter one because the field already had a length finding, the
    document check has no length rule, and result.schema.json refused the result: LOCAL_SCHEMA_FAILED."""

    HOOK_PLAN = 'Administrative control of Azure API Management'      # 46
    HOOK_FIX = 'Azure API Management administrative control'        # 43

    def test_cause_is_the_cover_hook_schema_limit(self):
        doc = brief_doc(hook=self.HOOK_FIX)
        probs = article.schema_problems(doc)
        self.assertEqual([(p['field'], p['rule']) for p in probs], [('/cover/hook', 'schema:maxLength')])
        self.assertIn('is too long', probs[0]['message'])

    def test_repaired_without_a_model_call_and_accepted(self):
        job = brief_job()
        ollama = h.FakeOllama(doc=brief_doc(hook=self.HOOK_PLAN), verify_text={'/cover/hook': self.HOOK_FIX})
        pipe = pipeline(ollama, job)
        doc, prov, diag = run(pipe, job)
        self.assertEqual(len(ollama.calls), 3)                      # the contract's three calls, no more
        self.assertEqual(doc['cover']['hook'], 'Azure API Management')
        self.assertEqual(diag['local_repairs'], [{'field': '/cover/hook', 'rule': 'schema:maxLength', 'used': 'product', 'word': None}])
        self.assertEqual(article.schema_problems(doc), [])
        self.assertTrue(validate.validate_result(result_of(job, doc, prov), job, h.SCHEMAS, h.SCANNER, h.CONTEXTS))
        self.assertEqual(reference().validate_document(doc, job['input']['evidence_snapshot']), 'PASS')
        self.assertIn(('schema:maxLength', 'repaired', None), pipe.events)

    def test_word_cut_never_ends_on_a_connector(self):
        self.assertEqual(article.word_cut(self.HOOK_PLAN, 40), 'Administrative control of Azure API')
        self.assertEqual(article.word_cut('Remote code execution through the admin panel', 40), 'Remote code execution through the admin')
        self.assertEqual(article.word_cut('Short hook', 40), 'Short hook')


class Job17ExchangeNames(unittest.TestCase):
    """#17 (Microsoft Exchange Server): how_to_check copied the approved note's command line; the name check (contract
    rule 4a) reads "In the Exchange Management Shell" and "Format-List Name" as one unknown name each."""

    def setUp(self):
        self.job = pilot_job('historical-exchange-17')
        self.ledger = self.job['input']['evidence_snapshot']['fact_ledger']

    def ok(self, text):
        try:
            h.SCANNER.check_field(text, self.ledger)
            return True
        except facts.FactRejected:
            return False

    def test_names_from_the_notes_and_the_job_are_known(self):
        names = {f['canonical'] for f in self.ledger if f['kind'] == 'name'}
        self.assertTrue({'exchange management shell', 'get-exchangeserver', 'format-list', 'outlook on the web', 'owa',
                         'microsoft exchange server'} <= names)
        self.assertTrue(self.ok('To see each server build, run Get-ExchangeServer in the Exchange Management Shell.'))
        self.assertTrue(self.ok('To check exposure, make sure Outlook on the web (/owa) is not reachable from the internet.'))

    def test_everything_else_is_still_caught(self):
        self.assertFalse(self.ok('In the Exchange Management Shell, run Get-ExchangeServer.'))       # rule 4a chain
        self.assertFalse(self.ok('Run Get-ExchangeServer | Format-List Name,Edition,AdminDisplayVersion.'))
        self.assertFalse(self.ok('To check, ask Contoso Labs for help.'))                           # unknown company
        self.assertFalse(self.ok('To check, apply the 2027 update.'))                               # number not in evidence
        self.assertFalse(self.ok('To check, read CVE-2024-21410.'))                                  # foreign CVE

    def test_recorded_answers_fail_before_and_pass_now(self):
        pipe = pipeline(Recorded(answers('historical-exchange-17')), self.job)
        doc, prov, diag = run(pipe, self.job)
        rep = diag['local_repairs']
        self.assertEqual([(r['field'], r['rule'], r['used']) for r in rep], [('/how_to_check/0/text', 'UNKNOWN_NAME', 'unit')])
        self.assertEqual(rep[0]['word'], 'In the Exchange Management Shell')
        self.assertTrue(doc['how_to_check'][0]['text'].startswith('Read the server build with the supplied command'))
        self.assertEqual(reference().validate_document(doc, self.job['input']['evidence_snapshot']), 'PASS')
        self.assertTrue(validate.validate_result(result_of(self.job, doc, prov), self.job, h.SCHEMAS, h.SCANNER, h.CONTEXTS))

    def test_prompt_explains_the_name_chain_rule(self):
        from c2worker import prompts3
        plan = article.Plan(self.job, h.CONTEXTS, h.CAPS)
        lead = answers('historical-exchange-17')['plan']
        text = prompts3.draft_messages(plan, h.CAPS, lead)[1]['content']
        self.assertIn('run Get-ExchangeServer in the Exchange Management Shell', text)
        self.assertIn('never write two names side by side (Format-List Name)', text)


class MarkerHint(unittest.TestCase):
    """Offline Azure run: "Read your product interface." was refused (the word after product is read as a name) while
    the hint told the model to write the word in lowercase; the hint now names the forbidden marker word."""

    def test_hint_names_the_marker(self):
        plan = article.Plan(brief_job(), h.CONTEXTS, h.CAPS)
        [(field, msg)] = article.lexical_findings(plan, h.SCANNER, '/tldr/2', 'Read your product interface.')
        self.assertEqual(field, '/tldr/2')
        self.assertIn('follows the forbidden word product (rule 6)', msg)
        self.assertNotIn('lowercase', msg)


class DrupalReplay(unittest.TestCase):
    def test_pilot_14_answers_still_pass(self):
        job = pilot_job('historical-drupal-14')
        doc, prov, diag = run(pipeline(Recorded(answers('historical-drupal-14')), job), job)
        self.assertEqual(diag['local_repairs'], [])
        self.assertEqual(reference().validate_document(doc, job['input']['evidence_snapshot']), 'PASS')


class Unrepairable(unittest.TestCase):
    """What no earlier text, frozen unit text or cover rule can clear still fails, with field, rule and message."""

    def test_fail_names_field_rule_and_keeps_the_draft(self):
        job = brief_job()
        bad = copy.deepcopy(BRIEF_DOC)
        bad['about_product'] = 'Azure API Management is sold by Contoso Labs since 2019.'
        pipe = pipeline(h.FakeOllama(doc=bad), job)
        with self.assertRaises(PipelineFailed) as cm:
            run(pipe, job)
        self.assertEqual(cm.exception.code, 'LOCAL_FACT_CHECK_FAILED')
        self.assertEqual(pipe.problems[0]['field'], '/about_product')
        self.assertIn(pipe.problems[0]['rule'], ('UNKNOWN_NAME', 'FACT_NOT_IN_EVIDENCE'))
        self.assertTrue(pipe.problems[0]['message'])
        self.assertIn('Contoso Labs', pipe.rejected['about_product'])

    def test_soft_mode_never_passes_a_company_or_a_number(self):
        job = brief_job()
        bad = copy.deepcopy(BRIEF_DOC)
        bad['about_product'] = 'Azure API Management is sold by Contoso Labs.'
        with self.assertRaises(PipelineFailed):
            run(pipeline(h.FakeOllama(doc=bad), job, soft=True), job)


class SoftUnknownNames(unittest.TestCase):
    """soft_unknown_names (off by default; needs the VPS to accept warnings): an unknown plain term passes as a
    warning only after the local repair could not clear it, and only when the rest of the document passes."""

    def setUp(self):
        self.job = brief_job()
        self.doc = copy.deepcopy(BRIEF_DOC)
        self.doc['about_product'] = self.doc['about_product'].rstrip('.') + ', including its Fooberry gateway.'

    def test_off_by_default_the_term_blocks(self):
        with self.assertRaises(PipelineFailed) as cm:
            run(pipeline(h.FakeOllama(doc=self.doc), self.job), self.job)
        self.assertEqual(cm.exception.detail['diagnostics']['final_code'][0], 'UNKNOWN_NAME')

    def test_on_the_term_is_a_warning(self):
        pipe = pipeline(h.FakeOllama(doc=self.doc), self.job, soft=True)
        doc, _prov, diag = run(pipe, self.job)
        self.assertIn('Fooberry', doc['about_product'])
        self.assertEqual(diag['warnings'], [{'field': '/about_product', 'word': 'Fooberry', 'rule': 'UNKNOWN_NAME', 'level': 'warn'}])
        self.assertIn(('UNKNOWN_NAME', 'warn', 'Fooberry'), pipe.events)


class Levels(unittest.TestCase):
    def setUp(self):
        snap = pilot_job('historical-exchange-17')['input']['evidence_snapshot']
        popular = json.loads(Path(h.SCHEMAS.dir, 'popular-products.json').read_text(encoding='utf-8'))
        self.lv = checklevels.Levels(TERMS, checklevels.foreign_names(snap, popular))

    def test_levels(self):
        lv = self.lv.level
        self.assertEqual(lv('UNKNOWN_NAME', 'PowerShell'), checklevels.KNOWN)
        self.assertEqual(lv('UNKNOWN_NAME', 'Format-List'), checklevels.KNOWN)
        self.assertEqual(lv('UNKNOWN_NAME', 'Fooberry'), checklevels.WARN)
        for word in ('Contoso Labs', 'APT28', 'Volt Typhoon', 'Build 15', 'Cisco ASA', 'FortiGate'):
            self.assertEqual(lv('UNKNOWN_NAME', word), checklevels.BLOCK, word)
        for code in ('KEV_CVE_MISMATCH', 'FACT_NOT_IN_EVIDENCE', 'TARGET_MISMATCH', 'KEY_FACT_PRODUCT_MISMATCH'):
            self.assertEqual(lv(code, 'PowerShell'), checklevels.BLOCK, code)

    def test_own_product_is_not_foreign(self):
        self.assertEqual(self.lv.level('UNKNOWN_NAME', 'Microsoft Exchange Server'), checklevels.WARN)

    def test_dictionary_is_data(self):
        data = json.loads(checklevels.TERMS_FILE.read_text(encoding='utf-8'))
        self.assertEqual(data['schema'], 'cyberdat-c2-common-terms/1')
        self.assertFalse([t for t in data['terms'] if any(c.isdigit() for c in t) and t not in ('IPv4', 'IPv6', 'POP3')])


class RejectRecords(unittest.TestCase):
    def setUp(self):
        self.store = h.make_store()
        self.now = [1_797_200_000.0]
        self.rs = rejects.RejectStore(self.store.root, clock=lambda: self.now[0], lab=self.store.lab)

    def test_saved_privately_and_deleted_after_7_days(self):
        p = self.rs.save(16, 1, 'submitting', 'LOCAL_SCHEMA_FAILED',
                         [rejects.problem('/cover/hook', 'schema:maxLength', "'x' is too long")], {'cover': {'hook': 'x'}})
        rec = json.loads(p.read_text(encoding='utf-8'))
        self.assertEqual(rec['problems'][0]['field'], '/cover/hook')
        self.assertEqual(rec['delete_after'] - rec['created_at'], 7 * 86400)
        self.assertEqual(p.parent, Path(self.store.root, 'rejected'))
        self.now[0] += 7 * 86400 - 1
        self.assertEqual(self.rs.cleanup(), 0)
        self.now[0] += 2
        self.assertEqual(self.rs.cleanup(), 1)
        self.assertEqual(self.rs.list(), [])

    def test_log_line_has_field_rule_and_bounded_message(self):
        line = rejects.log_line(16, 'LOCAL_SCHEMA_FAILED', 'submitting',
                                [rejects.problem('/cover/hook', 'schema:maxLength', 'y' * 1000)])[0]
        self.assertIn('field=/cover/hook rule=schema:maxLength message="', line)
        self.assertLess(len(line), 400)

    def test_worker_local_check_failure_is_recorded(self):
        env = h.Env(jobs=())
        try:
            w = env.worker
            w.store = self.store
            job = brief_job()
            job['lease']['lease_token'] = secrets.token_hex(32)
            doc, prov, _d = run(pipeline(h.FakeOllama(doc=brief_doc()), job), job)
            bad = copy.deepcopy(doc)
            bad['cover']['hook'] = Job16AzureHook.HOOK_FIX
            with self.assertLogs('c2worker', level=logging.INFO) as logs:
                route, body = w.local_checks(job, w.identity_of(job), bad, prov, {})
            self.assertEqual((route, body['failure']['code']), ('fail', 'LOCAL_SCHEMA_FAILED'))
            self.assertTrue(any('field=/cover/hook rule=schema:maxLength' in m for m in logs.output))
            files = rejects.RejectStore(self.store.root).list()
            self.assertEqual(len(files), 1)
            rec = json.loads(Path(self.store.root, 'rejected', files[0]).read_text(encoding='utf-8'))
            self.assertEqual((rec['code'], rec['problems'][0]['field'], rec['problems'][0]['rule']),
                             ('LOCAL_SCHEMA_FAILED', '/cover/hook', 'schema:maxLength'))
            self.assertEqual(rec['document']['cover']['hook'], Job16AzureHook.HOOK_FIX)
            self.assertNotIn(job['lease']['lease_token'], json.dumps(rec))
            stats = checklevels.CheckStats(self.store.root).load()
            wk = next(iter(stats['weeks'].values()))
            self.assertEqual(wk['rules']['schema:maxLength'], {'block': 1})
        finally:
            env.close()


class Stats(unittest.TestCase):
    def test_weekly_counts_and_words(self):
        store = h.make_store()
        now = [1_797_200_000.0]
        st = checklevels.CheckStats(store.root, clock=lambda: now[0])
        st.record([('UNKNOWN_NAME', 'block', 'In the Exchange Management Shell'), ('UNKNOWN_NAME', 'repaired', 'Format-List Name'),
                   ('UNKNOWN_NAME', 'warn', 'Fooberry'), ('schema:maxLength', 'repaired', None)])
        st.record([('UNKNOWN_NAME', 'block', 'In the Exchange Management Shell')])
        wk = st.load()['weeks'][checklevels.week_of(now[0])]
        self.assertEqual(wk['rules']['UNKNOWN_NAME'], {'block': 2, 'repaired': 1, 'warn': 1})
        self.assertEqual(wk['words']['UNKNOWN_NAME']['block|In the Exchange Management Shell'], 2)
        text = st.report()
        self.assertIn('UNKNOWN_NAME: block 2, warn 1, repaired 1', text)
        self.assertIn('In the Exchange Management Shell (block ×2)', text)
        now[0] += 13 * 7 * 86400
        st.record([('X', 'block', None)])
        self.assertEqual(len(st.load()['weeks']), 2)


class Notify(unittest.TestCase):
    def test_warning_lines(self):
        lines = telegram.warning_lines([{'field': '/about_product', 'word': 'Fooberry'}],
                                       [{'field': '/cover/hook', 'rule': 'schema:maxLength', 'used': 'product'}])
        self.assertEqual(lines[0], 'Предупреждения для редактора (незнакомые термины): /about_product: Fooberry')
        self.assertIn('/cover/hook (schema:maxLength → product)', lines[1])
        self.assertEqual(telegram.warning_lines([], []), [])


if __name__ == '__main__':
    unittest.main()
