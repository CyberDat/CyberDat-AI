"""Contract 0f575e1 (owner 23.12), the story: the VPS's per-CVE facts and version scope, a trim that keeps what the next
sentence points to, and the length of a short story. Synthetic inputs only (group_fixtures; the new fields as the VPS
derives them, group_facts_reference)."""
import copy
import json
import re
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import group_facts_reference as F
import group_fixtures as G
import test_story as TS
from c2worker import story as S
from c2worker import story_check
from c2worker.jsonutil import sha256_jcs
from c2worker.schemas import Schemas
from c2worker.story_contract import Contract
from c2worker.validate import Invalid

C25 = Contract(group=True)
S25 = Schemas(revision='2.5')


def scoped_input(n=7, vulnerable='6.8 (6.8.1) and earlier', fixed='6.9.2'):
    """A group whose bulletin has one version row for the product, and an NVD record with a CWE and a score."""
    inp = G.group_input(n, C25)
    s = inp['evidence_snapshot']
    product = s['scope']['target']['product']
    vendor = next(x for x in s['sources'] if x['id'] == 'S2')
    next(f for f in vendor['fragments'] if f['id'] == 'E21')['text'] = '%s: %s; fixed: %s.' % (product, vulnerable, fixed)
    s['article_support']['affected_rows'] = [{'component': product, 'fixed': fixed, 'fragment_ids': ['E21'], 'id': 'AR1',
                                              'source_id': 'S2', 'vulnerable': vulnerable}]
    nvd = next(x for x in s['sources'] if x['role'] == 'nvd')
    nvd['url'] = 'https://example.invalid/vuln/detail/' + G.cves(n)[0]
    nvd['fragments'] += [dict(nvd['fragments'][0], id='E900', locator='registry/cwe/0', text='CWE-287'),
                         dict(nvd['fragments'][0], id='E901', locator='registry/cvss/score', text='CVSS 9.8')]
    inp['evidence_sha256'] = sha256_jcs(s)
    return inp


def job_of(inp, facts=True):
    inp = F.extend(inp) if facts else inp
    return {'schema': 'cyberdat-content-job/2.5', 'protocol': '2.5', 'input': inp, 'input_sha256': sha256_jcs(inp),
            'lease': copy.deepcopy(G.LEASE)}


def generate(job, ollama=None):
    pipe = S.StoryPipeline(ollama or TS.ReplayOllama(), TS.Journal(), C25, 'x/test', 'fake')
    return pipe.run(copy.deepcopy(job), time.monotonic() + 600, lambda p: None, threading.Event())


class CveFacts(unittest.TestCase):
    def test_group_and_single_job_with_the_new_fields(self):
        for n in (7, 1):
            with self.subTest(cves=n):
                job = job_of(G.group_input(n, C25))
                self.assertTrue(story_check.validate_job25(job, S25, C25))
                doc, prov, diag = generate(job)
                self.assertEqual(doc['covered_cves'], G.cves(n))
                self.assertTrue(story_check.validate_result25(story_check.result25(job, doc, prov, diag.get('warnings_out') or ()),
                                                              job, S25, C25))

    def test_a_server_without_the_new_fields(self):
        for n in (7, 1):
            with self.subTest(cves=n):
                job = job_of(G.group_input(n, C25), facts=False)
                self.assertTrue(story_check.validate_job25(job, S25, C25))
                plan = S.StoryPlan(job, C25)
                self.assertEqual((plan.cve_facts.rows, plan.cve_facts.version_scope, plan.cve_facts.one_fix()), ({}, None, None))
                self.assertEqual(S.scope_leads(plan), ('Older', 'Unpatched'))
                self.assertEqual(S.limit_view(plan, '/hook'), {})
                self.assertEqual(generate(job)[0]['covered_cves'], G.cves(n))

    def test_records_must_match_the_covered_cves(self):
        def reverse(b): b['per_cve_facts'].reverse()
        def count(b): b['group_headline_facts']['cve_count'] = 1
        def product(b): b['group_headline_facts']['products'] = ['Foreign Product']
        for change in (reverse, count, product):
            job = job_of(G.group_input(2, C25))
            change(job['input']['brief'])
            job['input_sha256'] = sha256_jcs(job['input'])
            with self.subTest(change=change.__name__), self.assertRaises(Invalid) as e:
                story_check.validate_job25(job, S25, C25)
            self.assertEqual(str(e.exception), 'TARGET_MISMATCH')

    def test_vps_cwe_wins_and_null_falls_back_to_the_evidence(self):
        inp = G.group_input(2, C25)
        a, b = G.cves(2)
        nvd = next(x for x in inp['evidence_snapshot']['sources'] if x['role'] == 'nvd')
        nvd['fragments'] += [dict(nvd['fragments'][0], id='E950', kind='cve_metadata', text=a),
                             dict(nvd['fragments'][0], id='E951', kind='cve_metadata', text='CWE-78')]
        self.assertEqual(S.StoryPlan(job_of(inp, facts=False), C25).cve_cwe, {a: {'78'}})
        inp['brief'].update(F.derive(inp))
        inp['brief']['per_cve_facts'][0]['cwe'] = None
        inp['brief']['per_cve_facts'][1]['cwe'] = ['CWE-89']
        self.assertEqual(S.StoryPlan(job_of(inp, facts=False), C25).cve_cwe, {a: {'78'}, b: {'89'}})
        inp['brief']['per_cve_facts'][0]['cwe'] = ['CWE-798']
        self.assertEqual(S.StoryPlan(job_of(inp, facts=False), C25).cve_cwe[a], {'798'})

    def test_vps_score_and_common_fix(self):
        job = job_of(scoped_input(7))
        plan = S.StoryPlan(job, C25)
        self.assertEqual(plan.cve_facts.cvss(plan.primary), '9.8')
        self.assertIsNone(plan.cve_facts.cvss(G.cves(7)[1]))                         # null stays unknown
        self.assertEqual(plan.cve_facts.one_fix(), '6.9.2')
        self.assertIn('one fixed release covers all of them', S._rules(plan))
        job['input']['brief']['per_cve_facts'][3]['fixed_version'] = None
        other = S.StoryPlan(job, C25)
        self.assertIsNone(other.cve_facts.one_fix())
        self.assertIn('never say that one fix', S._rules(other))
        job['input']['brief']['per_cve_facts'][0]['cvss']['score'] = '4.0'          # not the frozen score: not shown
        self.assertFalse(S.StoryPlan(job, C25).cvss_ok)


    def test_the_exploitation_paragraph_takes_a_confirmed_kev_record(self):
        inp = G.group_input(2, C25)
        s = inp['evidence_snapshot']
        a, b = G.cves(2)
        kev = next(x for x in s['sources'] if x['role'] == 'cisa_kev')
        s['sources'].append(dict(copy.deepcopy(kev), id='S9', title=b, fragments=[
            dict(kev['fragments'][0], id='E960', text='%s is in the Known Exploited Vulnerabilities catalog.' % b)]))
        kev['title'] = a
        self.assertEqual(S.StoryPlan(job_of(inp, facts=False), C25).units['KEV']['source_id'], kev['id'])
        inp['brief'].update(F.derive(inp))
        self.assertEqual(S.StoryPlan(job_of(inp, facts=False), C25).units['KEV']['source_id'], kev['id'])     # null: as before
        inp['brief']['per_cve_facts'][1]['kev'] = {'listed': True, 'date': '2026-12-18'}
        kev['fragments'].append(dict(kev['fragments'][0], id='E961', kind='cve_metadata', text=a))
        s['sources'][-1]['fragments'].append(dict(kev['fragments'][0], id='E962', kind='cve_metadata', text=b))
        self.assertEqual(S.StoryPlan(job_of(inp, facts=False), C25).units['KEV']['source_id'], 'S9')


class HeadlineScope(unittest.TestCase):
    def plan(self, vulnerable='6.8 (6.8.1) and earlier'):
        return S.StoryPlan(job_of(scoped_input(7, vulnerable)), C25)

    def test_an_open_scope_is_older_a_branch_is_affected(self):
        for scope, lead in (('6.8 (6.8.1) and earlier', 'Older'), ('before 6.9.2', 'Older'), ('up to 6.8', 'Older'),
                            ('6.8.x', 'Affected'), ('6.8.1', 'Affected')):
            self.assertEqual(self.plan(scope).cve_facts.headline_lead(), lead, scope)

    def test_the_literal_scope_cannot_stand_in_a_headline(self):
        """The contract refuses every dotted version in prose, so the scope is kept in words."""
        self.assertEqual(C25.prose('Xen Orchestra 6.8 (6.8.1) and earlier can be taken over', 'fact', 'Xen Orchestra'),
                         'VERSION_IN_PROSE')

    def test_a_headline_always_keeps_the_scope(self):
        plan = self.plan()
        for field in S.HEADLINE_FIELDS:
            self.assertTrue(S.version_omitted(plan, field, 'An exposed Xen Orchestra console can give attackers control'))
            self.assertEqual(S.version_omitted(plan, field, 'Older versions of Xen Orchestra can give attackers control'), [])
        closed = self.plan('6.8.x')
        self.assertTrue(S.version_omitted(closed, '/hook', 'Older versions of Xen Orchestra can give attackers control'))
        self.assertEqual(S.version_omitted(closed, '/hook', 'Affected versions of Xen Orchestra can give attackers control'), [])

    def test_the_prompt_names_the_limit(self):
        plan = self.plan()
        self.assertEqual(S.limit_view(plan, '/hook')['version_limit'], 'start with "Older versions of Vates\' Xen Orchestra"')
        self.assertIn('start with', S.draft_messages(plan, {'intents': []})[1]['content'])

    def test_affected_is_no_verb(self):
        self.assertFalse(S.headline_has_verb('Affected versions of Xen Orchestra remote command execution flaw'))
        self.assertTrue(S.headline_has_verb('Affected versions of Xen Orchestra let attackers in'))


class Antecedents(unittest.TestCase):
    """The trim never leaves a sentence pointing at one it dropped (owner 23.12: "They do this by ...")."""

    def setUp(self):
        self.plan = S.StoryPlan(job_of(G.group_input(1, C25)), C25)
        self.field = '/how_attack_works/0/text'
        self.doc = {'hook': 'x', 'attributions': []}

    def keep(self, old, new):
        return S.keep_antecedents(self.plan, self.doc, self.field, 'explainer', old, new)

    def test_they_do_this_by_names_the_attackers(self):
        a, b = 'Remote attackers can reach the console.', 'They do this by sending a request without a login.'
        self.assertEqual(self.keep(a + ' ' + b, b), 'Attackers can send a request without a login.')

    def test_both_go_when_it_is_not_clear_what_was_meant(self):
        a, b, c = 'The console manages hosts.', 'They do this by sending a request.', 'The console then answers.'
        self.assertEqual(self.keep(' '.join((a, b, c)), b + ' ' + c), c)
        self.assertIsNone(self.keep(a + ' ' + b, b))

    def test_an_opening_phrase_points_back_too(self):
        a, b = 'The software blocks spam and malware.', 'By stopping these threats early, the software protects the mail server.'
        self.assertEqual(self.keep(a + ' ' + b, b), 'By stopping threats early, the software protects the mail server.')

    def test_a_kept_antecedent_changes_nothing(self):
        a, b, c = 'The console has a flaw.', 'This lets attackers in.', 'The console manages hosts.'
        self.assertEqual(self.keep(' '.join((a, b, c)), a + ' ' + b), a + ' ' + b)

    def test_trim_uses_it(self):
        text = 'The attackers try thousands of hosts. They do this by sending a request without a login. The console answers.'
        new = S.trim(self.plan, self.doc, self.field, 'explainer', text, 'UNSUPPORTED_TECHNICAL_DETAIL')
        self.assertEqual(new, 'Attackers can send a request without a login. The console answers.')

    def test_a_section_opening_is_repaired(self):
        got = S.local_candidates(self.plan, self.doc, self.field, 'SECTION_NO_ANTECEDENT',
                                 'This flaw lets attackers in. The console answers.')
        self.assertEqual(got[0], 'A flaw of this kind lets attackers in. The console answers.')


class LostDescription(unittest.TestCase):
    """Live k1 (23.12): the trims took the sentence that told the flaw, what_happened opened on its exploitation."""
    FIELD = '/what_happened/0/text'

    def setUp(self):
        self.plan = S.StoryPlan(G.versioned_hook_job(1, C25), C25)
        u = self.plan.units[self.plan.hook_unit]
        self.doc = {'hook': 'Older builds of Xen Orchestra allow host takeover [1]', 'attributions': [
            {'field': self.FIELD, 'claim': u['claim'], 'source_id': u['source_id'], 'fragment_ids': u['fragment_ids']}]}

    def test_an_opening_on_the_exploit_is_a_finding(self):
        for first, bad in (('For exploitation, the crafted entry must be accepted.', True),
                           ('If the exploit succeeds, the attacker could stop services.', True),
                           ('An exploit could allow the attacker to stop services.', True),
                           ('A successful attack on the console could stop services.', True),
                           ('Older builds of Xen Orchestra let attackers control hosts.', False)):
            doc = {'hook': 'Older builds have a flaw [1]', 'what_it_is': [], 'how_attack_works': [], 'what_to_do': [],
                   'unknowns': [], 'what_this_means': {'text': '', 'kind': 'scenario'},
                   'what_happened': [{'kind': 'fact', 'text': first}]}
            self.assertEqual(bool(S.no_antecedent(doc, self.FIELD, C25.sections)), bad, first)

    def test_the_flaw_is_told_first_in_the_words_of_the_source(self):
        leads = S.flaw_leads(self.plan, self.doc, self.FIELD)
        self.assertTrue(leads)
        self.assertRegex(leads[0], r'^Older builds of Xen Orchestra')
        rest = 'If the exploit succeeds, the attacker could control hosts.'
        got = S.local_candidates(self.plan, self.doc, self.FIELD, 'SECTION_NO_ANTECEDENT', rest)
        self.assertEqual(got[0], leads[0] + ' ' + rest)

    def test_a_list_ruled_by_one_verb_is_not_turned_round(self):
        for sent in ('This could allow access to data, modification of settings, and disruption of services.',
                     'It could lead to data theft, service outages, and account takeover.'):
            for x in S.copy_candidates(sent):
                self.assertNotRegex(x, r'could (?:disruption|account|service)')
        turned = S.copy_candidates('The attacker could access data, modify settings, and stop services.')
        self.assertIn('The attacker could stop services, modify settings, and access data.', turned)

    def test_a_headline_too_far_from_its_source_is_replaced(self):
        plan = self.plan
        doc = {'hook': 'x', 'cover_line': 'Older builds let attackers control hosts [1]', 'attributions': [
            dict(self.doc['attributions'][0], field='/hook')]}
        got = S.source_headlines(plan, doc)
        self.assertTrue(got)
        for x in got:
            self.assertRegex(x, r'^Older builds of Xen Orchestra ')
            self.assertTrue(S._cited(plan, doc, '/hook', x))

    def test_possessive_never_crosses_a_small_word(self):
        for x in S.copy_candidates('The attacker can run commands within the context of the system due to improper handling.'):
            self.assertNotIn("due's", x)


class Fragments(TS.ReplayOllama):
    """verify / repair answers with these texts (the live model returned a fragment of a paragraph)."""

    def __init__(self, fixes):
        super().__init__()
        self.give = fixes

    def chat(self, model, messages, parameters, schema, timeout_s, cancel=None):
        value, raw, meta = super().chat(model, messages, parameters, schema, timeout_s, cancel)
        if 'fixes' in schema['properties']:
            allowed = schema['properties']['fixes']['properties']
            value = {'fixes': dict(value.get('fixes') or {}, **{k: v for k, v in self.give.items() if k in allowed})}
            raw = json.dumps(value)
        return value, raw, meta


class ShortStory(unittest.TestCase):
    """STORY_LENGTH after the trims: the model's own earlier sentences come back, nothing else."""

    def test_fragments_do_not_take_the_story_under_the_minimum(self):
        job = job_of(G.group_input(1, C25))
        full, _p, d0 = generate(job)
        self.assertEqual(d0['length_restored'], [])
        fields = [f for f, k, _u in S.StoryPlan(job, C25).slots() if k == 'explainer']
        fragments = ['The console answers requests from a browser.', 'A login check decides who may act.',
                     'The service trusts a request it should refuse.', 'The attacker only has to reach the console.']
        doc, _p, d = generate(job, Fragments(dict(zip(fields, fragments))))
        self.assertGreaterEqual(d['words'], S.LENGTH_BOUNDS[0])
        self.assertTrue(d['length_restored'])
        same = lambda t: re.sub(r'\b(?:this|the)\b', '', t.lower())                 # noqa: E731  ("this tool" -> "the tool")
        own = same(json.dumps(full) + ' '.join(fragments))
        for sec in ('what_it_is', 'how_attack_works'):
            for p in doc[sec]:
                for sent in S.split_sentences(p['text']) if p['kind'] == 'explainer' else ():
                    self.assertIn(same(json.dumps(sent)[1:-1]), own)                       # only sentences the model wrote

    def test_repair_asks_for_the_whole_paragraph(self):
        plan = S.StoryPlan(job_of(G.group_input(1, C25)), C25)
        plan.explainers = {'what_it_is': 2, 'how_attack_works': 1}
        text = 'The console answers requests from a browser and manages hosts. ' * 5
        msgs, _f = S.fix_messages(plan, {'/what_it_is/0/text': text}, [('/what_it_is/0/text', 'STYLE_FILLER')], 'repair')
        self.assertIn('COMPLETE paragraph', msgs[1]['content'])

    def test_plain_words(self):
        plan = S.StoryPlan(job_of(G.group_input(1, C25)), C25)
        self.assertEqual(S.plain_words(plan, 'The filter scans every message. It sends data to the system shell.'),
                         'The filter checks every message. It sends data to the operating system.')


if __name__ == '__main__':
    unittest.main()
