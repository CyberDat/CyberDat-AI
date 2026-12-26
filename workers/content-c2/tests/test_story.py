"""Protocol 2.4 / document 5 (release c2-story-20261215.6): contract import, story_support parity, the four pilot
fixtures as 2.4 inputs, job checks, the story pipeline on recorded gemma answers, warnings, the worker route."""
import copy
import json
import re
import threading
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

import helpers as h
import story_fixtures as F
from c2worker import WIRE, story_check, story_input
from c2worker.article import PipelineFailed
from c2worker.schemas import Schemas
from c2worker.story import (EFFECT_PHRASES, MAX_REPAIRS, REVISION, SCENARIO_FIELD, StoryPipeline, StoryPlan, check,
                             copied_sentences, dangling_references, dedupe, details, eligible_warnings,
                             explainer_product_name, fact_bindings, filler_sentences, hook_names_product,
                             prose_fields, scenario_details, scenario_guide, scenario_policy, scenario_style, sha256_text,
                             table_last, technical_details, trim, unknown_restates_fact, version_omitted, VERSION_TOKEN)
import c2worker.story as sv
from c2worker.story_contract import Contract
from c2worker.transport import tuple_matches
from c2worker.validate import Invalid
from c2worker.worker import Worker

C = Contract()
S24 = Schemas(revision='2.4')
CYCLE24 = json.loads((C.dir / 'example.story-cycle.json').read_text(encoding='utf-8'))
EXAMPLE_JOB = CYCLE24['claim_response']['job']
REPLAY = json.loads((Path(__file__).parent / 'fixtures' / 'story-example-replay.json').read_text(encoding='utf-8'))
INPUTS = dict(F.contract_inputs(C))


def st_repeated(doc, text, plan):
    return sv.repeated_explanation(doc, text, plan)


class ReplayOllama:
    """Answers each stage with the recorded gemma4:31b answer of an offline run on the contract example job."""

    def __init__(self, calls=None, fail=None):
        self.queue = {}
        for c in calls or REPLAY['calls']:
            self.queue.setdefault(c['stage'], []).append(c['value'])
        self.fail = fail or {}
        self.seen = []
        pins = {m['name']: m['digest'] for m in EXAMPLE_JOB['input']['generation']['allowed_models']}
        self._digests = pins

    def version(self):
        return 'fake-0.0'

    def digests(self):
        return dict(self._digests)

    def only(self, model):
        pass

    def chat(self, model, messages, parameters, schema, timeout_s, cancel=None):
        props = schema['properties']
        stage = 'plan' if 'consequence_ids' in props else 'draft' if 'texts' in props else 'scenario' if 'scenario' in props else 'fix'
        self.seen.append((model, stage, messages))
        if (model, stage) in self.fail:
            from c2worker.ollama import CallFailed
            raise CallFailed(self.fail[(model, stage)], 5)
        if stage == 'fix':                     # verify, then the repairs, in the recorded order
            fixes = self.queue.setdefault('verify', []) + self.queue.pop('repair', [])
            self.queue['verify'] = fixes
            value = copy.deepcopy(fixes.pop(0)) if fixes else {'fixes': {}}
        else:
            value = copy.deepcopy(self.queue[stage][0])
        return value, json.dumps(value), {'duration_ms': 5, 'input_tokens': 100, 'output_tokens': 50, 'done_reason': 'stop'}


class Journal:
    def drop_answers(self, input_sha256):
        pass

    def __init__(self):
        self.recs = []

    def journal(self, jid, att, idx, stage, rec):
        self.recs.append((stage, rec))


def run(job=EXAMPLE_JOB, **kw):
    ol = kw.pop('ollama', None) or ReplayOllama()
    pipe = StoryPipeline(ol, Journal(), C, 'cyberdat-c2-worker/test', 'fake-0.0', **kw)
    return pipe, ol, pipe.run(copy.deepcopy(job), time.monotonic() + 600, lambda p: None, threading.Event())


class ContractImport(unittest.TestCase):
    def test_release_and_pin(self):
        self.assertEqual(C.versions['release'], 'c2-story-20261215.6')
        self.assertEqual((C.versions['protocol'], C.versions['document'], C.versions['facts_policy']), ('2.4', '5', 'c2-facts/12'))
        self.assertEqual(S24.revision, '2.4')                   # pinned: Schemas() verifies every v2.4 file hash
        self.assertEqual(json.loads(Path(h.ROOT, 'c2worker', 'contract-pin.json').read_text())['contract_commit'][:8], '9dc549f9')
        self.assertEqual(C.validation_release, 'c2-story-validation-20261219.9')   # release .9 validator (nullable target cve), same snapshot format

    def test_example_cycle_is_a_valid_job(self):
        self.assertTrue(S24.is_valid('job.schema.json', EXAMPLE_JOB))
        self.assertTrue(story_check.validate_job24(EXAMPLE_JOB, S24, C))


class SupportParity(unittest.TestCase):
    def test_worker_derivation_equals_the_frozen_package(self):
        for path in ('example.story.json', 'example.story-cycle.json'):
            x = json.loads((C.dir / path).read_text(encoding='utf-8'))
            inp = x['input'] if 'input' in x else x['claim_response']['job']['input']
            s = inp['evidence_snapshot']
            self.assertEqual(story_input.support(s, C, s['story_support']['approved_terms']), s['story_support'], path)

    def test_cvss_vector_version_is_detected(self):
        # VPS defect: the NVD score pattern freezes the vector version "3.1" of "CVSS:3.1/AV:..." as the score
        for name in ('drupal', 'exchange'):
            s = INPUTS[name]['input']['evidence_snapshot']
            if s['story_support']['facts']['cvss'] == '3.1':
                self.assertTrue(story_input.cvss_from_vector(s, s['story_support']), name)
        s = EXAMPLE_JOB['input']['evidence_snapshot']
        self.assertFalse(story_input.cvss_from_vector(s, s['story_support']))


class PilotFixtures(unittest.TestCase):
    def test_schema_valid_and_real_verdicts(self):
        for name, job in INPUTS.items():
            errors = [e.message for e in S24.validator('job.schema.json').iter_errors(job)]
            self.assertEqual(errors, [], name)
        # release .3 (vendor / CERT mechanism roles, CWE/impact types): Drupal and Xen articles, Azure and Exchange cards
        got = {n: j['input']['evidence_snapshot']['admission']['decision'] for n, j in INPUTS.items()}
        self.assertEqual(got, {'drupal': 'article', 'xen': 'article', 'azure': 'card', 'exchange': 'card'})
        self.assertIn('NO_ATTACK_MECHANISM', INPUTS['exchange']['input']['evidence_snapshot']['admission']['reasons'])

    def test_card_job_is_refused_before_any_call(self):
        with self.assertRaises(Invalid) as e:
            story_check.validate_job24(INPUTS['exchange'], S24, C)
        self.assertEqual(e.exception.code, 'EVIDENCE_INSUFFICIENT')
        ol = ReplayOllama()
        with self.assertRaises(PipelineFailed) as e:
            run(INPUTS['exchange'], ollama=ol)
        self.assertEqual((e.exception.code, ol.seen), ('LOCAL_FACT_CHECK_FAILED', []))

    def test_unsupported_sections_are_found_before_any_call(self):
        job = copy.deepcopy(INPUTS['azure'])
        for o in (job['input']['evidence_snapshot']['story_support'], job['input']['evidence_snapshot'], job['input']['brief']):
            o['admission'] = {'decision': 'article', 'reasons': ['SUPPORTED_STORY'], 'independent_groups': o['admission']['independent_groups']}
        self.assertIn(('/what_to_do', 'NO_SUPPORTED_ACTION'), StoryPlan(job, C).gaps())
        ol = ReplayOllama()
        with self.assertRaises(PipelineFailed) as e:
            run(job, ollama=ol)
        self.assertEqual((e.exception.code, ol.seen), ('LOCAL_FACT_CHECK_FAILED', []))

    def test_changed_package_is_input_changed(self):
        job = copy.deepcopy(EXAMPLE_JOB)
        job['input']['evidence_snapshot']['story_support']['attack_types'].append('rce')
        job['input']['evidence_sha256'] = story_check.sha256_jcs(job['input']['evidence_snapshot'])
        job['input_sha256'] = story_check.sha256_jcs(job['input'])
        with self.assertRaises(Invalid) as e:
            story_check.validate_job24(job, S24, C)
        self.assertEqual(e.exception.code, 'INPUT_CHANGED')


class Pipeline(unittest.TestCase):
    def test_recorded_answers_pass_the_contract(self):
        pipe, ol, (doc, prov, diag) = run()
        self.assertEqual(C.validate_document({'document': doc, 'provenance': prov}, EXAMPLE_JOB['input']), 'PASS')
        self.assertEqual(C.provenance(prov, EXAMPLE_JOB['input']['generation']), 'PASS')
        self.assertTrue(450 <= diag['words'] <= 900, diag['words'])
        self.assertEqual(prov['prompt_template_revision'], REVISION)
        stages = [c['stage'] for c in prov['calls']]
        self.assertEqual(stages[:4], ['plan', 'draft', 'scenario', 'verify'])
        self.assertLessEqual(stages.count('repair'), MAX_REPAIRS)
        self.assertTrue(all(c['role'] == c['stage'] for c in prov['calls']))
        self.assertEqual(diag['scenario_source'], 'model')
        self.assertEqual(prov['scenario'], {'path': 'model', 'repair_failures': []})
        self.assertNotEqual(doc['what_this_means']['text'], C.scenario(doc['what_this_means']['attack_type'],
                                                                       doc['what_this_means']['consequence_ids']))
        self.assertTrue(doc['what_this_means']['text'].startswith('Imagine you'))
        result = story_check.result24(EXAMPLE_JOB, doc, prov, diag['warnings_out'])
        self.assertTrue(story_check.validate_result24(result, EXAMPLE_JOB, S24, C))

    def test_no_digits_or_versions_in_prose(self):
        _p, _o, (doc, _prov, _d) = run()
        for field, kind, text in prose_fields(doc, C.sections):
            plain = story_input.re.sub(r'\{\{[a-z_]+\}\}|\[[0-9]+\]', '', text)
            self.assertNotRegex(plain, r'[0-9]', field)

    def test_prompts_carry_the_structure_and_the_placeholder_rule(self):
        _p, ol, _r = run()
        draft = next(m for _model, stage, m in ol.seen if stage == 'draft')
        text = json.dumps(draft)
        for section in ('/hook', 'what_it_is', 'what_happened', 'how_attack_works', 'what_to_do', 'unknowns'):
            self.assertIn(section, text)
        self.assertIn('{{cve}}', text)
        self.assertNotIn('Imagine', text)                   # release .4: the scenario is its own call
        scen = json.dumps(next(m for _model, stage, m in ol.seen if stage == 'scenario'))
        self.assertIn('Tell a short realistic story', scen)
        self.assertIn('Imagine you', scen)
        self.assertIn('at most ONE sentence about what you check', scen)
        self.assertNotIn('EVIDENCE', scen)                  # only attack, system, consequences and two or three facts

    def test_template_only_after_two_failed_scenario_repairs(self):
        bad = 'Imagine you run CVE-2025-0001 on version 1.2.'
        calls = copy.deepcopy(REPLAY['calls'])
        next(c for c in calls if c['stage'] == 'scenario')['value']['scenario'] = bad
        for c in calls:
            if c['stage'] in ('verify', 'repair'):
                c['value']['fixes'][SCENARIO_FIELD] = bad           # the model never manages a valid scenario
        _p, _o, (doc, prov, diag) = run(ollama=ReplayOllama(calls))
        t = doc['what_this_means']
        self.assertEqual(t['text'], C.scenario(t['attack_type'], t['consequence_ids']))
        self.assertEqual(diag['scenario_source'], 'template_fallback')
        self.assertEqual(prov['scenario']['path'], 'template_fallback')
        self.assertEqual([f['text_sha256'] for f in prov['scenario']['repair_failures']], [sha256_text(bad)] * 2)
        self.assertEqual([c['stage'] for c in prov['calls']].count('repair'), 2)
        self.assertEqual(C.provenance(prov, EXAMPLE_JOB['input']['generation']), 'PASS')
        self.assertEqual(C.validate_document({'document': doc, 'provenance': prov}, EXAMPLE_JOB['input']), 'PASS')
        self.assertNotIn(bad, json.dumps(prov))                        # rejected texts are never stored

    def test_template_without_two_repairs_is_refused_by_the_contract(self):
        _p, _o, (doc, prov, _d) = run()
        t = doc['what_this_means']
        doc['what_this_means']['text'] = C.scenario(t['attack_type'], t['consequence_ids'])
        with self.assertRaises(ValueError):
            C.validate_document({'document': doc, 'provenance': prov}, EXAMPLE_JOB['input'])

    def test_effect_phrases_match_the_policy(self):
        pol = scenario_policy(C)
        self.assertEqual(set(EFFECT_PHRASES), set(pol['effects']))
        for i, phrase in EFFECT_PHRASES.items():
            self.assertRegex(C.ref.norm('An attacker could %s.' % phrase), pol['effects'][i])

    def test_scenario_details_name_the_problem(self):
        plan = StoryPlan(copy.deepcopy(EXAMPLE_JOB), C)
        text = ('Imagine you notice that one setting changed. An attacker could steal the passwords and reach functions '
                'that normally require authentication, then sell them.')
        d = scenario_details(plan, 'auth_bypass', ['access_protected_functions'], text)
        self.assertIn('one', d)
        self.assertIn('after "could"', d)
        self.assertIn('80-150', d)

    def test_repairs_are_bounded_and_honest(self):
        calls = copy.deepcopy(REPLAY['calls'])
        d = next(c for c in calls if c['stage'] == 'draft')['value']
        first = sorted(d['texts'])[0]
        bad = {'fixes': {first: d['texts'][first] + ' Version 9.9 was released on 2025-01-01.'}}
        calls = [c for c in calls if c['stage'] in ('plan', 'draft', 'scenario')] + [{'stage': 'verify', 'value': bad}] + \
            [{'stage': 'repair', 'value': bad}, {'stage': 'repair', 'value': bad}]
        with self.assertRaises(PipelineFailed) as e:
            run(ollama=ReplayOllama(calls))
        stages = [c['stage'] for c in e.exception.detail['calls']]
        self.assertEqual(stages, ['plan', 'draft', 'scenario', 'verify', 'repair', 'repair'])
        self.assertEqual(e.exception.code, 'LOCAL_FACT_CHECK_FAILED')

    def test_last_step_drops_only_failing_sentences(self):
        # a frozen entity name ("xo-server") in an explainer fails EXPLAINER_FACT; release .3 drops "About" from the names
        _p, _o, (doc, _prov, _d) = run()
        field = '/what_it_is/0/text'
        good = doc['what_it_is'][0]['text']
        bad_text = good + ' Admins often restart xo-server by hand.'
        calls = copy.deepcopy(REPLAY['calls'])
        for c in calls:
            if c['stage'] in ('verify', 'repair'):
                c['value']['fixes'][field] = bad_text          # the model keeps the bad sentence in every answer
        calls.append({'stage': 'repair', 'value': {'fixes': {field: bad_text}}})
        _p, _o, (doc2, prov, diag) = run(ollama=ReplayOllama(calls))
        self.assertEqual(doc2['what_it_is'][0]['text'], good)
        self.assertEqual(diag['local_trims'], [{'field': field, 'rule': 'EXPLAINER_FACT', 'removed_sentences': 1}])
        self.assertEqual([c['stage'] for c in prov['calls']], ['plan', 'draft', 'scenario', 'verify', 'repair', 'repair'])


class Editorial(unittest.TestCase):
    def test_version_sentences_without_the_table_are_found(self):
        plan = StoryPlan(copy.deepcopy(INPUTS['drupal']), C)
        field = next(f for f, k, u in plan.slots() if f.startswith('/what_to_do/') and 'affected_table' in plan.units[u]['placeholders'])
        bad = 'If you use Drupal, update to Drupal. If you use Drupal, update to Drupal.'
        self.assertTrue(version_omitted(plan, field, bad))
        self.assertEqual(version_omitted(plan, field, 'Install the latest version: {{affected_table}}.'), [])
        self.assertEqual(dedupe(bad), 'If you use Drupal, update to Drupal.')

    def test_version_omitted_everywhere_unless_the_limit_is_kept_in_words(self):
        """#237 (owner 21.12): a sentence that retells a versioned source sentence with the numbers deleted fails in
        every fact field, the headline included. Where no version placeholder is allowed (hook, cover line, a unit
        without one) the limit kept in words passes ("older builds"); where the table is allowed it is required."""
        plan = StoryPlan(copy.deepcopy(INPUTS['drupal']), C)
        field = next(f for f, k, u in plan.slots() if f.startswith('/what_to_do/') and 'affected_table' in plan.units[u]['placeholders'])
        u = plan.units[{f: x for f, _k, x in plan.slots()}[field]]
        src = next(x for x in re.split(r'(?<=[.!?])\s+', u['text']) if VERSION_TOKEN.search(x))
        bare = VERSION_TOKEN.sub('', src)
        self.assertTrue(version_omitted(plan, field, bare))
        self.assertTrue(version_omitted(plan, field, 'If you use older Drupal builds, update to Drupal.'))   # table allowed: required
        self.assertEqual(version_omitted(plan, field, bare.rstrip('. ') + ': {{affected_table}}'), [])

    def test_version_omitted_in_the_headline_of_a_versioned_hook_unit(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import group_fixtures as G
        from c2worker.story_contract import Contract
        c25 = Contract(group=True)
        job = G.versioned_hook_job(1, c25)
        self.assertTrue(story_check.validate_job25(job, Schemas(revision='2.5'), c25))
        plan = StoryPlan(job, c25)
        self.assertTrue(VERSION_TOKEN.search(plan.hook_sentence))
        bare = 'Xen Orchestra builds let remote attackers take control of managed hosts'
        self.assertTrue(version_omitted(plan, '/hook', bare))
        self.assertTrue(version_omitted(plan, '/cover_line', 'Xen Orchestra builds let attackers take control of hosts'))
        for kept in ('Older Xen Orchestra builds let remote attackers take control of managed hosts',
                     'Unpatched Xen Orchestra builds let remote attackers take control of managed hosts',
                     'Xen Orchestra builds before the fix let remote attackers take control of managed hosts'):
            self.assertEqual(version_omitted(plan, '/hook', kept), [], kept)

    def test_scope_word_moves_behind_the_product(self):
        """#237 runs (21.12): "Older Xen Orchestra builds ..." fails the contract name check (the capitalised scope word
        reads as part of the name); typography turns it into "Older builds of Xen Orchestra ..."."""
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import group_fixtures as G
        from c2worker.story_contract import Contract
        from c2worker.story import scope_after_product
        c25 = Contract(group=True)
        plan = StoryPlan(G.versioned_hook_job(1, c25), c25)
        self.assertEqual(scope_after_product(plan, '/hook', 'Older Xen Orchestra builds let attackers control managed hosts [1]'),
                         'Older builds of Xen Orchestra let attackers control managed hosts [1]')
        self.assertEqual(scope_after_product(plan, '/cover_line', 'Older Xen Orchestra builds let outsiders control hosts'),
                         'Older builds let outsiders control hosts')          # the product is optional in the line
        self.assertEqual(scope_after_product(plan, '/hook', 'Exposed Xen Orchestra console grants host control'),
                         'Exposed console of Xen Orchestra grants host control')
        same = 'Xen Orchestra builds before the fix let attackers control managed hosts'
        self.assertEqual(scope_after_product(plan, '/hook', same), same)
        self.assertEqual(scope_after_product(plan, '/hook', 'Older consoles let attackers in'), 'Older consoles let attackers in')
        self.assertEqual(scope_after_product(plan, '/cover_line', 'Older builds of Xen Orchestra let attackers control hosts [1]'),
                         'Older builds let attackers control hosts [1]')      # n4: 57 characters + marker > 60
        short = 'Older builds of Xen Orchestra let attackers in'
        self.assertEqual(scope_after_product(plan, '/cover_line', short), short)
        bad = 'Unpatched Xen Orchestra lets attackers control hosts'      # n3 run: once became "Unpatched hosts"
        self.assertEqual(scope_after_product(plan, '/cover_line', bad), 'Unpatched builds let attackers control hosts')
        self.assertEqual(scope_after_product(plan, '/hook', bad), 'Unpatched builds of Xen Orchestra let attackers control hosts')
        self.assertEqual(scope_after_product(plan, '/cover_line', 'Unpatched Xen Orchestra servers can be taken over'),
                         'Unpatched servers can be taken over')

    def test_name_typography_for_the_contract_name_scanner(self):
        """Real #236 runs (21.12): "Upgrade <Product> ..." is read as one unknown name, and a sentence after a closing
        {{placeholder}} starts with a capital in the middle of the masked text; typography fixes both only when the
        variant passes the name check."""
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import group_fixtures as G
        from c2worker.story import name_typography, scoped_line
        c25 = Contract(group=True)
        plan = StoryPlan(G.versioned_hook_job(1, c25), c25)
        f = '/what_to_do/1/text'
        self.assertEqual(name_typography(plan, f, 'Update the Xen Orchestra appliances to the fixed release [2]: {{fixed_versions}}'),
                         'Update your Xen Orchestra appliances to the fixed release [2]: {{fixed_versions}}')
        moved = name_typography(plan, f, 'Install the fixed release [2]: {{fixed_versions}} Additional hardening steps are '
                                         'listed in the advisory. [2]')
        self.assertEqual(moved, 'Additional hardening steps are listed in the advisory. [2] Install the fixed release [2]: '
                                '{{fixed_versions}}')
        fine = 'Install the fixed release [2]: {{fixed_versions}}'
        self.assertEqual(name_typography(plan, f, fine), fine)
        # owner 21.12: never "Upgrade your <product> and earlier versions" - the sentence is rebuilt or left to the repair
        from c2worker.story import _your_product
        self.assertEqual(_your_product(plan, 'Upgrade Xen Orchestra and earlier versions to the fixed release [2]'),
                         'Upgrade earlier Xen Orchestra versions to the fixed release [2]')
        self.assertEqual(_your_product(plan, 'Upgrade Xen Orchestra and earlier to the fixed release [2]'),
                         'Upgrade earlier Xen Orchestra versions to the fixed release [2]')
        odd = 'Upgrade Xen Orchestra quickly. [2]'
        self.assertEqual(_your_product(plan, odd), odd)
        self.assertNotIn('your Xen Orchestra and', name_typography(
            plan, f, 'Upgrade Xen Orchestra and earlier releases to the fixed release [2]: {{fixed_versions}}'))
        from c2worker.story import release_names
        self.assertEqual(release_names(plan, f, 'Install Xen Orchestra HF1 or later; HF1 adds hardening. [2]'),
                         'Install the hotfix or later; the hotfix adds hardening. [2]')
        self.assertEqual(release_names(plan, '/what_happened/0/text', 'HF1 shipped. [1]'), 'HF1 shipped. [1]')
        line = scoped_line(plan)
        self.assertTrue(line and line.startswith(('Older', 'Unpatched')), line)
        self.assertEqual(version_omitted(plan, '/cover_line', line), [])

    def test_headline_falls_back_to_an_earlier_passing_version(self):
        """#237 runs: the last repair left a cover line that fails while the draft's passed; the draft's line is
        restored (model text of this run), never a line the worker writes; a still failing history changes nothing."""
        pipe = StoryPipeline.__new__(StoryPipeline)
        good, bad = 'Unpatched servers can be taken over', 'Unauthenticated attackers can take control of managed hosts'
        pipe.assemble = lambda plan, st: ({}, [] if st['texts']['/cover_line'] == good else [('/cover_line', 'COVER_LINE_LENGTH')], [])
        state = {'texts': {'/cover_line': bad, '/hook': 'h'}, 'history': {'/cover_line': [good, bad, bad]}}
        diag = {}
        _d, findings, _w = pipe._headline_fallback(None, state, {}, [('/cover_line', 'COVER_LINE_LENGTH')], [], diag)
        self.assertEqual((findings, state['texts']['/cover_line'], diag['headline_restored']), ([], good, ['/cover_line']))
        state = {'texts': {'/cover_line': bad, '/hook': 'h'}, 'history': {'/cover_line': [bad, bad]}}
        _d, findings, _w = pipe._headline_fallback(None, state, {}, [('/cover_line', 'COVER_LINE_LENGTH')], [], diag)
        self.assertEqual((state['texts']['/cover_line'], diag['headline_restored']), (bad, []))

    def test_length_risk_hint_for_every_story(self):
        """#237: a story in bounds whose failing sentences would take it under the minimum gets a concrete length ask
        (advisory STORY_LENGTH_RISK), also when it is not a few-facts story."""
        from c2worker.story import fix_messages
        plan = StoryPlan(copy.deepcopy(INPUTS['drupal']), C)
        msgs, fields = fix_messages(plan, {}, [('/', 'STORY_LENGTH_RISK:452')], 'repair')
        body = json.dumps(msgs)
        self.assertIn('would have 452 words', body)
        self.assertIn('words longer', body)
        self.assertTrue(any(f.startswith('/what_it_is/') for f in fields))

    def test_journal_retention_covers_every_stage(self):
        from c2worker.storage import _JOURNAL_NAME
        for stage in ('job', 'plan', 'draft', 'scenario', 'verify', 'repair'):
            self.assertTrue(_JOURNAL_NAME.fullmatch('1797794388-237-a1-c%d-%s.bin' % (0 if stage == 'job' else 5, stage)), stage)

    def test_one_paragraph_per_passage(self):
        # one paragraph per passage outside what_to_do (unknowns: one per omission); what_to_do: one per instruction
        plan = StoryPlan(copy.deepcopy(INPUTS['drupal']), C)
        seen = [(u['section'], u['source_id'], tuple(sorted(u['fragment_ids'])), u['claim']) for u in plan.units.values()
                if u['section'] not in ('what_to_do', 'unknowns')]
        self.assertEqual(len(seen), len(set(seen)))
        steps = [tuple(u['focus']) for k, u in plan.units.items() if u['section'] == 'what_to_do' and not u.get('fixed')]
        self.assertEqual(len(steps), len(set(steps)))

    def test_hook_must_name_the_product(self):
        plan = StoryPlan(copy.deepcopy(EXAMPLE_JOB), C)
        self.assertFalse(hook_names_product(plan, 'This vulnerability is being exploited in the wild'))
        self.assertTrue(hook_names_product(plan, 'Xen Orchestra console can give attackers control of managed hosts'))
        self.assertFalse(hook_names_product(plan, 'Vates compromise can lead to a full XCP-ng node takeover'))   # vendor only
        drupal = StoryPlan(copy.deepcopy(INPUTS['drupal']), C)
        self.assertEqual((drupal.product, drupal.display), ('Drupal core', 'Drupal core'))   # release .3 product alias
        self.assertEqual(plan.display, plan.product)       # "Xen Orchestra" is a name: no vendor prefix as display


DRUPAL_V3 = {     # sentences of drupal-v3.md (offline run of 14.12, release .2) the owner rejected
    'invented': [
        'This file handles the connection to the database and the creation of the main administrator account.',
        'It typically writes the initial configuration to a settings file on the disk.',
        'These tools scan thousands of web addresses per minute to find common setup files.',
        'This process involves sending a crafted request that triggers the setup logic again.'],
    'general': ['An installer is the part of the software that sets up a new site.',
                'If the installer stays reachable while the site is in an unusual or incomplete state, an outsider can '
                'take the site over.'],
    'unknown': 'The sources do not say if it is apparent in the user interface if a site is in the affected vulnerable state',
    'copied': 'Certain sites in unusual or incomplete install states remain vulnerable to site takeover following that '
              'advisory, including production sites.',
    'filler': 'Many government agencies and large businesses rely on this software to manage their public information.',
    'core': 'Core provides the basic framework that allows these sites to function.',
    'scenario': ['Attackers are already exploiting it.', 'A sense of dread settles in.',
                 'Whether this happens could depend on the service configuration.',
                 'The exact number of victims could remain unclear.'],
}


class EditorialV4(unittest.TestCase):
    """The owner's review of drupal-v3.md (rules 1-5), on its own sentences."""

    def setUp(self):
        self.d = StoryPlan(copy.deepcopy(INPUTS['drupal']), C, keep_unsupported=True)

    def test_1_invented_technical_detail_is_found_and_dropped(self):
        found = technical_details(self.d, ' '.join(DRUPAL_V3['invented'] + DRUPAL_V3['general']))
        self.assertEqual([s for s, _w in found], DRUPAL_V3['invented'])
        self.assertIn('database', found[0][1])
        self.assertEqual(technical_details(self.d, 'Site owners should reset the password of the main account.'), [])  # the source says it
        text = ' '.join(DRUPAL_V3['general'] + DRUPAL_V3['invented'])
        self.assertEqual(trim(self.d, None, '/how_attack_works/0/text', 'explainer', text, 'UNSUPPORTED_TECHNICAL_DETAIL'),
                         ' '.join(DRUPAL_V3['general']))           # shorter, not rewritten
        doc = {'hook': 'x', 'what_it_is': [], 'what_happened': [], 'how_attack_works': [{'kind': 'explainer', 'text': text}],
               'what_this_means': {'text': ''}, 'what_to_do': [], 'unknowns': []}
        self.assertIn('crafted', details(self.d, doc, '/how_attack_works/0/text', 'UNSUPPORTED_TECHNICAL_DETAIL'))
        self.assertEqual(self.d.explainers['how_attack_works'], 1)

    def test_2_unknowns_never_restate_a_stated_fact(self):
        self.assertIn('not apparent in the user interface', unknown_restates_fact(self.d, DRUPAL_V3['unknown']))
        self.assertIsNone(unknown_restates_fact(self.d, 'The sources do not say how many sites are affected.'))
        # release .3: unknowns are the saved omissions of empty facts
        self.assertEqual([self.d.units[k]['topic'] for k in self.d.order if self.d.units[k]['section'] == 'unknowns'],
                         ['affected_count', 'actor'])
        ex = StoryPlan(copy.deepcopy(EXAMPLE_JOB), C)
        self.assertIn('U1', ex.order)
        self.assertIsNone(unknown_restates_fact(ex, 'The sources do not say whether every affected installation has '
                                                    'been reached by an attacker.'))

    def test_2_a_restating_unknown_is_dropped_whole(self):
        ex = StoryPlan(copy.deepcopy(EXAMPLE_JOB), C)
        state = {'texts': {f: 'text of %s' % (u or f) for f, k, u in ex.slots() if k != 'scenario'}}
        before = len([f for f in state['texts'] if f.startswith('/unknowns/')])
        StoryPipeline._drop_unit(ex, state, 'U1')
        self.assertNotIn('U1', ex.order)
        self.assertEqual(len([f for f in state['texts'] if f.startswith('/unknowns/')]), before - 1)
        self.assertEqual(state['texts']['/unknowns/0/text'], 'text of U2')
        self.assertEqual(state['texts']['/what_to_do/1/text'], 'text of A1')   # /0 is the update step code writes

    def test_3_retell_do_not_copy_and_no_dangling_references(self):
        field = '/what_happened/0/text'
        self.assertEqual(copied_sentences(self.d, field, DRUPAL_V3['copied']), [DRUPAL_V3['copied']])
        own = 'Existing production sites in this state are fixed only when an update hook runs.'
        a1 = self.d.units['A1']
        src = self.d.by_id[a1['source_id']]
        self.assertEqual(C.citation(own, [f['text'] for f in src['fragments'] if f['id'] in a1['fragment_ids']], a1['claim'], src['role']), 'PASS')
        self.assertEqual(copied_sentences(self.d, '/what_to_do/0/text', own), [])
        quoted = 'The advisory warns: "certain sites in unusual or incomplete install states remain vulnerable to site takeover".'
        self.assertEqual(copied_sentences(self.d, field, quoted), [])                     # one short quotation
        self.assertEqual(copied_sentences(self.d, field, quoted, quote_used=True), [quoted])  # not a second one
        self.assertEqual(dangling_references(DRUPAL_V3['copied']), [DRUPAL_V3['copied']])
        self.assertEqual(dangling_references('An earlier advisory fixed several installer flaws. Some sites remain '
                                             'exposed following that advisory.'), [])

    def test_4_scenario_style(self):
        got = scenario_style(self.d, ' '.join(['Imagine you run a site.'] + DRUPAL_V3['scenario']))
        self.assertEqual([c for c, _s in got], ['SCENARIO_BARE_EXPLOITED', 'SCENARIO_MELODRAMA',
                                                'SCENARIO_PATCH_SENTENCE', 'SCENARIO_PATCH_SENTENCE'])
        self.assertEqual(scenario_style(self.d, 'The developers have confirmed that attackers are already exploiting '
                                                'this weakness.'), [])
        state = {'texts': {}}
        StoryPipeline._apply(None, state, {SCENARIO_FIELD: 'An attacker could gain control of the site'})
        self.assertEqual(state['model_scenario'], 'An attacker could gain control of the site.')
        guide = scenario_guide(self.d, 'site_takeover', ['control_site'])
        self.assertIn('no melodrama', guide)
        self.assertIn('Do not add stock sentences', guide)

    def test_prompt_examples_obey_the_contract(self):
        # gemma copies examples literally: "you read a warning" (read = action root) and "fixed several installer
        # flaws" (several = a count fact) each cost a whole run
        import re
        import c2worker.story as st
        texts = st.RULES + list(st.HINTS.values()) + [scenario_guide(self.d, 'site_takeover', ['control_site'])]
        quoted = [q for t in texts for q in re.findall(r'e\.g\. "([^"]+)"', t)]
        self.assertTrue(quoted)
        numbers = st.NUMBER_WORDS.split()
        for q in quoted:
            self.assertFalse([w for w in re.findall(r'[a-z]+', q.lower()) if w in numbers], q)
        observed = next(q for q in quoted if 'already exploiting' in q)
        self.assertFalse(re.search(scenario_policy(C)['action_roots'], C.ref.norm(observed)), observed)
        self.assertEqual(scenario_style(self.d, observed[0].upper() + observed[1:] + '.'), [])   # not "bare"
        for q in quoted:                       # "the vendor ..." reads as a company name to the atom scanner
            if '{{' in q or not re.search(r'[A-Za-z]', q):
                continue
            body = re.sub(r'(?i)drupal(?: core)?|xen orchestra', 'it', q)
            self.assertEqual(C.atoms.text_check(body[0].upper() + body[1:], []), [], q)

    def test_5_small_things(self):
        self.assertEqual(table_last('Install the latest version: {{affected_table}}. An update hook must run.'),
                         'An update hook must run. Install the latest version: {{affected_table}}')
        # the version table only in what_to_do
        self.assertEqual([k for k in self.d.order if 'affected_table' in self.d.units[k]['placeholders']], ['AT'])
        self.assertEqual([k for k in self.d.order if self.d.units[k]['section'] == 'what_to_do'][-1], 'AT')   # table last
        self.assertEqual(filler_sentences(DRUPAL_V3['filler'] + ' Editors log in to a dashboard.'), [DRUPAL_V3['filler']])
        self.assertEqual(explainer_product_name(self.d, DRUPAL_V3['core']), [])     # .3 freezes "Drupal core" itself
        bare = copy.copy(self.d)
        bare.product, bare.display = 'Core', 'Drupal'                               # a one-word generic product
        self.assertEqual(explainer_product_name(bare, DRUPAL_V3['core']), [DRUPAL_V3['core']])
        self.assertIn('content management system', __import__('c2worker.story', fromlist=['x'])._rules(bare))
        ex = StoryPlan(copy.deepcopy(EXAMPLE_JOB), C)
        self.assertEqual(explainer_product_name(ex, 'Xen Orchestra manages hosts.'), [])   # its readers' name
        self.assertFalse(C.prose('Drupal sites run it.', 'explainer', 'Core', C.terms, self.d.entities) == 'PASS')  # contract: no "Drupal" yet


class ReleaseV3(unittest.TestCase):
    """Release .3 and the owner's review of drupal-v4 / xen-v4: length, actions, scenario, unknowns, cover hook."""

    def setUp(self):
        self.d = StoryPlan(copy.deepcopy(INPUTS['drupal']), C)
        self.x = StoryPlan(copy.deepcopy(EXAMPLE_JOB), C)

    def test_2_length_floor_is_the_contracts_and_no_filler_is_asked(self):
        import c2worker.story as st
        self.assertEqual(st.LENGTH_BOUNDS, tuple(C.policy['word_count']))      # release .4: 450-900
        self.assertEqual(st.LENGTH_BOUNDS, (450, 900))
        lo, hi = C.policy['target_words']
        self.assertTrue(lo <= st.TARGET_WORDS <= hi)
        msgs = st.draft_messages(self.d, {'intents': [], 'attack_type': 'site_takeover', 'consequence_ids': ['control_site']})
        self.assertIn('never pad', msgs[1]['content'])
        self.assertNotIn('how this kind of software or weakness works', st._hint('STORY_LENGTH:520'))
        self.assertEqual(self.d.explainers['what_it_is'], 2)  # at most two background paragraphs

    def test_2_explained_once(self):
        doc = {'what_it_is': [{'text': 'An installer is the part of a content system that sets up a new site and '
                                       'creates its first pages.'}]}
        again = 'An installer is the part of a content system that sets up a new site and creates pages.'
        self.assertEqual(st_repeated(doc, again + ' If it stays reachable, outsiders can use it.', self.d), [again])
        self.assertEqual(st_repeated(doc, 'If it stays reachable, outsiders can use it.', self.d), [])

    def test_3_every_step_is_its_own_paragraph_with_its_details(self):
        steps = [self.d.units[k] for k in self.d.order if self.d.units[k]['section'] == 'what_to_do']
        focus = [' '.join(u['focus'] or []) for u in steps]
        self.assertTrue(any('update.php' in f for f in focus))
        self.assertTrue(any('logs' in f for f in focus))
        self.assertTrue(any('email address' in f and 'password' in f for f in focus))
        self.assertTrue(any('hacked' in f for f in focus))
        # pilot 5: the releases are told once - code writes the update step first and the bare table last
        self.assertEqual([u['placeholders'] for u in steps if u['placeholders']], [['affected_table']])
        self.assertEqual((steps[0]['key'], steps[0]['fixed']), ('AV', 'Install the latest version (see the table below).'))
        self.assertEqual((steps[-1]['key'], steps[-1]['fixed']), ('AT', '{{affected_table}}'))
        self.assertEqual([u for u in steps if 'Install the latest version' in ' '.join(u['focus'] or [])], [])
        a = next(k for k in self.d.order if 'update.php' in ' '.join(self.d.units[k]['focus'] or []))
        field = next(f for f, _k, u in self.d.slots() if u == a)
        from c2worker.story import vague_action
        self.assertTrue(vague_action(self.d, field, 'An update hook must be run on existing sites.'))
        self.assertEqual(vague_action(self.d, field, 'Run update.php so the update hook repairs existing sites.'), [])
        logs = next(k for k in self.d.order if 'logs' in ' '.join(self.d.units[k]['focus'] or []))
        field = next(f for f, _k, u in self.d.slots() if u == logs)
        self.assertIn('missing: account', vague_action(self.d, field, 'Review the administrator settings.'))

    def test_3_fixed_versions_are_required(self):
        _p, _o, (doc, _prov, _d) = run()
        doc = copy.deepcopy(doc)
        for p in doc['what_to_do']:
            p['text'] = p['text'].replace('{{fixed_versions}}', 'the fixed release').replace('{{affected_table}}', 'the table')
        self.assertIn('FIX_VERSIONS_MISSING', [c for _f, c in check(self.x, doc)])

    def test_4_scenario_starts_from_the_news(self):
        self.assertEqual([c for c, _s in scenario_style(self.d, 'That morning a warning lands in your inbox.')],
                         ['SCENARIO_STOCK_OPENING'])
        self.assertEqual([c for c, _s in scenario_style(self.d, 'You open your laptop with a coffee.')],
                         ['SCENARIO_STOCK_OPENING'])
        guide = scenario_guide(self.x, 'auth_bypass', ['access_protected_functions'])
        self.assertIn('virtualization', guide)                                  # the system type from the sources
        self.assertNotIn('sites like yours', guide)
        self.assertIn('website', scenario_guide(self.d, 'site_takeover', ['control_site']))
        self.assertIn('its subject is the attacker', guide)                     # never "a gap could gain control"
        self.assertNotIn('the gap you described', guide)
        self.assertEqual(sv.system_kind('Xen Orchestra manages virtual machines and pools of hosts.'), 'virtualization')
        self.assertEqual(sv.system_kind('Exchange mail servers and mailboxes.'), 'mail')
        self.assertEqual(sv.join_effects('It could gain control of the site, change the site settings, and read the '
                                         'data held by the site.'),
                         'It could gain control of the site and change the site settings and read the data held by the site.')

    def test_verify_reads_every_text_for_sense(self):
        texts = {f: 'x' for f, k, _u in self.x.slots() if k != 'scenario'}
        texts[SCENARIO_FIELD] = 'Imagine you run it.'
        msgs, fields = sv.fix_messages(self.x, texts, [], 'verify')
        self.assertIn('READ FOR SENSE', msgs[1]['content'])
        self.assertIn('previous advisory are both being protected', msgs[1]['content'])
        self.assertEqual(set(fields), set(texts) - set(self.x.fixed_texts()))   # any field may come back, except code's
        msgs, fields = sv.fix_messages(self.x, texts, [('/hook', 'STYLE_HEADLINE')], 'repair')
        self.assertNotIn('READ FOR SENSE', msgs[1]['content'])
        self.assertEqual(fields, ['/hook'])

    def test_5_unknowns_come_from_the_saved_omissions(self):
        u = [self.d.units[k] for k in self.d.order if self.d.units[k]['section'] == 'unknowns']
        ok = [{'claim': 'source_limit', 'support_id': u[0]['support_id'], 'source_id': u[0]['source_id']}]
        self.assertTrue(sv.unknown_supported(self.d, ok, 'The sources do not say how many sites are affected.'))
        self.assertFalse(sv.unknown_supported(self.d, ok, 'The sources do not say when it started.'))  # not its topic
        self.assertFalse(sv.unknown_supported(self.d, [dict(ok[0], support_id='NOPE')], 'how many'))
        self.assertIn('not apparent in the user interface', unknown_restates_fact(self.d, DRUPAL_V3['unknown']))

    def test_cover_hook_is_a_whole_phrase_and_never_cut(self):
        self.assertEqual(sv.cover_line('Xen Orchestra compromise can lead to a a'), 'Xen Orchestra compromise')
        # owner 24.12: a line over the length is not cut, the caller takes a complete shorter one
        self.assertEqual(sv.cover_line('Drupal core sites can be taken over through an exposed installer'), '')
        self.assertEqual(sv.cover_line('Drupal core sites can be taken over via�'), 'Drupal core sites can be taken over')
        self.assertEqual(sv.cover_line('the the installer'), 'the installer')
        self.assertEqual(sv.cover_line('An installer left open to the whole web can let in an'), '')
        for t in ('Xen Orchestra compromise can lead to a a', 'An open installer can let in an'):
            out = sv.cover_line(t)
            self.assertLessEqual(len(out), 40)
            self.assertNotRegex(out, sv.DANGLING_END)
            self.assertNotRegex(out, r'\b(\w+) \1\b')
        pipe = StoryPipeline(ReplayOllama(), Journal(), C, 'x', 'y')
        cover = pipe.cover(self.x, {'plan': {'cover': {'hook': 'can lead to a a', 'scene_lines': []}}})
        self.assertEqual(cover['hook'], 'Xen Orchestra login bypass')           # product + attack type fallback

    def test_xen_what_it_is_claims_need_a_source(self):
        v4 = ['Its login tokens are signed with a secret key.', 'An attacker could mount a disk to steal data.',
              'The service treats an absence of data as success.']
        found = technical_details(self.x, ' '.join(v4 + ['A management console is where people control a service.']))
        self.assertEqual([s for s, _w in found], v4)


class ReleaseV4(unittest.TestCase):
    """c2-story-20261214.4: identifiers, Xen two-channel rows, product in both hooks, the separate scenario call."""

    def test_identifiers_are_regenerated_like_the_vps(self):
        s = INPUTS['drupal']['input']['evidence_snapshot']
        got = [f for f in s['fact_ledger'] if f.get('name_type') == 'identifier']
        self.assertEqual([f['aliases'][0] for f in got], [x for x in (f['aliases'][0] for f in got) if x == 'user 1' or x.startswith('SA-CORE-')])
        self.assertTrue(any(l['pointer'].endswith('/vendor_bulletin/advisory_id') for f in got for l in f['locations']))
        self.assertEqual(got, story_input.identifiers(s, C))
        changed = copy.deepcopy(INPUTS['drupal'])
        for f in changed['input']['evidence_snapshot']['fact_ledger']:
            if f.get('name_type') == 'identifier':
                f['aliases'] = ['SA-CORE-2000-001']
        with self.assertRaises(Invalid):
            story_check.validate_job24(changed, S24, C)

    def test_identifier_is_masked_and_bound_only_with_its_proof(self):
        plan = StoryPlan(copy.deepcopy(INPUTS['drupal']), C)
        ident = next(f for f in plan.snap['fact_ledger'] if f.get('name_type') == 'identifier' and f['aliases'][0] != 'user 1')
        text = 'The project published %s for this issue [1].' % ident['aliases'][0]
        spans, plain = sv.identifier_spans(plan, text)
        self.assertEqual([(a, b) for a, b, _f in spans], [(text.index('SA-'), text.index('SA-') + len(ident['aliases'][0]))])
        self.assertNotRegex(sv.MARKER.sub('', plain), r'[0-9]')
        loc = ident['locations'][0]
        cve = plan.snap['scope']['target']['cve']
        src = plan.by_id[loc['source_id']]
        with_cve = [f['id'] for f in src['fragments'] if cve in f['text']]
        self.assertIsNone(sv.identifier_location(plan, ident['id'], [{'source_id': 'other', 'fragment_ids': with_cve}]))
        self.assertEqual(sv.identifier_location(plan, ident['id'], [{'source_id': src['id'], 'fragment_ids': with_cve}]), 0)

    def test_xen_two_channel_row_is_split(self):
        s = copy.deepcopy(EXAMPLE_JOB['input']['evidence_snapshot'])
        row = s['article_support']['affected_rows'][0]
        src = next(x for x in s['sources'] if x['id'] == row['source_id'])
        frag = next(f for f in src['fragments'] if f['id'] in row['fragment_ids'])
        frag['text'] += ' Xen Orchestra before 5.1.2 (stable) and 5.2.1 (latest); fixed in 5.2.1 and Xen Orchestra 5.1.2.'
        row.update(component='Xen Orchestra', vulnerable='before 5.1.2 (stable) and 5.2.1 (latest)', fixed='5.2.1 and Xen Orchestra 5.1.2')
        s['topic']['vendor_id'] = 'vates'
        table = story_input.support(s, C)['facts']['affected_table']
        self.assertEqual(table[:2], [{'component': 'Xen Orchestra (stable)', 'vulnerable': '< 5.1.2', 'fixed': '5.1.2'},
                                     {'component': 'Xen Orchestra (latest)', 'vulnerable': '< 5.2.1', 'fixed': '5.2.1'}])

    def test_both_hooks_name_the_product(self):
        _p, _o, (doc, _prov, _d) = run()
        plan = StoryPlan(copy.deepcopy(EXAMPLE_JOB), C)
        for hook in (doc['hook'], doc['cover']['hook']):
            self.assertTrue(sv.hook_names_product(plan, hook), hook)
        d = StoryPlan(copy.deepcopy(INPUTS['drupal']), C)
        self.assertTrue(sv.hook_names_product(d, 'Drupal sites at risk'))      # policy alias of Drupal core
        self.assertFalse(sv.hook_names_product(d, 'Your site at risk'))

    def test_scenario_example_passes_the_filter(self):
        self.assertEqual(C.ref.scenario_text('site_takeover', ['control_site'], sv.SCENARIO_EXAMPLE, False), 'PASS')
        self.assertEqual(sv.scenario_code(StoryPlan(copy.deepcopy(INPUTS['drupal']), C), 'site_takeover', ['control_site'],
                                          sv.SCENARIO_EXAMPLE), 'PASS')     # atoms too: no number word ('at first')
        for bad in ('lies', 'fake news', 'browser', 'already'):
            self.assertNotIn(bad, sv.SCENARIO_EXAMPLE)
        self.assertEqual(len(__import__('re').findall(r'\bYou check\b', sv.SCENARIO_EXAMPLE)), 1)

    def test_backup_replays_after_a_primary_verify_failure(self):
        # release .5: a primary verify failure after the scenario call allows the full backup replay; both attempts kept
        ol = ReplayOllama(fail={(sv.PRIMARY, 'fix'): 'timeout'})
        try:
            _p, _o, (_doc, prov, _d) = run(ollama=ol)
        except PipelineFailed as e:                     # eight calls used: no repair is left for the backup
            self.assertEqual(e.code, 'LOCAL_FACT_CHECK_FAILED')
            prov = None
            calls = e.detail['calls']
        else:
            calls = prov['calls']
        self.assertEqual([c['stage'] for c in calls], ['plan', 'draft', 'scenario', 'verify'] * 2)
        self.assertEqual([c['model'] for c in calls], [sv.PRIMARY] * 4 + [sv.BACKUP] * 4)
        self.assertEqual(calls[3]['outcome'], 'timeout')
        if prov is not None:
            self.assertEqual((prov['model'], prov['fallback_reason']), (sv.BACKUP, 'primary_timeout'))
            self.assertEqual(C.provenance(prov, EXAMPLE_JOB['input']['generation']), 'PASS')
        # a failed scenario call cannot be recorded: the job fails (retryable), no backup
        ol = ReplayOllama(fail={(sv.PRIMARY, 'scenario'): 'timeout'})
        with self.assertRaises(PipelineFailed) as e:
            run(ollama=ol)
        self.assertEqual([c['stage'] for c in e.exception.detail['calls']], ['plan', 'draft', 'scenario'])
        self.assertTrue(e.exception.retryable)
        self.assertNotIn(sv.BACKUP, [m for m, _s, _x in ol.seen])
        ol = ReplayOllama(fail={(sv.PRIMARY, 'draft'): 'timeout'})      # before the scenario call the fallback stays
        _p, _o, (_doc, prov, _d) = run(ollama=ol)
        self.assertEqual(prov['model'], sv.BACKUP)
        self.assertEqual(C.provenance(prov, EXAMPLE_JOB['input']['generation']), 'PASS')

    def test_scenario_call_temperature(self):
        _p, _o, (_doc, prov, _d) = run()
        gen = EXAMPLE_JOB['input']['generation']['parameters']
        for c in prov['calls']:
            want = dict(gen, temperature=0.7) if c['stage'] == 'scenario' else gen
            self.assertEqual(c['parameters'], want, c['stage'])
        self.assertEqual(prov['parameters'], gen)
        self.assertEqual(C.provenance(prov, EXAMPLE_JOB['input']['generation']), 'PASS')


class Warnings(unittest.TestCase):
    def test_new_term_warns_and_entities_stay_blocked(self):
        plan = StoryPlan(copy.deepcopy(EXAMPLE_JOB), C)
        _p, _o, (doc, _prov, _d) = run()
        field = '/what_it_is/0/text'
        doc = copy.deepcopy(doc)
        doc['what_it_is'][0]['text'] += ' Many teams pair it with Prometheus dashboards.'
        findings = check(plan, doc)
        self.assertIn((field, 'UNKNOWN_NAME'), findings)
        w = eligible_warnings(plan, doc, findings)
        self.assertEqual(w, [{'field': field, 'word': 'Prometheus', 'rule': 'UNKNOWN_NAME', 'level': 'warn'}])
        doc['fact_bindings'] = fact_bindings(plan, doc, w)
        self.assertEqual(check(plan, doc, w), [])
        doc['what_it_is'][0]['text'] = doc['what_it_is'][0]['text'].replace('Prometheus', 'Microsoft')
        self.assertEqual(eligible_warnings(plan, doc, check(plan, doc)), [])         # a recognised entity: no warning

    def test_common_term_becomes_a_contract_warning(self):
        pipe, _o, (doc, _prov, _diag) = run()
        plan = StoryPlan(copy.deepcopy(EXAMPLE_JOB), C)
        common = [t for t in C.policy.get('common_terms', []) if ' ' not in t and t.isalpha()]
        self.assertTrue(common)
        word = next(t for t in common if t.lower() not in json.dumps(EXAMPLE_JOB).lower())
        doc = copy.deepcopy(doc)
        doc['what_it_is'][0]['text'] += ' The %s also matters here.' % word.capitalize()
        findings = check(plan, doc)
        if not any(code == 'UNKNOWN_NAME' for _f, code in findings):
            self.skipTest('the term is known to the contract scanner')
        warnings = eligible_warnings(plan, doc, findings)
        self.assertTrue(warnings)
        for w in warnings:
            self.assertEqual(set(w), {'field', 'word', 'rule', 'level'})
            self.assertEqual(w['rule'], 'UNKNOWN_NAME')
            self.assertIn(w['level'], ('warn', 'known'))
        doc['fact_bindings'] = fact_bindings(plan, doc, warnings)
        self.assertEqual(check(plan, doc, warnings), [])


class Pilot5(unittest.TestCase):
    """Owner review before pilot 5: the update step and the version table by code, the guide title as the source
    writes it, names and technical terms are not copying, thin stories explain the mechanism, a scenario the contract
    filter passes is never rewritten."""

    def setUp(self):
        self.d = StoryPlan(copy.deepcopy(INPUTS['drupal']), C)
        self.x = StoryPlan(copy.deepcopy(EXAMPLE_JOB), C)

    def _doc(self, plan, field, text):
        doc = {'hook': '', 'what_this_means': {'text': ''}}
        for sec in C.sections:
            if sec not in ('hook', 'what_this_means'):
                doc[sec] = []
        doc['what_to_do'] = [{'kind': 'fact', 'text': 'x'}] * int(field.split('/')[2]) + [{'kind': 'fact', 'text': text}]
        return doc

    def test_1_update_step_first_table_last_by_code(self):
        for plan, step in ((self.d, 'Install the latest version (see the table below).'),
                           (self.x, 'Apply the fixed release (see the table below).')):
            wtd = [f for f, _k, _u in plan.slots() if f.startswith('/what_to_do/')]
            fixed = plan.fixed_texts()
            self.assertEqual((fixed[wtd[0]], fixed[wtd[-1]]), (step, '{{affected_table}}'))
            av = plan.units['AV']
            src = plan.by_id[av['source_id']]
            frs = [f['text'] for f in src['fragments'] if f['id'] in av['fragment_ids']]
            self.assertEqual(C.citation(step, frs, 'fix', src['role']), 'PASS')     # the contract support filter
            self.assertNotIn(wtd[0], sv.draft_schema(plan)['properties']['texts']['properties'])
            self.assertNotIn(wtd[-1], sv.draft_schema(plan)['properties']['texts']['properties'])
            self.assertIn('Code writes the first what_to_do step', sv.draft_messages(plan, {})[1]['content'])
        # the vendor step "Apply the fixed release for the installed channel" is that update step: told once
        self.assertFalse(any('Apply the fixed release' in ' '.join(u['focus'] or []) for u in self.x.units.values()
                             if u['section'] == 'what_to_do'))
        # verify and repair never change them
        fixed = self.x.fixed_texts()
        f0 = next(iter(fixed))
        state = {'texts': dict(fixed), 'fixed': fixed}
        StoryPipeline._apply(object(), state, {f0: 'Install version one point two.'})
        self.assertEqual(state['texts'][f0], fixed[f0])
        _msgs, fields = sv.fix_messages(self.x, dict(fixed), [(f0, 'CITATION_UNSUPPORTED')], 'repair')
        self.assertEqual(fields, [])

    def test_2_guide_title_as_the_source_writes_it(self):
        key = next(k for k in self.d.order if sv.guide_titles(self.d, k))
        self.assertEqual(sv.guide_titles(self.d, key), ['Your Drupal site got hacked. Now what?'])
        field = next(f for f, _k, u in self.d.slots() if u == key)
        self.assertIn('"Your Drupal site got hacked. Now what?"', sv._unit_view(self.d, key)['quote_title_exactly'])
        self.assertEqual(sv.guide_title(self.d, field, 'If your site was compromised, review the guide your drupal site '
                                                        'got hacked now what.'),
                         'If your site was compromised, review the guide "Your Drupal site got hacked. Now what?"')
        self.assertTrue(sv.missing_title(self.d, field, "Review the project's guide for hacked sites."))
        text = 'If your site was compromised, review the guide "Your Drupal site got hacked. Now what?" [1]'
        self.assertFalse(sv.missing_title(self.d, field, text))
        # release .5: the contract masks the opening "Your" of a cited title itself (mask_quote_leads), so no warning
        # is sent; "Drupal" stays a bound name fact
        self.assertEqual(sv.title_warnings(self.d, self._doc(self.d, field, text)), [])
        with self.assertRaises(C.atoms.Rejected):
            C.atoms.text_check(text, sv.scan_ledger(self.d))
        self.assertTrue(C.atoms.text_check(sv._masked(text, [], field, self.d), sv.scan_ledger(self.d)))
        # any other quotation mark in a fact paragraph is ACTIVE_CONTENT for the contract: typography drops it
        self.assertEqual(sv.strip_quotes(self.d, field, 'Check the "admin" page. ' + text),
                         'Check the admin page. ' + text)
        # the quotation never splits a sentence (copy check, local trim)
        self.assertEqual(len(sv.sentence_spans(text)), 1)

    def test_3_names_and_terms_are_not_copying(self):
        xen = StoryPlan(copy.deepcopy(INPUTS['xen']), C)
        src = 'An adversary can bypass authentication and perform actions with administrator privilege in Xen Orchestra.'
        mine = 'An adversary can bypass authentication and perform actions with administrator privilege in {{cve}}.'
        self.assertGreaterEqual(sv._run(mine, src), sv.COPY_RUN)                # counted word by word
        self.assertLess(sv._run(mine, src, xen), sv.COPY_RUN)                   # terms do not count
        plain = 'the attacker sends one request and then the program simply trusts it'
        self.assertEqual(sv._run(plain, plain, xen), sv._run(plain, plain))    # ordinary words still count
        # the copied sentence comes back as written (placeholders kept), so the local trim can drop it
        field = next(f for f, _k, u in xen.slots() if u and xen.units[u]['section'] == 'what_happened')
        key = {f: u for f, _k, u in xen.slots()}[field]
        copied = re.sub(r'\s+', ' ', xen.units[key]['text']).split('. ')[0].rstrip('.') + ' in {{cve}}.'
        if sv._run(copied, xen.units[key]['text'], xen) >= sv.COPY_RUN:
            self.assertEqual(sv.copied_sentences(xen, field, copied + ' The developers fixed it.'), [copied])

    def test_4_few_facts_explain_the_mechanism(self):
        self.assertEqual(self.d.explainers['how_attack_works'], 1)
        self.assertEqual(self.x.explainers['how_attack_works'], 2)
        self.assertGreater(self.x.mechanism_words(), self.d.mechanism_words())
        self.assertGreaterEqual(self.x.steps_words(), 60)
        content = sv.draft_messages(self.x, {})[1]['content']
        self.assertIn('explain_these_facts', content)
        self.assertIn('walk the reader through the attack in order', content)
        self.assertIn('how the attacked part works when nothing is wrong', content)

    def test_5_a_passing_scenario_is_never_rewritten(self):
        pipe = StoryPipeline(None, None, C, 'v', 'o')
        text = SCENARIO_V5 = (
            'Imagine you manage a website and a stranger finds this unlocked door. Nobody hands them a password; the '
            'weakness in the software is enough to let them in. An attacker who gets this far could take over your site '
            'and adjust your site settings and see your site data. To your visitors, everything would look normal for '
            'a while, as the stranger quietly acts as the owner behind the scenes and adds accounts that you never '
            'created. You check the list of administrator accounts and find a name that you do not recognize. That is '
            'the moment when a routine update stops feeling optional and turns into the most important job of the week.')
        state = {'plan': {'attack_type': 'site_takeover', 'consequence_ids': ['control_site']}, 'texts': {},
                 'scenario_path': 'model'}
        pipe._apply(state, {SCENARIO_FIELD: SCENARIO_V5})
        self.assertTrue(pipe.scenario_passes(self.d, state))
        state['scenario_locked'] = True
        pipe._apply(state, {SCENARIO_FIELD: 'Imagine something else.'})
        self.assertEqual(state['model_scenario'], text)
        _m, fields = sv.fix_messages(self.d, {SCENARIO_FIELD: text, '/hook': 'x'}, [], 'verify', None, True)
        self.assertNotIn(SCENARIO_FIELD, fields)
        # the contract's own wording only, the plainest alternative of each effect pattern
        for at, ids in C.consequences['types'].items():
            for i in ids:
                self.assertEqual(sv.found_effects(self.d, at, 'An attacker could %s.' % EFFECT_PHRASES[i]), [i], i)
        roots = sv.scenario_policy(C)['action_roots']
        for _verb, words in sv.SAFE_SWAPS:
            self.assertIsNone(re.search(roots, words), words)
        state['scenario_locked'] = False
        pipe._apply(state, {SCENARIO_FIELD: 'Imagine it. An attacker could reach restricted features and.'})
        self.assertTrue(state['model_scenario'].endswith('reach restricted features.'))


class Wire(unittest.TestCase):
    def test_status_tuple_by_profile(self):
        s = copy.deepcopy(CYCLE24['status_response']) if 'status_response' in CYCLE24 else None
        if s is None:
            self.skipTest('no status response in the cycle example')
        self.assertTrue(tuple_matches(s, s['illustrations_policy'], WIRE['2.4']))
        self.assertFalse(tuple_matches(s, s['illustrations_policy'], WIRE['2.3']))

    def test_wake_enabled_in_status(self):
        class T:
            protocol = '2.4'
            image_policy = 'c2-illustrations/2'

            def __init__(self):
                self.sent = []

            def call(self, route, body, **kw):
                self.sent.append(body)
                raise RuntimeError('stop')

        for proto in ('2.3', '2.4'):
            schemas = h.SCHEMAS if proto == '2.3' else S24
            for state, want in ((lambda: True, {'enabled': True}), (lambda: False, {'enabled': False}), (lambda: None, None)):
                t = T()
                t.protocol = proto
                w = Worker(t, Journal(), schemas, h.SCANNER, h.CAPS, ReplayOllama(), h.CONTEXTS)
                w.wake_state = state
                with self.assertRaises(RuntimeError):
                    w._status_call(None)
                body = t.sent[0]
                self.assertEqual(body.get('wake'), want)
                self.assertTrue(schemas.is_valid('status.schema.json#/$defs/request', body), (proto, want))
        t = T()
        w = Worker(t, Journal(), S24, h.SCANNER, h.CAPS, ReplayOllama(), h.CONTEXTS)       # config wake_status off
        with self.assertRaises(RuntimeError):
            w._status_call(None)
        self.assertNotIn('wake', t.sent[0])

    def test_worker_route_24(self):
        class T:
            protocol = '2.4'
            image_policy = 'c2-illustrations/2'
            sent = []

            def secrets(self):
                return []

            def call(self, route, body, **kw):
                self.sent.append((route, body))
                return {}

        class HB:
            phase = 'plan'
            cancel = threading.Event()
            reason = None

        job = copy.deepcopy(EXAMPLE_JOB)
        w = Worker(T(), Journal(), S24, h.SCANNER, h.CAPS, ReplayOllama(), h.CONTEXTS)
        self.assertTrue(S24.is_valid('status.schema.json#/$defs/request', {
            'schema': 'cyberdat-content-status-request/2.4', 'protocol': '2.4', 'request_id': '6f1b4c1e-8d4e-4c55-9a43-0a3f1c2b7d10',
            'worker_version': 'x', 'capabilities': w.capabilities(), 'current_job_id': None}))
        identity = w.identity_of(job)
        self.assertIsNone(w.check_job(job, identity))
        w.server_to_local = lambda utc: time.time() + 3600
        kind, generated = w.generate(job, identity, HB())
        self.assertEqual(kind, 'generated')
        route, body = w.local_checks(job, identity, *generated)
        self.assertEqual(route, 'complete')
        self.assertEqual((body['schema'], body['result']['schema']), ('cyberdat-content-complete-request/2.4', 'cyberdat-content-result/2.4'))
        self.assertEqual(body['result']['local_checks']['policy'], 'c2-facts/12')



class PilotPrep(unittest.TestCase):
    """Last polish before pilot 5: a short headline in the story's own words, the CVE id is not the place of the flaw,
    the cover hook takes over the system (not its users), "nightmare" is not melodrama."""

    def setUp(self):
        self.x = StoryPlan(copy.deepcopy(EXAMPLE_JOB), C)

    def test_cve_is_not_the_place_of_the_flaw(self):
        f = next(f for f, k, _u in self.x.slots() if k == 'fact' and f.startswith('/what_happened/'))
        text = 'An exposed console can give attackers control of managed hosts in {{cve}}.'
        self.assertEqual(sv.cve_location(self.x, f, text),
                         'An exposed console can give attackers control of managed hosts in Xen Orchestra ({{cve}}).')
        kept = 'The flaw in Xen Orchestra ({{cve}}) gives attackers control of managed hosts.'
        self.assertEqual(sv.cve_location(self.x, f, kept), kept)
        self.assertEqual(sv.cve_location(self.x, f, 'Nothing about cars in {{cve}}.'), 'Nothing about cars in {{cve}}.')

    def test_headline_and_cover_rules_in_prompts(self):
        rules = sv._rules(self.x)
        self.assertIn('at most 80 characters', rules)
        self.assertIn('never copy that sentence', rules)
        self.assertIn('never "in {{cve}}"', rules)
        plan_prompt = sv.plan_messages(self.x)[1]['content']
        self.assertIn('never its users or people', plan_prompt)

    def test_nightmare_is_not_melodrama(self):
        self.assertFalse(sv.MELODRAMA.search('This turns a simple setup into a nightmare.'))
        self.assertTrue(sv.MELODRAMA.search('Your heart sinks as a cold sweat runs down your back.'))

class FewFactsLength(unittest.TestCase):
    """Pilot 5 / v9: Xen (few facts) ended at 427 and 430 words - verify and repair dropped unsupported sentences.
    A few-facts story asks for more in the draft and keeps each explainer inside a range in verify and repair."""

    def test_draft_aims_higher_only_with_few_facts(self):
        ex, dr = StoryPlan(copy.deepcopy(EXAMPLE_JOB), C), StoryPlan(copy.deepcopy(INPUTS['drupal']), C)
        self.assertTrue(ex.few_facts())
        self.assertFalse(dr.few_facts())
        self.assertEqual((ex.target_words(), dr.target_words()), (sv.LOW_FACT_DRAFT, sv.TARGET_WORDS - 60))
        self.assertEqual(ex.explainer_ask('/how_attack_works/0/text'), sv.MECHANISM_WORDS + sv.LOW_FACT_EXTRA)
        self.assertEqual(ex.explainer_ask('/how_attack_works/2/text'), ex.steps_words() + sv.LOW_FACT_EXTRA)
        self.assertEqual(dr.explainer_ask('/how_attack_works/0/text'), dr.mechanism_words())   # unchanged path
        self.assertIsNone(dr.keep_words('/what_it_is/0/text'))
        msgs = sv.draft_messages(ex, {'angle': '', 'intents': []})
        self.assertIn('about %d words' % sv.LOW_FACT_DRAFT, msgs[1]['content'])
        self.assertIn('The sources hold few facts', msgs[1]['content'])
        self.assertNotIn('The sources hold few facts', sv.draft_messages(dr, {'angle': '', 'intents': []})[1]['content'])

    def test_repair_keeps_explainers_in_a_range(self):
        ex = StoryPlan(copy.deepcopy(EXAMPLE_JOB), C)
        f = '/what_it_is/0/text'
        msgs, fields = sv.fix_messages(ex, {f: 'text'}, [(f, 'UNSUPPORTED_TECHNICAL_DETAIL')], 'repair')
        self.assertEqual(fields, [f])
        self.assertIn('between %d and %d words' % (ex.keep_words(f), ex.explainer_ask(f) + sv.KEEP_SLACK), msgs[1]['content'])
        dr = StoryPlan(copy.deepcopy(INPUTS['drupal']), C)
        msgs, _ = sv.fix_messages(dr, {f: 'text'}, [(f, 'UNSUPPORTED_TECHNICAL_DETAIL')], 'repair')
        self.assertNotIn('between ', msgs[1]['content'])

    def test_short_story_hint_names_the_words_to_add(self):
        ex = StoryPlan(copy.deepcopy(EXAMPLE_JOB), C)
        msgs, fields = sv.fix_messages(ex, {}, [('/', 'STORY_LENGTH:430')], 'repair')
        exp = [x for x, k, _u in ex.slots() if k == 'explainer']
        self.assertEqual(sorted(fields), sorted(exp))
        add = -(-(sv.LOW_FACT_TARGET - 430) // len(exp))
        self.assertIn('aim for about %d' % sv.LOW_FACT_TARGET, msgs[1]['content'])
        self.assertIn('about %d words longer' % add, msgs[1]['content'])

class Pilot5VpsValidate(unittest.TestCase):
    """Pilot 5 #18/#19: VPS f8a07a54 (PHP) refused /hook UNBOUND_FACT that the Python reference passed: PHP requires the
    ledger location of every bound name to lie in a fragment cited by the same field. Synthetic contract example only."""

    def setUp(self):
        _pipe, _ol, (self.doc, _prov, _diag) = run()
        self.job = copy.deepcopy(EXAMPLE_JOB)

    def _cited_binding(self, plan):
        bad = set(sv.uncited_name_locations(plan, self.doc))
        for b in self.doc['fact_bindings']:
            item = next(f for f in plan.snap['fact_ledger'] if f['id'] == b['fact_id'])
            if (b['field'], b['fact_id']) not in bad and not item['locations'][b['location_index']]['pointer'].endswith('/advisory_id'):
                return b, item
        self.skipTest('no binding with a cited location in the example')

    def _uncited_location(self, plan, field):
        cited = {(a['source_id'], f) for a in self.doc['attributions'] if a['field'] == field for f in a['fragment_ids']}
        for si, s in enumerate(plan.snap['sources']):
            for fi, fr in enumerate(s['fragments']):
                if (s['id'], fr['id']) not in cited:
                    return {'source_id': s['id'], 'pointer': '/sources/%d/fragments/%d/text' % (si, fi), 'start': 0, 'end': 1}
        self.skipTest('every fragment is cited')

    def test_binding_prefers_the_location_cited_by_the_same_field(self):
        plan = StoryPlan(self.job, C)
        b, item = self._cited_binding(plan)
        good = item['locations'][b['location_index']]
        item['locations'][:] = [self._uncited_location(plan, b['field']), good]
        got = [x for x in fact_bindings(plan, self.doc) if x['field'] == b['field'] and x['fact_id'] == b['fact_id']]
        self.assertTrue(got)
        self.assertTrue(all(x['location_index'] == 1 for x in got))

    def test_uncited_name_location_is_listed(self):
        plan = StoryPlan(self.job, C)
        b, item = self._cited_binding(plan)
        item['locations'][:] = [self._uncited_location(plan, b['field'])]
        doc = dict(self.doc, fact_bindings=fact_bindings(plan, self.doc))
        self.assertIn((b['field'], b['fact_id']), sv.uncited_name_locations(plan, doc))

    def test_vps_trim_drops_bound_sentences_and_keeps_markers(self):
        plan = StoryPlan(copy.deepcopy(EXAMPLE_JOB), C)
        done = 0
        for field, kind, text in prose_fields(self.doc, C.sections):
            if kind != 'fact' or field == '/hook':
                continue
            new = sv.vps_trim(copy.deepcopy(EXAMPLE_JOB), C, self.doc, field)
            if new is None:
                continue
            sec, i = field.split('/')[1], int(field.split('/')[2])
            out = new[sec][i]['text']
            self.assertLess(len(out), len(text))
            self.assertEqual(set(sv.MARKER.findall(out)), set(sv.MARKER.findall(text)))
            self.assertLess(len([b for b in new['fact_bindings'] if b['field'] == field]),
                            len([b for b in self.doc['fact_bindings'] if b['field'] == field]))
            self.assertEqual(self.doc[sec][i]['text'], text)            # the input document is not changed
            done += 1
        self.assertTrue(done, 'no trimmable fact paragraph in the example')
        self.assertIsNone(sv.vps_trim(copy.deepcopy(EXAMPLE_JOB), C, self.doc, '/hook'))
        self.assertIsNone(sv.vps_trim(copy.deepcopy(EXAMPLE_JOB), C, self.doc, '/what_this_means/text'))
        self.assertIsNone(sv.vps_trim(copy.deepcopy(EXAMPLE_JOB), C, self.doc, None))
        del plan

    def test_presubmit_cannot_be_switched_off(self):
        import tempfile
        from c2worker.__main__ import load_config
        base = json.loads((Path(__file__).parent.parent / 'config.example.json').read_text(encoding='utf-8'))
        self.assertIs(base['presubmit_validate'], True)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'c.json'
            p.write_text(json.dumps(dict(base, presubmit_validate=False)), encoding='utf-8')
            with self.assertRaises(SystemExit) as e:
                load_config(str(p))
            self.assertIn('presubmit_validate must be true', str(e.exception))
            p.write_text(json.dumps({k: v for k, v in base.items() if k != 'presubmit_validate'}), encoding='utf-8')
            load_config(str(p))


class Release6(unittest.TestCase):
    """c2-story-20261215.6: entity identity is snapshot-wide (any valid occurrence of an ordinary name), identifiers and
    other atoms keep local evidence. The contract replays worker b8fd098's public document (examples.worker-replay.json)."""

    def setUp(self):
        self.W = json.loads((C.dir / 'examples.worker-replay.json').read_text(encoding='utf-8'))
        self.base = CYCLE24['complete']['result']

    def verdict(self, result):
        try:
            return C.validate_document(copy.deepcopy(result), copy.deepcopy(EXAMPLE_JOB['input']))
        except ValueError as e:
            return str(e)

    def test_the_replay_still_produces_the_released_document(self):
        # release .8 adds only document.cover_line with its own attribution and bindings: the rest is the released
        # document byte for byte, and the whole document passes the .8 contract validator
        # (the vendor rule of 24.12 changes the names; it has its own test below)
        with mock.patch.object(sv.vendorname.VendorName, 'choose', lambda *_a: None):
            _pipe, _ol, (doc, prov, diag) = run()
        self.assertEqual(doc['cover_line'], 'Exposed console can give attackers control of hosts [1]')
        legacy = copy.deepcopy(doc)
        del legacy['cover_line']
        legacy['attributions'] = [a for a in legacy['attributions'] if a['field'] != '/cover_line']
        legacy['fact_bindings'] = [x for x in legacy['fact_bindings'] if x['field'] != '/cover_line']
        self.assertEqual(legacy, self.W['document'])
        self.assertEqual(diag['warnings_out'] or [], self.W['warnings'])
        self.assertEqual(self.verdict(dict(self.base, document=doc, provenance=prov)), 'PASS')

    def test_the_vendor_is_named_once_in_the_headline_and_once_in_the_text(self):
        _pipe, _ol, (doc, prov, diag) = run()
        self.assertEqual(doc['hook'], "Vates' " + self.W['document']['hook'])
        self.assertEqual(diag['vendor_name'], {'wanted': 'Vates Xen Orchestra', 'used': "Vates' Xen Orchestra", 'in_explainer': False})
        told = ' '.join(t for f, _k, t in sv.prose_fields(doc, C.sections) if f not in sv.HEADLINE_FIELDS)
        self.assertEqual(told.count("Vates' Xen Orchestra"), 1)
        self.assertLess(told.index("Vates' Xen Orchestra"), told.replace("Vates' Xen Orchestra", '#' * 20).index('Xen Orchestra'))
        self.assertEqual(self.verdict(dict(self.base, document=doc, provenance=prov)), 'PASS')

    def test_location_parity_as_story_parity(self):
        # story_parity.py: every location of every binding passes, one past the end / a missing binding / a short span fail
        result = dict(self.base, document=self.W['document'], provenance=self.W['provenance'])
        self.assertEqual(self.verdict(result), 'PASS')
        ledger = {f['id']: f for f in EXAMPLE_JOB['input']['evidence_snapshot']['fact_ledger']}
        for i, b in enumerate(result['document']['fact_bindings']):
            n = len(ledger[b['fact_id']]['locations'])
            for j in (0, n - 1, n):
                test = copy.deepcopy(result)
                test['document']['fact_bindings'][i]['location_index'] = j
                self.assertEqual(self.verdict(test), 'PASS' if j < n else 'UNBOUND_FACT', (i, j))
            test = copy.deepcopy(result)
            del test['document']['fact_bindings'][i]
            self.assertEqual(self.verdict(test), 'UNBOUND_FACT', i)


if __name__ == '__main__':
    unittest.main()


class Release5(unittest.TestCase):
    """c2-story-20261214.5: consequence wordings from the verb + object combinations, "open" as a state, the product put
    back into a headline that lost it."""

    def test_every_consequence_wording_passes_the_filter(self):
        pad = 'Imagine you manage a small website for a local club and the installer was left wide open after a quick setup. ' * 3
        for i, words in sv.EFFECT_CHOICES.items():
            types = [t for t, m in C.consequences['types'].items() if i in m]
            self.assertTrue(types, i)
            for w in words:
                text = pad + 'An attacker who finds it could %s. You check the account list and find a name you do not know.' % w
                for at in types:
                    self.assertEqual(C.ref.scenario_text(at, [i], text), 'PASS', (i, w, at))
        self.assertEqual(sv.EFFECT_PHRASES, {k: v[0] for k, v in sv.EFFECT_CHOICES.items()})

    def test_open_only_as_a_state(self):
        self.assertEqual(sv.open_state(C, 'It leaves the door wide open for a stranger.'), 'It leaves the door unlocked for a stranger.')
        self.assertEqual(sv.open_state(C, 'It turns the portal into a wide open gate.'), 'It turns the portal into an unlocked gate.')
        for keep in ('Imagine you manage your website and the installer was left wide open.',
                     'An attacker could open restricted parts of the console.'):
            self.assertEqual(sv.open_state(C, keep), keep)

    def test_headline_gets_the_product_back(self):
        plan = StoryPlan(copy.deepcopy(INPUTS['drupal']), C)
        u = plan.units[plan.hook_unit]
        src = plan.by_id[u['source_id']]
        fr = [f['text'] for f in src['fragments'] if f['id'] in u['fragment_ids']]
        body = sv.MARKER.sub('', plan.hook_sentence).strip()
        if sv.hook_names_product(plan, body):
            self.skipTest('the source sentence already names the product')
        out = sv.hook_with_product(plan, body + ' [1]')
        if out != body + ' [1]':
            self.assertTrue(sv.hook_names_product(plan, out))
            self.assertLessEqual(len(sv.MARKER.sub('', out).strip()), 110)
            self.assertEqual(C.citation(sv.MARKER.sub('', out).strip(), fr, u['claim'], src['role']), 'PASS')
        named = 'Drupal sites can be taken over [1]'
        self.assertEqual(sv.hook_with_product(plan, named), named)



IDENT = {'job_id': 18, 'lease_id': '11111111-1111-4111-8111-111111111111', 'lease_token': 'a' * 64, 'attempt': 1,
         'input_sha256': 'b' * 64}
CONTROL = {'mode': 'running', 'poll_after_seconds': 30, 'stop_after_current': False}
WORKER_SOURCES = [Path(sv.__file__).with_name(n).read_text(encoding='utf-8') for n in ('story.py', 'pipeline.py', 'article.py')]


def heartbeat_body(protocol, phase):
    """The body the real Heartbeat thread sends for `phase` (one tick, renewal accepted)."""
    from c2worker.worker import Heartbeat
    sent = []
    stop = threading.Event()

    class Transport:
        def call(self, route, body, budget_seconds=None):
            sent.append(body)
            stop.set()
            return {'lease_id': IDENT['lease_id'], 'expires_at': 'x', 'control': CONTROL}

    w = type('W', (), {})()
    w.protocol = protocol
    w.transport = Transport()
    w.clock = lambda: 1000.0
    w.server_to_local = lambda at: 2000.0
    w.observe_control = lambda c: None
    hb = Heartbeat(w, dict(IDENT), 'x', interval=0)
    hb.phase = phase
    hb.stop_event.wait = lambda t: stop.is_set()
    hb.run()
    assert not hb.cancel.is_set()
    return sent[0]


def pipeline_stages():
    """Every phase / stage name the pipelines can report: the stage lists, every set_phase('...') literal and every
    literal stage of a PipelineFailed in the worker sources (a stage added later is picked up here)."""
    import c2worker.pipeline as pl
    found = set(sv.BASE_STAGES) | set(pl.STAGES) | {'submitting'}
    for src in WORKER_SOURCES:
        found |= set(re.findall(r"set_phase\('(\w+)'\)", src))
        found |= set(re.findall(r"PipelineFailed\('\w+', '(\w+)'", src))
        found |= set(re.findall(r"PipelineFailed\('\w+', '(\w+)' if", src))
    return found


class CoverLine8(unittest.TestCase):
    """Release .8: the worker writes the factual document.cover_line (at most 60 code points with its markers, checked
    like the hook, product optional, not article length); a line that does not fit goes to repair and is never cut."""

    SHORT = 'Exposed console can give attackers control of hosts'
    LONG = 'An exposed Xen Orchestra console can give attackers full control of every managed host'

    def calls_with(self, draft_line, fixes=()):
        calls = copy.deepcopy(REPLAY['calls'])
        next(c for c in calls if c['stage'] == 'draft')['value']['texts']['/cover_line'] = draft_line
        rest = [c for c in calls if c['stage'] in ('verify', 'repair')]
        calls = [c for c in calls if c['stage'] in ('plan', 'draft', 'scenario')]
        for i, c in enumerate(rest):
            if i < len(fixes) and fixes[i] is not None:
                c['value']['fixes']['/cover_line'] = fixes[i]
        return calls + rest

    def test_the_prompts_ask_for_a_short_factual_line(self):
        _p, ol, (doc, _prov, diag) = run()
        draft = next(m for _model, s, m in ol.seen if s == 'draft')[1]['content']
        self.assertIn('"field": "/cover_line"', draft)
        self.assertIn('at most %d characters' % sv.COVER_LINE_ASK, draft)
        # owner review: the example is synthetic - no pilot product, not the Drupal line the model copied
        self.assertIn(sv.COVER_LINE_EXAMPLE, draft)
        self.assertNotIn('Exposed installer lets attackers take over sites', draft)
        self.assertLessEqual(len(sv.COVER_LINE_EXAMPLE), sv.COVER_LINE_ASK)
        for name in ('drupal', 'xen', 'orchestra', 'azure', 'exchange', 'installer', 'console', 'takeover', 'take over'):
            self.assertNotIn(name, sv.COVER_LINE_EXAMPLE.lower())
        self.assertEqual(diag['cover_line'], self.SHORT)
        self.assertNotIn('Xen Orchestra', doc['cover_line'])          # the product is optional in the cover line
        self.assertTrue(any(a['field'] == '/cover_line' for a in doc['attributions']))

    def test_too_long_goes_to_repair_and_is_never_cut(self):
        _p, ol, (doc, _prov, _d) = run(ollama=ReplayOllama(self.calls_with(self.LONG, [self.SHORT])))
        self.assertEqual(doc['cover_line'], self.SHORT + ' [1]')
        fix = next(m for _model, s, m in ol.seen if s == 'fix')[1]['content']
        self.assertIn('the cover line is too long', fix)

    def test_a_line_the_model_never_shortens_fails_the_job(self):
        with self.assertRaises(PipelineFailed) as e:
            run(ollama=ReplayOllama(self.calls_with(self.LONG, [self.LONG, self.LONG, self.LONG])))
        self.assertEqual(e.exception.code, 'LOCAL_FACT_CHECK_FAILED')

    def test_shape_codes_agree_with_the_contract(self):
        _p, _o, (doc, prov, _d) = run()
        plan = sv.StoryPlan(copy.deepcopy(EXAMPLE_JOB), C)
        base = CYCLE24['complete']['result']
        cases = {self.LONG + ' [1]': ('COVER_LINE_LENGTH', 'INVALID_SCHEMA'),
                 'Exposed console can give attackers control... [1]': ('COVER_LINE_TEXT', 'FIELD_TEXT_INVALID'),
                 'Exposed console can give attackers control\u2026 [1]': ('COVER_LINE_TEXT', 'FIELD_TEXT_INVALID'),
                 ' [1]': ('COVER_LINE_TEXT', 'FIELD_TEXT_INVALID'),
                 self.SHORT + ' [1]': (None, 'PASS')}
        for line, (mine, theirs) in cases.items():
            self.assertEqual(sv.cover_line_code(plan, line), mine, line)
            d = copy.deepcopy(doc)
            d['cover_line'] = line
            try:
                verdict = C.validate_document(dict(copy.deepcopy(base), document=d, provenance=prov), copy.deepcopy(EXAMPLE_JOB['input']))
            except ValueError as e:
                verdict = str(e)
            self.assertEqual(verdict, theirs, line)

    def test_not_counted_in_article_length(self):
        _p, _o, (doc, _prov, diag) = run()
        plan = sv.StoryPlan(copy.deepcopy(EXAMPLE_JOB), C)
        n = sum(len(C.words(t)) for f, _k, t in sv.prose_fields(doc, C.sections) if f != '/cover_line')
        self.assertEqual(diag['words'], n)
        d = copy.deepcopy(doc)
        del d['cover_line']
        self.assertEqual([x for x in sv.check(plan, d) if x[0] == '/'], [x for x in sv.check(plan, doc) if x[0] == '/'])


class ExploitationWording(unittest.TestCase):
    """Offline run .8 (Drupal): a retold vendor sentence "... are already protected from known attack vectors" in a
    description paragraph passed the worker's field checks but failed the contract's field_evidence rule in the
    full-document check. The worker now reports it per field (EXPLOITATION_WORDING) so repair and the local trim see it."""

    def test_field_check_agrees_with_the_contract(self):
        _p, _o, (doc, prov, _d) = run()
        plan = sv.StoryPlan(copy.deepcopy(EXAMPLE_JOB), C)
        field = '/what_happened/0/text'
        d = copy.deepcopy(doc)
        body = sv.MARKER.sub('', d['what_happened'][0]['text']).rstrip()
        marks = ' '.join(sv.MARKER.findall(d['what_happened'][0]['text']))
        d['what_happened'][0]['text'] = body + ' Hosts behind a firewall are already protected from known attack vectors. ' + marks
        d['fact_bindings'] = sv.fact_bindings(plan, d)
        self.assertIn((field, 'EXPLOITATION_WORDING'), sv.check(plan, d))
        with self.assertRaises(ValueError) as e:
            C.validate_document(dict(copy.deepcopy(CYCLE24['complete']['result']), document=d, provenance=prov), copy.deepcopy(EXAMPLE_JOB['input']))
        self.assertEqual(str(e.exception), 'CITATION_UNSUPPORTED')
        plan.doc = d
        bad = sv.editorial_sentences(plan, field, 'fact', d['what_happened'][0]['text'], 'EXPLOITATION_WORDING')
        self.assertEqual(bad, ['Hosts behind a firewall are already protected from known attack vectors.'])
        self.assertEqual(sv.check(plan, doc), [])
        # the last local step drops only that sentence (offline run .8, Drupal run 2)
        self.assertIn('EXPLOITATION_WORDING', sv.TRIMMABLE['fact'])
        new = sv.trim(plan, d, field, 'fact', sv.MARKER.sub('', d['what_happened'][0]['text']).strip(), 'EXPLOITATION_WORDING')
        self.assertEqual(new, sv.MARKER.sub('', doc['what_happened'][0]['text']).strip())


class HeartbeatPhaseOnWire(unittest.TestCase):
    """Pilot 7 attempt 2 (#18): a heartbeat tick during the story 'scenario' stage was refused by the VPS
    (400 INVALID_SCHEMA) and the lease was lost. heartbeat.schema.json knows only plan / draft / verify / submitting."""

    def test_every_pipeline_phase_is_valid_on_the_wire(self):
        want = {'plan': 'plan', 'draft': 'draft', 'scenario': 'draft', 'verify': 'verify', 'repair': 'verify',
                'submitting': 'submitting'}
        self.assertEqual(pipeline_stages(), set(want))
        for phase in sorted(want):
            b = heartbeat_body('2.4', phase)
            self.assertEqual(b['phase'], want[phase], phase)
            self.assertTrue(S24.is_valid('heartbeat.schema.json#/$defs/request', b), phase)


class OutgoingRequestsOnWire(unittest.TestCase):
    """Every request the worker sends to the VPS (status, claim, heartbeat, fail, complete, validate) is checked against
    the request schema of its route, for protocol 2.3 and 2.4, every phase and stage. The mock VPS covers only 2.3
    end to end, so the 2.4 story bodies are checked here (pilot 7: stage 'repair' in fail, phase 'scenario' in
    heartbeat were refused by the VPS as INVALID_SCHEMA)."""

    PROFILES = (('2.3', h.SCHEMAS), ('2.4', S24))

    def transport(self, protocol, schemas, replies=None):
        test = self

        class T:
            image_policy = 'c2-illustrations/2'

            def __init__(self):
                self.protocol = protocol
                self.sent = []

            def secrets(self):
                return []

            def call(self, route, body, **kw):
                test.assertTrue(schemas.is_valid(route + '.schema.json#/$defs/request', body),
                                (protocol, route, list(schemas.validator(route + '.schema.json#/$defs/request').iter_errors(body))[:3]
                                 if hasattr(schemas, 'validator') else None))
                self.sent.append((route, body))
                return (replies or {}).get(route, {})
        return T()

    def test_raised_failure_codes_are_in_the_fail_enum(self):
        for protocol, schemas in self.PROFILES:
            enum = set(json.loads((Path(schemas.dir) / 'fail.schema.json').read_text(encoding='utf-8'))
                       ['$defs']['request']['properties']['failure']['properties']['code']['enum'])
            raised = {'MODEL_UNAVAILABLE', 'MODEL_TIMEOUT', 'INVALID_MODEL_JSON', 'LOCAL_STORAGE_FULL'}
            for src in WORKER_SOURCES + [Path(sv.__file__).with_name('worker.py').read_text(encoding='utf-8')]:
                raised |= set(re.findall(r"PipelineFailed\('(\w+)'", src))
                raised |= set(re.findall(r"_fail_body\([^,]+, '(\w+)'", src))
            from c2worker import validate as vd
            raised |= {vd.to_fail_code(c) for c in list(vd.SCHEMA_LIKE) + ['KEV_CVE_MISMATCH', 'CREDENTIAL_LIKE_TEXT', 'X']}
            self.assertLessEqual(raised, enum, protocol)

    def test_status_claim_heartbeat_fail_every_profile(self):
        stages = pipeline_stages()
        for protocol, schemas in self.PROFILES:
            t = self.transport(protocol, schemas, {'claim': {'control': CONTROL, 'job': None}})
            w = Worker(t, Journal(), schemas, h.SCANNER, h.CAPS, ReplayOllama(), h.CONTEXTS)
            for state in (lambda: True, lambda: False, lambda: None):
                w.wake_state = state
                for current in (None, 18):
                    w._status_call(current)
            w.wake_state = None
            w._status_call(None)
            self.assertIsNone(w.claim())
            enum = json.loads((Path(schemas.dir) / 'fail.schema.json').read_text(encoding='utf-8'))
            codes = enum['$defs']['request']['properties']['failure']['properties']['code']['enum']
            for stage in sorted(stages):
                b = heartbeat_body(protocol, stage)
                self.assertTrue(schemas.is_valid('heartbeat.schema.json#/$defs/request', b), (protocol, stage))
                for code in codes:
                    for retryable in (True, False):
                        body = w._fail_body(dict(IDENT), code, stage, retryable)
                        self.assertTrue(schemas.is_valid('fail.schema.json#/$defs/request', body), (protocol, stage, code))
            self.assertEqual([r for r, _ in t.sent], ['status'] * 7 + ['claim'], protocol)

    def test_story_job_phases_complete_and_validate_24(self):
        class HB:
            cancel = threading.Event()
            reason = None

            def __init__(self):
                self.phases = []

            @property
            def phase(self):
                return self.phases[-1] if self.phases else 'plan'

            @phase.setter
            def phase(self, p):
                self.phases.append(p)

        t = self.transport('2.4', S24, {'validate': {'valid': True}})
        w = Worker(t, Journal(), S24, h.SCANNER, h.CAPS, ReplayOllama(), h.CONTEXTS)
        w.server_to_local = lambda utc: time.time() + 3600
        job = copy.deepcopy(EXAMPLE_JOB)
        identity = w.identity_of(job)
        hb = HB()
        kind, generated = w.generate(job, identity, hb)
        self.assertEqual(kind, 'generated')
        self.assertIn('scenario', hb.phases)                      # the phase that cost pilot 7 its lease
        self.assertLessEqual(set(hb.phases), pipeline_stages())
        for phase in hb.phases:                                    # what the heartbeat sent during this very job
            self.assertTrue(S24.is_valid('heartbeat.schema.json#/$defs/request', heartbeat_body('2.4', phase)), phase)
        route, body = w.local_checks(job, identity, *generated)
        self.assertEqual(route, 'complete')
        self.assertTrue(S24.is_valid('complete.schema.json#/$defs/request', body))
        w.precheck(body)                                           # presubmit: checked by the transport above
        self.assertEqual([r for r, _ in t.sent], ['validate'])
        w.store.put_pending = lambda r, b: setattr(w, '_pending', (r, b))
        w.store.pending = lambda: {'route': w._pending[0], 'body': w._pending[1]} if hasattr(w, '_pending') else None
        w.store.clear_pending = lambda: w.__dict__.pop('_pending', None)
        t.sent.clear()
        w.submit('complete', body)                                 # submit: checked by the transport above
        self.assertEqual([r for r, _ in t.sent], ['complete'])


class FailStageOnWire(unittest.TestCase):
    """Pilot 7 (#18): a story fail at stage 'repair' was refused by the VPS (400 INVALID_SCHEMA): fail.schema.json knows
    only plan / draft / verify / submitting. Every stage the story pipeline reports must leave as one of those."""
    IDENT = {'job_id': 18, 'lease_id': '11111111-1111-4111-8111-111111111111', 'lease_token': 'a' * 64, 'attempt': 1,
             'input_sha256': 'b' * 64}

    def setUp(self):
        self.schemas = Schemas(revision='2.4')

    def body(self, stage):
        w = Worker.__new__(Worker)
        w.transport = type('T', (), {'protocol': '2.4'})()
        return Worker._fail_body(w, dict(self.IDENT), 'LOCAL_FACT_CHECK_FAILED', stage, False)

    def test_every_pipeline_stage_is_valid_on_the_wire(self):
        want = {'plan': 'plan', 'draft': 'draft', 'scenario': 'draft', 'verify': 'verify', 'repair': 'verify',
                'submitting': 'submitting'}
        for stage, wire in want.items():
            b = self.body(stage)
            self.assertEqual(b['failure']['stage'], wire, stage)
            self.assertTrue(self.schemas.is_valid('fail.schema.json#/$defs/request', b), stage)

    def test_a_pending_fail_saved_by_the_old_build_is_resent_valid(self):
        old = self.body('verify')
        old['failure']['stage'] = 'repair'                 # what the store kept for #18
        sent, saved = [], []

        class Store:
            def drop_answers(self, input_sha256):
                pass

            def pending(self):
                return {'route': 'fail', 'body': old}

            def put_pending(self, route, body):
                saved.append(body)

            def clear_pending(self):
                pass

        class Transport:
            def call(self, route, body):
                sent.append(body)
                return {'state': 'queued', 'idempotent': False, 'disposition': 'retry_scheduled'}

        w = Worker.__new__(Worker)
        w.store, w.transport, w.event = Store(), Transport(), lambda *a, **k: None
        Worker.flush_pending(w)
        self.assertEqual(sent[0]['failure']['stage'], 'verify')
        self.assertEqual(sent[0]['request_id'], old['request_id'])     # same request, only the stage fixed
        self.assertEqual(saved[0], sent[0])
        self.assertTrue(self.schemas.is_valid('fail.schema.json#/$defs/request', sent[0]))


class Retell(unittest.TestCase):
    """Before the real-flow week: one rule names both limits of a fact sentence (close enough for the contract citation,
    never COPY_RUN words in a row), and the repair names, per sentence, the source sentence and what to change."""

    def setUp(self):
        self.d = StoryPlan(copy.deepcopy(INPUTS['drupal']), C, keep_unsupported=True)
        self.field = '/what_happened/0/text'
        unit = self.d.units[{f: u for f, k, u in self.d.slots()}[self.field]]
        self.attr = {'field': self.field, 'source_id': unit['source_id'], 'fragment_ids': unit['fragment_ids'],
                     'claim': unit['claim']}

    def test_draft_and_both_hints_carry_the_rule(self):
        self.assertIn(sv.RETELL, sv.HINTS['SOURCE_COPIED'])
        self.assertIn(sv.RETELL, sv.HINTS['CITATION_UNSUPPORTED'])
        self.assertNotIn('close to a source sentence', sv.HINTS['CITATION_UNSUPPORTED'])   # the old one-sided hint
        self.assertIn('%d or more words in a row' % sv.COPY_RUN, sv.RETELL)
        _p, ol, _out = run()
        draft = next(m for _model, s, m in ol.seen if s == 'draft')[1]['content']
        self.assertIn('Never join two source sentences into one sentence.', draft)

    def test_copied_sentence_names_its_source_and_the_run(self):
        pairs = sv.retell_pairs(self.d, {'attributions': []}, self.field, DRUPAL_V3['copied'])
        self.assertEqual(len(pairs), 1)
        self.assertIn('but copies "', pairs[0])
        run_words = pairs[0].split('but copies "')[1].split('"')[0].split()
        self.assertGreaterEqual(len(run_words), sv.COPY_RUN)

    def test_sentence_too_far_lists_the_foreign_words(self):
        far = 'Hackers quietly abuse forgotten setup pages on many servers.'
        pairs = sv.retell_pairs(self.d, {'attributions': [self.attr]}, self.field, far)
        self.assertEqual(len(pairs), 1)
        self.assertIn('is too far from', pairs[0])
        self.assertIn('hackers', pairs[0])
        own = ('Some production sites remain vulnerable to site takeover because their install states are unusual '
               'or incomplete.')                                  # retold: same words, no 9-word run
        self.assertEqual(sv.retell_pairs(self.d, {'attributions': [self.attr]}, self.field, own), [])

    def test_common_run(self):
        self.assertEqual(sv._common_run('a b c d e', 'x b c d y'), 'b c d')
        self.assertEqual(sv._common_run('one two', 'three'), '')
