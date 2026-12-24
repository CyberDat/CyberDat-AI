"""Owner task of 24.12: facts and form of the drafts under c2-story-derivation/2.

Every wrong text that was found in a draft of 24 December is a case here: SonicWall (the developers were credited with what
only CISA said), SAP (CISA's directive became "the fixed release guidance"), Mitel (a fixed release inside its own affected
range, twice), Linux (debug output, a cover line without a source) and the ones found while the fix was developed. The
snapshot is synthetic (fixtures/story-rules2.synthetic.json, made by the contract's native test)."""
import copy
import json
import pathlib
import re
import threading
import time
import unittest

import group_fixtures as G
from c2worker import cwelib, story, story_check, story_input, storyrules
from c2worker.article import PipelineFailed
from c2worker.schemas import Schemas
from c2worker.story_contract import Contract

C = Contract(group=True)
S = Schemas(revision='2.5')
BASE = json.loads((pathlib.Path(__file__).parent / 'fixtures' / 'story-rules2.synthetic.json').read_text(encoding='utf-8'))
DESCRIPTION = ('Adobe QuillStore contains an authorization bypass vulnerability in the import service that could allow an unauthenticated '
               'remote attacker to open the administration interface and change settings. Successful exploitation could affect connected systems.')
ACTION = ('Apply mitigations in accordance with vendor instructions, ensuring compliance with CISA\u2019s BOD 26-04 Prioritizing Security '
          'Updates Based on Risk (see URL in Notes) guidance and CISA\u2019s \u201cForensics Triage Requirements\u201d (see URL in Notes). '
          'Follow applicable BOD 26-04 guidance for cloud services or discontinue use of the product if mitigations are unavailable. '
          "Stakeholders are responsible for evaluating each asset's internet exposure and ensuring adherence to BOD 26-04 patching guidelines.")


def job(texts=None, rows=True, notice=False, change=None):
    """The synthetic 2.5 job; texts: {fragment id: new text}; ledger places that no longer hold their literal are dropped."""
    inp = copy.deepcopy(BASE)
    s = inp['evidence_snapshot']
    new = {'E3': DESCRIPTION, 'E4': ACTION, 'E11': DESCRIPTION, **(texts or {})}
    for src in s['sources']:
        for f in src['fragments']:
            f['text'] = new.get(f['id'], f['text'])
    for item in list(s['fact_ledger']):
        keep = []
        for loc in item['locations']:
            parts = loc['pointer'].split('/')
            text = s['sources'][int(parts[2])]['fragments'][int(parts[4])]['text'] if len(parts) > 4 else None
            if text is None or text[loc['start']:loc['end']] in item['aliases']:
                keep.append(loc)
        item['locations'] = keep
        if not keep:
            s['fact_ledger'].remove(item)
    art = s['article_support']
    for u in art['action_support'] + art['attack_step_support']:
        u['text'] = ' '.join(f['text'] for x in s['sources'] for f in x['fragments'] if f['id'] in u['fragment_ids'])
    if not rows:
        art['affected_rows'] = []
    if notice:
        art['fix_statement'] = {'source_id': 'S2', 'fragment_ids': ['E14']}
    if change:
        change(s)
    return G.rehash({'schema': 'cyberdat-content-job/2.5', 'protocol': '2.5', 'input': inp, 'lease': copy.deepcopy(G.LEASE)}, C)


def plan(j=None):
    return story.StoryPlan({'input': C.legacy((j or job())['input'])}, C)


IDEA, WHY = cwelib.texts(['CWE-639'])[0]
PRODUCT = ('A document store keeps the files of a team in a central place. People add documents, sort them into collections and share them '
           'with colleagues. The software shows who worked on a document and when. It also builds the pages on which people look for a '
           'document by its title. Administrators decide which collections exist and who may add something to them. A page with the latest '
           'changes helps the team to keep track of its work, and older versions of a document stay available. Colleagues can leave a note for each other, and a '
           'short summary shows what is new since the last visit.')
SCENE = ('Imagine you look after a server on which a team keeps its documents. Nobody around you expects trouble. Official records confirm that '
         'attackers are already exploiting this weakness. You check the logs and find odd entries from an unknown place. You go over the list of '
         'accounts, name after name, and write down what does not fit. A colleague asks whether the documents are still in order, and you '
         'answer that nobody has noticed anything so far. An attacker could get extra privileges. The update that waited for a quiet week moves to the '
         'top of the list.')
TEXTS = {'/hook': 'Adobe QuillStore flaw could allow attackers to open the administration interface',
         '/cover_line': 'QuillStore flaw could let attackers change settings',
         '/what_it_is/0/text': PRODUCT, '/what_it_is/1/text': IDEA, '/how_attack_works/0/text': WHY,
         '/what_happened/0/text': 'The import service of Adobe QuillStore ({{cve}}) contains an authorization bypass vulnerability. An unauthenticated '
                                  'remote attacker could open the administration interface and change settings there. Connected systems could '
                                  'also be affected by a successful exploitation.',
         '/how_attack_works/1/text': 'QuillStore reads a user name without a check of it. An attacker can then open the store of another user.'}


class Fake:
    """Answers with fixed texts; fixes: a list of {field: text} for verify and the repairs; ended: done_reason by stage."""

    def __init__(self, texts=None, scenario=SCENE, fixes=(), ended=None):
        self.texts, self.scenario_text, self.fixes, self.ended = dict(TEXTS, **(texts or {})), scenario, list(fixes), ended or {}
        self.asked = []

    def version(self):
        return 'fake'

    def only(self, model):
        pass

    def chat(self, model, messages, parameters, schema, timeout_s, cancel=None):
        p = schema['properties']
        stage = 'plan' if 'consequence_ids' in p else 'draft' if 'texts' in p else 'scenario' if 'scenario' in p else 'fix'
        if stage == 'plan':
            value = {'angle': 'x', 'intents': [], 'attack_type': p['attack_type']['enum'][0], 'consequence_ids': [],
                     'cover': {'hook': 'QuillStore flaw', 'scene_lines': ['settings can be changed']}}
        elif stage == 'draft':
            value = {'texts': {f: self.texts.get(f, 'x') for f in p['texts']['properties']}}
        elif stage == 'scenario':
            value = {'scenario': self.scenario_text}
        else:
            fields = list(p['fixes']['properties'])
            self.asked.append(fields)
            value = {'fixes': {f: t for f, t in (self.fixes.pop(0) if self.fixes else {}).items() if f in fields}}
        self.messages = messages
        return value, json.dumps(value), {'duration_ms': 5, 'input_tokens': 1, 'output_tokens': 1, 'done_reason': self.ended.get(stage, 'stop')}


class Journal:
    def journal(self, *a, **k):
        pass


def run(j, fake, soft=True):
    pipe = story.StoryPipeline(fake, Journal(), C, 'cyberdat-c2-worker/test', 'fake', soft_unknown_names=soft)
    try:
        doc, prov, diag = pipe.run(j, time.monotonic() + 600, lambda p: None, threading.Event())
    except PipelineFailed as e:
        return None, None, dict(e.detail.get('diagnostics') or {}, problems=[(p['field'], p['rule']) for p in pipe.problems or []])
    story_check.validate_result25(story_check.result25(j, doc, prov, diag.get('warnings_out') or ()), j, S, C)
    return doc, prov, diag


def codes(field, text, kind='fact', j=None):
    p = plan(j)
    attrs = []
    key = {f: u for f, _k, u in p.slots()}.get(field)
    if kind == 'fact' and key:
        u = p.units[key]
        attrs = [{'field': field, 'claim': u['claim'], 'source_id': u['source_id'], 'fragment_ids': u['fragment_ids'], 'marker': 1}]
    return [c for c, _s in story.sentence_findings(p, {'attributions': attrs}, field, kind, text)]


class WhoSaysWhat(unittest.TestCase):
    CREDIT = 'The developers have confirmed that attackers are already exploiting this weakness.'

    def test_sonicwall_the_developers_confirmed_nothing(self):
        self.assertEqual(codes(story.SCENARIO_FIELD, self.CREDIT, 'scenario'), ['STATEMENT_SOURCE'])
        for text in ('Adobe confirmed that attackers exploit the flaw.', 'The company reports attacks in the wild.'):
            self.assertIn('STATEMENT_SOURCE', codes('/what_happened/0/text', text), text)
        for text in ('Official records confirm that attackers are already exploiting this weakness.', 'CISA added the flaw to its catalog.'):
            self.assertEqual(codes(story.SCENARIO_FIELD, text, 'scenario'), [], text)

    def test_sonicwall_the_contract_refuses_it_too(self):
        j = job()
        doc, prov, _ = run(j, Fake())
        doc['what_this_means']['text'] = doc['what_this_means']['text'].replace(
            'Official records confirm that attackers are already exploiting this weakness.', self.CREDIT)
        self.assertIn(self.CREDIT, doc['what_this_means']['text'])
        with self.assertRaises(Exception) as e:
            story_check.validate_result25(story_check.result25(j, doc, prov), j, S, C)
        self.assertIn('ATTRIBUTION_ROLE', repr(e.exception))

    def test_sonicwall_a_draft_that_says_it_loses_the_sentence(self):
        doc, _p, diag = run(job(), Fake(scenario=SCENE.replace('Official records confirm that attackers', 'The developers have confirmed that attackers')))
        self.assertIsNotNone(doc, diag)
        self.assertNotIn('developers', doc['what_this_means']['text'])

    def test_the_prompts_do_not_teach_it(self):
        p = plan()
        asked = json.dumps([story.scenario_messages(p, {'attack_type': p.attack_types[0], 'consequence_ids': []}), story.HINTS,
                            story.scenario_guide(p, p.attack_types[0], [])])
        self.assertNotRegex(asked, r'developers have confirmed')

    def test_a_vendor_that_saw_attacks_may_be_credited(self):
        j = job({'E14': BASE['evidence_snapshot']['sources'][1]['fragments'][1]['text'] + '\nAdobe is aware that this flaw has been exploited in the wild.'})
        self.assertEqual(codes(story.SCENARIO_FIELD, 'The developers have confirmed that attackers are exploiting this weakness.', 'scenario', j), [])


class Directives(unittest.TestCase):
    def action(self, p):
        return next(f for f, _k, u in p.slots() if u == 'AK')

    def test_sap_the_directive_is_no_release(self):
        f = self.action(plan())
        for text in ('Apply mitigations in accordance with developer instructions, ensuring compliance with the fixed release guidance and the guide '
                     'Forensics Triage Requirements.', 'Apply mitigations, ensuring compliance with CISA guidance on the fixed release.'):
            self.assertIn('DIRECTIVE_DISTORTED', codes(f, text), text)

    def test_sap_the_repair_never_calls_a_directive_a_release(self):
        p = plan()
        field = '/what_happened/0/text'
        doc = {'attributions': [], 'what_this_means': {'text': ''}, 'hook': '', **{s: [] for s in C.sections if s != 'what_this_means'}}
        doc['what_happened'] = [{'kind': 'fact', 'text': 'Follow BOD 26-04 and CISA guidance.'}]
        self.assertNotIn('fixed release', story.details(p, doc, field, 'NUMERIC_IN_PROSE'))

    def test_the_action_is_written_with_the_exact_name(self):
        p = plan()
        text = p.units['AK']['fixed']
        self.assertTrue(text.startswith("CISA's required action is to apply mitigations in accordance with vendor instructions"))
        self.assertIn('BOD 26-04 Prioritizing Security Updates Based on Risk guidance', text)
        self.assertNotIn('see URL', text)
        doc, _p, _d = run(job(), Fake())
        self.assertTrue(any('BOD 26-04' in x['text'] for x in doc['what_to_do']))

    def test_digits_stay_forbidden_everywhere_else(self):
        p = plan()
        f = self.action(p)
        ok = 'CISA requires organizations to apply mitigations in accordance with vendor instructions and follow applicable BOD 26-04 guidance.'
        self.assertTrue(storyrules.text_ok(p, f, p.units['AK'], ok))
        for old, new in (('26-04', '26-05'), ('BOD 26-04', '26-04'), ('guidance', 'guidance within 14 days')):
            self.assertFalse(storyrules.text_ok(p, f, p.units['AK'], ok.replace(old, new)), new)


class Versions(unittest.TestCase):
    def test_mitel_a_fixed_release_inside_its_own_range_is_refused(self):
        def change(s):
            s['article_support']['affected_rows'][0].update(vulnerable='8.1.3 and earlier', fixed='8.1.3')
        with self.assertRaises(story_input.StoryInputError) as e:
            job({'E15': 'QuillStore: affected 8.1.3 and earlier; fixed in 8.1.3.'}, change=change)
        self.assertEqual(e.exception.code, 'AFFECTED_ROW_NOT_LITERAL')

    def test_mitel_without_a_release_the_story_says_that_a_fix_exists(self):
        j = job({'E14': BASE['evidence_snapshot']['sources'][1]['fragments'][1]['text'] + '\nAdobe has released an update for this issue.',
                 'E15': 'QuillStore: affected 8.0.'}, rows=False, notice=True)
        doc, _p, diag = run(j, Fake())
        self.assertIsNotNone(doc, diag)
        steps = [re.sub(r' \[\d+\]$', '', x['text']) for x in doc['what_to_do']]
        self.assertEqual(steps[0], 'Adobe reports a fix. Check the official source for details and instructions.')
        self.assertNotIn('{{', ' '.join(steps))
        self.assertNotRegex(json.dumps(doc), r'(?i)fixed version is (?:not known|unknown)|do not say which fixed version')

    def test_mitel_the_two_refused_sentences_stay_refused(self):
        j = job({'E3': 'Adobe QuillStore 8.1 and earlier contains an authorization bypass vulnerability that could allow an unauthenticated attacker to bypass authentication.'})
        p = plan(j)
        self.assertTrue(story.version_omitted(p, '/hook', 'Adobe QuillStore contains an authorization bypass vulnerability'))
        self.assertFalse(storyrules.text_ok(p, '/what_to_do/1/text', p.units['AK'], 'Update to {{fixed_versions}} and apply mitigations in accordance with vendor instructions.'))

    def test_a_missing_fix_is_never_claimed(self):
        self.assertIn('FIX_DENIED', codes('/what_happened/0/text', 'There is no patch for this flaw.'))
        self.assertIn('FIX_DENIED', codes('/what_happened/0/text', 'The fixed version is not known.'))

    def test_the_cve_is_no_version(self):
        for text in ('The flaw is fixed in Adobe QuillStore {{cve}}.', 'This was addressed in QuillStore {{cve}} in older versions.', 'Update to {{cve}}.'):
            self.assertIn('CVE_AS_VERSION', codes('/what_happened/0/text', text), text)
        for text in ('Adobe fixed the flaw ({{cve}}).', 'Adobe QuillStore ({{cve}}) contains an authorization bypass vulnerability.'):
            self.assertNotIn('CVE_AS_VERSION', codes('/what_happened/0/text', text), text)

    def test_older_versions_need_a_range(self):
        j = job({'E15': 'QuillStore: affected.'}, rows=False)
        self.assertIn('SCOPE_NOT_IN_SOURCE', codes('/what_happened/0/text', 'Older builds of QuillStore have this flaw.', j=j))
        self.assertEqual(codes('/what_happened/0/text', 'Older builds of QuillStore have this flaw.'), [])
        # Apache Axis: every version is affected and no release will come, so there is no newer one
        j = job({'E14': BASE['evidence_snapshot']['sources'][1]['fragments'][1]['text'] + '\nThe project does not expect to create a release fixing this problem.'}, rows=False)
        self.assertIn('SCOPE_NOT_IN_SOURCE', codes('/what_happened/0/text', 'Older builds of QuillStore have this flaw.', j=j))


class Sentences(unittest.TestCase):
    def test_linux_a_cover_line_without_a_source(self):
        p = plan()
        u = p.units['K1']
        fr = [f['text'] for f in p.by_id[u['source_id']]['fragments'] if f['id'] in u['fragment_ids']]
        self.assertEqual(C.citation('Older builds of QuillStore have a reuseport race condition', fr, u['claim'], u['role']), 'CITATION_UNSUPPORTED')

    def test_broken_and_leaked_sentences(self):
        for text, code in (('An attacker could.', 'TEXT_BROKEN'), ('QuillStore: affected ; fixed in: the table.', 'TEXT_BROKEN'),
                           ('The flaw affects versions before , and later ones.', 'TEXT_BROKEN'),
                           ('This could allow an attacker to without an account get to settings.', 'TEXT_BROKEN'),
                           ('(Wait, I should only return the requested fields.)', 'TEXT_META')):
            self.assertIn(code, codes('/what_happened/0/text', text), text)
        self.assertIn('TEXT_BROKEN', codes('/hook', 'Adobe QuillStore unauthenticated attacker could change settings'))
        self.assertEqual(codes('/hook', 'Adobe QuillStore flaw could let attackers change settings'), [])
        self.assertEqual(codes('/what_happened/0/text', 'An attacker could open the administration interface.'), [])

    def test_how_the_attacks_are_done_is_not_known(self):
        text = 'Attackers are already exploiting this gap by passing on crafted requests.'
        self.assertIn('EXPLOITATION_METHOD', codes(story.SCENARIO_FIELD, text, 'scenario'))
        self.assertEqual(storyrules.without_method(text), 'Attackers are already exploiting this gap.')
        self.assertIn('EXPLOITATION_METHOD', codes(story.SCENARIO_FIELD, 'Official records confirm that attackers are already exploiting it. They lure people '
                                                   'toward a malicious page.', 'scenario'))

    def test_conditions_and_effects_need_a_source(self):
        said = DESCRIPTION.replace('an unauthenticated remote attacker', 'an authenticated local attacker')
        j = job({'E3': said, 'E11': said})
        self.assertIn('ACCESS_CONTRADICTED', codes('/what_happened/0/text', 'An attacker without an account could change settings.', j=j))
        self.assertIn('ACCESS_CONTRADICTED', codes(story.SCENARIO_FIELD, 'A stranger slips past your defences without a single password.', 'scenario', j))
        self.assertIn('EFFECT_NOT_IN_SOURCE', codes('/what_happened/0/text', 'An attacker could take over the system.'))
        self.assertIn('EFFECT_NOT_IN_SOURCE', codes('/what_happened/0/text', 'An attacker could run arbitrary code.'))
        said = DESCRIPTION.replace('an authorization bypass vulnerability', 'an improper control of generation of code vulnerability')
        self.assertIn('EFFECT_NOT_IN_SOURCE', codes('/cover_line', 'Attackers can take over QuillStore', j=job({'E3': said, 'E11': said})))

    def test_what_the_attack_needs_is_told(self):
        said = 'Adobe QuillStore contains a command injection vulnerability that could allow an authenticated attacker with administrative privileges to execute commands.'
        j = job({'E3': said, 'E11': said})
        for f in ('/hook', '/cover_line', '/what_happened/0/text'):
            self.assertEqual(codes(f, 'Remote attackers could execute commands in QuillStore.', j=j), ['CONDITION_DROPPED'], f)
            self.assertEqual(codes(f, 'Attackers with administrator rights could execute commands in QuillStore.', j=j), [], f)
        self.assertEqual(codes('/hook', 'Remote attackers could change settings in QuillStore.'), [])

    def test_a_condition_or_a_cause_needs_a_source(self):
        j = job({'E14': 'QuillStore reads user names from every request. Remote attackers read files.'})
        self.assertIn('RELATION_NOT_IN_SOURCE', codes('/how_attack_works/1/text', 'Remote attackers read files, provided they are lucky.', j=j))
        self.assertIn('RELATION_NOT_IN_SOURCE', codes('/how_attack_works/1/text', 'The use of user names causes this flaw.', j=j))
        self.assertEqual(codes('/how_attack_works/1/text', 'Remote attackers read files.', j=j), [])

    def test_the_background_stays_with_its_notes(self):
        self.assertEqual(codes('/how_attack_works/0/text', WHY, 'explainer'), [])
        self.assertIn('NOT_IN_NOTES', codes('/how_attack_works/0/text', 'This can compromise the entire environment managed by the portal.', 'explainer'))
        self.assertIn('NOT_IN_NOTES', codes('/how_attack_works/0/text', 'Such gaps in QuillStore often appear where the check happens in the wrong place.', 'explainer'))
        self.assertIn('BACKGROUND_OFF_TOPIC', codes('/what_it_is/0/text', 'If the store fails, an attacker reads everything.', 'explainer'))

    def test_the_scenario_tells_no_damage_and_no_method(self):
        for text, code in (('Your customer lists now sit in the hands of a ghost.', 'SCENARIO_DAMAGE'),
                           ('A stranger hides a malicious payload within a simple post.', 'SCENARIO_UNTOLD'),
                           ('The user name might fail if the store settings are connected to another interface.', 'SCENARIO_UNTOLD')):
            self.assertIn(code, codes(story.SCENARIO_FIELD, text, 'scenario'), text)


class Outline(unittest.TestCase):
    def test_a_passage_without_content_is_no_paragraph(self):
        for text in ('Vulnerability in QuillStore and QuillStore.', 'The router dispatches to /foo while request.url.path sees /abc in every handler.'):
            p = plan(job({'E14': text}))
            self.assertNotIn('M1', p.units, text)
            self.assertIn('K1', p.units)

    def test_a_clause_has_no_owner(self):
        m = re.match(r'the (origin) of the (messages it)', 'the origin of the messages it received')
        self.assertEqual(story._possessive(m), m[0])
        self.assertEqual(story._possessive(re.match(r'the (origin) of the (message)', 'the origin of the message')), "the message's origin")


class FullStop(unittest.TestCase):
    FIELD = '/how_attack_works/1/text'

    def out(self, text, ended):
        doc, _p, diag = run(job(), Fake({self.FIELD: text}, ended={'draft': ended}))
        return doc, diag

    def test_only_after_a_normal_end_and_a_finished_phrase(self):
        text = 'QuillStore reads a user name without a check of it. An attacker can then open the store of another user'
        doc, _d = self.out(text, 'stop')
        self.assertIn('then open the store of another user. [', doc['how_attack_works'][1]['text'])
        _doc, diag = self.out(text, 'length')
        self.assertIn([self.FIELD, 'TEXT_TRUNCATED'], [list(x) for x in diag['after_draft']])

    def test_a_cut_phrase_is_not_finished(self):
        p = plan()
        u = p.units['M1']
        end = lambda t: storyrules.complete(p, u, t, story.DANGLING_END, story.headline_has_verb)        # noqa: E731
        self.assertTrue(end('An attacker can open the store of another user'))
        for text in ('An attacker can open the store of another', 'An attacker can open the store of', 'An attacker can open the (store of another user',
                     'The store of another user', 'An attacker can open the store,'):
            self.assertFalse(end(text), text)

    def test_the_scenario_too(self):
        cut = SCENE[:-1]
        self.assertEqual(story.StoryPipeline._apply.__defaults__, ('stop',))
        pipe = story.StoryPipeline(None, None, C, 'x', 'x')
        for ended, want in (('stop', '.'), ('length', cut[-1])):
            state = {'texts': {}}
            pipe._apply(state, {story.SCENARIO_FIELD: cut}, ended)
            self.assertEqual(state['model_scenario'][-1], want, ended)


class CoverLine(unittest.TestCase):
    LONG = 'Adobe QuillStore flaw could let remote attackers open the administration interface'

    def test_one_more_call_for_this_field_alone(self):
        fake = Fake({'/cover_line': self.LONG}, fixes=[{}, {'/cover_line': self.LONG + ' and change it'}, {'/cover_line': self.LONG},
                                                      {'/cover_line': 'QuillStore flaw could let attackers change settings'}])
        doc, prov, diag = run(job(), fake)
        self.assertIsNotNone(doc, diag)
        self.assertEqual(doc['cover_line'], 'QuillStore flaw could let attackers change settings [1]')
        self.assertEqual([c.get('scope') for c in prov['calls'] if c['stage'] == 'repair'], [None, None, '/cover_line'])
        self.assertEqual(fake.asked[-1], ['/cover_line'])

    def test_still_too_long_gets_a_complete_line_never_a_cut_one(self):
        fake = Fake({'/cover_line': self.LONG}, fixes=[{'/cover_line': self.LONG}] * 4)
        doc, _prov, diag = run(job(), fake)
        line = doc['cover_line'][:-4]
        self.assertFalse(self.LONG.startswith(line))
        self.assertLessEqual(len(doc['cover_line']), 60)
        self.assertIsNone(story.DANGLING_END.search(line))
        self.assertEqual([x['with'] for x in diag['code_fallback'] if x['field'] == '/cover_line'], ['CISA description'])

    def test_the_plan_cover_is_not_cut(self):
        self.assertEqual(story.cover_line('QuillStore servers can be taken over by remote attackers today'), '')
        self.assertEqual(story.cover_line('QuillStore flaw'), 'QuillStore flaw')

    def test_jobs_with_the_old_rules_get_no_extra_call(self):
        self.assertIsNone(C.use(G.group_job(1, C)['input']['evidence_snapshot']).rules)
        C.use(BASE['evidence_snapshot'])
        self.assertEqual(C.rules['cover_repair'], 1)


class Fallback(unittest.TestCase):
    def test_headlines_from_the_cisa_description_are_complete(self):
        p = plan()
        for text, want in ((DESCRIPTION, 'Adobe QuillStore flaw could allow an attacker to open the administration interface'),
                           ('Adobe QuillStore contains a memory buffer vulnerability that could allow for a denial of service.',
                            'Adobe QuillStore flaw could allow for a denial of service'),
                           ('Adobe QuillStore contains a cross-site scripting involving a path where an attacker could redirect a user to a site.',
                            'Adobe QuillStore flaw could allow an attacker to redirect a user to a site')):
            got = storyrules.headline_candidates(p, storyrules.split(text))
            self.assertIn(want, got)
            for x in got + storyrules.line_candidates(p, storyrules.split(text)):
                self.assertIsNone(story.DANGLING_END.search(x), x)
                self.assertNotRegex(x, r'\ba [aeio]|\ban [^aeiouSU]')

    def test_a_condition_of_the_attack_is_never_dropped(self):
        text = 'Adobe QuillStore contains a flaw that could allow a highly privileged local attacker to change settings.'
        for x in storyrules.headline_candidates(plan(), [text]) + storyrules.line_candidates(plan(), [text]):
            self.assertTrue('privileged local' in x or 'attacker' not in x, x)
        text = 'Adobe QuillStore contains a flaw that may allow a user with valid credentials for another method to bypass checks.'
        for x in storyrules.headline_candidates(plan(), [text]) + storyrules.line_candidates(plan(), [text]):
            self.assertTrue('with valid credentials' in x or 'bypass' not in x, x)


class Scene(unittest.TestCase):
    def test_neutral_sentences_pass_every_attack_type(self):
        self.assertEqual(storyrules.scene('CVE-2026-70101'), storyrules.scene('CVE-2026-70101'))
        self.assertEqual({storyrules.scene('CVE-2026-%d' % i) for i in range(70000, 70040)}, set(storyrules.SCENES))
        p = plan()
        for scene in storyrules.SCENES:
            for kind, effects in C.consequences['types'].items():
                p.ss['attack_types'] = [kind]
                ids = [i for i in effects if i in story.EFFECT_PHRASES][:1]
                text = ' '.join((storyrules.SCENE_OPENING % 'server', 'An attacker could %s.' % story.EFFECT_PHRASES[ids[0]] if ids else storyrules.SCENE_NEUTRAL, *scene))
                self.assertEqual(story.scenario_code(p, kind, ids, text), 'PASS', (kind, text))
                self.assertEqual([story.scenario_style(p, text), codes(story.SCENARIO_FIELD, text, 'scenario')], [[], []], text)


class Library(unittest.TestCase):
    def test_every_sentence_passes_the_explainer_checks(self):
        p = plan()
        seen = {}
        for name, (ids, pair) in list(cwelib.FAMILIES.items()) + [('general', ((), cwelib.GENERAL)), ('more', ((), cwelib.MORE))]:
            for i in ids:
                self.assertIn(seen.setdefault(i, name), (name,), 'CWE-%d in two families' % i)
            for text in pair:
                self.assertGreaterEqual(len(C.words(text)), 30, name)
                self.assertFalse(story.points_back(text), (name, text[:60]))
                for sent in story.split_sentences(text):
                    self.assertTrue(story.explainer_ok(p, sent), (name, sent))
                    self.assertFalse(story.filler_sentences(sent), (name, sent))

    def test_order_and_the_general_pair(self):
        self.assertEqual(cwelib.texts([]), [cwelib.GENERAL, cwelib.MORE])
        self.assertEqual(cwelib.texts(['CWE-79', 'CWE-80', 'CWE-99999']), [cwelib.FAMILIES['script'][1], cwelib.GENERAL, cwelib.MORE])


class Whole(unittest.TestCase):
    def test_a_clean_draft_passes_without_help(self):
        doc, prov, diag = run(job(), Fake())
        self.assertIsNotNone(doc, diag)
        self.assertEqual([diag['code_fallback'], diag['notes_used'], diag['scenario_mended']], [[], [], False])
        self.assertEqual([c['stage'] for c in prov['calls']], ['plan', 'draft', 'scenario', 'verify'])
        self.assertEqual(doc['what_happened'][1]['text'], 'CISA added {{cve}} to its known exploited vulnerabilities catalog on {{kev_date}}. [1]')

    def test_a_useless_model_still_gives_true_complete_sentences(self):
        junk = {f: 'Attackers take over everything' for f in TEXTS}
        doc, _p, diag = run(job(), Fake(junk, scenario='Imagine you lose your customer lists.'))
        self.assertIsNotNone(doc, diag)
        self.assertNotIn('take over everything', json.dumps(doc))
        self.assertTrue(doc['what_happened'][0]['text'].startswith('According to CISA, Adobe QuillStore contains an authorization bypass vulnerability'))

    def test_the_identifier_stands_in_brackets(self):
        doc, _p, diag = run(job(), Fake({'/how_attack_works/1/text': 'QuillStore {{cve}} reads a user name without a check of it. An attacker can then open the store of another user.'}))
        self.assertIsNotNone(doc, diag)
        self.assertTrue(doc['how_attack_works'][1]['text'].startswith('QuillStore ({{cve}}) reads'), doc['how_attack_works'][1]['text'])

    def test_drupal_the_new_address_carries_the_bulletin_id(self):
        self.assertIn('classic.drupal.org', story_input.IDENTIFIER_HOSTS['drupal'])


if __name__ == '__main__':
    unittest.main()
