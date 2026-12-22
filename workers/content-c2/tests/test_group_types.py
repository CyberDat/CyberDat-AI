"""Owner review of #236 (22.12): group stories keep each CVE's vulnerability type (its CWE), and the worker's local check
refuses a wrong or merged type, a broken-off paragraph, a repeated paragraph and a section that points back to nothing.
Synthetic fixtures only (group_fixtures.mixed_types_job)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import group_fixtures as G
from c2worker import story as S
from c2worker import vulntypes
from c2worker.story_contract import Contract

C25 = Contract(group=True)


def doc_of(sections):
    """A minimal document for the paragraph-level rules: {section: [(kind, text)]}."""
    d = {'hook': 'Xen Orchestra flaws let attackers in [1]', 'what_this_means': {'text': 'Imagine it.'}}
    for sec in C25.sections:
        if sec != 'what_this_means':
            d[sec] = [{'kind': k, 'text': t} for k, t in sections.get(sec, [])]
    return d


class VulnTypes(unittest.TestCase):
    def test_cwe_table_and_phrases(self):
        self.assertEqual(vulntypes.label({'78'}), 'OS command injection')
        self.assertEqual(vulntypes.label({'89'}), 'SQL injection')
        self.assertIsNone(vulntypes.label({'20'}))                     # not judged
        self.assertIsNone(vulntypes.label({'78', '306'}))              # two types: no single label
        got = [lb for lb, _p, _ids in vulntypes.phrases('An OS command injection and a SQL injection flaw.')]
        self.assertEqual(got, ['OS command injection', 'SQL injection'])

    def test_cve_cwe_map_from_per_cve_records(self):
        plan = S.StoryPlan(G.mixed_types_job(C25), C25)
        self.assertTrue(plan.group and plan.types_known)
        self.assertEqual(plan.cve_cwe, {'CVE-2026-12345': {'89'}, 'CVE-2026-12346': {'78'}, 'CVE-2026-12347': {'798'}})


class GroupPlan(unittest.TestCase):
    def setUp(self):
        self.plan = S.StoryPlan(G.mixed_types_job(C25), C25)

    def test_every_type_gets_its_own_paragraph(self):
        p = self.plan
        labels = [p.unit_label(p.units[k]) for k in p.order if p.units[k]['claim'] in ('vulnerability_description', 'attack_mechanism')]
        self.assertIn('SQL injection', labels)
        self.assertIn('OS command injection', labels)
        self.assertIn('hard-coded credentials', labels)
        mech = [p.units[k] for k in p.order if p.units[k]['section'] == 'how_attack_works']
        self.assertEqual([u['cves'] for u in mech], [['CVE-2026-12346']])

    def test_a_passage_that_names_another_type_than_its_cwe_is_left_out(self):
        frags = [f for k in self.plan.order for f in self.plan.units[k]['fragment_ids']]
        self.assertNotIn('E9003', frags)                    # "command injection" for a CWE-798 CVE

    def test_cve_placeholder_only_where_the_unit_is_about_the_primary_cve(self):
        p = self.plan
        for k in p.order:
            u = p.units[k]
            if 'cve' in u['placeholders']:
                self.assertEqual(u['cves'], [p.primary], k)
        m1 = next(p.units[k] for k in p.order if p.units[k]['section'] == 'how_attack_works')
        self.assertNotIn('cve', m1['placeholders'])

    def test_unit_view_tells_the_type(self):
        k = next(k for k in self.plan.order if self.plan.units[k]['section'] == 'how_attack_works')
        self.assertEqual(S._unit_view(self.plan, k)['vulnerability_type'], 'OS command injection')

    def test_single_cve_story_plan_is_unchanged(self):
        plan = S.StoryPlan(G.versioned_hook_job(1, C25), C25)
        self.assertFalse(plan.group)
        self.assertFalse(any(k.startswith('G') for k in plan.order))
        self.assertNotIn('vulnerability_type', S._unit_view(plan, plan.order[0]))


class TypeChecks(unittest.TestCase):
    def setUp(self):
        self.plan = S.StoryPlan(G.mixed_types_job(C25), C25)
        self.slot = {u: f for f, _k, u in self.plan.slots()}

    def test_wrong_type_for_the_unit_cve(self):
        p = self.plan
        f = self.slot['M1']
        bad = 'A SQL injection flaw lets attackers run commands. [2]'
        good = 'A command injection flaw lets attackers run commands. [2]'
        self.assertTrue(S.type_mismatch(p, f, 'fact', bad))
        self.assertEqual(S.type_mismatch(p, f, 'fact', good), [])

    def test_cve_placeholder_brings_the_primary_cwe(self):
        # #236: "a command injection vulnerability in MiCollab ({{cve}})" - {{cve}} is the primary, a SQL injection
        p = self.plan
        f = self.slot['H2']
        self.assertTrue(S.type_mismatch(p, f, 'fact', 'A command injection vulnerability in Xen Orchestra ({{cve}}). [1]'))
        self.assertEqual(S.type_mismatch(p, f, 'fact', 'A SQL injection vulnerability in Xen Orchestra ({{cve}}). [1]'), [])

    def test_merged_types(self):
        p = self.plan
        merged = 'All these command injection flaws let attackers take over the console.'
        self.assertTrue(S.type_merged(p, '/how_attack_works/0/text', 'explainer', merged))
        self.assertEqual(S.type_merged(p, '/how_attack_works/0/text', 'explainer',
                                       'All these flaws affect the same console.'), [])
        own = 'These command injection flaws let attackers run commands. [2]'
        self.assertEqual(S.type_merged(p, self.slot['M1'], 'fact', own), [])          # one type: its own

    def test_types_not_judged_without_known_cwes(self):
        plan = S.StoryPlan(G.group_job(3, C25), C25)                # synthetic group without CWE records
        self.assertFalse(plan.types_known)
        self.assertEqual(S.type_mismatch(plan, '/what_happened/0/text', 'fact', 'A SQL injection flaw. [1]'), [])


class TextIntegrity(unittest.TestCase):
    def test_truncated(self):
        self.assertEqual(S.truncated_sentences("It works. This type of attack is particularly a'"),
                         ["This type of attack is particularly a'"])
        for ok in ('It was added on {{kev_date}}. [2]', 'Upgrade to the fixed release: {{fixed_versions}} [3]',
                   '{{affected_table}} [3]', 'He said "stop."', 'It works (see below).'):
            self.assertEqual(S.truncated_sentences(ok), [], ok)

    def test_repeated_paragraph(self):
        a = 'The conferencing component has a command injection flaw. It lets attackers run commands on the server.'
        d = doc_of({'how_attack_works': [('fact', a + ' [2]'), ('fact', a.split('. ')[0] + '. [2]')]})
        self.assertTrue(S.repeated_paragraph(d, '/how_attack_works/1/text', C25.sections))
        self.assertEqual(S.repeated_paragraph(d, '/how_attack_works/0/text', C25.sections), [])
        d2 = doc_of({'how_attack_works': [('fact', a + ' [2]'), ('fact', 'A second flaw exposes a built-in password to '
                                                                          'anyone who asks for it. [2]')]})
        self.assertEqual(S.repeated_paragraph(d2, '/how_attack_works/1/text', C25.sections), [])

    def test_section_without_antecedent(self):
        d = doc_of({'what_it_is': [('explainer', 'The console manages hosts.')],
                    'what_happened': [('fact', 'This flaw was exploited. [1]'), ('fact', 'It was patched. [2]')]})
        self.assertEqual(S.no_antecedent(d, '/what_happened/0/text', C25.sections), ['This flaw was exploited.'])
        self.assertEqual(S.no_antecedent(d, '/what_happened/1/text', C25.sections), [])     # not the first
        d['hook'] = 'Console product has a flaw [1]'
        d['what_happened'][0]['text'] = 'The flaw was exploited. [1]'
        self.assertEqual(S.no_antecedent(d, '/what_happened/0/text', C25.sections), [])     # the hook named it
        d['hook'] = 'Console product lets attackers in [1]'
        self.assertTrue(S.no_antecedent(d, '/what_happened/0/text', C25.sections))

    def test_integrity_codes_are_repaired_and_trimmed(self):
        for code in S.INTEGRITY:
            self.assertIn(code, S.EDITORIAL)
            self.assertIn(code, S.HINTS)
            self.assertIn(code, S.TRIMMABLE['fact'])
            self.assertIn(code, S.TRIMMABLE['explainer'])


if __name__ == '__main__':
    unittest.main()
