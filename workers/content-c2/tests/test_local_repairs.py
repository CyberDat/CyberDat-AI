"""Owner 23.12: VERSION_OMITTED and SOURCE_COPIED were the main reasons a draft failed. The contract allows two repair calls
and no model call after them (REPAIR_LIMIT), so the worker repairs these two findings locally: the version limit in words
from the versioned source sentence, a copied run broken by word order and small words. A group paragraph never loses the
sentence that names its vulnerability type in the trim. Synthetic fixtures only (group_fixtures)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import group_fixtures as G
from c2worker import story as S
from c2worker import vulntypes
from c2worker.story_contract import Contract

C25 = Contract(group=True)


def attributions(plan):
    return {'hook': '', 'attributions': [
        {'field': f, 'claim': plan.units[u]['claim'], 'source_id': plan.units[u]['source_id'],
         'fragment_ids': plan.units[u]['fragment_ids']} for f, _k, u in plan.slots() if u in plan.units]}


class VersionLimit(unittest.TestCase):
    def setUp(self):
        self.plan = S.StoryPlan(G.versioned_hook_job(1, C25), C25)
        self.doc = attributions(self.plan)

    def test_scope_noun_comes_from_the_versioned_source_sentence(self):
        self.assertEqual(S.scope_noun(self.plan, '/what_happened/0/text'), 'builds')

    def test_fact_sentence_gets_the_limit_in_words(self):
        f = '/what_happened/0/text'
        bare = 'Remote attackers without a login could take control of managed hosts as the console service.'
        self.assertTrue(S.version_omitted(self.plan, f, bare))
        got = S.local_candidates(self.plan, self.doc, f, 'VERSION_OMITTED', bare)
        self.assertTrue(got)
        for t in got:
            self.assertEqual(S.version_omitted(self.plan, f, t), [], t)
            self.assertIn('older builds', t.lower())
            self.assertTrue(S._cited(self.plan, self.doc, f, t), t)

    def test_scope_candidates_keep_the_sentence(self):
        c = S.scope_candidates(self.plan, '/what_happened/0/text', 'Xen Orchestra allows attackers to take control.')
        self.assertIn('Older builds of Xen Orchestra allow attackers to take control.', c)
        c = S.scope_candidates(self.plan, '/what_happened/0/text', 'This lets attackers take control ({{cve}}).')
        self.assertEqual(c[0], 'This lets attackers take control in older builds ({{cve}}).')

    def test_headline_is_scoped_by_the_worker(self):
        hook = 'Xen Orchestra lets remote attackers take control of managed hosts'
        self.assertTrue(S.version_omitted(self.plan, '/hook', hook))
        got = S.local_candidates(self.plan, self.doc, '/hook', 'VERSION_OMITTED', hook)
        self.assertEqual(len(got), 1)
        self.assertEqual(S.version_omitted(self.plan, '/hook', got[0]), [])
        self.assertTrue(got[0].startswith(('Older builds of Xen Orchestra', 'Unpatched builds of Xen Orchestra')), got[0])

    def test_cover_line_takes_the_scoped_headline_without_the_product(self):
        doc = dict(self.doc, hook='Older builds of Xen Orchestra let attackers control hosts [1]')
        got = S.local_candidates(self.plan, doc, '/cover_line', 'VERSION_OMITTED', 'Attackers control hosts')
        self.assertTrue(got)
        self.assertEqual(got[0], 'Older builds let attackers control hosts')
        self.assertTrue(all(not S.version_omitted(self.plan, '/cover_line', x) for x in got))

    def test_no_scope_words_are_written_into_what_to_do(self):
        self.assertEqual(S.local_candidates(self.plan, self.doc, '/what_to_do/0/text', 'VERSION_OMITTED',
                                            'Update Xen Orchestra.'), [])


class CopiedRun(unittest.TestCase):
    def setUp(self):
        self.plan = S.StoryPlan(G.versioned_hook_job(1, C25), C25)
        self.doc = attributions(self.plan)

    def test_possessive_stops_before_a_preposition(self):
        got = S.copy_candidates('Attackers run commands with the privileges of the web service in older builds.')
        self.assertIn("Attackers run commands with the web service's privileges in older builds.", got)

    def test_list_order_and_small_words(self):
        got = S.copy_candidates('A successful exploit could allow the attacker to cause impacts to confidentiality, '
                                'integrity, and availability.')
        self.assertIn('If the exploit succeeds, the attacker could cause impacts to availability, integrity, and '
                      'confidentiality.', got)
        self.assertIn('For exploitation, the crafted request must be accepted and processed.',
                      S.copy_candidates('Exploitation requires the crafted request to be accepted and processed.'))

    def test_copied_sentence_is_rewritten_and_still_cited(self):
        f = '/what_happened/0/text'
        copied = ('In older builds, unauthenticated remote attackers can take control of managed hosts with the '
                  'privileges of the console service.')
        self.assertTrue(S.copied_sentences(self.plan, f, copied))
        got = S.local_candidates(self.plan, self.doc, f, 'SOURCE_COPIED', copied)
        self.assertTrue(got)
        for t in got:
            self.assertEqual(S.copied_sentences(self.plan, f, t), [], t)
            self.assertTrue(S._cited(self.plan, self.doc, f, t), t)
        self.assertIn("console service's privileges", got[0])

    def test_a_sentence_no_swap_repairs_is_left_to_the_trim(self):
        f = '/what_happened/0/text'
        two = ('In older builds, unauthenticated remote attackers can take control of managed hosts with the privileges '
               'of the console service. Exploitation requires the crafted request to be accepted and processed.')
        self.assertEqual(S.local_bad(self.plan, f, 'SOURCE_COPIED', two), 2)
        got = S.local_candidates(self.plan, self.doc, f, 'SOURCE_COPIED', two)
        self.assertTrue(got)
        self.assertLess(S.local_bad(self.plan, f, 'SOURCE_COPIED', got[0]), 2)


class SourceWords(unittest.TestCase):
    def setUp(self):
        self.plan = S.StoryPlan(G.versioned_hook_job(1, C25), C25)
        self.doc = attributions(self.plan)

    def test_synonym_goes_back_to_the_source_word(self):
        f = '/what_happened/0/text'
        far = 'Older builds let attackers seize hosts with the rights of the console service.'
        self.assertTrue(S.uncited_sentences(self.plan, self.doc, f, far))
        got = S.local_candidates(self.plan, self.doc, f, 'CITATION_UNSUPPORTED', far)
        self.assertTrue(got)
        self.assertIn('privileges', got[0])
        self.assertEqual(S.uncited_sentences(self.plan, self.doc, f, got[0]), [])
        self.assertEqual(S.version_omitted(self.plan, f, got[0]), [])

    def test_a_swap_only_toward_a_word_the_source_has(self):
        got = S.source_candidates(self.plan, '/what_happened/0/text', 'They run system commands.')
        self.assertFalse(any('operating' in x for x in got))           # the synthetic source has no such word
        self.assertFalse(any('operating-operating' in x for x in S.source_candidates(
            self.plan, '/what_happened/0/text', 'They run operating-system commands.')))

    def test_headlines_and_unknowns_are_not_rewritten_for_the_citation(self):
        self.assertEqual(S.local_candidates(self.plan, self.doc, '/hook', 'CITATION_UNSUPPORTED', 'Xen Orchestra hosts'), [])


class TypeKeptInTrim(unittest.TestCase):
    def setUp(self):
        self.plan = S.StoryPlan(G.mixed_types_job(C25), C25)
        self.doc = attributions(self.plan)

    def test_type_lead_has_no_version_limit_the_source_does_not_give(self):
        leads = S.type_leads(self.plan, self.doc, '/what_happened/2/text')
        self.assertEqual(leads[0], 'Xen Orchestra has an SQL injection vulnerability.')
        self.assertFalse(any(x.startswith('Older') for x in leads))

    def test_trim_never_drops_the_last_type_sentence(self):
        f = '/what_happened/2/text'
        kept = 'An authenticated attacker in Xen Orchestra could execute SQL statements with a crafted request.'
        text = 'Some SQL injection bug hits every user of the planet today. ' + kept
        self.assertTrue(S.names_type(text, {'89'}))
        new = S.trim(self.plan, self.doc, f, 'fact', text, 'CITATION_UNSUPPORTED')
        self.assertIsNotNone(new)
        self.assertTrue(S.names_type(new, {'89'}), new)
        self.assertNotIn('planet', new)
        self.assertTrue(new.endswith(kept))

    def test_single_story_trim_is_unchanged(self):
        plan = S.StoryPlan(G.versioned_hook_job(1, C25), C25)
        self.assertIsNone(S.unit_type(plan, '/what_happened/0/text'))

    def test_insecure_configuration_is_the_insecure_default_type(self):
        self.assertEqual([lb for lb, _p, _i in vulntypes.phrases('due to an insecure web server configuration')],
                         ['insecure default'])


class HeadlineVerb(unittest.TestCase):
    def setUp(self):
        self.plan = S.StoryPlan(G.versioned_hook_job(1, C25), C25)
        self.doc = attributions(self.plan)

    def test_a_noun_phrase_is_no_headline(self):
        for t in ('Older builds of Email Security Gateway (ESG) remote command execution flaw', 'Unpatched hosts',
                  'Xen Orchestra authentication bypass', 'Remote access flaw in Xen Orchestra [1]'):
            self.assertFalse(S.headline_has_verb(t), t)
        for t in ('Xen Orchestra authentication bypass gives admin privilege', 'Drupal sites can be taken over',
                  'Older builds let attackers execute commands [1]', 'Unpatched consoles leak passwords',
                  'Older builds of Xen Orchestra allow remote command execution'):
            self.assertTrue(S.headline_has_verb(t), t)

    def test_headline_without_verb_is_made_a_sentence_from_its_words(self):
        got = S.local_candidates(self.plan, self.doc, '/hook', 'HEADLINE_NO_VERB',
                                 'Older builds of Xen Orchestra host takeover flaw')
        self.assertIn('Older builds of Xen Orchestra have a host takeover flaw', got)
        self.assertIn('Older builds of Xen Orchestra allow host takeover', got)
        self.assertTrue(all(S.headline_has_verb(x) and not S.version_omitted(self.plan, '/hook', x) for x in got))

    def test_cover_line_without_verb_takes_the_scoped_line(self):
        got = S.local_candidates(self.plan, self.doc, '/cover_line', 'HEADLINE_NO_VERB', 'Unpatched hosts')
        self.assertTrue(got)
        self.assertTrue(all(S.headline_has_verb(x) and S._line_fits(self.plan, x) for x in got))


class ProductLead(unittest.TestCase):
    def test_in_product_comma_moves_to_the_end(self):
        plan = S.StoryPlan(G.versioned_hook_job(1, C25), C25)
        self.assertEqual(S._product_lead_last(plan, 'In Xen Orchestra ({{cve}}), remote attackers can take control. '
                                                    'It is serious.'),
                         'Remote attackers can take control in Xen Orchestra ({{cve}}). It is serious.')
        same = 'Remote attackers can take control in Xen Orchestra.'
        self.assertEqual(S._product_lead_last(plan, same), same)


class ReleaseNames(unittest.TestCase):
    def test_hotfix_name_is_not_doubled(self):
        plan = S.StoryPlan(G.versioned_hook_job(1, C25), C25)
        f = '/what_to_do/1/text'
        self.assertEqual(S.release_names(plan, f, 'The Xen Orchestra HF1 hotfix adds hardening. HF2 follows; install HF2.'),
                         'The hotfix adds hardening. The hotfix follows; install the hotfix.')

    def test_month_and_year_of_another_advisory_go(self):
        plan = S.StoryPlan(G.versioned_hook_job(1, C25), C25)
        f = '/what_to_do/1/text'
        self.assertEqual(S.release_names(plan, f, 'Install the updates listed in the advisory Quill Hardening Release: September 2026. [2]'),
                         'Install the updates listed in the advisory Quill Hardening Release. [2]')
        same = 'Move to the new branch, because support ends in December 2026.'
        self.assertEqual(S.release_names(plan, f, same), same)            # a date is not dropped from a sentence
        title = 'It is listed in Quill Hardening Release: September 2026.'
        self.assertEqual(S.release_names(plan, '/what_happened/0/text', title), title)


if __name__ == '__main__':
    unittest.main()
