"""Owner 24.12: the headline and the first mention in the text carry the vendor ("Mitel MiCollab"), later mentions the product
alone. The form of the name is the contract's choice: a name the frozen ledger does not hold is never written and never
passed as a soft warning. Synthetic fixtures only: the public contract example with its names replaced."""
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import group_fixtures as G
from c2worker import story as S
from c2worker.jsonutil import sha256_jcs
from c2worker.story_contract import Contract
from c2worker.vendorname import VendorName, shorter, stem

C25 = Contract(group=True)
ESG = 'Email Security Gateway (ESG)'


def job(vendor, product, short=None, freeze=()):
    """versioned_hook_job with other names: "Xen Orchestra" -> product, "Vates" -> vendor (ledger offsets follow the text).
    short: the sources write "<short> <product> builds before ..." once; freeze: extra frozen names."""
    j = G.versioned_hook_job(1, C25)
    inp = j['input']
    snap = inp['evidence_snapshot']
    swap = lambda t: t.replace('Xen Orchestra', product).replace('Vates', vendor or 'Vates')          # noqa: E731

    def at(ptr):
        x = snap
        for k in ptr.strip('/').split('/'):
            x = x[int(k)] if isinstance(x, list) else x[k]
        return x
    for f in snap['fact_ledger']:
        for loc in f['locations']:
            t = at(loc['pointer'])
            a, b = loc['start'], loc['end']
            loc['start'], loc['end'] = len(swap(t[:a])), len(swap(t[:a])) + len(swap(t[a:b]))

    def walk(x):
        if isinstance(x, dict):
            return {k: v if k in ('url', 'final_url', 'pointer') else walk(v) for k, v in x.items()}
        return [walk(v) for v in x] if isinstance(x, list) else swap(x) if isinstance(x, str) else x
    inp = j['input'] = walk(inp)
    snap = inp['evidence_snapshot']
    for f in snap['fact_ledger']:
        if f['kind'] == 'name':
            f['canonical'] = f['aliases'][0].lower()
    for i, name in enumerate(freeze):
        snap['fact_ledger'].append({'id': 'F90%d' % i, 'kind': 'name', 'canonical': name.lower(), 'aliases': [name],
                                    'locations': copy.deepcopy(snap['fact_ledger'][0]['locations'])})
        snap['story_support']['entity_names'].append(name)
    if short:
        for s in snap['sources']:
            for f in s['fragments']:
                f['text'] = f['text'].replace(product + ' builds before', '%s %s builds before' % (short, product))
    snap['scope']['target']['vendor'] = vendor
    j['input_sha256'] = sha256_jcs(inp)
    return j


def plan_of(*a, **k):
    return S.StoryPlan(job(*a, **k), C25)


def doc_of(plan):
    return {'hook': '', 'attributions': [
        {'field': f, 'claim': plan.units[u]['claim'], 'source_id': plan.units[u]['source_id'],
         'fragment_ids': plan.units[u]['fragment_ids']} for f, _k, u in plan.slots() if u in plan.units]}


BARRACUDA = dict(vendor='Barracuda Networks', product=ESG, short='Barracuda')
MITEL = dict(vendor='Mitel', product='MiCollab', freeze=('Mitel MiCollab',))


class Names(unittest.TestCase):
    def test_full_names(self):
        for vendor, product, want in (('Mitel', 'MiCollab', 'Mitel MiCollab'),
                                      ('Microsoft', 'Azure API Management', 'Microsoft Azure API Management'),
                                      ('Palo Alto Networks', 'PAN-OS', 'Palo Alto Networks PAN-OS')):
            self.assertEqual(VendorName(vendor, product).wanted, want)

    def test_the_short_vendor_needs_a_source_that_writes_it(self):
        self.assertEqual(VendorName('Barracuda Networks', ESG, sources='in Barracuda %s builds' % ESG).wanted, 'Barracuda ' + ESG)
        self.assertEqual(VendorName('Barracuda Networks', ESG, sources='in the %s' % ESG).wanted, 'Barracuda Networks ' + ESG)

    def test_a_vendor_already_in_the_product_is_not_doubled(self):
        for vendor, product in (('Drupal', 'Drupal core'), ('drupal', 'Drupal core'), ('Microsoft', 'Microsoft Exchange Server'),
                                ('Barracuda Networks', 'Barracuda Web Application Firewall'), ('The PHP Group', 'PHP')):
            v = VendorName(vendor, product)
            self.assertFalse(v.needed, product)
            self.assertEqual((v.wanted, v.forms()), (product, []))

    def test_drupal_core_shown_for_the_product_core(self):
        self.assertFalse(VendorName('Drupal', 'Core', 'Drupal Core').needed)

    def test_no_vendor(self):
        for vendor in (None, '', '  ', 'n/a', 'Unknown'):
            v = VendorName(vendor, 'MiCollab')
            self.assertFalse(v.needed)
            self.assertEqual(v.wanted, 'MiCollab')

    def test_a_word_inside_another_is_no_vendor(self):
        self.assertTrue(VendorName('Core', 'CoreDNS').needed)

    def test_stem(self):
        self.assertEqual([stem(x) for x in ('Barracuda Networks', 'Apache Software Foundation', 'Red Hat', 'Networks')],
                         ['Barracuda', 'Apache', 'Red Hat', 'Networks'])

    def test_qualifiers_go_one_kind_after_another(self):
        self.assertEqual(shorter('Flaw lets an unauthenticated attacker run operating system commands through a log'),
                         ['Flaw lets an unauthenticated attacker run operating system commands through a log',
                          'Flaw lets an attacker run operating system commands through a log',
                          'Flaw lets an attacker run commands through a log', 'Flaw lets an attacker run commands'])


class ContractDecides(unittest.TestCase):
    def test_a_frozen_full_name_is_used_as_the_owner_wants_it(self):
        self.assertEqual(plan_of(**MITEL).vendor_name.full, 'Mitel MiCollab')

    def test_barracuda_is_not_frozen_with_its_product(self):
        """The ledger holds "Barracuda Networks" and the product, not "Barracuda <product>": UNKNOWN_NAME. The two frozen
        names are kept apart instead; the short name is never sent as a warning."""
        plan = plan_of(**BARRACUDA)
        v = plan.vendor_name
        self.assertEqual(v.wanted, 'Barracuda ' + ESG)
        self.assertFalse(S.name_check(plan, 'Older versions of Barracuda %s are affected.' % ESG))
        self.assertEqual(v.full, "Barracuda Networks' " + ESG)
        self.assertTrue(S.name_check(plan, 'Older versions of %s are affected.' % v.full))

    def test_the_vendor_never_goes_out_as_a_warning(self):
        plan = plan_of(**BARRACUDA)
        text = 'Older builds of Barracuda %s allow attackers to take control' % ESG
        warn = {'field': '/hook', 'word': 'Barracuda', 'rule': 'UNKNOWN_NAME', 'level': 'warn'}
        self.assertEqual(C25.warning(warn, '/hook', text, plan.terms, plan.entities), 'PASS')      # the predicate would let it
        doc = {'hook': text, **{s: [] for s in C25.sections}, 'what_this_means': {'text': ''}}
        self.assertEqual(S.eligible_warnings(plan, doc, [('/hook', 'UNKNOWN_NAME')]), [])

    def test_the_short_vendor_becomes_the_frozen_one(self):
        plan = plan_of(**BARRACUDA)
        self.assertEqual(S.vendor_hook(plan, 'Older builds of Barracuda %s allow attackers to take control [1]' % ESG),
                         "Older builds of Barracuda Networks' %s allow attackers to take control [1]" % ESG)
        f = plan.vendor_name.frozen_vendor
        self.assertEqual(f("Barracuda recommends an update. Barracuda Networks and Barracuda's bulletin agree."),
                         "Barracuda Networks recommends an update. Barracuda Networks and Barracuda Networks' bulletin agree.")
        self.assertEqual(f('Read "Barracuda Update".'), 'Read "Barracuda Update".')
        out = S.vendor_mentions(plan, {'/what_happened/0/text': 'Older builds of Barracuda %s allow remote attackers to take '
                                                                'control of managed hosts.' % ESG})
        self.assertIn("of Barracuda Networks' " + ESG, out['/what_happened/0/text'])
        self.assertEqual(plan_of(**MITEL).vendor_name.frozen_vendor('Mitel recommends it.'), 'Mitel recommends it.')

    def test_the_wanted_form_comes_on_once_the_contract_freezes_it(self):
        self.assertEqual(plan_of(freeze=('Barracuda ' + ESG,), **BARRACUDA).vendor_name.full, 'Barracuda ' + ESG)

    def test_a_vendor_the_ledger_does_not_hold(self):
        j = job('Vates', 'Xen Orchestra')
        s = j['input']['evidence_snapshot']
        s['fact_ledger'] = [f for f in s['fact_ledger'] if 'Vates' not in f['aliases']]
        plan = S.StoryPlan(j, C25)
        self.assertTrue(plan.vendor_name.needed)
        self.assertFalse(plan.vendor_name.required)          # no form passes: nothing is demanded, diagnostics say so
        self.assertFalse(S.headline_no_vendor(plan, 'Older builds of Xen Orchestra let attackers in'))


class Headline(unittest.TestCase):
    def first(self, plan, text):
        got = S.local_candidates(plan, doc_of(plan), '/hook', 'HEADLINE_NO_VENDOR', text)
        self.assertTrue(got, text)
        for x in got:
            self.assertLessEqual(len(x), 100)
            self.assertFalse(S.headline_no_vendor(plan, x))
        return got[0]

    def test_mitel(self):
        plan = plan_of(**MITEL)
        text = 'Older builds of MiCollab allow attackers to take control of managed hosts'
        self.assertTrue(S.headline_no_vendor(plan, text))
        self.assertEqual(self.first(plan, text), 'Older builds of Mitel MiCollab allow attackers to take control of managed hosts')

    def test_barracuda_puts_the_limit_in_front(self):
        self.assertEqual(self.first(plan_of(**BARRACUDA), ESG + ' older builds allow remote attackers to take control'),
                         "Older builds of Barracuda Networks' %s allow attackers to take control" % ESG)       # with "remote": 102

    def test_a_long_headline_loses_qualifiers_not_the_vendor(self):
        text = 'Older builds of %s allow unauthenticated remote attackers to take control of managed hosts' % ESG
        self.assertGreater(len(text) + len("Barracuda Networks' "), 100)
        got = self.first(plan_of(**BARRACUDA), text)
        self.assertIn("Barracuda Networks' ", got)
        self.assertNotIn('unauthenticated', got)

    def test_the_colon_form_is_the_last_one(self):
        plan = plan_of(**BARRACUDA)
        got = S.vendor_headlines(plan, doc_of(plan), 'Older builds of %s allow attackers to take control' % ESG)
        colon = [x.startswith('Barracuda Networks:') for x in got]
        self.assertEqual(colon, sorted(colon))

    def test_a_headline_of_the_attack_type_needs_the_source_to_say_it(self):
        plan = plan_of(**BARRACUDA)
        plan.attack_types = ['rce']
        plan.hook_sentence = '%s builds before 6.9.0.033 allow remote attackers to execute operating-system commands.' % ESG
        self.assertEqual(S.attack_headlines(plan), ['Older builds of %s allow %s' % (ESG, x) for x in
                                                    ('remote command execution', 'command execution')])
        plan.hook_sentence = '%s builds before 6.9.0.033 allow attackers to take control.' % ESG
        self.assertEqual(S.attack_headlines(plan), [])

    def test_allow_needs_somebody_who_acts(self):
        for bad in ('could allow execute arbitrary commands', 'let run commands', 'allows gain access'):
            self.assertFalse(S.headline_has_verb('Older versions of Mitel MiCollab ' + bad), bad)
        for good in ('could allow an attacker to execute commands', 'allow remote command execution', 'let attackers run commands',
                     'allow access to hosts', 'allow executing arbitrary commands'):
            self.assertTrue(S.headline_has_verb('Older versions of Mitel MiCollab ' + good), good)

    def test_named_already_or_no_vendor(self):
        for plan in (plan_of('Drupal', 'Drupal core'), plan_of('Microsoft', 'Microsoft Exchange Server'), plan_of(None, 'MiCollab')):
            self.assertFalse(S.headline_no_vendor(plan, 'Older builds of %s allow attackers in' % plan.display))
            self.assertEqual(S.vendor_mentions(plan, {'/what_it_is/0/text': plan.display + ' is a system.'}),
                             {'/what_it_is/0/text': plan.display + ' is a system.'})
            self.assertNotIn('FULL NAME', S.draft_messages(plan, {'intents': []})[1]['content'])


class Mentions(unittest.TestCase):
    A, B, HOW = '/what_it_is/0/text', '/what_happened/0/text', '/how_attack_works/0/text'

    def test_first_mention_full_then_short(self):
        plan = plan_of(**MITEL)
        out = S.vendor_mentions(plan, {
            self.A: 'MiCollab is a console. The MiCollab servers run in one place, and MiCollab keeps a log.',
            self.B: 'Older builds of MiCollab allow remote attackers to take control of managed hosts. Older builds of Mitel '
                    'MiCollab process a crafted request.',
            self.HOW: 'MiCollab accepts a request.'})
        # the contract refuses the vendor in an explainer (EXPLAINER_FACT)
        self.assertEqual(out[self.A], 'The affected system is a console. Affected servers run in one place, and the system keeps a log.')
        self.assertEqual(out[self.B], 'Older builds of Mitel MiCollab allow remote attackers to take control of managed hosts. '
                                      'Older builds of MiCollab process a crafted request.')
        self.assertEqual(out[self.HOW], 'MiCollab accepts a request.')
        self.assertEqual(S.vendor_mentions(plan, out), out)

    def test_possessive_vendor_takes_no_article(self):
        plan = plan_of(**BARRACUDA)
        out = S.vendor_mentions(plan, {self.B: 'Remote attackers can take control of managed hosts in the %s appliance '
                                               'in older builds.' % ESG})
        self.assertIn("in Barracuda Networks' %s appliance" % ESG, out[self.B])

    def product_named(self, text, found=()):
        plan = plan_of(**BARRACUDA)
        self.assertEqual(plan.hook_unit, {f: u for f, _k, u in plan.slots()}[self.B])
        pipe = S.StoryPipeline.__new__(S.StoryPipeline)
        state, named = {'texts': {self.B: text}}, []

        def assemble(plan, state):
            state['texts'].update(S.vendor_mentions(plan, state['texts']))
            return doc_of(plan), list(found), []
        pipe.assemble = assemble
        pipe._name_the_product(plan, state, doc_of(plan), list(found), [], named)
        return state['texts'][self.B], named

    def test_a_first_paragraph_without_the_product_gets_its_source_sentence(self):
        text = 'In older builds, the rights of the console service are used.'
        got, named = self.product_named(text)
        self.assertEqual(named, [self.B])
        self.assertTrue(got.endswith(' ' + text))
        self.assertIn("Barracuda Networks' " + ESG, got[:-len(text)])
        self.assertEqual(self.product_named('Older builds of %s let attackers in.' % ESG)[1], [])
        self.assertEqual(self.product_named(text, [(self.B, 'SOURCE_COPIED')]), (text, []))

    def test_quoted_titles_stay(self):
        plan = plan_of(**MITEL)
        self.assertEqual([m[0] for m in plan.vendor_name.mentions('Read "MiCollab Security Update" for MiCollab')], ['MiCollab'])

    def finding(self, plan, what, happened):
        doc = {'hook': 'x', 'what_it_is': [{'kind': 'explainer', 'text': what}], 'what_happened': [{'kind': 'fact', 'text': happened}],
               'how_attack_works': [], 'what_this_means': {'text': ''}, 'what_to_do': [], 'unknowns': []}
        return S.vendor_first_mention(plan, doc)

    def test_finding(self):
        plan = plan_of(**MITEL)
        self.assertEqual(self.finding(plan, 'A console runs hosts.', 'A flaw in MiCollab. [1]')[0], self.B)
        self.assertEqual(self.finding(plan, 'MiCollab runs hosts.', 'A flaw in Mitel MiCollab. [1]')[0], self.A)
        self.assertIsNone(self.finding(plan, 'A console runs hosts.', 'A flaw in Mitel MiCollab. MiCollab is old. [1]'))
        self.assertIsNone(self.finding(plan_of(None, 'MiCollab'), 'MiCollab runs hosts.', 'A flaw in MiCollab. [1]'))


if __name__ == '__main__':
    unittest.main()
