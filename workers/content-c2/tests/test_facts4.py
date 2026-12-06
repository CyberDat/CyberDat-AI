"""c2-facts/4 in the worker and the prompt text revision 2 (after job #2): longest alias first, no glued names,
sources cited by type, UNKNOWN_NAME findings with the whole chain and matching ledger names, ledger name completion."""
import sys
import unittest
from pathlib import Path

from helpers import CAPS, SCANNER  # noqa: F401

from c2worker import facts, prompts

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'e2e'))
import cards  # noqa: E402


def name(fid, alias, ntype='product'):
    return {'id': fid, 'kind': 'name', 'canonical': facts.alias_key(alias), 'aliases': [alias], 'name_type': ntype}


# the names of job #2 as frozen under c2-facts/3 (components only), and with the c2-facts/4 union
AZURE = [name('F1', 'Microsoft', 'company'), name('F2', 'Microsoft Azure'), name('F3', 'Azure API Management'),
         name('F4', 'Azure'), name('F11', 'Ping Identity', 'company')]
AZURE4 = AZURE + [name('F26', 'Microsoft Azure API Management')]


def codes(text, ledger):
    return [c for _o, c in SCANNER.scan(text, ledger)[1]]


class LongestAlias(unittest.TestCase):
    def test_full_name_is_one_fact(self):
        spans, fails = SCANNER.scan('Microsoft Azure API Management is affected.', AZURE4)
        self.assertEqual(fails, [])
        self.assertEqual([(a, b, ids) for a, b, _k, ids in spans], [(0, 30, ['F26'])])
        for t in ('The flaw affects Microsoft Azure API Management instances.', 'review microsoft azure api management now.',
                  'The product Microsoft Azure API Management requires review.', 'Azure API Management is affected.'):
            self.assertEqual(codes(t, AZURE4), [], t)

    def test_frozen_component_ledger_still_rejects_the_full_name(self):
        # existing frozen jobs are immutable: without the union alias the evidence name still fails (job #2)
        self.assertEqual(codes('The flaw affects Microsoft Azure API Management instances.', AZURE), ['UNKNOWN_NAME'])

    def test_no_stitched_compounds(self):
        for t in ('Microsoft Ping Identity is cited.', 'The flaw affects Microsoft and Ping Identity.',
                  'The flaw affects Azure API Management Console.'):
            self.assertEqual(set(codes(t, AZURE4)), {'UNKNOWN_NAME'}, t)
        for t in ('The flaw affects Microsoft, Ping Identity and others.', 'Microsoft lists it; Ping Identity lists another.',
                  'Microsoft Azure API Management uses an HTTP API.'):
            self.assertEqual(codes(t, AZURE4), [], t)


class PromptRevision2(unittest.TestCase):
    SOURCES = [{'id': 'S1', 'publisher': 'CISA KEV'}, {'id': 'S2', 'publisher': 'NIST NVD'},
               {'id': 'S3', 'publisher': 'Microsoft Security Response Center'},
               {'id': 'S4', 'publisher': 'CISA Cybersecurity Advisories'}, {'id': 'S5', 'publisher': 'Example Researchers Blog'}]

    def test_sources_cited_by_type(self):
        got = [prompts.cite_label(s, AZURE, CAPS) for s in self.SOURCES]
        self.assertEqual(got, ['the CISA KEV entry', 'the NVD entry', 'the Microsoft advisory', 'the CISA advisory', 'the advisory'])
        for label in got:      # every suggested phrase passes the checker at sentence start and inside a sentence
            self.assertEqual(codes('According to %s, the flaw exists. %s%s lists it.' % (label, label[0].upper(), label[1:]), AZURE), [])

    def test_rules_text(self):
        r = prompts.rules(AZURE, CAPS)
        self.assertIn('never glue two names together', r)
        self.assertIn('Never write a publisher name unless it is an allowed name', r)
        self.assertIn('Do not write the names or titles of catalogs, documents, directives', r)
        self.assertEqual(prompts.REVISION, 'c2-prompts/1')      # wire value is a const of the contract

    def test_unknown_name_finding_has_whole_chain_and_ledger_names(self):
        text = 'The flaw affects Microsoft Azure API Management instances, according to CISA Cybersecurity Advisories.'
        found = [(o, c, e) for o, c, e in SCANNER.diagnose(text, AZURE)]
        self.assertEqual([(c, e) for _o, c, e in found], [('UNKNOWN_NAME', 'Microsoft Azure API Management'),
                                                         ('UNKNOWN_NAME', 'CISA Cybersecurity Advisories')])
        f = prompts.findings_text([('/summary', o, c, e) for o, c, e in found], AZURE)
        self.assertIn('Replace the whole "Microsoft Azure API Management" with exactly one of: Azure API Management, Microsoft Azure, Microsoft', f)
        self.assertIn('"CISA Cybersecurity Advisories"', f)
        self.assertIn('It matches no allowed name', f)


class LedgerCompletion(unittest.TestCase):
    def test_overlapping_company_product_spans_add_their_union(self):
        text = 'Microsoft Azure API Management and Ping Identity PingIDM are listed.'
        sources = [{'id': 'S1', 'title': 't', 'publisher': 'p', 'authors': [], 'fragments': [{'text': text}]}]
        ptr = '/sources/0/fragments/0/text'

        def loc(alias):
            a = text.index(alias)
            return {'source_id': 'S1', 'pointer': ptr, 'start': a, 'end': a + len(alias)}
        located = [(loc('Microsoft Azure'), 'product'), (loc('Azure API Management'), 'product'), (loc('Microsoft'), 'company'),
                   (loc('Ping Identity'), 'company'), (loc('PingIDM'), 'product')]
        out = cards.complete_names(sources, located)
        self.assertEqual([(text[l['start']:l['end']], t) for l, t in out], [('Microsoft Azure API Management', 'product')])
        # disjoint names (Ping Identity, PingIDM) are never concatenated; persons never take part
        self.assertEqual(cards.complete_names(sources, [(loc('Ping Identity'), 'person'), (loc('PingIDM'), 'person')]), [])

    def test_long_name_cards_build(self):
        for i, card in enumerate(cards.CARDS_FACTS4):
            aliases = {a for f in cards.build_input(card, i + 1, SCANNER, {'gemma4:31b': 'a' * 64, 'qwen3.8:27b': 'b' * 64})
                       ['evidence_snapshot']['fact_ledger'] if f['kind'] == 'name' for a in f['aliases']}
            longest = max(aliases, key=len)
            self.assertGreaterEqual(len(longest.split()), 3, card['subject'])
            self.assertTrue(any(w in CAPS for w in longest.split()), longest)


class StartupRefusal(unittest.TestCase):
    def test_policy_mismatch_is_one_line_not_a_traceback(self):
        from c2worker.__main__ import refused
        from c2worker.transport import ApiError
        msg = refused(ApiError(426, 'UNSUPPORTED_PROTOCOL', None))
        self.assertTrue(msg.startswith('VPS 426 UNSUPPORTED_PROTOCOL'))
        self.assertIn('c2-facts/4', msg)
        self.assertEqual(refused(ApiError(409, 'LEASE_CONFLICT', None)), 'VPS 409 LEASE_CONFLICT')


if __name__ == '__main__':
    unittest.main()
