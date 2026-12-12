"""C2 v2.1 in the worker: c2-facts/5 list items, longest alias first (facts/4 rules kept), news_explained format,
claim attributions by source role, prompt text revision 3 (sources by role, plain language, verify findings with a
cause), ledger name completion and the startup refusal line."""
import copy
import json
import sys
import unittest
from pathlib import Path

from helpers import CAPS, CYCLE21 as CYCLE, SCANNER, SCHEMAS21 as SCHEMAS  # noqa: F401

from c2worker import attribution, facts, prompts, validate
from c2worker.pipeline import _illustration, build_document

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'e2e'))
import cards  # noqa: E402

EXPLAINED = json.loads(Path(SCHEMAS.dir, 'examples.explained-cycle.json').read_text(encoding='utf-8'))
PINS = {'gemma4:31b': 'sha256:' + 'a' * 64, 'qwen3.8:27b': 'sha256:' + 'b' * 64}


def name(fid, alias, ntype='product'):
    return {'id': fid, 'kind': 'name', 'canonical': facts.alias_key(alias), 'aliases': [alias], 'name_type': ntype}


AZURE = [name('F1', 'Microsoft', 'company'), name('F2', 'Microsoft Azure'), name('F3', 'Azure API Management'),
         name('F4', 'Azure'), name('F11', 'Ping Identity', 'company')]
AZURE4 = AZURE + [name('F26', 'Microsoft Azure API Management')]


def codes(text, ledger):
    return [c for _o, c in SCANNER.scan(text, ledger)[1]]


class ListItems(unittest.TestCase):
    """c2-facts/5 rule 3, the job #5 case and its neighbours."""

    def test_job5_line_passes_now(self):
        line = ('review the advisory\n- The CISA advisory encourages all organisations to prioritize remediation of '
                'vulnerabilities listed in the catalog of known exploited vulnerabilities.')
        self.assertEqual(codes(line, AZURE4), [])
        self.assertEqual(codes('- The CISA advisory describes the issue.', AZURE4), [])

    def test_marker_is_syntax_not_a_quantity_and_offsets_stay(self):
        ledger = CYCLE['claim_response']['job']['input']['evidence_snapshot']['fact_ledger']
        text = 'review the advisory\n12. Northstar Labs requires review.'
        spans, fails = SCANNER.scan(text, ledger)
        self.assertEqual(fails, [])
        a = text.index('Northstar Labs')
        self.assertEqual([(x, y) for x, y, _k, _ids in spans], [(a, a + len('Northstar Labs'))])
        self.assertEqual(codes('review the advisory\n1. 13 deployments require review.', ledger), ['FACT_NOT_IN_EVIDENCE'])

    def test_still_rejected(self):
        for t in ('review the advisory\n- Northstar Labs describes the issue.', 'review - Check the advisory.',
                  'review\nCheck the advisory.', 'review the advisory\n- FortiGate requires review.',
                  'review the advisory\n- vendor API requires review.'):
            self.assertIn('UNKNOWN_NAME', codes(t, AZURE4), t)

    def test_no_chain_across_items(self):
        self.assertEqual(codes('- Microsoft\n- Ping Identity lists it.', AZURE4), [])

    def test_cr_is_still_a_wire_error(self):
        with self.assertRaises(facts.FactRejected):
            SCANNER.check_field('review \r\n* Check the advisory.', AZURE4)
        SCANNER.check_field('review \r\n* Check the advisory.', AZURE4, wire=False)


class LongestAlias(unittest.TestCase):
    def test_full_name_is_one_fact(self):
        spans, fails = SCANNER.scan('Microsoft Azure API Management is affected.', AZURE4)
        self.assertEqual(fails, [])
        self.assertEqual([(a, b, ids) for a, b, _k, ids in spans], [(0, 30, ['F26'])])

    def test_no_stitched_compounds(self):
        for t in ('Microsoft Ping Identity is cited.', 'The flaw affects Microsoft and Ping Identity.'):
            self.assertEqual(set(codes(t, AZURE4)), {'UNKNOWN_NAME'}, t)


class ExplainedFormat(unittest.TestCase):
    def setUp(self):
        self.job = copy.deepcopy(EXPLAINED['claim_response']['job'])
        self.snap = self.job['input']['evidence_snapshot']
        self.brief = self.job['input']['brief']

    def value(self, **kw):
        v = {'title': 'VectorGate vulnerability requires an update',
             'summary': 'An issue affects VectorGate installations. The bulletin recommends an update.',
             'what_happened': 'The bulletin describes an issue in VectorGate.',
             'in_practice': 'Illustration: Imagine checking whether an installed service is within the affected scope.',
             'who_is_affected': 'VectorGate version 1.2.0 is affected. Compare the installed version with the bulletin.',
             'what_to_do': '- Apply the update described in the bulletin.\n- Check the installed version before updating.',
             'uncertainties': 'The supplied text does not specify a fixed version or an explicit workaround.',
             'fragment_ids': ['E1']}
        v.update(kw)
        return v

    def test_build_explained_document_validates(self):
        doc = build_document(self.value(), self.snap, SCANNER, self.brief)
        self.assertEqual(doc['format'], 'news_explained')
        self.assertEqual([s['id'] for s in doc['sections']], prompts.EXPLAINED_SECTIONS)
        self.assertTrue(doc['sections'][1]['body'].startswith('Illustration: imagine'))
        self.assertTrue(SCHEMAS.is_valid('document.schema.json', doc))
        claims = {(a['field'], a['claim'], a['source_id']) for a in doc['attributions']}
        self.assertIn(('/sections/2/body', 'affected_versions', 'S1'), claims)
        self.assertIn(('/sections/3/body', 'fix', 'S1'), claims)
        self.assertIn(('/sections/0/body', 'vulnerability_description', 'S1'), claims)
        self.assertTrue(attribution.check(doc, self.snap))

    def test_exploitation_needs_kev(self):
        with self.assertRaises(attribution.AttributionRejected) as cm:
            build_document(self.value(what_happened='The bulletin describes an exploited issue in VectorGate.'), self.snap, SCANNER, self.brief)
        self.assertEqual((cm.exception.code, cm.exception.field), ('EXPLOITATION_WITHOUT_KEV', '/sections/0/body'))
        # stating what the evidence does not say, in uncertainties, is not an exploitation claim
        build_document(self.value(uncertainties='The evidence does not state whether the issue is exploited.'), self.snap, SCANNER, self.brief)

    def test_workaround_needs_a_bulletin_passage(self):
        with self.assertRaises(attribution.AttributionRejected) as cm:
            build_document(self.value(what_to_do='- Use the workaround until the update is applied.'), self.snap, SCANNER, self.brief)
        self.assertEqual(cm.exception.code, 'WORKAROUND_WITHOUT_BULLETIN')

    def test_version_in_scope_sections_needs_the_bulletin(self):
        snap = copy.deepcopy(self.snap)
        snap['sources'][0]['role'] = 'nvd'
        snap['sources'][0]['vendor_bulletin'] = None
        with self.assertRaises(attribution.AttributionRejected) as cm:
            build_document(self.value(), snap, SCANNER, self.brief)
        self.assertEqual(cm.exception.code, 'VERSION_NOT_IN_BULLETIN')

    def test_format_and_sections_must_match_the_brief(self):
        doc = build_document(self.value(), self.snap, SCANNER, self.brief)
        result = copy.deepcopy(EXPLAINED['complete']['result'])
        result['document'] = doc
        self.assertTrue(validate.validate_result_21(result, self.job, SCHEMAS, SCANNER))
        bad = copy.deepcopy(result)
        bad['document']['attributions'] = [a for a in doc['attributions'] if a['field'] != '/sections/3/body'] + [
            {'field': '/sections/3/body', 'claim': 'exploitation', 'source_id': 'S1', 'fragment_ids': ['E1']}]
        with self.assertRaises(validate.Invalid) as cm:
            validate.validate_result_21(bad, self.job, SCHEMAS, SCANNER)
        self.assertEqual(validate.wire_code(cm.exception.code), 'EVIDENCE_INSUFFICIENT')
        self.assertEqual(validate.to_fail_code(cm.exception.code), 'LOCAL_FACT_CHECK_FAILED')

    def test_illustration_label(self):
        ledger = self.snap['fact_ledger']
        self.assertEqual(_illustration('Imagine a team.', ledger), 'Illustration: imagine a team.')
        self.assertEqual(_illustration('Illustration: Imagine a team.', ledger), 'Illustration: imagine a team.')
        self.assertEqual(_illustration('illustration - a team checks.', ledger), 'Illustration: a team checks.')
        self.assertEqual(_illustration('VectorGate runs in a lab.', ledger), 'Illustration: VectorGate runs in a lab.')

    def test_brief_target_must_equal_scope(self):
        job = copy.deepcopy(self.job)
        job['input']['evidence_snapshot']['scope']['target']['product'] = 'OtherGate'
        from c2worker.jsonutil import sha256_jcs
        job['input']['evidence_sha256'] = sha256_jcs(job['input']['evidence_snapshot'])
        job['input_sha256'] = sha256_jcs(job['input'])
        with self.assertRaises(validate.Invalid) as cm:
            validate.validate_job_21(job, SCHEMAS, SCANNER)
        self.assertEqual(cm.exception.code, 'INPUT_CHANGED')


class PromptRevision3(unittest.TestCase):
    def test_sources_cited_by_role(self):
        srcs = [{'id': 'S1', 'role': 'cisa_kev', 'publisher': 'CISA KEV'}, {'id': 'S2', 'role': 'nvd', 'publisher': 'NIST NVD'},
                {'id': 'S3', 'role': 'vendor_advisory', 'publisher': 'Microsoft Security Response Center'},
                {'id': 'S4', 'role': 'vendor_advisory', 'publisher': 'Unknown Supplier'},
                {'id': 'S5', 'role': 'other_official', 'publisher': 'CISA Cybersecurity Advisories'},
                {'id': 'S6', 'role': 'secondary', 'publisher': 'Example Researchers Blog'}]
        got = [prompts.cite_label(s, AZURE, CAPS) for s in srcs]
        self.assertEqual(got, ['the CISA KEV entry', 'the NVD entry', 'the Microsoft bulletin', 'the bulletin',
                               'the CISA advisory', 'the report'])
        for label in got:   # sentence start, inside a sentence and at a list item start
            self.assertEqual(codes('According to %s, the flaw exists. %s%s lists it.\n- %s%s lists it.' % (
                label, label[0].upper(), label[1:], label[0].upper(), label[1:]), AZURE), [])

    def test_frozen_guidance_and_rules(self):
        snap = EXPLAINED['claim_response']['job']['input']['evidence_snapshot']
        msgs = prompts.plan_messages(EXPLAINED['claim_response']['job'], CAPS)
        user = msgs[1]['content']
        for line in prompts.FROZEN_GUIDANCE:
            self.assertIn('- ' + line, user)
        self.assertIn('TARGET (selection context, not a fact source): CVE-2026-12345; software VectorGate; supplier Northstar Labs', user)
        self.assertIn('begin exactly with "Illustration: "', user)
        r = prompts.rules(snap['fact_ledger'], CAPS, snap)
        self.assertIn('There is no CISA KEV record in the evidence', r)
        self.assertIn('Affected versions, the fix and any workaround come only from the bulletin', r)
        self.assertIn('use according to at most once in a section', r)
        self.assertIn('a list line may start with a capital letter', r)
        self.assertEqual(prompts.REVISION, 'c2-prompts/1')      # wire value is a const of the contract
        self.assertEqual(prompts.TEXT_REVISION, 3)
        self.assertNotIn('publisher', json.dumps(prompts.evidence_view(snap, CAPS)))   # provenance is not shown as text

    def test_finding_causes(self):
        text = 'The flaw affects Microsoft Azure API Management instances, according to CISA Cybersecurity Advisories.'
        found = SCANNER.diagnose(text, AZURE)
        causes = [prompts.name_cause(text, o, e, AZURE, CAPS) for o, _c, e in found]
        self.assertIn('glued', causes[0])
        self.assertIn('(Microsoft + Azure API Management)', causes[0])
        self.assertIn('publisher, catalog or document name', causes[1])
        t2 = 'Review it: Patch the system.'
        o, _c, e = SCANNER.diagnose(t2, AZURE)[0]
        self.assertIn('after a colon', prompts.name_cause(t2, o, e, AZURE, CAPS))
        t3 = 'The vendor Contoso fixed it.'
        o, _c, e = SCANNER.diagnose(t3, AZURE)[0]
        self.assertIn('forbidden word vendor', prompts.name_cause(t3, o, e, AZURE, CAPS))
        f = prompts.findings_text([('/summary', 0, 'UNKNOWN_NAME', 'Microsoft Azure API Management', causes[0]),
                                   ('/sections/0/body', 0, 'EXPLOITATION_WITHOUT_KEV', 'exploited', None)], AZURE)
        self.assertIn('Cause: allowed names or capitalised words are glued', f)
        self.assertIn('Replace the whole "Microsoft Azure API Management" with exactly one of: Azure API Management, Microsoft Azure, Microsoft', f)
        self.assertIn('no CISA KEV record in the evidence states it', f)

    def test_style_note_for_repeated_according_to(self):
        v = {'summary': 'x', 'what_to_do': '- According to the bulletin, update.\n- According to the bulletin, check.'}
        self.assertIn('what_to_do uses according to 2 times', prompts.style_notes(v, ['what_to_do']))
        self.assertEqual(prompts.style_notes({'summary': 'According to the NVD entry, x.'}, []), '')


class LedgerAndCards(unittest.TestCase):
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

    def test_v21_cards_build_valid_jobs_with_fragment_only_ledgers(self):
        from c2worker.jsonutil import sha256_jcs
        built = 0
        for i, card in enumerate(cards.CARDS + cards.CARDS_FACTS4):
            inp = cards.build_input(card, i + 1, SCANNER, PINS)
            if inp is None:
                self.assertFalse(any('CVE-' in t for s in card['sources'] for _k, t in s['fragments']), card['subject'])
                continue
            job = {'schema': 'cyberdat-content-job/2.1', 'protocol': '2.1', 'input': inp, 'input_sha256': sha256_jcs(inp),
                   'lease': copy.deepcopy(CYCLE['claim_response']['job']['lease'])}
            self.assertTrue(validate.validate_job_21(job, SCHEMAS, SCANNER), card['subject'])
            for f in inp['evidence_snapshot']['fact_ledger']:
                for loc in f['locations']:
                    self.assertRegex(loc['pointer'], r'^/sources/[0-9]+/fragments/[0-9]+/text$')
            built += 1
        self.assertEqual(built, 8)


class StartupRefusal(unittest.TestCase):
    def test_policy_mismatch_is_one_line_not_a_traceback(self):
        from c2worker.__main__ import refused
        from c2worker.transport import ApiError
        msg = refused(ApiError(426, 'UNSUPPORTED_PROTOCOL', None))
        self.assertTrue(msg.startswith('VPS 426 UNSUPPORTED_PROTOCOL'))
        self.assertIn('protocol 2.3 with c2-facts/7, c2-context/2 (release c2-context/2@2026-12-12.1), document 4, c2-caps/2 and c2-illustrations/2 or c2-illustrations/1', msg)
        self.assertEqual(refused(ApiError(409, 'LEASE_CONFLICT', None)), 'VPS 409 LEASE_CONFLICT')


if __name__ == '__main__':
    unittest.main()
