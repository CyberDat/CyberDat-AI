"""The worker's source-authority rules equal the imported contract (no hand-made divergence): claims and roles come from
the contract schemas, the expected answer from the contract's v3.1 reference (tests/content-c2-contract-v31/reference.py,
imported with the release). A VPS that answers differently (pilot 4 #14: source_limit on cert_advisory) is then a VPS
defect, never a reason to change the worker by hand."""
import importlib.util
import json
import unittest
from pathlib import Path

from helpers import SCHEMAS

from c2worker import article, document4

ROOT = Path(SCHEMAS.root).parents[1]
REFERENCE = ROOT / 'tests' / 'content-c2-contract-v31' / 'reference.py'


def load_reference():
    spec = importlib.util.spec_from_file_location('c2_reference_v31', REFERENCE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


DOC = SCHEMAS.docs['document.schema.json']
SNAP = SCHEMAS.docs['snapshot.schema.json']
CLAIMS = DOC['properties']['attributions']['items']['properties']['claim']['enum']
ROLES = SNAP['properties']['sources']['items']['oneOf'][0]['properties']['role']['enum'] + ['cyberdat_context']
FIELDS = ['', '/headline_hook', '/dek', '/tldr/0', '/what_happened/0', '/why_it_matters/0', '/how_to_check/0/text',
          '/what_to_do/0/text', '/unknowns/0', '/about_product', '/cover/hook', '/cover/scene_lines/0', '/key_facts/cve',
          '/key_facts/status', '/affected_table/0/component', '/attack_steps/0/text', '/related_cve/0']


@unittest.skipUnless(REFERENCE.is_file(), 'contract reference not imported')
class RoleTableEqualsContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ref = load_reference()

    def test_every_claim_role_field(self):
        diff = [(c, r, f) for c in CLAIMS for r in ROLES for f in FIELDS
                if bool(document4.role_allowed(r, c, f)) != bool(self.ref.role_allowed(r, c, f))]
        self.assertEqual(diff, [])
        self.assertEqual(len(CLAIMS), 12)
        self.assertIn('cert_advisory', ROLES)

    def test_generator_role_lists_are_allowed_by_the_contract(self):
        # the article generator picks impact / CVE sources from these lists: every pick must be allowed
        for r in article.IMPACT_ROLES:
            self.assertTrue(self.ref.role_allowed(r, 'impact', '/why_it_matters/0'), r)
        for r in article.CVE_ROLES:
            self.assertTrue(self.ref.role_allowed(r, 'cve_identity', '/key_facts/cve'), r)

    def test_pilot4_case_is_allowed_by_the_contract(self):
        self.assertTrue(self.ref.role_allowed('cert_advisory', 'source_limit', '/unknowns/0'))
        self.assertTrue(document4.role_allowed('cert_advisory', 'source_limit', '/unknowns/0'))


if __name__ == '__main__':
    unittest.main()
