"""The story release c2-story-20261214.2 as the worker uses it: the normative data files and predicates of
schemas/content-agent-c2/v2.4 (contract @ c56b21a5, byte-identical to the VPS 0ae0f88d bundle).

The predicates (prose kinds, scenario composer, warnings, citation support filter, admission, provenance and the full
document check) are the contract's own offline oracle story_reference.py, loaded from the pinned contract directory and
never copied or edited here: the worker checks every document with exactly the predicates the contract defines; the VPS
implements them again in PHP, independently. Nothing here talks to a network or a model.
"""
import importlib.util
import json
import sys
from pathlib import Path

RELEASE = 'c2-story-20261214.2'
PROTOCOL = '2.4'
DOCUMENT = '5'
DOCUMENT_SCHEMA = 'cyberdat-content-document/5'
FACTS_POLICY = 'c2-facts/9'
FORMAT = 'news_story'
CONTRACT_COMMIT = 'c56b21a5a50ea8c5da6d9b5af907b810126a72be'
# Attack-type patterns of the VPS derivation (CDCA_C2_Story_Input::support, VPS 9eee5ab, unchanged in 0ae0f88d): not contract data, kept equal
ATTACK_PATTERNS = {
    'site_takeover': r'take[ -]?over.{0,30}site|control.{0,30}site|site.{0,30}take[ -]?over',
    'auth_bypass': r'authentication bypass|bypass.{0,20}authentication',
    'rce': r'remote code execution',
    'data_exposure': r'data exposure|information disclosure',
    'privilege_escalation': r'privilege escalation|escalat.{0,20}privilege',
    'dos': r'denial of service',
}


def contract_dir():
    return Path(__file__).resolve().parents[3] / 'schemas' / 'content-agent-c2' / 'v2.4'


class Contract:
    """Data + reference predicates of the story release. One instance per process (the reference module is loaded once)."""

    def __init__(self, directory=None):
        self.dir = Path(directory or contract_dir())
        read = lambda n: json.loads((self.dir / n).read_text(encoding='utf-8'))   # noqa: E731
        self.policy = read('story-policy.json')
        self.consequences = read('attack-consequences.json')
        self.roles = read('attribution-roles.json')['claims']
        self.registry = read('source-domains.json')
        self.versions = read('versions.json')
        if self.policy['release'] != RELEASE or self.versions['release'] != RELEASE or self.versions['protocol'] != PROTOCOL:
            raise RuntimeError('story contract files are not release %s' % RELEASE)
        spec = importlib.util.spec_from_file_location('c2_story_reference', self.dir / 'story_reference.py')
        self.ref = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.ref)
        self.release = RELEASE
        self._atoms = None

    # --- reference predicates (unchanged contract code)
    def words(self, text):
        return self.ref.words(text)

    def prose(self, text, kind, product, terms=(), entities=()):
        return self.ref.prose(text, kind, product, terms, entities)

    def scenario(self, attack_type, ids):
        return self.ref.scenario(attack_type, ids)

    def citation(self, text, fragments, claim, role, cvss=None):
        return self.ref.citation(text, fragments, claim, role, cvss)

    def warning(self, w, field, text, terms, entities):
        return self.ref.warning(w, field, text, terms, entities)

    def admission(self, groups, happened, attack, action):
        return self.ref.admission(groups, happened, attack, action)

    def validate_document(self, result, inp):
        """'PASS' or raises ValueError(code) - the contract's full-document check."""
        return self.ref.validate_document(result, inp)

    def provenance(self, prov, generation):
        return self.ref.provenance(prov, generation)

    @property
    def atoms(self):
        """The contract's Unicode atom scanner (tests/content-c2-contract-v3/reference_facts5.py), as the reference loads it."""
        if self._atoms is None:
            root = self.dir.parents[2]
            argv = sys.argv
            sys.argv = ['reference_facts5.py', str(root)]
            try:
                spec = importlib.util.spec_from_file_location('c2_story_atoms', root / 'tests/content-c2-contract-v3/reference_facts5.py')
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
            finally:
                sys.argv = argv
            self._atoms = mod
        return self._atoms

    # --- data views
    @property
    def sections(self):
        return list(self.policy['sections'])

    @property
    def terms(self):
        return list(self.policy['common_terms'])

    def claim_roles(self, claim):
        return list(self.roles.get(claim, []))
