"""The story release c2-story-20261215.6 as the worker uses it: the normative data files and predicates of
schemas/content-agent-c2/v2.4 (contract @ f1b5743d, byte-identical to the VPS bb8d49ab bundle; document validator
c2-story-validation-20261219.9 = validation-rules.json, with the optional factual document.cover_line; .9: target cve may be
null for a non-CVE topic), including the derivation
tables (derivation-policy.json) and their offline oracle derivation_reference.py.

The predicates (prose kinds, scenario composer, warnings, citation support filter, admission, provenance and the full
document check) are the contract's own offline oracle story_reference.py, loaded from the pinned contract directory and
never copied or edited here: the worker checks every document with exactly the predicates the contract defines; the VPS
implements them again in PHP, independently. Nothing here talks to a network or a model.
"""
import importlib.util
import json
import sys
from pathlib import Path

RELEASE = 'c2-story-20261215.6'
PROTOCOL = '2.4'
DOCUMENT = '5'
DOCUMENT_SCHEMA = 'cyberdat-content-document/5'
FACTS_POLICY = 'c2-facts/12'
FORMAT = 'news_story'
CONTRACT_COMMIT = 'f1b5743d1a00a93106bd7d4865b721a897ee6634'
VALIDATION_RELEASE = 'c2-story-validation-20261219.9'   # validation-rules.json; the snapshot format stays RELEASE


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
        rules = read('validation-rules.json')
        if rules['release'] != VALIDATION_RELEASE or rules['snapshot_release'] != RELEASE:
            raise RuntimeError('story validation rules are not release %s' % VALIDATION_RELEASE)
        self.derivation = read('derivation-policy.json')
        spec = importlib.util.spec_from_file_location('c2_story_reference', self.dir / 'story_reference.py')
        self.ref = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.ref)
        spec = importlib.util.spec_from_file_location('c2_story_derivation', self.dir / 'derivation_reference.py')
        self.dref = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.dref)
        self.release = RELEASE
        self.validation_release = VALIDATION_RELEASE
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
            mod.MARKERS.discard('vendor')          # release .4: "vendor" no longer marks a name (as validate_document)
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
