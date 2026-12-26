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
# protocol 2.5 (contract 0f575e1, AUTO-IDENTITY.md): the same story profile for one bulletin group
GROUP_RELEASE = 'c2-bulletin-identity-20261226.12'
GROUP_PROTOCOL = '2.5'
GROUP_DOCUMENT_SCHEMA = 'cyberdat-content-document/6'
GROUP_FACTS_POLICY = 'c2-facts/14'
GROUP_POLICY = 'c2-bulletin-group/1'
GROUP_SOURCE_POLICY = 'c2-source-domains/5'
GROUP_SOURCE_POLICIES_READ = ('c2-source-domains/4',)   # jobs frozen before the import coverage release stay readable


def contract_dir():
    return Path(__file__).resolve().parents[3] / 'schemas' / 'content-agent-c2' / 'v2.4'


class Contract:
    """Data + reference predicates of the story release. One instance per process (the reference module is loaded once)."""

    def __init__(self, directory=None, group=False):
        """group=True: protocol 2.5 - the group predicates of v2.5/group_reference.py (which delegates every inherited
        document rule to v2.4/story_reference.py) and the c2-vendor-build/1 version grammar in the atom scanner."""
        self.dir = Path(directory or contract_dir())
        self.group = bool(group)
        read = lambda n: json.loads((self.dir / n).read_text(encoding='utf-8'))   # noqa: E731
        self.policy = read('story-policy.json')
        self.consequences = read('attack-consequences.json')
        self.roles = read('attribution-roles.json')['claims']
        self.registry = read('source-domains.json')
        self.older_source_policies = ()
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
        self.rules = None                      # c2-story-derivation/7 of the current snapshot (use())
        self._base = (self.policy, self.roles, self.derivation)
        self.validation_release = VALIDATION_RELEASE
        self._atoms = None
        self.gref = self.iref = self.pref = None
        if self.group:
            gdir = self.dir.parent / 'v2.5'
            profile = json.loads((gdir / 'profile.json').read_text(encoding='utf-8'))
            if profile['release'] != GROUP_RELEASE or profile['protocol'] != GROUP_PROTOCOL or profile['group'] != GROUP_POLICY:
                raise RuntimeError('group contract files are not release %s' % GROUP_RELEASE)
            spec = importlib.util.spec_from_file_location('c2_group_reference', gdir / 'group_reference.py')
            self.gref = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.gref)
            spec = importlib.util.spec_from_file_location('c2_investigation_reference', gdir / 'investigation_reference.py')      # c2-investigation/2
            self.iref = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.iref)
            spec = importlib.util.spec_from_file_location('c2_page_reference', gdir / 'page_reference.py')      # document 8
            self.pref = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.pref)
            # 2.5 source policy c2-source-domains/5 (identity/source-domains.json, AUTO-IDENTITY.md): the VPS checks
            # source origins against it (Story::data('source-domains')); it adds the official vendor bulletin
            # registries; every id and role of /4 is still in /5. 2.4 keeps c2-source-domains/2.
            reg = json.loads((self.dir.parent / 'identity' / 'source-domains.json').read_text(encoding='utf-8'))
            if reg['policy'] != GROUP_SOURCE_POLICY:
                raise RuntimeError('group source registry is not %s' % GROUP_SOURCE_POLICY)
            self.registry = reg
            self.older_source_policies = GROUP_SOURCE_POLICIES_READ
        self.document_schema = GROUP_DOCUMENT_SCHEMA if self.group else DOCUMENT_SCHEMA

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
        """'PASS' or raises ValueError(code) - the contract's full-document check (2.5: group predicates first, then the
        inherited 2.4 document rules, as group_reference.validate_document)."""
        if self.group:
            return self.gref.validate_document(result, inp)
        return self.ref.validate_document(result, inp)

    def validate_group(self, inp):
        """2.5 only: 'PASS' or ValueError(UNSUPPORTED_PROTOCOL | TARGET_MISMATCH | SOURCE_ORIGIN_INVALID)."""
        return self.gref.validate_group(inp)

    def use(self, snapshot):
        """Take the story rules of this snapshot: c2-story-derivation/1, or /3 (v2.5/story-rules.json) when it carries
        derivation_policy. One job at a time per process; every entry point calls it before it reads a rule."""
        self.rules = self.gref.rules(snapshot) if self.group else None
        self.policy, self.roles, self.derivation = self._base
        self.ref.RULES = self.rules
        if self.rules is not None:
            free = self.rules['anchor_free_claims']
            self.policy = dict(self.policy, placeholder_fields=self.rules['placeholder_fields'],
                               claim_anchors={k: v for k, v in self.policy['claim_anchors'].items() if k not in free})
            self.roles = self.rules['claims']
            self.derivation = dict(self.derivation, omission_topics=self.rules['omission_topics'])
        return self

    def tells_mechanism(self, src, text):
        """A frozen mechanism origin: under /3 the server chose it by its place in the source; under /1 by the phrase list."""
        return self.rules is not None or self.dref.mechanism(src['role'], src['content_truncated'], text)

    def legacy(self, inp):
        """2.5 only: the input as the inherited 2.4 story checks see it (group_reference.legacy; VPS CDCA_C2_Group::legacy)."""
        return self.gref.legacy(inp)

    def provenance(self, prov, generation):
        # c2-story-derivation/7: two rounds of the story and a look at it, and one call for the cover line alone
        return self.ref.provenance(prov, generation, *((self.rules['cover_repair'], self.rules['repairs']) if self.rules is not None else ()))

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
            mod.GROUP_VERSION_GRAMMAR = self.group  # 2.5 / c2-facts/14: zero-padded last component of a 4-6 part build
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
