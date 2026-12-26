"""The references of protocol 2.5 as the worker uses them: schemas/content-agent-c2/v2.5, loaded from the pinned contract directory
and never copied or edited here. The VPS implements them again in PHP, independently. Nothing here talks to a network or a model.

  gref   group_reference.py: the predicates of a bulletin group and the facts code reads from its typed units (pagefacts.py)
  iref   investigation_reference.py: the predicates of an investigation
  pref   page_reference.py: document 8, its source text, its five checks and its provenance"""
import importlib.util
import json
from pathlib import Path

GROUP_RELEASE = 'c2-bulletin-identity-20261226.13'
GROUP_PROTOCOL = '2.5'
GROUP_POLICY = 'c2-bulletin-group/1'
GROUP_SOURCE_POLICY = 'c2-source-domains/5'
GROUP_SOURCE_POLICIES_READ = ('c2-source-domains/4',)   # jobs frozen before the import coverage release stay readable


def contract_dir():
    return Path(__file__).resolve().parents[3] / 'schemas' / 'content-agent-c2'


class Contract:
    """One instance per process: every reference is loaded once."""

    def __init__(self, directory=None):
        root = Path(directory or contract_dir())
        read = lambda *p: json.loads(root.joinpath(*p).read_text(encoding='utf-8'))      # noqa: E731
        profile = read('v2.5', 'profile.json')
        if profile['release'] != GROUP_RELEASE or profile['protocol'] != GROUP_PROTOCOL or profile['group'] != GROUP_POLICY:
            raise RuntimeError('contract files are not release %s' % GROUP_RELEASE)
        self.registry, self.older_source_policies = read('identity', 'source-domains.json'), GROUP_SOURCE_POLICIES_READ
        if self.registry['policy'] != GROUP_SOURCE_POLICY:
            raise RuntimeError('source registry is not %s' % GROUP_SOURCE_POLICY)
        self.gref, self.iref, self.pref = (self._load(root / 'v2.5' / name) for name in ('group_reference.py', 'investigation_reference.py', 'page_reference.py'))

    @staticmethod
    def _load(path):
        spec = importlib.util.spec_from_file_location('c2_' + path.stem, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
