"""Contract examples moved onto the owner-approved context release (test fixture, never used at runtime).

The contract's v2.2 examples carry an explicitly synthetic context release identifier (CONTEXT-v1: "examples explicitly
use a synthetic commit identifier, not a claim that it exists"). The worker runtime accepts only the approved release
(c2worker.contexts.RELEASE = the pinned contract commit) and refuses the synthetic one with CONTEXT_INTEGRITY.

Note: the contract's reference implementation (tests/content-c2-contract-v3/policy_reference.py) itself requires the
synthetic identifier, while the VPS (CDCA_C2_Context::RELEASE) and this worker require the approved release bf540272.

approve(obj) returns a deep copy in which every cyberdat_context source that carries the synthetic identifier names the
approved release instead (any other value is left as it is); evidence_sha256 / input_sha256 (and every copy of the old values) and a cycle's
hashes.result_sha256 are recomputed. Nothing else changes, so every other check sees the contract's own data.
"""
import copy
import hashlib

from c2worker.contexts import RELEASE
from c2worker.jsonutil import sha256_jcs

# TEST FIXTURE ONLY: the contract examples' synthetic release identifier. The worker runtime refuses it.
SYNTHETIC_TEST_COMMIT = hashlib.sha1(b'synthetic-not-an-existing-release-commit').hexdigest()


def _walk(v):
    if isinstance(v, dict):
        yield v
        for x in v.values():
            yield from _walk(x)
    elif isinstance(v, list):
        for x in v:
            yield from _walk(x)


def _replace(v, old_to_new):
    if isinstance(v, dict):
        return {k: _replace(x, old_to_new) for k, x in v.items()}
    if isinstance(v, list):
        return [_replace(x, old_to_new) for x in v]
    if isinstance(v, str):
        return old_to_new.get(v, v)
    return v


def with_release(obj, commit, replace=SYNTHETIC_TEST_COMMIT):
    """Deep copy with the context release `replace` (None: any value) set to commit (hashes recomputed)."""
    out = copy.deepcopy(obj)
    for d in _walk(out):
        if d.get('role') == 'cyberdat_context' and isinstance(d.get('context_provenance'), dict):
            if replace is None or d['context_provenance'].get('git_commit') == replace:
                d['context_provenance']['git_commit'] = commit
    old_to_new = {}
    for d in list(_walk(out)):
        if 'evidence_snapshot' in d and 'evidence_sha256' in d:
            new = sha256_jcs(d['evidence_snapshot'])
            old_to_new[d['evidence_sha256']] = new
            d['evidence_sha256'] = new
    out = _replace(out, old_to_new)
    old_to_new = {}
    for d in list(_walk(out)):
        if 'input' in d and 'input_sha256' in d and isinstance(d['input'], dict):
            new = sha256_jcs(d['input'])
            old_to_new[d['input_sha256']] = new
            d['input_sha256'] = new
    out = _replace(out, old_to_new)
    if isinstance(out, dict) and isinstance(out.get('hashes'), dict) and 'result_sha256' in out['hashes']:
        out['hashes']['result_sha256'] = sha256_jcs(out['complete']['result'])
    return out


def approve(obj):
    return with_release(obj, RELEASE)
