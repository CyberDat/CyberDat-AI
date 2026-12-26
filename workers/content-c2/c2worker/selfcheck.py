"""Contract self-check at serve start (owner 21.12, after #236 was refused at claim on 20.12).

Runs offline, before serve claims anything, for protocol 2.5:
  1. the pinned contract loads (every file hash, the release: story_contract.Contract);
  2. the source policy the schemas pin for a job (snapshot.schema.json domain_policy_revision const) is the registry the worker
     loaded (20.12: #236 was refused because they differed);
  3. the contract's own example job passes the worker's claim check and the example page the check of a result.
The VPS side of the version tuple (/status: protocol, facts policy, document/context/caps revision, context release)
is checked on every status call by transport.tuple_matches; startup() makes one before this runs.

A failed self-check pauses claims (claim-pause.json, reason SELF_CHECK:<code>): serve stays up for /status, nothing is
claimed, so no job can be refused at claim and lose an attempt. The next serve start that passes removes a pause it
set itself; a pause from a claim hold stays until `c2worker claims resume`.
"""
import copy
import json
from pathlib import Path

from . import story_check
from .jsonutil import sha256_jcs
from .validate import Invalid

SELF_CHECK_PREFIX = 'SELF_CHECK:'


def schemas_root():
    return Path(__file__).resolve().parents[3] / 'schemas' / 'content-agent-c2'


def pinned_consts(node, key, out=None):
    """Every {"<key>": {"const": X}} or {"<key>": {"enum": [X, ...]}} value in a JSON schema tree."""
    out = set() if out is None else out
    if isinstance(node, dict):
        v = node.get(key)
        if isinstance(v, dict) and 'const' in v:
            out.add(v['const'])
        elif isinstance(v, dict) and 'enum' in v:
            out.update(v['enum'])
        for x in node.values():
            pinned_consts(x, key, out)
    elif isinstance(node, list):
        for x in node:
            pinned_consts(x, key, out)
    return out


def _read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def example_job(root=None):
    """(job, result) of the contract example: the group job and its page."""
    root = Path(root or schemas_root())
    inp = _read(root / 'v2.5' / 'example.group.json')['input']
    job = {'schema': 'cyberdat-content-job/2.5', 'protocol': '2.5', 'input': inp, 'input_sha256': sha256_jcs(inp),
           'lease': copy.deepcopy(_read(root / 'v2.4' / 'example.story-cycle.json')['claim_response']['job']['lease'])}
    result = _read(root / 'v2.5' / 'example.page.json')['group']
    result.update(input_sha256=job['input_sha256'], evidence_sha256=inp['evidence_sha256'])
    return job, result


def run(protocol, schemas, contract_factory, root=None):
    """(ok, code, lines). code: None on success, else a short reason. Never raises."""
    root = Path(root or schemas_root())
    if protocol != '2.5':
        return True, None, ['contract self-check: protocol %s has no contract references (skipped)' % protocol]
    try:
        c = contract_factory()
    except Exception as e:                                # noqa: BLE001  (any load error = not usable)
        return False, 'CONTRACT_LOAD', ['contract self-check: contract does not load (%s)' % type(e).__name__]
    try:
        want = pinned_consts(_read(root / 'v2.5' / 'snapshot.schema.json'), 'domain_policy_revision')
    except (OSError, ValueError):
        return False, 'CONTRACT_FILES', ['contract self-check: v2.5 schemas unreadable']
    have = (c.registry or {}).get('policy')
    # jobs frozen under an older registry may still come: the worker has to know every revision the schema allows
    if have not in want or not want <= {have, *getattr(c, 'older_source_policies', ())}:
        return False, 'SOURCE_POLICY', ['contract self-check: jobs carry source policy %s, worker checks %s' % (','.join(sorted(want)) or '-', have)]
    lines = ['contract self-check: source policy %s' % have]
    try:
        job, result = example_job(root)
    except (OSError, ValueError, KeyError):
        return False, 'EXAMPLE_MISSING', lines + ['contract self-check: contract example unreadable']
    for name, check, value in (('EXAMPLE_JOB', story_check.validate_job25, (job, schemas, c)), ('EXAMPLE_DOC', story_check.validate_result25, (result, job, schemas, c))):
        try:
            check(*value)
        except Exception as e:                            # noqa: BLE001
            code = str(e) if isinstance(e, Invalid) else type(e).__name__
            return False, '%s:%s' % (name, code), lines + ['contract self-check: contract example refused (%s)' % code]
    return True, None, lines + ['contract self-check: example job and page pass (protocol 2.5)']
