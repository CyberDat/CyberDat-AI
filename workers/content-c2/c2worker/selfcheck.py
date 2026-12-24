"""Contract self-check at serve start (owner 21.12, after #236 was refused at claim on 20.12).

Runs offline, before serve claims anything, for the configured story protocol (2.4 / 2.5):
  1. the pinned contract loads (every file hash, release ids: story_contract.Contract);
  2. every policy id the contract schemas pin for a job equals what the worker checks against:
     - the source policy (snapshot.schema.json domain_policy_revision const) == the registry the worker loaded
       (20.12: the 2.5 worker kept the 2.4 registry c2-source-domains/2 while 2.5 jobs carry c2-source-domains/4,
       so #236 was refused SOURCE_ORIGIN_INVALID; the contract example did not catch it: example.invalid is in both);
     - the story policy release (story-support.schema.json policy_release const) == Contract.release;
  3. the contract's own example job passes the worker's claim check (story_check.validate_job24/25) and the example
     result passes the full document check.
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


def example_job(protocol, root=None):
    """(job, result) of the contract example for the protocol."""
    root = Path(root or schemas_root())
    cycle = _read(root / 'v2.4' / 'example.story-cycle.json')
    if protocol == '2.4':
        job = cycle['claim_response']['job']
        result = cycle['complete']['result']
        return job, result
    ex = _read(root / 'v2.5' / 'example.group.json')
    inp = copy.deepcopy(ex['input'])
    job = {'schema': 'cyberdat-content-job/2.5', 'protocol': '2.5', 'input': inp, 'input_sha256': sha256_jcs(inp),
           'lease': copy.deepcopy(cycle['claim_response']['job']['lease'])}
    result = copy.deepcopy(ex['result'])
    result['input_sha256'] = job['input_sha256']
    return job, result


def run(protocol, schemas, contract_factory, root=None):
    """(ok, code, lines). code: None on success, else a short reason. Never raises."""
    root = Path(root or schemas_root())
    lines = []
    if protocol not in ('2.4', '2.5'):
        return True, None, ['contract self-check: protocol %s has no story contract (skipped)' % protocol]
    sub = 'v2.5' if protocol == '2.5' else 'v2.4'
    try:
        c = contract_factory()
    except Exception as e:                                # noqa: BLE001  (any load error = not usable)
        return False, 'CONTRACT_LOAD', ['contract self-check: contract does not load (%s)' % type(e).__name__]
    try:
        want_src = pinned_consts(_read(root / sub / 'snapshot.schema.json'), 'domain_policy_revision')
        want_rel = pinned_consts(_read(root / sub / 'story-support.schema.json'), 'policy_release')
    except (OSError, ValueError):
        return False, 'CONTRACT_FILES', ['contract self-check: %s schemas unreadable' % sub]
    have_src = (c.registry or {}).get('policy')
    # 2.5 may still carry jobs frozen under an older registry: the worker has to know every revision the schema allows
    if have_src not in want_src or not want_src <= {have_src, *getattr(c, 'older_source_policies', ())}:
        return False, 'SOURCE_POLICY', ['contract self-check: jobs carry source policy %s, worker checks %s' % (
            ','.join(sorted(want_src)) or '-', have_src)]
    if want_rel != {c.release}:
        return False, 'STORY_RELEASE', ['contract self-check: jobs carry story release %s, worker has %s' % (
            ','.join(sorted(want_rel)) or '-', c.release)]
    lines.append('contract self-check: source policy %s, story release %s' % (have_src, c.release))
    try:
        job, result = example_job(protocol, root)
    except (OSError, ValueError, KeyError):
        return False, 'EXAMPLE_MISSING', lines + ['contract self-check: contract example unreadable']
    check = story_check.validate_job25 if protocol == '2.5' else story_check.validate_job24
    try:
        check(job, schemas, c)
    except Invalid as e:
        return False, 'EXAMPLE_JOB:%s' % e, lines + ['contract self-check: contract example job refused (%s)' % e]
    except Exception as e:                                # noqa: BLE001
        return False, 'EXAMPLE_JOB:%s' % type(e).__name__, lines + ['contract self-check: example job check crashed']
    if result is not None:
        try:
            c.validate_document(result, job['input'])
        except ValueError as e:
            code = getattr(e, 'code', None) or str(e)
            return False, 'EXAMPLE_DOC:%s' % code, lines + ['contract self-check: contract example document refused (%s)' % code]
    lines.append('contract self-check: example job%s pass (protocol %s)' % (' and document' if result is not None else '', protocol))
    return True, None, lines
