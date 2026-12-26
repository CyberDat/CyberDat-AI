"""Protocol 2.4 / document 5 (release c2-story-20261215.6): the worker-side job and result checks.

validate_job24: schema, size, hashes, revisions and context release, brief = snapshot (target, topic, cwes, admission),
  allowed_format news_story, story_support recomputed from the frozen snapshot (story_input.support; a different frozen
  package = INPUT_CHANGED), admission 'article' (otherwise the job is refused before any model call).
validate_result24: result schema, hashes, size, credentials, the contract provenance rule (repairs <= 2, role = stage)
  and the contract full-document validator (story_reference.validate_document via story_contract.Contract).
validate_job25 / validate_result25 (protocol 2.5, contract 0f575e1): the v2.5 envelope and the group predicates of
  v2.5/group_reference.py (covered_cves = bulletin_group.cves, members, verified product+CVE pairs, no undeclared CVE in a
  fragment), then every inherited 2.4 check on the legacy view of the input (as the VPS CDCA_C2_Group::validate); the
  result is document 6 with covered_cves = brief.covered_cves, checked by group_reference.validate_document.
The flags of local_checks are set only after this passed; the VPS repeats every check."""
from . import CONTEXT_RELEASE_ID, CONTEXT_RELEASE_SHA256, CONTEXT_REVISION, CAPS_REVISION, WIRE
from . import cvefacts, story_input
from .jsonutil import jcs_bytes, sha256_jcs
from .validate import DOCUMENT_LIMIT, JOB_LIMIT, Invalid, credentials_absent, need

WIRE24 = WIRE['2.4']
WIRE25 = WIRE['2.5']
LOCAL_CHECKS24 = {'policy': WIRE24['facts_policy'], 'schema_valid': True, 'input_hash_match': True, 'facts_valid': True,
                  'no_active_content': True, 'credentials_absent': True, 'violations': [], 'article_structure_valid': True,
                  'citations_valid': True, 'context_scope_valid': True, 'style_valid': True, 'style_policy': 'c2-style/2'}
RESULT_SCHEMA = 'cyberdat-content-result/2.4'
LOCAL_CHECKS25 = dict(LOCAL_CHECKS24, policy=WIRE25['facts_policy'])
RESULT_SCHEMA25 = 'cyberdat-content-result/2.5'
PAGE_CHECKS = {'policy': 'c2-page/1', 'schema_valid': True, 'input_hash_match': True, 'no_active_content': True, 'credentials_absent': True}


def _envelope(job, schemas):
    need(schemas.is_valid('job.schema.json', job), 'INVALID_SCHEMA')
    need(len(jcs_bytes(job)) <= JOB_LIMIT, 'JOB_TOO_LARGE')
    inp = job['input']
    need(sha256_jcs(inp['evidence_snapshot']) == inp['evidence_sha256'], 'INPUT_CHANGED')
    need(sha256_jcs(inp) == job['input_sha256'], 'INPUT_CHANGED')
    need(job['lease']['attempt'] >= 1, 'INVALID_SCHEMA')
    return inp


def validate_job24(job, schemas, contract):
    return _story_input(_envelope(job, schemas), contract)


def is_investigation(inp):
    """c2-investigation/2: a publisher's own investigation, without CVE, group or ledger."""
    return (inp.get('brief') or {}).get('topic_type') == 'investigation'


def topic_keys(inp):
    """What the memory of told sentences knows an article without a CVE by."""
    return [inp['evidence_snapshot']['topic']['subject_key']] if is_investigation(inp) else []


def validate_job25(job, schemas, contract, page=False):
    """Protocol 2.5: a job of another protocol fails the v2.5 job schema (INVALID_SCHEMA; the claim of this worker only
    asks for 2.5, so the VPS never hands it a 2.4 job); then the group predicates and the inherited story checks. page: the
    job is for document 8, which does not rest on the support units of a story; a job the VPS has frozen under its hash is
    not refused because this side would have cut a table row differently (26.12: 14 of 126 real jobs, all of Microsoft)."""
    inp = _envelope(job, schemas)
    need(job.get('protocol') == WIRE25['protocol'], 'UNSUPPORTED_PROTOCOL')
    if is_investigation(inp):
        try:
            contract.iref.validate_input(inp)
        except ValueError as e:
            raise Invalid(str(e))
        return True
    try:
        contract.validate_group(inp)
    except ValueError as e:
        raise Invalid(str(e))
    if page:
        return True
    cvefacts.check(inp)
    return _story_input(contract.legacy(inp), contract)


def _story_input(inp, contract):
    snap, brief = inp['evidence_snapshot'], inp['brief']
    contract.use(snap)
    need(brief['target'] == snap['scope']['target'] and brief['topic'] == snap['topic'] and brief['cwes'] == snap['cwes']
         and brief['admission'] == snap['admission'], 'INPUT_CHANGED')
    need(brief['document_revision'] == WIRE24['document_revision'] and brief['context_revision'] == CONTEXT_REVISION, 'INVALID_SCHEMA')
    need(snap['facts_policy'] == WIRE24['facts_policy'] and snap['caps_revision'] == CAPS_REVISION
         and snap['context_revision'] == CONTEXT_REVISION, 'INVALID_SCHEMA')
    need(brief['context_release_id'] == snap['context_release_id'] == CONTEXT_RELEASE_ID
         and brief['context_release_sha256'] == snap['context_release_sha256'] == CONTEXT_RELEASE_SHA256, 'CONTEXT_INTEGRITY')
    need(brief['allowed_format'] == 'news_story' and list(brief['required_sections']) == list(contract.sections), 'INVALID_SCHEMA')
    ss = snap['story_support']
    need(ss['policy_release'] == contract.release, 'INVALID_SCHEMA')
    need(snap['cwes'] == story_input.cwes(snap), 'KEY_FACT_CWE_MISMATCH')
    frozen = [f for f in snap['fact_ledger'] if f.get('name_type') == 'identifier']
    need(frozen == story_input.identifiers(snap, contract), 'INPUT_CHANGED')     # release .4: regenerated identifiers
    try:
        again = story_input.support(snap, contract, ss.get('approved_terms') or ())
    except story_input.StoryInputError as e:
        raise Invalid(e.code)
    need(again == ss, 'INPUT_CHANGED')
    need(snap['admission'] == ss['admission'], 'INPUT_CHANGED')
    need(ss['admission']['decision'] == 'article', 'EVIDENCE_INSUFFICIENT')
    return True


def result24(job, doc, prov, warnings=()):
    r = {'schema': RESULT_SCHEMA, 'input_sha256': job['input_sha256'], 'evidence_sha256': job['input']['evidence_sha256'],
         'document': doc, 'provenance': prov, 'local_checks': dict(LOCAL_CHECKS24)}
    if warnings:
        r['warnings'] = list(warnings)
    return r


def is_page(doc):
    """Document 8, an article made for its page (writer.py)."""
    return doc.get('schema') == 'cyberdat-content-document/8'


def result25(job, doc, prov, warnings=()):
    if is_page(doc):
        return {'schema': RESULT_SCHEMA25, 'input_sha256': job['input_sha256'], 'evidence_sha256': job['input']['evidence_sha256'], 'document': doc, 'provenance': prov, 'local_checks': dict(PAGE_CHECKS)}
    r = result24(job, doc, prov, warnings)
    r['schema'], r['local_checks'] = RESULT_SCHEMA25, dict(LOCAL_CHECKS25)
    return r


def validate_investigation(result, job, schemas, contract, secrets=()):
    need(schemas.is_valid('result.schema.json', result), 'INVALID_SCHEMA')
    inp, doc = job['input'], result['document']
    need(result['input_sha256'] == job['input_sha256'] and result['evidence_sha256'] == inp['evidence_sha256'], 'INPUT_CHANGED')
    need(len(jcs_bytes(doc)) <= DOCUMENT_LIMIT, 'RESULT_TOO_LARGE')
    need(credentials_absent(result, secrets), 'CREDENTIAL_LIKE_TEXT')
    try:
        contract.iref.provenance(result['provenance'], inp['generation'])
        contract.iref.validate_document({'document': doc}, inp)
    except ValueError as e:
        raise Invalid(str(e))
    return True


def validate_page(result, job, schemas, contract, secrets=()):
    """The document belongs to its job and holds nothing that could do harm. Its text is not judged here."""
    need(schemas.is_valid('result.schema.json', result), 'INVALID_SCHEMA')
    need(result['input_sha256'] == job['input_sha256'] and result['evidence_sha256'] == job['input']['evidence_sha256'], 'INPUT_CHANGED')
    need(len(jcs_bytes(result['document'])) <= DOCUMENT_LIMIT, 'RESULT_TOO_LARGE')
    need(credentials_absent(result, secrets), 'CREDENTIAL_LIKE_TEXT')
    try:
        contract.pref.provenance(result['provenance'], job['input']['generation'])
        contract.pref.validate_document(result, job['input'])
    except ValueError as e:
        raise Invalid(str(e))
    return True


def validate_result25(result, job, schemas, contract, secrets=()):
    if is_page(result['document']):
        return validate_page(result, job, schemas, contract, secrets)
    if is_investigation(job['input']):
        return validate_investigation(result, job, schemas, contract, secrets)
    need(result['document'].get('covered_cves') == job['input']['brief'].get('covered_cves'), 'TARGET_MISMATCH')
    return validate_result24(result, job, schemas, contract, secrets)


def validate_result24(result, job, schemas, contract, secrets=()):
    need(schemas.is_valid('result.schema.json', result), 'INVALID_SCHEMA')
    inp = job['input']
    need(result['input_sha256'] == job['input_sha256'] and result['evidence_sha256'] == inp['evidence_sha256'], 'INPUT_CHANGED')
    contract.use(inp['evidence_snapshot'])
    doc = result['document']
    need(len(jcs_bytes(doc)) <= DOCUMENT_LIMIT, 'RESULT_TOO_LARGE')
    need(credentials_absent(result, secrets), 'CREDENTIAL_LIKE_TEXT')
    need(doc['format'] == inp['brief']['allowed_format'], 'EVIDENCE_INSUFFICIENT')
    try:
        contract.provenance(result['provenance'], inp['generation'])
    except ValueError as e:
        raise Invalid(str(e) if str(e) in ('REPAIR_LIMIT',) else 'INVALID_PROVENANCE')
    view = {'document': doc, 'provenance': result['provenance']}
    if result.get('warnings'):
        view['warnings'] = result['warnings']
    try:
        contract.validate_document(view, inp)
    except ValueError as e:
        raise Invalid(str(e))
    return True
