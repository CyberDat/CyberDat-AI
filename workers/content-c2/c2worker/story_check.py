"""Protocol 2.5: the worker-side job and result checks of document 8 (writer.py).

validate_job25: schema, size, hashes, then the predicates of the contract: one vendor bulletin (v2.5/group_reference.py:
  covered_cves = bulletin_group.cves, members, verified product and CVE pairs, no undeclared CVE in a fragment) or one
  investigation (investigation_reference.py). A job the VPS has frozen under its hash is not refused because this side would
  have cut a table row or named a term differently.
validate_result25: result schema, hashes, size, credentials, and page_reference.py: the document belongs to its job, no text
  is a link or a script. Its text is not judged here.
The flags of local_checks are set only after this passed; the VPS repeats every check."""
from . import WIRE
from .jsonutil import jcs_bytes, sha256_jcs
from .validate import DOCUMENT_LIMIT, JOB_LIMIT, Invalid, credentials_absent, need

WIRE25 = WIRE['2.5']
RESULT_SCHEMA25 = 'cyberdat-content-result/2.5'
PAGE_CHECKS = {'policy': 'c2-page/1', 'schema_valid': True, 'input_hash_match': True, 'no_active_content': True, 'credentials_absent': True}


def is_investigation(inp):
    """c2-investigation/2: a publisher's own investigation, without CVE, group or ledger."""
    return (inp.get('brief') or {}).get('topic_type') == 'investigation'


def is_page(doc):
    """Document 8, an article made for its page."""
    return doc.get('schema') == 'cyberdat-content-document/8'


def validate_job25(job, schemas, contract):
    """A job of another protocol fails the v2.5 job schema (INVALID_SCHEMA; the claim of this worker only asks for 2.5)."""
    need(schemas.is_valid('job.schema.json', job), 'INVALID_SCHEMA')
    need(len(jcs_bytes(job)) <= JOB_LIMIT, 'JOB_TOO_LARGE')
    inp = job['input']
    need(sha256_jcs(inp['evidence_snapshot']) == inp['evidence_sha256'], 'INPUT_CHANGED')
    need(sha256_jcs(inp) == job['input_sha256'], 'INPUT_CHANGED')
    need(job['lease']['attempt'] >= 1, 'INVALID_SCHEMA')
    need(job.get('protocol') == WIRE25['protocol'], 'UNSUPPORTED_PROTOCOL')
    try:
        if is_investigation(inp):
            contract.iref.validate_input(inp)
        else:
            contract.gref.validate_group(inp)
    except ValueError as e:
        raise Invalid(str(e))
    return True


def result25(job, doc, prov):
    return {'schema': RESULT_SCHEMA25, 'input_sha256': job['input_sha256'], 'evidence_sha256': job['input']['evidence_sha256'], 'document': doc, 'provenance': prov, 'local_checks': dict(PAGE_CHECKS)}


def validate_result25(result, job, schemas, contract, secrets=()):
    need(schemas.is_valid('result.schema.json', result) and is_page(result['document']), 'INVALID_SCHEMA')
    need(result['input_sha256'] == job['input_sha256'] and result['evidence_sha256'] == job['input']['evidence_sha256'], 'INPUT_CHANGED')
    need(len(jcs_bytes(result['document'])) <= DOCUMENT_LIMIT, 'RESULT_TOO_LARGE')
    need(credentials_absent(result, secrets), 'CREDENTIAL_LIKE_TEXT')
    try:
        contract.pref.provenance(result['provenance'], job['input']['generation'])
        contract.pref.validate_document(result, job['input'])
    except ValueError as e:
        raise Invalid(str(e))
    return True
