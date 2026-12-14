"""Protocol 2.4 offline inputs from reviewed 2.3 jobs, built the way the VPS freeze does it (CDCA_C2_Story_Input::build,
VPS ad67b8ab): snapshot schema 2.4, c2-facts/11, origins kept, retrieval_provenance null, vendor bulletins on
c2-source-domains/2, story_support derived from the snapshot, admission = story_support.admission, the story brief and
max_calls 8. Nothing is invented: the support package is whatever the reviewed evidence allows (often a card).

contract_inputs(): schema-valid 2.4 jobs of the four pilot fixtures (Drupal #14, Xen contract cycle, Azure brief
example, Exchange #17), their real admission verdict included."""
import copy
import hashlib
import json

import helpers as h
import test_local_fail as T
from c2worker import story_input
from c2worker.story_contract import Contract

STORY_GUIDANCE = ['Tell a clear story using the supplied facts.', 'Keep general explanation separate from factual claims.',
                  'Use placeholders for numerical facts and source markers for factual paragraphs.',
                  'Write the scenario in your own words, with only mapped consequences. Use the template only after two failed scenario repairs, and report the path.', 'Do not browse or execute anything.']


def digest(x):
    return hashlib.sha256(json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def to_story(job23, contract=None, approved_terms=()):
    c = contract or Contract()
    job = copy.deepcopy(job23)
    inp = job['input']
    s = inp['evidence_snapshot']
    for src in s['sources']:
        if src['role'] == 'cyberdat_context':          # appended after the source loop on the VPS: no such key
            src.pop('retrieval_provenance', None)
            continue
        src['retrieval_provenance'] = None
        if src.get('vendor_bulletin'):
            src['vendor_bulletin']['domain_policy_revision'] = 'c2-source-domains/2'
    s['schema'] = 'cyberdat-content-evidence/2.4'
    s['facts_policy'] = 'c2-facts/11'
    s['cwes'] = story_input.cwes(s)
    t = s['scope']['target']
    s['topic']['product'] = c.dref.product(t.get('vendor') or '', t['product'])     # VPS ad67b8ab: canonical product
    s['fact_ledger'] = [f for f in s['fact_ledger'] if f.get('name_type') != 'identifier'] + story_input.identifiers(s, c)
    s['story_support'] = story_input.support(s, c, approved_terms)
    s['admission'] = copy.deepcopy(s['story_support']['admission'])
    b = inp['brief']
    b['schema'] = 'cyberdat-content-worker-brief/2.4'
    b['cwes'] = s['cwes']
    b['topic'] = copy.deepcopy(s['topic'])
    b['admission'] = copy.deepcopy(s['admission'])
    b['document_revision'] = '5'
    b['allowed_format'] = 'news_story'
    b['required_sections'] = list(c.sections)
    b['editorial_guidance'] = list(STORY_GUIDANCE)
    inp['generation']['max_calls'] = 8
    job['schema'] = 'cyberdat-content-job/2.4'
    job['protocol'] = '2.4'
    inp['evidence_sha256'] = digest(s)
    job['input_sha256'] = digest(inp)
    return job


def pilot_jobs23():
    return [('drupal', T.pilot_job('historical-drupal-14')), ('xen', copy.deepcopy(h.CYCLE['claim_response']['job'])),
            ('azure', T.brief_job()), ('exchange', T.pilot_job('historical-exchange-17'))]


def contract_inputs(contract=None):
    c = contract or Contract()
    return [(name, to_story(j, c)) for name, j in pilot_jobs23()]
