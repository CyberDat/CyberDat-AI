"""Deterministic v3.1 policy rules the worker applies or mirrors (ADMISSION-v3.1, ENRICHMENT-v3.1, ILLUSTRATIONS-v3.1).

admission(c, registry, products) -- the c2-admission/1 decision from an operator-reviewed assessment (the server
    computes it; the worker uses decision_of() to refuse a frozen admission whose decision contradicts its own
    downgrade codes, and the full function is compared with the oracle on the 25 admission vectors).
url_entry(url, entry_id, registry) -- c2-source-domains/1 exact https host/path permission; applied to every
    enriched source (retrieval_provenance present) of a job: SOURCE_URL_DENIED / SOURCE_PATH_DENIED.
upload_allowed(c) -- the worker-side precondition before every image upload step (scope, active key, draft state,
    version, batch and token expiry, document hash): WORKER_FORBIDDEN / DRAFT_NOT_READY / INPUT_CHANGED /
    IMAGE_BATCH_EXPIRED. The worker never approves, publishes or selects; approval is an editor action.
"""
import json
import re
import unicodedata
from urllib.parse import urlsplit

from .schemas import read_lf

REASONS = ('KEV', 'ZERO_DAY', 'CVSS9_POPULAR_PRODUCT', 'INCIDENT', 'CAMPAIGN_OR_NEW_MALWARE', 'IMPORTANT_RESEARCH')


class PolicyRejected(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _need(ok, code):
    if not ok:
        raise PolicyRejected(code)


def load_products(root):
    return json.loads(read_lf(root / 'v2.3' / 'popular-products.json').decode('utf-8'))


def reports_of(sources, registry):
    """Independent original reports (the same rule as document4.independent_reports, on a plain source list)."""
    groups, reports = set(), []
    for s in sources:
        o = s.get('origin')
        if not o or s['role'] == 'cyberdat_context':
            continue
        e = registry.entry(o['registry_entry'])
        _need(e is not None and e['independence_group'] == o['independence_group'] and e['role'] == s['role'], 'SOURCE_ORIGIN_INVALID')
        if not o['reviewed'] or not o['original_reporting'] or o['derived_from_report_ids'] or s.get('content_truncated') is not False:
            continue
        if o['independence_group'] in groups or o['report_id'] in reports:
            continue
        groups.add(o['independence_group'])
        reports.append(o['report_id'])
    return reports


def decision_of(downgrade_codes):
    """card if any downgrade other than EDITOR_REVIEW_REQUIRED; editor_review if only that; article if none."""
    if any(x != 'EDITOR_REVIEW_REQUIRED' for x in downgrade_codes):
        return 'card'
    return 'editor_review' if downgrade_codes else 'article'


def admission(c, registry, products):
    reports = reports_of(c['sources'], registry)
    reasons = []
    for r in REASONS:
        if r == 'CVSS9_POPULAR_PRODUCT':
            p = c.get('cvss')
            name = unicodedata.normalize('NFC', c['product']).casefold()
            ok = (p is not None and p['role'] in ('nvd', 'vendor_advisory') and 9 <= p['score'] <= 10
                  and any(x['vendor_id'] == c['vendor_id'] and any(name == a.casefold() for a in x['aliases']) for x in products['products']))
        else:
            ok = c.get('reasons', {}).get(r, False)
        if ok:
            reasons.append(r)
    errors = []
    if not reasons:
        errors.append('NO_REASON')
    if len(reports) < 2:
        errors.append('INSUFFICIENT_INDEPENDENT_SOURCES')
    for k in ('why', 'check', 'action'):
        if not c.get(k + '_support'):
            errors.append('MISSING_' + k.upper())
    if c.get('paragraph_units', 0) < 2:
        errors.append('INSUFFICIENT_DEPTH')
    if c.get('borderline'):
        errors.append('EDITOR_REVIEW_REQUIRED')
    return {'decision': decision_of(errors), 'reason_codes': reasons, 'downgrade_codes': errors, 'independent_report_ids': reports}


_TRAVERSAL = re.compile(r'%2[ef]|%5c|\\|(?:^|/)\.\.(?:/|$)', re.I)


def url_entry(url, entry_id, registry):
    try:
        u = urlsplit(url)       # a malformed bracket authority raises here, a non-numeric / out-of-range port below
        port = u.port
    except ValueError:
        raise PolicyRejected('SOURCE_URL_DENIED')
    _need(u.scheme == 'https' and u.username is None and u.password is None and port in (None, 443) and not u.fragment,
          'SOURCE_URL_DENIED')
    e = registry.entries.get(entry_id)
    _need(e is not None and u.hostname in e['hosts'] and u.hostname == u.netloc.lower().split(':')[0], 'SOURCE_URL_DENIED')
    _need(not _TRAVERSAL.search(u.path), 'SOURCE_URL_DENIED')
    _need(any(u.path.startswith(p) for p in e['path_prefixes']), 'SOURCE_PATH_DENIED')
    return e


def upload_allowed(c):
    _need(c['scope'] == 'illustrations.upload', 'WORKER_FORBIDDEN')
    _need(c['key_active'], 'WORKER_FORBIDDEN')
    _need(c['state'] in ('draft_ready', 'in_review'), 'DRAFT_NOT_READY')
    _need(c['current_version'] == c['version'], 'INPUT_CHANGED')
    _need(c['now'] < c['expires_at'], 'IMAGE_BATCH_EXPIRED')
    _need(c['now'] < c['token_expires_at'], 'WORKER_FORBIDDEN')
    _need(c['document_matches'], 'INPUT_CHANGED')
    return True
