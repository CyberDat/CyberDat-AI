"""Normative conservative automatic assessment, no IO/network/model calls."""
import json,pathlib,re,hashlib,unicodedata
POLICY=json.loads(pathlib.Path(__file__).with_name('policy.json').read_text())
def report_id(text):
    canonical=re.sub(r'\s+',' ',unicodedata.normalize('NFC',text).casefold()).strip()
    return 'body:'+hashlib.sha256(canonical.encode()).hexdigest()
def original_statement(text):
    if re.search(POLICY['derivative_pattern'],text):return False
    return any(re.search(POLICY['original_reporting_pattern'],sentence) and not re.search(POLICY['uncertain_signal_pattern'],sentence) for sentence in re.split(r'[.!?]\s+',text))
def explicit_scores(source):
    import math
    out=[]
    for assessment in [source.get('cvss')]+source.get('cvss_assessments',[]):
        value=assessment.get('score') if isinstance(assessment,dict) else None
        if type(value) not in (int,float) or not math.isfinite(value) or not 0<=value<=10 or abs(value*10-round(value*10))>=0.00000001:continue
        canonical=format(value,'.1f').rstrip('0').rstrip('.')
        if canonical not in out:out.append(canonical)
    return out
def blueprint(sources,popular=False,scores=(),importance=False):
    good=[s for s in sources if s.get('proof_verified') is True and s.get('scope_certain') is True and s.get('content_truncated') is False]
    if any(s.get('proof')=='official_kev' and s.get('role')=='cisa_kev' for s in good):return 'CISA_KEV'
    for code,pattern in POLICY['blueprint_patterns'].items():
        for s in good:
            if s.get('role') not in POLICY['org_roles']:continue
            for sentence in re.split(r'[.!?]\s+',s.get('text','')):
                if re.search(pattern,sentence) and not re.search(POLICY['uncertain_signal_pattern'],sentence):return code
    if popular and len(set(scores))==1 and 9<=float(scores[0])<=10:return 'CRITICAL_POPULAR_PRODUCT'
    return 'IMPORTANT_RESEARCH' if importance else None
def assess(v):
    reasons=[]; sources=[]; groups=[]
    if v.get('identity_certain') is not True: reasons.append('IDENTITY_UNCERTAIN')
    if v.get('blueprint_reason') not in POLICY['reasons']: reasons.append('NO_BLUEPRINT_REASON')
    if v.get('blueprint_reason')=='IMPORTANT_RESEARCH' and v.get('importance_approved') is not True: reasons.append('IMPORTANCE_REQUIRES_EDITOR')
    for s in v['sources']:
        why=[]
        if s.get('proof') not in POLICY['proofs'] or s.get('proof_verified') is not True:why.append('ORIGIN_UNCERTAIN')
        if s.get('role') not in POLICY['org_roles']:why.append('ROLE_NOT_INDEPENDENT')
        if not s.get('organization') or not s.get('report_id'):why.append('ORIGIN_UNCERTAIN')
        if s.get('content_truncated') is not False:why.append('COMPLETENESS_UNCERTAIN')
        if s.get('scope_certain') is not True:why.append('SCOPE_UNCERTAIN')
        if s.get('derived_from') or re.search(POLICY['derivative_pattern'],s.get('text','')):why.append('DERIVED_REPORT')
        if not why and s['organization'] in groups:why.append('SAME_ORGANIZATION')
        if not why and s['report_id'] in [x['report_id'] for x in sources if x['counted']]:why.append('SAME_REPORT')
        if not why:groups.append(s['organization'])
        sources.append({'source_id':s['source_id'],'organization':s.get('organization'),'report_id':s.get('report_id'),'counted':not why,'reasons':list(dict.fromkeys(why))})
    if len(groups)<2:reasons.append('INSUFFICIENT_INDEPENDENT_ORGANIZATIONS')
    for field,code in [('happened','NO_WHAT_HAPPENED'),('mechanism','NO_ATTACK_MECHANISM'),('action','NO_WHAT_TO_DO')]:
        if v.get(field) is not True:reasons.append(code)
    return {'policy':POLICY['policy'],'assessment_mode':'automatic','decision':'card' if reasons else 'article','blueprint_reason':v.get('blueprint_reason'),'reasons':reasons,'independent_groups':groups,'sources':sources}
if __name__=='__main__':
    import sys
    for line in sys.stdin:print(json.dumps(assess(json.loads(line)),ensure_ascii=False))
