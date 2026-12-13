#!/usr/bin/env python3
"""Offline schema, semantic, binary and wire-cycle review; no runtime installation."""
import base64,copy,hashlib,json,pathlib,subprocess,sys
from jsonschema import Draft202012Validator,FormatChecker
from referencing import Registry,Resource
import reference as P
R=P.ROOT;N=P.N;checks=[]
resources=[]
for p in (R/'schemas/content-agent-c2').rglob('*.schema.json'):
 v=json.loads(p.read_text());Draft202012Validator.check_schema(v);resources.append((v['$id'],Resource.from_contents(v)))
registry=Registry().with_resources(resources)
def validator(name):
 f,_,ptr=name.partition('#');v=json.loads((N/f).read_text());return Draft202012Validator({'$ref':v['$id']+('#'+ptr if ptr else '')},registry=registry,format_checker=FormatChecker())
def check(id,ok,details=None):
 checks.append({'id':id,'pass':bool(ok),'details':details})
 if not ok:print(json.dumps(checks[-1],ensure_ascii=False),flush=True)
def patch(root,path,value):
 bs=path.split('/')[1:];v=root
 for b in bs[:-1]:v=v[int(b)] if isinstance(v,list) else v[b]
 if isinstance(v,list):v[int(bs[-1])]=value
 else:v[bs[-1]]=value
schema_cases=json.loads((N/'examples.schema-cases.json').read_text())['cases']
for c in schema_cases:
 errs=list(validator(c['schema']).iter_errors(c['instance']));check('schema/'+c['id'],(not errs)==c['valid'],[e.json_path+': '+e.message[:250] for e in errs[:3]] if (not errs)!=c['valid'] else None)
fixtures=json.loads((N/'image-fixtures.json').read_text())['base64'];policy=json.loads((N/'examples.policy-cases.json').read_text())['cases'];examples={n:json.loads((N/('example.'+n+'.json')).read_text()) for n in ['brief','explained']}
for c in policy:
 x=copy.deepcopy(c['instance']);code=None
 try:
  if c['kind']=='admission':actual=P.admission(x)['decision']
  elif c['kind']=='role':actual='PASS' if P.role_allowed(**x) else 'REJECT';code='ATTRIBUTION_ROLE' if actual=='REJECT' else None
  elif c['kind']=='url':P.url_entry(x['url'],x['id']);actual='PASS'
  elif c['kind']=='image':P.image_check(base64.b64decode(fixtures[x.pop('fixture')]),x['mime'],x['width'],x['height'],x['sha256']);actual='PASS'
  elif c['kind']=='approve':actual=P.approve(x)
  elif c['kind']=='lifecycle':actual=P.lifecycle(x)
  elif c['kind']=='context':actual=P.validate_context(x)
  elif c['kind']=='document':
   v=copy.deepcopy(examples[x['base']])
   for p in x['patch']:patch(v,p['path'],p['value'])
   actual=P.validate_document(v['document'],v['snapshot'])
  else:raise ValueError('unknown vector kind')
 except P.Rejected as e:actual='REJECT';code=e.code
 except Exception as e:actual='INTERNAL_ERROR';code=type(e).__name__+': '+str(e)
 check('policy/'+c['id'],actual==c['expect'] and code==c['code'],{'actual':actual,'code':code} if actual!=c['expect'] or code!=c['code'] else None)
matrix={(c['instance']['claim'],c['instance']['role']) for c in policy if c['kind']=='role'}
for claim in P.ROLE_POLICY['claims']:
 for role in P.ROLE_POLICY['non_context_roles']:check('role-matrix-complete/'+claim+'/'+role,(claim,role) in matrix)
# Context manifest, exact previous text and every annotation span.
check('context-release-hash',P.digest(P.RELEASE)==P.VERSIONS['context_release_sha256'])
for r in P.CTX['records']:
 p=R/r['path'];v=json.loads(p.read_text());check('context-file/'+r['key'],hashlib.sha256(p.read_bytes()).hexdigest()==r['file_sha256'] and P.digest(v)==r['content_sha256']);check('context-schema/'+r['key'],validator('context.schema.json').is_valid(v))
 if r['key']!='microsoft-exchange':check('unchanged-context-text/'+r['key'],v['fields']==json.loads((R/'schemas/content-agent-c2/contexts'/(r['key']+'.json')).read_text())['fields'])
for i,a in enumerate(json.loads((N/'contexts/annotations.json').read_text())['annotations']):
 v=json.loads((N/'contexts'/(a['key']+'.json')).read_text());check('context-span/'+str(i),v['fields'][a['field']][a['start']:a['end']]==a['value'])
# Wire messages may carry metadata under historic cycle names.
cycle_msgs=0
for name in examples:
 c=json.loads((N/('example.'+name+'-cycle.json')).read_text());job=c['claim_response']['job'];inp=job['input'];check(name+'/snapshot-hash',P.digest(inp['evidence_snapshot'])==inp['evidence_sha256']);check(name+'/job-hash',P.digest(inp)==job['input_sha256']);check(name+'/result-hash',P.digest(c['complete']['result'])==c['hashes']['result_sha256']);check(name+'/job-bytes',len(P.old.jcs(job).encode())<=P.RUNTIME['limits']['job_bytes']);check(name+'/complete-bytes',len(P.old.jcs(c['complete']).encode())<=P.RUNTIME['limits']['request_bytes']);check(name+'/complete-verdict',P.validate_document(c['complete']['result']['document'],inp['evidence_snapshot'])=='PASS')
 for key,file,part in [('claim','claim','request'),('claim_response','claim','response'),('heartbeat','heartbeat','request'),('heartbeat_response','heartbeat','response'),('complete','complete','request'),('complete_response','complete','response'),('status','status','request'),('status_response','status','response')]:
  if key in c:
   errs=list(validator(file+'.schema.json#/$defs/'+part).iter_errors(c[key]));check('wire/'+name+'/'+key,not errs,[e.json_path+': '+e.message[:250] for e in errs[:2]]);cycle_msgs+=1
imc=json.loads((N/'example.illustration-cycle.json').read_text());check('image-cycle-pairs',len(imc['status']['receipts'])==2*len(imc['prepare']['variants']) and all({r['rendition'] for r in imc['status']['receipts'] if r['variant_id']==v['variant_id']}=={'hero','social'} for v in imc['prepare']['variants']));check('image-cycle-document-binding',imc['selection']['document_sha256']==P.digest(examples['explained']['document'])==imc['commit']['document_sha256']);check('image-cycle-unpublished',imc['approval_outcome']=='approved_unpublished' and imc['status']['private'])
# Explicit old bug regression: real approved release passes; synthetic is rejected by historic oracle.
v=json.loads((R/'schemas/content-agent-c2/v2.2/example.explained.json').read_text());P.old.validate_context(v['snapshot']);check('old-reference-approved-release',True)
for s in v['snapshot']['sources']:
 if s['role']=='cyberdat_context':s['context_provenance']['git_commit']=hashlib.sha1(b'synthetic-not-an-existing-release-commit').hexdigest()
try:P.old.validate_context(v['snapshot']);check('old-reference-reject-synthetic',False)
except P.Rejected as e:check('old-reference-reject-synthetic',e.code=='CONTEXT_INTEGRITY')
p=subprocess.run([sys.executable,str(R/'tests/content-c2-contract-v3/validate.py')],capture_output=True,text=True);check('historical-451-regressions',p.returncode==0,p.stdout[-1200:] if p.returncode else None)
summary={'status':'PASS' if all(x['pass'] for x in checks) else 'FAIL','schemas':len(resources),'new_schema_vectors':len(schema_cases),'new_policy_vectors':len(policy),'new_text_cycle_messages':cycle_msgs,'image_cycle_files':len(imc['status']['receipts']),'historical_checks':451,'unchanged_lexical_vectors':290,'pass':sum(x['pass'] for x in checks),'total':len(checks),'failures':[x for x in checks if not x['pass']]}
print(json.dumps(summary,ensure_ascii=False,indent=2));sys.exit(0 if summary['status']=='PASS' else 1)
