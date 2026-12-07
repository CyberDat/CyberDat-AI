#!/usr/bin/env python3
"""Validate schemas/examples and execute normative contract-only reference vectors offline."""
import copy,json,pathlib,subprocess,sys,hashlib
from jsonschema import Draft202012Validator,FormatChecker
from referencing import Registry,Resource
import policy_reference as P
R=P.ROOT;S=P.S;N=P.N
resources=[]
for p in S.rglob('*.schema.json'):
 v=json.loads(p.read_text());Draft202012Validator.check_schema(v);resources.append((v['$id'],Resource.from_contents(v)))
registry=Registry().with_resources(resources)
# Optional format dependencies must never silently turn malformed inputs into valid data.
format_checker=FormatChecker()
for fmt,bad in [('date-time','2026-02-30T00:00:00Z'),('uri','not a uri'),('json-pointer','missing-slash'),('uuid','not-a-uuid')]:
 assert not format_checker.conforms(bad,fmt), 'Missing or ineffective format checker: '+fmt
def validator(name,new=True):
 parts=name.split('#',1);p=(N if new else S)/parts[0];schema=json.loads(p.read_text());ref=schema['$id']+('#'+parts[1] if len(parts)>1 else '')
 return Draft202012Validator({'$ref':ref},registry=registry,format_checker=format_checker)
def decide(v,new=True):return validator(v['schema'],new).is_valid(v['instance'])
def patch(root,path,value):
 bits=path.split('/')[1:];v=root
 for b in bits[:-1]:v=v[int(b)] if isinstance(v,list) else v[b]
 if isinstance(v,list):v[int(bits[-1])]=value
 else:v[bits[-1]]=value
checks=[]
def check(id,ok,details=None):
 checks.append({'id':id,'pass':bool(ok),'details':details})
 if not ok:print(json.dumps(checks[-1],ensure_ascii=False),flush=True)
oldcases=json.loads((S/'examples.schema-cases.json').read_text())['cases']
for c in oldcases:check('old-schema/'+c['id'],decide(c,False)==c['valid'])
def instantiate(c):
 file,_,ptr=c['base_ref'].partition('#');path=(N/file).resolve();assert path.is_relative_to(S.resolve())
 v=copy.deepcopy(json.loads(path.read_text()));v=P.pointer(v,ptr) if ptr else v
 for op in c['patch']:
  if op['op']=='remove':
   bits=op['path'].split('/')[1:];parent=v
   for bit in bits[:-1]:parent=parent[int(bit)] if isinstance(parent,list) else parent[bit]
   if isinstance(parent,list):del parent[int(bits[-1])]
   else:del parent[bits[-1]]
  else:patch(v,op['path'],copy.deepcopy(op['value']))
 return dict(c,instance=v)
newcases=json.loads((N/'examples.schema-cases.json').read_text())['cases']
for compact in newcases:
 c=instantiate(compact)
 try:valid=decide(c);errs=[e.message for e in validator(c['schema']).iter_errors(c['instance'])][:3];check('schema/'+c['id'],valid==c['valid'],errs if valid!=c['valid'] else None)
 except Exception as e:check('schema/'+c['id'],False,str(e))
policy=json.loads((N/'examples.policy-cases.json').read_text())['cases'];examples={n:json.loads((N/('example.'+n+'.json')).read_text()) for n in ['explained','brief']}
assert len({c['id'] for c in policy})==len(policy)
for c in policy:
 try:
  if c['kind']=='role':
   ok=P.role_allowed(c['role'],c['field'],c['claim'],c.get('context_field'),c.get('fact_kind'));code=None if ok else ('CONTEXT_SCOPE_DENIED' if c['role']=='cyberdat_context' else 'ATTRIBUTION_ROLE')
   actual='PASS' if ok else 'REJECT'
  else:
   v=copy.deepcopy(examples[c['base']])
   for p in c['patch']:patch(v,p['path'],p['value'])
   # Semantic vectors are structurally valid. This prevents schema failures hiding semantic gaps.
   structural=validator('document.schema.json').is_valid(v['document']) and validator('snapshot.schema.json').is_valid(v['snapshot']);check('semantic-shape/'+c['id'],structural)
   P.validate_document(v['document'],v['snapshot']);actual='PASS';code=None
 except P.Denied as e:actual='REJECT';code=e.code
 except Exception as e:actual='INTERNAL_ERROR';code=str(e)
 check('policy/'+c['id'],actual==c['expect'] and code==c['code'],{'actual':actual,'code':code} if actual!=c['expect'] or code!=c['code'] else None)
for name,v in examples.items():
 c=json.loads((N/('example.'+name+'-cycle.json')).read_text());inp=c['claim_response']['job']['input'];check(name+'/evidence-hash',P.digest(inp['evidence_snapshot'])==inp['evidence_sha256']);check(name+'/input-hash',P.digest(inp)==c['claim_response']['job']['input_sha256']);check(name+'/result-hash',P.digest(c['complete']['result'])==c['hashes']['result_sha256']);check(name+'/job-byte-limit',len(P.jcs(c['claim_response']['job']).encode())<=240000);check(name+'/complete-byte-limit',len(P.jcs(c['complete']).encode())<=65000);P.validate_document(c['complete']['result']['document'],inp['evidence_snapshot']);check(name+'/complete-policy',True)
reg=json.loads((S/'contexts/registry.json').read_text())
for rec in reg['records']:
 p=R/rec['path'];v=json.loads(p.read_text());check('context-file/'+rec['key'],hashlib.sha256(p.read_bytes()).hexdigest()==rec['file_sha256']);check('context-content/'+rec['key'],P.digest(v)==rec['content_sha256']);check('context-schema/'+rec['key'],validator('context.schema.json').is_valid(v))
annotations=json.loads((S/'contexts/annotations.json').read_text());check('context-annotations-file',hashlib.sha256((S/'contexts/annotations.json').read_bytes()).hexdigest()==reg['annotations_sha256'])
for i,a in enumerate(annotations['annotations']):
 record=json.loads((S/'contexts'/(a['key']+'.json')).read_text());check('context-span/'+str(i),record['fields'][a['field']][a['start']:a['end']]==a['value'])
for name in examples:
 cycle=json.loads((N/('example.'+name+'-cycle.json')).read_text());input=cycle['claim_response']['job']['input']
 for i,line in enumerate(input['brief']['editorial_guidance']):
  try:P.old.text_check(line,input['evidence_snapshot']['fact_ledger']);ok=True
  except P.old.Rejected:ok=False
  check('guidance/'+name+'/'+str(i),ok)
old=P.old.main # Run the unmodified c2-facts/5 oracle in its own process for all 290 existing vectors.
p=subprocess.run([sys.executable,str(pathlib.Path(__file__).with_name('reference_facts5.py')),str(R)],capture_output=True,text=True);old_result=json.loads(p.stdout);check('previous-290-fact-vectors',p.returncode==0 and old_result['vector_matches']==290)
result={'status':'PASS' if all(c['pass'] for c in checks) else 'FAIL','schemas':len(resources),'old_schema_cases':len(oldcases),'new_schema_cases':len(newcases),'new_policy_cases':len(policy),'unchanged_fact_vectors':old_result['vector_matches'],'cycle_messages':16,'checks_pass':sum(c['pass'] for c in checks),'checks_total':len(checks),'failures':[c for c in checks if not c['pass']]}
print(json.dumps(result,ensure_ascii=False,indent=2));sys.exit(0 if result['status']=='PASS' else 1)
