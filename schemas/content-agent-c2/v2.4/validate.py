"""Offline normative contract validation, independent of the deployed PHP plugin."""
import copy,hashlib,importlib.util,json,pathlib,jsonschema,referencing
from referencing.jsonschema import DRAFT202012
N=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('story_reference',N/'story_reference.py');reference=importlib.util.module_from_spec(spec);spec.loader.exec_module(reference)
registry=referencing.Registry();schemas={}
for p in N.glob('*.schema.json'):
 s=json.loads(p.read_text());jsonschema.Draft202012Validator.check_schema(s);schemas[p.name]=s;registry=registry.with_resource(s['$id'],referencing.Resource.from_contents(s,default_specification=DRAFT202012))
def valid(name,x):
 file,_,fragment=name.partition('#');root=schemas[file];root={'$ref':root['$id']+'#'+fragment} if fragment else root
 errs=list(jsonschema.Draft202012Validator(root,registry=registry,format_checker=jsonschema.FormatChecker()).iter_errors(x));assert not errs,[e.json_path+': '+e.message[:100] for e in errs[:4]]
cases=json.loads((N/'examples.story-cases.json').read_text())['cases']
for c in cases:assert reference.evaluate(c)==c['expect'],c['id']
valid('source-registry.schema.json',json.loads((N/'source-domains.json').read_text()))
f=json.loads((N/'example.story.json').read_text());valid('document.schema.json',f['result']['document']);valid('result.schema.json',f['result']);valid('snapshot.schema.json',f['input']['evidence_snapshot']);valid('brief.schema.json',f['input']['brief']);assert reference.validate_document(f['result'],f['input'])=='PASS'
documents=json.loads((N/'examples.document-cases.json').read_text())['cases']
for compact in documents:
 c=reference.materialize(compact)
 try:
  if c['kind']=='result':reference.provenance(c['result']['provenance'],c['input']['generation'])
  verdict=reference.validate_document(c['result'],c['input'])
 except ValueError as e:verdict=str(e)
 assert verdict==c['expect'],(c['id'],verdict,c['expect'])
cycle=json.loads((N/'example.story-cycle.json').read_text());digest=lambda x:hashlib.sha256(json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()
assert digest(f['input']['evidence_snapshot'])==f['input']['evidence_sha256'];assert digest(f['input'])==f['result']['input_sha256']==cycle['claim_response']['job']['input_sha256'];assert digest(f['result'])==cycle['hashes']['result_sha256']
count=0
for key,name,part in [('claim','claim','request'),('claim_response','claim','response'),('heartbeat','heartbeat','request'),('heartbeat_response','heartbeat','response'),('complete','complete','request'),('complete_response','complete','response'),('status','status','request'),('status_response','status','response')]:valid(name+'.schema.json#/$defs/'+part,cycle[key]);count+=1
print(json.dumps({'status':'PASS','schemas':len(schemas),'policy_vectors':len(cases),'full_document_vectors':len(documents),'full_document_reference':'PASS','cycle_messages':count,'snapshot_input_result_hashes':'PASS'}))

for c in json.loads((N/'examples.wake-cases.json').read_text())['cases']:
 base=N.parent/('v'+c['protocol']);reg=referencing.Registry()
 for p in base.glob('*.schema.json'):
  schema=json.loads(p.read_text());reg=reg.with_resource(schema['$id'],referencing.Resource.from_contents(schema,default_specification=DRAFT202012))
 schema=json.loads((base/'status.schema.json').read_text());v=jsonschema.Draft202012Validator({'$ref':schema['$id']+'#/$defs/request'},registry=reg,format_checker=jsonschema.FormatChecker());assert v.is_valid(c['request'])==c['valid'],c['id']
print(json.dumps({'wake_schema_vectors':14,'status':'PASS'}))

spec=importlib.util.spec_from_file_location('derivation_reference',N/'derivation_reference.py');d=importlib.util.module_from_spec(spec);spec.loader.exec_module(d)
new=json.loads((N/'examples.derivation-cases.json').read_text())['cases']
for c in new:assert getattr(d,c['kind'])(**c['args'])==c['expect'],c['id']
print(json.dumps({'derivation_vectors':len(new),'status':'PASS'}))

import story_parity
replays=0
for name,res,expected in story_parity.cases():
 valid('complete.schema.json#/$defs/request',dict(cycle['complete'],result=res))
 try:
  reference.provenance(res['provenance'],f['input']['generation'])
  actual=reference.validate_document(res,f['input'])
 except ValueError as e:actual=str(e)
 assert actual==expected,(name,actual,expected)
 replays+=1
print(json.dumps({'complete_replays':replays,'status':'PASS'}))
for route in ('complete','heartbeat'):
 assert cycle[route]['identity']['input_sha256']==cycle['hashes']['input_sha256']
assert cycle['complete_response']['result_sha256']==cycle['hashes']['result_sha256']

assert schemas['document.schema.json']['properties']['cover_line']['maxLength']==reference.V['cover_line']['max_length']
