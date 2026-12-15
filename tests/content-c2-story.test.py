import json,pathlib,subprocess,importlib.util,copy
R=pathlib.Path(__file__).resolve().parents[1];N=R/'schemas/content-agent-c2/v2.4';spec=importlib.util.spec_from_file_location('reference',N/'story_reference.py');reference=importlib.util.module_from_spec(spec);spec.loader.exec_module(reference)
vectors=json.loads((N/'examples.story-cases.json').read_text())['cases'];expected=[reference.evaluate(v) for v in vectors]
assert expected==[v['expect'] for v in vectors], 'Stale normative expectation'
fixture=json.loads((N/'example.story.json').read_text());schema_vectors=[]
# Every declared field in the new document/warnings: presence, absence, null and unknown extra key.
for schema,instance in [('document.schema.json',fixture['result']['document']),('result.schema.json',fixture['result'])]:
 root=json.loads((N/schema).read_text());cases=[('valid',instance)]
 def fields(value,pointer=()):
  if isinstance(value,dict):
   for name,item in value.items():
    yield pointer,name
    yield from fields(item,pointer+(name,))
  elif isinstance(value,list):
   for i,item in enumerate(value):yield from fields(item,pointer+(i,))
 for pointer,name in fields(instance):
  for op in ['absent','null']:
   x=copy.deepcopy(instance);target=x
   for part in pointer:target=target[part]
   if op=='absent':target.pop(name,None)
   else:target[name]=None
   cases.append((op+'/'+ '/'.join(map(str,pointer+(name,))),x))
 x=copy.deepcopy(instance);x['unexpected']='synthetic';cases.append(('extra',x))
 import referencing,jsonschema
 from referencing.jsonschema import DRAFT202012
 registry=referencing.Registry()
 for p in N.glob('*.schema.json'):
  data=json.loads(p.read_text());registry=registry.with_resource(data['$id'],referencing.Resource.from_contents(data,default_specification=DRAFT202012))
 validator=jsonschema.Draft202012Validator(root,registry=registry,format_checker=jsonschema.FormatChecker())
 for id,x in cases:
  ok=validator.is_valid(x);schema_vectors.append({'id':'schema/'+schema+'/'+id,'kind':'schema','schema':schema,'instance':x,'expect':'PASS' if ok else 'REJECT'})
documents=[reference.materialize(c) for c in json.loads((N/'examples.document-cases.json').read_text())['cases']]
# Scenario bounds must agree in both JSON Schema engines.
for stage,value,allowed in [('scenario',0,True),('scenario',0.7,True),('scenario',0.71,False),('scenario',-0.01,False),('scenario',None,False),('draft',0.7,False),('verify',0.7,False),('repair',0.7,False)]:
 x=copy.deepcopy(next(c for c in documents if c['id']=='r5/scenario-070')['result'])
 call=x['provenance']['calls'][2]
 call.update(stage=stage,role=stage)
 call['parameters']['temperature']=value
 assert validator.is_valid(x)==allowed
 schema_vectors.append(dict(id=f'schema/temperature/{stage}/{value}',kind='schema',schema='result.schema.json',instance=x,expect='PASS' if allowed else 'REJECT'))
# Exercise actual request bytes, not a decoded object passed to the result validator.
from decimal import Decimal
def bad_constant(value):
 raise ValueError(value)
wire=[]
for route in ['validate','complete']:
 request=copy.deepcopy(json.loads((N/'example.story-cycle.json').read_text())['complete'])
 request['schema']=f'cyberdat-content-{route}-request/2.4'
 request['result']=copy.deepcopy(next(c for c in documents if c['id']=='r5/scenario-070')['result'])
 request['result']['provenance']['calls'][2]['parameters']['temperature']='TEMP_LITERAL'
 template=json.dumps(request,separators=(',',':'))
 assert template.count('"TEMP_LITERAL"')==1
 schema_id=json.loads((N/f'{route}.schema.json').read_text())['$id']
 check=jsonschema.Draft202012Validator({'$ref':schema_id+'#/$defs/request'},registry=registry)
 good=['0','0.3','0.6','0.65','0.7','0.700','65e-2','1e-6','1e-7']
 bad=['0.71','1.5','-0.1','"0.7"','NaN','null','true','0.70000000000000001','-1e-400']
 for literal in good+bad:
  raw=template.replace('"TEMP_LITERAL"',literal)
  try:
   parsed=json.loads(raw,parse_constant=bad_constant)
   temp=parsed['result']['provenance']['calls'][2]['parameters']['temperature']
   valid=check.is_valid(parsed) and Decimal(literal)==Decimal(str(temp))
   if valid:reference.provenance(parsed['result']['provenance'],fixture['input']['generation'])
  except ValueError:valid=False
  assert valid==(literal in good),(route,literal)
  wire.append(dict(id=f'wire/{route}/{literal}',kind='wire',route=route,raw=raw,expect='PASS' if valid else 'REJECT'))
oversize=copy.deepcopy(fixture);oversize['result']['document']['what_it_is']=[{'kind':'explainer','text':'a'*6000} for _ in range(12)]
limits=[{'id':'result/document-byte-limit','kind':'result',**oversize,'expect':'RESULT_TOO_LARGE'}]
# Pass complete worker requests through the actual raw decoder, request schema and result stack.
spec=importlib.util.spec_from_file_location('story_parity',N/'story_parity.py')
replay=importlib.util.module_from_spec(spec);spec.loader.exec_module(replay)
cycle=json.loads((N/'example.story-cycle.json').read_text())
full=[]
for name,result,expected_verdict in replay.cases():
 try:
  reference.provenance(result['provenance'],fixture['input']['generation'])
  verdict=reference.validate_document(result,fixture['input'])
 except ValueError as e:verdict=str(e)
 assert verdict==expected_verdict,(name,verdict,expected_verdict)
 for route in ['validate','complete']:
  req=dict(cycle['complete'],schema=f'cyberdat-content-{route}-request/2.4',result=result)
  full.append(dict(id=route+'/'+name,kind='full_wire',route=route,raw=json.dumps(req,separators=(',',':'),ensure_ascii=False),expect=verdict))
allcases=vectors+schema_vectors+documents+limits+wire+full;out=[]
for offset in range(0,len(allcases),40):
 run=subprocess.run(['php','tests/content-c2-story.test.php'],cwd=R,input=json.dumps(allcases[offset:offset+40]),capture_output=True,text=True);assert run.returncode==0,run.stderr;out.extend(json.loads(run.stdout))
bad=[{'id':v['id'],'expected':v['expect'],'actual':a['actual']} for v,a in zip(allcases,out) if v['expect']!=('PASS' if isinstance(a['actual'],dict) and a['actual'].get('facts_valid') is True else a['actual'])];assert len(out)==len(allcases)
print(json.dumps({'status':'FAIL' if bad else 'PASS','policy_vectors':len(vectors),'schema_matrix':len(schema_vectors),'full_document_vectors':len(documents),'byte_limit_vectors':len(limits),'raw_requests':len(wire),'full_replay_requests':len(full),'total':len(allcases),'failures':bad},indent=2));raise SystemExit(bool(bad))
