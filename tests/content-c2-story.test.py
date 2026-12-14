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
allcases=vectors+schema_vectors+documents;out=[]
for offset in range(0,len(allcases),40):
 run=subprocess.run(['php','tests/content-c2-story.test.php'],cwd=R,input=json.dumps(allcases[offset:offset+40]),capture_output=True,text=True);assert run.returncode==0,run.stderr;out.extend(json.loads(run.stdout))
bad=[{'id':v['id'],'expected':v['expect'],'actual':a['actual']} for v,a in zip(allcases,out) if v['expect']!=('PASS' if isinstance(a['actual'],dict) and a['actual'].get('facts_valid') is True else a['actual'])];assert len(out)==len(allcases)
print(json.dumps({'status':'FAIL' if bad else 'PASS','policy_vectors':len(vectors),'schema_matrix':len(schema_vectors),'full_document_vectors':len(documents),'total':len(allcases),'failures':bad},indent=2));raise SystemExit(bool(bad))
