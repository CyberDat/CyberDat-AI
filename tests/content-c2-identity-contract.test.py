"""Offline normative identity and group schemas/reference checks; no plugin or network needed."""
import importlib.util,json,pathlib,sys
from jsonschema import Draft202012Validator,FormatChecker
from referencing import Registry,Resource
R=pathlib.Path(__file__).resolve().parents[1];N=R/'schemas/content-agent-c2'
spec=importlib.util.spec_from_file_location('identity',N/'identity/reference.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);cases=json.loads((N/'identity/examples.identity.json').read_text())['cases']
for c in cases:assert getattr(m,c['action'])(c['input'])==c['expected'],c['id']
D=N/'v2.5';schemas=[json.loads(p.read_text()) for p in D.glob('*.schema.json')];registry=Registry().with_resources((s['$id'],Resource.from_contents(s)) for s in schemas);validators={pathlib.PurePosixPath(s['$id']).name:Draft202012Validator(s,registry=registry,format_checker=FormatChecker()) for s in schemas}
for s in schemas:Draft202012Validator.check_schema(s)
x=json.loads((D/'example.group.json').read_text())
for name,value in [('snapshot',x['input']['evidence_snapshot']),('brief',x['input']['brief']),('document',x['result']['document']),('result',x['result'])]:
 errors=list(validators[name+'.schema.json'].iter_errors(value));assert not errors,(name,[(list(e.path),e.message) for e in errors[:3]])
spec=importlib.util.spec_from_file_location('group_reference',D/'group_reference.py');g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g);assert g.validate_document(x['result'],x['input'])=='PASS'
print(json.dumps({'status':'PASS','identity_vectors':len(cases),'group_schemas':len(schemas),'group_full_document':1}))

spec=importlib.util.spec_from_file_location('retrieval_reference',N/'identity/retrieval_reference.py');retrieval=importlib.util.module_from_spec(spec);spec.loader.exec_module(retrieval);rc=json.loads((N/'identity/examples.retrieval.json').read_text())['cases']
for case in rc:assert retrieval.evaluate(retrieval.expand(case['input']))['code']==case['expected_code'],case['id']
print(json.dumps({'status':'PASS','retrieval_reference_vectors':len(rc)}))
