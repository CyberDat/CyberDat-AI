#!/usr/bin/env python3
import json,pathlib,subprocess,importlib.util,copy
r=pathlib.Path(__file__).resolve().parents[1];d=r/'schemas/content-agent-c2/auto-import'
spec=importlib.util.spec_from_file_location('reference',d/'reference.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
cases=json.loads((d/'examples.assessment.json').read_text())['cases'];base=cases[0]['input']
# Full field presence/null mutations on the pure decision object plus all organization/proof/role cross-products.
for org in [None,'us-cisa','drupal','independent-newsroom']:
 for proof in [None,'host_only',*m.POLICY['proofs']]:
  for role in ['nvd','other_official',*m.POLICY['org_roles']]:
   for complete in [None,True,False]:
    v=copy.deepcopy(base);v['sources'][1].update(organization=org,proof=proof,role=role,content_truncated=complete);cases.append({'id':f'{org}/{proof}/{role}/{complete}','input':v})
for key in list(base):
 if key=='sources':continue
 for missing in [True,False]:
  v=copy.deepcopy(base)
  if missing:v.pop(key)
  else:v[key]=None
  cases.append({'id':f'field/{key}/{missing}','input':v})
p=subprocess.run(['php',str(r/'tests/content-c2-auto-policy-runner.php')],input=''.join(json.dumps(c['input'])+'\n' for c in cases),text=True,capture_output=True,check=True)
actual=[json.loads(line) for line in p.stdout.splitlines()];assert len(actual)==len(cases)
for c,got in zip(cases,actual):assert got==m.assess(c['input']),(c['id'],got,m.assess(c['input']))
print(json.dumps({'status':'PASS','differential_cases':len(cases),'mismatches':0}))

blueprints=json.loads((d/'examples.blueprint.json').read_text())['cases']
p=subprocess.run(['php',str(r/'tests/content-c2-auto-policy-runner.php')],input=''.join(json.dumps({'kind':'blueprint','input':c['input']})+'\n' for c in blueprints),text=True,capture_output=True,check=True)
for c,line in zip(blueprints,p.stdout.splitlines(),strict=True):assert json.loads(line)==m.blueprint(**c['input']),(c,line)
print(json.dumps({'status':'PASS','blueprint_differential':len(blueprints),'mismatches':0}))

scores=json.loads((d/'examples.scores.json').read_text())['cases']
p=subprocess.run(['php',str(r/'tests/content-c2-auto-policy-runner.php')],input=''.join(json.dumps({'kind':'scores','input':c['input']})+'\n' for c in scores),text=True,capture_output=True,check=True)
for case,line in zip(scores,p.stdout.splitlines(),strict=True):assert json.loads(line)==m.explicit_scores(case['input'])
print(json.dumps({'status':'PASS','score_differential':len(scores),'mismatches':0}))

originality=json.loads((d/'examples.originality.json').read_text())['cases']
p=subprocess.run(['php',str(r/'tests/content-c2-auto-policy-runner.php')],input=''.join(json.dumps({'kind':'originality','text':c['text']})+'\n' for c in originality),text=True,capture_output=True,check=True)
for case,line in zip(originality,p.stdout.splitlines(),strict=True):assert json.loads(line)==m.original_statement(case['text'])
print(json.dumps({'status':'PASS','originality_differential':len(originality),'mismatches':0}))

reports=json.loads((d/'examples.report-identity.json').read_text())['cases']
p=subprocess.run(['php',str(r/'tests/content-c2-auto-policy-runner.php')],input=''.join(json.dumps({'kind':'report_id','text':c['text']})+'\n' for c in reports),text=True,capture_output=True,check=True)
for case,line in zip(reports,p.stdout.splitlines(),strict=True):assert json.loads(line)==m.report_id(case['text'])
print(json.dumps({'status':'PASS','report_identity_differential':len(reports),'mismatches':0}))
