#!/usr/bin/env python3
import pathlib,json,importlib.util
from jsonschema import Draft202012Validator
r=pathlib.Path(__file__).resolve().parents[1];d=r/'schemas/content-agent-c2/auto-import'
spec=importlib.util.spec_from_file_location('auto_reference',d/'reference.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
v=Draft202012Validator(json.loads((d/'assessment.schema.json').read_text()));cases=json.loads((d/'examples.assessment.json').read_text())['cases']
for c in cases:
 v.validate(c['input']);assert m.assess(c['input'])==c['expected'],c['id']
print(json.dumps({'status':'PASS','assessment_vectors':len(cases)}))

blueprints=json.loads((d/'examples.blueprint.json').read_text())['cases']
for case in blueprints:assert m.blueprint(**case['input'])==case['expected'],case['id']
print(json.dumps({'status':'PASS','blueprint_vectors':len(blueprints)}))

scores=json.loads((d/'examples.scores.json').read_text())['cases']
for case in scores:assert m.explicit_scores(case['input'])==case['expected']
print(json.dumps({'status':'PASS','explicit_score_vectors':len(scores)}))

originality=json.loads((d/'examples.originality.json').read_text())['cases']
for case in originality:assert m.original_statement(case['text'])==case['expected']
print(json.dumps({'status':'PASS','originality_vectors':len(originality)}))

reports=json.loads((d/'examples.report-identity.json').read_text())['cases']
for case in reports:assert m.report_id(case['text'])==case['expected']
assert reports[0]['expected']==reports[1]['expected']==reports[2]['expected']
print(json.dumps({'status':'PASS','report_identity_vectors':len(reports)}))
