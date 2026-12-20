"""All transport vectors are synthetic; no network, third-party full text or staging bootstrap."""
import importlib.util,json,pathlib,subprocess
R=pathlib.Path(__file__).resolve().parents[1];N=R/'schemas/content-agent-c2/identity';spec=importlib.util.spec_from_file_location('retrieval',N/'retrieval_reference.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);cases=json.loads((N/'examples.retrieval.json').read_text())['cases'];values=[m.expand(c['input']) for c in cases];expected=[m.evaluate(v) for v in values]
for c,e in zip(cases,expected):assert e['code']==c['expected_code'],(c['id'],e['code'],c['expected_code'])
p=subprocess.run(['php',str(R/'tests/content-c2-retrieval-bridge.php')],input=''.join(json.dumps(v)+'\n' for v in values),text=True,capture_output=True,check=True);actual=[json.loads(line) for line in p.stdout.splitlines()];assert len(actual)==len(cases),(len(actual),len(cases),p.stderr)
errors=[{'id':c['id'],'python':e,'php':a} for c,e,a in zip(cases,expected,actual) if e!=a];print(json.dumps({'status':'FAIL' if errors else 'PASS','retrieval_vectors':len(cases),'mismatches':errors}));assert not errors
