import pathlib,subprocess,json,sys
R=pathlib.Path(__file__).resolve().parents[1];D=R/'schemas/content-agent-c2/identity'
cases=json.loads((D/'examples.identity.json').read_text())['cases'];p=subprocess.run(['php',str(R/'tests/content-c2-identity-bridge.php')],input=''.join(json.dumps({'action':c['action'],'value':c['input']},ensure_ascii=False)+'\n' for c in cases),text=True,capture_output=True)
if p.returncode:raise SystemExit(p.stderr)
lines=p.stdout.splitlines();assert len(lines)==len(cases),(len(lines),len(cases))
for c,line in zip(cases,lines):
 actual=json.loads(line)
 if actual!=c['expected']:print(c['id'],json.dumps({'actual':actual,'expected':c['expected']},ensure_ascii=False));sys.exit(1)
print(json.dumps({'status':'PASS','identity_group_differential':len(cases),'mismatches':0}))
