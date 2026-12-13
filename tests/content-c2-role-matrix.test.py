"""Generate every claim × role × concrete document field, with expected decisions from reference."""
import importlib.util,json,pathlib,subprocess,sys
R=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(R/'tests/content-c2-contract-v31'));import reference as P
roles=P.ROLE_POLICY['non_context_roles']+['cyberdat_context'];fields={'/key_facts/status'}
for base in ['brief','explained']:
 d=json.loads((P.N/('example.'+base+'.json')).read_text())['document'];fields.update(x[0] for x in P.leaves(d))
vectors=[];expected=[]
for claim in P.ROLE_POLICY['claims']:
 for role in roles:
  for field in sorted(fields):
   vectors.append({'id':claim+'/'+role+field,'kind':'role','instance':{'claim':claim,'role':role,'field':field}});ok=P.role_allowed(role,claim,field);expected.append(('PASS',None) if ok else ('REJECT','ATTRIBUTION_ROLE'))
selftest=json.loads((P.N/'role-selftest.json').read_text())['cases'];assert selftest==[dict(v['instance'],allowed=(e[0]=='PASS')) for v,e in zip(vectors,expected)],'Normative runtime selftest drift'
p=subprocess.run(['php',str(R/'tests/content-c2-v31-policy.test.php')],input=json.dumps(vectors),capture_output=True,text=True,cwd=R);assert p.returncode==0,p.stderr
actual=json.loads(p.stdout);assert len(actual)==len(vectors);bad=[{'id':v['id'],'expected':e,'actual':v} for v,e in zip(actual,expected) if (v['actual'],v['code'])!=e]
print(json.dumps({'status':'PASS' if not bad else 'FAIL','claims':len(P.ROLE_POLICY['claims']),'roles':len(roles),'fields':len(fields),'generated_vectors':len(vectors),'matches':len(actual)-len(bad),'failures':bad},indent=2));sys.exit(bool(bad))
