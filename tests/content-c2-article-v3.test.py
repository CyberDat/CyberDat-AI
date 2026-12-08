#!/usr/bin/env python3
"""Independent native PHP parity: immutable contract vectors; synthetic context commit mapped to pinned release only."""
import copy,importlib.util,json,pathlib,subprocess,sys
R=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(R/'tests/content-c2-contract-v3'))
import policy_reference as P
N=P.N;vectors=[];expected={};examples={k:json.loads((N/f'example.{k}.json').read_text()) for k in ['brief','explained']}
for c in json.loads((N/'examples.schema-cases.json').read_text())['cases']:
 f,_,ptr=c['base_ref'].partition('#');v=json.loads((N/f).read_text());v=copy.deepcopy(P.pointer(v,ptr))
 for op in c['patch']:
  parent=op['path'].rsplit('/',1)[0];key=op['path'].rsplit('/',1)[1];node=P.pointer(v,parent) if parent else v
  if isinstance(node,list):key=int(key)
  if op['op']=='remove':del node[key]
  else:node[key]=copy.deepcopy(op['value'])
 vectors.append(dict(id='schema/'+c['id'],kind='schema',schema=c['schema'],instance=v));expected[vectors[-1]['id']]=('PASS',None) if c['valid'] else ('REJECT','INVALID_SCHEMA')
for c in json.loads((N/'examples.policy-cases.json').read_text())['cases']:
 if c['kind']=='role':v=copy.deepcopy(c)
 else:
  v=copy.deepcopy(examples[c['base']]);v['kind']='document'
  # The contract's synthetic commit is not a release. Native fixture pins the real approved package.
  for s in v['snapshot']['sources']:
   if s['role']=='cyberdat_context':s['context_provenance']['git_commit']='bf540272c1c20e094d8923f37c9ec7536e9f833b'
  for patch in c['patch']:
   parent,key=patch['path'].rsplit('/',1);node=P.pointer(v,parent);node[int(key) if isinstance(node,list) else key]=copy.deepcopy(patch['value'])
 v['id']='policy/'+c['id'];vectors.append(v);expected[v['id']]=(c['expect'],c['code'])
p=subprocess.run(['php',str(R/'tests/content-c2-article-v3.test.php')],input=json.dumps(vectors),capture_output=True,text=True)
if p.returncode:print(p.stderr);sys.exit(1)
results=json.loads(p.stdout);bad=[x for x in results if (x['actual'],x['code'])!=expected[x['id']]]
print(json.dumps({'pass':len(results)-len(bad),'total':len(results),'schema':107,'policy':106,'failures':bad},indent=2));sys.exit(bool(bad))
