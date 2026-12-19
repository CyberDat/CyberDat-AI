#!/usr/bin/env python3
"""Pin the automatic policy verbatim; include the null-target base schema used by the 2.4 compiler."""
import argparse,pathlib,json,hashlib,sys
r=pathlib.Path(__file__).resolve().parents[1];p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');p.add_argument('--contract-commit');a=p.parse_args();d=r/'wp-content/plugins/cyberdat-content/resources/c2';src=r/'schemas/content-agent-c2/auto-import';files=['policy.json','assessment.schema.json'];out=d/'auto-import';out.mkdir(exist_ok=True);entries=[];errors=[]
for name in files:
 b=(src/name).read_bytes();entries.append({'path':name,'sha256':hashlib.sha256(b).hexdigest()})
 if a.check:
  if (out/name).read_bytes()!=b:errors.append(name)
 else:(out/name).write_bytes(b)
manifest={'release':json.loads((src/'policy.json').read_text())['release'],'contract_commit':a.contract_commit or 'pending-owner-review','files':entries}
if a.check:
 actual=json.loads((out/'manifest.json').read_text())
 if actual['files']!=entries or actual['release']!=manifest['release']:errors.append('auto manifest')
else:(out/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
name='evidence-v21.schema.json';b=(r/'schemas/content-agent-c2'/name).read_bytes();base=json.loads((d/'manifest.json').read_text())
if a.check:
 if (d/name).read_bytes()!=b or base['files'][name]!=hashlib.sha256(b).hexdigest():errors.append('base null target schema')
else:
 (d/name).write_bytes(b);base['files'][name]=hashlib.sha256(b).hexdigest();base['contract_commit']=a.contract_commit or 'pending-owner-review';(d/'manifest.json').write_text(json.dumps(base,indent=2)+'\n')
print(json.dumps({'status':'FAIL' if errors else 'PASS','files':3,'errors':errors}));sys.exit(bool(errors))
