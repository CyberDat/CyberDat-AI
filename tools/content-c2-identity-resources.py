"""Deterministically bundle identity and grouped schemas; --check rejects stale runtime copies."""
import argparse,pathlib,json,hashlib,sys
r=pathlib.Path(__file__).resolve().parents[1];p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');p.add_argument('--contract-commit');a=p.parse_args();errors=[];count=0
for folder,runtime in [('identity','identity'),('v2.5','group')]:
 src=r/'schemas/content-agent-c2'/folder;dst=r/'wp-content/plugins/cyberdat-content/resources/c2'/runtime;paths={f.name:f for f in src.glob('*.json') if not f.name.startswith(('example.','examples.'))};entries=[]
 for name,f in sorted(paths.items()):
  b=f.read_bytes();entries.append({'path':name,'sha256':hashlib.sha256(b).hexdigest()});count+=1
  if a.check:
   if not (dst/name).is_file() or (dst/name).read_bytes()!=b:errors.append(folder+'/'+name)
  else:dst.mkdir(exist_ok=True,parents=True);(dst/name).write_bytes(b)
 if folder in ['v2.5','identity']:
  m={'release':'c2-bulletin-identity-20261225.10','contract_commit':a.contract_commit or 'pending-owner-review','files':entries}
  if a.check:
   old=json.loads((dst/'manifest.json').read_text());errors+=['group/manifest'] if old['files']!=entries or old['release']!=m['release'] else []
  else:(dst/'manifest.json').write_text(json.dumps(m,indent=2)+'\n')
print(json.dumps({'status':'FAIL' if errors else 'PASS','identity_resources':count,'errors':errors}));sys.exit(bool(errors))
