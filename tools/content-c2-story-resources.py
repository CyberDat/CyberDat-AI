#!/usr/bin/env python3
"""Copy normative story profile verbatim; --check rejects all stale/extra runtime files."""
import argparse,pathlib,json,hashlib,sys
r=pathlib.Path(__file__).resolve().parents[1];n=r/'schemas/content-agent-c2';src=n/'v2.4';dst=r/'wp-content/plugins/cyberdat-content/resources/c2/story';p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');p.add_argument('--contract-commit');a=p.parse_args();paths={x.name:x for x in src.glob('*.json') if not x.name.startswith(('example.','examples.'))};paths['caps.json']=n/'caps.json';entries=[];errors=[]
for name,path in sorted(paths.items()):
 b=path.read_bytes();entries.append({'path':name,'sha256':hashlib.sha256(b).hexdigest()})
 if a.check:
  if not (dst/name).is_file() or (dst/name).read_bytes()!=b:errors.append(name)
 else:dst.mkdir(exist_ok=True,parents=True);(dst/name).write_bytes(b)
rules=json.loads((src/'validation-rules.json').read_text())
manifest={'release':rules['release'],'snapshot_release':rules['snapshot_release'],'contract_commit':a.contract_commit or 'pending-owner-review','files':entries}
if a.check:
 m=json.loads((dst/'manifest.json').read_text());errors+=['manifest'] if m['files']!=entries or m['release']!=rules['release'] or m['snapshot_release']!=rules['snapshot_release'] else []
else:
 for f in dst.glob('*'):
  if f.is_file() and f.name not in paths and f.name!='manifest.json':f.unlink()
 (dst/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
print(json.dumps({'status':'FAIL' if errors else 'PASS','files':len(entries),'errors':errors}));sys.exit(bool(errors))
