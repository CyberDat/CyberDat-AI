#!/usr/bin/env python3
"""Deterministic contract-to-runtime bundling. --check is mandatory in CI."""
import argparse,hashlib,json,pathlib,sys
R=pathlib.Path(__file__).resolve().parents[1];N=R/'schemas/content-agent-c2';D=R/'wp-content/plugins/cyberdat-content/resources/c2'
a=argparse.ArgumentParser();a.add_argument('--check',action='store_true');a.add_argument('--contract-commit');args=a.parse_args();errors=[];count=0
m=json.loads((D/'v31/manifest.json').read_text());paths={e['path'] for e in m['files']};paths.update(f.name for f in (N/'v2.3').glob('*.schema.json'))
entries=[]
for path in sorted(paths):
 src=N/'v2.3'/path
 if path=='caps.json':src=N/'caps.json'
 if path=='runtime-policy.json':src=N/'runtime-policy.json'
 if not src.is_file():errors.append('missing normative '+path);continue
 dst=D/'v31'/path;data=src.read_bytes();sha=hashlib.sha256(data).hexdigest();entries.append({'path':path,'sha256':sha});count+=1
 if args.check:
  if not dst.is_file() or dst.read_bytes()!=data:errors.append('resource differs '+path)
 else:dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(data)
if args.check:
 if m['files']!=entries:errors.append('manifest differs')
else:
 m['files']=entries
 if args.contract_commit:m['contract_commit']=args.contract_commit
 (D/'v31/manifest.json').write_text(json.dumps(m,indent=2)+'\n')
src=N/'runtime-policy.json';dst=D/'v31/runtime-policy.json';count+=1
if args.check:
 if src.read_bytes()!=dst.read_bytes():errors.append('runtime policy differs')
else:dst.write_bytes(src.read_bytes())
policy=json.loads(src.read_text());versions=json.loads((N/'v2.3/versions.json').read_text())
if policy['illustrations_policies']!=versions['illustrations_policies']:errors.append('image limits differ from contract release')
for protocol,entry in policy['protocols'].items():
 actual=len(list((D/entry['directory']).glob('*.schema.json')))
 if actual!=entry['schema_count']:errors.append('schema count '+protocol)
print(json.dumps({'status':'PASS' if not errors else 'FAIL','resources':count,'errors':errors},indent=2));sys.exit(bool(errors))
