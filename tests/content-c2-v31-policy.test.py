import json,pathlib,subprocess,copy,base64,hashlib
r=pathlib.Path(__file__).resolve().parents[1];n=r/'schemas/content-agent-c2/v2.3';read=lambda p:json.loads(p.read_text());vectors=[];expected=[]
for c in read(n/'examples.schema-cases.json')['cases']:
 # Source/admission registry tests belong to contract; schemas are still validated locally in Stage A.
 vectors.append({'id':'schema/'+c['id'],'kind':'schema','schema':c['schema'],'instance':c['instance']});expected.append(('PASS' if c['valid'] else 'REJECT',None if c['valid'] else 'INVALID_SCHEMA'))
policy=read(n/'attribution-roles.json');bundled=r/'wp-content/plugins/cyberdat-content/resources/c2/v31/attribution-roles.json';assert bundled.read_bytes()==(n/'attribution-roles.json').read_bytes(), 'Bundled roles differ from contract'
role_cases=[c for c in read(n/'examples.policy-cases.json')['cases'] if c['kind']=='role'];covered={(c['instance']['claim'],c['instance']['role']) for c in role_cases};assert all((c,role) in covered for c in policy['claims'] for role in policy['non_context_roles']), 'Incomplete role matrix'
examples={k:read(n/('example.'+k+'.json')) for k in ['brief','explained']};pictures=read(n/'image-fixtures.json')['base64']
def patch(v,path,val):
 parts=path.split('/')[1:]
 for k in parts[:-1]:v=v[int(k)] if isinstance(v,list) else v[k]
 if isinstance(v,list):v[int(parts[-1])]=val
 else:v[parts[-1]]=val
for c in read(n/'examples.policy-cases.json')['cases']:
 if c['kind'] not in ['document','context','image','role']:continue
 if c['kind']=='document':
  x=copy.deepcopy(examples[c['instance']['base']])
  for p in c['instance']['patch']:patch(x,p['path'],p['value'])
  vectors.append({'id':c['id'],'kind':'document',**x})
 elif c['kind']=='role':vectors.append({'id':c['id'],'kind':'role','instance':c['instance']})
 elif c['kind']=='context':vectors.append({'id':c['id'],'kind':'context','instance':c['instance']})
 else:
  x=c['instance'];b=base64.b64decode(pictures[x['fixture']]);vectors.append({'id':c['id'],'kind':'image','instance':{'base64':pictures[x['fixture']],'meta':{'mime':x['mime'],'width':x['width'],'height':x['height'],'bytes':len(b),'sha256':x['sha256']}}})
 expected.append((c['expect'],c['code']))
for k in ['brief','explained']:vectors.append({'id':'cycle/'+k,'kind':'result','instance':read(n/('example.'+k+'-cycle.json'))});expected.append(('PASS',None))
# Additional hostile binary fixtures, checked before a decoder can allocate huge pixels.
import struct,zlib
for id,b,mime,code in [('svg-script',b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>','image/png','IMAGE_MIME'),('php-payload',b'<?php echo "synthetic"; ?>','image/png','IMAGE_MIME'),('jpeg-as-png',b'\xff\xd8\xff\xe0synthetic','image/png','IMAGE_MIME'),('oversized-file',b'x'*1572865,'image/png','IMAGE_SIZE')]:
 vectors.append({'id':'hostile/'+id,'kind':'image','instance':{'base64':base64.b64encode(b).decode(),'meta':{'mime':mime,'width':1600,'height':900,'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}}});expected.append(('REJECT',code))
b=base64.b64decode(pictures['png1600']);huge=struct.pack('>II',100000,100000)+b[24:29];b=b[:16]+huge+struct.pack('>I',zlib.crc32(b'IHDR'+huge)&0xffffffff)+b[33:]
vectors.append({'id':'hostile/huge-dimensions','kind':'image','instance':{'base64':base64.b64encode(b).decode(),'meta':{'mime':'image/png','width':100000,'height':100000,'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}}});expected.append(('REJECT','IMAGE_DIMENSIONS'))
p=subprocess.run(['php',str(r/'tests/content-c2-v31-policy.test.php')],input=json.dumps(vectors),capture_output=True,text=True,cwd=r)
if p.returncode:raise RuntimeError(p.stderr)
actual=json.loads(p.stdout);bad=[dict(got=x,want=e) for x,e in zip(actual,expected) if (x['actual'],x['code'])!=e];assert len(actual)==len(vectors)
print(json.dumps({'status':'PASS' if not bad else 'FAIL','matches':len(actual)-len(bad),'total':len(actual),'failures':bad},indent=2));raise SystemExit(bool(bad))
