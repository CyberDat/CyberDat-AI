"""New group predicates, inherited document rules and schema mutation parity. Native full-freeze suite also checks inherited snapshot derivation."""
import copy,importlib.util,json,pathlib,subprocess,sys
from jsonschema import Draft202012Validator,FormatChecker
from referencing import Registry,Resource
R=pathlib.Path(__file__).resolve().parents[1];D=R/'schemas/content-agent-c2/v2.5';spec=importlib.util.spec_from_file_location('group_ref',D/'group_reference.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
schemas=[json.loads(p.read_text()) for p in D.glob('*.schema.json')];registry=Registry().with_resources((s['$id'],Resource.from_contents(s)) for s in schemas);validators={pathlib.PurePosixPath(s['$id']).name:Draft202012Validator(s,registry=registry,format_checker=FormatChecker()) for s in schemas}
base=json.loads((D/'example.group.json').read_text());cases=[]
def add(label,x):cases.append((label,x))
add('full-public-story',base)
for section in ['what_happened','how_attack_works','what_to_do','unknowns']:
 for text in [' already secured. This is an exploit.',' This is being exploited in the wild.',' CVE-2026-99999',' 1.5',' 9.4.0.033',' 1.2.0.010',' UnknownCorp']:
  x=copy.deepcopy(base);x['result']['document'][section][0]['text']+=text;add(section+text,x)
for field in list(base['input']['evidence_snapshot']['bulletin_group']):
 for mode in ['missing','null']:
  x=copy.deepcopy(base);g=x['input']['evidence_snapshot']['bulletin_group'];g.pop(field) if mode=='missing' else g.update({field:None});add('group/'+field+'/'+mode,x)
for cs in [[],['CVE-2026-12346','CVE-2026-12345'],['CVE-2026-12345']*2,['CVE-2026-99999']]:
 x=copy.deepcopy(base);x['input']['evidence_snapshot']['bulletin_group']['cves']=cs;add('cve-array/'+str(cs),x)
for field,vals in {'product_sha256':['0'*64,None],'bulletin_sha256':['0'*64,None],'source_id':['S999',None],'fragment_ids':[[],['E1'],None]}.items():
 for value in vals:
  x=copy.deepcopy(base);x['input']['evidence_snapshot']['bulletin_group']['verified_pairs'][0][field]=value;add('pair/'+field+'/'+str(value),x)
for field,value in [('role','researcher'),('content_truncated',True),('content_truncated',None)]:
 x=copy.deepcopy(base);x['input']['evidence_snapshot']['sources'][1][field]=value;add('vendor/'+field+'/'+str(value),x)
for text in ['Foreign Product CVE-2026-12345 and CVE-2026-12346','Xen Orchestra CVE-2026-99999','Xen Orchestra cve-2026-12345 and cve-2026-12346','Xen Orchestra covers CVE-2026-12345 and CVE-2026-12346.']:
 x=copy.deepcopy(base);x['input']['evidence_snapshot']['sources'][1]['fragments'][-1]['text']=text;add('pair-text/'+text,x)
x=copy.deepcopy(base);src=x['input']['evidence_snapshot']['sources'][1];u=src['url'];sha=src['content_sha256'];prov={'policy':'c2-retrieval/1','original_url':u,'final_url':u,'redirects':[],'wire_sha256':sha,'decoded_sha256':sha,'wire_bytes':500,'decoded_bytes':500,'content_encoding':'identity','media_type':'text/html'};src['transport_provenance']=prov;add('transport/valid',x)
for key,value in [('policy','unknown'),('original_url','https://classic.drupal.org/sa-core-2026-9000'),('final_url','https://evil.example/'),('wire_sha256','0'*64),('decoded_sha256','0'*64),('decoded_bytes',501),('media_type','image/png'),('content_encoding','br'),('redirects',[{'from':u,'to':'https://evil.example/','status':302}])]:
 y=copy.deepcopy(x);y['input']['evidence_snapshot']['sources'][1]['transport_provenance'][key]=value;add('transport/'+key,y)
for key in list(prov):
 for mode in ['null','missing']:
  y=copy.deepcopy(x);p=y['input']['evidence_snapshot']['sources'][1]['transport_provenance'];p.pop(key) if mode=='missing' else p.update({key:None});add('transport/'+key+'/'+mode,y)
# A family of one vendor: the joint name, a member list, and a bulletin that names every member. The rest of the package stays the same; the joint name has the length of the old one, so the fact offsets hold.
def family(literal,members,name=None,bulletin=None):
 x=json.loads(json.dumps(base).replace('Xen Orchestra',name or literal).replace('xen orchestra',(name or literal).lower()));g=x['input']['evidence_snapshot']['bulletin_group'];g['product_family']={'literal':literal,'members':members}
 t=x['input']['evidence_snapshot']['scope']['target'];pk=m.key(t['vendor'],t['product']);g['product_sha256']=pk;g['bulletin_group_sha256']=m.hashlib.sha256((g['bulletin_url']+'\0'+pk).encode()).hexdigest()
 for pair in g['verified_pairs']:pair['product_sha256']=pk
 if bulletin is not None:
  for f in x['input']['evidence_snapshot']['sources'][1]['fragments']:
   f['text']=f['text'].replace(name or literal,bulletin)
 return x
full=['Quos','Qups']
add('family/joint-name',family('Quos and Qups',full))
for label,args in {'members-apart':('Quos and Qups',full,None,'Qups 8 and Quos 8'),'one-member-only':('Quos and Qups',full,None,'Quos 8'),'other-member':('Quos and Qups',['Quos','Qutv']),'member-order':('Quos and Qups',full[::-1]),'other-target':('Quos and Qups',full,'Qutv'),'comma-list':('Quos, Qups, and Qutv',full+['Qutv']),'slash':('Quos/Qups',full),'placeholder':('Multiple Products',['Multiple Products']),'single':('Quos',['Quos']),'version-in-name':('Quos 8 and Qups 8',['Quos 8','Qups 8']),'acronym':('Quill Adaptive Platform (QAP) and Quill Threat Defense (QTD)',['Quill Adaptive Platform (QAP)','Quill Threat Defense (QTD)'],'Quill QAP and QTD')}.items():add('family/'+label,family(*args))
for value in [None,{},{'literal':'Quos and Qups'},{'literal':'Quos and Qups','members':full,'extra':1}]:
 x=family('Quos and Qups',full);x['input']['evidence_snapshot']['bulletin_group']['product_family']=value;add('family/shape/'+str(value),x)
x=family('Quos and Qups',full);x['input']['evidence_snapshot']['bulletin_group'].pop('product_family');add('family/none-but-joint-target',x)
errors=[];results=[]
for label,x in cases:
 if not validators['snapshot.schema.json'].is_valid(x['input']['evidence_snapshot']) or not validators['brief.schema.json'].is_valid(x['input']['brief']):verdict='INVALID_SCHEMA'
 else:
  try:verdict=m.validate_document(x['result'],x['input'])
  except ValueError as e:verdict=str(e)
 results.append(verdict)
p=subprocess.run(['php',str(R/'tests/content-c2-group-bridge.php')],input=''.join(json.dumps(dict(kind='document',**x))+'\n' for _,x in cases),text=True,capture_output=True,check=True);actual=p.stdout.splitlines();assert len(actual)==len(cases),(len(actual),len(cases),p.stderr)
for (label,_),expect,got in zip(cases,results,actual):
 if expect!=got:errors.append({'id':label,'python':expect,'php':got})
print(json.dumps({'status':'FAIL' if errors else 'PASS','group_document_matrix':len(cases),'mismatches':errors[:20]}));assert not errors
assert results[0]=='PASS',results[0]
named=dict(zip([l for l,_ in cases],results));assert named['family/joint-name']==named['family/members-apart']=='PASS' and named['family/one-member-only']!='PASS' and named['family/other-member']!='PASS',{k:v for k,v in named.items() if k.startswith('family/')}
