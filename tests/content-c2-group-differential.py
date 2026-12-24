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
# Story rules c2-story-derivation/2: the passages are frozen by the server, CISA KEV may carry the action, open questions are told.
def v2(change=None):
 x=copy.deepcopy(base);s=x['input']['evidence_snapshot'];s['derivation_policy']='c2-story-derivation/2';ss=s['story_support'];s['article_support']['action_support'].append({'id':'AC9','source_id':'S1','fragment_ids':['E10'],'text':'Apply mitigations.'})
 kev=next(q for q in s['sources'] if q['role']=='cisa_kev');kev['fragments'].append({'id':'E11','kind':'official_excerpt','locator':'research.payload.cisa_original.requiredAction#cp=0:80','text':'Apply mitigations in accordance with vendor instructions and install the documented update.','verification':'source_reported'});s['article_support']['action_support'][-1]['fragment_ids']=['E11']
 ss['mechanism_origins']=[{'source_id':'S5','fragment_ids':['E198']}];ss['action_origins']=[{'source_id':'S2','fragment_ids':['E22']},{'source_id':'S1','fragment_ids':['E11']}]
 if change:change(x,s,ss,x['result']['document'])
 return x
def kev_action(fragment):
 def f(x,s,ss,d):
  d['sources'].append({'number':4,'source_id':'S1','fragment_ids':[fragment]});d['what_to_do'].append({'kind':'fact','text':'Apply mitigations in accordance with vendor instructions. [4]'});d['attributions'].append({'field':'/what_to_do/%d/text'%(len(d['what_to_do'])-1),'claim':'fix','source_id':'S1','fragment_ids':[fragment],'marker':4,'support_id':None})
 return f
def unsaid(key):
 def f(x,s,ss,d):ss['omissions'].insert(0,dict(ss['omissions'][0],id='OM9',fact_key=key,topic='x'))
 return f
def said(x,s,ss,d):
 unsaid('attack_details')(x,s,ss,d);d['unknowns'][0]['text']=d['unknowns'][0]['text'].replace('how many deployments are affected','technical details of the attack',1);next(a for a in d['attributions'] if a['field']=='/unknowns/0/text')['support_id']='OM9'
def record(field=None,value=None):
 def f(x,s,ss,d):
  g=s['bulletin_group'];src=next(q for q in s['sources'] if q['id']=='S5');cve=g['cves'][0];src['role']='vendor_advisory';src['url']=m.cna_url(cve);src['vendor_bulletin']=dict(copy.deepcopy(next(q for q in s['sources'] if q['id']=='S2')['vendor_bulletin']),final_url=src['url']);src['origin'].update(registry_entry='cve-program',independence_group='adobe');src['cna_record']={'cve':cve,'org_id':next(o['org_id'] for o in m.CNA['owners'] if 'Adobe' in o['vendor_names']),'short_name':'adobe','date_updated':'2026-12-01T00:00:00Z'}
  if field:src['cna_record'][field]=value
 return f
add('v2/plain',v2());add('v2/kev-action',v2(kev_action('E11')));add('v2/kev-action-from-another-field',v2(kev_action('E10')))
x=v2(kev_action('E11'));x['input']['evidence_snapshot'].pop('derivation_policy');add('v1/kev-action-stays-denied',x)
add('v2/mechanism-outside-the-frozen-passages',v2(lambda x,s,ss,d:ss.update(mechanism_origins=[{'source_id':'S2','fragment_ids':['E20']}])))
for k in ['attack_details','fixed_versions','actor']:add('v2/unsaid-'+k,v2(unsaid(k)))
add('v2/said-attack_details',v2(said))
# A fix without a release number: one fixed sentence, bound to the passage that says so. Nobody but CISA confirms exploitation here.
def notice(text='{vendor} reports a fix. Check the official source for details and instructions.',source='S2',fragment='E22',claim='fix',more=''):
 def f(x,s,ss,d):
  ss['fix_origins']=[{'source_id':'S2','fragment_ids':['E22']}]
  if text is None:return
  n=next((q for q in d['sources'] if q['source_id']==source),None)
  if n is None:n={'number':max(q['number'] for q in d['sources'])+1,'source_id':source,'fragment_ids':[]};d['sources'].append(n)
  if fragment not in n['fragment_ids']:n['fragment_ids'].append(fragment)
  d['what_to_do'].insert(0,{'kind':'fact','text':text.replace('{vendor}',s['scope']['target']['vendor'])+more+' [%d]'%n['number']})
  for table in ('attributions','fact_bindings'):
   for a in d[table]:
    if a['field'].startswith('/what_to_do/'):a['field']='/what_to_do/%d/text'%(int(a['field'].split('/')[2])+1)
  d['attributions'].insert(0,{'field':'/what_to_do/0/text','claim':claim,'source_id':source,'fragment_ids':[fragment],'marker':n['number'],'support_id':None})
 return f
def scene(text):
 def f(x,s,ss,d):d['what_this_means']['text']=d['what_this_means']['text']+' '+text
 return f
add('v2/notice',v2(notice()));add('v2/notice-missing',v2(notice(None)));add('v2/notice-other-source',v2(notice(source='S5',fragment='E198')));add('v2/notice-other-claim',v2(notice(claim='workaround')));add('v2/notice-other-words',v2(notice('{vendor} reports a fix. The version is not known.')));add('v2/notice-and-more',v2(notice(more=' Install it today.')))
add('v2/developers-confirmed',v2(scene('The developers have confirmed that attackers are already exploiting this weakness.')));add('v1/developers-confirmed',(lambda x:(x['input']['evidence_snapshot'].pop('derivation_policy'),x)[1])(v2(scene('The developers have confirmed that attackers are already exploiting this weakness.'))));add('v2/records-confirm',v2(scene('Official records confirm that attackers are already exploiting this weakness.')))
for value in ['c2-story-derivation/1','c2-story-derivation/3',None]:
 x=v2();x['input']['evidence_snapshot']['derivation_policy']=value;add('v2/marker/'+str(value),x)
for k,v in {'plain':(None,None),'foreign-cve':('cve','CVE-2026-99999'),'second-cve':('cve','CVE-2026-12346'),'third-party':('org_id','8254265b-2729-46b6-b9e3-3dfca2d5bfca'),'shape':('org_id','adobe')}.items():add('record/'+k,v2(record(*v)))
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
assert named['v2/plain']==named['v2/kev-action']==named['v2/said-attack_details']==named['v2/unsaid-actor']=='PASS' and named['v2/notice']==named['v2/records-confirm']=='PASS' and named['v2/notice-missing']=='FIX_VERSIONS_MISSING' and named['v2/notice-other-source']==named['v2/notice-other-claim']==named['v2/developers-confirmed']=='ATTRIBUTION_ROLE' and named['v2/notice-other-words']!='PASS' and named['v2/notice-and-more']!='PASS' and named['v2/kev-action-from-another-field']!='PASS' and named['v1/kev-action-stays-denied']=='ATTRIBUTION_ROLE' and named['v2/unsaid-attack_details']==named['v2/unsaid-fixed_versions']=='SUPPORT_UNKNOWN' and named['v2/mechanism-outside-the-frozen-passages']=='CITATION_UNSUPPORTED' and named['record/plain']=='SOURCE_ORIGIN_INVALID',{k:v for k,v in named.items() if k[:3] in ('v2/','v1/','rec')}
