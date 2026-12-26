"""New group predicates, inherited document rules and schema mutation parity. Native full-freeze suite also checks inherited snapshot derivation."""
import copy,importlib.util,json,pathlib,re,subprocess,sys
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
# Story rules c2-story-derivation/7: the passages are frozen by the server, code writes the sentences the facts give, one scene, no filler.
SCENE=('Imagine you look after the virtual machines of a school, and Xen Orchestra is the console you open every morning. You left the management service reachable from home, because the login page looked like a good wall. '
 'The affected service normally checks who is making a request before it allows protected actions. But an attacker could bypass authentication and gain access to the service. Then he could reach functions that should have remained restricted, '
 'and that is the same console you use to start and stop every machine of the school.')
def frag(id,locator,text,kind='official_excerpt'):return {'id':id,'kind':kind,'locator':locator,'text':text,'verification':'source_reported'}
def v3(change=None,flag=False):
 x=copy.deepcopy(base);s=x['input']['evidence_snapshot'];d=x['result']['document'];s['derivation_policy']='c2-story-derivation/7';ss=s['story_support'];kev=next(q for q in s['sources'] if q['role']=='cisa_kev');vendor=next(q for q in s['sources'] if q['id']=='S2')
 K='research.payload.cisa_original.';kev['fragments']+=[frag('E11',K+'requiredAction#cp=0:80','Apply mitigations in accordance with vendor instructions and install the documented update.'),frag('E12',K+'dueDate#cp=0:10','2026-12-09'),frag('E13',K+'cveID#cp=0:15','CVE-2026-12345'),frag('E14',K+'knownRansomwareCampaignUse#cp=0:5','Known')]
 work='Set "remoteConsole" to "false" in /etc/xo/config.toml and restart the server.';look='Check the audit log for logins from unknown addresses.';vendor['fragments']+=[frag('E23','synthetic/workaround',work),frag('E24','synthetic/check',look+' See the notes ["#n"].')]
 unit=lambda i,k,t,f:{'id':'ST%d'%i,'kind':k,'text':t,'source_id':'S2','fragment_ids':[f]}
 s['article_support'].update(action_support=[{'id':'AC9','source_id':'S1','fragment_ids':['E11'],'text':'Apply mitigations.'}],step_support=[unit(1,'workaround',work,'E23'),unit(2,'check',look,'E24')])
 ss['mechanism_origins']=[{'source_id':'S5','fragment_ids':['E198']}];ss['action_origins']=[{'source_id':'S2','fragment_ids':['E22']},{'source_id':'S1','fragment_ids':['E11']}]
 # the document: code sentences in the order of the contract, the scene, short paragraphs
 numbers={n['source_id']:n for n in d['sources']};d['hook']='Xen Orchestra flaw could let an attacker gain access to the service [1]';d['attributions']=[a for a in d['attributions'] if not a['field'].startswith('/what_to_do/')]
 d['what_this_means']=[{'kind':'scene','text':SCENE}];d['what_to_do']=[]
 for line in m.code_lines(s):
  if line['key'].startswith('context_'):continue
  n=numbers.get(line['source_id'])
  if n is None:n=numbers[line['source_id']]={'number':len(numbers)+1,'source_id':line['source_id'],'fragment_ids':[]};d['sources'].append(n)
  n['fragment_ids']+=[f for f in line['fragment_ids'] if f not in n['fragment_ids']];rows=d[line['section']];rows.append({'kind':'fact','text':line['options'][0]+' [%d]'%n['number']})
  d['attributions'].append({'field':'/%s/%d/text'%(line['section'],len(rows)-1),'claim':line['claim'],'source_id':line['source_id'],'fragment_ids':list(line['fragment_ids']),'marker':n['number'],'support_id':None})
 if flag:
  d['flags']=['SHORT_ON_FACTS'];d['what_happened'].pop(1);d['what_it_is'].pop(1);d['unknowns'][0]['text']='The sources do not say how many deployments are affected. [1]';d['attributions']=[a for a in d['attributions'] if a['field']!='/what_happened/1/text']
  for a in d['attributions']:
   if a['field']=='/what_happened/2/text':a['field']='/what_happened/1/text'
  # short is what stays below 300 words (owner 25.12)
  for k in ('what_it_is','what_happened','how_attack_works'):
   body,mark=re.fullmatch(r'(.*?)((?: \[\d\])?)',d[k][0]['text'],re.S).groups();d[k][0]['text']='. '.join(body.rstrip('.').split('. ')[:2])+'.'+mark
 if change:change(x,s,ss,d)
 return x
def at(d,start):return next(i for i,p in enumerate(d['what_to_do']) if p['text'].startswith(start))
def reword(start,old,new):
 def f(x,s,ss,d):
  i=at(d,start);assert old in d['what_to_do'][i]['text'],d['what_to_do'][i];d['what_to_do'][i]['text']=d['what_to_do'][i]['text'].replace(old,new)
 return f
def without(start):
 def f(x,s,ss,d):
  i=at(d,start);d['what_to_do'].pop(i);d['attributions']=[a for a in d['attributions'] if a['field']!='/what_to_do/%d/text'%i]
  for a in d['attributions']:
   k=a['field'].split('/')
   if k[1]=='what_to_do' and int(k[2])>i:a['field']='/what_to_do/%d/text'%(int(k[2])-1)
 return f
def setto(path,value):
 def f(x,s,ss,d):
  t=d
  for k in path[:-1]:t=t[k]
  t[path[-1]]=value(t[path[-1]]) if callable(value) else value
 return f
def support(field,value):
 def f(x,s,ss,d):s['article_support']['step_support'][0][field]=value
 return f
def scene(old,new):return setto(['what_this_means',0,'text'],lambda t:t.replace(old,new))
WORK,LOOK,CISA='If you cannot update yet','To check your own system','US federal agencies'
add('v3/plain',v3());add('v3/short-with-flag',v3(flag=True));add('v3/short-without-flag',v3(lambda x,s,ss,d:d.pop('flags'),True));add('v3/flag-on-a-full-story',v3(setto(['flags'],['SHORT_ON_FACTS'])) if False else v3(lambda x,s,ss,d:d.update(flags=['SHORT_ON_FACTS'])))
add('v3/workaround-missing',v3(without(WORK)));add('v3/check-missing',v3(without(LOOK)));add('v3/deadline-missing',v3(without(CISA)));add('v3/fix-missing',v3(without('Update Vates')))
add('v3/setting-changed',v3(reword(WORK,'"false"','"true"')));add('v3/deadline-changed',v3(reword(CISA,'9 December','10 December')));add('v3/other-wording',v3(reword(WORK,'If you cannot update yet, Vates gives this workaround:',"Vates's workaround:")));add('v3/something-added',v3(reword(CISA,' [',' Hurry. [')))
def claim(x,s,ss,d):next(a for a in d['attributions'] if a['field']=='/what_to_do/%d/text'%at(d,WORK))['claim']='fix'
def other_fragment(x,s,ss,d):next(a for a in d['attributions'] if a['field']=='/what_to_do/%d/text'%at(d,WORK))['fragment_ids']=['E22']
add('v3/other-claim',v3(claim));add('v3/other-fragment',v3(other_fragment));add('v3/step-not-in-the-source',v3(support('text','Set "remoteConsole" to "maybe".')));add('v3/step-of-another-source',v3(support('source_id','S5')));add('v3/step-kind',v3(support('kind','rumour')))
add('v3/scenario-object',v3(setto(['what_this_means'],base['result']['document']['what_this_means'])));add('v2-document-without-rules',(lambda x:(x['input']['evidence_snapshot'].pop('derivation_policy'),x)[1])(v3()))
add('v3/no-scene',v3(lambda x,s,ss,d:d['what_this_means'].pop(0) if len(d['what_this_means'])>1 else d.update(what_this_means=[{'kind':'fact','text':d['what_happened'][0]['text']}])))
add('v3/two-scenes',v3(lambda x,s,ss,d:d['what_this_means'].append({'kind':'scene','text':SCENE})))
for label,old,new in [('other-product','Xen Orchestra is the console','the mail program is the console'),('no-opening','Imagine you','Suppose you'),('found-something','because the login page looked like a good wall','and then you noticed a strange account'),('invented-claim','But an attacker could bypass authentication and gain access to the service.','An attacker encrypts every backup tape in the basement.'),('digits','every morning','at 9 every morning'),('foreign-name','of a school,','of Contoso,'),('marker','every morning.','every morning [1].')]:add('v3/scene-'+label,v3(scene(old,new)))
def protocol(x,s,ss,d):next(q for q in s['sources'] if q['id']=='S2')['fragments'].append(frag('E25','synthetic/listen','The console also listens on IPv6 addresses.'));scene('the login page looked','the IPv6 login page looked')(x,s,ss,d)
add('v3/protocol-name-of-the-source',v3(protocol));add('v3/protocol-name-of-nobody',v3(scene('the login page looked','the IPv6 login page looked')))
def module(x,s,ss,d):
 next(q for q in s['sources'] if q['id']=='S2')['fragments'].append(frag('E26','synthetic/module','The flaw is in mod_rewrite of the console.'))
 scene('the login page looked','the mod_rewrite login page looked')(x,s,ss,d)
add('v3/module-name-of-the-source',v3(module))
def role(x,s,ss,d):
 next(q for q in s['sources'] if q['id']=='S2')['fragments'].append(frag('E27','synthetic/role','The console can act as an Orchestra Login Server.'));scene('the login page looked','the Orchestra Login Server looked')(x,s,ss,d)
add('v3/role-name-of-the-source',v3(role));add('v3/role-name-of-nobody',v3(scene('the login page looked','the Orchestra Login Server looked')))
# rules /5: the explanation of the attack has no source mark, so every sentence in it about the attacker or the flaw is compared with the official texts
def explain(text):return lambda x,s,ss,d:d['how_attack_works'].append({'kind':'explainer','text':text})
add('v3/explained',v3(explain('A login page asks who somebody is before it opens anything. An attacker could bypass authentication and gain access to the service.')));add('v3/explained-invented',v3(explain('An attacker encrypts every backup tape in the basement.')));add('v3/explained-certain',v3(explain('An attacker can bypass authentication and gains access to the service.')));add('v3/explained-by-somebody-else',v3(explain('It works like the console of Contoso does.')))
for label,aside in {'word':' (the check that asks who somebody is)','dash':' — the check that asks who somebody is —','claim':' (an attacker encrypts every backup tape, printer, phone, camera and badge in the basement)'}.items():add('v3/aside-'+label,v3(explain('An attacker could bypass authentication%s and gain access to the service.'%aside)))
add('v3/scene-one-of-your',v3(scene('the login page looked','one of your colleagues said the login page looked')));add('v3/scene-workplace-in-a-claim',v3(scene('But an attacker could bypass authentication and gain access to the service.','But an attacker of the school machines could bypass authentication and gain access to the morning console.')))
# the part on the attack as cards, or the paragraph with one line on what the attacker gains
CARDS=[('Attacker reaches the console','An attacker sends a request to the service.'),('Service skips the check','The service does not check who is making the request.'),('Attacker could get in','An attacker could bypass authentication and gain access to the service.')]
def cards(rows=CARDS,first=True,**more):
 def f(x,s,ss,d):
  new=[{'kind':'explainer','title':t,'text':y} if t is not None else {'kind':'explainer','text':y} for t,y in rows];old=d['how_attack_works'];d['how_attack_works']=new+old if first else old+new;d.update(more)
  if first:
   for a in d['attributions']+d['fact_bindings']:
    k=a['field'].split('/')
    if k[1]=='how_attack_works':a['field']='/how_attack_works/%d/text'%(int(k[2])+len(new))
 return f
add('v3/cards',v3(cards()));add('v3/cards-four',v3(cards(CARDS[:1]+[('Service opens the page','The service opens a protected page.')]+CARDS[1:])));add('v3/cards-two',v3(cards(CARDS[:2])));add('v3/cards-five',v3(cards(CARDS[:2]*2+CARDS[2:])));add('v3/cards-behind-the-text',v3(cards(first=False)))
add('v3/cards-and-a-result',v3(cards(attack_result='An attacker could gain access to the service.')));add('v3/result',v3(cards([],attack_result='An attacker could gain access to the service.',flaw_line='The service lets a request in before it checks who is making it.')))
add('v3/result-invented',v3(cards([],attack_result='An attacker encrypts every backup tape in the basement.')));add('v3/result-certain',v3(cards([],attack_result='An attacker can bypass authentication and gains access to the service.')));add('v3/result-digits',v3(cards([],attack_result='An attacker could gain access to 40 services.')));add('v3/flaw-marker',v3(cards([],flaw_line='The service lets a request in [1].')))
add('v3/card-invented',v3(cards(CARDS[:2]+[('Attacker encrypts tapes','An attacker encrypts every backup tape in the basement.')])));add('v3/card-title-certain',v3(cards(CARDS[:2]+[('Attacker bypasses authentication',CARDS[2][1])])));add('v3/card-title-of-something-else',v3(cards(CARDS[:2]+[('Burglars could empty warehouses',CARDS[2][1])])));add('v3/card-title-name',v3(cards(CARDS[:2]+[('Contoso could get in',CARDS[2][1])])))
add('v3/cards-without-rules',(lambda x:(x['input']['evidence_snapshot'].pop('derivation_policy'),x)[1])(v3(cards())));add('v3/result-words-do-not-count',v3(lambda x,s,ss,d:(cards([],flaw_line='The service lets a request in before it checks who is making it.')(x,s,ss,d)),True))
def says(source,text):
 def f(x,s,ss,d):next(q for q in s['sources'] if q['id']=='S2')['fragments'].append(frag('E28','synthetic/says',source));explain(text)(x,s,ss,d)
 return f
OPEN='An unchecked return value could allow an unauthenticated attacker to corrupt memory of the console.'
add('v3/not-checked',v3(says(OPEN,"The console doesn't check a return value, so an attacker could corrupt its memory.")));add('v3/without-a-password',v3(says(OPEN,'An attacker could corrupt the memory of the console without needing a password or help from your staff.')));add('v3/denied-by-nobody',v3(says('An attacker could corrupt memory of the console.','An attacker could not corrupt memory of the console.')))
add('v3/scene-they-can',v3(scene('You left the management','You give every teacher a login so they can print their marks. You left the management')));add('v3/scene-he-can',v3(scene('Then he could reach functions that should have remained restricted,','Then he can empty the kitchen and burn the books of the school,')));add('v3/explained-reach',v3(lambda x,s,ss,d:(next(q for q in s['sources'] if q['id']=='S2')['fragments'].append(frag('E31','CVE:/containers/cna/metrics/0#template=cna-cvss/1#cp=0:9','The attack works over the network.')),explain('An attacker reaches the system over the network.')(x,s,ss,d))))
add('v3/explained-invented-end',v3(explain('An attacker could bypass authentication and gain access to the service, potentially compromising the drawings of your team.')));add('v3/explained-known-end',v3(explain('An attacker could bypass authentication, potentially gaining access to the service.')))
add('v3/scene-would',v3(scene('But an attacker could bypass authentication and gain','If he tried, an attacker would bypass authentication and gain')))
add('v3/scene-needs-no-password',v3(scene('But an attacker could bypass authentication and gain access to the service.',"But an attacker could bypass authentication and gain access to the service. They don't even need a username or a password for that.")))
add('v3/explained-plain-words',v3(explain('Instead of asking who somebody is, the console lets a stranger skip the login. He could get into the service.')))
add('v3/explained-before-but',v3(says('An attacker could overwrite the backup list of the console, but the attacker cannot stop the console.','An attacker could overwrite the backup list.')))
add('v3/explained-source-without',v3(says('An attacker on the network could open the backup console without valid credentials.','If somebody on the network used this flaw, an attacker could open the backup console on that system.')))
add('v3/scene-purpose',v3(scene('the login page looked like a good wall','it keeps your school safe from hackers')))
add('v3/scene-too-short',v3(setto(['what_this_means',0,'text'],SCENE.split(' But an')[0])))
general='Imagine you come to work and open the program you use every day. Xen Orchestra is what the whole team needs, and nobody thinks about it much. It simply works, and that is all you ever wanted from it. Something is wrong with it now, and that is bad news for your data and your people. You want to know what to do now, and you want to know it before your colleagues ask you the same question in the kitchen while the coffee is still running.'
add('v3/scene-without-a-word-of-the-sources',v3(setto(['what_this_means',0,'text'],general)))
for label,text in {'class-name':'Xen Orchestra contains an improper authentication vulnerability that lets attackers in [1]','nobody-in-it':'Xen Orchestra service access without authentication could follow [1]','plain':'Xen Orchestra could let an attacker bypass authentication and gain access [1]','sure':'Xen Orchestra lets an attacker bypass authentication and gain access [1]'}.items():add('v3/hook-'+label,v3(setto(['hook'],text)))
def more(section,text):
 # one more sentence in the first cited paragraph of a section, in front of its marker
 def f(x,s,ss,d):
  i=next(i for i,q in enumerate(d[section]) if q['kind']=='fact');d[section][i]['text']=d[section][i]['text'].replace(' [',' '+text+' [',1)
 return f
def part(cite):
 def f(x,s,ss,d):
  i=next(i for i,q in enumerate(d['how_attack_works']) if q['kind']=='fact');a=next(a for a in d['attributions'] if a['field']=='/how_attack_works/%d/text'%i);src=next(q for q in s['sources'] if q['id']==a['source_id'])
  if cite:g=next(q for q in src['fragments'] if q['id']==a['fragment_ids'][0]);g['text']+=' The flaw is in the Remote Login Manager.'
  more('how_attack_works','The flaw is in the Remote Login Manager.')(x,s,ss,d)
 return f
def joined(x,s,ss,d):
 i=next(i for i,q in enumerate(d['how_attack_works']) if q['kind']=='fact');a=next(a for a in d['attributions'] if a['field']=='/how_attack_works/%d/text'%i);next(q for q in next(q for q in s['sources'] if q['id']==a['source_id'])['fragments'] if q['id']==a['fragment_ids'][0])['text']+=' Vates Hub has the flaw as well.'
 more('how_attack_works','Vates Hub has the flaw as well.')(x,s,ss,d)
add('v3/product-with-its-part',v3(joined));add('v3/part-named-in-the-passage',v3(part(True)));add('v3/part-named-by-nobody',v3(part(False)))
add('v3/told-as-certain',v3(more('how_attack_works','Every attacker can bypass authentication and gains access to the service.')));add('v3/function-name',v3(more('how_attack_works','An attacker could bypass authentication in checkAccess and gain access to the service.')));add('v3/variable-name',v3(more('how_attack_works','An attacker could bypass the auth_level and gain access to the service.')))
add('v3/advice-in-the-wrong-place',v3(more('how_attack_works','Administrators should install the update of the affected service.')));add('v3/scene-certain',v3(scene('But an attacker could bypass authentication and gain','But an attacker can bypass authentication and gains')))
def lost(x,s,ss,d):next(q for q in s['sources'] if q['id']=='S2')['fragments'].append(frag('E25','synthetic/section','Workaround\nTurn the remote console off until the update is installed.'));s['article_support']['step_support']=[u for u in s['article_support']['step_support'] if u['kind']!='workaround'];without(WORK)(x,s,ss,d)
add('v3/step-lost-by-the-server',v3(lost))
add('v3/kev-action-from-another-field',v3(lambda x,s,ss,d:(d['what_to_do'].append({'kind':'fact','text':'Apply mitigations in accordance with vendor instructions. [%d]'%next(n['number'] for n in d['sources'] if n['source_id']=='S1')}),d['attributions'].append({'field':'/what_to_do/%d/text'%(len(d['what_to_do'])-1),'claim':'fix','source_id':'S1','fragment_ids':['E12'],'marker':next(n['number'] for n in d['sources'] if n['source_id']=='S1'),'support_id':None}))))
add('v3/mechanism-outside-the-frozen-passages',v3(lambda x,s,ss,d:ss.update(mechanism_origins=[{'source_id':'S2','fragment_ids':['E20']}])))
add('v3/developers-confirmed',v3(setto(['what_it_is',0,'text'],lambda t:t+' The developers have confirmed that attackers are already exploiting this weakness.')))
for k in ['fixed_versions','actor']:add('v3/unsaid-'+k,v3((lambda key:lambda x,s,ss,d:ss['omissions'].insert(0,dict(ss['omissions'][0],id='OM9',fact_key=key,topic='x')))(k)))
def record(**more):
 def f(x,s,ss,d):
  g=s['bulletin_group'];src=next(q for q in s['sources'] if q['id']=='S5');cve=g['cves'][0];src['role']='vendor_advisory';src['url']=m.cna_url(cve);src['vendor_bulletin']=dict(copy.deepcopy(next(q for q in s['sources'] if q['id']=='S2')['vendor_bulletin']),final_url=src['url']);src['origin'].update(registry_entry='cve-program',independence_group='adobe');src['cna_record']=dict({'cve':cve,'org_id':next(o['org_id'] for o in m.CNA['owners'] if 'Adobe' in o['vendor_names']),'short_name':'adobe','date_updated':'2026-12-01T00:00:00Z'},**more)
 return f
for value in ['c2-story-derivation/1','c2-story-derivation/2','c2-story-derivation/3',None]:
 x=v3();x['input']['evidence_snapshot']['derivation_policy']=value;add('v3/marker/'+str(value),x)
for k,v in {'plain':{},'foreign-cve':{'cve':'CVE-2026-99999'},'second-cve':{'cve':'CVE-2026-12346'},'third-party':{'org_id':'8254265b-2729-46b6-b9e3-3dfca2d5bfca'},'shape':{'org_id':'adobe'}}.items():add('record/'+k,v3(record(**v)))
# The sentences themselves, word for word, over every kind of frozen fact.
C=m.R['conditions']['source'];lines=[]
def sentences(label,**change):
 x=v3();s=x['input']['evidence_snapshot'];record(date_published=change.get('published','2026-11-30'),**({'same_vulnerability':change['same']} if 'same' in change else {}))(x,s,s['story_support'],x['result']['document']);src=next(q for q in s['sources'] if q['id']=='S5')
 src['fragments']+=[frag('E300','CVE:/containers/cna/affected#template=cna-affected/1#cp=0:9','Xen Orchestra: affected before 6.9.2.'),frag('E301','CVE:/containers/cna/metrics/0/cvssV3_1/vectorString#template=cna-cvss/1#cp=0:9',' '.join([C['AV'][change.get('AV','N')],C['PR'][change.get('PR','N')],C['UI'][change.get('UI','N')]]))]
 kev=s['sources'][0];kev['fragments'].append(frag('E15','research.payload.cisa_original.dateAdded#cp=0:10',change.get('listed','2026-12-03')))
 if 'kev' in change:kev['fragments'].append(frag('E16','research.payload.cisa_original.shortDescription#cp=0:9',change['kev']))
 if 'due' in change:next(f for f in kev['fragments'] if f['id']=='E12')['text']=change['due']
 t=s['scope']['target'];t.update(change.get('target',{}));s['story_support']['product']=change.get('product',s['story_support']['product'])
 for r,f in zip(s['article_support']['affected_rows'],change.get('fixed',[])):
  r['fixed']=f
  if 'part' in change:r['component']=change['part']
 s['article_support']['affected_rows']=s['article_support']['affected_rows'][:change.get('rows',9)]
 for i,(k,v) in enumerate(change.get('steps',[])):s['article_support']['step_support'].append({'id':'ST%d'%(i+3),'kind':k,'text':v,'source_id':'S2','fragment_ids':['E22']})
 lines.append((label,s))
sentences('all');sentences('one-release',rows=1);sentences('list',rows=1,fixed=['2.11.3, 2.10.12, 2.9.17']);sentences('no-number',rows=1,fixed=['Migrate to a fixed release']);sentences('past',due='2026-12-01');sentences('no-date',due='soon');sentences('second-number',same={'cve':'CVE-2026-82384','releases':['6.1.5','6.1.6']})
for av in 'NALP':
 for ui in 'NR':
  for pr in 'NLH':sentences('needs-'+av+pr+ui,AV=av,PR=pr,UI=ui)
for label,day,listed in [('same-day','2026-12-03','2026-12-03'),('after','2026-12-05','2026-12-03'),('one-day','2026-12-02','2026-12-03'),('months','2025-05-22','2026-12-01'),('years','2023-10-10','2026-12-01'),('future','2027-01-01','2026-12-03')]:sentences('days-'+label,published=day,listed=listed)
sentences('vendor-in-product',target={'vendor':'Argo Project','product':'Argo CD'},product='Argo CD');sentences('digits',target={'vendor':'F5','product':'BIG-IP'},product='BIG-IP')
sentences('announced',rows=2,fixed=['6.9.2','upcoming 6.10.1']);sentences('only-announced',rows=1,fixed=['upcoming 6.9.2']);sentences('moved',rows=2,fixed=['6.9.2','Migrate to a fixed release.']);sentences('moved-or-component',rows=2,fixed=['6.9.2','Migrate to a fixed release.'],steps=[('note','Updating the scanner does not require a software upgrade.'),('howto','To update the scanner, run update.')]);sentences('other-product',rows=1,fixed=['6.9.2'],part='Hub');sentences('setting',kev='Vates Xen Orchestra lets a guest in when the non-default XO_ALLOW_GUEST_LOGIN setting is enabled. More words.');sentences('build-names',rows=2,fixed=['14.1-73.37','13.1-64.23'],part='Orchestra');sentences('two-parts',rows=2,fixed=['14.1-73.37','13.1-64.23'])
sentences('layout',steps=[('workaround','Until then, do this:\nClose the port rotation-time[1].\nWatch the log at https://example.org/a.b.'),('workaround','Turn it off with the following CLI command:\nconfig system ibe\nset status disable\nend\nAlternatively:\n- Block POST requests\n- Or limit access'),('condition','Remote access is configured. A certificate is needed.'),
 ('condition','SSL VPN\nwebvpn\nenable'),('fix','6.9.2 and later\n6.10.1 and later'),('pending','More fixes will be added.'),('note','*Release 6.9.2 was updated.'),('howto','To upgrade, do the following:\nRun upgrade.\nWait.'),('ioc','IPs:'),('more','Disable HTTP.'),('advice','Restrict access.\nDisable HTTP.\nMonitor logs.'),('check','Audit the file, as shown in the following example:')])
def kernel(s):
 k=s['sources'][0]['fragments'];k+=[frag('E16','research.payload.cisa_original.notes','This vulnerability affects an open-source component that could be used by different products.')];next(q for q in s['sources'] if q['id']=='S5')['fragments'].append(frag('E302','CVE:/containers/cna/affected#template=cna-affected/1#cp=10:60','Xen Orchestra: fixed in the source code, listed by commit.'))
sentences('more-kinds',rows=0,steps=[('settings','SSL VPN\nwebvpn'),('unaffected','Hosted versions have already been patched.'),('mitigation','Close the port.'),('mitigation','Watch the log.'),('eol','Release 5 is end-of-life.'),('unfixed','Xen Orchestra: affected 5.0 through 5.9.'),('recovery','Recovery'),('fix','6.9.2\n6.10.1'),('fix','Install 6.10.1 on clusters, too.')])
sentences('one-part',rows=0,steps=[('record','Vates Xen Orchestra Backup Portal: affected 6.0.0 through 6.9.2.')]);sentences('disagree',rows=0,steps=[('record','Xen Orchestra: affected 6.0.0 through 6.9.2.'),('fix','Users are recommended to upgrade to version 6.9.2 onwards.'),('version','To determine which version is running, open the About page.'),('unaffected','XO 7.4 Not affected Not Applicable\nXO 7.2 Not affected Not Applicable')]);sentences('round3',rows=0,steps=[('done','Vates has patched the hosted service.'),('recovery_step','Rebuild the host.\nRotate all keys.'),('advice','Install the release from https://support.vates.example/a/b1 now.\nCompare the checksum:\nsha1: 0123456789abcdef0123456789abcdef01234567'),('check','The following entries were seen in the log:\nPOST /x')]);sentences('withdrawn',rows=0,steps=[('withdrawn','The project does not expect to create a release fixing this.')]);sentences('record-only',rows=0,steps=[('record','Xen Orchestra: affected before 6.9.2; fixed in 6.9.2.')]);sentences('nothing',rows=0)
sentences('wrapped',steps=[('advice','Since data may have been taken from the database, we recommend that\nthe credentials of all managed devices behind this console be urgently\nchanged.')])
def second_flaw(label,first,second,due):
 sentences(label);s=lines[-1][1];a=s['sources'][0]
 for f in a['fragments']:
  if 'shortDescription' in f['locator']:f['text']=first
 b=copy.deepcopy(a);b['id']='S9'
 for f in b['fragments']:
  f['id']='F'+f['id']
  if 'cveID' in f['locator']:f['text']='CVE-2026-12346'
  if 'shortDescription' in f['locator']:f['text']=second
  if 'dueDate' in f['locator']:f['text']=due
 s['sources'].append(b)
low='An authenticated administrator could read a setting.';high='An unauthenticated attacker could execute arbitrary code on the system.'
if not any('shortDescription' in f['locator'] for f in base['input']['evidence_snapshot']['sources'][0]['fragments']):base['input']['evidence_snapshot']['sources'][0]['fragments'].append(frag('E17','research.payload.cisa_original.shortDescription#cp=0:9','x'))
second_flaw('two-flaws',low,high,'2026-12-09');second_flaw('two-deadlines',high,low,'2026-12-20')
sentences('commit');kernel(lines[-1][1]);sentences('steps',steps=[('affected','Xen Orchestra 6.9 and earlier, if the console is public.'),('fix','Upgrade to 6.10.1, as described in the Fixed Software ["#fs"] section of this advisory.'),('fix','Vates has released software updates that address this vulnerability.'),('no_workaround','None.'),('record','Xen Orchestra: affected before 6.9.2.'),('advice','Renew all keys.\n\n  Restart   the host.'),('builds','10.0.17763.9623:Security Update:https://support.microsoft.com/help/5134640\n16.0.14334.21048:Security Update:https://docs.microsoft.com/en-us/x\n10.0.26100.10185:Security Hotpatch Update:https://support.microsoft.com/help/5135659\nnothing')])
# owner 25.12: an article without "How the attack works" is none, and 300 words are enough
def without_attack(x,s,ss,d):d['how_attack_works']=[];d['attributions']=[a for a in d['attributions'] if not a['field'].startswith('/how_attack_works/')];d['fact_bindings']=[b for b in d['fact_bindings'] if not b['field'].startswith('/how_attack_works/')]
def words(d):return sum(len(m.STORY.words(v['text'] if isinstance(v,dict) else v)) for k in ('what_it_is','what_happened','how_attack_works','what_this_means','what_to_do','unknowns') for v in d[k])+len(m.STORY.words(d['hook']))
def sized(n):
 def f(x,s,ss,d):
  # the explainer loses or gets words until the article has exactly n
  p=d['what_it_is'][0];w=['a']*max(0,n-words(d));p['text']=p['text'].rstrip('.')+' '+' '.join(w)+'.' if w else p['text']
  while words(d)>n:p['text']=p['text'].rstrip('.').rsplit(' ',1)[0]+'.'
 return f
add('v3/without-the-attack',v3(without_attack))
for n in (299,300):
 for flag in (False,True):
  def f(x,s,ss,d,n=n,flag=flag):
   sized(n)(x,s,ss,d);d.pop('flags',None)
   if flag:d['flags']=['SHORT_ON_FACTS']
  add('v3/%d-words%s'%(n,'-marked' if flag else ''),v3(f,True))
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
want={'MECHANISM_MISSING':['v3/without-the-attack'],'STORY_LENGTH':['v3/299-words','v3/300-words-marked'],'PASS':['v3/299-words-marked','v3/300-words','v3/plain','v3/cards','v3/cards-four','v3/result','v3/result-words-do-not-count','v3/short-with-flag','v3/other-wording','v3/hook-plain','v3/unsaid-actor','v3/protocol-name-of-the-source','v3/module-name-of-the-source','v3/scene-without-a-word-of-the-sources','v3/role-name-of-the-source','v3/explained','v3/aside-word','v3/aside-dash','v3/scene-one-of-your','v3/scene-workplace-in-a-claim','v3/not-checked','v3/without-a-password','v3/scene-purpose','v3/scene-they-can','v3/explained-reach','v3/part-named-in-the-passage','v3/product-with-its-part','v3/explained-known-end','v3/scene-would','v3/scene-needs-no-password','v3/explained-plain-words','v3/explained-before-but','v3/explained-source-without'],'EXPLAINER_FACT':['v3/explained-invented','v3/aside-claim','v3/denied-by-nobody','v3/explained-invented-end'],'HEDGE_DROPPED':['v3/explained-certain','v3/hook-sure','v3/told-as-certain','v3/scene-certain'],'CODE_NAME_IN_PROSE':['v3/function-name','v3/variable-name'],'ADVICE_MISPLACED':['v3/advice-in-the-wrong-place'],'VENDOR_STEP_LOST':['v3/step-lost-by-the-server'],'ACTION_STEP_MISSING':['v3/workaround-missing','v3/check-missing','v3/deadline-missing'],'FIX_VERSIONS_MISSING':['v3/fix-missing'],'STORY_LENGTH':['v3/short-without-flag','v3/flag-on-a-full-story'],'ATTRIBUTION_ROLE':['v3/other-claim','v3/other-fragment','v3/developers-confirmed'],
 'FACT_NOT_IN_EVIDENCE':['v3/step-not-in-the-source'],'HEDGE_DROPPED':['v3/result-certain','v3/card-title-certain'],'SCENE_GENERIC':['v3/scene-other-product'],'SCENARIO_TEXT_UNSUPPORTED':['v3/scene-no-opening','v3/scene-found-something','v3/scene-invented-claim','v3/two-scenes','v3/no-scene'],'SCENARIO_LENGTH':['v3/scene-too-short'],'STYLE_HEADLINE':['v3/hook-class-name','v3/hook-nobody-in-it'],
 'INVALID_SCHEMA':['v3/cards-two','v3/cards-five','v3/cards-behind-the-text','v3/cards-and-a-result','v3/cards-without-rules','v3/marker/c2-story-derivation/2','v3/marker/c2-story-derivation/3','v3/step-kind','v3/scenario-object','v2-document-without-rules'],'SUPPORT_UNKNOWN':['v3/unsaid-fixed_versions'],'CITATION_UNSUPPORTED':['v3/mechanism-outside-the-frozen-passages'],'SOURCE_ORIGIN_INVALID':['record/plain']}
wrong={k:(named[k],v) for v,ks in want.items() for k in ks if named[k]!=v};assert not wrong,wrong
assert all(named[k]!='PASS' for k in ['v3/result-invented','v3/result-digits','v3/flaw-marker','v3/card-invented','v3/card-title-of-something-else','v3/card-title-name','v3/part-named-by-nobody','v3/scene-he-can','v3/protocol-name-of-nobody','v3/role-name-of-nobody','v3/explained-by-somebody-else','v3/setting-changed','v3/deadline-changed','v3/something-added','v3/step-of-another-source','v3/scene-digits','v3/scene-foreign-name','v3/scene-marker','v3/kev-action-from-another-field'])
p=subprocess.run(['php',str(R/'tests/content-c2-group-bridge.php')],input=''.join(json.dumps({'kind':'lines','snapshot':s})+'\n' for _,s in lines),text=True,capture_output=True,check=True)
bad=[{'id':l,'python':m.code_lines(s),'php':g} for (l,s),g in zip(lines,map(json.loads,p.stdout.splitlines()),strict=True) if g!=m.code_lines(s)];print(json.dumps({'status':'FAIL' if bad else 'PASS','sentences':len(lines),'mismatches':bad[:2]},ensure_ascii=False));assert not bad
said={l:{x['key']:x['options'][0] for x in m.code_lines(s)} for l,s in lines};A=said['all']
assert A['chronology']=='Vates published the record of CVE-2026-12345 on 30 November 2026, three days before the CISA listing.' and A['conditions']=='An attacker reaches Vates Xen Orchestra over the network and needs neither an account nor help from a user.',A
assert A['fix']=='Update Vates Xen Orchestra: the table shows the release with the fix for each version.\n{{affected_table}}' and A['ST1']=='If you cannot update yet, Vates gives this workaround: “Set "remoteConsole" to "false" in /etc/xo/config.toml and restart the server.”' and A['cisa']=='US federal agencies have until 9 December 2026 to fix CVE-2026-12345.' and A['ransomware'].startswith('Ransomware groups use CVE-2026-12345'),A
assert said['past']['cisa']=='US federal agencies had until 1 December 2026 to fix CVE-2026-12345.' and 'cisa' not in said['no-date'] and said['second-number']['also']=='Release 6.1.5 and 6.1.6 is vulnerable as well: Vates lists it under CVE-2026-82384, a second number for the same flaw.' and said['no-number']['fix'].startswith('Update Vates Xen Orchestra: the table shows the release with the fix for each version.'),said['past']
assert 'about 18 months before' in said['days-months']['chronology'] and 'more than three years before' in said['days-years']['chronology'] and 'one day before' in said['days-one-day']['chronology'] and 'chronology' not in said['days-future'] and 'two days after' in said['days-after']['chronology']
S=said['steps'];assert S['ST4']=='Vates adds about the update: “Upgrade to 6.10.1 […].”' and S['ST7']=='Affected versions in the CVE record of Vates: “Xen Orchestra: affected before 6.9.2.”' and S['ST5']=='Upgrade Vates Xen Orchestra. Vates has released updates for CVE-2026-12345 and CVE-2026-12346; its advisory says where the fixed releases are listed.' and S['ST8']=='Vates also says: “Renew all keys.\nRestart the host.”' and S['ST9']=='Vates names these updates: 10.0.17763.9623 (KB5134640), 16.0.14334.21048, 10.0.26100.10185 (hotpatch KB5135659).',S
assert said['vendor-in-product']['conditions'].startswith('An attacker reaches Argo CD over'),said['vendor-in-product']
A=said['announced'];assert A['fix'].startswith('Update Vates Xen Orchestra to 6.9.2 or later.') and A['later0'].startswith('The fix for ') and A['later0'].endswith('is not out yet: Vates has only announced release 6.10.1. Use the workaround until then.') and said['only-announced']['fix'].startswith('No fixed release of Vates Xen Orchestra is out yet.'),A
assert [m.cover_name(x) for x in ['Xen Orchestra','Internet Key Exchange (IKE) Service Extensions','Secure Firewall Adaptive Security Appliance and Threat Defense']]==['Xen Orchestra','Internet Key Exchange (IKE) Service','Secure Firewall Adaptive Security'],m.cover_name('Internet Key Exchange (IKE) Service Extensions')
two=lambda vendor,product:m.one_of({'scope':{'target':{'vendor':vendor,'product':product}},'story_support':{'product':product}})
assert two('Liferay','Portal and DXP')==['Portal','Liferay Portal','DXP','Liferay DXP'] and two('PaperCut','NG/MF')==['PaperCut NG','PaperCut MF'] and two('Vates','Xen Orchestra')==[] and two('Drupal','Drupal core')==['Drupal'],two('PaperCut','NG/MF')
assert said['setting']['setting']=='The setting this depends on, in the words of CISA: “Vates Xen Orchestra lets a guest in when the non-default XO_ALLOW_GUEST_LOGIN setting is enabled.”' and 'setting' not in said['all'],said['setting']
assert said['moved-or-component']['moved0'].endswith('or the separate update described below, which needs no new release.') and said['other-product']['fix'].startswith('Update Vates Hub to 6.9.2 or later.'),said['moved-or-component']
assert 'Migrate to a fixed release' in said['moved']['moved0'] and '14.1-73.37 or 13.1-64.23' in said['build-names']['fix'] and 'the table shows' in said['two-parts']['fix'],said['moved']
Y=said['layout'];assert Y['ST3']=='If you cannot update yet, Vates gives this workaround: “Until then, do this:”\n- Close the port rotation-time\\[1\\].\n- Watch the log at example.org/a.b.',Y['ST3']
assert Y['ST4']=='If you cannot update yet, Vates gives this workaround: “Turn it off with the following CLI command:”\n    config system ibe\n    set status disable\n    end\n“Alternatively:”\n- Block POST requests\n- Or limit access',Y['ST4']
assert Y['ST6'].endswith(':\n- SSL VPN\n    webvpn\n    enable') and Y['ST7']=='Vates adds about the update:\n- 6.9.2 and later\n- 6.10.1 and later' and Y['ST13'].endswith(':\n- Restrict access.\n- Disable HTTP.\n- Monitor logs.') and Y['ST14'].endswith('“Audit the file.”'),Y
assert said['commit']['source_fix'].startswith('Vates has put the fix into its source code. If you got the software from somebody else, such as a distribution') and 'open-source component' in said['commit']['spread'],said['commit']
K=said['more-kinds'];assert K['ST3'].startswith('The flaw is only open when one of these features is set up.') and K['ST5'].startswith('Vates has no real workaround') and K['ST6']=='Vates adds: “Watch the log.”' and K['ST9'].startswith('Vates also describes how to rebuild') and K['ST10']=='Update Vates Xen Orchestra. Vates says where the fix is:\n- 6.9.2\n- 6.10.1' and K['ST11']=='Vates adds about the update: “Install 6.10.1 on clusters, too.”',K
assert said['withdrawn']['ST3'].startswith('Do not wait for an official fix.') and said['record-only']['ST3'].startswith('Update Vates Xen Orchestra. The CVE record of Vates names the release') and 'look_up' in said['nothing'] or 'ask' in said['nothing'],said['nothing']
assert 'we recommend that the credentials of all managed devices behind this console be urgently changed.' in said['wrapped']['ST3'],said['wrapped']
Z=said['round3'];assert Z['ST3'].startswith('Vates on what is already done') and 'broken into' in Z['ST4'] and 'support.vates.example/a/b1' in Z['ST5'] and 'https:' not in Z['ST5'],Z
assert said['one-part']['parts']=='Only these parts are affected: Vates Xen Orchestra Backup Portal.' and 'parts' not in said['disagree'],said['one-part']
D=said['disagree'];assert D['disagree'].startswith('The texts of Vates disagree about 6.9.2') and D['ST5'].startswith('Check first whether your system is affected.') and D['ST6'].endswith(':\n- XO 7.4 Not affected\n- XO 7.2 Not affected') and 'disagree' not in said['all'],D
F=said['two-flaws'];assert F['flaws'].startswith('CISA lists two flaws from one advisory of Vates as exploited') and F['flaws'].endswith('begins with CVE-2026-12346.') and F['flaw:CVE-2026-12345']=='The next one is CVE-2026-12345, listed by CISA since 3 December 2026. In the words of CISA: “An authenticated administrator could read a setting.”' and F['cisa'].endswith('to fix CVE-2026-12345 and CVE-2026-12346.'),F
assert said['two-deadlines']['flaws'].endswith('begins with CVE-2026-12345.') and said['two-deadlines']['cisa'].endswith('to fix CVE-2026-12345.') and '20 December 2026' in said['two-deadlines']['cisa:CVE-2026-12346'] and 'cisa:CVE-2026-12346' not in F,said['two-deadlines']
