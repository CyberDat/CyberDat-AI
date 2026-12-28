"""Document 8: page_reference.py and page.php agree on the synthetic articles, on changed copies of them and on single sentences; what has to be refused is refused, the five checks only mark."""
import copy,hashlib,json,pathlib,subprocess,sys
R=pathlib.Path(__file__).resolve().parents[1];C=R/'schemas/content-agent-c2/v2.5';sys.path.insert(0,str(C));import page_reference as P
E=json.loads((C/'example.page.json').read_text(encoding='utf-8'));G=json.loads((C/'example.group.json').read_text(encoding='utf-8'))['input'];I=json.loads((R/'tests/fixtures/content-c2-investigation/example.json').read_text(encoding='utf-8'))['input'];cases=[]
def python(v):
 try:
  if 'snapshot' in v:t=P.source_text(v['snapshot']);return {'sha256':hashlib.sha256(t.encode()).hexdigest(),'found':P.check(v['document'],t)}
  if 'source' in v:return P.check(v['document'],v['source'])
  return P.provenance(v['provenance'],v['generation']) if 'provenance' in v else P.validate_document({'document':v['document']},v['input'])
 except ValueError as e:return str(e)
def add(name,v,want):cases.append((name,v,want))
# the five checks, sentence by sentence
S='Acme Router 8.2.1 fixes the hole. On 3 October 2026 Acme warned that the group COPPER KITE broke into 41 offices and stole passwords. Mallory Labs wrote: "nobody had to open a message or click a link". Version 22.8R2.6 is not hit. The company runs macOS and TLS. CVE-2026-1001 and CVE-2026-1002 are the two holes. Dozens of schools were hit. In a September raid they came back.'
for text,kinds in [('Acme says COPPER KITE broke into 41 offices.',[]),('Acme says COPPER KITE broke into 42 offices.',['number']),('Two holes let them in.',[]),('Nine holes let them in.',['number']),('Acme Router 8.2.1 is safe, and so is 22.8R2.6.',[]),('Acme Router 8.2.2 is safe.',['version']),('It began in October 2026.',[]),('It began on 4 October 2026.',['date']),('It began in November.',['date']),('They came back in September 2026.',[]),('They came back on 3 September.',['date']),
 ('The attackers used Mimikatz.',['name']),('The router was hit by Iron Gate.',['name','name']),('Dozens of schools were hit.',[]),('Hundreds of schools were hit.',['number']),('Your Mac runs a macOS-based program.',[]),('They broke TLS (Transport Layer Security).',[]),('They wrote “nobody had to open a message or click a link”.',[]),('They wrote “nobody ever had to open a message”.',['quote']),
 ('It said that the group copper kite broke into 41 offices and stole passwords.',['copied']),('In 2026 the flaw was used.',[]),('In 2024 the flaw was used.',['number']),('A 9.8 score.',['version']),('Branch 8.2 is hit, and so is 22.8.',[]),('Branch 8.3 is hit.',['version']),('One attacker, a first step.',[])]:
 add(text,{'document':{'what_happened':[text]},'source':S},kinds)
add('a title in big letters names nobody',{'document':{'steps':[{'title':'The Silent Loader','text':'It waits.'},{'title':'Exploit the Flaw','text':'It runs.'},{'title':'Attacker uses Mimikatz','text':'It steals.'}]},'source':S},['name'])
add('what this means is held against the source like the rest',{'document':{'what_this_means':'Nine offices of Miller in Singapore run release 8.2.2 since 4 October 2026.'},'source':S},['date','version','number','name','name'])
# the source as the journalist got it, and the synthetic articles
for name,v,inp in [('group',E['group'],G),('investigation',E['investigation'],I)]:
 add(name+' is clean',{'document':v['document'],'snapshot':inp['evidence_snapshot']},[]);add(name,{'document':v['document'],'input':inp},'PASS');add(name+' provenance',{'provenance':v['provenance'],'generation':inp['generation'],'now':1798275612},'PASS')
K=copy.deepcopy(G['evidence_snapshot']);K['sources'][0]['fragments']=[dict(K['sources'][0]['fragments'][0],text=t,locator='cisa_original.'+l+'#cp=0:9') for l,t in [('shortDescription','A hole.'),('dueDate','2026-12-28'),('requiredAction','Follow BOD 26-04.'),('knownRansomwareCampaignUse','Unknown'),('shortDescription','A  hole.')]]
add('standing fields of CISA are no source',{'document':dict(E['group']['document'],what_to_do=['Follow BOD 26-04.']),'snapshot':K},None)
def doc(name,change,want,base='group',inp=G):
 d=copy.deepcopy(E[base]['document']);change(d);add(name,{'document':d,'input':inp},want)
def text(place,value):
 def change(d):d[place]=[value,*d[place][1:]] if isinstance(d[place],list) else value
 return change
for v in ['Read <script>alert(1)</script>','See https://example.org/x now.','[here](x)','javascript:alert(1)','<img src=x>']:doc('active '+v,text('what_happened',v),'ACTIVE_CONTENT')
doc('active update',lambda d:d.update(update='See https://example.org/x'),'ACTIVE_CONTENT');doc('active row',lambda d:d['extra_rows'][0].update(fixed='<a>'),'ACTIVE_CONTENT');doc('smaller than',text('what_happened','Every release < 6.9.2 is hit.'),'PASS');doc('active mark',lambda d:d['marks'][0].update(why='<b>x</b>'),'ACTIVE_CONTENT')
doc('foreign CVE',lambda d:d.update(covered_cves=['CVE-2026-99999']),'TARGET_MISMATCH');doc('no CVE',lambda d:d.pop('covered_cves'),'TARGET_MISMATCH');doc('foreign source',lambda d:d.update(source_ids=['S9']),'CITATION_UNKNOWN');doc('investigation of a flaw',lambda d:d.update(covered_cves=['CVE-2026-1']),'TARGET_MISMATCH','investigation',I)
doc('two cards',lambda d:d.update(steps=d['steps'][:2]),'INVALID_SCHEMA');doc('cards and a red box',lambda d:d.update(attacker_gets='Everything.'),'INVALID_SCHEMA')
doc('explanation',lambda d:d.update(explanation=['A console asks who is there.','This one does not.']),'PASS');doc('no paragraph',lambda d:d.update(explanation=[]),'PASS');doc('explanation without cards',lambda d:d.update(explanation=['A console asks.'],steps=[]),'INVALID_SCHEMA');doc('active explanation',lambda d:d.update(explanation=['See https://example.org/x']),'ACTIVE_CONTENT')
add('a protocol only where a technology is explained',{'document':{'what_it_is':'It speaks LDAP.','explanation':['It speaks LDAP, JWTs and XML-RPC over TCP/IP.','It uses Mimikatz and RFC 9112 since 2019.']},'source':S},['name','number','number','name','name'])
doc('wrong number is no refusal',text('what_happened','It hit 77 offices of Nobody Inc.'),'PASS');doc('too long is no refusal',text('headline','word '*40),'PASS')
def prov(name,change,want):
 p=copy.deepcopy(E['group']['provenance']);change(p);add(name,{'provenance':p,'generation':G['generation'],'now':1798275612},want)
bad='INVALID_PROVENANCE'
def silent(p):
 none={'input':None,'output':None,'unavailable_reason':'not_reported'};p['calls'][1].update(tokens=none);p.update(tokens=none)
prov('nobody checked',lambda p:(p['calls'].pop(),p.update(tokens=p['calls'][0]['tokens'])),'PASS');prov('tokens not reported',silent,'PASS');prov('another model',lambda p:p.update(model='qwen3.8:27b'),bad);prov('another file of the model',lambda p:p.update(model_digest='sha256:'+'0'*64),bad)
prov('sum of tokens',lambda p:p['tokens'].update(input=1),bad);prov('checked first',lambda p:p['calls'].reverse(),bad);prov('written twice',lambda p:p['calls'][1].update(stage='draft'),bad);prov('longer than the job',lambda p:p.update(duration_ms=3000),bad);prov('ended before it began',lambda p:p.update(started_at='2026-12-26T09:00:13Z'),bad)
out=subprocess.run(['php',str(R/'tests/content-c2-page-bridge.php')],input=''.join(json.dumps(v,ensure_ascii=False)+'\n' for _n,v,_w in cases),capture_output=True,text=True,encoding='utf-8');assert out.returncode==0,out.stderr[-2000:]
errors=[];lines=out.stdout.splitlines();assert len(lines)==len(cases)
for (name,v,want),line in zip(cases,lines):
 mine,php=python(v),json.loads(line);found=mine['found'] if isinstance(mine,dict) else mine
 if mine!=php:errors.append([name,'python',mine,'php',php])
 if want is not None and (found if isinstance(found,str) else [x['kind'] for x in found])!=want:errors.append([name,'want',want,'got',found])
assert 'BOD' not in P.source_text(K) and 'Unknown' not in P.source_text(K) and P.source_text(K).count('A hole.')==1 and 'A  hole.' not in P.source_text(K)
print(json.dumps({'status':'FAIL' if errors else 'PASS','cases':len(cases),'errors':errors},ensure_ascii=False,indent=1));sys.exit(bool(errors))
