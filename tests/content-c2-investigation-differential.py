"""c2-investigation/2: the Python reference and PHP agree on the synthetic example, on changed copies of it and on dates; the reference refuses what it has to."""
import copy,json,pathlib,subprocess,sys
R=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(R/'schemas/content-agent-c2/v2.5'));import investigation_reference as I
F=json.loads((R/'tests/fixtures/content-c2-investigation/example.json').read_text(encoding='utf-8'));cases=[]
def add(name,change=None,want=None):
 v={'input':copy.deepcopy(F['input']),'document':copy.deepcopy(F['result']['document'])}
 if change:change(v['document'],v['input'])
 cases.append((name,v,want))
def fact(part):return next(f['id'] for f in F['result']['document']['facts'] if part in I.fact_text(f))
def say(text,part,section='how_attack_works'):
 def change(d,_i):
  k=len(d[section])-1;old=d[section][k]['text'][:-4];d[section][k]['text']=old+' '+text+' [1]';d['attributions'].append({'field':'/%s/%d/text'%(section,k),'sentence':len(I.sentences(old)),'fact_ids':[fact(part)] if part else []})
  if not part:d['attributions'].pop()
 return change
add('example',want='PASS')
def swap_fact(part):
 """The last deed becomes another sentence of the report."""
 def change(d,i):
  for b in i['evidence_snapshot']['sources'][0]['fragments']:
   for a,z in I.split(b['text']):
    if part in b['text'][a:z]:[f for f in d['facts'] if f['role']=='done'][-1].update(parts=[{'fragment_id':b['id'],'start':a,'end':z,'text':b['text'][a:z]}]);return
  raise AssertionError(part)
 return change
for text,part,want in [('The attackers stole the payroll lists of the offices.','Payroll lists','TARGET_AS_STOLEN'),('They stole 86 address books from the offices.','86 address books','PASS'),('They stole 87 address books from the offices.','86 address books','NUMBER_NOT_IN_FACTS'),
 ('About 340 people received the changed file.','340 accounting offices','NUMBER_OF_SOMETHING_ELSE'),('They reached 340 offices with the changed file.','340 accounting offices','NUMBER_ROUNDED'),('They reached almost 340 offices with the changed file.','340 accounting offices','PASS'),('They reached hundreds of offices with the changed file.','340 accounting offices','PASS'),
 ('They reached thousands of offices with the changed file.','340 accounting offices','NUMBER_NOT_IN_FACTS'),('PAPER LANTERN is a group of former call center employees, says Fernwood Labs.','low confidence','CERTAINTY_CHANGED'),('Fernwood Labs has low confidence that PAPER LANTERN is a group of former call center employees.','low confidence','PASS'),
 ('Fernwood Labs says PAPER LANTERN is likely a group of former call center employees.','low confidence','CERTAINTY_CHANGED'),('They may have stolen 86 address books from the offices.','86 address books','CERTAINTY_CHANGED'),('They stole 86 address books and sent them to Borland.','86 address books','UNKNOWN_NAME'),('We saw that they stole 86 address books.','86 address books','OUR_VOICE'),
 ('Offices in the US lost 86 address books.','86 address books',None),('They stole 86 address books for espionage.','86 address books','CLAIM_UNSUPPORTED'),('They hid the program in upd.exe on the computer.','40 minutes','CODE_NAME_IN_PROSE'),('The program waited for 40 minutes after the start of the computer before it did anything.','40 minutes','SOURCE_COPIED'),
 ('Chinese attackers stole 86 address books.','86 address books','CLAIM_UNSUPPORTED'),('An updater is a small program that fetches newer files.',None,'PASS'),('The attackers planted a second program.',None,'CLAIM_UNSUPPORTED'),('More at https://example.org/x today.',None,'ACTIVE_CONTENT'),('A flaw called CVE-2026-1234 was not used.',None,'ACTIVE_CONTENT')]:add(text,say(text,part),want)
for text,part,want in [('The attackers demanded money for the 86 address books.','86 address books','ATTEMPT_AS_DONE'),('The attackers encrypted the 86 address books.','86 address books','ATTEMPT_AS_DONE'),('COPPER KITE stole 86 address books from the offices.','86 address books','UNKNOWN_NAME'),('The program used a C2 server for the 86 address books.','86 address books',None),('Hotels in Porto lost 86 address books.','86 address books','UNKNOWN_NAME')]:add(text,say(text,part),want)
D=lambda f:lambda d,i:f(d)
for name,change,want in [('fact-of-another-attack',swap_fact('COPPER KITE stole 52'),'OTHER_ATTACK'),('fact-of-another-attack-2',swap_fact('The attackers tried to open the booking'),None),('praise',swap_fact('Fernwood Shield detects'),'CLAIM_UNSUPPORTED'),('other-id',D(lambda d:d['facts'][1].update(attack='A8')),'OTHER_ATTACK'),('advice-with-an-attack',D(lambda d:d['facts'][-1].update(attack='A1')),'OTHER_ATTACK'),]:add(name,change,want)
# a date in the sense it has in the report, a total only where the report has one
for text,part,want in [('The attackers opened the tax portal on October 7.','tax portal on October 7','PASS'),('The attackers used the tax portal from October 7.','tax portal on October 7','DATE_NOT_IN_FACTS'),('The break-in began on October 7.','tax portal on October 7','DATE_NOT_IN_FACTS'),('The attackers opened the tax portal in October.','tax portal on October 7','PASS'),
 ('The attackers opened the tax portal in September.','tax portal on October 7','DATE_NOT_IN_FACTS'),('The attackers opened the tax portal in early October 2026.','tax portal on October 7','PASS'),('The attackers opened the tax portal in late October 2026.','tax portal on October 7','DATE_NOT_IN_FACTS'),
 ('The changed file went out between October 2 and October 6.','between October 2, 2026','PASS'),('The changed file went out on October 2.','between October 2, 2026','DATE_NOT_IN_FACTS'),('The changed file went out in October.','between October 2, 2026','PASS'),('The changed file went out since October 2.','between October 2, 2026','DATE_NOT_IN_FACTS'),('This happened in October 2026.',None,'DATE_NOT_IN_FACTS'),
 ('In total, they stole 86 address books.','86 address books','TOTAL_NOT_IN_FACTS'),('They stole a total of 86 address books.','86 address books','TOTAL_NOT_IN_FACTS'),('In total, more than 1,200 computers got the program.','1,200 computers','PASS')]:add(text,say(text,part),want)
for name,change,want in [('line-changed',D(lambda d:d['what_happened'][0].update(text='Fernwood Labs says so. [1]')),'NOT_ATTRIBUTED'),('line-with-a-period',D(lambda d:d['what_happened'][0].update(text=d['what_happened'][0]['text'].replace(' [1]',' It describes events of 7 October 2026. [1]'))),'NOT_ATTRIBUTED'),
 ('no-attack',D(lambda d:d.update(how_attack_works=[])),'MECHANISM_MISSING'),('no-advice-section',D(lambda d:d.update(what_to_do=[])),'SECTION_MISSING'),('fact-text',D(lambda d:d['facts'][0]['parts'][0].update(text='x')),'FACT_NOT_IN_EVIDENCE'),('half-a-sentence',D(lambda d:d['facts'][0]['parts'][0].update(end=d['facts'][0]['parts'][0]['end']-1)),'FACT_NOT_IN_EVIDENCE'),
 ('advice-as-a-deed',D(lambda d:next(f for f in d['facts'] if f['role']=='advice').update(role='done')),'FACT_NOT_IN_EVIDENCE'),('fact-twice',D(lambda d:d['facts'].append(dict(copy.deepcopy(d['facts'][-1]),id='F%d'%(len(d['facts'])+1)))),'FACT_NOT_IN_EVIDENCE'),('unknown-fact',D(lambda d:d['attributions'][0].update(fact_ids=['F99'])),'CITATION_UNBOUND'),
 ('bound-twice',D(lambda d:d['attributions'].append(dict(d['attributions'][0]))),'CITATION_UNBOUND'),('sentence-that-is-not-there',D(lambda d:d['attributions'][0].update(sentence=30)),None),('other-link',D(lambda d:d['investigation'].update(url='https://reports.fernwood-labs.org/x/')),'TARGET_MISMATCH'),('other-publisher',D(lambda d:d['investigation'].update(publisher='Acme')),'TARGET_MISMATCH'),
 ('flag-on-a-long-story',D(lambda d:d.update(flags=['SHORT_ON_FACTS'])),'STORY_LENGTH'),('short-scene',D(lambda d:d['what_this_means'][0].update(text='Imagine you wait for LedgerDesk.')),None),('scene-opening',D(lambda d:d['what_this_means'][0].update(text=d['what_this_means'][0]['text'].replace('Imagine you','Suppose you',1))),'SCENARIO_TEXT_UNSUPPORTED'),
 ('cover-number',D(lambda d:d.update(cover_line='They took 86 books [1]')),None),('cover-hook-name',D(lambda d:d['cover'].update(hook='Attack on the Borland office')),'FIELD_TEXT_INVALID'),('long-headline',D(lambda d:d.update(hook='Attackers '*12+'[1]')),None),('no-marker',D(lambda d:d['how_attack_works'][0].update(text=d['how_attack_works'][0]['text'][:-4])),'CITATION_SYNTAX'),
 ('nobody-says-it',D(lambda d:[p.update(text=p['text'].replace('Fernwood Labs','The laboratory')) for p in d['how_attack_works']]),None),
 ('report-changed',lambda d,i:i['evidence_snapshot']['sources'][0]['fragments'][0].update(text='x'),'INPUT_CHANGED'),('second-source',lambda d,i:i['evidence_snapshot']['sources'].append(copy.deepcopy(i['evidence_snapshot']['sources'][0])),'SOURCE_ORIGIN_INVALID'),('other-address',lambda d,i:i['evidence_snapshot']['sources'][0]['publisher'].update(article_prefix='https://elsewhere.org/'),'SOURCE_URL_DENIED'),('hidden-cve',lambda d,i:i['evidence_snapshot']['topic'].update(mentioned_cves=['CVE-2026-1']),'INPUT_CHANGED')]:add(name,change,want)
# the part on the attack as cards: the same sentences under titles
def split_attack(n=3,titles=None,result=None,short=None,**more):
 def change(d,_i):
  old=[(s,next((a['fact_ids'] for a in d['attributions'] if (a['field'],a['sentence'])==('/how_attack_works/%d/text'%i,j)),[])) for i,p in enumerate(d['how_attack_works']) for j,s in enumerate(I.sentences(I.bare(p['text'])))]
  d['attributions']=[a for a in d['attributions'] if not a['field'].startswith('/how_attack_works/')];d['how_attack_works']=[];size=max(1,len(old)//n)
  for i in range(n+(len(old)>n*size)):
   part=old[i*size:(i+1)*size] if i<n else old[n*size:];one={'kind':'fact','text':' '.join(s for s,_f in part)+' [1]'};d['how_attack_works'].append(dict({'title':(titles or {}).get(i,' '.join(I.words(part[0][0])[:5]))},**one) if i<n and titles is not False else one)
   d['attributions']+=[{'field':'/how_attack_works/%d/text'%i,'sentence':j,'fact_ids':f} for j,(_s,f) in enumerate(part) if f]
  if result is not None:d['attack_result']=old[result][0]+' [1]';d['attributions']+=[{'field':'/attack_result','sentence':0,'fact_ids':old[result][1]}] if old[result][1] else []
  if short is not None:d['in_short']=[t for t,_p in short];d['attributions']+=[{'field':'/in_short/%d'%i,'sentence':0,'fact_ids':[fact(p)]} for i,(_t,p) in enumerate(short) if p]
  d.update(more)
 return change
LINES=[('Attackers stole 86 address books [1]','86 address books'),('They opened the tax portal on October 7 [1]','tax portal on October 7')]
for name,change,want in [('cards',split_attack(),None),('cards-four',split_attack(4),None),('cards-two',split_attack(2),'INVALID_SCHEMA'),('cards-foreign-title',split_attack(titles={1:'Aliens landed quietly'}),'CLAIM_UNSUPPORTED'),('cards-title-with-a-mark',split_attack(titles={0:'The attackers came [1]'}),'CITATION_SYNTAX'),('cards-and-result',split_attack(result=1),'INVALID_SCHEMA'),
 ('result-line',split_attack(titles=False,result=1),None),('in-short',split_attack(titles=False,short=LINES),'PASS'),('in-short-unbound',split_attack(titles=False,short=[LINES[0],(LINES[1][0],None)]),None),('in-short-more-stolen',split_attack(titles=False,short=[('Attackers stole 87 address books [1]','86 address books'),LINES[1]]),'NUMBER_NOT_IN_FACTS'),('in-short-no-mark',split_attack(titles=False,short=[('Attackers stole 86 address books','86 address books'),LINES[1]]),'CITATION_SYNTAX')]:add(name,change,want)
SWAPS=[('attackers','hackers'),(' stole ',' took '),('Fernwood Labs','The laboratory'),('About ',''),('more than ','almost '),(' and ',' and probably '),('LedgerDesk','LedgerPro'),(' the ',' our '),('.',', it is believed.')]
for a,b in SWAPS:
 for s in ('hook','what_happened','how_attack_works','what_this_means','what_to_do','unknowns'):
  def swap(d,_i,a=a,b=b,s=s):
   if s=='hook':d['hook']=d['hook'].replace(a,b,1)
   else:p=d[s][-1];p['text']=p['text'].replace(a,b,1)
  add('%s: %r -> %r'%(s,a,b),swap)
def py(v):
 try:return [I.validate_document({'document':v['document']},v['input']),None]
 except I.Refused as e:return [e.code,e.field]
 except ValueError as e:return [str(e),None]
TEXTS=['In early December 2026, attackers came.','Since at least October 2025 the group','between July and November 2026','from March 2026 to June 2026','On December 2, 2026 and December 3, 2026','on 17 November 2026','a late-2025 compromise','the summer of 2026','On December 8, attackers','by December 20 the last','We may see more','March through the network','December 2027 is later','In May they began','May 5, 2019','a November 27 incident at an office','Beginning in 2024 the group','in 2025 and 2026','throughout 2026','since 2019','In 2026-style']
TOLD=['In May 2026 and since June 2025','since at least May 2025, and from October 2026','in 2024','By the time we began our investigation in April 2026','between October 10-16, 2026','from 10 to 16 October 2026','October 10 to October 16','On October 12, the attackers began to send letters','The attackers began to send letters on October 12','It was first seen in late September 2026 and last seen on 2026-11-03','by December 20 the last','At the end of September and beginning of October 2026','the late-2025 intrusion','Since early 2026','In October 12 offices','a November 27 incident','We may see more','May 5, 2019','in 2025 and 2026','Windows Server 2019','until Oct. 16','an incident from November 27','They came from November 27','as recently as November 11, 2026','Zwischen „October 3“ and later','In October 3,000 computers']
PUB={'voices':['Acme Labs','Acme'],'products':['Acme Shield','C++ Guard']}
GROUPS=[('UNC7005 (aka STORM-2945) is a cluster. It is close to UNC6293.',['UNC7005']),('BREEZE COMET (formerly UNC5669) overlaps with Plump Spider',['BREEZE COMET']),('In a separate case the group used it',[]),('The attackers came back',['UNC7005']),('UNC1234 came back',['UNC7005']),('Acme helps you stop this',[]),('Acme Labs found the file',[]),('Use C++ Guard today',[]),('Require a second step at sign-in for every server',[]),('Update servers were changed by the attackers',[]),('MITRE ATT&CK, Isolated Execution: Utilize short-lived runners',[]),('Midnight Blizzard and VAPOR PANDA',[]),('Check Point Research said',[])]
AT='2026-12-14T08:00:00Z';lines=[json.dumps(v,ensure_ascii=False) for _n,v,_w in cases]+[json.dumps({'dates':t,'published':AT}) for t in TEXTS]+[json.dumps({'moments':t,'published':AT}) for t in TOLD]+[json.dumps({'text':t,'who':w,'publisher':PUB}) for t,w in GROUPS]
out=subprocess.run(['php',str(R/'tests/content-c2-investigation-bridge.php')],input='\n'.join(lines)+'\n',capture_output=True,text=True,encoding='utf-8');assert out.returncode==0,out.stderr[-800:]
got=[json.loads(x) for x in out.stdout.splitlines()];assert len(got)==len(lines),(len(got),len(lines));bad=[]
for (name,v,want),php in zip(cases,got):
 mine=py(v)
 if mine!=php or want is not None and mine[0]!=want:bad.append((name,mine,php,want))
for t,php in zip(TEXTS,got[len(cases):]):
 mine=[[list(a),b,c] for a,b,c in I.dates(t,AT)]
 if mine!=php:bad.append((t,mine,php))
at=len(cases)+len(TEXTS)
for t,php in zip(TOLD,got[at:]):
 mine=[list(x) for x in I.moments(t,AT)]
 if mine!=php:bad.append((t,mine,php))
for (t,w),php in zip(GROUPS,got[at+len(TOLD):]):
 mine=[[sorted(g) for g in I.groups(t)],I.attack_code(t,set(w)),I.pitch(t,PUB),I.advises('',t)]
 if mine!=php:bad.append((t,mine,php))
assert I.dates('In early December 2026',AT)[0][1]=='early December 2026' and I.dates('by December 20 the last',AT)[0][1]=='20 December 2025' and not I.dates('We may see more',AT) and not I.dates('May 5, 2019',AT) and not I.dates('December 2027',AT)
assert I.moments('On December 2, 2026 they came',AT)==[(2026,12,2,0,['at'])] and I.moments('Since at least October 2025',AT)==[(2025,10,0,0,['start'])] and I.moments('between October 10 and 16, 2026',AT)==[(2026,10,10,0,['from']),(2026,10,16,0,['to'])] and I.moments('On October 12, the attackers began',AT)[0][4]==['at','start'] and not I.moments('We may see more of Windows Server 2019',AT) and I.attack_code('UNC1234 came back',{'UNC7005'})=='OTHER_ATTACK' and I.advises('','Require a second step at sign-in for every server') and not I.advises('','Update servers were changed by the attackers')
print(json.dumps({'status':'FAIL' if bad else 'PASS','documents':len(cases),'dates':len(TEXTS),'moments':len(TOLD),'groups':len(GROUPS),'mismatches':bad[:8]},ensure_ascii=False));sys.exit(bool(bad))
