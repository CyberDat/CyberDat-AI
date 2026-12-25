"""Reference checks of c2-investigation/1 (owner 25.12): a publisher's own investigation, one source, no CVE, no KEV, no table of versions.

validate_input: the frozen report belongs to a publisher of the list, nothing in it was changed after the freeze.
validate_document: the facts are literal, the date of the events is told, and every sentence says what its facts say: numbers with what
they count, targets not as loot, the publisher's certainty neither stronger nor weaker, who found it, no foreign names."""
import datetime,hashlib,json,re
from pathlib import Path
HERE=Path(__file__).resolve().parent
P=json.loads((HERE/'investigation-policy.json').read_text(encoding='utf-8'))
T,F,E,D=P['text'],P['facts'],P['event'],P['story']
BRIEF,SNAPSHOT,DOCUMENT='cyberdat-content-investigation-brief/1','cyberdat-content-investigation-snapshot/1','cyberdat-content-document/7'
SECTIONS=['what_it_is','what_happened','how_attack_works','what_this_means','what_to_do','unknowns']
SMALL=set(T['small'])
def _rx(p):return re.compile(re.sub(r'\\x\{([0-9a-fA-F]{4})\}',r'\\u\1',p),re.I)
RX={k:_rx(v) for k,v in T.items() if isinstance(v,str)}
LEVELS=[(k,_rx(v)) for k,v in T['certain']]
ABOUT=[(k,_rx(v)) for k,v in T['about']]
MOTIVES=[_rx(v) for _k,v in T['motives']]
GROUP={w:i for i,g in enumerate(T['same']) for w in g}
def group_of(w):
 """What a counted word is: 0 organisations, 1 devices, 2 countries, 3 attempts, 4 people and accounts ... or None."""
 for x in (w,w[:-1] if w.endswith('s') else '',w[:-2] if w.endswith('es') else '',w[:-3]+'y' if w.endswith('ies') else ''):
  if x in GROUP:return GROUP[x]
 return None
def need(ok,code):
 if not ok:raise ValueError(code)
def words(text):return re.findall(r"[^\W\d_]+(?:['’][^\W\d_]+)*|\d+(?:[.,]\d+)*",text)
def stems(text):return [w.lower()[:5] for w in re.findall(r"[^\W\d_]{3,}",text) if w.lower() not in SMALL]
def split(text):
 """[(start, end)] of the sentences of a text. An abbreviation or an initial does not end one."""
 out,start=[],0
 for m in re.finditer(r'[.!?]["”’)\]]*(?=\s+["“‘(\[]?[A-Z0-9])',text):
  before=text[start:m.start()+1]
  if text[m.start()]=='.' and re.search(r'(?:\b(?:U\.S|U\.K|E\.U|e\.g|i\.e|etc|vs|No|Inc|Corp|Ltd|Co|Dr|Mr|Ms|St|approx|Fig)|\b[A-Z])\.$',before):continue
  out.append((start,m.end()));start=m.end()+re.match(r'\s*',text[m.end():]).end()
 if text[start:].strip():out.append((start,len(text.rstrip())))
 return out
def sentences(text):return [text[a:b] for a,b in split(text)]
def date_text(iso):
 d=datetime.date.fromisoformat(iso[:10]);return '%d %s %d'%(d.day,T['months'][d.month-1],d.year)
_M='('+'|'.join(T['months'])+')'
_SEASON={'spring':3,'summer':6,'autumn':9,'fall':9,'winter':12,'early':1,'mid':6,'late':10}
def dates(text,published):
 """[(place in time, told, since)] of the dates of a fact, in order; dates after the report or long before it are none. The day, the month or the part of the year as the fact has it."""
 at=datetime.date.fromisoformat(published[:10]);now=at.year*12+at.month-1;out=[]
 def add(month,year,told,since,day=0):
  m=int(year)*12+month-1
  if 0<=now-m<=E['months_most']:out.append(((m,day),told,since))
 def cut(m):return text[:m.start()]+' '*(m.end()-m.start())+text[m.end():]
 for m in re.finditer(r'\b(?:between|from) '+_M+r'(?: (20\d\d))? (?:and|to|through|until) '+_M+r' (20\d\d)\b',text,re.I):
  a,y,b,z=m.groups();a,b=a.capitalize(),b.capitalize();add(T['months'].index(a)+1,y or z,'%s %s'%(a,y or z),False);add(T['months'].index(b)+1,z,'%s %s'%(b,z),False);text=cut(m)
 lead=r'(since |starting (?:in |on )?|beginning (?:in |on )?|from )?(?:in |on )?(?:at least )?(?:as early as )?(?:the )?'
 for m in re.finditer(lead+r'\b(?:(early|mid|late)[ -])?'+_M+r'(?: (\d{1,2})(?:st|nd|rd|th)?)?,? (?:of )?(20\d\d)\b',text,re.I):
  since,when,month,day,year=m.groups();month=month.capitalize();add(T['months'].index(month)+1,year,((when.lower()+' ') if when else day+' ' if day else '')+month+' '+year,bool(since),int(day or 0));text=cut(m)
 for m in re.finditer(lead+r'\b(\d{1,2}) '+_M+r' (20\d\d)\b',text,re.I):
  since,day,month,year=m.groups();month=month.capitalize();add(T['months'].index(month)+1,year,'%s %s %s'%(day,month,year),bool(since),int(day));text=cut(m)
 for m in re.finditer(lead+r'\b(early|mid|late|spring|summer|autumn|fall|winter)[ -](?:of )?(20\d\d)\b',text,re.I):
  since,when,year=m.groups();add(_SEASON[when.lower()],year,'%s %s'%(when.lower(),year),bool(since))
 # "On December 8, attackers ...": a report leaves out the year when it is the present one: the last December 8 before the report
 for m in re.finditer(r'\b(since |starting (?:in |on )?|beginning (?:in |on )?|from )?(?:(?:in|on|by|around|until) )?(?:the )?(?:(early|mid|late)[ -])?(?-i:'+_M+r')(?: (\d{1,2})(?:st|nd|rd|th)?)?(?![\w’\'-])(?!,? (?:of )?20\d\d)',text,re.I):
  since,when,month,day=m.groups();lead_=re.match(r'(?:since|starting|beginning|from|in|on|by|around|until|the|early|mid|late)\b',m[0],re.I)
  if not lead_ or day and int(day)>31:continue
  n=T['months'].index(month)+1;year=at.year if (n,int(day or 1))<=(at.month,at.day) else at.year-1;add(n,str(year),((when.lower()+' ') if when else day+' ' if day else '')+month+' '+str(year),bool(since),int(day or 0))
 return sorted(set(out))
def event_told(facts,published):
 """The end of the line about the events, from one fact or from the first and the last one."""
 rows=[dates(f,published) for f in facts]
 if not rows or not all(rows):return []
 if len(rows)==1:
  first,last=rows[0][0],rows[0][-1]
  if len(rows[0])==1 and RX['event_before'].search(facts[0]):return ['before '+first[1]]      # "By the time we initiated our investigation in April 2026 ..."
  if first[2]:return ['since '+first[1]]
  if last[0]>first[0]:return ['between %s and %s'%(first[1],last[1])]
  return [('of ' if first[0][1] else 'from ')+first[1]]
 first,last=rows[0][0],rows[1][-1];return ['between %s and %s'%(first[1],last[1])] if last[0]>first[0] else []
def event_line(snapshot,event):
 s=snapshot['sources'][0];return E['line'].replace('{publisher}',s['publisher']['name']).replace('{published}',date_text(s['published_at'])).replace('{event}',event)
def no_advice(snapshot):return P['no_advice'].replace('{publisher}',snapshot['sources'][0]['publisher']['name'])
def advises(heading,text):
 """What the publisher tells people to do is no deed of the attackers."""
 return bool(RX['advice_heading'].search(heading) or RX['advice_told'].search(text))
def fact_text(f):return ' '.join(p['text'] for p in f['parts'])
def voiced(text,publisher):return any(re.search(r'(?<!\w)'+re.escape(v)+r'(?!\w)(?! [A-Z])',text) for v in publisher['voices'])      # "Google Workspace" is a product, not who says it
def _numbers(text):
 """[(value, group of what is counted, about-class)]"""
 toks=[(m[0],m.start(),m.end()) for m in re.finditer(r"\d+(?:[.,]\d+)*%?|[^\W\d_]+",text)];out=[];i=0
 while i<len(toks):
  w,a,b=toks[i];v=T['number_words'].get(w.lower()) if not w[0].isdigit() else w.replace(',','').rstrip('.')
  if v is None:i+=1;continue
  values=[v];j=i+1
  while j<len(toks) and toks[j][0].lower() in T['number_words'] and not toks[j][0][0].isdigit() and text[toks[j-1][2]:toks[j][1]].strip()=='':values.append(T['number_words'][toks[j][0].lower()]);j+=1
  after=[t[0].lower() for t in toks[j:j+6]];stop=re.search(r'[.;:]\s',text[toks[j-1][2]:]);lead=text[max(0,a-28):a]
  if stop:after=[t[0].lower() for t in toks[j:j+6] if t[1]<toks[j-1][2]+stop.start()+1]
  sign=re.search(r'([>~<≈])\s?\$?$',lead);about={'>':'more','<':'most'}.get(sign[1],'about') if sign else 'more' if text[toks[i][2]:toks[i][2]+1]=='+' else next((k for k,r in ABOUT if any(m.end()>=len(lead.rstrip())-(3 if re.search(r'\ban? $',lead) else 0) for m in r.finditer(lead))),None)
  out.append((' '.join(values),[x for x in after if (len(x)>2 or x in T['units']) and x not in SMALL and x not in T['number_words']],about));i=j
 return out
def _counts(a,b):
 """What two numbers count is the same thing, or one of them names nothing."""
 if not a or not b:return True
 same=lambda xs:{x[:5] for x in xs if group_of(x) is None};groups=lambda xs:{group_of(x) for x in xs}-{None}
 if group_of(a[0]) is not None:return group_of(a[0]) in groups(b)      # "200,000 people" are not "200,000 installs"
 return bool(same(a[:3])&same(b)) or bool(groups(a[:4])&groups(b))
def _size(v):
 n=1.0
 for x in v.split():
  if re.match(r'\d',x):n*=float(x.rstrip('%')) if re.fullmatch(r'\d{1,12}(?:\.\d{1,6})?%?',x) else 0
  else:n*=T['magnitude'].get(x,T['vague'].get(x,1))
 return n
def without_voices(text,publisher):return re.sub('|'.join(r'(?<!\w)'+re.escape(v)+r'(?!\w)' for v in publisher['voices']),lambda m:'X'*len(m[0]),text)
def number_code(sentence,facts,publisher):
 facts=[without_voices(f,publisher) for f in facts];have=[n for f in facts for n in _numbers(f)]
 for v,noun,about in _numbers(without_voices(sentence,publisher)):
  if re.fullmatch(r'20\d\d',v) and any(v==x for x,_n,_a in have):continue
  same=[x for x in have if x[0]==v]
  if not same and v in T['vague']:
   if any(_size(x[0])>=T['vague'][v] and _counts(noun,x[1]) for x in have):continue
  if not same:return 'NUMBER_NOT_IN_FACTS'
  same=[x for x in same if _counts(noun,x[1])]
  if not same:return 'NUMBER_OF_SOMETHING_ELSE'
  if not any(x[2]==about or {x[2],about}=={'about','almost'} for x in same):return 'NUMBER_ROUNDED'
 return 'PASS'
def scopes(text):
 """[(level, stems it speaks about)] of the uncertain parts of a fact."""
 out=[];taken=[];stated=RX['stated'].search(text)
 for k,r in LEVELS:
  for m in r.finditer(text):
   if any(a<=m.start()<b for a,b in taken) or stated and RX['generic'].match(m[0]) and not RX['stated'].search(m[0]):continue
   taken.append((m.start(),m.end()));rest=text[m.end():];cut=re.search(r'[;:]|\. ' if RX['open_end'].search(m[0]) else r'[,;:]|\. | but | although ',rest);span=rest[:cut.start()] if cut else rest
   if len(set(stems(span)))<2:span=re.split(r'[,;:]|\. ',text[:m.start()])[-1]+' '+span
   out.append((k,set(stems(span))))
 return out
def certainty_code(sentence,facts,publisher):
 mine=set(stems(re.sub('|'.join(map(re.escape,publisher['voices'])),' ',sentence)));said={k for k,r in LEVELS if r.search(sentence)};plain=set()
 for f in facts:
  if not scopes(f):plain|=set(stems(f))
 for f in facts:
  for k,scope in scopes(f):
   only=scope-plain;hit=only&mine
   if hit and len(hit)>=(1 if len(only)<3 else 2) and len(scope&mine)>=.34*len(scope) and k not in said:return 'CERTAINTY_CHANGED'
 if facts and RX['weaker'].search(sentence):
  # a "likely" of its own: it needs a fact that is as uncertain about the same thing
  doubts=[x for f in facts for x in scopes(f)];mine_=[x for x in scopes(sentence) if x[1]]
  for k,scope in mine_:
   if not any(k==j and scope&other for j,other in doubts) and not any(RX['ability'].search(f) and scope&set(stems(f)) for f in facts):return 'CERTAINTY_CHANGED'
 return 'PASS'
def names_code(sentence,source,publisher):
 free=set(T['names_free'])|set(T['months'])
 for m in re.finditer(r"(?<![\w’'-])[A-Z][\w’'&.-]*\w|(?<![\w’'-])[A-Z](?!\w)",sentence):
  head=not re.search(r'[\w,;)”"]\s*$',sentence[:m.start()]) or re.search(r'[.!?:]["”]?\s*$',sentence[:m.start()])
  for w in re.split(r"[-/&]",re.sub(r"['’]s?$",'',m[0])):
   if not w or not w[0].isupper() or w in free or w.rstrip('s') in free:continue
   if head and w[1:].islower() or head and len(w)==1:continue
   if not re.search(r'(?<!\w)'+re.escape(w.rstrip('.'))+r'(?:s|es)?(?!\w)',source) and not re.search(r'(?<!\w)'+re.escape(re.sub(r's$','',w))+r'(?!\w)',source):return 'UNKNOWN_NAME'
 return 'PASS'
def copied(sentence,source_line,run):
 w=re.findall(r'\w+',sentence.lower());return any(' %s '%' '.join(w[i:i+run]) in source_line for i in range(len(w)-run+1))
def word_line(snapshot):return ' %s '%' '.join(re.findall(r'\w+',' '.join(b['text'] for b in snapshot['sources'][0]['fragments']).lower()))
def source_text(snapshot):
 s=snapshot['sources'][0];return ' '.join([s['title'],*s['publisher']['voices'],*(b['heading']+' '+b['text'] for b in s['fragments'])])
def sentence_code(sentence,facts,snapshot,kind='fact',cache=None):
 """facts: the literal texts this sentence rests on. kind: fact, advice (what to do: no finding, so it is not compared for certainty), scene."""
 s=snapshot['sources'][0];pub=s['publisher'];cache={} if cache is None else cache
 src=cache.setdefault('text',source_text(snapshot));line=cache.setdefault('line',word_line(snapshot))
 if RX['denied'].search(sentence):return 'ACTIVE_CONTENT'
 if kind!='scene' and RX['voice'].search(sentence) or kind=='scene' and re.search(r'\b(?:our|ours|we)\b',sentence,re.I):return 'OUR_VOICE'
 if RX['code'].search(sentence):return 'CODE_NAME_IN_PROSE'
 code=names_code(sentence,src,pub)
 if code!='PASS':return code
 if copied(sentence,line,D['copied_words']):return 'SOURCE_COPIED'
 if any(m.search(sentence) and not m.search(src) for m in MOTIVES):return 'CLAIM_UNSUPPORTED'
 if not facts:
  if _numbers(without_voices(sentence,pub)) and kind!='scene':return 'NUMBER_NOT_IN_FACTS'
  if RX['event_told'].search(sentence) or RX['theft_told'].search(sentence) or kind!='scene' and voiced(sentence,pub):return 'CLAIM_UNSUPPORTED'
  return 'PASS'
 code=number_code(sentence,facts,pub) if kind!='scene' else 'PASS'
 if code!='PASS':return code
 told_=RX['stolen_things'].sub(' ',sentence) if kind=='advice' and any(RX['at_risk'].search(f) for f in facts) else sentence
 denied=RX['negated'].search(sentence) and any(RX['negated'].search(f) for f in facts)      # "no evidence that identity cards were stolen"
 if not denied and RX['theft_told'].search(told_) and not any(RX['theft_done'].search(f) for f in facts):return 'TARGET_AS_STOLEN'
 if kind=='fact' and RX['breach_told'].search(sentence):
  # "290 organizations were compromised": the sentence with the 290 has to say so, not only that they were targets
  have={v for v,_n,_a in _numbers(without_voices(sentence,pub))};single=[x for f in facts for x in sentences(f)];counted=[f for f in single if any(v in have or w in T['vague'] and _size(v)>=T['vague'][w] for v,_n,_a in _numbers(without_voices(f,pub)) for w in have)] or facts
  if not any(RX['breach_done'].search(f) for f in counted):return 'TARGET_AS_STOLEN'
 if kind=='advice':return 'PASS'
 if RX['group_told'].search(sentence) and not any(RX['group_known'].search(f) for f in facts):return 'CLAIM_UNSUPPORTED'      # "attackers" are not "a hacking group"
 code=certainty_code(sentence,facts,pub) if kind=='fact' else 'PASS'
 if code!='PASS':return code
 if kind!='scene' and RX['origin'].search(sentence) and RX['actor'].search(sentence):
  if not any(RX['origin'].search(f) for f in facts):return 'CLAIM_UNSUPPORTED'
  if not voiced(sentence,pub):return 'NOT_ATTRIBUTED'
 return 'PASS'
class Refused(ValueError):
 def __init__(self,code,field=None):super().__init__(code);self.code,self.field=code,field
def bare(text):return re.sub(r'\s*\[1\]','',text).strip()
def fields(doc):
 """[(field, kind, text)] of everything a reader sees in the article."""
 return [('/hook','fact',doc['hook']),('/cover_line','fact',doc['cover_line'])]+[('/%s/%d/text'%(s,i),p['kind'],p['text']) for s in SECTIONS for i,p in enumerate(doc[s])]
def told(field,kind,text):
 """The sentences of a field that rest on facts. The line about the publisher and the date is written by code."""
 if kind=='notice':return []
 return [bare(text)] if field in ('/hook','/cover_line') else sentences(bare(text))
def story_words(doc):return sum(len(words(bare(t))) for f,_k,t in fields(doc) if f!='/cover_line')
def subject_key(url):return 'investigation:'+hashlib.sha256(url.encode()).hexdigest()[:40]
def validate_input(input,publishers=None):
 """publishers: the list of the owner's setting; None compares with nothing but the frozen entry."""
 b,s=input['brief'],input['evidence_snapshot'];need(b['schema']==BRIEF and s['schema']==SNAPSHOT and b['topic_type']==s['topic']['type']=='investigation','INVALID_SCHEMA')
 need(s['policy']==P['policy'] and b['target']==s['scope']['target'] and b['subject']==s['topic']['title'],'INPUT_CHANGED');need(len(s['sources'])==1,'SOURCE_ORIGIN_INVALID')
 src=s['sources'][0];pub=src['publisher'];need(src['role']=='vendor_investigation' and src['content_truncated'] is False and pub['id']==s['topic']['publisher_id']==b['target']['publisher_id'],'SOURCE_ORIGIN_INVALID')
 need(src['url'].startswith(pub['article_prefix']) and src['url']==b['target']['url'] and not re.search(r'[?#%\\\s]|/\.\.?(?:/|$)',src['url']) and pub['article_prefix'].startswith('https://'),'SOURCE_URL_DENIED')
 need(src['title']==s['topic']['title'] and s['topic']['subject_key']==subject_key(src['url']),'INPUT_CHANGED')
 if publishers is not None:need(any(p==pub for p in publishers),'SOURCE_URL_DENIED')
 need([f['id'] for f in src['fragments']]==['B%d'%(i+1) for i in range(len(src['fragments']))] and hashlib.sha256('\n'.join(f['text'] for f in src['fragments']).encode()).hexdigest()==src['text_sha256'],'INPUT_CHANGED')
 text=' '.join(f['text'] for f in src['fragments']);need(sorted(set(re.findall(r'\bCVE-\d{4}-\d{4,}\b',text.upper()+' '+src['title'].upper())))==s['topic']['mentioned_cves'],'INPUT_CHANGED')
 need(b['gate']['generation_allowed'] is True and b['gate']['scope_approved'] is True,'EVIDENCE_INSUFFICIENT');return 'PASS'
def validate_facts(doc,snapshot):
 blocks={f['id']:(i,f) for i,f in enumerate(snapshot['sources'][0]['fragments'])};facts=doc['facts']
 def ok(x,code='FACT_NOT_IN_EVIDENCE'):
  if not x:raise Refused(code,'/facts')
 ok([f['id'] for f in facts]==['F%d'%(i+1) for i in range(len(facts))] and [F['roles'].index(f['role']) for f in facts]==sorted(F['roles'].index(f['role']) for f in facts))
 for f in facts:
  last=None;ok(f['role']=='advice' or not advises(blocks[f['parts'][-1]['fragment_id']][1]['heading'] if f['parts'][-1]['fragment_id'] in blocks else '',fact_text(f)))
  for p in f['parts']:
   ok(p['fragment_id'] in blocks);at,b=blocks[p['fragment_id']];t=b['text'];a,z=p['start'],p['end']
   ok(0<=a<z<=len(t) and t[a:z]==p['text'] and (a,z) in ([(0,len(t))]+split(t)))
   # one block, sentence after sentence, or the line that opens a list and its entries
   ok(last is None or (at==last[0] and a>=last[1] and not t[last[1]:a].strip()) or 0<at-last[0]<=12 and f['parts'][0]['text'].rstrip().endswith(':'));last=(at,z)
 story=[f['role'] for f in facts if f['role']!='advice'];ok(F['least']<=len(story) and len(facts)<=F['most'] and set(F['required'])<=set(story),'ARTICLE_EVIDENCE_INSUFFICIENT')
 texts=[fact_text(f) for f in facts];ok(len(set(texts))==len(texts))
def provenance(p,g):
 def ok(x,code='INVALID_PROVENANCE'):
  if not x:raise Refused(code,None)
 models={m['name']:m['digest'] for m in g['allowed_models']};calls=p['calls'];known=True;ti=to=dur=0;order={'plan':0,'draft':1,'verify':2,'repair':3};last=0
 ok(3<=len(calls)<=g['max_calls'] and p['parameters']==g['parameters'] and p['model']==g['allowed_models'][0]['name'] and p['fallback_reason'] is None and p['scenario']=={'path':'model','repair_failures':[]})
 for i,c in enumerate(calls):
  ok(c['index']==i+1 and c['role']==c['stage'] and 'scope' not in c and c['stage'] in order and order[c['stage']]>=last and c['model']==p['model'] and c['model_digest']==p['model_digest']==models[p['model']] and c['parameters']==g['parameters']);last=order[c['stage']];dur+=c['duration_ms']
  ok(c['outcome']=='ok' or c['outcome']=='invalid_json' and i+1<len(calls) and calls[i+1]['stage']==c['stage'])
  if c['tokens']['input'] is None:known=False
  else:ok(c['tokens']['input']<=g['parameters']['num_ctx'] and c['tokens']['output']<=g['parameters']['max_output_tokens']);ti+=c['tokens']['input'];to+=c['tokens']['output']
 ok({'plan','draft','verify'}<={c['stage'] for c in calls} and dur<=p['duration_ms']+1000 and p['tokens']==({'input':ti,'output':to,'unavailable_reason':None} if known else {'input':None,'output':None,'unavailable_reason':'not_reported'}))
 return 'PASS'
def validate_document(result,input):
 """'PASS' or Refused(code, field)."""
 validate_input(input);doc,snap=result['document'],input['evidence_snapshot'];src=snap['sources'][0];pub=src['publisher']
 def ok(x,code,field=None):
  if not x:raise Refused(code,field)
 inv=doc['investigation'];ok(doc['schema']==DOCUMENT and doc['topic_type']=='investigation' and {k:inv[k] for k in ('publisher','title','url','published_at')}=={'publisher':pub['name'],'title':src['title'],'url':src['url'],'published_at':src['published_at']},'TARGET_MISMATCH','/investigation')
 validate_facts(doc,snap);facts={f['id']:f for f in doc['facts']}
 for s,code in D['required_sections'].items():ok(doc[s],code,'/'+s)
 # who found it, when it was published and when it happened: written by code, never left out
 when=[facts.get(x) for x in inv['event_facts']];ok(1<=len(when)<=2 and all(f and f['role']=='when' for f in when) and inv['event'] in event_told([fact_text(f) for f in when],src['published_at']),'EVENT_DATE_MISSING','/investigation/event')
 first=doc['what_happened'][0];ok(first=={'kind':'notice','text':event_line(snap,inv['event'])+' [1]'},'EVENT_DATE_MISSING','/what_happened/0/text')
 used=[p['fragment_id'] for f in doc['facts'] for p in f['parts']];ok(doc['sources']==[{'number':1,'source_id':src['id'],'fragment_ids':[f['id'] for f in src['fragments'] if f['id'] in used]}],'CITATION_NUMBERING','/sources')
 rows=fields(doc);bind={}
 for a in doc['attributions']:
  key=(a['field'],a['sentence']);ok(key not in bind and a['fact_ids'] and len(set(a['fact_ids']))==len(a['fact_ids']) and set(a['fact_ids'])<=set(facts),'CITATION_UNBOUND',a['field']);bind[key]=a['fact_ids']
 loose=bound=0;cache={};count=set()
 for field,kind,text in rows:
  sec=field.split('/')[1];allowed={'what_it_is':['explainer'],'what_this_means':['scene'],'what_happened':['notice','fact'],'what_to_do':['notice','fact']}.get(sec,['fact']);ok(kind in allowed,'INVALID_SCHEMA',field)
  if kind=='notice':
   ok(field=='/what_happened/0/text' or field=='/what_to_do/0/text' and len(doc['what_to_do'])==1 and not any(f['role']=='advice' for f in doc['facts']) and text==no_advice(snap)+' [1]','INVALID_SCHEMA',field);continue
  ok((re.findall(r'\[',text)==['['] and text.endswith(' [1]')) if kind=='fact' else '[' not in text,'CITATION_SYNTAX',field)
  for i,s in enumerate(told(field,kind,text)):
   ids=bind.get((field,i),[]);count.add((field,i));mine=[fact_text(facts[x]) for x in ids]
   code=sentence_code(s,mine,snap,'scene' if kind=='scene' else 'advice' if sec=='what_to_do' else 'fact',cache);ok(code=='PASS',code,field)
   if kind=='fact' and sec not in ('hook','cover_line'):loose+=not mine;bound+=1
   if sec=='hook':ok(bool(mine),'CLAIM_UNSUPPORTED',field)
   if sec=='what_to_do' and mine:ok(any(facts[x]['role']=='advice' for x in ids),'CLAIM_UNSUPPORTED',field)
 ok(set(bind)<=count,'ATTRIBUTION_FIELD','/attributions');ok(loose<=D['unbound_most']*bound,'CLAIM_UNSUPPORTED','/attributions')
 for s in ('what_happened','how_attack_works','what_to_do','unknowns'):ok(not doc[s] or any((p['kind']=='fact' or s=='what_to_do') and voiced(p['text'],pub) for p in doc[s]),'NOT_ATTRIBUTED','/'+s)
 scene=doc['what_this_means'];n=len(words(scene[0]['text']));ok(len(scene)==1 and re.search(D['opening'],scene[0]['text']),'SCENARIO_TEXT_UNSUPPORTED','/what_this_means');ok(D['scene_words'][0]<=n<=D['scene_words'][1],'SCENARIO_LENGTH','/what_this_means')
 ok(D['headline'][0]<=len(bare(doc['hook']))<=D['headline'][1],'STYLE_HEADLINE','/hook');ok(len(doc['cover_line'])<=D['cover_line'] and not re.search(r'\d',bare(doc['cover_line'])),'FIELD_TEXT_INVALID','/cover_line')
 for i,t in enumerate([doc['cover']['hook'],*doc['cover']['scene_lines']]):ok(re.fullmatch(r"[^\W\d_](?:[^\W\d_]|[ ,'’()-])*",t) and names_code(t,cache['text'],pub)=='PASS','FIELD_TEXT_INVALID','/cover/hook' if i==0 else '/cover/scene_lines/%d'%(i-1))
 total=story_words(doc);flagged=D['flag'] in doc.get('flags',[]);low,high=(D['short_minimum'],D['word_count'][0]-1) if flagged else D['word_count'];ok(low<=total<=high,'STORY_LENGTH','/')
 return 'PASS'
