"""Reference checks of c2-investigation/2 (owner 25.12): a publisher's own investigation, one source, no CVE, no KEV, no table of versions.

validate_input: the frozen report belongs to a publisher of the list, nothing in it was changed after the freeze.
validate_document: the facts are literal and all of one attack, and every sentence says what its facts say: dates in the same sense,
numbers with what they count, a total only where the report has one, targets not as loot, attempts not as successes, the publisher's certainty neither stronger nor
weaker, who found it, no names of another attack."""
import datetime,hashlib,json,re
from pathlib import Path
HERE=Path(__file__).resolve().parent
P=json.loads((HERE/'investigation-policy.json').read_text(encoding='utf-8'))
T,F,D,A=P['text'],P['facts'],P['story'],P['attack']
BRIEF,SNAPSHOT,DOCUMENT='cyberdat-content-investigation-brief/1','cyberdat-content-investigation-snapshot/1','cyberdat-content-document/7'
SECTIONS=['what_it_is','what_happened','how_attack_works','what_this_means','what_to_do','unknowns']
SMALL=set(T['small'])
def _rx(p):return re.compile(re.sub(r'\\x\{([0-9a-fA-F]{4})\}',r'\\u\1',p),re.I)
RX={k:_rx(v) for k,v in T.items() if isinstance(v,str)}
GROUP_NAME,SAME_GROUP,OTHER_CASE,STATISTIC=re.compile(A['group']),_rx(A['same_group']),_rx(A['other_case']),_rx(A['statistic'])
LEVELS=[(k,_rx(v)) for k,v in T['certain']]
ABOUT=[(k,_rx(v)) for k,v in T['about']]
MOTIVES=[_rx(v) for _k,v in T['motives']]
KIND={w:i for i,g in enumerate(T['same']) for w in g}
def group_of(w):
 """What a counted word is: 0 organisations, 1 devices, 2 countries, 3 attempts, 4 people and accounts ... or None."""
 for x in (w,w[:-1] if w.endswith('s') else '',w[:-2] if w.endswith('es') else '',w[:-3]+'y' if w.endswith('ies') else ''):
  if x in KIND:return KIND[x]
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
  if 0<=now-m<=P['dates']['months_most'] and not (m==now and day>at.day):out.append(((m,day),told,since))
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
 # only a year: "Beginning in 2024", "in 2025 and 2026"
 for m in re.finditer(r'\b(?:(since |starting in |beginning in |from )|(?:in|during|throughout) )(20\d\d)(?: and (20\d\d))?\b(?![\w-])',text,re.I):
  add(1,m[2],m[2],bool(m[1]))
  if m[3]:add(1,m[3],m[3],False)
  text=cut(m)
 # "On December 8, attackers ...": a report leaves out the year when it is the present one: the last December 8 before the report
 for m in re.finditer(r'\b(since |starting (?:in |on )?|beginning (?:in |on )?|from )?(?:(?:in|on|by|around|until) )?(?:the )?(?:(early|mid|late)[ -])?(?-i:'+_M+r')(?: (\d{1,2})(?:st|nd|rd|th)?)?(?![\w’\'-])(?!,? (?:of )?20\d\d)',text,re.I):
  since,when,month,day=m.groups();lead_=re.match(r'(?:since|starting|beginning|from|in|on|by|around|until|the|early|mid|late)\b',m[0],re.I)
  if not lead_ and not day or day and int(day)>31:continue      # "a November 27 incident", but no "May" without a day or a word before it
  n=T['months'].index(month)+1;year=at.year if (n,int(day or 1))<=(at.month,at.day) else at.year-1;add(n,str(year),((when.lower()+' ') if when else day+' ' if day else '')+month+' '+str(year),bool(since),int(day or 0))
 return sorted(set(out))
_MON='('+'|'.join(T['months'])+')'
_PART={'early':1,'beginning of':1,'start of':1,'mid':2,'middle of':2,'late':3,'end of':3}
_PARTS=r'(?:\b((?i:early|mid|late|beginning of|start of|middle of|end of))[ -])?'
def moments(text,published):
 """[(year, month, day, part, senses)] of the dates a text names, each in the sense it has there: 'at' one day or month, 'start', 'end', 'from' and 'to' the ends of one period. Month, day and part are 0 when the text does not tell them."""
 at=datetime.date.fromisoformat(published[:10]);months=T['months']
 text=re.sub(r'\b(20\d\d)-(0[1-9]|1[0-2])-([0-3]\d)\b',lambda m:'%d %s %s'%(int(m[3]),months[int(m[2])-1],m[1]),text)
 text=re.sub(r'\b(Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Oct|Nov|Dec)t?\.?(?= \d)',lambda m:next(x for x in months if x.startswith(m[1])),text)
 text=re.sub(r'\b'+_MON+r' (\d{1,2})( to | and | through | until |\s?[–—-]\s?)(\d{1,2})(?=[,.;)]|$| 20\d\d)',r'\1 \2\3\1 \4',text)      # "October 10-16, 2026"
 text=re.sub(r'\b(\d{1,2})( to | and |\s?[–—-]\s?)(\d{1,2}) '+_MON+r'\b',r'\1 \4\2\3 \4',text)
 rows=[]
 for m in re.finditer(_PARTS+r'(?:\b(\d{1,2})(?:st|nd|rd|th)? (?:of )?)?\b'+_MON+r'\b(?:[ -](\d{1,2})(?:st|nd|rd|th)?(?!\d|[.,:]\d))?(?:,? (?:of )?(20\d\d)\b)?',text):
  part,day,month,after,year=m.groups();day=int(day or after or 0)
  if day>31 or month=='May' and not day and not year and not part and not re.search(r"\b(?:in|on|since|by|until|till|through|from|between|and|to|of|a|the|last|this|during|before|after)\s$",text[:m.start()],re.I):continue
  rows.append([m.start(),m.end(),int(year or 0),months.index(month)+1,day,_PART[part.lower()] if part else 0])
 for m in re.finditer(r'(?:\b((?i:early|mid|late|beginning of|start of|middle of|end of))[ -]|(?<=\s)|^)(20\d\d)\b(?![\w-]|[.,]\d)',text):
  if any(a<=m.start(2)<b for a,b,*_ in rows) or not m[1] and not re.search(r'\b(?:in|since|during|throughout|until|till|by|from|before|after|between|and|to|through|of|spring|summer|autumn|fall|winter)\s$',text[:m.start(2)],re.I):continue
  rows.append([m.start(),m.end(),int(m[2]),0,0,_PART[m[1].lower()] if m[1] else 0])
 rows.sort();out=[];first=False
 for i,(a,b,year,month,day,part) in enumerate(rows):
  before,after=text[:a],text[b:];gap=text[b:rows[i+1][0]] if i+1<len(rows) else '';joined=bool(gap and RX['date_and'].search(gap))
  if not year and joined:year=rows[i+1][2]
  if not year:year=at.year if (month,day or 1)<=(at.month,at.day) else at.year-1      # a report leaves out the year when it is the present one
  if first:senses,first={'to'},False
  elif joined and (RX['date_between'].search(before) or RX['date_to'].search(gap)):senses,first={'from'},True
  elif RX['date_since'].search(before) and not RX['date_of'].search(before):senses={'start'}      # "an incident from November 27" is one of that day
  elif RX['date_until'].search(before):senses={'end'}
  else:senses={'at'}|({'start'} if RX['date_first'].search(before) or RX['date_first_after'].search(after) else set())|({'end'} if RX['date_last'].search(before) or RX['date_last_after'].search(after) else set())
  out.append((year,month,day,part,sorted(senses)))
 return out
def _within(said,known):
 """The date of a sentence is that of a fact, told as exactly or less exactly."""
 (y,m,d,p,_s),(ky,km,kd,kp,_k)=said,known
 if y!=ky or m and m!=km or d and d!=kd:return False
 return not p or p==kp and m==km or bool(kd and m and p==min(3,(kd-1)//10+1)) or bool(km and not m and p==(km-1)//4+1)
def date_code(sentence,facts,published):
 """A date of the attack comes from a fact, in the same sense: the start of something is not the day it happened, one period not the whole time."""
 known=[moments(f,published) for f in facts]
 for x in moments(sentence,published):
  sense=next(k for k in ('start','end','from','to','at') if k in x[4])
  if any(sense in k[4] and _within(x,k) for rows in known for k in rows):continue
  if sense=='at' and x[1] and not x[2] and any(a[4]==['from'] and b[4]==['to'] and _within(x,a) and _within(x,b) for rows in known for a,b in zip(rows,rows[1:])):continue      # "in October" for "between October 10 and October 16"
  return 'DATE_NOT_IN_FACTS'
 return 'PASS'
def total_code(sentence,facts,publisher):
 """"In total" only when a fact calls this number the overall one."""
 if not RX['total_told'].search(sentence):return 'PASS'
 mine={v for v,_n,_a in _numbers(without_voices(sentence,publisher))}
 if any(RX['total_known'].search(x) and (not mine or mine&{v for v,_n,_a in _numbers(without_voices(x,publisher))}) for f in facts for x in sentences(f)):return 'PASS'
 return 'TOTAL_NOT_IN_FACTS'
def origin_line(snapshot):
 s=snapshot['sources'][0];return P['line'].replace('{publisher}',s['publisher']['name']).replace('{published}',date_text(s['published_at']))
def no_advice(snapshot):return P['no_advice'].replace('{publisher}',snapshot['sources'][0]['publisher']['name'])
def advises(heading,text):
 """What the publisher tells people to do is no deed of the attackers."""
 return bool(RX['advice_heading'].search(heading) or RX['advice_told'].search(text))
def pitch(text,publisher):
 """The publisher praises its product: no fact of a story."""
 any_=lambda v:'|'.join(map(re.escape,v))
 return bool(RX['pitch_own'].search(text) or publisher['products'] and re.search(r'(?<!\w)(?:'+any_(publisher['products'])+r')(?!\w)',text,re.I) or
             re.search(r'(?<!\w)(?:'+any_(publisher['voices'])+r')(?: \w+){0,3}? '+T['pitch']+r'\b',text,re.I))
def groups(text):
 """The groups of attackers a text names, each with the names it says are the same one: [{'UNC7005', 'STORM-2945'}, {'UNC6293'}]."""
 out=[];last=None
 for m in GROUP_NAME.finditer(text):
  if last is not None and SAME_GROUP.search(text[last:m.start()]) and len(text[last:m.start()])<=60 and not re.search(r'[.;]\s',text[last:m.start()]):out[-1].add(m[0])
  else:out.append({m[0]})
  last=m.end()
 joined=[]
 for g in out:
  same=[x for x in joined if x&g]
  for x in same:joined.remove(x);g=g|x
  joined.append(set(g))
 return joined
def attack_code(text,who):
 """Is this sentence of the report about the attack of these attackers? who: the names of its group, empty when nobody named it."""
 if OTHER_CASE.search(text):return 'OTHER_ATTACK'
 found=groups(text)
 if len(found)>1 or who and found and not found[0]&who:return 'OTHER_ATTACK'
 return 'PASS'
def group_names(attack,facts):
 """All names of the attackers this article is about: those of the attack and what the facts call the same group."""
 who=set().union(*groups(attack['who']+' . '+attack['name'])) if groups(attack['who']+' . '+attack['name']) else set()
 for _again in range(3):
  for f in facts:
   for g in groups(f):
    if g&who:who|=g
 return who
def fact_text(f):return ' '.join(p['text'] for p in f['parts'])
def voiced(text,publisher):return any(re.search(r'(?<!\w)'+re.escape(v)+r'(?!\w)(?! [A-Z])',text) for v in publisher['voices'])      # "Google Workspace" is a product, not who says it
def _numbers(text,named=''):
 """[(value, group of what is counted, about-class)]. named: a text whose names with a number ("Microsoft 365") are names, not numbers."""
 toks=[(m[0],m.start(),m.end()) for m in re.finditer(r"\d+(?:[.,]\d+)*%?|[^\W\d_]+",text)];out=[];i=0
 while i<len(toks):
  w,a,b=toks[i];v=T['number_words'].get(w.lower()) if not w[0].isdigit() else w.replace(',','').rstrip('.')
  # "C2", "UNC7017", "Storm-3429": part of a name; "Microsoft 365" when the report has exactly this name
  if v is not None and w[0].isdigit() and (re.search(r'[^\W\d_]$|[A-Z][\w]*-$',text[:a]) and not re.search(r'\b(?:mid|early|late|pre|post)-$',text[:a],re.I) or named and (n:=re.search(T['name_number'],text[:a])) and n[0]+w in named):v=None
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
def number_code(sentence,facts,publisher,named=''):
 facts=[without_voices(f,publisher) for f in facts];have=[n for f in facts for n in _numbers(f,named)]
 for v,noun,about in _numbers(without_voices(sentence,publisher),named):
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
def clauses(fact):
 """[(text, 'done' | 'tried' | None)] of a fact: what succeeded and what was only tried. "..., including two think tanks" goes on with what stands before."""
 out=[];last=None
 for c in re.split(r'[;,:]\s+|[.!?]\s+|\s(?:and|but|while|whereas|then)\s',fact):
  if not c.strip():continue
  sure=any(RX[k].search(c) for k in ('theft_told','breach_told','demand_done'))
  status='tried' if RX['attempt'].search(c) and not sure else 'done' if sure or RX['theft_done'].search(c) or RX['breach_done'].search(c) else last
  out.append((c,status));last=status
 return out
def outcome_code(sentence,facts,kind='fact'):
 """An attempt told as a success: "victims", "stole", "demanded" only when a fact says so about the same people or things."""
 if RX['demand_told'].search(sentence) and not any(RX['demand_done'].search(f) for f in facts):return 'ATTEMPT_AS_DONE'
 for m in RX['damage_told'].finditer(sentence):
  if not any(m[0].lower()[:5] in f.lower() for f in facts):return 'ATTEMPT_AS_DONE'
 if kind=='scene' or not (RX['victim_told'].search(sentence) or RX['breach_told'].search(sentence) or RX['theft_told'].search(sentence)) or RX['attempt'].search(sentence):return 'PASS'
 mine=set(stems(sentence))-{'victi','attac','inclu','organ','compa'};rows=[(len(mine&set(stems(c))),s) for f in facts for c,s in clauses(f)];best=max((n for n,_s in rows),default=0)
 if best and all(s=='tried' for n,s in rows if n==best):return 'ATTEMPT_AS_DONE'
 return 'PASS'
def known_text(snapshot,facts,attack):
 """Where the names of an article may come from: the facts of its attack, the title and the publisher. A name only another attack has is a foreign one."""
 s=snapshot['sources'][0];return ' '.join([s['title'],*s['publisher']['voices'],attack['name'],attack['who'],attack['whom'],*map(fact_text,facts)])
def sentence_code(sentence,facts,snapshot,kind='fact',cache=None):
 """facts: the literal texts this sentence rests on. kind: fact, advice (what to do: no finding, so it is not compared for certainty), scene."""
 s=snapshot['sources'][0];pub=s['publisher'];cache={} if cache is None else cache
 src=cache.setdefault('text',source_text(snapshot));line=cache.setdefault('line',word_line(snapshot))      # text: what the names may come from; an article gives known_text()
 if RX['denied'].search(sentence):return 'ACTIVE_CONTENT'
 if kind!='scene' and RX['voice'].search(sentence) or kind=='scene' and re.search(r'\b(?:our|ours|we)\b',sentence,re.I):return 'OUR_VOICE'
 if RX['code'].search(sentence):return 'CODE_NAME_IN_PROSE'
 code=names_code(sentence,src,pub)
 if code!='PASS':return code
 if copied(sentence,line,D['copied_words']):return 'SOURCE_COPIED'
 if any(m.search(sentence) and not m.search(src) for m in MOTIVES):return 'CLAIM_UNSUPPORTED'
 if not facts:
  if moments(sentence,s['published_at']):return 'DATE_NOT_IN_FACTS'
  if _numbers(without_voices(sentence,pub),src) and kind!='scene':return 'NUMBER_NOT_IN_FACTS'
  if RX['event_told'].search(sentence) or RX['theft_told'].search(sentence) or kind!='scene' and voiced(sentence,pub):return 'CLAIM_UNSUPPORTED'
  return 'PASS'
 code=number_code(sentence,facts,pub,src) if kind!='scene' else 'PASS'
 if code=='PASS':code=date_code(sentence,facts,s['published_at'])
 if code=='PASS':code=total_code(sentence,facts,pub)
 if code!='PASS':return code
 told_=RX['stolen_things'].sub(' ',sentence) if kind=='advice' and any(RX['at_risk'].search(f) for f in facts) else sentence
 denied=RX['negated'].search(sentence) and any(RX['negated'].search(f) for f in facts)      # "no evidence that identity cards were stolen"
 if not denied and RX['theft_told'].search(told_) and not any(RX['theft_done'].search(f) for f in facts):return 'TARGET_AS_STOLEN'
 if kind=='fact' and RX['breach_told'].search(sentence):
  # "290 organizations were compromised": the sentence with the 290 has to say so, not only that they were targets
  have={v for v,_n,_a in _numbers(without_voices(sentence,pub),src)};single=[x for f in facts for x in sentences(f)];counted=[f for f in single if any(v in have or w in T['vague'] and _size(v)>=T['vague'][w] for v,_n,_a in _numbers(without_voices(f,pub)) for w in have)] or facts
  if not any(RX['breach_done'].search(f) for f in counted):return 'TARGET_AS_STOLEN'
 if kind=='advice':return 'PASS'
 if not denied:
  code=outcome_code(sentence,facts,kind)
  if code!='PASS':return code
 plain=without_voices(sentence,pub)      # "Group-IB" is no group of attackers
 if RX['group_told'].search(plain) and not any(RX['group_known'].search(f) or GROUP_NAME.search(f) for f in facts):return 'CLAIM_UNSUPPORTED'      # "attackers" are not "a hacking group"
 code=certainty_code(sentence,facts,pub) if kind=='fact' else 'PASS'
 if code!='PASS':return code
 if kind!='scene' and RX['origin'].search(sentence) and RX['actor'].search(plain):
  if not any(RX['origin'].search(f) for f in facts):return 'CLAIM_UNSUPPORTED'
  if not voiced(sentence,pub):return 'NOT_ATTRIBUTED'
  known=[scopes(f) for f in facts if RX['origin'].search(f)]      # "North Korea-aligned attackers" where the report has low confidence
  if all(any(k in ('likely','possible') for k,_s in x) for x in known) and not any(r.search(sentence) for _k,r in LEVELS):return 'CERTAINTY_CHANGED'
 return 'PASS'
class Refused(ValueError):
 def __init__(self,code,field=None):super().__init__(code);self.code,self.field=code,field
def bare(text):return re.sub(r'\s*\[1\]','',text).strip()
def fields(doc):
 """[(field, kind, text)] of everything a reader sees in the article."""
 return [('/hook','fact',doc['hook']),('/cover_line','fact',doc['cover_line'])]+[('/%s/%d/text'%(s,i),p['kind'],p['text']) for s in SECTIONS for i,p in enumerate(doc[s])]+[('/in_short/%d'%i,'fact',t) for i,t in enumerate(doc.get('in_short',[]))]+([('/attack_result','fact',doc['attack_result'])] if 'attack_result' in doc else [])
def told(field,kind,text):
 """The sentences of a field that rest on facts. The line about the publisher and the date is written by code."""
 if kind=='notice':return []
 return [bare(text)] if field in ('/hook','/cover_line') or field.startswith('/in_short/') else sentences(bare(text))
SHORT=('cover_line','in_short','attack_result')      # what the page repeats in short
def story_words(doc):return sum(len(words(bare(t))) for f,_k,t in fields(doc) if f.split('/')[1] not in SHORT)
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
 inv,pub=doc['investigation'],snapshot['sources'][0]['publisher'];who=group_names(inv['attack'],[fact_text(f) for f in facts if f['role']!='advice'])
 for f in facts:
  ok(not pitch(fact_text(f),pub),'CLAIM_UNSUPPORTED');ok(f['attack']==(None if f['role']=='advice' else inv['attack']['id']),'OTHER_ATTACK')
  if f['role']!='advice':ok(attack_code(fact_text(f),who)=='PASS','OTHER_ATTACK')
  if f['role']=='when':ok(not STATISTIC.search(fact_text(f)),'EVENT_DATE_MISSING')
 story=[f['role'] for f in facts if f['role']!='advice'];ok(F['least']<=len(story) and len(facts)<=F['most'] and set(F['required'])<=set(story),'ARTICLE_EVIDENCE_INSUFFICIENT')
 texts=[fact_text(f) for f in facts];ok(len(set(texts))==len(texts))
def provenance(p,g):
 def ok(x,code='INVALID_PROVENANCE'):
  if not x:raise Refused(code,None)
 models={m['name']:m['digest'] for m in g['allowed_models']};calls=p['calls'];known=True;ti=to=dur=0;order={'plan':0,'draft':1,'verify':2,'repair':3};last=0
 ok(3<=len(calls)<=g['max_calls'] and p['parameters']==g['parameters'] and p['model']==g['allowed_models'][0]['name'] and p['fallback_reason'] is None and p['scenario']=={'path':'model','repair_failures':[]})
 for i,c in enumerate(calls):
  ok(c['index']==i+1 and c['role']==c['stage'] and ('scope' not in c or c['scope']=='/how_attack_works' and c['stage']=='repair' and i+1==len(calls)) and c['stage'] in order and order[c['stage']]>=last and c['model']==p['model'] and c['model_digest']==p['model_digest']==models[p['model']] and c['parameters']==g['parameters']);last=order[c['stage']];dur+=c['duration_ms']
  ok(c['outcome']=='ok' or 'scope' in c or c['outcome']=='invalid_json' and i+1<len(calls) and calls[i+1]['stage']==c['stage'])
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
 # who found it and when it was published: written by code, never left out
 first=doc['what_happened'][0];ok(first=={'kind':'notice','text':origin_line(snap)+' [1]'},'NOT_ATTRIBUTED','/what_happened/0/text')
 used=[p['fragment_id'] for f in doc['facts'] for p in f['parts']];ok(doc['sources']==[{'number':1,'source_id':src['id'],'fragment_ids':[f['id'] for f in src['fragments'] if f['id'] in used]}],'CITATION_NUMBERING','/sources')
 rows=fields(doc);bind={}
 for a in doc['attributions']:
  key=(a['field'],a['sentence']);ok(key not in bind and a['fact_ids'] and len(set(a['fact_ids']))==len(a['fact_ids']) and set(a['fact_ids'])<=set(facts),'CITATION_UNBOUND',a['field']);bind[key]=a['fact_ids']
 loose=bound=0;cache={'text':known_text(snap,doc['facts'],inv['attack'])};count=set()
 for field,kind,text in rows:
  sec=field.split('/')[1];allowed={'what_it_is':['explainer'],'what_this_means':['scene'],'what_happened':['notice','fact'],'what_to_do':['notice','fact']}.get(sec,['fact']);ok(kind in allowed,'INVALID_SCHEMA',field)
  if kind=='notice':
   ok(field=='/what_happened/0/text' or field=='/what_to_do/0/text' and len(doc['what_to_do'])==1 and not any(f['role']=='advice' for f in doc['facts']) and text==no_advice(snap)+' [1]','INVALID_SCHEMA',field);continue
  ok((re.findall(r'\[',text)==['['] and text.endswith(' [1]')) if kind=='fact' else '[' not in text,'CITATION_SYNTAX',field)
  for i,s in enumerate(told(field,kind,text)):
   ids=bind.get((field,i),[]);count.add((field,i));mine=[fact_text(facts[x]) for x in ids]
   code=sentence_code(s,mine,snap,'scene' if kind=='scene' else 'advice' if sec=='what_to_do' else 'fact',cache);ok(code=='PASS',code,field)
   if kind=='fact' and sec not in ('hook',*SHORT):loose+=not mine;bound+=1
   if sec in ('hook','in_short','attack_result'):ok(bool(mine),'CLAIM_UNSUPPORTED',field)
   if sec=='what_to_do' and mine:ok(any(facts[x]['role']=='advice' for x in ids),'CLAIM_UNSUPPORTED',field)
 ok(set(bind)<=count,'ATTRIBUTION_FIELD','/attributions');ok(loose<=D['unbound_most']*bound,'CLAIM_UNSUPPORTED','/attributions')
 # the part on the attack as three or four cards: the same sentences, each group under a title of its own words
 cards=[p for p in doc['how_attack_works'] if 'title' in p];ok(not cards or D['cards'][0]<=len(cards)<=D['cards'][1] and cards==doc['how_attack_works'][:len(cards)] and 'attack_result' not in doc,'INVALID_SCHEMA','/how_attack_works')
 for i,p in enumerate(cards):
  field='/how_attack_works/%d/'%i;mine=[fact_text(facts[x]) for x in dict.fromkeys(x for j in range(len(told(field+'text','fact',p['text']))) for x in bind.get((field+'text',j),[]))];title=set(stems(p['title']))
  code='CITATION_SYNTAX' if '[' in p['title'] else 'CLAIM_UNSUPPORTED' if not mine or len(title&set(stems(p['text'])))*2<len(title) else sentence_code(p['title'],mine,snap,'fact',cache);ok(code=='PASS',code,field+'title')
 for s in ('what_happened','how_attack_works','what_to_do','unknowns'):ok(not doc[s] or any((p['kind']=='fact' or s=='what_to_do') and voiced(p['text'],pub) for p in doc[s]),'NOT_ATTRIBUTED','/'+s)
 scene=doc['what_this_means'];n=len(words(scene[0]['text']));ok(len(scene)==1 and re.search(D['opening'],scene[0]['text']),'SCENARIO_TEXT_UNSUPPORTED','/what_this_means');ok(D['scene_words'][0]<=n<=D['scene_words'][1],'SCENARIO_LENGTH','/what_this_means')
 ok(D['headline'][0]<=len(bare(doc['hook']))<=D['headline'][1],'STYLE_HEADLINE','/hook');ok(len(doc['cover_line'])<=D['cover_line'] and not re.search(r'\d',bare(doc['cover_line'])),'FIELD_TEXT_INVALID','/cover_line')
 for i,t in enumerate([doc['cover']['hook'],*doc['cover']['scene_lines']]):ok(re.fullmatch(r"[^\W\d_](?:[^\W\d_]|[ ,'’()-])*",t) and names_code(t,cache['text'],pub)=='PASS','FIELD_TEXT_INVALID','/cover/hook' if i==0 else '/cover/scene_lines/%d'%(i-1))
 total=story_words(doc);flagged=D['flag'] in doc.get('flags',[]);low,high=(D['short_minimum'],D['word_count'][0]-1) if flagged else D['word_count'];ok(low<=total<=high,'STORY_LENGTH','/')
 return 'PASS'
