# c2-facts/4 review — 6 December 2026

Parent contract: `23a1089599bbb4f0a0355b62fab5dc0cd8d4704f`. Policy c2-facts/4, caps c2-caps/2, protocol 2.0. No installation, runtime configuration, job, pause or database changes.

Longest full evidence name wins before fallback name-chain/caps logic. Interior words are consumed once; a full-span binding is mandatory. Distinct aliases cannot authorize a fabricated compound name. Full names are source-bound reviewed annotations; overlapping company/product annotations in one source string additionally authorize their exact union, with original component names retained. No concatenation across fields or disjoint spans, no source URL-derived names, and no open-ended NER.

## Executed independent reference results

- 245/245 vectors match; ALL original 201 vector objects and decisions are byte-equivalent as JSON values. Changed old decisions: **none**.
- 44 new cases listed below, including all six prose fields, sentence start, markers, internal abbreviations, missing evidence, missing/partial/overlapping/wrong bindings and fabricated compounds.
- Six full-cycle prose fields and five schema-positive documents pass the fact reference. Caps list and its 130 ordinary/marker precedence checks unchanged.
- The reference below was executed and the vector file frozen BEFORE the PHP implementation changed.
- The initial authoring check exposed that a capitalized imperative immediately adjoining a name forms a name chain under the unchanged rules. New context cases use lowercase ordinary vocabulary; no scanner exception was introduced for imperatives.

## New vectors

| ID | Text / field | Reference decision | Code |
|---|---|---|---|
| P4-FIELD0 | review Microsoft Azure API Management now. · /title | PASS | — |
| P4-FIELD1 | review Microsoft Azure API Management now. · /summary | PASS | — |
| P4-FIELD2 | review Microsoft Azure API Management now. · /sections/0/body | PASS | — |
| P4-FIELD3 | review Microsoft Azure API Management now. · /sections/1/body | PASS | — |
| P4-FIELD4 | review Microsoft Azure API Management now. · /sections/2/body | PASS | — |
| P4-FIELD5 | review Microsoft Azure API Management now. · /sections/3/body | PASS | — |
| P4-START | Microsoft Azure API Management requires review. · /text | PASS | — |
| P4-SENTENCE | review it. Microsoft Azure API Management requires review. · /text | PASS | — |
| P4-ARTICLE | The Microsoft Azure API Management requires review. · /text | PASS | — |
| P4-MARKER | The product Microsoft Azure API Management requires review. · /text | PASS | — |
| P4-LOWER | review microsoft azure api management now. · /text | PASS | — |
| P4-WHITESPACE | review Microsoft / Azure / API Management now. · /text | PASS | — |
| P4-ORDER | review Microsoft Azure API Management now. · /text | PASS | — |
| P4-MISSING-FULL | review Microsoft Azure API Management now. · /text | REJECT | UNKNOWN_NAME |
| P4-MISSING-ALL | review Microsoft Azure API Management now. · /text | REJECT | UNKNOWN_NAME |
| P4-NO-BINDING | review Microsoft Azure API Management now. · /text | REJECT | UNBOUND_FACT |
| P4-SHORT-BINDING | review Microsoft Azure API Management now. · /text | REJECT | UNBOUND_FACT |
| P4-INNER-BINDINGS | review Microsoft Azure API Management now. · /text | REJECT | UNBOUND_FACT |
| P4-WRONG-ID | review Microsoft Azure API Management now. · /text | REJECT | UNBOUND_FACT |
| P4-BOUNDARY | review Microsoft Azure API ManagementX now. · /text | REJECT | UNKNOWN_NAME |
| P4-PRODUCT0-MID | review Cisco IOS XE now. · /text | PASS | — |
| P4-PRODUCT0-START | Cisco IOS XE requires review. · /text | PASS | — |
| P4-PRODUCT0-MARKER | The product Cisco IOS XE requires review. · /text | PASS | — |
| P4-PRODUCT0-ABSENT | review Cisco IOS XE now. · /text | REJECT | UNKNOWN_NAME |
| P4-PRODUCT0-UNBOUND | review Cisco IOS XE now. · /text | REJECT | UNBOUND_FACT |
| P4-PRODUCT1-MID | review Fortinet FortiOS SSL VPN now. · /text | PASS | — |
| P4-PRODUCT1-START | Fortinet FortiOS SSL VPN requires review. · /text | PASS | — |
| P4-PRODUCT1-MARKER | The product Fortinet FortiOS SSL VPN requires review. · /text | PASS | — |
| P4-PRODUCT1-ABSENT | review Fortinet FortiOS SSL VPN now. · /text | REJECT | UNKNOWN_NAME |
| P4-PRODUCT1-UNBOUND | review Fortinet FortiOS SSL VPN now. · /text | REJECT | UNBOUND_FACT |
| P4-PRODUCT2-MID | review VMware ESXi now. · /text | PASS | — |
| P4-PRODUCT2-START | VMware ESXi requires review. · /text | PASS | — |
| P4-PRODUCT2-MARKER | The product VMware ESXi requires review. · /text | PASS | — |
| P4-PRODUCT2-ABSENT | review VMware ESXi now. · /text | REJECT | UNKNOWN_NAME |
| P4-PRODUCT2-UNBOUND | review VMware ESXi now. · /text | REJECT | UNBOUND_FACT |
| P4-GLUE | review Quillstack Labs VectorGate now. · /text | REJECT | UNKNOWN_NAME |
| P4-GLUE-LOWER | review quillstack labs vectorgate now. · /text | REJECT | UNKNOWN_NAME |
| P4-GLUE-CONNECTOR | review Quillstack Labs and VectorGate now. · /text | REJECT | UNKNOWN_NAME |
| P4-GLUE-WHOLE | review Quillstack Labs VectorGate now. · /text | PASS | — |
| P4-SEPARATE | review Quillstack Labs, VectorGate now. · /text | PASS | — |
| P4-CAPS-ALIAS | Use HTTP API safely. · /text | PASS | — |
| P4-CAPS-ALIAS-UNBOUND | Use HTTP API safely. · /text | REJECT | UNBOUND_FACT |
| P4-CAPS-ORDINARY | Use HTTP API safely. · /text | PASS | — |
| P4-PREFIX-UNKNOWN | review Quillstack Labs Unknown now. · /text | REJECT | UNKNOWN_NAME |

## Frozen evidence

- `examples.fact-cases.json` SHA256: `cfd64505a2648c449d1d3f45172033f977ad8b23ef77a771ea57bd5a950dcd20`
- `reference-facts4.py` SHA256: `49c2a8c5747b76cf52558e456e5e309ec28028b957032512f8e68f042b7ce5a3`

Hash transitions (policy changes and their dependent JCS hashes only; cycle prose and bindings unchanged):

```json
{
  "06a3cd92751d5cecb07cc7e48c829271328e843bfd61ef2027cf41478c1f023c": "554ad218580e26c0a629ee69a9dda770b422e8fd4be6dba41abc1072799eb842",
  "ef940e38d35915314d66f88e16b45f4815a01ff8adc7dc01c70a12bef5cf720f": "cc6933e8980704df3dd7c185b4b501c9220a3689a604c31f7f19504e13cd81e2",
  "4cada690197912bb3b191cd5d3b5ffca08a7b8b953388f064a0571172d92e948": "dd09db876cfd00b4f03309b197b42c8a1eb37eebfecdb037f2668686c3c5c73b"
}
```

## Reference script actually executed

Python 3.13 / Unicode 15.1. No network, runtime endpoints or database.

```python
#!/usr/bin/env python3
"""Contract-review harness, not a deployable VPS/worker validator.
Typed atom vectors exercise their declared kind; text vectors and cycle fields
independently scan candidate names and protected numerical atoms.
"""
import sys,json,re,unicodedata as U,datetime,decimal,hashlib
from pathlib import Path
assert U.unidata_version=='15.1.0', 'Pinned Unicode 15.1 is required'
W=Path(sys.argv[1]); S=W/'schemas/content-agent-c2'
caps_data=json.loads((S/'caps.json').read_text())
CAPS=set(sum((v for v in caps_data.values() if isinstance(v,list)),[]))
MARKERS={'named','called','vendor','company','product','researcher'}
CONNECTORS={'of','the','and'}
class Rejected(Exception):
 def __init__(self,code):self.code=code
def reject(code='UNSUPPORTED_FACT_FORMAT'):raise Rejected(code)
def need(ok,code='UNSUPPORTED_FACT_FORMAT'):
 if not ok:reject(code)
def fold(s):return ''.join(chr(ord(c)+32) if 'A'<=c<='Z' else c for c in s)
def norm(s):return re.sub('[ \t\r\n]+',' ',U.normalize('NFC',s)).strip()
def comparison(s):
 # Prefix normalization preserves original code-point origins even for composition.
 out='';mapping=[]
 for i in range(len(s)):
  new=U.normalize('NFC',s[:i+1]);lcp=0
  while lcp<min(len(out),len(new)) and out[lcp]==new[lcp]:lcp+=1
  start=mapping[lcp][0] if lcp<len(mapping) else i
  mapping=mapping[:lcp]+[(start,i+1)]*(len(new)-lcp);out=new
 chars=[];spans=[]
 for c,m in zip(out,mapping):
  if c in ' \t\r\n':
   if chars and chars[-1]==' ':spans[-1]=(spans[-1][0],m[1]);continue
   c=' '
  chars.append(c);spans.append(m)
 return ''.join(chars),spans
def isword(c):return c=='_' or U.category(c)[0] in 'LMN'
def tokens(s):
 out=[];i=0
 while i<len(s):
  if U.category(s[i])[0]=='L' or (s[i]=='@' and i+1<len(s) and isword(s[i+1])):
   a=i;i+=1
   while i<len(s) and isword(s[i]):i+=1
   out.append((a,i,s[a:i]))
  else:i+=1
 return out
def initial(w):return bool(w) and U.category(w[0]) in ('Lu','Lt')
def internal(w):return any(U.category(c) in ('Lu','Lt') for c in w[1:])
def sentence_start(s,a):return not s[:a].strip() or bool(re.search(r'[.!?] +$',s[:a]))
def boundary(s,a,b):return (a==0 or not isword(s[a-1])) and (b==len(s) or not isword(s[b]))
ONES=dict(zip('zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen'.split(),range(20)))
TENS=dict(zip('twenty thirty forty fifty sixty seventy eighty ninety'.split(),range(20,100,10)))
ORD=dict(zip('first second third fourth fifth sixth seventh eighth ninth tenth eleventh twelfth thirteenth fourteenth fifteenth sixteenth seventeenth eighteenth nineteenth'.split(),range(1,20)))
ORD.update(dict(zip('twentieth thirtieth fortieth fiftieth sixtieth seventieth eightieth ninetieth'.split(),range(20,100,10))))
NUMWORDS=set(ONES)|set(TENS)|set(ORD)|{'hundred','thousand','million','billion'}
def sub100(t):
 if len(t)==1 and t[0] in ONES:return ONES[t[0]]
 if len(t)==1 and t[0] in TENS:return TENS[t[0]]
 if len(t)==2 and t[0] in TENS and t[1] in ONES and 1<=ONES[t[1]]<=9:return TENS[t[0]]+ONES[t[1]]
 reject()
def sub1000(t):
 if len(t)>=2 and t[0] in ONES and 1<=ONES[t[0]]<=9 and t[1]=='hundred':
  rest=t[2:]
  if rest and rest[0]=='and':rest=rest[1:];need(bool(rest))
  return ONES[t[0]]*100+(sub100(rest) if rest else 0)
 return sub100(t)
def words_number(t):
 if len(t)==1 and t[0] in ORD:return ORD[t[0]]
 total=0;last=10**12;group=[]
 for w in t:
  if w in ('billion','million','thousand'):
   scale={'billion':10**9,'million':10**6,'thousand':1000}[w];need(scale<last and bool(group));n=sub1000(group);need(1<=n<=999);total+=n*scale;last=scale;group=[]
  else:group.append(w)
 if group:total+=sub1000(group)
 need(total<=999999999999);return total
WORD_UNITS=r'percent|USD|EUR|GBP|milliseconds?|ms|seconds?|s|minutes?|hours?|bytes?|KB|MB|GB'
def number(s):
 s=norm(s);unit='scalar'
 for p,u in [('$','USD'),('€','EUR'),('£','GBP')]:
  if s.startswith(p):unit=u;s=s[len(p):].strip();break
 for p,u in [('USD ','USD'),('EUR ','EUR'),('GBP ','GBP')]:
  if s.startswith(p):need(unit=='scalar');unit=u;s=s[len(p):];break
 m=re.fullmatch(r'(.+?)(?: +('+WORD_UNITS+r')| *(%))',s)
 if m:
  need(unit=='scalar');s=m[1].strip();raw=m[2] or m[3]
  unit={'%':'percent','percent':'percent','USD':'USD','EUR':'EUR','GBP':'GBP','ms':'ms','s':'s','KB':'KB','MB':'MB','GB':'GB'}.get(raw)
  if unit is None:unit='ms' if raw.startswith('millisecond') else 's' if raw.startswith('second') else 'min' if raw.startswith('minute') else 'h' if raw.startswith('hour') else 'B'
 if re.fullmatch(r'[+-]?(?:0|[1-9][0-9]*|[1-9][0-9]{0,2}(?:,[0-9]{3})+)(?:\.[0-9]+)?',s):
  need(sum(c.isdigit() for c in s)<=30);d=decimal.Decimal(s.replace(',',''));out=format(d,'f');out=out.rstrip('0').rstrip('.') if '.' in out else out
  if d==0:out='0'
 else:
  sign=-1 if s.startswith('-') else 1
  if s[:1] in '+-':s=s[1:]
  s=fold(s);ordmatch=re.fullmatch(r'([0-9]+)(st|nd|rd|th)',s)
  if ordmatch:
   n=int(ordmatch[1]);suffix='th' if n%100 in (11,12,13) else {1:'st',2:'nd',3:'rd'}.get(n%10,'th');need(ordmatch[2]==suffix);out=str(sign*n)
  else:out=str(sign*words_number(s.replace('-',' ').split()))
 return out+'|'+unit
MONTHS={fold(x):i+1 for i,x in enumerate(caps_data['months'])};MONTHS.update({fold(x[:3]):i+1 for i,x in enumerate(caps_data['months']) if x!='May'})
def date(s):
 s=fold(norm(s))
 if re.fullmatch(r'[0-9]{4}',s):need(1500<=int(s)<=2999);return 'year:'+s
 if re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}(?:t[0-9]{2}:[0-9]{2}:[0-9]{2}z)?',s):
  try:return datetime.datetime.strptime(s,'%Y-%m-%dt%H:%M:%Sz').strftime('%Y-%m-%dT%H:%M:%SZ') if 't' in s else datetime.date.fromisoformat(s).isoformat()
  except ValueError:reject()
 m=re.fullmatch(r'([a-z]+)\.? ([0-9]{1,2})(st|nd|rd|th)?[,]? ([0-9]{4})',s)
 if m:mo,day,suffix,year=m.groups()
 else:
  m=re.fullmatch(r'([0-9]{1,2})(st|nd|rd|th)? ([a-z]+)\.? ([0-9]{4})',s);need(m is not None);day,suffix,mo,year=m.groups()
 need(mo in MONTHS)
 if suffix:
  n=int(day);expect='th' if n%100 in (11,12,13) else {1:'st',2:'nd',3:'rd'}.get(n%10,'th');need(suffix==expect)
 try:return datetime.date(int(year),MONTHS[mo],int(day)).isoformat()
 except ValueError:reject()
def version(s):
 m=re.fullmatch(r'[vV]?([0-9]+(?:\.[0-9]+){1,5})([-+][A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?',norm(s));need(m is not None)
 parts=m[1].split('.');need(all((p=='0' or not p.startswith('0')) and int(p)<=999999 for p in parts));parts=[str(int(p)) for p in parts]
 while len(parts)>2 and parts[-1]=='0':parts.pop()
 return '.'.join(parts)+(m[2] or '')
def cve(s):need(re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}',s,re.I) is not None);return s.upper()
def cwe(s):need(re.fullmatch(r'CWE-[0-9]+',s,re.I|re.ASCII) is not None);return s.upper()
CANON={'number':number,'date':date,'version':version,'cve':cve,'cwe':cwe,'name':lambda s:fold(norm(s))}
def member(kind,value,ledger):
 return any(f['kind']==kind and f['canonical']==value for f in ledger)
def names(s,ledger,blocked):
 ts=tokens(s);out=[];i=0;folded=fold(s)
 aliases=sorted([(fold(norm(a)),f['id']) for f in ledger if f['kind']=='name' for a in f['aliases']],key=lambda x:(-len(x[0]),x[1]))
 def known(a,b=None):
  for alias,fid in aliases:
   e=a+len(alias)
   if folded[a:e]==alias and boundary(s,a,e) and (b is None or b==e):return e,fid
  return None
 def covered(a,b):return any(x<=a and b<=z for x,z,_,_ in blocked)
 while i<len(ts):
  a,b,w=ts[i]
  if covered(a,b):i+=1;continue
  marked=i>0 and fold(ts[i-1][2]) in MARKERS and s[ts[i-1][1]:a].isspace()
  hit=known(a)
  if hit:
   end,fid=hit;j=i+1
   while j<len(ts) and ts[j][0]<end:j+=1
   k=j
   if k<len(ts) and s[end:ts[k][0]].isspace():
    if fold(ts[k][2]) in CONNECTORS:
     k+=1
     if k>=len(ts) or not s[ts[k-1][1]:ts[k][0]].isspace():k=len(ts)
    if k<len(ts):
     following=ts[k][2]
     need(known(ts[k][0]) is None and not (initial(following) and following not in CAPS),'UNKNOWN_NAME')
   out.append((a,end,'name',fid));i=j;continue
  if w=='The' and sentence_start(s,a) and not marked and hit is None and i+1<len(ts):
   na,nb,nw=ts[i+1];gap=s[b:na]
   if gap and all(c==' ' for c in gap) and initial(nw) and nw not in CAPS:i+=1;continue
  # Exemption is overridden by a known alias or marker, never by worker flags.
  if w in CAPS and not marked and hit is None:i+=1;continue
  end=b;j=i+1;count=1
  if initial(w) and w not in CAPS:
   k=i+1
   while k<len(ts) and s[ts[k-1][1]:ts[k][0]].isspace():
    connector=fold(ts[k][2]) in CONNECTORS
    nxt=k+1 if connector else k
    if nxt>=len(ts) or (connector and not s[ts[k][1]:ts[nxt][0]].isspace()):break
    nw=ts[nxt][2]
    if not initial(nw) or nw in CAPS or covered(ts[nxt][0],ts[nxt][1]):break
    count+=1;end=ts[nxt][1];j=nxt+1;k=j
  if count>=2:
   full=known(a,end)
   need(full is not None,'UNKNOWN_NAME');out.append((a,end,'name',full[1]));i=j;continue
  if hit:
   end,fid=hit;out.append((a,end,'name',fid));i+=1
   while i<len(ts) and ts[i][0]<end:i+=1
   continue
  candidate=marked or w.startswith('@') or internal(w) or (initial(w) and not sentence_start(s,a))
  if candidate:reject('UNKNOWN_NAME')
  letters=[c for c in w if U.category(c).startswith('L')]
  ordinary=letters and all(U.category(c)=='Ll' for c in letters)
  if not ordinary and not (initial(w) and sentence_start(s,a) and not internal(w)):reject()
  i+=1
 return out
MONTH_RE='(?:January|February|March|April|May|June|July|August|September|October|November|December|Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Oct|Nov|Dec)'
PATTERNS=[
 ('cve',r'CVE-[0-9]{4}-[0-9]{4,}'),
 ('cwe',r'CWE-[0-9]+'),
 ('date',r'[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)?'),
 ('date',MONTH_RE+r'\.? [0-9]{1,2}(?:st|nd|rd|th)?,? [0-9]{4}'),
 ('date',r'[0-9]{1,2}(?:st|nd|rd|th)? '+MONTH_RE+r'\.? [0-9]{4}'),
 ('dot',r'[vV]?[0-9]+(?:\.[0-9]+){1,5}(?:[-+][A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?'),
 ('number',r'(?:[$€£]|(?:USD|EUR|GBP) )?[+-]?(?:[0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)(?:\.[0-9]+)?%?')]
def numerical(s,ledger):
 for m in re.finditer(r'\b(?:today|yesterday|tomorrow|last week|next month|several|millions|half|quarter|dozen)\b',s,re.I):
  reject()
 candidates=[]
 for kind,pat in PATTERNS:
  for m in re.finditer(pat,s,re.I):
   if boundary(s,m.start(),m.end()):
    end=m.end()
    if kind in ('number','dot'):
     unit=re.match(r' (?:'+WORD_UNITS+r')',s[end:])
     if unit and (end+len(unit[0])==len(s) or not isword(s[end+len(unit[0])])):end+=len(unit[0])
    candidates.append((m.start(),end,kind,s[m.start():end]))
 selected=[];end=-1
 for a,b,kind,raw in sorted(candidates,key=lambda x:(x[0],-(x[1]-x[0]),['cve','cwe','date','dot','number'].index(x[2]))):
  if a<end:continue
  if kind=='dot':
   cue=fold(s[:a]);kind='version' if re.search(r'\b(?:version|release) +$',cue) or raw[:1].lower()=='v' or raw.count('.')>1 else 'number'
   if not re.search(r'\b(?:version|release|cvss) +$',cue) and raw.count('.')==1:
    available=[]
    for k in ['number','version']:
     try:
      v=CANON[k](raw)
      if member(k,v,ledger):available.append(k)
     except Rejected:pass
    if len(available)>1:reject('FACT_AMBIGUOUS')
    if available:kind=available[0]
  if kind=='number' and re.fullmatch(r'[0-9]{4}',raw) and 1500<=int(raw)<=2999:kind='date'
  value=CANON[kind](raw);fs=[f for f in ledger if f['kind']==kind and f['canonical']==value];need(bool(fs),'FACT_NOT_IN_EVIDENCE');selected.append((a,b,kind,fs[0]['id']));end=b
 ts=tokens(s);i=0
 while i<len(ts):
  a,b,w=ts[i]
  if fold(w) not in NUMWORDS or any(x<=a<z for x,z,_,_ in selected):i+=1;continue
  end=b;j=i+1
  while j<len(ts):
   gap=s[ts[j-1][1]:ts[j][0]];word=fold(ts[j][2])
   if not (gap.isspace() or gap=='-'):break
   if word=='second':break
   if word=='and':
    if j+1>=len(ts) or fold(ts[j+1][2]) not in NUMWORDS:break
   elif word not in NUMWORDS:break
   end=ts[j][1];j+=1
  if j<len(ts) and fold(ts[j][2])=='percent' and s[end:ts[j][0]].isspace():end=ts[j][1];j+=1
  unit=re.match(r'(?:%| (?:'+WORD_UNITS+r'))',s[end:])
  if unit and (end+len(unit[0])==len(s) or not isword(s[end+len(unit[0])])):end+=len(unit[0]);
  while j<len(ts) and ts[j][0]<end:j+=1
  value=number(s[a:end]);fs=[f for f in ledger if f['kind']=='number' and f['canonical']==value];need(bool(fs),'FACT_NOT_IN_EVIDENCE');selected.append((a,end,'number',fs[0]['id']));i=j
 return selected
def text_check(raw,ledger,bindings=None,field='/text'):
 need(not any(U.category(c)=='Cf' or U.category(c)=='Cn' for c in raw))
 s,mapping=comparison(raw)
 protected=numerical(s,ledger)
 protected+=names(s,ledger,protected)
 # A numeric substring left outside protected atoms is not free ordinary prose.
 for i,c in enumerate(s):
  if c.isdigit() and not any(a<=i<b for a,b,_,_ in protected):reject()
 if bindings is not None:
  relevant=[b for b in bindings if b.get('field')==field]
  required=[(mapping[a][0],mapping[b-1][1],fid) for a,b,_,fid in protected]
  actual=[(b['start'],b['end'],b['fact_id']) for b in relevant]
  need(len(actual)==len(set(actual)) and sorted(actual)==sorted(required),'UNBOUND_FACT')
 return protected
def default_ledger():return json.loads((S/'examples.cycle.json').read_text())['claim_response']['job']['input']['evidence_snapshot']['fact_ledger']
def evaluate(c):
 try:
  if 'JCS' in c:
   need(json.dumps(json.loads(c['input']),sort_keys=True,separators=(',',':'))==c['JCS']);return 'PASS',None
  if 'code_points' in c:
   need(len(c['output'])==c['code_points'])
   if 'utf8_bytes' in c:need(len(c['output'].encode())==c['utf8_bytes'])
   if 'utf16_units' in c:need(len(c['output'].encode('utf-16-le'))//2==c['utf16_units'])
   return 'PASS',None
  if 'ledger_kinds' in c:need(len(set(c['ledger_kinds']))==1,'FACT_AMBIGUOUS')
  if 'evidence' in c and c['evidence']['kind']!='name':
   e=c['evidence'];need(CANON[e['kind']](c['output'])==e['canonical'],'FACT_NOT_IN_EVIDENCE')
  else:
   ledger=c.get('ledger',default_ledger())
   if 'evidence' in c:ledger=[{'id':'FV','kind':'name',**c['evidence']}]
   text_check(c['output'],ledger,c.get('bindings'),c.get('field','/text'))
  return 'PASS',None
 except Rejected as e:return 'REJECT',e.code
def main():
 data=json.loads((S/'examples.fact-cases.json').read_text());rows=[]
 for c in data['cases']+data['boundary_cases']+data.get('new_cases',[]):
  actual,code=evaluate(c);rows.append({'id':c['id'],'expected':c['expect'],'actual':actual,'code':code,'match':actual==c['expect'] and ('expected_code' not in c or code==c['expected_code'])})
 cycle=json.loads((S/'examples.cycle.json').read_text());ledger=cycle['claim_response']['job']['input']['evidence_snapshot']['fact_ledger'];doc=cycle['complete']['result']['document'];fields=[('/title',doc['title']),('/summary',doc['summary'])]+[(f'/sections/{i}/body',v['body']) for i,v in enumerate(doc['sections'])];checks=[]
 for field,t in fields:
  try:spans=text_check(t,ledger,doc['fact_bindings'],field);checks.append({'field':field,'actual':'PASS','protected_atoms':len(spans)})
  except Rejected as e:checks.append({'field':field,'actual':'REJECT','code':e.code})
 positives=[]
 for case in json.loads((S/'examples.schema-cases.json').read_text())['cases']:
  if not case['valid']:continue
  instance=case['instance'];document=instance.get('result',instance).get('document')
  if case['schema']=='document.schema.json':document=instance
  if document is None:continue
  fs=[('/title',document['title']),('/summary',document['summary'])]+[(f'/sections/{i}/body',v['body']) for i,v in enumerate(document['sections'])]
  try:
   for field,t in fs:text_check(t,ledger,document['fact_bindings'],field)
   positives.append({'id':case['id'],'actual':'PASS','fields':len(fs)})
  except Rejected as e:positives.append({'id':case['id'],'actual':'REJECT','code':e.code})
 cap_checks=[]
 for cap in sorted(CAPS):
  ordinary=text_check('The '+cap+' requires review.',ledger)
  try:text_check('The vendor '+cap+' requires review.',ledger);marked=False
  except Rejected as e:marked=e.code=='UNKNOWN_NAME'
  cap_checks.append({'entry':cap,'ordinary_pass':True,'marked_requires_evidence':marked})
 result={'Unicode':U.unidata_version,'vectors':rows,'vector_matches':sum(r['match'] for r in rows),'cycle_fields':checks,'schema_positive_documents':positives,'caps_entries':cap_checks,'FAIL':[r for r in rows if not r['match']]};print(json.dumps(result,ensure_ascii=False,indent=2));return 0 if not result['FAIL'] and all(x['actual']=='PASS' for x in checks+positives) and all(x['marked_requires_evidence'] for x in cap_checks) else 1
if __name__=='__main__':sys.exit(main())
```
