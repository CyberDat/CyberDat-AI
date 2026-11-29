# c2-facts/3 review — 29 November 2026

Parent: `5fd1701e694f3a1ef0840f33fe0854499cd13774`. Owner-authorized changes: protected CWE IDs; second as time unit only following a quantity, otherwise ordinal; 18 new caps exceptions; leading sentence-initial The outside the following name candidate. Unit recognition is a whole-word whitelist, never a prefix of servers/systems/sites/percentage. No installed code, configuration, database, timer, account, token or model call is involved.

## Executed results

- 201/201 fact vectors: original 114 decisions unchanged, 87 added cases. New cases also assert the exact failure code.
- 12 schema documents valid, 20 valid examples accepted, 45 invalid examples rejected, 8 cycle messages valid; all 3 JCS hashes checked.
- Cycle source/article text, fact-binding offsets and source content hashes unchanged; negotiated policy/caps IDs and dependent evidence/input/result hashes changed.
- 65 caps entries; all 130 ordinary/marker property checks pass. Caps entries that are known aliases still require evidence and binding.
- Six cycle prose fields and five schema-positive documents pass the independent reference.
- No promise of semantic truth, universal name detection or exhaustive natural-language acceptance. Human review remains mandatory.

## All added vectors

| ID | Synthetic text | Expected = computed | Code |
|---|---|---|---|
| P3-CWE01 | The weakness is CWE-22. | PASS | — |
| P3-CWE02 | The weakness is cwe-22. | PASS | — |
| P3-CWE03 | The weakness is CWE-23. | REJECT | FACT_NOT_IN_EVIDENCE |
| P3-CWE04 | The weakness is CWE-22. | REJECT | FACT_NOT_IN_EVIDENCE |
| P3-CWE05 | The weakness is CWE-22. | REJECT | UNBOUND_FACT |
| P3-CWE06 | The weakness is CWE-22. | REJECT | UNBOUND_FACT |
| P3-CWE07 | CWE-22x applies. | REJECT | UNSUPPORTED_FACT_FORMAT |
| P3-CWE08 | CWE-22_ applies. | REJECT | UNSUPPORTED_FACT_FORMAT |
| P3-CWE09 | CWE-٢٢ applies. | REJECT | UNSUPPORTED_FACT_FORMAT |
| P3-CWE10 | CWE-022 applies. | REJECT | FACT_NOT_IN_EVIDENCE |
| P3-CWE11 | CWE-022 applies. | PASS | — |
| P3-CWE12 | éCWE-22 applies. | REJECT | UNKNOWN_NAME |
| P3-SEC01 | A second issue exists. | PASS | — |
| P3-SEC02 | A second issue exists. | REJECT | FACT_NOT_IN_EVIDENCE |
| P3-SEC03 | It took 5 second. | PASS | — |
| P3-SEC04 | It took 5 seconds. | PASS | — |
| P3-SEC05 | It took 5 s. | PASS | — |
| P3-SEC06 | It took five seconds. | PASS | — |
| P3-SEC07 | It took 5 seconds. | REJECT | FACT_NOT_IN_EVIDENCE |
| P3-SEC08 | A second issue exists. | REJECT | FACT_NOT_IN_EVIDENCE |
| P3-SEC09 | It took 5 secondly. | PASS | — |
| P3-SEC10 | Several seconds passed. | REJECT | UNSUPPORTED_FACT_FORMAT |
| P3-SEC11 | The seconds passed. | PASS | — |
| P3-THE01 | The Quillstack Foundation issued an advisory. | PASS | — |
| P3-THE02 | The Quillstack Foundation issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-THE03 | The Quillstack issued an advisory. | PASS | — |
| P3-THE04 | The Quillstack issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-THE05 | Review it. The Quillstack Foundation issued an advisory. | PASS | — |
| P3-THE06 | The advisory is ready. | PASS | — |
| P3-THE07 | The SSH endpoint is ready. | PASS | — |
| P3-THE08 | The Quillstack Foundation issued an advisory. | PASS | — |
| P3-THE09 | The company The Quillstack Foundation issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-THE10 | Review The Quillstack Foundation now. | REJECT | UNKNOWN_NAME |
| P3-THE11 | the Quillstack Foundation issued an advisory. | PASS | — |
| P3-THE12 | The Quillstack Foundation issued an advisory. | REJECT | UNBOUND_FACT |
| P3-UNIT01 | The advisory lists 12 servers. | PASS | — |
| P3-UNIT02 | The advisory lists 12 systems and 12 sites. | PASS | — |
| P3-UNIT03 | The change is 30 percentage points. | PASS | — |
| P3-UNIT04 | The change is 30 percentage points. | REJECT | FACT_NOT_IN_EVIDENCE |
| P3-UNIT05 | The latency is 12 milliseconds. | PASS | — |
| P3-UNIT06 | The count is 12 millisecondsx. | PASS | — |
| P3-UNIT07 | The size is 12 KB. | PASS | — |
| P3-UNIT08 | The count is twelve servers. | PASS | — |
| P3-UNIT09 | The change is thirty percentage points. | PASS | — |
| P3-UNIT10 | The latency is 12 ms. | REJECT | FACT_NOT_IN_EVIDENCE |
| P3-UNIT11 | The change is 30 percent. | PASS | — |
| P3-CAP-SSH | Use SSH safely. | PASS | — |
| P3-MARK-SSH | The vendor SSH issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-CAP-SAML | Use SAML safely. | PASS | — |
| P3-MARK-SAML | The vendor SAML issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-CAP-REST | Use REST safely. | PASS | — |
| P3-MARK-REST | The vendor REST issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-CAP-OAuth | Use OAuth safely. | PASS | — |
| P3-MARK-OAuth | The vendor OAuth issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-CAP-LDAP | Use LDAP safely. | PASS | — |
| P3-MARK-LDAP | The vendor LDAP issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-CAP-RDP | Use RDP safely. | PASS | — |
| P3-MARK-RDP | The vendor RDP issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-CAP-SMB | Use SMB safely. | PASS | — |
| P3-MARK-SMB | The vendor SMB issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-CAP-FTP | Use FTP safely. | PASS | — |
| P3-MARK-FTP | The vendor FTP issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-CAP-SFTP | Use SFTP safely. | PASS | — |
| P3-MARK-SFTP | The vendor SFTP issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-CAP-SSL | Use SSL safely. | PASS | — |
| P3-MARK-SSL | The vendor SSL issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-CAP-IP | Use IP safely. | PASS | — |
| P3-MARK-IP | The vendor IP issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-CAP-TCP | Use TCP safely. | PASS | — |
| P3-MARK-TCP | The vendor TCP issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-CAP-UDP | Use UDP safely. | PASS | — |
| P3-MARK-UDP | The vendor UDP issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-CAP-OS | Use OS safely. | PASS | — |
| P3-MARK-OS | The vendor OS issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-CAP-VM | Use VM safely. | PASS | — |
| P3-MARK-VM | The vendor VM issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-CAP-LLM | Use LLM safely. | PASS | — |
| P3-MARK-LLM | The vendor LLM issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-CAP-AI | Use AI safely. | PASS | — |
| P3-MARK-AI | The vendor AI issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-CAP-CPU | Use CPU safely. | PASS | — |
| P3-MARK-CPU | The vendor CPU issued an advisory. | REJECT | UNKNOWN_NAME |
| P3-CAP-ALIAS | Use SSH safely. | REJECT | UNBOUND_FACT |
| P3-CAP-ALIAS-BOUND | Use SSH safely. | PASS | — |
| P3-CAP-MARK-BOUND | The vendor SSH issued an advisory. | PASS | — |
| P3-CAP-CASE | Use Oauth safely. | REJECT | UNKNOWN_NAME |
| P3-CAP-UNLISTED | Use SOC safely. | REJECT | UNKNOWN_NAME |

## Freeze and hashes

The vectors were authored and reference-checked before the new PHP checker was edited. Existing 114 inputs and decisions are preserved. New vector SHA256 values:

- examples.fact-cases.json: `e1bdaacff3298bc456228cc136cd3b287bc644b3f3082d8f01012084bc345685`
- reference source: `91fe7e1d6fbba24b987720c83ab2d709d38b9e68b1b4dbc2c2034dfa531383c6`

Hash transitions (old/new):

```json
{
  "evidence": [
    "3f5c4bf55dc81a199041fd53f4fb9ee3d283a715d77bbc27bd3a89d3066a6874",
    "06a3cd92751d5cecb07cc7e48c829271328e843bfd61ef2027cf41478c1f023c"
  ],
  "input": [
    "788d9d0fa72252b1aa6d246e9b327d070c39876335f41bedf2d10d07fff39b0c",
    "ef940e38d35915314d66f88e16b45f4815a01ff8adc7dc01c70a12bef5cf720f"
  ],
  "result": [
    "4613a18807f3c136f27d55dd825302c6a87eca116954f385766dd6b7f52524c5",
    "4cada690197912bb3b191cd5d3b5ffca08a7b8b953388f064a0571172d92e948"
  ]
}
```

## Reference script actually executed

Python 3.13, Unicode 15.1 required. Reads the repository root from argv[1]; no network, generation, runtime endpoint or database. The reference is normative review evidence; the PHP implementation is checked independently against its decisions/codes.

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
