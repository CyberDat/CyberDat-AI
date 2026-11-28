# c2-facts/2 review and executed evidence — 28 November 2026

Parent: `347a20cd508727b63fc2f01c82284c66ad25a82b`. Owner explicitly authorized replacement of the closed ordinary-word vocabulary and clarified caps priority: after a marker or when a ledger name alias matches, ledger/binding is mandatory. Owner also instructed stopping after this contract report; VPS implementation is not started.

## What changed

Ordinary lowercase vocabulary is open. The closed glossary.json is removed; caps.json contains exactly47 owner-listed exceptions (27 acronyms,7 weekdays,12 months and I). Facts policy is c2-facts/2, caps revision c2-caps/1. Wire2.0 now negotiates that policy and snapshot uses caps_revision. Old policy-only peers are incompatible; no runtime endpoint was enabled.

The entire Numbers/Dates/Versions/CVE rule block is byte-for-byte equal to the parent. All63 original vector inputs are preserved, without injected marker prefixes. In name/text vectors context is metadata; only the actual output text is scanned. E03 intentionally changes REJECT→PASS because an unknown single capital-initial word at field start is now ordinary. This sentence-start limitation is owner-defined, not hidden. All other62 original decisions remain unchanged.

Article text, all sources, ledger aliases and document fact-binding offsets of the synthetic cycle are unchanged. The previously blocking word lists is now ordinary lowercase vocabulary; no special-case exception was introduced for that string. Hashes change because policy/caps metadata changes.

## All original63 vectors: old expectation → recomputed result

Old column is the frozen c2-facts/1 expectation, not a claim that a complete old engine had been executed. New column was evaluated under the documented c2-facts/2 rules with the reference harness below. Typed numeric/date/version/CVE vectors exercise their declared atom kind; text/name vectors scan their literal fields, with valid bindings assumed only where the fixture explicitly says so. H-vectors are hashing/offset checks, not permission to output arbitrary text as article prose.

| Vector | Output / property | c2-facts/1 | c2-facts/2 computed | Code / rationale |
|---|---|---|---|---|
| N01 | `"12"` | PASS | PASS | exact scalar |
| N02 | `"twelve"` | PASS | PASS | English integer |
| N03 | `"13"` | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| N04 | `"12.00"` | PASS | PASS | decimal canonical |
| N05 | `"12%"` | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| N06 | `"\uff11\uff12"` | REJECT | REJECT | UNSUPPORTED_FACT_FORMAT |
| N07 | `"012"` | REJECT | REJECT | UNSUPPORTED_FACT_FORMAT |
| N08 | `"1.2e1"` | REJECT | REJECT | UNSUPPORTED_FACT_FORMAT |
| N09 | `"a dozen"` | REJECT | REJECT | UNSUPPORTED_FACT_FORMAT |
| N10 | `"24"` | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| N11 | `"twelfth"` | PASS | PASS | ordinal same scalar |
| N12 | `"-12"` | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| N13 | `"1000"` | PASS | PASS | grouping |
| N14 | `"1 KB"` | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| N15 | `"$12.00"` | PASS | PASS | currency canonical |
| N16 | `"-0"` | PASS | PASS | zero canonical |
| N17 | `"one million two hundred thousand"` | PASS | PASS | descending integer grammar |
| N18 | `"1,2"` | REJECT | REJECT | UNSUPPORTED_FACT_FORMAT |
| D01 | `"2026-11-25"` | PASS | PASS | calendar canonical |
| D02 | `"November 25, 2026"` | PASS | PASS | English month |
| D03 | `"25 Nov 2026"` | PASS | PASS | day-first English |
| D04 | `"November 25th 2026"` | PASS | PASS | valid ordinal suffix |
| D05 | `"2026-11-26"` | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| D06 | `"11/25/2026"` | REJECT | REJECT | UNSUPPORTED_FACT_FORMAT |
| D07 | `"yesterday"` | REJECT | REJECT | UNSUPPORTED_FACT_FORMAT |
| D08 | `"November 25"` | REJECT | REJECT | UNSUPPORTED_FACT_FORMAT |
| D09 | `"2026-02-30"` | REJECT | REJECT | UNSUPPORTED_FACT_FORMAT |
| D10 | `"February 29, 2024"` | PASS | PASS | leap year |
| D11 | `"2026"` | PASS | PASS | explicit year ledger entry |
| V01 | `"1.2"` | PASS | PASS | trailing zero |
| V02 | `"v1.2.0"` | PASS | PASS | prefix |
| V03 | `"1.2.1"` | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| V04 | `"1.02"` | REJECT | REJECT | UNSUPPORTED_FACT_FORMAT |
| V05 | `"1"` | REJECT | REJECT | UNSUPPORTED_FACT_FORMAT |
| V06 | `"1.2-beta"` | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| V07 | `"1.2.0.0"` | PASS | PASS | trailing components |
| V08 | `"1.0"` | PASS | PASS | retain two components |
| V09 | `"1.2-beta.2"` | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| C01 | `"CVE-2026-12345"` | PASS | PASS | exact |
| C02 | `"cve-2026-12345"` | PASS | PASS | ASCII case |
| C03 | `"CVE-2026-12346"` | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| C04 | `"CVE-2026-123"` | REJECT | REJECT | UNSUPPORTED_FACT_FORMAT |
| C05 | `"CVE-2026-012345"` | REJECT | REJECT | FACT_NOT_IN_EVIDENCE |
| C06 | `"CVE\u200b-2026-12345"` | REJECT | REJECT | UNSUPPORTED_FACT_FORMAT |
| E01 | `"Northstar Labs"` | PASS | PASS | full alias |
| E02 | `"northstar labs"` | PASS | PASS | ASCII case fold |
| E03 | `"Northstar"` | REJECT | PASS | Single unknown capital-initial word at field start; no internal capital, chain, marker or complete ledger alias. |
| E04 | `"Northstar Group"` | REJECT | REJECT | UNKNOWN_NAME |
| E05 | `"Northstar\u00a0Labs"` | REJECT | REJECT | UNKNOWN_NAME |
| E06 | `"Cle Labs"` | REJECT | REJECT | UNKNOWN_NAME |
| E07 | `"Cle\u0301 Labs"` | PASS | PASS | NFC |
| E08 | `"\u00e9lan Labs"` | REJECT | REJECT | UNKNOWN_NAME |
| E09 | `"FixtureGate"` | REJECT | REJECT | UNKNOWN_NAME |
| G01 | `"Review the advisory."` | PASS | PASS | Single sentence-initial capital and ordinary lowercase vocabulary; no closed lexicon. |
| G02 | `"UnlistedCorp advisory"` | REJECT | REJECT | UNKNOWN_NAME |
| G03 | `"The company Security Update released a product."` | REJECT | REJECT | UNKNOWN_NAME |
| A01 | `"1.2"` | REJECT | REJECT | FACT_AMBIGUOUS |
| B01 | `"12 affected deployments"` | REJECT | REJECT | UNBOUND_FACT |
| B02 | `"VectorGate"` | REJECT | REJECT | UNBOUND_FACT |
| B03 | `"VectorGate"` | REJECT | REJECT | UNBOUND_FACT |
| H01 | `"{\"z\":1,\"a\":[2,1]}"` | PASS | PASS | sort object keys, preserve array order |
| H02 | `"Cl\u00e9"` | PASS | PASS | offsets use code points |
| H03 | `"x\ud83d\ude00y"` | PASS | PASS | astral offset vector, not authorized prose |

## New51 vectors

| Vector | Synthetic output | Old fixture | c2-facts/2 computed | Rule / code |
|---|---|---|---|---|
| R01 | `"The service gracefully retries synchronization."` | not present | PASS | Ordinary lowercase vocabulary is open. |
| R02 | `"The patch mitigates cascading failures."` | not present | PASS | Lowercase verbs and nouns require no lexicon. |
| R03 | `"The advisory mentions Acme."` | not present | REJECT | UNKNOWN_NAME |
| R04 | `"FortiGate mitigates vulnerabilities."` | not present | REJECT | UNKNOWN_NAME |
| R05 | `"iOS requires patches."` | not present | REJECT | UNKNOWN_NAME |
| R06 | `"Acme Security issued updates."` | not present | REJECT | UNKNOWN_NAME |
| R07 | `"Security updates require review."` | not present | PASS | Single capital-initial word at sentence start. |
| R08 | `"by default the service retries."` | not present | PASS | by is no longer a marker. |
| R09 | `"The issue was fixed by updating configuration."` | not present | PASS | Lowercase updating and removed by marker. |
| R10 | `"The API uses JSON over HTTPS."` | not present | PASS | Exact c2-caps entries. |
| R11 | `"The SOC monitors traffic."` | not present | REJECT | UNKNOWN_NAME |
| R12 | `"@analyst shared findings."` | not present | REJECT | UNKNOWN_NAME |
| R13 | `"The company acme shared findings."` | not present | REJECT | UNKNOWN_NAME |
| R14 | `"The researcher Alice reported findings."` | not present | REJECT | UNKNOWN_NAME |
| R15 | `"The model performs inference."` | not present | PASS | model is not a marker. |
| R16 | `"The HTTP API requires review."` | not present | PASS | Caps-exempt entries do not form a name chain. |
| R17 | `"The vendor API requires review."` | not present | REJECT | UNKNOWN_NAME |
| R18 | `"The service named alpha runs locally."` | not present | REJECT | UNKNOWN_NAME |
| R19 | `"The service called alpha runs locally."` | not present | REJECT | UNKNOWN_NAME |
| R20 | `"The advisory appeared in May."` | not present | PASS | Standalone exact month exception, not a new full date. |
| R21 | `"The advisory appeared on Monday."` | not present | PASS | Exact weekday exception. |
| R22 | `"updates shipped. Security improves."` | not present | PASS | Period plus normalized space starts a sentence. |
| R23 | `"updates shipped.Security improves."` | not present | REJECT | UNKNOWN_NAME |
| R24 | `"updates shipped!\nSecurity improves."` | not present | PASS | Unchanged ASCII whitespace normalization makes a space. |
| R25 | `"updates shipped, Security improves."` | not present | REJECT | UNKNOWN_NAME |
| R26 | `"The person reviewed evidence."` | not present | PASS | Only the six owner-listed markers apply. |
| R27 | `"I reviewed evidence."` | not present | PASS | Explicit pronoun exception. |
| R28 | `"The service uses PoC and IoC."` | not present | PASS | Exact mixed-case caps entries. |
| R29 | `"The service uses Poc."` | not present | REJECT | UNKNOWN_NAME |
| R30 | `"Arc of Hope shipped updates."` | not present | REJECT | UNKNOWN_NAME |
| R31 | `"lists updates and improves reliability."` | not present | PASS | The original blocking lowercase word lists is permitted. |
| R32 | `"The advisory appeared on May 25, 2026."` | not present | REJECT | FACT_NOT_IN_EVIDENCE |
| R33 | `"The API requires review."` | not present | REJECT | UNBOUND_FACT |
| R34 | `"The API requires review."` | not present | PASS | Known alias with a correct binding. |
| R35 | `"The vendor API requires review."` | not present | PASS | Marked caps entry with evidenced alias and binding. |
| R36 | `"northstar labs released updates."` | not present | REJECT | UNBOUND_FACT |
| R37 | `"Northstar reviewed evidence."` | not present | PASS | Owner sentence-start exception for an unknown single capital. |
| R38 | `"The advisory mentions Northstar."` | not present | REJECT | UNKNOWN_NAME |
| R39 | `"The advisory lists thirteen affected deployments."` | not present | REJECT | FACT_NOT_IN_EVIDENCE |
| R40 | `"The advisory lists twelve affected deployments."` | not present | PASS | Authorized scalar quantity in ordinary prose. |
| R41 | `"The advisory lists twelve percent."` | not present | REJECT | FACT_NOT_IN_EVIDENCE |
| R42 | `"The advisory lists several affected deployments."` | not present | REJECT | UNSUPPORTED_FACT_FORMAT |
| R43 | `"The advisory changed yesterday."` | not present | REJECT | UNSUPPORTED_FACT_FORMAT |
| R44 | `"The version is 1.2.1."` | not present | REJECT | FACT_NOT_IN_EVIDENCE |
| R45 | `"The advisory includes CVE-2026-99999."` | not present | REJECT | FACT_NOT_IN_EVIDENCE |
| R46 | `"The advisory uses version 1.2."` | not present | PASS | Authorized normalized version in ordinary prose. |
| R47 | `"The advisory appeared on 2026-11-26."` | not present | REJECT | FACT_NOT_IN_EVIDENCE |
| R48 | `"The advisory appeared on November 25, 2026."` | not present | PASS | Authorized date in ordinary prose. |
| R49 | `"Cle\u0301 Labs released updates."` | not present | PASS | NFC composition preserves original code-point binding interval. |
| R50 | `"Nova\ud83d\ude00 released updates."` | not present | PASS | Astral character counts as one original code point. |
| R51 | `"Nova\ud83d\ude00 released updates."` | not present | REJECT | UNBOUND_FACT |

## Executed semantic results

* Unicode15.1.0 asserted by the reference process.
* Original vectors: **63/63** match the reviewed decisions.
* Added vectors: **51/51** match.
* All114 vectors: **114/114**, no mismatches.
* All47 caps entries allowed in ordinary context; all47 require evidence after vendor: **94/94 checks**.
* Five schema-positive document-bearing fixtures: all six text fields per document pass (**30/30 field checks**), not merely schema validation.

The harness is a review aid for the supplied typed atom vectors, literal name cases and synthetic cycle, not a deployable complete free-text validator. It does not claim exhaustive English parsing, model security or semantic entailment. The later VPS/PC implementations must independently implement the full normative rules and pass these unchanged vectors.

## Full cycle: fact-check result for every message

| Message | Shape | Fact-check expectation and calculation |
|---|---|---|
| status request | PASS | no draft; not applicable |
| status response | PASS | control/clock metadata, not article evidence; not applicable |
| claim request | PASS | capabilities, no draft; not applicable |
| claim response | PASS | frozen input ledger locations and hashes validated; raw source text is evidence, not output prose |
| heartbeat request | PASS | lease metadata, no draft; not applicable |
| heartbeat response | PASS | expiry/control, no draft; not applicable |
| complete request | PASS | all six article fields independently checked,11 protected atoms/bindings valid |
| complete response | PASS | facts_valid=true is consistent with that checked request; no new prose |

| Article field | Computed result | Protected atoms |
|---|---|---:|
| /title | PASS | 1 |
| /summary | PASS | 4 |
| /sections/0/body | PASS | 6 |
| /sections/1/body | PASS | 0 |
| /sections/2/body | PASS | 0 |
| /sections/3/body | PASS | 0 |

### Fixture hash transition

Hashes use the defined canonical UTF-8 representation. The supplied ASCII/simple-number fixtures were checked with sorted-key compact JSON, which matches JCS for these values; this is not presented as a general JCS library.

| Hash | Parent | Corrected |
|---|---|---|
| evidence | `e6f81448aff07c5dfb7080ecbf56af110e3540d31b45eecf17a6b1622681dd60` | `3f5c4bf55dc81a199041fd53f4fb9ee3d283a715d77bbc27bd3a89d3066a6874` |
| input | `80a7548975f68a425b0b8f8d9dab14d838f626ff6a2d0ee02fc9c3fbd3a4bf92` | `788d9d0fa72252b1aa6d246e9b327d070c39876335f41bedf2d10d07fff39b0c` |
| result | `ded1c6923eaecdde89ad641884b80a2fd9963e25d047d9107cb1f9311b9844b2` | `4613a18807f3c136f27d55dd825302c6a87eca116954f385766dd6b7f52524c5` |

## Schema and semantic-negative checks

jsonschema4.19.2 / Draft202012Validator + asserted formats, local referencing.Registry with no external retrieval:12/12 schemas valid,20/20 valid instances accepted,45/45 invalid instances rejected,8/8 cycle messages valid. Six deliberately semantic-invalid shapes remain schema-valid and each independently returns its intended rejection code:

| Instance | Expected | Computed |
|---|---|---|
| bad-job-hash | INPUT_CHANGED | INPUT_CHANGED |
| unknown-model-digest | MODEL_NOT_ALLOWED | MODEL_NOT_ALLOWED |
| illustration-future-disabled | ILLUSTRATION_DISABLED | ILLUSTRATION_DISABLED |
| novel-cve | FACT_NOT_IN_EVIDENCE | FACT_NOT_IN_EVIDENCE |
| novel-name | UNKNOWN_NAME | UNKNOWN_NAME |
| novel-number | FACT_NOT_IN_EVIDENCE | FACT_NOT_IN_EVIDENCE |

## Reproducible reference harness

The following is documentation-only verification code, not loaded by the Content plugin or deployed as a worker. Save the fenced block to a private scratch file and run `python3 REFERENCE.py REPOSITORY_ROOT`. It prints every computed vector result and fails on mismatches. The original/added expectations are never used to choose the computed answer. NFC/original code-point mapping is exercised by R49–R51.

Reference UTF-8 SHA256: `f3dd7272b153460e0fde3235c9272b6b1aadb04f7ccae3861e81c690da578b86`.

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
def number(s):
 s=fold(norm(s));unit='scalar'
 for p,u in [('$','USD'),('€','EUR'),('£','GBP')]:
  if s.startswith(p):unit=u;s=s[len(p):].strip();break
 for p,u in [('usd ','USD'),('eur ','EUR'),('gbp ','GBP')]:
  if s.startswith(p):need(unit=='scalar');unit=u;s=s[len(p):];break
 # Case-sensitive KB/MB/GB handled before ASCII folding in production; these vectors use exact KB.
 m=re.fullmatch(r'(.*?)\s*(%|percent|usd|eur|gbp|milliseconds?|ms|seconds?|s|minutes?|hours?|bytes?|kb|mb|gb)',s)
 if m:
  need(unit=='scalar');s=m[1].strip();raw=m[2]
  unit={'%':'percent','percent':'percent','usd':'USD','eur':'EUR','gbp':'GBP','ms':'ms','s':'s','kb':'KB','mb':'MB','gb':'GB'}.get(raw)
  if unit is None:unit='ms' if raw.startswith('millisecond') else 's' if raw.startswith('second') else 'min' if raw.startswith('minute') else 'h' if raw.startswith('hour') else 'B'
 if re.fullmatch(r'[+-]?(?:0|[1-9][0-9]*|[1-9][0-9]{0,2}(?:,[0-9]{3})+)(?:\.[0-9]+)?',s):
  need(sum(c.isdigit() for c in s)<=30);d=decimal.Decimal(s.replace(',',''));out=format(d,'f');out=out.rstrip('0').rstrip('.') if '.' in out else out
  if d==0:out='0'
 else:
  sign=-1 if s.startswith('-') else 1
  if s[:1] in '+-':s=s[1:]
  ordmatch=re.fullmatch(r'([0-9]+)(st|nd|rd|th)',s)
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
CANON={'number':number,'date':date,'version':version,'cve':cve,'name':lambda s:fold(norm(s))}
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
 ('date',r'[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)?'),
 ('date',MONTH_RE+r'\.? [0-9]{1,2}(?:st|nd|rd|th)?,? [0-9]{4}'),
 ('date',r'[0-9]{1,2}(?:st|nd|rd|th)? '+MONTH_RE+r'\.? [0-9]{4}'),
 ('dot',r'[vV]?[0-9]+(?:\.[0-9]+){1,5}(?:[-+][A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?'),
 ('number',r'[+-]?(?:[0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)(?:\.[0-9]+)?%?')]
def numerical(s,ledger):
 for m in re.finditer(r'\b(?:today|yesterday|tomorrow|last week|next month|several|millions|half|quarter|dozen)\b',s,re.I):
  reject()
 candidates=[]
 for kind,pat in PATTERNS:
  for m in re.finditer(pat,s,re.I):
   if boundary(s,m.start(),m.end()):candidates.append((m.start(),m.end(),kind,m.group()))
 selected=[];end=-1
 for a,b,kind,raw in sorted(candidates,key=lambda x:(x[0],-(x[1]-x[0]),['cve','date','dot','number'].index(x[2]))):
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
   if word=='and':
    if j+1>=len(ts) or fold(ts[j+1][2]) not in NUMWORDS:break
   elif word not in NUMWORDS:break
   end=ts[j][1];j+=1
  if j<len(ts) and fold(ts[j][2])=='percent' and s[end:ts[j][0]].isspace():end=ts[j][1];j+=1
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
  actual,code=evaluate(c);rows.append({'id':c['id'],'expected':c['expect'],'actual':actual,'code':code,'match':actual==c['expect']})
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

## Scope and stopping condition

Only docs/content-agent-c2/ and schemas/content-agent-c2/ are changed. No plugin, DB, Nginx, live configuration, Research/72h observer, map, tool or production change. No credentials/account or endpoint created. No generation, sync or deployment. Owner asked to stop after publishing this contract correction.
