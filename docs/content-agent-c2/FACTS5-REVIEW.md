# C2 v2.1 / c2-facts/5 — independent reference review

Historical frozen review at6e2bae8d. The domain/transport supplement DOMAINS2-REVIEW.md supersedes only domain-policy data, affected retrieval vectors and dependent hashes; all290 lexical vectors and caps stay unchanged.

6 December 2026. Parent `3a485d743bbcfe3ebc8438f906d5664129cf2c78`, branch feat/content-agent-c2-contract. Only docs/content-agent-c2 and schemas/content-agent-c2 change. No application/worker/Tools code, staging, SQL, config, queue, snapshot, credential, service or model changes. Existing installed v2.0/c2-facts/4 is untouched.

## Executed results and limits

- 290/290 fact vectors; the original245 complete JSON vector objects and decisions are unchanged. Changed original decisions: **none**. c2-caps/2 is byte-identical.
- 45 new list-context vectors:24 PASS,21 REJECT. Old and new reference outcomes/codes are listed below. Numbered-list markers are structural, not quantities; original code-point bindings are preserved.
- 13 draft2020-12 schemas valid;23 positive examples accepted,56 negative rejected. The original20/45 outcomes remain the same after the explicit v2.1 wire projection; new schema cases are3 positive and11 negative. No external $ref fetched.
- Both synthetic cycles:8/8 messages each,3/3 JCS hashes each,13/13 total prose fields with exact bindings/source locations; explained attribution roles/references verified.
- 52/52 additional decision vectors:8 scope/offset/annotation cases,20 retrieval-policy outcomes,6 format-gate cases,18 attribution cases. These use synthetic reviewed source units and supplied transport/detector outcomes; they are **not** tests of a live parser/network client/detector adapter or automatic semantic entailment.
- Six static prompt-guidance lines were independently scanned. All source/parser/detector/runtime integration and human editorial quality remain pending future implementation and acceptance. No claim that a better article has already been generated.

## Rule change and scope boundary

Vector PASS is a lexical-policy result in the declared context, not an exemption from wire/text prevalidation. P5-CRLF demonstrates the scanner's LF-boundary behavior; an actual submitted body containing CR is still rejected by the unchanged LF-only wire text policy before facts. No new control-character allowance is introduced. Existing typed-atom/property vectors retain their original scope rather than being relabeled complete-document examples.

List syntax is recognized before LF normalization. Private scanner sentinels keep all original code-point positions and prevent a name chain across items. A normal line break/inline dash does not create a new sentence boundary. Known names, markers, CamelCase, multiword chains, dates/CVE/CWE/versions/numbers and bindings retain priority. The old sentence-initial unknown single-word limitation remains explicit; no universal name-detection guarantee is introduced.

Independently, ledger **construction** now excludes source metadata, reference URLs and full audit text. That builder restriction changes evidence authority for future jobs, not the245 old lexical scanner decisions. Full names are still complete source-bound aliases, selected only within accepted target units. No existing pilot snapshot is modified.

## All45 new lexical vectors — old reference → c2-facts/5

| ID | Text / field | c2-facts/4 | c2-facts/5 | New code |
|---|---|---|---|---|
| P5-DASH-CISA | review the advisory ⏎ - The CISA advisory describes the issue. · /text | REJECT / UNKNOWN_NAME | PASS | — |
| P5-DASH-IMPERATIVE | review the advisory ⏎ - Check the advisory. · /text | REJECT / UNKNOWN_NAME | PASS | — |
| P5-DASH-UNKNOWN-CHAIN | review the advisory ⏎ - Northstar Labs describes the issue. · /text | REJECT / UNKNOWN_NAME | REJECT / UNKNOWN_NAME | UNKNOWN_NAME |
| P5-DASH-LEADING-THE-UNKNOWN | review the advisory ⏎ - The Northstar Labs describes the issue. · /text | REJECT / UNKNOWN_NAME | REJECT / UNKNOWN_NAME | UNKNOWN_NAME |
| P5-DASH-KNOWN | review the advisory ⏎ - Northstar Labs requires review. · /text | PASS | PASS | — |
| P5-STAR-CISA | review the advisory ⏎ * The CISA advisory describes the issue. · /text | REJECT / UNKNOWN_NAME | PASS | — |
| P5-STAR-IMPERATIVE | review the advisory ⏎ * Check the advisory. · /text | REJECT / UNKNOWN_NAME | PASS | — |
| P5-STAR-UNKNOWN-CHAIN | review the advisory ⏎ * Northstar Labs describes the issue. · /text | REJECT / UNKNOWN_NAME | REJECT / UNKNOWN_NAME | UNKNOWN_NAME |
| P5-STAR-LEADING-THE-UNKNOWN | review the advisory ⏎ * The Northstar Labs describes the issue. · /text | REJECT / UNKNOWN_NAME | REJECT / UNKNOWN_NAME | UNKNOWN_NAME |
| P5-STAR-KNOWN | review the advisory ⏎ * Northstar Labs requires review. · /text | PASS | PASS | — |
| P5-ORDERED-CISA | review the advisory ⏎ 1. The CISA advisory describes the issue. · /text | REJECT / FACT_NOT_IN_EVIDENCE | PASS | — |
| P5-ORDERED-IMPERATIVE | review the advisory ⏎ 1. Check the advisory. · /text | REJECT / FACT_NOT_IN_EVIDENCE | PASS | — |
| P5-ORDERED-UNKNOWN-CHAIN | review the advisory ⏎ 1. Northstar Labs describes the issue. · /text | REJECT / FACT_NOT_IN_EVIDENCE | REJECT / UNKNOWN_NAME | UNKNOWN_NAME |
| P5-ORDERED-LEADING-THE-UNKNOWN | review the advisory ⏎ 1. The Northstar Labs describes the issue. · /text | REJECT / FACT_NOT_IN_EVIDENCE | REJECT / UNKNOWN_NAME | UNKNOWN_NAME |
| P5-ORDERED-KNOWN | review the advisory ⏎ 1. Northstar Labs requires review. · /text | REJECT / FACT_NOT_IN_EVIDENCE | PASS | — |
| P5-ORDERED12-CISA | review the advisory ⏎ 12. The CISA advisory describes the issue. · /text | REJECT / FACT_NOT_IN_EVIDENCE | PASS | — |
| P5-ORDERED12-IMPERATIVE | review the advisory ⏎ 12. Check the advisory. · /text | REJECT / FACT_NOT_IN_EVIDENCE | PASS | — |
| P5-ORDERED12-UNKNOWN-CHAIN | review the advisory ⏎ 12. Northstar Labs describes the issue. · /text | REJECT / FACT_NOT_IN_EVIDENCE | REJECT / UNKNOWN_NAME | UNKNOWN_NAME |
| P5-ORDERED12-LEADING-THE-UNKNOWN | review the advisory ⏎ 12. The Northstar Labs describes the issue. · /text | REJECT / FACT_NOT_IN_EVIDENCE | REJECT / UNKNOWN_NAME | UNKNOWN_NAME |
| P5-ORDERED12-KNOWN | review the advisory ⏎ 12. Northstar Labs requires review. · /text | PASS | PASS | — |
| P5-OWNER-CISA | - The CISA advisory describes the issue. · /text | REJECT / UNKNOWN_NAME | PASS | — |
| P5-OWNER-NORTHSTAR | - Northstar Labs describes the issue. · /text | REJECT / UNKNOWN_NAME | REJECT / UNKNOWN_NAME | UNKNOWN_NAME |
| P5-INDENT | review ⏎    ⇥ - Check the advisory. · /text | REJECT / UNKNOWN_NAME | PASS | — |
| P5-CRLF | review ␍  ⏎ * Check the advisory. · /text | REJECT / UNKNOWN_NAME | PASS | — |
| P5-LIST-MID-PROSE | review the advisory ⏎ - check the advisory from Northstar. · /text | REJECT / UNKNOWN_NAME | REJECT / UNKNOWN_NAME | UNKNOWN_NAME |
| P5-INLINE-NOT-LIST | review - Check the advisory. · /text | REJECT / UNKNOWN_NAME | REJECT / UNKNOWN_NAME | UNKNOWN_NAME |
| P5-PLAIN-LF-NOT-SENTENCE | review ⏎ Check the advisory. · /text | REJECT / UNKNOWN_NAME | REJECT / UNKNOWN_NAME | UNKNOWN_NAME |
| P5-CAMELCASE | review the advisory ⏎ - FortiGate requires review. · /text | REJECT / UNKNOWN_NAME | REJECT / UNKNOWN_NAME | UNKNOWN_NAME |
| P5-MARKER-CAPS | review the advisory ⏎ - vendor API requires review. · /text | REJECT / UNKNOWN_NAME | REJECT / UNKNOWN_NAME | UNKNOWN_NAME |
| P5-NEW-QUANTITY | review the advisory ⏎ 1. 13 deployments require review. · /text | REJECT / FACT_NOT_IN_EVIDENCE | REJECT / FACT_NOT_IN_EVIDENCE | FACT_NOT_IN_EVIDENCE |
| P5-NEGATIVE-NOT-MARKER | review the advisory ⏎ -13 deployments require review. · /text | REJECT / FACT_NOT_IN_EVIDENCE | REJECT / FACT_NOT_IN_EVIDENCE | FACT_NOT_IN_EVIDENCE |
| P5-ORDINAL-STILL-FACT | review the advisory ⏎ - first review the advisory. · /text | REJECT / FACT_NOT_IN_EVIDENCE | REJECT / FACT_NOT_IN_EVIDENCE | FACT_NOT_IN_EVIDENCE |
| P5-KNOWN-DATE | review the advisory ⏎ * review the advisory on 2026-11-25. · /text | PASS | PASS | — |
| P5-NEW-CVE | review the advisory ⏎ - review CVE-2026-99999. · /text | REJECT / FACT_NOT_IN_EVIDENCE | REJECT / FACT_NOT_IN_EVIDENCE | FACT_NOT_IN_EVIDENCE |
| P5-SINGLE-INITIAL-LIMITATION | review the advisory ⏎ - Acme requires review. · /text | REJECT / UNKNOWN_NAME | PASS | — |
| P5-FIELD0 | review the advisory ⏎ - Check the advisory. · /summary | REJECT / UNKNOWN_NAME | PASS | — |
| P5-FIELD1 | review the advisory ⏎ - Check the advisory. · /sections/0/body | REJECT / UNKNOWN_NAME | PASS | — |
| P5-FIELD2 | review the advisory ⏎ - Check the advisory. · /sections/1/body | REJECT / UNKNOWN_NAME | PASS | — |
| P5-FIELD3 | review the advisory ⏎ - Check the advisory. · /sections/2/body | REJECT / UNKNOWN_NAME | PASS | — |
| P5-FIELD4 | review the advisory ⏎ - Check the advisory. · /sections/3/body | REJECT / UNKNOWN_NAME | PASS | — |
| P5-FIELD5 | review the advisory ⏎ - Check the advisory. · /sections/4/body | REJECT / UNKNOWN_NAME | PASS | — |
| P5-EXACT-CP-BINDING | review the advisory ⏎ 1. Northstar Labs requires review. · /text | REJECT / FACT_NOT_IN_EVIDENCE | PASS | — |
| P5-WRONG-CP-BINDING | review the advisory ⏎ 1. Northstar Labs requires review. · /text | REJECT / FACT_NOT_IN_EVIDENCE | REJECT / UNBOUND_FACT | UNBOUND_FACT |
| P5-NO-BINDING | review the advisory ⏎ 1. Northstar Labs requires review. · /text | REJECT / FACT_NOT_IN_EVIDENCE | REJECT / UNBOUND_FACT | UNBOUND_FACT |
| P5-ENUM-NOT-FACT | review the advisory ⏎ 1. Check the advisory. · /text | REJECT / FACT_NOT_IN_EVIDENCE | REJECT / UNBOUND_FACT | UNBOUND_FACT |

## All52 scope/retrieval/gate/attribution vectors

| ID | Operation | Computed expectation |
|---|---|---|
| S21-MULTI-BULLETIN | scope | {"accepted":["U2"],"facts":["5 / scalar","CVE-2026-12345","Northstar Labs","VectorGate"],"locations":[{"value":"Northstar Labs","unit":"U2","start":39,"end":53},{"value":"VectorGate","unit":"U2","start":23,"end":33}],"excluded":[{"unit":"U1","reason":"FOREIGN_CVE"},{"structured":"M2","reason":"FOREIGN_CVE"},{"structured":"M3","reason":"UNKEYED_METRIC"}]} |
| S21-MIXED-CVE | scope | {"accepted":[],"facts":["5 / scalar","CVE-2026-12345"],"locations":[],"excluded":[{"unit":"U1","reason":"FOREIGN_CVE"},{"unit":"U2","reason":"FOREIGN_CVE"},{"structured":"M2","reason":"FOREIGN_CVE"},{"structured":"M3","reason":"UNKEYED_METRIC"}]} |
| S21-FOREIGN-PRODUCT | scope | {"accepted":[],"facts":["5 / scalar","CVE-2026-12345"],"locations":[],"excluded":[{"unit":"U1","reason":"FOREIGN_CVE"},{"unit":"U2","reason":"FOREIGN_PRODUCT"},{"structured":"M2","reason":"FOREIGN_CVE"},{"structured":"M3","reason":"UNKEYED_METRIC"}]} |
| S21-UNSCOPED | scope | {"accepted":[],"facts":["5 / scalar","CVE-2026-12345"],"locations":[],"excluded":[{"unit":"U1","reason":"FOREIGN_CVE"},{"unit":"U2","reason":"AMBIGUOUS_SCOPE"},{"structured":"M2","reason":"FOREIGN_CVE"},{"structured":"M3","reason":"UNKEYED_METRIC"}]} |
| S21-MIXED-HEADING | scope | {"accepted":[],"facts":["5 / scalar","CVE-2026-12345"],"locations":[],"excluded":[{"unit":"U1","reason":"FOREIGN_CVE"},{"unit":"U2","reason":"AMBIGUOUS_SCOPE"},{"structured":"M2","reason":"FOREIGN_CVE"},{"structured":"M3","reason":"UNKEYED_METRIC"}]} |
| S21-BAD-OFFSET | scope | {"accepted":[],"facts":["5 / scalar","CVE-2026-12345"],"locations":[],"excluded":[{"unit":"U1","reason":"FOREIGN_CVE"},{"unit":"U2","reason":"SOURCE_IDENTITY_CONFLICT"},{"structured":"M2","reason":"FOREIGN_CVE"},{"structured":"M3","reason":"UNKEYED_METRIC"}]} |
| S21-ANNOTATION-OUTSIDE | scope | {"accepted":["U2"],"facts":["5 / scalar","CVE-2026-12345","Northstar Labs","VectorGate"],"locations":[{"value":"Northstar Labs","unit":"U2","start":39,"end":53},{"value":"VectorGate","unit":"U2","start":23,"end":33}],"excluded":[{"unit":"U1","reason":"FOREIGN_CVE"},{"annotation":"OtherGate","reason":"ANNOTATION_OUT_OF_SCOPE"},{"structured":"M2","reason":"FOREIGN_CVE"},{"structured":"M3","reason":"UNKEYED_METRIC"}]} |
| S21-METADATA-LINK-NOT-FACTS | scope | {"accepted":["U2"],"facts":["5 / scalar","CVE-2026-12345","Northstar Labs","VectorGate"],"locations":[{"value":"Northstar Labs","unit":"U2","start":39,"end":53},{"value":"VectorGate","unit":"U2","start":23,"end":33}],"excluded":[{"unit":"U1","reason":"FOREIGN_CVE"},{"structured":"M2","reason":"FOREIGN_CVE"},{"structured":"M3","reason":"UNKEYED_METRIC"}]} |
| R21-ALLOW-msrc.microsoft.com | retrieval | received |
| R21-ALLOW-drupal.org | retrieval | received |
| R21-ALLOW-docs.vates.tech | retrieval | received |
| R21-HTTP | retrieval | URL_REJECTED |
| R21-WWW-DRUPAL | retrieval | HOST_NOT_ALLOWED |
| R21-SUBDOMAIN | retrieval | HOST_NOT_ALLOWED |
| R21-USERINFO | retrieval | URL_REJECTED |
| R21-CROSS-REDIRECT | retrieval | REDIRECT_HOST_CHANGED |
| R21-SAME-REDIRECT | retrieval | received |
| R21-PRIVATE-DNS | retrieval | SSRF_BLOCKED |
| R21-ROBOTS | retrieval | ROBOTS_DENIED |
| R21-OVERSIZE | retrieval | RESPONSE_TOO_LARGE |
| R21-TIMEOUT | retrieval | REQUEST_TIMEOUT |
| R21-HTTP200-EMPTY | retrieval | TEXT_UNAVAILABLE |
| R21-HTTP503 | retrieval | HTTP_ERROR |
| R21-WRONG-ADVISORY | retrieval | SOURCE_IDENTITY_CONFLICT |
| R21-TRUNCATED | retrieval | SOURCE_TRUNCATED |
| R21-NO-DETECTOR | retrieval | DETECTOR_UNAVAILABLE |
| R21-LOW-FINDING | retrieval | INJECTION_FINDING |
| R21-TRUNCATED-FINDINGS | retrieval | INJECTION_FINDING |
| G21-EXPLAINED | gate | news_explained |
| G21-LINK-ONLY | gate | news_brief |
| G21-FAILED | gate | news_brief |
| G21-WRONG-TARGET | gate | news_brief |
| G21-INSUFFICIENT-EXPLANATION | gate | news_brief |
| G21-INSUFFICIENT-ALL | gate | EVIDENCE_INSUFFICIENT |
| A21-exploitation-cisa_kev | attribution | PASS |
| A21-exploitation-other_official | attribution | REJECT |
| A21-exploitation-nvd | attribution | REJECT |
| A21-affected_versions-vendor_advisory | attribution | PASS |
| A21-affected_versions-nvd | attribution | REJECT |
| A21-fix-vendor_advisory | attribution | PASS |
| A21-fix-secondary | attribution | REJECT |
| A21-workaround-vendor_advisory | attribution | PASS |
| A21-workaround-nvd | attribution | REJECT |
| A21-vulnerability_description-nvd | attribution | PASS |
| A21-vulnerability_description-vendor_advisory | attribution | PASS |
| A21-vulnerability_description-secondary | attribution | REJECT |
| A21-INACTIVE-KEV | attribution | REJECT |
| A21-NO-VENDOR-TEXT | attribution | REJECT |
| A21-NO-WORKAROUND-PASSAGE | attribution | REJECT |
| A21-WRONG-TARGET | attribution | REJECT |
| A21-DANGLING-SOURCE | attribution | REJECT |
| A21-UNCITED-FRAGMENT | attribution | REJECT |

The full inputs, reviewed scope annotations and original offsets are frozen in examples.evidence-cases.json. They contain only fictional products/organizations and synthetic CVEs. The retrieval-policy cases use approved public host names but make no network call. The reference does not independently infer a reviewed annotation’s truth.

## Frozen inputs and references

- `examples.fact-cases.json` SHA256 `a80c3c1d36650588281860f6fbd517a8d20c6931dcff428df535191f27b9b4ca`
- `examples.evidence-cases.json` SHA256 `bbf1fe806ef630899a390c7da617f2360da9508b85ad63e9ec3dc6fb87246456`
- `examples.cycle.json` SHA256 `e2f4942ba3b9a5e564a9a541b8872ca4fc196cdcb31e919169357af61ee59b97`
- `examples.explained-cycle.json` SHA256 `3bf66fcf937cec9c1bbd77a80bba186a7890fdffb88c68e100e345b4d167e6e1`
- `reference-facts5.py` SHA256 `01cdca48bb8227a402deb393344f13a0e6bab3a01d3c96bafb4cc146eca79e2c`
- `reference-evidence21.py` SHA256 `23461e4a59f2be06f368758847de004b7cd2f0cb2c85dbf653234c0637199fe6`

## Exact fact reference executed

Python3.13 / Unicode15.1; reference-only code embedded as documentation, no executable file is added to the repository. Run the block against this pinned checkout; schema validation alone is insufficient.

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
def list_comparison_source(raw):
 # Markers are syntax, recognized BEFORE newline normalization. Preserve every
 # code-point position; a private punctuation sentinel prevents cross-item chains.
 chars=list(raw)
 for m in re.finditer(r"(?m)^[ \t]*(?:[-*] |[1-9][0-9]*\. )",raw):
  chars[m.start()]='.'
  for i in range(m.start()+1,m.end()):chars[i]=' '
 return ''.join(chars)
def text_check(raw,ledger,bindings=None,field='/text'):
 need(not any(U.category(c)=='Cf' or U.category(c)=='Cn' for c in raw))
 s,mapping=comparison(list_comparison_source(raw))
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
   for field,t in fs:
    semantic_ledger=json.loads((S/'examples.explained-cycle.json').read_text())['claim_response']['job']['input']['evidence_snapshot']['fact_ledger'] if case['id']=='v21-explained-document' else ledger
    text_check(t,semantic_ledger,document['fact_bindings'],field)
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

## Exact synthetic evidence decision reference executed

Feed each examples.evidence-cases.json entry to evaluate(case) and compare its full JSON result with expected, preserving list order. This reference has no HTTP, DB, model or application imports. Real parser/HTTP/SSRF/transaction behavior requires separate implementation tests.

```python
# Synthetic contract-decision reference, not a production segmenter/HTTP client.
import re,urllib.parse
TARGET='CVE-2026-12345'
HOSTS={'msrc.microsoft.com','drupal.org','docs.vates.tech'}
def scope(v):
 accepted=[];excluded=[];facts=set();locations=[]
 for u in v['units']:
  a,b=u['start'],u['end'];text=v['original'][a:b]
  if text!=u['text'] or not(0<=a<b<=len(v['original'])):reason='SOURCE_IDENTITY_CONFLICT'
  elif set(re.findall(r'CVE-[0-9]{4}-[0-9]{4,}',text,re.I))-{v['target']}:reason='FOREIGN_CVE'
  elif set(u['reviewed_products'])-{v['product']}:reason='FOREIGN_PRODUCT'
  elif not u['reviewed_cves'] or set(u['reviewed_cves'])!={v['target']} or u['reviewed_products']!=[v['product']]:reason='AMBIGUOUS_SCOPE'
  else:reason=None
  if reason:excluded.append({'unit':u['id'],'reason':reason});continue
  accepted.append(u['id']);facts.update(re.findall(r'CVE-[0-9]{4}-[0-9]{4,}',text))
  for annotation in u['annotations']:
   x,y=annotation['start'],annotation['end']
   if not(a<=x<y<=b) or v['original'][x:y]!=annotation['value']:excluded.append({'annotation':annotation['value'],'reason':'ANNOTATION_OUT_OF_SCOPE'});continue
   facts.add(annotation['value']);locations.append({'value':annotation['value'],'unit':u['id'],'start':x-a,'end':y-a})
 for row in v['structured']:
  if row.get('cve')==v['target']:
   facts.add(row['cve'])
   if row.get('metric') is not None:facts.add(row['metric'])
  elif row.get('cve') is None:excluded.append({'structured':row['id'],'reason':'UNKEYED_METRIC'})
  else:excluded.append({'structured':row['id'],'reason':'FOREIGN_CVE'})
 return {'accepted':accepted,'facts':sorted(facts),'locations':locations,'excluded':excluded}
def retrieve(v):
 p=urllib.parse.urlsplit(v['url']);host=(p.hostname or '').lower()
 if p.scheme!='https' or p.username is not None or p.password is not None or p.port not in (None,443):return 'URL_REJECTED'
 if host not in HOSTS:return 'HOST_NOT_ALLOWED'
 for redirect in v.get('redirects',[]):
  q=urllib.parse.urlsplit(redirect)
  if q.scheme!='https' or q.hostname!=host or q.username is not None or q.password is not None or q.port not in (None,443):return 'REDIRECT_HOST_CHANGED'
 if len(v.get('redirects',[]))>2:return 'REDIRECT_LIMIT'
 if not v.get('public_dns',True):return 'SSRF_BLOCKED'
 if not v.get('robots_allowed',True):return 'ROBOTS_DENIED'
 if v.get('bytes',1000)>2097152:return 'RESPONSE_TOO_LARGE'
 if v.get('seconds',1)>15:return 'REQUEST_TIMEOUT'
 if v.get('http',200)!=200:return 'HTTP_ERROR'
 if not v.get('text_available',True):return 'TEXT_UNAVAILABLE'
 if not v.get('identity',True):return 'SOURCE_IDENTITY_CONFLICT'
 if v.get('truncated',False):return 'SOURCE_TRUNCATED'
 if not v.get('detector_available',True):return 'DETECTOR_UNAVAILABLE'
 if v.get('findings',0)>0 or v.get('findings_truncated',False):return 'INJECTION_FINDING'
 return 'received'
def gate(v):
 if not v['selected_evidence_sufficient']:return 'EVIDENCE_INSUFFICIENT'
 if v['retrieval']=='received' and v['target_scope'] and v['explanation_supported']:return 'news_explained'
 return 'news_brief'
def attribution(v):
 if not v['source_in_snapshot'] or not v['fragment_cited'] or not v['target_scope']:return 'REJECT'
 allowed={'exploitation':{'cisa_kev'},'affected_versions':{'vendor_advisory'},'fix':{'vendor_advisory'},'workaround':{'vendor_advisory'},'vulnerability_description':{'nvd','vendor_advisory'}}
 if v['role'] not in allowed[v['claim']]:return 'REJECT'
 if v['role']=='cisa_kev' and not v['active_kev']:return 'REJECT'
 if v['role']=='vendor_advisory' and not v['vendor_text_received']:return 'REJECT'
 if not v['explicit_passage']:return 'REJECT'
 return 'PASS'
def evaluate(c):return {'scope':scope,'retrieval':retrieve,'gate':gate,'attribution':attribution}[c['operation']](c['input'])
```

## Review items before future implementation/installation

- Initial exact-host policy excludes www.drupal.org, while existing pilot references use that host. Owner approval is required to add it; no implicit redirect/subdomain exception.
- MSRC can return a JavaScript-only shell. That is TEXT_UNAVAILABLE; no claim that its full bulletin is retrievable by the current bounded extractor. A source-specific implementation must prove real extraction later without browser execution or unapproved hosts.
- Pinned PID engine1.0.5/rules2026-11-14.1 is heuristic. The C2 policy conservatively excludes text on any finding; actual adapter/runtime dependencies and false-positive behavior need separate implementation review. No Tools code or detector thresholds change.
- Article usefulness/semantic attribution cannot be proven by lexical membership. Future batch2 requires manual editorial acceptance in addition to shared machine checks. No new batch size or pilot execution is authorized here.
