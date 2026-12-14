"""Independent deterministic projection helpers. Normative vectors exercise PHP separately."""
import json,pathlib,re,math
N=pathlib.Path(__file__).parent
P=json.loads((N/'derivation-policy.json').read_text())
def product(vendor,value):
 return next((a['canonical'] for a in P['product_aliases'] if a['vendor'].casefold()==vendor.casefold() and a['input'].casefold()==value.casefold()),value)
def types(explicit,cwes,impact):
 if explicit:return list(dict.fromkeys(explicit))
 out=[P['cwe_map'][c] for c in cwes if c in P['cwe_map']]
 out += [r['type'] for r in P['conditional_cwe_map'] if r['cwe'] in cwes and re.search(r['impact_pattern'],impact,re.I)]
 out += [k for k,p in P['impact_patterns'].items() if re.search(p,impact,re.I)]
 return list(dict.fromkeys(out)) or (['unclassified'] if cwes or impact.strip() else [])
def entities(names):return list(dict.fromkeys(n for n in names if n.casefold() not in {x.casefold() for x in P['non_entity_words']}))
def vector(vector):
 text=vector
 if not re.match(r'^CVSS:3\.[01]/',text):return None
 allowed=dict(AV='NALP',AC='LH',PR='NLH',UI='NR',S='UC',C='HLN',I='HLN',A='HLN',E='XHFPU',RL='XUWTO',RC='XCRU',CR='XHML',IR='XHML',AR='XHML',MAV='XNALP',MAC='XLH',MPR='XNLH',MUI='XNR',MS='XUC',MC='XNLH',MI='XNLH',MA='XNLH');m={}
 for part in text.split('/')[1:]:
  kv=part.split(':')
  if len(kv)!=2 or kv[0] in m or kv[0] not in allowed or len(kv[1])!=1 or kv[1] not in allowed[kv[0]]:return None
  m[kv[0]]=kv[1]
 if set('AV AC PR UI S C I A'.split())-set(m):return None
 weights=dict(H=.56,L=.22,N=0);iss=1-math.prod(1-weights[m[k]] for k in ['C','I','A']);impact=6.42*iss if m['S']=='U' else 7.52*(iss-.029)-3.25*(iss-.02)**15
 if impact<=0:return '0'
 pr=dict(N=.85,L=.62,H=.27) if m['S']=='U' else dict(N=.85,L=.68,H=.5)
 exploit=8.22*dict(N=.85,A=.62,L=.55,P=.2)[m['AV']]*dict(L=.77,H=.44)[m['AC']]*pr[m['PR']]*dict(N=.85,R=.62)[m['UI']]
 n=math.floor(min((1 if m['S']=='U' else 1.08)*(impact+exploit),10)*100000+.5);v=n/100000 if n%10000==0 else (n//10000+1)/10
 return ('%.1f'%v).rstrip('0').rstrip('.')
def scores(text):
 try:obj=json.loads(text)
 except ValueError:obj={}
 out=[('%g'%v) for k,v in obj.items() if isinstance(obj,dict) and k in ['cvss','baseScore'] and type(v) in [int,float] and 0<=v<=10 and abs(v*10-round(v*10))<1e-8] if isinstance(obj,dict) else []
 out += [str(float(m))[:-2] if str(float(m)).endswith('.0') else str(float(m)) for m in re.findall(r'\bCVSS\b\s*(?:base\s*)?(?:score\s*)?[:=]?\s*(10(?:\.0)?|[0-9](?:\.[0-9])?)(?![0-9./])',text,re.I)]
 out += [v for t in re.findall(r'CVSS:3\.[01]/[A-Z0-9:/]+',text) if (v:=vector(t)) is not None]
 return list(dict.fromkeys(out))
def omission(text,key,value):return not value and re.search(P['omission_topics'][key],text,re.I) is not None

def mechanism(role,truncated,text):return bool(not truncated and role in P['mechanism_roles'] and any(re.search(P['mechanism_pattern'],sentence,re.I|re.S) and not re.search(P['mechanism_exclusions'],sentence,re.I) for sentence in re.split(r'[.!?]\s+',text)))
