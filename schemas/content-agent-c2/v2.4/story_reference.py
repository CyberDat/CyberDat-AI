"""Normative c2-facts/12 story predicates. No network, model or mutable globals."""
import json,pathlib,re,unicodedata
ROOT=pathlib.Path(__file__).resolve().parent
P=json.loads((ROOT/'story-policy.json').read_text());C=json.loads((ROOT/'attack-consequences.json').read_text())
V=json.loads((ROOT/'validation-rules.json').read_text())
# Rules of a later profile (v2.5/story-rules.json), set by group_reference for one call. None: this release, unchanged.
RULES=None
def rule(name,default):return default if RULES is None else RULES[name]
def norm(t):return unicodedata.normalize('NFC',t).translate(str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz'))
def scenario(kind,ids):
 if kind not in C['types'] or (not ids and kind!='unclassified') or len(ids)!=len(set(ids)) or any(x not in C['types'][kind] for x in ids):raise ValueError('SCENARIO_CONSEQUENCE_DENIED')
 return ' '.join([C['scenario_opening']]+['An attacker could '+C['types'][kind][x]+'.' for x in ids]+[C['scenario_bridge'],C['scenario_ending']])
def words(text):return re.findall(r"\b[^\W\d_]+(?:['’-][^\W\d_]+)*\b",text,re.UNICODE)
def prose(text,kind,product,terms=(),entities=()):
 text=unicodedata.normalize('NFC',text)
 if re.search(r'<\s*[a-zA-Z!/]|javascript:|\]\(',text):return 'FIELD_TEXT_INVALID'
 if re.search(r'\bimagin(?:e|ed|ing)\b',text,re.I) and kind!='scenario':return 'STYLE_HYPOTHETICAL'
 if re.search(r'(?<!\w)(?:v(?:ersion)?\s*)?\d+(?:\.\d+)+(?!\w)',text,re.I):return 'VERSION_IN_PROSE'
 masked=re.sub(r'\[[1-9][0-9]?\]',' ',text);masked=re.sub(r'\{\{(?:'+ '|'.join(P['placeholder_fields'])+r')\}\}',' ',masked)
 if '{{' in masked or '}}' in masked:return 'FACT_NOT_IN_EVIDENCE'
 if re.search(r'\d',masked):return 'NUMERIC_IN_PROSE'
 if kind=='explainer':
  if re.search(r'\bcritical\b',text,re.I):return 'EXPLAINER_FACT'
  if re.search(r'\[[0-9]+\]|\{\{',text):return 'EXPLAINER_FACT'
  masked=re.sub(r'(?<!\w)'+re.escape(product)+r'(?!\w)',' ',text,flags=re.I)
  if re.search(r'\b(?:CVE|CWE)-',masked,re.I):return 'EXPLAINER_FACT'
  if any(re.search(r'(?<!\w)'+re.escape(e)+r'(?!\w)',norm(masked)) for e in map(norm,entities)):return 'EXPLAINER_FACT'
 return 'PASS'
def warning(w,field,text,terms,entities):
 word=w.get('word','');policy=json.loads((ROOT/'scenario-policy.json').read_text());known=norm(word) in set(map(norm,terms))
 names=list(entities)+policy['recognized_entities']+[alias for row in json.loads((ROOT/'popular-products.json').read_text())['products'] for alias in row['aliases']]
 entity=bool(re.search(policy['entity_suffix'],word,re.I)) or any(re.search(r'(?<!\w)'+re.escape(word)+r'(?!\w)',alias,re.I) and re.search(r'(?<!\w)'+re.escape(alias)+r'(?!\w)',text,re.I) for alias in names) or norm(word) in set(map(norm,list(entities)+policy['recognized_entities'])) or bool(re.search(policy['entity_context'].replace('{word}',re.escape(word)),text,re.I))
 return 'PASS' if w.get('field')==field and w.get('rule')=='UNKNOWN_NAME' and w.get('level') in (['known','warn'] if known else ['warn']) and 0<len(word)<=80 and re.fullmatch(r'[^\W\d_]+',word,re.UNICODE) and not entity and re.search(r'(?<!\w)'+re.escape(word)+r'(?!\w)',text) else 'WARNING_DENIED'
def scenario_text(kind,ids,text,exploitation=False):
 try:scenario(kind,ids)
 except ValueError as e:return str(e)
 code=prose(text,'scenario','')
 if code!='PASS':return code
 if re.search(r'\[|\]|\{\{|\b(?:CVE|CWE)-',text,re.I):return 'NUMERIC_IN_PROSE'
 if not 80<=len(words(text))<=150:return 'SCENARIO_LENGTH'
 if not re.match(r'^Imagine\b',text):return 'SCENARIO_TEXT_UNSUPPORTED'
 p=json.loads((ROOT/'scenario-policy.json').read_text());t=norm(text)
 if any(re.search(v,t) for v in p['deny_patterns']):return 'SCENARIO_CONSEQUENCE_DENIED'
 if re.search(p['observed_pattern'],t):
  if not exploitation:return 'SCENARIO_TEXT_UNSUPPORTED'
  t=re.sub(p['observed_pattern'],' ',t)
 if not re.search(r'\b(?:can|could)\b',t) or re.search(r'\b(?:will|shall)\b',t):return 'SCENARIO_TEXT_UNSUPPORTED'
 found=[]
 for id,pat in p['effects'].items():
  if id=='read_site_data' and kind=='data_exposure':continue
  if re.search(pat,t):found.append(id);t=re.sub(pat,' ',t)
 if set(found)!=set(ids) or set(found)-set(C['types'][kind]):return 'SCENARIO_CONSEQUENCE_DENIED'
 for pat in p['neutral_patterns']:t=re.sub(pat,' ',t)
 for clause in re.findall(r'\b(?:can|could)\s+([^.!?;]*)',t):
  clause=re.sub(r'\b(?:and|also|then)\b',' ',clause).strip()
  if clause and not any(re.fullmatch(v,clause) for v in p['neutral_modals']):return 'SCENARIO_CONSEQUENCE_DENIED'
 if re.search(p['action_roots'],t):return 'SCENARIO_CONSEQUENCE_DENIED'
 return 'PASS'
def confirmed_exploitation(sources):
 for src in sources:
  if src.get('content_truncated') is not False:continue
  if src['role']=='cisa_kev':return True
  if src['role'] in ['vendor_advisory','cert_advisory']:
   for f in src['fragments']:
    for sentence in re.split(r'[.!?]\s*',f['text']):
     if re.search(r'\b(?:actively exploited|active exploitation|exploited in the wild)\b',sentence,re.I) and not re.search(r'\b(?:not|no|never|unconfirmed|unknown)\b',sentence,re.I):return True
 return False
def citation(text,fragments,claim,role,cvss=None):
 roles=rule('claims',json.loads((ROOT/'attribution-roles.json').read_text())['claims'])
 if role not in roles.get(claim,[]):return 'ATTRIBUTION_ROLE'
 joined=norm(' '.join(fragments));t=norm(rule('gloss',lambda z:z)(re.sub(r'\[[1-9][0-9]?\]|\{\{[a-z_]+\}\}',' ',text)))
 if re.search(r'\bcritical\b',t) and not (role=='nvd' and cvss is not None and float(cvss)>=9):return 'CITATION_UNSUPPORTED'
 for name in rule('names_with_not',[]):joined=joined.replace(name,name[4:])
 anchors=[] if claim in rule('anchor_free_claims',[]) else P['claim_anchors'].get(claim,[])
 if anchors and not any(a in joined for a in anchors):return 'CITATION_UNSUPPORTED'
 t=rule('without_access',lambda x,_j:x)(t,joined);plain=rule('grammar',None);own=(lambda x:x) if plain is None else (lambda x:re.sub(r"['’]s$",'',x))
 same=rule('same_words',{});stop=set(P['stop_words'])|set(plain or []);bag=lambda z:{same.get(x,x) for x in map(own,map(norm,words(z))) if x not in stop};a=bag(t);b=bag(joined)
 if a and len(a&b)*2<len(a):return 'CITATION_UNSUPPORTED'
 for sentence in re.split(r'[.!?]\s*',t):
  terms=bag(sentence)
  if not terms:continue
  parts=re.split(r'[.!?]\s*',joined);parts+=[y for z in parts for y in re.split(rule('clause',r'(?!)'),z)]
  matches=[z for z in parts if len(terms&bag(z))*2>=len(terms)]
  polarity=lambda z:bool(re.search(r'\b(?:not|never|no)\b',z))
  if not any(polarity(z)==polarity(sentence) for z in matches):return 'CITATION_UNSUPPORTED'
 return 'PASS'
def admission(groups,happened,attack,action):
 reasons=[]
 if len(set(groups))<2:reasons.append('INSUFFICIENT_INDEPENDENT_SOURCES')
 for ok,code in [(happened,'NO_WHAT_HAPPENED'),(attack,'NO_ATTACK_MECHANISM'),(action,'NO_DOCUMENTED_ACTION')]:
  if not ok:reasons.append(code)
 return {'decision':'card' if reasons else 'article','reasons':reasons or ['SUPPORTED_STORY'],'independent_groups':list(dict.fromkeys(groups))}
def source_url(url,approved_entries):
 from urllib.parse import urlsplit
 entries=json.loads((ROOT/'source-domains.json').read_text())['entries']
 try:
  p=urlsplit(url);port=p.port
 except ValueError:return 'SOURCE_URL_DENIED'
 hosts={host for e in entries if e['id'] in approved_entries for host in e['hosts']}
 if p.scheme!='https' or p.hostname not in hosts or p.netloc.split(':')[0]!=p.hostname or port not in [None,443] or p.username is not None or p.password is not None or p.query or p.fragment or re.search(r'[\x00-\x20\\]|%2[ef]|%5c|(?:^|/)\.\.(?:/|$)',url,re.I):return 'SOURCE_URL_DENIED'
 matches=[e for e in entries if e['id'] in approved_entries and p.hostname in e['hosts'] and any((p.path or '/').startswith(prefix) for prefix in e['path_prefixes'])]
 return 'PASS' if len(matches)==1 else 'SOURCE_PATH_DENIED'

def mask_quote_leads(masked,text,proof):
 for m in re.finditer(r'"([^"\n]+)"|“([^”\n]+)”',text):
  quote=m[1] or m[2]
  lead=re.match(r'(?:[Ff]irst|Your)(?=\s+\w)',quote)
  if lead and any(quote in (f or '') for f in proof):
   a=m.start()+1
   masked=masked[:a-1]+' '*(len(lead[0])+1)+masked[a+len(lead[0]):m.end()-1]+' '+masked[m.end():]
 return masked

def evaluate(v):
 if v['kind']=='quote':return mask_quote_leads(v['text'],v['text'],v['proof'])
 k=v['kind']
 if k=='exploitation':return 'CONFIRMED' if confirmed_exploitation(v['args']['sources']) else 'UNCONFIRMED'
 if k=='source_url':return source_url(**v['args'])
 if k=='prose':return prose(**v['args'])
 if k=='scenario':
  try:
   t=scenario(v['args']['attack_type'],v['args']['consequence_ids'])
   if 'text' in v['args']:return scenario_text(v['args']['attack_type'],v['args']['consequence_ids'],v['args']['text'],v['args'].get('exploitation',False))
   return 'PASS' if 80<=len(words(t))<=150 else 'SCENARIO_LENGTH'
  except ValueError as e:return str(e)
 if k=='citation':return citation(**v['args'])
 if k=='field_evidence':return field_evidence(**v['args'])
 if k=='warning':return warning(**v['args'])
 if k=='admission':return admission(**v['args'])['decision']
 if k=='repair':return 'PASS' if 0<=v['args']['count']<=2 else 'REPAIR_LIMIT'
 raise ValueError('unknown vector kind')
def exploitation_required(text):
 return bool(re.search(V['exploitation'],text,re.I) or re.search(V['wild'],text,re.I))

def field_evidence(text,attrs,markers,sources):
 # Only visible references count. Validate roles, fragment membership and citation support separately.
 visible=[a for a in attrs if a['marker'] in markers]
 if re.search(r'\bcritical\b',text,re.I) and not any(a['claim']=='severity' and sources.get(a['source_id'],{}).get('role')=='nvd' for a in visible):return 'CITATION_UNSUPPORTED'
 if not exploitation_required(text):return 'PASS'
 if any(a['claim']=='exploitation' for a in visible):return 'PASS'
 # Legacy worker can label this verbatim vendor sentence as part of the description.
 if re.search(V['exploitation'],text,re.I):return 'CITATION_UNSUPPORTED'
 def sentences(t):return [norm(v).strip() for v in re.split(r'[.!?\r\n]',t)]
 hits=[v for v in sentences(re.sub(r'\[[1-9][0-9]?\]','',text)) if re.search(V['wild'],v)]
 if len(hits)!=1 or hits[0] not in V['vendor_renderings']:return 'CITATION_UNSUPPORTED'
 for a in visible:
  src=sources.get(a['source_id'],{})
  if a['claim']=='vulnerability_description' and src.get('role')=='vendor_advisory' and src.get('content_truncated') is False:
   if any(f['id'] in a['fragment_ids'] and V['vendor_statement'] in sentences(f['text']) for f in src['fragments']):return 'PASS'
 return 'CITATION_UNSUPPORTED'

def safe_text(text,kind):
 if any(unicodedata.category(c) in ('Cn','Cs','Co','Cf') or (unicodedata.category(c)=='Cc' and c not in '\n\t') for c in text):raise ValueError('UNSUPPORTED_FACT_FORMAT')
 if kind=='fact':text=re.sub(r'["“”]','',text)
 if re.search(r'<\s*[a-z/!]|https?://|\[[^\]]*\]\(|```|["“”]',text,re.I):raise ValueError('ACTIVE_CONTENT')

def _load_atoms():
 import sys,importlib.util
 root=ROOT.parents[2];argv=sys.argv;sys.argv=['reference_facts5.py',str(root)]
 spec=importlib.util.spec_from_file_location('story_atoms',root/'tests/content-c2-contract-v3/reference_facts5.py');atoms=importlib.util.module_from_spec(spec);spec.loader.exec_module(atoms);sys.argv=argv;atoms.MARKERS.discard("vendor")
 return atoms

def validate_document(result,input):
 """Validate a schema-conforming document and its frozen support."""
 import sys
 atoms=_load_atoms()
 atoms.GROUP_VERSION_GRAMMAR=input.get('brief',{}).get('schema')=='cyberdat-content-worker-brief/2.5' and input.get('evidence_snapshot',{}).get('facts_policy')=='c2-facts/14'
 doc=result['document'];snap=input['evidence_snapshot'];support=snap['story_support'];sources={s['id']:s for s in snap['sources']};numbers={};fields={'/hook':{'kind':'fact','text':doc['hook']}}
 if 'cover_line' in doc:
  value=doc['cover_line']
  if type(value) is not str or not 1<=len(value)<=V['cover_line']['max_length']:raise ValueError('INVALID_SCHEMA')
  if not re.sub(r'[ \t\r\n\v\f]+','',value) or re.search(r'[\r\n<>]|…|\.{3}',value):raise ValueError('FIELD_TEXT_INVALID')
  fields['/cover_line']={'kind':'fact','text':value}
 if RULES is None and [k for k in ('flaw_line','attack_result') if k in doc]+[p for p in doc['how_attack_works'] if 'title' in p]:raise ValueError('INVALID_SCHEMA')
 cards=RULES['card_fields'](doc) if RULES is not None else {}
 if isinstance(doc['what_this_means'],list)==(RULES is None):raise ValueError('INVALID_SCHEMA')
 if RULES is not None and [i for i,p in enumerate(doc['what_this_means']) if p['kind']=='scene']!=[0]:raise ValueError('SCENARIO_TEXT_UNSUPPORTED')
 for section,code in (RULES['document']['required_sections'] if RULES is not None else {}).items():
  if not doc[section]:raise ValueError(code)       # an article that does not say how the attack works is no article
 for section in P['sections']:
  if section=='what_this_means' and RULES is None:fields['/'+section+'/text']=doc[section]
  else:
   for i,p in enumerate(doc[section]):fields[f'/{section}/{i}/text']=p
 fields.update(cards)
 fields['/cover/hook']={'kind':'explainer','text':doc['cover']['hook']}
 for i,t in enumerate(doc['cover']['scene_lines']):fields[f'/cover/scene_lines/{i}']={'kind':'explainer','text':t}
 def need(ok,code):
  if not ok:raise ValueError(code)
 if str(ROOT) not in sys.path:sys.path.insert(0,str(ROOT))
 from derivation_reference import product as normalized_product
 from_target=snap['scope']['target']
 need(snap['topic']['primary_cve']==from_target['cve']==support['facts']['cve'] and snap['topic']['product']==support['product']==normalized_product(from_target['vendor'],from_target['product']),'TARGET_MISMATCH')
 need(support['admission']['decision']=='article','ARTICLE_EVIDENCE_INSUFFICIENT')
 for i,s in enumerate(doc['sources']):
  need(s['number']==i+1 and s['number'] not in numbers and s['source_id'] in sources,'CITATION_NUMBERING');numbers[s['number']]=s;need(not set(s['fragment_ids'])-{f['id'] for f in sources[s['source_id']]['fragments']},'CITATION_UNKNOWN')
 from derivation_reference import entities as entity_filter
 scan_ledger=[f for f in snap['fact_ledger'] if f['kind']!='name' or entity_filter(f['aliases'])]
 terms=P['common_terms']+support['approved_terms'];entities=support['entity_names'];warnings=result.get('warnings',[])
 for w in warnings:need(w['field'] in fields and warning(w,w['field'],fields[w['field']]['text'],terms,entities)=='PASS','WARNING_DENIED')
 total=0
 for field,v in fields.items():
  t=v['text'];plain=t;identifiers=[]
  need(not any(unicodedata.category(c) in ('Cn','Cs') for c in t),'UNSUPPORTED_FACT_FORMAT')
  if v['kind']=='fact':
   for item in scan_ledger:
    if item.get('name_type')!='identifier':continue
    for hit in re.finditer(r'(?<![\w-])'+re.escape(item['aliases'][0])+r'(?![\w-]|\.\d)',t):
     a,b=hit.span();identifiers.append((a,b,item['id']));plain=plain[:a]+' '*(b-a)+plain[b:]
  if field in ('/hook','/cover_line'):need('{{affected_table}}' not in t,'FIELD_TEXT_INVALID')
  need(not any(bad in norm(t) for bad in V['banned']),'STYLE_EMPTY_PHRASE')
  total+=0 if field in ('/cover_line','/flaw_line','/attack_result') or field.startswith('/cover/') else len(words(t))
  if RULES is not None:
   # Profile rules: who says what, directive names, and the sentences built from frozen facts.
   own=[a for a in doc['attributions'] if a['field']==field];code=RULES['text'](field,v['kind'],t,own,numbers,sources,snap);need(code in ('PASS','NOTICE'),code)
   if code=='NOTICE':need(not [b for b in doc['fact_bindings'] if b['field']==field],'UNBOUND_FACT');continue
   plain=RULES['mask'](plain,own,sources,snap)
  told=RULES is not None and v['kind']=='explainer' and (field.startswith('/how_attack_works/') or field in cards)
  code=prose(plain,'scenario' if v['kind']=='scene' or told else v['kind'],support['product'],terms,entities);need(code=='PASS',code)
  safe_text(t,v['kind'])
  if v['kind']=='scenario':
   s=doc['what_this_means'];need(s['attack_type'] in support['attack_types'],'SCENARIO_CONSEQUENCE_DENIED');trace=result['provenance']['scenario']
   if trace['path']=='template_fallback':
    need(len(trace['repair_failures'])==2 and len([c for c in result['provenance']['calls'] if c['stage']=='repair'])==2 and scenario(s['attack_type'],s['consequence_ids'])==t,'SCENARIO_TEXT_UNSUPPORTED')
   else:
    scenario_mask=t
    scenario_mask=re.sub(r'(?<!\w)'+re.escape(support['product'])+r'(?!\w)',lambda m:' '*len(m[0]),scenario_mask,flags=re.I)
    try:need(not atoms.text_check(scenario_mask,[]),'EXPLAINER_FACT')
    except atoms.Rejected as e:raise ValueError(e.code)
    exploited=confirmed_exploitation(list(sources.values()))
    code=scenario_text(s['attack_type'],s['consequence_ids'],t,exploited);need(code=='PASS',code)
   need(80<=len(words(t))<=150,'SCENARIO_LENGTH');continue
  if v['kind']=='scene' or told:
   need(not re.search(r'\[|\]|\{\{|\b(?:CVE|CWE)-',t,re.I),'NUMERIC_IN_PROSE');masked=re.sub(r'(?<!\w)'+re.escape(support['product'])+r'(?!\w)',lambda m:' '*len(m[0]),plain,flags=re.I)
   for w in warnings:
    if w['field']==field:masked=re.sub(r'(?<!\w)'+re.escape(w['word'])+r'(?!\w)',lambda m:' '*len(m[0]),masked)
   try:atoms.text_check(masked,[f for f in scan_ledger if f['kind']=='name'])
   except atoms.Rejected as e:raise ValueError(e.code)
   need(not told or not [a for a in doc['attributions'] if a['field']==field],'EXPLAINER_FACT');code='PASS' if field.endswith('/title') else RULES['explained' if told else 'scene'](t,snap);need(code=='PASS',code);continue      # a title is compared with its card (card_rules)
  attrs=[a for a in doc['attributions'] if a['field']==field];masked=plain
  for w in warnings:
   if w['field']==field:masked=re.sub(r'(?<!\w)'+re.escape(w['word'])+r'(?!\w)',lambda m:' '*len(m[0]),masked)
  if v['kind']=='explainer':
   masked=re.sub(r'(?<!\w)'+re.escape(support['product'])+r'(?!\w)',lambda m:' '*len(m[0]),masked,flags=re.I);need(not attrs,'EXPLAINER_FACT')
   try:spans=atoms.text_check(masked,[])
   except atoms.Rejected as e:raise ValueError(e.code)
   need(not spans,'EXPLAINER_FACT');continue
  for slot in re.findall(r'\{\{([a-z_]+)\}\}',t):
   need(support['facts'].get(slot) not in [None,[], ''],'FACT_NOT_IN_EVIDENCE');proofs=[any(a['source_id']==o['source_id'] and not set(o['fragment_ids'])-set(a['fragment_ids']) and sources[o['source_id']]['role'] in rule('placeholder_fields',P['placeholder_fields'])[slot] and a['claim'] in P['placeholder_claims'][slot] for a in attrs) for o in support['fact_origins'][slot]];need(bool(proofs) and (all(proofs) if isinstance(support['facts'][slot],list) else any(proofs)),'UNBOUND_FACT')
  markers=[int(n) for n in re.findall(r'\[([1-9][0-9]?)\]',t)];need(markers and attrs,'ATTRIBUTION_MISSING')
  for n in markers:need(n in numbers and any(a['marker']==n for a in attrs),'CITATION_UNBOUND')
  code=field_evidence(t,attrs,markers,sources);need(code=='PASS',code)
  if field.startswith('/what_to_do/'):
   for a in attrs:need(a['claim'] in ['fix','workaround','how_to_check'],'ATTRIBUTION_ROLE')
  if field.startswith('/unknowns/'):
   need(re.search(r'^(?:the )?sources do not say\b',t,re.I),'STYLE_UNKNOWN_WORLD_ASSERTION')
   for a in attrs:
    need(a['claim']=='source_limit','ATTRIBUTION_ROLE');need(any(u['id']==a['support_id'] and a['source_id'] in u['sources_reviewed'] and not support['facts'].get(u['fact_key']) and re.search(rule('omission_topics',json.loads((ROOT/'derivation-policy.json').read_text())['omission_topics'])[u['fact_key']],t,re.I) for u in support['omissions']),'SUPPORT_UNKNOWN')
  if field.startswith('/how_attack_works/'):need(any(a['claim']=='attack_mechanism' for a in attrs),'ATTRIBUTION_MISSING')
  for a in attrs:
   src=sources.get(a['source_id']);selected=numbers.get(a['marker']);need(src and selected and selected['source_id']==a['source_id'] and not set(a['fragment_ids'])-set(selected['fragment_ids']),'CITATION_UNKNOWN');fragments=[f['text'] for f in src['fragments'] if f['id'] in a['fragment_ids']]
   if a['marker'] in markers:
    masked=mask_quote_leads(masked,t,[src.get('title',''),*fragments])
   if src['role']=='cyberdat_context':
    need(field.startswith('/what_to_do/') and a['claim']=='how_to_check' and a['marker'] in markers and '{{' not in t,'ATTRIBUTION_ROLE')
    need(all(src['context_provenance']['field_map'].get(fid) in P['context_checks'] for fid in a['fragment_ids']),'ATTRIBUTION_ROLE')
    check=re.sub(r'\[\d+\]','',t).strip(' .\n\t')
    need(check and any(norm(check) in norm(f) for f in fragments),'CITATION_UNSUPPORTED')
   if field.startswith('/unknowns/'):continue
   if RULES is not None:need(RULES['bound'](support,a,src),'CITATION_UNSUPPORTED')
   elif a['claim']=='attack_mechanism':need(__import__('derivation_reference').mechanism(src['role'],src['content_truncated'],' '.join(fragments)),'CITATION_UNSUPPORTED')
   code=citation(t,fragments,a['claim'],src['role'],support['facts']['cvss']);need(code=='PASS',code)
  masked=re.sub(r'\[[1-9][0-9]?\]|\{\{[a-z_]+\}\}',lambda m:' '*len(m[0]),masked)
  safe_text(masked,'masked')
  try:spans=atoms.text_check(masked,scan_ledger)
  except atoms.Rejected as e:raise ValueError(e.code)
  bindings=[b for b in doc['fact_bindings'] if b['field']==field];need(len(spans)+len(identifiers)==len(bindings),'UNBOUND_FACT')
  # Entity identity is snapshot-wide. An identifier or numeric atom is local evidence.
  for b in bindings:
   item=next((f for f in scan_ledger if f['id']==b['fact_id']),None)
   need(item and type(b['location_index']) is int and 0<=b['location_index']<len(item['locations']),'UNBOUND_FACT')
   loc=item['locations'][b['location_index']]
   src=sources.get(loc['source_id'])
   ptr=re.fullmatch(r'/sources/([0-9]+)/(?:fragments/([0-9]+)/text|vendor_bulletin/advisory_id)',loc['pointer'])
   need(src and ptr and int(ptr[1])<len(snap['sources']) and snap['sources'][int(ptr[1])] is src,'UNBOUND_FACT')
   if ptr[2] is None:
    need(item.get('name_type')=='identifier','UNBOUND_FACT')
    continue
   need(int(ptr[2])<len(src['fragments']),'UNBOUND_FACT')
   frag=src['fragments'][int(ptr[2])]
   need(0<=loc['start']<loc['end']<=len(frag['text']),'UNBOUND_FACT')
   literal=frag['text'][loc['start']:loc['end']]
   try:canonical=atoms.CANON[item['kind']](literal)
   except atoms.Rejected:raise ValueError('UNBOUND_FACT')
   need(canonical==item['canonical'],'UNBOUND_FACT')
   if item['kind']!='name' or item.get('name_type')=='identifier':
    need(any(a['source_id']==src['id'] and frag['id'] in a['fragment_ids'] for a in attrs),'UNBOUND_FACT')
  for start,end,fid in identifiers:
   bound=next((b for b in bindings if b['start']==start and b['end']==end and b['fact_id']==fid),None)
   item=next(f for f in scan_ledger if f['id']==fid)
   need(bound and 0<=bound['location_index']<len(item['locations']),'UNBOUND_FACT')
   loc=item['locations'][bound['location_index']];src=sources[loc['source_id']]
   if loc['pointer'].endswith('/vendor_bulletin/advisory_id'):
    need(src['role']=='vendor_advisory' and (src.get('vendor_bulletin') or {}).get('advisory_id','').upper()==t[start:end],'UNBOUND_FACT')
    fragids={f['id'] for f in src['fragments'] if snap['scope']['target']['cve'] is not None and re.search(r'(?<![\w-])'+re.escape(snap['scope']['target']['cve'])+r'(?![\w-])',f['text'],re.I)}
   else:
    f=src['fragments'][int(loc['pointer'].split('/')[4])];fragids={f['id']}
    need(f['text'][loc['start']:loc['end']]==t[start:end],'UNBOUND_FACT')
   need(any(a['source_id']==src['id'] and fragids.intersection(a['fragment_ids']) for a in attrs),'UNBOUND_FACT')
  mapping=atoms.comparison(atoms.list_comparison_source(masked))[1];expected=identifiers+[(mapping[a][0],mapping[b-1][1],fid) for a,b,_,fid in spans];actual=[(b['start'],b['end'],b['fact_id']) for b in bindings];need(sorted(actual)==sorted(expected),'UNBOUND_FACT')
 for a in doc['attributions']:need(fields.get(a['field'],{}).get('kind')=='fact','ATTRIBUTION_FIELD')
 for b in doc['fact_bindings']:need(fields.get(b['field'],{}).get('kind')=='fact','UNBOUND_FACT')
 if RULES is not None:
  gap=RULES['told'](doc,snap);need(gap is None,gap)
  code=RULES['card_rules'](doc,snap);need(code=='PASS',code)
 need(not support['facts']['fixed_versions'] or any('{{fixed_versions}}' in p['text'] or '{{affected_table}}' in p['text'] for p in doc['what_to_do']),'FIX_VERSIONS_MISSING')
 for hook in [doc['hook'],doc['cover']['hook']]:
  short=[rule('cover_name',lambda z:z)(support['product'])] if hook is doc['cover']['hook'] else []
  need(any(re.search(r'(?<!\w)'+re.escape(name)+r'(?!\w)',hook,re.I) for name in [support['product']]+short+P['product_aliases'].get(support['product'],[])),'STYLE_HEADLINE')
 title=re.sub(r'\[[1-9][0-9]?\]','',doc['hook']);title=re.sub(r'\{\{([a-z_]+)\}\}',lambda m:' · '.join(support['facts'][m[1]]) if isinstance(support['facts'].get(m[1]),list) else (support['facts'].get(m[1]) or ''),title).strip();need(0<len(title)<=110,'STYLE_HEADLINE')
 if 'cover_line' in doc:
  rendered=re.sub(r'\[[1-9][0-9]?\]','',doc['cover_line']);rendered=re.sub(r'\{\{([a-z_]+)\}\}',lambda m:' · '.join(support['facts'][m[1]]) if isinstance(support['facts'].get(m[1]),list) else (support['facts'].get(m[1]) or ''),rendered).strip()
  need(0<len(rendered)<=V['cover_line']['max_length'],'FIELD_TEXT_INVALID')
 low,high=P['word_count'] if RULES is None else RULES['document']['word_count']
 if RULES is not None and RULES['document']['flag'] in doc.get('flags',[]):low,high=RULES['document']['short_minimum'],low-1
 need(low<=total<=high,'STORY_LENGTH');return 'PASS'

def provenance(p,g,cover_repairs=0,most_repairs=2):
 def need(ok,code='INVALID_PROVENANCE'):
  if not ok:raise ValueError(code)
 calls=p['calls'];cover=[c for c in calls if 'scope' in c];need(len(cover)<=cover_repairs and all(c['stage']=='repair' and c is calls[-1] for c in cover),'REPAIR_LIMIT');repairs=[c for c in calls if c['stage']=='repair' and c not in cover];need(len(repairs)<=most_repairs,'REPAIR_LIMIT');need(p['scenario']['path']=='model' or (len(repairs)==2 and len(p['scenario']['repair_failures'])==2));base=[];seen=False;models={m['name']:m for m in g['allowed_models']};duration=0;ti=0;to=0;known=True
 for i,c in enumerate(calls):
  need(c['index']==i+1 and c['role']==c['stage']);need(c['model'] in models and c['model_digest']==models[c['model']]['digest'] and c['parameters']==(dict(g['parameters'],temperature=c['parameters']['temperature']) if c['stage']=='scenario' and 0<=c['parameters']['temperature']<=0.7 else g['parameters']));duration+=c['duration_ms']
  if c['tokens']['input'] is None:known=False
  else:need(c['tokens']['input']<=g['parameters']['num_ctx'] and c['tokens']['output']<=g['parameters']['max_output_tokens']);ti+=c['tokens']['input'];to+=c['tokens']['output']
  if c['stage']=='scenario':
   need(0<i<len(calls)-1 and not seen and calls[i-1]['stage']=='draft' and calls[i+1]['stage']=='verify' and c['model']==calls[i-1]['model']==calls[i+1]['model'] and c['outcome']=='ok')
   continue
  if c['stage']=='repair':
   seen=True;need(c['model']==p['model'] and c['model_digest']==p['model_digest'] and (p['scenario']['path']=='template_fallback' or c in cover or i<len(calls)-1 or c['outcome']=='ok'))
  else:need(not seen);base.append(c)
 need(p['parameters']==g['parameters'] and len(calls)<=g['max_calls'])
 if any(c['stage']=='scenario' and c['model']!=p['model'] for c in calls):
  need(any(c['stage']=='scenario' and c['model']==p['model'] for c in calls))
 need(duration<=p['duration_ms']+1000)
 need(p['tokens']=={'input':ti,'output':to,'unavailable_reason':None} if known else p['tokens']=={'input':None,'output':None,'unavailable_reason':'not_reported'})
 need(len(base)>=3)
 for i,stage in enumerate(['plan','draft','verify']):need(base[-3+i]['stage']==stage and base[-3+i]['outcome']=='ok' and base[-3+i]['model']==p['model'])
 primary=g['allowed_models'][0]['name'];backup=g['allowed_models'][1]['name']
 if p['model']==primary:need(len(base)==3 and p['fallback_reason'] is None)
 else:
  need(p['model']==backup and 3<len(base)<=6 and p['fallback_reason'] is not None);prior=base[:-3]
  for i,c in enumerate(prior):need(c['model']==primary and c['stage']==['plan','draft','verify'][i] and (i==len(prior)-1 or c['outcome']=='ok'))
  need(prior[-1]['outcome']=={'primary_unavailable':'unavailable','primary_timeout':'timeout','primary_invalid_json':'invalid_json'}.get(p['fallback_reason']))
 return 'PASS'

def materialize(case):
 import copy
 x=copy.deepcopy(json.loads((ROOT/'example.story.json').read_text()))
 for patch in case.get('patches',[]):
  parts=[v.replace('~1','/').replace('~0','~') for v in patch['path'].split('/')[1:]];target=x
  for part in parts[:-1]:target=target[int(part)] if isinstance(target,list) else target[part]
  key=int(parts[-1]) if isinstance(target,list) else parts[-1]
  if patch.get('remove'):del target[key]
  else:target[key]=copy.deepcopy(patch['value'])
 return dict(case,**x)

if __name__=='__main__':
 import sys
 for line in sys.stdin:
  try:print(json.dumps({'verdict':evaluate(json.loads(line))}))
  except Exception:print(json.dumps({'verdict':'INVALID_SCHEMA'}))
