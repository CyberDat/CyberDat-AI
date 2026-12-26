"""Normative c2-bulletin-group/1 predicates. Inherits every story fact/content predicate from 2.4."""
import copy,datetime,hashlib,importlib.util,json,pathlib,re,unicodedata
ROOT=pathlib.Path(__file__).parent
R=json.loads((ROOT/'story-rules.json').read_text(encoding='utf-8'));CNA=json.loads((ROOT.parent/'identity/cna-owners.json').read_text(encoding='utf-8'));D=json.loads((ROOT.parent/'v2.4/derivation-policy.json').read_text(encoding='utf-8'))
spec=importlib.util.spec_from_file_location('c2_retrieval',ROOT.parent/'identity/retrieval_reference.py');RETRIEVAL=importlib.util.module_from_spec(spec);spec.loader.exec_module(RETRIEVAL)
spec=importlib.util.spec_from_file_location('c2_inherited_story',ROOT.parent/'v2.4/story_reference.py');STORY=importlib.util.module_from_spec(spec);spec.loader.exec_module(STORY)
spec=importlib.util.spec_from_file_location('c2_identity',ROOT.parent/'identity/reference.py');IDENTITY=importlib.util.module_from_spec(spec);spec.loader.exec_module(IDENTITY)
def need(ok,code):
 if not ok:raise ValueError(code)
def norm(t):return ' '.join(unicodedata.normalize('NFC',t).casefold().replace('_',' ').split())
def key(v,p):return hashlib.sha256((norm(v)+'\0'+norm(p)).encode()).hexdigest()
def boundary(t,a,b):
 word=lambda c:c=='_' or unicodedata.category(c)[0] in 'LMN'
 return (a==0 or not word(t[a-1])) and (b==len(t) or not word(t[b]))
def cves(t):return {m.group().upper() for m in re.finditer(r'CVE-[0-9]{4}-[0-9]{4,}',t,re.I) if boundary(t,*m.span())}
def literal(t,name):return any(boundary(t,*m.span()) for m in re.finditer(re.escape(name),t,re.I))
def legacy(value):
 x=copy.deepcopy(value);s=x['evidence_snapshot'];s['schema']='cyberdat-content-evidence/2.4';s['facts_policy']='c2-facts/12';s.pop('bulletin_group',None);x['brief']['schema']='cyberdat-content-worker-brief/2.4';x['brief']['document_revision']='5';x['brief'].pop('covered_cves',None);return x

def validate_group(input):
 s=input['evidence_snapshot'];b=input['brief'];g=s['bulletin_group'];cs=g['cves'];target=s['scope']['target']
 need(b['schema']=='cyberdat-content-worker-brief/2.5' and b['document_revision']=='6' and s['facts_policy']=='c2-facts/14','UNSUPPORTED_PROTOCOL')
 need(cs==sorted(set(cs)) and 1<=len(cs)<=8 and b['covered_cves']==cs and target['cve']==cs[0],'TARGET_MISMATCH')
 pk=key(target['vendor'],target['product']);need(g['product_sha256']==pk and g['bulletin_group_sha256']==hashlib.sha256((g['bulletin_url']+'\0'+pk).encode()).hexdigest(),'TARGET_MISMATCH')
 family=g.get('product_family')
 if family is not None:need(IDENTITY.family_members(family['literal'])==family['members'] and target['product'] in [family['literal'],IDENTITY.display_product(family['literal']),IDENTITY.family_name(family['members'])],'TARGET_MISMATCH')
 ids=set();members=set()
 for m in g['members']:
  need(m['research_id'] not in ids and m['cve'] in cs,'TARGET_MISMATCH');ids.add(m['research_id']);members.add(m['cve'])
 need(sorted(members)==cs,'TARGET_MISMATCH')
 sources={src['id']:src for src in s['sources']}
 for src in s['sources']:
  if 'transport_provenance' in src:need(RETRIEVAL.provenance(src['transport_provenance']) and src['transport_provenance']['final_url']==src['url'] and src['transport_provenance']['wire_sha256']==src['content_sha256'],'SOURCE_ORIGIN_INVALID')
  for f in src['fragments']:need(not cves(f['text'])-set(cs),'TARGET_MISMATCH')
 verified=set()
 for src in s['sources']:
  c=src.get('cna_record')
  if c is not None:
   owner=cna_owner(c,target['vendor']);need(owner is not None and src['role']=='vendor_advisory' and c['cve'] in cs and src['url']==cna_url(c['cve']) and src['origin']['registry_entry']=='cve-program' and src['origin']['independence_group']==owner['independence_group'],'SOURCE_ORIGIN_INVALID')
 need(any(src['url']==g['bulletin_url'] and (src.get('vendor_bulletin') or {}).get('response_sha256')==g['bulletin_sha256'] for src in s['sources']),'SOURCE_ORIGIN_INVALID')
 for p in g['verified_pairs']:
  src=sources.get(p['source_id']);record=(src or {}).get('cna_record')
  if record is not None:
   # The vendor's own record is about exactly one CVE; several products of one vendor still have to be named in it.
   ok=record['cve']==p['cve'] and src['content_truncated'] is False and p['product_sha256']==pk and p['cve'] in cs and any(f['id'] in p['fragment_ids'] and p['cve'] in cves(f['text']) for f in src['fragments']) and (family is None or len(family['members'])<2 or any(IDENTITY.named(f['text'],target['product'],family) for f in src['fragments']))
   need(ok and p['cve'] not in verified,'SOURCE_ORIGIN_INVALID');verified.add(p['cve']);continue
  need(src and src['role']=='vendor_advisory' and src['content_truncated'] is False and src['url']==g['bulletin_url'] and src.get('vendor_bulletin',{}).get('response_sha256')==g['bulletin_sha256'] and p['product_sha256']==pk and p['cve'] in cs,'SOURCE_ORIGIN_INVALID')
  ok=any(f['id'] in p['fragment_ids'] and p['cve'] in cves(f['text']) and IDENTITY.named(f['text'],target['product'],family) for f in src['fragments'])
  need(ok and p['cve'] not in verified,'SOURCE_ORIGIN_INVALID');verified.add(p['cve'])
 need(sorted(verified)==cs,'SOURCE_ORIGIN_INVALID');return 'PASS'

def rules(snapshot):
 """The story rules of this snapshot: None for c2-story-derivation/1, else the v2.4 tables with the additions of story-rules.json."""
 if 'derivation_policy' not in snapshot:return None
 need(snapshot['derivation_policy']==R['policy'],'UNSUPPORTED_PROTOCOL')
 add=lambda table,more:{k:v+[x for x in more.get(k,[]) if x not in v] for k,v in table.items()}
 return {'claims':add(json.loads((STORY.ROOT/'attribution-roles.json').read_text())['claims'],R['claims_added']),'placeholder_fields':add(STORY.P['placeholder_fields'],R['placeholder_roles_added']),
  'anchor_free_claims':R['anchor_free_claims'],'omission_topics':dict(json.loads((STORY.ROOT/'derivation-policy.json').read_text())['omission_topics'],**R['omission_topics_added']),'bound':bound,'text':text_rules,'mask':mask,'document':R['document'],'same_words':R['same_words']['map'],'names_with_not':R['same_words']['names_with_not'],'clause':R['same_words']['clause'],'grammar':R['same_words']['grammar'],'without_access':without_access,'gloss':without_gloss,'told':told,'scene':scene,'explained':explained,'card_fields':card_fields,'card_rules':card_rules,'cover_repair':R['cover_repair']['calls'],'repairs':R['repairs']['calls'],'cover_name':cover_name}
def bound(support,a,src):
 """attack_mechanism cites a frozen description passage, a fix from CISA KEV its required action; a placeholder may add its own fragment."""
 inside=lambda origins:bool(set(a['fragment_ids'])&{f for o in origins if o['source_id']==src['id'] for f in o['fragment_ids']})
 if a['claim']=='attack_mechanism':return inside(support['mechanism_origins'])
 if a['claim']=='fix' and src['role']=='cisa_kev':return inside(support['action_origins'])
 if a['claim']=='vulnerability_description' and src['role']=='cisa_kev':return any(f['id'] in a['fragment_ids'] and R['kev_description_locator'] in f['locator'] for f in src['fragments'])
 return True
def sentences(text):return [x for x in re.split(r'[.!?](?:\s+|$)|\n',text) if len(STORY.words(x))>=3 and not re.match(r'\s*note\b',x,re.I)]
def mechanism_origins(s):
 """Every fragment of article_support.attack_step_support that is a complete official description passage."""
 sources={x['id']:x for x in s['sources']};out=[]
 for u in s['article_support']['attack_step_support']:
  src=sources.get(u['source_id']);need(src and src['role'] in D['mechanism_roles'] and src['content_truncated'] is False,'ATTRIBUTION_ROLE')
  for f in src['fragments']:
   if f['id'] in u['fragment_ids']:
    need(len(f['text'])>=R['description_min_length'],'EVIDENCE_INSUFFICIENT');o={'source_id':src['id'],'fragment_ids':[f['id']]}
    if o not in out:out.append(o)
 return out
def action_origins(s):
 """The frozen action passages: of the vendor, or the required action of the CISA KEV record."""
 sources={x['id']:x for x in s['sources']};out=[]
 for u in s['article_support']['action_support']:
  src=sources.get(u['source_id']);need(src and src['content_truncated'] is False,'ATTRIBUTION_ROLE')
  for f in src['fragments']:
   if f['id'] in u['fragment_ids']:
    need(src['role']=='vendor_advisory' or (src['role']=='cisa_kev' and R['kev_action_locator'] in f['locator']),'ATTRIBUTION_ROLE');o={'source_id':src['id'],'fragment_ids':[f['id']]}
    if o not in out:out.append(o)
 return out
def undisclosed(s,origins):
 """True when the vendor says what the flaw is and nothing more: the description passages hold one sentence."""
 texts=[];sources={x['id']:x for x in s['sources']}
 for o in origins:texts+=[' '.join(x.split()) for f in sources[o['source_id']]['fragments'] if f['id'] in o['fragment_ids'] for x in sentences(f['text'])]
 return len(set(map(STORY.norm,texts)))<=R['attack_details']['undisclosed_max_sentences']

# ---- who says what
def _parts(text):return [x for x in re.split(r'(?<=[.!?])(?:\s+|$)|\n',text) if x.strip()]
def fix_statement(text):
 """The first sentence of an official passage that says a fix exists, or None."""
 return next((x for x in _parts(text) if re.search(R['fix_statement']['pattern'],x,re.I) and not re.search(R['fix_statement']['denied'],x,re.I)),None)
def fix_withdrawn(texts):
 """The vendor no longer supports the product or plans no release: a patch in the source code is no fix a reader can install."""
 return any(re.search(R['fix_statement']['withdrawn'],t,re.I) for t in texts)
def statement_actors(s):
 """{act: actors whose own evidence carries it}. CISA lists exploitation and sets the deadline; it never ships a fix."""
 T=R['statements'];sources=[x for x in s['sources'] if x['content_truncated'] is False];kev=[x for x in sources if x['role']=='cisa_kev'];vendor=[f['text'] for x in sources if x['role']=='vendor_advisory' for f in x['fragments']]
 seen=any(re.search(T['vendor_exploitation'],p,re.I) and not re.search(T['vendor_exploitation_denied'],p,re.I) for t in vendor for p in _parts(t))
 return {'exploitation':({'cisa'} if kev else set())|({'vendor'} if seen else set()),'fix':{'vendor'} if s['article_support']['affected_rows'] or any(fix_statement(t) for t in vendor) else set(),'deadline':{'cisa'} if any('cisa_original.dueDate' in f['locator'] for x in kev for f in x['fragments']) else set()}
def statement_mismatch(text,vendor,actors):
 """The act a sentence gives to the wrong party ('the developers confirmed' what only CISA lists), or None."""
 T=R['statements'];names='(?:'+'|'.join(re.escape(n) for n in sorted({vendor,*(x for x in re.findall(r'^\w+',vendor) if len(x)>2)},key=lambda n:(-len(n),n)))+')'
 who={'vendor':r'\b(?:'+T['vendor']+T['gap']+'|'+names+T['name_gap']+')','cisa':r'\b'+T['cisa']+T['gap']};by={'vendor':r'\bby\s+(?:the\s+)?(?:'+T['vendor']+'|'+names+r')\b','cisa':r'\bby\s+(?:the\s+)?'+T['cisa']+r'\b'}
 for part in _parts(re.sub(r'\[[1-9][0-9]?\]','',text)):
  for actor in ['vendor','cisa']:
   if actor not in actors['exploitation'] and re.search(T['exploitation']+r'\b',part,re.I) and (not re.search(T['hypothetical'],part,re.I) or re.search(T['observed'],part,re.I)) and (re.search(who[actor]+T['say']+r'\b[^.]{0,160}?\b'+T['exploitation']+r'\b',part,re.I) or re.search(r'\b'+T['say']+r'\s+'+by[actor],part,re.I)):return 'exploitation'
   if actor not in actors['fix'] and re.search(who[actor]+T['fix_verb']+r'\b[^.]{0,80}?\b'+T['fix_object']+r'\b',part,re.I):return 'fix'
   if actor not in actors['deadline'] and re.search(who[actor]+T['deadline_verb']+r'\b[^.]{0,100}?\b'+T['deadline'],part,re.I):return 'deadline'
 return None
def directive_names(attrs,sources):
 out=set()
 for a in attrs:
  src=sources.get(a['source_id'],{})
  if src.get('role') in ['cisa_kev','cert_advisory']:out|={m[0] for f in src['fragments'] if f['id'] in a['fragment_ids'] for m in re.finditer(R['directives']['pattern'],f['text'])}
 return out
def mask_directives(text,attrs,sources):
 """Digits stay forbidden, except in the name of a directive written exactly as the cited CISA text writes it."""
 names=directive_names(attrs,sources);blank=lambda m:' '*len(m[0])
 for n in sorted(names,key=lambda n:(-len(n),n)):text=re.sub(r'(?<![\w-])'+re.escape(n)+r'(?![\w-])(?! [A-Z])' if re.fullmatch(R['directives']['number'],n) else r'(?<![\w-])'+re.escape(n)+r'(?![\w-])',blank,text)
 for n in sorted({re.match(R['directives']['number'],n)[0] for n in names}):text=re.sub(r'(?<![\w-])'+re.escape(n)+r'(?![\w-])(?! [A-Z])',blank,text)
 return text
def directive_distorted(text,attrs,sources):
 """'the fixed release guidance' for CISA's directive: every word that qualifies the guidance stands in the cited CISA text."""
 V=R['directives'];cited=[f['text'] for a in attrs if a['claim']=='fix' and sources.get(a['source_id'],{}).get('role')=='cisa_kev' for f in sources[a['source_id']]['fragments'] if f['id'] in a['fragment_ids']]
 if not cited:return False
 known={w for t in cited for w in re.findall(r'[a-z]+',STORY.norm(t))};fold=lambda w:re.sub(r"['’]s$",'',STORY.norm(w))
 for m in re.finditer(r"((?:[\w'’-]+ ){1,8})(?:"+V['nouns']+r')\b',re.sub(r'\{\{[a-z_]+\}\}',' ',text),re.I):
  for w in reversed(m[1].split()):
   w=fold(w)
   if w in V['stop'] or re.search(r'\d',w):break
   if w not in V['neutral'] and not set(re.findall(r'[a-z]+',w))<=known:return True
 # ... and what the guidance is said to be about: 'CISA guidance on the fixed release'
 for m in re.finditer(r"\b(?:"+V['nouns']+r") (?:on|about|for|regarding) ((?:[\w'’-]+ ?){1,8})",text,re.I):
  for w in [w for w in map(fold,m[1].split()) if w not in V['stop']][:3]:
   if re.search(r'\d',w):break
   if w not in V['neutral'] and not set(re.findall(r'[a-z]+',w))<=known:return True
 return False
def mask_names(text,snap,cited=None):
 official=cited if cited is not None else [f['text'] for s in snap['sources'] if s['role']!='cyberdat_context' and s['content_truncated'] is False for f in s['fragments']]
 own={norm(a) for f in snap['fact_ledger'] if f['kind']=='name' for a in f['aliases']}
 bound_names=[] if cited is None else [x.span() for f in snap['fact_ledger'] if f['kind']=='name' for a in f['aliases'] for x in re.finditer(r'(?<!\w)'+re.escape(a)+r'(?!\w)',text,re.I)]
 def one(m):
  if len(m[0].split(' '))>1 and cited is not None and norm(m[0]) not in own and any(re.search(r'(?<![\w-])'+re.escape(m[0])+r'(?![\w-])',t) for t in official):return re.sub(r'\S',' ',m[0])
  words=m[0].split(' ');out=[];i=0;at=[m.start()+sum(len(w)+1 for w in words[:k]) for k in range(len(words))];held=[any(a<=p<b for a,b in bound_names) for p in at]
  while i<len(words):
   n=next((n for n in range(len(words)-i,0,-1) if not any(held[i:i+n]) and any(re.search(r'(?<![\w-])'+re.escape(' '.join(words[i:i+n]))+r'(?![\w-])',t) for t in official)),0)
   out+=[' '*len(w) for w in words[i:i+n]] if n else [words[i]];i+=n or 1
  return ' '.join(out)
 text=re.sub(R['source_names']['pattern'],one,text)
 return re.sub(R['source_names']['small_numbers'],lambda m:' '*len(m[0]),text) if cited is None else text
def mask(text,attrs,sources,snap):
 """Digits stay forbidden, except in a directive the cited CISA text names and in the exact name of the vendor or the product."""
 text=mask_directives(text,attrs,sources);t=snap['scope']['target'];evidence=[f['text'] for s in snap['sources'] for f in s['fragments']]
 for n in sorted({n for n in (t['vendor']+' '+t['product'],t['product'],snap['story_support']['product'],t['vendor']) if re.search(r'[0-9]',n)},key=lambda n:(-len(n),n)):
  if any(n in e for e in evidence):text=re.sub(r'(?<![\w-])'+re.escape(n)+r'(?![\w-])',lambda m:' '*len(m[0]),text)
 for n in sorted({m[0] for e in evidence for m in re.finditer(R['digit_names']['pattern'],e)},key=lambda n:(-len(n),n)):text=re.sub(r'(?<![\w.-])'+re.escape(n)+r'(?![\w-]|\.\d)',lambda m:' '*len(m[0]),text)
 # The full name joins two frozen names ("Vercel Next.js"): it is what the target says, in every kind of text.
 text=re.sub(r'(?<!\w)'+re.escape(full_name(snap))+r'(?!\w)',lambda m:' '*len(m[0]),text)
 return mask_names(text,snap,[f['text'] for a in attrs for f in sources.get(a['source_id'],{'fragments':[]})['fragments'] if f['id'] in a['fragment_ids']]) if attrs else mask_names(re.sub(r'(?<!\w)'+re.escape(snap['story_support']['product'])+r'(?!\w)',lambda m:' '*len(m[0]),text,flags=re.I),snap)

# ---- sentences built from frozen facts
def bare(text):return re.sub(r'\s*\[[1-9][0-9]?\]','',text).strip()
def full_name(snap):
 t=snap['scope']['target'];p=snap['story_support']['product'];return p if norm(p).startswith(re.match(r'\S+',norm(t['vendor']))[0]) else t['vendor']+' '+p
def step_text(text):
 """A step as a reader sees it: without link targets and empty lines. "[1]" of a setting is written \\[1\\], so that it is no citation."""
 def line(l):
  l=re.sub(R['steps']['example'],'.',l,flags=re.I);l=re.sub(R['steps']['reference'],' […]',re.sub(r'\s*\[\s*"[^"\]]*"\s*\]','',l),flags=re.I);l=re.sub(r'https?://([^\s<>"”)\]]*[^\s<>"”)\].,;:])',lambda m:m[1] if len(m[1])<=120 and re.fullmatch(r'[\w./~-]+',m[1],re.A) else R['steps']['link'],l);l=re.sub(R['steps']['row_tail'],'',l.rstrip())
  return ' '.join(re.sub(r'\[([1-9][0-9]?)\]',r'\\[\1\\]',l).split())
 return '\n'.join(x for x in map(line,re.sub(R['steps']['wrap'],' ',text).split('\n')) if x)
def quote(text):
 """The vendor's words in the story: sentences in quotation marks, steps as a list, commands indented. No word is changed."""
 V=R['steps'];rows=[];state=None;lines=step_text(text).split('\n')
 for l in lines:
  if re.search(V['bullet'],l):rows.append(['li',re.sub(V['bullet'],'',l)]);state='bullets'
  elif re.search(V['number'],l):rows.append(['no',l]);state='bullets'
  elif state=='commands' and re.search(V['command'],l):rows.append(['code',l])
  elif state=='data' and re.search(r'[.!?]$',l) and len(STORY.words(l))>=8:rows.append(['p',l]);state=None
  elif state in ['steps','data'] and re.search(V['datum'],l) and (state=='data' or not re.search(r'[.!?]$',l)):rows.append(['code',l]);state='data'
  elif state in ['steps','commands','data'] and not l.endswith(':'):rows.append(['li',l])
  else:rows.append(['p',l]);state=None
  if l.endswith(':'):state='commands' if re.search(V['command_intro'],l,re.I) else 'steps'
 if len(rows)>1 and all(k=='p' and len(l)<=160 and not re.search(r'[.!?:]$',l) for k,l in rows):rows=[['code' if any(x[1][:1].isupper() for x in rows) and re.search(V['command'],l) else 'li',l] for _k,l in rows]
 if len(rows)>2 and all(k=='p' and re.search(V['orders'],l) for k,l in rows):rows=[['li',l] for _k,l in rows]
 out=[]
 for i,(k,l) in enumerate(rows):
  if k!='p':out.append({'li':'- ','no':'','code':'    '}[k]+l)
  elif i and rows[i-1][0]=='p':out[-1]=out[-1][:-1]+'\n'+l+'”'
  else:out.append('“'+l+'”')
 return ('\n' if rows[0][0]!='p' else ' ')+'\n'.join(out)
def listed(xs,last=' and '):return xs[0] if len(xs)==1 else ', '.join(xs[:-1])+last+xs[-1]
def due_date(text):
 m=re.fullmatch(r'([0-9]{4})-([0-9]{2})-([0-9]{2})',text.strip());return f"{int(m[3])} {R['months'][int(m[2])-1]} {m[1]}" if m and 1<=int(m[2])<=12 else None
def flaws(snap):
 """[(cve, KEV source, listed on)] of the exploited flaws of a bulletin group, the one to begin with first; [] for a single flaw."""
 V=R['flaws'];cs=(snap.get('bulletin_group') or {}).get('cves') or [];out=[]
 for src in snap['sources']:
  if src['role']!='cisa_kev':continue
  get=lambda x:next((f for f in src['fragments'] if x in f['locator']),None);c=next((c for x in src['fragments'] if 'cisa_original.cveID' in x['locator'] for c in cves(x['text'])),None);day=get(R['kev_date_locator']);says=get(R['kev_description_locator'])
  if c in cs and day is not None and due_date(day['text']) and says is not None and c not in [x[0] for x in out]:out.append((c,src,due_date(day['text']),2*bool(re.search(V['open'],says['text'],re.I))+bool(re.search(V['strong'],says['text'],re.I)),next(x['id'] for x in src['fragments'] if 'cisa_original.cveID' in x['locator'])))
 return [] if len(cs)<2 or not out else [(c,s,d,i) for c,s,d,_n,i in sorted(out,key=lambda x:(-x[3],x[0]))]
def code_lines(snap):
 """[{key, section, claim, source_id, fragment_ids, options}]: every sentence the frozen facts give, in the order of the story."""
 L=R['lines'];t=snap['scope']['target'];art=snap['article_support'];values={'vendor':t['vendor'],'name':full_name(snap),'cves':listed((snap.get('bulletin_group') or {}).get('cves') or [t['cve']])};out=[]
 def fill(texts,**more):
  v={**values,**more};return [re.sub(r'\{([a-zA-Z0-9]+)\}',lambda m:v[m[1]],x) for x in texts]
 upcoming=lambda x:bool(re.search(R['upcoming']['pattern'],x,re.I));number=r'(?:[vV]|[A-Z]{1,3}\.?)?[0-9]+(?:\.[0-9]+)+(?:-[0-9][0-9.]*)?'
 def line(key,section,claim,source,fragments,options):out.append({'key':key,'section':section,'claim':claim,'source_id':source,'fragment_ids':fragments,'options':options})
 kev=lambda src:next((c for x in src['fragments'] if 'cisa_original.cveID' in x['locator'] for c in cves(x['text'])),None)
 many=flaws(snap);group=(snap.get('bulletin_group') or {}).get('cves') or []
 if many:
  every=len(many)==len(group);line('flaws','what_happened','exploitation',many[0][1]['id'],[many[0][3]],fill(L['flaws' if every else 'flaws_some'],count=R['chronology']['numbers'][len(group)],listed=listed(sorted(x[0] for x in many)),lead=many[0][0]))
  for c,src,day,i in many[1:]:
   says=next(f for f in src['fragments'] if R['kev_description_locator'] in f['locator']);line('flaw:'+c,'what_happened','exploitation',src['id'],[i,says['id']],fill(L['flaw'],cve=c,listed=day,text=' '.join(says['text'].split()).replace('"','')))
 for src in snap['sources']:
  f=next((f for f in src['fragments'] if R['kev_ransomware_locator'] in f['locator']),None) if src['role']=='cisa_kev' else None
  if f and f['text'].strip()=='Known' and kev(src):line('ransomware','what_happened','exploitation',src['id'],[f['id']],fill(L['ransomware'],cve=kev(src)));break
 when=chronology(snap)
 if when:line('chronology','what_happened','vulnerability_description',when[0],[when[1]],fill(when[2],**when[3]))
 C=R['conditions']
 for src in snap['sources']:
  f=next((f for f in src['fragments'] if C['locator'] in f['locator']),None) if src.get('cna_record') and (not many or src['cna_record']['cve']==many[0][0]) else None
  if f is None:continue
  k={g:next((v for v,x in C['source'][g].items() if x in f['text']),None) for g in ['AV','PR','UI']}
  if None in k.values():continue
  open_text=k['UI']=='N' and any(re.search(C['user_in_text'],y['text'],re.I) for x in snap['sources'] if x['role'] in ['vendor_advisory','cisa_kev'] for y in x['fragments'] if '#template=' not in y['locator'])
  local=k['AV']=='L' and k['UI']=='R';way=fill([C['local_user'] if local else C['line']['AV'][k['AV']]])[0]
  line('conditions','what_this_means','vulnerability_description',src['id'],[f['id']],fill(L['conditions'],AV=way,needs=C['local_needs'][k['PR']] if local else C['alone'][k['PR']] if open_text else C['needs'][k['PR']+k['UI']]));break
 for src in snap['sources']:
  f=next((f for f in src['fragments'] if R['kev_description_locator'] in f['locator']),None) if src['role']=='cisa_kev' and (not many or kev(src)==many[0][0]) else None;says=[' '.join(x.split()).replace('"','') for x in _parts(f['text']) if re.search(R['setting_name'],x)] if f else []
  if says and not any(says[0] in u['text'] for u in art.get('step_support') or []):line('setting','what_this_means','vulnerability_description',src['id'],[f['id']],fill(L['setting'],text=says[0]));break
 for src in snap['sources']:
  f=next((f for f in src['fragments'] for x in R['spread']['locators'] if x in f['locator'] and spread(f)),None) if src['role']=='cisa_kev' else None
  if f:line('spread','what_this_means','vulnerability_description',src['id'],[f['id']],fill(L['shared' if 'notes' in f['locator'] else 'spread'],text=spread(f)));break
 rows=art['affected_rows'];steps=art.get('step_support') or []
 if rows:
  fixed=[];kb=[r for r in rows if re.fullmatch(r'KB[0-9]{5,}',r['fixed'])];later=[r for r in rows if upcoming(r['fixed'])];moved=[r for r in rows if r not in later and not re.search(r'[0-9]',r['fixed'])]
  parts=list(dict.fromkeys(r['component'] for r in rows));extra=lambda x:re.search(r'\b(?:plug-?in|extension|add-?on|module|connector|agent)\b',x,re.I)
  if all(extra(x) for x in parts) and not extra(values['name']) and len(parts)<=6:line('parts','what_happened','vulnerability_description',rows[0]['source_id'],list(dict.fromkeys(f for r in rows for f in r['fragment_ids'])),fill(L['parts'],parts=listed(parts)))
  for r in rows:
   if r in later or r in moved or r in kb:continue
   for x in (r['fixed'].split(', ') if all(re.fullmatch(number,x) for x in r['fixed'].split(', ')) else [r['fixed']]):
    if x not in fixed:fixed.append(x)
  ids=list(dict.fromkeys(f for r in rows for f in r['fragment_ids']));own=other_product(snap,parts);fill_own=lambda x,**more:fill(x,**{**({'name':own} if own else {}),**more});texts=fill_own(L['fix_one'],releases=fixed[0]) if len(fixed)==1 else fill_own(L['fix_many'],releases=listed(fixed,' or ')) if 1<len(fixed)<=4 and len({tuple(sorted({r['fixed'] for r in rows if r['component']==x and r not in later and r not in moved and r not in kb})) for x in parts})==1 else fill_own(L['fix_none']) if not fixed and later else fill_own(L['fix_table'])
  if len({r['source_id'] for r in rows})==1:
   line('fix','what_to_do','fix',rows[0]['source_id'],ids,[x+'\n{{affected_table}}' for x in texts])
   for i,r in enumerate(later):
    out_of=re.search(number,r['fixed']);line('later%d'%i,'what_to_do','fix',r['source_id'],r['fragment_ids'],fill(L['pending_open'] if not out_of else L['pending_row_now'] if any(u['kind'] in ['workaround','mitigation'] for u in steps) else L['pending_row'],branches=r['vulnerable'],releases=out_of[0] if out_of else ''))
   for i,r in enumerate(kb):line('kb%d'%i,'what_to_do','fix',r['source_id'],r['fragment_ids'],fill(L['kb_row'],branches=r['vulnerable'],kb=r['fixed']))
   for x in dict.fromkeys(r['fixed'] for r in moved):
    mine=[r for r in moved if r['fixed']==x];line('moved%d'%[*dict.fromkeys(r['fixed'] for r in moved)].index(x),'what_to_do','fix',rows[0]['source_id'],list(dict.fromkeys(f for r in mine for f in r['fragment_ids'])),fill(L['moved_component' if any(u['kind']=='note' and re.search(R['steps']['component_update'],u['text'],re.I) for u in steps) and any(u['kind']=='howto' for u in steps) else 'moved'],branches=listed([r['vulnerable'] for r in mine]),text=x.rstrip('.')))
 if not rows:
  part=only_part(values['name'],steps)
  if part:line('parts','what_happened','vulnerability_description',part[1]['source_id'],part[1]['fragment_ids'],fill(L['parts'],parts=listed(part[0])))
 for src in snap['sources']:
  same=(src.get('cna_record') or {}).get('same_vulnerability')
  if same:line('also','what_to_do','fix',src['id'],[next((f['id'] for f in src['fragments'] if '#template=cna-affected/1' in f['locator']),src['fragments'][0]['id'])],fill(L['also'],releases=listed(same['releases']),cve2=same['cve']))
 for src in snap['sources']:
  f=next((f for f in src['fragments'] if R['source_fix']['locator'] in f['locator'] and R['source_fix']['line'] in f['text']),None) if src['role']=='vendor_advisory' else None
  if f and not fix_withdrawn([x['text'] for x in src['fragments']]):line('source_fix','what_to_do','fix',src['id'],[f['id']],fill(L['source_fix'] if any(l['key']=='spread' for l in out) else L['source_fix_only']));break
 if not rows and not any(u['kind'] in R['look_up']['instead'] or (u['kind']=='record' and re.search(R['look_up']['record'],u['text'])) for u in steps) and not any(l['key']=='source_fix' for l in out):
  vendor=[x for x in snap['sources'] if x['role']=='vendor_advisory'];src=next((x for x in vendor if not x.get('cna_record')),None);unknown='ask' if any(o['fact_key']=='fixed_versions' for o in snap['story_support']['omissions']) else 'ask_record' if src is None else 'look_up';src=src or next(iter(vendor),None)
  if src and not fix_withdrawn([f['text'] for x in vendor for f in x['fragments']]):line('look_up' if unknown=='look_up' else 'ask','what_to_do','fix',src['id'],[src['fragments'][0]['id']],fill(L[unknown]))
 V=R['steps'];torn=disagree(snap,steps)
 if torn:line('disagree','what_to_do','fix',torn[1]['source_id'],torn[1]['fragment_ids'],fill(L['disagree'],release=torn[0]))
 for kind in V['order']:
  n=0
  for u in steps:
   if u['kind']!=kind:continue
   n+=1
   free=kind=='record' and re.search(V['free'],u['text']) is not None
   told=kind=='record' and not rows and re.search(R['look_up']['fixed'],u['text']) is not None and not any(x['kind'] in ['fix','builds'] for x in steps)
   claim='workaround' if kind=='no_workaround' else 'fix' if free or told else V['claims'][kind];section='what_to_do' if free or told else 'what_this_means' if kind in V['means'] else 'what_to_do'
   if kind=='builds':texts=fill(L['builds_more' if rows else 'builds'],builds=fixed_builds(u['text']))
   elif kind=='fix' and re.search(V['boilerplate'],u['text'],re.I):texts=fill(L['released'])
   else:
    say=quote(u['text']);use=L['record_free' if free else 'record_fix' if told else kind]
    if kind=='fix':use=L['fix'][2:] if rows or n>1 else L['fix_list'] if say.startswith('\n') else L['fix'][:2]
    if kind=='mitigation':use=use[2:] if n>1 else use[:2]
    if kind=='eol':use=use[2:] if n>1 else use[:2]
    if kind=='check' and re.search(V['trace'],u['text']):use=L['check_trace']
    if kind=='unfixed' and any(x['kind'] in ['workaround','mitigation'] for x in steps):use=L['unfixed_now']
    texts=fill(use,**({} if kind in V['fixed_wording'] else {'quote':say}))
   line(u['id'],section,claim,u['source_id'],u['fragment_ids'],texts)
 for src in snap['sources']:
  if src['role']!='cyberdat_context':continue
  for name in ['check_version','check_exposure','after_patching']:
   f=next((f for f in src['fragments'] if src['context_provenance']['field_map'].get(f['id'])==name),None)
   if f:line('context_'+name,'what_to_do','how_to_check',src['id'],[f['id']],fill(L['context'][name],text=f['text']))
 for src in snap['sources']:
  f=next((f for f in src['fragments'] if R['kev_due_locator'] in f['locator']),None) if src['role']=='cisa_kev' else None;due=due_date(f['text']) if f else None;cve=kev(src)
  if due and cve:
   same=[c for c,x,_d,_i in many if any(R['kev_due_locator'] in y['locator'] and y['text'].strip()==f['text'].strip() for y in x['fragments'])]
   line('cisa','what_to_do','fix',src['id'],[f['id']],fill(L['cisa_past' if f['text'].strip()<snap['created_at'][:10] else 'cisa'],due=due,cve=listed(sorted(same)) if len(same)>1 else cve))
   for c,x,_d,_i in many:
    y=next((y for y in x['fragments'] if R['kev_due_locator'] in y['locator']),None)
    if c not in same and c!=cve and y is not None and due_date(y['text']):line('cisa:'+c,'what_to_do','fix',x['id'],[y['id']],fill(L['cisa_more'],cve=c,due=due_date(y['text'])))
   break
 for src in snap['sources']:
  f=next((f for f in src['fragments'] if R['kev_description_locator'] in f['locator']),None) if src['role']=='cisa_kev' else None;says=[' '.join(x.split()).replace('"','') for x in _parts(f['text']) if re.search(R['eol_note']['pattern'],x,re.I)] if f else []
  if says:line('eol_note','what_to_do','fix',src['id'],[f['id']],fill(L['eol_note'],text=' '.join(says)));break
 return out
def cover_name(product):
 """The product as the cover can hold it: the whole name, or its first words when it is too long."""
 most=R['cover_name']['max']
 if len(product)<=most:return product
 words=product.split(' ');n=next((n for n in range(len(words)-1,0,-1) if len(' '.join(words[:n]))<=most and not re.search(r'(?:^| )(?:and|or|of|the|for)$',' '.join(words[:n]),re.I)),1);return ' '.join(words[:n])
def other_product(snap,parts):
 """The product the table of releases is about, when it is another one than the KEV entry names ("Google Chrome" for a flaw in "Chromium V8"), or None."""
 t=snap['scope']['target'];own={w for x in [t['product'],snap['story_support']['product']] for w in norm(x).split()}|set(norm(t['vendor']).split())
 return t['vendor']+' '+parts[0] if len(parts)==1 and re.search(R['fix_table']['other_product'],parts[0]) and not set(norm(parts[0]).split())&own else None
def only_part(name,steps):
 """(components, step) when every line of the vendor's record names a part of the product ("SAP NetWeaver Enterprise Portal"), or None."""
 units=[u for u in steps if u['kind']=='record'];parts=list(dict.fromkeys(m for u in units for m in re.findall(r'(?m)^([^:\n]{3,120}): (?:affected|not affected)\b',u['text'])));head=norm(name)+' '
 return (parts,units[0]) if units and 0<len(parts)<=3 and all(norm(x).startswith(head) and not re.search(r'[0-9]',x[len(name):]) for x in parts) else None
def disagree(snap,steps):
 """(release, step): the release the vendor's record names as the last affected one and the vendor's advice as the fix, or None."""
 fixes='\n'.join(u['text'] for u in steps if u['kind']=='fix')
 for u in steps:
  if u['kind']!='record':continue
  for m in re.finditer(r'(?m): affected (?:[^\n]* )?through ([0-9]+(?:\.[0-9]+)+)\.$',u['text']):
   if re.search(r'(?<![\w.-])'+re.escape(m[1])+r'(?![\w-]|\.[0-9])',fixes):return m[1],u
 return None
def spread(f):
 """The sentence of CISA that says the software is part of other products, or None."""
 V=R['spread'];return next((' '.join(x.split()).replace('"','') for x in _parts(f['text']) if re.search(V['note'] if 'notes' in f['locator'] else V['pattern'],x,re.I) and '://' not in x),None)
def fixed_builds(text):
 return ', '.join(dict.fromkeys(m[1]+(' ('+('hotpatch ' if 'hotpatch' in m[2].lower() else '')+'KB'+m[3]+')' if m[3] else '') for m in (re.match(R['steps']['build'],l.strip()) for l in text.split('\n')) if m))
def span(days):
 """"one day", "14 days", "about 19 months", "more than three years"."""
 W=R['chronology']['numbers'];word=lambda n:W[n] if n<len(W) else str(n)
 if days<=60:return word(days)+(' day' if days==1 else ' days')
 return 'about '+word((days*100+1522)//3044)+' months' if days<730 else 'more than '+word(days//365)+' years'
def chronology(snap):
 """(source, fragment, wordings, values): the vendor's CVE record against the CISA listing of the same CVE."""
 V=R['chronology']
 for src in snap['sources']:
  c=src.get('cna_record') or {};day=c.get('date_published')
  if not day or day>snap['created_at'][:10]:continue
  for kev in snap['sources']:
   f=next((f for f in kev['fragments'] if R['kev_date_locator'] in f['locator']),None) if kev['role']=='cisa_kev' and any(c['cve'] in cves(x['text']) for x in kev['fragments']) else None
   if f is None or not due_date(f['text']):continue
   n=(datetime.date.fromisoformat(f['text'].strip())-datetime.date.fromisoformat(day)).days;say=span(abs(n))
   return src['id'],src['fragments'][0]['id'],V['same' if n==0 else 'before' if n>0 else 'after'],{'cve':c['cve'],'published':due_date(day),'n':say}
 return None
def step_support(s):
 """Every frozen step is a literal passage of a complete text of the vendor."""
 sources={x['id']:x for x in s['sources']};V=R['steps']
 for u in s['article_support'].get('step_support') or []:
  src=sources.get(u['source_id']);need(src and src['role']=='vendor_advisory' and src['content_truncated'] is False,'ATTRIBUTION_ROLE')
  need(len(u['text'])<=V['max_length'] and len(u['fragment_ids'])==1 and any(f['id']==u['fragment_ids'][0] and (set(u['text'].split('\n'))<=set(f['text'].split('\n')) if u['kind'] in V['by_line'] and '\n' in u['text'] else u['text'] in f['text']) for f in src['fragments']) and (fixed_builds(u['text']) if u['kind']=='builds' else not re.search(r'\{\{|\}\}|https?://',step_text(u['text']))),'FACT_NOT_IN_EVIDENCE')
 need(not lost_step(s),'VENDOR_STEP_LOST')
def lost_step(s):
 """True when a vendor text has a passage under "Workaround" and no frozen step comes from it."""
 V=R['steps'];units=s['article_support'].get('step_support') or []
 for src in s['sources']:
  if src['role']!='vendor_advisory' or src['content_truncated'] is not False:continue
  for f in src['fragments']:
   if f['kind']=='cve_metadata' or '#subject=' in f['locator'] or '#template=' in f['locator']:continue
   lines=[x.strip() for x in f['text'].split('\n') if x.strip()];at=next((i for i,x in enumerate(lines) if re.search(V['heading'],x,re.I)),0 if '/workarounds/' in f['locator'] else None)
   if at is None:continue
   body=lines[at:] if '/workarounds/' in f['locator'] else lines[at+1:]
   if any(len(STORY.words(x))>=5 or re.search(V['none'],x,re.I) for x in body[:1]) and not any(u['kind'] in ['workaround','no_workaround','mitigation','fix','advice'] for u in units):return True
 return False
def without_gloss(text):
 """The text without the asides that explain a word ("a buffer (a reserved piece of memory)"); one that speaks of the attacker, the flaw or an effect stays."""
 return re.sub(R['same_words']['gloss'],lambda m:m[0] if re.search(R['same_words']['gloss_claim'],m[0],re.I) else ' ',text)
def without_access(text,joined):
 """"... without a password" is no claim of its own when an official text says that the attacker needs no account."""
 N=R['scene']['negation'];return re.sub(N['access'],' ',text,flags=re.I) if re.search(N['open'],joined,re.I) else text
def words_of(text,ignore=()):
 same=R['same_words']['map'];stop=set(STORY.P['stop_words'])|set(ignore);return {same.get(w,w) for w in map(STORY.norm,STORY.words(text)) if w not in stop and same.get(w,w) not in stop}
def hedge_dropped(text,passages,names,least=2):
 """The first sentence that tells as certain what its source only calls possible ("lets attackers run code" for "potentially execute code"), or None."""
 V=R['hedge'];ignore=set(V['ignore'])|words_of(names);bag=lambda t:words_of(re.sub(V['word'],' ',t,flags=re.I),ignore)
 for x in _parts(bare(text)):
  mine=bag(x)
  if re.search(V['word'],x,re.I) or not mine or not re.search(V['about'],x,re.I):continue
  free=bound=0
  for s in {y for t in passages for y in _parts(t)}:
   m=re.search(V['word'],s,re.I)
   if m is None:free=max(free,len(mine&bag(s)));continue
   narrow=[len(mine&bag(k[1])) for k in re.finditer('(?:'+V['narrow']+')([^,;.]*)',s,re.I)]
   before,after=mine&bag(s[:m.start()]),mine&bag(s[m.end():])
   if narrow and max(narrow)>=least:bound=max(bound,max(narrow))
   elif len(after)>len(before):bound=max(bound,len(after))
   else:free=max(free,len(before|after))
  if bound>=least and bound>free:return x
 return None
def code_names(snap):
 """Names of variables, functions and flags the official texts use; the names of the target are words."""
 V=R['code_names'];t=snap['scope']['target'];known=set(V['plain'])|{STORY.norm(w) for x in [t['vendor'],t['product'],*snap['story_support']['entity_names']] for w in re.findall(r'\w+',x)};out=set(V['jargon'])
 for src in snap['sources']:
  if src['role'] not in ['vendor_advisory','nvd','cisa_kev']:continue
  for f in src['fragments']:
   if f['kind']!='cve_metadata' and '#template=' not in f['locator']:
    for p in V['sources']:out|={STORY.norm(m[1]) for m in re.finditer(p,f['text'])}
 return out-known
def code_name(text,snap):
 V=R['code_names'];names=code_names(snap);t=snap['scope']['target'];plain=re.sub(r'\{\{[a-z_]+\}\}',' ',bare(text))
 for x in sorted({t['vendor'],t['product'],*snap['story_support']['entity_names']},key=lambda x:(-len(x),x)):plain=re.sub(r'(?<!\w)'+re.escape(x)+r'(?!\w)',' ',plain,flags=re.I)
 parts={STORY.norm(w) for src in snap['sources'] for f in src['fragments'] for m in re.finditer(V['parts'],f['text']) for w in m.groups() if w}
 m=next((m for m in re.finditer(V['shape'],plain) if STORY.norm(m[0]) not in parts),None);names-=parts;return m[0] if m else next((w for w in re.findall(r'\w+',plain) if STORY.norm(w) in names),None)
def text_rules(field,kind,text,attrs,numbers,sources,snap):
 plain=bare(text)
 for l in code_lines(snap):
  if field.startswith('/'+l['section']+'/') and plain in l['options']:
   a=attrs[0] if len(attrs)==1 else None;n=numbers.get(a['marker']) if a else None
   return 'NOTICE' if kind=='fact' and a and a['claim']==l['claim'] and a['source_id']==l['source_id'] and set(l['fragment_ids'])<=set(a['fragment_ids']) and n and n['source_id']==a['source_id'] and not set(a['fragment_ids'])-set(n['fragment_ids']) and re.findall(r'\[([1-9][0-9]?)\]',text)==[str(a['marker'])] else 'ATTRIBUTION_ROLE'
 if code_name(text,snap):return 'CODE_NAME_IN_PROSE'
 if not field.startswith(('/what_to_do/','/unknowns/','/cover/')) and re.search(R['advice']['pattern'],plain,re.I):return 'ADVICE_MISPLACED'
 cited=[f['text'] for a in attrs for f in sources.get(a['source_id'],{'fragments':[]})['fragments'] if f['id'] in a['fragment_ids']];t=snap['scope']['target'];names=t['vendor']+' '+t['product']+' '+snap['story_support']['product']
 if kind=='fact' and hedge_dropped(text,cited,names,1 if field in ['/hook','/cover_line'] else 2):return 'HEDGE_DROPPED'
 # A headline ("flaw lets attackers in") is certain only when an effect of the source is.
 effects=[x for f in cited for x in _parts(f) if re.search(R['hedge']['effect'],x,re.I)]
 if field in ['/hook','/cover_line'] and effects and not re.search(R['hedge']['word'],plain,re.I) and all(re.search(R['hedge']['word'],x,re.I) for x in effects):return 'HEDGE_DROPPED'
 H=R['headline']
 if field in ['/hook','/cover_line'] and re.search(H['denied'],text,re.I):return 'STYLE_HEADLINE'
 if field=='/hook' and not (re.search(H['actor'],text,re.I) and re.search(H['can'],text,re.I)):return 'STYLE_HEADLINE'
 if statement_mismatch(text,snap['scope']['target']['vendor'],statement_actors(snap)):return 'ATTRIBUTION_ROLE'
 return 'ATTRIBUTION_ROLE' if kind=='fact' and directive_distorted(text,attrs,sources) else 'PASS'
def one_of(snap):
 """"Portal and DXP", "NG/MF": two products under one name, and a workplace runs one of them: "Liferay DXP", "DXP"."""
 t=snap['scope']['target'];parts=[x.strip() for x in re.split(r' and |/',snap['story_support']['product'])]
 if parts[0].endswith(' core') and len(parts)==1:return [parts[0][:-5]]      # "Drupal core" is Drupal to everybody who runs it
 return [] if len(parts)<2 else [y for x in parts for y in ([x] if len(x)>2 else [])+[t['vendor']+' '+x] if y]
def scene(text,snap):
 """PASS or why this is no scene of this flaw. Names and digits are checked by the document rules."""
 V=R['scene'];parts=[x for x in re.split(r'(?<=[.!?])\s+',text.strip()) if x]
 if not re.search(V['opening'],text):return 'SCENARIO_TEXT_UNSUPPORTED'
 if not V['sentences'][0]<=len(parts)<=V['sentences'][1] or not V['words'][0]<=len(STORY.words(text))<=V['words'][1]:return 'SCENARIO_LENGTH'
 if re.search(V['denied'],text,re.I):return 'SCENARIO_TEXT_UNSUPPORTED'
 names=[snap['story_support']['product']];rows=snap['article_support']['affected_rows'];own=other_product(snap,list(dict.fromkeys(r['component'] for r in rows)));names+=[rows[0]['component']] if own else []
 if not any(re.search(r'(?<!\w)'+re.escape(n)+r'(?!\w)',text,re.I) for n in names) and not any(re.search(r'(?<!\w)'+re.escape(n)+r'(?!\w)',text) for n in one_of(snap)):return 'SCENE_GENERIC'
 return explained(text,snap,'SCENARIO_TEXT_UNSUPPORTED',True)
def explained(text,snap,code='EXPLAINER_FACT',scene=False):
 """PASS when every sentence about the attacker or the flaw stands in an official source; for the scene and for the explanation of the attack.
 The workplace a scene has introduced before ("your clinic") is no claim: its words are left out of the comparison."""
 V=R['scene'];N=V['negation'];same=R['same_words']['map'];parts=[x for x in re.split(r'(?<=[.!?])\s+',text.strip()) if x];sayings=[]
 stop=set(STORY.P['stop_words'])|set(V['everyday'])|set(R['same_words']['grammar']);bag=lambda t:{same.get(w,w) for w in (re.sub(r"['’]s$",'',STORY.norm(z)) for z in STORY.words(t)) if w not in stop and not re.search(r"n['’]t$",w)}
 for src in snap['sources']:
  if src['role']!='cyberdat_context' and src['content_truncated'] is False:
   for f in src['fragments']:
    if f['kind']!='cve_metadata' and (src['role']!='cisa_kev' or R['kev_description_locator'] in f['locator']):sayings+=[(bag(x),bool(re.search(N['strict'],re.sub(N['access'],' ',x,flags=re.I),re.I)),bool(re.search(N['soft'],x,re.I)),bool(re.search(N['open'],x,re.I))) for y in re.split(r'(?<=[.!?])\s+|\n',re.sub(r'(?<=[a-z])-(?=[a-z])',' ',f['text'])) for x in dict.fromkeys([y]+re.split(R['same_words']['clause'],y)) if x.strip()]
 W=R['conditions'];sayings+=[(bag('attacker '+W['line']['AV'][k].replace('{name}','system')),False,False,False) for k,v in W['source']['AV'].items() if any(v in f['text'] for src in snap['sources'] if src['content_truncated'] is False for f in src['fragments'] if W['locator'] in f['locator'])]
 known=set().union(*(s[0] for s in sayings)) if sayings else set();free=any(s[3] for s in sayings);t=snap['scope']['target'];names=bag(t['vendor']+' '+t['product']+' '+snap['story_support']['product'])|{'system','software'}      # "the system", "this tool": the product by another word
 place=set();about=False
 for x in (re.sub(V['purpose'],' ',without_gloss(y),flags=re.I) if scene else without_gloss(y) for y in parts):
  about=about or bool(re.search(V['somebody'],x,re.I))
  if not re.search(V['claim'],x,re.I) or scene and not about:place|=(bag(x)-known) if scene else set();continue
  if free:x=re.sub(N['access'],' ',x,flags=re.I)
  if hedge_dropped(x,[f['text'] for src in snap['sources'] if src['role']!='cyberdat_context' and src['content_truncated'] is False for f in src['fragments'] if f['kind']!='cve_metadata' and (src['role']!='cisa_kev' or R['kev_description_locator'] in f['locator'])],t['vendor']+' '+t['product']+' '+snap['story_support']['product']):return 'HEDGE_DROPPED'
  mine=bag(x)-names-place;no=bool(re.search(N['strict'],x,re.I))
  # an effect hung on at the end (", potentially compromising the files of your team") needs a source of its own
  if any(z and len(z&known)*2<len(z) for z in (bag(y)-names-place for y in re.split(V['tail'],x,flags=re.I)[1:])):return code
  if mine and (len(mine&known)*2<len(mine) or not any((n==no or no and soft) and len(mine&b)>=min(2,len(mine)) for b,n,soft,_o in sayings)):return code
 return 'PASS'
def card_fields(doc):
 """The short texts of the page: the titles of the cards, what the software does wrong, what the attacker gains."""
 return {**{f'/how_attack_works/{i}/title':{'kind':'explainer','text':p['title']} for i,p in enumerate(doc['how_attack_works']) if 'title' in p},**{'/'+k:{'kind':'explainer','text':doc[k]} for k in ('flaw_line','attack_result') if k in doc}}
def card_title(title,text,snap):
 """PASS when the first word and at least half of the words of a title stand in its card or in an official text, and it is as careful as the card."""
 t=snap['scope']['target'];names=t['vendor']+' '+t['product']+' '+snap['story_support']['product'];free=words_of(names)|set(R['cards']['neutral']);mine=words_of(title,free);pool=words_of(text)
 for src in snap['sources']:
  if src['role']!='cyberdat_context' and src['content_truncated'] is False:
   for f in src['fragments']:
    if f['kind']!='cve_metadata':pool|=words_of(f['text'])
 if len(mine&pool)*2<len(mine) or words_of(' '.join(STORY.words(title)[:1]),free)-pool:return 'EXPLAINER_FACT'
 return 'HEDGE_DROPPED' if not re.search(R['cards']['hedge'],title,re.I) and hedge_dropped('An attacker '+title+'.',[text],names,1) else 'PASS'
def card_rules(doc,snap):
 """The cards stand first, three or four of them, or there is none; their sentences pass the checks of the section (explained), the titles card_title."""
 n=R['cards']['steps'];items=doc['how_attack_works'];cards=[p for p in items if 'title' in p]
 if cards and not (n[0]<=len(cards)<=n[1] and cards==items[:len(cards)] and all(p['kind']=='explainer' for p in cards) and 'attack_result' not in doc):return 'INVALID_SCHEMA'
 return next((c for c in (card_title(p['title'],p['text'],snap) for p in cards) if c!='PASS'),'PASS')
def told(doc,snap):
 """What the frozen facts tell the reader to do is in the story: the code of the first gap, or None."""
 for l in code_lines(snap):
  if l['key'].startswith('context_'):continue
  if not any(bare(p['text']) in l['options'] for p in doc[l['section']]):return 'FIX_VERSIONS_MISSING' if l['key']=='fix' else 'ACTION_STEP_MISSING'
 return None

# ---- versions
def _release(v):return tuple(int(x) for x in re.split(r'[.-]',v))
def _releases(text):return [m[1] for m in re.finditer(r'(?<![\w.])[vV]?((?:([0-9]+)(?:\.[0-9]+)+-(?!\2\.)[0-9]+(?:\.[0-9]+)?|[0-9]+(?:\.[0-9]+)+))(?![\w]|\.[0-9])(?!\s*(?i:HF|SP|hotfix|update|patch|fix\s?pack|service\s?pack)\s*[0-9])',text)]
def _cmp(a,b):n=max(len(a),len(b));a=a+(0,)*(n-len(a));b=b+(0,)*(n-len(b));return (a>b)-(a<b)
def fix_inside(vulnerable,fixed):
 """True when a fixed release lies inside the affected range of the same branch: such a row contradicts itself."""
 v=[_release(x) for x in _releases(vulnerable)]
 if not v:return False
 last=bool(re.search(r'\b(?:and|or)\s+(?:earlier|prior|older|below|lower)\b|\bthrough\b|\bthru\b|<=|\bup to and including\b',vulnerable,re.I));before=not last and bool(re.search(r'\b(?:before|prior to|earlier than|up to|below)\b|<',vulnerable,re.I))
 top=v[0]
 for x in v:top=x if _cmp(x,top)>0 else top
 low=v[0] if len(v)>1 and re.search(r'\bthrough\b|\bthru\b|\bbefore\b|>|^\s*[0-9.]+\s*(?:-|–|to)\s*[0-9]',vulnerable,re.I) and _cmp(v[0],top)<0 else None
 for f in map(_release,_releases(fixed)):
  if f[:2]!=top[:2]:continue
  c=_cmp(f,top);inside=c<=0 if last else c<0 if before else any(len(f)==len(x) and _cmp(f,x)==0 for x in v)
  if inside and (low is None or _cmp(f,low)>=0):return True
 return False
def told_fixed(texts):
 """The releases an official text names as fixed ('fixed in v10.4.18+security-01, v11.2.9+security-01')."""
 V=R['fixed_releases'];return [m[0] for t in texts for lead in re.finditer(V['lead'],t,re.I) for m in [re.match(V['list'],t[lead.end():],re.I)] if m]
def lines_apart(a,b):
 """Both rows end at their own fixed release with a build number behind a dash: two build lines of one branch."""
 return all(x['vulnerable'].endswith('before '+x['fixed']) and re.search(r'[0-9]-[0-9]|[0-9] [A-Z]',x['fixed']) for x in (a,b))
def rows_contradict(rows,texts=()):
 told=told_fixed(texts);return any(a['component']==b['component'] and fix_inside(a['vulnerable'],b['fixed']) and not (a is not b and lines_apart(a,b)) for a in rows for b in rows) or any(fix_inside(a['vulnerable'],x) for a in rows for x in told)

def cna_url(cve):
 _,year,number=cve.split('-');return f"https://{CNA['record']['host']}/CVEProject/cvelistV5/main/cves/{year}/{number[:-3]}xxx/{cve}.json"
def cna_owner(record,vendor):
 """The owner entry of the CNA when it is the vendor itself, else None."""
 return next((o for o in CNA['owners'] if o['org_id']==record['org_id'] and norm(vendor) in [norm(n) for n in o['vendor_names']]),None)

def validate_document(result,input):
 validate_group(input);d=result['document'];need(d['schema']=='cyberdat-content-document/6' and d['covered_cves']==input['brief']['covered_cves'],'TARGET_MISMATCH');s=input['evidence_snapshot']
 if 'derivation_policy' in s:
  # What the sources leave open is said, not skipped.
  asked=any(l['key']=='ask' for l in code_lines(s))
  for u in s['story_support']['omissions']:need(asked or u['fact_key'] not in R['required_unknowns'] or any(a['field'].startswith('/unknowns/') and a.get('support_id')==u['id'] for a in d['attributions']),'SUPPORT_UNKNOWN')
  step_support(s)
 STORY.RULES=rules(s)
 try:STORY.validate_document(result,input)
 finally:STORY.RULES=None
 return 'PASS'
