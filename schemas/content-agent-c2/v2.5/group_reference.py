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
  'anchor_free_claims':R['anchor_free_claims'],'omission_topics':dict(json.loads((STORY.ROOT/'derivation-policy.json').read_text())['omission_topics'],**R['omission_topics_added']),'bound':bound,'text':text_rules,'mask':mask,'document':R['document'],'same_words':R['same_words']['map'],'names_with_not':R['same_words']['names_with_not'],'told':told,'scene':scene,'cover_repair':R['cover_repair']['calls']}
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
def mask(text,attrs,sources,snap):
 """Digits stay forbidden, except in a directive the cited CISA text names and in the exact name of the vendor or the product."""
 text=mask_directives(text,attrs,sources);t=snap['scope']['target'];evidence=[f['text'] for s in snap['sources'] for f in s['fragments']]
 for n in sorted({n for n in (t['vendor']+' '+t['product'],t['product'],snap['story_support']['product'],t['vendor']) if re.search(r'[0-9]',n)},key=lambda n:(-len(n),n)):
  if any(n in e for e in evidence):text=re.sub(r'(?<![\w-])'+re.escape(n)+r'(?![\w-])',lambda m:' '*len(m[0]),text)
 # The full name joins two frozen names ("Vercel Next.js"): it is what the target says, in every kind of text.
 text=re.sub(r'(?<!\w)'+re.escape(full_name(snap))+r'(?!\w)',lambda m:' '*len(m[0]),text)
 return text

# ---- sentences built from frozen facts
def bare(text):return re.sub(r'\s*\[[1-9][0-9]?\]','',text).strip()
def full_name(snap):
 t=snap['scope']['target'];p=snap['story_support']['product'];return p if norm(p).startswith(re.match(r'\S+',norm(t['vendor']))[0]) else t['vendor']+' '+p
def step_text(text):
 """A step as a reader sees it: without link targets and empty lines."""
 lines=[' '.join(re.sub(R['steps']['reference'],' […]',re.sub(r'\s*\[\s*"[^"\]]*"\s*\]','',l),flags=re.I).split()) for l in text.split('\n')];return '\n'.join(l for l in lines if l)
def listed(xs,last=' and '):return xs[0] if len(xs)==1 else ', '.join(xs[:-1])+last+xs[-1]
def due_date(text):
 m=re.fullmatch(r'([0-9]{4})-([0-9]{2})-([0-9]{2})',text.strip());return f"{int(m[3])} {R['months'][int(m[2])-1]} {m[1]}" if m and 1<=int(m[2])<=12 else None
def code_lines(snap):
 """[{key, section, claim, source_id, fragment_ids, options}]: every sentence the frozen facts give, in the order of the story."""
 L=R['lines'];t=snap['scope']['target'];art=snap['article_support'];values={'vendor':t['vendor'],'name':full_name(snap),'cves':listed((snap.get('bulletin_group') or {}).get('cves') or [t['cve']])};out=[]
 def fill(texts,**more):
  v={**values,**more};return [re.sub(r'\{([a-zA-Z0-9]+)\}',lambda m:v[m[1]],x) for x in texts]
 def line(key,section,claim,source,fragments,options):out.append({'key':key,'section':section,'claim':claim,'source_id':source,'fragment_ids':fragments,'options':options})
 kev=lambda src:next((c for x in src['fragments'] if 'cisa_original.cveID' in x['locator'] for c in cves(x['text'])),None)
 for src in snap['sources']:
  f=next((f for f in src['fragments'] if R['kev_ransomware_locator'] in f['locator']),None) if src['role']=='cisa_kev' else None
  if f and f['text'].strip()=='Known' and kev(src):line('ransomware','what_happened','exploitation',src['id'],[f['id']],fill(L['ransomware'],cve=kev(src)));break
 when=chronology(snap)
 if when:line('chronology','what_happened','vulnerability_description',when[0],[when[1]],fill(when[2],**when[3]))
 C=R['conditions']
 for src in snap['sources']:
  f=next((f for f in src['fragments'] if C['locator'] in f['locator']),None) if src.get('cna_record') else None
  if f is None:continue
  k={g:next((v for v,x in C['source'][g].items() if x in f['text']),None) for g in ['AV','PR','UI']}
  if None in k.values():continue
  local=k['AV']=='L' and k['UI']=='R';way=fill([C['local_user'] if local else C['line']['AV'][k['AV']]])[0]
  line('conditions','what_this_means','vulnerability_description',src['id'],[f['id']],fill(L['conditions'],AV=way,needs=C['local_needs'][k['PR']] if local else C['needs'][k['PR']+k['UI']]));break
 rows=art['affected_rows'];steps=art.get('step_support') or []
 if rows:
  fixed=[]
  for r in rows:
   for x in (r['fixed'].split(', ') if all(re.fullmatch(r'[vV]?[0-9]+(?:\.[0-9]+)+',x) for x in r['fixed'].split(', ')) else [r['fixed']]):
    if x not in fixed:fixed.append(x)
  ids=list(dict.fromkeys(f for r in rows for f in r['fragment_ids']));texts=fill(L['fix_one'],releases=fixed[0]) if len(fixed)==1 and re.search(r'[0-9]',fixed[0]) else fill(L['fix_many'],releases=listed(fixed,' or ')) if len(fixed)<=4 and all(re.search(r'[0-9]',x) for x in fixed) else fill(L['fix_table'])
  if len({r['source_id'] for r in rows})==1:line('fix','what_to_do','fix',rows[0]['source_id'],ids,[x+'\n{{affected_table}}' for x in texts])
 for src in snap['sources']:
  same=(src.get('cna_record') or {}).get('same_vulnerability')
  if same:line('also','what_to_do','fix',src['id'],[next((f['id'] for f in src['fragments'] if '#template=cna-affected/1' in f['locator']),src['fragments'][0]['id'])],fill(L['also'],releases=listed(same['releases']),cve2=same['cve']))
 for kind in ['affected','record','fix','builds','workaround','no_workaround','advice','check']:
  for u in steps:
   if u['kind']!=kind:continue
   if kind=='builds':line(u['id'],'what_to_do','fix',u['source_id'],u['fragment_ids'],fill(L['builds'],builds=fixed_builds(u['text'])))
   elif kind=='fix' and re.search(R['steps']['boilerplate'],u['text'],re.I):line(u['id'],'what_to_do','fix',u['source_id'],u['fragment_ids'],fill(L['released']))
   else:line(u['id'],'what_this_means' if kind in ['affected','record'] else 'what_to_do','workaround' if kind=='no_workaround' else R['steps']['claims'][kind],u['source_id'],u['fragment_ids'],fill(L['no_workaround']) if kind=='no_workaround' else fill(L[kind],text=step_text(u['text'])))
 for src in snap['sources']:
  if src['role']!='cyberdat_context':continue
  for name in ['check_version','check_exposure','after_patching']:
   f=next((f for f in src['fragments'] if src['context_provenance']['field_map'].get(f['id'])==name),None)
   if f:line('context_'+name,'what_to_do','how_to_check',src['id'],[f['id']],fill(L['context'][name],text=f['text']))
 for src in snap['sources']:
  f=next((f for f in src['fragments'] if R['kev_due_locator'] in f['locator']),None) if src['role']=='cisa_kev' else None;due=due_date(f['text']) if f else None;cve=kev(src)
  if due and cve:line('cisa','what_to_do','fix',src['id'],[f['id']],fill(L['cisa_past' if f['text'].strip()<snap['created_at'][:10] else 'cisa'],due=due,cve=cve));break
 return out
def fixed_builds(text):
 return ', '.join(dict.fromkeys(m[1]+(' (KB'+m[2]+')' if m[2] else '') for m in (re.match(R['steps']['build'],l.strip()) for l in text.split('\n')) if m))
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
  need(len(u['text'])<=V['max_length'] and len(u['fragment_ids'])==1 and any(f['id']==u['fragment_ids'][0] and u['text'] in f['text'] for f in src['fragments']) and (fixed_builds(u['text']) if u['kind']=='builds' else not re.search(r'\[[1-9][0-9]?\]|\{\{|https?://',step_text(u['text']))),'FACT_NOT_IN_EVIDENCE')
def text_rules(field,kind,text,attrs,numbers,sources,snap):
 plain=bare(text)
 for l in code_lines(snap):
  if field.startswith('/'+l['section']+'/') and plain in l['options']:
   a=attrs[0] if len(attrs)==1 else None;n=numbers.get(a['marker']) if a else None
   return 'NOTICE' if kind=='fact' and a and a['claim']==l['claim'] and a['source_id']==l['source_id'] and set(l['fragment_ids'])<=set(a['fragment_ids']) and n and n['source_id']==a['source_id'] and not set(a['fragment_ids'])-set(n['fragment_ids']) and re.findall(r'\[([1-9][0-9]?)\]',text)==[str(a['marker'])] else 'ATTRIBUTION_ROLE'
 H=R['headline']
 if field in ['/hook','/cover_line'] and re.search(H['denied'],text,re.I):return 'STYLE_HEADLINE'
 if field=='/hook' and not (re.search(H['actor'],text,re.I) and re.search(H['can'],text,re.I)):return 'STYLE_HEADLINE'
 if statement_mismatch(text,snap['scope']['target']['vendor'],statement_actors(snap)):return 'ATTRIBUTION_ROLE'
 return 'ATTRIBUTION_ROLE' if kind=='fact' and directive_distorted(text,attrs,sources) else 'PASS'
def scene(text,snap):
 """PASS or why this is no scene of this flaw. Names and digits are checked by the document rules."""
 V=R['scene'];same=R['same_words']['map'];parts=[x for x in re.split(r'(?<=[.!?])\s+',text.strip()) if x];sayings=[]
 if not re.search(V['opening'],text):return 'SCENARIO_TEXT_UNSUPPORTED'
 if not V['sentences'][0]<=len(parts)<=V['sentences'][1] or not V['words'][0]<=len(STORY.words(text))<=V['words'][1]:return 'SCENARIO_LENGTH'
 if re.search(V['denied'],text,re.I):return 'SCENARIO_TEXT_UNSUPPORTED'
 stop=set(STORY.P['stop_words'])|set(V['everyday']);bag=lambda t:{same.get(w,w) for w in map(STORY.norm,STORY.words(t)) if w not in stop}
 for src in snap['sources']:
  if src['role']!='cyberdat_context' and src['content_truncated'] is False:
   for f in src['fragments']:
    if f['kind']!='cve_metadata' and (src['role']!='cisa_kev' or R['kev_description_locator'] in f['locator']):sayings+=[(bag(x),bool(re.search(r'\b(?:not|never|no|neither|without)\b',x,re.I))) for x in re.split(r'(?<=[.!?])\s+|\n',f['text']) if x.strip()]
 known=set().union(*(b for b,_n in sayings)) if sayings else set();t=snap['scope']['target'];names=bag(t['vendor']+' '+t['product']+' '+snap['story_support']['product'])
 special=known-names-{same.get(w,w) for w in V['generic']};least=next(n for size,n in V['specific']['steps'] if len(special)>=size)
 if not re.search(r'(?<!\w)'+re.escape(snap['story_support']['product'])+r'(?!\w)',text,re.I) or len(bag(text)&special)<least:return 'SCENE_GENERIC'
 for x in parts:
  if not re.search(V['claim'],x,re.I):continue
  mine=bag(x)-names;no=bool(re.search(r'\b(?:not|never|no|neither|without)\b',x,re.I))
  if mine and (len(mine&known)*2<len(mine) or not any(n==no and len(mine&b)>=min(2,len(mine)) for b,n in sayings)):return 'SCENARIO_TEXT_UNSUPPORTED'
 return 'PASS'
def told(doc,snap):
 """What the frozen facts tell the reader to do is in the story: the code of the first gap, or None."""
 for l in code_lines(snap):
  if l['key'].startswith('context_'):continue
  if not any(bare(p['text']) in l['options'] for p in doc[l['section']]):return 'FIX_VERSIONS_MISSING' if l['key']=='fix' else 'ACTION_STEP_MISSING'
 return None

# ---- versions
def _release(v):return tuple(int(x) for x in v.split('.'))
def _releases(text):return [m[1] for m in re.finditer(r'(?<![\w.])[vV]?([0-9]+(?:\.[0-9]+)+)(?![\w]|\.[0-9])(?!\s*(?i:HF|SP|hotfix|update|patch|fix\s?pack|service\s?pack)\s*[0-9])',text)]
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
def rows_contradict(rows,texts=()):
 told=told_fixed(texts);return any(a['component']==b['component'] and fix_inside(a['vulnerable'],b['fixed']) for a in rows for b in rows) or any(fix_inside(a['vulnerable'],x) for a in rows for x in told)

def cna_url(cve):
 _,year,number=cve.split('-');return f"https://{CNA['record']['host']}/CVEProject/cvelistV5/main/cves/{year}/{number[:-3]}xxx/{cve}.json"
def cna_owner(record,vendor):
 """The owner entry of the CNA when it is the vendor itself, else None."""
 return next((o for o in CNA['owners'] if o['org_id']==record['org_id'] and norm(vendor) in [norm(n) for n in o['vendor_names']]),None)

def validate_document(result,input):
 validate_group(input);d=result['document'];need(d['schema']=='cyberdat-content-document/6' and d['covered_cves']==input['brief']['covered_cves'],'TARGET_MISMATCH');s=input['evidence_snapshot']
 if 'derivation_policy' in s:
  # What the sources leave open is said, not skipped.
  for u in s['story_support']['omissions']:need(u['fact_key'] not in R['required_unknowns'] or any(a['field'].startswith('/unknowns/') and a.get('support_id')==u['id'] for a in d['attributions']),'SUPPORT_UNKNOWN')
  step_support(s)
 STORY.RULES=rules(s)
 try:STORY.validate_document(result,input)
 finally:STORY.RULES=None
 return 'PASS'
