"""Normative c2-bulletin-group/1 predicates. Inherits every story fact/content predicate from 2.4."""
import copy,hashlib,importlib.util,json,pathlib,re,unicodedata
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
  'anchor_free_claims':R['anchor_free_claims'],'omission_topics':dict(json.loads((STORY.ROOT/'derivation-policy.json').read_text())['omission_topics'],**R['omission_topics_added']),'bound':bound}
def bound(support,a,src):
 """attack_mechanism cites a frozen description passage, a fix from CISA KEV its required action; a placeholder may add its own fragment."""
 inside=lambda origins:bool(set(a['fragment_ids'])&{f for o in origins if o['source_id']==src['id'] for f in o['fragment_ids']})
 if a['claim']=='attack_mechanism':return inside(support['mechanism_origins'])
 return inside(support['action_origins']) if a['claim']=='fix' and src['role']=='cisa_kev' else True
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
 STORY.RULES=rules(s)
 try:STORY.validate_document(result,input)
 finally:STORY.RULES=None
 return 'PASS'
