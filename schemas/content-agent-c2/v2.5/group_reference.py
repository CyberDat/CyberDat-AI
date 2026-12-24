"""Normative c2-bulletin-group/1 predicates. Inherits every story fact/content predicate from 2.4."""
import copy,hashlib,importlib.util,pathlib,re,unicodedata
ROOT=pathlib.Path(__file__).parent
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
 for p in g['verified_pairs']:
  src=sources.get(p['source_id']);need(src and src['role']=='vendor_advisory' and src['content_truncated'] is False and src['url']==g['bulletin_url'] and src.get('vendor_bulletin',{}).get('response_sha256')==g['bulletin_sha256'] and p['product_sha256']==pk and p['cve'] in cs,'SOURCE_ORIGIN_INVALID')
  ok=any(f['id'] in p['fragment_ids'] and p['cve'] in cves(f['text']) and IDENTITY.named(f['text'],target['product'],family) for f in src['fragments'])
  need(ok and p['cve'] not in verified,'SOURCE_ORIGIN_INVALID');verified.add(p['cve'])
 need(sorted(verified)==cs,'SOURCE_ORIGIN_INVALID');return 'PASS'

def validate_document(result,input):
 validate_group(input);d=result['document'];need(d['schema']=='cyberdat-content-document/6' and d['covered_cves']==input['brief']['covered_cves'],'TARGET_MISMATCH');return STORY.validate_document(result,input)
