"""Offline normative v3.1 review oracle. Never imported by deployed plugin/worker."""
import copy,hashlib,importlib.util,io,json,pathlib,re,struct,sys,unicodedata,zlib
from urllib.parse import urlsplit
from PIL import Image,UnidentifiedImageError
ROOT=pathlib.Path(__file__).resolve().parents[2];N=ROOT/'schemas/content-agent-c2/v2.3'
sys.path.insert(0,str(ROOT/'tests/content-c2-contract-v3'));import policy_reference as old
Rejected=old.Denied;need=old.need;digest=old.digest
VERSIONS=json.loads((N/'versions.json').read_text());REG=json.loads((N/'source-domains.json').read_text());CTX=json.loads((N/'contexts/registry.json').read_text());RELEASE=json.loads((N/'contexts/release.json').read_text());PRODUCTS=json.loads((N/'popular-products.json').read_text())
def load(p):return json.loads(p.read_text())
def url_entry(url,id):
 try:u=urlsplit(url);port=u.port
 except ValueError:raise Rejected('SOURCE_URL_DENIED')
 need(u.scheme=='https' and u.username is None and u.password is None and port in (None,443) and not u.fragment,'SOURCE_URL_DENIED');e=next((x for x in REG['entries'] if x['id']==id),None);need(e is not None and u.hostname in e['hosts'] and u.hostname==u.netloc.lower().split(':')[0],'SOURCE_URL_DENIED')
 # Encoded path segments are normalized once; ambiguous traversal/separators rejected before matching.
 need(not re.search(r'%2[ef]|%5c|\\|(?:^|/)\.\.(?:/|$)',u.path,re.I),'SOURCE_URL_DENIED');need(any(u.path.startswith(p) for p in e['path_prefixes']),'SOURCE_PATH_DENIED');return e

def independent_reports(sources):
 groups=set();reports=[]
 for s in sources:
  o=s.get('origin')
  if not o or s['role']=='cyberdat_context':continue
  e=next((x for x in REG['entries'] if x['id']==o['registry_entry']),None) or REG['offline_roles'].get(o['registry_entry'])
  need(e is not None and e['independence_group']==o['independence_group'] and e['role']==s['role'],'SOURCE_ORIGIN_INVALID')
  if not o['reviewed'] or not o['original_reporting'] or o['derived_from_report_ids'] or s.get('content_truncated') is not False:continue
  if o['independence_group'] in groups or o['report_id'] in reports:continue
  groups.add(o['independence_group']);reports.append(o['report_id'])
 return reports

def admission(c):
 """c is an operator-reviewed assessment built solely from frozen locator-backed evidence."""
 reports=independent_reports(c['sources']);reasons=[]
 for r in ['KEV','ZERO_DAY','CVSS9_POPULAR_PRODUCT','INCIDENT','CAMPAIGN_OR_NEW_MALWARE','IMPORTANT_RESEARCH']:
  if r=='CVSS9_POPULAR_PRODUCT':
   p=c.get('cvss');ok=p is not None and p['role'] in ['nvd','vendor_advisory'] and 9<=p['score']<=10 and any(x['vendor_id']==c['vendor_id'] and any(unicodedata.normalize('NFC',c['product']).casefold()==a.casefold() for a in x['aliases']) for x in PRODUCTS['products'])
  else:ok=c.get('reasons',{}).get(r,False)
  if ok:reasons.append(r)
 errors=[]
 if not reasons:errors.append('NO_REASON')
 if len(reports)<2:errors.append('INSUFFICIENT_INDEPENDENT_SOURCES')
 for k in ['why','check','action']:
  if not c.get(k+'_support'):errors.append('MISSING_'+k.upper())
 if c.get('paragraph_units',0)<2:errors.append('INSUFFICIENT_DEPTH')
 if c.get('borderline'):errors.append('EDITOR_REVIEW_REQUIRED')
 decision='card' if any(x!='EDITOR_REVIEW_REQUIRED' for x in errors) else ('editor_review' if errors else 'article')
 return {'decision':decision,'reason_codes':reasons,'downgrade_codes':errors,'independent_report_ids':reports}

def role_allowed(role,claim,field=''):
 if role=='cyberdat_context':return claim in ['product_context','how_to_check'] and (field in ['/about_product'] or field.startswith(('/why_it_matters/','/how_to_check/','/headline_hook','/dek','/tldr/','/cover/')))
 return role in {'exploitation':{'cisa_kev','vendor_advisory','cert_advisory'},'attack_mechanism':{'researcher'},'affected_versions':{'vendor_advisory'},'fix':{'vendor_advisory'},'workaround':{'vendor_advisory'},'cwe_identity':{'cisa_kev','nvd'},'cve_identity':{'cisa_kev','nvd','vendor_advisory','cert_advisory','researcher'},'impact':{'nvd','vendor_advisory','cert_advisory','researcher'},'vulnerability_description':{'nvd','vendor_advisory','cert_advisory','researcher'},'how_to_check':{'vendor_advisory'},'product_context':{'vendor_advisory','researcher','nvd'},'source_limit':{'cisa_kev','nvd','vendor_advisory','cert_advisory','researcher','other_official'}}.get(claim,set())

def validate_context(snap):
 need(snap['context_release_id']==VERSIONS['context_release_id'] and snap['context_release_sha256']==digest(RELEASE),'CONTEXT_INTEGRITY');need(hashlib.sha256((N/'contexts/registry.json').read_bytes()).hexdigest()==RELEASE['registry_sha256'],'CONTEXT_INTEGRITY');need(hashlib.sha256((ROOT/CTX['annotations_path']).read_bytes()).hexdigest()==RELEASE['annotations_sha256'],'CONTEXT_INTEGRITY')
 for s in snap['sources']:
  if s['role']!='cyberdat_context':continue
  p=s['context_provenance'];r=next((x for x in CTX['records'] if x['key']==p['key']),None);need(r is not None,'CONTEXT_PRODUCT_MISMATCH');b=(ROOT/r['path']).read_bytes();record=json.loads(b);need(p['release_id']==VERSIONS['context_release_id'] and p['release_sha256']==digest(RELEASE) and p['file_sha256']==r['file_sha256']==hashlib.sha256(b).hexdigest() and p['content_sha256']==r['content_sha256']==s['content_sha256']==digest(record) and p['repository_path']==r['path'] and p['annotations_sha256']==RELEASE['annotations_sha256'] and p['record_revision']==r['record_revision'],'CONTEXT_INTEGRITY');need(snap['topic']['product'] in r['reviewed_target_aliases'],'CONTEXT_PRODUCT_MISMATCH')
  need(set(p['field_map'])=={f['id'] for f in s['fragments']},'CONTEXT_INTEGRITY')
  for f in s['fragments']:need(f['text']==record['fields'][p['field_map'][f['id']]],'CONTEXT_INTEGRITY')
  annotations=load(ROOT/CTX['annotations_path'])['annotations']
  for fact in snap['fact_ledger']:
   for loc in fact['locations']:
    if loc['source_id']!=s['id'] or fact['kind']!='name':continue
    frag=s['fragments'][int(loc['pointer'].split('/')[4])];field=p['field_map'][frag['id']];need(any(a['key']==p['key'] and a['field']==field and a['start']==loc['start'] and a['end']==loc['end'] and old.old.CANON['name'](a['value'])==fact['canonical'] for a in annotations),'CONTEXT_INTEGRITY')
 return 'PASS'

def leaves(doc):
 fields=old.leaves(doc)
 for i,t in enumerate(doc['why_it_matters']):fields.append(('/why_it_matters/'+str(i),t))
 for i,t in enumerate(doc['related_cve']):fields.append(('/related_cve/'+str(i),t))
 return fields

def validate_document(doc,snap):
 validate_context(snap);sources={s['id']:s for s in snap['sources']};ledger=snap['fact_ledger'];attrs=doc['attributions'];by_num={s['number']:s for s in doc['sources']};need(list(by_num)==list(range(1,len(by_num)+1)),'CITATION_NUMBERING');need(doc['format']==('news_explained' if snap['admission']['decision']=='article' else 'news_brief'),'FORMAT_GATE');need(snap['admission']['decision']!='editor_review','EDITOR_REVIEW_REQUIRED');need(doc['key_facts']['cve']==snap['topic']['primary_cve'],'TARGET_MISMATCH')
 for s in doc['sources']:need(s['source_id'] in sources and set(s['fragment_ids'])<={f['id'] for f in sources[s['source_id']]['fragments']},'CITATION_UNKNOWN')
 cwes=list(dict.fromkeys(f['canonical'] for f in ledger if f['kind']=='cwe' and any(sources[l['source_id']]['role'] in ['cisa_kev','nvd'] for l in f['locations'])));need(doc['key_facts']['cwe']==snap['cwes']==cwes,'KEY_FACT_CWE_MISMATCH')
 for cve in doc['related_cve']:need(any(f['kind']=='cve' and f['canonical']==cve for f in ledger),'RELATED_CVE_NOT_IN_EVIDENCE')
 if snap['topic']['kind']=='cve':need(doc['related_cve']==[snap['topic']['primary_cve']],'RELATED_CVE_SCOPE')
 # Admission and all support references are frozen server outputs, never worker assessments.
 reports=independent_reports(snap['sources']);need(reports==snap['admission']['independent_report_ids'],'SOURCE_ORIGIN_INVALID')
 if snap['admission']['decision']=='article':need(len(reports)>=2 and snap['admission']['reason_codes'] and not snap['admission']['downgrade_codes'],'FORMAT_GATE')
 support=snap['article_support']
 for k,units in [('why',support['why_support']),('check',support['how_to_check_support']),('action',support['action_support'])]:
  need(set(snap['admission'][k+'_support'])<={u['id'] for u in units},'SUPPORT_UNKNOWN')
 for basis in snap['admission']['basis']:
  need(basis['reason'] in snap['admission']['reason_codes'] and basis['source_id'] in sources,'SUPPORT_UNKNOWN');src=sources[basis['source_id']];need(set(basis['fragment_ids'])<={f['id'] for f in src['fragments']},'SUPPORT_UNKNOWN')
 fields=dict(leaves(doc));need(all(b['field'] in fields for b in doc['fact_bindings']),'UNBOUND_FACT')
 for a in attrs:
  need(a['field'] in fields or a['field']=='/key_facts/status','ATTRIBUTION_FIELD');need(a['marker'] in by_num and by_num[a['marker']]['source_id']==a['source_id'] and set(a['fragment_ids'])<=set(by_num[a['marker']]['fragment_ids']),'CITATION_UNKNOWN');need(role_allowed(sources[a['source_id']]['role'],a['claim'],a['field']) or (sources[a['source_id']]['role']=='cyberdat_context' and a['field'].startswith('/what_to_do/') and fields.get(a['field'])==old.CLOUD_TEXT and snap['article_support']['context_key']=='azure-api-management' and snap['article_support']['cloud_action_state']=='not_stated_in_frozen_vendor_sources' and a['claim']=='product_context'),'ATTRIBUTION_ROLE')
 for field,text in fields.items():
  need(bool(text.strip()) and '\n' not in text and not re.search(r'<\s*[A-Za-z!/]|\]\(|javascript:',text,re.I) and not any(unicodedata.category(x) in {'Cf','Cn'} for x in text),'FIELD_TEXT_INVALID');masked,markers,covered=old.mask_markers(text,by_num);aa=[a for a in attrs if a['field']==field];need(aa and all(any(a['marker']==m for a in aa) for m in markers),'ATTRIBUTION_MISSING')
  folded=re.sub(r'\s+',' ',old.old.fold(text));need(not any(p in folded for p in old.BANNED),'STYLE_EMPTY_PHRASE');need(not re.search(r'\bimagin(?:e|ed|ing)\b|\billustration\s*:',folded),'STYLE_HYPOTHETICAL');need(not re.search(r'\bsuppliers?\b',folded),'STYLE_SUPPLIER')
  try:spans=old.old.text_check(masked,ledger)
  except old.old.Rejected as e:raise Rejected(e.code)
  mapping=old.old.comparison(old.old.list_comparison_source(masked))[1];expected=sorted((mapping[a][0],mapping[b-1][1],fid) for a,b,_,fid in spans);bs=[b for b in doc['fact_bindings'] if b['field']==field];need(sorted((b['start'],b['end'],b['fact_id']) for b in bs)==expected,'UNBOUND_FACT')
  for b in bs:
   f=next(x for x in ledger if x['id']==b['fact_id']);need(b['location_index']<len(f['locations']),'INPUT_CHANGED');loc=f['locations'][b['location_index']];src=sources[loc['source_id']];frag=old.pointer(snap,loc['pointer']);need(old.old.CANON[f['kind']](frag[loc['start']:loc['end']])==f['canonical'],'INPUT_CHANGED');need(any(a['source_id']==src['id'] and src['fragments'][int(loc['pointer'].split('/')[4])]['id'] in a['fragment_ids'] for a in aa),'UNBOUND_FACT')
   if src['role']=='cyberdat_context':need(f['kind'] not in ['cve','cwe','version'] and (any(role_allowed('cyberdat_context',a['claim'],field) for a in aa) or (field.startswith('/what_to_do/') and text==old.CLOUD_TEXT and snap['article_support']['context_key']=='azure-api-management')),'CONTEXT_SCOPE_DENIED')
 for row in doc.get('affected_table',[]):need(any(row['support_id']==x['id'] and all(row[k]==x[k] for k in ['component','vulnerable','fixed']) and sources[x['source_id']]['role']=='vendor_advisory' for x in snap['article_support']['affected_rows']),'AFFECTED_ROW_NOT_LITERAL')
 return 'PASS'

ALT=['AI-generated illustration of a server room.','AI-generated illustration of a network.','AI-generated illustration of a computer chip.','AI-generated illustration of a terminal.','AI-generated abstract illustration.']
def image_check(data,mime,width,height,expected_hash,policy='c2-illustrations/1'):
 need(policy in ['c2-illustrations/1','c2-illustrations/2'],'UNSUPPORTED_PROTOCOL');limit=1572864 if policy=='c2-illustrations/1' else 2097152
 need(0<len(data)<=limit,'IMAGE_SIZE');need(hashlib.sha256(data).hexdigest()==expected_hash,'IMAGE_HASH')
 ispng=data.startswith(b'\x89PNG\r\n\x1a\n');iswebp=data[:4]==b'RIFF' and data[8:12]==b'WEBP';need(ispng or iswebp,'IMAGE_MIME');need(mime==('image/png' if ispng else 'image/webp'),'IMAGE_MIME')
 # Inspect containers, including metadata ignored by decoders, and reject trailing polyglots.
 if ispng:
  pos=8;end=False
  while pos<len(data):
   need(pos+12<=len(data),'IMAGE_DECODE');size=int.from_bytes(data[pos:pos+4],'big');tag=data[pos+4:pos+8];payload=data[pos+8:pos+8+size];need(pos+12+size<=len(data),'IMAGE_DECODE');need(zlib.crc32(tag+payload)&0xffffffff==int.from_bytes(data[pos+8+size:pos+12+size],'big'),'IMAGE_DECODE');need(tag in [b'IHDR',b'PLTE',b'tRNS',b'IDAT',b'IEND'],'IMAGE_METADATA');pos+=size+12
   if tag==b'IEND':end=True;break
  need(end and pos==len(data),'IMAGE_DECODE')
 else:
  need(int.from_bytes(data[4:8],'little')+8==len(data),'IMAGE_DECODE');pos=12
  while pos<len(data):
   need(pos+8<=len(data),'IMAGE_DECODE');tag=data[pos:pos+4];size=int.from_bytes(data[pos+4:pos+8],'little');need(tag not in [b'ANIM',b'ANMF'],'IMAGE_ANIMATION');need(tag in [b'VP8 ',b'VP8L',b'VP8X',b'ALPH'],'IMAGE_METADATA');pos+=8+size+(size%2)
  need(pos==len(data),'IMAGE_DECODE')
 try:
  im=Image.open(io.BytesIO(data));need(im.size==(width,height) and (width,height) in [(1600,900),(1200,630)],'IMAGE_DIMENSIONS');need(getattr(im,'n_frames',1)==1,'IMAGE_ANIMATION');im.load();pixels=im.convert('RGB');pixels.info.clear();out=io.BytesIO();pixels.save(out,format='PNG' if ispng else 'WEBP',**({} if ispng else {'lossless':True,'method':4}));clean=out.getvalue();need(len(clean)<=limit,'IMAGE_SIZE');return {'original_sha256':expected_hash,'sanitized_sha256':hashlib.sha256(clean).hexdigest(),'bytes':len(clean),'metadata_removed':True}
 except Rejected:raise
 except (ValueError,OSError,UnidentifiedImageError):raise Rejected('IMAGE_DECODE')

def approve(a):
 need(a['actor'] in ['editor','administrator'] and a['nonce_valid'],'EDITOR_FORBIDDEN');need(a['fact_check']=='PASS','FACT_CHECK_FAILED');need(a['variant_id'] is not None,'ILLUSTRATION_REQUIRED');need(a['batch_state']=='ready' and a['private'] and a['version_matches'] and a['pair_complete'],'ILLUSTRATION_NOT_READY');return 'approved_unpublished'

def lifecycle(c):
 need(c['scope']=='illustrations.upload','WORKER_FORBIDDEN');need(c['key_active'],'WORKER_FORBIDDEN');need(c['state'] in ['draft_ready','in_review'],'DRAFT_NOT_READY');need(c['current_version']==c['version'],'INPUT_CHANGED');need(c['now']<c['expires_at'],'IMAGE_BATCH_EXPIRED');need(c['now']<c['token_expires_at'],'WORKER_FORBIDDEN');need(c['document_matches'],'INPUT_CHANGED');return 'PASS'
