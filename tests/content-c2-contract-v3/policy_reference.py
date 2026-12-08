"""Offline contract-review oracle. Not a VPS plugin or Windows worker implementation."""
from __future__ import annotations
import copy,hashlib,importlib.util,json,pathlib,re,sys,unicodedata
ROOT=pathlib.Path(__file__).resolve().parents[2];S=ROOT/'schemas/content-agent-c2';N=S/'v2.2'
oldargv=sys.argv;sys.argv=[str(pathlib.Path(__file__).with_name('reference_facts5.py')),str(ROOT)]
spec=importlib.util.spec_from_file_location('c2_facts5_review',pathlib.Path(__file__).with_name('reference_facts5.py'));old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old);sys.argv=oldargv
class Denied(Exception):
 def __init__(self,code):self.code=code;super().__init__(code)
def need(ok,code):
 if not ok:raise Denied(code)
def jcs(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':'))
def digest(v):return hashlib.sha256(jcs(v).encode()).hexdigest()
def pointer(v,p):
 for token in p.split('/')[1:]:v=v[int(token)] if isinstance(v,list) else v[token.replace('~1','/').replace('~0','~')]
 return v
def leaves(doc):
 skip={'schema','format','sources','attributions','fact_bindings','support_id','kind','status','template_hint'}
 def visit(v,p=''):
  if isinstance(v,str):yield p,v
  elif isinstance(v,list):
   for i,x in enumerate(v):yield from visit(x,p+'/'+str(i))
  elif isinstance(v,dict):
   for k in (['headline_hook','dek','tldr','key_facts','what_happened','attack_steps','affected_table','how_to_check','what_to_do','unknowns','about_product','cover'] if p=='' else (['cve','product','impact','fixed_in','cwe'] if p=='/key_facts' else (['hook','scene_lines'] if p=='/cover' else list(v)))):
    if k not in v:continue
    x=v[k]
    if k not in skip:yield from visit(x,p+'/'+k)
 return list(visit(doc))
def sentences(t):
 t=re.sub(r'\[[0-9]+\]','',t).strip();parts=[];a=0
 for i,c in enumerate(t):
  if c not in '.!?':continue
  j=i+1
  while j<len(t) and t[j].isspace():j+=1
  if j==len(t) or j>i+1 and t[j].isupper():
   if t[a:i+1].strip():parts.append(t[a:i+1].strip())
   a=j
 if t[a:].strip():parts.append(t[a:].strip())
 return parts
BANNED=['a reader can compare','to determine if they are at risk','to determine whether they are at risk','to find out whether you are at risk','check the supplier','consult the supplier','refer to the supplier','users should remain vigilant','it is important to stay informed','this highlights the importance of','follow best practices','check the vendor website','check the vendor\'s website']
def mask_markers(t,numbers):
 out=list(t);seen=[];covered=set()
 for m in re.finditer(r'\[([1-9][0-9]?)\]',t):
  need(int(m[1]) in numbers,'CITATION_UNKNOWN')
  need((m.start()==0 or t[m.start()-1]!='[') and (m.end()==len(t) or t[m.end()]!=']'),'CITATION_SYNTAX')
  seen.append(int(m[1]));covered.update(range(m.start(),m.end()))
  for i in range(m.start(),m.end()):out[i]=' '
 need(all(c not in '[]' or i in covered for i,c in enumerate(t)),'CITATION_SYNTAX')
 return ''.join(out),seen,covered
GENERIC_PREFIXES=('/headline_hook','/dek','/tldr/','/key_facts/product','/what_happened/','/cover/')
def context_allowed(field,claim,context_field=None,template=False):
 if template:return True # Only the named Microsoft atom in the exact verified cloud template, checked by caller.
 if claim in {'affected_versions','fix','workaround','impact','exploitation','cve_identity','cwe_identity','attack_mechanism'}:return False
 if field=='/about_product':return claim=='product_context' and context_field in {None,'about','why_it_matters','how_fixes_work'}
 if field.startswith('/how_to_check/'):return claim=='how_to_check' and context_field in {None,'check_version','check_exposure','after_patching'}
 return claim=='product_context' and field.startswith(GENERIC_PREFIXES) and context_field in {None,'about','why_it_matters','how_fixes_work'}
def role_allowed(role,field,claim,context_field=None,fact_kind=None):
 if role=='cyberdat_context':return fact_kind not in {'version','cve','cwe'} and context_allowed(field,claim,context_field)
 return role in {'exploitation':{'cisa_kev'},'affected_versions':{'vendor_advisory'},'fix':{'vendor_advisory'},'workaround':{'vendor_advisory'},'vulnerability_description':{'nvd','vendor_advisory'},'impact':{'nvd','vendor_advisory'},'attack_mechanism':{'nvd','vendor_advisory'},'cve_identity':{'nvd','vendor_advisory','cisa_kev','other_official'},'cwe_identity':{'nvd','vendor_advisory'},'product_context':{'nvd','vendor_advisory'},'how_to_check':{'vendor_advisory'},'source_limit':{'cisa_kev','nvd','vendor_advisory','other_official'}}.get(claim,set())
def source_map(snap):return {s['id']:s for s in snap['sources']}
def validate_context(snap):
 reg=json.loads((S/'contexts/registry.json').read_text());need(hashlib.sha256((ROOT/reg['annotations_path']).read_bytes()).hexdigest()==reg['annotations_sha256'],'CONTEXT_INTEGRITY');known={r['key']:r for r in reg['records']};want=snap['article_support']['context_key'];contexts=[s for s in snap['sources'] if s['role']=='cyberdat_context'];need(len(contexts)==1,'CONTEXT_REQUIRED');s=contexts[0];p=s['context_provenance'];need(p['key']==want,'CONTEXT_PRODUCT_MISMATCH');r=known.get(p['key']);need(r is not None,'CONTEXT_INTEGRITY');record=json.loads((ROOT/r['path']).read_text());need(snap['scope']['target']['product'] in r['reviewed_target_aliases'],'CONTEXT_PRODUCT_MISMATCH');need(p['git_commit']==hashlib.sha1(b'synthetic-not-an-existing-release-commit').hexdigest() and p['annotations_sha256']==reg['annotations_sha256'] and p['policy']=='c2-context/1' and p['record_revision']==r['record_revision'] and p['repository_path']==r['path'] and p['file_sha256']==r['file_sha256'] and p['content_sha256']==r['content_sha256'] and s['content_sha256']==r['content_sha256'],'CONTEXT_INTEGRITY')
 for f in s['fragments']:
  field=p['field_map'].get(f['id']);need(field in record['fields'] and f['text']==record['fields'][field],'CONTEXT_INTEGRITY')
 need(set(p['field_map'])=={f['id'] for f in s['fragments']},'CONTEXT_INTEGRITY')
 annotations=json.loads((ROOT/reg['annotations_path']).read_text())['annotations']
 for fact in snap['fact_ledger']:
  for loc in fact['locations']:
   if loc['source_id']!=s['id'] or fact['kind']!='name':continue
   frag=s['fragments'][int(loc['pointer'].split('/')[4])];field=p['field_map'][frag['id']]
   need(any(a['key']==p['key'] and a['field']==field and a['start']==loc['start'] and a['end']==loc['end'] and old.CANON['name'](a['value'])==fact['canonical'] for a in annotations),'CONTEXT_INTEGRITY')
 return s
CLOUD_TEXT='Microsoft has not said whether customers need to act'
def validate_document(doc,snap):
 support=snap['article_support'];context=validate_context(snap);sources=source_map(snap);fields=dict(leaves(doc));numbers=[s['number'] for s in doc['sources']];need(numbers==list(range(1,len(numbers)+1)),'CITATION_NUMBERING');by_number={s['number']:s for s in doc['sources']};need(len({s['source_id'] for s in doc['sources']})==len(numbers),'CITATION_NUMBERING')
 for s in doc['sources']:
  need(s['source_id'] in sources and set(s['fragment_ids'])<={f['id'] for f in sources[s['source_id']]['fragments']},'CITATION_UNKNOWN')
 masked={};marker_coverage={}
 for field,t in fields.items():
  need(bool(t.strip()),'FIELD_TEXT_INVALID');need('\r' not in t and '\n' not in t and not re.search(r'<\s*[A-Za-z!/]|\]\(|javascript:',t,re.I),'FIELD_TEXT_INVALID');need(not any(unicodedata.category(c) in {'Cf','Cn'} for c in t),'FIELD_TEXT_INVALID')
  masked[field],markers,covered=mask_markers(t,by_number);marker_coverage[field]=covered
  attrs=[a for a in doc['attributions'] if a['field']==field]
  need(all(any(a['marker']==n for a in attrs) for n in markers),'CITATION_UNBOUND')
  if field.startswith('/cover/'):need(not markers,'COVER_CITATION_IN_TEXT')
  folded=re.sub(r'[ \t\r\n]+',' ',old.fold(unicodedata.normalize('NFC',t))).strip();need(not any(p in folded for p in BANNED),'STYLE_EMPTY_PHRASE');need(not re.search(r'\bsuppliers?\b',folded),'STYLE_SUPPLIER');need(not re.search(r'\bimagin(?:e|ed|ing)\b|\billustration\s*:',folded),'STYLE_HYPOTHETICAL')
 need(not re.search(r'\bvulnerabilit(?:y|ies)\s+(?:in|of|affecting)\b',doc['headline_hook'],re.I),'STYLE_HEADLINE');need(1<=len(sentences(doc['dek']))<=2,'STYLE_DEK');need(sum(len(re.findall(r'\baccording to\b',t,re.I)) for t in fields.values())<=1,'STYLE_REPEATED_ATTRIBUTION')
 for u in doc['unknowns']:need(len(sentences(u))==1,'STYLE_UNKNOWN_WORLD_ASSERTION')
 first=old.fold(sentences(doc['what_happened'][0])[0]);need(re.search(r'exploit(?:ed|ation)|\b(?:can|could|may|allows?|lets?)\b.*\b(?:access|control|take over|expose|bypass|execute|disrupt|steal|alter|leak|compromise|put|give)\b',first),'STYLE_NOW')
 need(doc['format'] in support['allowed_formats'],'FORMAT_GATE');need(doc['cover']['template_hint'] in support['allowed_cover_hints'],'COVER_HINT_UNSUPPORTED')
 if doc['format']=='news_explained':need(len(support['paragraph_support'])>=2 and len(support['attack_step_support'])>=3 and bool(support['affected_rows']) and bool(support['action_support']),'FORMAT_GATE')
 need(doc['key_facts']['cve']==snap['scope']['target']['cve'],'TARGET_MISMATCH');expected_status='known_exploited' if any(s['role']=='cisa_kev' for s in snap['sources']) else ('reported' if any(s['role'] in {'nvd','vendor_advisory','other_official'} for s in snap['sources']) else 'unknown');need(doc['key_facts']['status']==expected_status,'KEY_FACT_STATUS_MISMATCH');reg=json.loads((S/'contexts/registry.json').read_text());display=next(x['display_name'] for x in reg['records'] if x['key']==support['context_key']);need(doc['key_facts']['product']==display,'KEY_FACT_PRODUCT_MISMATCH');cwes=[f['canonical'] for f in snap['fact_ledger'] if f['kind']=='cwe' and any(sources[l['source_id']]['role'] in {'nvd','vendor_advisory'} for l in f['locations'])];need(doc['key_facts']['cwe']==list(dict.fromkeys(cwes)),'KEY_FACT_CWE_MISMATCH');attrs=doc['attributions']
 for a in attrs:
  need(a['field'] in fields or a['field']=='/key_facts/status','ATTRIBUTION_FIELD');need(a['marker'] in by_number and by_number[a['marker']]['source_id']==a['source_id'],'CITATION_UNKNOWN');need(set(a['fragment_ids'])<=set(by_number[a['marker']]['fragment_ids']),'CITATION_UNKNOWN');s=sources[a['source_id']]
  cf=None
  if s['role']=='cyberdat_context':
   cfs={s['context_provenance']['field_map'][f] for f in a['fragment_ids']};special=a['field'].startswith('/what_to_do/') and fields.get(a['field'])==CLOUD_TEXT and support['context_key']=='azure-api-management' and support['cloud_action_state']=='not_stated_in_frozen_vendor_sources' and a['claim']=='product_context' and cfs<={'about','how_fixes_work'};need(special or all(context_allowed(a['field'],a['claim'],f) for f in cfs),'CONTEXT_SCOPE_DENIED')
  else:need(role_allowed(s['role'],a['field'],a['claim']),'ATTRIBUTION_ROLE')
  if a['claim']=='source_limit':need(any(u['id']==a['support_id'] and a['source_id'] in u['sources_reviewed'] for u in support['omissions']),'SUPPORT_UNKNOWN')
  if a['claim']=='exploitation':need(any(x['role']=='cisa_kev' for x in snap['sources']),'ATTRIBUTION_ROLE')
  if s['role']=='vendor_advisory':need(s['vendor_bulletin']['detector']['finding_count']==0 and not s['content_truncated'],'ATTRIBUTION_ROLE')
 # Every prose/scalar fact field needs attribution, not merely a source somewhere in the document.
 for field in fields:need(any(a['field']==field for a in attrs),'ATTRIBUTION_MISSING')
 if doc['key_facts']['status']=='known_exploited':need(any(a['field']=='/key_facts/status' and a['claim']=='exploitation' for a in attrs),'ATTRIBUTION_MISSING')
 need(any(a['field']=='/what_happened/0' and a['claim'] in {'impact','exploitation'} for a in attrs),'STYLE_NOW')
 need(len(doc['what_happened'])<=len(support['paragraph_support']),'FORMAT_GATE')
 for i,unit in enumerate(support['paragraph_support'][:len(doc['what_happened'])]):need(any(a['field']==f'/what_happened/{i}' and a['source_id']==unit['source_id'] and set(a['fragment_ids'])<=set(unit['fragment_ids']) for a in attrs),'ATTRIBUTION_MISSING')
 for i,step in enumerate(doc.get('attack_steps',[])):
  unit=next((x for x in support['attack_step_support'] if x['id']==step['support_id']),None);need(unit is not None,'SUPPORT_UNKNOWN')
  for key in ['title','text']:need(any(a['field']==f'/attack_steps/{i}/{key}' and a['source_id']==unit['source_id'] and a['claim']=='attack_mechanism' and a['support_id']==step['support_id'] and set(a['fragment_ids'])<=set(unit['fragment_ids']) for a in attrs),'ATTACK_STEP_UNSUPPORTED')
 for i,row in enumerate(doc.get('affected_table',[])):
  unit=next((x for x in support['affected_rows'] if x['id']==row['support_id']),None);need(unit is not None,'SUPPORT_UNKNOWN');need(all(row[k]==unit[k] for k in ['component','vulnerable','fixed']),'AFFECTED_ROW_NOT_LITERAL');need(sources[unit['source_id']]['role']=='vendor_advisory','ATTRIBUTION_ROLE')
  for k in ['component','vulnerable','fixed']:need(any(a['field']==f'/affected_table/{i}/{k}' and a['source_id']==unit['source_id'] and a['claim'] in {'affected_versions','fix'} and a['support_id']==row['support_id'] for a in attrs),'ATTRIBUTION_MISSING')
 fixed=doc['key_facts']['fixed_in']
 if fixed is not None:
  allowed=[]
  for r in support['affected_rows']:
   # Explicit fixed summaries are literal complete fixed cells, not guessed split versions.
   
   if r['fixed'] not in allowed:allowed.append(r['fixed'])
  need(fixed==allowed,'FIX_SUMMARY_NOT_LITERAL')
 else:need(not support['affected_rows'],'FIX_SUMMARY_NOT_LITERAL')
 for i,c in enumerate(doc['how_to_check']):
  unit=next((x for x in support['how_to_check_support'] if x['id']==c['support_id']),None);need(unit is not None,'SUPPORT_UNKNOWN');need(any(a['field']==f'/how_to_check/{i}/text' and a['claim']=='how_to_check' and a['support_id']==c['support_id'] and a['source_id']==unit['source_id'] and set(a['fragment_ids'])<=set(unit['fragment_ids']) for a in attrs),'ATTRIBUTION_MISSING')
 cloud=support['context_key']=='azure-api-management'
 for i,a in enumerate(doc['what_to_do']):
  if a['kind']=='cloud_action_unknown':need(cloud and support['cloud_action_state']=='not_stated_in_frozen_vendor_sources' and a['text']==CLOUD_TEXT,'CLOUD_ACTION_UNSUPPORTED')
  else:
   need(not cloud or support['cloud_action_state']=='stated','CLOUD_ACTION_UNSUPPORTED');unit=next((x for x in support['action_support'] if x['id']==a['support_id']),None);need(unit is not None,'SUPPORT_UNKNOWN');need(any(x['field']==f'/what_to_do/{i}/text' and x['claim'] in {'fix','workaround'} and x['support_id']==a['support_id'] and x['source_id']==unit['source_id'] and set(x['fragment_ids'])<=set(unit['fragment_ids']) for x in attrs),'ATTRIBUTION_MISSING')
 if cloud and support['cloud_action_state']=='not_stated_in_frozen_vendor_sources':need(len(doc['what_to_do'])==1 and doc['what_to_do'][0]['kind']=='cloud_action_unknown','CLOUD_ACTION_UNSUPPORTED')
 ledger=snap['fact_ledger'];by_fact={f['id']:f for f in ledger}
 for field,t in fields.items():
  try:spans=old.text_check(masked[field],ledger)
  except old.Rejected as e:raise Denied(e.code)
  bindings=[b for b in doc['fact_bindings'] if b['field']==field];mapping=old.comparison(old.list_comparison_source(masked[field]))[1];expected=[(mapping[a][0],mapping[b-1][1],fid) for a,b,_,fid in spans];actual=[(b['start'],b['end'],b['fact_id']) for b in bindings];need(len(actual)==len(set(actual)) and sorted(actual)==sorted(expected),'UNBOUND_FACT')
  for binding in bindings:
   need(not set(range(binding['start'],binding['end']))&marker_coverage[field],'BINDING_ON_CITATION');fact=by_fact[binding['fact_id']];need(binding['location_index']<len(fact['locations']),'INPUT_CHANGED');loc=fact['locations'][binding['location_index']];source=sources[loc['source_id']];fragment_id=source['fragments'][int(loc['pointer'].split('/')[4])]['id'];need(any(a['field']==field and a['source_id']==source['id'] and fragment_id in a['fragment_ids'] for a in attrs),'UNBOUND_FACT');lit=pointer(snap,loc['pointer'])[loc['start']:loc['end']];need(old.CANON[fact['kind']](lit)==fact['canonical'],'INPUT_CHANGED')
   if source['role']=='cyberdat_context':
    need(fact['kind'] not in {'version','cve','cwe'},'CONTEXT_SCOPE_DENIED');special=field.startswith('/what_to_do/') and t==CLOUD_TEXT and fact['kind']=='name' and fact['canonical']==old.CANON['name']('Microsoft') and cloud and support['cloud_action_state']=='not_stated_in_frozen_vendor_sources'
    cf=source['context_provenance']['field_map'][source['fragments'][int(loc['pointer'].split('/')[4])]['id']]
    need(special or any(context_allowed(field,a['claim'],cf) for a in attrs if a['field']==field),'CONTEXT_SCOPE_DENIED')
 need(all(b['field'] in fields for b in doc['fact_bindings']),'UNBOUND_FACT')
 return 'PASS'
