"""Normative automatic identity/grouping rules. Pure data; never fetches or trusts model aliases."""
import hashlib,json,pathlib,re,unicodedata
P=json.loads(pathlib.Path(__file__).with_name('policy.json').read_text())
def norm(s):return ' '.join(unicodedata.normalize('NFC',s).casefold().replace('_',' ').split())
def key(vendor,product):return hashlib.sha256((norm(vendor)+'\0'+norm(product)).encode()).hexdigest()
def valid_proof(r):return type(r.get('record_id')) is int and r['record_id']>0 and isinstance(r.get('sha256'),str) and bool(re.fullmatch(r'[a-f0-9]{64}',r['sha256'])) and isinstance(r.get('locator'),str) and r['locator'].startswith('/')
def cpe_parts(s):
 if not isinstance(s,str) or len(s)>2048:raise ValueError('SOURCE_APPLICABILITY_INVALID')
 parts=[];current='';escaped=False
 for ch in s:
  if escaped:current+='\\'+ch;escaped=False
  elif ch=='\\':escaped=True
  elif ch==':':parts.append(current);current=''
  else:current+=ch
 if escaped:raise ValueError('SOURCE_APPLICABILITY_INVALID')
 parts.append(current)
 if len(parts)!=13 or parts[:2]!=['cpe','2.3'] or parts[2] not in ['a','o','h']:raise ValueError('SOURCE_APPLICABILITY_INVALID')
 v,p=parts[3:5]
 if v in ['','*','-'] or p in ['','*','-']:raise ValueError('SOURCE_APPLICABILITY_INVALID')
 return re.sub(r'\\(.)',r'\1',v),re.sub(r'\\(.)',r'\1',p)
def cpe_rows(configurations):
 out=[];count=0
 def visit(x,path,conditions,depth):
  nonlocal count
  count+=1
  if count>P['max_cpe_nodes'] or depth>P['max_cpe_depth'] or not isinstance(x,dict) or not x:raise ValueError('SOURCE_APPLICABILITY_INVALID')
  op=x.get('operator','OR');neg=x.get('negate',False)
  if op not in ['AND','OR'] or type(neg) is not bool or neg:raise ValueError('SOURCE_APPLICABILITY_INVALID')
  condition={'path':path,'operator':op};conditions=conditions+[condition]
  if not isinstance(x.get('cpeMatch',[]),list):raise ValueError('SOURCE_APPLICABILITY_INVALID')
  for i,m in enumerate(x.get('cpeMatch',[])):
   if not isinstance(m,dict) or type(m.get('vulnerable')) is not bool:raise ValueError('SOURCE_APPLICABILITY_INVALID')
   if not m['vulnerable']:
    if not isinstance(m.get('criteria'),str) or not m['criteria'].startswith('cpe:2.3:'):raise ValueError('SOURCE_APPLICABILITY_INVALID')
    continue
   v,p=cpe_parts(m.get('criteria'))
   if m['vulnerable']:
    row={'vendor':v,'product':p,'locator':path+'/cpeMatch/'+str(i)+'/criteria','criteria':m['criteria'],'conditions':conditions}
    bounds={k:m[k] for k in ['versionStartIncluding','versionStartExcluding','versionEndIncluding','versionEndExcluding'] if k in m}
    if bounds:
     if any(not isinstance(x,str) or not x or len(x)>128 for x in bounds.values()) or ('versionStartIncluding' in bounds and 'versionStartExcluding' in bounds) or ('versionEndIncluding' in bounds and 'versionEndExcluding' in bounds):row['range_omitted']='OPTIONAL_FIELD_AMBIGUOUS'
     else:row['version_range']=bounds
    out.append(row)
  for name in ['nodes','children']:
   rows=x.get(name,[])
   if not isinstance(rows,list):raise ValueError('SOURCE_APPLICABILITY_INVALID')
   for i,n in enumerate(rows):visit(n,path+'/'+name+'/'+str(i),conditions,depth+1)
 if not isinstance(configurations,list):raise ValueError('SOURCE_APPLICABILITY_INVALID')
 for i,x in enumerate(configurations):visit(x,'/configurations/'+str(i),[],0)
 return out

def display_product(value):
 m=re.fullmatch(r'(.{3,}) \(([A-Z][A-Za-z0-9-]{1,9})\)',value)
 if not m:return value
 words=re.findall(r'[^\W_]+',m[1],re.UNICODE)
 initials=''.join(w[0] for w in words if w.casefold() not in ['of','the','and'])
 return m[1] if initials.casefold()==m[2].replace('-','').casefold() else value

def acronym(name):
 """(without the acronym, contracted): 'Secure Firewall Adaptive Security Appliance (ASA) Software' -> '... Appliance Software', 'Secure Firewall ASA Software'. The acronym must equal the initials of the words right in front of it."""
 m=re.fullmatch(r'(.+?) \(([A-Z][A-Za-z0-9-]{1,9})\)(.*)',name)
 if not m:return name,name
 words=m[1].split(' ');letters=m[2].replace('-','');n=len(letters)
 if n>len(words) or ''.join(w[:1] for w in words[-n:]).casefold()!=letters.casefold():return name,name
 return m[1]+m[3],' '.join(words[:-n]+[m[2]])+m[3]

def family_members(original):
 return [p for p in re.split(P['family']['split_pattern'],original.strip()) if p.strip()]

def family_name(members):
 """The shortest honest joint name: contracted members, their common first and last words written once."""
 rows=[acronym(m)[1].split(' ') for m in members];head=[];tail=[]
 while all(len(r)>1 for r in rows) and len({r[0] for r in rows})==1:head.append(rows[0][0]);rows=[r[1:] for r in rows]
 while all(len(r)>1 for r in rows) and len({r[-1] for r in rows})==1:tail.insert(0,rows[0][-1]);rows=[r[:-1] for r in rows]
 names=[' '.join(r) for r in rows];joint=names[0] if len(names)==1 else ', '.join(names[:-1])+' and '+names[-1]
 return ' '.join(head+[joint]+tail)

def boundary_literal(text,name):
 word=lambda c:c=='_' or unicodedata.category(c)[0] in 'LMN'
 return any((m.start()==0 or not word(text[m.start()-1])) and (m.end()==len(text) or not word(text[m.end()])) for m in re.finditer(re.escape(name),text,re.I))

def names_product(value):return {'named':named(value['text'],value['product'],value.get('family'))}

def named(text,target,family=None):
 """The text names the target: its literal name, or for a family the literal KEV product or every member in one of its own forms."""
 if boundary_literal(text,target):return True
 if not family:return False
 return boundary_literal(text,family['literal']) or all(any(boundary_literal(text,f) for f in dict.fromkeys([m,*acronym(m)])) for m in family['members'])

def words(s):return [w for w in re.split(r'[\s_-]+',unicodedata.normalize('NFC',s).casefold()) if w]

def without_abbreviation(s):
 """'DiskStation Manager (DSM)': one word of at least two capitals whose letters stand in the name in this order."""
 s=s.strip();m=re.fullmatch(r'(.*\S)\s*\(([A-Z][A-Za-z0-9-]{1,9})\)',s)
 if not m or len(re.findall('[A-Z]',m[2]))<2:return s
 name=m[1].lower();at=0
 for c in re.sub('[^a-z]','',m[2].lower()):
  found=name.find(c,at)
  if found<0:return s
  at=found+1
 return m[1]

def plain_name(product,vendors=()):
 """The one strict form two spellings of a product are compared in (policy same_name). Nothing similar, nothing approximate."""
 name=without_abbreviation(product);m=re.fullmatch(r'(.*\S)[\s_-]+(?:'+'|'.join(P['same_name']['last_words'])+')',name,re.I)
 if m:name=without_abbreviation(m[1])
 rows=words(name)
 for front in sorted((w for w in map(words,vendors) if w),key=lambda w:(-len(w),w)):
  if len(rows)>len(front) and rows[:len(front)]==front:rows=rows[len(front):];break
 return ''.join(rows)

def record_names(value):
 """The CVE record lists this product in affected; its vendor may be spelled differently, the CVE number is the same."""
 return {'named':any(plain_name(value['product'],[value['vendor'],v])!='' and plain_name(value['product'],[value['vendor'],v])==plain_name(p,[value['vendor'],v]) for v,p in value['affected'])}

def joint_name(value):
 return any(r.get('cve')==value.get('cve') and r.get('authority')=='cisa_kev' and isinstance(r.get('original_product'),str) and len(family_members(r['original_product']))>1 for r in value.get('records',[]))

def family(value,candidates,proofs):
 """One vendor, several product names (KEV 'iOS and iPadOS', 'Portal and DXP'; KEV 'CatDV' against CPE 'catdv_server'). Provisional: the vendor bulletin of this CVE has to name every product before admission. None: not a family, the old refusal stands."""
 kev=[r for r in value.get('records',[]) if r.get('cve')==value.get('cve') and r.get('authority')=='cisa_kev' and r.get('verified') is True and r.get('active') is True and isinstance(r.get('original_product'),str) and isinstance(r.get('vendor'),str)]
 if len({(norm(r['vendor']),norm(r['original_product'])) for r in kev})!=1:return None
 r=kev[0];vendor=r['vendor'];original=' '.join(r['original_product'].split())
 if re.search(P['family']['placeholder_pattern'],original,re.I):return None
 same={norm(vendor)}
 for names in value.get('vendor_names',[]):
  if norm(vendor) in [norm(n) for n in names]:same|={norm(n) for n in names}
 if any(norm(c['vendor']) not in same for c in candidates.values()):return None
 members=family_members(original)
 if not 1<=len(members)<=P['family']['members_max']:return None
 # one name of the KEV record is that product; a joint name over the limit is contracted, never cut
 product=display_product(original) if len(members)==1 else original
 if len(product)>P['family']['name_max'] and len(members)>1:product=family_name(members)
 if len(product)>P['family']['name_max']:return 'PRODUCT_NAME_TOO_LONG'
 k=key(vendor,product);own=[p for p in proofs if p['record_id']==r['record_id'] and p['authority']=='cisa_kev']
 proof=dict(own[0],candidate_sha256=k)
 out=result('IDENTITY_CONFIRMED',[{'identity_sha256':k,'vendor':vendor,'product':product}],[proof],[{'value':original,'vendor':vendor,'candidate_sha256':k,'proof':proof,'approval':'automatic_authoritative'}])
 out['selection']={'policy':P['revision'],'selected_identity_sha256':k,'excluded_identity_sha256':[],'reason':P['family']['reason'],'vendor_confirmation_required':True,'excluded_candidates':[],'excluded_proofs':[],'family':{'literal':original,'members':members},'observed_candidates':sorted(candidates.values(),key=lambda x:x['identity_sha256']),'observed_proofs':sorted(proofs,key=lambda x:(x['record_id'],x['locator'],x['candidate_sha256']))}
 return out

def own_cna(vendor):
 return any(norm(vendor) in [norm(n) for n in o['vendor_names']] for o in json.loads((pathlib.Path(__file__).parent/'cna-owners.json').read_text(encoding='utf-8'))['owners'])
def resolve(value):
 cve=value.get('cve');candidates={};proofs=[];aliases=[];per_authority={};error=None
 if not isinstance(cve,str) or not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}',cve):return result('IDENTITY_UNCERTAIN',[],[],[])
 for r in value.get('records',[]):
  if r.get('cve')!=cve:continue
  if not valid_proof(r):error='IDENTITY_UNCERTAIN';continue
  if r.get('authority') not in P['authorities'] or r.get('verified') is not True:continue
  if r.get('rejected') is True:error='SOURCE_REJECTED';continue
  if r.get('active') is not True:continue
  rows=[]
  if r['authority']=='nvd_cpe':
   if r.get('applicability_unusable') is True:error='SOURCE_APPLICABILITY_INVALID';continue
   if r.get('configurations') is None:continue
   try:rows=cpe_rows(r['configurations'])
   except ValueError as e:error=str(e);continue
  else:
   vendor=r.get('vendor');products=r.get('products',[])
   if not isinstance(vendor,str) or not vendor.strip() or not isinstance(products,list):error='IDENTITY_UNCERTAIN';continue
   rows=[{'vendor':vendor,'product':p,'locator':r.get('product_locators',[])[i] if len(r.get('product_locators',[]))>i else r['locator']+'/products/'+str(i)} for i,p in enumerate(products) if isinstance(p,str) and p.strip()]
  keys=[]
  for row in rows:
   vendor,product=row['vendor'],row['product']
   # Explicit existing reviewed equivalences only; aliases are not guessed from a name's similarity.
   mapped=[a for a in value.get('reviewed_equivalences',[]) if norm(a['vendor'])==norm(vendor) and norm(a['alias'])==norm(product) and a.get('approved') is True]
   if len(mapped)>1:error='PRODUCT_IDENTITY_CONFLICT';continue
   if mapped:vendor,product=mapped[0]['canonical_vendor'],mapped[0]['canonical_product']
   elif r['authority']=='cisa_kev':product=display_product(product)
   k=key(vendor,product);keys.append(k)
   candidates.setdefault(k,{'identity_sha256':k,'vendor':vendor,'product':product})
   proof={'record_id':r['record_id'],'sha256':r['sha256'],'authority':r['authority'],'locator':(r['locator']+row['locator'] if r['authority']=='nvd_cpe' else row['locator']),'candidate_sha256':k}
   if mapped and 'provenance' in mapped[0]:proof['equivalence']=mapped[0]['provenance']
   if 'criteria' in row:
    proof.update(criteria=row['criteria'],conditions=row['conditions'])
    if row.get('version_range'):proof['version_range']=row['version_range']
    if row.get('range_omitted'):proof['range_omitted']=row['range_omitted']
   proofs.append(proof)
   if True:aliases.append({'value':row['product'],'vendor':row['vendor'],'candidate_sha256':k,'proof':proof,'approval':'automatic_authoritative'})
   if r['authority']=='cisa_kev' and display_product(row['product'])!=row['product']:
    aliases.append({'value':display_product(row['product']),'vendor':row['vendor'],'candidate_sha256':k,'proof':proof,'approval':'automatic_authoritative'})
  if keys:per_authority.setdefault(r['authority'],set()).update(keys)
 # 'Multiple Products' is a placeholder of the catalog, not a product an article could name
 if error is None and any(r.get('cve')==cve and r.get('authority')=='cisa_kev' and r.get('active') is True and isinstance(r.get('original_product'),str) and re.search(P['family']['placeholder_pattern'],r['original_product'].strip(),re.I) for r in value.get('records',[])):error='MULTIPLE_PRODUCTS'
 sets=list(per_authority.values())
 selection=None
 if len(sets)>1 and any(x!=sets[0] for x in sets[1:]):
  common=set.intersection(*sets)
  # a joint KEV name ("iOS and iPadOS") is never narrowed to the one product the CPE happens to spell alike
  joint=family(value,candidates,proofs) if error is None and joint_name(value) else None
  if isinstance(joint,dict):return joint
  # KEV and CPE name different products. The catalog's one product is kept for now when its vendor assigns its own CVE
  # numbers: the vendor's record decides, and it has to name that product (owner, 24.12.2026).
  scoped=per_authority.get('cisa_kev',set()) if not common and joint is None else set();one=len(scoped)==1;asked=one and own_cna(candidates[next(iter(scoped))]['vendor']);reason='VENDOR_RECORD_SCOPE' if asked else 'CVE_TARGET_SCOPE'
  # Any other vendor: names of one vendor are a family as before; else the one product of the catalog waits for the CVE record (owner, 02.01.2027).
  if one and not asked and error is None and not joint_name(value):
   joint=family(value,candidates,proofs)
   if isinstance(joint,dict):return joint
   if joint is None:asked=True;reason=P['same_name']['reason']
  if (len(common)==1 or asked) and error is None and joint is None:
   chosen=next(iter(scoped if asked else common));excluded=sorted(k for k in candidates if k!=chosen)
   selection={'policy':P['revision'],'selected_identity_sha256':chosen,'excluded_identity_sha256':excluded,'reason':reason,'vendor_confirmation_required':True,'excluded_candidates':sorted([candidates[k] for k in excluded],key=lambda x:x['identity_sha256']),'excluded_proofs':sorted([p for p in proofs if p['candidate_sha256']!=chosen],key=lambda x:(x['record_id'],x['locator'],x['candidate_sha256']))}
   candidates={chosen:candidates[chosen]};proofs=[p for p in proofs if p['candidate_sha256']==chosen];aliases=[a for a in aliases if a['candidate_sha256']==chosen]
  elif error is None:
   joint=joint or family(value,candidates,proofs)
   if isinstance(joint,dict):return joint
   error=joint or ('MULTIPLE_PRODUCTS' if len(common)>1 else 'PRODUCT_IDENTITY_CONFLICT')
 if error:return result(error,list(candidates.values()),proofs,aliases)
 if len(candidates)==0:return result('IDENTITY_UNCERTAIN',[],proofs,aliases)
 if len(candidates)>1:
  joint=family(value,candidates,proofs)
  if isinstance(joint,dict):return joint
  if joint:return result(joint,list(candidates.values()),proofs,aliases)
 if len(candidates)>1:return result('MULTIPLE_PRODUCTS',list(candidates.values()),proofs,aliases)
 out=result('IDENTITY_CONFIRMED',list(candidates.values()),proofs,aliases)
 if selection:out['selection']=selection
 return out

def result(code,candidates,proofs,aliases):
 candidates=sorted(candidates,key=lambda x:x['identity_sha256']);proofs=sorted(proofs,key=lambda x:(x['record_id'],x['locator'],x['candidate_sha256']));aliases=sorted(aliases,key=lambda x:(x['candidate_sha256'],x['vendor'],x['value'],x['proof']['record_id']))
 return {'policy':P['revision'],'decision':'resolved' if code=='IDENTITY_CONFIRMED' else 'card','code':code,'target':candidates[0] if code=='IDENTITY_CONFIRMED' else None,'candidates':candidates,'proofs':proofs,'aliases':aliases}

def group(value):
 members={}
 for m in value.get('members',[]):
  c=m['cve']
  if c in members and members[c]['identity']!=m['identity']:return {'decision':'card','code':'PRODUCT_IDENTITY_CONFLICT','cves':sorted(members)}
  members.setdefault(c,m)
 cves=sorted(members)
 if not cves:return {'decision':'card','code':'IDENTITY_UNCERTAIN','cves':[]}
 if len(cves)>P['max_group_cves']:return {'decision':'card','code':'GROUP_TOO_LARGE','cves':cves}
 sets=[];candidate={}
 for m in members.values():
  if m['identity']['code']!='IDENTITY_CONFIRMED':return {'decision':'card','code':m['identity']['code'],'cves':cves}
  keys={r['identity_sha256'] for r in m['identity']['candidates']};sets.append(keys)
  candidate.update({r['identity_sha256']:r for r in m['identity']['candidates']})
 common=set.intersection(*sets) if sets else set()
 if len(common)!=1:return {'decision':'card','code':'MULTIPLE_PRODUCTS' if len(common)>1 else 'PRODUCT_IDENTITY_CONFLICT','cves':cves}
 k=next(iter(common));pairs=value.get('vendor_verified_pairs',[])
 if (len(cves)>1 or any(m['identity'].get('selection',{}).get('vendor_confirmation_required') for m in members.values())) and (value.get('bulletin_verified') is not True or any(not any(p.get('cve')==c and p.get('product_sha256')==k and p.get('verified') is True for p in pairs) for c in cves)):
  return {'decision':'card','code':'BULLETIN_SCOPE_UNVERIFIED','cves':cves}
 url=value.get('bulletin_url','')
 if len(cves)>1 and not re.fullmatch(r'https://[^/?#@]+/[^?#]+',url):return {'decision':'card','code':'BULLETIN_SCOPE_UNVERIFIED','cves':cves}
 bulletin_group_sha256=hashlib.sha256((url+'\0'+k).encode()).hexdigest()
 return {'decision':'group' if len(cves)>1 else 'single','code':'GROUP_CONFIRMED' if len(cves)>1 else 'IDENTITY_CONFIRMED','cves':cves,'target':candidate[k],'bulletin_group_sha256':bulletin_group_sha256,'bulletin_url':url,'representative_research_id':min(m['research_id'] for m in members.values())}


def project_metadata(value):
 """Typed scalar registry projection; opaque CVSS vectors never become software versions."""
 p=P['metadata'];m=value.get('metadata',{});allowed=value.get('allowed_cves',[]);parts=[];omissions=[]
 def omit(field,code):omissions.append({'field':field,'code':code})
 if not isinstance(m,dict) or not isinstance(m.get('cves'),list):return {'policy':p['revision'],'fragments':[],'omissions':[{'field':'/cves','code':'SUBJECT_NOT_BOUND'}]}
 cves=m['cves'];selected=[]
 for i,c in enumerate(cves):
  if isinstance(c,str) and re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}',c) and c in allowed:
   if c not in selected:parts.append({'text':c,'pointer':'/cves/'+str(i),'kind':'cve'});selected.append(c)
 if not selected:return {'policy':p['revision'],'fragments':[],'omissions':[{'field':'/cves','code':'SUBJECT_NOT_BOUND'}]}
 scoped=all(c in allowed for c in cves) and len(set(cves))==1
 if not scoped:
  omit('/cwe','UNKEYED_METRIC');omit('/cvss','UNKEYED_METRIC')
 else:
  cwes=m.get('cwe',[])
  if isinstance(cwes,list) and all(isinstance(c,str) and re.fullmatch(r'CWE-[0-9]+',c) for c in cwes):
   seen=set()
   for i,c in enumerate(cwes):
    if c not in seen:parts.append({'text':c,'pointer':'/cwe/'+str(i),'kind':'cwe'});seen.add(c)
  elif cwes is not None:omit('/cwe','OPTIONAL_FIELD_INVALID')
  if value.get('source_is_nvd') is True:
   assessments=[('/cvss',m.get('cvss'))]+[('/cvss_assessments/'+str(i),a) for i,a in enumerate(m.get('cvss_assessments',[]))] if isinstance(m.get('cvss_assessments',[]),list) else []
   scores={};bad=False
   for path,a in assessments:
    if a is None:continue
    if not isinstance(a,dict):bad=True;continue
    score=a.get('score')
    if score is not None:
     if type(score) not in [int,float] or not __import__('math').isfinite(score) or score<p['score_min'] or score>p['score_max'] or abs(score*10-round(score*10))>=0.00000001:bad=True
     else:scores.setdefault(format(score,'.1f').rstrip('0').rstrip('.'),path+'/score')
    for key in ['version','vector']:
     if key in a:omit(path+'/'+key,'CVSS_FORMAT_NOT_SOFTWARE_VERSION')
   if bad:omit('/cvss','OPTIONAL_FIELD_INVALID')
   elif len(scores)>1:omit('/cvss','OPTIONAL_FIELD_AMBIGUOUS')
   elif scores:
    score,path=next(iter(scores.items()));parts.append({'text':p['cvss_label']+score,'pointer':path,'kind':'number'})
  elif m.get('cvss') is not None:omit('/cvss','UNVERIFIED_METRIC_ROLE')
 return {'policy':p['revision'],'fragments':parts,'omissions':omissions}

# Stable dispatcher name used by normative vectors.

def kev_fields(value):
 source=value['source'];records=value['records'];cves=source.get('cves',[])
 if source.get('source')!='kev' or len(cves)!=1:return {}
 for r in records:
  if r.get('authority')=='cisa_kev' and r.get('verified') is True and r.get('active') is True and r.get('cve')==cves[0] and r.get('record_id')==source.get('research_item_id') and r.get('sha256')==source.get('content_hash') and isinstance(r.get('vendor'),str) and isinstance(r.get('original_product'),str):return {'cveID':r['cve'],'vendorProject':r['vendor'],'product':r['original_product']}
 return {}

def facts14_version(value):
 import importlib.util,sys
 path=__import__('pathlib').Path(__file__).parent.parent/'v2.4/story_reference.py'
 spec=importlib.util.spec_from_file_location('facts14_story',path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);atoms=module._load_atoms();atoms.GROUP_VERSION_GRAMMAR=value.get('protocol')=='2.5' and value.get('facts_policy')=='c2-facts/14'
 try:return {'code':'PASS','canonical':atoms.version(value['value'])}
 except atoms.Rejected as error:return {'code':error.code}
