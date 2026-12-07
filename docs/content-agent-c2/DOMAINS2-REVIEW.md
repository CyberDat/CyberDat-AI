# c2-vendor-domains/2 and MSRC JSON — 6 December 2026

Parent6e2bae8d99f486424c35582dc086ecee58f9acb4. Owner-approved documentation/vector supplement only. No live retrieval or installation.

Five exact hosts: msrc.microsoft.com, drupal.org, www.drupal.org, docs.vates.tech, api.msrc.microsoft.com. Microsoft HTML remains link_only; official JSON lookup uses the job CVE and validated monthly document IDs. Same-host redirects and all existing quotas remain mandatory. No source-host expansion by worker, redirects or API fields.

All290 lexical vector objects/decisions and caps unchanged. Evidence decision vectors54/54 (52 previous scenarios plus2 explicit-host positives), MSRC CVRF/CSAF15/15. Changed old retrieval expectations by explicit owner decision:

| ID | Before | After |
|---|---|---|
| R21-ALLOW-msrc.microsoft.com | received | link_only |
| R21-WWW-DRUPAL | HOST_NOT_ALLOWED | received |

Generic transport-negative scenarios now use the API host, because HTML is never fetched. Their expectations remain unchanged. Two hosts being approved does not authorize redirecting between them.

MSRC vectors cover exact CVE/product lookup, foreign vulnerabilities/products/scores, ambiguous/missing identity, duplicate entries, mixed/unkeyed fixes, mitigation vs workaround/fix, CSAF and case-insensitive CVE matching. No full-month download was attempted.

## Current executable retrieval/scope/gate/attribution reference

```python
# Synthetic contract-decision reference, not a production segmenter/HTTP client.
import re,urllib.parse
TARGET='CVE-2026-12345'
HOSTS={'docs.vates.tech', 'api.msrc.microsoft.com', 'drupal.org', 'msrc.microsoft.com', 'www.drupal.org'}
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
 if host=='msrc.microsoft.com':return 'link_only'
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

## MSRC JSON reference

```python
def msrc(doc,target,product):
 def val(x):return x.get('Value','') if isinstance(x,dict) else x
 def applicable(row,key,ids):return bool(row.get(key)) and set(row[key])<=set(ids)
 if 'Vulnerability' in doc:
  fmt='CVRF';vs=[v for v in doc['Vulnerability'] if v.get('CVE','').upper()==target];products=doc.get('ProductTree',{}).get('FullProductName',[])
  ids=[p['ProductID'] for p in products if val(p)==product]
 else:
  if not isinstance(doc.get('document'),dict) or not isinstance(doc.get('vulnerabilities'),list):return {'error':'SOURCE_IDENTITY_CONFLICT'}
  fmt='CSAF';vs=[v for v in doc['vulnerabilities'] if v.get('cve','').upper()==target];products=[]
  def walk(branches):
   for b in branches:
    if 'product' in b:products.append(b['product'])
    walk(b.get('branches',[]))
  walk(doc.get('product_tree',{}).get('branches',[]));ids=[p['product_id'] for p in products if p.get('name')==product]
 if len(vs)!=1 or len(ids)!=1:return {'error':'SOURCE_IDENTITY_CONFLICT'}
 v=vs[0]
 if fmt=='CVRF':
  notes=[val(v.get('Title',''))]+[val(n) for n in v.get('Notes',[])];status=[r for r in v.get('ProductStatuses',[]) if applicable(r,'ProductID',ids)];score=[r for r in v.get('CVSSScoreSets',[]) if applicable(r,'ProductID',ids)];rs=v.get('Remediations',[])
  fixes=[val(r.get('Description','')) for r in rs if r.get('Type')==2 and applicable(r,'ProductID',ids)];work=[val(r.get('Description','')) for r in rs if r.get('Type')==0 and applicable(r,'ProductID',ids)]
 else:
  notes=[v.get('title','')]+[r.get('text','') for r in v.get('notes',[])];status={k:[i for i in values if i in ids] for k,values in v.get('product_status',{}).items()};score=[r for r in v.get('scores',[]) if applicable(r,'products',ids)];rs=v.get('remediations',[])
  fixes=[r.get('details','') for r in rs if r.get('category')=='vendor_fix' and applicable(r,'product_ids',ids)];work=[r.get('details','') for r in rs if r.get('category')=='workaround' and applicable(r,'product_ids',ids)]
 import re
 safe=lambda text:bool(text) and not(set(x.upper() for x in re.findall(r'CVE-[0-9]{4}-[0-9]{4,}',text,re.I))-{target})
 return {'format':fmt,'cve':target,'product_ids':ids,'description':[t for t in notes if safe(t)],'affected':status,'fixes':[t for t in fixes if safe(t)],'workarounds':[t for t in work if safe(t)],'scores':score}
```

## Frozen input hashes

- vendor-domains.json: 4496bfc47c4e93cf323872d0e9ab61032468674b53c950501d201577905fbbc3
- examples.evidence-cases.json: f276295ee7b231d1d8420a9b5d9f33a29c1eb64949cf43c3bbeedc13b35fd193
- examples.msrc-cases.json: 0710792b2d3708b8a32748782f2efce98e2ef3d68242139613a38c51ddd0df9e
- examples.cycle.json: e2f4942ba3b9a5e564a9a541b8872ca4fc196cdcb31e919169357af61ee59b97
- examples.explained-cycle.json: bd17389f44b7c5b9bb603b5d07e920608fa22b9e60786067af894ce545d655fd


## Derived-example correction after PHP cross-check

The five semantic-negative result examples retained obsolete input/evidence digests during the2.1 projection. Their digests now identify the current brief input; the intended rejection codes are unchanged. bad-job-hash deliberately remains incorrect. The explained-cycle bindings are now sorted by field and original start offset, as already required by the contract and old PHP validator; no span, fact ID or article text changed. Dependent result hashes are recomputed. The matching schema-positive document uses the same sorted bindings. No policy, threshold, scope decision or any of290 lexical vector objects/expectations changed.

Current derived-example hashes:

- examples.schema-cases.json: 04a19787b03ffd9421a214b26236f839a6704334d2755ece4275da597b422eeb
- examples.explained-cycle.json: 3131997aac9c9c3b09f93f209c0c609ba678f14fca1a9586ed11c68b6363215c
