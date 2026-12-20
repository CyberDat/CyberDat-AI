"""Normative restricted redirect and bounded text-gzip decisions. Offline, synthetic vectors only."""
import base64,gzip,hashlib,json,pathlib,re,urllib.parse,zlib
P=json.loads(pathlib.Path(__file__).with_name('retrieval-policy.json').read_text())
def url(value):
 try:
  if not isinstance(value,str) or not value.startswith('https://') or len(value)>2048 or re.search(r'[\x00-\x20\\]',value):return None
  p=urllib.parse.urlsplit(value)
  if p.scheme!='https' or p.username is not None or p.password is not None or p.query or p.fragment or '?' in value or '#' in value or p.port not in [None,443]:return None
  # Host matching is exact ASCII, including the original spelling, as on VPS.
  if p.netloc not in [p.hostname,p.hostname+':443']:return None
  return p
 except (ValueError,TypeError):return None
def drupal_redirect(original,previous,target):
 o,a,b=map(url,[original,previous,target]);r=P['drupal_redirect']
 return bool(o and a and b and o.hostname in r['source_hosts'] and a.hostname==o.hostname and b.hostname==r['target_host'] and re.fullmatch(r['path_pattern'],o.path) and a.path.rstrip('/')==o.path.rstrip('/') and b.path.rstrip('/')==o.path.rstrip('/'))
def provenance(v):
 if not isinstance(v,dict):return False
 o=v.get('original_url');f=v.get('final_url');c=v.get('redirects');a=url(o);b=url(f)
 if not a or not b or not isinstance(c,list) or len(c)>2 or a.hostname==P['drupal_redirect']['target_host']:return False
 previous=o;crossed=False
 for hop in c:
  if not isinstance(hop,dict) or hop.get('from')!=previous or not url(hop.get('to')) or hop.get('status') not in [301,302,303,307,308]:return False
  if url(previous).hostname!=url(hop['to']).hostname:
   if crossed or not drupal_redirect(o,previous,hop['to']):return False
   crossed=True
  previous=hop['to']
 if previous!=f or v.get('policy')!=P['policy'] or (b.hostname==P['drupal_redirect']['target_host'] and not crossed):return False
 if any(not isinstance(v.get(k),str) or not re.fullmatch('[a-f0-9]{64}',v[k]) for k in ['wire_sha256','decoded_sha256']):return False
 raw=v.get('wire_bytes');size=v.get('decoded_bytes');enc=v.get('content_encoding')
 if type(raw) is not int or type(size) is not int or not 0<=raw<=P['wire_limit_bytes'] or not 0<=size<=P['decoded_limit_bytes'] or v.get('media_type') not in P['text_types'] or enc not in ['identity','gzip']:return False
 return raw==size and v['wire_sha256']==v['decoded_sha256'] if enc=='identity' else size<=raw*P['max_compression_ratio']
def decode(v):
 try:wire=base64.b64decode(v.get('body_base64',''),validate=True)
 except ValueError:return {'code':'RESPONSE_ENCODING_INVALID'}
 limit=v.get('limit',P['wire_limit_bytes']);enc=v.get('encoding','').strip().lower();typ=v.get('type','').split(';')[0].strip().lower();gz=enc=='gzip' or (v.get('gz_document') is True and enc in ['','identity'])
 if limit not in [P['robots_limit_bytes'],P['wire_limit_bytes']] or len(wire)>limit:return {'code':'RESPONSE_TOO_LARGE'}
 if enc not in ['','identity','gzip']:return {'code':'RESPONSE_ENCODING_UNSUPPORTED'}
 if gz and not wire.startswith(b'\x1f\x8b'):return {'code':'RESPONSE_ENCODING_INVALID'}
 if v.get('expired') and wire:return {'code':'RESPONSE_DECODE_TIMEOUT'}
 bound=P['robots_limit_bytes'] if limit==P['robots_limit_bytes'] else P['decoded_limit_bytes'];body=bytearray()
 if gz:
  inflater=zlib.decompressobj(31)
  try:
   for off in range(0,len(wire),P['chunk_bytes']):
    chunk=inflater.decompress(wire[off:off+P['chunk_bytes']]);body.extend(chunk)
    if len(body)>bound:return {'code':'RESPONSE_TOO_LARGE'}
    if len(body)>len(wire)*P['max_compression_ratio']:return {'code':'RESPONSE_COMPRESSION_RATIO_EXCEEDED'}
    if inflater.eof:
     if inflater.unused_data or off+P['chunk_bytes']<len(wire):return {'code':'RESPONSE_ENCODING_INVALID'}
     break
   if not inflater.eof:return {'code':'RESPONSE_ENCODING_INVALID'}
  except zlib.error:return {'code':'RESPONSE_ENCODING_INVALID'}
 else:body.extend(wire)
 if len(body)>bound:return {'code':'RESPONSE_TOO_LARGE'}
 if body.startswith(b'\x1f\x8b'):return {'code':'RESPONSE_ENCODING_INVALID'}
 if any(body.startswith(m) for m in [b'PK\x03\x04',b'PK\x05\x06',b'PK\x07\x08',b'7z\xbc\xaf\x27\x1c',b'Rar!',b'BZh',b'\xfd7zXZ\x00']) or body[257:262]==b'ustar':return {'code':'RESPONSE_ARCHIVE_DENIED'}
 try:
  body.decode('utf-8')
  if re.search(rb'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]',body):return {'code':'RESPONSE_NOT_TEXT'}
 except UnicodeDecodeError:return {'code':'RESPONSE_NOT_TEXT'}
 if not typ or (gz and typ in P['gzip_container_types']):
  prefix=bytes(body[:512]).lstrip(b'\xef\xbb\xbf \r\n\t');typ='text/html' if re.match(rb'<(?:!doctype\s+html|html|article|main|div)\b',prefix,re.I) else 'application/json' if re.match(rb'[\[{]',prefix) else 'application/xml' if prefix.startswith(b'<?xml') else 'text/plain'
 if typ not in P['text_types']:return {'code':'RESPONSE_NOT_TEXT'}
 digest=hashlib.sha256(body).hexdigest();return {'code':'PASS','body_sha256':digest,'wire_sha256':hashlib.sha256(wire).hexdigest(),'decoded_sha256':digest,'content_encoding':'gzip' if gz else 'identity','wire_bytes':len(wire),'decoded_bytes':len(body),'media_type':typ}
def evaluate(v):
 if v.get('action')=='redirect':return {'code':'PASS' if drupal_redirect(v['original'],v['from'],v['to']) else 'REDIRECT_SCOPE_DENIED'}
 if v.get('action')=='provenance':return {'code':'PASS' if provenance(v['value']) else 'SOURCE_ORIGIN_INVALID'}
 return decode(v)

def expand(v):
 """Deterministic synthetic wire fixtures, generated locally rather than storing large blobs."""
 import copy,random
 v=copy.deepcopy(v);payload=v.pop('payload',None)
 if payload is None:return v
 text={'html':b'<html><article>synthetic security bulletin</article></html>','json':b'{"synthetic":"security bulletin"}','xml':b'<?xml version="1.0"?><bulletin>synthetic</bulletin>','plain':b'synthetic security bulletin','binary':b'\x89PNG\r\n\x1a\n\x00binary','tar':b' '*257+b'ustar'+b' '*250,'zip':b'PK\x03\x04\x00synthetic archive'}
 if payload in text:body=text[payload]
 elif payload=='bomb':body=b'A'*6000000
 elif payload=='oversize':body=random.Random(938).choices(b'ABCD',k=5000001);body=bytes(body)
 elif payload=='invalid_utf8':body=b'plain \xff invalid'
 elif payload=='utf8_boundary':body=('a'*65535+'я'+' synthetic text').encode()
 elif payload=='wire_oversize':body=b'A'*2097153
 else:raise ValueError('unknown synthetic payload')
 wraps=v.pop('wraps',1);wire=body
 for _ in range(wraps):wire=gzip.compress(wire,mtime=0)
 mutate=v.pop('mutate',None)
 if mutate=='truncated':wire=wire[:-2]
 elif mutate=='crc':wire=wire[:-5]+bytes([wire[-5]^1])+wire[-4:]
 elif mutate=='concat':wire+=wire
 elif mutate=='tail':wire+=b'junk'
 v['body_base64']=base64.b64encode(wire).decode();return v
