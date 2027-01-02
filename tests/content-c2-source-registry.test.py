"""The reviewed source registry: shape, narrow official addresses, resource copies and the owner's approval list."""
import json,pathlib,re
from jsonschema import Draft202012Validator,FormatChecker
R=pathlib.Path(__file__).resolve().parents[1];S=R/'schemas/content-agent-c2';n=0
def ok(value,label):
 global n;n+=1;assert value,label
raw=(S/'identity/source-domains.json').read_bytes();d=json.loads(raw);schema=json.loads((S/'v2.5/source-registry.schema.json').read_text(encoding='utf-8'));check=Draft202012Validator(schema,format_checker=FormatChecker())
ok(not list(check.iter_errors(d)),'schema');ok(d['policy']=='c2-source-domains/5','revision');ok(raw==(R/'wp-content/plugins/cyberdat-content/resources/c2/identity/source-domains.json').read_bytes(),'resource copy')
ids=[e['id'] for e in d['entries']];ok(len(ids)==len(set(ids)),'unique ids');doc=(R/'docs/content-agent-c2/SOURCE-DOMAINS-5.md').read_text(encoding='utf-8');pairs=set()
aggregators=re.compile(r'(?:^|\.)(?:nvd\.nist\.gov|cve\.org|cvedetails\.com|vulners\.com|tenable\.com|web\.archive\.org|snyk\.io|vuldb\.com|opencve\.io|securityfocus\.com)$')
for e in d['entries']:
 for host in e['hosts']:
  ok(re.fullmatch(r'(?:[a-z0-9-]+\.)+[a-z]{2,}',host) and not aggregators.search(host),e['id']+' host')
  for prefix in e['path_prefixes']:ok(prefix.startswith('/') and '//' not in prefix and '..' not in prefix,e['id']+' prefix');ok((host,prefix) not in pairs or e['role']!='vendor_advisory',e['id']+' address is unique');pairs.add((host,prefix))
 if 'condition' in e:
  # A general rule instead of a vendor: an exact form of address, and the record of the CVE has to allow every single one.
  ok(not e.get('vendor_names') and not e.get('official_json') and e['path_pattern'].startswith('^/') and e['path_pattern'].endswith('$') and '.*' not in e['path_pattern'] and e['condition']['linked_in_record'] is True and e['condition']['cna_org_ids'],e['id']+' condition');ok('| `'+e['id']+'` |' in doc,e['id']+' is listed for the owner');continue
 if e['role']!='vendor_advisory':ok(not e.get('vendor_names') and not e.get('official_json'),e['id']+' is not a vendor');continue
 ok(e['vendor_names'],e['id']+' vendor names');ok('| `'+e['id']+'` |' in doc,e['id']+' is listed for the owner')
 if 'github.com' in e['hosts']:ok(e['hosts']==['github.com'] and all(re.fullmatch(r'/[A-Za-z0-9-]+/[A-Za-z0-9._-]+/security/advisories/',p) for p in e['path_prefixes']),e['id']+' github address')
 for rule in e.get('official_json',[]):ok(rule['from'].startswith('^https://') and rule['from'].endswith('$') and rule['to'].startswith('https://') and rule['to'].split('/')[2] in e['hosts'],e['id']+' official json')
for change in [lambda x:x.update(policy='c2-source-domains/9'),lambda x:x['entries'][0].update(surprise=1),lambda x:x['entries'][0].pop('hosts')]:
 x=json.loads(raw);change(x);ok(list(check.iter_errors(x)),'schema mutation')
print(json.dumps({'status':'PASS','source_registry_checks':n}))
