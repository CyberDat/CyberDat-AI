"""Synthetic expected-fact vectors and PHP/Python schema parity; never invokes the PC worker."""
import copy,json,pathlib,subprocess
from jsonschema import Draft202012Validator,FormatChecker
from referencing import Registry,Resource
R=pathlib.Path(__file__).resolve().parents[1];D=R/'schemas/content-agent-c2/v2.5';docs=[json.loads(p.read_text()) for p in D.glob('*.schema.json')];reg=Registry().with_resources((s['$id'],Resource.from_contents(s)) for s in docs);v=Draft202012Validator(json.loads((D/'brief.schema.json').read_text()),registry=reg,format_checker=FormatChecker());base=json.loads((D/'example.group.json').read_text())['input'];cases=[]
def add(label,mutate=None):
 x=copy.deepcopy(base)
 if mutate:mutate(x)
 cases.append((label,x))
add('base');add('no-fixed',lambda x:[r.update(fixed='') for r in x['evidence_snapshot']['article_support']['affected_rows']]);add('no-rows',lambda x:x['evidence_snapshot']['article_support'].update(affected_rows=[]));add('unknown-cve',lambda x:x['brief'].update(covered_cves=['CVE-2026-99999']))
# NVD numeric fields have explicit locators. A conflicting score must become null, never first-wins.
def numeric(x,conflict=False):
 src=next(s for s in x['evidence_snapshot']['sources'] if s['role']=='nvd');src['url']='https://nvd.nist.gov/vuln/detail/'+x['brief']['covered_cves'][0];src['fragments']=[{'id':'E901','locator':'registry/cwe/0','text':'CWE-78'},{'id':'E902','locator':'registry/cwe/1','text':'CWE-89'},{'id':'E903','locator':'registry/cvss/score','text':'CVSS 9.2'}]
 if conflict:src['fragments'].append({'id':'E904','locator':'registry/cvss/score','text':'CVSS 7.1'})
add('mixed-cwe',numeric);add('conflicting-score',lambda x:numeric(x,True));add('truncated',lambda x:[s.update(content_truncated=True) for s in x['evidence_snapshot']['sources'] if s['role']=='nvd']);add('wrong-product-row',lambda x:[r.update(component='Foreign Product') for r in x['evidence_snapshot']['article_support']['affected_rows']]);
p=subprocess.run(['php',str(R/'tests/content-c2-group-facts-bridge.php')],input=''.join(json.dumps(x)+'\n' for _,x in cases),text=True,capture_output=True,check=True);outputs=[json.loads(line) for line in p.stdout.splitlines()];assert len(outputs)==len(cases)
for (label,x),out in zip(cases,outputs):
 
 assert 'error' not in out,(label,out)
 v.validate(out['brief']);old=copy.deepcopy(out);old['brief'].pop('per_cve_facts');old['brief'].pop('group_headline_facts');assert old==x,label
 f=out['brief']['per_cve_facts'][0]
 if label in ('no-fixed','no-rows','wrong-product-row'):assert f['fixed_version'] is None
 if label in ('no-rows','wrong-product-row'):assert f['affected_versions'] is None
 if label=='mixed-cwe':assert f['cwe']==['CWE-78','CWE-89'] and f['cvss']['score']=='9.2' and f['cvss']['vector'] is None
 if label=='conflicting-score':assert f['cvss']['score'] is None
 if label=='unknown-cve':assert f['cwe'] is None and f['cvss']['score'] is None and f['kev']['listed'] is None
print(json.dumps({'status':'PASS','differential_cases':len(cases),'old_fields_unchanged':True}))
