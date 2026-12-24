"""Who says what, directive names, the notice about a fix and version tables that contradict themselves (v2.5/story-rules.json).

Every wrong sentence that reached a draft on 24 December 2026 is a case here. The Python reference and the plugin must give the same answer."""
import importlib.util,json,pathlib,subprocess
R=pathlib.Path(__file__).resolve().parents[1];D=R/'schemas/content-agent-c2/v2.5';spec=importlib.util.spec_from_file_location('group_ref',D/'group_reference.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
KEV="Apply mitigations in accordance with vendor instructions, ensuring compliance with CISA\u2019s BOD 26-04 Prioritizing Security Updates Based on Risk (see URL in Notes) guidance and CISA\u2019s \u201cForensics Triage Requirements\u201d (see URL in Notes). Follow applicable BOD 26-04 guidance for cloud services or discontinue use of the product if mitigations are unavailable."
only_cisa={'exploitation':['cisa'],'fix':['vendor'],'deadline':['cisa']};both=dict(only_cisa,exploitation=['cisa','vendor']);nobody={'exploitation':[],'fix':[],'deadline':[]};silent=dict(only_cisa,fix=[])
cases=[]
def add(id,fn,expect,**a):cases.append({'id':id,'fn':fn,'expect':expect,'args':a})
def said(id,text,expect,vendor='SonicWall',actors=only_cisa):add('statement/'+id,'mismatch',expect,text=text,vendor=vendor,actors=actors)
# SonicWall, CVE-2026-19868: only CISA lists the attacks. The draft credited the developers.
said('sonicwall-developers','The developers have confirmed that attackers are already exploiting this weakness.','exploitation')
said('sonicwall-name','SonicWall confirmed active exploitation of the flaw. [2]','exploitation');said('company','The company warned that the flaw is being exploited in the wild.','exploitation');said('passive','Active exploitation was confirmed by the vendor.','exploitation')
said('cisa-lists-it','CISA confirmed that attackers are exploiting the flaw.',None);said('records','Official records confirm that attackers are already exploiting this weakness.',None);said('possible','The vendor says that an attacker could exploit the flaw.',None)
said('vendor-saw-it','Apple reported that the flaw has been exploited in the wild.',None,'Apple',both);said('nobody-saw-it','CISA confirmed that attackers are exploiting the flaw.','exploitation','Apple',nobody)
# F5, CVE-2026-41225: a vendor of two letters is a name like any other, and no name matches everything.
said('two-letters','The sources do not say more about the technical details of the attack.',None,'F5');said('two-letters-credited','F5 confirmed that attackers exploit the flaw.','exploitation','F5')
said('cisa-ships-no-fix','CISA released a fix for the flaw.','fix');said('vendor-fix','SonicWall released a patch for the flaw.',None);said('vendor-without-fix','SonicWall released a patch for the flaw.','fix','SonicWall',silent)
said('vendor-sets-no-deadline','SonicWall set a deadline of three weeks.','deadline');said('cisa-deadline','CISA set a deadline of three weeks.',None);said('listing','CISA added the flaw to its known exploited vulnerabilities catalog.',None)
# SAP, CVE-2025-42884: "the hotfix or the fixed release" had replaced the name of a directive.
def directive(id,text,expect,source=KEV,role='cisa_kev',claim='fix'):add('directive/'+id,'distorted',expect,text=text,source=source,role=role,claim=claim)
directive('sap','Apply mitigations in accordance with vendor instructions and the fixed release guidance.',True);directive('hotfix','Follow the hotfix guidance for cloud services.',True);directive('vendor','Follow the vendor directive for cloud services.',False)
directive('sap-second-draft','Ensure compliance with CISA guidance on the fixed release.',True);directive('about-the-title','Follow the CISA guidance on prioritizing security updates based on risk.',False);directive('cloud','Follow applicable BOD 26-04 guidance for cloud services.',False)
directive('named','Ensure compliance with BOD 26-04 Prioritizing Security Updates Based on Risk guidance.',False);directive('number','Follow applicable BOD 26-04 guidance for cloud services.',False);directive('official','Follow the official CISA guidance.',False);directive('invented','Follow the emergency patching directive.',True);directive('other-source','Follow the fixed release guidance.',False,'Install the fixed release.','vendor_advisory')
def mask(id,text,expect,source=KEV,role='cisa_kev'):add('mask/'+id,'mask',expect,text=text,source=source,role=role,claim='fix')
mask('number','Follow BOD 26-04 now.','Follow           now.');mask('title','See BOD 26-04 Prioritizing Security Updates Based on Risk guidance.','See '+' '*len('BOD 26-04 Prioritizing Security Updates Based on Risk')+' guidance.')
for id,t in {'other-number':'Follow BOD 26-05 now.','other-title':'See BOD 26-04 Prioritizing Vendor Updates first.','bare-digits':'Follow 26-04 now.','version':'Install 26.04 now.'}.items():mask(id,t,t)
mask('vendor-source','Follow BOD 26-04 now.','Follow BOD 26-04 now.',KEV,'vendor_advisory')
for id,t,e in [('released','Mitel has released a patch for release 10.3.','Mitel has released a patch for release 10.3.'),('fixed-in','The issue is described here. This issue is fixed in newer builds.','This issue is fixed in newer builds.'),('update','Customers should update their systems to the current version.','Customers should update their systems to the current version.'),('none','No patch is available. The flaw is not fixed.',None),('plan','A fix will be released later.',None),('about','The flaw allows a remote attacker to read files.',None)]:add('fix-statement/'+id,'fixStatement',e,text=t)
# Apache Axis, CVE-2026-90436: a patch in the source code of a product nobody supports any more is no reported fix.
for id,t,e in [('unsupported','** UNSUPPORTED WHEN ASSIGNED ** Deserialization of an inbound message in Quill 1.x.',True),('no-release','The project does not expect to create a release fixing this problem.',True),('not-fixed','This issue will not be fixed.',True),('supported','The project released version 2.0.1, which fixes this issue.',False),('other-product','Customers whose device is not covered by a contract should call support.',False)]:add('withdrawn/'+id,'withdrawn',e,text=t)
# Mitel, CVE-2026-133324: the bulletin offers a patch FOR release 10.3.0.18, so that release is no fixed one.
for id,v,f,e in [('mitel','MiCollab 10.3 (10.3.0.18) and earlier','10.3.0.18',True),('mitel-hf1','MiCollab 10.3 (10.3.0.18) and earlier','10.3 HF1 (10.3.0.105)',False),('range','8.0.2 through 8.0.5','8.0.6',False),('range-inside','8.0.2 through 8.0.5','8.0.4',True),('before','before 26.0.3','26.0.3',False),('before-inside','before 26.0.3','26.0.2',True),('other-branch','7.6.5 through 7.6.9','7.4.14',False),('listed','4.1.2, 4.1.3','4.1.3',True),('date-build','before 20261121.1943','20261121.1943',False),('no-number','all versions','2.0.1',False),('from','11.0.0 before 11.3.23','10.6.23',False)]:add('inside/'+id,'inside',e,vulnerable=v,fixed=f)
# Grafana, CVE-2025-4123: the vendor's record lists the fixed builds as affected; its own advisory says so.
row=lambda v,f,c='Grafana':{'component':c,'vulnerable':v,'fixed':f}
told='This vulnerability is fixed in v10.4.18+security-01, v11.2.9+security-01, and v12.0.0+security-01'
for id,rows,texts,e in [('grafana',[row('10.4.18+security-01 before 10.4.19','10.4.19')],[told],True),('grafana-list',[row('12.0.0+security-01 before 12.0.1','12.0.1')],['Fixed Versions:\n>=10.4.18+security-01\n>=12.0.0+security-01'],True),('agreed',[row('10.4.0 before 10.4.18','10.4.18')],['Fixed in 10.4.18.'],False),('hotfix-of-a-release',[row('10.3 (10.3.0.18) and earlier','10.3 HF1 (10.3.0.105)','MiCollab')],['Fixed in 10.3 HF1 (10.3.0.105).'],False),('other-row',[row('1.0.1 through 1.0.4','1.0.5'),row('2.0.0 before 2.0.2','2.0.2')],[],False),('row-against-row',[row('1.0.1 through 1.0.6','1.0.7'),row('1.0.1 through 1.0.4','1.0.5')],[],True),('two-components',[row('1.0.1 through 1.0.6','1.0.7','A'),row('1.0.1 through 1.0.4','1.0.5','B')],[],False)]:add('rows/'+id,'rows',e,rows=rows,texts=texts)
attrs=lambda a:[{'claim':a['claim'],'source_id':'S1','fragment_ids':['E1'],'marker':1}];sources=lambda a:{'S1':{'id':'S1','role':a['role'],'fragments':[{'id':'E1','text':a['source'],'locator':'x'}]}}
F={'mismatch':lambda a:m.statement_mismatch(a['text'],a['vendor'],{k:set(v) for k,v in a['actors'].items()}),'distorted':lambda a:m.directive_distorted(a['text'],attrs(a),sources(a)),'mask':lambda a:m.mask_directives(a['text'],attrs(a),sources(a)),'fixStatement':lambda a:m.fix_statement(a['text']),'withdrawn':lambda a:m.fix_withdrawn([a['text']]),'inside':lambda a:m.fix_inside(a['vulnerable'],a['fixed']),'rows':lambda a:m.rows_contradict(a['rows'],a['texts'])}
# One more repair call, after the two general ones, may rewrite the cover line alone (scope /cover_line). It is the last call or it is refused.
base=json.loads((D/'example.group.json').read_text());P,G=base['result']['provenance'],base['input']['generation']
def calls(*extra):
 p=json.loads(json.dumps(P));one=p['calls'][-1];p['calls']=[c for c in p['calls'] if c['stage']!='repair']
 for scope in extra:p['calls'].append(dict(one,stage='repair',role='repair',**({'scope':scope} if scope else {})))
 for i,c in enumerate(p['calls']):c['index']=i+1
 t=[c['tokens'] for c in p['calls']];known=all(x['input'] is not None for x in t);p['tokens']={'input':sum(x['input'] for x in t),'output':sum(x['output'] for x in t),'unavailable_reason':None} if known else {'input':None,'output':None,'unavailable_reason':'not_reported'}
 for c in p['calls']:c['duration_ms']=1000
 p['scenario']={'path':'model','repair_failures':[]};return p
L='/cover_line'
def verdict(p,n):
 try:m.STORY.provenance(p,G,n);return 'PASS'
 except ValueError as e:return str(e)
limits=[('two-general',calls('',''),1,'PASS'),('cover-last',calls('','',L),1,'PASS'),('cover-under-the-old-rules',calls('','',L),0,'REPAIR_LIMIT'),('three-general',calls('','',''),1,'REPAIR_LIMIT'),('cover-first',calls(L,''),1,'REPAIR_LIMIT'),('two-covers',calls(L,L),1,'REPAIR_LIMIT'),('cover-alone',calls(L),1,'PASS')]
for id,q in [('failed-cover-call',calls('','',L)),('failed-general-call',calls('',''))]:q['calls'][-1].update(outcome='timeout',tokens={'input':None,'output':None,'unavailable_reason':'not_reported'});q['tokens']=dict(q['calls'][-1]['tokens']);limits.append((id,q,1,'PASS' if 'cover' in id else 'INVALID_PROVENANCE'))
p=subprocess.run(['php',str(R/'tests/content-c2-group-bridge.php')],input=''.join(json.dumps({'kind':'provenance','provenance':q,'generation':G,'cover':n})+'\n' for _,q,n,_ in limits),text=True,capture_output=True);assert p.returncode==0,p.stderr
wrong=[(id,e,verdict(q,n),got) for (id,q,n,e),got in zip(limits,p.stdout.splitlines(),strict=True) if not e==verdict(q,n)==got];assert not wrong,wrong
p=subprocess.run(['php',str(R/'tests/content-c2-group-bridge.php')],input=''.join(json.dumps(dict(kind='rule',**c))+'\n' for c in cases),text=True,capture_output=True);assert p.returncode==0,p.stderr
bad=[{'id':c['id'],'expect':c['expect'],'python':F[c['fn']](c['args']),'php':json.loads(g)} for c,g in zip(cases,p.stdout.splitlines(),strict=True) if not c['expect']==F[c['fn']](c['args'])==json.loads(g)]
print(json.dumps({'status':'FAIL' if bad else 'PASS','statement_rules':len(cases),'repair_calls':len(limits),'bad':bad},indent=1));assert not bad
