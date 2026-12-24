"""Installation package of the import coverage release: manifest, apply and rollback on a synthetic plugin, and the staging gate."""
import hashlib,importlib.util,json,pathlib,subprocess,tempfile
R=pathlib.Path(__file__).resolve().parents[1];D=R/'deploy/c2-import-coverage';n=0
def ok(v,label):
 global n;n+=1;assert v,label
def load(name):
 spec=importlib.util.spec_from_file_location(name,D/(name+'.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
P,G=load('package'),load('egress_patch');sha=lambda b:hashlib.sha256(b).hexdigest();text=lambda b:b if b'\0' in b else b.replace(b'\r\n',b'\n')
m=json.loads((D/'manifest.json').read_text());root=R/m['plugin']
for path,want in {**{f['path']:f['sha256'] for f in m['unchanged']},**{f['path']:f['after'] for f in m['files']}}.items():ok(sha(text((root/path).read_bytes()))==want,'manifest is stale: '+path)
ok(not [f for f in m['files'] if not f['path'].startswith(('includes/','resources/c2/'))],'only code and contract files change')

with tempfile.TemporaryDirectory() as tmp:
 T=pathlib.Path(tmp);old={'cyberdat-content.php':b'<?php // main\n','includes/a.php':b'old a\n','includes/keep.php':b'keep\n','resources/r.json':b'{}\n'};new={'includes/a.php':b'new a\n','includes/b/new.php':b'new b\n','resources/r.json':b'{"v":2}\n'}
 plugin=T/'plugins/cyberdat-content';src=T/'src'
 for base,files in [(plugin,old),(src/'p',new)]:
  for k,v in files.items():(base/k).parent.mkdir(parents=True,exist_ok=True);(base/k).write_bytes(v)
 mf=T/'manifest.json';mf.write_text(json.dumps({'package':'synthetic','plugin':'p','files':[{'path':k,'before':sha(old[k]) if k in old else None,'after':sha(v)} for k,v in new.items()],'unchanged':[{'path':k,'sha256':sha(v)} for k,v in old.items() if k not in new]}))
 def run(cmd,backup=None):return P.main([cmd,'--plugins',str(T/'plugins'),'--source',str(src),'--manifest',str(mf)]+(['--backup',str(T/backup)] if backup else []))
 snap=lambda:{p.relative_to(plugin).as_posix():p.read_bytes() for p in plugin.rglob('*') if p.is_file()}
 ok(run('check')==0 and run('apply','b1')==0 and snap()=={**old,**new},'apply');ok(run('check')==0 and run('apply','b2')==0 and not (T/'b2').exists(),'second apply does nothing')
 ok(run('rollback','b1')==0 and snap()==old,'rollback restores every byte and removes new files');ok(run('rollback','b1')==0,'second rollback does nothing')
 (plugin/'includes/keep.php').write_bytes(b'changed on the server\n');ok(run('check')==1 and run('apply','b3')==1 and not (T/'b3').exists(),'a manual change stops the installation');(plugin/'includes/keep.php').write_bytes(old['includes/keep.php'])
 (src/'p/includes/a.php').write_bytes(b'tampered\n');before=snap();ok(run('apply','b4')==1 and snap()==before,'a damaged package installs nothing');(src/'p/includes/a.php').write_bytes(new['includes/a.php'])
 real=P.put;count=[0]
 def broken(path,data,ref):
  count[0]+=1
  if count[0]==2:raise OSError('disk')
  return real(path,data,ref)
 P.put=broken;ok(run('apply','b5')==1 and snap()==old,'a failure in the middle restores the old files');P.put=real
 ok(run('apply','b6')==0,'apply again');(plugin/'includes/a.php').write_bytes(b'later change\n');ok(run('rollback','b6')==1,'rollback does not overwrite a later change')

 # The staging gate: a synthetic file with the known clause, evaluated by PHP.
 gate='<?php\n// before\nfunction gate(string $host, string $path): bool {\n    return true\n        '+G.GATE.NEW_HOSTS+';\n}\n// after\n';fixed=G.patch(gate)
 ok(fixed.startswith(gate.split('&& in_array')[0]) and fixed.endswith(';\n}\n// after\n'),'the rest of the gate is unchanged')
 for bad in [fixed,gate.replace('trust.barracuda.com','other.example',1),gate+gate]:
  try:G.patch(bad);ok(False,'unknown gate accepted')
  except ValueError:ok(True,'')
 yes=[('www.fortiguard.com','/psirt/FG-IR-26-280'),('www.fortiguard.com','/robots.txt'),('github.com','/vercel/next.js/security/advisories/GHSA-aaaa-bbbb-cccc'),('www.cisco.com','/.well-known/csaf/2026/x.json'),('www.mitel.com','/support/security-advisories/x'),('docs.vates.tech','/x'),('raw.githubusercontent.com','/CVEProject/cvelistV5/main/cves/2026/142xxx/CVE-2026-142383.json')]
 no=[('github.com','/vercel/next.js/issues/1'),('github.com','/attacker/repo/security/advisories/GHSA-1'),('www.cisco.com','/other'),('evil.example','/psirt/FG-IR-1'),('www.fortiguard.com','/psirt/FG-IR-1/../../x'),('www.fortiguard.com','/psirt/FG-IR-%2e'),('www.mitel.com','/other'),('support.sap.com','/robots.txt'),('fortiguard.com','/robots.txt'),('raw.githubusercontent.com','/attacker/repo/main/x.json')]
 for name,php in [('old',gate),('new',fixed)]:(T/(name+'.php')).write_text(php,encoding='utf-8',newline='')
 def ask(name):return json.loads(subprocess.run(['php','-r','require $argv[1];echo json_encode(array_map(static fn($x)=>gate($x[0],$x[1]),json_decode($argv[2],true)));',str(T/(name+'.php')),json.dumps(yes+no)],capture_output=True,text=True,check=True).stdout)
 was,now=ask('old'),ask('new');ok(now==[True]*len(yes)+[False]*len(no),'gate decisions '+str(now));ok(was[0] is False and was[4] is True and was[6] is False,'the installed gate blocks FortiGuard')
 ok(all(b or not a for a,b in zip(was,now)),'nothing that was open is closed')
print(json.dumps({'status':'PASS','package_checks':n}))
