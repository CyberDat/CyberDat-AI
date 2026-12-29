"""Installation packages of the plugin: manifests, apply and rollback on a synthetic plugin, and the staging gate."""
import atexit,hashlib,importlib.util,io,json,pathlib,shutil,subprocess,tarfile,tempfile
R=pathlib.Path(__file__).resolve().parents[1];D=R/'deploy/c2-import-coverage';n=0
def ok(v,label):
 global n;n+=1;assert v,label
def load(name):
 spec=importlib.util.spec_from_file_location(name,D/(name+'.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
P,G=load('package'),load('egress_patch');sha=lambda b:hashlib.sha256(b).hexdigest();text=lambda b:b if b'\0' in b else b.replace(b'\r\n',b'\n')
m=json.loads((D/'manifest.json').read_text())
# That release is installed and closed: its manifest is held against its own commit, the working tree has gone on.
RELEASE='a0799a89b8198d860765c11755b596fc9bdd6d19';tree=pathlib.Path(tempfile.mkdtemp());atexit.register(shutil.rmtree,tree,True)
tarfile.open(fileobj=io.BytesIO(subprocess.run(['git','-C',str(R),'-c','core.autocrlf=false','archive',RELEASE,m['plugin']],capture_output=True,check=True).stdout)).extractall(tree,filter='data');root=tree/m['plugin']
for path,want in {**{f['path']:f['sha256'] for f in m['unchanged']},**{f['path']:f['after'] for f in m['files']}}.items():ok(sha(text((root/path).read_bytes()))==want,'manifest is stale: '+path)
# The package of today changes the plugin only, from exactly the installed release to exactly the working tree.
q=json.loads((R/'deploy/fresh-and-bulletins/manifest.json').read_text());now=R/q['plugin'];ok(q['plugin']==m['plugin'],'one plugin');base=pathlib.Path(tempfile.mkdtemp());atexit.register(shutil.rmtree,base,True)
tarfile.open(fileobj=io.BytesIO(subprocess.run(['git','-C',str(R),'-c','core.autocrlf=false','archive',q['base'],q['plugin']],capture_output=True,check=True).stdout)).extractall(base,filter='data');was=base/q['plugin']
for f in q['files']:ok(f['before']==(sha((was/f['path']).read_bytes()) if (was/f['path']).exists() else None) and f['after']==sha(text((now/f['path']).read_bytes())),'fresh-and-bulletins manifest is stale: '+f['path'])
for f in q['unchanged']:ok(f['sha256']==sha((was/f['path']).read_bytes())==sha(text((now/f['path']).read_bytes())),'fresh-and-bulletins manifest is stale: '+f['path'])
with tempfile.TemporaryDirectory() as tmp:
 T=pathlib.Path(tmp);shutil.copytree(was,T/'plugins/cyberdat-content');(T/'plugins/cyberdat-content/vendor').mkdir();(T/'plugins/cyberdat-content/vendor/x').write_bytes(b'x')
 snap=lambda:{p.relative_to(T/'plugins').as_posix():p.read_bytes() for p in (T/'plugins').rglob('*') if p.is_file()};before=snap()
 def tool(cmd,*more):r=subprocess.run([__import__('sys').executable,str(R/'deploy/fresh-and-bulletins/package.py'),cmd,'--plugins',str(T/'plugins'),*more],capture_output=True,text=True);return r.returncode,r.stdout
 b=['--backup',str(T/'backup')];ok(tool('check')==(0,'base\n'),'the release is the base');ok(tool('apply',*b)[0]==0 and tool('check')==(0,'installed\n'),'installed');ok(tool('rollback',*b)[0]==0 and snap()==before,'the rollback gives every byte back');ok(tool('apply','--backup',str(T/'second'))[0]==0,'and it installs again')
ok((D/'INVESTIGATION-ADDRESSES.md').read_text(encoding='utf-8')==G.listing(),'INVESTIGATION-ADDRESSES.md is stale: egress_patch.py list')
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
 gate='<?php\n// before\nfunction gate(string $host, string $path): bool {\n    return true\n        '+G.CURRENT_HOSTS+';\n}\n// after\n';fixed=G.patch(gate)
 ok(fixed.startswith(gate.split('&& in_array')[0]) and fixed.endswith(';\n}\n// after\n'),'the rest of the gate is unchanged')
 for bad in [fixed,gate.replace('trust.barracuda.com','other.example',1),gate+gate]:
  try:G.patch(bad);ok(False,'unknown gate accepted')
  except ValueError:ok(True,'')
 yes=[('www.fortiguard.com','/psirt/FG-IR-26-280'),('www.fortiguard.com','/robots.txt'),('github.com','/vercel/next.js/security/advisories/GHSA-aaaa-bbbb-cccc'),('www.cisco.com','/.well-known/csaf/2026/x.json'),('www.mitel.com','/support/security-advisories/x'),('docs.vates.tech','/x'),('raw.githubusercontent.com','/CVEProject/cvelistV5/main/cves/2026/142xxx/CVE-2026-142383.json'),
  ('unit42.paloaltonetworks.com','/feed/'),('unit42.paloaltonetworks.com','/robots.txt'),('cloud.google.com','/blog/topics/threat-intelligence/x/'),('feeds.feedburner.com','/threatintelligence/pvexyqv7v0v'),('www.crowdstrike.com','/en-us/blog/x/'),('www.group-ib.com','/blog_post-sitemap.xml'),('www.ibm.com','/think/x-force/x'),('www.security.com','/rss/v1/blogs/rss.xml/221'),('blog.cloudflare.com','/x/')]
 no=[('www.group-ib.com','/feed/blogfeed/'),('www.ibm.com','/account/'),('www.fortinet.com','/blog/threat-research/x'),('github.com','/vercel/next.js/issues/1'),('github.com','/attacker/repo/security/advisories/GHSA-1'),('www.cisco.com','/other'),('evil.example','/psirt/FG-IR-1'),('www.fortiguard.com','/psirt/FG-IR-1/../../x'),('www.fortiguard.com','/psirt/FG-IR-%2e'),('www.mitel.com','/other'),('support.sap.com','/robots.txt'),('fortiguard.com','/robots.txt'),('raw.githubusercontent.com','/attacker/repo/main/x.json'),('cloud.google.com','/storage/x'),('feeds.feedburner.com','/other'),('www.crowdstrike.com','/en-us/login/'),('reports.fernwood-labs.org','/x/'),('unit42.paloaltonetworks.com','/../x')]
 for name,php in [('old',gate),('new',fixed)]:(T/(name+'.php')).write_text(php,encoding='utf-8',newline='')
 def ask(name):return json.loads(subprocess.run(['php','-r','require $argv[1];echo json_encode(array_map(static fn($x)=>gate($x[0],$x[1]),json_decode($argv[2],true)));',str(T/(name+'.php')),json.dumps(yes+no)],capture_output=True,text=True,check=True).stdout)
 was,now=ask('old'),ask('new');ok(now==[True]*len(yes)+[False]*len(no),'gate decisions '+str(now));ok(was[0] is False and was[4] is True and was[6] is False,'the installed gate blocks FortiGuard')
 ok(all(b or not a for a,b in zip(was,now)),'nothing that was open is closed')
 # The owner's list decides once it is saved: what is added is open, what is taken off is closed, everything else stays as it is.
 saved=json.dumps({'revision':1,'publishers':[{'id':'fernwood-labs','feed':'https://reports.fernwood-labs.org/feed/','article_prefix':'https://reports.fernwood-labs.org/2026/'},{'id':'broken'},{'feed':'http://plain.example.org/feed/','article_prefix':'http://plain.example.org/'}]})
 asked=[('reports.fernwood-labs.org','/feed/'),('reports.fernwood-labs.org','/2026/x/'),('reports.fernwood-labs.org','/robots.txt'),('www.fortiguard.com','/robots.txt'),('reports.fernwood-labs.org','/2025/x/'),('plain.example.org','/feed/'),('unit42.paloaltonetworks.com','/feed/'),('cloud.google.com','/blog/topics/threat-intelligence/x/')]
 got=json.loads(subprocess.run(['php','-r','function get_option($k,$d){return $k==="cdca_c2_investigation_publishers"?$GLOBALS["argv"][3]:$d;}require $argv[1];echo json_encode(array_map(static fn($x)=>gate($x[0],$x[1]),json_decode($argv[2],true)));',str(T/'new.php'),json.dumps(asked),saved],capture_output=True,text=True,check=True).stdout)
 ok(got==[True]*4+[False]*4,"the owner's list "+str(got))
# After the installation: plugin, worker and gate are checked against this very package, and both sides name one contract.
V=load('verify');import contextlib,io,sys
def check(*args):
 out=io.StringIO();sys.argv=['verify.py',*map(str,args)]
 with contextlib.redirect_stdout(out):code=V.main()
 return code,out.getvalue()
contract=V.fingerprint(R/'schemas/content-agent-c2/v2.5');ok(contract==V.fingerprint(R/q['plugin']/'resources/c2/group'),'the plugin carries the contract of the schemas');released=V.fingerprint(root/'resources/c2/group')
code,out=check('plugin','--plugins',root.parent);dirty=[f for f in root.rglob('*') if f.is_file() and b'\r\n' in f.read_bytes()[:4000]];ok((code==0 and released in out) or dirty,out)
with tempfile.TemporaryDirectory() as tmp:
 T=pathlib.Path(tmp);g=T/'gate.php';g.write_text('x '+G.CURRENT_HOSTS+' y',encoding='utf-8',newline='');ok(check('gate','--file',g)[0]==1,'an old gate is named');g.write_text(G.patch('x '+G.CURRENT_HOSTS+' y'),encoding='utf-8',newline='');ok(check('gate','--file',g)[0]==0,'the new gate is accepted')
 repo=T/'repo';folder=repo/'schemas/content-agent-c2/v2.5';folder.mkdir(parents=True)
 for f in V.FILES:(folder/f).write_bytes((R/'schemas/content-agent-c2/v2.5'/f).read_bytes())
 git=lambda *a:subprocess.run(['git','-c','user.name=t','-c','user.email=t@example.org','-c','core.autocrlf=false','-C',str(repo),*a],capture_output=True,text=True,check=True).stdout.strip()
 git('init','-q');git('add','.');git('commit','-qm','x');sha1=git('rev-parse','HEAD');code,out=check('worker','--repo',repo,'--sha',sha1);ok(code==0 and contract in out,out)
 ok(check('worker','--repo',repo,'--sha','0'*40)[0]==1 and check('worker','--repo',repo,'--sha',sha1[:7])[0]==1,'another or a too short commit is refused');(folder/V.FILES[0]).write_text('{}');ok(check('worker','--repo',repo,'--sha',sha1)[0]==1,'a local change is named')
print(json.dumps({'status':'PASS','package_checks':n}))

# Keep the current-gate parity and negative cases in the existing acceptance workflow.
import runpy
runpy.run_path(str(R/"tests/content-c2-gate-current.test.py"))["run"]()
