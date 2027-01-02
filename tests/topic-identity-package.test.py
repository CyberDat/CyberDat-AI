"""The package topic-identity on a copy of the site after legal-pages, byte for byte there and back, and the network gate. No network,
no database. topic-identity-package.test.py [private copy of GATE.php]"""
import hashlib,importlib.util,io,json,pathlib,subprocess,sys,tarfile,tempfile
R=pathlib.Path(__file__).resolve().parents[1];D=R/'deploy/topic-identity';m=json.loads((D/'manifest.json').read_text());n=0
subprocess.run([sys.executable,str(D/'build.py'),'--check'],check=True,capture_output=True)
THEME,CONTENT,BASE='wp-content/themes/cyberdat','wp-content/plugins/cyberdat-content',m['base']
text=lambda b:b if b'\0' in b else b.replace(b'\r\n',b'\n')
def ok(v,label):
 global n;n+=1;assert v,label
def git(*a):return subprocess.run(['git','-C',str(R),'-c','core.autocrlf=false',*a],capture_output=True,check=True).stdout
def snap(root):return {p.relative_to(root).as_posix():(p.read_bytes(),p.stat().st_mode) if p.is_file() else None for p in root.rglob('*')}
now={p:text((R/p).read_bytes()) for p in git('ls-files','--cached','--others','--exclude-standard',CONTENT,THEME).decode().splitlines() if (R/p).is_file()}
paths=[f['path'] for f in m['files']];C2,RES=CONTENT+'/includes/c2/',CONTENT+'/resources/c2/'
ok(all(f['sha256'] and len(f['known'])==1 and f['known'][0] for f in m['files']),'no new file, nothing removed')
ok(all(p.startswith(CONTENT+'/') for p in paths),'the plugin cyberdat-content only, no file of the theme')
ok(not [p for p in paths if 'drupal-core' in p or p.endswith('auto-policy.php') or '/context/' in p or '/contexts/' in p],'what the worker compares by its sum stays as it is')
readme=(D/'README.md').read_text(encoding='utf-8');ok('%d files'%len(paths) in readme and '%d known'%len(paths) in readme and '%d installed'%len(paths) in readme and BASE in readme,'the numbers of the README')
with tempfile.TemporaryDirectory() as tmp:
 T=pathlib.Path(tmp);s=T/'site'
 for part in (THEME,CONTENT):tarfile.open(fileobj=io.BytesIO(git('archive',BASE,part))).extractall(s,filter='data')
 (s/CONTENT/'vendor').mkdir();(s/CONTENT/'vendor/autoload.php').write_bytes(b'<?php // not of git\n')
 def tool(cmd,*more):r=subprocess.run([sys.executable,str(D/'package.py'),cmd,'--site',str(s),*more],capture_output=True,text=True);return r.returncode,r.stdout+r.stderr
 before=snap(s);b=['--backup',str(T/'b')]
 code,out=tool('check');ok(code==0 and 'CHANGED' not in out,out);ok(snap(s)==before,'check changes nothing');code,out=tool('apply',*b);ok(code==0,out)
 after=snap(s);ok({k:text(v[0]) for k,v in after.items() if v and '/vendor/' not in k}==now,'the site has exactly the files of this commit')
 ok(tool('apply','--backup',str(T/'x'))[1].endswith('Already installed.\n') and snap(s)==after,'a second run does nothing')
 ok(tool('rollback',*b)[0]==0 and snap(s)==before,'the rollback gives every byte and every directory back')
 ok(tool('apply',*b)[0]==1 and snap(s)==before,'an old backup is never overwritten')
 for path in [C2+'auto-plan.php',C2+'auto-policy.php',RES+'identity/cna-owners.json',RES+'group/manifest.json']:
  p=s/path;was=p.read_bytes();p.write_bytes(was+b'\n\n');state=snap(s);code,out=tool('apply','--backup',str(T/'no'));ok(code==1 and path in out and snap(s)==state and not (T/'no').exists(),'drift: '+path);p.write_bytes(was)
 code='''import sys;sys.path.insert(0,%r);import package as p
real,count=p.installer.write,[0]
def broken(*a):
 count[0]+=1
 if count[0]==len(p.installer.FILES):raise OSError('disk')
 return real(*a)
p.installer.write=broken;sys.argv=['package.py','apply','--site',%r,'--backup',%r];sys.exit(p.installer.main())'''%(str(D),str(s),str(T/'e'))
 r=subprocess.run([sys.executable,'-c',code],capture_output=True,text=True);ok(r.returncode==1 and 'the old files are back' in r.stdout and snap(s)==before,'a failure in the middle: '+r.stdout+r.stderr)
# The gate.
def load(name,path):spec=importlib.util.spec_from_file_location(name,R/path);x=importlib.util.module_from_spec(spec);spec.loader.exec_module(x);return x
G=load('topic_gate','deploy/topic-identity/gate_patch.py');AI=load('ai_gate','deploy/ai-news-full/gate_patch.py');CV=load('cvss_gate','deploy/calculator-and-news/gate_patch.py');E=AI.EGRESS
synthetic="<?php\n$enrich = PHP_SAPI === 'cli' && class_exists('WP_CLI', false) "+E.GATE.NEW_COMMAND+" && ($args['cyberdat_c2_enrichment'] ?? false) === true;\n    $c2caller = $enrich && $caller;\n$c2allowed = $enrich && $c2caller && is_array($u) && ($u['scheme'] ?? '') === 'https' && !isset($u['user']) && !isset($u['pass']) && !isset($u['query']) && !isset($u['fragment']) && (!isset($u['port']) || $u['port'] === 443) "+E.CURRENT_HOSTS+";\n    // Owner-approved C2 branding\n"
old=pathlib.Path(sys.argv[1]).read_text(encoding='utf-8') if len(sys.argv)>1 else synthetic
new,changed=G.patch(old);ok(changed and G.patch(new)==(new,False),'a second run changes nothing');ok(new.replace(G.BLOCK,'',1)==old,'every other byte stays')
if len(sys.argv)<2:
 for other in (AI,CV):ok(other.patch(new)[0].replace(G.BLOCK,'',1)==other.patch(old)[0] and G.patch(other.patch(old)[0])[1],'before or after the other patches')
for bad in [old.replace('// Owner-approved C2 branding','// other'),old+old,new.replace(G.TAIL,''),old.replace('$c2caller =','$other =')]:
 try:G.patch(bad);raise SystemExit('an unknown gate was accepted')
 except ValueError:n+=1
H='https://github.com/quill-project/quill.desk/security/advisories/GHSA-2345-6789-cfgh';F='https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/IT/white/2026/va-26-001-01.json'
TICK,ASSESS=['cyberdat-content','c2','auto','tick'],['cyberdat-content','c2','auto','assess'];cases=[(u,True,{'command':c}) for u in (H,F,'https://github.com/robots.txt','https://raw.githubusercontent.com/robots.txt') for c in (TICK,ASSESS)]
cases+=[(u,False,o) for u in (H,F) for o in ({'tag':False},{'caller':False},{'method':'POST'},{'command':['cyberdat-content','ai-collect']},{'command':['cyberdat-content','ai-check-sources']},{'command':['plugin','list']})]
cases+=[(u,False,{}) for u in [x for v in (H,F) for x in (v.replace('https:','http:'),v.replace('https://','https://u:p@'),v.replace('.com/','.com:444/'),v+'?x=1',v+'#x',v+'/x',v.replace('.com','.com.evil.example'),v.replace('.com/','.com/../',1))]+[H.replace('2345','0000'),H.replace('GHSA-','ghsa-'),H.rsplit('/',1)[0],H.replace('security/advisories','issues'),H.replace('quill.desk','..'),H.replace('quill-project/','quill-project/a/'),F.replace('develop','main'),F.replace('white','amber'),F.replace('cisagov','other'),F.replace('/2026/','/2026/../2026/'),'https://github.com/','https://api.github.com/robots.txt','https://raw.githubusercontent.com/quill-project/x/main/README.md','https://example.com/']]
with tempfile.TemporaryDirectory() as t:
 f=pathlib.Path(t)/'ask.php';f.write_text('''<?php define('WP_CLI',true);class WP_CLI{public static $arguments;static function get_runner(){return (object)['arguments'=>self::$arguments];}}
$out=[];foreach(json_decode(stream_get_contents(STDIN),true) as [$url,$want,$o]){WP_CLI::$arguments=$o['command']??['cyberdat-content','c2','auto','tick'];$caller=$o['caller']??true;$u=parse_url($url);$host=$u['host']??'';$path=$u['path']??'/';$args=['method'=>$o['method']??'GET','cyberdat_c2_enrichment'=>$o['tag']??true];
'''+G.patch(AI.patch(synthetic)[0])[0].removeprefix('<?php\n')+'''
$out[]=$c2allowed;}echo json_encode($out);''',encoding='utf-8')
 got=json.loads(subprocess.run(['php',str(f)],input=json.dumps(cases),capture_output=True,text=True,check=True).stdout)
 wrong=[(c,g) for c,g in zip(cases,got) if g is not c[1]];ok(not wrong,wrong[:4])
 p=pathlib.Path(t)/'new.php';p.write_text(new,encoding='utf-8');subprocess.run(['php','-l',str(p)],check=True,capture_output=True)
ok(all('condition' not in e or not set(e['path_prefixes'])&set(E.addresses()[e['hosts'][0]]) for e in json.loads((R/RES/'identity/source-domains.json').read_text(encoding='utf-8'))['entries']),'the older patch does not open a whole host')
# The gate and the plugin name the same addresses.
pattern={e['id']:e['path_pattern'] for e in json.loads((R/RES/'identity/source-domains.json').read_text(encoding='utf-8'))['entries'] if 'path_pattern' in e}
ok(set(pattern)=={'github-advisory','cisa-csaf'},'two general rules')
import re
for url,want,o in cases:
 if want and 'robots' not in url:ok(any(re.fullmatch(x,url.split('.com',1)[1]) for x in pattern.values()),url)
print(json.dumps({'status':'PASS','checks':n,'files':len(m['files']),'gate_cases':len(cases)}))
