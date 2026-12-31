"""The package of the CVSS Calculator and the News page on copies of the site, one after ai-news-full and one with the calculator already
there: byte for byte there and back, and its change of the network gate. No network,
no database. The gate is a synthetic one, or a private copy of the real one: cvss-calculator-package.test.py [GATE.php]"""
import hashlib,importlib.util,io,json,pathlib,subprocess,sys,tarfile,tempfile
HERE=pathlib.Path(__file__).resolve().parents[1];keep=tempfile.TemporaryDirectory(ignore_cleanup_errors=True);R=pathlib.Path(keep.name)/'repo'
# The package is accepted and frozen: it is tested from its own commit, later packages change files of the plugin.
for a in (['clone','-q','--shared','--no-checkout',str(HERE),str(R)],['-C',str(R),'-c','core.autocrlf=false','checkout','-q','9e72a3fd979c7d691e8bc378cc115ba8b4c18341']):subprocess.run(['git',*a],check=True,capture_output=True)
D=R/'deploy/calculator-and-news';m=json.loads((D/'manifest.json').read_text());n=0
subprocess.run([sys.executable,str(D/'build.py'),'--check'],check=True,capture_output=True)
THEME,PLUGIN,CONTENT='wp-content/themes/cyberdat','wp-content/plugins/cyberdat-threat-analytics','wp-content/plugins/cyberdat-content'
text=lambda b:b if b'\0' in b else b.replace(b'\r\n',b'\n')
def ok(v,label):
 global n;n+=1;assert v,label
def git(*a):return subprocess.run(['git','-C',str(R),'-c','core.autocrlf=false',*a],capture_output=True,check=True).stdout
def snap(root):return {p.relative_to(root).as_posix():(p.read_bytes(),p.stat().st_mode) if p.is_file() else None for p in root.rglob('*')}
now={p:text((R/p).read_bytes()) for part in (THEME,PLUGIN) for p in git('ls-files','--cached','--others','--exclude-standard',part).decode().splitlines() if (R/p).is_file()}
ok({f['path'].split('/')[2] for f in m['files']}=={'cyberdat','cyberdat-threat-analytics'} and all(f['sha256'] for f in m['files']),'theme and Threat Analytics only, nothing removed')
for base in m['bases']:
 with tempfile.TemporaryDirectory() as tmp:
  T=pathlib.Path(tmp);s=T/'site'
  for part in (THEME,PLUGIN,CONTENT):tarfile.open(fileobj=io.BytesIO(git('archive',base,part))).extractall(s,filter='data')
  def tool(cmd,*more):r=subprocess.run([sys.executable,str(D/'package.py'),cmd,'--site',str(s),*more],capture_output=True,text=True);return r.returncode,r.stdout+r.stderr
  before=snap(s);b=['--backup',str(T/'b')]
  code,out=tool('check');ok(code==0 and 'CHANGED' not in out,out);ok(snap(s)==before,'check changes nothing');code,out=tool('apply',*b);ok(code==0,out)
  after=snap(s);ok({k:text(v[0]) for k,v in after.items() if v and k.startswith((THEME+'/',PLUGIN+'/'))}==now,'the site has exactly the files of this commit')
  ok(tool('apply','--backup',str(T/'x'))[1].endswith('Already installed.\n') and snap(s)==after,'a second run does nothing')
  ok(tool('rollback',*b)[0]==0 and snap(s)==before,'the rollback gives every byte and every directory back')
  ok(tool('apply',*b)[0]==1 and snap(s)==before,'an old backup is never overwritten')
  for path in [THEME+'/inc/tool-security.php',THEME+'/functions.php',PLUGIN+'/query.php',THEME+'/inc/news.php']:
   p=s/path;was=p.read_bytes();p.write_bytes(was+b'\n// edited\n');state=snap(s);code,out=tool('apply','--backup',str(T/'no'));ok(code==1 and path in out and snap(s)==state and not (T/'no').exists(),'drift: '+path);p.write_bytes(was)
  code='''import sys;sys.path.insert(0,%r);import package as p
real,count=p.installer.write,[0]
def broken(*a):
 count[0]+=1
 if count[0]==5:raise OSError('disk')
 return real(*a)
p.installer.write=broken;sys.argv=['package.py','apply','--site',%r,'--backup',%r];sys.exit(p.installer.main())'''%(str(D),str(s),str(T/'e'))
  r=subprocess.run([sys.executable,'-c',code],capture_output=True,text=True);ok(r.returncode==1 and 'the old files are back' in r.stdout and snap(s)==before,'a failure in the middle: '+r.stdout+r.stderr)
  sys.path.insert(0,str(D));import package as P
  names=[f.removeprefix(THEME+'/') for f in sorted(P.installer.FILES,key=P.order)]
  at=names.index;ok(at('inc/tool-cvss-calculator.php')<at('inc/tools.php')<at('functions.php')<at('page-templates/tool.php') and at('functions.php')<at('template-parts/home/nvd-cell.php'),'a function is there before the template that calls it')
# The gate.
def load(name,path):spec=importlib.util.spec_from_file_location(name,R/path);x=importlib.util.module_from_spec(spec);spec.loader.exec_module(x);return x
G=load('cvss_gate','deploy/calculator-and-news/gate_patch.py');AI=load('ai_gate','deploy/ai-news-full/gate_patch.py');E=AI.EGRESS
synthetic="<?php\n$enrich = PHP_SAPI === 'cli' && class_exists('WP_CLI', false) "+E.GATE.NEW_COMMAND+" && ($args['cyberdat_c2_enrichment'] ?? false) === true;\n    $c2caller = $enrich && $caller;\n$c2allowed = $enrich && $c2caller && is_array($u) && ($u['scheme'] ?? '') === 'https' "+E.CURRENT_HOSTS+";\n    // Owner-approved C2 branding\n"
old=pathlib.Path(sys.argv[1]).read_text() if len(sys.argv)>1 else synthetic
new,changed=G.patch(old);ok(changed and G.patch(new)==(new,False),'a second run changes nothing');ok(new.replace(G.BLOCK,'',1)==old,'every other byte stays')
if len(sys.argv)<2:ok(AI.patch(new)[0].replace(G.BLOCK,'',1)==AI.patch(old)[0] and G.patch(AI.patch(old)[0])[1],'before or after the patch of AI News')
for bad in [old.replace('// Owner-approved C2 branding','// other'),old+old,new.replace(G.TAIL,''),old.replace('$c2allowed','$other')]:
 try:G.patch(bad);raise SystemExit('an unknown gate was accepted')
 except ValueError:n+=1
C='https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2021/44xxx/CVE-2021-44228.json';N='https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228'
cases=[(C,True,{}),(N,True,{}),(C.replace('2021/44xxx/CVE-2021-44228','2026/1000xxx/CVE-2026-1000123'),True,{})]+[(u,False,o) for u in (C,N) for o in ({'tag':False},{'tag':'1'},{'method':'POST'})]
cases+=[(u,False,{}) for u in [C.replace('https:','http:'),N.replace('https:','http:'),C.replace('https://','https://u:p@'),C.replace('.com/','.com:444/'),C+'?x=1',C+'#x',N+'&resultsPerPage=1',N.replace('44228','442'),N.replace('cveId=CVE-2021-44228','keywordSearch=x'),N.split('?')[0],C.replace('44xxx','45xxx'),C.replace('2021/','2022/',1),C.replace('main','other'),C.replace('CVEProject','Other'),C.replace('44xxx/','44xxx/../44xxx/'),C.replace('.com','.com.evil.example'),N.replace('2.0','3.0'),'https://example.com/','https://cveawg.mitre.org/api/cve/CVE-2021-44228']]
with tempfile.TemporaryDirectory() as t:
 f=pathlib.Path(t)/'ask.php';f.write_text('''<?php $out=[];foreach(json_decode(stream_get_contents(STDIN),true) as [$url,$want,$o]){$u=parse_url($url);$host=$u['host']??'';$path=$u['path']??'/';$args=['method'=>$o['method']??'GET'];$args['cyberdat_cvss_lookup']=$o['tag']??true;$c2allowed=false;'''+G.BLOCK+'''
$out[]=$c2allowed;}echo json_encode($out);''',encoding='utf-8')
 got=json.loads(subprocess.run(['php',str(f)],input=json.dumps(cases),capture_output=True,text=True,check=True).stdout)
 wrong=[(c,g) for c,g in zip(cases,got) if g is not c[1]];ok(not wrong,wrong[:4])
 p=pathlib.Path(t)/'new.php';p.write_text(new,encoding='utf-8');subprocess.run(['php','-l',str(p)],check=True,capture_output=True)
print(json.dumps({'status':'PASS','checks':n,'files':len(m['files']),'gate_cases':len(cases)}))
