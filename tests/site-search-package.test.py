"""The package site-search on a copy of the site after guides, byte for byte there and back. No network, no database."""
import hashlib,io,json,pathlib,re,subprocess,sys,tarfile,tempfile
R=pathlib.Path(__file__).resolve().parents[1];D=R/'deploy/site-search';m=json.loads((D/'manifest.json').read_text());n=0
subprocess.run([sys.executable,str(D/'build.py'),'--check'],check=True,capture_output=True)
THEME,CONTENT,BASE='wp-content/themes/cyberdat','wp-content/plugins/cyberdat-content',m['base']
text=lambda b:b if b'\0' in b else b.replace(b'\r\n',b'\n')
def ok(v,label):
 global n;n+=1;assert v,label
def git(*a):return subprocess.run(['git','-C',str(R),'-c','core.autocrlf=false',*a],capture_output=True,check=True).stdout
def snap(root):return {p.relative_to(root).as_posix():(p.read_bytes(),p.stat().st_mode) if p.is_file() else None for p in root.rglob('*')}
now={p:text((R/p).read_bytes()) for p in git('ls-files','--cached','--others','--exclude-standard',CONTENT,THEME).decode().splitlines() if (R/p).is_file()}
STYLE,INC=THEME+'/style.css',THEME+'/inc/'
paths=[f['path'] for f in m['files']];new=[f['path'] for f in m['files'] if f['known']==[None]]
ok(all(f['sha256'] and len(f['known'])==1 for f in m['files']),'nothing removed')
ok(all(p.startswith(THEME+'/') for p in paths) and STYLE in paths,'files of the theme only, none of the plugin')
ok(sorted(new)==[THEME+x for x in ('/assets/css/exposure.css','/assets/js/exposure-start.js')],'the new files')
ok(sorted(set(paths)-set(new))==[THEME+x for x in ('/assets/css/home.css','/assets/js/exposure.js','/inc/exposure.php','/inc/home-signals.php','/inc/redesign.php','/index.php','/page-templates/threat-intelligence.php','/searchform.php','/style.css','/template-parts/content.php','/template-parts/home/exposure.php','/template-parts/home/threat-dashboard.php')],'the files that change')
ok({THEME+x for x in ('/header.php','/footer.php','/template-parts/components/logo.php','/inc/guides.php')}<={f['path'] for f in m['same']},'head, footer, logo and the guides stay')
sys.path.insert(0,str(D));import package as tool_;order=sorted(paths,key=tool_.order)
ok(set(order[:2])==set(new) and order[2:5]==[INC+'exposure.php',INC+'home-signals.php',INC+'redesign.php'] and order[-1]==STYLE,'the order of writing')
version=re.search(r'(?m)^Version: (\S+)',now[STYLE].decode())[1];readme=(D/'README.md').read_text(encoding='utf-8')
ok(version=='1.14.0' and 'Version: '+version in readme and '%d files'%len(paths) in readme and '%d new, %d known'%(len(new),len(paths)-len(new)) in readme and '%d installed'%len(paths) in readme and BASE in readme,'the numbers of the README')
for START in (BASE,):
 with tempfile.TemporaryDirectory() as tmp:
  T=pathlib.Path(tmp);s=T/'site'
  for part in (THEME,CONTENT):tarfile.open(fileobj=io.BytesIO(git('archive',START,part))).extractall(s,filter='data')
  (s/CONTENT/'vendor').mkdir();(s/CONTENT/'vendor/autoload.php').write_bytes(b'<?php // not of git\n')
  def tool(cmd,*more):r=subprocess.run([sys.executable,str(D/'package.py'),cmd,'--site',str(s),*more],capture_output=True,text=True);return r.returncode,r.stdout+r.stderr
  before=snap(s);b=['--backup',str(T/'b')]
  code,out=tool('check');ok(code==0 and 'CHANGED' not in out,out);ok(snap(s)==before,'check changes nothing');code,out=tool('apply',*b);ok(code==0,out)
  after=snap(s);ok({k:text(v[0]) for k,v in after.items() if v and '/vendor/' not in k}==now,'the site has exactly the files of this commit')
  ok(tool('apply','--backup',str(T/'x'))[1].endswith('Already installed.\n') and snap(s)==after,'a second run does nothing')
  ok(tool('rollback',*b)[0]==0 and snap(s)==before,'the rollback gives every byte and every directory back')
  ok(tool('apply',*b)[0]==1 and snap(s)==before,'an old backup is never overwritten')
  for path in [STYLE,INC+'redesign.php',THEME+'/footer.php',THEME+'/header.php',INC+'guides.php']:
   p=s/path;was=p.read_bytes();p.write_bytes(was+b'\n// edited\n');state=snap(s);code,out=tool('apply','--backup',str(T/'no'));ok(code==1 and path in out and snap(s)==state and not (T/'no').exists(),'drift: '+path);p.write_bytes(was)
  foreign=s/THEME/'assets/js/exposure-start.js';foreign.write_bytes(b'<?php // of somebody else\n');state=snap(s);code,out=tool('apply','--backup',str(T/'no'));ok(code==1 and 'exposure-start.js' in out and snap(s)==state,'a foreign file at a new place');foreign.unlink()
  code='''import sys;sys.path.insert(0,%r);import package as p
real,count=p.installer.write,[0]
def broken(*a):
 count[0]+=1
 if count[0]==len(p.installer.FILES):raise OSError('disk')
 return real(*a)
p.installer.write=broken;sys.argv=['package.py','apply','--site',%r,'--backup',%r];sys.exit(p.installer.main())'''%(str(D),str(s),str(T/'e'))
  r=subprocess.run([sys.executable,'-c',code],capture_output=True,text=True);ok(r.returncode==1 and 'the old files are back' in r.stdout and snap(s)==before,'a failure in the middle: '+r.stdout+r.stderr)
print(json.dumps({'status':'PASS','checks':n,'files':len(m['files'])}))
