"""The package news-logos on a copy of the site after small-fixes, byte for byte there and back. No network, no database."""
import hashlib,io,json,pathlib,subprocess,sys,tarfile,tempfile
HERE=pathlib.Path(__file__).resolve().parents[1];keep=tempfile.TemporaryDirectory(ignore_cleanup_errors=True);R=pathlib.Path(keep.name)/'repo'
# The package is accepted and frozen: it is tested from its own commit, later packages change files of the plugin and the theme.
for a in (['clone','-q','--shared','--no-checkout',str(HERE),str(R)],['-C',str(R),'-c','core.autocrlf=false','checkout','-q','b0f832599aa06d165fb19ad662454d763bb3bac7']):subprocess.run(['git',*a],check=True,capture_output=True)
D=R/'deploy/news-logos';m=json.loads((D/'manifest.json').read_text());n=0
subprocess.run([sys.executable,str(D/'build.py'),'--check'],check=True,capture_output=True)
THEME,CONTENT,BASE='wp-content/themes/cyberdat','wp-content/plugins/cyberdat-content',m['base']
text=lambda b:b if b'\0' in b else b.replace(b'\r\n',b'\n')
def ok(v,label):
 global n;n+=1;assert v,label
def git(*a):return subprocess.run(['git','-C',str(R),'-c','core.autocrlf=false',*a],capture_output=True,check=True).stdout
def snap(root):return {p.relative_to(root).as_posix():(p.read_bytes(),p.stat().st_mode) if p.is_file() else None for p in root.rglob('*')}
now={p:text((R/p).read_bytes()) for p in git('ls-files','--cached','--others','--exclude-standard',CONTENT,THEME).decode().splitlines() if (R/p).is_file()}
ok(all(f['path'].startswith((CONTENT+'/',THEME+'/')) and f['sha256'] for f in m['files']),'one plugin and the theme, nothing removed')
ok(not [f['path'] for f in m['files'] if f['path'].endswith(('header.php','footer.php','article-render.php')) or '/telegram/' in f['path'] or 'schemas' in f['path']],'header, footer, the texts for Telegram and the contract stay')
LEFT=THEME+'/template-parts/home/ai-security.php'
with tempfile.TemporaryDirectory() as tmp:
 T=pathlib.Path(tmp);s=T/'site'
 for part in (THEME,CONTENT):tarfile.open(fileobj=io.BytesIO(git('archive',BASE,part))).extractall(s,filter='data')
 (s/CONTENT/'vendor').mkdir();(s/CONTENT/'vendor/autoload.php').write_bytes(b'<?php // not of git\n')
 def tool(cmd,*more):r=subprocess.run([sys.executable,str(D/'package.py'),cmd,'--site',str(s),*more],capture_output=True,text=True);return r.returncode,r.stdout+r.stderr
 before=snap(s);b=['--backup',str(T/'b')]
 code,out=tool('check');ok(code==0 and 'CHANGED' not in out,out);ok(snap(s)==before,'check changes nothing');code,out=tool('apply',*b);ok(code==0,out)
 after=snap(s);ok({k:text(v[0]) for k,v in after.items() if v and '/vendor/' not in k and k!=LEFT}==now and after[LEFT]==before[LEFT],'the site has exactly the files of this commit')
 ok(tool('apply','--backup',str(T/'x'))[1].endswith('Already installed.\n') and snap(s)==after,'a second run does nothing')
 ok(tool('rollback',*b)[0]==0 and snap(s)==before,'the rollback gives every byte and every directory back')
 ok(tool('apply',*b)[0]==1 and snap(s)==before,'an old backup is never overwritten')
 for path in [CONTENT+'/includes/one-button.php',CONTENT+'/includes/article-render.php',THEME+'/inc/news.php',THEME+'/inc/redesign.php']:
  p=s/path;was=p.read_bytes();p.write_bytes(was+b'\n// edited\n');state=snap(s);code,out=tool('apply','--backup',str(T/'no'));ok(code==1 and path in out and snap(s)==state and not (T/'no').exists(),'drift: '+path);p.write_bytes(was)
 code='''import sys;sys.path.insert(0,%r);import package as p
real,count=p.installer.write,[0]
def broken(*a):
 count[0]+=1
 if count[0]==len(p.installer.FILES)-3:raise OSError('disk')
 return real(*a)
p.installer.write=broken;sys.argv=['package.py','apply','--site',%r,'--backup',%r];sys.exit(p.installer.main())'''%(str(D),str(s),str(T/'e'))
 r=subprocess.run([sys.executable,'-c',code],capture_output=True,text=True);ok(r.returncode==1 and 'the old files are back' in r.stdout and snap(s)==before,'a failure in the middle: '+r.stdout+r.stderr)
 sys.path.insert(0,str(D));import package as P
 names=sorted(P.installer.FILES,key=P.order);at=names.index
 C=CONTENT+'/includes/cover/';T1=THEME+'/template-parts/'
 for early,late in [(C+'policy.php',C+'render.php'),(C+'brands.php',C+'service.php'),(C+'render.php',C+'service.php'),(C+'service.php',C+'bootstrap.php'),(C+'bootstrap.php',CONTENT+'/includes/one-button.php'),(C+'service.php',CONTENT+'/includes/publication.php'),
  (CONTENT+'/includes/publication.php',THEME+'/inc/news.php'),(THEME+'/inc/news.php',THEME+'/inc/components.php'),(THEME+'/inc/news.php',THEME+'/front-page.php'),(THEME+'/inc/news.php',T1+'news/hero.php'),(T1+'home/ai-news.php',THEME+'/front-page.php'),(THEME+'/front-page.php',T1+'home/briefing.php'),
  (THEME+'/single-c2-article.php',THEME+'/inc/translate.php'),(THEME+'/single-ai_news.php',THEME+'/inc/translate.php')]:ok(at(early)<at(late),'a function is there before the code that asks for it: '+late)
print(json.dumps({'status':'PASS','checks':n,'files':len(m['files'])}))
