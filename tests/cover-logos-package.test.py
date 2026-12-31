"""The package of the logos in colour on a copy of the site after calculator-and-news, byte for byte there and back. No network, no database."""
import hashlib,io,json,pathlib,subprocess,sys,tarfile,tempfile
HERE=pathlib.Path(__file__).resolve().parents[1];keep=tempfile.TemporaryDirectory(ignore_cleanup_errors=True);R=pathlib.Path(keep.name)/'repo'
# The package is accepted and frozen: it is tested from its own commit, later packages change files of the plugin.
for a in (['clone','-q','--shared','--no-checkout',str(HERE),str(R)],['-C',str(R),'-c','core.autocrlf=false','checkout','-q','36ac6cd965e35ec5329fa69f09e2e8d46efae207']):subprocess.run(['git',*a],check=True,capture_output=True)
D=R/'deploy/cover-logos';m=json.loads((D/'manifest.json').read_text());n=0
subprocess.run([sys.executable,str(D/'build.py'),'--check'],check=True,capture_output=True)
THEME,CONTENT,BASE='wp-content/themes/cyberdat','wp-content/plugins/cyberdat-content',m['base']
text=lambda b:b if b'\0' in b else b.replace(b'\r\n',b'\n')
def ok(v,label):
 global n;n+=1;assert v,label
def git(*a):return subprocess.run(['git','-C',str(R),'-c','core.autocrlf=false',*a],capture_output=True,check=True).stdout
def snap(root):return {p.relative_to(root).as_posix():(p.read_bytes(),p.stat().st_mode) if p.is_file() else None for p in root.rglob('*')}
now={p:text((R/p).read_bytes()) for p in git('ls-files','--cached','--others','--exclude-standard',CONTENT).decode().splitlines() if (R/p).is_file()}
ok(all(f['path'].startswith(CONTENT+'/') and f['sha256'] for f in m['files']),'one plugin, nothing removed')
other={f['path'] for f in json.loads((R/'deploy/calculator-and-news/manifest.json').read_text())['files']};ok(not other&{f['path'] for f in m['files']},'nothing in common with the package of News and the calculator')
with tempfile.TemporaryDirectory() as tmp:
 T=pathlib.Path(tmp);s=T/'site'
 for part in (THEME,CONTENT):tarfile.open(fileobj=io.BytesIO(git('archive',BASE,part))).extractall(s,filter='data')
 (s/CONTENT/'vendor').mkdir();(s/CONTENT/'vendor/autoload.php').write_bytes(b'<?php // not of git\n')
 def tool(cmd,*more):r=subprocess.run([sys.executable,str(D/'package.py'),cmd,'--site',str(s),*more],capture_output=True,text=True);return r.returncode,r.stdout+r.stderr
 before=snap(s);b=['--backup',str(T/'b')]
 code,out=tool('check');ok(code==0 and 'CHANGED' not in out,out);ok(snap(s)==before,'check changes nothing');code,out=tool('apply',*b);ok(code==0,out)
 after=snap(s);ok({k:text(v[0]) for k,v in after.items() if v and k.startswith(CONTENT+'/') and '/vendor/' not in k}==now,'the site has exactly the files of this commit')
 ok(tool('apply','--backup',str(T/'x'))[1].endswith('Already installed.\n') and snap(s)==after,'a second run does nothing')
 ok(tool('rollback',*b)[0]==0 and snap(s)==before,'the rollback gives every byte and every directory back')
 ok(tool('apply',*b)[0]==1 and snap(s)==before,'an old backup is never overwritten')
 for path in ['includes/cover/library.php','includes/ainews/document.php','includes/ainews/store.php']:
  p=s/CONTENT/path;was=p.read_bytes();p.write_bytes(was+b'\n// edited\n');state=snap(s);code,out=tool('apply','--backup',str(T/'no'));ok(code==1 and path in out and snap(s)==state and not (T/'no').exists(),'drift: '+path);p.write_bytes(was)
 code='''import sys;sys.path.insert(0,%r);import package as p
real,count=p.installer.write,[0]
def broken(*a):
 count[0]+=1
 if count[0]==len(p.installer.FILES)-5:raise OSError('disk')
 return real(*a)
p.installer.write=broken;sys.argv=['package.py','apply','--site',%r,'--backup',%r];sys.exit(p.installer.main())'''%(str(D),str(s),str(T/'e'))
 r=subprocess.run([sys.executable,'-c',code],capture_output=True,text=True);ok(r.returncode==1 and 'the old files are back' in r.stdout and snap(s)==before,'a failure in the middle: '+r.stdout+r.stderr)
 sys.path.insert(0,str(D));import package as P
 names=[f.removeprefix(CONTENT+'/') for f in sorted(P.installer.FILES,key=P.order)];at=names.index
 ok(at('includes/cover/brands.php')<at('includes/cover/bootstrap.php')<at('includes/cover/library.php')<at('includes/cover/service.php') and at('resources/cover/brands/brands.json')<at('includes/cover/bootstrap.php') and at('includes/queue-headline.php')<at('includes/admin.php'),'a function is there before the code that calls it')
print(json.dumps({'status':'PASS','checks':n,'files':len(m['files'])}))
