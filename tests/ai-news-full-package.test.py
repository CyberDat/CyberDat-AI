"""The one package of AI News on a copy of the site: every release it may meet, byte for byte there and back. No network, no database."""
import hashlib,io,json,pathlib,shutil,subprocess,sys,tarfile,tempfile
HERE=pathlib.Path(__file__).resolve().parents[1];BASE='49da31a758a6c4af5c8c48ecbf3d91f7a9625254';keep=tempfile.TemporaryDirectory(ignore_cleanup_errors=True);R=pathlib.Path(keep.name)/'repo'
# The package is accepted and frozen: it is tested from its own commit, later packages change files of the theme.
for a in (['clone','-q','--shared','--no-checkout',str(HERE),str(R)],['-C',str(R),'-c','core.autocrlf=false','checkout','-q',BASE]):subprocess.run(['git',*a],check=True,capture_output=True)
D=R/'deploy/ai-news-full';m=json.loads((D/'manifest.json').read_text());n=0
subprocess.run([sys.executable,str(D/'build.py'),'--check'],check=True,capture_output=True)
CONTENT,NEWS,THEME=list(m['bases']);sha=lambda b:hashlib.sha256(b).hexdigest();text=lambda b:b if b'\0' in b else b.replace(b'\r\n',b'\n')
def ok(v,label):
 global n;n+=1;assert v,label
def git(*a):return subprocess.run(['git','-C',str(R),'-c','core.autocrlf=false',*a],capture_output=True,check=True).stdout
def snap(root):return {p.relative_to(root).as_posix():(p.read_bytes(),p.stat().st_mode) if p.is_file() else None for p in root.rglob('*')}
now={p:text((R/p).read_bytes()) for part in m['bases'] for p in git('ls-files','--cached','--others','--exclude-standard',part).decode().splitlines() if (R/p).is_file()}
with tempfile.TemporaryDirectory() as tmp:
 T=pathlib.Path(tmp)
 def site(name,content,look,news=True):
  s=T/name
  for commit,part in [(content,CONTENT),(look,THEME)]+([(look,NEWS)] if news else []):tarfile.open(fileobj=io.BytesIO(git('archive',commit,part))).extractall(s,filter='data')
  (s/CONTENT/'vendor').mkdir();(s/CONTENT/'vendor/autoload.php').write_bytes(b'<?php // not of git\n');return s
 def tool(cmd,s,*more):r=subprocess.run([sys.executable,str(D/'package.py'),cmd,'--site',str(s),*more],capture_output=True,text=True);return r.returncode,r.stdout+r.stderr
 A,B=m['bases'][CONTENT],m['bases'][THEME]
 for i,(content,look,news) in enumerate([(A[0],B[0],False),(A[1],B[1],True),(A[1],B[0],True),(A[0],B[1],True),(A[0],B[0],True)]):
  s=site('s%d'%i,content,look,news);before=snap(s);b=['--backup',str(T/('b%d'%i))]
  code,out=tool('check',s);ok(code==0 and 'CHANGED' not in out,out);code,out=tool('apply',s,*b);ok(code==0,out)
  after=snap(s);have={k:text(v[0]) for k,v in after.items() if v and not k.startswith(CONTENT+'/vendor/')};ok(have==now,'the site has exactly the files of this commit: '+str(sorted(set(have)^set(now))[:5]))
  ok(tool('apply',s,'--backup',str(T/('x%d'%i)))[1].endswith('Already installed.\n') and snap(s)==after,'a second run does nothing');ok(tool('rollback',s,*b)[0]==0 and snap(s)==before,'the rollback gives every byte and every directory back')
 # Drift, an old backup, a later edit and a damaged package stop everything before the first write.
 for path in [CONTENT+'/includes/store.php',CONTENT+'/includes/c2/schema.php',THEME+'/inc/news.php',THEME+'/archive-ai_news.php',NEWS+'/includes/items.php']:
  p=s/path;was=p.read_bytes();p.write_bytes(was+b'// edited\n');state=snap(s);code,out=tool('apply',s,'--backup',str(T/'no'));ok(code==1 and path in out and snap(s)==state and not (T/'no').exists(),'drift: '+path);p.write_bytes(was)
 ok(tool('apply',s,*b)[0]==1 and snap(s)==before,'an old backup is never overwritten')
 ok(tool('apply',s,'--backup',str(T/'c'))[0]==0,'again');p=s/CONTENT/'includes/ainews/queue.php';was=p.read_bytes();p.write_bytes(was+b'x');ok(tool('rollback',s,'--backup',str(T/'c'))[0]==1,'a later edit stops the rollback');p.write_bytes(was)
 ok(tool('rollback',s,'--backup',str(T/'c'))[0]==0 and snap(s)==before,'and back')
 src=T/'src'
 for f in m['files']:
  if f['sha256']:(src/f['path']).parent.mkdir(parents=True,exist_ok=True);(src/f['path']).write_bytes(now[f['path']])
 (src/m['files'][0]['path']).write_bytes(b'damaged');ok(tool('apply',s,'--source',str(src),'--backup',str(T/'d'))[0]==1 and snap(s)==before,'a damaged package installs nothing')
 # A failure in the middle puts everything back.
 code='''import sys;sys.path.insert(0,%r);import package as p
real,count=p.write,[0]
def broken(*a):
 count[0]+=1
 if count[0]==30:raise OSError('disk')
 return real(*a)
p.write=broken;sys.argv=['package.py','apply','--site',%r,'--backup',%r];sys.exit(p.main())'''%(str(D),str(s),str(T/'e'))
 r=subprocess.run([sys.executable,'-c',code],capture_output=True,text=True);ok(r.returncode==1 and 'the old files are back' in r.stdout and snap(s)==before,'a failure in the middle: '+r.stdout+r.stderr)
print(json.dumps({'status':'PASS','checks':n,'files':len(m['files']),'removed':sum(f['sha256'] is None for f in m['files'])}))
