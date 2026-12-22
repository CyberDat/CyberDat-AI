#!/usr/bin/env python3
"""Bounded staging-only invocation. Fixed safe diagnostics; never logs PHP stderr or evidence."""
import hashlib,json,os,pathlib,re,selectors,signal,stat,subprocess,sys,tempfile,time
from auto_ops import policy,valid_error
BUILD=pathlib.Path('/usr/local/libexec/cyberdat-c2/build.json')
RUNTIME=pathlib.Path('/var/lib/cyberdat-staging/content-c2/auto-runtime')
SPOOL=pathlib.Path('/var/lib/cyberdat-c2-alerts/import-ops')

def build(path=BUILD):
 info=path.lstat()
 if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or stat.S_IMODE(info.st_mode)!=0o644 or info.st_size>1024:raise ValueError('BUILD_METADATA_UNAVAILABLE')
 value=json.loads(path.read_text());sha=value.get('commit','')
 if not re.fullmatch('[a-f0-9]{40}',sha) or sha=='0'*40:raise ValueError('BUILD_METADATA_UNAVAILABLE')
 return sha

def execute(command,env,seconds=290,max_bytes=200000):
 process=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,start_new_session=True)
 selector=selectors.DefaultSelector();selector.register(process.stdout,selectors.EVENT_READ,'out');selector.register(process.stderr,selectors.EVENT_READ,'err');out=bytearray();start=time.monotonic();error=None
 try:
  while selector.get_map():
   if time.monotonic()-start>=seconds:error='AUTO_IMPORT_TIMEOUT';break
   for key,_ in selector.select(min(0.2,max(0.01,seconds-(time.monotonic()-start)))):
    data=os.read(key.fileobj.fileno(),65536)
    if not data:selector.unregister(key.fileobj);continue
    if key.data=='out':
     out.extend(data)
     if len(out)>max_bytes:error='AUTO_IMPORT_OUTPUT_TOO_LARGE';break
   if error:break
  if error:
   try:os.killpg(process.pid,signal.SIGKILL)
   except ProcessLookupError:pass
  code=process.wait(timeout=10)
  return bytes(out),code,error
 finally:
  selector.close()
  if process.poll() is None:os.killpg(process.pid,signal.SIGKILL);process.wait()
  process.stdout.close();process.stderr.close()

def trace(path,id):
 try:
  info=path.lstat()
  if not stat.S_ISREG(info.st_mode) or info.st_size>1024:return None,None
  v=json.loads(path.read_text())
  if v.get('id')!=id:return None,None
  good=lambda x:x if type(x) is int and 0<x<=9007199254740991 else None
  return good(v.get('research_id')),good(v.get('job_id'))
 except (OSError,ValueError):return None,None

def outcome(raw,returncode,error,p,context):
 if error:return 'failed',[{'code':error,'research_id':context[0],'job_id':context[1]}],0
 try:
  data=json.loads(raw)
  if not isinstance(data,dict):raise ValueError()
 except (ValueError,UnicodeError):return 'failed',[{'code':'AUTO_IMPORT_JSON_INVALID','research_id':context[0],'job_id':context[1]}],0
 created=data.get('created',[])
 if not isinstance(created,list):return 'failed',[{'code':'AUTO_IMPORT_JSON_INVALID','research_id':context[0],'job_id':context[1]}],0
 errors=data.get('system_errors',[])
 if not isinstance(errors,list) or len(errors)>32 or any(not valid_error(e,p) for e in errors):return 'failed',[{'code':'AUTO_IMPORT_JSON_INVALID','research_id':context[0],'job_id':context[1]}],0
 if errors:return 'failed',errors,len(created)
 if data.get('busy') is True and returncode==0:return 'skipped',[],0
 if returncode:return 'failed',[{'code':'AUTO_IMPORT_PROCESS_EXIT','research_id':context[0],'job_id':context[1]}],0
 return ('skipped' if data.get('enabled') is False else 'healthy'),[],len(created)

def spool(event,root=SPOOL):
 if not root.is_dir() or root.is_symlink() or len(list(root.glob('*.json')))>=1000:raise ValueError('ALERT_SPOOL_UNAVAILABLE')
 fd,temp=tempfile.mkstemp(prefix='.cycle-',dir=root)
 try:
  os.fchmod(fd,0o660)
  with os.fdopen(fd,'w') as f:json.dump(event,f);f.flush();os.fsync(f.fileno())
  os.link(temp,root/(event['id']+'.json'))
 finally:os.unlink(temp)

def main():
 action=sys.argv[1] if len(sys.argv)==2 else ''
 if action not in ['tick','summary']:return 2
 context_file=None;sha=None;p=None;id=os.urandom(16).hex()
 try:
  sha=build();p=policy()
  if not RUNTIME.is_dir() or RUNTIME.is_symlink():raise ValueError('RUNTIME_CONTEXT_UNAVAILABLE')
  context_file=RUNTIME/('context-'+id+'.json');fd=os.open(context_file,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);os.close(fd)
  command=['/usr/bin/php','/usr/local/libexec/cyberdat-c2/wp-cli.phar','--path=/var/www/cyberdat-staging/public','--user=cyberdat_staging_admin','--quiet','cyberdat-content','c2','auto',action]
  raw,code,error=execute(command,{**os.environ,'WP_CLI_DISABLE_AUTO_CHECK_UPDATE':'1','CDCA_AUTO_TRACE_ID':id});state,errors,created=outcome(raw,code,error,p,trace(context_file,id));now=int(time.time())
  event={'schema':'c2-auto-cycle/1','id':hashlib.sha256(id.encode()).hexdigest(),'action':action,'at':now,'build':sha,'outcome':state,'errors':errors};spool(event)
  print(json.dumps({'status':'PASS' if state!='failed' else 'FAIL','action':action,'enabled':(state!='skipped' or b'"busy":true' in raw.replace(b' ',b'')),'created':created,'build':sha,'errors':errors}));return 1 if state=='failed' else 0
 except Exception as failure:
  # Only fixed safe codes leave the process. Never emit raw stderr, evidence or exception text.
  allowed=['BUILD_METADATA_UNAVAILABLE','RUNTIME_CONTEXT_UNAVAILABLE','ALERT_SPOOL_UNAVAILABLE']
  code=str(failure) if isinstance(failure,ValueError) and str(failure) in allowed else ('BUILD_METADATA_UNAVAILABLE' if sha is None else 'AUTO_IMPORT_RUNNER_UNAVAILABLE')
  context=trace(context_file,id) if context_file is not None else (None,None)
  error={'code':code,'research_id':context[0],'job_id':context[1]}
  if sha is not None and p is not None and code in p['messages']:
   try:spool({'schema':'c2-auto-cycle/1','id':hashlib.sha256(id.encode()).hexdigest(),'action':action,'at':int(time.time()),'build':sha,'outcome':'failed','errors':[error]})
   except (OSError,ValueError):pass
  print(json.dumps({'status':'FAIL','action':action,'build':sha,'errors':[error]}));return 1
 finally:
  if context_file is not None:context_file.unlink(missing_ok=True)
if __name__=='__main__':raise SystemExit(main())
