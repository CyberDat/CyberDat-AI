#!/usr/bin/env python3
"""Import-only sendMessage notifier: protected credential file, quiet hours, six-hour dedup/recovery."""
import importlib.util,json,os,pathlib,stat,time,fcntl
from auto_ops import policy,advance,pending,reserve,delivered,message
SPOOL=pathlib.Path('/var/lib/cyberdat-c2-alerts/import-ops')
STATE=pathlib.Path('/var/lib/cyberdat-c2-monitor/import-ops.json')

def atomic(path,value):
 temp=path.with_name('.'+path.name+'.tmp');fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'w') as f:json.dump(value,f);f.flush();os.fsync(f.fileno())
 os.replace(temp,path)
def main():
 now=int(time.time());p=policy();STATE.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 lock=os.open(STATE.with_suffix('.lock'),os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
 try:
  fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 except BlockingIOError:os.close(lock);return 0
 try:
  try:state=json.loads(STATE.read_text())
  except FileNotFoundError:state={}
  for file in sorted(SPOOL.glob('*.json')):
   try:
    info=file.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size>16384:continue
    event=json.loads(file.read_text());state=advance(state,event,now,p);atomic(STATE,state);file.unlink()
   except (ValueError,OSError):continue
  todo=pending(state,now,p)
  if not todo:print(json.dumps({'sent':0,'pending':0,'quiet':__import__('auto_ops').quiet(now,p)}));return 0
  # Reuse only the established fixed-file credential reader and sendMessage transport, not its legacy event loop.
  spec=importlib.util.spec_from_file_location('c2_existing_sender','/usr/local/libexec/cyberdat-c2/telegram_sender.py');sender=importlib.util.module_from_spec(spec);spec.loader.exec_module(sender);config=sender.credentials()
  if config is None:print('C2 import notifier: not configured.');return 0
  sent=0
  for intention in todo[:12]:
   state=reserve(state,intention,now);atomic(STATE,state)
   if not sender.send(*config,message(intention,p)):print('C2 import notifier: delivery pending.');return 1
   state=delivered(state,intention,now);atomic(STATE,state);sent+=1
  print(json.dumps({'sent':sent,'pending':max(0,len(todo)-sent)}));return 0
 except Exception:print('C2 import notifier: state or configuration unavailable.');return 1
 finally:fcntl.flock(lock,fcntl.LOCK_UN);os.close(lock)
if __name__=='__main__':raise SystemExit(main())
