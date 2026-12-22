#!/usr/bin/env python3
"""Send-only C2 notifier. Credentials are read exclusively from the fixed protected file."""
import datetime, hashlib, json, os, pathlib, re, ssl, stat, sys, time, urllib.error, urllib.request, fcntl
from zoneinfo import ZoneInfo
SECRET=pathlib.Path('/etc/cyberdat/c2-telegram.env')
SPOOL=pathlib.Path('/var/lib/cyberdat-c2-alerts')
STATE=pathlib.Path('/var/lib/cyberdat-c2-monitor/telegram-state.json')
def credentials(path=SECRET):
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o600 or info.st_size>1024:raise ValueError('SECRET_PERMISSIONS')
    values={}
    for line in path.read_text().splitlines():
        if not line or line.startswith('#'):continue
        key,sep,value=line.partition('=')
        if not sep or key not in ('TELEGRAM_BOT_TOKEN','TELEGRAM_CHAT_ID') or key in values:raise ValueError('SECRET_FORMAT')
        values[key]=value
    token=values.get('TELEGRAM_BOT_TOKEN','');chat=values.get('TELEGRAM_CHAT_ID','')
    if not token or not chat:return None
    if not re.fullmatch(r'[0-9]{6,20}:[A-Za-z0-9_-]{30,100}',token) or not re.fullmatch(r'-?[0-9]{1,20}',chat):raise ValueError('SECRET_FORMAT')
    return token,chat
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def send(token,chat,text,opener=None):
    context=ssl.create_default_context();context.minimum_version=ssl.TLSVersion.TLSv1_2
    client=opener or urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context),NoRedirect())
    # Never log a request, response body, exception or URL: Telegram's URL necessarily contains its token.
    request=urllib.request.Request('https://api.telegram.org/bot'+token+'/sendMessage',data=json.dumps({'chat_id':chat,'text':text,'disable_web_page_preview':True}).encode(),headers={'Content-Type':'application/json'},method='POST')
    try:
        with client.open(request,timeout=10) as response:
            if response.status!=200:return False
            data=response.read(32769)
            if len(data)>32768:return False
            return json.loads(data).get('ok') is True
    except Exception:return False

POLICY=pathlib.Path('/var/www/cyberdat-staging/public/wp-content/plugins/cyberdat-content/resources/monitoring/wake-alert-policy.json')
def wake_policy():
    p=json.loads(POLICY.read_text());base=json.loads((POLICY.parents[1]/'c2/story/wake-policy.json').read_text());p['expected_contact_seconds']=base['expected_contact_seconds'];p['timezone']=base['timezone'];return p
def utc(value):
    if not isinstance(value,str):raise ValueError('ALERT_FORMAT')
    return int(datetime.datetime.strptime(value,'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=datetime.timezone.utc).timestamp())
def wake_event(event):
    fields={'kind','id','worker_hash','code','window','window_start','at','last_seen','last_heartbeat','waiting'}
    if set(event)!=fields or event['kind']!='wake' or event['code'] not in ['PC_WAKE_MISSED','PC_BACK_ONLINE'] or not all(isinstance(event[k],str) and re.fullmatch('[a-f0-9]{64}',event[k]) for k in ['id','worker_hash']) or not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]',event['window']) or type(event['waiting']) is not int or not 0<=event['waiting']<=1000000:raise ValueError('ALERT_FORMAT')
    for key in ['at','window_start']:utc(event[key])
    for key in ['last_seen','last_heartbeat']:
        if event[key] is not None:utc(event[key])
    local=datetime.datetime.fromtimestamp(utc(event['window_start']),ZoneInfo('Europe/Berlin')).strftime('%H:%M')
    if local!=event['window']:raise ValueError('ALERT_FORMAT')
    return event

def wake_context():
    try:
        path=SPOOL/'.wake-context.json';info=path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_mode&0o007 or info.st_size>1048576:return None
        value=json.loads(path.read_text())
        if type(value.get('created_at')) is not int or type(value.get('waiting')) is not int or value['waiting']<0 or not isinstance(value.get('workers'),dict):return None
        for key,w in value['workers'].items():
            if not re.fullmatch('[a-f0-9]{64}',key) or type(w.get('enabled')) is not bool or any(type(w.get(n)) is not int or w[n]<0 for n in ['last_seen','last_heartbeat','lease_until']):return None
        return value
    except (OSError,ValueError,TypeError):return None

def wake_decision(event,context,state,now,p,returns=None):
    if event.get('kind')!='wake':return 'send'
    # Old context-free outbox records cannot establish a current missed wake window.
    if 'worker_hash' not in event:return 'drop'
    wake_event(event)
    if context is None or not 0<=now-context['created_at']<=p['context_max_age_seconds']:return 'wait'
    key=event['worker_hash'];w=context['workers'].get(key)
    if w is None or not w['enabled']:return 'drop'
    stamp=utc(event['at'])
    if event['code']=='PC_WAKE_MISSED':
        start=utc(event['window_start']);deadline=start+p['expected_contact_seconds']+p['grace_seconds']
        if now<deadline:return 'wait'
        if now>deadline+p['max_lateness_seconds']:return 'drop'
        if w['last_seen']>=start or w['lease_until']>now or w['last_seen']>=now-p['fresh_seconds'] or w['last_heartbeat']>=now-p['fresh_seconds'] or (returns or {}).get(key,0)>=stamp:return 'drop'
        if now-state.get('wake_last_sent',{}).get(key,0)<p['repeat_seconds']:return 'wait'
    elif not state.get('wake_open',{}).get(key,False):return 'drop'
    clock=datetime.datetime.fromtimestamp(now,ZoneInfo('Europe/Berlin')).strftime('%H:%M')
    if clock>=p['quiet_start'] or clock<p['quiet_end']:return 'wait'
    return 'send'

def message(event):
    if event.get('kind') == 'wake' and 'worker_hash' in event:
        wake_event(event)
        if event['code']=='PC_BACK_ONLINE':return 'Воркер снова на связи.'
        start=datetime.datetime.fromtimestamp(utc(event['window_start']),ZoneInfo('Europe/Berlin')).strftime('%d.%m %H:%M')
        return ('⚠️ CyberDat C2: пропущено окно '+start+' Europe/Berlin\nПоследний heartbeat: '+(event['last_heartbeat'] or 'не зарегистрирован')+'\nПоследняя связь: '+(event['last_seen'] or 'не зарегистрирована')+'\nЗаданий ждёт: '+str(event['waiting']))
    if event.get('kind') == 'wake':
        if set(event)!={'kind','id','code','window','at'} or not re.fullmatch(r'[a-f0-9]{64}',event.get('id','')) or event.get('code') not in ('PC_WAKE_MISSED','PC_BACK_ONLINE') or not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]',event.get('window','')) or not re.fullmatch(r'[0-9TZ:.-]{20,30}',event.get('at','')):raise ValueError('ALERT_FORMAT')
        return ('ПК не проснулся в '+event['window']) if event['code']=='PC_WAKE_MISSED' else ('ПК снова на связи (окно '+event['window']+')')
    if set(event)!={'job_id','code','build','at'} or type(event['job_id']) is not int or event['job_id']<0 or not re.fullmatch(r'[A-Z_]{1,40}',event['code']) or not re.fullmatch(r'[a-f0-9]{40}',event['build']) or not re.fullmatch(r'[0-9TZ:.-]{20,30}',event['at']):raise ValueError('ALERT_FORMAT')
    return f"CyberDat VPS C2: {event['code']}\nJob: {event['job_id']}\nUTC: {event['at']}\nBuild: {event['build']}"

def atomic_state(state):
    temp=STATE.with_suffix('.tmp');fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:json.dump(state,f);f.flush();os.fsync(f.fileno())
    os.replace(temp,STATE)

def main():
    try:config=credentials()
    except FileNotFoundError:config=None
    except Exception:print('C2 Telegram: secret configuration invalid.');return 1
    if config is None:print('C2 Telegram: not configured.');return 0
    if not SPOOL.is_dir() or not os.access(SPOOL,os.R_OK|os.W_OK|os.X_OK):print('C2 Telegram: alert spool unavailable.');return 1
    STATE.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    lock=os.open(STATE.with_suffix('.lock'),os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:os.close(lock);return 0
    try:
        now=int(time.time());hour=now//3600
        try:state=json.loads(STATE.read_text())
        except (OSError,ValueError):state={'hour':hour,'sent':0}
        if state.get('hour')!=hour:state.update(hour=hour,sent=0)
        state['delivered']={k:v for k,v in state.get('delivered',{}).items() if type(v) is int and now-v<15*86400};state.setdefault('wake_last_sent',{});state.setdefault('wake_open',{})
        context=wake_context();p=None;records=[];returns={};done=0;pending=0
        for path in sorted(SPOOL.glob('*.json')):
            if path.name.startswith('.'):continue
            try:
                info=path.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_size>2048:continue
                event=json.loads(path.read_text());message(event);records.append((path,info,event))
                if event.get('kind')=='wake' and 'worker_hash' in event and event['code']=='PC_BACK_ONLINE':returns[event['worker_hash']]=max(returns.get(event['worker_hash'],0),utc(event['at']))
            except Exception:pending+=1
        for path,info,event in records:
            try:
                event_id=event.get('id') if event.get('kind')=='wake' else None
                if event_id in state['delivered'] or now-info.st_mtime>7*86400:path.unlink();continue
                if event.get('kind')=='wake':
                    p=p or wake_policy();decision=wake_decision(event,context,state,now,p,returns)
                    if decision=='drop':path.unlink();continue
                    if decision=='wait':pending+=1;continue
                if state['sent']>=12:pending+=1;continue
                text=message(event)
                if event.get('kind')=='wake' and 'worker_hash' in event:
                    key=event['worker_hash']
                    # Reserve before an uncertain remote outcome: never repeat inside six hours.
                    if event['code']=='PC_WAKE_MISSED':state['wake_last_sent'][key]=now
                    else:state['wake_open'][key]=False
                    atomic_state(state)
                if not send(*config,text):print('C2 Telegram: delivery failed; retry pending.');return 1
                state['sent']+=1;done+=1
                if event_id:state['delivered'][event_id]=now
                if event.get('kind')=='wake' and event['code']=='PC_WAKE_MISSED':state['wake_open'][event['worker_hash']]=True
                atomic_state(state);path.unlink()
            except Exception:pending+=1
        print(json.dumps({'sent':done,'pending':pending}));return 0
    finally:fcntl.flock(lock,fcntl.LOCK_UN);os.close(lock)
if __name__=='__main__':sys.exit(main())
