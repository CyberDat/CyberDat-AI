#!/usr/bin/env python3
"""Send-only C2 notifier. Credentials are read exclusively from the fixed protected file."""
import datetime, hashlib, json, os, pathlib, re, ssl, stat, sys, time, urllib.error, urllib.request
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

def message(event):
    if event.get('kind') == 'import_summary':
        if set(event)!={'kind','id','date','created','waiting'} or not re.fullmatch(r'[a-f0-9]{64}',event.get('id','')) or not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}',event.get('date','')) or any(type(event[k]) is not int or not 0<=event[k]<=10000 for k in ('created','waiting')):raise ValueError('ALERT_FORMAT')
        datetime.date.fromisoformat(event['date'])
        return f"CyberDat C2 · {event['date']}\nСоздано заданий: {event['created']}\nЧерновиков ждут утверждения: {event['waiting']}\nhttps://staging.cyberdat.eu/wp-admin/admin.php?page=cyberdat-content"
    if event.get('kind') == 'wake':
        if set(event)!={'kind','id','code','window','at'} or not re.fullmatch(r'[a-f0-9]{64}',event.get('id','')) or event.get('code') not in ('PC_WAKE_MISSED','PC_BACK_ONLINE') or not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]',event.get('window','')) or not re.fullmatch(r'[0-9TZ:.-]{20,30}',event.get('at','')):raise ValueError('ALERT_FORMAT')
        return ('ПК не проснулся в '+event['window']) if event['code']=='PC_WAKE_MISSED' else ('ПК снова на связи (окно '+event['window']+')')
    if set(event)!={'job_id','code','build','at'} or type(event['job_id']) is not int or event['job_id']<0 or not re.fullmatch(r'[A-Z_]{1,40}',event['code']) or not re.fullmatch(r'[a-f0-9]{40}',event['build']) or not re.fullmatch(r'[0-9TZ:.-]{20,30}',event['at']):raise ValueError('ALERT_FORMAT')
    return f"CyberDat VPS C2: {event['code']}\nJob: {event['job_id']}\nUTC: {event['at']}\nBuild: {event['build']}"

def main():
    try:config=credentials()
    except FileNotFoundError:config=None
    except Exception:print('C2 Telegram: secret configuration invalid.');return 1
    if config is None:print('C2 Telegram: not configured.');return 0
    hour=int(time.time())//3600
    try:state=json.loads(STATE.read_text())
    except (OSError,ValueError):state={'hour':hour,'sent':0}
    if state.get('hour')!=hour:state={'hour':hour,'sent':0,'delivered':state.get('delivered',{})}
    state['delivered']={k:v for k,v in state.get('delivered',{}).items() if type(v) is int and time.time()-v<15*86400}
    try:spool_ready=SPOOL.is_dir() and os.access(SPOOL,os.R_OK|os.W_OK|os.X_OK)
    except OSError:spool_ready=False
    if not spool_ready:print('C2 Telegram: alert spool unavailable.');return 1
    done=0;pending=0
    for path in sorted(SPOOL.glob('*.json')):
        try:
            info=path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_size>2048:continue
            event=json.loads(path.read_text());text=message(event)
            event_id=event.get('id') if event.get('kind') in ('wake','import_summary') else None
            if event_id in state['delivered']:path.unlink();continue
            if time.time()-info.st_mtime>7*86400:path.unlink();continue
            if state['sent']>=12:pending+=1;continue
            if not send(*config,text):print('C2 Telegram: delivery failed; retry pending.');return 1
            state['sent']+=1;done+=1
            if event_id:state['delivered'][event_id]=int(time.time())
            STATE.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            temp=STATE.with_suffix('.tmp');fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
            with os.fdopen(fd,'w') as f:json.dump(state,f);f.flush();os.fsync(f.fileno())
            os.replace(temp,STATE);path.unlink()
        except Exception:pending+=1
    print(json.dumps({'sent':done,'pending':pending}));return 0
if __name__=='__main__':sys.exit(main())
