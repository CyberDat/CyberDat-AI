"""Pure, bounded import incident state machine. No secrets, network or model data."""
import datetime,hashlib,json,pathlib,re
from zoneinfo import ZoneInfo
POLICY=pathlib.Path('/var/www/cyberdat-staging/public/wp-content/plugins/cyberdat-content/resources/c2/identity/alerts.json')
def policy():return json.loads(POLICY.read_text())
def quiet(now,p):
 clock=datetime.datetime.fromtimestamp(now,ZoneInfo(p['timezone'])).strftime('%H:%M')
 return clock>=p['quiet_start'] or clock<p['quiet_end']
def valid_error(e,p):
 return isinstance(e,dict) and set(e)=={'code','research_id','job_id'} and e['code'] in p['messages'] and all(e[k] is None or type(e[k]) is int and 0<e[k]<=9007199254740991 for k in ['research_id','job_id'])
def validate(event,p):
 if not isinstance(event,dict) or set(event)!={'schema','id','action','at','build','outcome','errors'} or event['schema']!='c2-auto-cycle/1' or not re.fullmatch('[a-f0-9]{64}',event.get('id','')) or event['action'] not in ['tick','summary'] or type(event['at']) is not int or not re.fullmatch('[a-f0-9]{40}',event.get('build','')) or event['build']=='0'*40 or event['outcome'] not in ['healthy','failed','skipped'] or not isinstance(event['errors'],list) or len(event['errors'])>32 or any(not valid_error(e,p) for e in event['errors']):raise ValueError('ALERT_FORMAT')
 if (event['outcome']=='failed') != bool(event['errors']):raise ValueError('ALERT_FORMAT')
 return event

def advance(state,event,now,p):
 """Consume one authenticated local cycle result; enqueue delivery intentions, never send here."""
 validate(event,p);state=json.loads(json.dumps(state));state.setdefault('incidents',{});state.setdefault('seen',{});state.setdefault('last_cycle',{})
 if event['at']>now+120 or event['at']<now-7*86400:return state
 if event['id'] in state['seen']:return state
 state['seen']={k:t for k,t in state['seen'].items() if now-t<7*86400};state['seen'][event['id']]=now
 last=state['last_cycle'].get(event['action'],0)
 if event['at']<last:return state
 state['last_cycle'][event['action']]=event['at']
 if event['outcome']=='skipped':return state
 if event['outcome']=='healthy':
  for x in state['incidents'].values():
   if event['action'] in x.get('active_actions',x['actions']) and x['open']:
    x['active_actions']=[a for a in x.get('active_actions',x['actions']) if a!=event['action']]
    if not x['active_actions']:
     x['open']=False;x['recovered_at']=event['at'];x['build']=event['build'];x['recovery_pending']=x.get('notified',False)
 else:
  for e in event['errors']:
   # Same root cause across Research IDs is one incident, not one notification per card.
   key=e['code'];x=state['incidents'].setdefault(key,{'code':key,'open':True,'first_at':event['at'],'last_at':event['at'],'last_sent':None,'actions':[],'active_actions':[],'notified':False,'research_id':None,'job_id':None,'build':event['build'],'occurrences':0,'recovery_pending':False})
   x.update(open=True,last_at=event['at'],build=event['build'],research_id=e['research_id'],job_id=e['job_id'],recovery_pending=False);x['occurrences']+=1
   if event['action'] not in x['actions']:x['actions'].append(event['action'])
   x.setdefault('active_actions',[])
   if event['action'] not in x['active_actions']:x['active_actions'].append(event['action'])
 if len(state['incidents'])>64:raise ValueError('ALERT_STATE_CAPACITY')
 return state

def pending(state,now,p):
 if quiet(now,p):return []
 out=[]
 for key,x in sorted(state.get('incidents',{}).items()):
  if x['open'] and (x.get('last_sent') is None or now-x['last_sent']>=p['repeat_seconds']):out.append({'key':key,'kind':'failure','incident':x})
  elif not x['open'] and x.get('recovery_pending'):out.append({'key':key,'kind':'recovered','incident':x})
 return out

def reserve(state,intention,now):
 # Persist before sendMessage: an uncertain remote outcome cannot cause a second send inside 6h.
 x=state['incidents'][intention['key']]
 if intention['kind']=='failure':x['last_sent']=now
 else:x['recovery_pending']=False
 return state

def delivered(state,intention,now):
 state['incidents'][intention['key']]['notified']=intention['kind']=='failure'
 return state

def message(intention,p):
 x=intention['incident'];code=x['code'];heading='⚠️ CyberDat VPS: '+code if intention['kind']=='failure' else '✅ CyberDat VPS: восстановлено · '+code
 description=p['messages'][code] if intention['kind']=='failure' else 'Штатный цикл снова прошёл проверки.'
 research='Research: '+str(x['research_id']) if x.get('research_id') else 'Research: до выбора элемента / весь цикл'
 job='Задание: '+str(x['job_id']) if x.get('job_id') else 'Задание: не создано'
 stamp=x['last_at'] if intention['kind']=='failure' else x['recovered_at']
 return '\n'.join([heading,description,research,job,'UTC: '+datetime.datetime.fromtimestamp(stamp,datetime.timezone.utc).isoformat(),'Build: '+x['build']])
