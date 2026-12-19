import pathlib,sys,json,datetime,copy
R=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(R/'ops/content-c2'));import auto_ops as m
P=json.loads((R/'wp-content/plugins/cyberdat-content/resources/c2/identity/alerts.json').read_text());n=int(datetime.datetime(2026,12,19,12,tzinfo=datetime.timezone.utc).timestamp());checks=[]
def check(id,ok):
 if not ok:raise AssertionError(id)
 checks.append(id)
def event(t,outcome='failed',code='PID_NODE_UNAVAILABLE',research=68390,action='tick'):
 return {'schema':'c2-auto-cycle/1','id':__import__('hashlib').sha256(str((t,outcome,code,research,action)).encode()).hexdigest(),'action':action,'at':t,'build':'b'*40,'outcome':outcome,'errors':[{'code':code,'research_id':research,'job_id':None}] if outcome=='failed' else []}
s=m.advance({},event(n),n,P);todo=m.pending(s,n,P);check('first-failure',len(todo)==1);text=m.message(todo[0],P);check('context-reason-real-build','68390' in text and 'не создано' in text and 'PID_NODE_UNAVAILABLE' in text and 'b'*40 in text and 'Job: 0' not in text)
s=m.reserve(s,todo[0],n);s=m.delivered(s,todo[0],n);s=m.advance(s,event(n+60,research=68391),n+60,P);check('same-failure-other-research-dedup',not m.pending(s,n+60,P));check('six-hour-boundary',not m.pending(s,n+21599,P) and len(m.pending(s,n+21600,P))==1)
s=m.advance(s,event(n+120,'healthy',action='summary'),n+120,P);check('unrelated-success-no-recovery',s['incidents']['PID_NODE_UNAVAILABLE']['open'])
s=m.advance(s,event(n+180,'healthy'),n+180,P);todo=m.pending(s,n+180,P);check('healthy-recovery',len(todo)==1 and todo[0]['kind']=='recovered' and 'восстановлено' in m.message(todo[0],P));s=m.reserve(s,todo[0],n+180);s=m.delivered(s,todo[0],n+180);check('one-recovery',not m.pending(s,n+240,P))
s=m.advance(s,event(n+300),n+300,P);check('reopened-identical-still-six-hour-window',not m.pending(s,n+300,P))
for utc,expected in [(datetime.datetime(2026,12,19,22,0,tzinfo=datetime.timezone.utc),True),(datetime.datetime(2026,12,20,5,59,tzinfo=datetime.timezone.utc),True),(datetime.datetime(2026,12,20,6,0,tzinfo=datetime.timezone.utc),False),(datetime.datetime(2026,7,1,21,0,tzinfo=datetime.timezone.utc),True),(datetime.datetime(2026,7,2,5,0,tzinfo=datetime.timezone.utc),False)]:check('quiet-'+utc.isoformat(),m.quiet(int(utc.timestamp()),P)==expected)
night=int(datetime.datetime(2026,12,19,22,5,tzinfo=datetime.timezone.utc).timestamp());s=m.advance({},event(night),night,P);check('night-failure-held',not m.pending(s,night,P));s=m.advance(s,event(night+60,'healthy'),night+60,P);check('unnotified-recovery-closed-silently',not m.pending(s,night+8*3600,P))
s=m.advance({},event(n),n,P);intention=m.pending(s,n,P)[0];s=m.reserve(s,intention,n);check('uncertain-send-cannot-spam',not m.pending(s,n+1,P))
s=m.advance(s,event(n+1,'skipped'),n+1,P);check('off-does-not-claim-recovery',s['incidents']['PID_NODE_UNAVAILABLE']['open'])
s=m.advance({},event(n),n,P);again=m.advance(s,event(n),n+1,P);check('duplicate-cycle-idempotent',again==s)
for change in [{'build':'0'*40},{'errors':[{'code':'SECRET_TOKEN=example','research_id':1,'job_id':None}]},{'errors':[{'code':'PID_NODE_UNAVAILABLE','research_id':True,'job_id':None}]},{'extra':'ignored?'}]:
 x=event(n);x.update(change);bad=False
 try:m.advance({},x,n,P)
 except ValueError:bad=True
 check('invalid-event-'+str(len(checks)),bad)
check('no-raw-exception-field',all(x not in text for x in ['Bearer','password=','evidence snapshot']))
print(json.dumps({'status':'PASS','auto_ops_checks':len(checks)}))
