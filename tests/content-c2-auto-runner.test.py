import pathlib,sys,json,stat
R=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(R/'ops/content-c2'));import auto_runner as m
P=json.loads((R/'wp-content/plugins/cyberdat-content/resources/c2/identity/alerts.json').read_text());checks=[]
def check(id,value):
 if not value:raise AssertionError(id)
 checks.append(id)
raw,code,error=m.execute([sys.executable,'-c','print("{\\"enabled\\":true,\\"created\\":[]}")'],{},seconds=2);check('bounded-command',code==0 and error is None and m.outcome(raw,code,error,P,(None,None))[0]=='healthy')
raw,code,error=m.execute([sys.executable,'-c','import time;time.sleep(2)'],{},seconds=.03);check('timeout-safe-code',error=='AUTO_IMPORT_TIMEOUT' and m.outcome(raw,code,error,P,(68390,None))[1][0]['research_id']==68390)
raw,code,error=m.execute([sys.executable,'-c','print("x"*5000)'],{},seconds=2,max_bytes=1000);check('stdout-cap',error=='AUTO_IMPORT_OUTPUT_TOO_LARGE')
check('stderr-not-part-of-diagnostics',m.outcome(b'not JSON',1,None,P,(None,None))[1][0]['code']=='AUTO_IMPORT_JSON_INVALID')
check('exit-without-error-envelope',m.outcome(b'{}',1,None,P,(17,None))[1][0]['code']=='AUTO_IMPORT_PROCESS_EXIT')
check('off-neutral',m.outcome(b'{"enabled":false,"created":[]}',0,None,P,(None,None))[0]=='skipped')
check('busy-lock-is-neutral',m.outcome(b'{"enabled":true,"created":[],"busy":true,"system_errors":[]}',0,None,P,(None,None))[0]=='skipped')
check('busy-cannot-mask-real-failure',m.outcome(b'{"busy":true,"system_errors":[{"code":"CAPACITY_UNAVAILABLE","research_id":null,"job_id":null}]}',1,None,P,(None,None))[0]=='failed')
check('typed-pid-context',m.outcome(b'{"system_errors":[{"code":"PID_NODE_UNAVAILABLE","research_id":68391,"job_id":null}]}',1,None,P,(None,None))[1][0]['research_id']==68391)
check('unknown-code-not-forwarded',m.outcome(b'{"system_errors":[{"code":"secret arbitrary text","research_id":1,"job_id":null}]}',1,None,P,(1,None))[1][0]['code']=='AUTO_IMPORT_JSON_INVALID')
check('invalid-created-type',m.outcome(b'{"created":"bad"}',0,None,P,(None,None))[0]=='failed')
class FakePath:
 def __init__(self,sha,uid=0):self.sha=sha;self.uid=uid
 def lstat(self):return type('Info',(),{'st_mode':stat.S_IFREG|0o644,'st_uid':self.uid,'st_size':100})()
 def read_text(self):return json.dumps({'commit':self.sha})
check('real-commit-metadata',m.build(FakePath('b'*40))=='b'*40)
for path in [FakePath('0'*40),FakePath('invalid'),FakePath('b'*40,1001)]:
 bad=False
 try:m.build(path)
 except ValueError:bad=True
 check('bad-build-'+str(len(checks)),bad)
print(json.dumps({'status':'PASS','auto_runner_checks':len(checks)}))
