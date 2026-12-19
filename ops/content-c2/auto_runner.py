#!/usr/bin/env python3
"""Bounded staging-only C2 tick. Admin WP-CLI boundary; never logs evidence or credentials."""
import datetime,hashlib,json,os,pathlib,subprocess,sys,tempfile

def main():
    action=sys.argv[1] if len(sys.argv)==2 else ''
    if action not in ('tick','summary'):return 2
    command=['/usr/bin/php','/usr/local/libexec/cyberdat-c2/wp-cli.phar','--path=/var/www/cyberdat-staging/public','--user=cyberdat_staging_admin','--quiet','cyberdat-content','c2','auto',action]
    try:
        result=subprocess.run(command,capture_output=True,timeout=290,env={**os.environ,'WP_CLI_DISABLE_AUTO_CHECK_UPDATE':'1'})
        if result.returncode or len(result.stdout)>200000:raise ValueError('AUTO_IMPORT_FAILURE')
        data=json.loads(result.stdout)
        print(json.dumps({'status':'PASS','action':action,'enabled':data.get('enabled',True),'created':len(data.get('created',[])) if isinstance(data.get('created'),list) else 0}))
        return 0
    except Exception:
        now=datetime.datetime.now(datetime.timezone.utc)
        event={'job_id':0,'code':'AUTO_IMPORT_FAILURE','build':'0'*40,'at':now.strftime('%Y-%m-%dT%H:%M:%SZ')}
        key=hashlib.sha256(('auto-import:'+action+':'+now.date().isoformat()).encode()).hexdigest()
        try:
            folder=pathlib.Path('/var/lib/cyberdat-c2-alerts');path=folder/(key+'.json')
            if not path.exists():
                fd,temp=tempfile.mkstemp(prefix='.auto-failure-',dir=folder)
                try:
                    os.fchmod(fd,0o660)
                    with os.fdopen(fd,'w') as f:json.dump(event,f);f.flush();os.fsync(f.fileno())
                    os.link(temp,path)
                finally:os.unlink(temp)
        except OSError:pass
        print(json.dumps({'status':'FAIL','code':'AUTO_IMPORT_FAILURE','action':action}));return 1
if __name__=='__main__':sys.exit(main())
