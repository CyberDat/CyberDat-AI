#!/usr/bin/env python3
"""Bounded daily synthetic VPS acceptance. Never invokes a model or the owner's worker."""
import datetime,hashlib,json,os,pathlib,ssl,subprocess,sys,urllib.error,urllib.request
ROOT=pathlib.Path('/var/lib/cyberdat-staging/content-c2')
def atomic(path,data,mode=0o660):
    tmp=path.with_suffix('.tmp');fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,mode)
    with os.fdopen(fd,'w') as f:json.dump(data,f);f.flush();os.fsync(f.fileno())
    os.replace(tmp,path)
def main():
    now=datetime.datetime.now(datetime.timezone.utc);result={'status':'FAIL','synthetic':True,'code':'CANARY_FAILURE','at':now.isoformat(),'publication':False}
    try:
        command=['/usr/bin/php','/usr/local/libexec/cyberdat-c2/wp-cli.phar','--path=/var/www/cyberdat-staging/public','--user=cyberdat_staging_admin','--quiet','cyberdat-content','c2','canary']
        run=subprocess.run(command,capture_output=True,timeout=90,env={**os.environ,'WP_CLI_DISABLE_AUTO_CHECK_UPDATE':'1'})
        if run.returncode!=0 or len(run.stdout)>16384:raise ValueError('CANARY_FAILURE')
        result=json.loads(run.stdout);assert result['status']=='PASS' and result['synthetic'] is True and result['publication'] is False
        context=ssl.create_default_context();context.minimum_version=ssl.TLSVersion.TLSv1_2
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*a,**k):return None
        client=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context),NoRedirect())
        request=urllib.request.Request('https://staging.cyberdat.eu/wp-json/cyberdat-content/v2/status',data=b'{}',headers={'Content-Type':'application/json'},method='POST')
        try:client.open(request,timeout=10);raise ValueError('UNAUTHENTICATED_ACCESS')
        except urllib.error.HTTPError as error:
            if error.code!=401:raise ValueError('HTTPS_HEALTH_FAILURE')
        result['https_without_credentials']=401
        result['authenticated_transport']='in_process_API_boundary'
    except Exception:
        result={'status':'FAIL','synthetic':True,'code':'CANARY_FAILURE','at':now.isoformat(),'publication':False}
        event={'job_id':0,'code':'CANARY_FAILURE','build':'0'*40,'at':now.strftime('%Y-%m-%dT%H:%M:%SZ')}
        key=hashlib.sha256(('canary:'+now.date().isoformat()).encode()).hexdigest()
        atomic(pathlib.Path('/var/lib/cyberdat-c2-alerts')/(key+'.json'),event)
    folder=ROOT/'canary';atomic(folder/'latest.json',result);atomic(folder/(now.date().isoformat()+'.json'),result)
    for path in sorted(folder.glob('????-??-??.json'))[:-30]:path.unlink()
    print(json.dumps({k:result[k] for k in ['status','synthetic','publication']}));return 0 if result['status']=='PASS' else 1
if __name__=='__main__':sys.exit(main())
