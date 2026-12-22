from unittest import mock
import contextlib,importlib.util,io,json,os,pathlib,tempfile,unittest,urllib.error
R=pathlib.Path(__file__).resolve().parents[1];spec=importlib.util.spec_from_file_location('sender',R/'ops/content-c2/telegram_sender.py');M=importlib.util.module_from_spec(spec);spec.loader.exec_module(M)
class Response:
    status=200
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def read(self,n):return b'{"ok":true}'
class Client:
    def open(self,request,timeout):
        self.request=request;self.timeout=timeout;return Response()
class Tests(unittest.TestCase):
    def test_blank_and_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'env';p.write_text('TELEGRAM_BOT_TOKEN=\nTELEGRAM_CHAT_ID=\n');p.chmod(0o600);self.assertIsNone(M.credentials(p));p.chmod(0o644)
            with self.assertRaises(ValueError):M.credentials(p)
    def test_only_fixed_keys_no_shell(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'env';p.write_text('OTHER=secret\n');p.chmod(0o600)
            with self.assertRaises(ValueError):M.credentials(p)
    def test_send_only(self):
        c=Client();token='123456:'+('s'*35);self.assertTrue(M.send(token,'123456','safe test',c));self.assertEqual(c.request.method,'POST');self.assertEqual(c.request.full_url,'https://api.telegram.org/bot'+token+'/sendMessage');self.assertEqual(set(json.loads(c.request.data)),{'chat_id','text','disable_web_page_preview'});self.assertEqual(c.timeout,10)
    def test_exception_never_disclosed(self):
        secret='123456:'+('s'*35)
        class Broken:
            def open(self,*a,**k):raise urllib.error.URLError(secret)
        out=io.StringIO()
        with contextlib.redirect_stdout(out),contextlib.redirect_stderr(out):self.assertFalse(M.send(secret,'123456','safe',Broken()))
        self.assertNotIn(secret,out.getvalue())
    def test_redirect_denied(self):self.assertIsNone(M.NoRedirect().redirect_request(None,None,None,None,None,None))
    def test_no_prose_or_credentials_in_alert(self):
        event={'job_id':14,'code':'INTERNAL_ERROR','build':'0'*40,'at':'2026-12-13T00:00:00Z'};self.assertIn('14',M.message(event));event['draft']='private'
        with self.assertRaises(ValueError):M.message(event)
    def test_secret_symlink_denied(self):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'env';p.write_text('');p.chmod(0o600);link=p.with_suffix('.link');link.symlink_to(p)
            with self.assertRaises(ValueError):M.credentials(link)
    def test_inaccessible_spool_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            out=io.StringIO()
            with mock.patch.object(M,'credentials',return_value=('synthetic','123456')),mock.patch.object(M,'SPOOL',pathlib.Path(d)/'missing'),contextlib.redirect_stdout(out):self.assertEqual(M.main(),1)
            self.assertIn('spool unavailable',out.getvalue());self.assertNotIn('synthetic',out.getvalue())
    def test_actual_spool_delivery_path_has_no_secret_in_state(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);spool=root/'spool';spool.mkdir();event={'job_id':14,'code':'IMAGE_SANITIZER_UNAVAILABLE','build':'0'*40,'at':'2026-12-13T00:00:00Z'};file=spool/'one.json';file.write_text(json.dumps(event));state=root/'private-state.json';out=io.StringIO();secret='synthetic-credential'
            with mock.patch.object(M,'credentials',return_value=(secret,'123456')),mock.patch.object(M,'SPOOL',spool),mock.patch.object(M,'STATE',state),mock.patch.object(M,'send',return_value=True) as deliver,contextlib.redirect_stdout(out):self.assertEqual(M.main(),0)
            deliver.assert_called_once();self.assertFalse(file.exists());self.assertEqual(json.loads(state.read_text())['sent'],1);self.assertNotIn(secret,state.read_text()+out.getvalue());self.assertEqual(state.stat().st_mode&0o777,0o600)
P=json.loads((R/'wp-content/plugins/cyberdat-content/resources/monitoring/wake-alert-policy.json').read_text());P.update(expected_contact_seconds=720,timezone='Europe/Berlin')
NOW=int(__import__('datetime').datetime.fromisoformat('2026-12-14T11:57:00+00:00').timestamp());KEY='b'*64
def event(code='PC_WAKE_MISSED'):
    return {'kind':'wake','id':('a' if code=='PC_WAKE_MISSED' else 'c')*64,'worker_hash':KEY,'code':code,'window':'12:30','window_start':'2026-12-14T11:30:00Z','at':'2026-12-14T11:57:00Z','last_seen':'2026-12-14T09:00:00Z','last_heartbeat':'2026-12-14T08:59:00Z','waiting':4}
def ctx():return {'created_at':NOW,'waiting':4,'workers':{KEY:{'enabled':True,'last_seen':NOW-10000,'last_heartbeat':NOW-10000,'lease_until':0}}}
class WakeTests(unittest.TestCase):
    def test_sleep_outside_window(self):
        c=ctx();c['created_at']=NOW+3600;self.assertEqual(M.wake_decision(event(),c,{},NOW+3600,P),'drop')
    def test_lease_silent(self):
        c=ctx();c['workers'][KEY]['lease_until']=NOW+180;self.assertEqual(M.wake_decision(event(),c,{},NOW,P),'drop')
    def test_fresh_heartbeat_silent(self):
        c=ctx();c['workers'][KEY]['last_seen']=NOW-30;self.assertEqual(M.wake_decision(event(),c,{},NOW,P),'drop')
    def test_recent_heartbeat_is_independently_liveness(self):
        c=ctx();c['workers'][KEY]['last_heartbeat']=NOW-30;self.assertEqual(M.wake_decision(event(),c,{},NOW,P),'drop')
    def test_morning_waits_for_existing_quiet_hours(self):
        e=event();e.update(window='06:30',window_start='2026-12-14T05:30:00Z',at='2026-12-14T05:57:00Z');morning=NOW-21600;c=ctx();c['created_at']=morning;c['workers'][KEY].update(last_seen=morning-7200,last_heartbeat=morning-7200);self.assertEqual(M.wake_decision(e,c,{},morning,P),'wait');c['created_at']=morning+180;self.assertEqual(M.wake_decision(e,c,{},morning+180,P),'send')
    def test_missed_once_and_six_hour_dedup(self):
        self.assertEqual(M.wake_decision(event(),ctx(),{},NOW,P),'send');self.assertEqual(M.wake_decision(event(),ctx(),{'wake_last_sent':{KEY:NOW-3600}},NOW,P),'wait')
        text=M.message(event());self.assertIn('12:30',text);self.assertIn('08:59:00Z',text);self.assertIn('Заданий ждёт: 4',text)
    def test_no_context_never_guesses_offline(self):self.assertEqual(M.wake_decision(event(),None,{},NOW,P),'wait')
    def test_queued_recovery_cancels_unsent_alarm(self):self.assertEqual(M.wake_decision(event(),ctx(),{},NOW,P,{KEY:NOW}),'drop')
    def test_recovery_requires_prior_alarm(self):self.assertEqual(M.wake_decision(event('PC_BACK_ONLINE'),ctx(),{},NOW,P),'drop')
    def test_real_infrastructure_error_not_hidden_by_sleep(self):self.assertEqual(M.wake_decision({'code':'CAPACITY_UNAVAILABLE'},None,{},NOW+3600,P),'send')
    def test_actual_sender_dedup_and_recovery(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);spool=root/'spool';spool.mkdir();state=root/'state.json'
            with mock.patch.object(M,'credentials',return_value=('synthetic','123456')),mock.patch.object(M,'SPOOL',spool),mock.patch.object(M,'STATE',state),mock.patch.object(M,'wake_policy',return_value=P),mock.patch.object(M,'wake_context',return_value=ctx()),mock.patch.object(M.time,'time',return_value=NOW),mock.patch.object(M,'send',return_value=True) as deliver,contextlib.redirect_stdout(io.StringIO()):
                for _ in range(2):(spool/'wake.json').write_text(json.dumps(event()));self.assertEqual(M.main(),0)
                self.assertEqual(deliver.call_count,1)
                (spool/'back.json').write_text(json.dumps(event('PC_BACK_ONLINE')));self.assertEqual(M.main(),0);self.assertEqual(deliver.call_count,2);self.assertEqual(deliver.call_args.args[2],'Воркер снова на связи.')
                (spool/'back.json').write_text(json.dumps(event('PC_BACK_ONLINE')));self.assertEqual(M.main(),0);self.assertEqual(deliver.call_count,2)
    def test_hour_reset_keeps_six_hour_reservation(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);spool=root/'spool';spool.mkdir();state=root/'state.json';state.write_text(json.dumps({'hour':NOW//3600-1,'sent':1,'wake_last_sent':{KEY:NOW-60},'wake_open':{KEY:True}}));(spool/'wake.json').write_text(json.dumps(event()))
            with mock.patch.object(M,'credentials',return_value=('synthetic','123456')),mock.patch.object(M,'SPOOL',spool),mock.patch.object(M,'STATE',state),mock.patch.object(M,'wake_policy',return_value=P),mock.patch.object(M,'wake_context',return_value=ctx()),mock.patch.object(M.time,'time',return_value=NOW),mock.patch.object(M,'send',return_value=True) as deliver,contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(M.main(),0);deliver.assert_not_called()
    def test_wake_injection_denied(self):
        e=event();e['window']='12:30\nSECRET'
        with self.assertRaises(ValueError):M.message(e)
spec=importlib.util.spec_from_file_location('summary_sender',R/'ops/content-c2/auto_summary_sender.py');S=importlib.util.module_from_spec(spec);spec.loader.exec_module(S)
class SummaryTests(unittest.TestCase):
    def test_counts_only_and_validation(self):
        summary={'kind':'import_summary','id':'a'*64,'date':'2026-12-19','created':6,'waiting':3}
        self.assertIn('Создано заданий: 6',S.message(summary))
        for bad in [dict(summary,created=True),dict(summary,waiting=-1),dict(summary,created=10001),dict(summary,token='synthetic'),dict(summary,date='2026-99-99')]:
            with self.assertRaises((ValueError,TypeError)):S.message(bad)
    def test_summary_retry_uses_daily_id(self):
        event={'kind':'import_summary','id':'b'*64,'date':'2026-12-19','created':6,'waiting':3}
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);spool=root/'spool';spool.mkdir();state=root/'state.json'
            with mock.patch.object(S,'credentials',return_value=('synthetic','123456')),mock.patch.object(S,'SPOOL',spool),mock.patch.object(S,'STATE',state),mock.patch.object(S,'send',return_value=True) as deliver,contextlib.redirect_stdout(io.StringIO()):
                for _ in range(2):
                    (spool/'summary.json').write_text(json.dumps(event));self.assertEqual(S.main(),0)
                self.assertEqual(deliver.call_count,1)
if __name__=='__main__':unittest.main()
