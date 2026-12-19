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
class WakeTests(unittest.TestCase):
    def test_wake_text_and_dedup(self):
        event={'kind':'wake','id':'a'*64,'code':'PC_WAKE_MISSED','window':'06:30','at':'2026-12-14T05:50:00Z'}
        self.assertEqual(M.message(event),'ПК не проснулся в 06:30')
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d);spool=root/'spool';spool.mkdir();state=root/'state.json'
            with mock.patch.object(M,'credentials',return_value=('synthetic','123456')),mock.patch.object(M,'SPOOL',spool),mock.patch.object(M,'STATE',state),mock.patch.object(M,'send',return_value=True) as send,contextlib.redirect_stdout(io.StringIO()):
                for _ in range(2):
                    (spool/'wake.json').write_text(json.dumps(event));self.assertEqual(M.main(),0)
                self.assertEqual(send.call_count,1)
        event['code']='PC_BACK_ONLINE';self.assertIn('ПК снова на связи',M.message(event))
    def test_wake_injection_denied(self):
        event={'kind':'wake','id':'a'*64,'code':'PC_WAKE_MISSED','window':'06:30\nSECRET','at':'2026-12-14T05:50:00Z'}
        with self.assertRaises(ValueError):M.message(event)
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
