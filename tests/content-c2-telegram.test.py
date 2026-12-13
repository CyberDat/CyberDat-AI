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
if __name__=='__main__':unittest.main()
