import importlib.util,pathlib,re,unittest
R=pathlib.Path(__file__).resolve().parents[1];s=importlib.util.spec_from_file_location('runtime',R/'ops/content-c2/image_runtime.py');M=importlib.util.module_from_spec(s);s.loader.exec_module(M)
class Tests(unittest.TestCase):
 def fixture(self):
  names=['claim','heartbeat','complete','fail','status','validate','illustrations/prepare','illustrations/commit','illustrations/status','illustrations/blob/fixture']
  return ''.join('location = /wp-json/cyberdat-content/v2/'+name+' {\n client_max_body_size 2m;\n fastcgi_param PHP_ADMIN_VALUE "open_basedir=/var/www/cyberdat-staging:/var/lib/cyberdat-staging:/etc/cyberdat-staging";\n}\n' for name in names)+'location /unrelated {\n fastcgi_param PHP_ADMIN_VALUE "open_basedir=/other";\n}\n'
 def test_exact_paths_and_unrelated_unchanged(self):
  out=M.render(self.fixture());route=''
  for line in out.splitlines():
   if line.startswith('location '):route=line
   if 'PHP_ADMIN_VALUE' not in line:continue
   if 'unrelated' in route:self.assertEqual(line.strip(),'fastcgi_param PHP_ADMIN_VALUE "open_basedir=/other";');continue
   paths=re.search('open_basedir=([^";]+)',line)[1].split(':');self.assertIn(M.ALERT,paths)
   for path in M.CODEC:self.assertEqual(path in paths,'/illustrations/' in route)
  self.assertEqual(out.count('client_max_body_size 2m;'),10)
 def test_idempotent(self):self.assertEqual(M.render(M.render(self.fixture())),M.render(self.fixture()))
 def test_missing_location_fails(self):
  with self.assertRaises(ValueError):M.render('')
 def test_spool_consistent_and_outside_private_ancestor(self):
  paths=['ops/content-c2/telegram_sender.py','ops/content-c2/canary_runner.py','ops/content-c2/cyberdat-content-c2-alerts.service','ops/content-c2/cyberdat-content-c2-canary.service','wp-content/plugins/cyberdat-content/includes/c2/guardrails.php']
  for path in paths:self.assertIn(M.ALERT,(R/path).read_text());self.assertNotIn('/var/lib/cyberdat-staging/content-c2/alerts',(R/path).read_text())
 def test_daily_canary_can_write_only_its_explicit_health_store(self):
  unit=(R/'ops/content-c2/cyberdat-content-c2-canary.service').read_text();paths=next(l.split('=',1)[1].split() for l in unit.splitlines() if l.startswith('ReadWritePaths='));self.assertIn('/var/lib/cyberdat-staging/content-c2/illustrations',paths);self.assertNotIn('/var/lib/cyberdat-staging',paths);self.assertNotIn('/var/www',paths)
if __name__=='__main__':unittest.main()
