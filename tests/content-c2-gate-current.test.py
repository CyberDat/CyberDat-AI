"""No network: execute old/new PHP conditions, including an optional private copy of the real gate."""
import importlib.util,json,pathlib,subprocess,tempfile
R=pathlib.Path(__file__).resolve().parents[1]
def run(current=None):
 spec=importlib.util.spec_from_file_location('egress_current',R/'deploy/c2-import-coverage/egress_patch.py');g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)
 enrich="PHP_SAPI === 'cli' && defined('WP_CLI') && WP_CLI && !(defined('DOING_CRON') && DOING_CRON) && class_exists('WP_CLI', false) && in_array(WP_CLI::get_runner()->arguments, "+g.GATE.NEW_COMMAND.split('in_array(WP_CLI::get_runner()->arguments, ',1)[1]+" && ($args['cyberdat_c2_enrichment'] ?? false) === true"
 synthetic="<?php\n$enrich = "+enrich+";\n    $c2caller = false;\n$c2allowed = $enrich && $c2caller && is_array($u) && ($u['scheme'] ?? '') === 'https' && !isset($u['user']) && !isset($u['pass']) && !isset($u['query']) && !isset($u['fragment']) && (!isset($u['port']) || $u['port'] === 443) "+g.CURRENT_HOSTS+";\n    // Owner-approved C2 branding\n"
 old=pathlib.Path(current).read_text() if current else synthetic;new=g.patch(old)
 assert old.count(g.CURRENT_HOSTS)==1 and new.count(g.CURRENT_HOSTS[3:])==1
 assert new==old.replace(g.CURRENT_HOSTS,g.clause(),1),'bytes outside one condition changed'
 # A gate opened with the registry of the last release gets the new addresses and nothing else; an unknown list is not touched.
 registry,full=g.addresses,g.addresses();added={('www.unrealircd.org','/index/news'),('httpd.apache.org','/security/json/'),('github.com','/php/php-src/security/advisories/')}
 assert all(p in full[h] for h,p in added)
 g.addresses=lambda:{h:k for h,ps in full.items() if (k:=[p for p in ps if (h,p) not in added])};earlier=g.patch(old);g.addresses=registry
 assert earlier!=new and g.patch(earlier)==new,'the older gate becomes the gate of today'
 for damaged,why in [(new,'ALREADY_PATCHED'),(earlier.replace("'zammad.com' => ['","'zammad.com' => ['/private/', '"),'GATE_HAS_OTHER_ADDRESSES'),(earlier.replace("static fn($prefix) => $path === '/robots.txt'","static fn($prefix) => true"),'STAGING_SAFETY_BASE_DRIFT'),(earlier.replace("'zammad.com' => [","'zammad.com' => $x + ["),'STAGING_SAFETY_BASE_DRIFT')]:
  assert damaged!=earlier
  try:g.patch(damaged);raise SystemExit('accepted: '+why)
  except ValueError as e:assert str(e).startswith(why),(str(e),why)
 cases=[];old_count=0
 paths=['/robots.txt','/','/other','/sa-core-2026-019','/sa-contrib-2026-001/','/sa-core-2026-019/extra','/sa-core-2026-019%2f','/sa-core-2026-019/../x','/sa-core-2026-019/./x','/sa-core-2026-019\\x','/support/security-advisories/x','/security/x','/s/article/x','/advisories/x','/cvrf/v3.0/updates/CVE-2026-139934','/cvrf/v3.0/cvrf/2026-Dec','/cvrf/v3.0/updates/other','/cvrf/v3.0/cvrf/2026-Bad']
 for host in g.OLD_HOSTS:
  for path in paths:cases.append({'url':'https://'+host+path,'kind':'old'});old_count+=1
 assert old_count>=20
 for host,prefixes in g.addresses().items():
  assert host not in g.OLD_HOSTS
  for prefix in prefixes:
   path=prefix+'synthetic';cases.append({'url':'https://'+host+path,'want':True})
   for bad in [path+'/%2e',path+'/../x',path+'/./x',path+'\\x']:cases.append({'url':'https://'+host+bad,'want':False})
  cases.append({'url':'https://'+host+'/robots.txt','want':True})
  outside='/not-an-approved-area/'
  if not any(outside.startswith(p) for p in prefixes):cases.append({'url':'https://'+host+outside,'want':False})
 publishers=json.loads((R/'schemas/content-agent-c2/v2.5/investigation-policy.json').read_text())['publishers']
 for p in publishers:
  for url in [p['feed'],p['article_prefix']+'synthetic']:
   host=url.split('/')[2]
   if host not in g.OLD_HOSTS:cases.append({'url':url,'want':True})
  host=p['article_prefix'].split('/')[2];outside='https://'+host+'/not-an-approved-area/'
  prefixes=g.addresses().get(host,[])+[q['article_prefix'].split(host,1)[-1] for q in publishers if q['article_prefix'].split('/')[2]==host]
  if host not in g.OLD_HOSTS and not any(outside.split(host,1)[1].startswith(pf) for pf in prefixes):cases.append({'url':outside,'want':False})
 for host in ['evil.example','classic.drupal.org.evil.example','github.com.evil.example']:
  cases.append({'url':'https://'+host+'/robots.txt','want':False})
 base='https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/1xxx/CVE-2026-1000.json'
 for cmd in [['cyberdat-content','c2','enrich'],['cyberdat-content','c2','auto','tick'],['cyberdat-content','c2','auto','assess']]:cases.append({'url':base,'command':cmd,'want':True})
 for opts in [{'tag':False},{'caller':False},{'method':'POST'},{'command':['cyberdat-content','c2','auto','inspect']}]:cases.append({'url':base,'want':False,**opts})
 for url in [base.replace('https:','http:'),base+'?x=1',base+'#x',base.replace('https://','https://user:pass@'),base.replace('.com/','.com:444/')]:cases.append({'url':url,'want':False})
 def expressions(text):return [text.split('$enrich = ',1)[1].split(';\n    $c2caller',1)[0],text.split('$c2allowed = ',1)[1].split(';\n    // Owner-approved C2 branding',1)[0]]
 with tempfile.TemporaryDirectory() as tmp:
  t=pathlib.Path(tmp)
  for name,text in [('before',old),('after',new)]:
   f=t/(name+'.php');f.write_text(text);subprocess.run(['php','-l',str(f)],check=True,capture_output=True)
  harness=t/'ask.php';harness.write_text('''<?php define('WP_CLI',true);define('DOING_CRON',getenv('TEST_CRON')==='1');class WP_CLI{public static $arguments;static function get_runner(){return (object)['arguments'=>self::$arguments];}}function get_option($k,$d){return $GLOBALS['options']??$d;}$in=json_decode(stream_get_contents(STDIN),true);$GLOBALS['options']=$in['option']??'';$out=[];foreach($in['cases'] as $c){$u=parse_url($c['url']);$host=$u['host']??'';$path=$u['path']??'/';$args=['cyberdat_c2_enrichment'=>$c['tag']??true,'method'=>$c['method']??'GET'];WP_CLI::$arguments=$c['command']??['cyberdat-content','c2','auto','assess'];$enrich=eval('return '.$in['enrich'].';');$c2caller=$c['caller']??true;$out[]=eval('return '.$in['condition'].';');}echo json_encode($out);''')
  def ask(text,rows,option=None,cron=False):
   import os
   e,c=expressions(text);r=subprocess.run(['php',str(harness)],input=json.dumps({'enrich':e,'condition':c,'cases':rows,'option':option}),text=True,capture_output=True,check=True,env={**os.environ,'TEST_CRON':'1' if cron else '0'});return json.loads(r.stdout)
  before,after=ask(old,cases),ask(new,cases)
  assert before[:old_count]==after[:old_count],'old host permission changed'
  for c,v in zip(cases,after):
   if 'want' in c:assert v==c['want'],(c,v)
  assert all(not a or b for a,b in zip(before,after)),'old permitted URL closed'
  hostile=json.dumps({'publishers':[{'feed':'https://classic.drupal.org/other','article_prefix':'https://classic.drupal.org/'},{'feed':'https://api.msrc.microsoft.com/other','article_prefix':'https://api.msrc.microsoft.com/'}]})
  assert ask(old,cases[:old_count],hostile)==ask(new,cases[:old_count],hostile),'publisher option widened an old host'
  assert ask(new,[{'url':base}],cron=True)==[False],'cron accepted'
 print(json.dumps({'status':'PASS','gate_cases':len(cases),'old_host_parity':old_count,'publishers':len(publishers),'outside_condition':'byte-identical','php_lint':'PASS','real_gate':bool(current)}))
if __name__=='__main__':
 import sys
 run(sys.argv[1] if len(sys.argv)>1 else None)
