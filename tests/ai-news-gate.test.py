"""The network gate after gate_patch.py: AI News reads its sources and nothing else, Cybersecurity is as before. No network; the
conditions are run by PHP on a synthetic gate, or on a private copy of the real one: ai-news-gate.test.py [GATE.php]"""
import importlib.util,json,pathlib,subprocess,sys,tempfile
R=pathlib.Path(__file__).resolve().parents[1]
def load(name,path):spec=importlib.util.spec_from_file_location(name,R/path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
A=load('gate_patch','deploy/ai-news-full/gate_patch.py');E=A.EGRESS;OLD=E.CURRENT_HOSTS
synthetic="<?php\n$enrich = PHP_SAPI === 'cli' && defined('WP_CLI') && WP_CLI && !(defined('DOING_CRON') && DOING_CRON) && class_exists('WP_CLI', false) "+E.GATE.NEW_COMMAND+" && ($args['cyberdat_c2_enrichment'] ?? false) === true;\n    $c2caller = $enrich && $caller;\n$c2allowed = $enrich && $c2caller && is_array($u) && ($u['scheme'] ?? '') === 'https' && !isset($u['user']) && !isset($u['pass']) && !isset($u['query']) && !isset($u['fragment']) && (!isset($u['port']) || $u['port'] === 443) "+OLD+";\n    // Owner-approved C2 branding\n"
real=pathlib.Path(sys.argv[1]).read_text() if len(sys.argv)>1 else None;old=real or synthetic
new,done=A.patch(old);assert done and A.patch(new)==(new,[]),'a second run changes nothing'
# Only the known places changed: taken out again, the file is the one the vendor patch alone would give.
plain=E.patch(old) if 'c2-source-domains/5' not in old else old
assert new.replace(A.block(),'',1).replace(''.join('\n            %s,'%c for c in A.COMMANDS),'',1)==plain,'bytes outside the two places changed'
older=new.replace("'vllm.ai' => ['=/blog', '/blog/'],","'vllm.ai' => ['=/blog'],");assert older!=new and A.patch(older)==(new,['the addresses of AI News']),'an older list becomes the list of today'
for bad in [old.replace("'cyberdat-content', 'c2', 'enrich'","'other'"),old.replace('// Owner-approved C2 branding','// other'),old+old,new.replace(A.TAIL,''),old.replace('trust.barracuda.com','other.example',1)]:
 try:A.patch(bad);raise SystemExit('an unknown gate was accepted')
 except ValueError:pass
AI,CHECK,C2=['cyberdat-content','ai-collect'],['cyberdat-content','ai-check-sources'],['cyberdat-content','c2','auto','assess'];cases=[]
def case(url,want,**o):cases.append({'url':url,'want':want,'command':AI,**o})
src=json.loads((R/'wp-content/plugins/cyberdat-content/resources/ainews/sources.json').read_text(encoding='utf-8'))['sources']
for s in src:
 host=s['url'].split('/')[2];case(s['url'],True);case(s['url'],True,command=CHECK);case('https://'+host+'/robots.txt',True)
 if s.get('text','page')=='page' and s['kind']!='github':
  for p in s['prefix']:
   case(p+'synthetic',True);case('https://'+p.split('/')[2]+'/robots.txt',True)
   for bad in ['a/../b','a/./b','a%2e','a\\b','a?x=1','a#x']:case(p+bad,False)
 for o in [{'tag':False},{'caller':False},{'method':'POST'},{'command':['cyberdat-content','ai-status']},{'command':['cyberdat-content','ai-collect','x']}]:case(s['url'],False,**o)
 case(s['url'].replace('https:','http:'),False);case(s['url'].replace('https://','https://u:p@'),False);case(s['url'].replace(host,host+':444'),False);case(s['url'].replace(host,host+'.evil.example'),False)
for u in ['https://openai.com/robots.txt','https://www.anthropic.com/news','https://github.com/ollama/ollama/releases','https://api.github.com/repos/other/x/releases','https://huggingface.co/api/models?author=Other','https://huggingface.co/api/models','https://cloud.google.com/other','https://msrc.microsoft.com/x','https://www.fortiguard.com/psirt/FG-IR-26-280','https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/1xxx/CVE-2026-1000.json']:case(u,False)
c2=[{'url':u,'command':C2} for u in [s['url'] for s in src]+['https://msrc.microsoft.com/x','https://msrc.microsoft.com/robots.txt','https://www.fortiguard.com/psirt/FG-IR-26-280','https://www.mitel.com/support/security-advisories/x','https://github.com/php/php-src/security/advisories/GHSA-1','https://unit42.paloaltonetworks.com/feed/']]
def expressions(text):return text.split('$enrich = ',1)[1].join(['$enrich = ','']).split('\n    // Owner-approved C2 branding',1)[0]
def ask(text,rows):
 body=expressions(text)
 if real:body=body.split(';\n    $c2caller',1)[0]+';$c2caller=$enrich && $caller;$c2allowed = '+body.split('$c2allowed = ',1)[1]
 with tempfile.TemporaryDirectory() as t:
  f=pathlib.Path(t)/'ask.php';f.write_text('''<?php define('WP_CLI',true);class WP_CLI{public static $arguments;static function get_runner(){return (object)['arguments'=>self::$arguments];}}function get_option($k,$d){return $d;}
function gate($url,$args,$caller){$u=parse_url($url);$host=$u['host']??'';$path=$u['path']??'/';'''+body+'''
return $c2allowed;}
$out=[];foreach(json_decode(stream_get_contents(STDIN),true) as $c){WP_CLI::$arguments=$c['command'];$out[]=gate($c['url'],['method'=>$c['method']??'GET','cyberdat_c2_enrichment'=>$c['tag']??true],$c['caller']??true);}echo json_encode($out);''',encoding='utf-8')
  return json.loads(subprocess.run(['php',str(f)],input=json.dumps(rows),capture_output=True,text=True,check=True).stdout)
wrong=[(c,v) for c,v in zip(cases,ask(new,cases)) if v is not c['want']];assert not wrong,wrong[:5]
assert not any(ask(old,cases)),'the gate of today lets nothing of AI News pass'
assert ask(new,c2)==ask(plain,c2) and not any(ask(new,c2)[:len(src)]) and any(ask(new,c2)),'the commands of Cybersecurity have exactly their addresses'
with tempfile.TemporaryDirectory() as t:
 f=pathlib.Path(t)/'new.php';f.write_text(new,encoding='utf-8');subprocess.run(['php','-l',str(f)],check=True,capture_output=True)
print(json.dumps({'status':'PASS','sources':len(src),'hosts':len(A.addresses()),'cases':len(cases)+len(c2),'real_gate':bool(real)}))
