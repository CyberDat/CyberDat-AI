"""The search for products and CVEs on a real WordPress with its own database, over HTTP: the index and its one build for each update, what is sent,
the three places of the block, the page of search results, a site without the Research tables and production.
Needs CDCA_C2_TEST_SOCKET and CDCA_C2_TEST_WP_ROOT, as the other database tests; no network."""
import concurrent.futures,gzip,html,http.client,json,os,pathlib,re,secrets,shutil,signal,socket,subprocess,tempfile,time
R=pathlib.Path(__file__).resolve().parents[1];SOCK=os.environ['CDCA_C2_TEST_SOCKET'];CORE=pathlib.Path(os.environ['CDCA_C2_TEST_WP_ROOT']);THEME=R/'wp-content/themes/cyberdat'
n=0
def ok(v,label,seen=None):
 global n;n+=1
 if not v:raise AssertionError('FAIL '+label+('' if seen is None else ': '+str(seen)[:1500]))
def port():
 s=socket.socket();s.bind(('127.0.0.1',0));p=s.getsockname()[1];s.close();return p
T=pathlib.Path(tempfile.mkdtemp(prefix='cd-search-'));S=T/'site';PORT=port();LIVE=port();HOST='127.0.0.1:%d'%PORT;DB='cyberdat_search_isolated'
(T/'db.php').write_text('<?php mysqli_report(MYSQLI_REPORT_OFF);$c=new mysqli("localhost","root","","",0,$argv[1]);$c->query("DROP DATABASE IF EXISTS ".$argv[2]);if(isset($argv[3]))$c->query("CREATE DATABASE ".$argv[2]." CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_520_ci");echo $c->error;')
def db(*make):subprocess.run(['php',str(T/'db.php'),SOCK,DB,*make],check=True)
def build():
 S.mkdir()
 for p in CORE.iterdir():
  if p.name in ('.git','wp-content'):continue
  (shutil.copytree if p.is_dir() else shutil.copy2)(p,S/p.name)
 for d in ('themes','plugins','mu-plugins','uploads'):(S/'wp-content'/d).mkdir(parents=True)
 (S/'wp-content/themes/cyberdat').symlink_to(THEME);(S/'THROW-AWAY').write_text('')
 keys=''.join("define('%s','%s');\n"%(k,secrets.token_hex(24)) for k in ('AUTH_KEY','SECURE_AUTH_KEY','LOGGED_IN_KEY','NONCE_KEY','AUTH_SALT','SECURE_AUTH_SALT','LOGGED_IN_SALT','NONCE_SALT'))
 (S/'wp-config.php').write_text("""<?php
define('DB_NAME','%s');define('DB_USER','root');define('DB_PASSWORD','');define('DB_HOST','localhost:%s');define('DB_CHARSET','utf8mb4');define('DB_COLLATE','');
define('WP_HOME','http://'.$_SERVER['HTTP_HOST']);define('WP_SITEURL',WP_HOME);define('WP_ENVIRONMENT_TYPE',getenv('CD_TEST_KIND')?:'local');define('CYBERDAT_PLAYGROUND',true);define('DISABLE_WP_CRON',true);define('AUTOMATIC_UPDATER_DISABLED',true);define('WP_DEBUG',false);
%s$table_prefix='wp_';if(!defined('ABSPATH')){define('ABSPATH',__DIR__.'/');}require_once ABSPATH.'wp-settings.php';
"""%(DB,SOCK,keys))
 # The formats as the site has them: registered outside of this repository. Each time the index is stored, one line is added to built.txt.
 (S/'wp-content/mu-plugins/test.php').write_text("""<?php
add_filter('pre_http_request',static fn()=>new WP_Error('no_network','No network.'),PHP_INT_MAX);add_filter('pre_wp_mail',static fn()=>false,PHP_INT_MAX);
add_action('init',static function(){register_taxonomy('editorial_format','post',['public'=>true,'hierarchical'=>true]);});
foreach(['add_option_cyberdat_exposure_index','update_option_cyberdat_exposure_index'] as $h){add_action($h,static function(){file_put_contents(ABSPATH.'built.txt','x',FILE_APPEND);});}
if(!function_exists('cyberdat_research_dashboard')){function cyberdat_research_dashboard(){return null;}}
""")
 (S/'router.php').write_text("""<?php
$p=urldecode(parse_url($_SERVER['REQUEST_URI'],PHP_URL_PATH));$f=__DIR__.$p;if($p!=='/'&&is_file($f)){return false;}
$_SERVER['SCRIPT_NAME']=$_SERVER['PHP_SELF']='/index.php';chdir(__DIR__);require __DIR__.'/index.php';
""")
def php(*a):
 r=subprocess.run(['php',str(R/'tests/lib/guides-site.php'),str(S),a[0],HOST,*a[1:]],capture_output=True,text=True,timeout=120,env={**os.environ,'CD_TEST_KIND':'local'})
 if r.returncode:raise AssertionError('php %s: %s%s'%(a[0],r.stdout,r.stderr))
 return r.stdout
def run(code):return json.loads(php('php','return (static function(){'+code+'})();')) # A name like $post must not meet a global of WordPress.
class Answer:pass
def ask(path,headers={},method='GET',to=None):
 c=http.client.HTTPConnection('127.0.0.1',to or PORT,timeout=60);c.request(method,path,headers={'Host':HOST,**headers});r=c.getresponse();a=Answer();a.code=r.status;a.head={k.lower():', '.join(r.headers.get_all(k)) for k in r.headers};a.raw=r.read();a.text=a.raw.decode('utf-8','replace');c.close();return a
ROUTE='/wp-json/cyberdat/v1/exposure';built=lambda:len((S/'built.txt').read_text()) if (S/'built.txt').exists() else 0
plain=lambda s:re.sub(r'\s+',' ',html.unescape(re.sub(r'<[^>]+>',' ',s))).strip()
LAST='What you type never leaves this page.'
TEXT='Type a product, a vendor or a CVE. Your browser searches a downloaded copy of the CISA KEV catalogue, the latest CVEs, recent advisories and our stories.'

def no_tables():
 """A site without the Research plugin: the block works with what it had."""
 a=ask(ROUTE);d=json.loads(a.text);ok(a.code==200 and d['nvd']==[] and d['ratings']==[] and [r[3] for r in d['kev']]==['CVE-2026-10001','CVE-2026-10002'] and d['catalog']=='2026.11.06' and d['stale'] is False,'the index without the tables',a.text)
 ok([(s[0],s[3]) for s in d['stories']]==[('Quorvex server under attack',0),('Another story',0),('Harden a Quorvex server',1)],'stories, then guides',d['stories'])
 ok(ask('/?s=Quorvex').code==200 and built()==1,'one build')

def tables():
 run(r"""global $wpdb;$p=$wpdb->prefix.'cdra_';preg_match_all('~"CREATE TABLE \{\$p\}(items|state) \((.*?)\) ENGINE~s',file_get_contents('%s'),$t,PREG_SET_ORDER);foreach($t as $x){$wpdb->query("CREATE TABLE {$p}{$x[1]} ({$x[2]}) ENGINE=InnoDB ".$wpdb->get_charset_collate());}
 $add=static function($source,$id,$text,$cvss,$day,$active=1)use($wpdb,$p){static $n=0;++$n;$wpdb->insert($p.'items',['source'=>$source,'source_key'=>hash('sha256',$id),'source_id'=>$id,'url_key'=>hash('sha256',$source.$n),'canonical_url'=>'https://nvd.nist.gov/','content_hash'=>'','payload'=>wp_json_encode(['source_id'=>$id,'summary'=>$text,'assessment'=>$cvss]),'source_updated'=>$day,'published'=>$day,'first_seen'=>$day,'last_seen'=>$day,'reasons'=>'','active'=>$active]);};
 $v=static fn($version,$score,$vector)=>['version'=>$version,'score'=>$score,'severity'=>'Medium','source'=>'cna@vuldb.com','vector'=>$vector];
 $add('nvd','CVE-2026-20001',str_repeat('Überlauf im Gerätetreiber ',20),$v('3.1',9.8,'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'),'2026-11-01 08:00:00');
 $add('nvd','CVE-2026-20002','A flaw in Smart Gallery 1.0 "x" <b>.',$v('2.0',5,'AV:N/AC:L/Au:N/C:P/I:N/A:N'),'2026-11-03 08:00:00');
 $add('nvd','CVE-2026-20003','Gone.',null,'2026-11-04 08:00:00',0);
 $add('nvd','CVE-2026-10001','Remote code execution in Quorvex.',$v('3.1',9.8,'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'),'2026-11-02 08:00:00');
 $add('nvd','not a number','x',null,'2026-11-02 08:00:00');
 $add('kev','CVE-2026-10001','KEV row.',null,'2026-11-02 08:00:00');return $wpdb->last_error;"""%(R/'wp-content/plugins/cyberdat-research/includes/storage.php'))
 d=json.loads(ask(ROUTE).text);ok(d['nvd']==[] and built()==1,'tables without a finished update: as without tables')
 update('one')
def update(text):run("global $wpdb;$wpdb->replace($wpdb->prefix.'cdra_state',['state_key'=>'dashboard_v1','payload'=>'%s']);return 1;"%text)

def index():
 a=ask(ROUTE);d=json.loads(a.text);ok(built()==2,'a finished update builds it anew')
 ok([(r[0],r[2]) for r in d['nvd']]==[('CVE-2026-20002','2026-11-03'),('CVE-2026-10001','2026-11-02'),('CVE-2026-20001','2026-11-01')],'the active NVD records, the newest first',d['nvd'])
 cut=d['nvd'][2][1];ok(re.fullmatch(r'(?:Überlauf im Gerätetreiber ?)+…',cut) and 140<len(cut)<=161,'160 characters, to a whole word',cut)
 ok(d['nvd'][0][1]=='A flaw in Smart Gallery 1.0 "x" <b>','text stays text',d['nvd'][0])
 rate=lambda r:d['ratings'][r[3]];ok(rate(d['nvd'][0])==['5.0','2.0',''] and rate(d['nvd'][1])==rate(d['nvd'][2])==['9.8','3.1','CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'] and len(d['ratings'])==2,'score, version and, for the calculator, the vector; each once',d['ratings'])
 return a

def sent(a):
 """What goes over the wire."""
 tag=a.head['etag'];ok(re.fullmatch(r'W/"[0-9a-f]{32}"',tag) and a.head['cache-control']=='private, max-age=600' and a.head['x-robots-tag']=='noindex, nofollow' and a.head['content-type'].startswith('application/json') and 'content-encoding' not in a.head,'the headers',a.head)
 ok(re.fullmatch(r'\w{3}, \d\d \w{3} \d{4} \d\d:\d\d:\d\d GMT',a.head['last-modified']) is not None,'when it was built')
 z=ask(ROUTE,{'Accept-Encoding':'br, gzip'});ok(z.head.get('content-encoding')=='gzip' and gzip.decompress(z.raw)==a.raw and 'Accept-Encoding' in z.head['vary'],'compressed by this route, the same bytes',z.head)
 for no in ('gzip;q=0','identity'):ok('content-encoding' not in ask(ROUTE,{'Accept-Encoding':no}).head,'not compressed for '+no)
 for v,code in ((tag,304),(tag[2:],304),('"x", '+tag,304),('W/"x"',200),('',200)):
  r=ask(ROUTE,{'If-None-Match':v,'Accept-Encoding':'gzip'});ok(r.code==code and (r.raw==b'')==(code==304) and r.head.get('etag')==tag,'If-None-Match '+v,r.code)
 h=ask(ROUTE,{'Accept-Encoding':'gzip'},'HEAD');ok(h.code==200 and h.raw==b'','HEAD has no body')
 ok(ask(ROUTE,method='POST').code==404 and ask(ROUTE+'?cve=CVE-2026-20002&q=x').raw==a.raw,'no parameter changes the answer')
 ok(built()==2,'a dozen downloads, no new build',built())

def once():
 """Built once for each update, also when many ask at the same moment."""
 update('two')
 with concurrent.futures.ThreadPoolExecutor(6) as pool:all_=list(pool.map(lambda _:ask(ROUTE),range(6)))
 ok(all(r.code==200 for r in all_) and len({r.raw for r in all_})==1 and built()==3,'six at once, one build',built())
 run("global $wpdb;$wpdb->query(\"UPDATE {$wpdb->prefix}cdra_items SET active=0 WHERE source_id='CVE-2026-20002'\");return 1;");ok('CVE-2026-20002' in ask(ROUTE).text and built()==3,'rows of an unfinished update are not read')
 update('three');ok('CVE-2026-20002' not in ask(ROUTE).text and built()==4,'the finished one is')
 run("return wp_insert_post(['post_title'=>'Fresh Zorblat story','post_status'=>'publish','post_content'=>'x']);");ok('Fresh Zorblat story' in ask(ROUTE).text and built()==5,'a new story')
 run("wp_trash_post(get_page_by_path('fresh-zorblat-story',OBJECT,'post')->ID);return 1;");ok('Fresh Zorblat story' not in ask(ROUTE).text and built()==6,'a story that is gone')
 was=ask(ROUTE).raw;run("global $wpdb;$wpdb->query(\"ALTER TABLE {$wpdb->prefix}cdra_items CHANGE payload away longtext\");return 1;");update('four')
 r=ask(ROUTE);ok(r.code==200 and r.raw==was and built()==6,'the database does not answer: the last good index stays',r.code)
 run("delete_option('cyberdat_exposure_index');return 1;");r=ask(ROUTE);ok(r.code==503 and 'SELECT' not in r.text and built()==6,'without one it says so',r.text)
 run("global $wpdb;$wpdb->query(\"ALTER TABLE {$wpdb->prefix}cdra_items CHANGE away payload longtext NOT NULL\");return 1;");ok(ask(ROUTE).code==200 and built()==7,'and it comes back by itself')

def block(a):m=re.search(r'<section class="cd-panel home-exposure".*?</section>',a.text,re.S);return m[0] if m else ''
def pages():
 front=ask('/');b=block(front);ok(front.code==200 and '<h2 id="exposure-heading">Am I affected?</h2>' in b and TEXT+' '+LAST in plain(b) and ' value=' not in b,'the home page',plain(b))
 ti=ask('/threat-intelligence/');ok(block(ti)==b and 0<ti.text.index('class="sh')<ti.text.index('id="am-i-affected"')<ti.text.index('id="threat-dashboard"'),'Threat Intelligence: the same block, below the head')
 between=ti.text[ti.text.index('id="am-i-affected"'):ti.text.index('id="threat-dashboard"')];ok('cdtm' in between or 'threat-map' in between,'and before the map')
 pages_=json.loads(html.unescape(re.search(r'data-pages="([^"]*)"',b)[1]));ok(pages_==[{'name':'CVE Program','url':'https://www.cve.org/CVERecord?id={cve}'},{'name':'NVD','url':'https://nvd.nist.gov/vuln/detail/{cve}'}],'the official pages',pages_)
 ok(re.search(r'data-calculator="[^"]*/tools/cvss-calculator/"',b) is not None,'the calculator')
 for name,a in (('home',front),('threat intelligence',ti),('results',ask('/?s=Quorvex'))):
  ok(len(re.findall(r'<script[^>]+exposure-start\.js',a.text))==1 and not re.search(r'<script[^>]+/exposure\.js',a.text) and a.text.count('/assets/css/exposure.css')==1,name+': only the small script before somebody asks')
  ok(a.text.count('<h1')==1 and 'placeholder="Search…"' in a.text and 'Search articles' not in a.text,name+': one h1, the new hint')
 ok('exposure' not in ask('/quorvex-server-under-attack/').text,'nothing of it on an article')

def results():
 a=ask('/?s=Quorvex');m=a.text[a.text.index('<main'):];b=block(a)
 ok(m.index('>Articles</h2>')<m.index('Quorvex server under attack')<m.index('>Vulnerabilities</h2>')<m.index('id="am-i-affected"') and '<h3 id="exposure-heading">' in b,'two sections, the block in the second')
 ok('Harden a Quorvex server' in m and '<h2 class="cd-card__title"' not in m and '<h3 class="cd-card__title"' in m,'guides are found too; the cards stand below the heading')
 ok(' value="Quorvex"' in b and TEXT in plain(b) and LAST not in a.text,'the words are in the field, the promise is not made here',plain(b))
 a=ask('/?s=Zzqx');ok('<p class="exposure-none" data-no-articles>No articles about this yet.</p>' in a.text and 'empty-state' not in a.text and 'No articles to display' not in a.text and ' value="Zzqx"' in block(a),'no article: one line')
 a=ask('/?s=%22%3E%3Cscript%3Ealert(1)%3C/script%3E%27');ok(a.code==200 and '<script>alert' not in a.text and ' value="&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;&#039;"' in block(a),'markup and quotes stay text',block(a)[:900])
 a=ask('/?s=');ok(a.code==200 and ' value=""' in block(a) and 'Another story' in a.text,'an empty search shows every article, as before')
 ok(' value="'+'x'*80+'"' in block(ask('/?s='+'x'*300)),'no more than the field takes')
 a=ask('/?s=1.0');ok(a.code==200 and ' value="1.0"' in block(a),'a version alone')
 run("for($i=0;$i<14;$i++)wp_insert_post(['post_title'=>'Filler '.$i,'post_status'=>'publish','post_content'=>'x']);return 1;")
 a=ask('/page/2/?s=Filler');ok(a.code==200 and '>Articles</h2>' in a.text and block(a)=='' and 'exposure-start' not in a.text,'the next page of the articles has only them')
 ok('noindex' in ask('/?s=Quorvex').text,'results stay out of search engines')

def production():
 a=ask(ROUTE,to=LIVE);ok(a.code in (401,403) and 'kev' not in a.text,'production: no index',a.text)
 a=ask('/?s=Quorvex',to=LIVE);ok(a.code==200 and '>Articles</h2>' in a.text and 'Quorvex server under attack' in a.text and block(a)=='' and 'Vulnerabilities' not in a.text and 'exposure' not in a.text,'production: articles as now, no block')
 ok('No articles about this yet.' in ask('/?s=Zzqx',to=LIVE).text and block(ask('/',to=LIVE))=='','production: one line, and the home page as it was')

def serve(where,kind):
 return subprocess.Popen(['php','-d','date.timezone=UTC','-S','127.0.0.1:%d'%where,'-t',str(S),str(S/'router.php')],stdout=subprocess.DEVNULL,stderr=(T/(kind+'.log')).open('w'),start_new_session=True,env={**os.environ,'CD_TEST_KIND':kind,'PHP_CLI_SERVER_WORKERS':'6'})
servers=[]
try:
 db('make');build();php('install')
 run(r"""foreach(['news','guides'] as $s){wp_insert_term(ucfirst($s),'editorial_format',['slug'=>$s]);}wp_delete_post(1,true);
 $post=static function($title,$format,$date){$id=wp_insert_post(['post_title'=>$title,'post_status'=>'publish','post_content'=>'<p>Text.</p>','post_date'=>$date]);wp_set_object_terms($id,$format,'editorial_format');};
 $post('Quorvex server under attack','news','2026-11-03 10:00:00');$post('Another story','news','2026-11-02 10:00:00');$post('Harden a Quorvex server','guides','2026-11-01 10:00:00');
 wp_insert_post(['post_type'=>'page','post_title'=>'Threat Intelligence','post_name'=>'threat-intelligence','post_status'=>'publish','page_template'=>'page-templates/threat-intelligence.php']);
 $hub=wp_insert_post(['post_type'=>'page','post_title'=>'Tools','post_name'=>'tools','post_status'=>'publish','page_template'=>'page-templates/tools.php']);
 $id=wp_insert_post(['post_type'=>'page','post_parent'=>$hub,'post_title'=>'CVSS Calculator','post_name'=>'cvss-calculator','post_status'=>'draft','page_template'=>'page-templates/tool.php']);update_post_meta($id,'_cyberdat_tool',array_fill_keys(['summary','how_it_works','documentation','examples','faq'],'Text.')+['reviewed'=>true]);wp_update_post(['ID'=>$id,'post_status'=>'publish']);
 $kev=static fn($id,$product)=>['cveID'=>$id,'vendorProject'=>'Quorvex','product'=>$product,'vulnerabilityName'=>$product.' Vulnerability','dateAdded'=>'2026-11-01','shortDescription'=>'x','requiredAction'=>'x','dueDate'=>'2026-11-20','knownRansomwareCampaignUse'=>'Known','notes'=>'','cwes'=>[]];
 $c=['catalogVersion'=>'2026.11.06','dateReleased'=>'2026-11-06T00:00:00Z','count'=>2,'vulnerabilities'=>[$kev('CVE-2026-10001','Server'),$kev('CVE-2026-10002','Client')]];
 cyberdat_kev_store($c,cyberdat_kev_sources()[0],time());flush_rewrite_rules(false);return 1;""")
 servers=[serve(PORT,'local'),serve(LIVE,'production')]
 for where in (PORT,LIVE):
  for i in range(150):
   try:socket.create_connection(('127.0.0.1',where),1).close();break
   except OSError:time.sleep(.1)
 no_tables();tables();sent(index());once();pages();results();production()
 log=''.join((T/(k+'.log')).read_text() for k in ('local','production'));ok(not re.search(r'PHP (?:Fatal|Warning|Notice|Deprecated)',log),'no PHP message',log[-1500:])
 print('PASS: %d checks of the search on a real WordPress'%n)
finally:
 for s in servers:
  try:os.killpg(s.pid,signal.SIGTERM);s.wait(10)
  except Exception:pass
 db();shutil.rmtree(T,ignore_errors=True)
