"""The legal pages, the contact form and what a visitor gets, on a real WordPress with its own database, over HTTP.
Names, addresses and logins are made up. Needs CDCA_C2_TEST_SOCKET and CDCA_C2_TEST_WP_ROOT, as the other database tests; no network."""
import base64,html,http.client,json,os,pathlib,re,secrets,shutil,socket,ssl,subprocess,tempfile,threading,time,urllib.parse
R=pathlib.Path(__file__).resolve().parents[1];FIX=R/'tests/fixtures/legal-pages';SOCK=os.environ['CDCA_C2_TEST_SOCKET'];CORE=pathlib.Path(os.environ['CDCA_C2_TEST_WP_ROOT'])
n=0
def ok(v,label,seen=None):
 global n;n+=1
 if not v:raise AssertionError('FAIL '+label+('' if seen is None else ': '+str(seen)[:1500]))
def port():
 s=socket.socket();s.bind(('127.0.0.1',0));p=s.getsockname()[1];s.close();return p
T=pathlib.Path(tempfile.mkdtemp(prefix='cd-legal-'));S=T/'site';PORT=port();HOST='127.0.0.1:%d'%PORT;BASE='http://'+HOST;PW=secrets.token_hex(12);DB='cyberdat_legal_pages_isolated'
DATA={'name':'Testa Mustername','co':'c/o Beispiel Haus','street':'Musterweg 12','city':'12345 Musterstadt','vat':'DE000000000','letters':'Beispiel Briefdienst','mail':'Beispiel Postfach AG'}
LOGIN='quorvex'
(T/'db.php').write_text('<?php mysqli_report(MYSQLI_REPORT_OFF);$c=new mysqli("localhost","root","","",0,$argv[1]);$c->query("DROP DATABASE IF EXISTS ".$argv[2]);if(isset($argv[3]))$c->query("CREATE DATABASE ".$argv[2]." CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_520_ci");echo $c->error;')
def db(*make):subprocess.run(['php',str(T/'db.php'),SOCK,DB,*make],check=True)
def build():
 S.mkdir()
 for p in CORE.iterdir():
  if p.name in ('.git','wp-content'):continue
  (shutil.copytree if p.is_dir() else shutil.copy2)(p,S/p.name)
 for d in ('themes','plugins','mu-plugins','uploads'):(S/'wp-content'/d).mkdir(parents=True)
 (S/'wp-content/themes/cyberdat').symlink_to(R/'wp-content/themes/cyberdat');(S/'wp-content/plugins/cyberdat-ai-news').symlink_to(R/'wp-content/plugins/cyberdat-ai-news')
 (S/'THROW-AWAY').write_text('')
 keys=''.join("define('%s','%s');\n"%(k,secrets.token_hex(24)) for k in ('AUTH_KEY','SECURE_AUTH_KEY','LOGGED_IN_KEY','NONCE_KEY','AUTH_SALT','SECURE_AUTH_SALT','LOGGED_IN_SALT','NONCE_SALT'))
 (S/'wp-config.php').write_text("""<?php
foreach((array)json_decode((string)@file_get_contents(__DIR__.'/extra.json'),true) as $k=>$v){define($k,$v);}
define('DB_NAME','%s');define('DB_USER','root');define('DB_PASSWORD','');define('DB_HOST','localhost:%s');define('DB_CHARSET','utf8mb4');define('DB_COLLATE','');
define('WP_HOME','%s');define('WP_SITEURL','%s');define('WP_ENVIRONMENT_TYPE','local');define('DISABLE_WP_CRON',true);define('AUTOMATIC_UPDATER_DISABLED',true);define('WP_DEBUG',false);
%s$table_prefix='wp_';if(!defined('ABSPATH')){define('ABSPATH',__DIR__.'/');}require_once ABSPATH.'wp-settings.php';
"""%(DB,SOCK,BASE,BASE,keys))
 # The mail filter of staging ("block"), a letter kept in a file ("catch"), or the real way out ("send"). Visitors get an address of a documentation range.
 (S/'wp-content/mu-plugins/test.php').write_text("""<?php
if(isset($_SERVER['HTTP_X_TEST_IP'])){$_SERVER['REMOTE_ADDR']=$_SERVER['HTTP_X_TEST_IP'];}
add_filter('pre_http_request',static fn()=>new WP_Error('no_network','No network.'),PHP_INT_MAX);
add_filter('pre_wp_mail',static function($x,$mail){$mode=trim((string)@file_get_contents(ABSPATH.'mail-mode'));if($mode==='send'){return null;}if($mode!=='catch'){return false;}file_put_contents(ABSPATH.'mails.txt',json_encode($mail)."\\n",FILE_APPEND);return true;},PHP_INT_MAX,2);
if(isset($_SERVER['HTTP_X_TEST_RANK'])){add_action('wp_head',static function(){foreach(['frontend/description','opengraph/facebook/og_description'] as $f){echo '<i>',esc_html(apply_filters('rank_math/'.$f,'as before')),'</i>';}});}
add_action('send_headers',static function(){header('X-Test: staging',true);});
""")
 (S/'router.php').write_text("""<?php
$p=urldecode(parse_url($_SERVER['REQUEST_URI'],PHP_URL_PATH));$f=__DIR__.$p;
if($p!=='/'&&is_file($f)){return false;}
if(is_dir($f)&&is_file($f.'/index.php')&&$p!=='/'){chdir($f);$_SERVER['SCRIPT_NAME']=$_SERVER['PHP_SELF']=rtrim($p,'/').'/index.php';require $f.'/index.php';return true;}
$_SERVER['SCRIPT_NAME']=$_SERVER['PHP_SELF']='/index.php';chdir(__DIR__);require __DIR__.'/index.php';
""")
def php(*a,good=True):
 r=subprocess.run(['php',str(R/'tests/lib/legal-pages-site.php'),str(S),a[0],HOST,*a[1:]],capture_output=True,text=True,timeout=120)
 if good and r.returncode:raise AssertionError('php %s: %s%s'%(a[0],r.stdout,r.stderr))
 return r.stdout if good else (r.returncode,r.stdout)
class Answer:pass
def ask(path,post=None,ip='198.51.100.7',cookie=None,method=None,headers=None):
 h={'X-Test-IP':ip,**(headers or {})};body=None
 if cookie:h['Cookie']=cookie
 if post is not None:body=urllib.parse.urlencode(post);h['Content-Type']='application/x-www-form-urlencoded'
 c=http.client.HTTPConnection('127.0.0.1',PORT,timeout=60);c.request(method or ('POST' if post is not None else 'GET'),path,body,h);r=c.getresponse();a=Answer();a.code=r.status;a.headers=r.getheaders();a.text=r.read().decode('utf-8','replace');c.close();return a
head=lambda a,k:[v for x,v in a.headers if x.lower()==k.lower()]
def plain(s):return re.sub(r'\s+',' ',html.unescape(re.sub(r'<[^>]+>',' ',s)).replace('\u2122',' \u2122 ')).strip()
def article(a):return re.search(r'<article\b.*?</article>',a.text,re.S)[0]
def words(s):return re.sub(r'\s+([.,;:)])',r'\1',re.sub(r'\(\s+','(',plain(s)))
def section(key):return re.search(r'=== '+key+r' ===\n(.*?)(?=\n=== |\Z)',(FIX/'texts.md').read_text(encoding='utf-8'),re.S)[1]
def ordered(key,fields):
 """The text of the order as plain words, its markers taken out and its fields filled in."""
 t=section(key)
 for k,v in fields.items():t=t.replace('{%s}'%k,v)
 t=re.sub(r'(?m)^(?:#+ |- |\d\. )','',t).replace('**','');return words(html.escape(t,quote=False))
def login(user):
 c=http.client.HTTPConnection('127.0.0.1',PORT,timeout=60);c.request('POST','/wp-login.php',urllib.parse.urlencode({'log':user,'pwd':PW,'wp-submit':'Log In','testcookie':'1'}),{'Content-Type':'application/x-www-form-urlencoded','Cookie':'wordpress_test_cookie=WP%20Cookie%20check'});r=c.getresponse();r.read()
 jar=[v.split(';')[0] for k,v in r.getheaders() if k.lower()=='set-cookie'];c.close();ok(any('logged_in' in x for x in jar),'login of '+user);return '; '.join(jar)
def extra(**k):(S/'extra.json').write_text(json.dumps(k))
def mode(m):(S/'mail-mode').write_text(m)
def mails():return [json.loads(x) for x in (S/'mails.txt').read_text().splitlines()] if (S/'mails.txt').exists() else []

def pages():
 global ADMIN
 php('install',PW);php('seed')
 pub=php('php',"$p=get_post((int)get_option('wp_page_for_privacy_policy'));return [$p->post_status,$p->post_title,strlen($p->post_content)>100];")
 ok(json.loads(pub)==['draft','Privacy Policy',True],'WordPress itself made the draft',pub)
 before=php('rows');ok('The Impressum waits for' in php('pages','check') and php('rows')==before,'check changes nothing')
 ok(php('pages','apply',str(T/'old.json')).endswith('old.json\n'),'apply');draft=json.loads(before)[2];after=json.loads(php('rows'))
 ok(after[2]==draft and [p['post_status'] for p in after[0] if p['ID']==str(draft)]==['publish'] and sum(p['post_title']=='Privacy Policy' and p['post_type']=='page' for p in after[0])==1,'the draft became the page, no second one')
 again=php('rows');ok('nothing to do' in php('pages','apply',str(T/'old.json')) and 'nothing to do' in php('pages','apply',str(T/'other.json')) and php('rows')==again and not (T/'other.json').exists(),'a second run does nothing')
 ok('what they were' in php('pages','rollback',str(T/'old.json')) and php('rows')==before,'the rollback gives every row back')
 php('php',"return wp_insert_post(['post_type'=>'page','post_status'=>'publish','post_title'=>'Mine','post_name'=>'sources','post_content'=>'My own text.']);");mine=php('rows')
 code,out=php('pages','apply',str(T/'no.json'),good=False);ok(code==1 and '/sources/' in out and php('rows')==mine and not (T/'no.json').exists(),'a foreign published page stops it',out)
 php('php',"return (bool)wp_delete_post(get_page_by_path('sources')->ID,true);");php('pages','apply',str(T/'new.json'))
 php('php',"return wp_update_post(['ID'=>get_page_by_path('contact')->ID,'post_content'=>'Edited.']);");code,out=php('pages','rollback',str(T/'new.json'),good=False);ok(code==1 and '/contact/' in out,'a page edited since stops the rollback',out)
 php('php',"return wp_update_post(['ID'=>get_page_by_path('contact')->ID,'post_content'=>'']);")
 ok(Access(T/'new.json').isdisjoint(DATA.values()),'no address in the stored state')
def Access(p):return {v for v in DATA.values() if v in p.read_text()}

def texts():
 date='1 January 2027';cve=words(html.escape((FIX/'cve-terms-of-use.txt').read_text(encoding='utf-8').split('\n',1)[1],quote=False))
 fields=dict(DATA,contact=HOST+'/contact/',date=date,cve='CVE Terms of Use '+cve)
 extra(CYBERDAT_RANSOMWARE_LIVE_API_KEY='made-up',CYBERDAT_CLOUDFLARE_RADAR_TOKEN='made-up');php('data',json.dumps(DATA))
 for path,key in (('impressum','IMPRESSUM'),('privacy-policy','PRIVACY POLICY'),('disclaimer','DISCLAIMER'),('editorial-policy','EDITORIAL POLICY'),('sources','SOURCES')):
  count=len(re.findall(r'(?m)^## ',section(key)))
  a=ask('/%s/'%path);body=article(a);ok(a.code==200 and a.text.count('<h1>')==1 and body.count('<h2>')==count,path+': one h1, the sub-headings h2',(a.code,body.count('<h2>')))
  got,want=words(body),ordered(key,fields)
  if got!=want:
   i=next((i for i,(x,y) in enumerate(zip(got,want)) if x!=y),min(len(got),len(want)));raise AssertionError('FAIL text of %s\ngot  %s\nwant %s'%(path,got[max(0,i-60):i+80],want[max(0,i-60):i+80]))
  ok(not re.search('[\u0400-\u04ff{}]',plain(body)),path+': no note of the order on the page')
 a=ask('/contact/');body=words(article(a));ok(all(x in body for x in ordered('CONTACT',{}).split('. ')) and 'Contact Found a mistake, have a question or a tip? Write to us. Privacy: how we handle your message' in body and 'You can also write to info@cyberdat.eu.' in body,'text of contact',body)
 link=lambda path,w:re.search(r'<a href="([^"]+)">'+w+'</a>',article(ask(path)))[1]
 ok([link('/privacy-policy/','Impressum'),link('/disclaimer/','Sources and licences'),link('/contact/','how we handle your message'),link('/impressum/',re.escape(HOST)+'/contact/')]==[BASE+x for x in ('/impressum/','/sources/','/privacy-policy/','/contact/')],'the links in the texts')
 extra();body=article(ask('/sources/'));ok('Ransomware.live' not in body and 'Cloudflare' not in body and 'Feodo' in body,'a layer that is off is not named')
 php('data',json.dumps(dict(DATA,vat='',letters='',mail='',co='')));body=words(article(ask('/privacy-policy/')));ok('handled by' not in body and 'Both work' not in body and 'scanned' not in body and 'The server is in Germany. We do not sell' in body,'sentences without a name are left out')
 body=words(article(ask('/impressum/')));ok('VAT' not in body and 'c/o' not in body and 'Testa Mustername CyberDat Musterweg 12 12345 Musterstadt, Germany' in body,'optional lines',body)
 ok(php('php','return CYBERDAT_LEGAL_CHANGED;')=='"2027-01-01"' and sum('Last changed:' in f.read_text(encoding='utf-8') for f in (R/'wp-content/themes/cyberdat').rglob('*.php'))==1,'one date in the code')
 about=json.loads((FIX/'descriptions.json').read_text(encoding='utf-8'));told=lambda p:[html.unescape(x) for x in re.findall('<i>([^<]*)</i>',ask(p,headers={'X-Test-Rank':'1'}).text.split('</head>')[0])]
 ok(list(about)==['privacy-policy','disclaimer','editorial-policy','sources','contact'] and all(told('/%s/'%k)==[v]*2 for k,v in about.items()),'the descriptions, where Rank Math asks for them');ok(told('/impressum/')==['']*2 and told('/ordinary/')==told('/approved/')==told('/')==['as before']*2,'the Impressum has none, other pages keep theirs')
 for k in about:a=ask('/%s/'%k).text;ok(a.count('<link rel="canonical" href="%s/%s/"'%(BASE,k))==1 and 'name="description"' not in a and a.count('<title>')==1,'without Rank Math: title and canonical of WordPress, no error: '+k)
 ok('Words of the database.' in ask('/ordinary/').text,'an ordinary page shows its own text')

def footer(a):return [(html.unescape(t),u) for u,t in re.findall(r'<a href="([^"]+)">([^<]+)</a>',re.search(r'<nav class="footer-legal".*?</nav>',a.text,re.S)[0])]
REST=[('Privacy','/privacy-policy/'),('Disclaimer','/disclaimer/'),('Editorial policy and AI','/editorial-policy/'),('Sources','/sources/'),('Contact','/contact/')]
OPEN=['/','/approved/','/not-reviewed/','/ordinary/','/privacy-policy/','/disclaimer/','/editorial-policy/','/sources/','/contact/','/topics/','/?s=portal','/?s=Impressum','/news/','/news/ai/','/missing/','/wp-login.php']
DATAWAYS=['/feed/','/feed/atom/','/feed/rdf/','/comments/feed/','/approved/feed/','/?post_type=ai_news&feed=rss2','/wp-json/','/wp-json/wp/v2/posts','/wp-json/wp/v2/posts?_embed=1','/wp-json/wp/v2/pages?per_page=100','/wp-json/wp/v2/pages?_embed=1','/wp-json/wp/v2/comments','/wp-json/wp/v2/search?search=Muster','/wp-sitemap.xml','/wp-sitemap-posts-page-1.xml','/wp-sitemap-posts-post-1.xml','/robots.txt','/wp-json/oembed/1.0/embed?url='+urllib.parse.quote(BASE+'/approved/'),'/wp-json/oembed/1.0/embed?format=xml&url='+urllib.parse.quote(BASE+'/approved/'),'/approved/embed/']
AUTHORS=['/author/quorvexnice/','/author/quorvexnice/feed/','/?author=1','/?author_name=quorvexnice','/index.php?author=1&paged=1','/?author=1&feed=rss2','/wp-json/wp/v2/users','/wp-json/wp/v2/users/1','/wp-json/wp/v2/users?search=q','/?rest_route=/wp/v2/users/1','/wp-sitemap-users-1.xml']

def impressum():
 global ADMIN
 ADMIN=login('quorvexlogin');EDITOR=login('secondeditor')
 php('php',"return delete_option('cyberdat_legal');")
 a=ask('/impressum/');ok(a.code==404 and '<title>Page not found' in a.text,'closed for a visitor',a.code);ok(ask('/impressum/',cookie=EDITOR).code==404,'closed for an editor')
 for p in OPEN+DATAWAYS:
  if p!='/?s=Impressum' and 'pages' not in p:ok('/impressum' not in ask(p).text.replace('\\/','/'),'no link to it: '+p)
 ok('/impressum' not in ask('/wp-json/wp/v2/pages?per_page=100').text.replace('\\/','/') and 'Impressum / Legal' not in ask('/?s=Impressum').text,'not in REST, not in the search');ok(footer(ask('/'))==[(t,BASE+u) for t,u in REST],'the footer without it',footer(ask('/')))
 a=ask('/impressum/',cookie=ADMIN);ok(a.code==200 and 'First and last name, Street and number, Postcode and city.' in a.text and 'Only you can see this page' in a.text,'the administrator sees what is missing')
 for who,code in ((EDITOR,403),(None,302)):ok(ask('/wp-admin/options-general.php?page=cyberdat-legal',cookie=who).code==code,'the form is for the administrator')
 form=ask('/wp-admin/options-general.php?page=cyberdat-legal',cookie=ADMIN);ok(form.code==200 and all('name="cyberdat_legal[%s]"'%k in form.text for k in DATA),'the form')
 hidden=dict(re.findall(r"<input type=[\"']hidden[\"'](?: id=\"[^\"]*\")? name=[\"']([^\"']+)[\"'] value=[\"']([^\"']*)[\"']",form.text));save=lambda d,who=ADMIN:ask('/wp-admin/options.php',dict({k:html.unescape(v) for k,v in hidden.items()},**{'cyberdat_legal[%s]'%k:v for k,v in d.items()}),cookie=who)
 ok(save(DATA,EDITOR).code in (400,403) and ask('/impressum/').code==404,'an editor cannot save it');a=save(dict(DATA,name=' Testa <b>Mustername</b>\r\n'));ok(a.code==302 and json.loads(php('php',"return get_option('cyberdat_legal');"))==DATA,'saved and cleaned',a.code)
 a=ask('/impressum/');ok(a.code==200 and words(article(a)).startswith('Impressum / Legal notice Information according to § 5 DDG Testa Mustername'),'open now')
 ok('noindex, noarchive' in head(a,'X-Robots-Tag') and re.search(r"<meta name='robots' content='[^']*noindex[^']*noarchive|<meta name='robots' content='[^']*noarchive[^']*noindex",a.text),'kept out of search engines',(head(a,'X-Robots-Tag'),re.findall("<meta name='robots[^>]+>",a.text)))
 ok(footer(ask('/'))==[('Impressum / Legal notice',BASE+'/impressum/')]+[(t,BASE+u) for t,u in REST],'six links in order');ok('AI disclosure' not in ask('/').text,'no AI disclosure')
 ok(re.search(r'<p class="copyright">\s*<a class="footer-promise" href="%s/privacy-policy/">No cookies. No tracking. Just read.</a><br>\s*©'%re.escape(BASE),ask('/').text),'the line above the copyright')
 m=ask('/wp-sitemap-posts-page-1.xml').text;ok('/impressum/' not in m and all(u in m for _,u in REST),'the sitemap');ok('impressum' not in ask('/robots.txt').text.lower(),'robots.txt does not name it')
 for _,u in REST:ok('noindex' not in ''.join(re.findall("<meta name='robots[^>]+>",ask(u).text))+''.join(head(ask(u),'X-Robots-Tag')),'indexed as usual: '+u)
 page=ask('/impressum/').text;rest=page.replace(re.search(r'<article\b.*?</article>',page,re.S)[0],'')
 ok(not [v for v in DATA.values() if v in html.unescape(rest)],'outside the text of the page nothing personal: title, description, schema, cards')
 for p in OPEN+DATAWAYS+['/?s=Mustername','/?s=Musterweg','/impressum/feed/','/wp-json/wp/v2/search?search=Mustername','/wp-json/wp/v2/settings','/wp-json/oembed/1.0/embed?url='+urllib.parse.quote(BASE+'/impressum/')]:
  t=html.unescape(ask(p).text).replace('<title>Search Results for &#8220;','');found=[v for k,v in DATA.items() if v in t and not (p=='/privacy-policy/' and k in ('letters','mail'))];ok(not found,'nothing personal in '+p,found)
 php('data',json.dumps(dict(DATA,street='  ')));ok(ask('/impressum/').code==404 and len(footer(ask('/')))==5,'an emptied field closes it again')
 php('php',"return wp_update_post(['ID'=>get_page_by_path('impressum')->ID,'post_status'=>'publish']);");ok('/impressum' not in ask('/wp-json/wp/v2/pages?per_page=100').text.replace('\\/','/'),'nobody can publish it while it is incomplete');php('data',json.dumps(DATA));ok(ask('/impressum/').code==200,'and opens with the data')

GOOD={'cd_name':'Ada Example','cd_email':'ada@example.org','cd_message':'A short question about one of your articles.\r\nSecond line: ä 🚀 <b>.','cd_website':''}
def stamp(age=10):return json.loads(php('php','return cyberdat_contact_stamp(time()-%d);'%age))
def send(change=None,ip='198.51.100.7',age=10,**k):return ask('/contact/',dict(GOOD,cd_time=stamp(age),**(change or {})) if not k.get('raw') else k['raw'],ip=ip)
def status(a):m=re.search(r'id="contact-status"[^>]*>([^<]*)',a.text);return html.unescape(m[1]) if m else ''
def kept(a):return GOOD['cd_name'] in a.text and GOOD['cd_email'] in a.text and 'Second line: ä 🚀 &lt;b&gt;.' in a.text
FAILED='Your message was not sent. Please write to info@cyberdat.eu.'
def fresh():php('php',"global $wpdb;$wpdb->query(\"DELETE FROM {$wpdb->options} WHERE option_name LIKE '%cyberdat_contact_%'\");return 1;")
def contact():
 a=ask('/contact/');ok(head(a,'Cache-Control')==['no-store'] and not head(a,'Set-Cookie') and '<script' not in article(a),'no store, no cookie, no script of its own',a.headers)
 f=article(a);ok(all(re.search(r'<label for="%s">[^<]+</label><(?:input|textarea)[^>]*id="%s"'%(i,i),f) for i in ('cd-name','cd-email','cd-message')) and '>Name (optional)<' in f and '<button type="submit">Send message</button>' in f and re.search(r'name="cd_website" tabindex="-1" autocomplete="off"',f),'labels, button, trap outside the tab order')
 mode('block');a=send();ok(status(a)==FAILED and kept(a) and 'was sent' not in a.text,'blocked mail: honest, the words stay',status(a));ok(head(a,'Cache-Control')==['no-store'],'no store after a POST')
 mode('catch');fresh();a=send();ok(status(a)=='Your message was sent.' and '<form class="cd-form"' not in a.text,'sent',status(a));m=mails();ok(len(m)==1,'one letter, no copy',m);m=m[0]
 ok(m['to']=='info@cyberdat.eu' and m['subject']=='Message from the CyberDat contact form' and m['headers']==['Content-Type: text/plain; charset=UTF-8','From: CyberDat <info@cyberdat.eu>','Reply-To: ada@example.org'] and m['message']=='Name: Ada Example\nEmail: ada@example.org\n\nA short question about one of your articles.\nSecond line: ä 🚀 <b>.\n' and not m['attachments'],'the letter',m)
 ok('A short question' not in php('php',"global $wpdb;$o='';foreach(['options','posts','postmeta','comments','usermeta'] as $t){$o.=json_encode($wpdb->get_results('SELECT * FROM '.$wpdb->$t));}return $o;"),'the message is nowhere in the database')
 for label,change,word in (('no address',{'cd_email':''},'valid email'),('a broken address',{'cd_email':'ada@'},'valid email'),('a header in the address',{'cd_email':'ada@example.org\r\nBcc: x@example.org'},'valid email'),('two addresses',{'cd_email':'ada@example.org, x@example.org'},'valid email'),('19 characters',{'cd_message':'ä'*19},'20 and 5,000'),('5,001 characters',{'cd_message':'x'*5001},'20 and 5,000'),('spaces',{'cd_message':' '*50},'20 and 5,000')):
  a=send(change);ok(word in a.text and 'aria-invalid="true"' in a.text and status(a).startswith('Please check') and len(mails())==1,label,status(a))
 ok('value="Ada Example"' in send({'cd_email':'x'}).text,'the other fields stay')
 a=send({'cd_name':'Ada\r\nBcc: x@example.org'});ok(status(a)=='Your message was sent.' and mails()[-1]['message'].startswith('Name: Ada Bcc: x@example.org\nEmail:') and not any('Bcc' in h for h in mails()[-1]['headers']),'a header in the name is only text');fresh()
 k=len(mails());ok(status(send({'cd_website':'https://x.example'}))==FAILED,'the trap');ok(status(send(age=1)).startswith('Please wait') and kept(send(age=0)),'faster than three seconds');ok(status(send(age=90000)).startswith('This page was open'),'a day old')
 a=send(raw=dict(GOOD,cd_time='%d.%s'%(time.time()-10,'0'*32)));ok(status(a).startswith('This page was open') and len(mails())==k,'a stamp that is not ours');a=send(raw={'cd_message[]':'x'});ok(a.code==200 and len(mails())==k,'no text at all')
 for length in (20,5000):ok(status(send({'cd_message':'ä'*length},ip='198.51.100.%d'%(20+length%7)))=='Your message was sent.','%d characters'%length)
 fresh();got=[status(send()) for _ in range(5)];ok(got==['Your message was sent.']*3+[FAILED]*2,'three letters of one address',got);ok(status(send(ip='203.0.113.9'))=='Your message was sent.','another address may write')
 rows=json.loads(php('php',"global $wpdb;return $wpdb->get_results(\"SELECT option_name,option_value FROM {$wpdb->options} WHERE option_name LIKE '%cyberdat_contact%'\",ARRAY_A);"));ok(len(rows)==5 and '198.51' not in json.dumps(rows) and '203.0' not in json.dumps(rows),'the address is kept only as a hash',rows)
 ok(json.loads(php('php',"$t=wp_next_scheduled('cyberdat_forget_visitors');return $t-time();"))<=600,'a timer for forgetting it')
 php('php',"global $wpdb;$k=$wpdb->get_col(\"SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE '_transient_timeout_cyberdat_contact_v_%' ORDER BY option_id\");update_option($k[0],time()-1);set_transient('cyberdat_cvss_v_x',[1,1],600);update_option('_transient_timeout_cyberdat_cvss_v_x',time()-1);wp_clear_scheduled_hook('cyberdat_forget_visitors');do_action('cyberdat_forget_visitors');return 1;")
 ok(json.loads(php('php',"global $wpdb;return [(int)$wpdb->get_var(\"SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE '%cyberdat_contact_v_%' OR option_name LIKE '%cyberdat_cvss_v_%'\"),(bool)wp_next_scheduled('cyberdat_forget_visitors')];"))==[2,True],'forgotten after ten minutes, the rest waits for its own')
 fresh();got=[status(send(ip='203.0.113.%d'%(10+i))) for i in range(31)];ok(got==['Your message was sent.']*30+[FAILED],'thirty an hour for the whole site',got.count('Your message was sent.'))
 fresh();php('php',"return update_option('cyberdat_contact_hour',[time()-1,30]);");ok(status(send())=='Your message was sent.','the next hour');fresh()

def server(cert,tls=True):
 """A mail server with STARTTLS and a login, one letter at a time. Returns its port and what it heard."""
 heard=[];s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('127.0.0.1',0));s.listen(5);ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert+'.pem',cert+'.key')
 def talk(c):
  enc=False;f=c.makefile('rb');say=lambda t:c.sendall(t.encode()+b'\r\n');say('220 test')
  while True:
   l=f.readline()
   if not l:return
   t=l.decode('utf-8','replace').strip();heard.append((enc,t));u=t.upper()
   if u.startswith('EHLO'):say('250-test\r\n'+('250-STARTTLS\r\n' if tls and not enc else '')+'250 AUTH LOGIN')
   elif u=='STARTTLS' and not tls:say('502 not here')
   elif u=='STARTTLS':say('220 go');c=ctx.wrap_socket(c,server_side=True);f=c.makefile('rb');enc=True
   elif u.startswith('AUTH LOGIN'):
    for q in ('VXNlcm5hbWU6','UGFzc3dvcmQ6'):say('334 '+q);heard.append((enc,base64.b64decode(f.readline()).decode()))
    say('235 ok')
   elif u=='DATA':
    say('354 go');b=b''
    while not b.endswith(b'\r\n.\r\n'):b+=f.readline()
    heard.append((enc,b.decode('utf-8')));say('250 kept')
   elif u=='QUIT':say('221 bye');c.close();return
   else:say('250 ok')
 def run():
  while True:
   try:c,_=s.accept()
   except OSError:return
   try:talk(c)
   except (OSError,ssl.SSLError) as e:heard.append((False,'broken '+type(e).__name__))
 threading.Thread(target=run,daemon=True).start();return s.getsockname()[1],heard,s
def smtp():
 good,other=str(T/'good'),str(T/'other')
 for c in (good,other):subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',c+'.key','-out',c+'.pem'],check=True,capture_output=True)
 secret='made-up-'+secrets.token_hex(6);mode('send');run=lambda p:extra(CYBERDAT_SMTP_HOST='localhost',CYBERDAT_SMTP_PORT=p,CYBERDAT_SMTP_USER='box@example.invalid',CYBERDAT_SMTP_PASS=secret)
 p,heard,s=server(good);run(p);serve(good+'.pem');fresh();a=send();ok(status(a)=='Your message was sent.','sent through the mail server',(status(a),heard));ok(all(e for e,t in heard if t==secret or 'Subject' in t or t.startswith('MAIL')) and any(t==secret for _,t in heard),'login and letter only inside TLS')
 letter=next(t for _,t in heard if 'Subject:' in t);ok('Reply-To: ada@example.org' in letter and 'To: info@cyberdat.eu' in letter and 'Subject: Message from the CyberDat contact form' in letter and 'text/plain; charset=UTF-8' in letter,'the letter on the wire',letter);ok(secret not in a.text,'the password is not on the page');s.close()
 p,heard,s=server(other);run(p);a=send();ok(status(a)==FAILED and kept(a) and not any(secret==t or 'Subject' in t for _,t in heard),'a certificate nobody vouches for: nothing is sent',heard);ok(secret not in a.text,'no password in the error');s.close()
 p,heard,s=server(good,tls=False);run(p);a=send(ip='203.0.113.77');ok(status(a)==FAILED and not any(secret==t or 'Subject' in t for _,t in heard),'a server without TLS: nothing is sent',heard);s.close()
 extra(CYBERDAT_SMTP_HOST='localhost');ok(status(send(ip='203.0.113.78'))==FAILED,'half a configuration: nothing is sent');extra()
 got=json.loads(php('php',"require_once ABSPATH.WPINC.'/PHPMailer/PHPMailer.php';require_once ABSPATH.WPINC.'/PHPMailer/SMTP.php';$m=new PHPMailer\\PHPMailer\\PHPMailer();$o=[];foreach([465,587] as $p){cyberdat_contact_use_smtp($m,['HOST'=>'h','PORT'=>$p,'USER'=>'u','PASS'=>'p']);$o[]=[$m->Mailer,$m->SMTPSecure,$m->SMTPAuth,$m->SMTPOptions['ssl'],$m->SMTPDebug];}return $o;"));ok([g[1] for g in got]==['ssl','tls'] and all(g[0]=='smtp' and g[2] and g[3]=={'verify_peer':True,'verify_peer_name':True,'allow_self_signed':False} and g[4]==0 for g in got),'TLS from the first byte on 465',got)
 mode('block');fresh()

def line():
 new='CyberDat Editorial · Written with AI · Reviewed by a human editor · AI illustration · 31 Dec 2026'
 a=ask('/approved/').text;ok(new in a and a.count('Written with AI')==1,'the page of the article');ok(new in ask('/feed/').text and ask('/feed/').text.split('<title>An approved article')[1].split('</item>')[0].count('Written with AI · Reviewed')<=2,'the feed')
 r=json.loads(ask('/wp-json/wp/v2/posts?slug=approved').text)[0]['content']['rendered'];ok(new in r and r.count('Written with AI')==1,'REST',r)
 for p in ('/not-reviewed/','/wp-json/wp/v2/posts?slug=not-reviewed'):t=ask(p).text;ok('AI-assisted draft' in t and 'Written with AI' not in t,'not approved: '+p)
 ok(json.loads(php('php',"$f=get_post(get_page_by_path('approved',OBJECT,'post'));return [str_contains($f->post_content,'Written'),cyberdat_written_with_ai(cyberdat_written_with_ai('<p class=\"ai-article__by\">CyberDat Editorial · Reviewed by a human editor ·</p>')),cyberdat_written_with_ai('<p>Reviewed by a human editor</p>')];"))==[False,'<p class="ai-article__by">CyberDat Editorial · Written with AI · Reviewed by a human editor ·</p>','<p>Reviewed by a human editor</p>'],'stored text untouched, AI News too, never twice, no other sentence')

def visitors():
 own=lambda u:not re.match(r'(?:https?:)?//',u) or u.startswith(BASE)
 for p in OPEN+['/impressum/','/approved/embed/']:
  a=ask(p);t=a.text;loads=[html.unescape(u) for tag in re.findall(r'<(?:script|img|iframe|source|video|audio|embed|object)\b[^>]*>',t) for u in re.findall(r'\b(?:src|data|poster)="([^"]+)"',tag)]+[html.unescape(re.search(r'''href=["']([^"']+)''',l)[1]) for l in re.findall(r'<link\b[^>]*>',t) if re.search(r'''rel=["'][^"']*(?:stylesheet|preload|prefetch|preconnect|icon|modulepreload)''',l)]+re.findall(r'url\(["\']?([^"\')]+)',t)
  ok(all(own(u) or u.startswith('data:') for u in loads),'only from our server: '+p,[u for u in loads if not own(u)])
  ok('s.w.org' not in t and 'wp-emoji' not in t and 'gravatar' not in t,'no emoji helper: '+p)
  if p!='/wp-login.php':ok(not head(a,'Set-Cookie'),'no cookie: '+p)
 for p in DATAWAYS:a=ask(p);ok(not head(a,'Set-Cookie') and 's.w.org' not in a.text,'feeds and data: '+p)
 ok('🚀' in ask('/feed/').text,'emoji in the feed stay letters')
 for p in AUTHORS:a=ask(p);ok(a.code==404 and not head(a,'Location') and LOGIN not in a.text.lower().replace('quorvexnice',LOGIN if p.startswith('/wp') else ''),'closed: '+p,(a.code,head(a,'Location')))
 for p in OPEN+DATAWAYS+AUTHORS+['/impressum/']:
  a=ask(p);t=a.text.lower()+json.dumps(a.headers).lower()
  if 'quorvex' in p:t=t.replace('quorvexnice','')
  ok(LOGIN not in t,'no login name in '+p,re.findall('.{60}quorvex.{40}',t)[:3])
 f=ask('/feed/').text;ok(set(re.findall(r'<dc:creator><!\[CDATA\[(.*?)\]\]>',f))=={'CyberDat Editorial'},'the author of the feed');o=json.loads(ask(DATAWAYS[-3]).text);ok(o['author_name']=='CyberDat Editorial' and o['author_url'].rstrip('/')==BASE,'oEmbed',o)
 ok('users' not in ask('/wp-sitemap.xml').text,'no sitemap of authors')
 nonce=re.search(r'createNonceMiddleware\(\s*"([0-9a-f]+)"',ask('/wp-admin/post-new.php',cookie=ADMIN).text)[1];H={'X-WP-Nonce':nonce}
 for p,c in (('/wp-json/wp/v2/users?context=edit',200),('/wp-json/wp/v2/users/me?context=edit',200),('/wp-json/wp/v2/pages?status=any&context=edit',200)):a=ask(p,cookie=ADMIN,headers=H);ok(a.code==c,'the editor works as before: '+p,(a.code,a.text[:300]))
 ok('quorvexlogin' in ask('/wp-json/wp/v2/users?context=edit',cookie=ADMIN,headers=H).text and ask('/author/quorvexnice/',cookie=ADMIN).code==200 and 'wp-emoji' in ask('/wp-admin/post-new.php',cookie=ADMIN).text,'the administrator sees users, and wp-admin keeps its emoji')
 graph=json.loads(php('php',"""return apply_filters('rank_math/json_ld',['publisher'=>['@type'=>['Person','Organization'],'@id'=>'x#person','name'=>'Quorvex Display','logo'=>['@type'=>'ImageObject']],'ProfilePage'=>['@type'=>'Person','@id'=>'y','name'=>'Quorvex Display','url'=>'/author/quorvexnice/'],'WebPage'=>['@type'=>'WebPage','name'=>'P'],'richSnippet'=>['@type'=>'NewsArticle','author'=>['@id'=>'y','name'=>'Quorvex Display'],'publisher'=>['@id'=>'x#person'],'@graph'=>[['@type'=>'Thing','author'=>['@type'=>'Person','name'=>'Quorvex Display']]]]],null);"""))
 ok(LOGIN not in json.dumps(graph).lower() and 'Person' not in json.dumps(graph).replace('x#person','') and graph['richSnippet']['author']=={'@type':'Organization','@id':'x#person','name':'CyberDat','url':BASE+'/'} and graph['publisher']['@type']=='Organization' and graph['WebPage']['name']=='P','schema: the organization is the author',graph)
 ok(json.loads(php('php',"return [apply_filters('rank_math/sitemap/index/entry',['loc'=>'x'],'author'),apply_filters('rank_math/sitemap/index/entry',['loc'=>'x'],'post'),apply_filters('rank_math/sitemap/author/query',['number'=>5])['include'],apply_filters('rank_math/opengraph/facebook/article_author','x'),apply_filters('rank_math/sitemap/entry',['loc'=>'x'],'post',get_page_by_path('impressum')),apply_filters('rank_math/sitemap/entry',['loc'=>'x'],'post',get_page_by_path('sources'))];"))==[False,{'loc':'x'},[0],False,False,{'loc':'x'}],'the same for Rank Math')

WEB=None
def serve(ca=None):
 global WEB
 if WEB:WEB.terminate();WEB.wait()
 WEB=subprocess.Popen(['php','-d','display_errors=0',*(['-d','openssl.cafile='+ca] if ca else []),'-S',HOST,'-t',str(S),str(S/'router.php')],stdout=subprocess.DEVNULL,stderr=(T/'web.log').open('ab'),env={**os.environ,'PHP_CLI_SERVER_WORKERS':'4'},start_new_session=True)
 for _ in range(100):
  try:socket.create_connection(('127.0.0.1',PORT),1).close();return
  except OSError:time.sleep(.1)
 raise RuntimeError('no web server')
try:
 db('make');build();pages();serve()
 for part in (texts,impressum,line,visitors,contact,smtp):part()
 log=(T/'web.log').read_text(errors='replace');ok(not re.search(r'PHP (?:Fatal|Warning|Notice|Parse)',log),'no PHP message',re.findall(r'.*PHP (?:Fatal|Warning|Notice|Parse).*',log)[:5]);ok('A short question' not in log and '198.51' not in log,'nothing of a letter in the log')
 print(json.dumps({'status':'PASS','checks':n}))
finally:
 if WEB:
  import signal
  try:os.killpg(WEB.pid,signal.SIGTERM)
  except OSError:pass
 db();shutil.rmtree(T,ignore_errors=True)
