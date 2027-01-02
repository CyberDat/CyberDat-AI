"""The section Guides, its six guides and the command that publishes them, on a real WordPress with its own database, over HTTP.
Needs CDCA_C2_TEST_SOCKET and CDCA_C2_TEST_WP_ROOT, as the other database tests; no network. Rank Math is not part of this repository:
its filters are asked here as it asks them, the real plugin was tried on the local stand."""
import html,http.client,json,os,pathlib,re,secrets,shutil,signal,socket,subprocess,tempfile,time
R=pathlib.Path(__file__).resolve().parents[1];SOCK=os.environ['CDCA_C2_TEST_SOCKET'];CORE=pathlib.Path(os.environ['CDCA_C2_TEST_WP_ROOT']);THEME=R/'wp-content/themes/cyberdat'
BOOK=json.loads((THEME/'inc/guides.json').read_text(encoding='utf-8'));HUB=BOOK['hub'];GUIDES=sorted(BOOK['guides'],key=lambda g:g['order']);SLUGS=[g['slug'] for g in GUIDES];TEXT={s:(R/'deploy/guides/texts'/(s+'.html')).read_text(encoding='utf-8').replace('\r\n','\n') for s in SLUGS}
n=0
def ok(v,label,seen=None):
 global n;n+=1
 if not v:raise AssertionError('FAIL '+label+('' if seen is None else ': '+str(seen)[:1500]))
def port():
 s=socket.socket();s.bind(('127.0.0.1',0));p=s.getsockname()[1];s.close();return p
T=pathlib.Path(tempfile.mkdtemp(prefix='cd-guides-'));S=T/'site';PORT=port();HOST='127.0.0.1:%d'%PORT;BASE='http://'+HOST;DB='cyberdat_guides_isolated'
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
define('WP_HOME','%s');define('WP_SITEURL','%s');define('WP_ENVIRONMENT_TYPE',getenv('CD_TEST_KIND')?:'local');define('DISABLE_WP_CRON',true);define('AUTOMATIC_UPDATER_DISABLED',true);define('WP_DEBUG',false);
%s$table_prefix='wp_';if(!defined('ABSPATH')){define('ABSPATH',__DIR__.'/');}require_once ABSPATH.'wp-settings.php';
"""%(DB,SOCK,BASE,BASE,keys))
 # The formats as the site has them: registered outside of this repository, each at the root. X-Test-Rank: what Rank Math would be given.
 (S/'wp-content/mu-plugins/test.php').write_text("""<?php
add_filter('pre_http_request',static fn()=>new WP_Error('no_network','No network.'),PHP_INT_MAX);add_filter('pre_wp_mail',static fn()=>false,PHP_INT_MAX);
add_action('init',static function(){register_taxonomy('editorial_format','post',['public'=>true,'hierarchical'=>true,'show_in_rest'=>true,'rewrite'=>false]);foreach(['news','analysis','guides'] as $s){add_rewrite_rule('^'.$s.'/page/([0-9]+)/?$','index.php?editorial_format='.$s.'&paged=$matches[1]','top');add_rewrite_rule('^'.$s.'/?$','index.php?editorial_format='.$s,'top');}});
add_filter('term_link',static fn($u,$t,$x)=>$x==='editorial_format'?home_url('/'.$t->slug.'/'):$u,10,3);
if(isset($_SERVER['HTTP_X_TEST_RANK'])){define('RANK_MATH_VERSION','0');add_action('wp_head',static function(){$o=[];foreach(['frontend/title','frontend/description','opengraph/facebook/og_title','opengraph/facebook/og_description','opengraph/twitter/twitter_title','opengraph/twitter/twitter_description','opengraph/facebook/image','opengraph/twitter/image','opengraph/facebook/article_section','opengraph/type','frontend/canonical'] as $f){$o[$f]=apply_filters('rank_math/'.$f,'as before');}
$o['ld']=apply_filters('rank_math/json_ld',['publisher'=>['@type'=>['Person','Organization'],'@id'=>'x#person','name'=>'quorvexlogin'],'WebPage'=>['@type'=>'WebPage','@id'=>'y','inLanguage'=>'en-US'],'richSnippet'=>['@type'=>'BlogPosting','author'=>['@type'=>'Person','name'=>'quorvexlogin']],'BreadcrumbList'=>['@type'=>'BreadcrumbList']],null);echo '<script type="test/json">',json_encode($o,JSON_HEX_TAG),'</script>';});}
""")
 (S/'router.php').write_text("""<?php
$p=urldecode(parse_url($_SERVER['REQUEST_URI'],PHP_URL_PATH));$f=__DIR__.$p;if($p!=='/'&&is_file($f)){return false;}
$_SERVER['SCRIPT_NAME']=$_SERVER['PHP_SELF']='/index.php';chdir(__DIR__);require __DIR__.'/index.php';
""")
def php(*a,good=True,kind='local'):
 r=subprocess.run(['php',str(R/'tests/lib/guides-site.php'),str(S),a[0],HOST,*a[1:]],capture_output=True,text=True,timeout=120,env={**os.environ,'CD_TEST_KIND':kind})
 if good and r.returncode:raise AssertionError('php %s: %s%s'%(a[0],r.stdout,r.stderr))
 return r.stdout if good else (r.returncode,r.stdout)
def run(code):return json.loads(php('php',code))
class Answer:pass
def ask(path,rank=False):
 c=http.client.HTTPConnection('127.0.0.1',PORT,timeout=60);c.request('GET',path,headers={'X-Test-Rank':'1'} if rank else {});r=c.getresponse();a=Answer();a.code=r.status;a.to=r.getheader('Location');a.text=r.read().decode('utf-8','replace');c.close();return a
def told(path):return json.loads(re.search(r'<script type="test/json">(.*?)</script>',ask(path,True).text,re.S)[1])
def main(a):return re.search(r'<main\b.*?</main>',a.text,re.S)[0]
plain=lambda s:re.sub(r'\s+',' ',html.unescape(re.sub(r'<[^>]+>',' ',s))).strip()
ID="(int)get_posts(['name'=>'%s','post_status'=>'any','fields'=>'ids'])[0]"

def command():
 """The command: what it adds, what it leaves, the way back to every byte."""
 before=php('rows');out=php('guides','check');ok(out.count('missing, is published by apply')==6 and php('rows')==before,'check changes nothing',out)
 for kind in ('production',):
  for what in (('check',),('apply',str(T/'no.json'))):
   code,out=php('guides',*what,good=False,kind=kind);ok(out.count('REFUSED')==6 and code==(what[0]=='apply') and php('rows')==before and not (T/'no.json').exists(),'production refuses what the owner has not tested: '+what[0],out)
 book=THEME/'inc/guides.json';was=book.read_bytes()
 ok(php('guides','apply',str(T/'a.json')).endswith('a.json\n'),'apply');after=php('rows');ok(after!=before,'there they are')
 ok('nothing to do' in php('guides','apply',str(T/'b.json')) and php('rows')==after and not (T/'b.json').exists(),'a second run changes nothing')
 ok(run("$o=[];foreach(cyberdat_guides() as $p){$o[]=[$p->post_name,$p->post_status,wp_get_post_terms($p->ID,'editorial_format',['fields'=>'slugs']),get_post_type(get_post_thumbnail_id($p)),get_post_meta(get_post_thumbnail_id($p),'_wp_attachment_image_alt',true)!=='',array_filter(array_keys(get_post_meta($p->ID)),fn($k)=>str_contains($k,'cdca')||str_contains($k,'robots'))];}return $o;")==[[s,'publish',['guides'],'attachment',True,[]] for s in SLUGS],'six posts of the format guides with a picture, nothing of the queue and no noindex')
 ok(run("$o=[];foreach(cyberdat_guides() as $p){$o[$p->post_name]=trim(preg_replace('~(?:\\s*<!-- /?wp:html -->\\s*)+~',\"\\n\",$p->post_content));}return $o;")=={s:re.sub(r'</section>\s*<section','</section>\n<section',TEXT[s].strip()) for s in SLUGS},'the texts are stored as they are')
 pictures=run("return array_map(fn($p)=>[hash_file('sha256',get_attached_file(get_post_thumbnail_id($p))),hash_file('sha256',get_theme_file_path('/assets/guides/stills/'.cyberdat_guide_entry($p)['hero'].'.webp'))],cyberdat_guides());");ok(len(pictures)==6 and all(a==b for a,b in pictures),'the picture of the post is the still one of its first picture')
 ok('6 guides removed' in php('guides','rollback',str(T/'a.json')) and php('rows')==before,'the rollback gives the database and the uploads back, byte for byte')
 ok('nothing to do' not in php('guides','rollback',str(T/'a.json')) and php('rows')==before,'a second rollback finds nothing')
 run("return wp_insert_post(['post_title'=>'Mine','post_name'=>'check-file-hash','post_status'=>'draft','post_content'=>'Mine.']);");mine=php('rows');code,out=php('guides','apply',str(T/'c.json'),good=False);ok(code==1 and 'check-file-hash' in out and php('rows')==mine and not (T/'c.json').exists(),'another post at the address stops it before anything is written',out)
 run("return (bool)wp_delete_post("+ID%'check-file-hash'+",true);");ok(php('rows')==before,'as before')
 php('guides','apply',str(T/'d.json'));run("return wp_update_post(wp_slash(['ID'=>"+ID%'read-email-headers'+",'post_title'=>'My title','post_content'=>'<section id=\"s0\"><h2>Mine</h2><p>My \"own\" words.</p></section>']));");run("return (bool)wp_trash_post("+ID%'check-file-hash'+");")
 edited=php('rows');out=php('guides','apply',str(T/'e.json'));ok('nothing to do' in out and 'changed by an editor' in out and 'trash' in out and php('rows')==edited,'neither an edited guide nor one in the trash is touched',out)
 code,out=php('guides','rollback',str(T/'d.json'),good=False);ok(code==1 and 'check-file-hash' in out and php('rows')==edited,'the rollback stops at a changed guide',out)
 ok([g['slug'] in ask('/guides/').text for g in GUIDES]==[False]+[True]*5 and 'My title' in ask('/guides/').text,'the section shows what is published')
 run("foreach(get_posts(['numberposts'=>-1,'post_status'=>'any,trash','meta_key'=>'_cyberdat_guide','fields'=>'ids']) as $i){wp_delete_attachment(get_post_thumbnail_id($i),true);wp_delete_post($i,true);}return 1;")
 # one of them tested: production takes this one only
 data=json.loads(was);next(g for g in data['guides'] if g['slug']=='read-email-headers')['owner_tested']=True
 try:
  book.write_text(json.dumps(data,ensure_ascii=False),encoding='utf-8');out=php('guides','apply',str(T/'f.json'),kind='production');ok(out.count('REFUSED')==5 and '1 guides published' in out and run("return array_column(cyberdat_guides(),'post_name');")==['read-email-headers'],'production takes the tested one',out)
 finally:book.write_bytes(was)
 ok(ask('/guides/read-email-headers/').code==200 and '/guides/read-email-headers/' not in re.search(r'<header\b.*?</header>',ask('/').text,re.S)[0] and 'href="/guides/check-file-hash/"' not in ask('/guides/read-email-headers/').text,'one guide alone: its page is open and links no guide that is not out')
 php('guides','rollback',str(T/'f.json'));php('guides','apply',str(T/'g.json'))

def addresses():
 for s in SLUGS:
  a=ask('/guides/%s/'%s);ok(a.code==200 and ' class="cg ' in main(a),'the page of '+s,a.code);b=ask('/%s/'%s);ok((b.code,b.to)==(301,BASE+'/guides/%s/'%s),'the old address leads there: '+s,(b.code,b.to))
 ok([(a.code,a.to) for a in map(ask,('/a-story/','/both/','/an-analysis/','/plain-post/','/news/','/analysis/','/guides/','/tools/'))]==[(200,None)]*8,'everything else keeps its address')
 ok([(a.code,a.to) for a in map(ask,('/guides/a-story/','/guides/both/'))]==[(301,BASE+'/a-story/'),(301,BASE+'/both/')],'news below /guides/ leads to its own address');ok([ask(p).code for p in ('/guides/page/2/','/guides/nothing/','/guides/nothing/more/')]==[404]*3,'404')
 b=ask('/guides/read-email-headers');ok(b.code==301 and b.to==BASE+'/guides/read-email-headers/','with the slash at the end',b.to)
 ok(run("return array_map(fn($s)=>get_permalink(get_posts(['name'=>$s])[0]),['a-story','both','plain-post','read-email-headers']);")==[BASE+x for x in ('/a-story/','/both/','/plain-post/','/guides/read-email-headers/')],'permalinks')
 i=run('return '+ID%'read-email-headers'+';');ok(ask('/?p=%d'%i).to==BASE+'/guides/read-email-headers/','the short link');ok(not run("return array_filter(array_keys((array)$GLOBALS['wpdb']->get_var(\"SELECT option_value FROM {$GLOBALS['wpdb']->options} WHERE option_name='rewrite_rules'\")),fn($k)=>str_contains((string)$k,'cyberdat_guide'));"),'no rule in the database')

def section():
 a=ask('/guides/');m=main(a);ok(a.text.count('<h1')==1 and '<h1>%s</h1>'%HUB['h1'] in a.text and 'data-scene="guides"' in a.text,'one H1, the head with its picture')
 data=json.loads(re.search(r'<script type="application/json" data-scene-data>(.*?)</script>',a.text,re.S)[1]);ok(data=={'guides':[g['short'] for g in GUIDES]} and '6 guides' in plain(m),'the names on the trail come from the published guides',data)
 ok(re.findall(r'<article class="gc"><a href="([^"]+)"',m)==[BASE+'/guides/%s/'%s for s in SLUGS],'six cards in order')
 for i,g in enumerate(GUIDES,1):
  c=re.findall(r'<article class="gc">.*?</article>',m,re.S)[i-1];ok(plain(c)=='%d %s %s %d steps %s'%(i,g['h1'],g['card'],g['steps'],', '.join(g['needs'])) and 'data-scene-card="%s"'%g['hero'] in c and 'guide-scenes/'+g['scene_file'] in c and 'stills/%s.webp'%g['hero'] in c and 'alt=""' in c,'card '+g['slug'],plain(c))
 ok([len(re.findall('assets/(?:css/guides.css|js/section-scenes/guides.js)',ask(p).text)) for p in ('/guides/','/news/','/a-story/','/','/tools/')]==[2,0,0,0,0] and all('guide-scenes' not in ask(p).text and 'assets/js/guides.js' not in ask(p).text for p in ('/news/','/a-story/','/','/tools/')),'no file of the guides on other pages')
 run("return wp_update_post(['ID'=>"+ID%'event-id-4625-splunk-alert'+",'post_status'=>'draft']);");a=ask('/guides/');ok('5 guides' in a.text and '"Password guessing"' not in a.text and a.text.count('class="gc"')==5,'a guide that is no longer out is not counted');run("return wp_publish_post("+ID%'event-id-4625-splunk-alert'+");")
 run("$i=wp_insert_post(['post_title'=>'A guide of an editor -- new','post_name'=>'own-guide','post_status'=>'publish','post_excerpt'=>'Short.','post_content'=>'<section id=\"a\"><h2>Step 1: x</h2><p>[guide_picture name=\"nothing\"]</p></section>']);wp_set_object_terms($i,'guides','editorial_format');return $i;")
 a=ask('/guides/');ok('7 guides' in a.text and re.findall(r'<article class="gc"><a href="([^"]+)"',a.text)[6]==BASE+'/guides/own-guide/','a guide without an entry comes last');b=ask('/guides/own-guide/');ok(b.code==200 and '1 step<' in b.text and 'data-scene-fig' not in b.text and '[guide_picture' not in b.text,'and has its page; an unknown picture gives nothing')
 run("return (bool)wp_delete_post("+ID%'own-guide'+",true);")

def guide():
 for g in GUIDES:
  a=ask('/guides/%s/'%g['slug']);m=main(a);s=g['slug'];body=re.search(r'<div class="text">(.*?)<section aria-labelledby="cg-next">',m,re.S)[1]
  ok(a.text.count('<h1')==1 and '<h1>%s</h1>'%html.escape(g['h1'],quote=False) in m and plain(re.search(r'<p class="dek">.*?</p>',m)[0])==g['dek'],s+': headline and the line below it')
  ok(plain(re.search(r'<div class="meta">.*?</div>',m,re.S)[0])=='GUIDE %d January 2027 %d steps'%(int(g['date'][8:]),g['steps']),s+': label, date, steps',plain(re.search(r'<div class="meta">.*?</div>',m,re.S)[0]));ok('CyberDat Editorial · Written with AI · Reviewed by a human editor' in plain(m),s+': the line of the editor')
  want=[(x[0],x[1]) if isinstance(x,list) else (x['id'],x.get('label') or x.get('title') or x.get('text')) for x in g['contents']];ok([(i,plain(t)) for i,t in re.findall(r'<a href="#([\w-]+)">(.*?)</a>',re.search(r'<nav class="toc".*?</nav>',m,re.S)[0])]==want,s+': contents beside the text',want)
  ok(re.findall(r'<section id="([\w-]+)">',body)==[x[0] for x in want],s+': the ids are there')
  text=TEXT[s];sub=lambda h,tag:re.findall(r'<%s\b[^>]*>.*?</%s>'%(tag,tag),h,re.S);norm=lambda x:html.unescape(re.sub(r' translate="no"','',x)).replace('\u00a0',' ')
  ok([norm(x) for x in sub(body,'pre')]==[norm(x) for x in sub(text,'pre')] and len(sub(text,'pre'))>0,s+': every command is as it was written',next(((x,y) for x,y in zip(sub(body,'pre'),sub(text,'pre')) if norm(x)!=norm(y)),None))
  ok([norm(x) for x in sub(body,'table')]==[norm(x) for x in sub(text,'table')] and re.findall(r'data-l="[^"]*"',body)==re.findall(r'data-l="[^"]*"',text),s+': tables with their data-l')
  rest=lambda h:plain(re.sub(r'<figure.*?</figure>|\[guide_picture[^\]]*\]|<p>\s*</p>','',norm(h),flags=re.S));ok(rest(body)==rest(text) and '<p></p>' not in body and '<br' not in body.replace('<br>','') ,s+': the text word for word',[(x,y) for x,y in zip(rest(body).split(),rest(text).split()) if x!=y][:3])
  figs=re.findall(r'<figure.*?</figure>',m,re.S);names=[g['hero']]+re.findall(r'\[guide_picture name="([\w-]+)"\]',text);by={p['name']:p for p in g['pictures']}
  ok([re.search(r'data-scene-fig="([\w-]+)"',f)[1] for f in figs]==names,s+': its pictures in their places')
  for f,x in zip(figs,names):ok(html.unescape(re.search(r' alt="([^"]*)"',f)[1])==by[x]['alt'] and plain(re.search(r'<figcaption><span>(.*?)</span>',f,re.S)[1])==by[x]['caption'] and 'stills/%s.webp'%x in f and 'stills/%s-phone.webp'%x in f and 'data-still="%s"'%by[x].get('still',8) in f and re.search(r'<button[^>]* hidden>Pause</button>',f) and 'width="1200" height="675"' in f,s+': picture '+x,f)
  ok(figs[0].count('loading="eager"')==1 and all('loading="lazy"' in f for f in figs[1:]),s+': only the first picture is fetched at once')
  ok('article-v3.css' not in a.text and a.text.count('assets/js/section-scenes/engine.js')==1 and '<button' not in body.replace('<button class="pause"',''),s+': no Copy button without JavaScript, the engine once')
 a=main(ask('/guides/read-email-headers/'));ok(re.findall(r'<li><a href="([^"]+)"><span>(\w+)</span>',a)==[(BASE+'/tools/email-header-analyzer/','Tool')]+[(BASE+'/guides/%s/'%s,'Guide') for s in next(g for g in GUIDES if g['slug']=='read-email-headers')['guides']],'Read next',re.findall(r'<li><a href="([^"]+)"><span>(\w+)</span>',a))
 ok('&#8220;yes&#8221;' in ask('/a-story/').text or '“yes”' in ask('/a-story/').text,'a story of News still gets its quotes set');ok(ask('/guides/read-email-headers/feed/').code==200 and 'data-scene-fig' not in ask('/guides/feed/').text and ask('/guides/feed/').text.count('<item>')==6,'the feed of the section')

def elsewhere():
 rel=lambda p:re.findall(r'href="[^"]*/guides/([\w-]+)/"',(re.search(r'<nav class="cyberdat-tool-related" aria-labelledby="tool-guides">.*?</nav>',ask(p).text,re.S) or [''])[0])
 ok({t:rel('/tools/%s/'%t) for t in ('email-header-analyzer','cvss-calculator','lotl-command-analyzer','log-anonymizer')}=={t:[g['slug'] for g in GUIDES if t in g['tools']] for t in ('email-header-analyzer','cvss-calculator','lotl-command-analyzer','log-anonymizer')},'tools link their guides')
 run("return wp_update_post(['ID'=>"+ID%'read-email-headers'+",'post_status'=>'draft']);");ok(rel('/tools/email-header-analyzer/')==[] and 'href="/guides/read-email-headers/"' not in ask('/guides/find-infected-computer-wireshark/').text,'only while the guide is out');run("return wp_publish_post("+ID%'read-email-headers'+");")
 news=main(ask('/news/'));ok('A story of the news' in news and not any(g['h1'] in html.unescape(news) for g in GUIDES),'no guide in News');ok(run("return array_intersect(array_column(cyberdat_stories(50),'post_name'),%s);"%('['+','.join("'%s'"%s for s in SLUGS)+']'))==[],'nor among the latest stories')
 head=re.search(r'<header\b.*?</header>',ask('/news/').text,re.S)[0];ok('/guides/"' in head and 'Guides' in plain(head),'the menu has Guides');block=run("ob_start();get_template_part('template-parts/home/reading');return ob_get_clean();");ok('All guides' in plain(block) and [u for u in re.findall(r'/guides/([\w-]+)/',block)][:1]!=[] and sum(html.escape(g['h1'],quote=False) in block for g in GUIDES)==4,'the block of the home page opens by itself',plain(block))
 tables=run("return $GLOBALS['wpdb']->get_col(\"SHOW TABLES LIKE '%cdca%'\");");ok(tables==[],'no table of the queue was made',tables)

def search():
 hub=told('/guides/');ok(all(hub[k]==HUB['title'] for k in ('frontend/title','opengraph/facebook/og_title','opengraph/twitter/twitter_title')) and all(hub[k]==HUB['description'] for k in ('frontend/description','opengraph/facebook/og_description','opengraph/twitter/twitter_description')) and hub['opengraph/facebook/image'].endswith('/assets/guides/'+HUB['og_image']) and hub['opengraph/type']=='website' and hub['frontend/canonical']==BASE+'/guides/','words and card of the section',hub)
 ld=list(hub['ld'].values());page=next(x for x in ld if x['@type']=='CollectionPage');ok([(x['position'],x['url'],x['name']) for x in page['mainEntity']['itemListElement']]==[(i,BASE+'/guides/%s/'%g['slug'],g['h1']) for i,g in enumerate(GUIDES,1)] and page['url']==BASE+'/guides/' and 'BlogPosting' not in json.dumps(hub),'CollectionPage with its list',page)
 crumbs=lambda l:[(x['position'],x['item']['@id'],x['item']['name']) for x in next(x for x in l if x['@type']=='BreadcrumbList')['itemListElement']];ok(crumbs(ld)==[(1,BASE+'/','Home'),(2,BASE+'/guides/','Guides')],'breadcrumbs of the section',crumbs(ld))
 for g in GUIDES:
  url=BASE+'/guides/%s/'%g['slug'];t=told('/guides/%s/'%g['slug']);ld=list(t['ld'].values());x=[y for y in ld if y['@type']=='TechArticle']
  ok(t['frontend/title']==t['opengraph/facebook/og_title']==g['title'] and t['frontend/description']==t['opengraph/twitter/twitter_description']==g['description'] and t['opengraph/twitter/image'].endswith(g['og_image']) and t['opengraph/facebook/article_section']=='Guides' and t['opengraph/type']=='as before','words and card: '+g['slug'],t)
  ok(len(x)==1 and x[0]['headline']==g['h1'] and x[0]['url']==url and x[0]['author']=={'@type':'Organization','name':'CyberDat Editorial','url':BASE+'/'} and re.match(r'2027-01-\d\dT',x[0]['datePublished']) and crumbs(ld)[2]==(3,url,g['h1']) and 'quorvex' not in json.dumps(t),'TechArticle of the office: '+g['slug'],x)
  a=ask('/guides/%s/'%g['slug']).text;ok(re.findall(r'<link rel="canonical" href="([^"]+)"',a)==[url] and a.count('<title>')==1 and html.unescape(re.search('<title>(.*?)</title>',a)[1])==g['title'] and 'quorvex' not in a,'without Rank Math: title, one canonical, no login: '+g['slug'],re.findall('<title>.*?</title>',a))
 a=ask('/guides/').text;ok(re.findall(r'<link rel="canonical" href="([^"]+)"',a)==[BASE+'/guides/'],'canonical of the section');t=told('/a-story/');ok({t[k] for k in t if k not in ('ld',)}=={'as before'} and t['ld']['richSnippet']['@type']=='BlogPosting','a story of News keeps all of it',t)
 run("update_post_meta("+ID%'read-email-headers'+",'rank_math_title','Words of an editor');return 1;");t=told('/guides/read-email-headers/');ok(t['frontend/title']=='as before' and t['frontend/description']!='as before','a title an editor writes for himself wins');run("return delete_post_meta("+ID%'read-email-headers'+",'rank_math_title');")
 ok(run("return [get_option('rank-math-options-sitemap'),get_option('rank-math-options-titles'),get_option('rank-math-options-general')];")==[False]*3,'no setting of Rank Math was written')
 maps=lambda on:run("eval('namespace RankMath;class Helper{static function get_settings($k){return $k===\"sitemap.tax_editorial_format_sitemap\"&&%s;}}');return apply_filters('rank_math/sitemap/page_content','');"%on);ok('<loc>'+BASE+'/guides/</loc>' in maps('false') and maps('true')=='','the section is in one sitemap')

WEB=None
def serve():
 global WEB
 WEB=subprocess.Popen(['php','-d','display_errors=0','-S',HOST,'-t',str(S),str(S/'router.php')],stdout=subprocess.DEVNULL,stderr=(T/'web.log').open('ab'),env={**os.environ,'PHP_CLI_SERVER_WORKERS':'4'},start_new_session=True)
 for _ in range(100):
  try:socket.create_connection(('127.0.0.1',PORT),1).close();return
  except OSError:time.sleep(.1)
 raise RuntimeError('no web server')
try:
 db('make');build();php('install');php('seed');serve()
 for part in (command,addresses,section,guide,elsewhere,search):part()
 log=(T/'web.log').read_text(errors='replace');ok(not re.search(r'PHP (?:Fatal|Warning|Notice|Parse)',log),'no PHP message',re.findall(r'.*PHP (?:Fatal|Warning|Notice|Parse).*',log)[:5])
 print(json.dumps({'status':'PASS','checks':n}))
finally:
 if WEB:
  try:os.killpg(WEB.pid,signal.SIGTERM)
  except OSError:pass
 db();shutil.rmtree(T,ignore_errors=True)
