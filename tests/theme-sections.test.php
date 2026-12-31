<?php
/** Analysis, Guides and Learning on the site: hidden until three stories are out, everywhere at once, back by themselves. Real WordPress, an isolated database, synthetic stories. */
declare(strict_types=1);
define('CDCA_C2_ISOLATED_TEST',true);
$socket=getenv('CDCA_C2_TEST_SOCKET');$core=getenv('CDCA_C2_TEST_WP_ROOT');
if(!$socket||!str_starts_with($socket,'/home/cyberdat/cyberdat-deploy/content-c2-build-runtime/')&&!str_starts_with($socket,'/tmp/cyberdat-c2-ci/')){throw new RuntimeException('Explicit isolated test socket required.');}
if(realpath($socket)!==$socket){throw new RuntimeException('Resolved isolated socket required; no traversal or symlink.');}
if(!$core||!is_file($core.'/wp-settings.php')){throw new RuntimeException('Explicit WordPress test source required.');}
mysqli_report(MYSQLI_REPORT_OFF);$connection=new mysqli('localhost','root','','',0,$socket);
if($connection->connect_errno){throw new RuntimeException('Isolated database unavailable.');}
$database='cyberdat_sections_isolated';$connection->query('DROP DATABASE IF EXISTS '.$database);$connection->query('CREATE DATABASE '.$database.' CHARACTER SET utf8mb4 COLLATE utf8mb4_bin');
$temporary=sys_get_temp_dir().'/c2-preview-wp-'.bin2hex(random_bytes(6));mkdir($temporary,0700);mkdir($temporary.'/plugins',0700);mkdir($temporary.'/mu-plugins',0700);mkdir($temporary.'/themes',0700);
define('ABSPATH',rtrim($core,'/').'/');define('WP_CONTENT_DIR',$temporary);define('WP_PLUGIN_DIR',$temporary.'/plugins');define('WPMU_PLUGIN_DIR',$temporary.'/mu-plugins');
define('DB_NAME',$database);define('DB_USER','root');define('DB_PASSWORD','');define('DB_HOST','localhost:'.$socket);define('DB_CHARSET','utf8mb4');define('DB_COLLATE','');
define('WP_HOME','https://example.invalid');define('WP_SITEURL','https://example.invalid');define('WP_INSTALLING',true);define('DISABLE_WP_CRON',true);define('WP_CACHE',false);define('WP_DEBUG',false);define('WP_DISABLE_FATAL_ERROR_HANDLER',true);define('WP_ENVIRONMENT_TYPE','local');
foreach(['AUTH_KEY','SECURE_AUTH_KEY','LOGGED_IN_KEY','NONCE_KEY','AUTH_SALT','SECURE_AUTH_SALT','LOGGED_IN_SALT','NONCE_SALT'] as $name){define($name,hash('sha256','synthetic-preview-'.$name));}
$table_prefix='preview_wp_';$_SERVER['HTTP_HOST']='example.invalid';$_SERVER['SERVER_NAME']='example.invalid';$_SERVER['HTTPS']='on';$_SERVER['REQUEST_METHOD']='GET';$_SERVER['REQUEST_URI']='/';$_SERVER['PHP_SELF']='/index.php';$_SERVER['DOCUMENT_ROOT']=$temporary;
require_once ABSPATH.'wp-includes/plugin.php';
$network=0;add_filter('pre_http_request',static function()use(&$network){++$network;return new WP_Error('isolated_no_network','Network disabled in isolated test.');},PHP_INT_MAX);
add_filter('pre_wp_mail',static fn()=>true);add_filter('flush_rewrite_rules_hard','__return_false');
require ABSPATH.'wp-settings.php';require_once ABSPATH.'wp-admin/includes/upgrade.php';
$result=wp_install('Synthetic preview fixture','previewadmin','admin@example.invalid',false,'',hash('sha256','synthetic-preview-password'));
ini_set('display_errors','1');$n=0;$ok=static function(string $id,bool $x,mixed $seen=null)use(&$n): void {++$n;if(!$x){throw new RuntimeException('FAIL '.$id.($seen===null?'':' '.json_encode($seen,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES)));}};
$theme=realpath(__DIR__.'/../wp-content/themes/cyberdat');require $theme.'/inc/site-links.php';
function cyberdat_section_head($title,$id,$url,$label){echo '<h2>'.esc_html($title).'</h2><a href="'.esc_url($url).'">'.esc_html($label).'</a>';}
function cyberdat_format_stories($slugs,$count,$exclude){return $slugs;}function cyberdat_component($name,$args){echo '<ul data-of="'.implode(',',$args['stories']).'"'.(empty($args['row'])?'':' class="row"').'></ul>';}
try{
 add_action('init',static function(){register_taxonomy('editorial_format','post',['public'=>true]);});register_taxonomy('editorial_format','post',['public'=>true]);
 add_filter('term_link',static fn($u,$t,$x)=>$x==='editorial_format'?home_url('/'.$t->slug.'/'):$u,10,3);require $theme.'/inc/sections.php';
 foreach(['news','analysis','guides','learning'] as $slug){$ids[$slug]=(int)wp_insert_term(ucfirst($slug),'editorial_format',['slug'=>$slug])['term_id'];}
 $story=static function(string $slug,array $change=[],array $meta=[]): int {$id=wp_insert_post($change+['post_title'=>'A story','post_content'=>'Text.','post_status'=>'publish']);wp_set_object_terms($id,$slug,'editorial_format');foreach($meta as $k=>$v){update_post_meta($id,$k,$v);}return $id;};
 $open=static fn(): array=>array_values(array_filter(['news','analysis','guides','learning','topics'],'cyberdat_section_open'));
 $item=static fn(string $title,string $url,string $object='custom',int $id=0)=>(object)['title'=>$title,'url'=>$url,'object'=>$object,'object_id'=>$id];
 $menu=static fn(): array=>array_values(array_map(static fn($i)=>$i->title,apply_filters('wp_nav_menu_objects',[$item('Home',home_url('/')),$item('News',home_url('/news/'),'editorial_format',$ids['news']),$item('Analysis',home_url('/analysis/'),'editorial_format',$ids['analysis']),$item('Guides',home_url('/guides/')),$item('Learning','/learning'),$item('Elsewhere','https://example.org/guides/'),$item('A guide',home_url('/guides/first/'))],(object)['theme_location'=>'footer'])));
 $home=static function()use($theme): string {$args=[];ob_start();require $theme.'/template-parts/home/reading.php';return trim((string)ob_get_clean());};
 $robots=static function(string $slug)use($ids): bool {$q=new WP_Query();$q->is_tax=$q->is_archive=true;$q->queried_object=get_term($ids[$slug]);$q->queried_object_id=$ids[$slug];$GLOBALS['wp_query']=$q;return !empty(apply_filters('wp_robots',[])['noindex'])&&apply_filters('rank_math/frontend/robots',['index'=>'index'])['index']==='noindex';};
 $map=static fn(): array=>[(array)(apply_filters('wp_sitemaps_taxonomies_query_args',[],'editorial_format')['exclude']??[]),array_keys(array_filter($ids,static fn($id)=>apply_filters('rank_math/sitemap/entry',['loc'=>'x'],'term',get_term($id))!==false))];

 $ok('nothing-published',$open()===['news','topics']&&$home()==='',$open());$ok('menu',$menu()===['Home','News','Elsewhere','A guide'],$menu());
 for($i=0;$i<4;$i++){$story('analysis',[],['_cyberdat_staging_fixture'=>'1']);$story('guides',['post_title'=>'SAMPLE DATA guide '.$i]);$story('learning',['post_content'=>'This is SAMPLE DATA.']);}
 $ok('samples-do-not-count',cyberdat_section_counts()===['analysis'=>0,'guides'=>0,'learning'=>0]&&$open()===['news','topics'],cyberdat_section_counts());
 $story('analysis');$story('analysis');$story('analysis',['post_status'=>'draft']);$story('analysis',['post_password'=>'x']);$story('analysis',['post_status'=>'future','post_date'=>gmdate('Y-m-d H:i:s',time()+86400)]);
 $ok('two-are-not-enough',cyberdat_section_counts()['analysis']===2&&!cyberdat_section_open('analysis'));$ok('closed-for-search',$robots('analysis')&&$robots('guides')&&!$robots('news'));
 $ok('sitemaps',$map()==[[$ids['analysis'],$ids['guides'],$ids['learning']],['news']],$map());
 $third=$story('analysis',['post_title'=>'How to read sample data']);$ok('the-third-opens-it',$open()===['news','analysis','topics']&&$menu()===['Home','News','Analysis','Elsewhere','A guide']&&!$robots('analysis')&&$map()[1]===['news','analysis'],$menu());
 $ok('one-block-is-wide',substr_count($home(),'<section')===1&&str_contains($home(),'home-reading is-single')&&str_contains($home(),'data-of="analysis" class="row"'),$home());
 for($i=0;$i<3;$i++){$story('learning');}$ok('two-blocks',substr_count($home(),'<section')===2&&!str_contains($home(),'is-single')&&str_contains($home(),'data-of="learning"')&&str_contains($home(),'/learning/">All learning')&&!str_contains($home(),'/guides/'),$home());
 for($i=0;$i<3;$i++){$story('guides');}$ok('all-open',$menu()===['Home','News','Analysis','Guides','Learning','Elsewhere','A guide']&&str_contains($home(),'data-of="guides,learning"')&&str_contains($home(),'/guides/">All guides'),$menu());
 wp_trash_post($third);$ok('closes-again',!cyberdat_section_open('analysis')&&!in_array('Analysis',$menu(),true));
 foreach(['inc/tools.php','inc/navigation.php','page-templates/threat-intelligence.php','template-parts/home/reading.php'] as $f){$ok($f,str_contains(file_get_contents($theme.'/'.$f),'cyberdat_section_open'));}
 echo json_encode(['status'=>'PASS','checks'=>$n]),"\n";
}finally{
 $wipe=static function(string $d)use(&$wipe): void {foreach(new FilesystemIterator($d) as $f){$f->isDir()&&!$f->isLink()?$wipe($f->getPathname()):unlink($f->getPathname());}rmdir($d);};$wipe($temporary);$connection->query('DROP DATABASE IF EXISTS '.$database);
}
