<?php
/** One press approves cover, article and time together; what follows, and everything it must refuse. Real WordPress APIs, an isolated database and content tree, drawn covers. Synthetic. */
declare(strict_types=1);
define('CDCA_C2_ISOLATED_TEST',true);
$socket=getenv('CDCA_C2_TEST_SOCKET');$core=getenv('CDCA_C2_TEST_WP_ROOT');
if(!$socket||!str_starts_with($socket,'/home/cyberdat/cyberdat-deploy/content-c2-build-runtime/')&&!str_starts_with($socket,'/tmp/cyberdat-c2-ci/')){throw new RuntimeException('Explicit isolated test socket required.');}
if(realpath($socket)!==$socket){throw new RuntimeException('Resolved isolated socket required; no traversal or symlink.');}
if(!$core||!is_file($core.'/wp-settings.php')){throw new RuntimeException('Explicit WordPress test source required.');}
mysqli_report(MYSQLI_REPORT_OFF);$connection=new mysqli('localhost','root','','',0,$socket);
if($connection->connect_errno){throw new RuntimeException('Isolated database unavailable.');}
$database='cdca_one_button_isolated';$connection->query('DROP DATABASE IF EXISTS '.$database);$connection->query('CREATE DATABASE '.$database.' CHARACTER SET utf8mb4 COLLATE utf8mb4_bin');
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
define('WP_CLI',true);ini_set('display_errors','1');
final class WP_CLI {public static array $said=[];public static function add_command(...$x): void {}public static function line(string $t): void {self::$said[]=$t;}public static function success(string $t): void {self::$said[]='ok '.$t;}public static function error(string $t): void {self::$said[]='error '.$t;}}
function cdca_stage(){return true;}
$plugin=__DIR__.'/../wp-content/plugins/cyberdat-content';
foreach(['contracts','store','admin','preview'] as $m){require $plugin.'/includes/'.$m.'.php';}
foreach(['error','json','unicode','store'] as $m){require $plugin.'/includes/c2/'.$m.'.php';}
cdca_preview_hooks();global $wpdb;$store=new CDCA_Store();
foreach(array_merge(CDCA_Store::schemas($store->p,$wpdb->get_charset_collate()),CDCA_C2_Store::c2Schemas($store->p,$wpdb->get_charset_collate())) as $ddl){if($wpdb->query($ddl)===false){throw new RuntimeException('Isolated C2 schema failed.');}}
$admin=(int)$result['user_id'];$editor=wp_insert_user(['user_login'=>'previeweditor','user_pass'=>hash('sha256','synthetic-editor'),'role'=>'editor']);$author=wp_insert_user(['user_login'=>'previewauthor','user_pass'=>hash('sha256','synthetic-author'),'role'=>'author']);$subscriber=wp_insert_user(['user_login'=>'previewreader','user_pass'=>hash('sha256','synthetic-reader'),'role'=>'subscriber']);
$term=wp_insert_term('Threat Intelligence','category',['slug'=>'threat-intelligence']);$category=(int)$term['term_id'];
foreach(['schema','facts','config','snapshot','enrichment','input','article-context','context31','article31','input31','image','image-store'] as $m){require_once $plugin.'/includes/c2/'.$m.'.php';}
$root=sys_get_temp_dir().'/c2-image-wp-'.bin2hex(random_bytes(6));mkdir($root,0700);$GLOBALS['cdca_test_images']=new CDCA_C2_Images($store,$root,static fn()=>[10737418240,21474836480]);$images=$GLOBALS['cdca_test_images'];$checks=[];
$branding=$temporary.'/branding';$covers=$temporary.'/covers';mkdir($branding,0700);mkdir($covers,0700);$GLOBALS['cdca_test_logos']=new CDCA_Logo_Library($branding);$GLOBALS['cdca_test_covers']=new CDCA_Cover_Service($store,$images,$GLOBALS['cdca_test_logos'],$covers);
update_option('cdca_cover_compositor_enabled',true,false);$vendor=CDCA_Logo_Library::validate(['id'=>'vates','display_name'=>'Vates','domains'=>['vates.tech'],'aliases'=>[]]);$vendor['searched_at']=time();$vendor['search_error']='LOGO_NOT_FOUND';update_option(CDCA_Logo_Library::OPTION,['revision'=>1,'vendors'=>['vates'=>$vendor]],false);

$names=['error','json','unicode','schema','facts','config','snapshot','vendor','vendor-http','enrichment','enrichment-state','article-context','article-policy','article-input','context31','article31','input31','image','image-health','image-store','story','editorial-data','story-input','input','investigation','page','result','store'];
foreach($names as $m){require_once $plugin.'/includes/c2/'.$m.'.php';}require_once $plugin.'/includes/story-admin.php';require_once $plugin.'/includes/publication.php';require_once dirname($plugin).'/cyberdat-ai-news/cyberdat-ai-news.php';require_once $plugin.'/includes/ainews/bootstrap.php';
cdan_register();foreach(cdan_topics() as $slug=>$name){wp_insert_term($name,'ai_topic',['slug'=>$slug]);}cdca_publication_hooks();cdca_owner_edit_hooks();
$n=0;$ok=static function(string $id,bool $x,mixed $seen=null)use(&$n): void {++$n;if(!$x){throw new RuntimeException('FAIL '.$id.($seen===null?'':' '.json_encode($seen,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES)));}};
function cdca_research_current($j){return true;}
/** The comparison with the source, with an answer the test decides about. */
class CDCA_Source_Refused extends CDCA_Error {}
final class CDCA_Source_Change {
 public static string $why='';
 public static function look($s,$job,$version=null,$rows=true): array {return ['refused'=>self::$why,'rows'=>[]];}
 public static function approve($s,$job): void {if(self::$why!==''){throw new CDCA_Source_Refused(self::$why);}}
 public static function note(array $look): string {return $look['refused']===''?'':'<div class="cdca-source-note is-refused">'.esc_html('Утвердить статью нельзя. '.$look['refused']).'</div>';}
}
$C=__DIR__.'/../schemas/content-agent-c2/v2.5/';$read=static fn(string $f)=>json_decode(file_get_contents($f));
$pics=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.3/image-fixtures.json'),true)['base64'];$prepare=$read(__DIR__.'/../schemas/content-agent-c2/v2.3/example.illustration-prepare.json');
$worker='synthetic-owner';$key='00000000-0000-4000-8000-000000000001';$tick=strtotime('2026-12-31T05:00:00Z');$store->clock=static function()use(&$tick){return $tick;};$serial=100;
$uuid=static function()use(&$serial): string {return sprintf('00000000-0000-4000-8000-%012d',++$serial);};
$wpdb->query(CDCA_Publications::schema($store->p,$wpdb->get_charset_collate()));$GLOBALS['cdca_publication_test_root']=$covers;$GLOBALS['cdca_publication_test_root_illustrations']=$root;$pub=new CDCA_Publications($store);
$table=$store->p.'versions';$version=static fn(int $job)=>$wpdb->get_row("SELECT * FROM $table WHERE job_id=$job ORDER BY version DESC LIMIT 1",ARRAY_A);
$group=$read($C.'example.group.json')->input;$page=$read($C.'example.page.json')->group->document;
$aiSnapshot=['schema'=>'cyberdat-ai-news-evidence/1','event'=>'larch-3','sources'=>[['id'=>'S1','publisher'=>'Halden Labs','title'=>'Larch 3','url'=>'https://halden.example/blog/larch-3','published_at'=>'2030-05-14','role'=>'first_party','supplementary'=>false,'text'=>'Halden Labs releases Larch 3 with 40 billion parameters. It costs $2 per million input tokens, Larch 2 costs $4.']]];
$aiPage=CDCA_C2_JSON::object(['schema'=>CDCA_AI_Document::DOCUMENT,'language'=>'en','type'=>'model_release','topic'=>'models','headline'=>'Larch 3 costs $2 per million input tokens','dek'=>'Halden Labs has a new model.','short_version'=>['Larch 3 is a new model.','It has 40 billion parameters.','It costs less than Larch 2.'],'what_is_new'=>['Halden Labs has released Larch 3. It has 40 billion parameters.'],'why_it_matters'=>['Long inputs become cheaper.'],'the_numbers'=>['Larch 2 costs $4.'],'how_to_try'=>[],'unknowns'=>['The license is not named.'],'key_facts'=>[['name'=>'Model','value'=>'Larch 3'],['name'=>'Price','value'=>'$2 per million input tokens']],
 'term_name'=>'','term_text'=>'','cover_company'=>'Halden Labs','cover_product'=>'Larch 3','cover_line'=>'Half the price of Larch 2','commands'=>'','chart_caption'=>'Price','chart_by'=>'Halden Labs','chart_rows'=>[['label'=>'Larch 2','value'=>'$4'],['label'=>'Larch 3','value'=>'$2']],'source_ids'=>['S1'],'marks'=>[]]);
$aiInput=CDCA_C2_JSON::object(['schema'=>'cyberdat-ai-news-input/1','job_id'=>1,'revision'=>1,'brief'=>['kind'=>'model_release','event'=>'larch-3','subject'=>'Larch 3','owner_words'=>null],'evidence_snapshot'=>$aiSnapshot]);$aiInput->evidence_sha256=CDCA_C2_JSON::hash($aiInput->evidence_snapshot);
$job=static function(int $id,string $status='draft_ready',bool $ai=false,?callable $change=null)use($wpdb,$store,$group,$page,$aiInput,$aiPage,$worker,$key,&$tick): void {
 $in=unserialize(serialize($ai?$aiInput:$group));$in->job_id=$id;$sha=CDCA_C2_JSON::hash($in);$doc=unserialize(serialize($ai?$aiPage:$page));if($change){$change($doc);}
 $wpdb->insert($store->p.'jobs',['id'=>$id,'job_key'=>hash('sha256','one'.$id),'topic_id'=>hash('sha256','topic'.$id),'research_item'=>$id,'source_hash'=>str_repeat('2',64),'brief'=>'{}','template'=>$ai?'ai_news':'news','status'=>$status,'is_test'=>0,'revision'=>3,'created'=>$tick,'updated'=>$tick]);
 $wpdb->insert($store->p.'versions',['job_id'=>$id,'version'=>1,'submission'=>hash('sha256','one-submission'.$id),'document_hash'=>CDCA_C2_JSON::hash($doc),'document'=>CDCA_C2_JSON::canonical($doc),'quality'=>json_encode(['input_sha256'=>$sha,'evidence_sha256'=>$in->evidence_sha256,'worker_id'=>$worker,'key_id'=>$key,'server_checks'=>['facts_valid'=>true,'policy'=>'c2-page/1']]),'is_mock'=>0,'created'=>$tick]);
 $wpdb->insert($store->p.'c2_snapshots',['job_id'=>$id,'revision'=>1,'input_json'=>CDCA_C2_JSON::canonical($in),'input_hash'=>$sha,'source_hash'=>str_repeat('2',64),'brief_hash'=>str_repeat('3',64),'legacy_brief'=>'{}','created'=>$tick,'actor'=>'isolated']);
};
/** The worker sends its pictures; the clock of the pictures runs, the one of the slots stands. */
$draw=static function(int $id)use($store,$images,$prepare,$pics,$worker,$key,$uuid,$version,&$tick,&$clock): array {
 $v=$version($id);$own=$store->clock;$store->clock=static function()use(&$clock){return $clock;};$clock=($clock??1700000000)+61;$p=unserialize(serialize($prepare));$p->job_id=$id;$p->draft_version=(int)$v['version'];$p->document_sha256=$v['document_hash'];$p->idempotency_key=$uuid();$p->request_id=$uuid();
 if(json_decode($v['document'])->schema===CDCA_AI_Document::DOCUMENT){foreach($p->variants as $x){$x->section_style='ai_news';}}
 $batch=$store->tx(fn()=>$images->prepare($worker,$key,$p));
 foreach($p->variants as $x){foreach(['hero','social'] as $r){$m=$x->{$r};$b=base64_decode($pics[$r==='hero'?'png1600':'png1200']);$clock+=20;$store->tx(fn()=>$images->upload($worker,$key,$batch->batch_token,$batch->batch_id,$x->variant_id,$r,$b,['content-type'=>$m->mime,'content-length'=>(string)strlen($b),'x-content-sha256'=>$m->sha256]));}}
 $store->tx(fn()=>$images->command('commit',$worker,$key,$batch->batch_token,CDCA_C2_JSON::object(['schema'=>'cyberdat-content-illustration-command/1','protocol'=>'2.3','request_id'=>$uuid(),'idempotency_key'=>$uuid(),'batch_id'=>$batch->batch_id,'document_sha256'=>$v['document_hash']])));$store->clock=$own;
 return [$batch->batch_id,...array_map(static fn($x)=>$x->variant_id,$p->variants)];
};
$cover=static function(int $id)use($version): array {$v=$version($id);return $GLOBALS['cdca_test_covers']->current($id,(int)$v['version'],$v['document_hash']);};
$ready=static function(int $id,string $status='draft_ready',bool $ai=false,?callable $change=null)use($job,$draw,$store): array {$job($id,$status,$ai,$change);$b=$draw($id);cdca_images_first($store,$b[0]);return $b;};
$events=static fn(int $id): array=>$wpdb->get_col("SELECT action FROM {$store->p}events WHERE job_id=$id ORDER BY id");
$look=static function(int $id)use($store,$version): array {$j=$store->read($id);return CDCA_One_Button::look($store,$j,$version($id),CDCA_Source_Change::$why);};
$card=static function(int $id)use($store,$version,$look): string {$j=$store->read($id);$v=$version($id);$l=$look($id);$source=['look'=>CDCA_Source_Change::look($store,$j),'html'=>CDCA_Source_Change::note(CDCA_Source_Change::look($store,$j))];ob_start();cdca_one_top($store,$j,$v,$l,$source);cdca_admin_draft_version($store,$id,$v,true,true,$j,null,'article');cdca_one_bottom($store,$j,$v,$l,$source);return ob_get_clean();};
/** What the button of the card sends: read from the page itself. */
$button=static function(int $id,string $operation)use($card): array {
 $dom=new DOMDocument();libxml_use_internal_errors(true);$dom->loadHTML('<?xml encoding="UTF-8">'.$card($id));libxml_clear_errors();$xp=new DOMXPath($dom);$forms=$xp->query('//form[@data-cdca-one][input[@name="operation" and @value="'.$operation.'"]]');if(!$forms->length){return [];}
 $out=['forms'=>$forms->length,'label'=>trim($xp->query('.//button',$forms->item(0))->item(0)->textContent)];foreach($xp->query('.//input[@type="hidden"]',$forms->item(0)) as $x){$out[$x->getAttribute('name')]=$x->getAttribute('value');}return $out;
};
$_SERVER['REQUEST_METHOD']='POST';$send=static function(array $v)use($store): string {try{return cdca_one_submit($v,$store);}catch(CDCA_Source_Refused $e){return 'refused by the source';}catch(Throwable $e){return CDCA_One_Button::note($e);}};
$press=static fn(int $id,string $operation='approve',array $more=[]): string=>$send($more+$button($id,$operation));
$all=static function()use($store,$wpdb,$table,$pub,$root,$covers): string {$out=[$wpdb->get_results("SELECT * FROM {$store->p}jobs ORDER BY id",ARRAY_A),$wpdb->get_results("SELECT * FROM $table ORDER BY id",ARRAY_A),$wpdb->get_results("SELECT * FROM {$store->p}events ORDER BY id",ARRAY_A),$wpdb->get_results('SELECT * FROM '.$pub->table().' ORDER BY job_id',ARRAY_A)];foreach([$root,$covers] as $d){foreach(glob($d.'/*') as $f){$out[]=[$f,md5_file($f)];}}return hash('sha256',json_encode($out));};
$at=static fn(string $berlin): int=>(new DateTimeImmutable($berlin,new DateTimeZone('Europe/Berlin')))->getTimestamp();$on=static fn(bool $x)=>update_option('cdca_publication_enabled',$x,false);
try{
 $network=0;wp_set_current_user($admin);

 // ---- the first background stands by itself
 $job(50);$b=$draw(50);wp_set_current_user(0);$before=$store->read(50);
 $ok('first-picture-and-cover',cdca_images_first($store,$b[0])&&$cover(50)['background']['variant_id']===$b[1]&&$cover(50)['status']==='needs_review'&&$cover(50)['approved_by']===null);
 $ok('nothing-is-approved-by-it',$store->read(50)===$before&&$events(50)===['c2_illustration_first']&&$pub->read(50)===null);
 $same=$all();$ok('a-second-commit-changes-nothing',!cdca_images_first($store,$b[0])&&$all()===$same);wp_set_current_user($admin);
 $v=$version(50);$choose=static function(int $id,string $batch,string $variant)use($version): void {$v=$version($id);cdca_images_select_editor($id,(int)$v['version'],$v['document_hash'],$batch,$variant,wp_create_nonce('cdca_image_select_'.$id.'_'.$v['version']));};
 $choose(50,$b[0],$b[2]);$ok('one-press-on-another-picture',$cover(50)['background']['variant_id']===$b[2]);
 $later=$draw(50);$ok('a-choice-of-the-owner-stays',!cdca_images_first($store,$later[0])&&$cover(50)['background']['variant_id']===$b[2]);
 $job(51,'approved');$ok('no-pictures-no-choice',!cdca_images_first($store,$later[0]));$b52=null;$job(52);$b52=$draw(52);$wpdb->update($store->p.'jobs',['status'=>'approved'],['id'=>52]);$same=$all();$ok('an-approved-article-is-left-alone',!cdca_images_first($store,$b52[0])&&$all()===$same);$wpdb->update($store->p.'jobs',['status'=>'draft_ready'],['id'=>52]);
 ini_set('display_errors','0');ini_set('error_log','/dev/null');rename($covers,$covers.'-gone');$same=file_exists($root.'/selected-52.json');$ok('a-fault-of-the-covers-is-put-back',!cdca_images_first($store,$b52[0])&&!$same&&!file_exists($root.'/selected-52.json')&&$events(52)===[]);rename($covers.'-gone',$covers);ini_set('display_errors','1');

 // ---- one press, publication on: Cybersecurity from a draft, AI News from a review
 $on(true);$x=$button(50,'approve');$ok('the-button-says-when',$x['label']==='Утвердить, выйдет сегодня в 08:00'&&$x['forms']===2,$x);$html=$card(50);
 $top=explode('id="source-50"',$html)[0];$top=substr($top,0,strpos($top,'cdca-article')?:null);$ok('no-boxes-and-no-questions',!str_contains($top,'type="checkbox"')&&!str_contains($top,'confirm')&&strpos($html,'cdca-one-cover')<strpos($html,'cdca-one-main')&&strpos($html,'cdca-one-main')<strpos($html,'cdca-image-picker'));
 $ok('the-cover-is-shown-once',substr_count($html,'cdca_cover_private')===1&&!str_contains($html,'cdca-article-hero'));$ok('three-pictures-as-buttons',substr_count($html,'name="choice"')===3*2&&substr_count($html,'aria-pressed="true"')===1);
 $ok('one-press',$press(50)===''&&$store->read(50)['status']==='approved'&&(int)$store->read(50)['revision']===4&&$cover(50)['status']==='approved'&&(int)$cover(50)['approved_by']===$admin&&$pub->read(50)['status']==='scheduled'&&(int)$pub->read(50)['slot_utc']===$at('2026-12-31 08:00'));
 $ok('all-of-it-is-in-the-journal',array_slice($events(50),-3)===['c2_cover_approved','publication_scheduled','human_transition']);
 $same=$all();$ok('the-second-press-shows-what-is-done',$send($x)===''&&$all()===$same);
 $html=$card(50);$ok('instead-of-the-button',str_contains($html,'Выйдет сегодня в 08:00')&&str_contains($html,'Опубликовать сейчас')&&str_contains($html,'Отменить')&&!str_contains($html,'Утвердить')&&!str_contains($html,'name="choice"'));
 $ready(53,'in_review',true);$x=$button(53,'approve');$ok('ai-news-gets-the-next-time',$x['label']==='Утвердить, выйдет сегодня в 11:00'&&$send($x)===''&&$pub->read(53)['status']==='scheduled',$x);
 $posts=static fn(): int=>(int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type IN ('post','ai_news') AND post_status='publish'");$had=$posts();$ok('approved-is-not-out',$pub->tick()['published']===[]&&$posts()===$had);
 $tick=$at('2026-12-31 08:00')+20;$out=$pub->tick();$post=(int)($out['published'][50]??0);$ok('out-at-its-time',$out['errors']===[]&&count($out['published'])===1&&get_post_status($post)==='publish'&&get_post_type($post)==='post'&&has_category('threat-intelligence',$post),$out);
 $tick=$at('2026-12-31 11:00')+5;$out=$pub->tick();$ai=(int)($out['published'][53]??0);$ok('ai-news-out-at-its-time',$out['errors']===[]&&get_post_status($ai)==='publish'&&get_post_type($ai)==='ai_news',$out);
 $html=$card(50);$ok('out-and-its-address',str_contains($html,'Вышла 31.12 в 08:00')&&str_contains($html,esc_url(get_permalink($post)))&&!str_contains($html,'data-cdca-one'));
 $same=$all();$ok('nothing-to-press-when-it-is-out',$send(['operation'=>'cancel']+$x+[])==='out'&&$all()===$same);

 // ---- publication off
 // ---- the picture of a waiting draft gets the company; one that is approved stays as it was approved
 $older=static function(int $id)use($covers): string {$f=$covers.'/cover-'.$id.'.json';$c=json_decode(file_get_contents($f),true);unset($c['facts']['title']);$c['signature']=hash('sha256','older '.$id);file_put_contents($f,json_encode($c));return $c['signature'];};
 $ready(70);$was=$older(70);$html=$card(70);$now=$cover(70);$ok('named-before-the-card-shows-it',$now['facts']['title']==='Vates Xen Orchestra'&&$now['signature']!==$was&&str_contains($html,$now['signature'])&&!str_contains($html,$was)&&in_array('c2_cover_renamed',$events(70),true)&&$now['status']==='needs_review',$now['facts']);
 $same=$all();$card(70);$ok('named-once',$all()===$same);$ok('and-one-press-approves-it',$press(70)===''&&$cover(70)['status']==='approved');$press(70,'cancel');
 $was=$older(50);$card(50);$ok('an-approved-picture-stays',$cover(50)['signature']===$was&&!isset($cover(50)['facts']['title']));

 $on(false);foreach([54=>['in_review',false],55=>['draft_ready',true]] as $id=>[$status,$isAi]){$ready($id,$status,$isAi);$x=$button($id,'approve');$ok('off-the-button-says-so-'.$id,$x['label']==='Утвердить (публикация выключена)'&&$x['slot']==='0',$x);$ok('off-approved-without-a-time-'.$id,$send($x)===''&&$store->read($id)['status']==='approved'&&$cover($id)['status']==='approved'&&$pub->read($id)===null);$same=$all();$ok('off-the-second-press-'.$id,$send($x)===''&&$all()===$same);}
 $ok('off-the-card-says-so',str_contains($card(54),'Публикация выключена, сама статья не выйдет')&&!str_contains($card(54),'Опубликовать сейчас')&&str_contains($card(54),'Отменить'));$y=['operation'=>'now']+$button(54,'cancel');$same=$all();$ok('off-nothing-goes-out',$send($y)==='off'&&$all()===$same);
 $on(true);$tick=$at('2026-12-31 13:00');$ok('approved-earlier-is-not-queued-by-itself',$pub->tick()['published']===[]&&$pub->read(54)===null&&str_contains($card(54),'времени выхода у неё нет'));
 $x=$button(54,'now');$ok('now-without-a-time',$send($x)===''&&$pub->read(54)['status']==='published'&&$pub->read(54)['slot_utc']===null&&get_post_status((int)$pub->read(54)['post_id'])==='publish');$count=$posts();$ok('now-twice',$send($x)===''&&$posts()===$count);
 CDCA_Source_Change::$why='CVE отозвана.';$x=$button(55,'now');$same=$all();$ok('an-old-approval-asks-the-source-again',$send($x)==='refused by the source'&&$all()===$same);CDCA_Source_Change::$why='';$ok('ai-news-now',$send($x)===''&&get_post_type((int)$pub->read(55)['post_id'])==='ai_news');

 // ---- what changed since the page was opened approves nothing
 $b=$ready(56);$x=$button(56,'approve');$ok('the-free-time-of-now',$x['label']==='Утвердить, выйдет сегодня в 14:00',$x);$same=$all();
 foreach(['revision'=>'2','version'=>'2','hash'=>str_repeat('a',64),'signature'=>str_repeat('b',64)] as $k=>$bad){$ok('stale-'.$k,$send(($k==='version'?['version'=>'2','_wpnonce'=>wp_create_nonce(cdca_one_nonce(56,2))]:[$k=>$bad])+$x)==='stale'&&$all()===$same);}
 $ok('an-old-nonce',$send(['_wpnonce'=>'x']+$x)==='expired'&&$send(['version'=>'2']+$x)==='expired'&&$all()===$same);$ok('no-signature',$send(['signature'=>'']+$x)==='stale'&&$all()===$same);
 $choose(56,$b[0],$b[2]);$same=$all();$ok('another-cover-since',$send($x)==='stale'&&$all()===$same);$x=$button(56,'approve');
 $e=$version(56);cdca_owner_edit_submit(['id'=>'56','revision'=>(string)$store->read(56)['revision'],'version'=>$e['version'],'hash'=>$e['document_hash'],'_wpnonce'=>wp_create_nonce(cdca_owner_nonce(56,(int)$e['version'])),'texts'=>['what_this_means'=>'Check who can reach the console.']]);$same=$all();$ok('another-text-since',$send($x)==='stale'&&$all()===$same&&$store->read(56)['status']==='draft_ready');
 $ok('the-sentence-for-it',CDCA_One_Button::NOTES['stale']==='Статья обновилась, посмотрите ещё раз.');
 foreach([$editor,$author,$subscriber,0] as $who){wp_set_current_user($who);$ok('not-the-owner-'.$who,in_array($send(['_wpnonce'=>wp_create_nonce(cdca_one_nonce(56,2))]+$x),['forbidden'],true)&&$all()===$same);}wp_set_current_user($admin);$_SERVER['REQUEST_METHOD']='GET';$ok('no-get',$send($button(56,'approve'))==='forbidden'&&$all()===$same);$_SERVER['REQUEST_METHOD']='POST';

 // ---- the time of the button is gone
 $ready(57);$x=$button(57,'approve');$ok('both-cards-offer-the-same-time',$x['slot']===$button(56,'approve')['slot']);$press(56);$ok('taken-goes-to-the-next',$send($x)==='taken'&&(int)$pub->read(57)['slot_utc']===$at('2026-12-31 17:00')&&str_contains($card(57),'Выйдет сегодня в 17:00'));
 $ready(58);$x=$button(58,'approve');$ok('the-evening',$x['label']==='Утвердить, выйдет сегодня в 20:00',$x);$tick=$at('2026-12-31 20:30');$ok('passed-goes-to-the-next',$send($x)==='passed'&&(int)$pub->read(58)['slot_utc']===$at('2027-01-01 08:00')&&str_contains($card(58),'Выйдет завтра в 08:00'));
 $ok('a-timer-that-does-not-run',str_contains($card(57),'таймер публикации не работает'));$ok('days-in-words',CDCA_One_Button::when($at('2027-01-03 08:00'),$tick)==='03.01.2027 в 08:00'&&CDCA_One_Button::when($at('2026-11-02 17:00'),$tick)==='02.11 в 17:00');

 // ---- the source, the calendar
 $ready(59);$x=$button(59,'approve');$same=$all();CDCA_Source_Change::$why='CVE-2026-1 отозвана.';$ok('the-source-refuses',$send($x)==='refused by the source'&&$all()===$same);$html=$card(59);$ok('and-the-card-says-why',str_contains($html,'CVE-2026-1 отозвана.')&&substr_count($html,'cdca-one-main" disabled')===2&&!str_contains($html,'value="approve"'));CDCA_Source_Change::$why='';
 foreach(array_values(array_diff(CDCA_Publication_Policy::calendar($tick,CDCA_Publications::slots()),$pub->occupied())) as $i=>$stamp){$wpdb->insert($pub->table(),['job_id'=>5000+$i,'version'=>1,'document_hash'=>str_repeat('1',64),'payload'=>'{}','payload_hash'=>hash('sha256','{}'),'status'=>'scheduled','slot_utc'=>$stamp,'scheduled_at'=>$stamp,'approved_by'=>$admin,'approved_at'=>$tick]);}
 $same=$all();$ok('a-full-calendar',$send($x)==='calendar'&&$all()===$same&&$cover(59)['status']==='needs_review');$html=$card(59);$ok('and-the-button-says-so',str_contains($html,'календарь заполнен на 90 дней вперёд')&&!str_contains($html,'value="approve"'));$wpdb->query('DELETE FROM '.$pub->table().' WHERE job_id>=5000');

 // ---- a cover that cannot be built
 $b=$ready(60,'draft_ready',true,static function(stdClass $d): void {$d->cover_line='A line of the worker that goes on and on and is much longer than sixty signs';});
 $html=$card(60);$l=$look(60);$ok('no-short-line',$l['ready']===false&&$l['cover']['state']===null&&str_contains($html,'нет короткой строки')&&str_contains($html,'name="line"')&&str_contains($html,'name="value"')===false&&str_contains($html,'cdca_c2_image&')&&!str_contains($html,'value="approve"'),$l);
 $line=static fn(int $id,string $text): array=>cdca_cover_editor_change(['job'=>$id,'version'=>1,'hash'=>$version($id)['document_hash'],'operation'=>'rebuild','cover_template'=>'auto','line'=>$text,'_wpnonce'=>wp_create_nonce('cdca_cover_edit_'.$id.'_1')]);
 $wide='';try{$line(60,str_repeat('W',60));}catch(Throwable $e){$wide=CDCA_One_Button::note($e);}$ok('a-line-that-does-not-fit',$wide==='line_long'&&$look(60)['ready']===false,$wide);$line(60,'A flaw in the login page');$ok('with-a-line-the-button-works',$look(60)['ready']&&$press(60)===''&&$store->read(60)['status']==='approved'&&$cover(60)['line']==='A flaw in the login page');
 $job(61);$ok('no-pictures-yet',str_contains($card(61),'Картинок для этой версии ещё нет')&&$button(61,'approve')===[]);$draw(61);$ok('pictures-but-no-choice',str_contains($card(61),'Нажмите на картинку'));

 // ---- cancel, and once more
 $x=$button(59,'approve');$press(59);$slot=(int)$pub->read(59)['slot_utc'];$c=$button(59,'cancel');$ok('cancelled',$send($c)===''&&$store->read(59)['status']==='in_review'&&$pub->read(59)['status']==='cancelled'&&$pub->read(59)['slot_utc']===null);
 $same=$all();$ok('cancelled-twice',$send($c)===''&&$all()===$same);$ok('the-old-page-does-not-approve-again',$send($x)==='stale'&&$all()===$same);$ok('the-time-is-free-again',(int)$button(59,'approve')['slot']===$slot);$ok('approved-again',$press(59)===''&&(int)$pub->read(59)['slot_utc']===$slot&&$pub->read(59)['status']==='scheduled');
 $n1=$posts();$ok('now-from-the-schedule',$press(59,'now')===''&&$posts()===$n1+1&&$pub->read(59)['slot_utc']===null&&in_array('publication_now',$events(59),true)&&$pub->tick()['published']!==null);

 // ---- a publication that failed
 $ready(62);$press(62);$r=$pub->read(62);$p=json_decode($r['payload'],true);$file=$p['assets']['hero']['path'];$pixels=file_get_contents($file);file_put_contents($file,'damaged');$tick=(int)$r['scheduled_at']+1;$out=$pub->tick();$ok('it-stopped',($out['errors'][62]??'')==='publication_asset_integrity');$html=$card(62);$ok('said-in-russian',str_contains($html,'Статья не вышла. Файл обложки не прошёл проверку')&&!str_contains($html,'publication_asset_integrity')&&str_contains($html,'Отменить'));
 $same=$all();$ok('a-second-try-that-fails-changes-nothing',$press(62,'now')==='file'&&$all()===$same);file_put_contents($file,$pixels);$ok('a-second-try-that-works',$press(62,'now')===''&&$pub->read(62)['status']==='published'&&$pub->read(62)['last_error']==='');

 // ---- refuse
 $ready(63);$x=$button(63,'reject');$same=$all();$ok('a-reason-is-needed',$send($x)==='reason'&&$send(['reason'=>'nothing']+$x)==='reason'&&$all()===$same);$html=$card(63);$ok('the-list-as-before',substr_count($html,'name="reason"')===2*count(CDCA_Owner_Edit::REASONS)&&!str_contains($html,'cdca-owner-reason" hidden'));
 $ok('refused-in-one-press',$send(['reason'=>'boring','reason_words'=>'Seen it']+$x)===''&&$store->read(63)['status']==='rejected'&&CDCA_Owner_Edit::kept($store,63,['owner_reason'])[0]['reason']==='boring');$html=$card(63);$ok('refused-and-said',str_contains($html,'Отклонена. Причина: скучная тема.')&&!str_contains($html,'data-cdca-one')&&!str_contains($html,'name="choice"'));$same=$all();$ok('refused-twice',$send(['reason'=>'boring']+$x)===''&&$all()===$same);$ok('the-old-page-cannot-approve-it',$send(['operation'=>'approve','hash'=>$version(63)['document_hash'],'signature'=>str_repeat('a',64),'slot'=>'0']+$x)==='stale'&&$all()===$same);

 // ---- the test reservations of the pilot
 $on(false);foreach([64,65] as $id){$ready($id);$v=$version($id);$c=$cover($id);cdca_cover_editor_change(['job'=>$id,'version'=>1,'hash'=>$v['document_hash'],'operation'=>'approve','line'=>$c['line'],'signature'=>$c['signature'],'_wpnonce'=>wp_create_nonce('cdca_cover_edit_'.$id.'_1')]);$pub->approveForSlotTest($id,3,1,$v['document_hash'],'user:'.$admin);}$pub->cancel(65,(int)$pub->read(65)['revision']);$on(true);$same=$all();
 foreach([64,65] as $id){$f=['id'=>(string)$id,'revision'=>(string)$store->read($id)['revision'],'version'=>'1','_wpnonce'=>wp_create_nonce(cdca_one_nonce($id,1)),'hash'=>$version($id)['document_hash'],'signature'=>$cover($id)['signature'],'slot'=>'0','reason'=>'other'];foreach(['approve','now','cancel','reject'] as $o){$got=$send(['operation'=>$o]+$f);$ok('test-'.$id.'-'.$o,in_array($got,['test','stale'],true)&&$all()===$same,$got);}$ok('test-card-'.$id,str_contains($card($id),'Тестовая бронь')&&!str_contains($card($id),'data-cdca-one'));}
 $tick=(int)$pub->read(64)['scheduled_at']+10;$pub->tick();$ok('a-test-reservation-never-goes-out',$pub->read(64)['status']==='scheduled'&&(int)$pub->read(64)['post_id']===0);

 // ---- two at a time: the press waits for the timer instead of failing
 $ready(66);$x=$button(66,'approve');$rival=new mysqli('localhost','root','',$database,0,$socket);$guard='cdca_publish_'.substr(hash('sha256',$store->p),0,32);$rival->query("SELECT GET_LOCK('$guard',0)");$rival->query("SELECT SLEEP(1),RELEASE_LOCK('$guard')",MYSQLI_ASYNC);$t=microtime(true);$got=$send($x);$ok('the-press-waits',$got===''&&microtime(true)-$t>0.5&&$store->read(66)['status']==='approved',$got);$rival->reap_async_query();$rival->close();
 // ---- WordPress itself still cannot put a draft out
 $wild=wp_insert_post(['post_title'=>'Bypass','post_status'=>'publish','meta_input'=>['_cdca_c2_publication'=>'66']],true);$ok('no-way-round',get_post_status($wild)==='draft');
 foreach(CDCA_One_Button::NOTES as $k=>$text){$ok('russian-'.$k,preg_match('/\p{Cyrillic}/u',$text)===1&&!preg_match('/[a-z]+_[a-z]+|[A-Z]{4,}_/',$text));}
 // ---- wp cyberdat-content first-backgrounds: drafts from before the day the first picture became the background
 $wpdb->query("UPDATE {$store->p}jobs SET status='rejected' WHERE status IN ('draft_ready','in_review')");$cli=static function(array $flags=[]): array {WP_CLI::$said=[];CDCA_First_Backgrounds::run([],$flags);return WP_CLI::$said;};
 foreach([16=>'draft_ready',301=>'draft_ready',302=>'in_review',303=>'draft_ready',304=>'draft_ready',305=>'draft_ready',306=>'draft_ready'] as $id=>$status){$job($id,$status,$id===302);if($id!==305){$old[$id]=$draw($id);}}$second=$draw(301);cdca_images_choose($store,$images,303,1,$version(303)['document_hash'],$old[303][0],$old[303][2]);foreach([304=>['status'=>'approved'],306=>['is_test'=>1]] as $id=>$set){$wpdb->update($store->p.'jobs',$set,['id'=>$id]);}
 $same=$all();$list=$cli();$ok('the-list-changes-nothing',$all()===$same&&count($list)===4&&str_starts_with($list[0],'#301 v1 draft_ready would be set: '.$page->headline)&&str_starts_with($list[1],'#302 v1 in_review would be set: Larch 3')&&str_contains($list[2],'#305')&&$list[3]==='ok 2 drafts without a background. Nothing was changed; --apply sets them.',$list);
 $chosen=$cover(303)['background']['variant_id'];$done=$cli(['apply'=>true]);$ok('apply',str_contains($done[0],'#301 v1 draft_ready set')&&str_contains($done[1],'#302 v1 in_review set')&&end($done)==='ok 2 set.',$done);
 $ok('the-first-picture-of-the-first-batch',$cover(301)['background']['variant_id']===$old[301][1]&&$cover(301)['approved_by']===null&&$cover(302)['background']['variant_id']===$old[302][1]&&$events(301)===['c2_illustration_first'],$events(301));
 $ok('what-stays-as-it-is',$cover(303)['background']['variant_id']===$chosen&&!array_filter([16,304,305,306],static fn($id)=>file_exists($root.'/selected-'.$id.'.json'))&&$store->read(301)['status']==='draft_ready'&&$store->read(302)['status']==='in_review');
 $ok('a-second-time-nothing-is-left',$cli(['apply'=>true])===['No finished picture for the newest text, left as they are: #305','ok 0 set.']);
 // ---- the list of the queue: four groups, each in its own order
 foreach(['evidence','enrichment-store'] as $m){require_once $plugin.'/includes/'.$m.'.php';}foreach([...CDCA_Evidence_Store::schemas($store->p,$wpdb->get_charset_collate()),...CDCA_AI_Store::schemas($store->p,$wpdb->get_charset_collate())] as $ddl){$wpdb->query(preg_replace('/^CREATE TABLE (?!IF)/','CREATE TABLE IF NOT EXISTS ',$ddl));}
 $brief=json_encode(['evidence'=>['subject'=>'A synthetic subject','research_item'=>null,'sources'=>[],'fragments'=>[],'limitations'=>[]],'sufficiency'=>['status'=>'enough','allowed_format'=>'news','missing_fields'=>[]]]);
 $row=['brief'=>$brief]+$wpdb->get_row("SELECT * FROM {$store->p}jobs WHERE id=304",ARRAY_A);$wpdb->query($wpdb->prepare("UPDATE {$store->p}jobs SET brief=%s WHERE template<>'ai_news'",$brief));$L='CDCA_Queue_List';$model=$wpdb->get_row('SELECT * FROM '.$pub->table()." WHERE payload LIKE '%\"staging_test_only\":false%' LIMIT 1",ARRAY_A);$ok('a-real-reservation-to-copy',(bool)$model);$day=86400;
 $put=static function(int $id,string $status,int $moved,array $more=[],?array $release=null,int $written=0)use($wpdb,$store,$pub,$row,$model): void {
  cdca_need($wpdb->insert($store->p.'jobs',$more+['id'=>$id,'status'=>$status,'is_test'=>0,'job_key'=>hash('sha256','queue'.$id),'created'=>$moved-50,'updated'=>$moved]+$row)===1,'content_write');$wpdb->insert($store->p.'events',['job_id'=>$id,'action'=>'transition','old_status'=>'selected','new_status'=>$status,'actor'=>'test','created'=>$moved]);
  $wpdb->insert($store->p.'events',['job_id'=>$id,'action'=>'c2_image_job','old_status'=>$status,'new_status'=>$status,'actor'=>'test','created'=>$moved+9000000]);// not a change of the state
  if($release!==null){cdca_need($wpdb->insert($pub->table(),$release+['job_id'=>$id,'slot_utc'=>null,'post_id'=>0,'published_at'=>0,'last_error'=>'']+$model)===1,'content_write');}
  if($written){$wpdb->insert($store->p.'versions',['job_id'=>$id,'version'=>1,'submission'=>hash('sha256','queue'.$id),'document_hash'=>str_repeat('a',64),'document'=>'{}','quality'=>'{}','is_mock'=>0,'created'=>$written]);}
 };
 $t=$tick;$ai=['template'=>'ai_news'];$testPayload=str_replace('"staging_test_only":false','"staging_test_only":true',$model['payload']);$testRow=['status'=>'scheduled','scheduled_at'=>$t+50,'payload'=>$testPayload,'payload_hash'=>hash('sha256',$testPayload)];
 $put(501,'draft_ready',$t,[],null,$t+30*$day);$put(502,'in_review',$t,$ai,null,$t+32*$day);$put(503,'draft_ready',$t+99,[],null,$t+31*$day);                                    // 1: by the text, not by the number or the last change
 $put(511,'system_error',$t+30*$day);$put(512,'queued',$t+32*$day,$ai);$put(513,'processing',$t+31*$day);$put(514,'selected',$t+29*$day);                                            // 2
 $put(521,'approved',$t,[],['status'=>'scheduled','scheduled_at'=>$t+3*$day]);$put(522,'approved',$t,$ai,['status'=>'scheduled','scheduled_at'=>$t+40]);$put(523,'approved',$t+99);$put(524,'approved',$t,[],['status'=>'error','scheduled_at'=>$t-900,'last_error'=>'publication_post_changed']);$put(525,'approved',$t,[],['status'=>'scheduled','scheduled_at'=>$t-800]); // 3
 $post=wp_insert_post(['post_title'=>'Out','post_status'=>'publish','post_content'=>'x']);
 $put(531,'approved',$t,[],['status'=>'published','scheduled_at'=>$t,'published_at'=>$t+30*$day,'post_id'=>$post]);$put(532,'rejected',$t+32*$day,$ai);$put(533,'draft_ready',$t+31*$day,['is_test'=>1],null,$t+90*$day);$put(534,'approved',$t+29*$day,[],$testRow);$put(535,'rejected',$t-400*$day);$put(536,'approved',$t,[],['status'=>'published','scheduled_at'=>$t,'published_at'=>$t-330*$day,'post_id'=>0]); // 4
 $mine=static fn(array $list): array=>array_values(array_filter($list['ids'],static fn($id)=>$id>500));$q=$L::all($store);
 $ok('group-1-waits-newest-text-on-top',array_slice($mine($q),0,3)===[502,503,501],$mine($q));$ok('group-2-work-latest-change-on-top',array_slice($mine($q),3,4)===[512,513,511,514],$mine($q));
 $ok('group-3-approved-next-to-come-out-on-top',array_slice($mine($q),7,5)===[524,525,522,521,523],$mine($q));$ok('group-4-closed-latest-on-top',array_slice($mine($q),12)===[532,533,531,534,536,535],$mine($q));
 $groups=array_map(static fn($id)=>$q['groups'][$id],$q['ids']);$sorted=$groups;sort($sorted);$total=(int)$wpdb->get_var("SELECT COUNT(*) FROM {$store->p}jobs");$ok('the-groups-do-not-mix-and-nobody-is-lost',$groups===$sorted&&count(array_unique($q['ids']))===$total&&array_sum($q['counts'])===$total&&$q['counts']===array_replace([1=>0,2=>0,3=>0,4=>0],array_count_values($groups)),$q['counts']);
 $ok('the-filter-ai',$mine($L::all($store,'ai'))===[502,512,522,532]);$ok('the-filter-cybersecurity',$mine($L::all($store,'cyber'))===[503,501,513,511,514,524,525,521,523,533,531,534,536,535]&&array_sum($L::all($store,'ai')['counts'])+array_sum($L::all($store,'cyber')['counts'])===$total);
 // a change of the state moves the article, nobody sorts by hand
 $wpdb->update($store->p.'jobs',['status'=>'queued'],['id'=>503]);$store->event(503,'transition','draft_ready','queued','test');$ok('a-draft-sent-back-goes-to-the-work',$L::all($store)['groups'][503]===2);$wpdb->update($store->p.'jobs',['status'=>'draft_ready'],['id'=>503]);$wpdb->update($pub->table(),['status'=>'published','published_at'=>$t+33*$day],['job_id'=>522]);$ok('what-came-out-goes-to-the-top-of-the-closed',array_slice($mine($L::all($store)),11,2)===[522,532]);$wpdb->update($pub->table(),['status'=>'scheduled','published_at'=>0],['job_id'=>522]);
 // the line
 update_option('cdca_publication_enabled',true,false);$line=static fn(int $id): string=>$L::state($store,$store->read($id))['text'];$when=static fn(int $stamp): string=>CDCA_One_Button::when($stamp,$tick);
 $zone=new DateTimeZone('Europe/Berlin');$at=static fn(int $stamp,string $f): string=>(new DateTimeImmutable('@'.$stamp))->setTimezone($zone)->format($f);
 $ok('line-scheduled',$line(521)==='Выйдет '.$when($t+3*$day)&&str_starts_with($line(522),'Выйдет сегодня в '),$line(522));$ok('line-no-time',$line(523)==='Утверждена, времени выхода нет');$ok('line-error',$line(524)==='Не вышла. Черновик статьи в WordPress изменили вручную, поэтому она не вышла.',$line(524));$ok('line-late',str_starts_with($line(525),'Должна была выйти ')&&$L::state($store,$store->read(525))['wrong']);
 $ok('line-out',$line(531)==='Вышла '.$at($t+30*$day,'d.m в H:i')&&$L::state($store,$store->read(531))['url']===get_permalink($post),$line(531));$ok('line-out-long-ago-and-gone',$line(536)==='Вышла '.$at($t-330*$day,'d.m.Y в H:i').', сейчас на сайте её нет',$line(536));$ok('line-rejected-without-a-reason',$line(535)==='Отклонена');$ok('line-tests',$line(533)==='Тестовая'&&$line(534)==='Тестовая бронь, не выходит');
 update_option('cdca_publication_enabled',false,false);$ok('line-publication-off',$line(521)==='Утверждена, публикация выключена');update_option('cdca_publication_enabled',true,false);
 // the page
 for($id=601;$id<=640;$id++){$put($id,'rejected',$t-$id);}
 $screen=static function(array $get): array {$_GET=$get;ob_start();try{cdca_admin_page();$html=(string)ob_get_contents();return [preg_match_all('/<section id="job-(\d+)"/',$html,$m)?array_map('intval',$m[1]):[],$html];}finally{ob_end_clean();$_GET=[];}};
 $q=$L::all($store);$pages=$L::pages($q);$same=$all();[$cards,$html]=$screen([]);$ok('the-page-shows-this-order',$cards===array_slice($q['ids'],0,20)&&str_contains($html,'>Cybersecurity</a>'),$cards);
 $ok('headings-with-numbers',str_contains($html,'<h2 class="cdca-group">Ждут решения: '.$q['counts'][1].'</h2>')&&str_contains($html,'<h2 class="cdca-group">В работе: '.$q['counts'][2].'</h2>'));
 $seen=[];for($i=1;$i<=$pages;$i++){[$cards,$html]=$screen(['cp'=>(string)$i]);$seen=[...$seen,...$cards];$ok('buttons-of-page-'.$i,substr_count($html,'Страница '.$i.' из '.$pages)===2&&substr_count($html,'">Назад</a>')===($i>1?2:0)&&substr_count($html,'">Дальше</a>')===($i<$pages?2:0)&&!str_contains($html,'Previous'));
  foreach($cards as $id){$ok('one-line-only-for-what-is-settled-'.$id,str_contains($html,'<details class="cdca-row" data-row-id="'.$id.'"><summary>')===($q['groups'][$id]>=3));}$ok('whole-cards-'.$i,!array_filter($cards,static fn($id)=>str_contains($html,'<section id="job-'.$id.'" data-job-id="'.$id.'" class="cdca-card-render-error"')),$cards);$ok('every-line-is-closed-'.$i,substr_count($html,'<details class="cdca-row"')===substr_count($html,'</section></details>'));}
 $ok('all-pages-together',$seen===$q['ids'],count($seen));$ok('a-page-too-far-is-the-last',$screen(['cp'=>'999'])[0]===$screen(['cp'=>(string)$pages])[0]);
 foreach([501,513,521,531,640] as $id){foreach([cdca_admin_job_url($id),admin_url('admin.php?page=cyberdat-content&job='.$id).'#decision-'.$id] as $url){parse_str((string)parse_url($url,PHP_URL_QUERY),$get);[$cards,$html]=$screen($get);
  $ok('a-link-finds-its-card-'.$id,in_array($id,$cards,true)&&str_contains($html,'<details class="cdca-row" data-row-id="'.$id.'" open>')===($q['groups'][$id]>=3)&&substr_count($html,'" open><summary><span class="cdca-row-id">')===($q['groups'][$id]>=3?1:0),$cards);}}
 [$cards,$html]=$screen(['section'=>'ai','job'=>'532']);$ok('a-link-under-a-filter',in_array(532,$cards,true)&&!array_diff($cards,$L::all($store,'ai')['ids'])&&str_contains($html,'data-row-id="532" open>'));$ok('a-link-outside-the-filter-opens-the-first-page',$screen(['section'=>'ai','job'=>'531'])[0]===$screen(['section'=>'ai'])[0]);
 // after a decision: the top of the list and one line about it
 $_SERVER['HTTP_REFERER']=$_REQUEST['_wp_http_referer']=admin_url('admin.php?page=cyberdat-content&section=cyber&cp=2&job=501&cdca_done=9&cdca_note=taken&cdca_job=9#decision-501');
 $ok('back-to-the-top',$L::after(521)===admin_url('admin.php?page=cyberdat-content&section=cyber&cdca_done=521')&&$L::after(521,'taken')===admin_url('admin.php?page=cyberdat-content&section=cyber&cdca_done=521&cdca_note=taken'),$L::after(521));
 $whole=$_REQUEST['_wp_http_referer'];$_SERVER['HTTP_REFERER']='';foreach(['/wp-admin/admin.php?page=cyberdat-content&section=cyber&job=5'=>'&section=cyber','/wp-admin/admin.php?page=cyberdat-content&section=%3Cb%3E'=>'','/wp-admin/admin.php?page=other&section=ai'=>'','https://elsewhere.example/?page=cyberdat-content&section=ai'=>''] as $came=>$keeps){$_REQUEST['_wp_http_referer']=$came;$ok('the-filter-stays '.$came,$L::after(521)===admin_url('admin.php?page=cyberdat-content'.$keeps.'&cdca_done=521'),$L::after(521));}$_REQUEST['_wp_http_referer']=$_SERVER['HTTP_REFERER']=$whole;
 $ok('a-mistake-stays-at-the-card',cdca_one_back(501,'stale')===admin_url('admin.php?page=cyberdat-content&section=cyber&job=501&cdca_note=stale&cdca_job=501').'#decision-501',cdca_one_back(501,'stale'));
 [$cards,$html]=$screen(['section'=>'cyber','cdca_done'=>'521','cdca_note'=>'taken']);$first=$L::all($store,'cyber')['ids'][0];$ok('the-line-above-the-next-article',$cards[0]===$first&&$L::all($store)['groups'][$first]===1&&str_contains($html,'<strong>#521</strong> утверждена, выйдет '.$when($t+3*$day).' · <a href="'.esc_url(cdca_admin_job_url(521)).'">Открыть</a>')&&str_contains($html,CDCA_One_Button::NOTES['taken'])&&strpos($html,'cdca-told')<strpos($html,'cdca-group'));
 $ok('the-line-of-a-refusal',str_contains($screen(['cdca_done'=>'532'])[1],'<strong>#532</strong> отклонена · '));foreach(['501','0','x','999999','1 OR 1'] as $x){$ok('no-line-for-'.$x,!str_contains($screen(['cdca_done'=>$x])[1],'cdca-told'));}
 cdca_admin_hooks();$went=[];$stop=static function($url)use(&$went){$went[]=$url;throw new RuntimeException('redirect');};add_filter('wp_redirect',$stop,1);$press=static function(string $hook,array $post)use(&$went): string {$went=[];$_POST=wp_slash($post);$_SERVER['REQUEST_METHOD']='POST';try{do_action($hook);}catch(RuntimeException $e){}$_POST=[];$_SERVER['REQUEST_METHOD']='GET';return $went[0]??'';};
 $v=$version(305);$j=$store->read(305);$form=['id'=>'305','revision'=>(string)$j['revision'],'version'=>$v['version'],'_wpnonce'=>wp_create_nonce(cdca_one_nonce(305,(int)$v['version']))];
 $ok('a-refusal-without-a-reason-stays',str_contains($press('admin_post_cdca_one',$form+['operation'=>'reject']),'&job=305&cdca_note=reason')&&$store->read(305)['status']===$j['status'],$went);
 $url=$press('admin_post_cdca_one',$form+['operation'=>'reject','reason'=>'repeat']);$ok('the-button-reject-leads-to-the-top',$url===admin_url('admin.php?page=cyberdat-content&section=cyber&cdca_done=305')&&$store->read(305)['status']==='rejected',$url);$ok('the-line-has-the-reason',$line(305)==='Отклонена: Повтор'&&str_contains($screen(['cdca_done'=>'305'])[1],'</strong> отклонена: Повтор · '),$line(305));
 $url=$press('admin_post_cdca_content',['operation'=>'transition','id'=>'503','revision'=>(string)$store->read(503)['revision'],'status'=>'rejected','confirm_rewrite'=>'1','reason'=>'other','_wpnonce'=>wp_create_nonce('cdca_content_503')]);$ok('the-form-of-decisions-too',$url===admin_url('admin.php?page=cyberdat-content&section=cyber&cdca_done=503')&&$store->read(503)['status']==='rejected',$url);
 $url=$press('admin_post_cdca_content',['operation'=>'transition','id'=>'501','revision'=>(string)$store->read(501)['revision'],'status'=>'in_review','confirm_rewrite'=>'','_wpnonce'=>wp_create_nonce('cdca_content_501')]);$ok('another-step-stays-at-the-card',$url===cdca_admin_job_url(501)&&$store->read(501)['status']==='in_review',$url);
 remove_filter('wp_redirect',$stop,1);unset($_SERVER['HTTP_REFERER'],$_REQUEST['_wp_http_referer']);
 $same=$all();$screen([]);$screen(['cdca_done'=>'521','job'=>'521']);$ok('looking-changes-nothing',$all()===$same);
 $wpdb->query("DELETE FROM ".$pub->table()." WHERE job_id BETWEEN 501 AND 540");
 $ok('one-time-one-article',(int)$wpdb->get_var('SELECT COUNT(*)-COUNT(DISTINCT slot_utc) FROM '.$pub->table().' WHERE slot_utc IS NOT NULL')===0);$ok('no-network',$network===0);
 echo json_encode(['status'=>'PASS','checks'=>$n]),"\n";
}finally{
 $wipe=static function(string $d)use(&$wipe): void {foreach(new FilesystemIterator($d) as $f){$f->isDir()&&!$f->isLink()?$wipe($f->getPathname()):unlink($f->getPathname());}rmdir($d);};$wipe($temporary);$wipe($root);$connection->query('DROP DATABASE IF EXISTS '.$database);
}
