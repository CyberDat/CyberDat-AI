<?php
/** Approval in the owner's Telegram: what stands in the chat, what a press does, and everything it must refuse. Real WordPress APIs, an isolated database, drawn covers, a Telegram made of files. Synthetic. */
declare(strict_types=1);
define('CDCA_C2_ISOLATED_TEST',true);
$socket=getenv('CDCA_C2_TEST_SOCKET');$core=getenv('CDCA_C2_TEST_WP_ROOT');
if(!$socket||!str_starts_with($socket,'/home/cyberdat/cyberdat-deploy/content-c2-build-runtime/')&&!str_starts_with($socket,'/tmp/cyberdat-c2-ci/')){throw new RuntimeException('Explicit isolated test socket required.');}
if(realpath($socket)!==$socket){throw new RuntimeException('Resolved isolated socket required; no traversal or symlink.');}
if(!$core||!is_file($core.'/wp-settings.php')){throw new RuntimeException('Explicit WordPress test source required.');}
mysqli_report(MYSQLI_REPORT_OFF);$connection=new mysqli('localhost','root','','',0,$socket);
if($connection->connect_errno){throw new RuntimeException('Isolated database unavailable.');}
$database='cdca_telegram_isolated';$connection->query('DROP DATABASE IF EXISTS '.$database);$connection->query('CREATE DATABASE '.$database.' CHARACTER SET utf8mb4 COLLATE utf8mb4_bin');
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
final class WP_CLI {public static function add_command(...$x): void {}}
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
 public static string $why='';public static array $rows=[];
 public static function look($s,$job,$version=null,$rows=true): array {return ['refused'=>self::$why,'rows'=>$rows?self::$rows:[]];}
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
$all=static function()use($store,$wpdb,$table,$pub,$root,$covers): string {$out=[$wpdb->get_results("SELECT * FROM {$store->p}jobs ORDER BY id",ARRAY_A),$wpdb->get_results("SELECT * FROM $table ORDER BY id",ARRAY_A),$wpdb->get_results("SELECT * FROM {$store->p}events ORDER BY id",ARRAY_A),$wpdb->get_results('SELECT * FROM '.$pub->table().' ORDER BY job_id',ARRAY_A)];foreach([$root,$covers] as $d){foreach(glob($d.'/*') as $f){$out[]=[$f,md5_file($f)];}}return hash('sha256',json_encode($out));};
$at=static fn(string $berlin): int=>(new DateTimeImmutable($berlin,new DateTimeZone('Europe/Berlin')))->getTimestamp();$on=static fn(bool $x)=>update_option('cdca_publication_enabled',$x,false);
// ---- the Telegram of this test: it reads out/, keeps the chat and answers into in/, as the service beside WordPress does
$spool=$temporary.'/spool';foreach(['','/in','/out'] as $d){mkdir($spool.$d,0700);}define('CDCA_TELEGRAM_SPOOL',$spool);require_once $plugin.'/includes/telegram/bootstrap.php';
foreach(CDCA_TG_Store::schemas($store->p,$wpdb->get_charset_collate()) as $ddl){if($wpdb->query($ddl)===false){throw new RuntimeException('Telegram schema failed.');}}
$chat=[];$answers=[];$serialMessage=1000;$refuse=null;$rejectForm=false;$sent=0;
$deliver=static function()use($spool,&$chat,&$answers,&$serialMessage,&$refuse,&$rejectForm,&$sent): int {
 $n=0;$files=array_values(array_filter(scandir($spool.'/out'),static fn($f)=>str_ends_with($f,'.json')));sort($files);
 foreach($files as $f){$v=json_decode(file_get_contents($spool.'/out/'.$f),true);$results=[];
  foreach($v['calls'] as $c){$n++;$p=$c['params'];
   if($c['method']==='answerCallbackQuery'){$answers[]=[$p['callback_query_id'],$p['text']??'',$p['show_alert']??false];continue;}
   if($refuse!==null&&$refuse($c)){$results[]=['ok'=>false,'gone'=>true,'code'=>400];continue;}
   if($rejectForm){$results[]=['ok'=>false,'code'=>400];continue;}$id=$p['message_id']??null;
   if($id!==null&&!isset($chat[$id])){$results[]=['ok'=>false,'gone'=>true,'code'=>400];continue;}
   if($c['method']==='deleteMessage'){unset($chat[$id]);$results[]=['ok'=>true];continue;}
   if($id===null){$id=++$serialMessage;$sent++;$chat[$id]=['quiet'=>$c['quiet']];}
   $html=$p['text']??$p['caption']??$p['media']['caption'];$words=html_entity_decode(strip_tags($html),ENT_QUOTES);
   if(isset($c['plain'])&&$words!==$c['plain']&&!str_starts_with($c['method'],'edit')){throw new RuntimeException('FAIL plain words differ');}
   if(CDCA_TG_Message::units($words)>(isset($p['text'])?4096:1024)){throw new RuntimeException('FAIL over the limit of Telegram');}
   if(isset($c['photo'])){$data=file_get_contents($spool.'/out/'.$c['photo']);if(getimagesizefromstring($data)['mime']!=='image/jpeg'){throw new RuntimeException('FAIL picture');}$chat[$id]['photo']=md5($data);}
   $chat[$id]=['html'=>$html,'text'=>$words,'keys'=>$p['reply_markup']['inline_keyboard']??[],'preview'=>!($p['link_preview_options']['is_disabled']??($c['method']!=='sendMessage'&&$c['method']!=='editMessageText'))]+$chat[$id];$results[]=['ok'=>true,'message_id'=>$id];
  }
  if($results){file_put_contents($spool.'/in/r-'.$v['id'].'.json',json_encode(['id'=>$v['id'],'results'=>$results]));}foreach(glob($spool.'/out/'.$v['id'].'-*.jpg') as $x){unlink($x);}unlink($spool.'/out/'.$f);
 }
 return $n;
};
$desk=static fn(): CDCA_TG_Desk=>new CDCA_TG_Desk($store,$spool);
/** Rounds until nothing moves any more. */
$settle=static function()use($desk,$deliver,$store): void {for($i=0;$i<12;$i++){$d=$desk();foreach($d->receive() as $j){$d->tell($j);}$d->round();if(!$deliver()&&!$d->arrived()){return;}}throw new RuntimeException('FAIL the chat never comes to rest');};
$update=5000;$push=static function(string $token,?string $query=null)use($spool,&$update): string {$q=$query??(string)(7000+$update);file_put_contents($spool.'/in/p-'.(++$update).'.json',json_encode(['token'=>$token,'query'=>$q]));return $q;};
$tg=new CDCA_TG_Store($store);$mine=static fn(int $id): array=>array_map(static fn($p)=>$p['id'],$tg->message($id)['body']['parts']??[]);
$lastOf=static function(int $id)use(&$chat,$mine): array {$m=$mine($id);return $m?$chat[end($m)]:['text'=>'','keys'=>[]];};
$key=static function(int $id,string $starts)use($lastOf): ?array {foreach($lastOf($id)['keys'] as $row){foreach($row as $k){if(str_starts_with($k['text'],$starts)){return $k;}}}return null;};
$press=static function(int $id,string $starts)use($key,$push,$settle,&$answers): string {$k=$key($id,$starts);if(!isset($k['callback_data'])){throw new RuntimeException('FAIL no button '.$starts.' on '.$id);}$push($k['callback_data']);$settle();return end($answers)[1];};
$words=static function(int $id)use(&$chat,$mine): string {return implode("\n",array_map(static fn($m)=>$chat[$m]['text'],$mine($id)));};
$translate=static function(int $id,?callable $change=null)use($tg,$version): bool {$a=$tg->article($version($id));$ru=[];foreach($a['texts'] as $t){$ru[$t['id']]='По-русски: '.$t['text'];}if($change){$ru=$change($ru);}return $tg->keep($id,(int)$version($id)['version'],$a['hash'],'synthetic',$ru);};
$actors=static fn(int $id): array=>$wpdb->get_col("SELECT DISTINCT actor FROM {$store->p}events WHERE job_id=$id AND actor NOT LIKE 'system%' ORDER BY id");
$labels=static fn(int $id): array=>array_map(static fn($row)=>array_column($row,'text'),$lastOf($id)['keys']);
/** The cover as a version of the plugin drew it that knew the product only. */
$short=static function(int $id)use($covers): string {$f=$covers.'/cover-'.$id.'.json';$c=json_decode(file_get_contents($f),true);if(!isset($c['facts']['title'])){throw new RuntimeException('FAIL no longer name on '.$id);}unset($c['facts']['title']);$c['signature']=hash('sha256','older '.$id);file_put_contents($f,json_encode($c));return $c['signature'];};
try{
 $network=0;wp_set_current_user($admin);$on(true);touch($spool.'/alive');
 update_option(CDCA_TG_Store::OWNER,$admin,false);update_option(CDCA_TG_Store::SINCE,$tick,false);

 // ---- switched off nothing is said
 $ready(200);$ok('off-by-default',!CDCA_TG_Store::enabled()&&!CDCA_TG_Store::alive($tick));update_option(CDCA_TG_Store::ENABLED,1,false);

 // ---- first the translation, for half an hour
 $settle();$ok('waits-for-the-translation',$chat===[]&&$tg->message(200)!==null);
 $task=$tg->claim(200);$ok('the-pc-gets-the-texts',$task['job_id']===200&&$task['version']===1&&count($task['texts'])>5&&$task['texts_sha256']===CDCA_TG_Text::hash($task['texts'])&&!array_filter($task['texts'],static fn($t)=>str_starts_with($t['text'],'CVE-')));
 $ok('a-translation-of-another-text',!$tg->keep(200,1,str_repeat('0',64),'m',['b1.0'=>'х'])&&!$tg->keep(200,2,$task['texts_sha256'],'m',['b1.0'=>'х']));
 foreach([['b99.0'=>'х'],['b1.0'=>''],['b1.0'=>"a\x07"],['b1.0'=>str_repeat('я',9000)],[]] as $i=>$bad){try{$tg->keep(200,1,$task['texts_sha256'],'m',$bad);$ok('bad-translation-'.$i,false);}catch(CDCA_C2_Error $e){$ok('bad-translation-'.$i,$e->getMessage()==='INVALID_SCHEMA');}}
 $settle();$ok('nothing-before-it',$chat===[]);$same=$all();$ok('kept',$translate(200)&&$all()===$same);$settle();$ok('the-article-is-untouched',$all()===$same);
 $first=$chat[$mine(200)[0]];$ok('cover-with-title-and-subtitle',isset($first['photo'])&&str_starts_with($first['text'],'По-русски: ')&&str_starts_with($first['html'],'<b>')&&$first['quiet']===false&&!$first['keys']);
 $ok('then-the-short-version-then-the-article',strpos($words(200),'Коротко')<strpos($words(200),'Статья целиком')&&str_contains($chat[$mine(200)[1]]['html'],'<blockquote expandable>')&&!str_contains($chat[$mine(200)[1]]['html'],'<a '),$words(200));
 $ok('only-the-first-one-makes-a-sound',array_unique(array_map(static fn($m)=>$chat[$m]['quiet'],array_slice($mine(200),1)))===[true]&&!array_filter($chat,static fn($m)=>$m['preview']));
 $ok('the-buttons',$labels(200)===[['✅ Выйдет в 08:00','⚡ Сейчас'],['✖️ Отклонить','✏️ Исправить']]&&$key(200,'✏️')['url']===admin_url('admin.php?page=cyberdat-content&job=200').'#decision-200',$labels(200));
 $ok('a-button-is-a-number',preg_match('/^[A-Za-z0-9_-]{22}$/D',$key(200,'✅')['callback_data'])===1&&$key(200,'✅')['callback_data']!==$key(200,'⚡')['callback_data']);
 $was=$sent;$settle();$settle();$ok('nothing-is-sent-twice',$sent===$was);

 // ---- one press
 $old=$key(200,'✅')['callback_data'];$oldNow=$key(200,'⚡')['callback_data'];$ok('it-says-what-happened',$press(200,'✅')==='Выйдет сегодня в 08:00.',end($answers));
 $ok('approved-as-on-the-site',$store->read(200)['status']==='approved'&&(int)$pub->read(200)['slot_utc']===$at('2026-12-31 08:00')&&$cover(200)['status']==='approved'&&array_slice($events(200),-3)===['c2_cover_approved','publication_scheduled','human_transition']);
 $ok('history-names-telegram',$actors(200)===['владелец, Telegram'],$actors(200));
 $ok('the-message-changed',str_contains($lastOf(200)['text'],'Выйдет сегодня в 08:00')&&$labels(200)===[['Отменить']]&&$sent===$was,$lastOf(200)['text']);
 $same=$all();$push($old);$settle();$ok('the-same-press-again',end($answers)[1]==='Выйдет сегодня в 08:00.'&&$all()===$same);
 $push($old);$push($old);$push($old);$settle();$ok('three-at-once',$all()===$same);
 $cancel=$key(200,'Отменить')['callback_data'];$ok('cancelled',$press(200,'Отменить')==='Отменено, статья снова ждёт решения.'&&$store->read(200)['status']==='in_review'&&$pub->read(200)['slot_utc']===null&&count($labels(200))===2);
 $same=$all();$push($old);$settle();$ok('an-old-button-after-it',end($answers)[1]==='Статья обновилась, посмотрите ещё раз.'&&end($answers)[2]===true&&$all()===$same);
 $push($cancel);$settle();$ok('cancel-again-is-harmless',$all()===$same);$push($oldNow);$settle();$ok('old-now',end($answers)[1]==='Статья обновилась, посмотрите ещё раз.'&&$all()===$same);
 $push('AAAAAAAAAAAAAAAAAAAAAA');$settle();$ok('an-unknown-number',str_contains(end($answers)[1],'устарела')&&$all()===$same);
 foreach(["x'; DROP",'','ффффффффффффффффффффф1',str_repeat('A',23)] as $bad){$push($bad);}$settle();$ok('no-number-at-all',$all()===$same);
 file_put_contents($spool.'/in/p-1.json','{broken');file_put_contents($spool.'/in/r-'.str_repeat('a',32).'.json','{"id":"'.str_repeat('a',32).'","results":[{"ok":true,"message_id":1}]}');$settle();$ok('a-broken-file',$all()===$same&&!$desk()->arrived());

 // ---- at once
 $ok('now',$press(200,'⚡')==='Вышла.'&&$pub->read(200)['status']==='published'&&get_post_status((int)$pub->read(200)['post_id'])==='publish');
 $ok('out-with-a-link',str_contains($lastOf(200)['text'],'Вышла 31.12 в 06:00')&&$labels(200)===[['Открыть статью']]&&$key(200,'Открыть')['url']===get_permalink((int)$pub->read(200)['post_id']),$lastOf(200)['text']);
 $same=$all();$push($oldNow);$push($cancel);$settle();$ok('nothing-takes-it-back',$all()===$same&&count(array_keys($events(200),'publication_now'))===1);

 // ---- AI News, a refusal with its reason
 $ready(201,'draft_ready',true);$translate(201);$settle();$ok('ai-news',str_contains($words(201),'Larch 3')&&str_contains($lastOf(201)['text'],'AI News · #201')&&count($mine(201))>=2);
 $press(201,'✖️');$ok('the-reasons',$labels(201)===[['Ошибка в фактах','Непонятно'],['Скучная тема','Плохой заголовок'],['Повтор','Другое'],['← Назад']]&&$store->read(201)['status']==='draft_ready',$labels(201));
 $press(201,'← Назад');$ok('back',count($labels(201))===2);$press(201,'✖️');$ok('refused',$press(201,'Скучная')==='Отклонена.'&&$store->read(201)['status']==='rejected'&&CDCA_Owner_Edit::kept($store,201,['owner_reason'])[0]['reason']==='boring'&&$labels(201)===[]&&str_contains($lastOf(201)['text'],'Отклонена. Причина: скучная тема.'));

 // ---- the time was taken meanwhile
 $ready(202);$ready(203);$translate(202);$translate(203);$settle();$ok('both-offer-the-same',$key(202,'✅')['text']==='✅ Выйдет в 08:00'&&$key(203,'✅')['text']==='✅ Выйдет в 08:00');
 $k=$key(203,'✅')['callback_data'];$push($key(202,'✅')['callback_data']);$push($k);$settle();$ok('the-next-time-and-it-is-said',(int)$pub->read(203)['slot_utc']===$at('2026-12-31 11:00')&&str_contains(end($answers)[1],'успели занять')&&str_contains($lastOf(203)['text'],'Выйдет сегодня в 11:00')&&str_contains($lastOf(203)['text'],'успели занять'),[(int)$pub->read(203)['slot_utc']-$tick,end($answers),mb_substr($lastOf(203)['text'],-200)]);
 $ready(204);$translate(204);$settle();$ok('a-free-time-is-on-the-button',$key(204,'✅')['text']==='✅ Выйдет в 14:00');$press(202,'Отменить');$ok('and-follows',$key(204,'✅')['text']==='✅ Выйдет в 08:00'&&!str_contains($lastOf(202)['text'],'успели'));

 // ---- the site and Telegram at the same time
 $j=$store->read(204);$v=$version(204);$k=$key(204,'✅')['callback_data'];CDCA_One_Button::approve($store,204,(int)$j['revision'],1,$v['document_hash'],$cover(204)['signature'],$at('2026-12-31 08:00'));$same=$all();
 $push($k);$settle();$ok('pressed-on-the-site-first',$all()===$same&&$actors(204)===['user:'.$admin]&&end($answers)[1]==='Выйдет сегодня в 08:00.'&&$labels(204)===[['Отменить']]);
 $busy=new mysqli('localhost','root','','',0,$socket);$busy->query("SELECT GET_LOCK('cdca_publish_".substr(hash('sha256',$store->p),0,32)."',1)");$k=$key(202,'✅')['callback_data'];$same=$all();$t0=microtime(true);$push($k);$settle();
 $ok('a-busy-server-says-so',str_contains(end($answers)[1],'Сервер занят')&&$all()===$same&&str_contains($lastOf(202)['text'],'Сервер занят')&&microtime(true)-$t0<15);$busy->close();$ok('and-then-it-works',$press(202,'✅')==='Выйдет сегодня в 14:00.'&&!str_contains($lastOf(202)['text'],'Сервер занят'),end($answers));
 $j=$store->read(202);CDCA_One_Button::cancel($store,202,(int)$j['revision']);CDCA_One_Button::reject($store,202,(int)$j['revision']+1,['reason'=>'repeat','reason_words'=>'']);$settle();$ok('refused-on-the-site',str_contains($lastOf(202)['text'],'Отклонена. Причина: повтор.')&&$labels(202)===[]);

 // ---- the owner corrects the text on the site
 $ready(205);$translate(205);$settle();$old=$key(205,'✅')['callback_data'];$v=$version(205);$was=$sent;$before=$mine(205);
 $next=CDCA_Owner_Edit::save($store,205,(int)$store->read(205)['revision'],1,$v['document_hash'],['headline'=>'Corrected: the vendor has fixed one hole in its gateway'],false);$push($old);$settle();
 $ok('the-old-button-says-so',end($answers)[1]==='Статья обновилась, посмотрите ещё раз.'&&$store->read(205)['status']!=='approved');
 $ok('the-same-message-with-a-note',$next===2&&$mine(205)===$before&&$sent===$was&&str_contains($words(205),'Текст изменён на сайте. Перевод прежний')&&!str_contains($words(205),'Corrected')&&$key(205,'✅')['callback_data']!==$old,$words(205));
 $ok('no-second-translation',$tg->claim(205)===null);$ok('the-buttons-are-for-the-new-text',$press(205,'✅')!==''&&(int)$pub->read(205)['version']===2);
 // ---- the source
 $ready(206);$translate(206);CDCA_Source_Change::$rows=[['what'=>'CVSS','cve'=>'CVE-2030-1111','was'=>'7.5','now'=>'9.8','url'=>'https://example.org/x']];$settle();$ok('the-source-changed',str_contains($words(206),'Источник обновился после написания')&&str_contains($words(206),'• CVSS, CVE-2030-1111: 7.5 → 9.8'));CDCA_Source_Change::$rows=[];
 $k=$key(206,'✅')['callback_data'];CDCA_Source_Change::$why='Запись CVE отозвана.';$same=$all();$push($k);$settle();$ok('a-refusal-of-the-source',$all()===$same&&str_contains(end($answers)[1],'Запись CVE отозвана.')&&$labels(206)===[['✖️ Отклонить','✏️ Исправить']]&&str_contains($lastOf(206)['text'],'Запись CVE отозвана.'));CDCA_Source_Change::$why='';$settle();$ok('and-back',count($labels(206))===2);

 // ---- no translation for half an hour, then it comes
 $ready(207);$settle();$ok('not-yet',$mine(207)===[]);$tick+=1799;$settle();$ok('still-not',$mine(207)===[]);$tick+=1;$settle();$ok('in-english-with-a-note',str_contains($words(207),'Перевода нет, статья по-английски.')&&str_contains($words(207),'Коротко')&&!str_contains($words(207),'По-русски'));
 $was=$sent;$before=$mine(207);$translate(207,static fn(array $ru)=>array_slice($ru,0,-1,true));$settle();$ok('the-translation-came-late',str_contains($words(207),'По-русски')&&array_slice($mine(207),0,count($before))===array_slice($before,0,count($mine(207)))&&str_contains($words(207),'Часть текста осталась по-английски'));
 // ---- a draft from before the switch waits for its translation
 $ready(208);$wpdb->update($table,['created'=>$tick-90000],['job_id'=>208]);update_option(CDCA_TG_Store::SINCE,$tick-3600,false);$tick+=4000;$settle();$ok('an-old-draft-waits',$mine(208)===[]);$ok('the-freshest-first',$tg->claim(null)['job_id']===208);$translate(208);$settle();$ok('and-comes-with-it',count($mine(208))>=2);
 // ---- no cover
 $job(209);$translate(209);$settle();$ok('waits-for-the-cover',$mine(209)===[]);$ok('not-offered-to-the-pc-at-night',$tg->claim(null)===null);$tick+=1800;$settle();$ok('without-a-cover-the-reason',$labels(209)===[['✖️ Отклонить','✏️ Исправить']]&&str_contains($lastOf(209)['text'],'Картинок для этой версии ещё нет')&&!isset($chat[$mine(209)[0]]['photo']),$lastOf(209)['text']);
 $before=$mine(209);$b=$draw(209);cdca_images_first($store,$b[0]);$settle();$ok('the-cover-came',isset($chat[$mine(209)[0]]['photo'])&&!array_intersect($before,$mine(209))&&!array_intersect_key($chat,array_flip($before))&&count($labels(209))===2&&$labels(209)[0][1]==='⚡ Сейчас');
 $picture=$chat[$mine(209)[0]]['photo'];$old=$key(209,'✅')['callback_data'];$v=$version(209);cdca_images_select_editor(209,1,$v['document_hash'],$b[0],$b[2],wp_create_nonce('cdca_image_select_209_1'));$same=$store->read(209);$push($old);$settle();$ok('another-cover-another-button',end($answers)[1]==='Статья обновилась, посмотрите ещё раз.'&&$store->read(209)===$same&&count($mine(209))===count($before)&&$key(209,'✅')['callback_data']!==$old);

 // ---- the name on the picture gets its company while the message stands in the chat already
 $ready(230);$translate(230);$was=$short(230);$lockFile=fopen($covers.'/.lock','c');flock($lockFile,LOCK_EX);$settle();flock($lockFile,LOCK_UN);fclose($lockFile);$before=$mine(230);$old=$key(230,'✅')['callback_data'];$picture=$chat[$before[0]]['photo'];$ru=$words(230);
 $ok('first-the-old-picture',$cover(230)['signature']===$was&&count($before)>=2&&str_contains($ru,'По-русски'));$tick+=601;$settle();
 $ok('then-the-new-one-in-the-same-message',$cover(230)['facts']['title']==='Vates Xen Orchestra'&&$cover(230)['signature']!==$was&&$mine(230)===$before&&$key(230,'✅')['callback_data']!==$old&&$words(230)===$ru&&$tg->claim(230)===null,[$cover(230)['facts'],$before,$mine(230)]);
 $ok('one-press-is-enough',in_array('c2_cover_renamed',$events(230),true)&&str_starts_with($press(230,'⚡'),'Вышла')&&$cover(230)['status']==='approved');

 // ---- a long article, foreign code and addresses in it
 $long=static function($d): void {$d->headline='Gateway <b>fixed</b> & "quoted" https://evil.example/x @someone';foreach($d->what_happened as $i=>$x){$d->what_happened[$i]='A'.str_repeat(' longword',1400).'. End '.$i.' of it.';}};
 $ready(210,'draft_ready',false,$long);$translate(210);$settle();$text=$words(210);$parts=$mine(210);$ok('long-is-divided',count($parts)>=4&&str_contains($text,'End 0 of it.')&&!array_filter(array_slice($parts,0,-1),static fn($m)=>(bool)$chat[$m]['keys'])&&count($labels(210))===2,count($parts));
 $ok('no-foreign-code',str_contains(str_replace("\u{2060}",'',$chat[$parts[0]]['html']),'&lt;b&gt;fixed&lt;/b&gt; &amp; &quot;quoted&quot;')&&!preg_match('~https?://|@someone|evil\.example~',$text));
 foreach($parts as $m){$h=$chat[$m]['html'];$ok('whole-forms',substr_count($h,'<blockquote')===substr_count($h,'</blockquote>')&&substr_count($h,'<b>')===substr_count($h,'</b>')&&!preg_match('~<(?!/?(?:b|i|blockquote(?: expandable)?)>)~',$h));}

 // ---- Telegram is away: the site works, and nothing is lost
 $ready(211);$translate(211);$d=$desk();$d->round();$ok('a-file-waits',count(glob($spool.'/out/*.json'))===1);$tick+=7200;$desk()->round();$desk()->round();$ok('and-only-one',count(glob($spool.'/out/*.json'))===1&&$mine(211)===[]);
 $j=$store->read(211);$v=$version(211);CDCA_One_Button::approve($store,211,(int)$j['revision'],1,$v['document_hash'],$cover(211)['signature'],0);$settle();$ok('later-it-shows-the-truth',str_contains($lastOf(211)['text'],'Выйдет ')&&$labels(211)===[['Отменить']]);
 $ready(212);$translate(212);$desk()->round();array_map('unlink',glob($spool.'/out/*'));$settle();$ok('a-lost-file',$mine(212)===[]);$tick+=3601;$settle();$ok('is-made-again',count($mine(212))>=2);
 foreach($mine(212) as $m){unset($chat[$m]);}$push($oldNow);$j=$store->read(212);$store->transition(212,'in_review',(int)$j['revision'],'user:'.$admin);$settle();$ok('deleted-in-the-chat-comes-again',count($mine(212))>=2&&isset($chat[$mine(212)[0]]));
 for($i=0;$i<4;$i++){foreach($mine(212) as $m){unset($chat[$m]);}$j=$store->read(212);$wpdb->update($store->p.'jobs',['revision'=>(int)$j['revision']+1],['id'=>212]);$settle();}$ok('but-not-for-ever',$tg->message(212)['body']['again']<=6);
 // What is told anew takes the place of what is there: never two covers of one article.
 $photos=static function()use(&$chat): int {return count(array_filter($chat,static fn($c)=>isset($c['photo'])));};$here=array_keys($chat);$was=$photos();
 $ready(232);$translate(232);$once=true;$refuse=static function(array $c)use(&$once): bool {if($once&&$c['method']==='sendMessage'){$once=false;return true;}return false;};$settle();$refuse=null;
 $ok('a-refused-text-makes-no-second-cover',$once===false&&$photos()===$was+1&&array_values(array_diff(array_keys($chat),$here))===$mine(232));
 $gone=$mine(232);unset($chat[end($gone)]);$j=$store->read(232);$wpdb->update($store->p.'jobs',['status'=>'in_review','revision'=>(int)$j['revision']+1],['id'=>232]);$settle();
 $ok('one-deleted-message-makes-no-second-cover',$photos()===$was+1&&count($mine(232))===count($gone)&&array_values(array_diff(array_keys($chat),$here))===$mine(232));
 // ---- published by the timer
 $tick=$at('2026-12-31 17:00')+5;$due=array_filter([203,204,205,211],static fn($i)=>($pub->read($i)['status']??'')==='scheduled'&&(int)$pub->read($i)['slot_utc']<=$tick);$out=$pub->tick();$settle();$ok('the-timer-released',$due&&!$out['errors']&&!array_filter($due,static fn($i)=>!str_contains($lastOf($i)['text'],'Вышла 31.12 в 17:00')||$labels($i)!==[['Открыть статью']]),[$out]);

 // ---- written again
 $ready(213);$translate(213);$settle();$before=$mine(213);$wpdb->query("UPDATE {$store->p}jobs SET status='processing',revision=revision+1 WHERE id=213");$settle();$ok('being-written-again',str_contains($lastOf(213)['text'],'отправлена на новое написание')&&$labels(213)===[]);
 $v=$version(213);$doc=json_decode($v['document']);$doc->headline='The second writing of the same article';$wpdb->insert($table,['job_id'=>213,'version'=>2,'submission'=>hash('sha256','again213'),'document_hash'=>CDCA_C2_JSON::hash($doc),'document'=>CDCA_C2_JSON::canonical($doc),'quality'=>$v['quality'],'is_mock'=>0,'created'=>$tick]);$wpdb->query("UPDATE {$store->p}jobs SET status='draft_ready',revision=revision+1 WHERE id=213");$b=$draw(213);cdca_images_first($store,$b[0]);$translate(213);$settle();
 $ok('a-new-message',!array_intersect($before,$mine(213))&&str_contains($words(213),'The second writing')&&$chat[end($before)]['text']==='Есть новая версия статьи, она ниже.'&&$chat[end($before)]['keys']===[]);

 // ---- what never comes
 foreach([14,19] as $i){$ready($i);$ok('held-'.$i,!$translate($i)&&$tg->claim($i)===null);}$ready(214);$wpdb->update($store->p.'jobs',['is_test'=>1],['id'=>214]);
 $ready(215);$v=$version(215);$pubRow=['job_id'=>215,'version'=>1,'document_hash'=>$v['document_hash'],'payload'=>$p=json_encode(['document'=>json_decode($v['document'],true),'staging_test_only'=>true],JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE),'payload_hash'=>hash('sha256',$p),'status'=>'cancelled','slot_utc'=>null,'scheduled_at'=>$tick,'approved_by'=>$admin,'approved_at'=>$tick,'revision'=>1];$wpdb->insert($pub->table(),$pubRow);$translate(215);
 $tick+=2000;$settle();foreach([14,19,214,215] as $i){$ok('never-'.$i,$mine($i)===[]);}$token=$tg->token(['job_id'=>14,'version'=>1,'document_hash'=>$version(14)['document_hash'],'signature'=>$cover(14)['signature'],'revision'=>3,'slot'=>0,'action'=>'approve']);$same=$all();$push($token);$settle();$ok('a-forged-button-of-14',$all()===$same&&$store->read(14)['status']==='draft_ready');
 // ---- publication off: approval only
 $on(false);$ready(216);$translate(216);$settle();$ok('no-now-when-publication-is-off',$labels(216)===[['✅ Утвердить'],['✖️ Отклонить','✏️ Исправить']]&&$press(216,'✅')==='Утверждена.'&&$store->read(216)['status']==='approved'&&$pub->read(216)===null&&str_contains($lastOf(216)['text'],'сама статья не выйдет'));
 $on(true);$settle();$ok('release-of-an-approved-one',$press(216,'⚡')==='Вышла.'&&str_contains($lastOf(216)['text'],'Вышла'));
 // ---- a message Telegram does not take at all does not go round in circles
 $ready(217);$translate(217);$rejectForm=true;$was=count($chat);$settle();$ok('given-up',count($chat)===$was&&$tg->message(217)['body']['again']===3);$rejectForm=false;
 // ---- a person without the rights
 $ready(218);$translate(218);$settle();$k=$key(218,'✅')['callback_data'];wp_set_current_user($editor);$same=$all();$push($k);$desk()->receive();$deliver();$ok('no-rights-no-approval',$all()===$same&&str_contains(end($answers)[1],'только владелец'),end($answers));wp_set_current_user($admin);
 $ok('site-history-keeps-the-user',CDCA_Store::$through===''&&$network===0);

 // ---- the channel of the PC, protocol tr-1
 require_once $plugin.'/includes/c2/api.php';foreach(['jobs'=>'approved'] as $t=>$st){$wpdb->query("UPDATE {$store->p}$t SET status='$st' WHERE status IN ('draft_ready','in_review')");}
 $config=new CDCA_C2_Config(['enabled'=>true,'origin'=>'https://staging.cyberdat.eu','basic_user'=>'fixture','lease_secret'=>str_repeat('0',64),'models'=>json_decode(json_encode($group->generation->allowed_models),true)]);$schema=CDCA_C2_Schema::group();
 $c2=new CDCA_C2_Store($config,$schema,new CDCA_C2_Facts($schema->caps()),$wpdb,$store->p,static function()use(&$tick){return $tick;},static fn()=>true,$uuid);$wpdb->query("INSERT IGNORE INTO {$store->p}c2_control (id,mode,revision,updated) VALUES (1,'running',1,$tick)");
 $pc='synthetic-tr-worker';$pcKey=$uuid();$secret=hash('sha256','synthetic-test-not-a-real-token');$c2->operatorIssue($pc,$pcKey,hash('sha256',$secret),'isolated');wp_set_current_user(0);
 $ask=static function(string $action,array $body,array $headers=[],array $transport=[])use($c2,$pc,$pcKey,$secret,$uuid): array {static $i=0;$GLOBALS['tick']+=(++$i%15===0?61:0);
  $a=(new CDCA_TG_API($c2))->handle($action,json_encode($body+['request_id'=>$uuid(),'protocol'=>'tr-1','worker_version'=>str_repeat('a',40)]),$headers+['x-cyberdat-worker-id'=>$pc,'x-cyberdat-key-id'=>$pcKey,'x-cyberdat-worker-token'=>$secret,'content-type'=>'application/json; charset=utf-8'],$transport+['tls'=>true,'origin'=>'https://staging.cyberdat.eu','path'=>'/wp-json/cyberdat-content/v2/'.$action,'query'=>'','method'=>'POST','basic_user'=>'fixture']);
  return [$a['status'],json_decode(cdca_json($a['body']),true),$a['headers']];};
 [$code,$a,$h]=$ask('claim',['job_id'=>null]);$ok('nothing-waiting',$code===200&&$a['task']===null&&$a['reason']==='nothing_waiting'&&$a['protocol']==='tr-1'&&$h['X-CyberDat-Protocol']==='tr-1',$a);
 $ready(220);$job(221);[$code,$a]=$ask('claim',['job_id'=>null]);$ok('only-what-the-button-takes',$a['task']['job_id']===220);$task=$a['task'];[,$a]=$ask('claim',['job_id'=>221]);$ok('the-article-just-written',$a['task']['job_id']===221);
 $reply=['job_id'=>220,'version'=>1,'texts_sha256'=>$task['texts_sha256'],'model'=>'gemma','texts'=>array_column(array_map(static fn($t)=>[$t['id'],'Р '.$t['text']],$task['texts']),1,0),'english'=>[]];$same=$all();
 [$code,$a]=$ask('complete',$reply);$ok('kept-by-the-server',$code===200&&$a['kept']===true&&$all()===$same);[,$a]=$ask('claim',['job_id'=>null]);$ok('not-asked-again',$a['task']===null);
 [,$a]=$ask('complete',['texts_sha256'=>str_repeat('1',64)]+$reply);$ok('of-another-text',$a['kept']===false);[$code,$a]=$ask('complete',['texts'=>['b99.9'=>'x']]+$reply);$ok('a-wrong-answer',$code===400&&$a['error']['code']==='INVALID_SCHEMA',$a);
 for($i=0;$i<4;$i++){[,$a]=$ask('claim',['job_id'=>221]);}$ok('three-times-and-no-more',$a['task']===null);
 update_option(CDCA_TG_Store::ALIVE,$GLOBALS['tick']-30,false);[,$a]=$ask('status',['job_id'=>220]);$ok('the-server-tells',$a['telegram']===true);[,$a]=$ask('status',['job_id'=>14]);$ok('not-about-14',$a['telegram']===false);[,$a]=$ask('status',['job_id'=>999]);$ok('no-such-job',$a['telegram']===false);
 update_option(CDCA_TG_Store::ALIVE,$GLOBALS['tick']-700,false);[,$a]=$ask('status',['job_id'=>220]);$ok('a-silent-listener',$a['telegram']===false);update_option(CDCA_TG_Store::ALIVE,$GLOBALS['tick'],false);update_option(CDCA_TG_Store::ENABLED,0,false);[,$a]=$ask('status',['job_id'=>220]);$ok('switched-off',$a['telegram']===false);
 foreach([['status',[],['x-cyberdat-worker-token'=>str_repeat('0',64)],[],403],['claim',['job_id'=>null],[],['tls'=>false],403],['claim',['job_id'=>null],[],['basic_user'=>'x'],401],['claim',['job_id'=>null],[],['method'=>'GET'],405],['claim',['job_id'=>null,'protocol'=>'2.5'],[],[],426],['fail',['job_id'=>1],[],[],426],['claim',['job_id'=>'1'],[],[],400],['status',['job_id'=>null],[],[],400]] as $i=>[$action,$body,$headers,$transport,$want]){[$code]=$ask($action,$body,$headers,$transport);$ok('the-door-'.$i,$code===$want,$code);}
 $c2->operatorMode('paused');[,$a]=$ask('claim',['job_id'=>null]);$ok('paused',$a['task']===null&&$a['reason']==='PAUSED');$ok('old-protocols-stay',str_contains(file_get_contents($plugin.'/includes/c2/api.php'),'default=>new CDCA_C2_API($store)'));

 // ---- the forms of the words
 $M='CDCA_TG_Message';$ok('units',$M::units('я😀')===3&&$M::units($M::clip(str_repeat('😀',50),21))<=21);$ok('versions-stay',$M::plain('7.4.4 через PAN-OS 11.1.4-h7')==='7.4.4 через PAN-OS 11.1.4-h7');
 foreach(['http://a.example/b','user@mail.example','/etc/passwd','#tag','www.example.org'] as $x){$ok('not-to-press-'.$x,$M::plain($x)!==$x&&str_replace("\u{2060}",'',$M::plain($x))===$x);}$ok('no-hidden-turns',$M::plain("a\u{202E}b\u{200B}c")==='abc');
 echo json_encode(['status'=>'PASS','checks'=>$n]),"\n";
}finally{
 $wipe=static function(string $d)use(&$wipe): void {foreach(new FilesystemIterator($d) as $f){$f->isDir()&&!$f->isLink()?$wipe($f->getPathname()):unlink($f->getPathname());}rmdir($d);};$wipe($temporary);$wipe($root);$connection->query('DROP DATABASE IF EXISTS '.$database);
}
