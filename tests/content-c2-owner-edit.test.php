<?php
/** The owner corrects a draft of document 8, brings a version back and gives a reason, on real WordPress APIs with an isolated database and content tree. Synthetic. */
declare(strict_types=1);
define('CDCA_C2_ISOLATED_TEST',true);
$socket=getenv('CDCA_C2_TEST_SOCKET');$core=getenv('CDCA_C2_TEST_WP_ROOT');
if(!$socket||!str_starts_with($socket,'/home/cyberdat/cyberdat-deploy/content-c2-build-runtime/')&&!str_starts_with($socket,'/tmp/cyberdat-c2-ci/')){throw new RuntimeException('Explicit isolated test socket required.');}
if(realpath($socket)!==$socket){throw new RuntimeException('Resolved isolated socket required; no traversal or symlink.');}
if(!$core||!is_file($core.'/wp-settings.php')){throw new RuntimeException('Explicit WordPress test source required.');}
mysqli_report(MYSQLI_REPORT_OFF);$connection=new mysqli('localhost','root','','',0,$socket);
if($connection->connect_errno){throw new RuntimeException('Isolated database unavailable.');}
$database='cdca_owner_edit_isolated';$connection->query('DROP DATABASE IF EXISTS '.$database);$connection->query('CREATE DATABASE '.$database.' CHARACTER SET utf8mb4 COLLATE utf8mb4_bin');
$temporary=sys_get_temp_dir().'/c2-preview-wp-'.bin2hex(random_bytes(6));mkdir($temporary,0700);mkdir($temporary.'/plugins',0700);mkdir($temporary.'/mu-plugins',0700);mkdir($temporary.'/themes',0700);
define('ABSPATH',rtrim($core,'/').'/');define('WP_CONTENT_DIR',$temporary);define('WP_PLUGIN_DIR',$temporary.'/plugins');define('WPMU_PLUGIN_DIR',$temporary.'/mu-plugins');
define('DB_NAME',$database);define('DB_USER','root');define('DB_PASSWORD','');define('DB_HOST','localhost:'.$socket);define('DB_CHARSET','utf8mb4');define('DB_COLLATE','');
define('WP_HOME','https://example.invalid');define('WP_SITEURL','https://example.invalid');define('WP_INSTALLING',true);define('DISABLE_WP_CRON',true);define('WP_CACHE',false);define('WP_DEBUG',false);define('WP_ENVIRONMENT_TYPE','local');
foreach(['AUTH_KEY','SECURE_AUTH_KEY','LOGGED_IN_KEY','NONCE_KEY','AUTH_SALT','SECURE_AUTH_SALT','LOGGED_IN_SALT','NONCE_SALT'] as $name){define($name,hash('sha256','synthetic-preview-'.$name));}
$table_prefix='preview_wp_';$_SERVER['HTTP_HOST']='example.invalid';$_SERVER['SERVER_NAME']='example.invalid';$_SERVER['HTTPS']='on';$_SERVER['REQUEST_METHOD']='GET';$_SERVER['REQUEST_URI']='/';$_SERVER['PHP_SELF']='/index.php';$_SERVER['DOCUMENT_ROOT']=$temporary;
require_once ABSPATH.'wp-includes/plugin.php';
$network=0;add_filter('pre_http_request',static function()use(&$network){++$network;return new WP_Error('isolated_no_network','Network disabled in isolated test.');},PHP_INT_MAX);
add_filter('pre_wp_mail',static fn()=>true);add_filter('flush_rewrite_rules_hard','__return_false');
require ABSPATH.'wp-settings.php';require_once ABSPATH.'wp-admin/includes/upgrade.php';
$result=wp_install('Synthetic preview fixture','previewadmin','admin@example.invalid',false,'',hash('sha256','synthetic-preview-password'));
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
foreach($names as $m){require_once $plugin.'/includes/c2/'.$m.'.php';}require_once $plugin.'/includes/story-admin.php';cdca_owner_edit_hooks();
$n=0;$ok=static function(string $id,bool $x)use(&$n): void {++$n;if(!$x){throw new RuntimeException('FAIL '.$id);}};
$refused=static function(string $id,string $code,callable $f)use($ok): void {$got='nothing';try{$f();}catch(Throwable $e){$got=$e->getMessage();}$ok($id.' ('.$got.')',$got===$code);};
function cdca_research_current($j){return true;}require_once __DIR__.'/lib/source-change-stub.php';
$C=__DIR__.'/../schemas/content-agent-c2/v2.5/';$read=static fn(string $f)=>json_decode(file_get_contents($f));$json=static fn($v)=>json_decode(json_encode($v),true);
$pics=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.3/image-fixtures.json'),true)['base64'];$prepare=$read(__DIR__.'/../schemas/content-agent-c2/v2.3/example.illustration-prepare.json');
$worker='synthetic-owner';$key='00000000-0000-4000-8000-000000000001';$tick=time();$store->clock=static function()use(&$tick){return $tick;};$serial=100;
$uuid=static function()use(&$serial): string {return sprintf('00000000-0000-4000-8000-%012d',++$serial);};
$table=$store->p.'versions';$version=static fn(int $job,?int $v=null)=>$wpdb->get_row($v===null?"SELECT * FROM $table WHERE job_id=$job ORDER BY version DESC LIMIT 1":"SELECT * FROM $table WHERE job_id=$job AND version=$v",ARRAY_A);
$doc=static fn(int $job,?int $v=null)=>json_decode($version($job,$v)['document'],true);$quality=static fn(int $job,?int $v=null)=>json_decode($version($job,$v)['quality'],true);
$input=$read($C.'example.group.json')->input;$page=$read($C.'example.page.json')->group->document;
$job=static function(int $id,stdClass $document)use($wpdb,$store,$input,$worker,$key,&$tick): void {
 $in=unserialize(serialize($input));$in->job_id=$id;$sha=CDCA_C2_JSON::hash($in);
 $wpdb->insert($store->p.'jobs',['id'=>$id,'job_key'=>hash('sha256','owner'.$id),'topic_id'=>hash('sha256','topic'.$id),'research_item'=>$id,'source_hash'=>str_repeat('2',64),'brief'=>'{}','template'=>'news','status'=>'draft_ready','is_test'=>0,'revision'=>1,'created'=>$tick,'updated'=>$tick]);
 $wpdb->insert($store->p.'versions',['job_id'=>$id,'version'=>1,'submission'=>hash('sha256','owner-submission'.$id),'document_hash'=>CDCA_C2_JSON::hash($document),'document'=>CDCA_C2_JSON::canonical($document),'quality'=>json_encode(['input_sha256'=>$sha,'evidence_sha256'=>$in->evidence_sha256,'worker_id'=>$worker,'key_id'=>$key,'provenance'=>['model'=>'gemma'],'server_checks'=>['facts_valid'=>true,'policy'=>'c2-page/1']]),'is_mock'=>0,'created'=>$tick]);
 $wpdb->insert($store->p.'c2_snapshots',['job_id'=>$id,'revision'=>1,'input_json'=>CDCA_C2_JSON::canonical($in),'input_hash'=>$sha,'source_hash'=>str_repeat('2',64),'brief_hash'=>str_repeat('3',64),'legacy_brief'=>'{}','created'=>$tick,'actor'=>'isolated']);
};
/** What the worker does with its pictures; $between runs after the first upload. */
$draw=static function(int $id,int $number,string $hash,?callable $between=null)use($store,$images,$prepare,$pics,$worker,$key,$uuid,&$tick): array {
 $p=unserialize(serialize($prepare));$p->job_id=$id;$p->draft_version=$number;$p->document_sha256=$hash;$p->idempotency_key=$uuid();$p->request_id=$uuid();$tick+=61;$batch=$store->tx(fn()=>$images->prepare($worker,$key,$p));$first=true;
 foreach($p->variants as $v){foreach(['hero','social'] as $r){$m=$v->{$r};$b=base64_decode($pics[$r==='hero'?'png1600':'png1200']);$tick+=20;$store->tx(fn()=>$images->upload($worker,$key,$batch->batch_token,$batch->batch_id,$v->variant_id,$r,$b,['content-type'=>$m->mime,'content-length'=>(string)strlen($b),'x-content-sha256'=>$m->sha256]));if($first&&$between){$between();}$first=false;}}
 $store->tx(fn()=>$images->command('commit',$worker,$key,$batch->batch_token,CDCA_C2_JSON::object(['schema'=>'cyberdat-content-illustration-command/1','protocol'=>'2.3','request_id'=>$uuid(),'idempotency_key'=>$uuid(),'batch_id'=>$batch->batch_id,'document_sha256'=>$hash])));
 return [$batch->batch_id,$p->variants[0]->variant_id,$p->variants[1]->variant_id];
};
$form=static function(int $id,array $more=[])use($store,$version): array {$v=$version($id);return $more+['id'=>(string)$id,'revision'=>(string)$store->read($id)['revision'],'version'=>$v['version'],'hash'=>$v['document_hash'],'_wpnonce'=>wp_create_nonce(cdca_owner_nonce($id,(int)$v['version']))];};
$edit=static fn(int $id,array $texts,array $more=[])=>cdca_owner_edit_submit($form($id,['texts'=>$texts]+$more));$back=static fn(int $id,int $from)=>cdca_owner_restore_submit($form($id,['from'=>(string)$from]));
$choose=static function(int $id,string $batch,string $variant)use($version): void {$v=$version($id);cdca_images_select_editor($id,(int)$v['version'],$v['document_hash'],$batch,$variant,wp_create_nonce('cdca_image_select_'.$id.'_'.$v['version']));};
$cover=static function(int $id)use($version): array {$v=$version($id);return $GLOBALS['cdca_test_covers']->current($id,(int)$v['version'],$v['document_hash']);};
$sign=static function(int $id)use($version,$cover): array {$v=$version($id);$c=$cover($id);return cdca_cover_editor_change(['job'=>$id,'version'=>(int)$v['version'],'hash'=>$v['document_hash'],'operation'=>'approve','line'=>$c['line'],'signature'=>$c['signature'],'_wpnonce'=>wp_create_nonce('cdca_cover_edit_'.$id.'_'.$v['version'])]);};
$screen=static function(int $id)use($store,$wpdb,$table): string {ob_start();cdca_admin_versions($store,$store->read($id),$wpdb->get_results("SELECT * FROM $table WHERE job_id=$id ORDER BY version DESC LIMIT 30",ARRAY_A));return ob_get_clean();};
$kept=static fn(int $id,string $operation)=>CDCA_Owner_Edit::kept($store,$id,[$operation]);
try{
 $network=0;wp_set_current_user($admin);$job(50,$page);$hash1=$version(50)['document_hash'];$d1=$doc(50);
 [$batch,$first,$second]=$draw(50,1,$hash1);$choose(50,$batch,$first);$sign(50);$files=count(glob($root.'/*'));$pixels=$cover(50)['outputs'];

 // ---- one saving, one version; the picture and its approval go along
 $html=$screen(50);$ok('the-texts-can-be-pressed',str_contains($html,'data-cdca-own="headline"')&&str_contains($html,'data-cdca-own="what_happened/0"')&&str_contains($html,'data-cdca-own="steps/2/title"')&&str_contains($html,'data-cdca-own="what_to_do/0"')&&str_contains($html,'data-cdca-own="impact"')&&str_contains($html,'data-cdca-owner-edit'));
 $ok('facts-cannot-be-pressed',!preg_match('~data-cdca-own="(?:update|conditions|extra_rows|source_ids|covered_cves)~',$html)&&!preg_match('~<td[^>]*><span class="cdca-own~',$html));
 $new=$edit(50,['what_happened/0'=>"  The attacker\n needs no account. ",'what_this_means'=>'Check who can reach the console.']);$v2=$doc(50,2);
 $ok('two-places-one-version',$new===2&&(int)$wpdb->get_var("SELECT COUNT(*) FROM $table WHERE job_id=50")===2&&$v2['what_happened'][0]==='The attacker needs no account.'&&$v2['what_this_means']==='Check who can reach the console.');
 $ok('the-old-version-is-as-it-was',$doc(50,1)===$d1&&$version(50,1)['document_hash']===$hash1);
 $ok('nothing-else-changed',array_diff_key($v2,['what_happened'=>1,'what_this_means'=>1,'marks'=>1])===array_diff_key($d1,['what_happened'=>1,'what_this_means'=>1,'marks'=>1])&&array_slice($v2['what_happened'],1)===array_slice($d1['what_happened'],1));
 $ok('nothing-is-approved',$store->read(50)['status']==='draft_ready'&&(int)$store->read(50)['revision']===2);
 $c=$cover(50);$ok('cover-and-approval-go-along',$c['version']===2&&$c['status']==='approved'&&$c['outputs']===$pixels&&count(glob($root.'/*'))===$files);
 $ok('its-pictures-can-be-chosen',count($images->variants(50,2,$version(50)['document_hash']))===count($prepare->variants)&&is_file($images->editorFile(50,2,$version(50)['document_hash'],$batch,$second,'hero')['path']));
 $r=$kept(50,'owner_edit')[0];$ok('before-and-after-are-kept',$r['from_version']===1&&$r['to_version']===2&&$r['actor']==='user:'.$admin&&$r['training_allowed']===true&&$r['cover']==='kept'&&$r['changes'][0]===['now'=>'The attacker needs no account.','place'=>'what_happened/0','was'=>$d1['what_happened'][0]]&&count($r['changes'])===2);
 $html=$screen(50);$ok('the-screen-says-so',str_contains($html,'Правка владельца, версия 1')&&str_contains($html,'Что изменено: 2')&&str_contains($html,'Вернуть эту версию')&&substr_count($html,'data-cdca-owner-edit')===1);
 $j=$store->read(50);$store->transition(50,'in_review',(int)$j['revision'],'user:'.$admin);$ok('approval-is-open',cdca_admin_article_approval($store,$store->read(50))['available']);

 // ---- what is refused changes nothing
 $before=[$store->read(50),$wpdb->get_results("SELECT * FROM $table",ARRAY_A),md5_file($covers.'/cover-50.json'),md5_file($root.'/selected-50.json')];
 $refused('a-stale-page','stale_review',fn()=>$edit(50,['headline'=>'X'],['revision'=>'1']));$refused('another-hash','stale_review',fn()=>$edit(50,['headline'=>'X'],['hash'=>$hash1]));
 $refused('an-old-version','content_nonce',fn()=>$edit(50,['headline'=>'X'],['version'=>'1']));$refused('no-nonce','content_nonce',fn()=>$edit(50,['headline'=>'X'],['_wpnonce'=>'x']));
 $refused('a-script','edit_active|Заголовок',fn()=>$edit(50,['headline'=>'<script>x</script>']));$refused('a-link','edit_active|What this means',fn()=>$edit(50,['what_this_means'=>'See https://example.org/ for more.']));
 $refused('the-table','edit_place',fn()=>$edit(50,['extra_rows/0/fixed'=>'9.9']));$refused('the-update-line','edit_place',fn()=>$edit(50,['update'=>'x']));$refused('no-headline','edit_empty|Заголовок',fn()=>$edit(50,['headline'=>' ']));
 $refused('too-long','edit_long|Заголовок|300',fn()=>$edit(50,['headline'=>str_repeat('a',301)]));$refused('nothing-new','edit_nothing',fn()=>$edit(50,['headline'=>$d1['headline'].' ']));
 wp_set_current_user($editor);$refused('not-the-owner','content_forbidden',fn()=>$edit(50,['headline'=>'X']));$ok('an-editor-has-no-form',!str_contains($screen(50),'data-cdca-owner-edit'));wp_set_current_user($admin);
 $real=$GLOBALS['cdca_test_covers'];$GLOBALS['cdca_test_covers']=new class($real){public function __construct(private $s){}public function __call($n,$a){if($n==='carry'){throw new RuntimeException('COVER_CAPACITY');}return $this->s->$n(...$a);}};
 $refused('a-fault-in-the-middle','COVER_CAPACITY',fn()=>$edit(50,['what_this_means'=>'Another text.']));$GLOBALS['cdca_test_covers']=$real;
 $ok('all-as-before',$before===[$store->read(50),$wpdb->get_results("SELECT * FROM $table",ARRAY_A),md5_file($covers.'/cover-50.json'),md5_file($root.'/selected-50.json')]&&$cover(50)['status']==='approved');

 // ---- the checks of the source: a mark, never a refusal; an old mark goes with its sentence
 $unsure=array_values(array_filter($d1['marks'],static fn($m)=>$m['code']==='UNSURE'))[0];$place=array_search($unsure['text'],array_column(CDCA_C2_Page::fields($doc(50)),1,0),true);
 $edit(50,['what_happened/0'=>'It hit 77 firms in 2019.','in_short/0'=>'']);$v3=$doc(50,3);$html=$screen(50);
 $ok('a-number-of-nobody-is-marked',str_contains($html,'Здесь есть число, которого нет в источнике.')&&str_contains($html,'>It hit 77 firms in 2019.</mark>')&&in_array(['kind'=>'number','place'=>'what_happened/0','what'=>'77'],$quality(50)['owner_version']['findings'],true));
 $ok('an-empty-point-is-gone',$v3['in_short']===array_slice($d1['in_short'],1));$ok('status-stays',$store->read(50)['status']==='in_review');
 $edit(50,['what_happened/0'=>'It hit some firms.']);$ok('the-mark-goes-with-its-sentence',!str_contains(explode('cdca-archived-drafts',$screen(50))[0],'Здесь есть число, которого нет в источнике.'));
 $j2=unserialize(serialize($page));$j2->marks=CDCA_C2_JSON::object(['m'=>[['code'=>'UNSURE','place'=>'what_happened/0','text'=>$d1['what_happened'][0],'why'=>'w'],['code'=>'UNSURE','place'=>'in_short/1','text'=>$d1['in_short'][1],'why'=>'w'],['code'=>'REMOVED','place'=>'what_happened','text'=>'It was gone.','why'=>'w'],['code'=>'LONG','place'=>'unknowns','text'=>'','why'=>'unknowns: 40 words, the place is made for 5'],['code'=>'NUMBER','place'=>'headline','text'=>$d1['headline'],'why'=>'5']]])->m;$job(51,$j2);
 $edit(51,['what_happened/0'=>'Somebody got in.','in_short/0'=>'','unknowns'=>'Nobody knows who did it.']);$ok('old-marks',array_map(static fn($m)=>[$m['code'],$m['place']],$doc(51)['marks'])===[['UNSURE','in_short/0'],['REMOVED','what_happened']]);

 // ---- the paragraphs in front of the cards
 $j3=unserialize(serialize($page));$j3->explanation=['A console asks who is there.','This one does not ask.'];$j3->marks=CDCA_C2_JSON::object(['m'=>[['code'=>'UNCONFIRMED','place'=>'explanation/1','text'=>'This one does not ask.','why'=>'w'],['code'=>'LONG','place'=>'explanation','text'=>'','why'=>'explanation: 9 words, the place is made for 5']]])->m;$job(52,$j3);
 $ok('explanation-can-be-pressed',str_contains($screen(52),'data-cdca-own="explanation/1"')&&str_contains($screen(52),'How the attack works, абзац 2'));
 $edit(52,['explanation/0'=>'']);$ok('explanation-is-corrected',$doc(52)['explanation']===['This one does not ask.']&&array_map(static fn($m)=>[$m['code'],$m['place']],$doc(52)['marks'])===[['UNCONFIRMED','explanation/0']]);
 $edit(52,['explanation/0'=>'It does not ask.']);$ok('its-mark-goes',$doc(52)['explanation']===['It does not ask.']&&$doc(52)['marks']===[]&&str_contains(explode('cdca-archived-drafts',$screen(52))[0],'Замечаний нет'));$edit(52,['explanation/0'=>'']);$ok('no-paragraph-is-a-page-too',$doc(52)['explanation']===[]);

 // ---- a text of an AI is never for training, also after the owner has put a comma into it
 $edit(51,['what_this_means'=>'Text of a machine.'],['from_ai'=>'1']);$edit(51,['what_this_means'=>'Text of a machine, corrected.']);$edit(51,['unknowns'=>'My own words.']);$r=$kept(51,'owner_edit');$by=array_column($r,null,'to_version');
 $ok('ai-text',$by[3]['text_from_ai']===true&&$by[3]['training_allowed']===false&&$by[4]['text_from_ai']===false&&$by[4]['training_allowed']===false&&$by[5]['training_allowed']===true&&$quality(51)['owner_version']['ai_places']===['what_this_means']);

 // ---- the cover reads the headline: same background, a new cover, a new approval
 $old=$cover(50);$ok('still-approved',$old['status']==='approved');
 // A cover approved with glass cards, before covers became plain: a correction of the text leaves its picture and its approval alone.
 $file=$covers.'/cover-50.json';$plain=file_get_contents($file);file_put_contents($file,json_encode(['template'=>'glass']+json_decode($plain,true)));$edit(50,['what_this_means'=>'The console stays open to anyone.']);$c=$cover(50);
 $ok('an-approved-glass-cover-stays',$c['template']==='glass'&&$c['template_choice']==='auto'&&$c['status']==='approved'&&$c['outputs']===$old['outputs']);$old=$c;
 $edit(50,['headline'=>'Attackers take over consoles']);$c=$cover(50);
 $ok('a-new-headline-a-new-cover',$c['line']==='Attackers take over consoles'&&$c['status']==='needs_review'&&$c['background']['batch_id']===$batch&&$c['background']['variant_id']===$first&&$c['outputs']!==$old['outputs']&&$kept(50,'owner_edit')[0]['cover']==='rebuilt');
 $refused('the-check-of-the-cover-stays','COVER_EDITOR_APPROVAL_REQUIRED',function()use($store,$admin){$store->transition(50,'approved',(int)$store->read(50)['revision'],'user:'.$admin);});
 $sign(50);$store->transition(50,'approved',(int)$store->read(50)['revision'],'user:'.$admin);$ok('approved',$store->read(50)['status']==='approved'&&!str_contains($screen(50),'data-cdca-owner-edit')&&!str_contains($screen(50),'Вернуть эту версию'));
 $refused('an-approved-article-first-goes-back','edit_status',fn()=>$edit(50,['headline'=>'X']));$store->transition(50,'in_review',(int)$store->read(50)['revision'],'user:'.$admin);
 $long='Attackers take over the consoles of many firms that never put them behind a closed door';$edit(50,['headline'=>$long,'impact'=>'']);$html=$screen(50);
  $ok('a-headline-without-a-line-for-the-cover',$kept(50,'owner_edit')[0]['cover']==='line'&&str_contains($html,'Напишите короткую строку')&&$images->selected(50,(int)$version(50)['version'],$version(50)['document_hash'])['selection']['variant_id']===$first);
 $v=$version(50);$c=cdca_cover_editor_change(['job'=>50,'version'=>(int)$v['version'],'hash'=>$v['document_hash'],'operation'=>'rebuild','line'=>'My own line','_wpnonce'=>wp_create_nonce('cdca_cover_edit_50_'.$v['version'])]);$edit(50,['subheadline'=>'A new second line.']);$ok('a-line-of-the-owner-stays',$cover(50)['line']==='My own line'&&$cover(50)['status']==='needs_review');

 // ---- the preview in WordPress gets the picture of the new version
 $v=$version(50);$post=(int)cdca_preview_create(50,(int)$v['version'],wp_create_nonce(cdca_preview_nonce_action(50,(int)$v['version'])))['post_id'];$sign(50);$edit(50,['unknowns'=>'Nobody knows more.']);cdca_images_approval_guard($store,50);$ok('preview-stays-a-draft',get_post_status($post)==='draft'&&get_post_thumbnail_id($post)>0);

 // ---- an old version comes back as a new one
 $last=(int)$version(50)['version'];$ok('back',$back(50,1)===$last+1&&$version(50)['document_hash']===$hash1&&$quality(50)['owner_version']['restored']===1&&$doc(50,$last)['unknowns']==='Nobody knows more.');
 $ok('its-cover-is-made-again',$cover(50)['status']==='needs_review'&&$kept(50,'owner_back')[0]['restored_version']===1&&str_contains($screen(50),'Возвращена версия 1'));
 $refused('twice','restore_same',fn()=>$back(50,1));$refused('of-the-future','restore_version',fn()=>$back(50,99));$refused('itself','restore_version',fn()=>$back(50,$last+1));

 // ---- the ten versions of the worker, and its numbers
 $ok('only-one-counts',(int)$version(50)['version']>=9&&$store->workerVersions(50)===[1]);for($i=0;$i<4;$i++){$edit(50,['unknowns'=>'Try '.$i.'.']);}$ok('more-than-ten',(int)$version(50)['version']>10);
 $top=(int)$version(50)['version'];$second2=unserialize(serialize($page));$second2->headline='A rewritten story';$h=CDCA_C2_JSON::hash($second2);$q=$quality(50,1);
 $wpdb->insert($table,['job_id'=>50,'version'=>$top+1,'submission'=>hash('sha256','owner-second'),'document_hash'=>$h,'document'=>CDCA_C2_JSON::canonical($second2),'quality'=>json_encode($q),'is_mock'=>0,'created'=>$tick]);
 $ok('its-second',$store->workerVersions(50)===[1,$top+1]);
 // The owner corrects while the worker still sends its pictures: they arrive, and the corrected version shows them.
 [$batch2,$one]=$draw(50,2,$h,static function()use($edit){$edit(50,['unknowns'=>'Corrected during the upload.']);});$ok('the-owner-was-first',(int)$version(50)['version']===$top+2&&count($images->variants(50,$top+2,$version(50)['document_hash']))===count($prepare->variants));
 $choose(50,$batch2,$one);$ok('chosen',$cover(50)['line']==='A rewritten story');
 $store2=new CDCA_C2_Store(new CDCA_C2_Config(['enabled'=>true,'origin'=>'https://staging.cyberdat.eu','basic_user'=>'fixture','lease_secret'=>str_repeat('0',64),'models'=>json_decode(json_encode($input->generation->allowed_models),true)]),CDCA_C2_Schema::group(),new CDCA_C2_Facts(CDCA_C2_Schema::group()->caps()),$wpdb,$store->p);$store2->tx(fn()=>$store2->imageInfrastructureFailureV2($worker,$key,['job_id'=>50,'draft_version'=>$top+1],'IMAGE_STORAGE_UNAVAILABLE'));$ok('a-fault-of-the-pictures',str_starts_with($store->read(50)['last_error'],'image_system_error:'));$wpdb->update($store->p.'jobs',['last_error'=>''],['id'=>50]);
 $back(50,1);$ok('back-to-the-pictures-of-the-first',$kept(50,'owner_back')[0]['cover']==='choose'&&array_unique(array_column($images->variants(50,$top+3,$hash1),'batch_id'))===[$batch]&&str_contains($screen(50),'Фон для этой версии ещё не выбран'));$choose(50,$batch,$second);

 // ---- a reason for a refusal and for a rewriting
 $send=static function(int $id,string $to,array $more)use($store): string {$_POST=wp_slash($more+['action'=>'cdca_content','operation'=>'transition','id'=>(string)$id,'revision'=>(string)$store->read($id)['revision'],'status'=>$to,'confirm_rewrite'=>'1','_wpnonce'=>wp_create_nonce('cdca_content_'.$id)]);$die=static fn()=>static function($m){throw new RuntimeException('died: '.$m);};$go=static function($to){parse_str((string)parse_url($to,PHP_URL_QUERY),$q);throw new RuntimeException('sent '.($q['cdca_note']??''));};
  add_filter('wp_die_handler',$die);add_filter('wp_redirect',$go);try{do_action('admin_post_cdca_content');}catch(Throwable $e){$out=$e->getMessage();}remove_filter('wp_die_handler',$die);remove_filter('wp_redirect',$go);return $out??'';};
 cdca_admin_hooks();$n0=(int)$store->read(51)['revision'];$ok('no-reason-no-refusal',$send(51,'rejected',[])==='sent reason'&&$store->read(51)['status']==='draft_ready'&&(int)$store->read(51)['revision']===$n0);
 $ok('a-made-up-reason',$send(51,'rejected',['reason'=>'x'])==='sent reason');$send(51,'rejected',['reason'=>'headline','reason_words'=>'Too loud "really"']);$r=$kept(51,'owner_reason')[0];
 $ok('the-reason-is-kept',$store->read(51)['status']==='rejected'&&$r['reason']==='headline'&&$r['words']==='Too loud "really"'&&$r['version']===5&&$r['decision']==='rejected'&&$r['document_sha256']===$version(51)['document_hash']);
 ob_start();cdca_owner_history($store,51);$ok('and-shown',str_contains(ob_get_clean(),'Отказ, версия 5 · Плохой заголовок · Too loud'));
 $ok('asked-only-when-it-means-something',CDCA_Owner_Edit::asks('rejected',false)&&CDCA_Owner_Edit::asks('queued',true)&&!CDCA_Owner_Edit::asks('queued',false)&&!CDCA_Owner_Edit::asks('approved',true)&&!CDCA_Owner_Edit::asks('in_review',true));

 // ---- a reader gets the page as before; an article of an old format can be brought back but not corrected
 $snapshot=cdca_admin_version_snapshot($store,50,$quality(50));$public=cdca_article_render($d1,$snapshot,['reviewed'=>true]);$ok('no-frames-for-readers',!str_contains($public,'cdca-own')&&!str_contains($public,'data-cdca'));
 $ok('no-network',$network===0);
 if($dir=getenv('CDCA_OWNER_EDIT_DIR')){if(!is_dir($dir)){mkdir($dir,0700,true);}ob_start();$j=$store->read(50);echo '<section id="job-50" data-job-id="50"><form data-cdca-decision-form data-draft="1" method="post" action="https://example.invalid/none"><input type="hidden" name="confirm_rewrite" value="">';cdca_admin_decision_select($j['status']);cdca_owner_reason_fields();echo '<button class="button cdca-decision-save" disabled>Save decision</button></form>';echo $screen(50).'</section>';file_put_contents($dir.'/queue.html',ob_get_clean());
  ob_start();foreach([1=>true,2=>false] as $k=>$why){echo '<form data-cdca-rewrite-form method="post" action="https://example.invalid/none"><input type="hidden" name="confirm_rewrite" value=""><input type="hidden" name="id" value="'.$k.'">';if($why){cdca_owner_reason_fields();}echo '<button type="submit" class="button cdca-rewrite-button">Написать заново</button></form>';}file_put_contents($dir.'/rewrite.html',ob_get_clean());}
 echo json_encode(['status'=>'PASS','checks'=>$n]),"\n";
}finally{
 $wipe=static function(string $d)use(&$wipe): void {foreach(new FilesystemIterator($d) as $f){$f->isDir()&&!$f->isLink()?$wipe($f->getPathname()):unlink($f->getPathname());}rmdir($d);};$wipe($temporary);$wipe($root);$connection->query('DROP DATABASE IF EXISTS '.$database);
}
