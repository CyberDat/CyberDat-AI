<?php
/** Real WordPress APIs, isolated Unix-socket SQL/database/content tree; never wp-load.php/live config. */
declare(strict_types=1);
$socket=getenv('CDCA_C2_TEST_SOCKET');$core=getenv('CDCA_C2_TEST_WP_ROOT');
if(!$socket||!str_starts_with($socket,'/home/cyberdat/cyberdat-deploy/content-c2-build-runtime/')&&!str_starts_with($socket,'/tmp/cyberdat-c2-ci/')){throw new RuntimeException('Explicit isolated test socket required.');}
if(realpath($socket)!==$socket){throw new RuntimeException('Resolved isolated socket required; no traversal or symlink.');}
if(!$core||!is_file($core.'/wp-settings.php')){throw new RuntimeException('Explicit WordPress test source required.');}
mysqli_report(MYSQLI_REPORT_OFF);$connection=new mysqli('localhost','root','','',0,$socket);
if($connection->connect_errno){throw new RuntimeException('Isolated database unavailable.');}
$database='cdca_publication_wp_isolated';$connection->query('DROP DATABASE IF EXISTS '.$database);$connection->query('CREATE DATABASE '.$database.' CHARACTER SET utf8mb4 COLLATE utf8mb4_bin');
$temporary=sys_get_temp_dir().'/c2-publication-wp-'.bin2hex(random_bytes(6));mkdir($temporary,0700);mkdir($temporary.'/plugins',0700);mkdir($temporary.'/mu-plugins',0700);mkdir($temporary.'/themes',0700);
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
define('CDCA_C2_ISOLATED_TEST',true);define('WP_CLI',true);
$plugin=__DIR__.'/../wp-content/plugins/cyberdat-content';
foreach(['contracts','store','admin','preview'] as $m){require $plugin.'/includes/'.$m.'.php';}
foreach(['error','json','unicode','store'] as $m){require $plugin.'/includes/c2/'.$m.'.php';}
cdca_preview_hooks();global $wpdb;$store=new CDCA_Store();
foreach(array_merge(CDCA_Store::schemas($store->p,$wpdb->get_charset_collate()),CDCA_C2_Store::c2Schemas($store->p,$wpdb->get_charset_collate())) as $ddl){if($wpdb->query($ddl)===false){throw new RuntimeException('Isolated C2 schema failed.');}}
$admin=(int)$result['user_id'];$editor=wp_insert_user(['user_login'=>'previeweditor','user_pass'=>hash('sha256','synthetic-editor'),'role'=>'editor']);$author=wp_insert_user(['user_login'=>'previewauthor','user_pass'=>hash('sha256','synthetic-author'),'role'=>'author']);$subscriber=wp_insert_user(['user_login'=>'previewreader','user_pass'=>hash('sha256','synthetic-reader'),'role'=>'subscriber']);
$term=wp_insert_term('Threat Intelligence','category',['slug'=>'threat-intelligence']);$category=(int)$term['term_id'];
$cycle=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/examples.cycle.json'));$checks=[];
function previewCheck(string $id,bool $ok): void {global $checks;$checks[$id]=$ok;if(!$ok){throw new RuntimeException('FAIL '.$id);}}
function previewError(string $expected,callable $call): bool {try{$call();return false;}catch(CDCA_Error $e){return $e->getMessage()===$expected;}}
function previewFixture(int $id): void {
 global $cycle,$wpdb,$store;
 $input=unserialize(serialize($cycle->claim_response->job->input));$input->job_id=$id;
 $document=json_decode(json_encode($cycle->complete->result->document),true);
 $document['title']="Synthetic <script>alert('title')</script>";
 $payload="<script>globalThis.c2_preview_xss=1</script>\n<a href=\"javascript:alert(1)\">literal link</a>\n[c2_evil]\n[markdown](https://example.invalid/path)\nhttps://example.invalid/embed";
 $document['summary']=$payload;foreach($document['sections'] as &$section){$section['body']=$payload;}unset($section);
 $hash=CDCA_C2_JSON::hash(CDCA_C2_JSON::object($document));$quality=['input_sha256'=>CDCA_C2_JSON::hash($input),'evidence_sha256'=>$input->evidence_sha256,'server_checks'=>['facts_valid'=>true,'policy'=>'c2-facts/5']];
 $wpdb->insert($store->p.'jobs',['id'=>$id,'job_key'=>hash('sha256','preview-job-'.$id),'topic_id'=>hash('sha256','preview-topic-'.$id),'research_item'=>0,'source_hash'=>hash('sha256','preview-source-'.$id),'brief'=>'{}','template'=>'news','status'=>'draft_ready','is_test'=>0,'revision'=>2,'created'=>time(),'updated'=>time()]);
 $wpdb->insert($store->p.'versions',['job_id'=>$id,'version'=>1,'submission'=>hash('sha256','preview-submission-'.$id),'document_hash'=>$hash,'document'=>CDCA_C2_JSON::canonical(CDCA_C2_JSON::object($document)),'quality'=>json_encode($quality),'is_mock'=>0,'created'=>time()]);
 $wpdb->insert($store->p.'c2_snapshots',['job_id'=>$id,'revision'=>2,'input_json'=>CDCA_C2_JSON::canonical($input),'input_hash'=>$quality['input_sha256'],'source_hash'=>hash('sha256','preview-source-'.$id),'brief_hash'=>hash('sha256','brief-'.$id),'legacy_brief'=>'{}','created'=>time(),'actor'=>'synthetic-reviewer']);
}
class PreviewResponse extends RuntimeException {public function __construct(public int $status){parent::__construct('preview response');}}
add_filter('wp_die_handler',static fn()=>static function($text,$title,$args){throw new PreviewResponse((int)($args['response']??500));});
function previewGuardStatus(int $id): int {global $wp_query;$wp_query=new WP_Query();$wp_query->queried_object=get_post($id);$wp_query->queried_object_id=$id;$wp_query->query_vars['p']=$id;try{cdca_preview_guard();return 200;}catch(PreviewResponse $e){return $e->status;}}
require $plugin.'/includes/publication.php';
cdca_publication_hooks();
function cdca_research_current($job){return true;}require_once __DIR__.'/lib/source-change-stub.php';
class CDCA_C2_Images {}
$GLOBALS['cdca_test_images']=new class {public function selected($job,$version,$hash){return ['selection'=>['batch_id'=>'synthetic','variant_id'=>'synthetic']];}};
$clock=strtotime('2026-01-15T05:00:00Z');$store->clock=static function()use(&$clock){return $clock;};$svc=new CDCA_Publications($store);
$wpdb->query(CDCA_Publications::schema($store->p,$wpdb->get_charset_collate()));
$testRoot=$temporary.'/covers';mkdir($testRoot,0700);$bytes="synthetic already-approved image bytes";file_put_contents($testRoot.'/fixture.webp',$bytes);
$GLOBALS['cdca_publication_test_root']=$testRoot;
$GLOBALS['cdca_publication_test_assets']=array_fill_keys(['hero','social'],['path'=>$testRoot.'/fixture.webp','sha256'=>hash('sha256',$bytes),'mime'=>'image/webp','alt'=>'Synthetic scene.']);
function publicationFixture(int $id): void {
 global $plugin,$wpdb,$store;
 $fixture=json_decode(file_get_contents($plugin.'/resources/c2/canary.json'));
 $input=$fixture->input;$input->job_id=$id;
 $doc=$fixture->result->document;
 $hash=CDCA_C2_JSON::hash($doc);$quality=['input_sha256'=>CDCA_C2_JSON::hash($input),'evidence_sha256'=>CDCA_C2_JSON::hash($input->evidence_snapshot),'server_checks'=>['facts_valid'=>true,'policy'=>'c2-facts/7']];
 $wpdb->insert($store->p.'jobs',['id'=>$id,'job_key'=>hash('sha256','publication-'.$id),'topic_id'=>hash('sha256','topic-'.$id),'source_hash'=>hash('sha256','source-'.$id),'brief'=>'{}','template'=>'news','status'=>'in_review','is_test'=>0,'revision'=>2,'created'=>$store->now(),'updated'=>$store->now()]);
 $wpdb->insert($store->p.'versions',['job_id'=>$id,'version'=>1,'submission'=>hash('sha256','publication-submission-'.$id),'document_hash'=>$hash,'document'=>CDCA_C2_JSON::canonical($doc),'quality'=>json_encode($quality),'is_mock'=>0,'created'=>$store->now()]);
 $wpdb->insert($store->p.'c2_snapshots',['job_id'=>$id,'revision'=>2,'input_json'=>CDCA_C2_JSON::canonical($input),'input_hash'=>$quality['input_sha256'],'source_hash'=>hash('sha256','source-'.$id),'brief_hash'=>hash('sha256','brief-'.$id),'legacy_brief'=>'{}','created'=>$store->now(),'actor'=>'synthetic-reviewer']);
}
try {
 wp_set_current_user($admin);
 $migration=dbDelta(CDCA_Publications::schema($store->p,$wpdb->get_charset_collate()),false);if($migration){fwrite(STDERR,json_encode($migration)."\n");}previewCheck('migration-repeat-no-changes',$migration===[]);
 previewCheck('feature-default-off',!CDCA_Publications::enabled());
 publicationFixture(21);publicationFixture(22);publicationFixture(23);
 update_option('cdca_publication_enabled',true);
 previewCheck('owner-and-nonce',previewError('publication_nonce',fn()=>cdca_publication_operation(['_wpnonce'=>'bad','operation'=>'cancel'])));
 wp_set_current_user($editor);
 previewCheck('editor-not-owner',previewError('publication_forbidden',fn()=>cdca_publication_operation(['_wpnonce'=>'bad'])));
 wp_set_current_user(0);
 previewCheck('worker-no-owner-scope',previewError('publication_forbidden',fn()=>cdca_publication_operation([])));
 previewCheck('worker-no-direct-move',previewError('publication_forbidden',fn()=>$svc->move(21,1,$clock+60)));
 previewCheck('worker-no-direct-urgent',previewError('publication_forbidden',fn()=>$svc->publish(21,1,true)));
 wp_set_current_user($admin);
 $actor='user:'.$admin;
 $before=(int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type='post'");
 $store->transition(21,'approved',2,$actor);$a=$svc->read(21);
 $store->transition(22,'approved',2,$actor);$b=$svc->read(22);
 previewCheck('approval-auto-reserves',$a['status']==='scheduled'&&$store->read(21)['status']==='approved');
 previewCheck('first-free-slot',(int)$a['slot_utc']===strtotime('2026-01-15T07:00:00Z'));
 previewCheck('second-approval-next-free-slot',(int)$b['slot_utc']===strtotime('2026-01-15T10:00:00Z'));
 previewCheck('approval-is-not-publication',(int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type='post'")===$before);
 $collision=$a;$collision['job_id']=999;$wpdb->suppress_errors(true);$duplicate=$wpdb->insert($svc->table(),$collision);$wpdb->suppress_errors(false);
 previewCheck('database-unique-slot-enforced',$duplicate===false&&$svc->read(999)===null);
 previewCheck('duplicate-approval-blocked',previewError('invalid_transition',fn()=>$store->transition(21,'approved',3,$actor)));
 previewCheck('collision-refused',previewError('publication_slot_conflict',fn()=>$svc->move(21,(int)$a['revision'],(int)$b['slot_utc'])));
 $slots=CDCA_Publication_Policy::calendar($clock,CDCA_Publications::slots());$move=$slots[2];
 $svc->move(21,(int)$a['revision'],$move);$a=$svc->read(21);
 previewCheck('move-updates-time',(int)$a['scheduled_at']===$move);
 previewCheck('stale-move-refused',previewError('publication_stale',fn()=>$svc->move(21,(int)$a['revision']-1,$slots[3])));
 previewCheck('arbitrary-time-refused',previewError('publication_slot_invalid',fn()=>$svc->move(21,(int)$a['revision'],$move+5)));
 previewCheck('early-tick-no-publications',$svc->tick()['published']===[]);
 $svc->cancel(22,(int)$b['revision']);
 previewCheck('cancel-releases-slot',$svc->read(22)['slot_utc']===null&&$svc->read(22)['status']==='cancelled');
 previewCheck('cancel-revokes-approval',$store->read(22)['status']==='in_review');
 $j=$store->read(22);$store->transition(22,'approved',(int)$j['revision'],$actor);
 previewCheck('reapproval-reserves-released-first-slot',(int)$svc->read(22)['slot_utc']===strtotime('2026-01-15T07:00:00Z'));
 $rival=new mysqli('localhost','root','',$database,0,$socket);$guard='cdca_publish_'.substr(hash('sha256',$store->p),0,32);$rival->query("SELECT GET_LOCK('".$guard."',0)");
 previewCheck('competing-reservation-serialized',previewError('publication_busy',fn()=>$store->transition(23,'approved',2,$actor))&&$svc->read(23)===null);
 $rival->query("SELECT RELEASE_LOCK('".$guard."')");$rival->close();
 $wpdb->update($store->p.'versions',['is_mock'=>1],['job_id'=>23]);
 previewCheck('mock-cannot-publish',previewError('publication_real_draft_required',fn()=>$store->transition(23,'approved',2,$actor)));
 previewCheck('approval-failure-rolls-back',$store->read(23)['status']==='in_review'&&$svc->read(23)===null);
 $wpdb->update($store->p.'versions',['is_mock'=>0],['job_id'=>23]);
 $store->transition(23,'approved',2,$actor);
 $r=$svc->read(23);
 previewCheck('urgent-confirmation-required',previewError('publication_confirmation',fn()=>cdca_publication_operation(['_wpnonce'=>wp_create_nonce('cdca_publication'),'operation'=>'now','job'=>'23','revision'=>$r['revision']])));
 // Advance only the injected application clock, never the system clock.
 $clock=$move+1;wp_set_current_user(0);$tick=$svc->tick();
 if($tick['errors']){fwrite(STDERR,json_encode($tick)."\n");}previewCheck('server-no-pc-publishes',count($tick['published'])===3&&$tick['errors']===[]);
 $post=(int)$svc->read(21)['post_id'];
 previewCheck('wordpress-post-published',get_post_status($post)==='publish');
 $publicData=cdca_preview_article_data($post);previewCheck('public-article-uses-existing-template',$publicData!==null&&$publicData['id']==='publication-21');
 previewCheck('public-template-review-label-removed',!str_contains(cdca_article_render($publicData['document'],$publicData['snapshot'],['id'=>$publicData['id'],'hero'=>$publicData['hero']]),'AI-assisted draft — not reviewed'));
 previewCheck('one-post-per-article',count($svc->tick()['published'])===0&&(int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type='post'")===$before+3);
 previewCheck('private-raw-background-not-published',!str_contains(get_post($post)->post_content,$testRoot));
 previewCheck('approved-article-no-draft-warning',!str_contains(get_post($post)->post_content,'AI-assisted draft — not reviewed'));
 previewCheck('featured-image-is-server-url',str_contains(wp_get_attachment_url(get_post_thumbnail_id($post)),'action=cdca_publication_image'));
 previewCheck('no-model-html',!str_contains(get_post($post)->post_content,'<script>'));
 $fenced=wp_insert_post(['post_title'=>'Synthetic bypass','post_status'=>'publish','meta_input'=>['_cdca_c2_publication'=>'999']],true);
 previewCheck('wordpress-publish-bypass-refused',get_post_status($fenced)==='draft');
 wp_update_post(['ID'=>$fenced,'post_status'=>'future','post_date'=>'2028-01-01 08:00:00']);
 previewCheck('wordpress-schedule-bypass-refused',get_post_status($fenced)==='draft');
 wp_set_current_user($admin);
 publicationFixture(24);$store->transition(24,'approved',2,$actor);$r=$svc->read(24);
 $store->transition(24,'in_review',(int)$store->read(24)['revision'],$actor);
 previewCheck('normal-review-revocation-cancels',$svc->read(24)['status']==='cancelled');
 publicationFixture(25);$store->transition(25,'approved',2,$actor);$r=$svc->read(25);
 $wpdb->update($store->p.'versions',['document_hash'=>str_repeat('f',64)],['job_id'=>25]);$clock=(int)$r['scheduled_at']+1;
 $tick=$svc->tick();
 previewCheck('changed-version-stops-publication',($tick['errors'][25]??'')==='publication_version_changed'&&$svc->read(25)['status']==='error');
 previewCheck('failed-publication-creates-no-post',(int)$svc->read(25)['post_id']===0);
 $svc->cancel(25,(int)$svc->read(25)['revision']);
 publicationFixture(26);$store->transition(26,'approved',2,$actor);$r=$svc->read(26);
 $wpdb->update($svc->table(),['payload'=>$r['payload'].' '],['job_id'=>26]);$clock=(int)$r['scheduled_at']+1;$tick=$svc->tick();
 previewCheck('payload-tamper-stops-publication',($tick['errors'][26]??'')==='publication_integrity');
 publicationFixture(27);$store->transition(27,'approved',2,$actor);$r=$svc->read(27);
 $urgent=$svc->publish(27,(int)$r['revision'],true);
 previewCheck('urgent-publishes-immediately',get_post_status($urgent)==='publish'&&$svc->read(27)['slot_utc']===null);
 previewCheck('now-audited',(int)$wpdb->get_var("SELECT COUNT(*) FROM {$store->p}events WHERE job_id=27 AND action='publication_now'")===1);
 publicationFixture(28);$store->transition(28,'approved',2,$actor);$r=$svc->read(28);
 $raw=$svc->payload($r);$raw['document']['key_facts']['status']='reported';$raw['snapshot']['sources']=array_values(array_filter($raw['snapshot']['sources'],fn($x)=>$x['role']!=='cisa_kev'));$raw['snapshot']['admission']=[];
 $encoded=json_encode($raw);$wpdb->update($svc->table(),['payload'=>$encoded,'payload_hash'=>hash('sha256',$encoded),'document_hash'=>CDCA_C2_JSON::hash(CDCA_C2_JSON::object($raw['document']))],['job_id'=>28]);$wpdb->update($store->p.'versions',['document_hash'=>CDCA_C2_JSON::hash(CDCA_C2_JSON::object($raw['document']))],['job_id'=>28]);
 $calm=$svc->publish(28,(int)$r['revision'],true);previewCheck('now-for-an-article-that-is-not-urgent',get_post_status($calm)==='publish'&&$svc->read(28)['slot_utc']===null&&$svc->read(28)['status']==='published');
 publicationFixture(29);$store->transition(29,'approved',2,$actor);$r=$svc->read(29);$clock=(int)$r['scheduled_at']+1;
 file_put_contents($testRoot.'/fixture.webp','damaged');$tick=$svc->tick();
 previewCheck('damaged-cover-stops-publication',($tick['errors'][29]??'')==='publication_asset_integrity'&&(int)$svc->read(29)['post_id']===0);
 file_put_contents($testRoot.'/fixture.webp',$bytes);$svc->cancel(29,(int)$svc->read(29)['revision']);
 publicationFixture(30);$store->transition(30,'approved',2,$actor);$r=$svc->read(30);$clock=(int)$r['scheduled_at']+1;
 $fail=static function($sql)use($wpdb){return str_starts_with($sql,"UPDATE `{$wpdb->posts}`")&&str_contains($sql,"'publish'")?'UPDATE deliberately_missing_publication_table SET x=1':$sql;};
 $postCount=(int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->posts}");$wpdb->suppress_errors(true);add_filter('query',$fail);$tick=$svc->tick();remove_filter('query',$fail);$wpdb->suppress_errors(false);
 previewCheck('write-failure-rolls-back',isset($tick['errors'][30])&&(int)$svc->read(30)['post_id']===0&&(int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->posts}")===$postCount);
 $svc->cancel(30,(int)$svc->read(30)['revision']);
 update_option('cdca_publication_enabled',false);
 previewCheck('disabled-timer-no-publish',$svc->tick()['published']===[]);
 if ($ui=getenv('CDCA_PUBLICATION_UI_DIR')) {
  if(!is_dir($ui)){mkdir($ui,0700,true);}previewCheck('ui-artifact-safe',str_starts_with(realpath($ui),'/tmp/c2-publication-'));
  update_option('cdca_publication_enabled',true);$svc->cancel(26,(int)$svc->read(26)['revision']);publicationFixture(31);$store->transition(31,'approved',2,$actor);$artifactStamp=CDCA_Publication_Policy::next(time(),CDCA_Publications::slots(),[]);$wpdb->update($svc->table(),['slot_utc'=>$artifactStamp,'scheduled_at'=>$artifactStamp],['job_id'=>31]);
  ob_start();cdca_publication_page();file_put_contents($ui.'/schedule.html',ob_get_clean());
  ob_start();echo '<form method="post"><input type="hidden" name="operation" value="transition">';cdca_admin_decision_select('in_review');echo '<button class="button">Save decision</button></form>';file_put_contents($ui.'/decision.html',ob_get_clean());
 }
 $history=$svc->read(22);$history['status']='cancelled';$history['slot_utc']=null;
 for($i=100;$i<151;$i++){$history['job_id']=$i;$wpdb->insert($svc->table(),$history);}
 $_GET['publication_page']=2;ob_start();cdca_publication_page();$secondPage=ob_get_clean();unset($_GET['publication_page']);
 previewCheck('schedule-pagination-keeps-history-accessible',str_contains($secondPage,'Page 2 of 2')&&str_contains($secondPage,'#150')&&str_contains($secondPage,'Previous'));

 // Owner-authorized staging reservations never become releasable publications.
 update_option('cdca_publication_enabled',false);
 publicationFixture(32);$v=$wpdb->get_row("SELECT version,document_hash FROM {$store->p}versions WHERE job_id=32",ARRAY_A);
 previewCheck('test-approval-pins-version',previewError('publication_version_changed',fn()=>$svc->approveForSlotTest(32,2,2,$v['document_hash'],$actor))&&$svc->read(32)===null&&$store->read(32)['status']==='in_review');
 wp_set_current_user($editor);
 previewCheck('test-approval-owner-only',previewError('publication_slot_test_forbidden',fn()=>$svc->approveForSlotTest(32,2,1,$v['document_hash'],'user:'.$editor)));
 wp_set_current_user($admin);$postsBefore=(int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->posts}");
 $svc->approveForSlotTest(32,2,1,$v['document_hash'],$actor);$test=$svc->read(32);
 previewCheck('test-reserved-with-release-off',!CDCA_Publications::enabled()&&$test['status']==='scheduled'&&$store->read(32)['status']==='approved'&&$svc->payload($test)['staging_test_only']===true);
 previewCheck('test-approval-creates-no-post',(int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->posts}")===$postsBefore);
 ob_start();cdca_publication_schedule([$test],[]);$heldHtml=ob_get_clean();
 previewCheck('test-badge-no-publish-button',str_contains($heldHtml,'STAGING TEST')&&str_contains($heldHtml,'Release blocked')&&!str_contains($heldHtml,'Publish now'));
 ob_start();cdca_admin_decision_select('in_review');$decision=ob_get_clean();
 previewCheck('generation-and-approval-distinct',str_contains($decision,'Queue for generation (worker)')&&str_contains($decision,'Approve article (publication paused)')&&str_contains($decision,'does not approve an article'));
 $future=CDCA_Publication_Policy::calendar($clock,CDCA_Publications::slots());$destination=$future[5];
 $svc->move(32,(int)$test['revision'],$destination);$test=$svc->read(32);
 previewCheck('held-reservation-moves-while-off',(int)$test['slot_utc']===$destination&&!CDCA_Publications::enabled());
 update_option('cdca_publication_enabled',true);
 previewCheck('test-no-urgent-release',previewError('publication_test_only',fn()=>$svc->publish(32,(int)$test['revision'],true)));
 previewCheck('test-approval-requires-release-off',previewError('publication_slot_test_forbidden',fn()=>$svc->approveForSlotTest(32,3,1,$v['document_hash'],$actor)));
 $clock=$destination+1;$tick=$svc->tick();
 previewCheck('test-no-timed-release-or-error',!isset($tick['published'][32])&&!isset($tick['errors'][32])&&$svc->read(32)['status']==='scheduled'&&(int)$svc->read(32)['post_id']===0);
 $svc->cancel(32,(int)$svc->read(32)['revision']);
 previewCheck('test-cancellation-frees-reservation',$svc->read(32)['slot_utc']===null&&$store->read(32)['status']==='in_review');
 $store->transition(32,'approved',(int)$store->read(32)['revision'],$actor);
 previewCheck('test-marker-survives-reapproval',$svc->payload($svc->read(32))['staging_test_only']===true);
 update_option('cdca_publication_enabled',false);
 foreach(['schema','facts','config','snapshot','input','result','api'] as $m){require_once $plugin.'/includes/c2/'.$m.'.php';}
 $config=new CDCA_C2_Config(['enabled'=>true,'origin'=>'https://staging.cyberdat.eu','basic_user'=>'synthetic-worker-basic','lease_secret'=>str_repeat('0',64),'models'=>array_map(static fn($v)=>(array)$v,$cycle->claim_response->job->input->generation->allowed_models)]);
 $c2=new CDCA_C2_Store($config,new CDCA_C2_Schema(),new CDCA_C2_Facts((new CDCA_C2_Schema())->caps()));$token=hash('sha256','synthetic-publication-worker');$key='00000000-0000-4000-8000-000000000001';$c2->operatorIssue('publication-worker',$key,hash('sha256',$token),'synthetic-test');
 $api=new CDCA_C2_API($c2);$headers=['content-type'=>'application/json','accept'=>'application/json','accept-encoding'=>'identity','x-cyberdat-protocol'=>'2.1','x-cyberdat-worker-id'=>'publication-worker','x-cyberdat-key-id'=>$key,'x-cyberdat-worker-token'=>$token];
 foreach(['approve','publish','publication','publication-tick'] as $action){$transport=['tls'=>true,'origin'=>'https://staging.cyberdat.eu','path'=>'/wp-json/cyberdat-content/v2/'.$action,'query'=>'','method'=>'POST','basic_user'=>'synthetic-worker-basic'];previewCheck('worker-token-denied-'.$action,$api->handle($action,'{}',$headers,$transport)['status']===403);}
 echo json_encode(['pass'=>count($checks),'total'=>count($checks),'checks'=>$checks,'database'=>'isolated WordPress only'],JSON_PRETTY_PRINT),"\n";
} finally { $connection->query('DROP DATABASE '.$database); }
