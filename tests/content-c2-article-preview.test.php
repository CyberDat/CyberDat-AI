<?php
/** Real WordPress APIs, isolated Unix-socket SQL/database/content tree; never wp-load.php/live config. */
declare(strict_types=1);
$socket=getenv('CDCA_C2_TEST_SOCKET');$core=getenv('CDCA_C2_TEST_WP_ROOT');
if(!$socket||!str_starts_with($socket,'/home/cyberdat/cyberdat-deploy/content-c2-build-runtime/')&&!str_starts_with($socket,'/tmp/cyberdat-c2-ci/')){throw new RuntimeException('Explicit isolated test socket required.');}
if(realpath($socket)!==$socket){throw new RuntimeException('Resolved isolated socket required; no traversal or symlink.');}
if(!$core||!is_file($core.'/wp-settings.php')){throw new RuntimeException('Explicit WordPress test source required.');}
mysqli_report(MYSQLI_REPORT_OFF);$connection=new mysqli('localhost','root','','',0,$socket);
if($connection->connect_errno){throw new RuntimeException('Isolated database unavailable.');}
$database='cdca_article_wp_isolated';$connection->query('DROP DATABASE IF EXISTS '.$database);$connection->query('CREATE DATABASE '.$database.' CHARACTER SET utf8mb4 COLLATE utf8mb4_bin');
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
try{
 previewFixture(11);$network=0;
 foreach(['anonymous'=>0,'subscriber'=>$subscriber,'author'=>$author] as $name=>$uid){wp_set_current_user($uid);previewCheck($name.'-cannot-create',previewError('preview_forbidden',fn()=>cdca_preview_create(11,1,'bad')));}
 wp_set_current_user($admin);$count=(int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type='post'");
 previewCheck('bad-nonce-rejected',previewError('preview_nonce',fn()=>cdca_preview_create(11,1,'invalid')));
 previewCheck('no-post-for-bad-nonce',(int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type='post'")===$count);
 $nonce=wp_create_nonce(cdca_preview_nonce_action(11,1));$saved=cdca_preview_create(11,1,$nonce);$id=$saved['post_id'];
 previewCheck('admin-create-draft-only',get_post_status($id)==='draft'&&get_post_type($id)==='post');
 previewCheck('news-template-threat-intelligence-category',wp_get_post_categories($id)===[$category]);
 previewCheck('bidirectional-link',count(cdca_preview_linked($store,11))===1&&get_post_meta($id,'_cdca_c2_job_id',true)==='11'&&get_post_meta($id,'_cdca_c2_version',true)==='1');
 $again=cdca_preview_create(11,1,$nonce);previewCheck('repeat-no-duplicate',$again['post_id']===$id&&count(cdca_preview_linked($store,11))===1);
 wp_set_current_user($editor);previewCheck('editor-can-view-content-queue',cdca_admin_can_view());previewCheck('other-users-nonce-rejected',previewError('preview_nonce',fn()=>cdca_preview_create(11,1,$nonce)));$again=cdca_preview_create(11,1,wp_create_nonce(cdca_preview_nonce_action(11,1)));previewCheck('editor-updates-same-draft',$again['post_id']===$id&&get_post_status($id)==='draft');
 $rival=new mysqli('localhost','root','',$database,0,$socket);$guard='cdca_preview_'.substr(hash('sha256',$store->p.':11'),0,32);$rival->query("SELECT GET_LOCK('".$guard."',0)");
 previewCheck('competing-create-refused-without-duplicate',previewError('preview_busy',fn()=>cdca_preview_create(11,1,wp_create_nonce(cdca_preview_nonce_action(11,1))))&&count(cdca_preview_linked($store,11))===1);$rival->query("SELECT RELEASE_LOCK('".$guard."')");$rival->close();
 $shortcodes=0;add_shortcode('c2_evil',static function()use(&$shortcodes){++$shortcodes;return '<script>unexpected</script>';});
 $post=get_post($id);$GLOBALS['post']=$post;$content=apply_filters('the_content',$post->post_content);$dom=new DOMDocument();libxml_use_internal_errors(true);$dom->loadHTML('<?xml encoding="UTF-8">'.$content);libxml_clear_errors();$xp=new DOMXPath($dom);
 previewCheck('no-model-html-nodes',$xp->query('//script|//iframe|//img|//a[starts-with(@href,"javascript:")]')->length===0);
 previewCheck('literal-script-visible',str_contains($dom->textContent,'<script>globalThis.c2_preview_xss=1</script>'));
 previewCheck('literal-markdown-visible',str_contains($dom->textContent,'[markdown](https://example.invalid/path)'));
 previewCheck('shortcodes-not-executed',$shortcodes===0&&str_contains($dom->textContent,'[c2_evil]'));
 previewCheck('autoembed-no-requests',$network===0);
 previewCheck('warning-visible',str_contains($dom->textContent,'AI-assisted draft — not reviewed'));
 previewCheck('frozen-source-link',$xp->query('//a[starts-with(@href,"https://example.invalid/")]')->length===1);
 previewCheck('native-preview-link',str_contains($saved['url'],'preview=true'));
 $citationDoc=json_decode(json_encode($cycle->complete->result->document),true);$citationSnapshot=json_decode(json_encode($cycle->claim_response->job->input->evidence_snapshot),true);
 $citationSnapshot['sources'][0]['title']='Synthetic <script>alert(1)</script> source';$citationDoc['attributions']=[['field'=>'/summary','claim'=>'vulnerability_description','source_id'=>'S1','fragment_ids'=>['E1']],['field'=>'/sections/0/body','claim'=>'vulnerability_description','source_id'=>'S1','fragment_ids'=>['E1']]];
 $citationHtml=cdca_preview_content($citationDoc,$citationSnapshot);$cdom=new DOMDocument();libxml_use_internal_errors(true);$cdom->loadHTML('<?xml encoding="UTF-8">'.$citationHtml);libxml_clear_errors();$cxp=new DOMXPath($cdom);
 previewCheck('v21-adjacent-source-links',$cxp->query('//p[@class="cdca-source-attribution"]/a')->length===2);
 previewCheck('v21-citation-source-title-escaped',$cxp->query('//script')->length===0&&str_contains($cdom->textContent,'<script>alert(1)</script>'));
 previewCheck('v21-citation-no-fetch',$network===0);
 $publishes=0;add_action('publish_post',static function()use(&$publishes){++$publishes;});
 foreach(['publish','future','pending','private','auto-draft','inherit'] as $status){wp_update_post(['ID'=>$id,'post_status'=>$status,'post_date'=>gmdate('Y-m-d H:i:s',time()+86400)]);previewCheck('fence-'.$status,get_post_status($id)==='draft');}
 previewCheck('never-fired-publication-hook',$publishes===0);previewCheck('no-publish-schedule',!wp_next_scheduled('publish_future_post',[$id]));
 $forced=wp_insert_post(['post_type'=>'post','post_status'=>'publish','post_title'=>'Synthetic publication fence','meta_input'=>['_cdca_c2_preview'=>'1','_cdca_c2_job_id'=>'13','_cdca_c2_version'=>'1']]);previewCheck('first-insert-cannot-publish',get_post_status($forced)==='draft'&&$publishes===0);
 foreach(['anonymous'=>0,'subscriber'=>$subscriber,'author'=>$author] as $name=>$uid){wp_set_current_user($uid);previewCheck($name.'-cannot-read-linked-post',!current_user_can('read_post',$id));previewCheck($name.'-preview-denied',previewGuardStatus($id)===404);}
 wp_set_current_user($editor);previewCheck('editor-preview-allowed',previewGuardStatus($id)===200);
 previewCheck('stale-version-rejected',previewError('preview_stale_version',fn()=>cdca_preview_create(11,2,wp_create_nonce(cdca_preview_nonce_action(11,2)))));
 wp_set_current_user($admin);
 $old=$wpdb->get_row("SELECT * FROM {$store->p}versions WHERE job_id=11 AND version=1",ARRAY_A);unset($old['id']);$newDoc=json_decode($old['document'],true);$newDoc['title']='Updated synthetic title';$old['version']=2;$old['submission']=hash('sha256','synthetic-version-two');$old['document']=CDCA_C2_JSON::canonical(CDCA_C2_JSON::object($newDoc));$old['document_hash']=CDCA_C2_JSON::hash(CDCA_C2_JSON::object($newDoc));$wpdb->insert($store->p.'versions',$old);
 $updated=cdca_preview_create(11,2,wp_create_nonce(cdca_preview_nonce_action(11,2)));previewCheck('new-version-updates-same-post',$updated['post_id']===$id&&get_post($id)->post_title==='Updated synthetic title');previewCheck('version-link-updated',get_post_meta($id,'_cdca_c2_version',true)==='2');
 previewCheck('old-version-cannot-overwrite',previewError('preview_stale_version',fn()=>cdca_preview_create(11,1,wp_create_nonce(cdca_preview_nonce_action(11,1)))));
 $job=$store->read(11);$store->transition(11,'in_review',(int)$job['revision'],'synthetic-editor');$again=cdca_preview_create(11,2,wp_create_nonce(cdca_preview_nonce_action(11,2)));previewCheck('in-review-refresh-same-post',$again['post_id']===$id);
 $job=$store->read(11);$store->transition(11,'rejected',(int)$job['revision'],'synthetic-editor');previewCheck('rejection-trashes-linked-post',get_post_status($id)==='trash');previewCheck('rejected-preview-denied',previewGuardStatus($id)===404);previewCheck('rejected-cannot-recreate',previewError('preview_job_not_reviewable',fn()=>cdca_preview_create(11,1,wp_create_nonce(cdca_preview_nonce_action(11,1)))));
 previewFixture(12);$orphan=cdca_preview_create(12,1,wp_create_nonce(cdca_preview_nonce_action(12,1)));$wpdb->delete($store->p.'jobs',['id'=>12]);previewCheck('deleted-job-preview-denied',previewGuardStatus($orphan['post_id'])===404);previewCheck('deleted-job-draft-trashed',get_post_status($orphan['post_id'])==='trash');
 // No worker-facing API action was added, and preview creation cannot invoke a model.
 previewCheck('only-real-nonmock-jobs',previewError('preview_job_not_reviewable',function()use($wpdb,$store){$wpdb->update($store->p.'jobs',['is_test'=>1],['id'=>11]);cdca_preview_create(11,1,wp_create_nonce(cdca_preview_nonce_action(11,1)));}));
 foreach(['schema','facts','config','snapshot','input','result','api'] as $m){require_once $plugin.'/includes/c2/'.$m.'.php';}
 $config=new CDCA_C2_Config(['enabled'=>true,'origin'=>'https://staging.cyberdat.eu','basic_user'=>'synthetic-worker-basic','lease_secret'=>str_repeat('0',64),'models'=>array_map(static fn($v)=>(array)$v,$cycle->claim_response->job->input->generation->allowed_models)]);
 $c2=new CDCA_C2_Store($config,new CDCA_C2_Schema(),new CDCA_C2_Facts((new CDCA_C2_Schema())->caps()));$token=hash('sha256','synthetic-preview-worker');$key='00000000-0000-4000-8000-000000000001';$c2->operatorIssue('preview-worker',$key,hash('sha256',$token),'synthetic-test');
 $wpdb->insert($store->p.'c2_control',['id'=>1,'mode'=>'paused','revision'=>1,'updated'=>time()]);
 $api=new CDCA_C2_API($c2);$headers=['content-type'=>'application/json','accept'=>'application/json','accept-encoding'=>'identity','x-cyberdat-protocol'=>'2.1','x-cyberdat-worker-id'=>'preview-worker','x-cyberdat-key-id'=>$key,'x-cyberdat-worker-token'=>$token];$transport=['tls'=>true,'origin'=>'https://staging.cyberdat.eu','path'=>'/wp-json/cyberdat-content/v2/status','query'=>'','method'=>'POST','basic_user'=>'synthetic-worker-basic'];
 $status=$api->handle('status',CDCA_C2_JSON::canonical($cycle->status),$headers,$transport);previewCheck('valid-worker-status-authenticates',$status['status']===200);
 $postCount=(int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type='post'");$transport['path']='/wp-json/cyberdat-content/v2/preview';$denied=$api->handle('preview','{}',$headers,$transport);previewCheck('valid-worker-cannot-preview',$denied['status']===403&&(int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type='post'")===$postCount);

 // V3 uses the same renderer in the review queue and theme, still behind editor/nonce and draft fences.
 wp_set_current_user($admin);previewFixture(31);
 $v3cycle=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.2/example.explained-cycle.json'));$input=$v3cycle->claim_response->job->input;$input->job_id=31;
 $doc=json_decode(json_encode($v3cycle->complete->result->document),true);
 $doc['headline_hook']='<script>globalThis.article_xss=1</script>';
 $doc['dek']='[c2_evil] <a href="javascript:alert(1)">literal link</a> **markdown**';
 $doc['attack_steps'][0]['text']='<img src=x onerror=alert(1)> only text';
 $quality=['input_sha256'=>CDCA_C2_JSON::hash($input),'evidence_sha256'=>$input->evidence_sha256,'server_checks'=>['facts_valid'=>true,'policy'=>'c2-facts/6'],'provenance'=>['model'=>'synthetic model','completed_at'=>'2026-12-07T15:00:00Z','duration_ms'=>1200]];
 $hash=CDCA_C2_JSON::hash(CDCA_C2_JSON::object($doc));$wpdb->update($store->p.'versions',['document'=>CDCA_C2_JSON::canonical(CDCA_C2_JSON::object($doc)),'document_hash'=>$hash,'quality'=>json_encode($quality)],['job_id'=>31]);
 $wpdb->update($store->p.'c2_snapshots',['input_json'=>CDCA_C2_JSON::canonical($input),'input_hash'=>$quality['input_sha256']],['job_id'=>31]);
 $post=cdca_preview_create(31,1,wp_create_nonce(cdca_preview_nonce_action(31,1)));$postId=$post['post_id'];$data=cdca_preview_article_data($postId);
 previewCheck('v3-linked-snapshot-data',$data!==null&&$data['document']['headline_hook']===$doc['headline_hook']);
 require __DIR__.'/../wp-content/themes/cyberdat/inc/article-v3.php';
 add_filter('theme_file_path',static fn($path,$file)=>__DIR__.'/../wp-content/themes/cyberdat/'.ltrim($file,'/'),10,2);
 global $wp_query;$wp_query=new WP_Query();$wp_query->is_singular=true;$wp_query->is_single=true;$wp_query->queried_object=get_post($postId);$wp_query->queried_object_id=$postId;
 previewCheck('v3-theme-template-selected',str_ends_with(apply_filters('template_include','legacy-template.php'),'/single-c2-article.php'));
 $wp_query->is_singular=false;$wp_query->is_single=false;previewCheck('legacy-template-unchanged',apply_filters('template_include','legacy-template.php')==='legacy-template.php');

 previewCheck('v3-idempotent-draft',cdca_preview_create(31,1,wp_create_nonce(cdca_preview_nonce_action(31,1)))['post_id']===$postId&&get_post_status($postId)==='draft');
 $rendered=cdca_article_render($data['document'],$data['snapshot'],['id'=>$data['id']]);
 previewCheck('v3-script-link-markdown-escaped',!str_contains($rendered,'<script>')&&!str_contains($rendered,'<img')&&str_contains($rendered,'&lt;script&gt;')&&str_contains($rendered,'&lt;a href=')&&str_contains($rendered,'**markdown**'));
 $content=apply_filters('the_content',get_post($postId)->post_content);
 previewCheck('v3-no-shortcode-execution',!str_contains($content,'EXECUTED_SHORTCODE')&&!str_contains($content,'<script>globalThis.article_xss'));
 previewCheck('v3-hero-empty-and-cover-text-only',str_contains($rendered,'Image will be added')&&str_contains($rendered,'cdca-article-hero is-placeholder')&&str_contains($rendered,'Cover text')&&!str_contains($rendered,'<img'));
 $saved=$wpdb->get_row($wpdb->prepare("SELECT * FROM {$store->p}versions WHERE job_id=%d",31),ARRAY_A);ob_start();cdca_admin_draft_version($store,31,$saved,true);$screen=ob_get_clean();
 previewCheck('v3-admin-shared-article-render',str_contains($screen,'cdca-article-table-wrap')&&str_contains($screen,'In 30 seconds')&&str_contains($screen,'&lt;script&gt;'));
 previewCheck('v3-service-data-collapsed',str_contains($screen,'<details class="cdca-draft-service">')&&str_contains($screen,'Server fact check and generation provenance')&&str_contains($screen,'<details class="cdca-draft-technical"'));
 wp_update_post(['ID'=>$postId,'post_status'=>'publish']);previewCheck('v3-publish-fenced',get_post_status($postId)==='draft');
 wp_set_current_user($author);previewCheck('v3-author-cannot-read-data',cdca_preview_article_data($postId)===null);wp_set_current_user($admin);
 $job=$store->read(31);$store->transition(31,'in_review',(int)$job['revision'],'synthetic-editor');previewCheck('v3-in-review-readable',cdca_preview_article_data($postId)!==null);
 $job=$store->read(31);$store->transition(31,'rejected',(int)$job['revision'],'synthetic-editor');previewCheck('v3-rejected-trashes',get_post_status($postId)==='trash'&&cdca_preview_article_data($postId)===null);

 echo json_encode(['pass'=>count(array_filter($checks)),'total'=>count($checks),'checks'=>$checks,'WordPress'=>$GLOBALS['wp_version'],'source_root'=>ABSPATH,'database'=>'isolated only'],JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES),"\n";
}finally{
 if(DB_NAME!==$database||!str_contains(DB_HOST,$socket)){throw new RuntimeException('Test database identity changed.');}
 $connection->query('DROP DATABASE '.$database);
}
