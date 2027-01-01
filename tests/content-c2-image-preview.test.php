<?php
/** Real WordPress APIs, isolated Unix-socket SQL/database/content tree; never wp-load.php/live config. */
declare(strict_types=1);
define('CDCA_C2_ISOLATED_TEST',true);
$socket=getenv('CDCA_C2_TEST_SOCKET');$core=getenv('CDCA_C2_TEST_WP_ROOT');
if(!$socket||!str_starts_with($socket,'/home/cyberdat/cyberdat-deploy/content-c2-build-runtime/')&&!str_starts_with($socket,'/tmp/cyberdat-c2-ci/')){throw new RuntimeException('Explicit isolated test socket required.');}
if(realpath($socket)!==$socket){throw new RuntimeException('Resolved isolated socket required; no traversal or symlink.');}
if(!$core||!is_file($core.'/wp-settings.php')){throw new RuntimeException('Explicit WordPress test source required.');}
mysqli_report(MYSQLI_REPORT_OFF);$connection=new mysqli('localhost','root','','',0,$socket);
if($connection->connect_errno){throw new RuntimeException('Isolated database unavailable.');}
$database='cdca_article_image_wp_isolated';$connection->query('DROP DATABASE IF EXISTS '.$database);$connection->query('CREATE DATABASE '.$database.' CHARACTER SET utf8mb4 COLLATE utf8mb4_bin');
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
function viCheck($id,$ok){global $checks;$checks[$id]=(bool)$ok;if(!$ok){throw new RuntimeException('FAIL '.$id);}}
function viDeny($id,$call){try{$call();viCheck($id,false);}catch(CDCA_Error|CDCA_C2_Error $e){viCheck($id,true);}}
function cdca_research_current($j){return true;}require_once __DIR__.'/lib/source-change-stub.php';
try{
 $network=0;wp_set_current_user($admin);$cycle=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.3/example.explained-cycle.json'));$input=$cycle->claim_response->job->input;$input->job_id=41;$inputHash=CDCA_C2_JSON::hash($input);$doc=$cycle->complete->result->document;$hash=CDCA_C2_JSON::hash($doc);$worker='synthetic-wp-images';$key='00000000-0000-4000-8000-000000000001';$now=time();
 $wpdb->insert($store->p.'jobs',['id'=>41,'job_key'=>hash('sha256','wp-image41'),'topic_id'=>str_repeat('1',64),'research_item'=>41,'source_hash'=>str_repeat('2',64),'brief'=>'{}','template'=>'news','status'=>'draft_ready','is_test'=>0,'revision'=>1,'created'=>$now,'updated'=>$now]);
 $quality=['input_sha256'=>$inputHash,'evidence_sha256'=>$input->evidence_sha256,'worker_id'=>$worker,'key_id'=>$key,'provenance'=>$cycle->complete->result->provenance,'server_checks'=>['facts_valid'=>true,'policy'=>'c2-facts/7']];
 $wpdb->insert($store->p.'versions',['job_id'=>41,'version'=>1,'submission'=>hash('sha256','wp-images-submission'),'document_hash'=>$hash,'document'=>CDCA_C2_JSON::canonical($doc),'quality'=>wp_json_encode($quality),'is_mock'=>0,'created'=>$now]);$wpdb->insert($store->p.'c2_snapshots',['job_id'=>41,'revision'=>1,'input_json'=>CDCA_C2_JSON::canonical($input),'input_hash'=>$inputHash,'source_hash'=>str_repeat('2',64),'brief_hash'=>str_repeat('3',64),'legacy_brief'=>'{}','created'=>$now,'actor'=>'isolated']);
 viDeny('approval-without-image-blocked',fn()=>$store->transition(41,'approved',1,'user:'.$admin));viCheck('failed-approval-does-not-transition',$store->read(41)['status']==='draft_ready');
 $draft=cdca_preview_create(41,1,wp_create_nonce(cdca_preview_nonce_action(41,1)));$post=(int)$draft['post_id'];viCheck('preview-without-image-remains-draft',get_post_status($post)==='draft'&&!get_post_thumbnail_id($post));
 $prepare=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.3/example.illustration-prepare.json'));$prepare->job_id=41;$prepare->draft_version=1;$prepare->document_sha256=$hash;$batch=$store->tx(fn()=>$images->prepare($worker,$key,$prepare));$pics=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.3/image-fixtures.json'),true)['base64'];
 foreach($prepare->variants as $variant){foreach(['hero','social'] as $rendition){$m=$variant->{$rendition};$b=base64_decode($pics[$rendition==='hero'?'png1600':'png1200']);$store->tx(fn()=>$images->upload($worker,$key,$batch->batch_token,$batch->batch_id,$variant->variant_id,$rendition,$b,['content-type'=>$m->mime,'content-length'=>(string)strlen($b),'x-content-sha256'=>$m->sha256]));}}
 $command=CDCA_C2_JSON::object(['schema'=>'cyberdat-content-illustration-command/1','protocol'=>'2.3','request_id'=>'00000000-0000-4000-8000-000000000901','idempotency_key'=>'00000000-0000-4000-8000-000000000902','batch_id'=>$batch->batch_id,'document_sha256'=>$hash]);$store->tx(fn()=>$images->command('commit',$worker,$key,$batch->batch_token,$command));
 $variant=$prepare->variants[0]->variant_id;
 wp_set_current_user($author);viDeny('author-cannot-select',fn()=>cdca_images_select_editor(41,1,$hash,$batch->batch_id,$variant,'invalid'));
 wp_set_current_user($editor);viDeny('nonce-required',fn()=>cdca_images_select_editor(41,1,$hash,$batch->batch_id,$variant,'invalid'));
 $nonce=wp_create_nonce('cdca_image_select_41_1');cdca_images_select_editor(41,1,$hash,$batch->batch_id,$variant,$nonce);$attachment=get_post_thumbnail_id($post);viCheck('selected-image-featured-private',$attachment>0&&get_post_status($attachment)==='private'&&get_post_status($post)==='draft');
 wp_update_post(['ID'=>$attachment,'post_status'=>'publish']);viCheck('private-attachment-publish-fenced',get_post_status($attachment)==='private');
 viCheck('caption-alt',get_post_field('post_excerpt',$attachment)==='Illustration: AI-generated'&&get_post_meta($attachment,'_wp_attachment_image_alt',true)===$prepare->variants[0]->alt);
 $url=wp_get_attachment_url($attachment);viCheck('featured-url-private-not-uploads',str_contains($url,'action=cdca_c2_image')&&!str_contains($url,'/uploads/'));
 cdca_images_select_editor(41,1,$hash,$batch->batch_id,$variant,$nonce);viCheck('repeat-selection-no-attachment-duplicate',get_post_thumbnail_id($post)===$attachment&&(int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type='attachment'")===1);
 $data=cdca_preview_article_data($post);viCheck('hero-in-shared-preview-data',isset($data['hero']['url'])&&$data['hero']['caption']==='Illustration: AI-generated');$html=cdca_article_render($data['document'],$data['snapshot'],['hero'=>$data['hero']]);viCheck('article-with-image-why-cwe',str_contains($html,'cdca-article-hero has-image')&&str_contains($html,'Why it matters')&&str_contains($html,'CWE-287')&&!str_contains($html,'Illustration: AI-generated')&&str_contains($html,' · AI illustration')&&str_contains($html,'illustration selected'));
 // Two independent review cards: a lower selection must not alter an upper draft.
 $upperInput=clone $input;$upperInput->job_id=42;$upperInputHash=CDCA_C2_JSON::hash($upperInput);$upperQuality=$quality;$upperQuality['input_sha256']=$upperInputHash;$upperWorker='synthetic-wp-upper';$upperKey='00000000-0000-4000-8000-000000000002';$upperQuality['worker_id']=$upperWorker;$upperQuality['key_id']=$upperKey;
 $wpdb->insert($store->p.'jobs',['id'=>42,'job_key'=>hash('sha256','wp-image42'),'topic_id'=>str_repeat('4',64),'research_item'=>42,'source_hash'=>str_repeat('2',64),'brief'=>'{}','template'=>'news','status'=>'draft_ready','is_test'=>0,'revision'=>1,'created'=>$now,'updated'=>$now]);
 $wpdb->insert($store->p.'versions',['job_id'=>42,'version'=>1,'submission'=>hash('sha256','wp-images-submission42'),'document_hash'=>$hash,'document'=>CDCA_C2_JSON::canonical($doc),'quality'=>wp_json_encode($upperQuality),'is_mock'=>0,'created'=>$now]);
 $wpdb->insert($store->p.'c2_snapshots',['job_id'=>42,'revision'=>1,'input_json'=>CDCA_C2_JSON::canonical($upperInput),'input_hash'=>$upperInputHash,'source_hash'=>str_repeat('2',64),'brief_hash'=>str_repeat('3',64),'legacy_brief'=>'{}','created'=>$now,'actor'=>'isolated']);
 $upperPrepare=clone $prepare;$upperPrepare->job_id=42;$upperPrepare->request_id='00000000-0000-4000-8000-000000000941';$upperPrepare->idempotency_key='00000000-0000-4000-8000-000000000942';
 $upperBatch=$store->tx(fn()=>$images->prepare($upperWorker,$upperKey,$upperPrepare));
 foreach($upperPrepare->variants as $item){foreach(['hero','social'] as $rendition){$m=$item->{$rendition};$bytes=base64_decode($pics[$rendition==='hero'?'png1600':'png1200']);$store->tx(fn()=>$images->upload($upperWorker,$upperKey,$upperBatch->batch_token,$upperBatch->batch_id,$item->variant_id,$rendition,$bytes,['content-type'=>$m->mime,'content-length'=>(string)strlen($bytes),'x-content-sha256'=>$m->sha256]));}}
 $upperCommand=clone $command;$upperCommand->batch_id=$upperBatch->batch_id;$upperCommand->idempotency_key='00000000-0000-4000-8000-000000000943';$store->tx(fn()=>$images->command('commit',$upperWorker,$upperKey,$upperBatch->batch_token,$upperCommand));
 cdca_images_select_editor(42,1,$hash,$upperBatch->batch_id,$variant,wp_create_nonce('cdca_image_select_42_1'));
 $upperBefore=[$store->read(42),hash_file('sha256',$root.'/selected-42.json'),$wpdb->get_results("SELECT * FROM {$store->p}versions WHERE job_id=42",ARRAY_A),$wpdb->get_results("SELECT * FROM {$store->p}events WHERE job_id=42",ARRAY_A)];
 viDeny('upper-nonce-cannot-select-lower',fn()=>cdca_images_select_editor(41,1,$hash,$batch->batch_id,$variant,wp_create_nonce('cdca_image_select_42_1')));
 viDeny('upper-batch-cannot-select-lower',fn()=>cdca_images_select_editor(41,1,$hash,$upperBatch->batch_id,$variant,$nonce));
 cdca_images_select_editor(41,1,$hash,$batch->batch_id,$prepare->variants[1]->variant_id,$nonce);
 viCheck('lower-selection-saved-for-lower',$images->selected(41,1,$hash)['selection']['variant_id']===$prepare->variants[1]->variant_id);
 viCheck('upper-draft-selection-history-unchanged',$upperBefore===[$store->read(42),hash_file('sha256',$root.'/selected-42.json'),$wpdb->get_results("SELECT * FROM {$store->p}versions WHERE job_id=42",ARRAY_A),$wpdb->get_results("SELECT * FROM {$store->p}events WHERE job_id=42",ARRAY_A)]);
 class PendingCoverFixture {function current(...$args){throw new RuntimeException('COVER_REBUILD_REQUIRED');}}
 $GLOBALS['cdca_test_covers']=new PendingCoverFixture();update_option('cdca_cover_compositor_enabled',true);
 $lowerRow=$wpdb->get_row("SELECT * FROM {$store->p}versions WHERE job_id=41",ARRAY_A);$background=cdca_images_hero($store,41,$lowerRow);
 viCheck('selected-background-visible-before-cover-build',($background['background_only']??false)===true&&str_contains($background['url'],$prepare->variants[1]->variant_id));
 $savedPage='';foreach([42,41] as $reviewJob){$v=$wpdb->get_row($wpdb->prepare("SELECT * FROM {$store->p}versions WHERE job_id=%d",$reviewJob),ARRAY_A);ob_start();echo '<section id="job-'.$reviewJob.'">';cdca_admin_draft_version($store,$reviewJob,$v,true);echo '</section>';$savedPage.=ob_get_clean();}
 $dir=getenv('CDCA_C2_IMAGE_PREVIEW_DIR');if($dir){if(!is_dir($dir)){mkdir($dir,0700,true);}file_put_contents($dir.'/review-two.html',$savedPage);}
 update_option('cdca_cover_compositor_enabled',false);unset($GLOBALS['cdca_test_covers']);
 wp_set_current_user($admin);$upperJob=$store->read(42);$store->transition(42,'in_review',(int)$upperJob['revision'],'user:'.$admin);$upperJob=$store->read(42);$store->transition(42,'approved',(int)$upperJob['revision'],'user:'.$admin);
 $approvedUpper=[$store->read(42),hash_file('sha256',$root.'/selected-42.json'),$wpdb->get_results("SELECT * FROM {$store->p}events WHERE job_id=42",ARRAY_A)];wp_set_current_user($editor);cdca_images_select_editor(41,1,$hash,$batch->batch_id,$prepare->variants[1]->variant_id,$nonce);
 viCheck('approved-upper-remains-untouched',$approvedUpper===[$store->read(42),hash_file('sha256',$root.'/selected-42.json'),$wpdb->get_results("SELECT * FROM {$store->p}events WHERE job_id=42",ARRAY_A)]);
 viCheck('return-to-own-card',cdca_admin_job_url(41)==='https://example.invalid/wp-admin/admin.php?page=cyberdat-content&job=41#job-41'&&cdca_admin_job_url(42)==='https://example.invalid/wp-admin/admin.php?page=cyberdat-content&job=42#job-42');
 wp_set_current_user($admin);cdca_admin_authorize(wp_create_nonce('cdca_content_41'),41);viDeny('decision-nonce-bound-to-card',fn()=>cdca_admin_authorize(wp_create_nonce('cdca_content_42'),41));wp_set_current_user($editor);
 $saved=$wpdb->get_row($wpdb->prepare("SELECT * FROM {$store->p}versions WHERE job_id=41"),ARRAY_A);ob_start();cdca_admin_draft_version($store,41,$saved,true);$screen=ob_get_clean();viCheck('native-review-picker-three-variants',substr_count($screen,'name="choice"')===3&&substr_count($screen,'aria-pressed="true"')===1&&!str_contains($screen,'type="radio"')&&!str_contains($screen,'synthetic abstract server scene'));viCheck('human-decision-not-default-reject',!str_contains($screen,'value="rejected" selected'));
 $dir=getenv('CDCA_C2_IMAGE_PREVIEW_DIR');if($dir){if(!is_dir($dir)){mkdir($dir,0700,true);}viCheck('isolated-artifact-directory',str_starts_with(realpath($dir),'/tmp/c2-v31-'));$screen=preg_replace('~https://example\.invalid/wp-admin/admin-post\.php\?[^"<> ]+~','/wp-admin/admin-post.php?action=c2_fixture_image',$screen);file_put_contents($dir.'/review.html',$screen);}
 $bad=clone $doc;$bad->why_it_matters=['<script>window.c2_xss=1</script>'];$escaped=cdca_article_render(json_decode(json_encode($bad),true),$data['snapshot'],['hero'=>['url'=>'javascript:alert(1)','alt'=>'" onerror="x']]);viCheck('renderer-script-and-image-url-escaped',!str_contains($escaped,'<script>')&&!str_contains($escaped,'javascript:')&&str_contains($escaped,'&lt;script&gt;'));
 wp_set_current_user($subscriber);viCheck('subscriber-private-image-no-url',!wp_get_attachment_url($attachment));viCheck('subscriber-no-preview-data',cdca_preview_article_data($post)===null);wp_set_current_user(0);viCheck('anonymous-private-image-no-url',!wp_get_attachment_url($attachment));
 wp_set_current_user($admin);$j=$store->read(41);$store->transition(41,'in_review',(int)$j['revision'],'user:'.$admin);$j=$store->read(41);$approved=$store->transition(41,'approved',(int)$j['revision'],'user:'.$admin);viCheck('selected-image-allows-human-approval',$approved['status']==='approved'&&get_post_status($post)==='draft');wp_update_post(['ID'=>$post,'post_status'=>'publish']);viCheck('publication-still-fenced',get_post_status($post)==='draft');
 // Regeneration preserves the old selection, but must show the NEW version's ready batch.
 $later=$store->now()+61;$store->clock=static fn()=>$later; // New isolated request window; never change system time or limits.
 $wpdb->update($store->p.'jobs',['status'=>'draft_ready'],['id'=>41]);
 $doc2=unserialize(serialize($doc));$doc2->headline_hook.=' — synthetic revision';$hash2=CDCA_C2_JSON::hash($doc2);
 $wpdb->insert($store->p.'versions',['job_id'=>41,'version'=>2,'submission'=>hash('sha256','wp-images-submission-v2'),'document_hash'=>$hash2,'document'=>CDCA_C2_JSON::canonical($doc2),'quality'=>wp_json_encode($quality),'is_mock'=>0,'created'=>$now+60]);
 $prepare2=unserialize(serialize($prepare));$prepare2->draft_version=2;$prepare2->document_sha256=$hash2;$prepare2->request_id='00000000-0000-4000-8000-000000000961';$prepare2->idempotency_key='00000000-0000-4000-8000-000000000962';
 $fourth=unserialize(serialize($prepare2->variants[0]));$fourth->variant_id='00000000-0000-4000-8000-000000000964';$prepare2->variants[]=$fourth;
 $batch2=$store->tx(fn()=>$images->prepare($worker,$key,$prepare2));
 foreach($prepare2->variants as $item){foreach(['hero','social'] as $rendition){$m=$item->{$rendition};$bytes=base64_decode($pics[$rendition==='hero'?'png1600':'png1200']);$store->tx(fn()=>$images->upload($worker,$key,$batch2->batch_token,$batch2->batch_id,$item->variant_id,$rendition,$bytes,['content-type'=>$m->mime,'content-length'=>(string)strlen($bytes),'x-content-sha256'=>$m->sha256]));}}
 $command2=unserialize(serialize($command));$command2->batch_id=$batch2->batch_id;$command2->document_sha256=$hash2;$command2->idempotency_key='00000000-0000-4000-8000-000000000965';$store->tx(fn()=>$images->command('commit',$worker,$key,$batch2->batch_token,$command2));
 $oldSelection=file_get_contents($root.'/selected-41.json');$privateBefore=[];foreach(glob($root.'/*') as $f){$privateBefore[basename($f)]=hash_file('sha256',$f);}
 $versionsBefore=$wpdb->get_results("SELECT * FROM {$store->p}versions ORDER BY id",ARRAY_A);$eventsBefore=$wpdb->get_results("SELECT * FROM {$store->p}events ORDER BY id",ARRAY_A);$jobBefore=$store->read(41);
 $newRow=$wpdb->get_row("SELECT * FROM {$store->p}versions WHERE job_id=41 AND version=2",ARRAY_A);
 ob_start();cdca_admin_draft_version($store,41,$newRow,true,true);$latestScreen=ob_get_clean();
 viCheck('v2-four-variants-visible-with-old-v1-selection',substr_count($latestScreen,'name="choice"')===4&&!str_contains($latestScreen,'Картинки недоступны'));
 viCheck('v2-nothing-selected-implicitly',!str_contains($latestScreen,'aria-pressed="true"')&&cdca_images_hero($store,41,$newRow)===null);
 viCheck('v2-picker-bound-to-new-hash-version-nonce',str_contains($latestScreen,'name="version" value="2"')&&str_contains($latestScreen,'name="hash" value="'.$hash2.'"')&&str_contains($latestScreen,'cdca-image-select-41-2'));
 viCheck('v2-latest-summary-open',str_contains($latestScreen,'data-draft-version="2" data-latest="true" open')&&str_contains($latestScreen,'C2 draft version 2 · Latest saved draft'));
 ob_start();cdca_admin_draft_version($store,41,$saved,false,false);$archive=ob_get_clean();viCheck('v1-collapsed-archived-without-picker',str_contains($archive,'C2 draft version 1 · Archived draft')&&!str_contains($archive,'Фон обложки')&&!str_contains($archive,'data-latest="true"'));
 $privateAfter=[];foreach(glob($root.'/*') as $f){$privateAfter[basename($f)]=hash_file('sha256',$f);}
 viCheck('v2-render-preserves-all-files-and-records',$privateBefore===$privateAfter&&$versionsBefore===$wpdb->get_results("SELECT * FROM {$store->p}versions ORDER BY id",ARRAY_A)&&$eventsBefore===$wpdb->get_results("SELECT * FROM {$store->p}events ORDER BY id",ARRAY_A)&&$jobBefore===$store->read(41));
 viDeny('v1-choice-still-cannot-approve-v2',fn()=>$store->transition(41,'approved',(int)$jobBefore['revision'],'user:'.$admin));
 viDeny('strict-selection-does-not-ignore-old-version',fn()=>$images->selected(41,2,$hash2));
 // A mismatched/corrupt selection is not treated as an ordinary unselected version.
 $original=json_decode($oldSelection,true);
 foreach(['wrong-job','unknown-old-version','wrong-old-hash','same-version-wrong-hash'] as $kind){$bad=$original;if($kind==='wrong-job'){$bad['job_id']=42;}elseif($kind==='unknown-old-version'){$bad['draft_version']=99;}elseif($kind==='wrong-old-hash'){$bad['document_sha256']=str_repeat('f',64);}else{$bad['draft_version']=2;$bad['document_sha256']=str_repeat('f',64);}file_put_contents($root.'/selected-41.json',wp_json_encode($bad));$code=null;try{$images->selected(41,2,$hash2,true);}catch(CDCA_C2_Error $e){$code=$e->getMessage();}viCheck('editor-does-not-ignore-'.$kind,$code==='ILLUSTRATION_NOT_READY');}
 $chosen2=$original;$chosen2['draft_version']=2;$chosen2['document_sha256']=$hash2;$chosen2['batch_id']=$batch2->batch_id;$chosen2['variant_id']=$prepare2->variants[0]->variant_id;file_put_contents($root.'/selected-41.json',wp_json_encode($chosen2));
 $valid2=$images->selected(41,2,$hash2,true);viCheck('current-version-choice-still-verified',$valid2['selection']['batch_id']===$batch2->batch_id);
 $pixels=file_get_contents($valid2['hero_path']);file_put_contents($valid2['hero_path'],'corrupt synthetic pixels');viDeny('corrupt-current-pixels-still-block-editor',fn()=>$images->selected(41,2,$hash2,true));file_put_contents($valid2['hero_path'],$pixels);
 file_put_contents($root.'/selected-41.json',$oldSelection);
 viCheck('old-selection-preserved-byte-for-byte',file_get_contents($root.'/selected-41.json')===$oldSelection);
 viCheck('new-batch-has-eight-files',count($images->variants(41,2,$hash2))===4&&count(json_decode(file_get_contents($root.'/batch-'.$batch2->batch_id.'.json'),true)['receipts'])===8);
 viCheck('approved-other-job-remains-untouched',$approvedUpper===[$store->read(42),hash_file('sha256',$root.'/selected-42.json'),$wpdb->get_results("SELECT * FROM {$store->p}events WHERE job_id=42",ARRAY_A)]);
 viCheck('no-outbound-http',$network===0);
 echo json_encode(['status'=>'PASS','pass'=>count($checks),'total'=>count($checks),'checks'=>$checks],JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES),"\n";
}finally{
 if(DB_NAME!==$database||!str_contains(DB_HOST,$socket)){throw new RuntimeException('isolated identity');}$connection->query('DROP DATABASE '.$database);
 foreach(glob($root.'/*') as $f){unlink($f);}foreach(glob($root.'/.*') as $f){if(is_file($f)){unlink($f);}}rmdir($root);
}
