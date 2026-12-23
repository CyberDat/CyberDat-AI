<?php
declare(strict_types=1);
define('ABSPATH','/isolated-content-c2/');define('ARRAY_A','ARRAY_A');define('CDCA_C2_ISOLATED_TEST',true);
require __DIR__.'/lib/content-c2-isolated-db.php';
$p=__DIR__.'/../wp-content/plugins/cyberdat-content';
require $p.'/includes/contracts.php';require $p.'/includes/evidence.php';
function cdca_job_brief($j){return json_decode($j['brief'],true,32,JSON_THROW_ON_ERROR);}
require $p.'/includes/store.php';
foreach(['error','json','unicode','schema','facts','config','snapshot','result','store','api'] as $m){require $p.'/includes/c2/'.$m.'.php';}
require $p.'/includes/admin.php';
$GLOBALS['owner']=true;$GLOBALS['stage']=true;
function current_user_can($cap){return $cap==='manage_options'&&$GLOBALS['owner'];}
function cdca_stage(){return $GLOBALS['stage'];}
function get_current_user_id(){return 7;}
function wp_verify_nonce($nonce,$action){return $nonce==='nonce-'.$action;}
function wp_nonce_field($action){echo '<input name="_wpnonce" value="'.esc_attr('nonce-'.$action).'">';}
function admin_url($path){return 'https://example.invalid/wp-admin/'.$path;}
function esc_html($text){return htmlspecialchars((string)$text,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
function esc_attr($text){return esc_html($text);}
function esc_url($text){return esc_html($text);}
$cycle=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/examples.cycle.json'));
$db=new C2_Test_DB();$prefix='c2retry_';$now=strtotime('2026-12-17T20:00:00Z');$counter=1000;
$uuid=static function()use(&$counter){return '00000000-0000-4000-8000-'.str_pad((string)++$counter,12,'0',STR_PAD_LEFT);};
$cfg=new CDCA_C2_Config(['enabled'=>true,'origin'=>'https://staging.cyberdat.eu','basic_user'=>'c2-fixture-basic','lease_secret'=>str_repeat('0',64),'models'=>array_map(fn($m)=>(array)$m,$cycle->claim_response->job->input->generation->allowed_models)]);
$schema=new CDCA_C2_Schema();$facts=new CDCA_C2_Facts($schema->caps());
$s=new CDCA_C2_Store($cfg,$schema,$facts,$db,$prefix,static function()use(&$now){return $now;},static fn()=>true,$uuid);$api=new CDCA_C2_API($s);
$tables=['jobs','versions','events','agents','c2_workers','c2_keys','c2_control','c2_jobs','c2_snapshots','c2_attempts','c2_receipts','c2_variants'];
$checks=[];
function ck(string $name,bool $pass): void {global $checks;$checks[$name]=$pass;if(!$pass){throw new RuntimeException('FAIL '.$name);}}
function denied(string $name,callable $fn): void {global $s,$db,$tables; $before=state($tables);$failed=false;try{$fn();}catch(CDCA_Error|CDCA_C2_Error $e){$failed=true;}ck($name,$failed&&state($tables)===$before);}
function state(array $names): string {global $db,$prefix;return serialize(array_map(fn($t)=>$db->get_results('SELECT * FROM '.$prefix.$t.' ORDER BY 1'),$names));}
function fixture(int $id): void {
 global $db,$prefix,$now,$s,$cycle,$uuid;
 $input=unserialize(serialize($cycle->claim_response->job->input));$input->job_id=$id;
 $db->insert($prefix.'jobs',['id'=>$id,'job_key'=>hash('sha256','retry-'.$id),'topic_id'=>hash('sha256','retry-topic-'.$id),'source_hash'=>hash('sha256','retry-source-'.$id),'brief'=>'{}','template'=>'news','status'=>'queued','is_test'=>0,'attempts'=>3,'last_error'=>'c2_needs_human_review','created'=>$now,'updated'=>$now]);
 $s->freeze($id,$input,hash('sha256','retry-brief-'.$id),'fixture',true);
 $db->update($prefix.'c2_jobs',['blocked'=>'LEASE_EXPIRED'],['job_id'=>$id]);
 for($n=1;$n<=3;$n++){$db->insert($prefix.'c2_attempts',['lease_id'=>$uuid(),'job_id'=>$id,'snapshot_revision'=>1,'attempt'=>$n,'worker_id'=>'test-worker','started'=>$now-1000+$n,'closed'=>$now-500+$n,'outcome'=>'LEASE_EXPIRED']);}
 $db->insert($prefix.'versions',['job_id'=>$id,'version'=>1,'submission'=>hash('sha256','retry-v1-'.$id),'document_hash'=>hash('sha256','synthetic-document-'.$id),'document'=>'{"title":"SYNTHETIC preserved draft"}','quality'=>'{}','is_mock'=>0,'created'=>$now-2000]);
}
function post(int $id,int $revision=1): array {return ['id'=>(string)$id,'revision'=>(string)$revision,'reason'=>'CUDA fault and heartbeat defect corrected by owner.','_wpnonce'=>'nonce-'.cdca_retry_nonce($id,$revision)];}
function form(array $job): string {global $s;ob_start();try{cdca_retry_admin_form($s,$job);return ob_get_contents();}finally{ob_end_clean();}}
try{
 foreach($tables as $t){$db->query('DROP TABLE IF EXISTS '.$prefix.$t);}
 foreach(array_merge(CDCA_Store::schemas($prefix,$db->get_charset_collate()),CDCA_C2_Store::c2Schemas($prefix,$db->get_charset_collate())) as $ddl){if($db->query($ddl)===false){throw new RuntimeException('Synthetic schema setup failed.');}}
 $db->insert($prefix.'c2_control',['id'=>1,'mode'=>'paused','revision'=>9,'updated'=>$now]);$_SERVER['REQUEST_METHOD']='POST';
 fixture(18);fixture(19);$other=$s->read(19);$immutable=state(['versions','c2_snapshots','c2_attempts','c2_control']);
 ck('lease-exhausted-button-visible',str_contains(form($s->read(18)),'Вернуть в очередь со сбросом попыток'));
 $lower=form($s->read(18));$upper=form($s->read(19));
 ck('two-independent-forms-and-nonces',str_contains($lower,'name="id" value="18"')&&str_contains($upper,'name="id" value="19"')&&str_contains($lower,'nonce-cdca_retry_18_1')&&str_contains($upper,'nonce-cdca_retry_19_1')&&str_contains($lower,'name="reason" required'));
 $GLOBALS['owner']=false;ck('editor-and-worker-no-button',form($s->read(18))==='');denied('no-admin-cannot-post',fn()=>cdca_retry_admin_submit(post(18),$s));denied('no-admin-cannot-call-reset',fn()=>CDCA_C2_Admin_Retry::reset($s,18,1,'technical failure'));$GLOBALS['owner']=true;
 $GLOBALS['stage']=false;denied('production-denied',fn()=>cdca_retry_admin_submit(post(18),$s));$GLOBALS['stage']=true;
 $_SERVER['REQUEST_METHOD']='GET';denied('get-cannot-mutate',fn()=>cdca_retry_admin_submit(post(18),$s));$_SERVER['REQUEST_METHOD']='POST';
 foreach(['','invalid','nonce-'.cdca_retry_nonce(19,1),'nonce-'.cdca_retry_nonce(18,2)] as $nonce){$v=post(18);$v['_wpnonce']=$nonce;denied('nonce-'.hash('sha256',$nonce),fn()=>cdca_retry_admin_submit($v,$s));}
 foreach([''," \n\t ",str_repeat('x',501),"bad\0reason"] as $reason){$v=post(18);$v['reason']=$reason;denied('reason-'.hash('sha256',$reason),fn()=>cdca_retry_admin_submit($v,$s));}
 $v=post(18);$v['reason']=[];denied('array-reason',fn()=>cdca_retry_admin_submit($v,$s));
 foreach(['LOCAL_FACT_CHECK_FAILED','SERVER_FACT_CHECK_FAILED','UNBOUND_FACT','CITATION_UNSUPPORTED','UNKNOWN_NAME','FACT_NOT_IN_EVIDENCE'] as $failure){
  $db->update($prefix.'c2_jobs',['blocked'=>$failure],['job_id'=>18]);ck('quality-no-button-'.$failure,form($s->read(18))==='');denied('quality-cannot-post-'.$failure,fn()=>cdca_retry_admin_submit(post(18),$s));
 }
 $db->update($prefix.'c2_jobs',['blocked'=>'LEASE_EXPIRED'],['job_id'=>18]);$latest=$db->get_var("SELECT lease_id FROM {$prefix}c2_attempts WHERE job_id=18 AND attempt=3");
 $db->update($prefix.'c2_attempts',['outcome'=>'LOCAL_FACT_CHECK_FAILED'],['lease_id'=>$latest]);ck('stale-lease-error-cannot-hide-quality',form($s->read(18))==='');denied('quality-audit-is-authoritative',fn()=>cdca_retry_admin_submit(post(18),$s));$db->update($prefix.'c2_attempts',['outcome'=>'LEASE_EXPIRED'],['lease_id'=>$latest]);
 foreach(['processing','draft_ready','in_review','approved','rejected'] as $status){$db->update($prefix.'jobs',['status'=>$status],['id'=>18]);ck('status-no-button-'.$status,form($s->read(18))==='');denied('status-no-reset-'.$status,fn()=>cdca_retry_admin_submit(post(18),$s));}
 $db->update($prefix.'jobs',['status'=>'queued','lease_until'=>$now+180,'worker_id'=>'test-worker'],['id'=>18]);denied('active-lease-denied',fn()=>cdca_retry_admin_submit(post(18),$s));$db->update($prefix.'jobs',['lease_until'=>0,'worker_id'=>''],['id'=>18]);
 $db->update($prefix.'c2_attempts',['closed'=>0],['lease_id'=>$latest]);denied('unclosed-attempt-denied',fn()=>cdca_retry_admin_submit(post(18),$s));$db->update($prefix.'c2_attempts',['closed'=>$now-100],['lease_id'=>$latest]);
 $db->update($prefix.'c2_jobs',['parent_revision'=>2],['job_id'=>18]);denied('revision-mismatch-denied',fn()=>cdca_retry_admin_submit(post(18),$s));$db->update($prefix.'c2_jobs',['parent_revision'=>1],['job_id'=>18]);
 $db->breakOn='INSERT INTO `'.$prefix.'c2_receipts`';denied('audit-failure-rolls-back-entire-reset',fn()=>cdca_retry_admin_submit(post(18),$s));
 $immutable=state(['versions','c2_snapshots','c2_attempts','c2_control']);$v=post(18);$v['reason']="Owner: CUDA failure\n<script>alert(1)</script> & corrected heartbeat";
 ck('post-target-is-lower-card',cdca_retry_admin_submit($v,$s)===18);
 $j=$s->read(18);ck('zero-budget-and-queued',$j['status']==='queued'&&(int)$j['attempts']===0&&$j['last_error']===''&&(int)$j['revision']===2&&(int)$j['next_attempt']===$now);
 ck('snapshot-versions-history-and-mode-preserved',state(['versions','c2_snapshots','c2_attempts','c2_control'])===$immutable);
 ck('other-card-untouched',$s->read(19)===$other);
 ck('one-new-reset-event',(int)$db->get_var("SELECT COUNT(*) FROM {$prefix}events WHERE job_id=18 AND action='c2_attempt_counter_reset'")===1);
 $audit=json_decode($db->get_var("SELECT ack FROM {$prefix}c2_receipts WHERE job_id=18 AND operation='admin_retry'"),true);
 ck('full-reason-and-owner-in-audit',$audit['reason']===$v['reason']&&$audit['actor']==='user:7'&&$audit['previous_attempts']===3&&$audit['snapshot_revision']===1);
 ob_start();cdca_retry_admin_history($s,18);$history=ob_get_clean();ck('audit-html-escaped',!str_contains($history,'<script>')&&str_contains($history,'&lt;script&gt;')&&str_contains($history,"CUDA failure\n"));
 denied('duplicate-post-and-stale-revision',fn()=>cdca_retry_admin_submit($v,$s));ck('button-hidden-after-reset',form($s->read(18))==='');
 // A real claim in the isolated database must work without changing the frozen input.
 $s->operatorIssue('test-worker',$uuid(),hash('sha256',str_repeat('a',64)),'fixture');
 $key=$db->get_row("SELECT * FROM {$prefix}c2_keys LIMIT 1",ARRAY_A);$claim=unserialize(serialize($cycle->claim));$claim->claim_id=$uuid();$claim->request_id=$uuid();
 $forbidden=$api->handle('admin_retry','{}',['x-cyberdat-worker-id'=>'test-worker','x-cyberdat-key-id'=>$key['key_id'],'x-cyberdat-worker-token'=>str_repeat('a',64)],['tls'=>true,'origin'=>'https://staging.cyberdat.eu','path'=>'/wp-json/cyberdat-content/v2/admin_retry','query'=>'','method'=>'POST','basic_user'=>'c2-fixture-basic']);
 ck('worker-token-no-reset-endpoint',$forbidden['status']===403);
 $s->operatorMode('running');$frozen=$db->get_var("SELECT input_json FROM {$prefix}c2_snapshots WHERE job_id=18 AND revision=1");
 $out=$s->tx(fn()=>$s->claimV2('test-worker',$claim,$key));ck('claim-after-reset-wire-attempt-one',$out->job->input->job_id===18&&$out->job->lease->attempt===1);
 ck('historical-ordinal-four-no-unique-conflict',(int)$db->get_var("SELECT MAX(attempt) FROM {$prefix}c2_attempts WHERE job_id=18")===4);
 ck('claim-keeps-original-snapshot',$db->get_var("SELECT input_json FROM {$prefix}c2_snapshots WHERE job_id=18 AND revision=1")===$frozen);
 $now+=181;$claim->claim_id=$uuid();$s->tx(fn()=>$s->claimV2('test-worker',$claim,$key));$j=$s->read(18);ck('reset-cycle-expiry-still-counts-current-budget',(int)$j['attempts']===1&&$j['last_error']==='LEASE_EXPIRED');
 CDCA_C2_Admin_Retry::reset($s,18,(int)$j['revision'],'Second technical recovery');$claim->claim_id=$uuid();$out=$s->tx(fn()=>$s->claimV2('test-worker',$claim,$key));ck('second-reset-claims-without-history-loss',$out->job->lease->attempt===1&&(int)$db->get_var("SELECT MAX(attempt) FROM {$prefix}c2_attempts WHERE job_id=18")===5);
 fixture(20);$db->update($prefix.'jobs',['status'=>'system_error','last_error'=>'system_error','attempts'=>0],['id'=>20]);$db->update($prefix.'c2_jobs',['blocked'=>'SYSTEM_ERROR:fixture'],['job_id'=>20]);$db->query("UPDATE {$prefix}c2_attempts SET outcome='system_error' WHERE job_id=20 AND attempt=3");
 ck('system-error-visible',str_contains(form($s->read(20)),'cdca_c2_retry'));$mode=$s->mode();cdca_retry_admin_submit(post(20),$s);ck('system-error-requeued-without-mode-change',$s->read(20)['status']==='queued'&&$s->mode()===$mode);
 ck('admin-redirect-anchor',str_ends_with(cdca_admin_job_url(18),'#job-18'));
 // Current story protocol with an existing document/5 version: full freeze, reset and claim.
 foreach(['vendor','vendor-http','article-context','context31','article31','input31','image','story','editorial-data','story-input'] as $module){require_once $p.'/includes/c2/'.$module.'.php';}
 $story=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.4/example.story.json'));$storySchema=CDCA_C2_Schema::story();
 $storyCfg=new CDCA_C2_Config(['enabled'=>true,'origin'=>'https://staging.cyberdat.eu','basic_user'=>'c2-fixture-basic','lease_secret'=>str_repeat('0',64),'models'=>array_map(fn($m)=>(array)$m,$story->input->generation->allowed_models)]);
 $storyStore=new CDCA_C2_Store($storyCfg,$storySchema,new CDCA_C2_Facts($storySchema->caps()),$db,$prefix,static function()use(&$now){return $now;},static fn()=>true,$uuid);
 $input=unserialize(serialize($story->input));$input->job_id=21;$revision=$input->revision;
 $db->insert($prefix.'jobs',['id'=>21,'job_key'=>hash('sha256','story-retry'),'topic_id'=>hash('sha256','story-retry-topic'),'source_hash'=>hash('sha256','story-retry-source'),'brief'=>'{}','template'=>'news','status'=>'queued','is_test'=>0,'attempts'=>3,'last_error'=>'c2_needs_human_review','revision'=>$revision,'created'=>$now,'updated'=>$now]);
 $storyStore->freeze(21,$input,hash('sha256','story-retry-brief'),'fixture',true);$db->update($prefix.'c2_jobs',['blocked'=>'LEASE_EXPIRED'],['job_id'=>21]);
 for($n=1;$n<=3;$n++){$db->insert($prefix.'c2_attempts',['lease_id'=>$uuid(),'job_id'=>21,'snapshot_revision'=>$revision,'attempt'=>$n,'worker_id'=>'story-retry-worker','started'=>$now-1000+$n,'closed'=>$now-500+$n,'outcome'=>'LEASE_EXPIRED']);}
 $doc=CDCA_C2_JSON::canonical($story->result->document);$db->insert($prefix.'versions',['job_id'=>21,'version'=>1,'submission'=>hash('sha256','story-retry-v1'),'document_hash'=>hash('sha256',$doc),'document'=>$doc,'quality'=>'{}','is_mock'=>0,'created'=>$now-2000]);
 $snapshots=state(['versions','c2_snapshots','c2_attempts','c2_control']);cdca_retry_admin_submit(post(21,$revision),$storyStore);
 ck('story24-reset-preserves-document5-and-freeze',state(['versions','c2_snapshots','c2_attempts','c2_control'])===$snapshots);
 $storyKey=$uuid();$storyStore->operatorIssue('story-retry-worker',$storyKey,hash('sha256',str_repeat('b',64)),'fixture');$key24=$db->get_row($db->prepare("SELECT * FROM {$prefix}c2_keys WHERE key_id=%s",$storyKey),ARRAY_A);
 $claim24=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.3/example.explained-cycle.json'))->claim;
 $claim24->schema='cyberdat-content-claim-request/2.4';$claim24->protocol='2.4';$claim24->claim_id=$uuid();$claim24->request_id=$uuid();$claim24->capabilities->protocols=['2.4'];$claim24->capabilities->facts_policies=['c2-facts/12'];$claim24->capabilities->document_revisions=['5'];
 $out24=$storyStore->tx(fn()=>$storyStore->claimV2('story-retry-worker',$claim24,$key24));
 ck('story24-claim-accepts-preserved-input',$out24->job->input->job_id===21&&$out24->job->lease->attempt===1&&$out24->job->input->evidence_snapshot->facts_policy==='c2-facts/12');
 echo json_encode(['pass'=>count($checks),'total'=>count($checks),'checks'=>$checks],JSON_PRETTY_PRINT|JSON_UNESCAPED_UNICODE),"\n";
}finally{foreach(array_reverse($tables) as $t){$db->query('DROP TABLE IF EXISTS '.$prefix.$t);}}
