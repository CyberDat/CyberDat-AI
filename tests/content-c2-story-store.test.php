<?php
declare(strict_types=1);
define('ABSPATH','/isolated-content-c2/');define('ARRAY_A','ARRAY_A');define('CDCA_C2_ISOLATED_TEST',true);
require __DIR__.'/lib/content-c2-isolated-db.php';$p=__DIR__.'/../wp-content/plugins/cyberdat-content';require $p.'/includes/contracts.php';require $p.'/includes/evidence.php';function cdca_job_brief($j){return json_decode($j['brief'],true);}require $p.'/includes/store.php';
foreach(['error','json','unicode','schema','facts','config','snapshot','vendor','vendor-http','article-context','context31','article31','input31','image','story','editorial-data','story-input','result','store','api'] as $m){require_once $p.'/includes/c2/'.$m.'.php';}
$f=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.4/example.story.json'));$old=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.3/example.explained-cycle.json'));$now=strtotime($f->result->provenance->completed_at);$db=new C2_Test_DB();$prefix='c2story_';$counter=1000;$uuid=static function()use(&$counter){return '00000000-0000-4000-8000-'.str_pad((string)++$counter,12,'0',STR_PAD_LEFT);};
$cfg=new CDCA_C2_Config(['enabled'=>true,'origin'=>'https://staging.cyberdat.eu','basic_user'=>'c2-fixture-basic','lease_secret'=>str_repeat('0',64),'models'=>array_map(fn($m)=>(array)$m,$f->input->generation->allowed_models)]);$schema=CDCA_C2_Schema::story();$facts=new CDCA_C2_Facts($schema->caps());$s=new CDCA_C2_Store($cfg,$schema,$facts,$db,$prefix,static function()use(&$now){return $now;},static fn()=>true,$uuid);$api=new CDCA_C2_API($s);
$tables=['jobs','versions','events','agents','c2_workers','c2_keys','c2_control','c2_jobs','c2_snapshots','c2_attempts','c2_receipts','c2_variants'];foreach($tables as $t){$db->query('DROP TABLE IF EXISTS '.$prefix.$t);}foreach(array_merge(CDCA_Store::schemas($prefix,$db->get_charset_collate()),CDCA_C2_Store::c2Schemas($prefix,$db->get_charset_collate())) as $ddl){if($db->query($ddl)===false){throw new RuntimeException('fixture DDL');}}$db->insert($prefix.'c2_control',['id'=>1,'mode'=>'running','revision'=>1,'updated'=>$now]);$key=$uuid();$token=hash('sha256','synthetic-story-worker');$s->operatorIssue('story-worker',$key,hash('sha256',$token),'isolated-test');$headers=['x-cyberdat-worker-id'=>'story-worker','x-cyberdat-key-id'=>$key,'x-cyberdat-worker-token'=>$token,'content-type'=>'application/json','accept'=>'application/json','accept-encoding'=>'identity','x-cyberdat-protocol'=>'2.4'];$checks=[];
function ok($id,$yes){global $checks;$checks[$id]=(bool)$yes;if(!$yes){throw new RuntimeException('FAIL '.$id);}}
function requestStory($action,$body){global $api,$headers;return $api->handle($action,CDCA_C2_JSON::canonical($body),$headers,['tls'=>true,'origin'=>'https://staging.cyberdat.eu','path'=>'/wp-json/cyberdat-content/v2/'.$action,'query'=>'','method'=>'POST','basic_user'=>'c2-fixture-basic']);}
try{
 $id=201;$input=unserialize(serialize($f->input));$input->job_id=$id;
 $db->insert($prefix.'jobs',['id'=>$id,'job_key'=>hash('sha256','story-job'),'topic_id'=>hash('sha256','story-topic'),'source_hash'=>hash('sha256','story-source'),'brief'=>'{}','template'=>'news','status'=>'queued','is_test'=>0,'revision'=>$input->revision,'created'=>$now,'updated'=>$now]);
 $s->freeze($id,$input,hash('sha256','story-brief'),'synthetic-owner',true);ok('full-story-freeze',true);
 $s->operatorMode('paused');
 $db->query("UPDATE {$prefix}jobs SET attempts=1,last_error='c2_needs_human_review' WHERE id=201");
 $db->query("UPDATE {$prefix}c2_jobs SET blocked='needs_human_review' WHERE job_id=201");
 $s->operatorRebuild($id,static function($next)use($input){
  $copy=unserialize(serialize($input));$copy->revision=$next['revision'];
  CDCA_C2_Story_Input::indexNames($copy->evidence_snapshot);
  $copy->evidence_sha256=CDCA_C2_JSON::hash($copy->evidence_snapshot);
  return ['input'=>$copy,'legacy_brief_hash'=>hash('sha256','story-brief'),'fixture'=>true];
 },'synthetic-owner');
 ok('history-and-attempts-preserved',(int)$db->get_var("SELECT COUNT(*) FROM {$prefix}c2_snapshots WHERE job_id=201")===2 && (int)$s->read(201)['attempts']===1 && $s->mode()==='paused');
 $s->operatorMode('running');
 $status=$old->status;$status->schema='cyberdat-content-status-request/2.4';$status->protocol='2.4';$status->capabilities->protocols=['2.4'];$status->capabilities->facts_policies=['c2-facts/12'];$status->capabilities->document_revisions=['5'];$r=requestStory('status',$status);if($r['status']!==200){throw new RuntimeException(json_encode($r));}ok('status-profile',$r['status']===200&&$r['body']->facts_policy==='c2-facts/12'&&$r['body']->document_revision==='5');
 $wakeRoot=sys_get_temp_dir().'/c2-wake-store-'.bin2hex(random_bytes(5));mkdir($wakeRoot,0700);$GLOBALS['cdca_wake_root']=$wakeRoot;
 $status->wake=(object)['enabled'=>true];$r=requestStory('status',$status);$wakeFile=$wakeRoot.'/state.json';ok('authenticated-status-enables-wake',$r['status']===200&&json_decode(file_get_contents($wakeFile),true)['workers'][hash('sha256','story-worker')]['enabled']);$before=file_get_contents($wakeFile);$saved=$headers['x-cyberdat-worker-token'];$headers['x-cyberdat-worker-token']='wrong';$r=requestStory('status',$status);$headers['x-cyberdat-worker-token']=$saved;ok('bad-token-cannot-enable-or-touch-wake',$r['status']===403&&file_get_contents($wakeFile)===$before);
 $status->wake=null;$r=requestStory('status',$status);ok('null-wake-rejected-before-observation',$r['body']->error->code==='INVALID_SCHEMA'&&file_get_contents($wakeFile)===$before);$status->wake=(object)['enabled'=>false];$r=requestStory('status',$status);ok('authenticated-status-disables-wake',$r['status']===200&&!json_decode(file_get_contents($wakeFile),true)['workers'][hash('sha256','story-worker')]['enabled']);unset($status->wake);
 $claim=$old->claim;$claim->schema='cyberdat-content-claim-request/2.4';$claim->protocol='2.4';$claim->claim_id=$uuid();$claim->capabilities->protocols=['2.4'];$claim->capabilities->facts_policies=['c2-facts/12'];$claim->capabilities->document_revisions=['5'];$r=requestStory('claim',$claim);if($r['status']!==200){throw new RuntimeException(json_encode($r));}$job=$r['body']->job;ok('claim-frozen-input',$job->input->job_id===$id&&$job->input->evidence_snapshot->story_support->admission->decision==='article');
 $complete=$old->complete;$complete->schema='cyberdat-content-complete-request/2.4';$complete->protocol='2.4';$complete->submission_id=$uuid();$complete->result=unserialize(serialize($f->result));$complete->result->input_sha256=$job->input_sha256;$complete->result->evidence_sha256=$job->input->evidence_sha256;$complete->identity=CDCA_C2_JSON::object(['job_id'=>$id,'lease_id'=>$job->lease->lease_id,'lease_token'=>$job->lease->lease_token,'attempt'=>$job->lease->attempt,'input_sha256'=>$job->input_sha256]);
 $cases=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.4/examples.document-cases.json'));
 $scenario=array_values(array_filter($cases->cases,fn($v)=>$v->id==='r5/scenario-070'))[0];
 $complete->result->provenance=$scenario->patches[0]->value;
 $validate=clone $complete;
 $validate->schema='cyberdat-content-validate-request/2.4';
 $validate->request_id=$uuid();
 $r=requestStory('validate',$validate);
 ok('raw-scenario-070-validate',$r['status']===200&&$r['body']->valid===true);
 $bad=unserialize(serialize($complete));$bad->result->document->what_happened[0]->text='the fixed version is 11.4.14 [1].';$r=requestStory('complete',$bad);ok('version-in-prose-422',$r['status']===422&&$r['body']->error->code==='VERSION_IN_PROSE'&&$r['body']->error->field==='/what_happened/0/text');ok('rejected-text-not-saved',(int)$db->get_var('SELECT COUNT(*) FROM '.$prefix.'versions')===0);
 $r=requestStory('complete',$complete);if($r['status']!==200){throw new RuntimeException(json_encode($r));}ok('complete-accepted',$r['body']->state==='draft_ready');ok('idempotent-complete',requestStory('complete',$complete)['body']->idempotent===true);
 $quality=json_decode($db->get_var('SELECT quality FROM '.$prefix.'versions'));ok('stored-temperature',$quality->provenance->calls[2]->parameters->temperature===0.7);ok('server-rechecked-facts',$quality->server_checks->policy==='c2-facts/12'&&$quality->server_checks->facts_valid===true);ok('no-publication',!$db->get_var("SHOW TABLES LIKE '{$prefix}posts'"));
 foreach(['approve','publish'] as $a){ok('worker-cannot-'.$a,requestStory($a,$status)['status']===403);}
 echo json_encode(['pass'=>count($checks),'total'=>count($checks),'checks'=>$checks],JSON_PRETTY_PRINT),"\n";
}finally{if(isset($wakeRoot)){foreach(glob($wakeRoot.'/{*,.*}',GLOB_BRACE) as $file){if(is_file($file)){unlink($file);}}rmdir($wakeRoot);}foreach(array_reverse($tables) as $t){$db->query('DROP TABLE IF EXISTS '.$prefix.$t);}}
