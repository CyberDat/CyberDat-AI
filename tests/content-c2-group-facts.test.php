<?php
declare(strict_types=1);
define('ABSPATH','/isolated-content-c2/');define('ARRAY_A','ARRAY_A');define('CDCA_C2_ISOLATED_TEST',true);
require __DIR__.'/lib/content-c2-isolated-db.php';$p=__DIR__.'/../wp-content/plugins/cyberdat-content';require $p.'/includes/contracts.php';require $p.'/includes/evidence.php';function cdca_job_brief($j){return json_decode($j['brief'],true);}require $p.'/includes/store.php';
foreach(['error','json','unicode','schema','facts','config','snapshot','vendor','vendor-http','article-context','context31','article31','input31','image','story','editorial-data','story-input','result','store','api'] as $m){require_once $p.'/includes/c2/'.$m.'.php';}
$f=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.5/example.group.json'));$old=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.3/example.explained-cycle.json'));$now=strtotime($f->result->provenance->completed_at);$db=new C2_Test_DB();$prefix='c2groupfacts_';$counter=1000;$uuid=static function()use(&$counter){return '00000000-0000-4000-8000-'.str_pad((string)++$counter,12,'0',STR_PAD_LEFT);};
$cfg=new CDCA_C2_Config(['enabled'=>true,'origin'=>'https://staging.cyberdat.eu','basic_user'=>'c2-fixture-basic','lease_secret'=>str_repeat('0',64),'models'=>array_map(fn($m)=>(array)$m,$f->input->generation->allowed_models)]);$schema=CDCA_C2_Schema::group();$facts=new CDCA_C2_Facts($schema->caps());$s=new CDCA_C2_Store($cfg,$schema,$facts,$db,$prefix,static function()use(&$now){return $now;},static fn()=>true,$uuid);$api=new CDCA_C2_API($s);
$tables=['jobs','versions','events','agents','c2_workers','c2_keys','c2_control','c2_jobs','c2_snapshots','c2_attempts','c2_receipts','c2_variants'];foreach($tables as $t){$db->query('DROP TABLE IF EXISTS '.$prefix.$t);}foreach(array_merge(CDCA_Store::schemas($prefix,$db->get_charset_collate()),CDCA_C2_Store::c2Schemas($prefix,$db->get_charset_collate())) as $ddl){if($db->query($ddl)===false){throw new RuntimeException('fixture DDL');}}$db->insert($prefix.'c2_control',['id'=>1,'mode'=>'running','revision'=>1,'updated'=>$now]);$key=$uuid();$token=hash('sha256','synthetic-story-worker');$s->operatorIssue('story-worker',$key,hash('sha256',$token),'isolated-test');$headers=['x-cyberdat-worker-id'=>'story-worker','x-cyberdat-key-id'=>$key,'x-cyberdat-worker-token'=>$token,'content-type'=>'application/json','accept'=>'application/json','accept-encoding'=>'identity','x-cyberdat-protocol'=>'2.5'];$checks=[];
function ok($id,$yes){global $checks;$checks[$id]=(bool)$yes;if(!$yes){throw new RuntimeException('FAIL '.$id);}}
function requestStory($action,$body){global $api,$headers;return $api->handle($action,CDCA_C2_JSON::canonical($body),$headers,['tls'=>true,'origin'=>'https://staging.cyberdat.eu','path'=>'/wp-json/cyberdat-content/v2/'.$action,'query'=>'','method'=>'POST','basic_user'=>'c2-fixture-basic']);}
try{
 $input=unserialize(serialize($f->input));$id=201;$input->job_id=$id;
 $db->insert($prefix.'jobs',['id'=>$id,'job_key'=>hash('sha256','input-job'),'topic_id'=>hash('sha256','input-topic'),'source_hash'=>hash('sha256','input-source'),'brief'=>'{}','template'=>'news','status'=>'queued','is_test'=>0,'revision'=>$input->revision,'created'=>$now,'updated'=>$now]);
 $s->freeze($id,$input,hash('sha256','input-brief'),'synthetic-owner',true);
 $beforeSnapshots=$db->get_var("SELECT input_json FROM {$prefix}c2_snapshots WHERE job_id=201");
 function takeInput($version,$extended=false){global $s,$uuid,$f,$schema,$headers;
  $r=(object)['schema'=>'cyberdat-content-claim-request/2.5','protocol'=>'2.5','request_id'=>$uuid(),'claim_id'=>$uuid(),'capabilities'=>(object)['protocols'=>['2.5'],'facts_policies'=>['c2-facts/14'],'models'=>['gemma4:31b','qwen3.8:27b'],'context_revisions'=>['c2-context/2'],'document_revisions'=>['6'],'illustrations_policies'=>['c2-illustrations/1']]];
  if($extended){$r->capabilities->extensions=['group_cve_facts'];}
  if($version!==null){$r->worker_version=$version;}
  $o=requestStory('claim',$r);if($o['status']!==200){throw new RuntimeException('claim '.json_encode($o['body']));}return $o['body']->job;
 }
 function rejectInput($job,$version,$id=null){global $uuid;
  return (object)['schema'=>'cyberdat-content-fail-request/2.5','protocol'=>'2.5','request_id'=>$uuid(),'failure_id'=>$id??$uuid(),'identity'=>(object)['job_id'=>$job->input->job_id,'lease_id'=>$job->lease->lease_id,'lease_token'=>$job->lease->lease_token,'attempt'=>$job->lease->attempt,'input_sha256'=>$job->input_sha256],'failure'=>(object)['code'=>'WORKER_INPUT_UNREADABLE','stage'=>'claim','retryable'=>false,'worker_version'=>$version]];
 }
 $job=takeInput('9097d5d',true);
 ok('negotiated-fields-present',isset($job->input->brief->per_cve_facts,$job->input->brief->group_headline_facts));
 ok('base-snapshot-unchanged',$db->get_var("SELECT input_json FROM {$prefix}c2_snapshots WHERE job_id=201")===$beforeSnapshots);
 ok('derived-hash-bound',CDCA_C2_JSON::hash($job->input)===$job->input_sha256);
 $replayVariant=$s->db->get_var("SELECT input_json FROM {$prefix}c2_variants WHERE job_id=201");ok('variant-stored-immutable',is_string($replayVariant)&&$replayVariant===CDCA_C2_JSON::canonical($job->input));
 $probe=rejectInput($job,'9097d5d');$submit=(object)['schema'=>'cyberdat-content-validate-request/2.5','protocol'=>'2.5','request_id'=>$uuid(),'submission_id'=>$uuid(),'identity'=>$probe->identity,'result'=>unserialize(serialize($f->result))];$submit->result->input_sha256=$job->input_sha256;$checked=requestStory('validate',$submit);ok('enriched-full-document-validate',$checked['status']===200);
 // Document 8, the page, goes through the same doors: its checks have a policy of their own.
 $page=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.5/example.page.json'))->group;$page->input_sha256=$job->input_sha256;$page->evidence_sha256=$job->input->evidence_sha256;$page->provenance->started_at=$page->provenance->completed_at=gmdate('Y-m-d\TH:i:s\Z',$now);
 $submit=(object)['schema'=>'cyberdat-content-validate-request/2.5','protocol'=>'2.5','request_id'=>$uuid(),'submission_id'=>$uuid(),'identity'=>$probe->identity,'result'=>$page];$checked=requestStory('validate',$submit);ok('page-document-validate',$checked['status']===200&&$checked['body']->valid===true);
 $wrong=unserialize(serialize($submit));$wrong->request_id=$uuid();$wrong->result->local_checks->policy='c2-facts/14';ok('page-document-with-the-policy-of-another',requestStory('validate',$wrong)['status']===426);
 $fail=rejectInput($job,'9097d5d');
 $vectors=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/v2.5/examples.worker-input.json'));
 foreach($vectors->cases as $v){$body=unserialize(serialize($fail));foreach($v->patch as $k=>$val){if($val===null){unset($body->failure->$k);}else{$body->failure->$k=$val;}}$valid=true;try{$schema->validate('fail.schema.json#/$defs/request',$body);}catch(CDCA_C2_Error $e){$valid=false;}ok('schema-'.$v->id,$valid===$v->valid);}
 $bad=unserialize(serialize($fail));$bad->failure->worker_version='9999999';$o=requestStory('fail',$bad);ok('version-cannot-change-after-claim',$o['status']===400&&(int)$s->read($id)['attempts']===1);
 $bad=unserialize(serialize($fail));$bad->identity->lease_token=str_repeat('1',64);ok('lease-token-still-required',requestStory('fail',$bad)['status']!==200);
 $o=requestStory('fail',$fail);ok('refund-no-quality-attempt',$o['status']===200&&$o['body']->attempts_used===0&&$o['body']->disposition==='worker_incompatible');
 ok('queued-not-review',$s->read($id)['status']==='queued'&&$s->read($id)['last_error']==='WORKER_INPUT_UNREADABLE');
 ok('replay-not-refunded-twice',requestStory('fail',$fail)['body']->idempotent===true&&(int)$s->read($id)['attempts']===0);
 $now+=61;ok('same-worker-version-input-excluded',takeInput('9097d5d',true)===null);$now+=61;ok('missing-version-cannot-bypass',takeInput(null,true)===null);
 $now+=61;$job=takeInput('9097d5e',true);ok('new-version-can-claim',$job!==null&&$job->lease->attempt===1);
 $o=requestStory('fail',rejectInput($job,'9097d5e'));ok('second-rejection-refunded',$o['body']->attempts_used===0);
 // Re-freeze by the normal operator path; never edit a frozen snapshot in place.
 $s->operatorMode('paused');$s->operatorRebuild($id,static function($next)use($input){$copy=unserialize(serialize($input));$copy->revision=$next['revision'];return ['input'=>$copy,'legacy_brief_hash'=>hash('sha256','input-brief'),'fixture'=>true];},'synthetic-owner');$s->operatorMode('running');
 $now+=61;$job=takeInput('9097d5e',true);ok('changed-input-can-claim',$job!==null&&$job->lease->attempt===1);
 $third=rejectInput($job,'9097d5e');$o=requestStory('fail',$third);ok('third-rejection-hold',$o['status']===200&&$o['body']->disposition==='hold'&&$o['body']->attempts_used===0);
 ok('hold-marker',$db->get_var("SELECT blocked FROM {$prefix}c2_jobs WHERE job_id=201")==='WORKER_INPUT_UNREADABLE_HOLD');
 $now+=61;ok('hold-blocks-even-new-version',takeInput('9097d5f',true)===null);
 ok('three-audit-records-not-replay',(int)$db->get_var("SELECT COUNT(*) FROM {$prefix}c2_receipts WHERE operation='input_reject'")===3);
 ok('three-historical-attempts-preserved',(int)$db->get_var("SELECT COUNT(*) FROM {$prefix}c2_attempts WHERE outcome='WORKER_INPUT_UNREADABLE'")===3);
 ok('original-snapshot-preserved',$db->get_var("SELECT input_json FROM {$prefix}c2_snapshots WHERE job_id=201 ORDER BY revision LIMIT 1")===$beforeSnapshots);
 $record=json_decode($db->get_var("SELECT ack FROM {$prefix}c2_receipts WHERE operation='input_reject' ORDER BY created LIMIT 1"));ok('audit-before-after',$record->before->attempts===1&&$record->after->attempts===0&&$record->worker_version==='9097d5d');
 ok('no-versions-written',(int)$db->get_var("SELECT COUNT(*) FROM {$prefix}versions")===0);ok('queue-mode-unchanged',$s->mode()==='running');
 // Old quality failures still consume the attempt and require human review.
 $copy=unserialize(serialize($input));$copy->job_id=202;
 $db->insert($prefix.'jobs',['id'=>202,'job_key'=>hash('sha256','old-quality-job'),'topic_id'=>hash('sha256','old-quality-topic'),'source_hash'=>hash('sha256','old-quality-source'),'brief'=>'{}','template'=>'news','status'=>'queued','is_test'=>0,'revision'=>$copy->revision,'created'=>$now,'updated'=>$now]);$s->freeze(202,$copy,hash('sha256','old-quality-brief'),'synthetic-owner',true);
 $now+=61;$qualityJob=takeInput('9097d5f');ok('unmarked-worker-base-brief',!isset($qualityJob->input->brief->per_cve_facts,$qualityJob->input->brief->group_headline_facts));$quality=rejectInput($qualityJob,'9097d5f');unset($quality->failure->worker_version);$quality->failure->code='LOCAL_SCHEMA_FAILED';$quality->failure->stage='verify';$q=requestStory('fail',$quality);
 ok('existing-local-schema-still-spent',$q['status']===200&&$q['body']->attempts_used===1&&$q['body']->disposition==='needs_human_review');
 // HOLD never clears itself at the day boundary. Only an explicit operator rebuild may release it.
 $now+=86401;ok('day-boundary-does-not-release-hold',takeInput('9097d60',true)===null);
 $s->operatorMode('paused');$s->operatorRebuild($id,static function($next)use($input){$copy=unserialize(serialize($input));$copy->revision=$next['revision'];return ['input'=>$copy,'legacy_brief_hash'=>hash('sha256','input-brief'),'fixture'=>true];},'synthetic-owner-reviewed-hold');$s->operatorMode('running');
 $now+=61;$job=takeInput('9097d60',true);$o=requestStory('fail',rejectInput($job,'9097d60'));ok('rolling-day-excludes-old-rejections',$o['status']===200&&$o['body']->disposition==='worker_incompatible'&&$o['body']->attempts_used===0);
 // A damaged stored input is set aside for a person with the first claim that meets it; the job behind it comes with the next one.
 foreach([301,302] as $n){$copy=unserialize(serialize($input));$copy->job_id=$n;$db->insert($prefix.'jobs',['id'=>$n,'job_key'=>hash('sha256','damaged-'.$n),'topic_id'=>hash('sha256','damaged-topic-'.$n),'source_hash'=>hash('sha256','damaged-source-'.$n),'brief'=>'{}','template'=>'news','status'=>'queued','is_test'=>0,'revision'=>$copy->revision,'created'=>$now-900+$n,'updated'=>$now]);$s->freeze($n,$copy,hash('sha256','damaged-brief-'.$n),'synthetic-owner',true);}
 $db->query("UPDATE {$prefix}c2_snapshots SET input_json=REPLACE(input_json,'\"evidence_snapshot\"','\"evidence_snapshut\"') WHERE job_id=301");
 $now+=61;$refused='';try{takeInput('9097d60',true);}catch(RuntimeException $e){$refused=$e->getMessage();}
 ok('damaged-input-is-refused-once',str_contains($refused,'INPUT_CHANGED')&&$db->get_var("SELECT blocked FROM {$prefix}c2_jobs WHERE job_id=301")==='INPUT_CHANGED'&&$s->read(301)['last_error']==='c2_needs_human_review'&&(int)$s->read(301)['attempts']===0);
 $now+=61;$job=takeInput('9097d60',true);ok('the-job-behind-it-comes-next',$job!==null&&$job->input->job_id===302);
 echo json_encode(['pass'=>count($checks),'total'=>count($checks),'checks'=>$checks]),"\n";
}finally{if(isset($wakeRoot)){foreach(glob($wakeRoot.'/{*,.*}',GLOB_BRACE) as $file){if(is_file($file)){unlink($file);}}rmdir($wakeRoot);}foreach(array_reverse($tables) as $t){$db->query('DROP TABLE IF EXISTS '.$prefix.$t);}}
