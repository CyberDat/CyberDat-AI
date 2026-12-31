<?php
declare(strict_types=1);
define('ABSPATH','/isolated-content-c2/');define('ARRAY_A','ARRAY_A');define('CDCA_C2_ISOLATED_TEST',true);
require __DIR__.'/lib/content-c2-isolated-db.php';
$p=__DIR__.'/../wp-content/plugins/cyberdat-content';
require $p.'/includes/contracts.php';require $p.'/includes/evidence.php';
function cdca_job_brief($j){return json_decode($j['brief'],true,32,JSON_THROW_ON_ERROR);}require $p.'/includes/store.php';
foreach(['error','json','unicode','schema','facts','config','snapshot','result','store','api'] as $m){require $p.'/includes/c2/'.$m.'.php';}
$cycle=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/examples.cycle.json'));
$GLOBALS['vendor_commit_calls']=[];$GLOBALS['vendor_commit_throw']=false;function cdca_cover_register_frozen_vendor(stdClass $in){global $db;$GLOBALS['vendor_commit_calls'][]=['job'=>$in->job_id,'in_transaction'=>(int)$db->get_var('SELECT @@in_transaction')];if($GLOBALS['vendor_commit_throw']){throw new RuntimeException('fixture registration failure');}}
$db=new C2_Test_DB();$prefix='c2fixture_';$now=strtotime('2026-11-28T15:00:45Z');$uuidCounter=1000;
$uuid=static function()use(&$uuidCounter){return '00000000-0000-4000-8000-'.str_pad((string)++$uuidCounter,12,'0',STR_PAD_LEFT);};
$cfg=new CDCA_C2_Config(['enabled'=>true,'origin'=>'https://staging.cyberdat.eu','basic_user'=>'c2-fixture-basic','lease_secret'=>str_repeat('0',64),'models'=>array_map(fn($m)=>(array)$m,$cycle->claim_response->job->input->generation->allowed_models)]);
$schema=new CDCA_C2_Schema();$facts=new CDCA_C2_Facts($schema->caps());$current=true;
$s=new CDCA_C2_Store($cfg,$schema,$facts,$db,$prefix,static function()use(&$now){return $now;},static function($job)use(&$current){return $current instanceof Closure?$current($job):$current;},$uuid);$api=new CDCA_C2_API($s);
$tables=['jobs','versions','events','agents','c2_workers','c2_keys','c2_control','c2_jobs','c2_snapshots','c2_attempts','c2_receipts','c2_variants'];
foreach($tables as $t){$db->query('DROP TABLE IF EXISTS '.$prefix.$t);}
foreach(array_merge(CDCA_Store::schemas($prefix,$db->get_charset_collate()),CDCA_C2_Store::c2Schemas($prefix,$db->get_charset_collate())) as $ddl){if($db->query($ddl)===false){throw new RuntimeException('Test schema setup failed.');}}
$db->insert($prefix.'c2_control',['id'=>1,'mode'=>'running','revision'=>1,'updated'=>$now]);
$key=$uuid();$token=str_repeat('a',64);$s->operatorIssue('test-worker',$key,hash('sha256',$token),'isolated-test');
$headers=['x-cyberdat-worker-id'=>'test-worker','x-cyberdat-key-id'=>$key,'x-cyberdat-worker-token'=>$token,'content-type'=>'application/json; charset=utf-8','accept'=>'application/json','accept-encoding'=>'identity','content-encoding'=>'','x-cyberdat-protocol'=>'2.1'];
$rows=[];
function check($name,$ok){global $rows;$rows[]=['id'=>$name,'pass'=>(bool)$ok];if(!$ok){throw new RuntimeException('FAIL '.$name);}}
function cp($v){return unserialize(serialize($v));}
function callC2($action,$body,?array $h=null,array $transport=[]){global $api,$headers;return $api->handle($action,is_string($body)?$body:CDCA_C2_JSON::canonical($body),$h??$headers,array_merge(['tls'=>true,'origin'=>'https://staging.cyberdat.eu','path'=>'/wp-json/cyberdat-content/v2/'.$action,'query'=>'','method'=>'POST','basic_user'=>'c2-fixture-basic'],$transport));}
function code($out){return $out['body']->error->code??null;}
function freshWindow(){global $now;$now+=61;}
function addJob(?callable $mutate=null){global $db,$prefix,$now,$s,$cycle; $input=cp($cycle->claim_response->job->input);$id=1+(int)$db->get_var('SELECT MAX(id) FROM '.$prefix.'jobs');$input->job_id=$id;if($mutate){$mutate($input);$input->evidence_sha256=CDCA_C2_JSON::hash($input->evidence_snapshot);}
 $db->insert($prefix.'jobs',['id'=>$id,'job_key'=>hash('sha256','job-'.$id),'topic_id'=>hash('sha256','topic-'.$id),'source_hash'=>hash('sha256','source-'.$id),'brief'=>'{}','template'=>'news','status'=>'queued','is_test'=>0,'created'=>$now,'updated'=>$now]);$s->freeze($id,$input,hash('sha256','legacy-'.$id),'fixture',true);return $id;}
function claim(){global $cycle,$uuid;$r=cp($cycle->claim);$r->claim_id=$uuid();$r->request_id=$uuid();return [$r,callC2('claim',$r)];}
function identity($job){return CDCA_C2_JSON::object(['job_id'=>$job->input->job_id,'lease_id'=>$job->lease->lease_id,'lease_token'=>$job->lease->lease_token,'attempt'=>$job->lease->attempt,'input_sha256'=>$job->input_sha256]);}
function completeRequest($job){global $cycle,$uuid,$now;$r=cp($cycle->complete);$r->request_id=$uuid();$r->submission_id=$uuid();$r->identity=identity($job);$r->result->input_sha256=$job->input_sha256;$r->result->evidence_sha256=$job->input->evidence_sha256;$r->result->provenance->completed_at=gmdate('Y-m-d\TH:i:s\Z',$now);$r->result->provenance->started_at=gmdate('Y-m-d\TH:i:s\Z',$now-45);return $r;}
try{
 $status=callC2('status',$cycle->status);check('status-valid',$status['status']===200);$schema->validate('status.schema.json#/$defs/response',$status['body']);
 foreach(['approve','publish'] as $a){$r=callC2($a,$cycle->status);check('worker-no-'.$a,$r['status']===403);}
 check('wrong-basic',callC2('status',$cycle->status,null,['basic_user'=>'admin'])['status']===401);
 check('http-denied',callC2('status',$cycle->status,null,['tls'=>false])['status']===403);
 check('alternate-path',callC2('status',$cycle->status,null,['path'=>'/wp-json/cyberdat-content/v2/status/'])['status']===403);
 check('query-denied',callC2('status',$cycle->status,null,['query'=>'x=1'])['status']===403);
 check('method',callC2('status',$cycle->status,null,['method'=>'GET'])['status']===405);
 $h=$headers;$h['x-cyberdat-protocol']='1.0';check('protocol',code(callC2('status',$cycle->status,$h))==='UNSUPPORTED_PROTOCOL');
 $r=cp($cycle->status);$r->capabilities->facts_policies=['c2-facts/1'];check('facts-policy',code(callC2('status',$r))==='UNSUPPORTED_PROTOCOL');
 $r=cp($cycle->status);$r->capabilities->facts_policies=['c2-facts/2'];check('facts2-peer-rejected',code(callC2('status',$r))==='UNSUPPORTED_PROTOCOL');
 check('json-invalid',code(callC2('status','{"bad":'))==='INVALID_JSON');check('size-before-parse',code(callC2('status',str_repeat('x',65001)))==='REQUEST_TOO_LARGE');
 $r=cp($cycle->status);$r->raw_response='forbidden';check('unknown-field',code(callC2('status',$r))==='INVALID_SCHEMA');freshWindow();
 $GLOBALS['vendor_commit_throw']=true;$previousLog=ini_get('error_log');$registrationLog=tempnam(sys_get_temp_dir(),'c2-registry-');ini_set('error_log',$registrationLog);$id=addJob();[$claimRequest,$o]=claim();ini_set('error_log',$previousLog);unlink($registrationLog);$GLOBALS['vendor_commit_throw']=false;check('pending-vendor-registration-after-commit-only',count($GLOBALS['vendor_commit_calls'])>=2&&!array_filter($GLOBALS['vendor_commit_calls'],static fn($r)=>$r['in_transaction']!==0));check('vendor-registration-failure-does-not-undo-freeze-or-claim',$o['status']===200&&$s->read($id)['status']==='processing');check('claim-lease',$o['status']===200&&$o['body']->job->input->job_id===$id);$job=$o['body']->job;
 check('lease-180',strtotime($job->lease->expires_at)===$now+180&&strtotime($job->lease->attempt_deadline)===$now+900);
 $replay=callC2('claim',$claimRequest);check('claim-replay',CDCA_C2_JSON::canonical($replay['body']->job)===CDCA_C2_JSON::canonical($job));
 $changed=cp($claimRequest);$changed->capabilities->models=['gemma4:31b'];check('claim-changed-conflict',code(callC2('claim',$changed))==='IDEMPOTENCY_CONFLICT');
 check('one-active-per-worker',code(claim()[1])==='ACTIVE_JOB_EXISTS');
 $unknown=cp($cycle->heartbeat);$unknown->identity=identity($job);$unknown->identity->job_id=999999;$unknown->request_id=$uuid();check('unknown-job-is-state-conflict',code(callC2('heartbeat',$unknown))==='STALE_LEASE');
 $hb=cp($cycle->heartbeat);$hb->identity=identity($job);$hb->request_id=$uuid();$now+=45;$o=callC2('heartbeat',$hb);check('heartbeat-extends',strtotime($o['body']->expires_at)===$now+180);$first=$o['body']->expires_at;
 $now+=10;$o=callC2('heartbeat',$hb);check('heartbeat-replay-no-extension',$o['body']->expires_at===$first);
 $bad=completeRequest($job);$bad->result->document->summary='There are 987654 deployments.';$before=(int)$db->get_var("SELECT COUNT(*) FROM {$prefix}versions");$writes=count($db->writes);$o=callC2('complete',$bad);
 check('422-independent-facts',code($o)==='FACT_NOT_IN_EVIDENCE'&&$o['status']===422);
 $credential=completeRequest($job);$credential->result->provenance->worker_version=$job->lease->lease_token;check('lease-secret-in-result',code(callC2('complete',$credential))==='CREDENTIAL_LIKE_TEXT');
 check('rejected-not-stored',(int)$db->get_var("SELECT COUNT(*) FROM {$prefix}versions")===$before&&!str_contains(json_encode(array_slice($db->writes,$writes)),'987654')&&$s->read($id)['status']==='processing');
 $r=completeRequest($job);$o=callC2('complete',$r);check('complete-valid',$o['status']===200&&$o['body']->version===1&&$s->read($id)['status']==='draft_ready');
 $s->write($id,['status'=>'in_review']);$now+=200;$o=callC2('complete',$r);check('complete-durable-after-expiry-review',$o['status']===200&&$o['body']->idempotent===true&&$s->read($id)['status']==='in_review');
 $r->result->document->summary='Different text.';check('complete-id-conflict',code(callC2('complete',$r))==='IDEMPOTENCY_CONFLICT');
 $stored=$db->get_row("SELECT * FROM {$prefix}versions WHERE job_id=$id");check('accepted-provenance-only',!(int)$stored['is_mock']&&isset(json_decode($stored['quality'])->provenance)&&!str_contains($stored['quality'],'raw_response'));
 check('claim-id-after-complete',code(callC2('claim',$claimRequest))==='STALE_LEASE');freshWindow();
 $id2=addJob();$s->operatorMode('paused');check('pause-no-claim',claim()[1]['body']->job===null);$s->operatorMode('running');[, $o]=claim();$job=$o['body']->job;
 $s->operatorMode('draining');$hb->identity=identity($job);$hb->request_id=$uuid();$o=callC2('heartbeat',$hb);check('drain-active-heartbeat',$o['status']===200&&$o['body']->control->stop_after_current===true);
 $fail=cp($cycle->complete); // Exact fail envelope, independent of any model text.
 $fail=CDCA_C2_JSON::object(['schema'=>'cyberdat-content-fail-request/2.1','protocol'=>'2.1','request_id'=>$uuid(),'failure_id'=>$uuid(),'identity'=>identity($job),'failure'=>['code'=>'MODEL_TIMEOUT','stage'=>'draft','retryable'=>true]]);
 $o=callC2('fail',$fail);check('failure-retry',$o['status']===200&&$o['body']->disposition==='retry_scheduled'&&strtotime($o['body']->next_attempt_at)===$now+120);
 $o=callC2('fail',$fail);check('fail-idempotency',$o['status']===200&&$o['body']->idempotent===true);
 check('drain-idle-stops',claim()[1]['body']->control->stop_after_current===true);$s->operatorMode('running');check('retry-delay',claim()[1]['body']->job===null);
 $now+=121;[, $o]=claim();$job=$o['body']->job;check('retry-attempt2',$job->lease->attempt===2);
 $now+=180;check('expired-heartbeat',code(callC2('heartbeat',CDCA_C2_JSON::object(array_merge((array)$hb,['request_id'=>$uuid(),'identity'=>identity($job)]))))==='STALE_LEASE');
 (new CDCA_Store($db,$prefix,static function()use(&$now){return $now;}))->recover();check('v1-recovery-does-not-touch-C2',$s->read($id2)['status']==='processing');
 claim();check('expiry-recovery',$s->read($id2)['status']==='queued'&&(int)$s->read($id2)['next_attempt']===$now+240);
 $now+=241;[, $o]=claim();$job=$o['body']->job;check('attempt3',$job->lease->attempt===3);$fail->identity=identity($job);$fail->failure_id=$uuid();$fail->request_id=$uuid();$o=callC2('fail',$fail);
 check('exhausted-review',$o['status']===200&&$o['body']->disposition==='needs_human_review'&&$o['body']->attempts_used===3&&$o['body']->next_attempt_at===null);
 $now+=10000;check('no-infinite-retry',claim()[1]['body']->job===null);freshWindow();
 $id3=addJob();[, $o]=claim();$job=$o['body']->job;$hb->identity=identity($job);$hb->request_id=$uuid();
 for($i=1;$i<=5;$i++){$now+=150;$hb->request_id=$uuid();$o=callC2('heartbeat',$hb);check('bounded-heartbeat-'.$i,$o['status']===200&&strtotime($o['body']->expires_at)<=strtotime($job->lease->attempt_deadline));}
 $now+=150;$hb->request_id=$uuid();check('deadline-900',code(callC2('heartbeat',$hb))==='STALE_LEASE');claim();freshWindow();
 $id4=addJob();[, $o]=claim();$job=$o['body']->job;$r=completeRequest($job);$db->breakOn="INSERT INTO `{$prefix}events`";$o=callC2('complete',$r);
 check('db-rollback-no-ack',$o['status']===503&&$s->read($id4)['status']==='processing'&&(int)$db->get_var("SELECT COUNT(*) FROM {$prefix}versions WHERE job_id=$id4")===0);
 $o=callC2('complete',$r);check('retry-after-db-rollback',$o['status']===200&&$o['body']->version===1);
 $id5=addJob();$current=false;$o=claim()[1];check('source-change-set-aside',$o['status']===200&&$o['body']->job===null&&$db->get_var("SELECT blocked FROM {$prefix}c2_jobs WHERE job_id=$id5")==='INPUT_CHANGED'&&$s->read($id5)['status']==='queued'&&(int)$s->read($id5)['attempts']===0);$current=true;check('changed-source-not-silently-requeued',claim()[1]['body']->job===null);
 $db->query("UPDATE {$prefix}jobs SET next_attempt=9999999999 WHERE status='queued'");freshWindow();
 // Owner 31.12: what the record in Research says today beside the frozen material. A finished article is taken unless there is a reason to refuse it.
 freshWindow();$idT=addJob();$current='technical';[, $o]=claim();check('technical-change-is-given-out',$o['status']===200&&$o['body']->job->input->job_id===$idT);$r=completeRequest($o['body']->job);$current='changed';$o=callC2('complete',$r);check('changed-while-writing-is-accepted',$o['status']===200&&$o['body']->version===1&&$s->read($idT)['status']==='draft_ready');
 freshWindow();$current=true;$idR=addJob();[, $o]=claim();$r=completeRequest($o['body']->job);$current='refused';check('refused-while-writing-is-not',code(callC2('complete',$r))==='INPUT_CHANGED'&&(int)$db->get_var("SELECT COUNT(*) FROM {$prefix}versions WHERE job_id=$idR")===0);$current=true;check('accepted-when-the-reason-is-gone',callC2('complete',$r)['status']===200);
 freshWindow();$idH=addJob();$idN=addJob();$current=static fn($j)=>(int)$j['id']===$idH?'changed':'same';[, $o]=claim();check('changed-one-does-not-hold-the-next',$o['status']===200&&$o['body']->job->input->job_id===$idN&&$db->get_var("SELECT blocked FROM {$prefix}c2_jobs WHERE job_id=$idH")==='INPUT_CHANGED'&&(int)$s->read($idH)['attempts']===0);callC2('complete',completeRequest($o['body']->job));$current=true;freshWindow();
 $guardJob=addJob();$reads=0;$guardStore=new CDCA_C2_Store($cfg,$schema,$facts,$db,$prefix,static function()use(&$now){return $now;},static function($j)use(&$reads,$guardJob){return (int)$j['id']!==$guardJob||++$reads<2;},$uuid);$guardApi=new CDCA_C2_API($guardStore);$guardRequest=cp($cycle->claim);$guardRequest->claim_id=$uuid();$o=$guardApi->handle('claim',CDCA_C2_JSON::canonical($guardRequest),$headers,['tls'=>true,'origin'=>'https://staging.cyberdat.eu','path'=>'/wp-json/cyberdat-content/v2/claim','query'=>'','method'=>'POST','basic_user'=>'c2-fixture-basic']);
 check('source-rechecked-before-commit',code($o)==='INPUT_CHANGED'&&$s->read($guardJob)['status']==='queued'&&(int)$s->read($guardJob)['attempts']===0);$s->write($guardJob,['next_attempt'=>9999999999]);
 $corrupt=addJob();$immutable=$db->get_row("SELECT input_json FROM {$prefix}c2_snapshots WHERE job_id=$corrupt");$changedInput=json_decode($immutable['input_json']);$changedInput->brief->subject='Changed snapshot';$db->update($prefix.'c2_snapshots',['input_json'=>CDCA_C2_JSON::canonical($changedInput)],['job_id'=>$corrupt]);
 check('immutable-input-hash-rechecked',code(claim()[1])==='INPUT_CHANGED'&&(int)$s->read($corrupt)['attempts']===0);
 $oversize=addJob(static function($input){for($i=2;$i<=25;$i++){$input->evidence_snapshot->sources[0]->fragments[]=CDCA_C2_JSON::object(['id'=>'E'.$i,'text'=>str_repeat('a',12000),'kind'=>'source_claim','locator'=>'synthetic','verification'=>'unverified']);}});$other=addJob();
 check('oversize-no-attempt',code(claim()[1])==='JOB_TOO_LARGE'&&(int)$s->read($oversize)['attempts']===0);
 [, $o]=claim();check('oversize-not-starving-other',$o['body']->job->input->job_id===$other);$job=$o['body']->job;callC2('complete',completeRequest($job));
 $cancel=addJob();[, $o]=claim();$fail->identity=identity($o['body']->job);$fail->failure_id=$uuid();$fail->request_id=$uuid();$fail->failure->code='CANCELLED';$fail->failure->retryable=true;$o=callC2('fail',$fail);
 check('server-decides-nonretryable',$o['body']->disposition==='needs_human_review'&&$o['body']->attempts_used===1);
 $full=addJob();[, $o]=claim();$fail->identity=identity($o['body']->job);$fail->failure_id=$uuid();$fail->request_id=$uuid();$fail->failure->code='LOCAL_STORAGE_FULL';$o=callC2('fail',$fail);
 check('local-storage-blocks-worker',code(claim()[1])==='CAPACITY_UNAVAILABLE');check('blocked-worker-status-still-works',callC2('status',$cycle->status)['status']===200);$s->operatorUnblock('test-worker');check('operator-storage-unblock',claim()[1]['body']->job===null);freshWindow();

 // The isolation flag alone must not bypass private audit/source checks.
 $db->query("UPDATE {$prefix}jobs SET next_attempt=9999999999 WHERE status='queued'");
 $realId=1+(int)$db->get_var('SELECT MAX(id) FROM '.$prefix.'jobs');$real=cp($cycle->claim_response->job->input);$real->job_id=$realId;
 $legacy=['schema'=>'cyberdat-content-brief/2','synthetic_source'=>'kept original'];$manifest=['policy'=>'c2-evidence-scope/1','original_sha256'=>hash('sha256',cdca_json($legacy)),'selected'=>[],'excluded'=>[]];$audit=['manifest'=>$manifest,'original_input_json'=>cdca_json($legacy)];
 $real->evidence_snapshot->sources[0]->url='https://nvd.nist.gov/vuln/detail/CVE-2026-12345';$real->evidence_snapshot->scope->audit_sha256=CDCA_C2_JSON::hash(CDCA_C2_JSON::object($manifest));$real->evidence_sha256=CDCA_C2_JSON::hash($real->evidence_snapshot);
 $db->insert($prefix.'jobs',['id'=>$realId,'job_key'=>hash('sha256','actual-path-'.$realId),'topic_id'=>hash('sha256','actual-topic-'.$realId),'source_hash'=>hash('sha256','actual-source-'.$realId),'brief'=>cdca_json($legacy),'template'=>'news','status'=>'queued','is_test'=>0,'created'=>$now,'updated'=>$now]);
 $db->breakOn="INSERT INTO `{$prefix}events`";$failed=false;try{$s->freeze($realId,$real,cdca_hash($legacy),'fixture-real-path',false,$audit);}catch(Throwable $e){$failed=true;}
 check('scope-audit-freeze-rollback',$failed&&(int)$db->get_var("SELECT COUNT(*) FROM {$prefix}c2_snapshots WHERE job_id=$realId")===0&&(int)$db->get_var("SELECT COUNT(*) FROM {$prefix}c2_jobs WHERE job_id=$realId")===0&&(int)$s->read($realId)['attempts']===0);
 $s->freeze($realId,$real,cdca_hash($legacy),'fixture-real-path',false,$audit);$frozen=$db->get_row("SELECT * FROM {$prefix}c2_snapshots WHERE job_id=$realId");$saved=json_decode($frozen['legacy_brief'],true);
 check('scope-audit-private-persisted',isset($saved['c2_scope_audit'])&&!isset($saved['__c2_isolated_fixture'])&&!str_contains($frozen['input_json'],'synthetic_source'));
 $s->freeze($realId,$real,cdca_hash($legacy),'fixture-real-path',false,$audit);check('scope-freeze-idempotent',(int)$db->get_var("SELECT COUNT(*) FROM {$prefix}c2_snapshots WHERE job_id=$realId")===1);
 $saved['c2_scope_audit']['manifest']['excluded'][]=['reason'=>'synthetic tamper'];$db->update($prefix.'c2_snapshots',['legacy_brief'=>cdca_json($saved)],['job_id'=>$realId]);
 freshWindow();check('scope-audit-tamper-before-lease',code(claim()[1])==='INPUT_CHANGED'&&(int)$s->read($realId)['attempts']===0);
 $db->update($prefix.'c2_snapshots',['legacy_brief'=>$frozen['legacy_brief']],['job_id'=>$realId]);$db->update($prefix.'c2_jobs',['blocked'=>''],['job_id'=>$realId]);
 [, $o]=claim();check('scope-audit-real-path-claim',$o['status']===200&&$o['body']->job->input->job_id===$realId);$realJob=$o['body']->job;
 $fail->identity=identity($realJob);$fail->failure_id=$uuid();$fail->request_id=$uuid();$fail->failure->code='CANCELLED';callC2('fail',$fail);
 check('scope-historical-snapshot-immutable',$db->get_row("SELECT input_json,legacy_brief FROM {$prefix}c2_snapshots WHERE job_id=$realId")===['input_json'=>$frozen['input_json'],'legacy_brief'=>$frozen['legacy_brief']]);
 freshWindow();
 for($i=0;$i<20;$i++){$o=callC2('status',$cycle->status);check('rate-admission-'.$i,$o['status']===200);}$o=callC2('status',$cycle->status);check('rate21',$o['status']===429&&$o['headers']['Retry-After']==='60');
 freshWindow();for($i=0;$i<20;$i++){callC2('status','{');}check('invalid-json-counted',callC2('status',$cycle->status)['status']===429);freshWindow();
 $newKey=$uuid();$s->operatorIssue('test-worker',$newKey,hash('sha256',str_repeat('b',64)),'fixture');$keys=$db->get_results("SELECT * FROM {$prefix}c2_keys ORDER BY issued_at,key_id");check('rotation-24h',(int)$db->get_var($db->prepare("SELECT expires_at FROM {$prefix}c2_keys WHERE key_id=%s",$key))===$now+86400);
 check('new-key90d',(int)$db->get_var($db->prepare("SELECT expires_at FROM {$prefix}c2_keys WHERE key_id=%s",$newKey))===$now+90*86400);
 $s->operatorRevoke('test-worker',$key);check('revoke-immediate',code(callC2('status',$cycle->status))==='KEY_REVOKED');
 $headers['x-cyberdat-key-id']=$newKey;$headers['x-cyberdat-worker-token']=str_repeat('b',64);check('replacement-works',callC2('status',$cycle->status)['status']===200);
 $db->query($db->prepare("UPDATE {$prefix}c2_keys SET expires_at=%d WHERE key_id=%s",$now+899,$newKey));check('expiring-no-claim',code(claim()[1])==='KEY_EXPIRING');check('expiring-status-allowed',callC2('status',$cycle->status)['status']===200);
 $now+=900;check('expiry-hard',code(callC2('status',$cycle->status))==='KEY_EXPIRED');
 check('verifiers-only',!str_contains(json_encode($db->get_results("SELECT * FROM {$prefix}c2_keys")),$token));
 $schema->validate('error.schema.json',$o['body']);check('errors-have-safe-envelope',true);
}finally{
 echo json_encode(['total'=>count($rows),'pass'=>count(array_filter($rows,fn($r)=>$r['pass'])),'checks'=>$rows],JSON_PRETTY_PRINT)."\n";
}
