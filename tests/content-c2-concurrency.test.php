<?php
/** Real competing PHP processes and InnoDB row locks; only the disposable test database. */
declare(strict_types=1);
define('ABSPATH','/isolated-content-c2/');define('ARRAY_A','ARRAY_A');define('CDCA_C2_ISOLATED_TEST',true);
require __DIR__.'/lib/content-c2-isolated-db.php';$plugin=__DIR__.'/../wp-content/plugins/cyberdat-content';
require $plugin.'/includes/contracts.php';require $plugin.'/includes/store.php';
foreach(['error','json','unicode','schema','facts','config','snapshot','result','store'] as $m){require $plugin.'/includes/c2/'.$m.'.php';}
$cycle=json_decode(file_get_contents(__DIR__.'/../schemas/content-agent-c2/examples.cycle.json'));$now=strtotime('2026-11-28T15:00:45Z');$p='c2race_';$db=new C2_Test_DB();
$config=new CDCA_C2_Config(['enabled'=>true,'origin'=>'https://staging.cyberdat.eu','basic_user'=>'fixture','lease_secret'=>str_repeat('0',64),'models'=>array_map(fn($m)=>(array)$m,$cycle->claim_response->job->input->generation->allowed_models)]);
$schema=new CDCA_C2_Schema();$counter=200;$uuid=static function()use(&$counter){return '00000000-0000-4000-8000-'.str_pad((string)++$counter,12,'0',STR_PAD_LEFT);};
$s=new CDCA_C2_Store($config,$schema,new CDCA_C2_Facts($schema->caps()),$db,$p,fn()=>$now,fn()=>true,$uuid);$key='00000000-0000-4000-8000-000000000001';$token=str_repeat('c',64);
function awaitMarker(string $path): void {for($i=0;$i<500;$i++){if(is_file($path)){return;}usleep(10000);}throw new RuntimeException('Test barrier timed out.');}
function spawnChild(string $role,string $dir): array {$pipes=[];$proc=proc_open([PHP_BINARY,__FILE__,$role,$dir],[1=>['pipe','w'],2=>['pipe','w']],$pipes);if(!is_resource($proc)){throw new RuntimeException('Child not started.');}return [$proc,$pipes];}
function finishChild(array $child): array {[$proc,$pipes]=$child;$out=stream_get_contents($pipes[1]);$err=stream_get_contents($pipes[2]);fclose($pipes[1]);fclose($pipes[2]);$status=proc_close($proc);if($status!==0||$err!==''){throw new RuntimeException('Child process failed.');}return json_decode($out,true,32,JSON_THROW_ON_ERROR);}
function setupRace(): void {global $db,$p,$s,$key,$token,$now,$cycle;
 foreach(['jobs','versions','events','agents','c2_workers','c2_keys','c2_control','c2_jobs','c2_snapshots','c2_attempts','c2_receipts','c2_variants'] as $table){$db->query('DROP TABLE IF EXISTS '.$p.$table);}
 foreach(array_merge(CDCA_Store::schemas($p,$db->get_charset_collate()),CDCA_C2_Store::c2Schemas($p,$db->get_charset_collate())) as $ddl){if($db->query($ddl)===false){throw new RuntimeException('DDL failed.');}}
 $db->insert($p.'c2_control',['id'=>1,'mode'=>'running','updated'=>$now]);$s->operatorIssue('race-worker',$key,hash('sha256',$token),'fixture');
 for($id=1;$id<=2;$id++){$input=unserialize(serialize($cycle->claim_response->job->input));$input->job_id=$id;$db->insert($p.'jobs',['id'=>$id,'job_key'=>hash('sha256','race-job-'.$id),'topic_id'=>hash('sha256','race-topic-'.$id),'source_hash'=>hash('sha256','race-source-'.$id),'brief'=>'{}','template'=>'news','status'=>'queued','is_test'=>0,'created'=>$now,'updated'=>$now]);$s->freeze($id,$input,hash('sha256','legacy'),'fixture',true);}
}
function completeRace(): stdClass {global $db,$p,$s,$config,$cycle,$key,$token;
 $j=$s->read(1);$m=$db->get_row("SELECT m.*,s.input_hash,s.input_json FROM {$p}c2_jobs m JOIN {$p}c2_snapshots s ON s.job_id=m.job_id AND s.revision=m.snapshot_revision WHERE m.job_id=1");$r=unserialize(serialize($cycle->complete));$r->identity=CDCA_C2_JSON::object(['job_id'=>1,'lease_id'=>$m['lease_id'],'lease_token'=>$config->leaseToken('race-worker',1,$m['lease_id'],(int)$j['attempts'],$m['claim_id']),'attempt'=>(int)$j['attempts'],'input_sha256'=>$m['input_hash']]);$r->result->input_sha256=$m['input_hash'];return $r;
}
if(isset($argv[1])){
 $role=$argv[1];$dir=$argv[2];
 try{
  if(str_starts_with($role,'claim')){$r=unserialize(serialize($cycle->claim));$r->claim_id=$role==='claim-a'?'00000000-0000-4000-8000-000000000301':'00000000-0000-4000-8000-000000000302';$out=$s->runAuthenticated('race-worker',$key,$token,function($k)use($s,$r,$role,$dir){if($role==='claim-a'){file_put_contents($dir.'/locked','fixture');usleep(300000);}return $s->claimV2('race-worker',$r,$k);});echo json_encode(['code'=>null,'job'=>$out->job->input->job_id??null]);}
  elseif($role==='complete'){$r=completeRace();$out=$s->runAuthenticated('race-worker',$key,$token,function()use($s,$r,$dir){file_put_contents($dir.'/complete-locked','fixture');usleep(300000);return $s->completeV2('race-worker',$r);});echo json_encode(['code'=>null,'version'=>$out->version]);}
  elseif($role==='revoke'){$s->tx(function()use($s,$db,$p,$dir){$db->get_row("SELECT * FROM {$p}c2_workers WHERE worker_id='race-worker' FOR UPDATE");file_put_contents($dir.'/revoke-locked','fixture');usleep(300000);$s->operatorRevoke('race-worker');});echo json_encode(['code'=>null,'revoked'=>true]);}
 }catch(Throwable $e){echo json_encode(['code'=>$e instanceof CDCA_C2_Error?$e->getMessage():'TEST_FAILURE']);}
 exit;
}
$dir=sys_get_temp_dir().'/cyberdat-c2-race-'.getmypid();mkdir($dir,0700);$checks=[];
try{
 setupRace();$a=spawnChild('claim-a',$dir);awaitMarker($dir.'/locked');$b=spawnChild('claim-b',$dir);$ra=finishChild($a);$rb=finishChild($b);$checks['competing-claims-one-active']=$ra['job']===1&&$rb['code']==='ACTIVE_JOB_EXISTS'&&(int)$db->get_var("SELECT COUNT(*) FROM {$p}jobs WHERE status='processing'")===1;
 $a=spawnChild('complete',$dir);awaitMarker($dir.'/complete-locked');$b=spawnChild('revoke',$dir);$ra=finishChild($a);$rb=finishChild($b);$checks['completion-ordered-before-revoke']=($ra['version']??0)===1&&$rb['revoked']&&$s->read(1)['status']==='draft_ready';
 setupRace();$s->runAuthenticated('race-worker',$key,$token,fn($k)=>$s->claimV2('race-worker',$cycle->claim,$k));unlink($dir.'/revoke-locked');
 $a=spawnChild('revoke',$dir);awaitMarker($dir.'/revoke-locked');$b=spawnChild('complete',$dir);$ra=finishChild($a);$rb=finishChild($b);$checks['revocation-ordered-before-complete']=$ra['revoked']&&$rb['code']==='KEY_REVOKED'&&(int)$db->get_var("SELECT COUNT(*) FROM {$p}versions")===0&&$s->read(1)['status']==='processing';
 echo json_encode(['checks'=>$checks,'pass'=>count(array_filter($checks)),'total'=>count($checks)],JSON_PRETTY_PRINT)."\n";if(in_array(false,$checks,true)){exit(1);}
}finally{foreach(glob($dir.'/*') as $path){unlink($path);}rmdir($dir);}
