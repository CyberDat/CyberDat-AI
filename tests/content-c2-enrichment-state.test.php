<?php
declare(strict_types=1);
define('ABSPATH','/isolated-c2/');define('CDCA_C2_ISOLATED_TEST',true);
require __DIR__.'/../wp-content/plugins/cyberdat-content/includes/c2/error.php';
require __DIR__.'/../wp-content/plugins/cyberdat-content/includes/c2/enrichment-state.php';
$root=sys_get_temp_dir().'/c2-enrichment-state-'.bin2hex(random_bytes(6));mkdir($root,0700);$clock=1000;$checks=[];
function stateCheck(string $id,bool $ok): void {global $checks;$checks[$id]=$ok;if(!$ok){throw new RuntimeException('FAIL '.$id);}}
function stateBlocked(callable $f): bool {try{$f();return false;}catch(Throwable $e){return true;}}
$artifact=$root.'/synthetic.json';file_put_contents($artifact,'synthetic');chmod($artifact,0600);$result=['artifact'=>['path'=>$artifact,'sha256'=>hash_file('sha256',$artifact)],'errors'=>[],'has_sources'=>true];
try{
 $state=new CDCA_C2_Enrichment_State($root,1,static function()use(&$clock){return $clock;});$calls=0;
 $run=static function()use(&$calls,$result){++$calls;return $result;};$state->run('key',$run);$v=$state->run('key',$run);
 stateCheck('verified-cache-idempotent',$v['cached']&&$calls===1);
 stateCheck('changed-target-cannot-reuse',stateBlocked(fn()=>$state->run('changed',$run)));
 file_put_contents($artifact,'tamper');stateCheck('corrupt-artifact-not-reused',stateBlocked(fn()=>$state->run('key',$run)));file_put_contents($artifact,'synthetic');
 $state=new CDCA_C2_Enrichment_State($root,2,static function()use(&$clock){return $clock;});$retry=$result;$retry['errors']=[['reason'=>'HTTP_ERROR','retry_after'=>600]];$retry['has_sources']=false;
 $v=$state->run('retry',fn()=>$retry);stateCheck('retry-after-honored',$v['next_attempt']===1600&&$v['attempts']===1);
 stateCheck('backoff-no-network',stateBlocked(fn()=>$state->run('retry',fn()=>$retry)));$clock=1600;$v=$state->run('retry',fn()=>$retry);stateCheck('second-bounded-attempt',$v['attempts']===2);$clock=2200;$v=$state->run('retry',fn()=>$retry);stateCheck('third-blocks',$v['status']==='blocked');$clock=100000;stateCheck('no-endless-retry',stateBlocked(fn()=>$state->run('retry',fn()=>$retry)));
 $state=new CDCA_C2_Enrichment_State($root,3,static function()use(&$clock){return $clock;});stateCheck('crash-recorded',stateBlocked(fn()=>$state->run('crash',fn()=>throw new RuntimeException('synthetic interruption'))));stateCheck('crash-backoff',stateBlocked(fn()=>$state->run('crash',$run)));$clock+=300;$v=$state->run('crash',$run);stateCheck('crash-recovery',$v['attempts']===2);
 $lock=fopen($root.'/.state-4.json.lock','c+b');flock($lock,LOCK_EX|LOCK_NB);$state=new CDCA_C2_Enrichment_State($root,4);stateCheck('concurrent-operation-denied',stateBlocked(fn()=>$state->run('locked',$run)));flock($lock,LOCK_UN);fclose($lock);
 file_put_contents($root.'/.state-5.json','{');$state=new CDCA_C2_Enrichment_State($root,5);stateCheck('corrupt-state-fails-closed',stateBlocked(fn()=>$state->run('corrupt',$run)));
 symlink($artifact,$root.'/.state-6.json');$state=new CDCA_C2_Enrichment_State($root,6);stateCheck('symlink-state-denied',stateBlocked(fn()=>$state->run('link',$run)));
 $state=new CDCA_C2_Enrichment_State($root,7,static function()use(&$clock){return $clock;});$used=0;
 $consume=function($admission)use(&$used,$retry){for($i=0;$i<4;$i++){$admission();++$used;}return $retry;};$state->run('budget',$consume);$clock+=600;
 stateCheck('http-budget-across-retry',stateBlocked(fn()=>$state->run('budget',$consume))&&$used===6);$clock+=100000;stateCheck('exhausted-http-budget-no-restart',stateBlocked(fn()=>$state->run('budget',$consume)));
 stateCheck('no-temp-accumulation',glob($root.'/*.tmp')===[]&&glob($root.'/.state-*.tmp')===[]);
 echo json_encode(['pass'=>count($checks),'total'=>count($checks),'checks'=>$checks],JSON_PRETTY_PRINT),"\n";
}finally{foreach(glob($root.'/{*,.[!.]*}',GLOB_BRACE) as $p){if(is_file($p)||is_link($p)){unlink($p);}}rmdir($root);}
