<?php
declare(strict_types=1);
defined('ABSPATH') || exit;
require_once __DIR__.'/story.php';
/** Authenticated liveness only; never claims, changes a queue, or contacts a PC. */
final class CDCA_C2_Wake_Watch {
 public static function root(): string {return defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST?($GLOBALS['cdca_wake_root']??'/nonexistent-isolated-wake'):'/var/lib/cyberdat-staging/content-c2/wake-watch';}
 private static function initial(): array {return ['revision'=>0,'windows'=>CDCA_C2_Story::data('wake-policy')['windows'],'workers'=>[],'events'=>[]];}
 public static function transact(callable $fn): array {
  $r=self::root();CDCA_C2_Error::need(is_dir($r)&&realpath($r)===$r&&!is_link($r)&&(fileperms($r)&0077)===0,'CAPACITY_UNAVAILABLE');$lock=$r.'/.lock';CDCA_C2_Error::need(!is_link($lock),'CAPACITY_UNAVAILABLE');$h=fopen($lock,'c');CDCA_C2_Error::need($h!==false,'CAPACITY_UNAVAILABLE');chmod($lock,0600);CDCA_C2_Error::need(flock($h,LOCK_EX),'CAPACITY_UNAVAILABLE');$tmp=null;
  try{$p=$r.'/state.json';if(file_exists($p)){CDCA_C2_Error::need(!is_link($p)&&is_file($p)&&(fileperms($p)&0077)===0&&filesize($p)<=CDCA_C2_Story::data('wake-policy')['state_bytes'],'CAPACITY_UNAVAILABLE');$s=json_decode(file_get_contents($p),true,64,JSON_THROW_ON_ERROR);}else{$s=self::initial();}$s=$fn($s);$bytes=json_encode($s,JSON_THROW_ON_ERROR);CDCA_C2_Error::need(strlen($bytes)<=CDCA_C2_Story::data('wake-policy')['state_bytes'],'CAPACITY_UNAVAILABLE');$tmp=$r.'/.state-'.bin2hex(random_bytes(8));$f=fopen($tmp,'x');CDCA_C2_Error::need($f!==false,'CAPACITY_UNAVAILABLE');chmod($tmp,0600);try{CDCA_C2_Error::need(fwrite($f,$bytes)===strlen($bytes)&&fflush($f)&&fsync($f),'CAPACITY_UNAVAILABLE');}finally{fclose($f);}CDCA_C2_Error::need(rename($tmp,$p),'CAPACITY_UNAVAILABLE');return $s;
  }finally{if($tmp&&is_file($tmp)){unlink($tmp);}flock($h,LOCK_UN);fclose($h);}
 }
 public static function advance(array $s,int $now,?string $worker=null,?bool $enabled=null): array {
  $zone=new DateTimeZone(CDCA_C2_Story::data('wake-policy')['timezone']);$date=(new DateTimeImmutable('@'.$now))->setTimezone($zone);$key=$worker===null?null:hash('sha256',$worker);
  if($key!==null){CDCA_C2_Error::need(isset($s['workers'][$key])||count($s['workers'])<CDCA_C2_Story::data('wake-policy')['max_workers'],'CAPACITY_UNAVAILABLE');$w=$s['workers'][$key]??['enabled'=>false,'enabled_at'=>$now,'last_seen'=>0,'windows'=>[]];
   if($enabled!==null){if($enabled&&!$w['enabled']){$w['enabled_at']=$now;}$w['enabled']=$enabled;if(!$enabled){$w['windows']=[];}}
   $w['last_seen']=$now;
   if($w['enabled']){foreach($w['windows'] as $id=>&$v){if(($v['missed']??false)&&!($v['recovered']??false)){$event=hash('sha256',$key.':'.$id.':back');$s['events'][$event]=['kind'=>'wake','id'=>$event,'code'=>'PC_BACK_ONLINE','window'=>$v['time'],'at'=>gmdate('Y-m-d\TH:i:s\Z',$now)];$v['recovered']=true;}}unset($v);}$s['workers'][$key]=$w;
  }
  foreach($s['workers'] as $id=>&$w){if(!$w['enabled']){continue;}
   for($day=0;$day<=CDCA_C2_Story::data('wake-policy')['catchup_days'];$day++){foreach($s['windows'] as $time){$anchor=$date->modify('-'.$day.' days')->setTime((int)substr($time,0,2),(int)substr($time,3,2));$start=$anchor->getTimestamp();if($anchor->format('H:i')!==$time){continue;}$slot=$anchor->format('Y-m-d H:i');if($start<$w['enabled_at']||$start>$now){continue;}$v=$w['windows'][$slot]??['time'=>$time,'start'=>$start,'seen'=>false,'missed'=>false,'recovered'=>false];
    if($w['last_seen']>=$start&&$w['last_seen']<=$start+CDCA_C2_Story::data('wake-policy')['alert_after_start_seconds']){$v['seen']=true;}
    if($now>=$start+CDCA_C2_Story::data('wake-policy')['alert_after_start_seconds']&&!$v['seen']&&!$v['missed']){$v['missed']=true;$event=hash('sha256',$id.':'.$slot.':miss');$s['events'][$event]=['kind'=>'wake','id'=>$event,'code'=>'PC_WAKE_MISSED','window'=>$time,'at'=>gmdate('Y-m-d\TH:i:s\Z',$now)];}
    // A first request arriving late must create both the missed and recovered event in order.
    if($key===$id&&$v['missed']&&!$v['recovered']){$v['recovered']=true;$event=hash('sha256',$id.':'.$slot.':back');$s['events'][$event]=['kind'=>'wake','id'=>$event,'code'=>'PC_BACK_ONLINE','window'=>$time,'at'=>gmdate('Y-m-d\TH:i:s\Z',$now)];}$w['windows'][$slot]=$v;
   }}foreach($w['windows'] as $slot=>$v){if($v['start']<$now-CDCA_C2_Story::data('wake-policy')['state_days']*86400){unset($w['windows'][$slot]);}}
  }unset($w);foreach($s['events'] as $id=>$v){if(strtotime($v['at'])<$now-CDCA_C2_Story::data('wake-policy')['state_days']*86400){unset($s['events'][$id]);}}CDCA_C2_Error::need(count($s['events'])<=CDCA_C2_Story::data('wake-policy')['max_events'],'CAPACITY_UNAVAILABLE');return $s;
 }
 public static function observe(string $worker,string $action,?bool $enabled=null): void {
  if(!in_array($action,['status','claim'],true)){return;}if($enabled===null&&!is_file(self::root().'/state.json')){return;}
  self::transact(static fn($s)=>self::advance($s,time(),$worker,$enabled));
 }
 public static function tick(?int $now=null): array {
  CDCA_C2_Error::need($now===null||(defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&PHP_SAPI==='cli'),'WORKER_FORBIDDEN');$now??=time();$s=self::transact(static fn($s)=>self::advance($s,$now));$root='/var/lib/cyberdat-c2-alerts';if(defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST){$root=$GLOBALS['cdca_wake_spool']??'/nonexistent-isolated-spool';}
  CDCA_C2_Error::need(is_dir($root)&&!is_link($root),'CAPACITY_UNAVAILABLE');$sent=[];
  foreach($s['events'] as $id=>$event){$stamp=str_replace(['-',':','T','Z'],'',$event['at']);$p=$root.'/wake-'.$stamp.'-'.($event['code']==='PC_WAKE_MISSED'?'0':'1').'-'.$id.'.json';$bytes=json_encode($event);if(file_exists($p)){if(is_link($p)||!is_file($p)||file_get_contents($p)!==$bytes){continue;}}
   else{$tmp=$root.'/.wake-'.bin2hex(random_bytes(8));$f=@fopen($tmp,'x');if($f===false){continue;}chmod($tmp,0660);$ok=false;try{$ok=fwrite($f,$bytes)===strlen($bytes)&&fflush($f)&&fsync($f);}finally{fclose($f);}if(!$ok||!rename($tmp,$p)){if(is_file($tmp)){unlink($tmp);}continue;}}$sent[]=$id;}
  self::transact(static function($v)use($sent){foreach($sent as $id){unset($v['events'][$id]);}return $v;});return ['pending'=>count($s['events'])-count($sent),'spooled'=>count($sent)];
 }
 public static function configure(array $windows,int $revision): void {
  CDCA_C2_Error::need(current_user_can('manage_options')&&count($windows)>0&&count($windows)<=CDCA_C2_Story::data('wake-policy')['max_windows']&&count(array_unique($windows))===count($windows),'WORKER_FORBIDDEN');foreach($windows as $w){CDCA_C2_Error::need(is_string($w)&&preg_match('/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/D',$w),'INVALID_SCHEMA');}sort($windows);
  self::transact(static function($s)use($windows,$revision){CDCA_C2_Error::need($s['revision']===$revision,'INPUT_CHANGED');$s['windows']=$windows;$s['revision']++;foreach($s['workers'] as &$w){$w['enabled_at']=time();$w['windows']=[];}unset($w);return $s;});
 }
}
