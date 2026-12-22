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
 public static function policy(): array {static $p;return $p??=json_decode(file_get_contents(dirname(__DIR__,2).'/resources/monitoring/wake-alert-policy.json'),true,16,JSON_THROW_ON_ERROR);}
 private static function event(string $key,string $code,array $w,array $v,int $now,int $waiting): array {
  $id=hash('sha256',$key.':'.$v['start'].':'.$code);return ['kind'=>'wake','id'=>$id,'worker_hash'=>$key,'code'=>$code,'window'=>$v['time'],'window_start'=>gmdate('Y-m-d\TH:i:s\Z',$v['start']),'at'=>gmdate('Y-m-d\TH:i:s\Z',$now),'last_seen'=>$w['last_seen']?gmdate('Y-m-d\TH:i:s\Z',$w['last_seen']):null,'last_heartbeat'=>empty($w['last_heartbeat'])?null:gmdate('Y-m-d\TH:i:s\Z',$w['last_heartbeat']),'waiting'=>$waiting];
 }
 /** Only authenticated activity or a valid real lease is liveness; no claim or lease repair occurs here. */
 public static function advance(array $s,int $now,?string $worker=null,?bool $enabled=null,array $activity=[]): array {
  $base=CDCA_C2_Story::data('wake-policy');$p=self::policy();$zone=new DateTimeZone($base['timezone']);$date=(new DateTimeImmutable('@'.$now))->setTimezone($zone);$key=$worker===null?null:hash('sha256',$worker);
  if($key!==null){CDCA_C2_Error::need(isset($s['workers'][$key])||count($s['workers'])<$base['max_workers'],'CAPACITY_UNAVAILABLE');$w=$s['workers'][$key]??['enabled'=>false,'enabled_at'=>$now,'last_seen'=>0,'windows'=>[]];if($enabled!==null){if($enabled&&!$w['enabled']){$w['enabled_at']=$now;}$w['enabled']=$enabled;if(!$enabled){$w['windows']=[];$w['incident_open']=false;}}$w['last_seen']=$now;$s['workers'][$key]=$w;}
  foreach($s['workers'] as $id=>&$w){$a=$activity['workers'][$id]??[];$w['last_seen']=max($w['last_seen'],(int)($a['last_seen']??0));if(!$w['enabled']){continue;}$waiting=(int)($activity['waiting']??0);
   if(($w['incident_open']??false)&&$w['last_seen']>=($w['last_alert_at']??0)){$v=$w['alert_window'];$event=self::event($id,'PC_BACK_ONLINE',$w,$v,$now,$waiting);$s['events'][$event['id']]=$event;$w['incident_open']=false;}
   for($day=0;$day<=$base['catchup_days'];$day++){foreach($s['windows'] as $time){$anchor=$date->modify('-'.$day.' days')->setTime((int)substr($time,0,2),(int)substr($time,3,2));$start=$anchor->getTimestamp();if($anchor->format('H:i')!==$time||$start<$w['enabled_at']||$start>$now){continue;}$slot=$anchor->format('Y-m-d H:i');$v=$w['windows'][$slot]??['time'=>$time,'start'=>$start,'seen'=>false,'missed'=>false,'recovered'=>false];$deadline=$start+$base['expected_contact_seconds']+$p['grace_seconds'];
    $busy=(int)($a['lease_until']??0)>$now;$fresh=$w['last_seen']>=$now-$p['fresh_seconds'];if(($w['last_seen']>=$start&&$w['last_seen']<=$deadline)||($now<=$deadline+$p['max_lateness_seconds']&&($busy||$fresh))){$v['seen']=true;}
    if($now>=$deadline&&$now<=$deadline+$p['max_lateness_seconds']&&!$v['seen']&&!$v['missed']&&!$busy&&!$fresh&&$now-(int)($w['last_alert_at']??0)>=$p['repeat_seconds']){$v['missed']=true;$w['incident_open']=true;$w['last_alert_at']=$now;$w['alert_window']=$v;$event=self::event($id,'PC_WAKE_MISSED',$w,$v,$now,$waiting);$s['events'][$event['id']]=$event;}$w['windows'][$slot]=$v;
   }}foreach($w['windows'] as $slot=>$v){if($v['start']<$now-$base['state_days']*86400){unset($w['windows'][$slot]);}}
  }unset($w);foreach($s['events'] as $id=>$v){if(strtotime($v['at'])<$now-$base['state_days']*86400){unset($s['events'][$id]);}}CDCA_C2_Error::need(count($s['events'])<=$base['max_events'],'CAPACITY_UNAVAILABLE');return $s;
 }
 private static function activity(int $now): array {
  if(defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST){return $GLOBALS['cdca_wake_activity']??['workers'=>[],'waiting'=>0];}global $wpdb;CDCA_C2_Error::need(isset($wpdb),'CAPACITY_UNAVAILABLE');$p=$wpdb->prefix.'cdca_';$a=['workers'=>[],'waiting'=>(int)$wpdb->get_var("SELECT COUNT(*) FROM {$p}jobs j JOIN {$p}c2_jobs m ON m.job_id=j.id WHERE j.status='queued' AND j.is_test=0 AND m.blocked=''")];CDCA_C2_Error::need($wpdb->last_error==='','CAPACITY_UNAVAILABLE');
  $agents=$wpdb->get_results("SELECT worker_id,last_seen FROM {$p}agents",ARRAY_A);CDCA_C2_Error::need($wpdb->last_error==='','CAPACITY_UNAVAILABLE');foreach($agents as $r){$a['workers'][hash('sha256',$r['worker_id'])]=['last_seen'=>(int)$r['last_seen']];}
  foreach($wpdb->get_results($wpdb->prepare("SELECT worker_id,MAX(lease_until) AS lease_until FROM {$p}jobs WHERE status='processing' AND is_test=0 AND lease_until>%d GROUP BY worker_id",$now),ARRAY_A) as $r){$a['workers'][hash('sha256',$r['worker_id'])]['lease_until']=(int)$r['lease_until'];}CDCA_C2_Error::need($wpdb->last_error==='','CAPACITY_UNAVAILABLE');return $a;
 }
 private static function publishContext(string $root,array $state,array $activity,int $now): void {
  $workers=[];foreach($state['workers'] as $key=>$w){$workers[$key]=['enabled'=>$w['enabled'],'last_seen'=>$w['last_seen'],'last_heartbeat'=>$w['last_heartbeat']??0,'lease_until'=>(int)($activity['workers'][$key]['lease_until']??0)];}$bytes=json_encode(['created_at'=>$now,'waiting'=>(int)($activity['waiting']??0),'workers'=>(object)$workers],JSON_THROW_ON_ERROR);$path=$root.'/.wake-context.json';CDCA_C2_Error::need(!is_link($path),'CAPACITY_UNAVAILABLE');$tmp=$root.'/.context-'.bin2hex(random_bytes(6));$f=fopen($tmp,'x');CDCA_C2_Error::need($f!==false,'CAPACITY_UNAVAILABLE');chmod($tmp,0660);try{CDCA_C2_Error::need(fwrite($f,$bytes)===strlen($bytes)&&fflush($f)&&fsync($f),'CAPACITY_UNAVAILABLE');fclose($f);$f=null;CDCA_C2_Error::need(rename($tmp,$path),'CAPACITY_UNAVAILABLE');}finally{if(is_resource($f)){fclose($f);}if(is_file($tmp)){unlink($tmp);}}
 }
 public static function observe(string $worker,string $action,?bool $enabled=null): void {
  if(!in_array($action,['status','claim','heartbeat','complete','fail','validate'],true)){return;}if($enabled===null&&!is_file(self::root().'/state.json')){return;}
  self::transact(static function($s)use($worker,$enabled,$action){$now=time();$s=self::advance($s,$now,$worker,$enabled);if($action==='heartbeat'){$s['workers'][hash('sha256',$worker)]['last_heartbeat']=$now;}return $s;});
 }
 public static function tick(?int $now=null): array {
  CDCA_C2_Error::need($now===null||(defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST&&PHP_SAPI==='cli'),'WORKER_FORBIDDEN');$now??=time();$activity=self::activity($now);$s=self::transact(static fn($s)=>self::advance($s,$now,null,null,$activity));$root='/var/lib/cyberdat-c2-alerts';if(defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST){$root=$GLOBALS['cdca_wake_spool']??'/nonexistent-isolated-spool';}
  CDCA_C2_Error::need(is_dir($root)&&!is_link($root),'CAPACITY_UNAVAILABLE');self::publishContext($root,self::transact(static fn($v)=>$v),$activity,$now);$sent=[];
  foreach($s['events'] as $id=>$event){$stamp=str_replace(['-',':','T','Z'],'',$event['at']);$p=$root.'/wake-'.$stamp.'-'.($event['code']==='PC_WAKE_MISSED'?'0':'1').'-'.$id.'.json';$bytes=json_encode($event);if(file_exists($p)){if(is_link($p)||!is_file($p)||file_get_contents($p)!==$bytes){continue;}}
   else{$tmp=$root.'/.wake-'.bin2hex(random_bytes(8));$f=@fopen($tmp,'x');if($f===false){continue;}chmod($tmp,0660);$ok=false;try{$ok=fwrite($f,$bytes)===strlen($bytes)&&fflush($f)&&fsync($f);}finally{fclose($f);}if(!$ok||!rename($tmp,$p)){if(is_file($tmp)){unlink($tmp);}continue;}}$sent[]=$id;}
  self::transact(static function($v)use($sent){foreach($sent as $id){unset($v['events'][$id]);}return $v;});return ['pending'=>count($s['events'])-count($sent),'spooled'=>count($sent)];
 }
 public static function configure(array $windows,int $revision): void {
  CDCA_C2_Error::need(current_user_can('manage_options')&&count($windows)>0&&count($windows)<=CDCA_C2_Story::data('wake-policy')['max_windows']&&count(array_unique($windows))===count($windows),'WORKER_FORBIDDEN');foreach($windows as $w){CDCA_C2_Error::need(is_string($w)&&preg_match('/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/D',$w),'INVALID_SCHEMA');}sort($windows);
  self::transact(static function($s)use($windows,$revision){CDCA_C2_Error::need($s['revision']===$revision,'INPUT_CHANGED');$s['windows']=$windows;$s['revision']++;foreach($s['workers'] as &$w){$w['enabled_at']=time();$w['windows']=[];}unset($w);return $s;});
 }
}
