<?php
declare(strict_types=1);defined('ABSPATH')||exit;
/** Fixed, secret-free diagnostic context for one trusted local CLI invocation. */
final class CDCA_C2_Auto_Trace {
 public static ?int $research=null;public static ?int $job=null;public static string $stage='bootstrap';
 public static function context(?int $research,?int $job,string $stage):void {
  self::$research=$research;self::$job=$job;self::$stage=$stage;
  if(PHP_SAPI!=='cli'||!defined('WP_CLI')||!WP_CLI){return;}$id=getenv('CDCA_AUTO_TRACE_ID');if(!is_string($id)||preg_match('/^[a-f0-9]{32}$/D',$id)!==1){return;}
  $root='/var/lib/cyberdat-staging/content-c2/auto-runtime';$path=$root.'/context-'.$id.'.json';if(!is_dir($root)||is_link($root)||!is_file($path)||is_link($path)||(fileperms($path)&0077)!==0){return;}
  $value=['id'=>$id,'research_id'=>$research,'job_id'=>$job,'stage'=>$stage];$raw=json_encode($value,JSON_UNESCAPED_SLASHES);$h=@fopen($path,'r+');if($h===false){return;}try{flock($h,LOCK_EX);ftruncate($h,0);fwrite($h,$raw);fflush($h);fsync($h);}finally{fclose($h);}
 }
 /** A fixed domain code for the audit. Lower-case codes of the Content layer (cdca_need) are codes too; any other message stays private. */
 public static function code(Throwable $e,string $fallback):string {
  $m=$e->getMessage();if(preg_match('/^[A-Z][A-Z0-9_]{0,63}$/D',$m)===1){return $m;}
  return $e instanceof CDCA_Error&&preg_match('/^[a-z][a-z0-9_]{0,63}$/D',$m)===1?strtoupper($m):$fallback;
 }
 public static function error(Throwable $e):array {
  $code=$e instanceof CDCA_C2_PID_Infrastructure?$e->reason:$e->getMessage();$p=json_decode(file_get_contents(dirname(__DIR__,2).'/resources/c2/identity/alerts.json'),true);if(!isset($p['messages'][$code])){$code=$e instanceof JsonException||$e instanceof TypeError?'AUTO_IMPORT_METADATA_INVALID':'AUTO_IMPORT_INTERNAL';}
  return ['code'=>$code,'research_id'=>self::$research,'job_id'=>self::$job];
 }
}
