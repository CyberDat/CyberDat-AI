<?php
declare(strict_types=1);
defined('ABSPATH')||exit;
final class CDCA_C2_Source_Infrastructure extends RuntimeException {public function __construct(){parent::__construct('EVIDENCE_CACHE_UNAVAILABLE');}}
/** Private bounded raw-response cache. Re-extraction/PID/scope checks still run for every use. */
class CDCA_C2_Cached_Story_HTTP extends CDCA_C2_Story_HTTP {
 private function root():string{return defined('CDCA_C2_ISOLATED_TEST')&&CDCA_C2_ISOLATED_TEST?($GLOBALS['cdca_evidence_cache_root']??'/nonexistent-c2-cache'):'/var/lib/cyberdat-staging/content-c2/evidence-cache';}
 public function fetch(string $url):array {
  self::entry($url);$root=$this->root();$policy=CDCA_C2_Identity_Policy::policy();if(realpath($root)!==$root||is_link($root)||(fileperms($root)&0077)!==0||!is_writable($root)){throw new CDCA_C2_Source_Infrastructure();}
  $key=hash('sha256',$url);$path=$root.'/'.$key.'.json';$lock=$root.'/.lock';if(is_link($lock)){throw new CDCA_C2_Source_Infrastructure();}$handle=fopen($lock,'c');if(!$handle){throw new CDCA_C2_Source_Infrastructure();}chmod($lock,0600);if(!flock($handle,LOCK_EX|LOCK_NB)){fclose($handle);throw new CDCA_C2_Source_Infrastructure();}$temp=null;
  try{
   if(is_file($path)&&!is_link($path)&&filesize($path)<3000000&&(fileperms($path)&0077)===0){$saved=json_decode(file_get_contents($path),true,32);if(is_array($saved)&&($saved['url']??null)===$url&&($saved['expires']??0)>time()&&($saved['fetched']??PHP_INT_MAX)<=time()&&hash_equals($saved['body_sha256']??'',hash('sha256',$saved['response']['body']??''))){return $saved['response']+['cached_at'=>gmdate('Y-m-d\TH:i:s\Z',$saved['fetched'])];}}
   $response=parent::fetch($url);if(isset($response['error'])){return $response;}$files=glob($root.'/*.json');$bytes=0;foreach($files as $f){if(is_link($f)){throw new CDCA_C2_Source_Infrastructure();}if(filemtime($f)+$policy['cache_ttl_seconds']<time()){unlink($f);}else{$bytes+=filesize($f);}}if(count($files)>$policy['cache_max_files']||$bytes>$policy['cache_max_bytes']){throw new CDCA_C2_Source_Infrastructure();}
   $data=['url'=>$url,'fetched'=>time(),'expires'=>time()+$policy['cache_ttl_seconds'],'body_sha256'=>hash('sha256',$response['body']),'response'=>$response];$temp=$root.'/.cache-'.bin2hex(random_bytes(6));$f=fopen($temp,'xb');if(!$f){throw new CDCA_C2_Source_Infrastructure();}chmod($temp,0600);$raw=json_encode($data,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);try{if(fwrite($f,$raw)!==strlen($raw)||!fflush($f)||!fsync($f)){throw new CDCA_C2_Source_Infrastructure();}}finally{fclose($f);}if(!rename($temp,$path)){throw new CDCA_C2_Source_Infrastructure();}return $response;
  }finally{if($temp&&file_exists($temp)){unlink($temp);}flock($handle,LOCK_UN);fclose($handle);}
 }
}
